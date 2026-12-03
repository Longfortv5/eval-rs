//! Panic-isolated and timeout-guarded sub-evaluator orchestrator.

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eval_core::{
    AlertEvent, AlertSink, EvalError, EvaluatorHealth, EvaluatorStatus, Finding, Severity,
    SubEvaluator, TelemetryStore,
};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use crate::router::AlertRouter;

struct RegisteredEvaluator {
    name: String,
    phase: u8,
    evaluator: Arc<Mutex<Box<dyn SubEvaluator>>>,
    #[expect(dead_code, reason = "retained for scheduled runner cadence")]
    interval: Duration,
}

enum SweepOutcome {
    Findings(Vec<Finding>),
    EvalErr(String),
    TimedOut,
    Panicked(String),
}

type SweepTaskOutput = (
    usize,
    String,
    Result<Result<Vec<Finding>, EvalError>, tokio::time::error::Elapsed>,
    f64,
);

/// Orchestrates registered [`SubEvaluator`] instances with panic isolation, sweep and I/O
/// timeouts, phased execution ordering, alert deduplication/routing, sink dispatch, and
/// lifecycle-filtered telemetry persistence.
pub struct MasterRunner {
    router: AlertRouter,
    sinks: Vec<Arc<dyn AlertSink>>,
    store: Arc<dyn TelemetryStore>,
    sweep_timeout_ms: u64,
    io_timeout_ms: u64,
    persist_info_findings: bool,
    evaluators: Vec<RegisteredEvaluator>,
}

impl MasterRunner {
    /// Creates a new [`MasterRunner`] with the given alert router, sinks, telemetry store, and sweep timeout.
    ///
    /// Downstream store and sink I/O timeout defaults to `sweep_timeout_ms` and can be customized
    /// via [`Self::with_io_timeout_ms`].
    pub fn new(
        router: AlertRouter,
        sinks: Vec<Arc<dyn AlertSink>>,
        store: Arc<dyn TelemetryStore>,
        sweep_timeout_ms: u64,
    ) -> Self {
        Self {
            router,
            sinks,
            store,
            sweep_timeout_ms,
            io_timeout_ms: sweep_timeout_ms,
            persist_info_findings: false,
            evaluators: Vec::new(),
        }
    }

    /// Configures a dedicated bounded timeout (in milliseconds) for downstream telemetry store
    /// writes and alert sink dispatches.
    pub fn with_io_timeout_ms(mut self, io_timeout_ms: u64) -> Self {
        self.io_timeout_ms = io_timeout_ms;
        self
    }

    /// Configures whether [`Severity::Info`] findings are persisted alongside router-emitted
    /// lifecycle findings (`Fired`, `Persisted`, `Resolved`, `FloodSuppressed`).
    ///
    /// Defaults to `false` so only lifecycle-emitted alert findings are persisted.
    pub fn with_persist_info_findings(mut self, persist: bool) -> Self {
        self.persist_info_findings = persist;
        self
    }

    /// Registers a [`SubEvaluator`] in phase `0` with its intended evaluation interval.
    ///
    /// Returns [`EvalError::Config`] if an evaluator with the same name is already registered.
    pub fn register(
        &mut self,
        eval: Box<dyn SubEvaluator>,
        interval: Duration,
    ) -> Result<(), EvalError> {
        self.register_in_phase(0, eval, interval)
    }

    /// Registers a [`SubEvaluator`] in an explicit execution `phase` with its intended interval.
    ///
    /// During [`Self::run_once`], phases execute in strictly ascending order (`0`, `1`, ...),
    /// running evaluators concurrently within each phase via [`JoinSet`].
    /// Returns [`EvalError::Config`] if an evaluator with the same name is already registered.
    pub fn register_in_phase(
        &mut self,
        phase: u8,
        eval: Box<dyn SubEvaluator>,
        interval: Duration,
    ) -> Result<(), EvalError> {
        let name = eval.name().to_string();
        if self.evaluators.iter().any(|entry| entry.name == name) {
            return Err(EvalError::Config(format!(
                "duplicate evaluator name `{name}`"
            )));
        }
        self.evaluators.push(RegisteredEvaluator {
            name,
            phase,
            evaluator: Arc::new(Mutex::new(eval)),
            interval,
        });
        Ok(())
    }

    /// Returns a read-only snapshot of all currently unresolved active alerts across evaluators.
    pub fn active_alerts(&self) -> Vec<AlertEvent> {
        self.router.active_alerts()
    }

    /// Executes one phased evaluation pass across all registered evaluators at `now_ms`.
    ///
    /// Evaluators run in strictly ascending `phase` order and concurrently within each phase via
    /// [`JoinSet`], so slow or timed-out evaluators do not delay faster siblings within the same
    /// phase while preserving registration order in the returned [`EvaluatorHealth`] vector.
    pub async fn run_once(&mut self, now_ms: i64) -> Vec<EvaluatorHealth> {
        let timeout_dur = Duration::from_millis(self.sweep_timeout_ms);
        let mut phases: BTreeMap<u8, Vec<usize>> = BTreeMap::new();
        for (idx, entry) in self.evaluators.iter().enumerate() {
            phases.entry(entry.phase).or_default().push(idx);
        }

        let mut health_slots: Vec<Option<EvaluatorHealth>> = vec![None; self.evaluators.len()];

        for (_phase, indices) in phases {
            let sweep_start = Instant::now();
            let mut join_set: JoinSet<SweepTaskOutput> = JoinSet::new();
            let mut task_meta = HashMap::with_capacity(indices.len());

            for idx in indices {
                let entry = &self.evaluators[idx];
                let eval_arc = Arc::clone(&entry.evaluator);
                let name = entry.name.clone();
                let abort_handle = join_set.spawn(async move {
                    let start = Instant::now();
                    let mut guard = eval_arc.lock().await;
                    let res = tokio::time::timeout(timeout_dur, guard.evaluate()).await;
                    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                    (idx, name, res, elapsed_ms)
                });
                task_meta.insert(abort_handle.id(), (idx, entry.name.clone()));
            }

            while let Some(joined) = join_set.join_next().await {
                let (idx, name, outcome, latency_ms) = match joined {
                    Ok((idx, name, Ok(Ok(findings)), elapsed_ms)) => {
                        (idx, name, SweepOutcome::Findings(findings), elapsed_ms)
                    }
                    Ok((idx, name, Ok(Err(err)), elapsed_ms)) => (
                        idx,
                        name,
                        SweepOutcome::EvalErr(err.to_string()),
                        elapsed_ms,
                    ),
                    Ok((idx, name, Err(_elapsed), elapsed_ms)) => {
                        (idx, name, SweepOutcome::TimedOut, elapsed_ms)
                    }
                    Err(join_err) => {
                        let elapsed_ms = sweep_start.elapsed().as_secs_f64() * 1000.0;
                        let (idx, name) = task_meta
                            .remove(&join_err.id())
                            .expect("task id registered on spawn");
                        let outcome = if join_err.is_panic() {
                            SweepOutcome::Panicked(extract_panic_message(join_err.into_panic()))
                        } else {
                            SweepOutcome::EvalErr(format!(
                                "evaluator task join failure: {join_err}"
                            ))
                        };
                        (idx, name, outcome, elapsed_ms)
                    }
                };

                let health = self
                    .finalize_sweep(&name, outcome, now_ms, latency_ms)
                    .await;
                health_slots[idx] = Some(health);
            }
        }

        health_slots.into_iter().flatten().collect()
    }

    async fn finalize_sweep(
        &mut self,
        name: &str,
        outcome: SweepOutcome,
        now_ms: i64,
        sweep_latency_ms: f64,
    ) -> EvaluatorHealth {
        let io_timeout = Duration::from_millis(self.io_timeout_ms);
        let (status, last_error) = match outcome {
            SweepOutcome::Findings(findings) => {
                let mut downstream_errors = Vec::new();
                let info_findings: Vec<Finding> = if self.persist_info_findings {
                    findings
                        .iter()
                        .filter(|f| f.severity == Severity::Info)
                        .cloned()
                        .collect()
                } else {
                    Vec::new()
                };

                // Route FIRST so cooldown-suppressed repeats are not amplified into storage writes.
                let alerts = self.router.process_sweep(name, findings, now_ms);

                let mut to_persist: Vec<Finding> =
                    alerts.iter().map(|alert| alert.finding.clone()).collect();
                to_persist.extend(info_findings);

                if !to_persist.is_empty() {
                    match tokio::time::timeout(io_timeout, self.store.record_findings(&to_persist))
                        .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            downstream_errors.push(format!("telemetry store error: {err}"));
                        }
                        Err(_elapsed) => {
                            downstream_errors.push(format!(
                                "telemetry store timed out after {}ms",
                                self.io_timeout_ms
                            ));
                        }
                    }
                }

                for alert in &alerts {
                    for sink in &self.sinks {
                        match tokio::time::timeout(io_timeout, sink.send(alert)).await {
                            Ok(Ok(())) => {}
                            Ok(Err(err)) => {
                                downstream_errors
                                    .push(format!("alert sink `{}` error: {err}", sink.name()));
                            }
                            Err(_elapsed) => {
                                downstream_errors.push(format!(
                                    "alert sink `{}` timed out after {}ms",
                                    sink.name(),
                                    self.io_timeout_ms
                                ));
                            }
                        }
                    }
                }

                if downstream_errors.is_empty() {
                    (EvaluatorStatus::Healthy, None)
                } else {
                    (
                        EvaluatorStatus::Degraded,
                        Some(downstream_errors.join("; ")),
                    )
                }
            }
            SweepOutcome::TimedOut => (
                EvaluatorStatus::Degraded,
                Some(format!(
                    "evaluator sweep timed out after {}ms",
                    self.sweep_timeout_ms
                )),
            ),
            SweepOutcome::EvalErr(msg) => (EvaluatorStatus::Unhealthy, Some(msg)),
            SweepOutcome::Panicked(msg) => (
                EvaluatorStatus::Unhealthy,
                Some(format!("evaluator panicked: {msg}")),
            ),
        };

        EvaluatorHealth {
            name: name.to_string(),
            status,
            last_sweep_ms: now_ms,
            sweep_latency_ms,
            active_findings: self.router.active_count(name),
            last_error,
        }
    }
}

fn extract_panic_message(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}
