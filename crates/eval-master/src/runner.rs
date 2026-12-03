//! Panic-isolated and timeout-guarded sub-evaluator orchestrator.

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eval_core::{
    AlertSink, EvalError, EvaluatorHealth, EvaluatorStatus, Finding, SubEvaluator, TelemetryStore,
};
use tokio::sync::Mutex;
use tokio::task::JoinSet;

use crate::router::AlertRouter;

struct RegisteredEvaluator {
    name: String,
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

/// Orchestrates registered [`SubEvaluator`] instances with panic isolation, sweep timeouts,
/// alert deduplication/routing, sink dispatch, and telemetry persistence.
pub struct MasterRunner {
    router: AlertRouter,
    sinks: Vec<Arc<dyn AlertSink>>,
    store: Arc<dyn TelemetryStore>,
    sweep_timeout_ms: u64,
    evaluators: Vec<RegisteredEvaluator>,
}

impl MasterRunner {
    /// Creates a new [`MasterRunner`] with the given alert router, sinks, telemetry store, and sweep timeout.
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
            evaluators: Vec::new(),
        }
    }

    /// Registers a [`SubEvaluator`] with its intended evaluation interval.
    pub fn register(&mut self, eval: Box<dyn SubEvaluator>, interval: Duration) {
        let name = eval.name().to_string();
        self.evaluators.push(RegisteredEvaluator {
            name,
            evaluator: Arc::new(Mutex::new(eval)),
            interval,
        });
    }

    /// Executes one concurrent evaluation pass across all registered evaluators at `now_ms`.
    ///
    /// Tasks are drained as they complete via [`JoinSet`] so slow or timed-out evaluators do not
    /// delay telemetry persistence or alert delivery for faster healthy siblings, while preserving
    /// registration order in the returned [`EvaluatorHealth`] vector.
    pub async fn run_once(&mut self, now_ms: i64) -> Vec<EvaluatorHealth> {
        let timeout_dur = Duration::from_millis(self.sweep_timeout_ms);
        let sweep_start = Instant::now();
        let mut join_set: JoinSet<SweepTaskOutput> = JoinSet::new();
        let mut task_meta = HashMap::with_capacity(self.evaluators.len());

        for (idx, entry) in self.evaluators.iter().enumerate() {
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

        let mut health_slots: Vec<Option<EvaluatorHealth>> = vec![None; self.evaluators.len()];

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
                        SweepOutcome::EvalErr(format!("evaluator task join failure: {join_err}"))
                    };
                    (idx, name, outcome, elapsed_ms)
                }
            };

            let health = self
                .finalize_sweep(&name, outcome, now_ms, latency_ms)
                .await;
            health_slots[idx] = Some(health);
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
        let (status, last_error) = match outcome {
            SweepOutcome::Findings(findings) => {
                let mut downstream_errors = Vec::new();

                if !findings.is_empty() {
                    if let Err(err) = self.store.record_findings(&findings).await {
                        downstream_errors.push(format!("telemetry store error: {err}"));
                    }
                }

                let alerts = self.router.process_sweep(name, findings, now_ms);
                for alert in &alerts {
                    for sink in &self.sinks {
                        if let Err(err) = sink.send(alert).await {
                            downstream_errors
                                .push(format!("alert sink `{}` error: {err}", sink.name()));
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
