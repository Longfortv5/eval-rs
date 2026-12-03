//! Panic-isolated and timeout-guarded sub-evaluator orchestrator.

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use eval_core::{
    AlertSink, EvalError, EvaluatorHealth, EvaluatorStatus, Finding, SubEvaluator, TelemetryStore,
};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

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

type SweepTaskResult = (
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
    /// Panics, timeouts, and evaluator errors are isolated per evaluator so healthy evaluators
    /// continue persisting findings and emitting alerts.
    pub async fn run_once(&mut self, now_ms: i64) -> Vec<EvaluatorHealth> {
        let timeout_dur = Duration::from_millis(self.sweep_timeout_ms);
        let sweep_start = Instant::now();

        let tasks: Vec<(String, JoinHandle<SweepTaskResult>)> = self
            .evaluators
            .iter()
            .map(|entry| {
                let eval_arc = Arc::clone(&entry.evaluator);
                let handle = tokio::spawn(async move {
                    let start = Instant::now();
                    let mut guard = eval_arc.lock().await;
                    let res = tokio::time::timeout(timeout_dur, guard.evaluate()).await;
                    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                    (res, elapsed_ms)
                });
                (entry.name.clone(), handle)
            })
            .collect();

        let mut health_reports = Vec::with_capacity(tasks.len());

        for (name, handle) in tasks {
            let (outcome, latency_ms) = match handle.await {
                Ok((Ok(Ok(findings)), elapsed_ms)) => {
                    (SweepOutcome::Findings(findings), elapsed_ms)
                }
                Ok((Ok(Err(err)), elapsed_ms)) => {
                    (SweepOutcome::EvalErr(err.to_string()), elapsed_ms)
                }
                Ok((Err(_elapsed), elapsed_ms)) => (SweepOutcome::TimedOut, elapsed_ms),
                Err(join_err) => {
                    let elapsed_ms = sweep_start.elapsed().as_secs_f64() * 1000.0;
                    let outcome = if join_err.is_panic() {
                        SweepOutcome::Panicked(extract_panic_message(join_err.into_panic()))
                    } else {
                        SweepOutcome::EvalErr(format!("evaluator task join failure: {join_err}"))
                    };
                    (outcome, elapsed_ms)
                }
            };

            let health = self
                .finalize_sweep(&name, outcome, now_ms, latency_ms)
                .await;
            health_reports.push(health);
        }

        health_reports
    }

    async fn finalize_sweep(
        &mut self,
        name: &str,
        outcome: SweepOutcome,
        now_ms: i64,
        sweep_latency_ms: f64,
    ) -> EvaluatorHealth {
        match outcome {
            SweepOutcome::Findings(findings) => {
                let active_findings = findings.len();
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

                let (status, last_error) = if downstream_errors.is_empty() {
                    (EvaluatorStatus::Healthy, None)
                } else {
                    (
                        EvaluatorStatus::Degraded,
                        Some(downstream_errors.join("; ")),
                    )
                };

                EvaluatorHealth {
                    name: name.to_string(),
                    status,
                    last_sweep_ms: now_ms,
                    sweep_latency_ms,
                    active_findings,
                    last_error,
                }
            }
            SweepOutcome::TimedOut => EvaluatorHealth {
                name: name.to_string(),
                status: EvaluatorStatus::Degraded,
                last_sweep_ms: now_ms,
                sweep_latency_ms,
                active_findings: 0,
                last_error: Some(format!(
                    "evaluator sweep timed out after {}ms",
                    self.sweep_timeout_ms
                )),
            },
            SweepOutcome::EvalErr(msg) => EvaluatorHealth {
                name: name.to_string(),
                status: EvaluatorStatus::Unhealthy,
                last_sweep_ms: now_ms,
                sweep_latency_ms,
                active_findings: 0,
                last_error: Some(msg),
            },
            SweepOutcome::Panicked(msg) => EvaluatorHealth {
                name: name.to_string(),
                status: EvaluatorStatus::Unhealthy,
                last_sweep_ms: now_ms,
                sweep_latency_ms,
                active_findings: 0,
                last_error: Some(format!("evaluator panicked: {msg}")),
            },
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
