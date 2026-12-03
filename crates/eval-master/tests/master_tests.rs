use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use eval_core::{
    AlertEvent, AlertSink, AlertState, BrickContract, ContractClause, EvalError, EvaluatorStatus,
    Finding, Severity, SubEvaluator, TelemetryStore, ZoneTransition,
};
use eval_master::{AlertRouter, AlertRouterConfig, MasterRunner};
use serde_json::json;

fn make_finding(
    evaluator: &str,
    code: &str,
    severity: Severity,
    entity_id: &str,
    ts_ms: i64,
) -> Finding {
    Finding::new(
        evaluator,
        code,
        severity,
        "NQ",
        entity_id,
        format!("{code} detected on {entity_id}"),
        1.0,
        2.0,
        "TEST-001",
        json!({"entity_id": entity_id}),
        ts_ms,
    )
}

fn make_contract(name: &str) -> BrickContract {
    BrickContract {
        name: name.to_string(),
        owner: "desk-core".to_string(),
        version: "1.0.0".to_string(),
        claims: vec![ContractClause {
            id: "TEST-001".to_string(),
            metric: "test_metric".to_string(),
            rule_summary: "Test rule".to_string(),
            max_age_s: 60,
        }],
    }
}

#[derive(Default)]
struct RecordingSink {
    alerts: Mutex<Vec<AlertEvent>>,
}

#[async_trait]
impl AlertSink for RecordingSink {
    fn name(&self) -> &str {
        "recording-sink"
    }

    async fn send(&self, alert: &AlertEvent) -> Result<(), EvalError> {
        self.alerts.lock().unwrap().push(alert.clone());
        Ok(())
    }
}

struct FailingSink;

#[async_trait]
impl AlertSink for FailingSink {
    fn name(&self) -> &str {
        "failing-sink"
    }

    async fn send(&self, _alert: &AlertEvent) -> Result<(), EvalError> {
        Err(EvalError::AlertSink("webhook unavailable".to_string()))
    }
}

#[derive(Default)]
struct RecordingStore {
    findings: Mutex<Vec<Finding>>,
}

#[async_trait]
impl TelemetryStore for RecordingStore {
    async fn record_findings(&self, findings: &[Finding]) -> Result<(), EvalError> {
        self.findings.lock().unwrap().extend_from_slice(findings);
        Ok(())
    }

    async fn record_rosetta_transitions(&self, _rows: &[ZoneTransition]) -> Result<(), EvalError> {
        Ok(())
    }
}

struct PanickingEvaluator {
    contract: BrickContract,
}

impl PanickingEvaluator {
    fn new(name: &str) -> Self {
        Self {
            contract: make_contract(name),
        }
    }
}

#[async_trait]
impl SubEvaluator for PanickingEvaluator {
    fn name(&self) -> &str {
        &self.contract.name
    }

    fn contract(&self) -> &BrickContract {
        &self.contract
    }

    async fn evaluate(&mut self) -> Result<Vec<Finding>, EvalError> {
        panic!("simulated evaluator crash");
    }
}

struct HealthyEvaluator {
    contract: BrickContract,
    findings: Vec<Finding>,
}

impl HealthyEvaluator {
    fn new(name: &str, findings: Vec<Finding>) -> Self {
        Self {
            contract: make_contract(name),
            findings,
        }
    }
}

#[async_trait]
impl SubEvaluator for HealthyEvaluator {
    fn name(&self) -> &str {
        &self.contract.name
    }

    fn contract(&self) -> &BrickContract {
        &self.contract
    }

    async fn evaluate(&mut self) -> Result<Vec<Finding>, EvalError> {
        Ok(self.findings.clone())
    }
}

struct SlowEvaluator {
    contract: BrickContract,
    delay: Duration,
}

impl SlowEvaluator {
    fn new(name: &str, delay: Duration) -> Self {
        Self {
            contract: make_contract(name),
            delay,
        }
    }
}

#[async_trait]
impl SubEvaluator for SlowEvaluator {
    fn name(&self) -> &str {
        &self.contract.name
    }

    fn contract(&self) -> &BrickContract {
        &self.contract
    }

    async fn evaluate(&mut self) -> Result<Vec<Finding>, EvalError> {
        tokio::time::sleep(self.delay).await;
        Ok(Vec::new())
    }
}

struct ErrorEvaluator {
    contract: BrickContract,
}

impl ErrorEvaluator {
    fn new(name: &str) -> Self {
        Self {
            contract: make_contract(name),
        }
    }
}

#[async_trait]
impl SubEvaluator for ErrorEvaluator {
    fn name(&self) -> &str {
        &self.contract.name
    }

    fn contract(&self) -> &BrickContract {
        &self.contract
    }

    async fn evaluate(&mut self) -> Result<Vec<Finding>, EvalError> {
        Err(EvalError::Evaluator {
            name: self.contract.name.clone(),
            message: "upstream connection refused".to_string(),
        })
    }
}

#[test]
fn test_alert_router_dedup_escalation_and_resolution() {
    let cfg = AlertRouterConfig::default();
    assert_eq!(cfg.warn_cooldown_s, 900);
    assert_eq!(cfg.critical_cooldown_s, 300);
    assert_eq!(cfg.warn_escalate_hits, 3);
    assert_eq!(cfg.clean_sweeps_to_resolve, 3);
    assert_eq!(cfg.flood_critical_limit_60s, 20);

    let mut router = AlertRouter::new(cfg);

    // 1st WARN fires once.
    let e1 = router.process_sweep(
        "rosetta",
        vec![make_finding(
            "rosetta",
            "STALE_ZONE",
            Severity::Warn,
            "Z#1",
            1_000,
        )],
        1_000,
    );
    assert_eq!(e1.len(), 1);
    assert_eq!(e1[0].state, AlertState::Fired);
    assert_eq!(e1[0].hit_count, 1);

    // 2nd WARN inside 900s cooldown is suppressed.
    let e2 = router.process_sweep(
        "rosetta",
        vec![make_finding(
            "rosetta",
            "STALE_ZONE",
            Severity::Warn,
            "Z#1",
            61_000,
        )],
        61_000,
    );
    assert!(e2.is_empty(), "2nd WARN inside 900s should be suppressed");

    // Clean sweep on a different evaluator must not resolve rosetta's alert.
    let other_clean = router.process_sweep("jack", vec![], 90_000);
    assert!(other_clean.is_empty());

    // 3rd consecutive WARN hit inside 900s escalates to Persisted.
    let e3 = router.process_sweep(
        "rosetta",
        vec![make_finding(
            "rosetta",
            "STALE_ZONE",
            Severity::Warn,
            "Z#1",
            121_000,
        )],
        121_000,
    );
    assert_eq!(e3.len(), 1);
    assert_eq!(e3[0].state, AlertState::Persisted);
    assert_eq!(e3[0].hit_count, 3);

    // 4th WARN inside 900s after escalation is suppressed by cooldown.
    let e4 = router.process_sweep(
        "rosetta",
        vec![make_finding(
            "rosetta",
            "STALE_ZONE",
            Severity::Warn,
            "Z#1",
            181_000,
        )],
        181_000,
    );
    assert!(e4.is_empty());

    // 3 consecutive clean empty sweeps emit Resolved on the 3rd sweep.
    assert!(router.process_sweep("rosetta", vec![], 241_000).is_empty());
    assert!(router.process_sweep("rosetta", vec![], 301_000).is_empty());
    let resolved = router.process_sweep("rosetta", vec![], 361_000);
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].state, AlertState::Resolved);
    assert_eq!(resolved[0].hit_count, 4);

    // Subsequent WARN after resolution starts fresh as Fired with hit_count 1.
    let refired = router.process_sweep(
        "rosetta",
        vec![make_finding(
            "rosetta",
            "STALE_ZONE",
            Severity::Warn,
            "Z#1",
            421_000,
        )],
        421_000,
    );
    assert_eq!(refired.len(), 1);
    assert_eq!(refired[0].state, AlertState::Fired);
    assert_eq!(refired[0].hit_count, 1);
}

#[test]
fn test_alert_router_flood_circuit_breaker_and_recovery() {
    let mut router = AlertRouter::new(AlertRouterConfig::default());

    let batch: Vec<Finding> = (0..25)
        .map(|i| {
            make_finding(
                "jack",
                "SIGNAL_DROP",
                Severity::Critical,
                &format!("SIG-{i}"),
                10_000,
            )
        })
        .collect();

    let events = router.process_sweep("jack", batch, 10_000);
    let fired_count = events
        .iter()
        .filter(|e| e.state == AlertState::Fired)
        .count();
    let flood_events: Vec<&AlertEvent> = events
        .iter()
        .filter(|e| e.state == AlertState::FloodSuppressed)
        .collect();

    assert_eq!(fired_count, 20);
    assert_eq!(flood_events.len(), 1);
    assert_eq!(flood_events[0].hit_count, 5);
    assert_eq!(events.len(), 21);

    // Ongoing flood with existing 20 findings + a 26th distinct critical inside 60s
    // stays suppressed and does not duplicate FloodSuppressed alerts.
    let mut ongoing: Vec<Finding> = (0..20)
        .map(|i| {
            make_finding(
                "jack",
                "SIGNAL_DROP",
                Severity::Critical,
                &format!("SIG-{i}"),
                20_000,
            )
        })
        .collect();
    ongoing.push(make_finding(
        "jack",
        "SIGNAL_DROP",
        Severity::Critical,
        "SIG-EXTRA",
        20_000,
    ));
    let extra = router.process_sweep("jack", ongoing, 20_000);
    assert!(extra.is_empty());

    // 3 subsequent clean sweeps resolve cleanly and recover the flood breaker.
    assert!(router.process_sweep("jack", vec![], 30_000).is_empty());
    assert!(router.process_sweep("jack", vec![], 40_000).is_empty());
    let resolved = router.process_sweep("jack", vec![], 50_000);
    assert_eq!(resolved.len(), 20);
    assert!(resolved.iter().all(|e| e.state == AlertState::Resolved));

    // New CRITICAL after clean-sweep recovery fires normally.
    let recovered = router.process_sweep(
        "jack",
        vec![make_finding(
            "jack",
            "SIGNAL_DROP",
            Severity::Critical,
            "SIG-NEW",
            55_000,
        )],
        55_000,
    );
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].state, AlertState::Fired);
}

#[test]
fn test_alert_router_critical_cooldown_and_info_ignored() {
    let mut router = AlertRouter::new(AlertRouterConfig::default());

    // Info findings do not generate alerts.
    let info_events = router.process_sweep(
        "fills",
        vec![make_finding(
            "fills",
            "HEARTBEAT",
            Severity::Info,
            "H-1",
            1_000,
        )],
        1_000,
    );
    assert!(info_events.is_empty());

    // Critical fires once, suppresses inside 300s, persists at >= 300s.
    let c1 = router.process_sweep(
        "fills",
        vec![make_finding(
            "fills",
            "SLIPPAGE",
            Severity::Critical,
            "D-1",
            1_000,
        )],
        1_000,
    );
    assert_eq!(c1.len(), 1);
    assert_eq!(c1[0].state, AlertState::Fired);

    let c2 = router.process_sweep(
        "fills",
        vec![make_finding(
            "fills",
            "SLIPPAGE",
            Severity::Critical,
            "D-1",
            200_000,
        )],
        200_000,
    );
    assert!(c2.is_empty());

    let c3 = router.process_sweep(
        "fills",
        vec![make_finding(
            "fills",
            "SLIPPAGE",
            Severity::Critical,
            "D-1",
            301_000,
        )],
        301_000,
    );
    assert_eq!(c3.len(), 1);
    assert_eq!(c3[0].state, AlertState::Persisted);
    assert_eq!(c3[0].hit_count, 3);
}

#[tokio::test]
async fn test_runner_isolates_panicking_sub_evaluator() {
    let sink = Arc::new(RecordingSink::default());
    let store = Arc::new(RecordingStore::default());
    let router = AlertRouter::new(AlertRouterConfig::default());

    let mut runner = MasterRunner::new(router, vec![sink.clone()], store.clone(), 50);

    let healthy_finding = make_finding("healthy", "DRIFT", Severity::Critical, "NQ-1", 1_000_000);
    runner.register(
        Box::new(PanickingEvaluator::new("panicker")),
        Duration::from_secs(30),
    );
    runner.register(
        Box::new(HealthyEvaluator::new(
            "healthy",
            vec![healthy_finding.clone()],
        )),
        Duration::from_secs(30),
    );
    runner.register(
        Box::new(SlowEvaluator::new("slow", Duration::from_millis(200))),
        Duration::from_secs(30),
    );
    runner.register(
        Box::new(ErrorEvaluator::new("errored")),
        Duration::from_secs(30),
    );

    let health = runner.run_once(1_000_000).await;
    assert_eq!(health.len(), 4);
    assert_eq!(health[0].name, "panicker");
    assert_eq!(health[1].name, "healthy");
    assert_eq!(health[2].name, "slow");
    assert_eq!(health[3].name, "errored");

    assert_eq!(health[0].status, EvaluatorStatus::Unhealthy);
    assert!(health[0]
        .last_error
        .as_deref()
        .unwrap_or("")
        .contains("panic"));

    assert_eq!(health[1].status, EvaluatorStatus::Healthy);
    assert_eq!(health[1].active_findings, 1);
    assert!(health[1].last_error.is_none());

    assert!(matches!(
        health[2].status,
        EvaluatorStatus::Degraded | EvaluatorStatus::Unhealthy
    ));
    assert!(health[2]
        .last_error
        .as_deref()
        .unwrap_or("")
        .contains("timed out"));

    assert_eq!(health[3].status, EvaluatorStatus::Unhealthy);
    assert!(health[3]
        .last_error
        .as_deref()
        .unwrap_or("")
        .contains("upstream connection refused"));

    let alerts = sink.alerts.lock().unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].state, AlertState::Fired);
    assert_eq!(alerts[0].finding, healthy_finding);

    let recorded = store.findings.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0], healthy_finding);
}

#[tokio::test]
async fn test_runner_degrades_on_sink_failure_without_dropping_other_sinks() {
    let failing_sink = Arc::new(FailingSink);
    let recording_sink = Arc::new(RecordingSink::default());
    let store = Arc::new(RecordingStore::default());
    let router = AlertRouter::new(AlertRouterConfig::default());

    let mut runner = MasterRunner::new(
        router,
        vec![failing_sink, recording_sink.clone()],
        store,
        100,
    );

    let finding = make_finding("healthy", "DRIFT", Severity::Warn, "NQ-1", 1_000_000);
    runner.register(
        Box::new(HealthyEvaluator::new("healthy", vec![finding.clone()])),
        Duration::from_secs(30),
    );

    let health = runner.run_once(1_000_000).await;
    assert_eq!(health.len(), 1);
    assert_eq!(health[0].status, EvaluatorStatus::Degraded);
    assert!(health[0]
        .last_error
        .as_deref()
        .unwrap_or("")
        .contains("failing-sink"));

    let alerts = recording_sink.alerts.lock().unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].finding, finding);
}
