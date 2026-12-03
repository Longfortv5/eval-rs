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
    assert_eq!(cfg.flood_critical_limit_60s, 10);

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

    let batch: Vec<Finding> = (0..15)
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

    assert_eq!(fired_count, 10);
    assert_eq!(flood_events.len(), 1);
    assert_eq!(flood_events[0].hit_count, 5);
    assert_eq!(events.len(), 11);

    // Ongoing flood with existing 10 findings + an 11th distinct critical inside 60s
    // stays suppressed and does not duplicate FloodSuppressed alerts.
    let mut ongoing: Vec<Finding> = (0..10)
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
    assert_eq!(resolved.len(), 10);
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
    runner
        .register(
            Box::new(PanickingEvaluator::new("panicker")),
            Duration::from_secs(30),
        )
        .unwrap();
    runner
        .register(
            Box::new(HealthyEvaluator::new(
                "healthy",
                vec![healthy_finding.clone()],
            )),
            Duration::from_secs(30),
        )
        .unwrap();
    runner
        .register(
            Box::new(SlowEvaluator::new("slow", Duration::from_millis(200))),
            Duration::from_secs(30),
        )
        .unwrap();
    runner
        .register(
            Box::new(ErrorEvaluator::new("errored")),
            Duration::from_secs(30),
        )
        .unwrap();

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
    runner
        .register(
            Box::new(HealthyEvaluator::new("healthy", vec![finding.clone()])),
            Duration::from_secs(30),
        )
        .unwrap();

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

#[test]
fn test_alert_router_multi_evaluator_flood_isolation() {
    let mut router = AlertRouter::new(AlertRouterConfig::default());

    let jack_flood: Vec<Finding> = (0..25)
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
    let jack_events = router.process_sweep("jack", jack_flood, 10_000);
    assert_eq!(
        jack_events
            .iter()
            .filter(|e| e.state == AlertState::FloodSuppressed)
            .count(),
        1
    );

    // Evaluator "rosetta" must not be suppressed by "jack"'s flood window.
    let rosetta_events = router.process_sweep(
        "rosetta",
        vec![make_finding(
            "rosetta",
            "ZONE_BREAK",
            Severity::Critical,
            "Z#9",
            10_500,
        )],
        10_500,
    );
    assert_eq!(rosetta_events.len(), 1);
    assert_eq!(rosetta_events[0].state, AlertState::Fired);
    assert_eq!(router.active_count("rosetta"), 1);
}

#[test]
fn test_alert_router_warn_to_critical_upgrade_survives_flood_recovery() {
    let mut router = AlertRouter::new(AlertRouterConfig::default());

    // Initial WARN on Z#1 plus 10 distinct CRITICAL findings filling jack's 60s flood budget.
    let mut initial = vec![make_finding("jack", "DRIFT", Severity::Warn, "Z#1", 1_000)];
    for i in 0..10 {
        initial.push(make_finding(
            "jack",
            "SIGNAL_DROP",
            Severity::Critical,
            &format!("SIG-{i}"),
            1_000,
        ));
    }
    let e1 = router.process_sweep("jack", initial, 1_000);
    assert_eq!(
        e1.iter().filter(|e| e.state == AlertState::Fired).count(),
        11
    );

    // Inside cooldown and flood window: Z#1 upgrades Warn -> Critical, blocked by flood breaker.
    let mut second = vec![make_finding(
        "jack",
        "DRIFT",
        Severity::Critical,
        "Z#1",
        10_000,
    )];
    for i in 0..10 {
        second.push(make_finding(
            "jack",
            "SIGNAL_DROP",
            Severity::Critical,
            &format!("SIG-{i}"),
            10_000,
        ));
    }
    let e2 = router.process_sweep("jack", second, 10_000);
    assert_eq!(e2.len(), 1);
    assert_eq!(e2[0].state, AlertState::FloodSuppressed);

    // After 60s flood window expires (at 62s, still inside 300s/900s cooldowns),
    // Z#1's un-emitted Warn -> Critical upgrade must still emit Persisted immediately.
    let mut third = vec![make_finding(
        "jack",
        "DRIFT",
        Severity::Critical,
        "Z#1",
        62_000,
    )];
    for i in 0..10 {
        third.push(make_finding(
            "jack",
            "SIGNAL_DROP",
            Severity::Critical,
            &format!("SIG-{i}"),
            62_000,
        ));
    }
    let e3 = router.process_sweep("jack", third, 62_000);
    let z1_persisted: Vec<&AlertEvent> = e3
        .iter()
        .filter(|e| e.finding.entity_id == "Z#1" && e.state == AlertState::Persisted)
        .collect();
    assert_eq!(z1_persisted.len(), 1);
    assert_eq!(z1_persisted[0].finding.severity, Severity::Critical);
    assert_eq!(z1_persisted[0].hit_count, 3);
}

#[derive(Default)]
struct TimestampedSink {
    deliveries: Mutex<Vec<(AlertEvent, std::time::Instant)>>,
}

#[async_trait]
impl AlertSink for TimestampedSink {
    fn name(&self) -> &str {
        "timestamped-sink"
    }

    async fn send(&self, alert: &AlertEvent) -> Result<(), EvalError> {
        self.deliveries
            .lock()
            .unwrap()
            .push((alert.clone(), std::time::Instant::now()));
        Ok(())
    }
}

#[tokio::test]
async fn test_runner_dispatches_fast_evaluator_without_waiting_on_slow_sibling() {
    let sink = Arc::new(TimestampedSink::default());
    let store = Arc::new(RecordingStore::default());
    let router = AlertRouter::new(AlertRouterConfig::default());

    let mut runner = MasterRunner::new(router, vec![sink.clone()], store, 250);
    runner
        .register(
            Box::new(SlowEvaluator::new("slow-first", Duration::from_millis(400))),
            Duration::from_secs(30),
        )
        .unwrap();
    let fast_finding = make_finding(
        "fast-second",
        "DRIFT",
        Severity::Critical,
        "NQ-1",
        1_000_000,
    );
    runner
        .register(
            Box::new(HealthyEvaluator::new(
                "fast-second",
                vec![fast_finding.clone()],
            )),
            Duration::from_secs(30),
        )
        .unwrap();

    let start = std::time::Instant::now();
    let health = runner.run_once(1_000_000).await;

    assert_eq!(health.len(), 2);
    assert_eq!(health[0].name, "slow-first");
    assert_eq!(health[0].status, EvaluatorStatus::Degraded);
    assert_eq!(health[1].name, "fast-second");
    assert_eq!(health[1].status, EvaluatorStatus::Healthy);

    let deliveries = sink.deliveries.lock().unwrap();
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].0.finding, fast_finding);
    let delivery_delay = deliveries[0].1.duration_since(start);
    assert!(
        delivery_delay < Duration::from_millis(120),
        "fast alert delivery waited {delivery_delay:?} for timed-out sibling"
    );
}

enum ScriptStep {
    Findings(Vec<Finding>),
    Error(&'static str),
    Sleep(Duration),
}

struct ScriptedEvaluator {
    contract: BrickContract,
    steps: std::collections::VecDeque<ScriptStep>,
}

impl ScriptedEvaluator {
    fn new(name: &str, steps: Vec<ScriptStep>) -> Self {
        Self {
            contract: make_contract(name),
            steps: steps.into(),
        }
    }
}

#[async_trait]
impl SubEvaluator for ScriptedEvaluator {
    fn name(&self) -> &str {
        &self.contract.name
    }

    fn contract(&self) -> &BrickContract {
        &self.contract
    }

    async fn evaluate(&mut self) -> Result<Vec<Finding>, EvalError> {
        match self.steps.pop_front().expect("scripted step available") {
            ScriptStep::Findings(findings) => Ok(findings),
            ScriptStep::Error(msg) => Err(EvalError::Evaluator {
                name: self.contract.name.clone(),
                message: msg.to_string(),
            }),
            ScriptStep::Sleep(dur) => {
                tokio::time::sleep(dur).await;
                Ok(Vec::new())
            }
        }
    }
}

#[tokio::test]
async fn test_runner_active_findings_matches_router_active_count_across_outcomes() {
    let sink = Arc::new(RecordingSink::default());
    let store = Arc::new(RecordingStore::default());
    let router = AlertRouter::new(AlertRouterConfig::default());

    let mut runner = MasterRunner::new(router, vec![sink], store, 40);
    let warn_finding = make_finding("flaky", "LAG", Severity::Warn, "Z#1", 1_000);
    let dup_warn = make_finding("flaky", "LAG", Severity::Warn, "Z#1", 1_000);
    let info_finding = make_finding("flaky", "HEARTBEAT", Severity::Info, "Z#2", 1_000);

    runner
        .register(
            Box::new(ScriptedEvaluator::new(
                "flaky",
                vec![
                    ScriptStep::Findings(vec![warn_finding, dup_warn, info_finding]),
                    ScriptStep::Error("transient read error"),
                    ScriptStep::Sleep(Duration::from_millis(120)),
                    ScriptStep::Findings(Vec::new()),
                    ScriptStep::Findings(Vec::new()),
                    ScriptStep::Findings(Vec::new()),
                ],
            )),
            Duration::from_secs(30),
        )
        .unwrap();

    // Sweep 1: 1 Warn + 1 dup Warn + 1 Info => router tracks 1 active alert.
    let h1 = runner.run_once(1_000).await;
    assert_eq!(h1[0].status, EvaluatorStatus::Healthy);
    assert_eq!(h1[0].active_findings, 1);

    // Sweep 2: Error preserves the 1 active finding count instead of zeroing.
    let h2 = runner.run_once(2_000).await;
    assert_eq!(h2[0].status, EvaluatorStatus::Unhealthy);
    assert_eq!(h2[0].active_findings, 1);

    // Sweep 3: Timeout preserves the 1 active finding count instead of zeroing.
    let h3 = runner.run_once(3_000).await;
    assert_eq!(h3[0].status, EvaluatorStatus::Degraded);
    assert_eq!(h3[0].active_findings, 1);

    // Sweeps 4-6: 3 clean sweeps resolve the active alert and drop active_findings to 0.
    assert_eq!(runner.run_once(4_000).await[0].active_findings, 1);
    assert_eq!(runner.run_once(5_000).await[0].active_findings, 1);
    let h6 = runner.run_once(6_000).await;
    assert_eq!(h6[0].status, EvaluatorStatus::Healthy);
    assert_eq!(h6[0].active_findings, 0);
}

#[test]
fn test_router_collapses_duplicate_intra_sweep_fingerprints_by_max_severity() {
    let mut router = AlertRouter::new(AlertRouterConfig::default());

    // Same fingerprint emitted as Info, Warn, then Critical -> must collapse to Critical.
    let events = router.process_sweep(
        "spatial",
        vec![
            make_finding("spatial", "DRIFT", Severity::Info, "Z#7", 1_000),
            make_finding("spatial", "DRIFT", Severity::Warn, "Z#7", 1_000),
            make_finding("spatial", "DRIFT", Severity::Critical, "Z#7", 1_000),
            make_finding("spatial", "DRIFT", Severity::Warn, "Z#7", 1_000),
        ],
        1_000,
    );

    assert_eq!(events.len(), 1);
    assert_eq!(events[0].state, AlertState::Fired);
    assert_eq!(events[0].finding.severity, Severity::Critical);
    assert_eq!(router.active_count("spatial"), 1);

    let active = router.active_alerts();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].finding.severity, Severity::Critical);
    assert_eq!(active[0].state, AlertState::Fired);
}

#[tokio::test]
async fn test_runner_dedup_prevents_write_amplification_and_supports_info_policy() {
    let sink = Arc::new(RecordingSink::default());
    let store = Arc::new(RecordingStore::default());
    let router = AlertRouter::new(AlertRouterConfig::default());

    let mut runner = MasterRunner::new(router, vec![sink.clone()], store.clone(), 200);
    let warn = make_finding("rosetta", "STALE", Severity::Warn, "Z#1", 1_000);
    let info = make_finding("rosetta", "HEARTBEAT", Severity::Info, "H#1", 1_000);

    runner
        .register(
            Box::new(ScriptedEvaluator::new(
                "rosetta",
                vec![
                    ScriptStep::Findings(vec![warn.clone(), info.clone()]),
                    ScriptStep::Findings(vec![warn.clone()]),
                    ScriptStep::Findings(vec![warn.clone()]),
                    ScriptStep::Findings(vec![warn.clone()]),
                    ScriptStep::Findings(Vec::new()),
                    ScriptStep::Findings(Vec::new()),
                    ScriptStep::Findings(Vec::new()),
                ],
            )),
            Duration::from_secs(15),
        )
        .unwrap();

    // Sweep 1: Fired -> persisted once (Info omitted by default).
    runner.run_once(1_000).await;
    assert_eq!(store.findings.lock().unwrap().len(), 1);

    // Sweep 2 (15s later, inside 900s cooldown): suppressed -> NOT persisted (zero write amplification!).
    runner.run_once(16_000).await;
    assert_eq!(store.findings.lock().unwrap().len(), 1);

    // Sweep 3 (3rd hit): escalated to Persisted -> persisted (+1 => 2).
    runner.run_once(31_000).await;
    assert_eq!(store.findings.lock().unwrap().len(), 2);

    // Sweep 4 (inside cooldown after escalation): suppressed -> NOT persisted (still 2).
    runner.run_once(46_000).await;
    assert_eq!(store.findings.lock().unwrap().len(), 2);

    // Sweeps 5-7 (3 clean sweeps): Resolved emitted on sweep 7 -> persisted (+1 => 3).
    runner.run_once(61_000).await;
    runner.run_once(76_000).await;
    assert_eq!(store.findings.lock().unwrap().len(), 2);
    runner.run_once(91_000).await;
    assert_eq!(store.findings.lock().unwrap().len(), 3);

    // Optional Info policy: persists Info findings when enabled while still suppressing Warn repeats.
    let store_info = Arc::new(RecordingStore::default());
    let mut runner_info = MasterRunner::new(
        AlertRouter::new(AlertRouterConfig::default()),
        vec![],
        store_info.clone(),
        200,
    )
    .with_persist_info_findings(true);
    runner_info
        .register(
            Box::new(HealthyEvaluator::new("rosetta", vec![warn, info])),
            Duration::from_secs(15),
        )
        .unwrap();
    runner_info.run_once(1_000).await;
    assert_eq!(store_info.findings.lock().unwrap().len(), 2);
    runner_info.run_once(16_000).await;
    // Sweep 2: Warn suppressed by cooldown, only Info persisted (+1 => 3).
    assert_eq!(store_info.findings.lock().unwrap().len(), 3);
}

struct SlowStore {
    delay: Duration,
}

#[async_trait]
impl TelemetryStore for SlowStore {
    async fn record_findings(&self, _findings: &[Finding]) -> Result<(), EvalError> {
        tokio::time::sleep(self.delay).await;
        Ok(())
    }

    async fn record_rosetta_transitions(&self, _rows: &[ZoneTransition]) -> Result<(), EvalError> {
        Ok(())
    }
}

struct SlowSink {
    delay: Duration,
}

#[async_trait]
impl AlertSink for SlowSink {
    fn name(&self) -> &str {
        "slow-sink"
    }

    async fn send(&self, _alert: &AlertEvent) -> Result<(), EvalError> {
        tokio::time::sleep(self.delay).await;
        Ok(())
    }
}

#[tokio::test]
async fn test_runner_enforces_io_timeout_on_slow_store_and_sink() {
    let store = Arc::new(SlowStore {
        delay: Duration::from_millis(500),
    });
    let sink = Arc::new(SlowSink {
        delay: Duration::from_millis(500),
    });
    let mut runner = MasterRunner::new(
        AlertRouter::new(AlertRouterConfig::default()),
        vec![sink],
        store,
        500,
    )
    .with_io_timeout_ms(40);

    let finding = make_finding("signals", "LAG", Severity::Critical, "S-1", 1_000);
    runner
        .register(
            Box::new(HealthyEvaluator::new("signals", vec![finding])),
            Duration::from_secs(15),
        )
        .unwrap();

    let start = std::time::Instant::now();
    let health = runner.run_once(1_000).await;
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(300),
        "store and sink I/O must time out quickly, took {elapsed:?}"
    );
    assert_eq!(health.len(), 1);
    assert_eq!(health[0].status, EvaluatorStatus::Degraded);
    let err = health[0].last_error.as_deref().unwrap_or("");
    assert!(err.contains("telemetry store timed out"), "got: {err}");
    assert!(
        err.contains("alert sink `slow-sink` timed out"),
        "got: {err}"
    );
}

struct TraceEvaluator {
    contract: BrickContract,
    delay: Duration,
    findings: Vec<Finding>,
    trace: Arc<Mutex<Vec<String>>>,
}

impl TraceEvaluator {
    fn new(
        name: &str,
        delay: Duration,
        findings: Vec<Finding>,
        trace: Arc<Mutex<Vec<String>>>,
    ) -> Self {
        Self {
            contract: make_contract(name),
            delay,
            findings,
            trace,
        }
    }
}

#[async_trait]
impl SubEvaluator for TraceEvaluator {
    fn name(&self) -> &str {
        &self.contract.name
    }

    fn contract(&self) -> &BrickContract {
        &self.contract
    }

    async fn evaluate(&mut self) -> Result<Vec<Finding>, EvalError> {
        self.trace
            .lock()
            .unwrap()
            .push(format!("start:{}", self.contract.name));
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.trace
            .lock()
            .unwrap()
            .push(format!("end:{}", self.contract.name));
        Ok(self.findings.clone())
    }
}

#[tokio::test]
async fn test_runner_rejects_duplicate_names_runs_phases_in_order_and_exposes_active_alerts() {
    let sink = Arc::new(RecordingSink::default());
    let store = Arc::new(RecordingStore::default());
    let trace = Arc::new(Mutex::new(Vec::<String>::new()));

    let mut runner = MasterRunner::new(
        AlertRouter::new(AlertRouterConfig::default()),
        vec![sink],
        store,
        500,
    );

    let p0_finding = make_finding("phase0_a", "STALE", Severity::Warn, "Z#1", 1_000);
    let p1_finding = make_finding("phase1_x", "BREACH", Severity::Critical, "S#1", 1_000);

    // Register Phase 1 BEFORE Phase 0 to prove phase ordering does not depend on registration order,
    // while health output still preserves registration order.
    runner
        .register_in_phase(
            1,
            Box::new(TraceEvaluator::new(
                "phase1_x",
                Duration::ZERO,
                vec![p1_finding.clone()],
                trace.clone(),
            )),
            Duration::from_secs(15),
        )
        .unwrap();
    runner
        .register_in_phase(
            0,
            Box::new(TraceEvaluator::new(
                "phase0_a",
                Duration::from_millis(40),
                vec![p0_finding.clone()],
                trace.clone(),
            )),
            Duration::from_secs(15),
        )
        .unwrap();
    runner
        .register_in_phase(
            0,
            Box::new(TraceEvaluator::new(
                "phase0_b",
                Duration::from_millis(20),
                vec![],
                trace.clone(),
            )),
            Duration::from_secs(15),
        )
        .unwrap();

    // Duplicate evaluator name MUST fail with EvalError::Config.
    let dup_err = runner
        .register(
            Box::new(HealthyEvaluator::new("phase0_a", vec![])),
            Duration::from_secs(15),
        )
        .unwrap_err();
    assert!(
        matches!(dup_err, EvalError::Config(ref msg) if msg.contains("duplicate evaluator name")),
        "expected EvalError::Config for duplicate name, got {dup_err:?}"
    );

    let health = runner.run_once(1_000).await;
    assert_eq!(health.len(), 3);
    // Registration order preserved in health vector.
    assert_eq!(health[0].name, "phase1_x");
    assert_eq!(health[1].name, "phase0_a");
    assert_eq!(health[2].name, "phase0_b");

    // Every Phase 0 task must finish BEFORE Phase 1 starts.
    let events = trace.lock().unwrap();
    let end_p0_a = events.iter().position(|e| e == "end:phase0_a").unwrap();
    let end_p0_b = events.iter().position(|e| e == "end:phase0_b").unwrap();
    let start_p1 = events.iter().position(|e| e == "start:phase1_x").unwrap();
    assert!(
        end_p0_a < start_p1 && end_p0_b < start_p1,
        "Phase 0 must complete before Phase 1 starts; trace={events:?}"
    );

    // MasterRunner::active_alerts() exposes live unresolved alerts across evaluators.
    let active = runner.active_alerts();
    assert_eq!(active.len(), 2);
    assert_eq!(active[0].finding, p0_finding);
    assert_eq!(active[1].finding, p1_finding);
}

#[tokio::test]
async fn test_runner_bounds_wall_time_with_20_alerts_and_hung_sink() {
    let hung_sink = Arc::new(SlowSink {
        delay: Duration::from_secs(5),
    });
    let healthy_sink = Arc::new(RecordingSink::default());
    let store = Arc::new(RecordingStore::default());

    let mut runner = MasterRunner::new(
        AlertRouter::new(AlertRouterConfig::default()),
        vec![hung_sink, healthy_sink.clone()],
        store,
        500,
    )
    .with_io_timeout_ms(50);

    // 20 distinct Warn alerts (no flood cap) on phase 0 + 1 healthy alert on phase 1.
    let burst: Vec<Finding> = (0..20)
        .map(|i| {
            make_finding(
                "burst_eval",
                "WARN_BURST",
                Severity::Warn,
                &format!("E-{i}"),
                1_000,
            )
        })
        .collect();
    let p1_finding = make_finding("phase1_eval", "CHECK", Severity::Warn, "P1-0", 1_000);

    runner
        .register_in_phase(
            0,
            Box::new(HealthyEvaluator::new("burst_eval", burst)),
            Duration::from_secs(15),
        )
        .unwrap();
    runner
        .register_in_phase(
            1,
            Box::new(HealthyEvaluator::new("phase1_eval", vec![p1_finding])),
            Duration::from_secs(15),
        )
        .unwrap();

    let start = std::time::Instant::now();
    let health = runner.run_once(1_000).await;
    let elapsed = start.elapsed();

    // Without shared finalize deadline + sweep-level sink skip, 21 alerts * 50ms would exceed 1,050ms.
    assert!(
        elapsed < Duration::from_millis(250),
        "20 alerts + hung sink stalled run_once for {elapsed:?}"
    );
    assert_eq!(health.len(), 2);
    assert_eq!(health[0].status, EvaluatorStatus::Degraded);
    assert!(health[0]
        .last_error
        .as_deref()
        .unwrap_or("")
        .contains("timed out"));
    // Phase 1 evaluator skipped the already-timed-out sink immediately instead of waiting again.
    assert_eq!(health[1].status, EvaluatorStatus::Degraded);
    assert!(health[1]
        .last_error
        .as_deref()
        .unwrap_or("")
        .contains("skipped after earlier timeout"));

    // Healthy sibling sink received ALL 21 alerts despite the hung sink!
    assert_eq!(healthy_sink.alerts.lock().unwrap().len(), 21);
}

struct FlakyStore {
    hang_next: Arc<std::sync::atomic::AtomicBool>,
    findings: Mutex<Vec<Finding>>,
}

#[async_trait]
impl TelemetryStore for FlakyStore {
    async fn record_findings(&self, findings: &[Finding]) -> Result<(), EvalError> {
        if self.hang_next.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(500)).await;
            return Ok(());
        }
        self.findings.lock().unwrap().extend_from_slice(findings);
        Ok(())
    }

    async fn record_rosetta_transitions(&self, _rows: &[ZoneTransition]) -> Result<(), EvalError> {
        Ok(())
    }
}

#[tokio::test]
async fn test_runner_retries_unpersisted_lifecycle_findings_after_transient_store_timeout() {
    let hang_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let store = Arc::new(FlakyStore {
        hang_next: Arc::clone(&hang_flag),
        findings: Mutex::new(Vec::new()),
    });
    let sink = Arc::new(RecordingSink::default());

    let mut runner = MasterRunner::new(
        AlertRouter::new(AlertRouterConfig::default()),
        vec![sink],
        store.clone(),
        500,
    )
    .with_io_timeout_ms(40)
    .with_max_pending_findings(3);

    let crit = make_finding("exec_eval", "SLIPPAGE", Severity::Critical, "D-99", 1_000);
    runner
        .register(
            Box::new(HealthyEvaluator::new("exec_eval", vec![crit.clone()])),
            Duration::from_secs(15),
        )
        .unwrap();

    // Sweep 1 (0s): Fired alert hits store timeout -> buffered for retry, status Degraded.
    let h1 = runner.run_once(1_000).await;
    assert_eq!(h1[0].status, EvaluatorStatus::Degraded);
    assert_eq!(store.findings.lock().unwrap().len(), 0);

    // Sweep 2 (15s, still inside 300s cooldown, store still hung): stays Degraded, still buffered.
    let h2 = runner.run_once(16_000).await;
    assert_eq!(h2[0].status, EvaluatorStatus::Degraded);
    assert_eq!(store.findings.lock().unwrap().len(), 0);

    // Store recovers before Sweep 3 (30s, still inside 300s cooldown so router emits 0 new alerts!):
    // runner MUST flush the buffered Fired row and return Healthy!
    hang_flag.store(false, std::sync::atomic::Ordering::SeqCst);
    let h3 = runner.run_once(31_000).await;
    assert_eq!(h3[0].status, EvaluatorStatus::Healthy);
    assert!(h3[0].last_error.is_none());
    {
        let persisted = store.findings.lock().unwrap();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0], crit);
    }

    // Sweep 4 (45s): retry buffer drained, cooldown suppresses -> zero duplicate writes.
    let h4 = runner.run_once(46_000).await;
    assert_eq!(h4[0].status, EvaluatorStatus::Healthy);
    assert_eq!(store.findings.lock().unwrap().len(), 1);
    assert_eq!(runner.pending_store_findings_count(), 0);
}

#[tokio::test]
async fn test_router_and_runner_flood_tripped_and_pending_store_count_getters() {
    // 1. AlertRouter::is_flood_tripped respects the trailing 60s window and clean recovery.
    let mut router = AlertRouter::new(AlertRouterConfig::default());
    assert!(!router.is_flood_tripped(10_000));

    let flood_batch: Vec<Finding> = (0..12)
        .map(|i| {
            make_finding(
                "spatial_eval",
                "WALL_BREACH",
                Severity::Critical,
                &format!("E-{i}"),
                10_000,
            )
        })
        .collect();
    let events = router.process_sweep("spatial_eval", flood_batch, 10_000);
    assert!(events
        .iter()
        .any(|e| e.state == AlertState::FloodSuppressed));
    assert!(router.is_flood_tripped(10_000));
    assert!(router.is_flood_tripped(69_999));
    assert!(
        !router.is_flood_tripped(70_000),
        "flood window must expire after 60s"
    );

    // 2. MasterRunner::is_flood_tripped + pending_store_findings_count across evaluators.
    let hang_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let store = Arc::new(FlakyStore {
        hang_next: Arc::clone(&hang_flag),
        findings: Mutex::new(Vec::new()),
    });
    let mut runner = MasterRunner::new(
        AlertRouter::new(AlertRouterConfig::default()),
        vec![Arc::new(RecordingSink::default())],
        store,
        500,
    )
    .with_io_timeout_ms(30);

    let batch_a: Vec<Finding> = (0..12)
        .map(|i| {
            make_finding(
                "eval_a",
                "CRIT_A",
                Severity::Critical,
                &format!("A-{i}"),
                1_000,
            )
        })
        .collect();
    let batch_b = vec![make_finding(
        "eval_b",
        "WARN_B",
        Severity::Warn,
        "B-0",
        1_000,
    )];
    runner
        .register(
            Box::new(HealthyEvaluator::new("eval_a", batch_a)),
            Duration::from_secs(15),
        )
        .unwrap();
    runner
        .register(
            Box::new(HealthyEvaluator::new("eval_b", batch_b)),
            Duration::from_secs(15),
        )
        .unwrap();

    assert!(!runner.is_flood_tripped(1_000));
    assert_eq!(runner.pending_store_findings_count(), 0);

    let _ = runner.run_once(1_000).await;
    assert!(runner.is_flood_tripped(1_000));
    assert!(runner.is_flood_tripped(60_999));
    assert!(!runner.is_flood_tripped(61_000));
    // eval_a buffered 10 Fired + 1 FloodSuppressed = 11; eval_b buffered 1 Warn => 12 total.
    assert_eq!(runner.pending_store_findings_count(), 12);

    hang_flag.store(false, std::sync::atomic::Ordering::SeqCst);
    let h2 = runner.run_once(16_000).await;
    assert!(h2.iter().all(|h| h.status == EvaluatorStatus::Healthy));
    assert_eq!(runner.pending_store_findings_count(), 0);
}
