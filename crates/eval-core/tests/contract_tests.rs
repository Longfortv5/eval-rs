use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use async_trait::async_trait;
use eval_core::{
    AlertEvent, AlertSink, AlertState, BrickContract, CandleBar, ContractClause, EvalError,
    EvaluatorHealth, EvaluatorStatus, FillRecord, Finding, MarketDataSource, PriceLevel, Severity,
    SignalEvent, SubEvaluator, TelemetryStore, ToolCallEvent, ZoneSnapshot, ZoneTransition,
};
use serde_json::json;

fn block_on_ready<F: Future>(fut: F) -> F::Output {
    fn no_op(_: *const ()) {}
    fn clone_waker(ptr: *const ()) -> RawWaker {
        RawWaker::new(ptr, &VTABLE)
    }
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_waker, no_op, no_op, no_op);

    let raw = RawWaker::new(std::ptr::null(), &VTABLE);
    // SAFETY: VTABLE functions are no-ops and never dereference the null data pointer.
    let waker = unsafe { Waker::from_raw(raw) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = std::pin::pin!(fut);
    match Pin::as_mut(&mut pinned).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("test future unexpectedly returned Poll::Pending"),
    }
}

#[test]
fn finding_fingerprint_and_contract_roundtrip() {
    let contract = BrickContract {
        name: "rosetta".to_string(),
        owner: "desk-core".to_string(),
        version: "1.0.0".to_string(),
        claims: vec![ContractClause {
            id: "ROS-001".to_string(),
            metric: "flip_lag_bars".to_string(),
            rule_summary: "Zone polarity flips must settle within 2 bars".to_string(),
            max_age_s: 300,
        }],
    };

    let contract_json = serde_json::to_string(&contract).expect("serialize contract");
    let contract_decoded: BrickContract =
        serde_json::from_str(&contract_json).expect("deserialize contract");
    assert_eq!(contract_decoded, contract);

    let f1 = Finding::new(
        "rosetta",
        "FLIP_LAG",
        Severity::Critical,
        "NQ",
        "Z#19",
        "Zone flip exceeded max lag",
        2.0,
        5.0,
        "ROS-001",
        json!({"lag_pts": 12.5}),
        1_733_192_000_000,
    );
    let f2 = Finding::new(
        "rosetta",
        "FLIP_LAG",
        Severity::Critical,
        "NQ",
        "Z#19",
        "Zone flip exceeded max lag",
        2.0,
        5.0,
        "ROS-001",
        json!({"lag_pts": 12.5}),
        1_733_192_000_000,
    );

    assert!(!f1.finding_id.is_empty());
    assert_eq!(f1.finding_id, f2.finding_id);
    assert!((f1.delta - (-3.0)).abs() < f64::EPSILON);
    assert_eq!(f1.fingerprint(), "rosetta:FLIP_LAG:NQ:Z#19");

    let finding_json = serde_json::to_string(&f1).expect("serialize finding");
    let finding_decoded: Finding =
        serde_json::from_str(&finding_json).expect("deserialize finding");
    assert_eq!(finding_decoded, f1);

    let alert = AlertEvent {
        finding: f1,
        state: AlertState::Fired,
        hit_count: 1,
    };
    let alert_json = serde_json::to_string(&alert).expect("serialize alert");
    let alert_decoded: AlertEvent = serde_json::from_str(&alert_json).expect("deserialize alert");
    assert_eq!(alert_decoded, alert);
}

#[test]
fn tool_call_event_serde_roundtrip() {
    let event = ToolCallEvent {
        ts_ms: 1_733_192_100_000,
        actor: "pilot".to_string(),
        session_id: "sess-1".to_string(),
        turn_id: "turn-42".to_string(),
        tool_name: "rosetta_levels".to_string(),
        tool_category: "market_structure".to_string(),
        symbol: Some("NQ".to_string()),
        latency_ms: 18.4,
        ok: true,
        error_code: None,
        source_as_of_s: Some(1_733_192_095),
        cited_levels: vec![PriceLevel {
            price: 27399.70,
            kind: "Support".to_string(),
            source: "rosetta".to_string(),
            strength: 0.85,
        }],
        response_excerpt: "Z#19@27399.70 FlipHeld".to_string(),
    };

    let json = serde_json::to_string(&event).expect("serialize ToolCallEvent");
    let decoded: ToolCallEvent = serde_json::from_str(&json).expect("deserialize ToolCallEvent");
    assert_eq!(decoded, event);
}

#[test]
fn zone_transition_and_snapshot_serde_roundtrip() {
    let snapshot = ZoneSnapshot {
        zone_id: 19,
        price: 27399.70,
        half_width: 4.5,
        polarity: "Support".to_string(),
        role: "Magnet".to_string(),
        last_effect: "FlipHeld".to_string(),
        visits: 3,
        pending_role_bars: 0,
    };
    let snap_json = serde_json::to_string(&snapshot).expect("serialize ZoneSnapshot");
    let snap_decoded: ZoneSnapshot =
        serde_json::from_str(&snap_json).expect("deserialize ZoneSnapshot");
    assert_eq!(snap_decoded, snapshot);

    let transition = ZoneTransition {
        ts_ms: 1_733_192_200_000,
        symbol: "NQ".to_string(),
        zone_id: 19,
        price: 27399.70,
        prev_polarity: "Resistance".to_string(),
        next_polarity: "Support".to_string(),
        prev_role: "Wall".to_string(),
        next_role: "Magnet".to_string(),
        prev_effect: "CleanBreak".to_string(),
        next_effect: "FlipHeld".to_string(),
        delta_dir: 1,
        flip_lag_bars: 1,
        flip_lag_pts: 3.25,
    };
    let tr_json = serde_json::to_string(&transition).expect("serialize ZoneTransition");
    let tr_decoded: ZoneTransition =
        serde_json::from_str(&tr_json).expect("deserialize ZoneTransition");
    assert_eq!(tr_decoded, transition);
}

#[test]
fn signal_event_and_fill_record_serde_roundtrip() {
    let signal = SignalEvent {
        signal_id: "sig-001".to_string(),
        family: "WPRDIV".to_string(),
        tf: "5m".to_string(),
        symbol: "NQ".to_string(),
        side: "LONG".to_string(),
        price: 27400.0,
        stop_pts: Some(45.0),
        target_pts: Some(60.0),
        ts_ms: 1_733_192_300_000,
        counterfactual: false,
        gate_reason: None,
        meta: json!({"regime": "COMPRESSED"}),
    };
    let sig_json = serde_json::to_string(&signal).expect("serialize SignalEvent");
    let sig_decoded: SignalEvent =
        serde_json::from_str(&sig_json).expect("deserialize SignalEvent");
    assert_eq!(sig_decoded, signal);

    let fill = FillRecord {
        deal_id: "deal-900".to_string(),
        family: "WPRDIV".to_string(),
        symbol: "DAX".to_string(),
        side: "SHORT".to_string(),
        entry_px: 25796.65,
        exit_px: Some(25765.0),
        pnl_pts: Some(31.65),
        size: 1.0,
        open_ts_ms: 1_733_192_300_000,
        close_ts_ms: Some(1_733_192_900_000),
        is_manual: false,
    };
    let fill_json = serde_json::to_string(&fill).expect("serialize FillRecord");
    let fill_decoded: FillRecord =
        serde_json::from_str(&fill_json).expect("deserialize FillRecord");
    assert_eq!(fill_decoded, fill);
}

#[test]
fn candle_bar_and_health_serde_roundtrip() {
    let bar = CandleBar {
        ts_ms: 1_733_192_000_000,
        open: 27400.0,
        high: 27425.0,
        low: 27395.0,
        close: 27413.6,
        volume: 1420.0,
    };
    let bar_json = serde_json::to_string(&bar).expect("serialize CandleBar");
    let bar_decoded: CandleBar = serde_json::from_str(&bar_json).expect("deserialize CandleBar");
    assert_eq!(bar_decoded, bar);

    let health = EvaluatorHealth {
        name: "rosetta".to_string(),
        status: EvaluatorStatus::Degraded,
        last_sweep_ms: 1_733_192_500_000,
        sweep_latency_ms: 12.3,
        active_findings: 2,
        last_error: Some("stale feed".to_string()),
    };
    let health_json = serde_json::to_string(&health).expect("serialize EvaluatorHealth");
    let health_decoded: EvaluatorHealth =
        serde_json::from_str(&health_json).expect("deserialize EvaluatorHealth");
    assert_eq!(health_decoded, health);
}

struct StubEvaluator {
    contract: BrickContract,
}

#[async_trait]
impl SubEvaluator for StubEvaluator {
    fn name(&self) -> &str {
        &self.contract.name
    }

    fn contract(&self) -> &BrickContract {
        &self.contract
    }

    async fn evaluate(&mut self) -> Result<Vec<Finding>, EvalError> {
        Ok(vec![Finding::new(
            "stub",
            "OK_CHECK",
            Severity::Info,
            "NQ",
            "entity-1",
            "Nominal",
            1.0,
            1.0,
            "STUB-1",
            json!({}),
            100,
        )])
    }
}

struct MemorySink {
    sent: Arc<Mutex<Vec<AlertEvent>>>,
}

#[async_trait]
impl AlertSink for MemorySink {
    fn name(&self) -> &str {
        "memory-sink"
    }

    async fn send(&self, alert: &AlertEvent) -> Result<(), EvalError> {
        self.sent
            .lock()
            .map_err(|e| EvalError::AlertSink(e.to_string()))?
            .push(alert.clone());
        Ok(())
    }
}

struct MemoryStore {
    findings_count: Arc<Mutex<usize>>,
    transitions_count: Arc<Mutex<usize>>,
}

#[async_trait]
impl TelemetryStore for MemoryStore {
    async fn record_findings(&self, findings: &[Finding]) -> Result<(), EvalError> {
        *self
            .findings_count
            .lock()
            .map_err(|e| EvalError::Storage(e.to_string()))? += findings.len();
        Ok(())
    }

    async fn record_rosetta_transitions(&self, rows: &[ZoneTransition]) -> Result<(), EvalError> {
        *self
            .transitions_count
            .lock()
            .map_err(|e| EvalError::Storage(e.to_string()))? += rows.len();
        Ok(())
    }
}

struct StaticMarketData;

#[async_trait]
impl MarketDataSource for StaticMarketData {
    async fn recent_bars(&self, symbol: &str, limit: usize) -> Result<Vec<CandleBar>, EvalError> {
        if symbol.is_empty() {
            return Err(EvalError::MarketData("empty symbol".to_string()));
        }
        Ok(vec![
            CandleBar {
                ts_ms: 1,
                open: 100.0,
                high: 101.0,
                low: 99.0,
                close: 100.5,
                volume: 10.0,
            };
            limit.min(1)
        ])
    }
}

#[test]
fn async_traits_are_object_safe_and_invocable() {
    let mut evaluator: Box<dyn SubEvaluator> = Box::new(StubEvaluator {
        contract: BrickContract {
            name: "stub".to_string(),
            owner: "owner".to_string(),
            version: "0.1.0".to_string(),
            claims: vec![],
        },
    });
    assert_eq!(evaluator.name(), "stub");
    assert_eq!(evaluator.contract().owner, "owner");

    let findings = block_on_ready(evaluator.evaluate()).expect("evaluate");
    assert_eq!(findings.len(), 1);

    let sent = Arc::new(Mutex::new(Vec::new()));
    let sink: Box<dyn AlertSink> = Box::new(MemorySink { sent: sent.clone() });
    assert_eq!(sink.name(), "memory-sink");
    block_on_ready(sink.send(&AlertEvent {
        finding: findings[0].clone(),
        state: AlertState::Persisted,
        hit_count: 2,
    }))
    .expect("send alert");
    assert_eq!(sent.lock().expect("lock").len(), 1);

    let findings_count = Arc::new(Mutex::new(0));
    let transitions_count = Arc::new(Mutex::new(0));
    let store: Box<dyn TelemetryStore> = Box::new(MemoryStore {
        findings_count: findings_count.clone(),
        transitions_count: transitions_count.clone(),
    });
    block_on_ready(store.record_findings(&findings)).expect("record findings");
    block_on_ready(store.record_rosetta_transitions(&[])).expect("record transitions");
    assert_eq!(*findings_count.lock().expect("lock"), 1);
    assert_eq!(*transitions_count.lock().expect("lock"), 0);

    let mds: Box<dyn MarketDataSource> = Box::new(StaticMarketData);
    let bars = block_on_ready(mds.recent_bars("NQ", 5)).expect("recent bars");
    assert_eq!(bars.len(), 1);
    let err = block_on_ready(mds.recent_bars("", 5)).expect_err("empty symbol fails");
    assert!(matches!(err, EvalError::MarketData(_)));
}
