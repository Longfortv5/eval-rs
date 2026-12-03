//! Core domain types, contract definitions, findings, and alert events.

use serde::{Deserialize, Serialize};

/// Severity classification for an evaluation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    /// Informational observation with no immediate action required.
    Info,
    /// Degraded condition or soft contract breach.
    Warn,
    /// Hard contract breach requiring immediate attention.
    Critical,
}

/// A single measurable invariant declared inside a [`BrickContract`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractClause {
    /// Stable clause identifier (e.g. `"ROS-001"`).
    pub id: String,
    /// Metric or property evaluated by this clause.
    pub metric: String,
    /// Human-readable summary of the expected rule.
    pub rule_summary: String,
    /// Maximum tolerated staleness in seconds for inputs feeding this clause.
    pub max_age_s: u64,
}

/// Declarative contract advertised by a [`crate::SubEvaluator`] for a subsystem brick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrickContract {
    /// Subsystem or brick name.
    pub name: String,
    /// Owning team or component maintainer.
    pub owner: String,
    /// Contract schema or policy version.
    pub version: String,
    /// Ordered list of clauses enforced under this contract.
    pub claims: Vec<ContractClause>,
}

/// A contract evaluation finding produced by a [`crate::SubEvaluator`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Deterministic identifier uniquely representing this finding instance.
    pub finding_id: String,
    /// Name of the evaluator that emitted the finding.
    pub evaluator: String,
    /// Machine-readable finding code.
    pub code: String,
    /// Severity level of the finding.
    pub severity: Severity,
    /// Instrument or domain symbol associated with the finding.
    pub symbol: String,
    /// Identifier of the specific entity (zone, signal, deal, tool) involved.
    pub entity_id: String,
    /// Human-readable summary of what was observed.
    pub summary: String,
    /// Expected baseline or threshold value.
    pub expected: f64,
    /// Observed value during evaluation.
    pub observed: f64,
    /// Signed difference computed as `expected - observed`.
    pub delta: f64,
    /// Identifier of the [`ContractClause`] that was evaluated.
    pub contract_clause: String,
    /// Structured JSON evidence supporting the finding.
    pub evidence: serde_json::Value,
    /// Event or evaluation timestamp in Unix milliseconds.
    pub ts_ms: i64,
}

impl Finding {
    /// Constructs a new [`Finding`], computing `delta = expected - observed`
    /// and a deterministic non-empty `finding_id`.
    #[expect(
        clippy::too_many_arguments,
        reason = "constructor mirrors Finding fields except derived finding_id and delta"
    )]
    pub fn new(
        evaluator: impl Into<String>,
        code: impl Into<String>,
        severity: Severity,
        symbol: impl Into<String>,
        entity_id: impl Into<String>,
        summary: impl Into<String>,
        expected: f64,
        observed: f64,
        contract_clause: impl Into<String>,
        evidence: serde_json::Value,
        ts_ms: i64,
    ) -> Self {
        let evaluator = evaluator.into();
        let code = code.into();
        let symbol = symbol.into();
        let entity_id = entity_id.into();
        let summary = summary.into();
        let contract_clause = contract_clause.into();
        let delta = expected - observed;
        let finding_id = deterministic_finding_id(
            &evaluator,
            &code,
            &symbol,
            &entity_id,
            &contract_clause,
            ts_ms,
        );

        Self {
            finding_id,
            evaluator,
            code,
            severity,
            symbol,
            entity_id,
            summary,
            expected,
            observed,
            delta,
            contract_clause,
            evidence,
            ts_ms,
        }
    }

    /// Returns the deduplication fingerprint `"{evaluator}:{code}:{symbol}:{entity_id}"`.
    pub fn fingerprint(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.evaluator, self.code, self.symbol, self.entity_id
        )
    }
}

/// Computes a deterministic 64-bit FNV-1a identifier with length-delimited fields.
fn deterministic_finding_id(
    evaluator: &str,
    code: &str,
    symbol: &str,
    entity_id: &str,
    contract_clause: &str,
    ts_ms: i64,
) -> String {
    const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;

    let mut hash = FNV_OFFSET_BASIS;
    let mut feed_bytes = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(FNV_PRIME);
        }
    };
    let mut feed_str = |s: &str| {
        feed_bytes(&(s.len() as u64).to_le_bytes());
        feed_bytes(s.as_bytes());
    };

    feed_str(evaluator);
    feed_str(code);
    feed_str(symbol);
    feed_str(entity_id);
    feed_str(contract_clause);
    feed_bytes(&ts_ms.to_le_bytes());

    format!("f-{hash:016x}")
}

/// Lifecycle state of an alert emitted for a finding fingerprint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlertState {
    /// Alert triggered for the first time in the active window.
    Fired,
    /// Existing alert remains active across subsequent sweeps.
    Persisted,
    /// Previously active alert condition has cleared.
    Resolved,
    /// Alert delivery was suppressed due to flood/rate limiting.
    FloodSuppressed,
}

/// An alert event dispatched to an [`crate::AlertSink`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertEvent {
    /// Underlying finding that triggered or resolved the alert.
    pub finding: Finding,
    /// Current alert lifecycle state.
    pub state: AlertState,
    /// Number of consecutive sweeps/hits observed for this fingerprint.
    pub hit_count: u32,
}

/// OHLCV candlestick bar.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CandleBar {
    /// Bar timestamp in Unix milliseconds.
    pub ts_ms: i64,
    /// Opening price.
    pub open: f64,
    /// Highest price.
    pub high: f64,
    /// Lowest price.
    pub low: f64,
    /// Closing price.
    pub close: f64,
    /// Traded volume.
    pub volume: f64,
}

/// Structural price level referenced by market structure or tool telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PriceLevel {
    /// Level price.
    pub price: f64,
    /// Level classification (e.g. `"Support"`, `"Resistance"`).
    pub kind: String,
    /// Upstream producer or model name.
    pub source: String,
    /// Normalized strength or confidence score.
    pub strength: f64,
}

/// Point-in-time snapshot of a structural zone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZoneSnapshot {
    /// Unique zone identifier.
    pub zone_id: i64,
    /// Center price of the zone.
    pub price: f64,
    /// Half-width around `price` in index/price points.
    pub half_width: f64,
    /// Current polarity (e.g. `"Support"`, `"Resistance"`).
    pub polarity: String,
    /// Current structural role (e.g. `"Magnet"`, `"Wall"`).
    pub role: String,
    /// Most recent observed interaction effect.
    pub last_effect: String,
    /// Total visit count recorded for this zone.
    pub visits: u32,
    /// Number of bars pending role confirmation.
    pub pending_role_bars: u32,
}

/// Recorded transition of a zone across polarity, role, or interaction effect.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZoneTransition {
    /// Transition timestamp in Unix milliseconds.
    pub ts_ms: i64,
    /// Instrument symbol.
    pub symbol: String,
    /// Unique zone identifier.
    pub zone_id: i64,
    /// Zone center price.
    pub price: f64,
    /// Previous polarity state.
    pub prev_polarity: String,
    /// New polarity state.
    pub next_polarity: String,
    /// Previous structural role.
    pub prev_role: String,
    /// New structural role.
    pub next_role: String,
    /// Previous zone effect.
    pub prev_effect: String,
    /// New zone effect.
    pub next_effect: String,
    /// Direction delta across the transition (`-1`, `0`, or `+1`).
    pub delta_dir: i32,
    /// Bar lag between break and confirmed flip.
    pub flip_lag_bars: i32,
    /// Point excursion between break and confirmed flip.
    pub flip_lag_pts: f64,
}

/// Signal generation or gate outcome event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignalEvent {
    /// Unique signal identifier.
    pub signal_id: String,
    /// Strategy or signal family name.
    pub family: String,
    /// Timeframe label (e.g. `"5m"`).
    pub tf: String,
    /// Instrument symbol.
    pub symbol: String,
    /// Trade side (e.g. `"LONG"`, `"SHORT"`).
    pub side: String,
    /// Signal reference price.
    pub price: f64,
    /// Optional stop distance in points.
    pub stop_pts: Option<f64>,
    /// Optional target distance in points.
    pub target_pts: Option<f64>,
    /// Signal timestamp in Unix milliseconds.
    pub ts_ms: i64,
    /// Whether this event is counterfactual (gated/shadowed rather than live).
    pub counterfactual: bool,
    /// Optional reason why the signal was gated.
    pub gate_reason: Option<String>,
    /// Additional structured signal metadata.
    pub meta: serde_json::Value,
}

/// Trade execution or closed fill record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FillRecord {
    /// Broker or desk deal identifier.
    pub deal_id: String,
    /// Strategy or signal family associated with the fill.
    pub family: String,
    /// Instrument symbol.
    pub symbol: String,
    /// Trade side.
    pub side: String,
    /// Entry execution price.
    pub entry_px: f64,
    /// Exit price once closed, if available.
    pub exit_px: Option<f64>,
    /// Realized PnL in points once closed, if available.
    pub pnl_pts: Option<f64>,
    /// Position size/contracts.
    pub size: f64,
    /// Entry timestamp in Unix milliseconds.
    pub open_ts_ms: i64,
    /// Exit timestamp in Unix milliseconds, if closed.
    pub close_ts_ms: Option<i64>,
    /// Whether the fill originated from manual intervention.
    pub is_manual: bool,
}

/// Telemetry record for an agent or desk tool invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCallEvent {
    /// Invocation timestamp in Unix milliseconds.
    pub ts_ms: i64,
    /// Actor or agent identifier.
    pub actor: String,
    /// Session identifier.
    pub session_id: String,
    /// Turn identifier within the session.
    pub turn_id: String,
    /// Tool name invoked.
    pub tool_name: String,
    /// Logical category of the tool.
    pub tool_category: String,
    /// Optional instrument symbol targeted by the call.
    pub symbol: Option<String>,
    /// Observed round-trip latency in milliseconds.
    pub latency_ms: f64,
    /// Whether the tool call succeeded.
    pub ok: bool,
    /// Optional machine-readable error code when `ok` is `false`.
    pub error_code: Option<String>,
    /// Optional upstream data freshness timestamp in Unix seconds.
    pub source_as_of_s: Option<i64>,
    /// Structural price levels cited in the tool response.
    pub cited_levels: Vec<PriceLevel>,
    /// Short excerpt of the tool response payload.
    pub response_excerpt: String,
}

/// Operational health state of an evaluator instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EvaluatorStatus {
    /// Evaluator is running on schedule with no errors.
    Healthy,
    /// Evaluator completed with partial data or non-fatal warnings.
    Degraded,
    /// Evaluator failed its recent sweep or cannot operate.
    Unhealthy,
}

/// Health snapshot reported for a registered evaluator.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluatorHealth {
    /// Evaluator name.
    pub name: String,
    /// Current operational status.
    pub status: EvaluatorStatus,
    /// Timestamp of the last completed sweep in Unix milliseconds.
    pub last_sweep_ms: i64,
    /// Duration of the last sweep in milliseconds.
    pub sweep_latency_ms: f64,
    /// Count of currently active findings emitted by this evaluator.
    pub active_findings: usize,
    /// Most recent error message, if any.
    pub last_error: Option<String>,
}
