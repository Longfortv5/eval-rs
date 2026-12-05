//! Standalone HTML/SVG tearsheet generator and Axum HTTP telemetry server for `eval-rs`.

#![deny(missing_docs)]

pub mod hud;
pub mod server;
pub mod svg;

use eval_core::{EvaluatorHealth, Finding};
use eval_stats::ScorecardStats;
use serde::{Deserialize, Serialize};

pub use hud::{build_hud_snapshot, render_hud_html, HudBox, HudFinding, HudSnapshot, HudStatus};
pub use server::build_router;
pub use svg::render_html_tearsheet;

/// Row summarizing compliance and findings for a single [`eval_core::BrickContract`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrickScoreRow {
    /// Subsystem or contract name.
    pub name: String,
    /// Human-readable verification status (e.g. `"PASS"`, `"WARN"`, `"FAIL"`).
    pub status: String,
    /// Contract compliance percentage in `[0.0, 100.0]`.
    pub compliance_pct: f64,
    /// Number of findings recorded in the trailing 24 hours.
    pub findings_24h: usize,
    /// Explanatory notes or summary context.
    pub notes: String,
}

/// Row summarizing accuracy and latency metrics for an actor/tool pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolAccuracyRow {
    /// Actor or agent identifier.
    pub actor: String,
    /// Name of the invoked tool.
    pub tool_name: String,
    /// Total tool invocations in the trailing 24 hours.
    pub calls_24h: usize,
    /// Optional accuracy or validity percentage in `[0.0, 100.0]`; `None` renders as `"N/A"`.
    pub accuracy_pct: Option<f64>,
    /// 95th-percentile round-trip latency in milliseconds.
    pub p95_latency_ms: f64,
    /// Error rate percentage in `[0.0, 100.0]`.
    pub error_rate_pct: f64,
}

/// Complete payload rendered by [`render_html_tearsheet`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TearsheetData {
    /// Tearsheet report title.
    pub title: String,
    /// Aggregate statistical scorecard for the evaluated trades.
    pub scorecard: ScorecardStats,
    /// Chronological `(ts_ms, cumulative_pnl_pts)` equity curve points.
    pub equity_curve: Vec<(i64, f64)>,
    /// Trade excursion scatter points as `(mfe_pts, mae_pts, is_win)`.
    pub excursion_points: Vec<(f64, f64, bool)>,
    /// Brick contract verification summary rows.
    pub brick_contracts: Vec<BrickScoreRow>,
    /// Tool accuracy matrix rows.
    pub tool_accuracy: Vec<ToolAccuracyRow>,
    /// Observed Rosetta flip-lag observations in points.
    pub rosetta_lag_pts: Vec<f64>,
    /// Recent evaluation findings to display on the tearsheet.
    pub findings: Vec<Finding>,
}

/// Shared state served by the Axum reporting router.
///
/// The JSON `serde_json::Value` summary fields follow an additive contract read by
/// `GET /api/hud` ([`build_hud_snapshot`]) while keeping legacy JSON routes unchanged:
/// - `spatial_summary`: `{ "symbols": [{ "symbol", "spot", "atr15", "nearest_wall_above": { "dist_pts" }, "nearest_wall_below": { "dist_pts" }, "doors": [{ "name", "status" }] }] }`
/// - `rosetta_summary`: `{ "zones", "brier_score", "role_accuracy_pct", "max_pending_role_bars", "buffered_transitions", "symbols": <array or map keyed by symbol> }`. Each symbol object may supply `delta_dir`, `ladder_state`, `zone_count`, `flip_lag_pts`, `flip_lag_bars`, `max_pending_role_bars`, `zone_polarity_lags`, `journey_brier: { "brier", "n" }`, `role_accuracy: { "right", "resolved" }`, `buffered_snapshots`, and `latest_snapshot: { "delta_dir", "ladder_state", "zone_count" }`.
/// - `signals_summary`: `{ "signals_24h" | "signals" | "recent_signals_count", "pending_count" | "pending", "median_mfe_{15,60,90}m_pts", "median_mae_{15,60,90}m_pts", "recent_signals": [{ "family", "symbol", "tf", "side" }], "recent_outcomes" | "outcomes": [{ "mfe_{15,60,90}m_pts", "mae_{15,60,90}m_pts" }] }`
/// - `exec_summary`: `{ "manual_excluded", "self_hedge_active", "same_zone_stack_active", "slippage_critical_active", "family_bleed_active", "counterfactual": { "saved_pts", "missed_pts", "net_filter_edge_pts" } }`
/// - `alert_routing_summary`: `{ "flood_active", "flood_limit_60s", "almanac_halted", "almanac_reason", "sinks": [{ "name", "status", "detail" }], "sessions": [{ "symbol", "state", "halted" }] }`
/// - `runtime_summary`: `{ "ts_ms", "sweep_ms", "sweep_budget_ms", "sweep_history_ms", "rss_mb", "rss_budget_mb", "rss_max_mb", "uptime_s", "zero_exec_authority", "version", "git_sha" }`
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ReportState {
    /// Current health snapshots across registered evaluators.
    pub health: Vec<EvaluatorHealth>,
    /// Recent or active evaluation findings.
    pub findings: Vec<Finding>,
    /// Optional statistical scorecard snapshot.
    pub scorecard: Option<ScorecardStats>,
    /// Tool accuracy matrix rows.
    pub tool_accuracy: Vec<ToolAccuracyRow>,
    /// Structured summary of Rosetta structural zone telemetry (supports both map and array `symbols`).
    pub rosetta_summary: serde_json::Value,
    /// Structured summary of signal fidelity, pending counts, and realized horizon outcomes (`recent_outcomes` / `outcomes`).
    pub signals_summary: serde_json::Value,
    /// Optional pre-rendered tearsheet data for `GET /tearsheet`.
    pub tearsheet: Option<TearsheetData>,
    /// Currently unresolved live alert findings.
    #[serde(default)]
    pub active_findings: Vec<Finding>,
    /// Structured summary of spatial wall and magnet vision telemetry.
    #[serde(default)]
    pub spatial_summary: serde_json::Value,
    /// Structured summary of alert routing sinks, sessions, flood status, and almanac guard.
    #[serde(default)]
    pub alert_routing_summary: serde_json::Value,
    /// Structured summary of runtime health (sweep latency, budgets, RSS, uptime, authority).
    #[serde(default)]
    pub runtime_summary: serde_json::Value,
    /// Structured summary of execution audit checks (`self_hedge_active`, `same_zone_stack_active`, `slippage_critical_active`, `family_bleed_active`) and filter counterfactuals.
    #[serde(default)]
    pub exec_summary: serde_json::Value,
    /// Structured summary for Box 9: Jack Infinity Live (Hydrogen High, RAP :8988, £0.50/pt, +100pt target).
    #[serde(default)]
    pub jack_infinity_summary: serde_json::Value,
    /// Structured summary for Box 10: Calypso upstream inputs (`inputs`, each with `id` and
    /// `status`), model feature parity (`model`), bridge gate (`bridge`) and `session`.
    #[serde(default)]
    pub calypso_summary: serde_json::Value,
}
