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
    /// Structured summary of Rosetta structural zone telemetry.
    pub rosetta_summary: serde_json::Value,
    /// Structured summary of signal and counterfactual telemetry.
    pub signals_summary: serde_json::Value,
    /// Optional pre-rendered tearsheet data for `GET /tearsheet`.
    pub tearsheet: Option<TearsheetData>,
    /// Currently unresolved live alert findings.
    #[serde(default)]
    pub active_findings: Vec<Finding>,
    /// Structured summary of spatial wall and magnet vision telemetry.
    #[serde(default)]
    pub spatial_summary: serde_json::Value,
    /// Structured summary of alert routing sinks, sessions, and market guards.
    #[serde(default)]
    pub alert_routing_summary: serde_json::Value,
    /// Structured summary of runtime health (sweep latency, RSS, uptime).
    #[serde(default)]
    pub runtime_summary: serde_json::Value,
    /// Structured summary of execution audit checks and filter counterfactuals.
    #[serde(default)]
    pub exec_summary: serde_json::Value,
}
