//! Unified 10-box live HUD snapshot builder and self-contained HTML/CSS/JS renderer.
//!
//! Zero external CDNs, fonts, or JS libraries. All dynamic DOM elements are built
//! safely via `textContent` / SVG DOM APIs to eliminate XSS vectors.

use std::collections::{BTreeMap, HashSet};

use eval_core::{EvaluatorHealth, EvaluatorStatus, Finding, Severity};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{ReportState, ToolAccuracyRow};

const DEFAULT_SWEEP_BUDGET_MS: f64 = 50.0;
const SWEEP_WARN_RATIO: f64 = 0.70;
const DEFAULT_RSS_BUDGET_MB: f64 = 150.0;
const RSS_WARN_RATIO: f64 = 0.80;
const DEFAULT_RSS_MAX_MB: f64 = 512.0;
const SWEEP_STALE_MS: i64 = 30_000;
const MAX_FINDINGS_PER_BOX: usize = 50;
const MAX_SWEEP_HISTORY: usize = 120;

/// Strict four-state traffic-light classification for HUD boxes and overall verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HudStatus {
    /// Hard contract breach, unhealthy evaluator, flood, or runtime budget violation.
    Red,
    /// Soft contract warning, degraded evaluator, or approaching runtime budget.
    Amber,
    /// Healthy evaluator with live data and zero active warnings or criticals.
    Green,
    /// Idle, closed session, zero calls, or no telemetry recorded yet.
    Slate,
}

/// Finding entry enriched with live age and active-vs-historical status for HUD display.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HudFinding {
    /// Deterministic finding identifier.
    pub finding_id: String,
    /// Name of the evaluator that produced the finding.
    pub evaluator: String,
    /// Machine-readable finding code.
    pub code: String,
    /// Severity classification.
    pub severity: Severity,
    /// Associated instrument or domain symbol.
    pub symbol: String,
    /// Associated entity identifier.
    pub entity_id: String,
    /// Plain-English summary of the finding.
    pub summary: String,
    /// Expected threshold or baseline value.
    pub expected: f64,
    /// Observed value during evaluation.
    pub observed: f64,
    /// Difference (`expected - observed`).
    pub delta: f64,
    /// Evaluated contract clause identifier.
    pub contract_clause: String,
    /// Supporting structured JSON evidence.
    pub evidence: Value,
    /// Event timestamp in Unix milliseconds.
    pub ts_ms: i64,
    /// Non-negative age in seconds relative to the snapshot timestamp.
    pub age_s: i64,
    /// `true` when currently unresolved in the active alert set; `false` for 24h history.
    pub active: bool,
}

/// Structured telemetry and traffic-light state for one of the 10 HUD boxes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HudBox {
    /// Stable machine identifier (`overview`, `spatial`, `rosetta`, `signals`, `llm_tools`, `exec`, `routing`, `runtime`).
    pub id: String,
    /// Display position `1..=8`.
    pub index: u8,
    /// Human-readable box title.
    pub title: String,
    /// Secondary subsystem label or evaluator tag.
    pub subtitle: String,
    /// Traffic-light status (`RED`, `AMBER`, `GREEN`, `SLATE`).
    pub status: HudStatus,
    /// Short uppercase badge text (`BROKEN`, `WARN`, `DEGRADED`, `HEALTHY`, `PASS`, `CLOSED`, `IDLE`, `N/A`).
    pub badge: String,
    /// Up to 3 plain-English failure or warning reasons floated to the top of the card.
    pub reasons: Vec<String>,
    /// Structured per-box metrics consumed by the HUD renderer and drawer.
    pub metrics: Value,
    /// Active findings first (`active: true`), followed by recent non-active 24h findings (`active: false`).
    pub findings: Vec<HudFinding>,
}

/// Top-level JSON snapshot returned by `GET /api/hud` and polled every 5 seconds by `/hud`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HudSnapshot {
    /// Snapshot generation timestamp in Unix milliseconds.
    pub ts_ms: i64,
    /// Timestamp of the most recent completed evaluator sweep in Unix milliseconds (`0` if none).
    pub last_sweep_ms: i64,
    /// Aggregate traffic-light status across all 10 boxes.
    pub overall_status: HudStatus,
    /// Human-readable header verdict banner text.
    pub verdict_label: String,
    /// Number of boxes currently in `RED`.
    pub broken_count: usize,
    /// Number of boxes currently in `AMBER`.
    pub warn_count: usize,
    /// Number of boxes currently in `GREEN`.
    pub healthy_count: usize,
    /// Latest full sweep duration in milliseconds.
    pub sweep_ms: f64,
    /// Target sweep duration budget in milliseconds.
    pub sweep_budget_ms: f64,
    /// Recent sweep duration history in milliseconds for sparkline rendering.
    pub sweep_history_ms: Vec<f64>,
    /// Current daemon resident set size (RAM) in megabytes.
    pub rss_mb: f64,
    /// Target RSS soft budget in megabytes.
    pub rss_budget_mb: f64,
    /// Maximum RSS ceiling in megabytes.
    pub rss_max_mb: f64,
    /// Daemon uptime in seconds.
    pub uptime_s: u64,
    /// Total unresolved active alerts.
    pub active_findings_count: usize,
    /// Unresolved active alerts with `Severity::Critical`.
    pub active_critical_count: usize,
    /// Unresolved active alerts with `Severity::Warn`.
    pub active_warn_count: usize,
    /// Total findings recorded in the trailing 24h window.
    pub findings_24h_count: usize,
    /// Explicit read-only safety guarantee (`true` = zero execution or kill authority).
    pub zero_exec_authority: bool,
    /// Ordered 10 HUD boxes (`index` `1..=10`).
    pub boxes: Vec<HudBox>,
}

fn sanitize_f64(v: f64) -> f64 {
    if v.is_finite() {
        v
    } else {
        0.0
    }
}

fn sanitize_opt_f64(v: Option<f64>) -> Option<f64> {
    v.filter(|x| x.is_finite())
}

fn val_f64(v: &Value, key: &str, default: f64) -> f64 {
    v.get(key)
        .and_then(Value::as_f64)
        .filter(|x| x.is_finite())
        .unwrap_or(default)
}

fn val_u64(v: &Value, key: &str, default: u64) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(default)
}

fn val_i64(v: &Value, key: &str, default: i64) -> i64 {
    v.get(key).and_then(Value::as_i64).unwrap_or(default)
}

fn val_bool(v: &Value, key: &str, default: bool) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn has_meaningful_json(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Array(arr) => !arr.is_empty(),
        Value::Object(map) => !map.is_empty(),
        Value::String(s) => !s.trim().is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

fn evaluator_matches(actual: &str, canonical: &str, short: &str) -> bool {
    let a = actual.trim();
    a.eq_ignore_ascii_case(canonical)
        || a.eq_ignore_ascii_case(short)
        || a.to_ascii_uppercase()
            .ends_with(&format!(".{}", short.to_ascii_uppercase()))
}

fn find_health<'a>(
    health: &'a [EvaluatorHealth],
    canonical: &str,
    short: &str,
) -> Option<&'a EvaluatorHealth> {
    health
        .iter()
        .find(|h| evaluator_matches(&h.name, canonical, short))
}

fn to_hud_finding(f: &Finding, now_ms: i64, active: bool) -> HudFinding {
    let age_s = now_ms.saturating_sub(f.ts_ms).max(0) / 1_000;
    HudFinding {
        finding_id: f.finding_id.clone(),
        evaluator: f.evaluator.clone(),
        code: f.code.clone(),
        severity: f.severity,
        symbol: f.symbol.clone(),
        entity_id: f.entity_id.clone(),
        summary: f.summary.clone(),
        expected: sanitize_f64(f.expected),
        observed: sanitize_f64(f.observed),
        delta: sanitize_f64(f.delta),
        contract_clause: f.contract_clause.clone(),
        evidence: f.evidence.clone(),
        ts_ms: f.ts_ms,
        age_s,
        active,
    }
}

fn collect_box_findings<F>(state: &ReportState, now_ms: i64, predicate: F) -> Vec<HudFinding>
where
    F: Fn(&Finding) -> bool,
{
    let mut active_list: Vec<&Finding> = state
        .active_findings
        .iter()
        .filter(|f| predicate(f))
        .collect();
    active_list.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.ts_ms.cmp(&a.ts_ms))
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });

    let mut seen_fps: HashSet<String> = HashSet::with_capacity(active_list.len());
    let mut out = Vec::with_capacity(active_list.len().min(MAX_FINDINGS_PER_BOX));
    for f in active_list {
        if out.len() >= MAX_FINDINGS_PER_BOX {
            break;
        }
        if seen_fps.insert(f.fingerprint()) {
            out.push(to_hud_finding(f, now_ms, true));
        }
    }

    let mut recent_list: Vec<&Finding> = state.findings.iter().filter(|f| predicate(f)).collect();
    recent_list.sort_by(|a, b| {
        b.ts_ms
            .cmp(&a.ts_ms)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });

    for f in recent_list {
        if out.len() >= MAX_FINDINGS_PER_BOX {
            break;
        }
        if seen_fps.insert(f.fingerprint()) {
            out.push(to_hud_finding(f, now_ms, false));
        }
    }

    out
}

fn collect_reasons(
    health: Option<&EvaluatorHealth>,
    findings: &[HudFinding],
    extra: Vec<String>,
) -> Vec<String> {
    let mut reasons = Vec::new();
    for r in extra {
        if !r.trim().is_empty() && !reasons.contains(&r) {
            reasons.push(r);
        }
    }
    if let Some(h) = health {
        if h.status != EvaluatorStatus::Healthy {
            let detail = h
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(match h.status {
                    EvaluatorStatus::Unhealthy => "evaluator unhealthy",
                    EvaluatorStatus::Degraded => "evaluator degraded",
                    EvaluatorStatus::Healthy => "",
                });
            if !detail.is_empty() {
                let msg = format!("{}: {detail}", h.name);
                if !reasons.contains(&msg) {
                    reasons.push(msg);
                }
            }
        }
    }
    for f in findings
        .iter()
        .filter(|f| f.active && f.severity >= Severity::Warn)
    {
        let msg = if f.symbol.trim().is_empty() {
            f.summary.clone()
        } else {
            format!("[{}] {}", f.symbol, f.summary)
        };
        if !reasons.contains(&msg) {
            reasons.push(msg);
        }
        if reasons.len() >= 3 {
            break;
        }
    }
    reasons.truncate(3);
    reasons
}

fn classify_brick(
    health: Option<&EvaluatorHealth>,
    findings: &[HudFinding],
    has_data: bool,
    slate_badge: &str,
) -> (HudStatus, String) {
    let has_active_crit = findings
        .iter()
        .any(|f| f.active && f.severity == Severity::Critical);
    let has_active_warn = findings
        .iter()
        .any(|f| f.active && f.severity == Severity::Warn);
    let has_any_active = findings.iter().any(|f| f.active);

    if matches!(health.map(|h| h.status), Some(EvaluatorStatus::Unhealthy)) || has_active_crit {
        return (HudStatus::Red, "BROKEN".to_owned());
    }
    if matches!(health.map(|h| h.status), Some(EvaluatorStatus::Degraded)) || has_active_warn {
        let badge = if matches!(health.map(|h| h.status), Some(EvaluatorStatus::Degraded))
            && !has_active_warn
        {
            "DEGRADED"
        } else {
            "WARN"
        };
        return (HudStatus::Amber, badge.to_owned());
    }
    if !has_data && !has_any_active {
        return (HudStatus::Slate, slate_badge.to_owned());
    }
    (HudStatus::Green, "PASS".to_owned())
}

fn spatial_has_data(v: &Value) -> bool {
    if let Some(arr) = v.get("symbols").and_then(Value::as_array) {
        return !arr.is_empty();
    }
    if let Some(obj) = v.get("symbols").and_then(Value::as_object) {
        return !obj.is_empty();
    }
    has_meaningful_json(v)
}

fn rosetta_symbol_has_data(entry: &Value) -> bool {
    let Some(obj) = entry.as_object() else {
        return false;
    };
    if obj
        .get("buffered_snapshots")
        .and_then(Value::as_u64)
        .is_some_and(|n| n > 0)
    {
        return true;
    }
    if obj.get("latest_snapshot").is_some_and(Value::is_object) {
        return true;
    }
    if obj
        .get("zone_count")
        .and_then(Value::as_u64)
        .is_some_and(|n| n > 0)
    {
        return true;
    }
    // Support compact array-form rows without `buffered_snapshots` / `latest_snapshot`.
    let has_delta = obj
        .get("delta_dir")
        .or_else(|| obj.get("delta"))
        .is_some_and(|x| !x.is_null());
    let has_ladder = obj
        .get("ladder_state")
        .or_else(|| obj.get("ladder"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    has_delta || has_ladder
}

fn rosetta_has_data(v: &Value) -> bool {
    if let Some(arr) = v.get("symbols").and_then(Value::as_array) {
        if arr.iter().any(rosetta_symbol_has_data) {
            return true;
        }
    }
    if let Some(obj) = v.get("symbols").and_then(Value::as_object) {
        if obj.values().any(rosetta_symbol_has_data) {
            return true;
        }
    }
    if v.get("zones")
        .and_then(Value::as_u64)
        .is_some_and(|n| n > 0)
    {
        return true;
    }
    if v.get("snapshots")
        .and_then(Value::as_u64)
        .is_some_and(|n| n > 0)
    {
        return true;
    }
    if v.get("buffered_transitions")
        .and_then(Value::as_u64)
        .is_some_and(|n| n > 0)
    {
        return true;
    }
    false
}

fn signals_has_data(v: &Value) -> bool {
    let recent_len = v
        .get("recent_signals")
        .or_else(|| v.get("recent"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let outcomes_len = v
        .get("recent_outcomes")
        .or_else(|| v.get("outcomes"))
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let pending = v
        .get("pending_count")
        .or_else(|| v.get("pending"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let recent_signals_count = v
        .get("recent_signals_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let recent_outcomes_count = v
        .get("recent_outcomes_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total = v
        .get("signals_24h")
        .or_else(|| v.get("signals"))
        .or_else(|| v.get("total_signals"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    recent_len > 0
        || outcomes_len > 0
        || pending > 0
        || recent_signals_count > 0
        || recent_outcomes_count > 0
        || total > 0
}

fn is_health_stale(health: Option<&EvaluatorHealth>, now_ms: i64) -> bool {
    health.is_some_and(|h| {
        h.last_sweep_ms > 0 && now_ms.saturating_sub(h.last_sweep_ms) > SWEEP_STALE_MS
    })
}

fn apply_stale_downgrade(status: HudStatus, badge: String, stale: bool) -> (HudStatus, String) {
    if stale && status == HudStatus::Green {
        (HudStatus::Slate, "STALE".to_owned())
    } else {
        (status, badge)
    }
}

fn build_tools_metrics(rows: &[ToolAccuracyRow], findings: &[HudFinding]) -> (Value, usize) {
    let blind_actions_count = findings
        .iter()
        .filter(|f| f.active && f.code.to_ascii_uppercase().contains("BLIND_ACTION"))
        .count();
    let total_calls_24h: usize = rows.iter().map(|r| r.calls_24h).sum();
    let unused_tools_count = rows.iter().filter(|r| r.calls_24h == 0).count();

    struct ActorAgg {
        calls_24h: usize,
        tool_count: usize,
        unused_count: usize,
        weighted_acc_num: f64,
        weighted_acc_den: usize,
        max_p95_ms: f64,
        weighted_err_num: f64,
    }

    let mut by_actor: BTreeMap<&str, ActorAgg> = BTreeMap::new();
    for r in rows {
        let agg = by_actor.entry(r.actor.as_str()).or_insert(ActorAgg {
            calls_24h: 0,
            tool_count: 0,
            unused_count: 0,
            weighted_acc_num: 0.0,
            weighted_acc_den: 0,
            max_p95_ms: 0.0,
            weighted_err_num: 0.0,
        });
        agg.calls_24h = agg.calls_24h.saturating_add(r.calls_24h);
        agg.tool_count += 1;
        if r.calls_24h == 0 {
            agg.unused_count += 1;
        }
        if let Some(acc) = sanitize_opt_f64(r.accuracy_pct) {
            if r.calls_24h > 0 {
                agg.weighted_acc_num += acc * (r.calls_24h as f64);
                agg.weighted_acc_den = agg.weighted_acc_den.saturating_add(r.calls_24h);
            }
        }
        if r.p95_latency_ms.is_finite() && r.p95_latency_ms > agg.max_p95_ms {
            agg.max_p95_ms = r.p95_latency_ms;
        }
        if r.error_rate_pct.is_finite() && r.calls_24h > 0 {
            agg.weighted_err_num += r.error_rate_pct * (r.calls_24h as f64);
        }
    }

    let actors: Vec<Value> = by_actor
        .into_iter()
        .map(|(actor, agg)| {
            let acc_pct: Option<f64> = if agg.weighted_acc_den > 0 {
                Some(agg.weighted_acc_num / (agg.weighted_acc_den as f64))
            } else {
                None
            };
            let err_pct = if agg.calls_24h > 0 {
                agg.weighted_err_num / (agg.calls_24h as f64)
            } else {
                0.0
            };
            json!({
                "actor": actor,
                "calls_24h": agg.calls_24h,
                "tool_count": agg.tool_count,
                "unused_count": agg.unused_count,
                "accuracy_pct": acc_pct,
                "p95_latency_ms": sanitize_f64(agg.max_p95_ms),
                "error_rate_pct": sanitize_f64(err_pct),
            })
        })
        .collect();

    let tools: Vec<Value> = rows
        .iter()
        .map(|r| {
            let acc_pct = if r.calls_24h == 0 {
                None
            } else {
                sanitize_opt_f64(r.accuracy_pct)
            };
            json!({
                "actor": r.actor,
                "tool_name": r.tool_name,
                "calls_24h": r.calls_24h,
                "accuracy_pct": acc_pct,
                "p95_latency_ms": sanitize_f64(r.p95_latency_ms),
                "error_rate_pct": sanitize_f64(r.error_rate_pct),
            })
        })
        .collect();

    (
        json!({
            "total_calls_24h": total_calls_24h,
            "total_tools": rows.len(),
            "unused_tools_count": unused_tools_count,
            "blind_actions_count": blind_actions_count,
            "actors": actors,
            "tools": tools,
        }),
        total_calls_24h,
    )
}

/// Builds a complete 10-box [`HudSnapshot`] from live [`ReportState`] at `now_ms`.
pub fn build_hud_snapshot(state: &ReportState, now_ms: i64) -> HudSnapshot {
    let active_findings_count = state.active_findings.len();
    let active_critical_count = state
        .active_findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let active_warn_count = state
        .active_findings
        .iter()
        .filter(|f| f.severity == Severity::Warn)
        .count();
    let findings_24h_count = state.findings.len();

    let rt = &state.runtime_summary;
    let health_max_ts = state
        .health
        .iter()
        .map(|h| h.last_sweep_ms)
        .max()
        .unwrap_or(0);
    let rt_ts = val_i64(rt, "ts_ms", 0);
    let last_sweep_ms = rt_ts.max(health_max_ts);
    let sweep_age_ms = if last_sweep_ms > 0 {
        now_ms.saturating_sub(last_sweep_ms)
    } else {
        0
    };
    let is_sweep_stale = last_sweep_ms > 0 && sweep_age_ms > SWEEP_STALE_MS;
    let sweep_age_s = (sweep_age_ms / 1_000).max(0);

    let sweep_ms = val_f64(rt, "sweep_ms", 0.0);
    let sweep_budget_ms = val_f64(rt, "sweep_budget_ms", DEFAULT_SWEEP_BUDGET_MS).max(1.0);
    let sweep_warn_ms = sweep_budget_ms * SWEEP_WARN_RATIO;
    let mut sweep_history_ms: Vec<f64> = rt
        .get("sweep_history_ms")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_f64)
                .filter(|x| x.is_finite() && *x >= 0.0)
                .collect()
        })
        .unwrap_or_default();
    if sweep_history_ms.len() > MAX_SWEEP_HISTORY {
        let drop_n = sweep_history_ms.len() - MAX_SWEEP_HISTORY;
        sweep_history_ms.drain(..drop_n);
    }
    let rss_mb = val_f64(rt, "rss_mb", 0.0);
    let rss_budget_mb = val_f64(rt, "rss_budget_mb", DEFAULT_RSS_BUDGET_MB).max(1.0);
    let rss_warn_mb = rss_budget_mb * RSS_WARN_RATIO;
    let rss_max_mb = val_f64(rt, "rss_max_mb", DEFAULT_RSS_MAX_MB);
    let uptime_s = val_u64(rt, "uptime_s", 0);
    let zero_exec_authority = val_bool(rt, "zero_exec_authority", true);

    // ── Box 1: Master 5-Brick Overview ────────────────────────────────────────
    let all_findings = collect_box_findings(state, now_ms, |_| true);
    let any_unhealthy = state
        .health
        .iter()
        .any(|h| h.status == EvaluatorStatus::Unhealthy);
    let any_degraded = state
        .health
        .iter()
        .any(|h| h.status == EvaluatorStatus::Degraded);
    let (ov_status, ov_badge) = if any_unhealthy || active_critical_count > 0 {
        (HudStatus::Red, "BROKEN".to_owned())
    } else if any_degraded || active_warn_count > 0 {
        (
            HudStatus::Amber,
            if any_degraded && active_warn_count == 0 {
                "DEGRADED".to_owned()
            } else {
                "WARN".to_owned()
            },
        )
    } else if !state.health.is_empty() {
        apply_stale_downgrade(HudStatus::Green, "HEALTHY".to_owned(), is_sweep_stale)
    } else {
        (HudStatus::Slate, "IDLE".to_owned())
    };
    let mut ov_extra = Vec::new();
    for h in &state.health {
        if h.status != EvaluatorStatus::Healthy {
            let detail = h
                .last_error
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(match h.status {
                    EvaluatorStatus::Unhealthy => "evaluator unhealthy",
                    EvaluatorStatus::Degraded => "evaluator degraded",
                    EvaluatorStatus::Healthy => "",
                });
            if !detail.is_empty() {
                ov_extra.push(format!("{}: {detail}", h.name));
            }
        }
    }
    let ov_reasons = collect_reasons(None, &all_findings, ov_extra);
    let eval_rows: Vec<Value> = state
        .health
        .iter()
        .map(|h| {
            let ev_crit = state
                .active_findings
                .iter()
                .filter(|f| f.evaluator == h.name && f.severity == Severity::Critical)
                .count();
            let ev_warn = state
                .active_findings
                .iter()
                .filter(|f| f.evaluator == h.name && f.severity == Severity::Warn)
                .count();
            let pill_status = if h.status == EvaluatorStatus::Unhealthy || ev_crit > 0 {
                HudStatus::Red
            } else if h.status == EvaluatorStatus::Degraded || ev_warn > 0 {
                HudStatus::Amber
            } else {
                HudStatus::Green
            };
            json!({
                "name": h.name,
                "status": h.status,
                "hud_status": pill_status,
                "sweep_latency_ms": sanitize_f64(h.sweep_latency_ms),
                "active_findings": h.active_findings,
                "active_critical": ev_crit,
                "active_warn": ev_warn,
                "last_sweep_ms": h.last_sweep_ms,
                "last_error": h.last_error,
            })
        })
        .collect();
    let box_overview = HudBox {
        id: "overview".to_owned(),
        index: 1,
        title: "Master 5-Brick Overview".to_owned(),
        subtitle: "ALL EVALUATORS".to_owned(),
        status: ov_status,
        badge: ov_badge,
        reasons: ov_reasons,
        metrics: json!({
            "evaluators": eval_rows,
            "total_evaluators": state.health.len(),
            "active_critical": active_critical_count,
            "active_warn": active_warn_count,
            "findings_24h": findings_24h_count,
        }),
        findings: all_findings.clone(),
    };

    // ── Box 2: Spatial Wall & Magnet Vision ───────────────────────────────────
    let sp_health = find_health(&state.health, "EVAL.SPATIAL", "SPATIAL");
    let sp_findings = collect_box_findings(state, now_ms, |f| {
        evaluator_matches(&f.evaluator, "EVAL.SPATIAL", "SPATIAL")
    });
    let (sp_raw_status, sp_raw_badge) = classify_brick(
        sp_health,
        &sp_findings,
        spatial_has_data(&state.spatial_summary),
        "IDLE",
    );
    let (sp_status, sp_badge) = apply_stale_downgrade(
        sp_raw_status,
        sp_raw_badge,
        is_sweep_stale || is_health_stale(sp_health, now_ms),
    );
    let box_spatial = HudBox {
        id: "spatial".to_owned(),
        index: 2,
        title: "Spatial Wall & Magnet Vision".to_owned(),
        subtitle: "EVAL.SPATIAL".to_owned(),
        status: sp_status,
        badge: sp_badge,
        reasons: collect_reasons(sp_health, &sp_findings, Vec::new()),
        metrics: state.spatial_summary.clone(),
        findings: sp_findings,
    };

    // ── Box 3: Rosetta Polarity & Role Auditor ────────────────────────────────
    let ros_health = find_health(&state.health, "EVAL.ROSETTA", "ROSETTA");
    let ros_findings = collect_box_findings(state, now_ms, |f| {
        evaluator_matches(&f.evaluator, "EVAL.ROSETTA", "ROSETTA")
    });
    let (ros_raw_status, ros_raw_badge) = classify_brick(
        ros_health,
        &ros_findings,
        rosetta_has_data(&state.rosetta_summary),
        "IDLE",
    );
    let (ros_status, ros_badge) = apply_stale_downgrade(
        ros_raw_status,
        ros_raw_badge,
        is_sweep_stale || is_health_stale(ros_health, now_ms),
    );
    let box_rosetta = HudBox {
        id: "rosetta".to_owned(),
        index: 3,
        title: "Rosetta Polarity & Role Auditor".to_owned(),
        subtitle: "EVAL.ROSETTA".to_owned(),
        status: ros_status,
        badge: ros_badge,
        reasons: collect_reasons(ros_health, &ros_findings, Vec::new()),
        metrics: state.rosetta_summary.clone(),
        findings: ros_findings,
    };

    // ── Box 4: Signal Fidelity & Horizon Outcomes ─────────────────────────────
    let sig_health = find_health(&state.health, "EVAL.SIGNALS", "SIGNALS");
    let sig_findings = collect_box_findings(state, now_ms, |f| {
        evaluator_matches(&f.evaluator, "EVAL.SIGNALS", "SIGNALS")
    });
    let (sig_raw_status, sig_raw_badge) = classify_brick(
        sig_health,
        &sig_findings,
        signals_has_data(&state.signals_summary),
        "IDLE",
    );
    let (sig_status, sig_badge) = apply_stale_downgrade(
        sig_raw_status,
        sig_raw_badge,
        is_sweep_stale || is_health_stale(sig_health, now_ms),
    );
    let box_signals = HudBox {
        id: "signals".to_owned(),
        index: 4,
        title: "Signal Fidelity & Horizon Outcomes".to_owned(),
        subtitle: "EVAL.SIGNALS".to_owned(),
        status: sig_status,
        badge: sig_badge,
        reasons: collect_reasons(sig_health, &sig_findings, Vec::new()),
        metrics: state.signals_summary.clone(),
        findings: sig_findings,
    };

    // ── Box 5: AI & MCP Tool Usage + Accuracy ─────────────────────────────────
    let llm_health = find_health(&state.health, "EVAL.LLM_TOOLS", "LLM_TOOLS");
    let llm_findings = collect_box_findings(state, now_ms, |f| {
        evaluator_matches(&f.evaluator, "EVAL.LLM_TOOLS", "LLM_TOOLS")
    });
    let (tools_metrics, total_calls_24h) = build_tools_metrics(&state.tool_accuracy, &llm_findings);
    let (llm_raw_status, llm_raw_badge) =
        classify_brick(llm_health, &llm_findings, total_calls_24h > 0, "N/A");
    let (llm_status, llm_badge) = apply_stale_downgrade(
        llm_raw_status,
        llm_raw_badge,
        is_sweep_stale || is_health_stale(llm_health, now_ms),
    );
    let box_llm_tools = HudBox {
        id: "llm_tools".to_owned(),
        index: 5,
        title: "AI & MCP Tool Usage + Accuracy".to_owned(),
        subtitle: "EVAL.LLM_TOOLS".to_owned(),
        status: llm_status,
        badge: llm_badge,
        reasons: collect_reasons(llm_health, &llm_findings, Vec::new()),
        metrics: tools_metrics,
        findings: llm_findings,
    };

    // ── Box 6: Execution Truth & Counterfactual Court ─────────────────────────
    let exec_health = find_health(&state.health, "EVAL.EXEC", "EXEC");
    let exec_findings = collect_box_findings(state, now_ms, |f| {
        evaluator_matches(&f.evaluator, "EVAL.EXEC", "EXEC")
    });
    let scorecard_n = state.scorecard.as_ref().map_or(0, |s| s.n);
    let (exec_raw_status, exec_raw_badge) =
        classify_brick(exec_health, &exec_findings, scorecard_n > 0, "IDLE");
    let (exec_status, exec_badge) = apply_stale_downgrade(
        exec_raw_status,
        exec_raw_badge,
        is_sweep_stale || is_health_stale(exec_health, now_ms),
    );
    let exec_metrics = json!({
        "summary": state.exec_summary,
        "scorecard": state.scorecard,
        "manual_excluded": val_bool(&state.exec_summary, "manual_excluded", true),
    });
    let box_exec = HudBox {
        id: "exec".to_owned(),
        index: 6,
        title: "Execution Truth & Counterfactual Court".to_owned(),
        subtitle: "EVAL.EXEC".to_owned(),
        status: exec_status,
        badge: exec_badge,
        reasons: collect_reasons(exec_health, &exec_findings, Vec::new()),
        metrics: exec_metrics,
        findings: exec_findings,
    };

    // ── Box 7: Alert Routing, Sinks & Market Guard ────────────────────────────
    let ar = &state.alert_routing_summary;
    let flood_active = val_bool(ar, "flood_active", false);
    let almanac_halted = val_bool(ar, "almanac_halted", false);
    let sinks = ar
        .get("sinks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let sessions = ar
        .get("sessions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut routing_reasons = Vec::new();
    let mut sink_red = false;
    let mut sink_amber = false;
    if flood_active {
        let flood_msg = match ar.get("flood_limit_60s").and_then(Value::as_u64) {
            Some(limit) => format!("Alert flood circuit breaker tripped (>{limit} criticals/60s)"),
            None => "Alert flood circuit breaker tripped (60s window)".to_owned(),
        };
        routing_reasons.push(flood_msg);
    }
    for s in &sinks {
        let s_name = s.get("name").and_then(Value::as_str).unwrap_or("sink");
        let s_st = s.get("status").and_then(Value::as_str).unwrap_or("");
        let s_detail = s.get("detail").and_then(Value::as_str).unwrap_or("");
        if s_st.eq_ignore_ascii_case("RED") {
            sink_red = true;
            routing_reasons.push(if s_detail.is_empty() {
                format!("Sink {s_name} reporting RED")
            } else {
                format!("Sink {s_name}: {s_detail}")
            });
        } else if s_st.eq_ignore_ascii_case("AMBER") {
            sink_amber = true;
            routing_reasons.push(if s_detail.is_empty() {
                format!("Sink {s_name} degraded")
            } else {
                format!("Sink {s_name}: {s_detail}")
            });
        }
    }
    if almanac_halted {
        let reason = ar
            .get("almanac_reason")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Market guard / almanac halt active");
        routing_reasons.push(reason.to_owned());
    }
    routing_reasons.truncate(3);

    let (routing_raw_status, routing_raw_badge) = if flood_active || sink_red {
        (HudStatus::Red, "BROKEN".to_owned())
    } else if sink_amber || almanac_halted {
        (HudStatus::Amber, "WARN".to_owned())
    } else if sinks.is_empty() && sessions.is_empty() {
        (HudStatus::Slate, "IDLE".to_owned())
    } else {
        (HudStatus::Green, "HEALTHY".to_owned())
    };
    let (routing_status, routing_badge) =
        apply_stale_downgrade(routing_raw_status, routing_raw_badge, is_sweep_stale);
    let box_routing = HudBox {
        id: "routing".to_owned(),
        index: 7,
        title: "Alert Routing, Sinks & Market Guard".to_owned(),
        subtitle: "SINKS & SESSIONS".to_owned(),
        status: routing_status,
        badge: routing_badge,
        reasons: routing_reasons,
        metrics: state.alert_routing_summary.clone(),
        findings: all_findings,
    };

    // ── Box 8: Engine & Runtime Health ────────────────────────────────────────
    let mut rt_reasons = Vec::new();
    if is_sweep_stale {
        rt_reasons.push(format!("No sweep for {sweep_age_s}s > 30s"));
    }
    let over_budget = sweep_ms > sweep_budget_ms || rss_mb > rss_budget_mb;
    let warn_budget = sweep_ms > sweep_warn_ms || rss_mb > rss_warn_mb;
    if sweep_ms > sweep_budget_ms {
        rt_reasons.push(format!(
            "Sweep latency {sweep_ms:.1} ms exceeds {sweep_budget_ms:.0} ms budget"
        ));
    } else if sweep_ms > sweep_warn_ms {
        rt_reasons.push(format!(
            "Sweep latency {sweep_ms:.1} ms approaching {sweep_budget_ms:.0} ms budget"
        ));
    }
    if rss_mb > rss_budget_mb {
        rt_reasons.push(format!(
            "Daemon RSS {rss_mb:.1} MB exceeds {rss_budget_mb:.0} MB budget"
        ));
    } else if rss_mb > rss_warn_mb {
        rt_reasons.push(format!(
            "Daemon RSS {rss_mb:.1} MB approaching {rss_budget_mb:.0} MB budget"
        ));
    }
    rt_reasons.truncate(3);

    let (rt_status, rt_badge) = if is_sweep_stale {
        (HudStatus::Red, "STALE".to_owned())
    } else if over_budget {
        (HudStatus::Red, "BROKEN".to_owned())
    } else if warn_budget {
        (HudStatus::Amber, "WARN".to_owned())
    } else if last_sweep_ms == 0 {
        (HudStatus::Slate, "IDLE".to_owned())
    } else {
        (HudStatus::Green, "HEALTHY".to_owned())
    };
    let box_runtime = HudBox {
        id: "runtime".to_owned(),
        index: 8,
        title: "Engine & Runtime Health".to_owned(),
        subtitle: "PURE RUST DAEMON".to_owned(),
        status: rt_status,
        badge: rt_badge,
        reasons: rt_reasons,
        metrics: json!({
            "sweep_ms": sweep_ms,
            "sweep_budget_ms": sweep_budget_ms,
            "sweep_history_ms": sweep_history_ms,
            "rss_mb": rss_mb,
            "rss_budget_mb": rss_budget_mb,
            "rss_max_mb": rss_max_mb,
            "uptime_s": uptime_s,
            "last_sweep_ms": last_sweep_ms,
            "sweep_age_s": sweep_age_s,
            "stale": is_sweep_stale,
            "zero_exec_authority": zero_exec_authority,
            "version": rt.get("version").and_then(Value::as_str).unwrap_or(env!("CARGO_PKG_VERSION")),
            "git_sha": rt.get("git_sha").and_then(Value::as_str).unwrap_or(""),
        }),
        findings: Vec::new(),
    };

    // ── Box 9: Jack Infinity Live (Hydrogen High) ────────────────────────────
    let ji = &state.jack_infinity_summary;
    let ji_health = find_health(&state.health, "EVAL.JACK_INFINITY", "JACK_INFINITY");
    let ji_findings = collect_box_findings(state, now_ms, |f| {
        evaluator_matches(&f.evaluator, "EVAL.JACK_INFINITY", "JACK_INFINITY")
    });
    let ji_present = ji.is_object() && !ji.as_object().is_some_and(serde_json::Map::is_empty);
    let romeo_detached = val_bool(ji, "romeo_detached", true);
    let rap_exec = val_bool(ji, "rap_exec", false);
    let rap_8988_ok = val_bool(ji, "rap_8988_ok", false);
    let open_fds = ji.get("open_fds").and_then(Value::as_u64).unwrap_or(0);
    let fallback_req = val_bool(ji, "fallback_required", false);
    let profit_protect = val_bool(ji, "profit_protect", false);
    let pauses_count = ji
        .get("supervisor_pauses")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let uncompleted_calls = ji
        .get("uncompleted_tool_calls")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let turn_age_s = ji.get("uncompleted_turn_age_s").and_then(Value::as_i64);
    let same_tool_streak = ji
        .get("same_tool_streak")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let last_tool = ji
        .get("last_tool")
        .and_then(Value::as_str)
        .unwrap_or("tool");
    let tool_cap_hits = ji
        .get("tool_cap_hits_15m")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let worker_resets = ji
        .get("worker_resets_15m")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let mut ji_extra = Vec::new();
    if ji_present && rap_exec && !romeo_detached {
        ji_extra.push("ROMEO_CONFLICT: reverse:romeo:enabled=1 while JACK RAP live".to_owned());
    }
    if ji_present && open_fds >= 500 {
        ji_extra.push(format!("FD leak detected: open_fds={open_fds} >= 500"));
    }
    if ji_present && rap_exec && !rap_8988_ok {
        ji_extra.push("RAP :8988 callback server unreachable".to_owned());
    }
    if ji_present && (uncompleted_calls >= 6 || same_tool_streak >= 3) {
        ji_extra.push(format!(
            "Runaway tool loop: {uncompleted_calls} uncompleted calls ({same_tool_streak}x tool={last_tool})"
        ));
    }
    if ji_present && turn_age_s.is_some_and(|age| age >= 180) {
        let age = turn_age_s.unwrap_or(0);
        ji_extra.push(format!("Hung turn: active {age}s without completion"));
    }
    if ji_present && tool_cap_hits > 0 {
        ji_extra.push(format!("{tool_cap_hits} tool-round cap hit(s) in 15m"));
    }
    if ji_present && worker_resets > 0 {
        ji_extra.push(format!("{worker_resets} warm hydrogen worker reset(s) in 15m"));
    }
    if fallback_req {
        ji_extra.push(
            "Core sensor quarantined: Agentic Fallback (>=2 healthy sources) active".to_owned(),
        );
    }
    if pauses_count > 0 {
        ji_extra.push(format!(
            "{pauses_count} expiring supervisor pause(s) active"
        ));
    }

    let has_crit_finding = ji_findings
        .iter()
        .any(|f| f.active && f.severity == Severity::Critical)
        || ji_health.is_some_and(|h| h.status == EvaluatorStatus::Unhealthy);
    let has_warn_finding = ji_findings
        .iter()
        .any(|f| f.active && f.severity == Severity::Warn)
        || ji_health.is_some_and(|h| h.status == EvaluatorStatus::Degraded);
    let metric_red = (rap_exec && !romeo_detached)
        || open_fds >= 500
        || (rap_exec && !rap_8988_ok)
        || uncompleted_calls >= 10
        || same_tool_streak >= 5
        || turn_age_s.is_some_and(|age| age >= 300)
        || tool_cap_hits >= 3
        || worker_resets >= 3;
    let metric_amber = fallback_req
        || pauses_count > 0
        || uncompleted_calls >= 6
        || same_tool_streak >= 3
        || turn_age_s.is_some_and(|age| age >= 180)
        || tool_cap_hits >= 1
        || worker_resets >= 1;

    let (ji_raw_status, ji_raw_badge) = if !ji_present && !has_crit_finding && !has_warn_finding {
        (HudStatus::Slate, "IDLE".to_owned())
    } else if has_crit_finding || metric_red {
        (HudStatus::Red, "BROKEN".to_owned())
    } else if has_warn_finding || metric_amber {
        let only_fallback = (fallback_req || pauses_count > 0)
            && !has_warn_finding
            && uncompleted_calls < 6
            && same_tool_streak < 3
            && tool_cap_hits == 0
            && worker_resets == 0;
        (
            HudStatus::Amber,
            if only_fallback { "FALLBACK" } else { "WARN" }.to_owned(),
        )
    } else if profit_protect {
        (HudStatus::Green, "TARGET HIT".to_owned())
    } else {
        (HudStatus::Green, "HEALTHY".to_owned())
    };
    let (ji_status, ji_badge) = apply_stale_downgrade(
        ji_raw_status,
        ji_raw_badge,
        is_sweep_stale || ji_health.is_some_and(|h| is_health_stale(Some(h), now_ms)),
    );

    let box_jack_infinity = HudBox {
        id: "jack_infinity".to_owned(),
        index: 9,
        title: "Jack Infinity Live (Hydrogen High)".to_owned(),
        subtitle: "ST4.JACK.INFINITY".to_owned(),
        status: ji_status,
        badge: ji_badge,
        reasons: collect_reasons(ji_health, &ji_findings, ji_extra),
        metrics: ji.clone(),
        findings: ji_findings,
    };

    // ── Box 10: Calypso Live Inputs & Parity ─────────────────────────────────
    // The evaluator owns every rule: this box only maps its health and findings to a light.
    let cal = &state.calypso_summary;
    let cal_health = find_health(&state.health, "EVAL.CALYPSO", "CALYPSO");
    let cal_findings = collect_box_findings(state, now_ms, |f| {
        evaluator_matches(&f.evaluator, "EVAL.CALYPSO", "CALYPSO")
    });
    let cal_has_data = cal
        .get("inputs")
        .and_then(Value::as_array)
        .is_some_and(|rows| !rows.is_empty());
    let cal_extra: Vec<String> = cal
        .get("error")
        .and_then(Value::as_str)
        .map(|err| format!("Calypso input sweep failed: {err}"))
        .into_iter()
        .collect();
    let (cal_raw_status, cal_raw_badge) =
        classify_brick(cal_health, &cal_findings, cal_has_data, "IDLE");
    let (cal_status, cal_badge) = apply_stale_downgrade(
        cal_raw_status,
        cal_raw_badge,
        is_sweep_stale || is_health_stale(cal_health, now_ms),
    );

    let box_calypso = HudBox {
        id: "calypso".to_owned(),
        index: 10,
        title: "Calypso Live Inputs & Parity".to_owned(),
        subtitle: "EVAL.CALYPSO".to_owned(),
        status: cal_status,
        badge: cal_badge,
        reasons: collect_reasons(cal_health, &cal_findings, cal_extra),
        metrics: cal.clone(),
        findings: cal_findings,
    };

    let boxes = vec![
        box_overview,
        box_spatial,
        box_rosetta,
        box_signals,
        box_llm_tools,
        box_exec,
        box_routing,
        box_runtime,
        box_jack_infinity,
        box_calypso,
    ];

    let broken_count = boxes.iter().filter(|b| b.status == HudStatus::Red).count();
    let warn_count = boxes
        .iter()
        .filter(|b| b.status == HudStatus::Amber)
        .count();
    let healthy_count = boxes
        .iter()
        .filter(|b| b.status == HudStatus::Green)
        .count();

    let (overall_status, verdict_label) = if is_sweep_stale {
        (HudStatus::Red, "STALE — SWEEP STOPPED".to_owned())
    } else if broken_count > 0 {
        (
            HudStatus::Red,
            format!("{broken_count} BROKEN — ACTION NEEDED"),
        )
    } else if warn_count > 0 {
        (HudStatus::Amber, "WARNINGS ACTIVE".to_owned())
    } else if healthy_count > 0 {
        (HudStatus::Green, "ALL 10 SYSTEMS HEALTHY".to_owned())
    } else {
        (HudStatus::Slate, "IDLE — AWAITING TELEMETRY".to_owned())
    };

    HudSnapshot {
        ts_ms: now_ms,
        last_sweep_ms,
        overall_status,
        verdict_label,
        broken_count,
        warn_count,
        healthy_count,
        sweep_ms,
        sweep_budget_ms,
        sweep_history_ms,
        rss_mb,
        rss_budget_mb,
        rss_max_mb,
        uptime_s,
        active_findings_count,
        active_critical_count,
        active_warn_count,
        findings_24h_count,
        zero_exec_authority,
        boxes,
    }
}

/// Renders the self-contained single-screen live dark HUD HTML document.
///
/// Contains zero external CDN links, fonts, or third-party scripts. Polls `/api/hud`
/// every 5 seconds using `fetch('/api/hud', { cache: 'no-store' })` and builds all
/// dynamic DOM nodes via safe `textContent` / SVG DOM creation.
pub fn render_hud_html() -> String {
    HUD_HTML.to_owned()
}

const HUD_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Master Evaluator — Live 8-Feature HUD</title>
<style>
:root {
  color-scheme: dark;
  --bg: #0b0f17;
  --surface: #111827;
  --surface-2: #161e2e;
  --border: #1e293b;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --red: #ef4444;
  --red-bg: #2a1216;
  --amber: #f59e0b;
  --amber-bg: #271d0f;
  --green: #10b981;
  --green-bg: #0d231c;
  --slate: #64748b;
  --slate-bg: #161e2e;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  overflow-x: hidden;
  min-height: 100vh;
}
.topbar {
  position: sticky;
  top: 0;
  z-index: 20;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 16px;
  background: rgba(11, 15, 23, 0.96);
  border-bottom: 1px solid var(--border);
  backdrop-filter: blur(8px);
}
.top-left, .top-right {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}
.brand {
  font-weight: 700;
  font-size: 0.92rem;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: #f8fafc;
}
.verdict-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 12px;
  border-radius: 999px;
  font-weight: 700;
  font-size: 0.78rem;
  letter-spacing: 0.04em;
  border: 1px solid var(--slate);
  background: var(--slate-bg);
  color: #e2e8f0;
}
.verdict-pill.st-RED {
  border-color: var(--red);
  background: var(--red-bg);
  color: #fecaca;
  animation: pulse-red 1.8s infinite;
}
.verdict-pill.st-AMBER {
  border-color: var(--amber);
  background: var(--amber-bg);
  color: #fde68a;
}
.verdict-pill.st-GREEN {
  border-color: var(--green);
  background: var(--green-bg);
  color: #a7f3d0;
}
.verdict-pill.st-SLATE {
  border-color: var(--slate);
  background: var(--slate-bg);
  color: #cbd5e1;
}
@keyframes pulse-red {
  0%, 100% { box-shadow: 0 0 0 0 rgba(239, 68, 68, 0.45); }
  50% { box-shadow: 0 0 0 6px rgba(239, 68, 68, 0.0); }
}
.chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 9px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface);
  font-family: var(--mono);
  font-size: 0.75rem;
  font-variant-numeric: tabular-nums;
  color: #cbd5e1;
}
.chip.chip-red { border-color: var(--red); background: var(--red-bg); color: #fecaca; }
.chip.chip-amber { border-color: var(--amber); background: var(--amber-bg); color: #fde68a; }
.chip.chip-green { border-color: var(--green); background: var(--green-bg); color: #a7f3d0; }
.btn, .nav-link {
  display: inline-flex;
  align-items: center;
  padding: 4px 10px;
  border-radius: 6px;
  border: 1px solid #334155;
  background: #1e293b;
  color: #e2e8f0;
  font-size: 0.75rem;
  font-weight: 600;
  text-decoration: none;
  cursor: pointer;
}
.btn:hover, .nav-link:hover { background: #334155; }
.btn.paused { border-color: var(--amber); background: var(--amber-bg); color: #fde68a; }
.error-banner {
  display: none;
  margin: 10px 16px 0;
  padding: 8px 12px;
  border-radius: 8px;
  border: 1px solid var(--red);
  background: var(--red-bg);
  color: #fecaca;
  font-size: 0.82rem;
  font-weight: 600;
}
.error-banner.visible { display: block; }
.hud-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  padding: 12px 16px 20px;
  transition: opacity 0.2s ease, filter 0.2s ease;
}
.hud-grid.disconnected {
  opacity: 0.45;
  filter: grayscale(0.35);
}
@media (max-width: 1439px) {
  .hud-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}
@media (max-width: 767px) {
  .hud-grid { grid-template-columns: minmax(0, 1fr); }
}
.box {
  display: flex;
  flex-direction: column;
  gap: 8px;
  min-width: 0;
  min-height: 290px;
  padding: 12px;
  border-radius: 10px;
  border: 1px solid var(--slate);
  background: var(--slate-bg);
  cursor: pointer;
  transition: transform 0.12s ease, box-shadow 0.12s ease;
}
.box:hover, .box:focus-visible {
  transform: translateY(-1px);
  outline: none;
  box-shadow: 0 6px 20px rgba(0, 0, 0, 0.45);
}
.box.st-RED {
  border-color: var(--red);
  background: var(--red-bg);
  box-shadow: 0 0 0 1px rgba(239, 68, 68, 0.25);
}
.box.st-AMBER { border-color: var(--amber); background: var(--amber-bg); }
.box.st-GREEN { border-color: var(--green); background: var(--green-bg); }
.box.st-SLATE { border-color: var(--slate); background: var(--slate-bg); }
.box-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 8px;
}
.box-title-wrap { min-width: 0; }
.box-kicker {
  font-family: var(--mono);
  font-size: 0.68rem;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.box-title {
  margin: 2px 0 0;
  font-size: 0.92rem;
  font-weight: 700;
  color: #f8fafc;
  line-height: 1.25;
}
.badge {
  flex-shrink: 0;
  padding: 2px 8px;
  border-radius: 999px;
  font-family: var(--mono);
  font-size: 0.68rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  border: 1px solid transparent;
}
.badge.st-RED { background: #7f1d1d; border-color: var(--red); color: #fecaca; animation: pulse-red 1.8s infinite; }
.badge.st-AMBER { background: #78350f; border-color: var(--amber); color: #fde68a; }
.badge.st-GREEN { background: #064e3b; border-color: var(--green); color: #a7f3d0; }
.badge.st-SLATE { background: #1e293b; border-color: var(--slate); color: #cbd5e1; }
.callout {
  padding: 7px 9px;
  border-radius: 7px;
  font-size: 0.76rem;
  line-height: 1.35;
}
.callout.st-RED {
  background: rgba(127, 29, 29, 0.55);
  border: 1px solid rgba(239, 68, 68, 0.6);
  color: #fee2e2;
}
.callout.st-AMBER {
  background: rgba(120, 53, 15, 0.45);
  border: 1px solid rgba(245, 158, 11, 0.55);
  color: #fef3c7;
}
.callout-hdr {
  font-family: var(--mono);
  font-size: 0.67rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  margin-bottom: 3px;
}
.callout ul { margin: 0; padding-left: 15px; }
.callout li { margin: 2px 0; word-break: break-word; }
.box-body {
  display: flex;
  flex-direction: column;
  gap: 6px;
  flex: 1;
  font-size: 0.77rem;
  min-width: 0;
}
.box-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding-top: 6px;
  border-top: 1px solid rgba(148, 163, 184, 0.16);
  font-family: var(--mono);
  font-size: 0.7rem;
  color: var(--muted);
}
.pill-row { display: flex; flex-wrap: wrap; gap: 5px; }
.mini-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 7px;
  border-radius: 5px;
  font-family: var(--mono);
  font-size: 0.7rem;
  border: 1px solid var(--border);
  background: rgba(15, 23, 42, 0.75);
  color: #e2e8f0;
}
.mini-pill.st-RED { border-color: var(--red); background: rgba(127, 29, 29, 0.55); color: #fecaca; }
.mini-pill.st-AMBER { border-color: var(--amber); background: rgba(120, 53, 15, 0.45); color: #fde68a; }
.mini-pill.st-GREEN { border-color: var(--green); background: rgba(6, 78, 59, 0.45); color: #a7f3d0; }
.mini-pill.st-SLATE { border-color: var(--slate); background: rgba(30, 41, 59, 0.75); color: #cbd5e1; }
.kv-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 5px;
}
.kv-grid.cols-3 { grid-template-columns: repeat(3, minmax(0, 1fr)); }
.kv {
  padding: 5px 7px;
  border-radius: 6px;
  background: rgba(11, 15, 23, 0.55);
  border: 1px solid rgba(148, 163, 184, 0.14);
  min-width: 0;
}
.kv-k {
  font-size: 0.65rem;
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 0.03em;
}
.kv-v {
  font-family: var(--mono);
  font-size: 0.78rem;
  font-weight: 700;
  font-variant-numeric: tabular-nums;
  color: #f8fafc;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.kv-v.muted-na { color: #94a3b8; }
.mini-table {
  width: 100%;
  border-collapse: collapse;
  font-family: var(--mono);
  font-size: 0.71rem;
  font-variant-numeric: tabular-nums;
}
.mini-table th, .mini-table td {
  padding: 3px 4px;
  border-bottom: 1px solid rgba(148, 163, 184, 0.14);
  text-align: left;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 120px;
}
.mini-table th { color: var(--muted); font-weight: 600; font-size: 0.65rem; text-transform: uppercase; }
.meter-wrap { display: flex; flex-direction: column; gap: 3px; }
.meter-head {
  display: flex;
  justify-content: space-between;
  font-family: var(--mono);
  font-size: 0.72rem;
}
.meter-track {
  height: 7px;
  border-radius: 999px;
  background: rgba(15, 23, 42, 0.85);
  overflow: hidden;
}
.meter-fill { height: 100%; border-radius: 999px; transition: width 0.25s ease; }
.meter-fill.st-GREEN { background: var(--green); }
.meter-fill.st-AMBER { background: var(--amber); }
.meter-fill.st-RED { background: var(--red); }
.meter-fill.st-SLATE { background: var(--slate); }
.spark-svg {
  width: 100%;
  height: 44px;
  display: block;
  border-radius: 6px;
  background: rgba(11, 15, 23, 0.6);
  border: 1px solid rgba(148, 163, 184, 0.14);
}
.muted-note { color: var(--muted); font-size: 0.74rem; }
.alert-line {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 4px 6px;
  border-radius: 5px;
  background: rgba(11, 15, 23, 0.55);
  font-size: 0.72rem;
}
.alert-line-txt {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
/* Slide-over Drill-Down Drawer */
.drawer-backdrop {
  position: fixed;
  inset: 0;
  background: rgba(2, 6, 23, 0.65);
  z-index: 40;
  display: none;
}
.drawer-backdrop.open { display: block; }
.drawer {
  position: fixed;
  top: 0;
  right: 0;
  width: min(560px, 94vw);
  height: 100vh;
  background: #0f172a;
  border-left: 1px solid #334155;
  z-index: 50;
  transform: translateX(100%);
  transition: transform 0.2s ease;
  display: flex;
  flex-direction: column;
}
.drawer.open { transform: translateX(0); }
.drawer-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 14px 16px;
  border-bottom: 1px solid var(--border);
}
.drawer-body {
  flex: 1;
  overflow-y: auto;
  padding: 14px 16px 24px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.drawer-section-title {
  font-family: var(--mono);
  font-size: 0.72rem;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--muted);
  margin: 0 0 6px;
}
.finding-card {
  padding: 10px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: #111827;
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.finding-card.is-active-crit { border-color: var(--red); background: var(--red-bg); }
.finding-card.is-active-warn { border-color: var(--amber); background: var(--amber-bg); }
.finding-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
  font-family: var(--mono);
  font-size: 0.7rem;
}
.finding-summary { font-size: 0.82rem; font-weight: 600; color: #f8fafc; word-break: break-word; }
.evidence-pre {
  margin: 0;
  padding: 8px;
  border-radius: 6px;
  background: #020617;
  border: 1px solid #1e293b;
  color: #cbd5e1;
  font-family: var(--mono);
  font-size: 0.7rem;
  white-space: pre-wrap;
  word-break: break-word;
  max-height: 220px;
  overflow: auto;
}
</style>
</head>
<body>
<header class="topbar">
  <div class="top-left">
    <span class="brand">Master Evaluator HUD</span>
    <span id="verdict-pill" class="verdict-pill st-SLATE">LOADING…</span>
    <span id="freshness-chip" class="chip">AWAITING SWEEP</span>
  </div>
  <div class="top-right">
    <span id="utc-clock" class="chip">--:--:-- UTC</span>
    <span id="sweep-chip" class="chip">SWEEP -- ms / 50 ms</span>
    <span id="rss-chip" class="chip">RAM -- MB / 150 MB</span>
    <button id="pause-btn" type="button" class="btn">Pause Live</button>
    <a class="nav-link" href="/tearsheet">Tearsheet</a>
    <a class="nav-link" href="/api/hud">JSON</a>
  </div>
</header>

<div id="error-banner" class="error-banner" role="alert"></div>

<main id="hud-grid" class="hud-grid" aria-live="polite"></main>

<div id="drawer-backdrop" class="drawer-backdrop"></div>
<aside id="drawer" class="drawer" aria-hidden="true">
  <div class="drawer-head">
    <div style="display:flex;align-items:center;gap:8px;min-width:0;">
      <strong id="drawer-title" style="font-size:0.95rem;">Inspector</strong>
      <span id="drawer-badge" class="badge st-SLATE">SLATE</span>
    </div>
    <button id="drawer-close" type="button" class="btn" aria-label="Close drawer">Close (ESC)</button>
  </div>
  <div id="drawer-body" class="drawer-body"></div>
</aside>

<script>
(function () {
  "use strict";
  const POLL_MS = 5000;
  let paused = false;
  let isDisconnected = false;
  let latestSnap = null;
  let snapReceivedLocalMs = 0;
  let snapServerAgeMs = 0;
  let openBoxId = null;

  const verdictPill = document.getElementById("verdict-pill");
  const freshnessChip = document.getElementById("freshness-chip");
  const utcClock = document.getElementById("utc-clock");
  const sweepChip = document.getElementById("sweep-chip");
  const rssChip = document.getElementById("rss-chip");
  const pauseBtn = document.getElementById("pause-btn");
  const errorBanner = document.getElementById("error-banner");
  const hudGrid = document.getElementById("hud-grid");
  const drawer = document.getElementById("drawer");
  const drawerBackdrop = document.getElementById("drawer-backdrop");
  const drawerTitle = document.getElementById("drawer-title");
  const drawerBadge = document.getElementById("drawer-badge");
  const drawerBody = document.getElementById("drawer-body");
  const drawerClose = document.getElementById("drawer-close");

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function statusClass(st) {
    const u = String(st || "SLATE").toUpperCase();
    if (u === "RED" || u === "AMBER" || u === "GREEN" || u === "SLATE") return "st-" + u;
    return "st-SLATE";
  }

  function fmtNum(v, dec) {
    if (typeof v !== "number" || !Number.isFinite(v)) return "N/A";
    return v.toFixed(dec);
  }

  function fmtOptPct(v, dec) {
    if (typeof v !== "number" || !Number.isFinite(v)) return "N/A";
    return v.toFixed(dec) + "%";
  }

  function fmtAge(sec) {
    if (typeof sec !== "number" || !Number.isFinite(sec) || sec < 0) return "--";
    if (sec < 60) return Math.floor(sec) + "s";
    if (sec < 3600) return Math.floor(sec / 60) + "m " + Math.floor(sec % 60) + "s";
    return Math.floor(sec / 3600) + "h " + Math.floor((sec % 3600) / 60) + "m";
  }

  function kv(label, value, isNa) {
    const d = el("div", "kv");
    d.appendChild(el("div", "kv-k", label));
    d.appendChild(el("div", isNa ? "kv-v muted-na" : "kv-v", value));
    return d;
  }

  function makeTable(headers, rows) {
    const tbl = el("table", "mini-table");
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    headers.forEach((h) => hr.appendChild(el("th", "", h)));
    thead.appendChild(hr);
    tbl.appendChild(thead);
    const tbody = document.createElement("tbody");
    rows.forEach((r) => {
      const tr = document.createElement("tr");
      r.forEach((cell) => {
        const td = document.createElement("td");
        if (cell && typeof cell === "object" && cell.nodeType === 1) {
          td.appendChild(cell);
        } else {
          td.textContent = cell === undefined || cell === null ? "--" : String(cell);
        }
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    tbl.appendChild(tbody);
    return tbl;
  }

  function finiteNum(v) {
    return typeof v === "number" && Number.isFinite(v) ? v : null;
  }

  function medianOf(arr) {
    const nums = arr.filter((x) => typeof x === "number" && Number.isFinite(x)).sort((a, b) => a - b);
    if (nums.length === 0) return null;
    const mid = Math.floor(nums.length / 2);
    return nums.length % 2 === 1 ? nums[mid] : (nums[mid - 1] + nums[mid]) / 2;
  }

  function fmtMfeMae(mfe, mae) {
    if (mfe === null && mae === null) return "N/A";
    const a = mfe !== null ? (mfe >= 0 ? "+" : "") + fmtNum(mfe, 1) : "N/A";
    const b = mae !== null ? fmtNum(mae, 1) : "N/A";
    return a + " / " + b;
  }

  function updateClock() {
    const now = new Date();
    const hh = String(now.getUTCHours()).padStart(2, "0");
    const mm = String(now.getUTCMinutes()).padStart(2, "0");
    const ss = String(now.getUTCSeconds()).padStart(2, "0");
    utcClock.textContent = hh + ":" + mm + ":" + ss + " UTC";

    if (isDisconnected) {
      freshnessChip.className = "chip chip-red";
      freshnessChip.textContent = "DISCONNECTED";
      return;
    }

    if (latestSnap && latestSnap.last_sweep_ms > 0) {
      const elapsedSinceRxMs = Math.max(0, Date.now() - snapReceivedLocalMs);
      const ageSec = Math.max(0, Math.floor((snapServerAgeMs + elapsedSinceRxMs) / 1000));
      const isStale = ageSec > 30;
      const chipLabel = isStale ? "STALE" : (paused ? "PAUSED" : "LIVE");
      freshnessChip.textContent = chipLabel + " \u2022 " + ageSec + "s ago";
      freshnessChip.className = "chip " + (isStale ? "chip-red" : paused ? "chip-amber" : "chip-green");
    }
  }

  function renderSparkline(values, budget) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", "0 0 240 44");
    svg.setAttribute("class", "spark-svg");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Sweep latency sparkline");

    const clean = (Array.isArray(values) ? values : []).filter((v) => typeof v === "number" && Number.isFinite(v) && v >= 0);
    if (clean.length === 0) {
      const txt = document.createElementNS(ns, "text");
      txt.setAttribute("x", "120");
      txt.setAttribute("y", "25");
      txt.setAttribute("text-anchor", "middle");
      txt.setAttribute("fill", "#64748b");
      txt.setAttribute("font-size", "10");
      txt.textContent = "No sweep history yet";
      svg.appendChild(txt);
      return svg;
    }
    const maxV = Math.max(budget || 50, ...clean, 1);
    const bY = 40 - (Math.min(budget || 50, maxV) / maxV) * 34;
    const budgetLine = document.createElementNS(ns, "line");
    budgetLine.setAttribute("x1", "4");
    budgetLine.setAttribute("x2", "236");
    budgetLine.setAttribute("y1", bY.toFixed(1));
    budgetLine.setAttribute("y2", bY.toFixed(1));
    budgetLine.setAttribute("stroke", "#ef4444");
    budgetLine.setAttribute("stroke-dasharray", "3 3");
    budgetLine.setAttribute("stroke-width", "1");
    svg.appendChild(budgetLine);

    const pts = clean.map((v, i) => {
      const x = clean.length === 1 ? 120 : 4 + (i / (clean.length - 1)) * 232;
      const y = 40 - (v / maxV) * 34;
      return x.toFixed(1) + "," + y.toFixed(1);
    });
    const poly = document.createElementNS(ns, "polyline");
    poly.setAttribute("fill", "none");
    poly.setAttribute("stroke", "#38bdf8");
    poly.setAttribute("stroke-width", "1.8");
    poly.setAttribute("points", pts.join(" "));
    svg.appendChild(poly);
    return svg;
  }

  function renderBoxContent(box, snap) {
    const body = el("div", "box-body");
    const m = box.metrics && typeof box.metrics === "object" ? box.metrics : {};

    if (box.id === "overview") {
      const evs = Array.isArray(m.evaluators) ? m.evaluators : [];
      if (evs.length === 0) {
        body.appendChild(el("div", "muted-note", "No evaluator sweeps recorded yet."));
      } else {
        const rows = evs.map((ev) => [
          el("span", "mini-pill " + statusClass(ev.hud_status), ev.name || "eval"),
          fmtNum(ev.sweep_latency_ms, 1) + " ms",
          String(ev.active_critical || 0) + "C / " + String(ev.active_warn || 0) + "W",
        ]);
        body.appendChild(makeTable(["Brick", "Latency", "Active"], rows));
      }
      const kvs = el("div", "kv-grid cols-3");
      kvs.appendChild(kv("Crit", String(snap.active_critical_count)));
      kvs.appendChild(kv("Warn", String(snap.active_warn_count)));
      kvs.appendChild(kv("24h Rows", String(snap.findings_24h_count)));
      body.appendChild(kvs);
      return body;
    }

    if (box.id === "spatial") {
      const syms = Array.isArray(m.symbols) ? m.symbols : [];
      if (syms.length === 0) {
        body.appendChild(el("div", "muted-note", "No spatial ground-truth symbols loaded."));
        return body;
      }
      syms.slice(0, 3).forEach((s) => {
        const line = el("div", "kv");
        const top = el("div", "kv-k", (s.symbol || "?") + " \u2022 spot " + fmtNum(s.spot, 1) + " \u2022 ATR15 " + fmtNum(s.atr15, 1));
        line.appendChild(top);
        const wa = s.nearest_wall_above ? "+" + fmtNum(s.nearest_wall_above.dist_pts, 1) + "pt" : "N/A";
        const wb = s.nearest_wall_below ? "-" + fmtNum(s.nearest_wall_below.dist_pts, 1) + "pt" : "N/A";
        line.appendChild(el("div", "kv-v", "Walls: " + wa + " / " + wb));
        const doors = Array.isArray(s.doors) ? s.doors : [];
        if (doors.length > 0) {
          const pr = el("div", "pill-row");
          pr.style.marginTop = "4px";
          doors.forEach((d) => {
            pr.appendChild(el("span", "mini-pill " + statusClass(d.status), (d.name || "door") + ":" + (d.status || "SLATE")));
          });
          line.appendChild(pr);
        }
        body.appendChild(line);
      });
      return body;
    }

    if (box.id === "rosetta") {
      let syms = [];
      if (Array.isArray(m.symbols)) {
        syms = m.symbols;
      } else if (m.symbols && typeof m.symbols === "object") {
        syms = Object.keys(m.symbols).map((symKey) => {
          const v = m.symbols[symKey];
          return Object.assign({ symbol: symKey }, v && typeof v === "object" ? v : {});
        });
      }

      let zonesTotal = finiteNum(m.zones);
      let computedZones = 0;
      let brierSum = 0;
      let brierN = 0;
      let roleRight = 0;
      let roleResolved = 0;
      let rolePctSum = 0;
      let rolePctCount = 0;
      let maxPending = null;
      let anySymData = false;

      const tableRows = [];
      syms.forEach((s) => {
        const snapObj = s.latest_snapshot && typeof s.latest_snapshot === "object" ? s.latest_snapshot : null;
        const bufSnaps = finiteNum(s.buffered_snapshots) || 0;
        const zc = finiteNum(s.zone_count) !== null ? s.zone_count : (snapObj && finiteNum(snapObj.zone_count) !== null ? snapObj.zone_count : 0);
        computedZones += zc;

        const deltaRaw = s.delta_dir !== undefined && s.delta_dir !== null
          ? s.delta_dir
          : (s.delta !== undefined && s.delta !== null ? s.delta : (snapObj ? snapObj.delta_dir : null));
        const deltaStr = typeof deltaRaw === "number" && Number.isFinite(deltaRaw)
          ? (deltaRaw > 0 ? "+1" : deltaRaw < 0 ? "-1" : "0")
          : (deltaRaw !== null && deltaRaw !== undefined && String(deltaRaw).trim() !== "" ? String(deltaRaw) : "--");
        const ladderRaw = s.ladder_state || s.ladder || (snapObj && snapObj.ladder_state) || "";
        const ladderStr = String(ladderRaw).trim() !== "" ? String(ladderRaw) : "--";

        const flipPts = finiteNum(s.flip_lag_pts);
        let flipBars = finiteNum(s.flip_lag_bars);
        if (flipBars === null && s.zone_polarity_lags && typeof s.zone_polarity_lags === "object") {
          const lagVals = Object.values(s.zone_polarity_lags).filter((x) => typeof x === "number" && Number.isFinite(x));
          if (lagVals.length > 0) flipBars = Math.max(...lagVals);
        }
        let flipCell = "N/A";
        if (flipPts !== null && flipBars !== null) {
          flipCell = fmtNum(flipPts, 1) + "pt/" + Math.round(flipBars) + "b";
        } else if (flipPts !== null) {
          flipCell = fmtNum(flipPts, 1) + "pt";
        } else if (flipBars !== null) {
          flipCell = Math.round(flipBars) + "b";
        }

        if (bufSnaps > 0 || snapObj !== null || zc > 0 || deltaStr !== "--" || ladderStr !== "--") {
          anySymData = true;
          tableRows.push([s.symbol || "?", deltaStr, ladderStr, flipCell]);
        }

        if (s.journey_brier && typeof s.journey_brier === "object") {
          const b = finiteNum(s.journey_brier.brier);
          const n = finiteNum(s.journey_brier.n);
          if (b !== null && n !== null && n > 0) {
            brierSum += b * n;
            brierN += n;
          }
        } else if (finiteNum(s.journey_brier) !== null) {
          brierSum += s.journey_brier;
          brierN += 1;
        }

        if (s.role_accuracy && typeof s.role_accuracy === "object") {
          const r = finiteNum(s.role_accuracy.right) !== null ? s.role_accuracy.right : finiteNum(s.role_accuracy.correct);
          const res = finiteNum(s.role_accuracy.resolved) !== null ? s.role_accuracy.resolved : finiteNum(s.role_accuracy.total);
          if (r !== null && res !== null && res > 0) {
            roleRight += r;
            roleResolved += res;
          } else {
            const pct = finiteNum(s.role_accuracy.accuracy_pct) !== null ? s.role_accuracy.accuracy_pct : finiteNum(s.role_accuracy.pct);
            if (pct !== null) {
              rolePctSum += pct;
              rolePctCount += 1;
            }
          }
        }

        const mp = finiteNum(s.max_pending_role_bars);
        if (mp !== null) {
          maxPending = maxPending === null ? mp : Math.max(maxPending, mp);
        }
      });

      if (tableRows.length > 0) {
        body.appendChild(makeTable(["Sym", "Delta", "Ladder", "FlipLag"], tableRows.slice(0, 4)));
      } else {
        const displayZones = zonesTotal !== null ? zonesTotal : computedZones;
        body.appendChild(el("div", "muted-note", anySymData || displayZones > 0 ? "Zones: " + displayZones : "No Rosetta snapshots loaded."));
      }

      const brierVal = finiteNum(m.brier_score) !== null ? m.brier_score : (brierN > 0 ? brierSum / brierN : null);
      const roleAccVal = finiteNum(m.role_accuracy_pct) !== null
        ? m.role_accuracy_pct
        : (roleResolved > 0 ? (roleRight / roleResolved) * 100.0 : (rolePctCount > 0 ? rolePctSum / rolePctCount : null));
      const pendingBarsVal = finiteNum(m.max_pending_role_bars) !== null ? m.max_pending_role_bars : maxPending;

      const kvs = el("div", "kv-grid cols-3");
      kvs.appendChild(kv("Brier", brierVal !== null ? fmtNum(brierVal, 3) : "N/A", brierVal === null));
      kvs.appendChild(kv("Role Acc", roleAccVal !== null ? fmtOptPct(roleAccVal, 1) : "N/A", roleAccVal === null));
      kvs.appendChild(kv("Pending Bars", pendingBarsVal !== null ? String(Math.round(pendingBarsVal)) : "N/A", pendingBarsVal === null));
      body.appendChild(kvs);
      return body;
    }

    if (box.id === "signals") {
      const recent = Array.isArray(m.recent_signals) ? m.recent_signals : (Array.isArray(m.recent) ? m.recent : []);
      const outcomes = Array.isArray(m.recent_outcomes) ? m.recent_outcomes : (Array.isArray(m.outcomes) ? m.outcomes : []);

      let totalSig = finiteNum(m.signals_24h);
      if (totalSig === null) totalSig = finiteNum(m.signals);
      if (totalSig === null) totalSig = finiteNum(m.recent_signals_count);
      if (totalSig === null && Array.isArray(m.recent_signals)) totalSig = m.recent_signals.length;
      let pendingSig = finiteNum(m.pending_count);
      if (pendingSig === null) pendingSig = finiteNum(m.pending);

      const sigFindings = Array.isArray(box.findings) ? box.findings : [];
      const hasSigData = box.status !== "SLATE" || totalSig !== null || pendingSig !== null || outcomes.length > 0 || recent.length > 0;
      const checkSigPill = (label, tokens, overrideCount) => {
        const matched = sigFindings.filter((f) => {
          if (!f.active) return false;
          const c = String(f.code || "").toUpperCase();
          return tokens.some((t) => c.includes(t));
        });
        const ov = finiteNum(overrideCount);
        const cnt = ov !== null ? Math.round(ov) : matched.length;
        const hasCrit = matched.some((f) => f.severity === "Critical");
        if (cnt > 0) {
          return el("span", "mini-pill " + (hasCrit || ov > 0 ? "st-RED" : "st-AMBER"), label + ": " + cnt);
        }
        return el("span", "mini-pill " + (hasSigData ? "st-GREEN" : "st-SLATE"), label + (hasSigData ? ": OK" : ": --"));
      };

      const checkRow = el("div", "pill-row");
      checkRow.appendChild(checkSigPill("Px Off-Mkt", ["OFF_MARKET", "OFF_MKT"], m.px_off_market_active));
      checkRow.appendChild(checkSigPill("Indicator", ["INDICATOR"], m.indicator_mismatch_active));
      checkRow.appendChild(checkSigPill("Wall Clear", ["WALL_OBSTRUCTED", "WALL"], m.wall_obstructed_active));
      body.appendChild(checkRow);

      const topKvs = el("div", "kv-grid");
      topKvs.appendChild(kv("Signals 24h", totalSig !== null ? String(Math.round(totalSig)) : "N/A", totalSig === null));
      topKvs.appendChild(kv("Pending", pendingSig !== null ? String(Math.round(pendingSig)) : "N/A", pendingSig === null));
      body.appendChild(topKvs);

      const mfe15 = finiteNum(m.median_mfe_15m_pts) !== null ? m.median_mfe_15m_pts : medianOf(outcomes.map((o) => finiteNum(o && o.mfe_15m_pts)));
      const mae15 = finiteNum(m.median_mae_15m_pts) !== null ? m.median_mae_15m_pts : medianOf(outcomes.map((o) => finiteNum(o && o.mae_15m_pts)));
      const mfe60 = finiteNum(m.median_mfe_60m_pts) !== null ? m.median_mfe_60m_pts : medianOf(outcomes.map((o) => finiteNum(o && o.mfe_60m_pts)));
      const mae60 = finiteNum(m.median_mae_60m_pts) !== null ? m.median_mae_60m_pts : medianOf(outcomes.map((o) => finiteNum(o && o.mae_60m_pts)));
      const mfe90 = finiteNum(m.median_mfe_90m_pts) !== null ? m.median_mfe_90m_pts : medianOf(outcomes.map((o) => finiteNum(o && o.mfe_90m_pts)));
      const mae90 = finiteNum(m.median_mae_90m_pts) !== null ? m.median_mae_90m_pts : medianOf(outcomes.map((o) => finiteNum(o && o.mae_90m_pts)));

      const hKvs = el("div", "kv-grid cols-3");
      hKvs.appendChild(kv("+15m MFE/MAE", fmtMfeMae(mfe15, mae15), mfe15 === null && mae15 === null));
      hKvs.appendChild(kv("+60m MFE/MAE", fmtMfeMae(mfe60, mae60), mfe60 === null && mae60 === null));
      hKvs.appendChild(kv("+90m MFE/MAE", fmtMfeMae(mfe90, mae90), mfe90 === null && mae90 === null));
      body.appendChild(hKvs);

      if (recent.length > 0) {
        const rows = recent.slice(0, 3).map((sig) => [
          sig.family || "--",
          sig.symbol || "--",
          sig.tf || "--",
          sig.side || "--",
        ]);
        body.appendChild(makeTable(["Family", "Sym", "TF", "Side"], rows));
      } else {
        body.appendChild(el("div", "muted-note", "No recent signals in window."));
      }
      return body;
    }

    if (box.id === "llm_tools") {
      const actors = Array.isArray(m.actors) ? m.actors : [];
      const activeBlind = (box.findings || []).filter((f) => f.active && String(f.code || "").toUpperCase().includes("BLIND_ACTION")).length;
      const blindCount = finiteNum(m.blind_actions_count) !== null ? Math.round(m.blind_actions_count) : activeBlind;
      const blindRow = el("div", "pill-row");
      const blindCls = blindCount > 0 ? "st-RED" : ((m.total_calls_24h || 0) > 0 ? "st-GREEN" : "st-SLATE");
      blindRow.appendChild(el("span", "mini-pill " + blindCls, "Blind Actions: " + blindCount));
      body.appendChild(blindRow);

      const kvs = el("div", "kv-grid cols-3");
      kvs.appendChild(kv("Calls 24h", String(m.total_calls_24h || 0)));
      kvs.appendChild(kv("Tools", String(m.total_tools || 0)));
      kvs.appendChild(kv("Unused", String(m.unused_tools_count || 0)));
      body.appendChild(kvs);
      if (actors.length > 0) {
        const rows = actors.slice(0, 4).map((a) => {
          const accNum = finiteNum(a.accuracy_pct);
          const accText = fmtOptPct(accNum, 1);
          const accCls = accNum === null
            ? "st-SLATE"
            : accNum < 70
              ? "st-RED"
              : accNum < 90
                ? "st-AMBER"
                : "st-GREEN";
          const accPill = el("span", "mini-pill " + accCls, accText);
          return [
            a.actor || "?",
            String(a.calls_24h || 0),
            accPill,
            fmtNum(a.p95_latency_ms, 0) + "ms",
            fmtNum(a.error_rate_pct, 1) + "%",
          ];
        });
        body.appendChild(makeTable(["Actor", "Calls", "Acc", "p95", "Err"], rows));
      } else {
        body.appendChild(el("div", "muted-note", "No tool telemetry recorded."));
      }
      return body;
    }

    if (box.id === "exec") {
      const sum = m.summary && typeof m.summary === "object" ? m.summary : {};
      const sc = m.scorecard && typeof m.scorecard === "object" ? m.scorecard : null;
      const execFindings = Array.isArray(box.findings) ? box.findings : [];
      const hasExec = (sc && sc.n > 0) || Object.keys(sum).length > 0;
      const countActiveCode = (token) => execFindings.filter((f) => f.active && String(f.code || "").toUpperCase().includes(token)).length;

      const pr = el("div", "pill-row");
      pr.appendChild(el("span", "mini-pill st-SLATE", m.manual_excluded !== false ? "Manual excluded" : "Manual included"));
      const sh = finiteNum(sum.self_hedge_active) !== null ? Math.round(sum.self_hedge_active) : countActiveCode("SELF_HEDGE");
      const sz = finiteNum(sum.same_zone_stack_active) !== null ? Math.round(sum.same_zone_stack_active) : countActiveCode("ZONE_STACK");
      const slip = finiteNum(sum.slippage_critical_active) !== null ? Math.round(sum.slippage_critical_active) : countActiveCode("SLIPPAGE");
      const bleed = finiteNum(sum.family_bleed_active) !== null ? Math.round(sum.family_bleed_active) : countActiveCode("FAMILY_BLEED");
      const bleedCrit = execFindings.some((f) => f.active && f.severity === "Critical" && String(f.code || "").toUpperCase().includes("BLEED"));

      const zeroCls = hasExec ? "st-GREEN" : "st-SLATE";
      pr.appendChild(el("span", "mini-pill " + (sh > 0 ? "st-RED" : zeroCls), "Self-Hedge:" + sh));
      pr.appendChild(el("span", "mini-pill " + (sz > 0 ? "st-AMBER" : zeroCls), "Zone Stack:" + sz));
      pr.appendChild(el("span", "mini-pill " + (slip > 0 ? "st-RED" : zeroCls), "Slippage:" + slip));
      pr.appendChild(el("span", "mini-pill " + (bleed > 0 ? (bleedCrit ? "st-RED" : "st-AMBER") : zeroCls), "Family Bleed:" + bleed));
      body.appendChild(pr);

      const hasTrades = Boolean(sc && sc.n > 0);
      const kvs = el("div", "kv-grid cols-3");
      kvs.appendChild(kv("Trades", sc ? String(sc.n) : "0"));
      kvs.appendChild(kv("Win Rate", hasTrades ? fmtNum(sc.win_rate * 100, 1) + "%" : "N/A", !hasTrades));
      kvs.appendChild(kv("Exp pts", hasTrades ? fmtNum(sc.expectancy_pts, 1) : "N/A", !hasTrades));
      kvs.appendChild(kv("PF / DSR", hasTrades ? fmtNum(sc.profit_factor, 2) + "/" + fmtNum(sc.dsr, 2) : "N/A", !hasTrades));
      kvs.appendChild(kv("MFE Cap", hasTrades ? fmtNum(sc.mfe_capture_ratio * 100, 0) + "%" : "N/A", !hasTrades));
      kvs.appendChild(kv("Max DD", hasTrades ? fmtNum(sc.max_dd_pts, 1) + "pt" : "N/A", !hasTrades));
      body.appendChild(kvs);

      const ciText = hasTrades && Array.isArray(sc.bootstrap_ci_95) && sc.bootstrap_ci_95.length === 2
        ? "[" + fmtNum(sc.bootstrap_ci_95[0], 1) + ", " + fmtNum(sc.bootstrap_ci_95[1], 1) + "]"
        : "N/A";
      const kvs2 = el("div", "kv-grid");
      kvs2.appendChild(kv("Bootstrap 95% CI", ciText, ciText === "N/A"));
      kvs2.appendChild(kv("Bootstrap p-val", hasTrades ? fmtNum(sc.bootstrap_p_val, 3) : "N/A", !hasTrades));
      body.appendChild(kvs2);

      const cf = sum.counterfactual && typeof sum.counterfactual === "object" ? sum.counterfactual : null;
      if (cf) {
        body.appendChild(el("div", "muted-note",
          "Filter Counterfactual: saved +" + fmtNum(cf.saved_pts, 1) + "pt / missed -" + fmtNum(cf.missed_pts, 1) + "pt (net " + fmtNum(cf.net_filter_edge_pts, 1) + "pt)"
        ));
      }
      return body;
    }

    if (box.id === "routing") {
      const sinks = Array.isArray(m.sinks) ? m.sinks : [];
      const sessions = Array.isArray(m.sessions) ? m.sessions : [];
      const guardRow = el("div", "pill-row");
      if (m.almanac_halted === true) {
        guardRow.appendChild(el("span", "mini-pill st-AMBER", "Almanac: HALTED"));
      } else if (m.almanac_halted === false || sinks.length > 0 || sessions.length > 0) {
        guardRow.appendChild(el("span", "mini-pill st-GREEN", "Almanac: CLEAR"));
      } else {
        guardRow.appendChild(el("span", "mini-pill st-SLATE", "Almanac: --"));
      }
      if (m.flood_active === true) {
        guardRow.appendChild(el("span", "mini-pill st-RED", "Flood: TRIPPED"));
      }
      body.appendChild(guardRow);

      if (sinks.length > 0) {
        const sp = el("div", "pill-row");
        sinks.forEach((s) => {
          sp.appendChild(el("span", "mini-pill " + statusClass(s.status), (s.name || "sink") + ":" + (s.status || "SLATE")));
        });
        body.appendChild(sp);
      }
      if (sessions.length > 0) {
        const sesRow = el("div", "pill-row");
        sessions.forEach((ses) => {
          const st = String(ses.state || "CLOSED").toUpperCase();
          const cls = st === "OPEN" ? "st-GREEN" : st === "HALTED" ? "st-AMBER" : "st-SLATE";
          sesRow.appendChild(el("span", "mini-pill " + cls, (ses.symbol || "?") + " " + st));
        });
        body.appendChild(sesRow);
      }
      const activeOnly = (box.findings || []).filter((f) => f.active);
      if (activeOnly.length === 0) {
        body.appendChild(el("div", "muted-note", "0 active unresolved alerts."));
      } else {
        activeOnly.slice(0, 3).forEach((f) => {
          const row = el("div", "alert-line");
          const sevCls = f.severity === "Critical" ? "st-RED" : "st-AMBER";
          row.appendChild(el("span", "mini-pill " + sevCls, f.code));
          row.appendChild(el("span", "alert-line-txt", f.summary));
          body.appendChild(row);
        });
      }
      return body;
    }

    if (box.id === "runtime") {
      const swBudget = Math.max(finiteNum(snap.sweep_budget_ms) || 50, 1);
      const swWarn = swBudget * 0.70;
      const sweepPct = Math.min(100, Math.max(0, (snap.sweep_ms / swBudget) * 100));
      const sweepSt = snap.sweep_ms > swBudget ? "st-RED" : snap.sweep_ms > swWarn ? "st-AMBER" : snap.last_sweep_ms === 0 ? "st-SLATE" : "st-GREEN";
      const m1 = el("div", "meter-wrap");
      const h1 = el("div", "meter-head");
      h1.appendChild(el("span", "", "Sweep Latency"));
      h1.appendChild(el("span", "", fmtNum(snap.sweep_ms, 1) + " / " + fmtNum(swBudget, 0) + " ms"));
      m1.appendChild(h1);
      const t1 = el("div", "meter-track");
      const f1 = el("div", "meter-fill " + sweepSt);
      f1.style.width = sweepPct.toFixed(1) + "%";
      t1.appendChild(f1);
      m1.appendChild(t1);
      body.appendChild(m1);

      body.appendChild(renderSparkline(snap.sweep_history_ms, swBudget));

      const rssBudget = Math.max(finiteNum(snap.rss_budget_mb) || 150, 1);
      const rssWarn = rssBudget * 0.80;
      const rssPct = Math.min(100, Math.max(0, (snap.rss_mb / rssBudget) * 100));
      const rssSt = snap.rss_mb > rssBudget ? "st-RED" : snap.rss_mb > rssWarn ? "st-AMBER" : snap.last_sweep_ms === 0 ? "st-SLATE" : "st-GREEN";
      const m2 = el("div", "meter-wrap");
      const h2 = el("div", "meter-head");
      h2.appendChild(el("span", "", "Daemon RAM (max " + fmtNum(snap.rss_max_mb, 0) + " MB)"));
      h2.appendChild(el("span", "", fmtNum(snap.rss_mb, 1) + " / " + fmtNum(rssBudget, 0) + " MB"));
      m2.appendChild(h2);
      const t2 = el("div", "meter-track");
      const f2 = el("div", "meter-fill " + rssSt);
      f2.style.width = rssPct.toFixed(1) + "%";
      t2.appendChild(f2);
      m2.appendChild(t2);
      body.appendChild(m2);

      const footPills = el("div", "pill-row");
      footPills.appendChild(el("span", "mini-pill " + (snap.zero_exec_authority ? "st-GREEN" : "st-RED"), snap.zero_exec_authority ? "ZERO EXEC / KILL AUTHORITY" : "EXEC ENABLED"));
      footPills.appendChild(el("span", "mini-pill st-SLATE", "UP " + fmtAge(snap.uptime_s)));
      body.appendChild(footPills);

      const links = el("div", "pill-row");
      ["/findings", "/scorecard", "/tools", "/rosetta", "/signals", "/tearsheet"].forEach((href) => {
        const a = el("a", "mini-pill st-SLATE", href);
        a.href = href;
        a.style.textDecoration = "none";
        a.addEventListener("click", (ev) => ev.stopPropagation());
        links.appendChild(a);
      });
      body.appendChild(links);
      return body;
    }

    if (box.id === "jack_infinity") {
      if (!m || Object.keys(m).length === 0) {
        body.appendChild(el("div", "muted-note", "Awaiting Jack Infinity telemetry."));
        return body;
      }
      const nq = m.nq && typeof m.nq === "object" ? m.nq : {};
      const dax = m.dax && typeof m.dax === "object" ? m.dax : {};
      const modelName = m.model || nq.model || dax.model || "gemini-4-hydrogen-high";
      const stake = finiteNum(m.jack_stake_gbp) !== null ? m.jack_stake_gbp : 0.01;
      const dailyPts = finiteNum(m.daily_pnl_pts) !== null ? m.daily_pnl_pts : 0.0;
      const goalPts = finiteNum(m.daily_target_pts) !== null ? m.daily_target_pts : 100.0;

      const kvs = el("div", "kv-grid cols-3");
      kvs.appendChild(kv("Brain", String(modelName).replace("gemini-4-", "")));
      kvs.appendChild(kv("Live Stake", "\u00a3" + fmtNum(stake, 2) + "/pt"));
      kvs.appendChild(kv("Day NQ+DAX", (dailyPts >= 0 ? "+" : "") + fmtNum(dailyPts, 1) + " / +" + fmtNum(goalPts, 0) + "pt"));
      body.appendChild(kvs);

      [["NQ", nq], ["DAX", dax]].forEach((pair) => {
        const sym = pair[0];
        const info = pair[1];
        const cw = Math.max(finiteNum(info.context_window) || 48000, 1);
        const tok = finiteNum(info.last_tokens) || 0;
        const pct = Math.min(100, Math.max(0, (tok / cw) * 100));
        const cmp = finiteNum(info.compactions) || 0;
        const mw = el("div", "meter-wrap");
        const mh = el("div", "meter-head");
        mh.appendChild(el("span", "", sym + " Context (cmp " + String(cmp) + ")"));
        mh.appendChild(el("span", "", String(tok) + " / " + String(cw) + " (" + pct.toFixed(0) + "%)"));
        mw.appendChild(mh);
        const mt = el("div", "meter-track");
        const mf = el("div", "meter-fill " + (pct >= 75 ? "st-AMBER" : "st-GREEN"));
        mf.style.width = pct.toFixed(1) + "%";
        mt.appendChild(mf);
        mw.appendChild(mt);
        body.appendChild(mw);
      });

      const pills = el("div", "pill-row");
      const rapOk = !!m.rap_8988_ok;
      pills.appendChild(el("span", "mini-pill " + (rapOk ? "st-GREEN" : "st-RED"), rapOk ? "RAP :8988 OK" : "RAP :8988 DOWN"));
      const fds = finiteNum(m.open_fds) || 0;
      pills.appendChild(el("span", "mini-pill " + (fds < 200 ? "st-GREEN" : fds < 500 ? "st-AMBER" : "st-RED"), "FDs " + String(fds)));
      pills.appendChild(el("span", "mini-pill " + (m.romeo_detached ? "st-GREEN" : "st-RED"), m.romeo_detached ? "ROMEO DETACHED" : "ROMEO CONFLICT"));
      if (m.profit_protect) {
        pills.appendChild(el("span", "mini-pill st-GREEN", "PROFIT-PROTECT (+100pt)"));
      }
      const qSrcs = Array.isArray(m.quarantined_sources) ? m.quarantined_sources : [];
      if (qSrcs.length > 0) {
        pills.appendChild(el("span", "mini-pill st-AMBER", "QUARANTINED: " + qSrcs.join(",")));
      }
      const pauses = Array.isArray(m.supervisor_pauses) ? m.supervisor_pauses : [];
      if (pauses.length > 0) {
        pills.appendChild(el("span", "mini-pill st-AMBER", "PAUSES: " + String(pauses.length)));
      }
      const openCalls = finiteNum(m.uncompleted_tool_calls) || 0;
      const turnAge = finiteNum(m.uncompleted_turn_age_s);
      const turnSt = (openCalls >= 10 || (turnAge !== null && turnAge >= 300)) ? "st-RED"
        : (openCalls >= 6 || (turnAge !== null && turnAge >= 180)) ? "st-AMBER" : "st-GREEN";
      const turnTxt = openCalls > 0
        ? ("IN TURN: " + String(openCalls) + (turnAge !== null ? " (" + String(Math.round(turnAge)) + "s)" : ""))
        : "TURN IDLE";
      pills.appendChild(el("span", "mini-pill " + turnSt, turnTxt));
      const capHits = finiteNum(m.tool_cap_hits_15m) || 0;
      if (capHits > 0) {
        pills.appendChild(el("span", "mini-pill " + (capHits >= 3 ? "st-RED" : "st-AMBER"), "CAP HITS 15m: " + String(capHits)));
      }
      const resets = finiteNum(m.worker_resets_15m) || 0;
      if (resets > 0) {
        pills.appendChild(el("span", "mini-pill " + (resets >= 3 ? "st-RED" : "st-AMBER"), "RESETS 15m: " + String(resets)));
      }
      body.appendChild(pills);
      return body;
    }

    if (box.id === "calypso") {
      renderCalypso(body, box, m);
      return body;
    }

    return body;
  }

  const CALYPSO_INPUTS = [
    "rosetta", "tlob80", "gx", "legsizer", "studs.1m", "studs.15m", "studs.atr14",
    "vix", "spatial_nq", "spatial_dax", "kornia", "coil", "carto"
  ];
  // Text marks keep each light readable without colour.
  const LIGHT_MARKS = { GREEN: "", AMBER: " !", RED: " \u2715", SLATE: " \u2013" };

  function renderCalypso(body, box, m) {
    const rows = Array.isArray(m.inputs) ? m.inputs : [];
    const model = m.model && typeof m.model === "object" ? m.model : {};
    const bridge = m.bridge && typeof m.bridge === "object" ? m.bridge : {};
    const ses = m.session && typeof m.session === "object" ? m.session : null;
    const num = (v, dec, unit) => (finiteNum(v) === null ? "N/A" : v.toFixed(dec) + (unit || ""));
    const txt = (v) => (v === undefined || v === null || v === "" ? "N/A" : String(v));
    const cell = (label, value) => kv(label, value, value === "N/A");

    if (rows.length === 0) {
      body.appendChild(el("div", "muted-note", m.error ? String(m.error) : "Awaiting EVAL.CALYPSO telemetry."));
    } else {
      body.appendChild(el("div", "muted-note", "Model " + txt(model.model_version)));
      const parity = el("div", "kv-grid cols-3");
      const nodes = finiteNum(model.active_nodes_nonzero);
      parity.appendChild(cell("Nodes live", nodes === null ? "N/A" : String(nodes) + "/20"));
      parity.appendChild(cell("Nodes t-varying", txt(model.active_nodes_t_varying)));
      parity.appendChild(cell("Ring depth", num(model.ring_depth_mins, 0, "m")));
      parity.appendChild(cell("Latency", num(model.latency_ms, 0, "ms")));
      parity.appendChild(cell("Sniper / gate", num(model.sniper_score, 3) + " / " + num(model.gate_score_min, 3)));
      parity.appendChild(cell("p take / exp R", num(model.p_take, 2) + " / " + num(model.exp_r, 2)));
      parity.appendChild(cell("p whip / spatial", num(model.p_whipsaw, 2) + " / " + num(model.spatial_p_whipsaw, 2)));
      parity.appendChild(cell("Rosetta move", txt(model.rosetta_move)));
      parity.appendChild(cell("Decision", txt(model.decision)));
      body.appendChild(parity);

      const pills = el("div", "pill-row");
      CALYPSO_INPUTS.forEach((id) => {
        const row = rows.find((r) => r && r.id === id) || {};
        const light = String(row.status || "SLATE").toUpperCase();
        const pill = el("span", "mini-pill " + statusClass(light), id + (LIGHT_MARKS[light] || ""));
        pill.title = light + ": " + txt(row.detail) + " (age " + fmtAge(row.age_s) + ")";
        pills.appendChild(pill);
      });
      body.appendChild(pills);
      if (ses) {
        const open = (v) => (v ? "open" : "closed");
        body.appendChild(el("div", "muted-note",
          "NQ " + open(ses.nq_open) + " \u2022 DAX " + open(ses.dax_open) + " \u2022 US cash " + open(ses.us_rth) +
          (ses.almanac_halted ? " \u2022 ALMANAC HALT" : "") + " \u2022 \u2013 = not expected live"));
      }

      const gate = el("div", "kv-grid cols-3");
      const ev = bridge.ev19m_unplugged;
      gate.appendChild(cell("EV-19.4M", ev === true ? "UNPLUGGED" : ev === false ? "PLUGGED" : "N/A"));
      gate.appendChild(cell("exp R floor", num(bridge.exp_r_floor, 2)));
      const trail = [model.sl_pts, model.mfe_activate_pts, model.mfe_trail_dist_pts]
        .map((v) => num(v, 0)).join("/");
      const exitWord = bridge.exit_ok === true ? " OK" : bridge.exit_ok === false ? " BAD" : " unconfirmed";
      gate.appendChild(cell("Exit sl/arm/trail", trail + exitWord));
      gate.appendChild(cell("Size \u00a3/pt (cap 0.05)", num(bridge.size_gbp_pt, 2)));
      gate.appendChild(cell("Executor size dial", num(bridge.dial_size_gbp_pt, 2)));
      gate.appendChild(cell("Emitted / vetoed", txt(bridge.emitted_count) + " / " + txt(bridge.vetoed_count)));
      body.appendChild(gate);
      body.appendChild(el("div", "muted-note", "Bridge exit " + txt(bridge.exit_mode) + " \u2022 last id " + txt(bridge.last_id)));
    }

    const active = (box.findings || []).filter((f) => f.active);
    if (active.length === 0) {
      body.appendChild(el("div", "muted-note", "0 active unresolved alerts."));
      return;
    }
    active.slice(0, 4).forEach((f) => {
      const line = el("div", "alert-line");
      line.appendChild(el("span", "mini-pill " + (f.severity === "Critical" ? "st-RED" : "st-AMBER"), f.code));
      const summary = el("span", "alert-line-txt", f.summary);
      summary.title = f.summary;
      line.appendChild(summary);
      body.appendChild(line);
    });
    if (active.length > 4) {
      body.appendChild(el("div", "muted-note", "+" + String(active.length - 4) + " more active in the drawer."));
    }
  }

  function renderDrawer(box) {
    if (!box) return;
    drawerTitle.textContent = "#" + box.index + " " + box.title;
    drawerBadge.textContent = box.badge;
    drawerBadge.className = "badge " + statusClass(box.status);
    drawerBody.textContent = "";

    if (Array.isArray(box.reasons) && box.reasons.length > 0) {
      const c = el("div", "callout " + statusClass(box.status));
      c.appendChild(el("div", "callout-hdr", box.status === "RED" ? "What's Broken" : "Active Warnings"));
      const ul = document.createElement("ul");
      box.reasons.forEach((r) => ul.appendChild(el("li", "", r)));
      c.appendChild(ul);
      drawerBody.appendChild(c);
    }

    const fSec = document.createElement("section");
    fSec.appendChild(el("h3", "drawer-section-title", "Findings (" + (box.findings ? box.findings.length : 0) + ")"));
    if (!box.findings || box.findings.length === 0) {
      fSec.appendChild(el("div", "muted-note", "No active or 24h findings for this subsystem."));
    } else {
      box.findings.forEach((f) => {
        const cardCls = f.active
          ? (f.severity === "Critical" ? "finding-card is-active-crit" : "finding-card is-active-warn")
          : "finding-card";
        const card = el("div", cardCls);
        const meta = el("div", "finding-meta");
        meta.appendChild(el("span", "mini-pill " + (f.active ? (f.severity === "Critical" ? "st-RED" : "st-AMBER") : "st-SLATE"), f.active ? "ACTIVE" : "24H HISTORY"));
        meta.appendChild(el("span", "mini-pill st-SLATE", f.severity));
        meta.appendChild(el("span", "mini-pill st-SLATE", f.code));
        if (f.symbol) meta.appendChild(el("span", "mini-pill st-SLATE", f.symbol));
        meta.appendChild(el("span", "muted-note", fmtAge(f.age_s) + " ago"));
        card.appendChild(meta);
        card.appendChild(el("div", "finding-summary", f.summary));
        card.appendChild(el("div", "muted-note",
          "entity=" + f.entity_id + " \u2022 expected=" + fmtNum(f.expected, 2) + " \u2022 observed=" + fmtNum(f.observed, 2) + " \u2022 delta=" + fmtNum(f.delta, 2)
        ));
        if (f.evidence && Object.keys(f.evidence).length > 0) {
          card.appendChild(el("pre", "evidence-pre", JSON.stringify(f.evidence, null, 2)));
        }
        fSec.appendChild(card);
      });
    }
    drawerBody.appendChild(fSec);

    const mSec = document.createElement("section");
    mSec.appendChild(el("h3", "drawer-section-title", "Raw Box Metrics"));
    mSec.appendChild(el("pre", "evidence-pre", JSON.stringify(box.metrics || {}, null, 2)));
    drawerBody.appendChild(mSec);
  }

  function openDrawer(boxId) {
    openBoxId = boxId;
    if (latestSnap) {
      const found = (latestSnap.boxes || []).find((b) => b.id === boxId);
      renderDrawer(found);
    }
    drawer.classList.add("open");
    drawer.setAttribute("aria-hidden", "false");
    drawerBackdrop.classList.add("open");
  }

  function closeDrawer() {
    openBoxId = null;
    drawer.classList.remove("open");
    drawer.setAttribute("aria-hidden", "true");
    drawerBackdrop.classList.remove("open");
  }

  function renderSnapshot(snap) {
    latestSnap = snap;
    isDisconnected = false;
    hudGrid.classList.remove("disconnected");
    snapReceivedLocalMs = Date.now();
    snapServerAgeMs = (typeof snap.ts_ms === "number" && typeof snap.last_sweep_ms === "number" && snap.last_sweep_ms > 0)
      ? Math.max(0, snap.ts_ms - snap.last_sweep_ms)
      : 0;

    verdictPill.textContent = snap.verdict_label || "UNKNOWN";
    verdictPill.className = "verdict-pill " + statusClass(snap.overall_status);

    const swBudget = Math.max(finiteNum(snap.sweep_budget_ms) || 50, 1);
    const swWarn = swBudget * 0.70;
    sweepChip.textContent = "SWEEP " + fmtNum(snap.sweep_ms, 1) + " ms / " + fmtNum(swBudget, 0) + " ms";
    sweepChip.className = "chip " + (snap.sweep_ms > swBudget ? "chip-red" : snap.sweep_ms > swWarn ? "chip-amber" : snap.last_sweep_ms > 0 ? "chip-green" : "");

    const rssBudget = Math.max(finiteNum(snap.rss_budget_mb) || 150, 1);
    const rssWarn = rssBudget * 0.80;
    rssChip.textContent = "RAM " + fmtNum(snap.rss_mb, 1) + " MB / " + fmtNum(rssBudget, 0) + " MB";
    rssChip.className = "chip " + (snap.rss_mb > rssBudget ? "chip-red" : snap.rss_mb > rssWarn ? "chip-amber" : snap.last_sweep_ms > 0 ? "chip-green" : "");

    updateClock();

    hudGrid.textContent = "";
    (snap.boxes || []).forEach((box) => {
      const card = el("article", "box " + statusClass(box.status));
      card.setAttribute("tabindex", "0");
      card.setAttribute("role", "button");
      card.setAttribute("data-box-id", box.id);
      card.setAttribute("aria-label", "Inspect " + box.title);

      const head = el("div", "box-head");
      const tw = el("div", "box-title-wrap");
      tw.appendChild(el("div", "box-kicker", "BOX " + box.index + " \u2022 " + box.subtitle));
      tw.appendChild(el("h2", "box-title", box.title));
      head.appendChild(tw);
      head.appendChild(el("span", "badge " + statusClass(box.status), box.badge));
      card.appendChild(head);

      if ((box.status === "RED" || box.status === "AMBER") && Array.isArray(box.reasons) && box.reasons.length > 0) {
        const c = el("div", "callout " + statusClass(box.status));
        c.appendChild(el("div", "callout-hdr", box.status === "RED" ? "What's Broken" : "Warning"));
        const ul = document.createElement("ul");
        box.reasons.slice(0, 3).forEach((r) => ul.appendChild(el("li", "", r)));
        c.appendChild(ul);
        card.appendChild(c);
      }

      card.appendChild(renderBoxContent(box, snap));

      const activeCnt = (box.findings || []).filter((f) => f.active).length;
      const foot = el("div", "box-foot");
      foot.appendChild(el("span", "", activeCnt + " active \u2022 " + (box.findings ? box.findings.length : 0) + " recent"));
      foot.appendChild(el("span", "", "Click to inspect \u2192"));
      card.appendChild(foot);

      card.addEventListener("click", () => openDrawer(box.id));
      card.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          openDrawer(box.id);
        }
      });

      hudGrid.appendChild(card);
    });

    if (openBoxId) {
      const openBox = (snap.boxes || []).find((b) => b.id === openBoxId);
      if (openBox) renderDrawer(openBox);
    }
  }

  async function pollHud() {
    if (paused) return;
    try {
      const resp = await fetch("/api/hud", { cache: "no-store" });
      if (!resp.ok) throw new Error("HTTP " + resp.status);
      const snap = await resp.json();
      errorBanner.classList.remove("visible");
      errorBanner.textContent = "";
      renderSnapshot(snap);
    } catch (err) {
      isDisconnected = true;
      errorBanner.textContent = "HUD telemetry disconnected: " + (err && err.message ? err.message : "fetch failed") + " (retrying every 5s)";
      errorBanner.classList.add("visible");
      verdictPill.textContent = "DISCONNECTED";
      verdictPill.className = "verdict-pill st-RED";
      freshnessChip.className = "chip chip-red";
      freshnessChip.textContent = "DISCONNECTED";
      hudGrid.classList.add("disconnected");
    }
  }

  pauseBtn.addEventListener("click", () => {
    paused = !paused;
    pauseBtn.textContent = paused ? "Resume Live" : "Pause Live";
    pauseBtn.classList.toggle("paused", paused);
    updateClock();
    if (!paused) pollHud();
  });
  drawerClose.addEventListener("click", closeDrawer);
  drawerBackdrop.addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && openBoxId) closeDrawer();
  });

  updateClock();
  setInterval(updateClock, 1000);
  pollHud();
  setInterval(pollHud, POLL_MS);
})();
</script>
</body>
</html>
"##;
