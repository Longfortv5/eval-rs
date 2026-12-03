//! Pure inline HTML5 and SVG tearsheet renderer with zero external assets.

use std::fmt::Write as _;

use eval_core::Severity;

use crate::{BrickScoreRow, TearsheetData, ToolAccuracyRow};

const SVG_WIDTH: f64 = 560.0;
const SVG_HEIGHT: f64 = 240.0;
const PAD_LEFT: f64 = 52.0;
const PAD_RIGHT: f64 = 18.0;
const PAD_TOP: f64 = 28.0;
const PAD_BOTTOM: f64 = 34.0;

/// Escapes HTML/XML special characters to prevent XSS in generated HTML and SVG.
fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn fmt_num(val: f64, decimals: usize) -> String {
    if val.is_finite() {
        format!("{val:.decimals$}")
    } else {
        "N/A".to_owned()
    }
}

fn svg_shell(title: &str, inner: &str) -> String {
    let escaped_title = escape_html(title);
    format!(
        r##"<svg viewBox="0 0 {SVG_WIDTH} {SVG_HEIGHT}" width="100%" height="240" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="{escaped_title}">
  <rect x="0" y="0" width="{SVG_WIDTH}" height="{SVG_HEIGHT}" rx="8" fill="#0f172a" stroke="#1e293b" />
  <text x="16" y="19" fill="#e2e8f0" font-size="12" font-weight="600" font-family="ui-monospace, SFMono-Regular, Menlo, monospace">{escaped_title}</text>
  {inner}
</svg>"##
    )
}

fn empty_chart(title: &str, message: &str) -> String {
    let escaped_msg = escape_html(message);
    let inner = format!(
        r##"<text x="{cx}" y="{cy}" text-anchor="middle" fill="#64748b" font-size="12" font-family="system-ui, sans-serif">{escaped_msg}</text>"##,
        cx = SVG_WIDTH / 2.0,
        cy = SVG_HEIGHT / 2.0 + 6.0,
    );
    svg_shell(title, &inner)
}

fn plot_bounds() -> (f64, f64, f64, f64) {
    let x0 = PAD_LEFT;
    let x1 = SVG_WIDTH - PAD_RIGHT;
    let y0 = PAD_TOP;
    let y1 = SVG_HEIGHT - PAD_BOTTOM;
    (x0, x1, y0, y1)
}

fn map_linear(val: f64, min_v: f64, max_v: f64, px_start: f64, px_end: f64) -> f64 {
    let span = (max_v - min_v).abs();
    if span <= f64::EPSILON {
        (px_start + px_end) * 0.5
    } else {
        px_start + ((val - min_v) / (max_v - min_v)) * (px_end - px_start)
    }
}

fn render_line_chart(
    title: &str,
    values: &[f64],
    stroke: &str,
    fill_rgba: &str,
    baseline_zero: bool,
) -> String {
    if values.is_empty() {
        return empty_chart(title, "No data available");
    }

    let (x0, x1, y0, y1) = plot_bounds();
    let mut min_y = values.iter().copied().fold(f64::INFINITY, f64::min);
    let mut max_y = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    if baseline_zero {
        min_y = min_y.min(0.0);
        max_y = max_y.max(0.0);
    }
    if (max_y - min_y).abs() <= 1e-9 {
        min_y -= 1.0;
        max_y += 1.0;
    }

    let n = values.len();
    let mut pts = String::new();
    let mut first_x = x0;
    let mut last_x = x0;
    for (i, &val) in values.iter().enumerate() {
        let px = if n == 1 {
            (x0 + x1) * 0.5
        } else {
            x0 + (i as f64 / (n - 1) as f64) * (x1 - x0)
        };
        let py = map_linear(val, min_y, max_y, y1, y0);
        if i == 0 {
            first_x = px;
        }
        last_x = px;
        let _ = write!(pts, "{px:.2},{py:.2} ");
    }

    let zero_y = map_linear(0.0_f64.clamp(min_y, max_y), min_y, max_y, y1, y0);
    let poly_area = format!("{first_x:.2},{zero_y:.2} {pts}{last_x:.2},{zero_y:.2}");

    let mut inner = String::new();
    let _ = write!(
        inner,
        r##"<line x1="{x0}" y1="{y0}" x2="{x0}" y2="{y1}" stroke="#334155" stroke-width="1" />
  <line x1="{x0}" y1="{y1}" x2="{x1}" y2="{y1}" stroke="#334155" stroke-width="1" />
  <line x1="{x0}" y1="{zero_y:.2}" x2="{x1}" y2="{zero_y:.2}" stroke="#475569" stroke-width="1" stroke-dasharray="4 4" />
  <polygon points="{poly_area}" fill="{fill_rgba}" />
  <polyline fill="none" stroke="{stroke}" stroke-width="2" points="{pts}" />
  <text x="{lbl_x}" y="{top_y}" text-anchor="end" fill="#94a3b8" font-size="10" font-family="ui-monospace, monospace">{max_lbl}</text>
  <text x="{lbl_x}" y="{bot_y}" text-anchor="end" fill="#94a3b8" font-size="10" font-family="ui-monospace, monospace">{min_lbl}</text>
  <text x="{x1}" y="{axis_lbl_y}" text-anchor="end" fill="#94a3b8" font-size="10" font-family="ui-monospace, monospace">n={n}</text>"##,
        lbl_x = x0 - 6.0,
        top_y = y0 + 8.0,
        bot_y = y1,
        max_lbl = fmt_num(max_y, 1),
        min_lbl = fmt_num(min_y, 1),
        axis_lbl_y = SVG_HEIGHT - 10.0,
    );

    svg_shell(title, &inner)
}

fn render_equity_svg(equity_curve: &[(i64, f64)]) -> String {
    let vals: Vec<f64> = equity_curve
        .iter()
        .map(|(_, y)| *y)
        .filter(|y| y.is_finite())
        .collect();
    render_line_chart(
        "Equity Curve (pts)",
        &vals,
        "#38bdf8",
        "rgba(56,189,248,0.14)",
        true,
    )
}

fn render_drawdown_svg(equity_curve: &[(i64, f64)]) -> String {
    let mut peak = f64::NEG_INFINITY;
    let mut drawdowns = Vec::with_capacity(equity_curve.len());
    for &(_, eq) in equity_curve {
        if !eq.is_finite() {
            continue;
        }
        if drawdowns.is_empty() {
            peak = eq.max(0.0);
        } else if eq > peak {
            peak = eq;
        }
        drawdowns.push((eq - peak).min(0.0));
    }
    render_line_chart(
        "Underwater Drawdown (pts)",
        &drawdowns,
        "#f87171",
        "rgba(248,113,113,0.18)",
        true,
    )
}

fn render_excursion_svg(points: &[(f64, f64, bool)]) -> String {
    let valid: Vec<(f64, f64, bool)> = points
        .iter()
        .copied()
        .filter(|(mfe, mae, _)| mfe.is_finite() && mae.is_finite())
        .collect();
    if valid.is_empty() {
        return empty_chart("MFE vs MAE Scatter (pts)", "No excursion points");
    }

    let (x0, x1, y0, y1) = plot_bounds();
    let max_mae = valid
        .iter()
        .map(|(_, mae, _)| mae.max(0.0))
        .fold(1.0_f64, f64::max);
    let max_mfe = valid
        .iter()
        .map(|(mfe, _, _)| mfe.max(0.0))
        .fold(1.0_f64, f64::max);
    let axis_max = max_mae.max(max_mfe);

    let diag_x1 = map_linear(0.0, 0.0, axis_max, x0, x1);
    let diag_y1 = map_linear(0.0, 0.0, axis_max, y1, y0);
    let diag_x2 = map_linear(axis_max, 0.0, axis_max, x0, x1);
    let diag_y2 = map_linear(axis_max, 0.0, axis_max, y1, y0);

    let mut inner = format!(
        r##"<line x1="{x0}" y1="{y0}" x2="{x0}" y2="{y1}" stroke="#334155" stroke-width="1" />
  <line x1="{x0}" y1="{y1}" x2="{x1}" y2="{y1}" stroke="#334155" stroke-width="1" />
  <line x1="{diag_x1:.2}" y1="{diag_y1:.2}" x2="{diag_x2:.2}" y2="{diag_y2:.2}" stroke="#475569" stroke-width="1" stroke-dasharray="4 4" />"##
    );

    for (mfe, mae, is_win) in valid {
        let cx = map_linear(mae.max(0.0), 0.0, axis_max, x0, x1);
        let cy = map_linear(mfe.max(0.0), 0.0, axis_max, y1, y0);
        let color = if is_win { "#34d399" } else { "#fb7185" };
        let _ = write!(
            inner,
            r##"<circle cx="{cx:.2}" cy="{cy:.2}" r="4" fill="{color}" fill-opacity="0.85"><title>MFE {mfe:.1} / MAE {mae:.1}</title></circle>"##
        );
    }

    let _ = write!(
        inner,
        r##"<text x="{lbl_x}" y="{top_y}" text-anchor="end" fill="#94a3b8" font-size="10" font-family="ui-monospace, monospace">{max_lbl}</text>
  <text x="{mid_x}" y="{axis_y}" text-anchor="middle" fill="#94a3b8" font-size="10" font-family="system-ui, sans-serif">MAE (pts) — green=win, red=loss</text>"##,
        lbl_x = x0 - 6.0,
        top_y = y0 + 8.0,
        max_lbl = fmt_num(axis_max, 1),
        mid_x = (x0 + x1) * 0.5,
        axis_y = SVG_HEIGHT - 10.0,
    );

    svg_shell("MFE vs MAE Scatter (pts)", &inner)
}

fn render_rosetta_lag_svg(lags: &[f64]) -> String {
    let valid: Vec<f64> = lags.iter().copied().filter(|v| v.is_finite()).collect();
    if valid.is_empty() {
        return empty_chart("Rosetta Flip-Lag Histogram (pts)", "No flip-lag samples");
    }

    let min_v = valid.iter().copied().fold(f64::INFINITY, f64::min);
    let max_v = valid.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let raw_span = max_v - min_v;
    let bins: usize = if raw_span.abs() <= 1e-9 {
        1
    } else {
        valid.len().clamp(4, 10)
    };
    let mut counts = vec![0usize; bins];

    for v in &valid {
        let idx = if bins == 1 {
            0
        } else {
            let span = max_v - min_v;
            let norm = ((v - min_v) / span).clamp(0.0, 0.999_999);
            (norm * bins as f64) as usize
        };
        counts[idx] += 1;
    }

    let max_count = counts.iter().copied().max().unwrap_or(1).max(1) as f64;
    let (x0, x1, y0, y1) = plot_bounds();
    let plot_w = x1 - x0;
    let plot_h = y1 - y0;
    let bar_slot = plot_w / bins as f64;
    let bar_w = (bar_slot - 4.0).max(4.0);

    let mut inner = format!(
        r##"<line x1="{x0}" y1="{y0}" x2="{x0}" y2="{y1}" stroke="#334155" stroke-width="1" />
  <line x1="{x0}" y1="{y1}" x2="{x1}" y2="{y1}" stroke="#334155" stroke-width="1" />"##
    );

    for (i, &count) in counts.iter().enumerate() {
        let h = (count as f64 / max_count) * plot_h;
        let bx = x0 + (i as f64) * bar_slot + 2.0;
        let by = y1 - h;
        let _ = write!(
            inner,
            r##"<rect x="{bx:.2}" y="{by:.2}" width="{bar_w:.2}" height="{h:.2}" rx="2" fill="#a78bfa" />"##
        );
        if count > 0 {
            let cx = bx + bar_w * 0.5;
            let ty = (by - 4.0).max(y0 + 8.0);
            let _ = write!(
                inner,
                r##"<text x="{cx:.2}" y="{ty:.2}" text-anchor="middle" fill="#cbd5e1" font-size="9" font-family="ui-monospace, monospace">{count}</text>"##
            );
        }
    }

    let _ = write!(
        inner,
        r##"<text x="{x0}" y="{axis_y}" text-anchor="start" fill="#94a3b8" font-size="10" font-family="ui-monospace, monospace">{min_lbl}</text>
  <text x="{x1}" y="{axis_y}" text-anchor="end" fill="#94a3b8" font-size="10" font-family="ui-monospace, monospace">{max_lbl} pts</text>"##,
        axis_y = SVG_HEIGHT - 10.0,
        min_lbl = fmt_num(min_v, 1),
        max_lbl = fmt_num(max_v, 1),
    );

    svg_shell("Rosetta Flip-Lag Histogram (pts)", &inner)
}

fn render_brick_rows(rows: &[BrickScoreRow]) -> String {
    if rows.is_empty() {
        return r#"<tr><td colspan="5" class="muted">No BrickContract rows recorded.</td></tr>"#
            .to_owned();
    }
    let mut out = String::new();
    for row in rows {
        let _ = write!(
            out,
            "<tr><td>{}</td><td><span class=\"badge\">{}</span></td><td>{}%</td><td>{}</td><td>{}</td></tr>",
            escape_html(&row.name),
            escape_html(&row.status),
            fmt_num(row.compliance_pct, 1),
            row.findings_24h,
            escape_html(&row.notes),
        );
    }
    out
}

fn render_tool_rows(rows: &[ToolAccuracyRow]) -> String {
    if rows.is_empty() {
        return r#"<tr><td colspan="6" class="muted">No tool telemetry recorded.</td></tr>"#
            .to_owned();
    }
    let mut out = String::new();
    for row in rows {
        let accuracy_cell = match row.accuracy_pct {
            Some(v) if v.is_finite() => format!("{}%", fmt_num(v, 1)),
            _ => "N/A".to_owned(),
        };
        let _ = write!(
            out,
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td>{} ms</td><td>{}%</td></tr>",
            escape_html(&row.actor),
            escape_html(&row.tool_name),
            row.calls_24h,
            accuracy_cell,
            fmt_num(row.p95_latency_ms, 1),
            fmt_num(row.error_rate_pct, 2),
        );
    }
    out
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Info => "INFO",
        Severity::Warn => "WARN",
        Severity::Critical => "CRITICAL",
    }
}

fn render_finding_rows(findings: &[eval_core::Finding]) -> String {
    if findings.is_empty() {
        return r#"<tr><td colspan="7" class="muted">No recent findings.</td></tr>"#.to_owned();
    }
    let mut out = String::new();
    for f in findings {
        let _ = write!(
            out,
            "<tr><td><span class=\"badge\">{sev}</span></td><td>{eval}</td><td><code>{code}</code></td><td>{sym}</td><td>{entity}</td><td>{clause}</td><td>{summary}</td></tr>",
            sev = severity_label(f.severity),
            eval = escape_html(&f.evaluator),
            code = escape_html(&f.code),
            sym = escape_html(&f.symbol),
            entity = escape_html(&f.entity_id),
            clause = escape_html(&f.contract_clause),
            summary = escape_html(&f.summary),
        );
    }
    out
}

const SHARED_CSS: &str = r#"
:root { color-scheme: dark; }
body { margin: 0; padding: 24px; background: #020617; color: #e2e8f0; font-family: system-ui, -apple-system, sans-serif; line-height: 1.45; }
.wrap { max-width: 1200px; margin: 0 auto; }
h1 { margin: 0 0 8px; font-size: 1.5rem; }
h2 { margin: 28px 0 12px; font-size: 1.1rem; color: #cbd5e1; border-bottom: 1px solid #1e293b; padding-bottom: 6px; }
.sub { color: #94a3b8; font-size: 0.9rem; margin-bottom: 20px; }
.kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin-bottom: 20px; }
.kpi { background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 10px 12px; }
.kpi .lbl { font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.04em; }
.kpi .val { font-size: 1.15rem; font-weight: 700; font-family: ui-monospace, monospace; margin-top: 2px; }
.charts { display: grid; grid-template-columns: repeat(auto-fit, minmax(460px, 1fr)); gap: 14px; }
table { width: 100%; border-collapse: collapse; background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; overflow: hidden; font-size: 0.88rem; }
th, td { text-align: left; padding: 9px 12px; border-bottom: 1px solid #1e293b; }
th { color: #94a3b8; font-weight: 600; background: #0b1220; }
.badge { display: inline-block; padding: 2px 7px; border-radius: 999px; background: #1e293b; color: #e2e8f0; font-size: 0.75rem; font-weight: 600; }
.muted { color: #64748b; text-align: center; }
code { font-family: ui-monospace, monospace; font-size: 0.85em; color: #7dd3fc; }
"#;

/// Renders a standalone HTML5 tearsheet with inline SVG charts and escaped tables.
pub fn render_html_tearsheet(data: &TearsheetData) -> String {
    let sc = &data.scorecard;
    let title = escape_html(&data.title);

    let eq_svg = render_equity_svg(&data.equity_curve);
    let dd_svg = render_drawdown_svg(&data.equity_curve);
    let exc_svg = render_excursion_svg(&data.excursion_points);
    let lag_svg = render_rosetta_lag_svg(&data.rosetta_lag_pts);

    let brick_rows = render_brick_rows(&data.brick_contracts);
    let tool_rows = render_tool_rows(&data.tool_accuracy);
    let finding_rows = render_finding_rows(&data.findings);

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{title}</title>
<style>{SHARED_CSS}</style>
</head>
<body>
<div class="wrap">
  <h1>{title}</h1>
  <div class="sub">Standalone offline evaluation tearsheet &middot; N={n} trades &middot; Trials={trials}</div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Win Rate</div><div class="val">{win_rate}%</div></div>
    <div class="kpi"><div class="lbl">Expectancy</div><div class="val">{expectancy} pts</div></div>
    <div class="kpi"><div class="lbl">Profit Factor</div><div class="val">{pf}</div></div>
    <div class="kpi"><div class="lbl">Sharpe / Sortino</div><div class="val">{sharpe} / {sortino}</div></div>
    <div class="kpi"><div class="lbl">Calmar / Max DD</div><div class="val">{calmar} / {max_dd}</div></div>
    <div class="kpi"><div class="lbl">MFE Capture</div><div class="val">{mfe_cap}%</div></div>
    <div class="kpi"><div class="lbl">Deflated Sharpe</div><div class="val">{dsr}</div></div>
    <div class="kpi"><div class="lbl">95% CI (p-val)</div><div class="val">[{ci_lo}, {ci_hi}] ({pval})</div></div>
  </div>

  <div class="charts">
    {eq_svg}
    {dd_svg}
    {exc_svg}
    {lag_svg}
  </div>

  <h2>BrickContract Verification</h2>
  <table>
    <thead><tr><th>Contract</th><th>Status</th><th>Compliance</th><th>Findings (24h)</th><th>Notes</th></tr></thead>
    <tbody>{brick_rows}</tbody>
  </table>

  <h2>Tool Accuracy Matrix</h2>
  <table>
    <thead><tr><th>Actor</th><th>Tool</th><th>Calls (24h)</th><th>Accuracy</th><th>p95 Latency</th><th>Error Rate</th></tr></thead>
    <tbody>{tool_rows}</tbody>
  </table>

  <h2>Recent Findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Evaluator</th><th>Code</th><th>Symbol</th><th>Entity</th><th>Clause</th><th>Summary</th></tr></thead>
    <tbody>{finding_rows}</tbody>
  </table>
</div>
</body>
</html>"#,
        n = sc.n,
        trials = sc.trial_count_n,
        win_rate = fmt_num(sc.win_rate * 100.0, 1),
        expectancy = fmt_num(sc.expectancy_pts, 2),
        pf = fmt_num(sc.profit_factor, 2),
        sharpe = fmt_num(sc.sharpe, 2),
        sortino = fmt_num(sc.sortino, 2),
        calmar = fmt_num(sc.calmar, 2),
        max_dd = fmt_num(sc.max_dd_pts, 1),
        mfe_cap = fmt_num(sc.mfe_capture_ratio * 100.0, 1),
        dsr = fmt_num(sc.dsr, 3),
        ci_lo = fmt_num(sc.bootstrap_ci_95.0, 2),
        ci_hi = fmt_num(sc.bootstrap_ci_95.1, 2),
        pval = fmt_num(sc.bootstrap_p_val, 3),
    )
}

/// Renders a clean standalone placeholder HTML page when no tearsheet is loaded yet.
pub(crate) fn render_placeholder_tearsheet() -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>eval-rs Tearsheet</title>
<style>{SHARED_CSS}</style>
</head>
<body>
<div class="wrap">
  <h1>eval-rs Tearsheet</h1>
  <div class="sub">No tearsheet snapshot is currently populated in ReportState.</div>
</div>
</body>
</html>"#
    )
}
