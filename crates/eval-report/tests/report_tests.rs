use std::sync::Arc;

use axum::body::Body;
use eval_core::{EvaluatorHealth, EvaluatorStatus, Finding, Severity};
use eval_report::{
    build_router, render_html_tearsheet, BrickScoreRow, ReportState, TearsheetData, ToolAccuracyRow,
};
use eval_stats::{compute_scorecard, TradeSample};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use tokio::sync::RwLock;
use tower::ServiceExt;

fn load_sample_trades() -> Vec<TradeSample> {
    let raw = include_str!("fixtures/sample_trades.csv");
    raw.lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let cols: Vec<&str> = line.split(',').collect();
            TradeSample {
                ts_ms: cols[0].parse().expect("ts_ms"),
                pnl_pts: cols[1].parse().expect("pnl_pts"),
                mfe_pts: cols[2].parse().expect("mfe_pts"),
                mae_pts: cols[3].parse().expect("mae_pts"),
                regime: None,
            }
        })
        .collect()
}

fn sample_tearsheet() -> TearsheetData {
    let trades = load_sample_trades();
    let scorecard = compute_scorecard(&trades, 3, 42);
    let mut equity = 0.0;
    let equity_curve = trades
        .iter()
        .map(|t| {
            equity += t.pnl_pts;
            (t.ts_ms, equity)
        })
        .collect();
    let excursion_points = trades
        .iter()
        .map(|t| (t.mfe_pts, t.mae_pts, t.pnl_pts > 0.0))
        .collect();

    TearsheetData {
        title: "NQ Desk <script>alert('xss')</script> & Report".to_owned(),
        scorecard,
        equity_curve,
        excursion_points,
        brick_contracts: vec![BrickScoreRow {
            name: "rosetta-ladder".to_owned(),
            status: "PASS".to_owned(),
            compliance_pct: 99.2,
            findings_24h: 1,
            notes: "Flip lag within <budget> & normal".to_owned(),
        }],
        tool_accuracy: vec![
            ToolAccuracyRow {
                actor: "desk-agent".to_owned(),
                tool_name: "query_levels".to_owned(),
                calls_24h: 140,
                accuracy_pct: Some(97.8),
                p95_latency_ms: 18.4,
                error_rate_pct: 0.7,
            },
            ToolAccuracyRow {
                actor: "desk-agent".to_owned(),
                tool_name: "unscored_tool".to_owned(),
                calls_24h: 12,
                accuracy_pct: None,
                p95_latency_ms: 9.2,
                error_rate_pct: 0.0,
            },
        ],
        rosetta_lag_pts: vec![1.2, 2.5, 3.8, 1.9, 6.4, 2.1, 4.0],
        findings: vec![Finding::new(
            "rosetta_eval",
            "FLIP_LAG_WARN",
            Severity::Warn,
            "NQ",
            "Z#20",
            "Unsafe <img src=x onerror=alert(1)> summary",
            5.0,
            6.4,
            "ROS-002",
            serde_json::json!({"lag": 6.4}),
            1_700_001_500_000,
        )],
    }
}

#[tokio::test]
async fn test_tearsheet_renders_svg_and_http_routes_return_200() {
    let tearsheet = sample_tearsheet();
    let html = render_html_tearsheet(&tearsheet);

    assert!(html.contains("<svg"), "expected inline SVG charts");
    assert!(
        html.contains("BrickContract"),
        "expected BrickContract section"
    );
    assert!(
        html.contains("Tool Accuracy"),
        "expected Tool Accuracy section"
    );
    assert!(
        html.contains("<td>97.8%</td>"),
        "expected formatted Some(accuracy_pct) cell"
    );
    assert!(
        html.contains("<td>N/A</td>"),
        "expected N/A cell when accuracy_pct is None"
    );
    assert!(
        !html.contains("<script src="),
        "external script tags are forbidden"
    );
    assert!(
        !html.contains("https://"),
        "external https CDN links are forbidden"
    );
    assert!(
        !html.contains("<script>alert('xss')</script>"),
        "title must be HTML-escaped"
    );
    assert!(
        !html.contains("<img src=x onerror=alert(1)>"),
        "finding summary must be HTML-escaped"
    );
    assert!(html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;"));

    let state = Arc::new(RwLock::new(ReportState {
        health: vec![EvaluatorHealth {
            name: "rosetta_eval".to_owned(),
            status: EvaluatorStatus::Healthy,
            last_sweep_ms: 1_700_001_500_000,
            sweep_latency_ms: 4.2,
            active_findings: 1,
            last_error: None,
        }],
        findings: tearsheet.findings.clone(),
        scorecard: Some(tearsheet.scorecard.clone()),
        tool_accuracy: tearsheet.tool_accuracy.clone(),
        rosetta_summary: serde_json::json!({"zones": 12}),
        signals_summary: serde_json::json!({"signals": 48}),
        tearsheet: Some(tearsheet),
    }));

    let app = build_router(Arc::clone(&state));
    for (route, expected_ct) in [
        ("/health", "application/json"),
        ("/findings", "application/json"),
        ("/scorecard", "application/json"),
        ("/tools", "application/json"),
        ("/rosetta", "application/json"),
        ("/signals", "application/json"),
        ("/tearsheet", "text/html"),
    ] {
        let req = Request::builder()
            .uri(route)
            .body(Body::empty())
            .expect("request");
        let resp = app.clone().oneshot(req).await.expect("response");
        assert_eq!(resp.status(), StatusCode::OK, "route {route} failed");
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ct.contains(expected_ct),
            "route {route} expected content-type containing {expected_ct}, got {ct}"
        );
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        assert!(!body.is_empty(), "route {route} returned empty body");
    }

    // Also verify placeholder HTML when tearsheet is None
    let empty_app = build_router(Arc::new(RwLock::new(ReportState::default())));
    let resp = empty_app
        .oneshot(
            Request::builder()
                .uri("/tearsheet")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    let html_none = String::from_utf8(body.to_vec()).expect("utf8");
    assert!(html_none.contains("<!DOCTYPE html>"));
}

#[test]
fn test_tearsheet_handles_empty_flat_and_non_finite_data() {
    let mut ts = sample_tearsheet();
    ts.equity_curve = vec![(1, 10.0), (2, 10.0)];
    ts.excursion_points = vec![(f64::NAN, 5.0, true)];
    ts.rosetta_lag_pts = vec![3.0, 3.0, f64::INFINITY];
    ts.brick_contracts[0].name = "<brick&1>".to_owned();
    ts.tool_accuracy[0].tool_name = "tool\"quote\"".to_owned();
    ts.tool_accuracy.push(ToolAccuracyRow {
        actor: "desk-agent".to_owned(),
        tool_name: "nan_acc_tool".to_owned(),
        calls_24h: 3,
        accuracy_pct: Some(f64::NAN),
        p95_latency_ms: 4.0,
        error_rate_pct: 0.0,
    });
    ts.tool_accuracy.push(ToolAccuracyRow {
        actor: "desk-agent".to_owned(),
        tool_name: "inf_acc_tool".to_owned(),
        calls_24h: 3,
        accuracy_pct: Some(f64::INFINITY),
        p95_latency_ms: 4.0,
        error_rate_pct: 0.0,
    });

    let html = render_html_tearsheet(&ts);
    assert_eq!(html.matches("<svg ").count(), 4);
    assert!(html.contains("&lt;brick&amp;1&gt;"));
    assert!(html.contains("tool&quot;quote&quot;"));
    assert!(!html.contains("NaN"));
    assert!(
        !html.contains("N/A%"),
        "non-finite accuracy must render N/A without %"
    );

    let empty = TearsheetData {
        title: "Empty".to_owned(),
        scorecard: compute_scorecard(&[], 1, 1),
        equity_curve: vec![],
        excursion_points: vec![],
        brick_contracts: vec![],
        tool_accuracy: vec![],
        rosetta_lag_pts: vec![],
        findings: vec![],
    };
    let empty_html = render_html_tearsheet(&empty);
    assert_eq!(empty_html.matches("<svg ").count(), 4);
    assert!(empty_html.contains("No BrickContract rows recorded."));
}

#[test]
fn test_rosetta_lag_histogram_scales_sub_one_point_distributions() {
    let mut ts = sample_tearsheet();
    ts.rosetta_lag_pts = vec![0.1, 0.2, 0.3, 0.4, 0.5];

    let html = render_html_tearsheet(&ts);
    let lag_marker = r#"aria-label="Rosetta Flip-Lag Histogram (pts)""#;
    let start = html.find(lag_marker).expect("histogram SVG present");
    let end = html[start..].find("</svg>").expect("closing svg tag") + start;
    let hist_svg = &html[start..end];

    let bar_count = hist_svg.matches(r##"fill="#a78bfa""##).count();
    assert_eq!(bar_count, 5, "expected 5 histogram bars, got: {hist_svg}");
    assert!(
        !hist_svg.contains(r#"height="0.00""#),
        "all 5 bins should be populated with non-zero height bars: {hist_svg}"
    );
}
