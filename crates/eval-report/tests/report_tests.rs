use std::sync::Arc;

use axum::body::Body;
use eval_core::{EvaluatorHealth, EvaluatorStatus, Finding, Severity};
use eval_report::{
    build_hud_snapshot, build_router, render_html_tearsheet, render_hud_html, BrickScoreRow,
    HudSnapshot, HudStatus, ReportState, TearsheetData, ToolAccuracyRow,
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
        ..ReportState::default()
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

#[tokio::test]
async fn test_hud_routes_return_200_with_security_headers_and_zero_external_assets() {
    let state = Arc::new(RwLock::new(ReportState {
        health: vec![
            EvaluatorHealth {
                name: "EVAL.SPATIAL".to_owned(),
                status: EvaluatorStatus::Healthy,
                last_sweep_ms: 1_700_000_000_000,
                sweep_latency_ms: 4.1,
                active_findings: 0,
                last_error: None,
            },
            EvaluatorHealth {
                name: "EVAL.ROSETTA".to_owned(),
                status: EvaluatorStatus::Healthy,
                last_sweep_ms: 1_700_000_000_000,
                sweep_latency_ms: 3.2,
                active_findings: 0,
                last_error: None,
            },
        ],
        spatial_summary: serde_json::json!({
            "symbols": [{"symbol": "NQ", "spot": 21000.0, "atr15": 18.0, "doors": [{"name": "chart_pos", "status": "GREEN"}]}]
        }),
        rosetta_summary: serde_json::json!({"zones": 8}),
        signals_summary: serde_json::json!({"signals_24h": 12, "pending_count": 1}),
        tool_accuracy: vec![ToolAccuracyRow {
            actor: "agent-a".to_owned(),
            tool_name: "read_state".to_owned(),
            calls_24h: 20,
            accuracy_pct: Some(95.0),
            p95_latency_ms: 14.0,
            error_rate_pct: 0.0,
        }],
        scorecard: Some(compute_scorecard(&load_sample_trades(), 1, 42)),
        alert_routing_summary: serde_json::json!({
            "sinks": [{"name": "alert-webhook", "status": "GREEN", "detail": "ok"}],
            "sessions": [{"symbol": "NQ", "state": "OPEN", "halted": false}],
            "almanac_halted": false,
            "flood_active": false
        }),
        runtime_summary: serde_json::json!({
            "ts_ms": 1_700_000_000_000_i64,
            "sweep_ms": 14.5,
            "sweep_budget_ms": 50.0,
            "sweep_history_ms": [12.0, 13.5, 14.5],
            "rss_mb": 34.0,
            "rss_budget_mb": 150.0,
            "rss_max_mb": 512.0,
            "uptime_s": 3600,
            "zero_exec_authority": true
        }),
        ..ReportState::default()
    }));

    let app = build_router(Arc::clone(&state));
    let expected_csp = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:";

    for route in ["/", "/hud"] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(route)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::OK, "route {route} failed");
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(
            resp.headers()
                .get("content-security-policy")
                .and_then(|v| v.to_str().ok()),
            Some(expected_csp)
        );
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        let html = String::from_utf8(body.to_vec()).expect("utf8");
        assert!(html.contains("<!DOCTYPE html>"));
        let without_svg_ns = html.replace("http://www.w3.org/2000/svg", "");
        assert!(
            !without_svg_ns.contains("https://"),
            "zero external https URLs"
        );
        assert!(
            !without_svg_ns.contains("http://"),
            "zero external http URLs"
        );
        assert!(
            !html.contains("innerHTML"),
            "HUD script must use safe DOM APIs instead of innerHTML"
        );
    }

    let api_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/hud")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(api_resp.status(), StatusCode::OK);
    assert_eq!(
        api_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        api_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let body = api_resp
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let snap: HudSnapshot = serde_json::from_slice(&body).expect("valid HudSnapshot JSON");
    assert_eq!(snap.boxes.len(), 8);
    assert_eq!(snap.overall_status, HudStatus::Green);
    assert_eq!(snap.verdict_label, "ALL 8 SYSTEMS HEALTHY");
    assert_eq!(snap.healthy_count, 8);
    assert_eq!(snap.broken_count, 0);
    assert_eq!(snap.warn_count, 0);

    // Verify all 7 legacy routes still return 200 OK alongside the new HUD routes.
    for route in [
        "/health",
        "/findings",
        "/scorecard",
        "/tools",
        "/rosetta",
        "/signals",
        "/tearsheet",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(route)
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(resp.status(), StatusCode::OK, "legacy route {route} failed");
    }
}

#[test]
fn test_hud_snapshot_traffic_lights_na_accuracy_and_serde_backcompat() {
    // 1. Old JSON lacking the 5 new fields must still deserialize cleanly via #[serde(default)].
    let legacy_json = r#"{
        "health": [],
        "findings": [],
        "scorecard": null,
        "tool_accuracy": [],
        "rosetta_summary": null,
        "signals_summary": null,
        "tearsheet": null
    }"#;
    let legacy_state: ReportState =
        serde_json::from_str(legacy_json).expect("legacy ReportState deserializes");
    let empty_snap = build_hud_snapshot(&legacy_state, 1_700_000_000_000);
    assert_eq!(empty_snap.overall_status, HudStatus::Slate);
    assert!(empty_snap
        .boxes
        .iter()
        .all(|b| b.status == HudStatus::Slate));

    // 2. RED on Critical/Unhealthy/sweep>50/rss>150/flood, AMBER on Warn/Degraded, SLATE on 0-call tool (accuracy_pct=null).
    let crit = Finding::new(
        "EVAL.SPATIAL",
        "WALL_BLIND",
        Severity::Critical,
        "DAX",
        "chart_pos",
        "Door blind to wall 2.0pt away",
        2.0,
        66.5,
        "SP-001",
        serde_json::json!({"dist_pts": 2.0}),
        1_700_000_000_000,
    );
    let warn = Finding::new(
        "EVAL.ROSETTA",
        "FLIP_LAG_WARN",
        Severity::Warn,
        "NQ",
        "Z#4",
        "Flip lag above soft budget",
        5.0,
        6.2,
        "ROS-002",
        serde_json::json!({"lag": 6.2}),
        1_700_000_005_000,
    );
    let state = ReportState {
        health: vec![
            EvaluatorHealth {
                name: "EVAL.SPATIAL".to_owned(),
                status: EvaluatorStatus::Healthy,
                last_sweep_ms: 1_700_000_010_000,
                sweep_latency_ms: 2.0,
                active_findings: 1,
                last_error: None,
            },
            EvaluatorHealth {
                name: "EVAL.ROSETTA".to_owned(),
                status: EvaluatorStatus::Degraded,
                last_sweep_ms: 1_700_000_010_000,
                sweep_latency_ms: 3.0,
                active_findings: 1,
                last_error: Some("transient cache miss".to_owned()),
            },
            EvaluatorHealth {
                name: "EVAL.EXEC".to_owned(),
                status: EvaluatorStatus::Unhealthy,
                last_sweep_ms: 1_700_000_010_000,
                sweep_latency_ms: 4.0,
                active_findings: 0,
                last_error: Some("upstream timeout".to_owned()),
            },
        ],
        active_findings: vec![crit.clone(), warn.clone()],
        findings: vec![crit, warn],
        tool_accuracy: vec![ToolAccuracyRow {
            actor: "agent-a".to_owned(),
            tool_name: "unused_tool".to_owned(),
            calls_24h: 0,
            accuracy_pct: None,
            p95_latency_ms: 0.0,
            error_rate_pct: 0.0,
        }],
        alert_routing_summary: serde_json::json!({
            "flood_active": true,
            "sinks": [{"name": "webhook", "status": "GREEN"}],
            "sessions": [{"symbol": "NQ", "state": "OPEN"}]
        }),
        runtime_summary: serde_json::json!({
            "ts_ms": 1_700_000_010_000_i64,
            "sweep_ms": 58.4,
            "rss_mb": 162.0,
            "uptime_s": 120
        }),
        ..ReportState::default()
    };

    let snap = build_hud_snapshot(&state, 1_700_000_020_000);
    assert_eq!(snap.overall_status, HudStatus::Red);
    assert!(snap.verdict_label.contains("BROKEN — ACTION NEEDED"));

    let by_id = |id: &str| snap.boxes.iter().find(|b| b.id == id).expect("box exists");
    assert_eq!(by_id("overview").status, HudStatus::Red);
    assert_eq!(by_id("spatial").status, HudStatus::Red);
    assert!(by_id("spatial").reasons[0].contains("Door blind to wall 2.0pt away"));
    assert_eq!(by_id("rosetta").status, HudStatus::Amber);
    assert_eq!(by_id("signals").status, HudStatus::Slate);
    assert_eq!(by_id("llm_tools").status, HudStatus::Slate);
    assert_eq!(by_id("llm_tools").badge, "N/A");
    assert!(
        by_id("llm_tools").metrics["tools"][0]["accuracy_pct"].is_null(),
        "0-call tool accuracy_pct must serialize as null (N/A), never 100%"
    );
    assert_eq!(by_id("exec").status, HudStatus::Red);
    assert_eq!(by_id("routing").status, HudStatus::Red);
    assert_eq!(by_id("runtime").status, HudStatus::Red);

    // Check AMBER thresholds on runtime (35 < sweep <= 50) & routing (almanac_halted).
    let amber_state = ReportState {
        alert_routing_summary: serde_json::json!({
            "almanac_halted": true,
            "almanac_reason": "Holiday close",
            "sinks": [{"name": "webhook", "status": "GREEN"}]
        }),
        runtime_summary: serde_json::json!({
            "ts_ms": 1_700_000_010_000_i64,
            "sweep_ms": 41.0,
            "rss_mb": 90.0
        }),
        ..ReportState::default()
    };
    let amber_snap = build_hud_snapshot(&amber_state, 1_700_000_020_000);
    assert_eq!(
        amber_snap
            .boxes
            .iter()
            .find(|b| b.id == "routing")
            .unwrap()
            .status,
        HudStatus::Amber
    );
    assert_eq!(
        amber_snap
            .boxes
            .iter()
            .find(|b| b.id == "runtime")
            .unwrap()
            .status,
        HudStatus::Amber
    );
    assert_eq!(amber_snap.overall_status, HudStatus::Amber);
    assert_eq!(amber_snap.verdict_label, "WARNINGS ACTIVE");
}

#[tokio::test]
async fn test_hud_xss_payload_is_safe_in_api_and_html() {
    let xss = "<script>alert(1)</script>";
    let bad_finding = Finding::new(
        "EVAL.SPATIAL",
        "XSS_TEST",
        Severity::Critical,
        xss,
        "entity-1",
        format!("Broken {xss} summary"),
        1.0,
        2.0,
        "SP-999",
        serde_json::json!({"payload": xss}),
        1_700_000_000_000,
    );
    let state = Arc::new(RwLock::new(ReportState {
        active_findings: vec![bad_finding.clone()],
        findings: vec![bad_finding],
        tool_accuracy: vec![ToolAccuracyRow {
            actor: "agent".to_owned(),
            tool_name: xss.to_owned(),
            calls_24h: 1,
            accuracy_pct: Some(50.0),
            p95_latency_ms: 5.0,
            error_rate_pct: 0.0,
        }],
        ..ReportState::default()
    }));

    let html = render_hud_html();
    assert!(!html.contains(xss));
    assert!(!html.contains("innerHTML"));

    let app = build_router(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/hud")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed: HudSnapshot = serde_json::from_slice(&body).expect("valid JSON even with XSS text");
    let sp = parsed.boxes.iter().find(|b| b.id == "spatial").unwrap();
    assert_eq!(sp.status, HudStatus::Red);
    assert!(sp.findings[0].summary.contains(xss));
}
