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
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_millis() as i64;
    let state = Arc::new(RwLock::new(ReportState {
        health: vec![
            EvaluatorHealth {
                name: "EVAL.SPATIAL".to_owned(),
                status: EvaluatorStatus::Healthy,
                last_sweep_ms: now_ms,
                sweep_latency_ms: 4.1,
                active_findings: 0,
                last_error: None,
            },
            EvaluatorHealth {
                name: "EVAL.ROSETTA".to_owned(),
                status: EvaluatorStatus::Healthy,
                last_sweep_ms: now_ms,
                sweep_latency_ms: 3.2,
                active_findings: 0,
                last_error: None,
            },
            calypso_health(now_ms),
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
            "ts_ms": now_ms,
            "sweep_ms": 14.5,
            "sweep_budget_ms": 50.0,
            "sweep_history_ms": [12.0, 13.5, 14.5],
            "rss_mb": 34.0,
            "rss_budget_mb": 150.0,
            "rss_max_mb": 512.0,
            "uptime_s": 3600,
            "zero_exec_authority": true
        }),
        jack_infinity_summary: serde_json::json!({
            "model": "gemini-4-hydrogen-high",
            "jack_stake_gbp": 0.50,
            "daily_pnl_pts": 42.5,
            "daily_target_pts": 100.0,
            "profit_protect": false,
            "romeo_detached": true,
            "rap_exec": true,
            "rap_8988_ok": true,
            "open_fds": 84,
            "fallback_required": false,
            "supervisor_pauses": []
        }),
        calypso_summary: calypso_summary(true, "GREEN"),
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
    assert_eq!(snap.boxes.len(), 10);
    assert_eq!(snap.overall_status, HudStatus::Green);
    assert_eq!(snap.verdict_label, "ALL 10 SYSTEMS HEALTHY");
    assert_eq!(snap.healthy_count, 10);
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
    assert_eq!(by_id("overview").title, "Master Evaluator Overview");
    assert!(
        render_hud_html().contains("<title>Master Evaluator — Live 10-Box HUD</title>")
    );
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

#[test]
fn test_hud_consumer_map_rosetta_and_signals_shapes() {
    let now_ms = 1_700_000_010_000_i64;

    // 1. Consumer's idle map shape (non-empty symbols map, 0 snapshots, latest_snapshot=null)
    //    must classify Box 3 as Slate/IDLE (NOT Green!).
    let idle_map_state = ReportState {
        health: vec![
            EvaluatorHealth {
                name: "EVAL.ROSETTA".to_owned(),
                status: EvaluatorStatus::Healthy,
                last_sweep_ms: now_ms,
                sweep_latency_ms: 1.5,
                active_findings: 0,
                last_error: None,
            },
            EvaluatorHealth {
                name: "EVAL.SIGNALS".to_owned(),
                status: EvaluatorStatus::Healthy,
                last_sweep_ms: now_ms,
                sweep_latency_ms: 1.2,
                active_findings: 0,
                last_error: None,
            },
        ],
        rosetta_summary: serde_json::json!({
            "ts_ms": now_ms,
            "buffered_transitions": 0,
            "zones": 0,
            "symbols": {
                "NQ": {
                    "zone_polarity_lags": {},
                    "journey_brier": null,
                    "role_accuracy": { "right": 0, "resolved": 0 },
                    "buffered_snapshots": 0,
                    "latest_snapshot": null
                },
                "DAX": {
                    "zone_polarity_lags": {},
                    "journey_brier": null,
                    "role_accuracy": { "right": 0, "resolved": 0 },
                    "buffered_snapshots": 0,
                    "latest_snapshot": null
                }
            }
        }),
        signals_summary: serde_json::json!({
            "ts_ms": now_ms,
            "pending_count": 0,
            "recent_signals": [],
            "recent_outcomes": [
                { "mfe_15m_pts": 8.0, "mae_15m_pts": -3.0, "mfe_60m_pts": 18.0, "mae_60m_pts": -6.0, "mfe_90m_pts": 24.0, "mae_90m_pts": -8.0 },
                { "mfe_15m_pts": 12.0, "mae_15m_pts": -5.0, "mfe_60m_pts": 22.0, "mae_60m_pts": -9.0, "mfe_90m_pts": 30.0, "mae_90m_pts": -10.0 }
            ]
        }),
        runtime_summary: serde_json::json!({ "ts_ms": now_ms, "sweep_ms": 5.0, "rss_mb": 40.0 }),
        ..ReportState::default()
    };
    let snap_idle = build_hud_snapshot(&idle_map_state, now_ms + 2_000);
    let ros_idle = snap_idle.boxes.iter().find(|b| b.id == "rosetta").unwrap();
    assert_eq!(ros_idle.status, HudStatus::Slate);
    assert_eq!(ros_idle.badge, "IDLE");
    // Signals has 2 recent_outcomes -> MUST be Green/PASS, not Slate!
    let sig_outcomes = snap_idle.boxes.iter().find(|b| b.id == "signals").unwrap();
    assert_eq!(sig_outcomes.status, HudStatus::Green);
    assert_eq!(sig_outcomes.badge, "PASS");

    // 2. Populated consumer map shape (buffered_snapshots=30, latest_snapshot, journey_brier, role_accuracy)
    //    plus recent_signals_count & recent_signals -> both Box 3 and Box 4 Green/PASS.
    let active_map_state = ReportState {
        health: idle_map_state.health.clone(),
        rosetta_summary: serde_json::json!({
            "ts_ms": now_ms,
            "buffered_transitions": 3,
            "symbols": {
                "NQ": {
                    "zone_polarity_lags": { "Z1": 2, "Z2": 0 },
                    "journey_brier": { "brier": 0.21, "n": 10 },
                    "role_accuracy": { "right": 8, "resolved": 10 },
                    "buffered_snapshots": 30,
                    "latest_snapshot": {
                        "delta_dir": "UP",
                        "ladder_state": "Climbing",
                        "zone_count": 6
                    }
                }
            }
        }),
        signals_summary: serde_json::json!({
            "ts_ms": now_ms,
            "pending_count": 1,
            "recent_signals_count": 3,
            "recent_signals": [
                { "family": "MOM", "symbol": "NQ", "tf": "15m", "side": "LONG" },
                { "family": "BRK", "symbol": "DAX", "tf": "5m", "side": "SHORT" }
            ],
            "recent_outcomes": [
                { "mfe_15m_pts": 10.0, "mae_15m_pts": -4.0, "mfe_60m_pts": 20.0, "mae_60m_pts": -7.0, "mfe_90m_pts": 28.0, "mae_90m_pts": -9.0 }
            ]
        }),
        runtime_summary: serde_json::json!({ "ts_ms": now_ms, "sweep_ms": 5.0, "rss_mb": 40.0 }),
        ..ReportState::default()
    };
    let snap_active = build_hud_snapshot(&active_map_state, now_ms + 2_000);
    let ros_active = snap_active
        .boxes
        .iter()
        .find(|b| b.id == "rosetta")
        .unwrap();
    assert_eq!(ros_active.status, HudStatus::Green);
    assert_eq!(ros_active.badge, "PASS");
    let sig_active = snap_active
        .boxes
        .iter()
        .find(|b| b.id == "signals")
        .unwrap();
    assert_eq!(sig_active.status, HudStatus::Green);
    assert_eq!(sig_active.badge, "PASS");
}

#[test]
fn test_hud_staleness_budgets_default_reason_dedup_and_card_elements() {
    let base_ms = 1_700_000_000_000_i64;

    // 1. I2: Sweep stopped 3600s ago -> runtime RED/STALE, overall RED 'STALE — SWEEP STOPPED',
    //    no box remains Green (all stale healthy boxes downgraded to SLATE/STALE).
    let stale_state = ReportState {
        health: vec![
            EvaluatorHealth {
                name: "EVAL.SPATIAL".to_owned(),
                status: EvaluatorStatus::Healthy,
                last_sweep_ms: base_ms,
                sweep_latency_ms: 2.0,
                active_findings: 0,
                last_error: None,
            },
            EvaluatorHealth {
                name: "EVAL.ROSETTA".to_owned(),
                status: EvaluatorStatus::Healthy,
                last_sweep_ms: base_ms,
                sweep_latency_ms: 2.0,
                active_findings: 0,
                last_error: None,
            },
        ],
        spatial_summary: serde_json::json!({ "symbols": [{"symbol": "NQ", "spot": 20000.0}] }),
        rosetta_summary: serde_json::json!({ "zones": 4 }),
        signals_summary: serde_json::json!({ "signals_24h": 5 }),
        tool_accuracy: vec![ToolAccuracyRow {
            actor: "agent-a".to_owned(),
            tool_name: "read_state".to_owned(),
            calls_24h: 10,
            accuracy_pct: Some(95.0),
            p95_latency_ms: 10.0,
            error_rate_pct: 0.0,
        }],
        scorecard: Some(compute_scorecard(&load_sample_trades(), 1, 42)),
        alert_routing_summary: serde_json::json!({
            "sinks": [{"name": "webhook", "status": "GREEN"}],
            "almanac_halted": false
        }),
        runtime_summary: serde_json::json!({
            "ts_ms": base_ms,
            "sweep_ms": 8.0,
            "rss_mb": 40.0
        }),
        ..ReportState::default()
    };
    let stale_snap = build_hud_snapshot(&stale_state, base_ms + 3_600_000);
    assert_eq!(stale_snap.overall_status, HudStatus::Red);
    assert_eq!(stale_snap.verdict_label, "STALE — SWEEP STOPPED");
    assert_eq!(stale_snap.healthy_count, 0);
    assert_eq!(stale_snap.broken_count, 1);
    let rt_box = stale_snap.boxes.iter().find(|b| b.id == "runtime").unwrap();
    assert_eq!(rt_box.status, HudStatus::Red);
    assert_eq!(rt_box.badge, "STALE");
    assert!(rt_box.reasons[0].contains("No sweep for 3600s > 30s"));
    for id in [
        "overview",
        "spatial",
        "rosetta",
        "signals",
        "llm_tools",
        "exec",
        "routing",
    ] {
        let b = stale_snap.boxes.iter().find(|x| x.id == id).unwrap();
        assert_eq!(
            b.status,
            HudStatus::Slate,
            "box {id} must not stay Green when stale"
        );
        assert_eq!(b.badge, "STALE", "box {id} badge must be STALE");
    }

    // 2. M3 (custom budgets) + M5 (Unhealthy with last_error=None) + M6 (fingerprint dedup) + I3 (blind_actions_count).
    let active_f = Finding::new(
        "EVAL.LLM_TOOLS",
        "LLM_BLIND_ACTION",
        Severity::Critical,
        "NQ",
        "actor-1",
        "Action taken without reading state",
        1.0,
        0.0,
        "LLM-003",
        serde_json::json!({}),
        base_ms + 9_000,
    );
    let older_same_fp = Finding::new(
        "EVAL.LLM_TOOLS",
        "LLM_BLIND_ACTION",
        Severity::Critical,
        "NQ",
        "actor-1",
        "Action taken without reading state",
        1.0,
        0.0,
        "LLM-003",
        serde_json::json!({}),
        base_ms + 1_000,
    );
    let hist_dup_a = Finding::new(
        "EVAL.LLM_TOOLS",
        "LLM_TOOL_STALE_DATA",
        Severity::Warn,
        "NQ",
        "tool-x",
        "Stale output",
        30.0,
        65.0,
        "LLM-002",
        serde_json::json!({}),
        base_ms + 2_000,
    );
    let hist_dup_b = Finding::new(
        "EVAL.LLM_TOOLS",
        "LLM_TOOL_STALE_DATA",
        Severity::Warn,
        "NQ",
        "tool-x",
        "Stale output",
        30.0,
        75.0,
        "LLM-002",
        serde_json::json!({}),
        base_ms + 5_000,
    );

    let custom_state = ReportState {
        health: vec![EvaluatorHealth {
            name: "EVAL.SPATIAL".to_owned(),
            status: EvaluatorStatus::Unhealthy,
            last_sweep_ms: base_ms + 10_000,
            sweep_latency_ms: 2.0,
            active_findings: 0,
            last_error: None,
        }],
        active_findings: vec![active_f.clone()],
        findings: vec![active_f, older_same_fp, hist_dup_a, hist_dup_b],
        runtime_summary: serde_json::json!({
            "ts_ms": base_ms + 10_000,
            "sweep_ms": 60.0,
            "sweep_budget_ms": 100.0,
            "rss_mb": 200.0,
            "rss_budget_mb": 400.0
        }),
        ..ReportState::default()
    };
    let custom_snap = build_hud_snapshot(&custom_state, base_ms + 15_000);
    // M3: 60/100ms & 200/400MB are well within configured budgets -> runtime Green!
    let rt_ok = custom_snap
        .boxes
        .iter()
        .find(|b| b.id == "runtime")
        .unwrap();
    assert_eq!(rt_ok.status, HudStatus::Green);
    assert_eq!(rt_ok.badge, "HEALTHY");

    // M3 breach uses configured budget in reason string.
    let mut breach_state = custom_state.clone();
    breach_state.runtime_summary = serde_json::json!({
        "ts_ms": base_ms + 10_000,
        "sweep_ms": 112.5,
        "sweep_budget_ms": 100.0,
        "rss_mb": 420.0,
        "rss_budget_mb": 400.0
    });
    let breach_snap = build_hud_snapshot(&breach_state, base_ms + 15_000);
    let rt_bad = breach_snap
        .boxes
        .iter()
        .find(|b| b.id == "runtime")
        .unwrap();
    assert_eq!(rt_bad.status, HudStatus::Red);
    assert!(rt_bad.reasons[0].contains("exceeds 100 ms budget"));
    assert!(rt_bad.reasons[1].contains("exceeds 400 MB budget"));

    // M5: Unhealthy with last_error=None gets default reason.
    let sp_box = custom_snap
        .boxes
        .iter()
        .find(|b| b.id == "spatial")
        .unwrap();
    assert_eq!(sp_box.status, HudStatus::Red);
    assert_eq!(sp_box.reasons, vec!["EVAL.SPATIAL: evaluator unhealthy"]);

    // M6 + I3: Deduplicated by fingerprint (1 active + 1 newest history = 2 total, no older duplicate of active!).
    let llm_box = custom_snap
        .boxes
        .iter()
        .find(|b| b.id == "llm_tools")
        .unwrap();
    assert_eq!(llm_box.metrics["blind_actions_count"], 1);
    assert_eq!(llm_box.findings.len(), 2);
    assert!(llm_box.findings[0].active);
    assert_eq!(llm_box.findings[0].code, "LLM_BLIND_ACTION");
    assert!(!llm_box.findings[1].active);
    assert_eq!(llm_box.findings[1].code, "LLM_TOOL_STALE_DATA");
    assert_eq!(llm_box.findings[1].ts_ms, base_ms + 5_000);

    // 3. Static HTML/JS contains required I2/I3/M6/M9/M12 elements and omits RESOLVED/24H.
    let html = render_hud_html();
    for needle in [
        "isDisconnected",
        "snapServerAgeMs",
        "Px Off-Mkt",
        "Indicator",
        "Wall Clear",
        "+15m MFE/MAE",
        "+60m MFE/MAE",
        "+90m MFE/MAE",
        "Blind Actions: ",
        "Self-Hedge:",
        "Zone Stack:",
        "Slippage:",
        "Family Bleed:",
        "Max DD",
        "Bootstrap 95% CI",
        "Almanac: HALTED",
        "Almanac: CLEAR",
        "24H HISTORY",
        "EXEC ENABLED",
    ] {
        assert!(
            html.contains(needle),
            "HUD HTML missing expected token `{needle}`"
        );
    }
    assert!(
        !html.contains("RESOLVED/24H"),
        "non-active drawer label must be 24H HISTORY, not RESOLVED/24H"
    );
}


#[test]
fn jack_infinity_loop_and_hung_turn_flags_box_9_and_overview_red() {
    let base_ms = 1_796_396_533_000_i64;
    let ji_crit = Finding::new(
        "EVAL.JACK_INFINITY",
        "JACK_TOOL_LOOP",
        Severity::Critical,
        "NQ",
        "jack_infinity:NQ:tool_loop",
        "NQ hydrogen looped 14 uncompleted tool calls (14x consecutive tool=book)",
        6.0,
        14.0,
        "JI-001",
        serde_json::json!({"uncompleted_tool_calls": 14, "same_tool_streak": 14, "last_tool": "book"}),
        base_ms,
    );

    let red_state = ReportState {
        health: vec![EvaluatorHealth {
            name: "EVAL.JACK_INFINITY".to_owned(),
            status: EvaluatorStatus::Healthy,
            last_sweep_ms: base_ms,
            sweep_latency_ms: 4.0,
            active_findings: 1,
            last_error: None,
        }],
        active_findings: vec![ji_crit.clone()],
        findings: vec![ji_crit],
        jack_infinity_summary: serde_json::json!({
            "model": "gemini-4-hydrogen-high",
            "jack_stake_gbp": 0.50,
            "daily_pnl_pts": 0.0,
            "daily_target_pts": 100.0,
            "profit_protect": false,
            "romeo_detached": true,
            "rap_exec": true,
            "rap_8988_ok": true,
            "open_fds": 24,
            "fallback_required": false,
            "supervisor_pauses": [],
            "in_turn": true,
            "uncompleted_tool_calls": 14,
            "uncompleted_turn_age_s": 420,
            "same_tool_streak": 14,
            "last_tool": "book",
            "tool_cap_hits_15m": 3,
            "worker_resets_15m": 1,
        }),
        runtime_summary: serde_json::json!({
            "ts_ms": base_ms,
            "sweep_ms": 8.0,
            "sweep_budget_ms": 50.0,
        }),
        ..ReportState::default()
    };

    let red_snap = build_hud_snapshot(&red_state, base_ms + 1_000);
    let box9 = red_snap.boxes.iter().find(|b| b.id == "jack_infinity").unwrap();
    let box1 = red_snap.boxes.iter().find(|b| b.id == "overview").unwrap();
    assert_eq!(box9.status, HudStatus::Red, "looping Jack Infinity must mark Box 9 RED");
    assert_eq!(box9.badge, "BROKEN");
    assert!(!box9.findings.is_empty(), "Box 9 must attach EVAL.JACK_INFINITY findings");
    assert!(
        box9.reasons.iter().any(|r| r.contains("book") || r.contains("loop")),
        "expected loop reason in {:?}",
        box9.reasons
    );
    assert_eq!(box1.status, HudStatus::Red, "Box 1 overview must also reflect RED");

    let amber_state = ReportState {
        health: red_state.health.clone(),
        jack_infinity_summary: serde_json::json!({
            "model": "gemini-4-hydrogen-high",
            "jack_stake_gbp": 0.50,
            "daily_pnl_pts": 0.0,
            "daily_target_pts": 100.0,
            "profit_protect": false,
            "romeo_detached": true,
            "rap_exec": true,
            "rap_8988_ok": true,
            "open_fds": 24,
            "fallback_required": false,
            "supervisor_pauses": [],
            "in_turn": false,
            "uncompleted_tool_calls": 0,
            "same_tool_streak": 0,
            "tool_cap_hits_15m": 1,
            "worker_resets_15m": 0,
        }),
        runtime_summary: red_state.runtime_summary.clone(),
        ..ReportState::default()
    };
    let amber_snap = build_hud_snapshot(&amber_state, base_ms + 1_000);
    let box9_amber = amber_snap.boxes.iter().find(|b| b.id == "jack_infinity").unwrap();
    assert_eq!(box9_amber.status, HudStatus::Amber, "recent tool-round cap hit must mark Box 9 AMBER");

    let html = render_hud_html();
    assert!(html.contains("tool_cap_hits_15m"), "Box 9 JS card must surface tool_cap_hits_15m");
    assert!(html.contains("worker_resets_15m"), "Box 9 JS card must surface worker_resets_15m");
    assert!(html.contains("uncompleted_tool_calls"), "Box 9 JS card must surface uncompleted_tool_calls");
}

const CALYPSO_INPUT_IDS: [&str; 6] = [
    "bigmove_engine",
    "trial_bridge",
    "studs.15m",
    "studs.1h",
    "size_dial",
    "deploy_nq",
];


fn calypso_health(ts_ms: i64) -> EvaluatorHealth {
    EvaluatorHealth {
        name: "EVAL.CALYPSO".to_owned(),
        status: EvaluatorStatus::Healthy,
        last_sweep_ms: ts_ms,
        sweep_latency_ms: 3.0,
        active_findings: 0,
        last_error: None,
    }
}

/// Summary of a live `BIGMOVE_V1` engine behind a `LIVE_BIGMOVE_0.02` bridge; `nq_open` and the
/// studs light vary.
fn calypso_summary(nq_open: bool, studs_light: &str) -> serde_json::Value {
    let inputs: Vec<serde_json::Value> = CALYPSO_INPUT_IDS
        .iter()
        .map(|id| {
            let light = if id.starts_with("studs") { studs_light } else { "GREEN" };
            serde_json::json!({"id": id, "status": light, "age_s": 4, "detail": "ok"})
        })
        .collect();
    serde_json::json!({
        "session": {"nq_open": nq_open, "almanac_halted": false},
        "inputs": inputs,
        "model": {
            "strategy": "CALYPSO_BIGMOVE_V1_SINGLE_SLOT_WIDE",
            "rosetta_used": false,
            "last_bar_close": 26420.2,
            "ny_time_et": "14:07",
            "in_rth_window": true,
            "atr15": 83.79,
            "adx15": 31.34,
            "adx60": 31.09,
            "position_state": "OPEN",
            "bars_loaded": 480,
            "stats": {"closed_trades": 1, "wins": 1, "win_rate_pct": 100.0, "net_pts": 52.6}
        },
        "bridge": {
            "status": "LIVE_BIGMOVE_0.02",
            "model_version": "CALYPSO_BIGMOVE_V1_SINGLE_SLOT_WIDE",
            "stream_in": "shadow.CALYPSO_BIGMOVE.EV",
            "stream_out": "sig.CALYPSO.EV",
            "single_slot_guard": "enabled",
            "size_gbp_pt": 0.02,
            "dial_size_gbp_pt": 0.02,
            "target_cap_pts": 500.0,
            "emitted_count": 2,
            "vetoed_count": 0,
            "vetoed_gate_count": 0,
            "vetoed_single_slot_count": 0,
            "last_id": "0-0"
        },
        "deploy": {"present": true, "enabled": true, "allowed_sides": ["LONG", "SHORT"]}
    })
}

fn calypso_finding(
    code: &str,
    severity: Severity,
    entity: &str,
    summary: &str,
    ts_ms: i64,
) -> Finding {
    Finding::new(
        "EVAL.CALYPSO",
        code,
        severity,
        "NQ",
        entity,
        summary,
        1.0,
        0.0,
        "CAL-TEST",
        serde_json::json!({}),
        ts_ms,
    )
}

fn calypso_state(ts_ms: i64, findings: Vec<Finding>, summary: serde_json::Value) -> ReportState {
    ReportState {
        health: vec![calypso_health(ts_ms)],
        active_findings: findings.clone(),
        findings,
        calypso_summary: summary,
        runtime_summary: serde_json::json!({"ts_ms": ts_ms, "sweep_ms": 8.0, "sweep_budget_ms": 50.0}),
        ..ReportState::default()
    }
}

#[test]
fn calypso_box_10_is_green_for_live_bigmove_v1_and_slate_without_telemetry() {
    let base_ms = 1_796_396_533_000_i64;
    let state = calypso_state(base_ms, Vec::new(), calypso_summary(true, "GREEN"));
    let snap = build_hud_snapshot(&state, base_ms + 1_000);
    assert_eq!(snap.boxes.len(), 10);
    let cal = &snap.boxes[9];
    assert_eq!(cal.id, "calypso");
    assert_eq!(cal.index, 10);
    assert_eq!(cal.title, "Calypso Big-Move V1 (Live)");
    assert_eq!(cal.subtitle, "EVAL.CALYPSO");
    assert_eq!(cal.status, HudStatus::Green);
    assert_eq!(cal.badge, "PASS");
    assert!(cal.reasons.is_empty(), "{:?}", cal.reasons);
    assert_eq!(cal.metrics["model"]["strategy"], "CALYPSO_BIGMOVE_V1_SINGLE_SLOT_WIDE");
    assert_eq!(cal.metrics["bridge"]["size_gbp_pt"], 0.02);

    let idle = build_hud_snapshot(&ReportState::default(), base_ms);
    assert_eq!(idle.boxes[9].status, HudStatus::Slate);
    assert_eq!(idle.boxes[9].badge, "IDLE");

    let stale = build_hud_snapshot(&state, base_ms + 120_000);
    assert_ne!(
        stale.boxes[9].status,
        HudStatus::Green,
        "stale telemetry is never green"
    );
}

#[test]
fn calypso_critical_findings_turn_box_10_and_overview_red_and_warn_turns_it_amber() {
    let base_ms = 1_796_396_533_000_i64;
    for (code, entity, summary) in [
        (
            "CALYPSO_ENGINE_STALE",
            "bigmove_engine",
            "heartbeat age is 600s, limit 180s",
        ),
        (
            "CALYPSO_SINGLE_SLOT_OFF",
            "trial_bridge",
            "single_slot_guard is disabled, expected enabled",
        ),
        (
            "CALYPSO_SIZE_MISMATCH",
            "size_dial",
            "stake dial is 0.05 GBP/pt, live contract is 0.02",
        ),
    ] {
        let finding = calypso_finding(code, Severity::Critical, entity, summary, base_ms);
        let state = calypso_state(base_ms, vec![finding], calypso_summary(true, "GREEN"));
        let snap = build_hud_snapshot(&state, base_ms + 1_000);
        let cal = &snap.boxes[9];
        assert_eq!(cal.status, HudStatus::Red, "{code}");
        assert_eq!(cal.badge, "BROKEN");
        assert!(cal.findings.iter().any(|f| f.active && f.code == code));
        assert!(
            cal.reasons.iter().any(|r| r.contains(summary)),
            "{:?}",
            cal.reasons
        );
        assert_eq!(
            snap.boxes[0].status,
            HudStatus::Red,
            "overview follows {code}"
        );
        assert_eq!(snap.overall_status, HudStatus::Red);
        assert!(snap.broken_count >= 2);
    }

    let warn = calypso_finding(
        "CALYPSO_DEPLOY_OFF",
        Severity::Warn,
        "deploy_nq",
        "CALYPSO family is not enabled for LONG and SHORT",
        base_ms,
    );
    let state = calypso_state(base_ms, vec![warn], calypso_summary(true, "GREEN"));
    let snap = build_hud_snapshot(&state, base_ms + 1_000);
    assert_eq!(snap.boxes[9].status, HudStatus::Amber);
    assert_eq!(snap.boxes[9].badge, "WARN");
}

#[test]
fn calypso_failed_sweep_is_broken_with_the_cause() {
    let base_ms = 1_796_396_533_000_i64;
    let mut state = calypso_state(
        base_ms,
        Vec::new(),
        serde_json::json!({"error": "redis MGET timed out"}),
    );
    state.health[0].status = EvaluatorStatus::Unhealthy;
    let snap = build_hud_snapshot(&state, base_ms + 1_000);
    assert_eq!(snap.boxes[9].status, HudStatus::Red);
    assert!(snap.boxes[9]
        .reasons
        .iter()
        .any(|r| r.contains("redis MGET timed out")));
}

#[test]
fn calypso_closed_session_informational_findings_are_not_a_false_red() {
    let base_ms = 1_796_396_533_000_i64;
    let info = calypso_finding(
        "CALYPSO_INPUT_STALE",
        Severity::Info,
        "studs.15m",
        "CALYPSO studs.15m: stale, age 5000s > 300s (NQ closed, informational)",
        base_ms,
    );
    // The router never activates Info findings; also cover one that reaches the list anyway.
    for findings in [Vec::new(), vec![info]] {
        let state = calypso_state(base_ms, findings, calypso_summary(false, "SLATE"));
        let snap = build_hud_snapshot(&state, base_ms + 1_000);
        assert_eq!(snap.boxes[9].status, HudStatus::Green);
        assert_eq!(snap.broken_count, 0);
        assert_eq!(snap.warn_count, 0);
    }
}

#[test]
fn calypso_card_renderer_shows_the_bigmove_contract_and_no_retired_fields() {
    let html = render_hud_html();
    assert!(html.contains("box.id === \"calypso\""));
    for id in CALYPSO_INPUT_IDS {
        assert!(
            html.contains(&format!("\"{id}\"")),
            "missing input pill {id}"
        );
    }
    for field in [
        "strategy",
        "last_bar_close",
        "ny_time_et",
        "in_rth_window",
        "atr15",
        "adx15",
        "adx60",
        "position_state",
        "closed_trades",
        "win_rate_pct",
        "net_pts",
        "single_slot_guard",
        "size_gbp_pt",
        "dial_size_gbp_pt",
        "emitted_count",
        "vetoed_count",
        "vetoed_single_slot_count",
        "last_id",
    ] {
        assert!(html.contains(field), "card must surface {field}");
    }
    let card = &html[html.find("function renderCalypso").expect("calypso renderer")
        ..html.find("function renderDrawer").expect("drawer renderer")];
    for retired in [
        "ev19m",
        "exp_r_floor",
        "sniper_score",
        "p_take",
        "p_whipsaw",
        "tlob80",
        "active_nodes",
        "ring_depth",
        "rosetta",
        "exit_mode",
        "mfe_trail",
        "40/32/34",
    ] {
        assert!(!card.contains(retired), "card still shows retired {retired}");
    }
    assert!(!html.contains("innerHTML"));
}

fn romeo_state(base_ms: i64, romeo_detached: bool) -> ReportState {
    ReportState {
        health: vec![EvaluatorHealth {
            name: "EVAL.JACK_INFINITY".to_owned(),
            status: EvaluatorStatus::Healthy,
            last_sweep_ms: base_ms,
            sweep_latency_ms: 4.0,
            active_findings: 0,
            last_error: None,
        }],
        jack_infinity_summary: serde_json::json!({
            "model": "gemini-4-hydrogen-high",
            "jack_stake_gbp": 0.01,
            "daily_pnl_pts": 0.0,
            "daily_target_pts": 100.0,
            "profit_protect": false,
            "romeo_detached": romeo_detached,
            "rap_exec": true,
            "rap_8988_ok": true,
            "open_fds": 24,
            "fallback_required": false,
            "supervisor_pauses": [],
        }),
        runtime_summary: serde_json::json!({
            "ts_ms": base_ms,
            "sweep_ms": 8.0,
            "sweep_budget_ms": 50.0,
        }),
        ..ReportState::default()
    }
}

#[test]
fn box_9_is_green_when_romeo_is_detached_from_jack_and_red_on_a_real_conflict() {
    let base_ms = 1_796_396_533_000_i64;

    // ROMEO enabled but fed only by its own hunt source: detached, so Box 9 is not red.
    let detached = build_hud_snapshot(&romeo_state(base_ms, true), base_ms + 1_000);
    let box9 = detached.boxes.iter().find(|b| b.id == "jack_infinity").unwrap();
    assert_eq!(box9.status, HudStatus::Green, "{:?}", box9.reasons);
    assert!(
        box9.reasons.iter().all(|r| !r.contains("ROMEO_CONFLICT")),
        "{:?}",
        box9.reasons
    );

    // ROMEO enabled with a JACK source, or unverifiable, while JACK RAP is live: conflict.
    let conflict = build_hud_snapshot(&romeo_state(base_ms, false), base_ms + 1_000);
    let box9 = conflict.boxes.iter().find(|b| b.id == "jack_infinity").unwrap();
    assert_eq!(box9.status, HudStatus::Red);
    assert!(
        box9.reasons.iter().any(|r| r.contains("ROMEO_CONFLICT")),
        "{:?}",
        box9.reasons
    );
    assert_eq!(conflict.overall_status, HudStatus::Red);
}

#[test]
fn box_9_card_labels_the_romeo_pill_from_romeo_detached() {
    let html = render_hud_html();
    assert!(html.contains("ROMEO DETACHED"));
    assert!(html.contains("ROMEO CONFLICT"));
    assert!(html.contains("m.romeo_detached"));
}
