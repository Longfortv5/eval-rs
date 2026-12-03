//! Axum HTTP telemetry, live HUD, and tearsheet router for `eval-report`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, X_CONTENT_TYPE_OPTIONS};
use axum::http::HeaderValue;
use axum::response::{Html, IntoResponse};
use axum::routing::get;
use axum::{Json, Router};
use eval_core::{EvaluatorHealth, Finding};
use eval_stats::ScorecardStats;
use tokio::sync::RwLock;

use crate::hud::{build_hud_snapshot, render_hud_html};
use crate::svg::{render_html_tearsheet, render_placeholder_tearsheet};
use crate::{ReportState, ToolAccuracyRow};

type SharedState = Arc<RwLock<ReportState>>;

const HUD_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:";

/// Builds the Axum HTTP [`Router`] exposing the live HUD (`/`, `/hud`, `/api/hud`),
/// health, findings, scorecard, tool, Rosetta, signal, and HTML tearsheet endpoints.
pub fn build_router(state: SharedState) -> Router {
    Router::new()
        .route("/", get(get_hud))
        .route("/hud", get(get_hud))
        .route("/api/hud", get(get_api_hud))
        .route("/health", get(get_health))
        .route("/findings", get(get_findings))
        .route("/scorecard", get(get_scorecard))
        .route("/tools", get(get_tools))
        .route("/rosetta", get(get_rosetta))
        .route("/signals", get(get_signals))
        .route("/tearsheet", get(get_tearsheet))
        .with_state(state)
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

async fn get_hud() -> impl IntoResponse {
    (
        [
            (X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (CONTENT_SECURITY_POLICY, HeaderValue::from_static(HUD_CSP)),
        ],
        Html(render_hud_html()),
    )
}

async fn get_api_hud(State(state): State<SharedState>) -> impl IntoResponse {
    let guard = state.read().await;
    let snap = build_hud_snapshot(&guard, current_unix_ms());
    (
        [
            (X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
            (CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        Json(snap),
    )
}

async fn get_health(State(state): State<SharedState>) -> Json<Vec<EvaluatorHealth>> {
    let guard = state.read().await;
    Json(guard.health.clone())
}

async fn get_findings(State(state): State<SharedState>) -> Json<Vec<Finding>> {
    let guard = state.read().await;
    Json(guard.findings.clone())
}

async fn get_scorecard(State(state): State<SharedState>) -> Json<Option<ScorecardStats>> {
    let guard = state.read().await;
    Json(guard.scorecard.clone())
}

async fn get_tools(State(state): State<SharedState>) -> Json<Vec<ToolAccuracyRow>> {
    let guard = state.read().await;
    Json(guard.tool_accuracy.clone())
}

async fn get_rosetta(State(state): State<SharedState>) -> Json<serde_json::Value> {
    let guard = state.read().await;
    Json(guard.rosetta_summary.clone())
}

async fn get_signals(State(state): State<SharedState>) -> Json<serde_json::Value> {
    let guard = state.read().await;
    Json(guard.signals_summary.clone())
}

async fn get_tearsheet(State(state): State<SharedState>) -> Html<String> {
    let guard = state.read().await;
    let html = match &guard.tearsheet {
        Some(data) => render_html_tearsheet(data),
        None => render_placeholder_tearsheet(),
    };
    Html(html)
}
