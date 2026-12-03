//! Axum HTTP telemetry and tearsheet router for `eval-report`.

use std::sync::Arc;

use axum::extract::State;
use axum::response::Html;
use axum::routing::get;
use axum::{Json, Router};
use eval_core::{EvaluatorHealth, Finding};
use eval_stats::ScorecardStats;
use tokio::sync::RwLock;

use crate::svg::{render_html_tearsheet, render_placeholder_tearsheet};
use crate::{ReportState, ToolAccuracyRow};

type SharedState = Arc<RwLock<ReportState>>;

/// Builds the Axum HTTP [`Router`] exposing health, findings, scorecard, tool,
/// Rosetta, signal, and HTML tearsheet endpoints.
pub fn build_router(state: SharedState) -> Router {
    Router::new()
        .route("/health", get(get_health))
        .route("/findings", get(get_findings))
        .route("/scorecard", get(get_scorecard))
        .route("/tools", get(get_tools))
        .route("/rosetta", get(get_rosetta))
        .route("/signals", get(get_signals))
        .route("/tearsheet", get(get_tearsheet))
        .with_state(state)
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
