//! Error types and async trait boundaries for evaluators, sinks, storage, and market data.

use async_trait::async_trait;
use thiserror::Error;

use crate::types::{AlertEvent, BrickContract, CandleBar, Finding, ZoneTransition};

/// Errors returned by evaluators, alert sinks, telemetry stores, and market data sources.
#[derive(Debug, Error)]
pub enum EvalError {
    /// Invalid configuration or missing parameter.
    #[error("configuration error: {0}")]
    Config(String),
    /// Underlying I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization failure.
    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    /// Telemetry store persistence or query failure.
    #[error("telemetry store error: {0}")]
    Storage(String),
    /// Market data source retrieval failure.
    #[error("market data error: {0}")]
    MarketData(String),
    /// Alert sink delivery failure.
    #[error("alert sink error: {0}")]
    AlertSink(String),
    /// Failure originating from a named evaluator.
    #[error("evaluator `{name}` failed: {message}")]
    Evaluator {
        /// Name of the failing evaluator.
        name: String,
        /// Failure detail.
        message: String,
    },
    /// Catch-all error variant for custom integrations.
    #[error("{0}")]
    Other(String),
}

/// Evaluates a brick's runtime state against its declared [`BrickContract`].
#[async_trait]
pub trait SubEvaluator: Send + Sync {
    /// Stable identifier of this evaluator.
    fn name(&self) -> &str;

    /// Contract advertised by this evaluator.
    fn contract(&self) -> &BrickContract;

    /// Executes one evaluation sweep and returns any findings observed.
    async fn evaluate(&mut self) -> Result<Vec<Finding>, EvalError>;
}

/// Delivers lifecycle alert events produced from evaluation findings.
#[async_trait]
pub trait AlertSink: Send + Sync {
    /// Stable identifier of this alert sink.
    fn name(&self) -> &str;

    /// Dispatches an [`AlertEvent`] to the downstream destination.
    async fn send(&self, alert: &AlertEvent) -> Result<(), EvalError>;
}

/// Persists evaluation findings and structural transition telemetry.
#[async_trait]
pub trait TelemetryStore: Send + Sync {
    /// Persists a batch of evaluation findings.
    async fn record_findings(&self, findings: &[Finding]) -> Result<(), EvalError>;

    /// Persists a batch of zone transition telemetry rows.
    async fn record_rosetta_transitions(&self, rows: &[ZoneTransition]) -> Result<(), EvalError>;
}

/// Supplies recent OHLCV market data bars for evaluation checks.
#[async_trait]
pub trait MarketDataSource: Send + Sync {
    /// Fetches up to `limit` most recent [`CandleBar`] entries for `symbol`.
    async fn recent_bars(&self, symbol: &str, limit: usize) -> Result<Vec<CandleBar>, EvalError>;
}
