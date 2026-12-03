//! Core contracts, domain models, and async traits for `eval-rs`.

#![deny(missing_docs)]

pub mod traits;
pub mod types;

pub use traits::{AlertSink, EvalError, MarketDataSource, SubEvaluator, TelemetryStore};
pub use types::{
    AlertEvent, AlertState, BrickContract, CandleBar, ContractClause, EvaluatorHealth,
    EvaluatorStatus, FillRecord, Finding, PriceLevel, Severity, SignalEvent, ToolCallEvent,
    ZoneSnapshot, ZoneTransition,
};
