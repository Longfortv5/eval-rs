//! Panic-isolated orchestrator, alert deduplication router, and flood circuit breaker for `eval-rs`.

#![deny(missing_docs)]

pub mod router;
pub mod runner;

pub use router::{AlertRouter, AlertRouterConfig};
pub use runner::MasterRunner;
