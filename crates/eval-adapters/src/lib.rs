//! Offline market data readers (CSV, Parquet) and QuestDB ILP formatter for `eval-rs`.

#![deny(missing_docs)]

pub mod csv_parquet;
pub mod questdb_ilp;

pub use csv_parquet::{read_candles_csv, read_candles_parquet};
pub use questdb_ilp::{format_ilp_line, IlpValue};
