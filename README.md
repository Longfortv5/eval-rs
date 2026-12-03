# eval-rs

Pure Rust evaluation framework for deterministic trading telemetry, contract verification, trade simulation, statistical validation, and standalone reporting.

## Workspace Crates

| Crate | Purpose |
| --- | --- |
| `eval-core` | Core domain models (`Finding`, `BrickContract`, `CandleBar`, `SignalEvent`, `FillRecord`, `ToolCallEvent`) and async trait boundaries (`SubEvaluator`, `AlertSink`, `TelemetryStore`, `MarketDataSource`). |
| `eval-master` | Panic-isolated evaluator orchestrator, deduplicating alert router with cooldowns, and flood circuit breaker. |
| `eval-sim` | Deterministic non-overlapping 1-trade simulator with spread/slippage modeling and MFE trailing stops. |
| `eval-stats` | Statistical validation court: Deflated Sharpe Ratio (DSR), stationary block bootstrap confidence intervals, Brier calibration, excursion quantiles, and embargoed purged walk-forward splits. |
| `eval-report` | Standalone HTML5/SVG tearsheet renderer (equity, underwater drawdown, MFE/MAE scatter, Rosetta flip-lag histogram, `BrickContract` & Tool Accuracy tables) and Axum HTTP telemetry API. |
| `eval-adapters` | Offline CSV and Parquet `CandleBar` readers plus strict QuestDB/InfluxDB Line Protocol (ILP) formatting and escaping. |

## Offline Usage

Run formatting, all workspace tests, and strict clippy checks without any external network services:

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

- **CSV / Parquet ingestion:** `eval_adapters::read_candles_csv` and `eval_adapters::read_candles_parquet` decode local OHLCV files into `eval_core::CandleBar` vectors.
- **QuestDB ILP formatting:** `eval_adapters::format_ilp_line` validates and escapes measurements, tags, field keys, and string/numeric/boolean fields offline before transport.
- **HTML/SVG tearsheets & HTTP door:** `eval_report::render_html_tearsheet` emits self-contained HTML with inline `<svg>` charts and zero external CDN links; `eval_report::build_router` exposes `/health`, `/findings`, `/scorecard`, `/tools`, `/rosetta`, `/signals`, and `/tearsheet`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
