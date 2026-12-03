//! CSV and Parquet readers for [`eval_core::CandleBar`] series.

use std::collections::HashMap;
use std::fs::File;
use std::path::Path;

use arrow_array::{
    Array, Float32Array, Float64Array, Int64Array, RecordBatch, TimestampMillisecondArray,
};
use eval_core::{CandleBar, EvalError};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

fn parse_finite_f64(raw: &str, col: &str, row_idx: usize) -> Result<f64, EvalError> {
    let val: f64 = raw.trim().parse().map_err(|err| {
        EvalError::MarketData(format!(
            "row {row_idx}: invalid `{col}` float `{raw}`: {err}"
        ))
    })?;
    if !val.is_finite() {
        return Err(EvalError::MarketData(format!(
            "row {row_idx}: non-finite `{col}` value `{raw}`"
        )));
    }
    Ok(val)
}

/// Reads OHLCV [`CandleBar`] records from a CSV file with a header row.
///
/// Recognized timestamp header aliases: `ts_ms`, `timestamp_ms`, `ts`, `timestamp`.
/// Recognized volume header aliases: `volume`, `vol`.
pub fn read_candles_csv(path: &Path) -> Result<Vec<CandleBar>, EvalError> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .trim(csv::Trim::All)
        .from_path(path)
        .map_err(|err| {
            EvalError::MarketData(format!("failed to open CSV `{}`: {err}", path.display()))
        })?;

    let headers = reader
        .headers()
        .map_err(|err| EvalError::MarketData(format!("failed to read CSV headers: {err}")))?
        .clone();

    let mut col_map = HashMap::with_capacity(headers.len());
    for (idx, h) in headers.iter().enumerate() {
        col_map.insert(h.trim().to_ascii_lowercase(), idx);
    }

    let find_col = |aliases: &[&str]| -> Result<usize, EvalError> {
        aliases
            .iter()
            .find_map(|name| col_map.get(*name).copied())
            .ok_or_else(|| {
                EvalError::MarketData(format!(
                    "missing required CSV column (expected one of {aliases:?})"
                ))
            })
    };

    let ts_idx = find_col(&["ts_ms", "timestamp_ms", "ts", "timestamp"])?;
    let open_idx = find_col(&["open"])?;
    let high_idx = find_col(&["high"])?;
    let low_idx = find_col(&["low"])?;
    let close_idx = find_col(&["close"])?;
    let vol_idx = find_col(&["volume", "vol"])?;

    let mut bars = Vec::new();
    for (row_idx, result) in reader.records().enumerate() {
        let record = result.map_err(|err| {
            EvalError::MarketData(format!("row {row_idx}: CSV parse error: {err}"))
        })?;
        let get = |idx: usize, name: &str| -> Result<&str, EvalError> {
            record.get(idx).ok_or_else(|| {
                EvalError::MarketData(format!("row {row_idx}: missing column `{name}`"))
            })
        };

        let ts_raw = get(ts_idx, "ts_ms")?;
        let ts_ms: i64 = ts_raw.trim().parse().map_err(|err| {
            EvalError::MarketData(format!("row {row_idx}: invalid `ts_ms` `{ts_raw}`: {err}"))
        })?;

        let open = parse_finite_f64(get(open_idx, "open")?, "open", row_idx)?;
        let high = parse_finite_f64(get(high_idx, "high")?, "high", row_idx)?;
        let low = parse_finite_f64(get(low_idx, "low")?, "low", row_idx)?;
        let close = parse_finite_f64(get(close_idx, "close")?, "close", row_idx)?;
        let volume = parse_finite_f64(get(vol_idx, "volume")?, "volume", row_idx)?;

        bars.push(CandleBar {
            ts_ms,
            open,
            high,
            low,
            close,
            volume,
        });
    }

    Ok(bars)
}

fn extract_ts_column(batch: &RecordBatch, name: &str) -> Result<Vec<i64>, EvalError> {
    let col = batch
        .column_by_name(name)
        .ok_or_else(|| EvalError::MarketData(format!("missing parquet column `{name}`")))?;

    if let Some(arr) = col.as_any().downcast_ref::<Int64Array>() {
        let mut out = Vec::with_capacity(arr.len());
        for i in 0..arr.len() {
            if arr.is_null(i) {
                return Err(EvalError::MarketData(format!(
                    "null value in `{name}` at row {i}"
                )));
            }
            out.push(arr.value(i));
        }
        return Ok(out);
    }

    if let Some(arr) = col.as_any().downcast_ref::<TimestampMillisecondArray>() {
        let mut out = Vec::with_capacity(arr.len());
        for i in 0..arr.len() {
            if arr.is_null(i) {
                return Err(EvalError::MarketData(format!(
                    "null value in `{name}` at row {i}"
                )));
            }
            out.push(arr.value(i));
        }
        return Ok(out);
    }

    Err(EvalError::MarketData(format!(
        "unsupported Arrow type {:?} for timestamp column `{name}`",
        col.data_type()
    )))
}

fn extract_f64_column(batch: &RecordBatch, name: &str) -> Result<Vec<f64>, EvalError> {
    let col = batch
        .column_by_name(name)
        .ok_or_else(|| EvalError::MarketData(format!("missing parquet column `{name}`")))?;

    let mut out = Vec::with_capacity(col.len());
    if let Some(arr) = col.as_any().downcast_ref::<Float64Array>() {
        for i in 0..arr.len() {
            if arr.is_null(i) {
                return Err(EvalError::MarketData(format!(
                    "null value in `{name}` at row {i}"
                )));
            }
            let v = arr.value(i);
            if !v.is_finite() {
                return Err(EvalError::MarketData(format!(
                    "non-finite `{name}` at row {i}"
                )));
            }
            out.push(v);
        }
        return Ok(out);
    }

    if let Some(arr) = col.as_any().downcast_ref::<Float32Array>() {
        for i in 0..arr.len() {
            if arr.is_null(i) {
                return Err(EvalError::MarketData(format!(
                    "null value in `{name}` at row {i}"
                )));
            }
            let v = f64::from(arr.value(i));
            if !v.is_finite() {
                return Err(EvalError::MarketData(format!(
                    "non-finite `{name}` at row {i}"
                )));
            }
            out.push(v);
        }
        return Ok(out);
    }

    if let Some(arr) = col.as_any().downcast_ref::<Int64Array>() {
        for i in 0..arr.len() {
            if arr.is_null(i) {
                return Err(EvalError::MarketData(format!(
                    "null value in `{name}` at row {i}"
                )));
            }
            out.push(arr.value(i) as f64);
        }
        return Ok(out);
    }

    Err(EvalError::MarketData(format!(
        "unsupported Arrow type {:?} for float column `{name}`",
        col.data_type()
    )))
}

/// Reads OHLCV [`CandleBar`] records from a Parquet file containing
/// `ts_ms`, `open`, `high`, `low`, `close`, and `volume` columns.
pub fn read_candles_parquet(path: &Path) -> Result<Vec<CandleBar>, EvalError> {
    let file = File::open(path)?;
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).map_err(|err| {
        EvalError::MarketData(format!(
            "failed to read parquet `{}`: {err}",
            path.display()
        ))
    })?;
    let reader = builder
        .build()
        .map_err(|err| EvalError::MarketData(format!("failed to build parquet reader: {err}")))?;

    let mut bars = Vec::new();
    for batch_res in reader {
        let batch = batch_res.map_err(|err| {
            EvalError::MarketData(format!("failed to decode parquet batch: {err}"))
        })?;
        let ts = extract_ts_column(&batch, "ts_ms")?;
        let open = extract_f64_column(&batch, "open")?;
        let high = extract_f64_column(&batch, "high")?;
        let low = extract_f64_column(&batch, "low")?;
        let close = extract_f64_column(&batch, "close")?;
        let volume = extract_f64_column(&batch, "volume")?;

        for i in 0..batch.num_rows() {
            bars.push(CandleBar {
                ts_ms: ts[i],
                open: open[i],
                high: high[i],
                low: low[i],
                close: close[i],
                volume: volume[i],
            });
        }
    }

    Ok(bars)
}
