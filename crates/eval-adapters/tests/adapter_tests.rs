use std::fs;
use std::sync::Arc;

use arrow_array::{Float64Array, Int64Array, RecordBatch};
use arrow_schema::{DataType, Field, Schema};
use eval_adapters::csv_parquet::{read_candles_csv, read_candles_parquet};
use eval_adapters::questdb_ilp::{format_ilp_line, IlpValue};
use parquet::arrow::ArrowWriter;

#[test]
fn test_csv_candle_reader_and_ilp_escaping() {
    let dir = std::env::temp_dir().join(format!("eval_adapters_test_{}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");

    let csv_path = dir.join("candles.csv");
    fs::write(
        &csv_path,
        "ts_ms,open,high,low,close,volume\n\
         1700000000000,21000.0,21015.5,20995.0,21010.25,1250.0\n\
         1700000060000,21010.25,21020.0,21005.0,21018.0,980.5\n",
    )
    .expect("write candles csv");

    let bars = read_candles_csv(&csv_path).expect("read candles csv");
    assert_eq!(bars.len(), 2);
    assert_eq!(bars[0].ts_ms, 1_700_000_000_000);
    assert!((bars[0].close - 21010.25).abs() < 1e-9);
    assert!((bars[1].volume - 980.5).abs() < 1e-9);

    // Also test Parquet roundtrip
    let parquet_path = dir.join("candles.parquet");
    let schema = Arc::new(Schema::new(vec![
        Field::new("ts_ms", DataType::Int64, false),
        Field::new("open", DataType::Float64, false),
        Field::new("high", DataType::Float64, false),
        Field::new("low", DataType::Float64, false),
        Field::new("close", DataType::Float64, false),
        Field::new("volume", DataType::Float64, false),
    ]));
    let batch = RecordBatch::try_new(
        Arc::clone(&schema),
        vec![
            Arc::new(Int64Array::from(vec![1_700_000_000_000, 1_700_000_060_000])),
            Arc::new(Float64Array::from(vec![21000.0, 21010.25])),
            Arc::new(Float64Array::from(vec![21015.5, 21020.0])),
            Arc::new(Float64Array::from(vec![20995.0, 21005.0])),
            Arc::new(Float64Array::from(vec![21010.25, 21018.0])),
            Arc::new(Float64Array::from(vec![1250.0, 980.5])),
        ],
    )
    .expect("record batch");
    let file = fs::File::create(&parquet_path).expect("create parquet");
    let mut writer = ArrowWriter::try_new(file, schema, None).expect("arrow writer");
    writer.write(&batch).expect("write batch");
    writer.close().expect("close writer");

    let pq_bars = read_candles_parquet(&parquet_path).expect("read parquet");
    assert_eq!(pq_bars, bars);

    // ILP escaping tests
    let line = format_ilp_line(
        "eval, metric name",
        &[("sym bol", "NQ,E=mini\n1")],
        &[
            ("count,val=1", IlpValue::Int(42)),
            ("score", IlpValue::Float(98.5)),
            ("ok", IlpValue::Bool(true)),
            (
                "msg",
                IlpValue::Str("quote \"here\" \\ line1\nline2".to_owned()),
            ),
        ],
        1_700_000_000_000_000_000,
    )
    .expect("format ilp");

    assert_eq!(
        line,
        r#"eval\,\ metric\ name,sym\ bol=NQ\,E\=mini\n1 count\,val\=1=42i,score=98.5,ok=true,msg="quote \"here\" \\ line1\nline2" 1700000000000000000"#
    );
    assert!(
        !line.contains('\n'),
        "ILP line must not contain raw newlines"
    );

    // Rejection cases
    assert!(format_ilp_line("", &[], &[("x", IlpValue::Int(1))], 1).is_err());
    assert!(format_ilp_line("m", &[], &[], 1).is_err());
    assert!(format_ilp_line("m", &[], &[("x", IlpValue::Float(f64::NAN))], 1).is_err());
    assert!(format_ilp_line("m", &[], &[("x", IlpValue::Float(f64::INFINITY))], 1).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_csv_aliases_and_validation_errors() {
    let dir = std::env::temp_dir().join(format!("eval_adapters_edge_{}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");

    let alias_csv = dir.join("alias.csv");
    fs::write(
        &alias_csv,
        "TIMESTAMP_MS,Open,High,Low,Close,VOL\n1700000000000,100,105,99,104,500\n",
    )
    .expect("write alias csv");
    let bars = read_candles_csv(&alias_csv).expect("read alias csv");
    assert_eq!(bars.len(), 1);
    assert!((bars[0].volume - 500.0).abs() < 1e-9);

    let nan_csv = dir.join("nan.csv");
    fs::write(
        &nan_csv,
        "ts_ms,open,high,low,close,volume\n1700000000000,NaN,105,99,104,500\n",
    )
    .expect("write nan csv");
    assert!(read_candles_csv(&nan_csv).is_err());

    let missing_col_csv = dir.join("missing.csv");
    fs::write(&missing_col_csv, "ts_ms,open,high,low,close\n1,1,2,0,1\n")
        .expect("write missing col csv");
    assert!(read_candles_csv(&missing_col_csv).is_err());

    // Empty tag/field key rejection in ILP
    assert!(format_ilp_line("m", &[("", "v")], &[("x", IlpValue::Int(1))], 1).is_err());
    assert!(format_ilp_line("m", &[("k", "")], &[("x", IlpValue::Int(1))], 1).is_err());
    assert!(format_ilp_line("m", &[], &[("", IlpValue::Int(1))], 1).is_err());
    assert!(format_ilp_line("m", &[], &[("x", IlpValue::Float(f64::NEG_INFINITY))], 1).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_ilp_escapes_embedded_and_trailing_backslashes() {
    let line = format_ilp_line(
        r"meas\embed\",
        &[(r"tag\k\", r"val\v\"), (r"k\2", r"a\b,c=d e\")],
        &[
            (r"fld\k\", IlpValue::Int(7)),
            (r"s\f\", IlpValue::Str(r#"body\mid\end\"#.to_owned())),
        ],
        42,
    )
    .expect("format ilp with backslashes");

    assert_eq!(
        line,
        r#"meas\\embed\\,tag\\k\\=val\\v\\,k\\2=a\\b\,c\=d\ e\\ fld\\k\\=7i,s\\f\\="body\\mid\\end\\" 42"#
    );
}
