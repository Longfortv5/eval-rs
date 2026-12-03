//! Strict Influx/QuestDB Line Protocol (ILP) formatter with protocol escaping.

use std::fmt::Write as _;

use eval_core::EvalError;

/// Typed field value serialized into an ILP line.
#[derive(Debug, Clone, PartialEq)]
pub enum IlpValue {
    /// UTF-8 string field value (quoted and escaped).
    Str(String),
    /// 64-bit signed integer field value (suffixed with `i`).
    Int(i64),
    /// 64-bit floating-point field value (must be finite).
    Float(f64),
    /// Boolean field value (`true` or `false`).
    Bool(bool),
}

fn push_escaped_measurement(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ',' => out.push_str("\\,"),
            ' ' => out.push_str("\\ "),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
}

fn push_escaped_key_or_tag(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ',' => out.push_str("\\,"),
            '=' => out.push_str("\\="),
            ' ' => out.push_str("\\ "),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
}

fn push_escaped_str_field(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(ch),
        }
    }
    out.push('"');
}

/// Formats a single QuestDB/InfluxDB ILP line with strict escaping and validation.
///
/// Rejects empty `measurement`, empty `fields`, empty tag keys/values or field keys,
/// and non-finite [`IlpValue::Float`] values (`NaN`, `±Inf`).
pub fn format_ilp_line(
    measurement: &str,
    tags: &[(&str, &str)],
    fields: &[(&str, IlpValue)],
    ts_ns: i64,
) -> Result<String, EvalError> {
    if measurement.is_empty() {
        return Err(EvalError::Config(
            "ILP measurement must not be empty".to_owned(),
        ));
    }
    if fields.is_empty() {
        return Err(EvalError::Config("ILP fields must not be empty".to_owned()));
    }

    let mut line = String::with_capacity(128);
    push_escaped_measurement(&mut line, measurement);

    for &(k, v) in tags {
        if k.is_empty() || v.is_empty() {
            return Err(EvalError::Config(
                "ILP tag keys and values must not be empty".to_owned(),
            ));
        }
        line.push(',');
        push_escaped_key_or_tag(&mut line, k);
        line.push('=');
        push_escaped_key_or_tag(&mut line, v);
    }

    line.push(' ');
    for (idx, (k, v)) in fields.iter().enumerate() {
        if k.is_empty() {
            return Err(EvalError::Config(
                "ILP field key must not be empty".to_owned(),
            ));
        }
        if idx > 0 {
            line.push(',');
        }
        push_escaped_key_or_tag(&mut line, k);
        line.push('=');
        match v {
            IlpValue::Str(s) => push_escaped_str_field(&mut line, s),
            IlpValue::Int(i) => {
                let _ = write!(line, "{i}i");
            }
            IlpValue::Float(f) => {
                if !f.is_finite() {
                    return Err(EvalError::Config(format!(
                        "ILP float field `{k}` must be finite, got {f}"
                    )));
                }
                let _ = write!(line, "{f}");
            }
            IlpValue::Bool(b) => {
                line.push_str(if *b { "true" } else { "false" });
            }
        }
    }

    let _ = write!(line, " {ts_ns}");
    Ok(line)
}
