//! Deterministic JSON canonicalisation (RFC 8785, JCS).
//!
//! Object members are sorted by the UTF-16 code units of their names, no
//! whitespace is emitted, strings use the minimal JSON escaping of
//! ECMAScript `JSON.stringify`, and numbers follow the ECMAScript
//! `Number.prototype.toString` rules for every finite value `serde_json`
//! can represent. The result does not depend on whether `serde_json` was
//! built with `preserve_order`, because keys are sorted here explicitly.

use serde::Serialize;
use serde_json::Value;

/// Errors raised while canonicalising a value.
#[derive(Debug, thiserror::Error)]
pub enum CanonicalError {
    /// The value could not be converted to JSON.
    #[error("serialize: {0}")]
    Serialize(#[from] serde_json::Error),
    /// JSON has no representation for NaN or infinities.
    #[error("non-finite number")]
    NonFinite,
}

/// Serialises `value` to canonical JSON bytes.
pub fn to_canonical_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CanonicalError> {
    let value = serde_json::to_value(value)?;
    canonical_value(&value)
}

/// Canonicalises an already parsed JSON value.
pub fn canonical_value(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    let mut out = String::new();
    write_value(value, &mut out)?;
    Ok(out.into_bytes())
}

fn write_value(value: &Value, out: &mut String) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                let f = n.as_f64().ok_or(CanonicalError::NonFinite)?;
                out.push_str(&format_f64(f)?);
            }
        }
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push('{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Formats a finite double like ECMAScript `Number.prototype.toString`.
fn format_f64(f: f64) -> Result<String, CanonicalError> {
    if !f.is_finite() {
        return Err(CanonicalError::NonFinite);
    }
    if f == 0.0 {
        return Ok("0".to_owned());
    }
    let abs = f.abs();
    if (1e-6..1e21).contains(&abs) {
        // Rust's Display prints the shortest round-trip digits without an
        // exponent, which is what ECMAScript does in this range.
        return Ok(format!("{f}"));
    }
    // Exponent form: Rust prints "1.5e-7" / "1e21", ECMAScript "1.5e-7" / "1e+21".
    let s = format!("{f:e}");
    Ok(match s.split_once('e') {
        Some((mantissa, exp)) if !exp.starts_with('-') => format!("{mantissa}e+{exp}"),
        _ => s,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn canon(v: Value) -> String {
        String::from_utf8(canonical_value(&v).unwrap()).unwrap()
    }

    #[test]
    fn sorts_keys_and_strips_whitespace() {
        assert_eq!(
            canon(json!({"b": 1, "a": {"d": [1, 2], "c": null}})),
            r#"{"a":{"c":null,"d":[1,2]},"b":1}"#
        );
    }

    #[test]
    fn numbers_follow_ecmascript() {
        assert_eq!(canon(json!(1.0)), "1");
        assert_eq!(canon(json!(0.5)), "0.5");
        assert_eq!(canon(json!(1e-7)), "1e-7");
        assert_eq!(canon(json!(1e21)), "1e+21");
        assert_eq!(canon(json!(-0.0)), "0");
        assert_eq!(canon(json!(123456789012u64)), "123456789012");
    }

    #[test]
    fn strings_use_minimal_escaping() {
        assert_eq!(
            canon(json!("a\"b\\c\n\u{1}é/")),
            "\"a\\\"b\\\\c\\n\\u0001é/\""
        );
    }

    #[test]
    fn utf16_key_order() {
        // U+FF61 sorts after U+1F600 in UTF-8 byte order but before it in UTF-16.
        assert_eq!(
            canon(json!({"\u{1F600}": 1, "\u{FF61}": 2})),
            "{\"\u{1F600}\":1,\"\u{FF61}\":2}"
        );
    }
}
