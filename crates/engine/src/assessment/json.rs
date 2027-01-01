// SPDX-License-Identifier: MIT

//! Strict JSON reading for signed or reviewed documents: duplicate keys are
//! rejected, numbers keep their source text, nesting is bounded and only a
//! single value is accepted.

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;

use super::AssessmentError;

/// Bound on each rubric or scoring document, in bytes.
pub const MAX_JSON_BYTES: usize = 16_384;

const MAX_DEPTH: usize = 32;

/// A JSON value whose numbers keep their source text (Go `json.Number`).
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    /// `null`.
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// A number as written in the source.
    Number(String),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<JsonValue>),
    /// An object (keys are unique).
    Object(JsonObject),
}

/// A JSON object with unique keys, iterated in sorted key order.
pub type JsonObject = BTreeMap<String, JsonValue>;

impl JsonValue {
    /// The object, when this value is one.
    pub fn as_object(&self) -> Option<&JsonObject> {
        match self {
            JsonValue::Object(o) => Some(o),
            _ => None,
        }
    }

    /// The string, when this value is one.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }
}

impl From<serde_json::Value> for JsonValue {
    fn from(v: serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => JsonValue::Null,
            serde_json::Value::Bool(b) => JsonValue::Bool(b),
            serde_json::Value::Number(n) => JsonValue::Number(n.to_string()),
            serde_json::Value::String(s) => JsonValue::String(s),
            serde_json::Value::Array(a) => {
                JsonValue::Array(a.into_iter().map(Into::into).collect())
            }
            serde_json::Value::Object(o) => {
                JsonValue::Object(o.into_iter().map(|(k, v)| (k, v.into())).collect())
            }
        }
    }
}

/// Go's `rubricFiniteNumber`: `Some(value)` for a JSON number that parses to
/// a finite `f64`. Strings and other types are never coerced.
pub fn finite_number(value: Option<&JsonValue>) -> Option<f64> {
    match value {
        Some(JsonValue::Number(raw)) => {
            let n: f64 = raw.parse().ok()?;
            n.is_finite().then_some(n)
        }
        _ => None,
    }
}

/// Parses `raw` strictly (Go `parseRubricSchemaJSON`). The error message is
/// prefixed with `field`; parser details may contain supplied text.
pub fn parse_strict(field: &str, raw: &str) -> Result<JsonValue, AssessmentError> {
    if raw.len() > MAX_JSON_BYTES {
        return Err(AssessmentError(format!(
            "{field} must be UTF-8 JSON within {MAX_JSON_BYTES} bytes"
        )));
    }
    let mut p = Parser {
        s: raw.as_bytes(),
        i: 0,
        src: raw,
    };
    let value = p
        .value(0)
        .map_err(|e| AssessmentError(format!("{field} must be unambiguous JSON: {e}")))?;
    p.ws();
    if p.i != p.s.len() {
        return Err(AssessmentError(format!(
            "{field} must contain a single JSON value"
        )));
    }
    Ok(value)
}

/// Rejects ambiguous, oversized and extended JSON documents, then decodes
/// them (Go `DecodeDocument`). Unknown fields are rejected when `T` uses
/// `deny_unknown_fields`.
pub fn decode_document<T: DeserializeOwned>(raw: &str) -> Result<T, AssessmentError> {
    parse_strict("document", raw)?;
    serde_json::from_str(raw).map_err(|e| AssessmentError(format!("document: {e}")))
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    src: &'a str,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting exceeds 32 levels".to_string());
        }
        self.ws();
        match self.peek() {
            None => Err("EOF".to_string()),
            Some(b'{') => {
                self.i += 1;
                let mut object = JsonObject::new();
                self.ws();
                match self.peek() {
                    None => return Err("EOF".to_string()),
                    Some(b'}') => {
                        self.i += 1;
                        return Ok(JsonValue::Object(object));
                    }
                    Some(b'"') => {}
                    Some(c) => return Err(format!("invalid character {}", quote_char(c))),
                }
                loop {
                    let key = self.string()?;
                    if object.contains_key(&key) {
                        return Err(format!("duplicate object key {}", crate::go::quote(&key)));
                    }
                    self.ws();
                    match self.peek() {
                        None => return Err("EOF".to_string()),
                        Some(b':') => self.i += 1,
                        Some(c) => return Err(syntax(c, "after object key")),
                    }
                    let v = self.value(depth + 1)?;
                    object.insert(key, v);
                    self.ws();
                    match self.peek() {
                        None => return Err("EOF".to_string()),
                        Some(b',') => {
                            self.i += 1;
                            self.ws();
                            match self.peek() {
                                None => return Err("EOF".to_string()),
                                Some(b'"') => {}
                                Some(c) => {
                                    return Err(syntax(
                                        c,
                                        "looking for beginning of object key string",
                                    ));
                                }
                            }
                        }
                        Some(b'}') => {
                            self.i += 1;
                            return Ok(JsonValue::Object(object));
                        }
                        Some(c) => return Err(syntax(c, "after object key:value pair")),
                    }
                }
            }
            Some(b'[') => {
                self.i += 1;
                let mut values = Vec::new();
                self.ws();
                match self.peek() {
                    None => return Err("EOF".to_string()),
                    Some(b']') => {
                        self.i += 1;
                        return Ok(JsonValue::Array(values));
                    }
                    _ => {}
                }
                loop {
                    values.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek() {
                        None => return Err("EOF".to_string()),
                        Some(b',') => self.i += 1,
                        Some(b']') => {
                            self.i += 1;
                            return Ok(JsonValue::Array(values));
                        }
                        Some(c) => return Err(syntax(c, "after array element")),
                    }
                }
            }
            Some(b'"') => Ok(JsonValue::String(self.string()?)),
            Some(b't') => self.literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.literal("false", JsonValue::Bool(false)),
            Some(b'n') => self.literal("null", JsonValue::Null),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.number(),
            Some(c) => Err(syntax(c, "looking for beginning of value")),
        }
    }

    fn literal(&mut self, word: &str, v: JsonValue) -> Result<JsonValue, String> {
        for (k, expected) in word.bytes().enumerate() {
            match self.peek() {
                None => return Err("unexpected EOF".to_string()),
                Some(c) if c == expected => self.i += 1,
                Some(c) => {
                    return Err(syntax(
                        c,
                        &format!(
                            "in literal {word} (expecting {})",
                            quote_char(word.as_bytes()[k])
                        ),
                    ));
                }
            }
        }
        Ok(v)
    }

    fn digits(&mut self) {
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
    }

    fn number(&mut self) -> Result<JsonValue, String> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        match self.peek() {
            None => return Err("unexpected EOF".to_string()),
            Some(b'0') => self.i += 1,
            Some(c) if c.is_ascii_digit() => self.digits(),
            Some(c) => return Err(syntax(c, "in numeric literal")),
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            match self.peek() {
                None => return Err("unexpected EOF".to_string()),
                Some(c) if c.is_ascii_digit() => self.digits(),
                Some(c) => return Err(syntax(c, "after decimal point in numeric literal")),
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            match self.peek() {
                None => return Err("unexpected EOF".to_string()),
                Some(c) if c.is_ascii_digit() => self.digits(),
                Some(c) => return Err(syntax(c, "in exponent of numeric literal")),
            }
        }
        Ok(JsonValue::Number(self.src[start..self.i].to_string()))
    }

    fn string(&mut self) -> Result<String, String> {
        // at opening quote
        self.i += 1;
        let mut out = String::new();
        loop {
            let Some(c) = self.peek() else {
                return Err("unexpected EOF".to_string());
            };
            match c {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    let Some(e) = self.peek() else {
                        return Err("unexpected EOF".to_string());
                    };
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            if (0xD800..0xDC00).contains(&first) {
                                // Try a low surrogate; Go replaces unpaired
                                // surrogates with U+FFFD.
                                if self.s[self.i..].starts_with(b"\\u") {
                                    let save = self.i;
                                    self.i += 2;
                                    let second = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&second) {
                                        let code =
                                            0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00);
                                        out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                                    } else {
                                        out.push('\u{fffd}');
                                        self.i = save;
                                    }
                                } else {
                                    out.push('\u{fffd}');
                                }
                            } else {
                                out.push(char::from_u32(first).unwrap_or('\u{fffd}'));
                            }
                        }
                        other => return Err(syntax(other, "in string escape code")),
                    }
                }
                c if c < 0x20 => return Err(syntax(c, "in string literal")),
                _ => {
                    // Copy one UTF-8 scalar.
                    let rest = &self.src[self.i..];
                    let ch = rest.chars().next().expect("valid utf-8");
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, String> {
        let mut v = 0u32;
        for _ in 0..4 {
            match self.peek() {
                None => return Err("unexpected EOF".to_string()),
                Some(c) if c.is_ascii_hexdigit() => {
                    v = v * 16 + (c as char).to_digit(16).expect("hex digit");
                    self.i += 1;
                }
                Some(c) => return Err(syntax(c, "in \\u hexadecimal character escape")),
            }
        }
        Ok(v)
    }
}

/// Go `encoding/json` syntax error text.
fn syntax(c: u8, context: &str) -> String {
    format!("invalid character {} {context}", quote_char(c))
}

/// Go `encoding/json` `quoteChar`: the byte as a single-quoted Go literal.
fn quote_char(c: u8) -> String {
    match c {
        b'\'' => "'\\''".to_string(),
        b'"' => "'\"'".to_string(),
        _ => {
            let q = crate::go::quote(&char::from(c).to_string());
            format!("'{}'", &q[1..q.len() - 1])
        }
    }
}

/// Length in bytes of Go's `json.Marshal` encoding of a value made of
/// objects (sorted keys), arrays, strings, finite numbers and booleans.
pub(crate) fn go_json_len(v: &serde_json::Value) -> usize {
    let mut out = String::new();
    encode_go(v, &mut out);
    out.len()
}

fn encode_go(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => {
            if let Some(f) = n.as_f64().filter(|_| n.is_f64()) {
                out.push_str(&go_json_float(f));
            } else {
                out.push_str(&n.to_string());
            }
        }
        serde_json::Value::String(s) => encode_go_string(s, out),
        serde_json::Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode_go(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode_go_string(k, out);
                out.push(':');
                encode_go(&o[k.as_str()], out);
            }
            out.push('}');
        }
    }
}

fn encode_go_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                out.push_str(&format!("\\u{:04x}", c as u32))
            }
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Go's `encoding/json` float64 formatting.
pub(crate) fn go_json_float(f: f64) -> String {
    let abs = f.abs();
    let exponent_form = abs != 0.0 && !(1e-6..1e21).contains(&abs);
    if !exponent_form {
        return crate::go::fmt_shortest_fixed(f);
    }
    let sci = format!("{:e}", f);
    let (mantissa, exp) = sci.split_once('e').expect("scientific");
    let exp: i32 = exp.parse().expect("exponent");
    let sign = if exp < 0 { '-' } else { '+' };
    // strconv pads the exponent to two digits; encoding/json then strips
    // the padding of negative exponents ("e-07" -> "e-7").
    let abs_exp = exp.unsigned_abs();
    if sign == '+' && abs_exp < 10 {
        format!("{mantissa}e+0{abs_exp}")
    } else {
        format!("{mantissa}e{sign}{abs_exp}")
    }
}
