// SPDX-License-Identifier: MIT

//! Golden fixture loading and tolerant JSON comparison.

#![allow(dead_code)]

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Float tolerance.
pub const EPS: f64 = 1e-9;

/// One golden case.
pub struct Case {
    pub name: String,
    pub input: Value,
    pub output: Value,
}

/// Loads `tests/fixtures/<file>`.
pub fn load(file: &str) -> Vec<Case> {
    let path = format!("{}/tests/fixtures/{file}", env!("CARGO_MANIFEST_DIR"));
    let data = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let doc: Value = serde_json::from_str(&data).unwrap();
    doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| Case {
            name: c["name"].as_str().unwrap().to_string(),
            input: strip_nulls(c["input"].clone()),
            output: c["output"].clone(),
        })
        .collect()
}

/// Removes null object members so serde defaults apply (Go nil slices and
/// maps encode as null).
pub fn strip_nulls(v: Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(
            o.into_iter()
                .filter(|(_, v)| !v.is_null())
                .map(|(k, v)| (k, strip_nulls(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.into_iter().map(strip_nulls).collect()),
        other => other,
    }
}

/// Deserializes a field of a case input.
pub fn field<T: DeserializeOwned>(input: &Value, key: &str) -> T {
    match input.get(key) {
        Some(v) if !v.is_null() => {
            serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("field {key}: {e}\n{v}"))
        }
        // Absent (Go nil): the Rust zero value of the target type.
        _ => [
            Value::Null,
            Value::Array(vec![]),
            Value::Object(Default::default()),
        ]
        .into_iter()
        .find_map(|v| serde_json::from_value(v).ok())
        .unwrap_or_else(|| panic!("field {key}: absent and no zero value")),
    }
}

/// Serializes a Rust value.
pub fn json<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap()
}

fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    if s.len() < 20 || !s.as_bytes()[4].eq(&b'-') || !s.contains('T') {
        return None;
    }
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

/// Whether a value equals the Go zero value of its kind (or is absent).
pub fn is_zero(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty() || s == "0001-01-01T00:00:00Z",
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.values().all(is_zero),
    }
}

/// Paths (dot separated, `*` for array items) compared as multisets.
#[derive(Default, Clone)]
pub struct Options {
    pub unordered: Vec<String>,
}

/// Compares `actual` against the Go `expected` output; returns mismatches.
pub fn diff(expected: &Value, actual: &Value, opts: &Options) -> Vec<String> {
    let mut out = Vec::new();
    walk("$", expected, actual, opts, &mut out);
    out
}

fn float_eq(e: f64, a: f64) -> bool {
    (e - a).abs() <= EPS * e.abs().max(1.0)
}

fn walk(path: &str, e: &Value, a: &Value, opts: &Options, out: &mut Vec<String>) {
    match (e, a) {
        (Value::String(es), _) if es == "NaN" || es == "+Inf" || es == "-Inf" => {
            if !(a.is_null() || a.as_str() == Some(es)) {
                out.push(format!("{path}: expected {es}, got {a}"));
            }
        }
        (Value::Number(en), Value::Number(an)) => {
            if !float_eq(en.as_f64().unwrap(), an.as_f64().unwrap()) {
                out.push(format!("{path}: expected {en}, got {an}"));
            }
        }
        (Value::String(es), Value::String(as_)) => {
            if es != as_ {
                match (parse_time(es), parse_time(as_)) {
                    (Some(x), Some(y)) if x == y => {}
                    _ => out.push(format!("{path}: expected {es:?}, got {as_:?}")),
                }
            }
        }
        (Value::Array(ea), Value::Array(aa)) => {
            if ea.len() != aa.len() {
                out.push(format!(
                    "{path}: expected {} items, got {}\n  expected {e}\n  actual   {a}",
                    ea.len(),
                    aa.len()
                ));
                return;
            }
            if opts.unordered.iter().any(|p| p == path) {
                let mut used = vec![false; aa.len()];
                for (i, item) in ea.iter().enumerate() {
                    let found = aa.iter().enumerate().position(|(j, cand)| {
                        !used[j] && {
                            let mut tmp = Vec::new();
                            walk("", item, cand, opts, &mut tmp);
                            tmp.is_empty()
                        }
                    });
                    match found {
                        Some(j) => used[j] = true,
                        None => out.push(format!("{path}[{i}]: no match for {item}\n  actual {a}")),
                    }
                }
                return;
            }
            let child = format!("{path}.*");
            for (i, (x, y)) in ea.iter().zip(aa).enumerate() {
                let mut tmp = Vec::new();
                walk(&child, x, y, opts, &mut tmp);
                out.extend(
                    tmp.into_iter()
                        .map(|m| m.replacen(&child, &format!("{path}[{i}]"), 1)),
                );
            }
        }
        (Value::Object(eo), Value::Object(ao)) => {
            for (k, ev) in eo {
                let p = format!("{path}.{k}");
                match ao.get(k) {
                    Some(av) => walk(&p, ev, av, opts, out),
                    None if is_zero(ev) => {}
                    None => out.push(format!("{p}: missing in Rust output (expected {ev})")),
                }
            }
            for (k, av) in ao {
                if !eo.contains_key(k) && !is_zero(av) {
                    out.push(format!("{path}.{k}: unexpected Rust field {av}"));
                }
            }
        }
        _ if e == a || (is_zero(e) && is_zero(a)) => {}
        _ => out.push(format!("{path}: expected {e}, got {a}")),
    }
}

/// Runs `f` over every case of `file`, asserting the outputs match.
pub fn check_all(file: &str, opts: &Options, mut f: impl FnMut(&Case) -> Option<Value>) -> usize {
    let cases = load(file);
    let mut failures = Vec::new();
    let mut checked = 0;
    for case in &cases {
        let Some(actual) = f(case) else { continue };
        checked += 1;
        let d = diff(&case.output, &actual, opts);
        if !d.is_empty() {
            failures.push(format!("case {:?}:\n  {}", case.name, d.join("\n  ")));
        }
    }
    assert!(
        failures.is_empty(),
        "{file}: {} of {} cases differ\n{}",
        failures.len(),
        checked,
        failures
            .iter()
            .take(15)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(checked > 0, "{file}: no cases checked");
    checked
}
