// SPDX-License-Identifier: MIT

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use super::decimal::Decimal;
use super::json::{
    JsonObject, JsonValue, MAX_JSON_BYTES, finite_number, go_json_len, parse_strict,
};
use super::{AssessmentError, err, reject_unknown_fields, validate_rubric};
use crate::go::{fmt_v, quote, trim_space};
use crate::models::AssessmentRubric;

/// Mechanically checked scoring, not a claim of evaluator trust.
#[derive(Clone, Debug, PartialEq)]
pub struct ScoreResult {
    /// Canonical score document (criteria in frozen order).
    pub score: Value,
    /// Exact total, rounded to the nearest `f64`.
    pub total: f64,
    /// Total at or above the passing score (exact comparison).
    pub passed: bool,
}

/// Parses and evaluates a `rubric_score_json` document.
pub fn evaluate_json(rubric: &AssessmentRubric, raw: &str) -> Result<ScoreResult, AssessmentError> {
    let parsed = parse_strict("rubric_score_json", raw)?;
    let Some(score) = parsed.as_object() else {
        return err("bound assessment rubric_score_json must be a canonical JSON object");
    };
    evaluate(rubric, score)
}

/// Evaluates criterion scores: all and only the frozen criterion IDs, each
/// exactly once. Optional aggregates are checked, never trusted.
pub fn evaluate(
    rubric: &AssessmentRubric,
    score: &JsonObject,
) -> Result<ScoreResult, AssessmentError> {
    validate_rubric(rubric)?;
    reject_unknown_fields(
        score,
        "rubric_score_json",
        &[
            "criteria_scores",
            "total",
            "max_total",
            "summary",
            "confidence",
        ],
    )?;
    let items: Vec<JsonObject> = match score.get("criteria_scores") {
        Some(JsonValue::Array(values)) => {
            let mut items = Vec::with_capacity(values.len());
            for value in values {
                let Some(item) = value.as_object() else {
                    return err("assessment criteria_scores must contain objects");
                };
                items.push(item.clone());
            }
            items
        }
        Some(JsonValue::Object(values)) => values
            .iter()
            .map(|(key, value)| {
                let mut item = match value {
                    JsonValue::Object(o) => o.clone(),
                    other => {
                        let mut m = JsonObject::new();
                        m.insert("score".into(), other.clone());
                        m
                    }
                };
                item.entry("id".to_string())
                    .or_insert_with(|| JsonValue::String(key.clone()));
                item
            })
            .collect(),
        _ => return err("assessment criteria_scores must be an array or object"),
    };

    let max_by_id: BTreeMap<&str, f64> = rubric
        .criteria
        .iter()
        .map(|c| (c.id.as_str(), c.max_score))
        .collect();
    let mut by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut total = Decimal::zero();
    let mut maximum = Decimal::zero();
    for item in &items {
        reject_unknown_fields(
            item,
            "criteria_scores item",
            &["id", "score", "evidence", "error_type", "max_score"],
        )?;
        let id = item
            .get("id")
            .and_then(JsonValue::as_str)
            .unwrap_or_default()
            .to_string();
        let Some(&max) = max_by_id.get(id.as_str()) else {
            return err(format!(
                "assessment score contains unknown criterion {}",
                quote(&id)
            ));
        };
        if by_id.contains_key(&id) {
            return err(format!(
                "assessment score contains duplicate criterion {}",
                quote(&id)
            ));
        }
        let value = match finite_number(item.get("score")) {
            Some(v) if !(v < 0.0 || v > max) => v,
            _ => {
                return err(format!(
                    "assessment score for {} must be a finite JSON number between 0 and {}",
                    quote(&id),
                    fmt_v(max)
                ));
            }
        };
        let evidence = match item.get("evidence").and_then(JsonValue::as_str) {
            Some(e) if !trim_space(e).is_empty() => e.to_string(),
            _ => {
                return err(format!(
                    "bound assessment score for criterion {} requires non-empty evidence from the learner response",
                    quote(&id)
                ));
            }
        };
        let mut normalized = Map::new();
        normalized.insert("id".into(), Value::String(id.clone()));
        normalized.insert("score".into(), json!(value));
        normalized.insert("evidence".into(), Value::String(evidence));
        if let Some(supplied) = item.get("max_score") {
            match finite_number(Some(supplied)) {
                Some(m) if m == max => {
                    normalized.insert("max_score".into(), json!(m));
                }
                _ => {
                    return err(format!(
                        "criterion {} max_score contradicts the frozen rubric",
                        quote(&id)
                    ));
                }
            }
        }
        if let Some(supplied) = item.get("error_type") {
            match supplied.as_str() {
                Some(e) if matches!(e, "" | "SYNTAX_ERROR" | "LOGIC_ERROR" | "KNOWLEDGE_GAP") => {
                    normalized.insert("error_type".into(), Value::String(e.to_string()));
                }
                _ => {
                    return err(format!(
                        "criterion {} has an invalid error_type",
                        quote(&id)
                    ));
                }
            }
        }
        by_id.insert(id, Value::Object(normalized));
        total = total.add(&Decimal::from_f64(value).expect("finite"));
        maximum = maximum.add(&Decimal::from_f64(max).expect("finite"));
    }
    if by_id.len() != rubric.criteria.len() {
        return err("assessment score must cover every frozen rubric criterion");
    }
    let total_value = total.to_f64();
    let max_value = maximum.to_f64();
    if !total_value.is_finite() || !max_value.is_finite() {
        return err("assessment aggregate must be finite");
    }
    for (key, expected) in [("total", total_value), ("max_total", max_value)] {
        if let Some(supplied) = score.get(key) {
            if finite_number(Some(supplied)) != Some(expected) {
                return err(format!(
                    "rubric_score_json.{key} contradicts the frozen rubric and criterion scores"
                ));
            }
        }
    }
    let canonical: Vec<Value> = rubric
        .criteria
        .iter()
        .map(|c| by_id[&c.id].clone())
        .collect();
    let mut out = Map::new();
    out.insert("criteria_scores".into(), Value::Array(canonical));
    out.insert("total".into(), json!(total_value));
    out.insert("max_total".into(), json!(max_value));
    if let Some(supplied) = score.get("summary") {
        match supplied.as_str() {
            Some(s) if !trim_space(s).is_empty() => {
                out.insert("summary".into(), Value::String(s.to_string()));
            }
            _ => return err("rubric_score_json.summary must be a non-empty string when present"),
        }
    }
    if let Some(supplied) = score.get("confidence") {
        match finite_number(Some(supplied)) {
            Some(c) if (0.0..=1.0).contains(&c) => {
                out.insert("confidence".into(), json!(c));
            }
            _ => return err("rubric_score_json.confidence must be a finite JSON number in [0, 1]"),
        }
    }
    let out = Value::Object(out);
    if go_json_len(&out) > MAX_JSON_BYTES {
        return err(format!(
            "canonical rubric_score_json exceeds {MAX_JSON_BYTES} bytes or contains invalid data"
        ));
    }
    let passed =
        total.cmp(&Decimal::from_f64(rubric.passing_score).expect("validated")) != Ordering::Less;
    Ok(ScoreResult {
        score: out,
        total: total_value,
        passed,
    })
}
