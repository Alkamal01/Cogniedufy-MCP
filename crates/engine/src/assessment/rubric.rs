// SPDX-License-Identifier: MIT

use std::cmp::Ordering;

use super::decimal::Decimal;
use super::json::{JsonValue, MAX_JSON_BYTES, finite_number, go_json_len, parse_strict};
use super::{AssessmentError, err, reject_unknown_fields, valid_criterion_id};
use crate::go::{fmt_fixed, fmt_v, trim_space};
use crate::models::{
    ActivityType, AssessmentRubric, AssessmentRubricAnchor, AssessmentRubricCriterion,
};

/// Lowest passing_score, as a fraction of the criteria maximum, of a
/// decision-bound summative rubric.
pub const DECISION_RUBRIC_MINIMUM_PASSING_RATIO: f64 = 0.6;

/// Minimum number of criteria of a decision-bound MASTERY_CHALLENGE rubric.
pub const MASTERY_CHALLENGE_MINIMUM_CRITERIA: usize = 2;

/// Parses a bound rubric strictly: every declared scoring rule is kept or the
/// rubric is rejected.
pub fn parse_rubric(raw: &str) -> Result<AssessmentRubric, AssessmentError> {
    let mut rubric = AssessmentRubric::default();
    let parsed = parse_strict("rubric_json", raw)?;
    let Some(object) = parsed.as_object() else {
        return err("bound assessment rubric_json must be a canonical JSON object");
    };
    reject_unknown_fields(
        object,
        "rubric_json",
        &["criteria", "passing_score", "answer_key", "max_total"],
    )?;
    let Some(passing) = finite_number(object.get("passing_score")) else {
        return err("rubric_json.passing_score must be a finite JSON number");
    };
    rubric.passing_score = passing;
    if let Some(value) = object.get("answer_key") {
        match value.as_str() {
            Some(key) if !trim_space(key).is_empty() => rubric.answer_key = key.to_string(),
            _ => return err("rubric_json.answer_key must be a non-empty string when present"),
        }
    }
    let Some(JsonValue::Array(criteria)) = object.get("criteria") else {
        return err("rubric_json.criteria must be an array of defined criteria");
    };
    for (i, value) in criteria.iter().enumerate() {
        let Some(criterion_object) = value.as_object() else {
            return err(format!("rubric_json.criteria[{i}] must be an object"));
        };
        let field = format!("rubric_json.criteria[{i}]");
        reject_unknown_fields(
            criterion_object,
            &field,
            &["id", "description", "max_score", "anchors"],
        )?;
        let mut criterion = AssessmentRubricCriterion {
            id: criterion_object
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string(),
            description: criterion_object
                .get("description")
                .and_then(JsonValue::as_str)
                .unwrap_or_default()
                .to_string(),
            ..Default::default()
        };
        let Some(max_score) = finite_number(criterion_object.get("max_score")) else {
            return err(format!("{field}.max_score must be a finite JSON number"));
        };
        criterion.max_score = max_score;
        if let Some(value) = criterion_object.get("anchors") {
            let JsonValue::Array(anchors) = value else {
                return err(format!("{field}.anchors must be an array"));
            };
            for (j, value) in anchors.iter().enumerate() {
                let Some(anchor_object) = value.as_object() else {
                    return err(format!("{field}.anchors[{j}] must be an object"));
                };
                let anchor_field = format!("{field}.anchors[{j}]");
                reject_unknown_fields(anchor_object, &anchor_field, &["score", "description"])?;
                let Some(score) = finite_number(anchor_object.get("score")) else {
                    return err(format!("{anchor_field}.score must be a finite JSON number"));
                };
                let description = anchor_object
                    .get("description")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_default()
                    .to_string();
                criterion
                    .anchors
                    .push(AssessmentRubricAnchor { score, description });
            }
        }
        rubric.criteria.push(criterion);
    }
    if let Some(supplied) = object.get("max_total") {
        let mut maximum = Decimal::zero();
        for criterion in &rubric.criteria {
            // max_score values are finite JSON numbers at this point.
            maximum = maximum.add(&Decimal::from_f64(criterion.max_score).expect("finite"));
        }
        let expected = maximum.to_f64();
        let valid = finite_number(Some(supplied)).is_some_and(|v| v == expected);
        if !valid {
            return err(format!(
                "rubric_json.max_total contradicts the criteria, which total {}",
                fmt_v(expected)
            ));
        }
    }
    validate_rubric(&rubric)?;
    if go_json_len(&rubric_map(&rubric)) > MAX_JSON_BYTES {
        return err(format!(
            "canonical rubric_json exceeds {MAX_JSON_BYTES} bytes or contains invalid data"
        ));
    }
    Ok(rubric)
}

/// Structural validation of a rubric.
pub fn validate_rubric(rubric: &AssessmentRubric) -> Result<(), AssessmentError> {
    if rubric.criteria.is_empty() {
        return err("bound assessment rubric must contain at least one defined criterion");
    }
    let mut seen: Vec<&str> = Vec::with_capacity(rubric.criteria.len());
    let mut max_total = Decimal::zero();
    for (i, criterion) in rubric.criteria.iter().enumerate() {
        let id = criterion.id.as_str();
        if !valid_criterion_id(id) || seen.contains(&id) {
            return err(format!(
                "rubric_json.criteria[{i}].id must be unique and contain only letters, digits, underscores or hyphens (at least one letter or digit); preserve the exact case of curriculum criterion IDs"
            ));
        }
        if trim_space(&criterion.description).is_empty() {
            return err(format!(
                "rubric_json.criteria[{i}].description must define the observable performance being scored"
            ));
        }
        if !criterion.max_score.is_finite() || criterion.max_score <= 0.0 {
            return err(format!(
                "rubric_json.criteria[{i}].max_score must be positive and finite"
            ));
        }
        seen.push(id);
        max_total = max_total.add(&Decimal::from_f64(criterion.max_score).expect("finite"));
        let mut anchor_scores: Vec<f64> = Vec::new();
        for (j, anchor) in criterion.anchors.iter().enumerate() {
            if !anchor.score.is_finite()
                || anchor.score < 0.0
                || anchor.score > criterion.max_score
                || anchor_scores.contains(&anchor.score)
            {
                return err(format!(
                    "rubric_json.criteria[{i}].anchors[{j}].score must be unique and between zero and max_score"
                ));
            }
            anchor_scores.push(anchor.score);
            if trim_space(&anchor.description).is_empty() {
                return err(format!(
                    "rubric_json.criteria[{i}].anchors[{j}].description must define observable performance"
                ));
            }
        }
    }
    let max_value = max_total.to_f64();
    let passing = rubric.passing_score;
    if !max_value.is_finite()
        || !passing.is_finite()
        || passing <= 0.0
        || Decimal::from_f64(passing).expect("finite").cmp(&max_total) == Ordering::Greater
    {
        return err(
            "bound assessment passing_score must be positive and no greater than the finite criteria maximum",
        );
    }
    Ok(())
}

/// Applies the activity-specific floor of decision-bound summative rubrics
/// (MASTERY_CHALLENGE, TRANSFER_PROBE, RECALL_EXERCISE).
///
/// Go panics on non-finite scores here; this port reports an error instead.
pub fn validate_decision_rubric(
    activity_type: &ActivityType,
    rubric: &AssessmentRubric,
) -> Result<(), AssessmentError> {
    match activity_type {
        ActivityType::MasteryChallenge | ActivityType::TransferProbe | ActivityType::Recall => {}
        _ => return Ok(()),
    }
    if *activity_type == ActivityType::MasteryChallenge
        && rubric.criteria.len() < MASTERY_CHALLENGE_MINIMUM_CRITERIA
    {
        return err(format!(
            "MASTERY_CHALLENGE rubric_json must define at least {} criteria (got {}): split the task into independently scored observable criteria",
            MASTERY_CHALLENGE_MINIMUM_CRITERIA,
            rubric.criteria.len()
        ));
    }
    let mut max_total = Decimal::zero();
    for criterion in &rubric.criteria {
        let Some(d) = Decimal::from_f64(criterion.max_score) else {
            return err("assessment: decimal called with non-finite value");
        };
        max_total = max_total.add(&d);
    }
    let floor = max_total.mul_frac10((DECISION_RUBRIC_MINIMUM_PASSING_RATIO * 10.0) as i64, 1);
    let Some(passing) = Decimal::from_f64(rubric.passing_score) else {
        return err("assessment: decimal called with non-finite value");
    };
    if passing.cmp(&floor) == Ordering::Less {
        return err(format!(
            "{} rubric_json.passing_score {} is below the required floor: it must be at least {}% of the criteria maximum {}, i.e. passing_score >= {}",
            activity_type,
            fmt_v(rubric.passing_score),
            fmt_fixed(DECISION_RUBRIC_MINIMUM_PASSING_RATIO * 100.0, 0),
            fmt_v(max_total.to_f64()),
            fmt_v(floor.to_f64())
        ));
    }
    Ok(())
}

/// The canonical rubric document (answer key and anchors preserved).
pub fn rubric_map(rubric: &AssessmentRubric) -> serde_json::Value {
    use serde_json::{Map, Value, json};
    let criteria: Vec<Value> = rubric
        .criteria
        .iter()
        .map(|c| {
            let mut item = Map::new();
            item.insert("id".into(), Value::String(c.id.clone()));
            item.insert("description".into(), Value::String(c.description.clone()));
            item.insert("max_score".into(), json!(c.max_score));
            if !c.anchors.is_empty() {
                let anchors: Vec<Value> = c
                    .anchors
                    .iter()
                    .map(|a| json!({"score": a.score, "description": a.description}))
                    .collect();
                item.insert("anchors".into(), Value::Array(anchors));
            }
            Value::Object(item)
        })
        .collect();
    let mut out = Map::new();
    out.insert("criteria".into(), Value::Array(criteria));
    out.insert("passing_score".into(), json!(rubric.passing_score));
    if !rubric.answer_key.is_empty() {
        out.insert(
            "answer_key".into(),
            Value::String(rubric.answer_key.clone()),
        );
    }
    Value::Object(out)
}
