// SPDX-License-Identifier: MIT

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::PhaseConfig;
use crate::algorithms::binary_entropy;
use crate::go;
use crate::models::{ConceptState, KnowledgeSpace, Phase};

/// Snapshot of state the phase FSM evaluates against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PhaseObservables {
    /// Current mean binary entropy over the graph.
    #[serde(with = "go::f64_nonfinite")]
    pub mean_entropy: f64,
    /// Entropy snapshot at DIAGNOSTIC entry (0 or NaN: none).
    #[serde(with = "go::f64_nonfinite")]
    pub phase_entry_entropy: f64,
    /// Qualified diagnostic items since the phase started.
    pub diagnostic_items_count: i64,
    /// Placeable concepts still unclassified.
    pub placement_unclassified: i64,
    /// Goal-relevant concepts estimated above the routing threshold.
    pub estimated_goal_relevant: i64,
    /// Goal-relevant concepts.
    pub total_goal_relevant: i64,
    /// Goal-relevant concepts below the exit threshold.
    pub below_exit_goal_relevant: i64,
}

/// FSM output.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PhaseEvaluation {
    /// Phase before.
    pub from: Phase,
    /// Phase after.
    pub to: Phase,
    /// Whether a transition occurred.
    pub transitioned: bool,
    /// Audit rationale.
    pub rationale: String,
}

fn eval(from: &Phase, to: Phase, transitioned: bool, rationale: String) -> PhaseEvaluation {
    PhaseEvaluation {
        from: from.clone(),
        to,
        transitioned,
        rationale,
    }
}

/// Computes the next phase; pure.
pub fn evaluate_phase(
    current: &Phase,
    obs: &PhaseObservables,
    cfg: &PhaseConfig,
) -> PhaseEvaluation {
    match current {
        Phase::Diagnostic => {
            let entropy_note = if obs.phase_entry_entropy > 0.0 && !obs.phase_entry_entropy.is_nan()
            {
                format!(
                    "entropy delta {} bits",
                    go::fmt_fixed(obs.phase_entry_entropy - obs.mean_entropy, 3)
                )
            } else {
                "no entropy snapshot".to_string()
            };
            let budget = cfg.n_diagnostic_max;
            if obs.placement_unclassified == 0 {
                return eval(
                    current,
                    Phase::Instruction,
                    true,
                    format!(
                        "DIAGNOSTIC→INSTRUCTION: adaptive placement classified every concept after {} items ({})",
                        obs.diagnostic_items_count, entropy_note
                    ),
                );
            }
            if budget > 0 && obs.diagnostic_items_count >= budget {
                return eval(
                    current,
                    Phase::Instruction,
                    true,
                    format!(
                        "DIAGNOSTIC→INSTRUCTION: placement item budget spent ({}/{}), {} concept(s) left unclassified ({})",
                        obs.diagnostic_items_count,
                        budget,
                        obs.placement_unclassified,
                        entropy_note
                    ),
                );
            }
            eval(
                current,
                current.clone(),
                false,
                format!(
                    "DIAGNOSTIC: {} concept(s) unclassified, items {}/{} ({}) — stay",
                    obs.placement_unclassified, obs.diagnostic_items_count, budget, entropy_note
                ),
            )
        }
        Phase::Instruction => {
            if obs.total_goal_relevant > 0 && obs.estimated_goal_relevant == obs.total_goal_relevant
            {
                return eval(
                    current,
                    Phase::Maintenance,
                    true,
                    format!(
                        "INSTRUCTION→MAINTENANCE: {}/{} goal-relevant concepts estimated above routing threshold",
                        obs.estimated_goal_relevant, obs.total_goal_relevant
                    ),
                );
            }
            eval(
                current,
                current.clone(),
                false,
                format!(
                    "INSTRUCTION: {}/{} goal-relevant concepts estimated above routing threshold — stay",
                    obs.estimated_goal_relevant, obs.total_goal_relevant
                ),
            )
        }
        Phase::Maintenance => {
            let exit = go::fmt_fixed(cfg.effective_mastery_exit_threshold(), 2);
            if obs.total_goal_relevant > 0 && obs.below_exit_goal_relevant > 0 {
                return eval(
                    current,
                    Phase::Instruction,
                    true,
                    format!(
                        "MAINTENANCE→INSTRUCTION: {} goal-relevant concept(s) estimated below the exit threshold {}",
                        obs.below_exit_goal_relevant, exit
                    ),
                );
            }
            eval(
                current,
                current.clone(),
                false,
                format!(
                    "MAINTENANCE: {}/{} goal-relevant concepts above routing threshold, none below exit threshold {} (hysteresis); recall needs are selected within this phase",
                    obs.estimated_goal_relevant, obs.total_goal_relevant, exit
                ),
            )
        }
        Phase::Other(s) => eval(
            current,
            current.clone(),
            false,
            format!("unrecognised phase {} — no transition", go::quote(s)),
        ),
    }
}

/// Mean binary entropy of P(L) over the graph concepts (absent or NaN
/// estimates count as P(L) = 0).
pub fn mean_binary_entropy_over_graph(
    graph: &KnowledgeSpace,
    states: &BTreeMap<String, ConceptState>,
) -> f64 {
    if graph.concepts.is_empty() {
        return 0.0;
    }
    let mut sum = 0.0;
    for c in &graph.concepts {
        let p = match states.get(c) {
            Some(cs) if !cs.p_mastery.is_nan() => cs.p_mastery,
            _ => 0.0,
        };
        sum += binary_entropy(p);
    }
    sum / graph.concepts.len() as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_exits_when_classified_or_budget_spent() {
        let cfg = PhaseConfig::new_default();
        let obs = PhaseObservables {
            placement_unclassified: 0,
            diagnostic_items_count: 3,
            ..Default::default()
        };
        let e = evaluate_phase(&Phase::Diagnostic, &obs, &cfg);
        assert!(e.transitioned && e.to == Phase::Instruction);
        assert!(e.rationale.contains("no entropy snapshot"));
        let obs = PhaseObservables {
            placement_unclassified: 2,
            diagnostic_items_count: 12,
            phase_entry_entropy: 0.9,
            mean_entropy: 0.4,
            ..Default::default()
        };
        let e = evaluate_phase(&Phase::Diagnostic, &obs, &cfg);
        assert!(
            e.transitioned && e.rationale.contains("entropy delta 0.500 bits"),
            "{}",
            e.rationale
        );
        let obs = PhaseObservables {
            placement_unclassified: 2,
            diagnostic_items_count: 11,
            ..Default::default()
        };
        assert!(!evaluate_phase(&Phase::Diagnostic, &obs, &cfg).transitioned);
    }

    #[test]
    fn instruction_maintenance_hysteresis() {
        let cfg = PhaseConfig::new_default();
        let obs = PhaseObservables {
            estimated_goal_relevant: 3,
            total_goal_relevant: 3,
            ..Default::default()
        };
        assert_eq!(
            evaluate_phase(&Phase::Instruction, &obs, &cfg).to,
            Phase::Maintenance
        );
        let obs = PhaseObservables {
            estimated_goal_relevant: 0,
            total_goal_relevant: 0,
            ..Default::default()
        };
        assert_eq!(
            evaluate_phase(&Phase::Instruction, &obs, &cfg).to,
            Phase::Instruction
        );
        let obs = PhaseObservables {
            estimated_goal_relevant: 2,
            total_goal_relevant: 3,
            below_exit_goal_relevant: 0,
            ..Default::default()
        };
        let e = evaluate_phase(&Phase::Maintenance, &obs, &cfg);
        assert!(!e.transitioned && e.rationale.contains("0.70"));
        let obs = PhaseObservables {
            total_goal_relevant: 3,
            below_exit_goal_relevant: 1,
            ..Default::default()
        };
        assert_eq!(
            evaluate_phase(&Phase::Maintenance, &obs, &cfg).to,
            Phase::Instruction
        );
    }

    #[test]
    fn unknown_phase_is_echoed() {
        let e = evaluate_phase(
            &Phase::parse(""),
            &PhaseObservables::default(),
            &PhaseConfig::new_default(),
        );
        assert!(!e.transitioned);
        assert_eq!(e.rationale, "unrecognised phase \"\" — no transition");
    }
}
