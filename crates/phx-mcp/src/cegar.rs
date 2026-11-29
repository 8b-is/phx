#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! Zero-float (`FP_OPS = 0`) CEGAR Counterexample Witness, `phx-spherepop-trace/v1`
//! JSONL Trace Validator, and Multi-Model Council Router (`d3-flash` / `TwoHeats` ->
//! `DeepSeek-V4.1-Flash` | `Qwen3.8-27B` | `Gemma-4-31B-IT` | `MiniCPM-V-4.7-35B-A3B`).

use crate::client::{TokenLabClient, DEFAULT_DECISION_MODEL};
use phx_core::{InvariantId, RepairAction, TwoHeats, MALA_MODULUS};
use phx_lang::PhxDiagnostic;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const TRACE_SCHEMA_V1: &str = "phx-spherepop-trace/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CounterexampleWitness {
    pub invariant_id: String,
    pub failing_line: usize,
    pub failing_col: usize,
    pub observed_detail: String,
    pub repair_action: String,
    pub two_heats_before: (u8, u8),
    pub two_heats_after: (u8, u8),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CegarRepairPair {
    pub repair_idx: u32,
    pub rejected_code: String,
    pub witness: CounterexampleWitness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceViolation {
    pub invariant_id: String,
    pub line_num: usize,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrialAuditSummary {
    pub schema_version: String,
    pub lines_seen: usize,
    pub steps_seen: usize,
    pub repairs_seen: usize,
    pub saw_trial_start: bool,
    pub saw_trial_end: bool,
    pub fp_ops_zero_all: bool,
    pub violations: Vec<TraceViolation>,
}

impl TrialAuditSummary {
    pub fn is_valid(&self) -> bool {
        self.saw_trial_start
            && self.saw_trial_end
            && self.fp_ops_zero_all
            && self.violations.is_empty()
    }
}

/// Classify a `phx-lang` compiler diagnostic into an exact `InvariantId`, `RepairAction`,
/// and `TwoHeats` thermal adjustment (pure integer `u4` arithmetic, `FP_OPS = 0`).
pub fn classify_diagnostic_cegar(
    diag: &PhxDiagnostic,
    heats: TwoHeats,
) -> (CounterexampleWitness, TwoHeats) {
    let msg_lower = diag.message.to_ascii_lowercase();
    let (inv, repair, next_heats) = if msg_lower.contains("linear") {
        // Linear double-use -> dampen churn with water_u4+1
        let nh = TwoHeats::new(heats.tummo(), heats.water().saturating_add(1).min(15));
        (
            InvariantId::InvLinearCapability,
            RepairAction::EnforceLinearOnce,
            nh,
        )
    } else if msg_lower.contains("proof")
        || msg_lower.contains("axioma")
        || msg_lower.contains("proba")
    {
        let nh = TwoHeats::new(heats.tummo(), heats.water().saturating_add(1).min(15));
        (
            InvariantId::InvPrintableHeldRead,
            RepairAction::RestoreWitnessGate,
            nh,
        )
    } else if msg_lower.contains("denominator")
        || msg_lower.contains("ratio")
        || msg_lower.contains("0")
    {
        let nh = TwoHeats::new(heats.tummo(), heats.water().saturating_add(1).min(15));
        (InvariantId::InvGcdCoprime, RepairAction::NormalizePQ, nh)
    } else if msg_lower.contains("243") || msg_lower.contains("trit") {
        let nh = TwoHeats::new(heats.tummo(), heats.water().saturating_add(1).min(15));
        (
            InvariantId::InvBase243Range,
            RepairAction::ClampSentinel,
            nh,
        )
    } else {
        // Syntax/stagnation -> raise tummo_u4+1 to widen exploration
        let nh = TwoHeats::new(heats.tummo().saturating_add(1).min(15), heats.water());
        (
            InvariantId::InvLoopStagnation,
            RepairAction::ResetUnbound,
            nh,
        )
    };

    let witness = CounterexampleWitness {
        invariant_id: inv.as_str().to_string(),
        failing_line: diag.line,
        failing_col: diag.col,
        observed_detail: diag.message.clone(),
        repair_action: repair.as_str().to_string(),
        two_heats_before: (heats.tummo(), heats.water()),
        two_heats_after: (next_heats.tummo(), next_heats.water()),
    };
    (witness, next_heats)
}

/// Strictly validate a `phx-spherepop-trace/v1` JSONL trial buffer with zero floats.
pub fn validate_jsonl_trace(jsonl: &str) -> TrialAuditSummary {
    let mut summary = TrialAuditSummary {
        schema_version: TRACE_SCHEMA_V1.to_string(),
        fp_ops_zero_all: true,
        ..Default::default()
    };
    let mut expected_next_step: Option<u64> = None;

    for (idx, raw) in jsonl.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        summary.lines_seen += 1;

        let val: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                summary.violations.push(TraceViolation {
                    invariant_id: InvariantId::InvSchemaVersion.as_str().to_string(),
                    line_num,
                    detail: format!("invalid JSON: {e}"),
                });
                continue;
            }
        };

        if val.get("schema_version").and_then(Value::as_str) != Some(TRACE_SCHEMA_V1) {
            summary.violations.push(TraceViolation {
                invariant_id: InvariantId::InvSchemaVersion.as_str().to_string(),
                line_num,
                detail: "missing or mismatched schema_version phx-spherepop-trace/v1".to_string(),
            });
            continue;
        }

        if let Some(fp) = val.get("fp_ops").and_then(Value::as_u64) {
            if fp != 0 {
                summary.fp_ops_zero_all = false;
            }
        }
        if let Some(fp) = val.pointer("/totals/fp_ops").and_then(Value::as_u64) {
            if fp != 0 {
                summary.fp_ops_zero_all = false;
            }
        }

        match val.get("record_type").and_then(Value::as_str).unwrap_or("") {
            "trial_start" => {
                summary.saw_trial_start = true;
                expected_next_step = Some(1);
            }
            "step_frame" => {
                summary.steps_seen += 1;
                if let Some(step_val) = val.get("step_idx").and_then(Value::as_u64) {
                    if let Some(exp) = expected_next_step {
                        if step_val != exp {
                            summary.violations.push(TraceViolation {
                                invariant_id: InvariantId::InvStepOrder.as_str().to_string(),
                                line_num,
                                detail: format!("expected step_idx={exp}, observed {step_val}"),
                            });
                        }
                    }
                    expected_next_step = Some(step_val.saturating_add(1));
                }
                if let Some(mala) = val.get("mala_step").and_then(Value::as_u64) {
                    if mala >= u64::from(MALA_MODULUS) {
                        summary.violations.push(TraceViolation {
                            invariant_id: InvariantId::InvMalaBound.as_str().to_string(),
                            line_num,
                            detail: format!("mala_step={mala} >= 108"),
                        });
                    }
                }
                if let Some(hex64) = val.pointer("/frame64/hex64").and_then(Value::as_str) {
                    if hex64.len() != 128 || !hex64.to_ascii_lowercase().ends_with("62") {
                        summary.violations.push(TraceViolation {
                            invariant_id: InvariantId::InvGate0x62Seal.as_str().to_string(),
                            line_num,
                            detail: "frame64.hex64 must be 128 hex chars ending in Gate-0x62 (62)"
                                .to_string(),
                        });
                    }
                }
                if let (Some(t), Some(w)) = (
                    val.pointer("/two_heats/tummo_u4").and_then(Value::as_u64),
                    val.pointer("/two_heats/water_u4").and_then(Value::as_u64),
                ) {
                    if t > 15 || w > 15 {
                        summary.violations.push(TraceViolation {
                            invariant_id: InvariantId::InvTwoHeatsRange.as_str().to_string(),
                            line_num,
                            detail: format!("two_heats ({t}, {w}) out of u4 range 0..=15"),
                        });
                    }
                }
            }
            "cegar_repair" => {
                summary.repairs_seen += 1;
            }
            "trial_end" => {
                summary.saw_trial_end = true;
            }
            other => {
                summary.violations.push(TraceViolation {
                    invariant_id: InvariantId::InvSchemaVersion.as_str().to_string(),
                    line_num,
                    detail: format!("unknown record_type `{other}`"),
                });
            }
        }
    }

    if summary.saw_trial_start && !summary.saw_trial_end {
        summary.violations.push(TraceViolation {
            invariant_id: InvariantId::InvTrialEndMissing.as_str().to_string(),
            line_num: summary.lines_seen,
            detail: "trial_start observed without matching trial_end".to_string(),
        });
    }

    summary
}

/// Multi-Model Council Router: queries AMD Token Lab `/v1/systemone` (`d3-flash`) to assign
/// the optimal specialist teacher from `{DeepSeek-V4.1-Flash, Qwen3.8-27B, Gemma-4-31B-IT, MiniCPM-V-4.7-35B-A3B}`,
/// with deterministic zero-float fallback when `/v1/systemone` is unavailable.
pub fn council_select_teacher(client: &TokenLabClient, topic: &str) -> (String, Value) {
    let state = json!({ "topic": topic });
    let questions = json!({
        "specialist": {
            "type": "choice",
            "instructions": "Select the best teacher model specialty for this PHX / 8b-is topic.",
            "criteria": {
                "FormalPolyglot": "DeepSeek-V4.1-Flash — formal proofs, CEGAR, 7-language PHX, Lean/SPARK",
                "KernelSystems": "Qwen3.8-27B — Rust/Metal/Triton zero-float kernels, Shodo CoT, SpherePop",
                "CognitiveOntology": "Gemma-4-31B-IT — inner-speech psychology, Buddhism/Tantra, linguistics",
                "OpticalHardware": "MiniCPM-V-4.7-35B-A3B — M4ND4L0R4 64-petal smart-lens optical LoRA & edge hardware"
            }
        }
    });

    if let Ok(resp) = client.system_one(DEFAULT_DECISION_MODEL, &state, &questions) {
        let winner = resp
            .pointer("/decisions/specialist/winner")
            .or_else(|| resp.pointer("/result/specialist/winner"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let model = match winner {
            "KernelSystems" => "Qwen3.8-27B",
            "CognitiveOntology" => "Gemma-4-31B-IT",
            "OpticalHardware" => "MiniCPM-V-4.7-35B-A3B",
            "FormalPolyglot" => "DeepSeek-V4.1-Flash",
            _ => deterministic_topic_model(topic),
        };
        return (model.to_string(), resp);
    }

    let m = deterministic_topic_model(topic);
    (
        m.to_string(),
        json!({"router": "deterministic_zero_float_fallback", "selected_model": m}),
    )
}

pub fn deterministic_topic_model(topic: &str) -> &'static str {
    let low = topic.to_ascii_lowercase();
    if low.contains("mandala")
        || low.contains("m4nd4l0r4")
        || low.contains("smart-lens")
        || low.contains("optical")
        || low.contains("al-biruni")
    {
        "MiniCPM-V-4.7-35B-A3B"
    } else if low.contains("triton")
        || low.contains("metal")
        || low.contains("base-243")
        || low.contains("spherepop")
        || low.contains("shodo")
        || low.contains("kernel")
    {
        "Qwen3.8-27B"
    } else if low.contains("vygotsky")
        || low.contains("hurlburt")
        || low.contains("buddh")
        || low.contains("tummo")
        || low.contains("yogacara")
        || low.contains("panini")
        || low.contains("anendophasia")
    {
        "Gemma-4-31B-IT"
    } else {
        "DeepSeek-V4.1-Flash"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_phx_spherepop_trace_v1_jsonl() {
        let good_hex = format!("50485862{}62", "79".repeat(59));
        let trace = format!(
            "{{\"schema_version\":\"phx-spherepop-trace/v1\",\"record_type\":\"trial_start\",\"fp_ops\":0}}\n\
             {{\"schema_version\":\"phx-spherepop-trace/v1\",\"record_type\":\"step_frame\",\"step_idx\":1,\"mala_step\":1,\"two_heats\":{{\"tummo_u4\":5,\"water_u4\":3}},\"frame64\":{{\"hex64\":\"{good_hex}\"}}}}\n\
             {{\"schema_version\":\"phx-spherepop-trace/v1\",\"record_type\":\"cegar_repair\",\"step_idx\":1,\"repair_idx\":1}}\n\
             {{\"schema_version\":\"phx-spherepop-trace/v1\",\"record_type\":\"trial_end\",\"totals\":{{\"fp_ops\":0}}}}\n"
        );
        let audit = validate_jsonl_trace(&trace);
        assert!(audit.is_valid(), "violations: {:?}", audit.violations);
        assert_eq!(audit.steps_seen, 1);
        assert_eq!(audit.repairs_seen, 1);

        let bad = "{\"schema_version\":\"phx-spherepop-trace/v1\",\"record_type\":\"trial_start\"}\n\
                   {\"schema_version\":\"phx-spherepop-trace/v1\",\"record_type\":\"step_frame\",\"step_idx\":1,\"mala_step\":108}\n";
        let bad_audit = validate_jsonl_trace(bad);
        assert!(!bad_audit.is_valid());
        assert_eq!(bad_audit.violations.len(), 2); // mala_step >= 108 + missing trial_end
    }

    #[test]
    fn cegar_classifier_adjusts_two_heats_deterministically() {
        let diag = PhxDiagnostic {
            line: 8,
            col: 1,
            message: "linear value `aqua` consumed more than once".to_string(),
        };
        let (w, next_h) = classify_diagnostic_cegar(&diag, TwoHeats::new(4, 4));
        assert_eq!(w.invariant_id, "INV_LINEAR_CAPABILITY");
        assert_eq!(w.repair_action, "EnforceLinearOnce");
        assert_eq!(next_h.water(), 5);
    }
}
