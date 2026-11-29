#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! Compiler-verified PHX v1.0 Teacher-Student Distillation Loop backed by AMD Token Lab
//! (`DeepSeek-V4.1-Flash`) and in-process `phx-lang` / `phx-core` (`Gate-0x62`, `FP_OPS = 0`).

use crate::cegar::{classify_diagnostic_cegar, CegarRepairPair, TRACE_SCHEMA_V1};
use crate::client::{ChatMessage, TokenLabClient};
use phx_core::{PhxFrame64, TwoHeats};
use phx_lang::{compile_and_run_phx, render_frame_all_7_lenses, PhxExecutionResult};
use serde_json::{json, Value};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const PHX_GRAMMAR_BRIEF: &str = r#"You are a PHX v1.0 polyglot ternary compiler & internal-monologue teacher.
PHX v1.0 compiles strictly zero-float (`FP_OPS = 0`) programs into 64-byte / 200-trit Base-243 frames (`Gate-0x62`).

EXACT VALID PHX v1.0 SYNTAX (follow strictly -- every statement ends with `;`):
1. Root rational weight (`gyök` / `理` / `root`):
   - `gyök = 7/1;` (set exact rational)
   - `szoroz(3/2);` or `倍(3/2);` (multiply root weight)
   - `összegez(5/3);` or `和(5/3);` (add to root weight)
2. Mayan Long-Count temporal epoch anchor:
   - `b'ak'tun(1872000);` or `暦(144062);`
3. Bind 200-trit thought vector (length 1..=200 trits, scale p/q with q>=1, depth 0..=15):
   - Trits: `+1` = `satya` / `陽` / `pos`, `0` = `śūnya` / `空` / `zero`, `-1` = `asatya` / `陰` / `neg`
   - Normal bind: `nyāsa a = sūtra([satya, asatya, śūnya, satya], 3/4, 2);`
     or Shodō: `定 光 = 思([陽, 陰, 空, 陽], 3/4, 2);`
   - Linear exact-once bind (`linear let` / `一 定` / `egyszer`): STRICT RULE -- a linear variable name may appear AT MOST ONCE anywhere after its declaration (NEVER use a linear var twice in one expression like `tnand(x, x)` or across two statements!). Use non-linear `nyāsa`/`定` for reusable vectors, and reserve `linear let` / `一 定` for the final frame consumed exactly once by `jelige(g);` or `印(g);`!
   - Minimal verified example:
     ```phx
     gyök = 7/1;
     szoroz(3/2);
     összegez(5/3);
     b'ak'tun(1872000);
     nyāsa a = sūtra([satya, asatya, śūnya, satya], 3/4, 2);
     定 b = 思([陽, 陽, 空, 陽], 1/2, 2);
     sido r = a <~> b;
     tulosta(r);
     axioma(gyök == 73/6);
     linear let g = tnand(a, b);
     道;
     jelige(g);
     ```
4. Exact zero-multiply ternary contraction (`<~>` or `合(a, b)`):
   - `sido res = a <~> b;` or `定 響 = 合(a, b);`
5. Balanced ternary NAND (`tnand(a, b)`):
   - `linear let g = tnand(a, b);`
6. Yield safe-point: `道;`
7. Output & proofs:
   - `tulosta(res);` or `顕(res);`
   - `axioma(gyök == 73/6);` or `proba(gyök == 73/6);` or `証(理 == 2);`
8. Seal linear frame (`Gate-0x62`):
   - `jelige(g);` or `印(g);`

Output ONLY a single fenced ```phx ... ``` block containing a valid, self-contained PHX v1.0 program that compiles cleanly with zero errors and discharges at least one `axioma`/`proba`/`証` proof."#;

#[derive(Debug, Clone)]
pub struct TeachPhxOutcome {
    pub verified: bool,
    pub attempts: u32,
    pub model: String,
    pub phx_source: String,
    pub execution: Option<PhxExecutionResult>,
    pub mirror_7_languages: Vec<Vec<String>>,
    pub cegar_repairs: Vec<CegarRepairPair>,
    pub final_two_heats: (u8, u8),
    pub last_error: Option<String>,
    pub total_tokens: u64,
    pub saved_jsonl_path: Option<String>,
}

/// Extract ```phx ... ``` (or fallback ``` ... ```) block from LLM output.
pub fn extract_phx_code(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(start) = trimmed.find("```phx") {
        let after = &trimmed[start + 6..];
        let body = after.strip_prefix('\n').unwrap_or(after);
        if let Some(end) = body.find("```") {
            return body[..end].trim().to_string();
        }
    }
    if let Some(start) = trimmed.find("```") {
        let after = &trimmed[start + 3..];
        let body = match after.find('\n') {
            Some(nl) => &after[nl + 1..],
            None => after,
        };
        if let Some(end) = body.find("```") {
            return body[..end].trim().to_string();
        }
    }
    trimmed.to_string()
}

/// Decode hex frames into `PhxFrame64` and render all 7 human-language lenses for each frame.
pub fn mirror_frames_all_7(frames_hex: &[String]) -> Vec<Vec<String>> {
    let mut out = Vec::with_capacity(frames_hex.len());
    for h in frames_hex {
        if let Some(bytes) = decode_hex_64(h) {
            let frame = PhxFrame64 { bytes };
            let lines = render_frame_all_7_lenses(&frame)
                .into_iter()
                .map(|(lens, text)| format!("[{lens:?}] {text}"))
                .collect();
            out.push(lines);
        }
    }
    out
}

fn decode_hex_64(s: &str) -> Option<[u8; 64]> {
    let b = s.as_bytes();
    if b.len() != 128 {
        return None;
    }
    let mut out = [0u8; 64];
    let mut i = 0usize;
    while i < 64 {
        let hi = hex_nibble(b[2 * i])?;
        let lo = hex_nibble(b[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    Some(out)
}

const fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Run the live AMD Token Lab -> `phx-lang` compiler-verified teacher loop with automatic self-repair.
pub fn teach_phx_verified(
    client: &TokenLabClient,
    model: &str,
    topic: &str,
    max_retries: u32,
    temp_milli: u32,
    save_jsonl: bool,
) -> Result<TeachPhxOutcome, String> {
    let mut messages = vec![
        ChatMessage {
            role: "system".to_string(),
            content: PHX_GRAMMAR_BRIEF.to_string(),
        },
        ChatMessage {
            role: "user".to_string(),
            content: format!(
                "Write a concise, valid PHX v1.0 internal-monologue program modeling: {topic}\n\
                 Mix at least 4 of the 7 human languages (Hungarian/Sanskrit/Japanese Shodō/Finnish/Latin/Mayan/English), \
                 include a `gyök` rational evolution with an exact `axioma`/`proba`/`証` proof, \
                 create at least one `linear` frame consumed cleanly via `jelige`/`印`, and emit a `道;` safe-point yield."
            ),
        },
    ];

    let max_attempts = max_retries.min(4) + 1;
    let mut total_tokens: u64 = 0;
    let mut last_source = String::new();
    let mut last_error: Option<String> = None;
    let mut heats = TwoHeats::new(4, 4);
    let mut cegar_repairs: Vec<CegarRepairPair> = Vec::new();

    for attempt in 1..=max_attempts {
        // Pure-integer thermal modulation: shift temp_milli based on TwoHeats balance
        let adj_temp = if heats.tummo() > heats.water() {
            temp_milli.saturating_add(u32::from(heats.tummo() - heats.water()) * 50)
        } else {
            temp_milli.saturating_sub(u32::from(heats.water() - heats.tummo()) * 30)
        }
        .min(1200);

        let resp = client.chat_completions(model, &messages, 1024, adj_temp)?;
        total_tokens += resp.total_tokens;
        let code = extract_phx_code(&resp.content);
        last_source = code.clone();

        match compile_and_run_phx(&code) {
            Ok(exec) => {
                let mirrors = mirror_frames_all_7(&exec.frames_hex);
                let saved_path = if save_jsonl {
                    append_verified_trace(
                        topic,
                        &resp.model,
                        &code,
                        &exec,
                        &mirrors,
                        &cegar_repairs,
                        heats,
                    )
                    .ok()
                } else {
                    None
                };
                return Ok(TeachPhxOutcome {
                    verified: true,
                    attempts: attempt,
                    model: resp.model,
                    phx_source: code,
                    execution: Some(exec),
                    mirror_7_languages: mirrors,
                    cegar_repairs,
                    final_two_heats: (heats.tummo(), heats.water()),
                    last_error: None,
                    total_tokens,
                    saved_jsonl_path: saved_path,
                });
            }
            Err(diag) => {
                let err_str = diag.to_string();
                let (witness, next_heats) = classify_diagnostic_cegar(&diag, heats);
                heats = next_heats;
                let inv_id = witness.invariant_id.clone();
                let action = witness.repair_action.clone();
                cegar_repairs.push(CegarRepairPair {
                    repair_idx: attempt,
                    rejected_code: code.clone(),
                    witness,
                });
                last_error = Some(err_str.clone());
                messages.push(ChatMessage {
                    role: "assistant".to_string(),
                    content: format!("```phx\n{code}\n```"),
                });
                messages.push(ChatMessage {
                    role: "user".to_string(),
                    content: format!(
                        "CEGAR CounterexampleWitness [{inv_id} -> {action}] (TwoHeats tummo={}, water={}):\n  {err_str}\n\
                         Apply `{action}` and return ONLY the repaired ```phx ... ``` block.",
                        heats.tummo(),
                        heats.water()
                    ),
                });
            }
        }
    }

    Ok(TeachPhxOutcome {
        verified: false,
        attempts: max_attempts,
        model: model.to_string(),
        phx_source: last_source,
        execution: None,
        mirror_7_languages: Vec::new(),
        cegar_repairs,
        final_two_heats: (heats.tummo(), heats.water()),
        last_error,
        total_tokens,
        saved_jsonl_path: None,
    })
}

pub fn default_data_dir() -> PathBuf {
    env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".local/share/amd-tokenlab-phx")
}

fn append_verified_trace(
    topic: &str,
    model: &str,
    code: &str,
    exec: &PhxExecutionResult,
    mirrors: &[Vec<String>],
    cegar_repairs: &[CegarRepairPair],
    heats: TwoHeats,
) -> Result<String, String> {
    let dir = default_data_dir();
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let path = dir.join("verified_phx_traces.jsonl");
    let rec = json!({
        "schema_version": TRACE_SCHEMA_V1,
        "source": format!("amd-tokenlab/{model}:phx-compiler-verified"),
        "domain": "phx_64b_trit_internal_monologue",
        "license": "apache-2.0",
        "messages": [
            {"role": "system", "content": PHX_GRAMMAR_BRIEF},
            {"role": "user", "content": format!("Write a verified PHX v1.0 64B/trit internal-monologue program modeling: {topic}")},
            {"role": "assistant", "content": format!("```phx\n{code}\n```")}
        ],
        "cegar_repairs": cegar_repairs,
        "two_heats": {"tummo_u4": heats.tummo(), "water_u4": heats.water()},
        "phx_verification": {
            "capsule_id": exec.capsule.id,
            "frame_count": exec.capsule.frame_count,
            "total_frame_bytes": exec.capsule.total_frame_bytes,
            "fp_ops": exec.fp_ops,
            "proofs_discharged": exec.proofs_discharged,
            "yields": exec.yields,
            "root_weight_pq": [exec.root_weight_pq.0.to_string(), exec.root_weight_pq.1.to_string()],
            "lenses_used": exec.lenses_used,
            "frames_hex": exec.frames_hex,
            "mirror_7_languages": mirrors
        }
    });
    append_jsonl_line(&path, &rec)?;
    Ok(path.display().to_string())
}

pub fn append_jsonl_line(path: &Path, val: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create_dir_all failed: {e}"))?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("open {} failed: {e}", path.display()))?;
    let line = serde_json::to_string(val).map_err(|e| format!("json encode failed: {e}"))?;
    writeln!(f, "{line}").map_err(|e| format!("write failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_phx_fenced_and_inprocess_compile_work() {
        let sample = "Here is the trace:\n```phx\n理 = 1/1;\n倍(3/2);\n和(1/2);\n暦(144062);\n一 定 心 = 思([陽, 陰, 空, 陽, 陽], 5/8, 2);\n定 光 = 思([陽, 陽, 空, 陽, 陽], 4/5, 2);\n定 響 = 合(心, 光);\n顕(響);\n証(理 == 2);\n道;\n印(光);\n```";
        let code = extract_phx_code(sample);
        let res = compile_and_run_phx(&code).expect("sample shodo phx should compile");
        assert_eq!(res.fp_ops, 0);
        assert!(res.proofs_discharged >= 1);
        assert_eq!(res.yields, 1);
        let mirrors = mirror_frames_all_7(&res.frames_hex);
        assert!(!mirrors.is_empty());
        assert_eq!(mirrors[0].len(), 7);
    }
}
