#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! `amd-tokenlab-phx-mcp`: Zero-float Rust MCP server (JSON-RPC 2.0 stdio) + CLI
//! uniting AMD Token Lab (`DeepSeek-V4.1-Flash` / `Qwen3.8-27B` / `Gemma-4-31B-IT`),
//! in-process `PHX v1.0` 64B/200-trit compilation & 7-language mirroring, and `smart-tree` MEM8.

mod cegar;
mod client;
mod phx_teacher;

use cegar::{council_select_teacher, validate_jsonl_trace};
use client::{ChatMessage, TokenLabClient, DEFAULT_DECISION_MODEL, DEFAULT_MODEL};
use phx_teacher::{append_jsonl_line, default_data_dir, teach_phx_verified};
use serde_json::{json, Value};
use std::env;
use std::io::{self, BufRead, Write};
use std::path::{Component, Path, PathBuf};

/// Confine an optional user-supplied output path strictly inside `base_dir`.
/// Rejects absolute paths, `..` / root / prefix components, and symlink escapes.
fn resolve_confined_output_path(base_dir: &Path, requested: Option<&str>) -> Result<PathBuf, String> {
    std::fs::create_dir_all(base_dir)
        .map_err(|e| format!("failed creating data dir `{}`: {e}", base_dir.display()))?;
    let base_canon = std::fs::canonicalize(base_dir)
        .map_err(|e| format!("failed canonicalizing data dir `{}`: {e}", base_dir.display()))?;

    let rel_raw = match requested {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => return Ok(base_canon.join("distilled_corpus.jsonl")),
    };

    let req_path = Path::new(rel_raw);
    if req_path.is_absolute() {
        return Err(format!(
            "output_path must be relative to data dir, got absolute path `{rel_raw}`"
        ));
    }

    let mut clean_rel = PathBuf::new();
    let mut normal_count = 0usize;
    for comp in req_path.components() {
        match comp {
            Component::Normal(seg) => {
                clean_rel.push(seg);
                normal_count += 1;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "output_path contains forbidden path component: `{rel_raw}`"
                ));
            }
        }
    }
    if normal_count == 0 {
        return Err("output_path must specify a filename".to_string());
    }

    let candidate = base_canon.join(&clean_rel);
    let parent = candidate
        .parent()
        .ok_or_else(|| "output_path has no parent directory".to_string())?;
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("failed creating output parent dir: {e}"))?;
    let parent_canon = std::fs::canonicalize(parent)
        .map_err(|e| format!("failed canonicalizing output parent dir: {e}"))?;
    if !parent_canon.starts_with(&base_canon) {
        return Err(format!(
            "output_path escapes confined data directory: `{rel_raw}`"
        ));
    }

    let file_name = candidate
        .file_name()
        .ok_or_else(|| "output_path must end in a filename".to_string())?;
    let final_path = parent_canon.join(file_name);
    if final_path.symlink_metadata().is_ok() {
        let target_canon = std::fs::canonicalize(&final_path)
            .map_err(|e| format!("failed canonicalizing existing output_path: {e}"))?;
        if !target_canon.starts_with(&base_canon) {
            return Err(format!(
                "output_path symlink escapes confined data directory: `{rel_raw}`"
            ));
        }
    }

    Ok(final_path)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--mcp" {
        if let Err(e) = run_mcp_stdio() {
            eprintln!("amd-tokenlab-phx-mcp fatal error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let client = match TokenLabClient::from_local_config() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("config error: {e}");
            std::process::exit(1);
        }
    };

    match args[0].as_str() {
        "--models" => match client.list_models() {
            Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default()),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
        "--chat" => {
            let prompt = args
                .get(1)
                .cloned()
                .unwrap_or_else(|| "Say hello in one line.".to_string());
            let model = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| DEFAULT_MODEL.to_string());
            let msgs = vec![ChatMessage {
                role: "user".to_string(),
                content: prompt,
            }];
            match client.chat_completions(&model, &msgs, 512, 200) {
                Ok(r) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "model": r.model,
                            "content": r.content,
                            "reasoning_content": r.reasoning_content,
                            "usage": {
                                "prompt_tokens": r.prompt_tokens,
                                "completion_tokens": r.completion_tokens,
                                "total_tokens": r.total_tokens
                            }
                        }))
                        .unwrap_or_default()
                    );
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        "--teach-phx" => {
            let topic = args.get(1).cloned().unwrap_or_else(|| {
                "Two Heats (Tummo arousal vs Warm-Water damping) & 108-mala equilibrium".to_string()
            });
            let model = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| DEFAULT_MODEL.to_string());
            match teach_phx_verified(&client, &model, &topic, 2, 200, true) {
                Ok(out) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&outcome_to_json(&out)).unwrap_or_default()
                    );
                    if !out.verified {
                        std::process::exit(2);
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        "--council-teach-phx" => {
            let topic = args.get(1).cloned().unwrap_or_else(|| {
                "M4ND4L0R4 optical LoRA Smart-Lens TwoHeats & SpherePop mod-108 equilibrium"
                    .to_string()
            });
            let (selected_model, routing_receipt) = council_select_teacher(&client, &topic);
            match teach_phx_verified(&client, &selected_model, &topic, 2, 200, true) {
                Ok(out) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "council_selected_model": selected_model,
                            "router_receipt": routing_receipt,
                            "result": outcome_to_json(&out),
                        }))
                        .unwrap_or_default()
                    );
                    if !out.verified {
                        std::process::exit(2);
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        "--verify-trace" => {
            let path = args.get(1).cloned().unwrap_or_default();
            match std::fs::read_to_string(&path) {
                Ok(txt) => {
                    let audit = validate_jsonl_trace(&txt);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&audit).unwrap_or_default()
                    );
                    if !audit.is_valid() {
                        std::process::exit(2);
                    }
                }
                Err(e) => {
                    eprintln!("failed reading trace `{path}`: {e}");
                    std::process::exit(1);
                }
            }
        }
        "--systemone" => {
            let situation = args.get(1).cloned().unwrap_or_else(|| {
                "M4ND4L0R4 64-petal optical LoRA frame with HELD=true and READ=true".to_string()
            });
            let model = args
                .get(2)
                .cloned()
                .unwrap_or_else(|| DEFAULT_DECISION_MODEL.to_string());
            let (st, qs) = default_systemone_triage(&situation);
            match client.system_one(&model, &st, &qs) {
                Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default()),
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
        }
        other => {
            eprintln!(
                "Unknown flag `{other}`. Use `--mcp`, `--models`, `--chat <prompt> [model]`, `--teach-phx <topic> [model]`, or `--systemone <situation> [d3-flash|d3|Clef]`."
            );
            std::process::exit(2);
        }
    }
}

fn outcome_to_json(out: &phx_teacher::TeachPhxOutcome) -> Value {
    json!({
        "verified": out.verified,
        "attempts": out.attempts,
        "model": out.model,
        "total_tokens": out.total_tokens,
        "phx_source": out.phx_source,
        "execution": out.execution,
        "mirror_7_languages": out.mirror_7_languages,
        "cegar_repairs": out.cegar_repairs,
        "final_two_heats": {"tummo_u4": out.final_two_heats.0, "water_u4": out.final_two_heats.1},
        "last_error": out.last_error,
        "saved_jsonl_path": out.saved_jsonl_path,
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "tokenlab_models",
            "description": "List live models available on AMD Token Lab (https://api.tokenlab.amd.com/v1), including DeepSeek-V4.1-Flash, Qwen3.8-27B, and Gemma-4-31B-IT.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "tokenlab_chat",
            "description": "Run zero-float chat completion on AMD Token Lab (default: DeepSeek-V4.1-Flash). Temperature is specified in integer millidegrees (temp_milli, e.g. 200 = 0.200).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": {"type": "string"},
                    "system": {"type": "string"},
                    "model": {"type": "string", "default": "DeepSeek-V4.1-Flash"},
                    "max_tokens": {"type": "integer", "default": 1024},
                    "temp_milli": {"type": "integer", "default": 200}
                },
                "required": ["prompt"]
            }
        },
        {
            "name": "tokenlab_teach_phx",
            "description": "Compiler-verified PHX v1.0 teacher loop: prompts DeepSeek-V4.1-Flash to synthesize a 7-language/Shodō 64B-trit PHX internal-monologue program, compiles & verifies it in-process with phx-lang (auto-repairing on compiler diagnostics), renders the 7-language mirror, and saves verified SFT/RLVR rows to JSONL.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "topic": {"type": "string"},
                    "model": {"type": "string", "default": "DeepSeek-V4.1-Flash"},
                    "max_retries": {"type": "integer", "default": 2},
                    "temp_milli": {"type": "integer", "default": 200},
                    "save_jsonl": {"type": "boolean", "default": true}
                },
                "required": ["topic"]
            }
        },
        {
            "name": "tokenlab_distill_corpus",
            "description": "Distill a batch of prompts through AMD Token Lab (DeepSeek-V4.1-Flash) into a deduplicated ChatML SFT/RLVR JSONL file for local training or blending into omni-2026-kernel-sec-reasoning-blend.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompts": {"type": "array", "items": {"type": "string"}},
                    "system": {"type": "string"},
                    "domain": {"type": "string", "default": "tokenlab_distill"},
                    "model": {"type": "string", "default": "DeepSeek-V4.1-Flash"},
                    "max_tokens": {"type": "integer", "default": 1024},
                    "temp_milli": {"type": "integer", "default": 200},
                    "output_path": {"type": "string"}
                },
                "required": ["prompts"]
            }
        },
        {
            "name": "tokenlab_smart_tree_teach",
            "description": "Synthesize a concise, verified technical answer on AMD Token Lab and log a Smart-Tree MEM8 WaveQaPacket teaching payload (with optional verified PHX proof).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "question": {"type": "string"},
                    "model": {"type": "string", "default": "DeepSeek-V4.1-Flash"},
                    "include_phx_proof": {"type": "boolean", "default": false}
                },
                "required": ["question"]
            }
        },
        {
            "name": "tokenlab_systemone",
            "description": "Query AMD Token Lab /v1/systemone (d3-flash, d3, Clef) for calibrated choice/noul/score decision probabilities converted purely in integer basis points, reduced p/q, TwoHeats, and a PhxFrame64 Gate-0x62 seal.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "model": {"type": "string", "default": "d3-flash"},
                    "state": {"type": "object"},
                    "questions": {"type": "object"},
                    "situation": {"type": "string"}
                }
            }
        },
        {
            "name": "tokenlab_council_teach_phx",
            "description": "Multi-Model Council Router + CEGAR PHX teacher: uses d3-flash /v1/systemone to route the topic to the specialist teacher (DeepSeek-V4.1-Flash, Qwen3.8-27B, Gemma-4-31B-IT, or MiniCPM-V-4.7-35B-A3B), then runs TwoHeats-modulated CEGAR compiler verification and records both accepted and cegar_repair pairs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "topic": {"type": "string"},
                    "max_retries": {"type": "integer", "default": 2},
                    "temp_milli": {"type": "integer", "default": 200},
                    "save_jsonl": {"type": "boolean", "default": true}
                },
                "required": ["topic"]
            }
        },
        {
            "name": "tokenlab_verify_trace",
            "description": "Zero-float oracle validator for phx-spherepop-trace/v1 JSONL logs (checks FP_OPS=0, Gate-0x62 hex64, mala_step<108, TwoHeats u4 bounds, step ordering, and trial_start/trial_end completeness).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "jsonl": {"type": "string"}
                },
                "required": ["jsonl"]
            }
        }
    ])
}

fn default_systemone_triage(situation: &str) -> (Value, Value) {
    (
        json!({ "situation": situation }),
        json!({
            "tier": {
                "type": "choice",
                "instructions": "Which 8b-is covenant tier owns this artifact?",
                "criteria": {
                    "Privacy": "PII scrubbing, 0600 keys, sanctuary perimeter",
                    "Hardware": "local ternary RL, Pi/ESP32/M1/DLP-Link optical LoRA",
                    "Research": "open reproducible benchmarks and PHX formal proofs"
                }
            },
            "printable": {
                "type": "noul",
                "instructions": "Does the input maintain HELD && READ constitutional grounding?"
            },
            "salience": {
                "type": "score",
                "instructions": "Rate zero-float sovereign significance",
                "criteria": ["Low", "Medium", "High"]
            }
        }),
    )
}

fn dispatch_tool(name: &str, args: &Value) -> Result<Value, String> {
    let client = TokenLabClient::from_local_config()?;
    match name {
        "tokenlab_models" => client.list_models(),
        "tokenlab_chat" => {
            let prompt = args
                .get("prompt")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required `prompt`".to_string())?;
            let model = args
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_MODEL);
            let max_tokens = args
                .get("max_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(1024)
                .min(16384) as u32;
            let temp_milli = args
                .get("temp_milli")
                .and_then(Value::as_u64)
                .unwrap_or(200)
                .min(2000) as u32;
            let mut msgs = Vec::new();
            if let Some(sys) = args.get("system").and_then(Value::as_str) {
                if !sys.trim().is_empty() {
                    msgs.push(ChatMessage {
                        role: "system".to_string(),
                        content: sys.to_string(),
                    });
                }
            }
            msgs.push(ChatMessage {
                role: "user".to_string(),
                content: prompt.to_string(),
            });
            let r = client.chat_completions(model, &msgs, max_tokens, temp_milli)?;
            Ok(json!({
                "model": r.model,
                "content": r.content,
                "reasoning_content": r.reasoning_content,
                "usage": {
                    "prompt_tokens": r.prompt_tokens,
                    "completion_tokens": r.completion_tokens,
                    "total_tokens": r.total_tokens
                }
            }))
        }
        "tokenlab_teach_phx" => {
            let topic = args
                .get("topic")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required `topic`".to_string())?;
            let model = args
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_MODEL);
            let max_retries = args
                .get("max_retries")
                .and_then(Value::as_u64)
                .unwrap_or(2)
                .min(4) as u32;
            let temp_milli = args
                .get("temp_milli")
                .and_then(Value::as_u64)
                .unwrap_or(200)
                .min(2000) as u32;
            let save_jsonl = args
                .get("save_jsonl")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let out =
                teach_phx_verified(&client, model, topic, max_retries, temp_milli, save_jsonl)?;
            Ok(outcome_to_json(&out))
        }
        "tokenlab_distill_corpus" => {
            let prompts = args
                .get("prompts")
                .and_then(Value::as_array)
                .ok_or_else(|| "missing required `prompts` array".to_string())?;
            let model = args
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_MODEL);
            let domain = args
                .get("domain")
                .and_then(Value::as_str)
                .unwrap_or("tokenlab_distill");
            let system = args.get("system").and_then(Value::as_str).unwrap_or(
                "Provide rigorous, concise, zero-fluff engineering answers suitable for SFT/RLVR distillation.",
            );
            let max_tokens = args
                .get("max_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(1024)
                .min(8192) as u32;
            let temp_milli = args
                .get("temp_milli")
                .and_then(Value::as_u64)
                .unwrap_or(200)
                .min(2000) as u32;
            let out_path = resolve_confined_output_path(
                &default_data_dir(),
                args.get("output_path").and_then(Value::as_str),
            )?;

            let mut written: usize = 0;
            let mut total_tokens: u64 = 0;
            for item in prompts {
                let Some(p) = item.as_str() else { continue };
                let msgs = vec![
                    ChatMessage {
                        role: "system".to_string(),
                        content: system.to_string(),
                    },
                    ChatMessage {
                        role: "user".to_string(),
                        content: p.to_string(),
                    },
                ];
                let r = client.chat_completions(model, &msgs, max_tokens, temp_milli)?;
                total_tokens += r.total_tokens;
                let row = json!({
                    "source": format!("amd-tokenlab/{}", r.model),
                    "domain": domain,
                    "license": "apache-2.0",
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": p},
                        {"role": "assistant", "content": r.content}
                    ],
                    "reasoning_content": r.reasoning_content
                });
                append_jsonl_line(&out_path, &row)?;
                written += 1;
            }
            Ok(json!({
                "written_rows": written,
                "total_tokens": total_tokens,
                "output_path": out_path.display().to_string(),
                "model": model
            }))
        }
        "tokenlab_smart_tree_teach" => {
            let question = args
                .get("question")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required `question`".to_string())?;
            let model = args
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_MODEL);
            let include_phx = args
                .get("include_phx_proof")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let msgs = vec![
                ChatMessage {
                    role: "system".to_string(),
                    content: "Answer concisely and accurately in 2-4 crisp technical sentences for a Smart-Tree MEM8 semantic cache packet.".to_string(),
                },
                ChatMessage {
                    role: "user".to_string(),
                    content: question.to_string(),
                },
            ];
            let r = client.chat_completions(model, &msgs, 512, 100)?;
            let phx_proof = if include_phx {
                Some(outcome_to_json(&teach_phx_verified(
                    &client, model, question, 1, 200, true,
                )?))
            } else {
                None
            };
            let log_path = default_data_dir().join("mem8_teach_log.jsonl");
            let packet = json!({
                "operation": "teach",
                "question": question,
                "answer": r.content,
                "teacher_model": format!("amd-tokenlab/{}", r.model),
                "total_tokens": r.total_tokens,
                "phx_proof": phx_proof
            });
            append_jsonl_line(&log_path, &packet)?;
            Ok(json!({
                "mem8_packet": packet,
                "logged_to": log_path.display().to_string()
            }))
        }
        "tokenlab_systemone" => {
            let model = args
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_DECISION_MODEL);
            let situation = args
                .get("situation")
                .and_then(Value::as_str)
                .unwrap_or("Sovereign PHX Gate-0x62 optical/ternary evaluation");
            let (def_st, def_qs) = default_systemone_triage(situation);
            let st = args.get("state").unwrap_or(&def_st);
            let qs = args.get("questions").unwrap_or(&def_qs);
            client.system_one(model, st, qs)
        }
        "tokenlab_council_teach_phx" => {
            let topic = args
                .get("topic")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required `topic`".to_string())?;
            let max_retries = args
                .get("max_retries")
                .and_then(Value::as_u64)
                .unwrap_or(2)
                .min(4) as u32;
            let temp_milli = args
                .get("temp_milli")
                .and_then(Value::as_u64)
                .unwrap_or(200)
                .min(2000) as u32;
            let save_jsonl = args
                .get("save_jsonl")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let (selected_model, routing_receipt) = council_select_teacher(&client, topic);
            let out = teach_phx_verified(
                &client,
                &selected_model,
                topic,
                max_retries,
                temp_milli,
                save_jsonl,
            )?;
            Ok(json!({
                "council_selected_model": selected_model,
                "router_receipt": routing_receipt,
                "result": outcome_to_json(&out)
            }))
        }
        "tokenlab_verify_trace" => {
            let jsonl = args
                .get("jsonl")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required `jsonl`".to_string())?;
            let audit = validate_jsonl_trace(jsonl);
            Ok(json!({
                "valid": audit.is_valid(),
                "audit": audit
            }))
        }
        _ => Err(format!("unknown tool `{name}`")),
    }
}

fn run_mcp_stdio() -> Result<(), String> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line.map_err(|e| format!("stdin read error: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {"code": -32700, "message": format!("parse error: {e}")}
                });
                writeln!(stdout, "{err_resp}").map_err(|e| e.to_string())?;
                stdout.flush().map_err(|e| e.to_string())?;
                continue;
            }
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // JSON-RPC notifications (no id) require no response.
        if id.is_none() && method.starts_with("notifications/") {
            continue;
        }

        let response = match method {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {
                        "name": "amd-tokenlab-phx-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }),
            "ping" => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"tools": tool_definitions()}
            }),
            "tools/call" => {
                let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let tool_args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match dispatch_tool(tool_name, &tool_args) {
                    Ok(val) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                            }]
                        }
                    }),
                    Err(msg) => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "isError": true,
                            "content": [{"type": "text", "text": msg}]
                        }
                    }),
                }
            }
            _ => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": format!("method not found: {method}")}
            }),
        };

        writeln!(stdout, "{response}").map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::resolve_confined_output_path;

    #[test]
    fn confined_output_path_allows_default_and_nested_relative() {
        let base = std::env::temp_dir().join(format!(
            "phx_mcp_confine_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let default_p = resolve_confined_output_path(&base, None).expect("default path ok");
        let base_canon = std::fs::canonicalize(&base).unwrap();
        assert_eq!(default_p, base_canon.join("distilled_corpus.jsonl"));

        let nested = resolve_confined_output_path(&base, Some("sub/batch.jsonl"))
            .expect("nested relative ok");
        assert_eq!(nested, base_canon.join("sub").join("batch.jsonl"));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn confined_output_path_rejects_absolute_and_parent_traversal() {
        let base = std::env::temp_dir().join(format!(
            "phx_mcp_reject_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        assert!(resolve_confined_output_path(&base, Some("/etc/passwd")).is_err());
        assert!(resolve_confined_output_path(&base, Some("../escape.jsonl")).is_err());
        assert!(resolve_confined_output_path(&base, Some("a/../../escape.jsonl")).is_err());
        assert!(resolve_confined_output_path(&base, Some(".")).is_err());
        let _ = std::fs::remove_dir_all(&base);
    }
}
