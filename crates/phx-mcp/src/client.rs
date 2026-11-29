#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! Zero-float OpenAI-compatible + `/v1/systemone` HTTP client for AMD Token Lab (`https://api.tokenlab.amd.com/v1`).
//! API key is resolved strictly from local env/`0600` config files and passed via stdin to `curl`
//! (`--config -`) so secrets never appear in argv/process tables.

use phx_core::{gcd_u128, HumanLens, PhxFrame64, PhxOp, TwoHeats, PHX_TRIT_COUNT};
use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

pub const DEFAULT_BASE_URL: &str = "https://api.tokenlab.amd.com/v1";
pub const DEFAULT_MODEL: &str = "DeepSeek-V4.1-Flash";
pub const DEFAULT_DECISION_MODEL: &str = "d3-flash";
pub const FALLBACK_MODELS: &[&str] = &[
    "Qwen3.8-27B",
    "Gemma-4-31B-IT",
    "MiniCPM-V-4.7-35B-A3B",
    "DeepSeek-V4-Flash",
    "DeepSeek-V4.1-Flash",
    "MiniCPM5-2B",
    "MiniCPM-V-4.7-1B",
];
pub const DECISION_MODELS: &[&str] = &["d3-flash", "d3", "Clef"];

#[derive(Debug, Clone)]
pub struct TokenLabClient {
    pub base_url: String,
    api_key: String,
}

#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone)]
pub struct ChatResponse {
    pub model: String,
    pub content: String,
    pub reasoning_content: Option<String>,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

/// Pure integer decimal parser (`"0.9990925"` -> `9991` bps, `"1.0"` -> `10000`, `"0.72926"` -> `7293`).
/// Completely free of IEEE-754 floating-point arithmetic.
pub fn parse_decimal_bps_zero_float(raw: &str) -> u32 {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') {
        return 0;
    }
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => (i.trim(), f.trim()),
        None => (s, ""),
    };
    let int_val: u32 = int_part.parse().unwrap_or(0);
    if int_val >= 1 {
        return 10_000;
    }
    let mut digits = [0u32; 5];
    let mut count = 0usize;
    for b in frac_part.bytes() {
        if b.is_ascii_digit() {
            digits[count] = u32::from(b - b'0');
            count += 1;
            if count == 5 {
                break;
            }
        } else {
            break;
        }
    }
    let mut bps = digits[0] * 1000 + digits[1] * 100 + digits[2] * 10 + digits[3];
    if digits[4] >= 5 {
        bps += 1;
    }
    bps.min(10_000)
}

/// Parses a `serde_json::Value` representing a `[0, 1]` probability cleanly without calling `as_f64()`.
pub fn json_prob_to_bps(v: &Value) -> u32 {
    let raw = serde_json::to_string(v).unwrap_or_default();
    parse_decimal_bps_zero_float(&raw)
}

/// Reduces `bps / 10_000` into `(p, q)` via Euclidean GCD (`gcd_u128`).
pub fn bps_to_reduced_pq(bps: u32) -> (u16, u16) {
    let n = u128::from(bps.min(10_000));
    if n == 0 {
        return (0, 1);
    }
    let g = gcd_u128(n, 10_000);
    ((n / g) as u16, (10_000 / g) as u16)
}

impl TokenLabClient {
    /// Resolve credentials from `AMD_TOKENLAB_API_KEY`, `~/.config/amd-tokenlab/api_key`,
    /// or `~/.config/opencode/opencode.json`.
    pub fn from_local_config() -> Result<Self, String> {
        let base_url = env::var("AMD_TOKENLAB_BASE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());

        let api_key = resolve_api_key()?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
        })
    }

    pub fn list_models(&self) -> Result<Value, String> {
        let url = format!("{}/models", self.base_url);
        let raw = self.curl_json_with_retry("GET", &url, None)?;
        serde_json::from_str(&raw).map_err(|e| {
            format!(
                "failed to parse /models JSON: {e} (body: {})",
                preview(&raw)
            )
        })
    }

    /// Execute `/chat/completions` with pure-integer `temp_milli` (e.g. `200` -> JSON `0.200`),
    /// honoring HTTP 429/5xx retries and cascading across sibling AMD Token Lab models.
    pub fn chat_completions(
        &self,
        model: &str,
        messages: &[ChatMessage],
        max_tokens: u32,
        temp_milli: u32,
    ) -> Result<ChatResponse, String> {
        let mut candidates: Vec<&str> = Vec::with_capacity(FALLBACK_MODELS.len() + 1);
        candidates.push(model);
        for &fb in FALLBACK_MODELS {
            if fb != model {
                candidates.push(fb);
            }
        }

        let mut last_err = String::new();
        for cand in candidates {
            match self.chat_completions_once(cand, messages, max_tokens, temp_milli) {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    let is_transient = e.contains("429")
                        || e.contains("500")
                        || e.contains("502")
                        || e.contains("503")
                        || e.contains("504")
                        || e.contains("rate_limit_error")
                        || e.contains("at capacity");
                    last_err = e;
                    if !is_transient {
                        return Err(last_err);
                    }
                }
            }
        }
        Err(last_err)
    }

    /// Query AMD Token Lab `/v1/systemone` (`d3-flash`, `d3`, `Clef`) and project all returned
    /// probabilities cleanly into zero-float integer `bps`, exact `p/q`, balanced trits, `TwoHeats`,
    /// and a sealed 64-byte `PhxFrame64` (`Gate-0x62`).
    pub fn system_one(
        &self,
        model: &str,
        state: &Value,
        questions: &Value,
    ) -> Result<Value, String> {
        let chosen_model = if model.trim().is_empty() {
            DEFAULT_DECISION_MODEL
        } else {
            model.trim()
        };
        let mut candidates: Vec<&str> = Vec::with_capacity(DECISION_MODELS.len() + 1);
        candidates.push(chosen_model);
        for &fb in DECISION_MODELS {
            if fb != chosen_model {
                candidates.push(fb);
            }
        }

        let url = format!("{}/systemone", self.base_url);
        let mut last_err = String::new();
        let mut val: Option<Value> = None;
        for cand in candidates {
            let payload = json!({
                "model": cand,
                "state": state,
                "questions": questions,
            });
            let body = serde_json::to_string(&payload)
                .map_err(|e| format!("serialize systemone payload failed: {e}"))?;
            match self.curl_json_with_retry("POST", &url, Some(&body)) {
                Ok(raw) => {
                    let parsed: Value = serde_json::from_str(&raw).map_err(|e| {
                        format!(
                            "failed to parse /systemone JSON: {e} (body: {})",
                            preview(&raw)
                        )
                    })?;
                    if let Some(err) = parsed.get("error") {
                        last_err = format!("AMD Token Lab /systemone error: {err}");
                        continue;
                    }
                    val = Some(parsed);
                    break;
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
        let mut res = val.ok_or(last_err)?;

        let mut noul_bps = 5_000u32;
        let mut score_bps = 5_000u32;
        let mut conf_sum = 0u32;
        let mut conf_cnt = 0u32;
        let mut zero_float_answers = serde_json::Map::new();

        if let Some(ans_obj) = res.get("answers").and_then(Value::as_object) {
            for (qkey, qval) in ans_obj {
                let mut entry = qval.clone();
                let conf_bps = qval
                    .get("confidence")
                    .map(json_prob_to_bps)
                    .unwrap_or(5_000);
                let (cp, cq) = bps_to_reduced_pq(conf_bps);
                let q_trit: i8;

                if let Some(nval) = qval.get("noul") {
                    noul_bps = json_prob_to_bps(nval);
                    q_trit = if noul_bps >= 6_667 {
                        1
                    } else if noul_bps <= 3_333 {
                        -1
                    } else {
                        0
                    };
                    if let Some(m) = entry.as_object_mut() {
                        let (np, nq) = bps_to_reduced_pq(noul_bps);
                        m.insert("noul_bps".to_string(), json!(noul_bps));
                        m.insert("noul_pq".to_string(), json!(format!("{np}/{nq}")));
                    }
                } else if let Some(sval) = qval.get("score") {
                    score_bps = json_prob_to_bps(sval);
                    q_trit = if score_bps >= 6_667 {
                        1
                    } else if score_bps <= 3_333 {
                        -1
                    } else {
                        0
                    };
                    if let Some(m) = entry.as_object_mut() {
                        let (sp, sq) = bps_to_reduced_pq(score_bps);
                        m.insert("score_bps".to_string(), json!(score_bps));
                        m.insert("score_pq".to_string(), json!(format!("{sp}/{sq}")));
                    }
                } else {
                    q_trit = if conf_bps >= 6_667 {
                        1
                    } else if conf_bps <= 3_333 {
                        -1
                    } else {
                        0
                    };
                }

                if let Some(m) = entry.as_object_mut() {
                    m.insert("confidence_bps".to_string(), json!(conf_bps));
                    m.insert("confidence_pq".to_string(), json!(format!("{cp}/{cq}")));
                    m.insert("trit".to_string(), json!(q_trit));
                }
                conf_sum += conf_bps;
                conf_cnt += 1;
                zero_float_answers.insert(qkey.clone(), entry);
            }
        }

        let avg_bps = conf_sum.checked_div(conf_cnt).unwrap_or(5_000);
        let tummo_u4 = ((score_bps * 15) / 10_000).min(15) as u8;
        let water_u4 = (((10_000 - noul_bps) * 15) / 10_000).min(15) as u8;
        let heats = TwoHeats::new(tummo_u4, water_u4);
        let (hp, hq) = heats.ratio_pq();

        let mut trits = [0i8; PHX_TRIT_COUNT];
        for (i, t) in trits.iter_mut().take(16).enumerate() {
            *t = if noul_bps >= 6_667 && i % 3 != 2 {
                1
            } else if noul_bps <= 3_333 && i % 3 == 0 {
                -1
            } else {
                0
            };
        }
        let frame = PhxFrame64::encode(
            PhxOp::Prove,
            HumanLens::Universal,
            1,
            (hp.min(255)) as u8,
            (hq.clamp(1, 255)) as u8,
            avg_bps,
            0x0000_0062,
            &trits,
        );
        let phx_seal_hex = frame
            .as_ref()
            .map(|f| format!("0x{:016x}", f.seal_u64()))
            .unwrap_or_else(|| "0x0000000000000062".to_string());
        let phx_hex = frame
            .as_ref()
            .map(|f| {
                let mut s = String::with_capacity(128);
                for b in f.bytes {
                    use std::fmt::Write as _;
                    let _ = write!(s, "{b:02x}");
                }
                s
            })
            .unwrap_or_default();

        if let Some(root) = res.as_object_mut() {
            root.insert("answers".to_string(), Value::Object(zero_float_answers));
            root.insert(
                "phx_zero_float".to_string(),
                json!({
                    "fp_ops": 0,
                    "noul_bps": noul_bps,
                    "score_bps": score_bps,
                    "avg_confidence_bps": avg_bps,
                    "two_heats": {
                        "tummo_u4": tummo_u4,
                        "water_u4": water_u4,
                        "ratio_pq": format!("{hp}/{hq}"),
                        "regime_trit": heats.regime_trit().as_i8(),
                    },
                    "phx64_seal": phx_seal_hex,
                    "phx64_hex": phx_hex,
                }),
            );
        }
        Ok(res)
    }

    fn chat_completions_once(
        &self,
        model: &str,
        messages: &[ChatMessage],
        max_tokens: u32,
        temp_milli: u32,
    ) -> Result<ChatResponse, String> {
        let url = format!("{}/chat/completions", self.base_url);
        let msg_vals: Vec<Value> = messages
            .iter()
            .map(|m| json!({"role": m.role, "content": m.content}))
            .collect();
        let msgs_json = serde_json::to_string(&msg_vals)
            .map_err(|e| format!("serialize messages failed: {e}"))?;
        let model_json =
            serde_json::to_string(model).map_err(|e| format!("serialize model failed: {e}"))?;

        let clamped_temp = temp_milli.min(2000);
        let temp_str = format!("{}.{:03}", clamped_temp / 1000, clamped_temp % 1000);
        let body = format!(
            "{{\"model\":{model_json},\"messages\":{msgs_json},\"max_tokens\":{max_tokens},\"temperature\":{temp_str}}}"
        );

        let raw = self.curl_json_with_retry("POST", &url, Some(&body))?;
        let val: Value = serde_json::from_str(&raw)
            .map_err(|e| format!("failed to parse chat JSON: {e} (body: {})", preview(&raw)))?;

        if let Some(err) = val.get("error") {
            return Err(format!("AMD Token Lab API error: {err}"));
        }

        let choice = val
            .get("choices")
            .and_then(|c| c.get(0))
            .ok_or_else(|| format!("missing choices[0] in response: {}", preview(&raw)))?;
        let msg = choice
            .get("message")
            .ok_or_else(|| format!("missing choices[0].message in response: {}", preview(&raw)))?;

        let content = msg
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let reasoning_content = msg
            .get("reasoning_content")
            .and_then(Value::as_str)
            .map(ToString::to_string);

        let usage = val.get("usage");
        let prompt_tokens = usage
            .and_then(|u| u.get("prompt_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let completion_tokens = usage
            .and_then(|u| u.get("completion_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total_tokens = usage
            .and_then(|u| u.get("total_tokens"))
            .and_then(Value::as_u64)
            .unwrap_or(prompt_tokens + completion_tokens);

        let resolved_model = val
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or(model)
            .to_string();

        Ok(ChatResponse {
            model: resolved_model,
            content,
            reasoning_content,
            prompt_tokens,
            completion_tokens,
            total_tokens,
        })
    }

    fn curl_json_with_retry(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
    ) -> Result<String, String> {
        let mut last_err = String::new();
        for attempt in 0..3u64 {
            match self.curl_json_once(method, url, body) {
                Ok(ok) => return Ok(ok),
                Err(e) => {
                    let retryable = e.contains("HTTP 429")
                        || e.contains("HTTP 500")
                        || e.contains("HTTP 502")
                        || e.contains("HTTP 503")
                        || e.contains("HTTP 504");
                    last_err = e;
                    if !retryable || attempt == 2 {
                        return Err(last_err);
                    }
                    thread::sleep(Duration::from_secs(2 * (attempt + 1)));
                }
            }
        }
        Err(last_err)
    }

    fn curl_json_once(
        &self,
        method: &str,
        url: &str,
        body: Option<&str>,
    ) -> Result<String, String> {
        let mut child = Command::new("curl")
            .args([
                "-sS",
                "-w",
                "\n__PHX_HTTP_STATUS__:%{http_code}",
                "--max-time",
                "90",
                "--config",
                "-",
                url,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("failed to spawn curl: {e}"))?;

        {
            let stdin = child
                .stdin
                .as_mut()
                .ok_or_else(|| "failed to open curl stdin".to_string())?;
            let safe_api_key: String = self
                .api_key
                .chars()
                .filter(|&c| !matches!(c, '\r' | '\n' | '"'))
                .collect();
            writeln!(stdin, "request = \"{method}\"")
                .and_then(|_| {
                    writeln!(stdin, "header = \"Authorization: Bearer {safe_api_key}\"")
                })
                .and_then(|_| writeln!(stdin, "header = \"Content-Type: application/json\""))
                .and_then(|_| {
                    if let Some(payload) = body {
                        let escaped = payload.replace('\\', "\\\\").replace('"', "\\\"");
                        writeln!(stdin, "data-raw = \"{escaped}\"")
                    } else {
                        Ok(())
                    }
                })
                .map_err(|e| format!("failed writing curl config: {e}"))?;
        }

        let output = child
            .wait_with_output()
            .map_err(|e| format!("curl wait failed: {e}"))?;

        let raw_stdout = String::from_utf8_lossy(&output.stdout).to_string();
        let (resp_body, status_code) = match raw_stdout.rsplit_once("\n__PHX_HTTP_STATUS__:") {
            Some((b, code_s)) => (b.to_string(), code_s.trim().parse::<u16>().unwrap_or(0)),
            None => (raw_stdout, 0),
        };

        if !output.status.success() || status_code >= 400 || status_code == 0 {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "HTTP {status_code} failed (exit {:?}): {} | body: {}",
                output.status.code(),
                stderr.trim(),
                preview(&resp_body)
            ));
        }
        Ok(resp_body)
    }
}

fn home_dir() -> Option<PathBuf> {
    env::var_os("HOME").map(PathBuf::from)
}

fn resolve_api_key() -> Result<String, String> {
    if let Ok(k) = env::var("AMD_TOKENLAB_API_KEY") {
        let trimmed = k.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    if let Some(home) = home_dir() {
        let key_file = home.join(".config/amd-tokenlab/api_key");
        if let Ok(raw) = fs::read_to_string(&key_file) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }

        let opencode_file = home.join(".config/opencode/opencode.json");
        if let Ok(raw) = fs::read_to_string(&opencode_file) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                if let Some(k) = val
                    .pointer("/provider/amd-tokenlab/options/apiKey")
                    .and_then(Value::as_str)
                {
                    if !k.trim().is_empty() {
                        return Ok(k.trim().to_string());
                    }
                }
            }
        }
    }

    Err(
        "AMD Token Lab API key not found: set AMD_TOKENLAB_API_KEY or write ~/.config/amd-tokenlab/api_key"
            .to_string(),
    )
}

fn preview(s: &str) -> String {
    let mut out: String = s.chars().take(240).collect();
    if s.chars().count() > 240 {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_float_temperature_formatting_is_exact() {
        let format_temp = |m: u32| {
            let c = m.min(2000);
            format!("{}.{:03}", c / 1000, c % 1000)
        };
        assert_eq!(format_temp(0), "0.000");
        assert_eq!(format_temp(200), "0.200");
        assert_eq!(format_temp(750), "0.750");
        assert_eq!(format_temp(1500), "1.500");
        assert_eq!(format_temp(9999), "2.000");
    }

    #[test]
    fn parse_decimal_bps_and_pq_are_exact_zero_float() {
        assert_eq!(parse_decimal_bps_zero_float("0.9990925"), 9991);
        assert_eq!(parse_decimal_bps_zero_float("0.72926"), 7293);
        assert_eq!(parse_decimal_bps_zero_float("0.5"), 5000);
        assert_eq!(parse_decimal_bps_zero_float("1.0"), 10000);
        assert_eq!(parse_decimal_bps_zero_float("0.0009"), 9);
        assert_eq!(bps_to_reduced_pq(5000), (1, 2));
        assert_eq!(bps_to_reduced_pq(7500), (3, 4));
    }
}
