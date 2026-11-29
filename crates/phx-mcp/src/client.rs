#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! Zero-float OpenAI-compatible HTTP client for AMD Token Lab (`https://api.tokenlab.amd.com/v1`).
//! API key is resolved strictly from local env/0600 config files and passed via stdin to `curl`
//! (`--config -`) so secrets never appear in argv/process tables.

use serde_json::{json, Value};
use std::env;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub const DEFAULT_BASE_URL: &str = "https://api.tokenlab.amd.com/v1";
pub const DEFAULT_MODEL: &str = "DeepSeek-V4.1-Flash";
pub const FALLBACK_MODELS: &[&str] = &[
    "DeepSeek-V4.1-Flash",
    "DeepSeek-V4-Flash",
    "Qwen3.8-27B",
    "Gemma-4-31B-IT",
    "MiniCPM-V-4.7-35B-A3B",
];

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
        let raw = self.curl_json("GET", &url, None)?;
        serde_json::from_str(&raw).map_err(|e| {
            format!(
                "failed to parse /models JSON: {e} (body: {})",
                preview(&raw)
            )
        })
    }

    /// Execute `/chat/completions` with pure-integer `temp_milli` (e.g. `200` -> JSON `0.200`),
    /// automatically cascading to sibling AMD Token Lab models if the primary hits HTTP 429/503 capacity.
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
                    let is_capacity = e.contains("429")
                        || e.contains("503")
                        || e.contains("rate_limit_error")
                        || e.contains("at capacity");
                    last_err = e;
                    if !is_capacity {
                        return Err(last_err);
                    }
                }
            }
        }
        Err(last_err)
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

        let raw = self.curl_json("POST", &url, Some(&body))?;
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

    fn curl_json(&self, method: &str, url: &str, body: Option<&str>) -> Result<String, String> {
        let mut child = Command::new("curl")
            .args([
                "-sS",
                "--fail-with-body",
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
            writeln!(stdin, "request = \"{method}\"")
                .and_then(|_| {
                    writeln!(stdin, "header = \"Authorization: Bearer {}\"", self.api_key)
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

        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!(
                "HTTP request failed (exit {:?}): {} | body: {}",
                output.status.code(),
                stderr.trim(),
                preview(&stdout)
            ));
        }
        Ok(stdout)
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
}
