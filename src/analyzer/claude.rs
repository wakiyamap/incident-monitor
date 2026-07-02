//! Claude analyzer: sends a raw message to the Claude Messages API and forces a
//! structured [`Incident`] via tool use (`tool_choice` pinned to a single tool).
//!
//! Rust has no official Anthropic SDK, so this talks to `POST /v1/messages`
//! directly with `reqwest`.

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::time::Duration;

use crate::domain::{Analyzer, Incident, RawMessage};

const API_URL: &str = "https://api.anthropic.com/v1/messages";
const ANTHROPIC_VERSION: &str = "2023-06-01";
const TOOL_NAME: &str = "report_incident";
const MAX_RETRIES: u32 = 3;

const SYSTEM_PROMPT: &str = "\
You are a security analyst monitoring threat-intelligence channels. For each \
message, decide whether it describes a real security incident, vulnerability, \
breach, exploit, or actionable threat that warrants a notification. Ignore \
chatter, greetings, memes, and off-topic content by setting is_incident=false. \
Always call the report_incident tool with your structured assessment. Write the \
summary field in Japanese (日本語).";

pub struct ClaudeAnalyzer {
    client: reqwest::Client,
    api_key: String,
    model: String,
    max_tokens: u32,
    min_text_len: usize,
}

impl ClaudeAnalyzer {
    pub fn new(api_key: String, model: String, max_tokens: u32, min_text_len: usize) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .context("failed to build reqwest client for Claude")?;
        Ok(Self {
            client,
            api_key,
            model,
            max_tokens,
            min_text_len,
        })
    }

    /// JSON Schema for the forced tool call, mirroring [`Incident`]'s analysis
    /// fields (the `source` field is attached client-side, not by the model).
    fn tool_schema() -> Value {
        json!({
            "name": TOOL_NAME,
            "description": "Report the structured security assessment of a message.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "is_incident": {
                        "type": "boolean",
                        "description": "True if this warrants a security notification."
                    },
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                        "description": "Assessed severity."
                    },
                    "category": {
                        "type": "string",
                        "description": "e.g. vulnerability, breach, exploit, malware, phishing."
                    },
                    "title": { "type": "string", "description": "Short English headline." },
                    "summary": { "type": "string", "description": "Japanese summary (日本語)." },
                    "affected": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Affected products, vendors, or scope."
                    }
                },
                "required": ["is_incident", "severity", "category", "title", "summary"]
            }
        })
    }

    fn build_body(&self, msg: &RawMessage) -> Value {
        let user_content = format!(
            "Source: {}\nAuthor: {}\n\nMessage:\n{}",
            msg.source,
            msg.author.as_deref().unwrap_or("unknown"),
            msg.text
        );
        json!({
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": SYSTEM_PROMPT,
            "tools": [Self::tool_schema()],
            "tool_choice": { "type": "tool", "name": TOOL_NAME },
            "messages": [{ "role": "user", "content": user_content }],
        })
    }
}

#[async_trait]
impl Analyzer for ClaudeAnalyzer {
    async fn analyze(&self, msg: &RawMessage) -> Result<Incident> {
        // Cheap pre-filter: skip trivially short messages without an API call.
        if msg.text.trim().chars().count() < self.min_text_len {
            return Ok(not_incident(msg));
        }

        let body = self.build_body(msg);

        for attempt in 1..=MAX_RETRIES {
            let resp = self
                .client
                .post(API_URL)
                .header("x-api-key", &self.api_key)
                .header("anthropic-version", ANTHROPIC_VERSION)
                .header("content-type", "application/json")
                .json(&body)
                .send()
                .await;

            match resp {
                Ok(r) if r.status().is_success() => {
                    let value: Value = r.json().await.context("invalid JSON from Claude")?;
                    return parse_incident(&value, msg);
                }
                Ok(r) if r.status().as_u16() == 429 || r.status().is_server_error() => {
                    let status = r.status();
                    let retry_after = r
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(attempt as u64);
                    tracing::warn!(attempt, %status, retry_after, "Claude transient error, retrying");
                    if attempt == MAX_RETRIES {
                        anyhow::bail!("Claude API failed after {MAX_RETRIES} attempts: {status}");
                    }
                    tokio::time::sleep(Duration::from_secs(retry_after)).await;
                }
                Ok(r) => {
                    let status = r.status();
                    let text = r.text().await.unwrap_or_default();
                    anyhow::bail!("Claude API returned {status}: {text}");
                }
                Err(e) if attempt < MAX_RETRIES => {
                    tracing::warn!(attempt, error = %e, "Claude request failed, retrying");
                    tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                }
                Err(e) => return Err(e).context("Claude request failed"),
            }
        }

        anyhow::bail!("Claude API failed after {MAX_RETRIES} attempts")
    }
}

/// Extract the forced `tool_use` block's input and deserialize it into an
/// [`Incident`], attaching the original message.
fn parse_incident(response: &Value, msg: &RawMessage) -> Result<Incident> {
    let content = response
        .get("content")
        .and_then(Value::as_array)
        .context("Claude response missing content array")?;

    let input = content
        .iter()
        .find(|block| block.get("type").and_then(Value::as_str) == Some("tool_use"))
        .and_then(|block| block.get("input"))
        .context("Claude response missing tool_use block")?;

    let mut incident: Incident =
        serde_json::from_value(input.clone()).context("tool input did not match Incident schema")?;
    incident.source = Some(msg.clone());
    Ok(incident)
}

/// Build a non-incident placeholder for pre-filtered messages.
fn not_incident(msg: &RawMessage) -> Incident {
    Incident {
        is_incident: false,
        severity: crate::domain::Severity::Info,
        category: "filtered".to_string(),
        title: "filtered".to_string(),
        summary: String::new(),
        affected: Vec::new(),
        source: Some(msg.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Severity;
    use chrono::Utc;

    fn sample_msg() -> RawMessage {
        RawMessage {
            source: "telegram:test".into(),
            author: Some("bot".into()),
            text: "x".into(),
            url: Some("https://t.me/test/1".into()),
            timestamp: Utc::now(),
        }
    }

    #[test]
    fn parses_tool_use_block_into_incident() {
        let msg = sample_msg();
        let response = json!({
            "content": [
                { "type": "text", "text": "thinking..." },
                {
                    "type": "tool_use",
                    "name": TOOL_NAME,
                    "input": {
                        "is_incident": true,
                        "severity": "critical",
                        "category": "vulnerability",
                        "title": "CVE-2026-0001",
                        "summary": "重大な脆弱性",
                        "affected": ["openssl"]
                    }
                }
            ]
        });

        let incident = parse_incident(&response, &msg).expect("should parse");
        assert!(incident.is_incident);
        assert_eq!(incident.severity, Severity::Critical);
        assert_eq!(incident.category, "vulnerability");
        assert_eq!(incident.affected, vec!["openssl"]);
        assert!(incident.source.is_some());
    }

    #[test]
    fn errors_when_tool_use_missing() {
        let msg = sample_msg();
        let response = json!({ "content": [{ "type": "text", "text": "no tool" }] });
        assert!(parse_incident(&response, &msg).is_err());
    }

    #[test]
    fn not_incident_defaults_are_safe() {
        let msg = sample_msg();
        let inc = not_incident(&msg);
        assert!(!inc.is_incident);
    }
}
