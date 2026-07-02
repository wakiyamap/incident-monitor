//! Discord webhook notifier: renders an [`Incident`] as a rich embed and POSTs
//! it to a webhook URL.

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::time::Duration;

use crate::domain::{Incident, Notifier};

/// How many times to retry on transient failures / rate limits.
const MAX_RETRIES: u32 = 3;

pub struct DiscordNotifier {
    client: reqwest::Client,
    webhook_url: String,
    username: Option<String>,
}

impl DiscordNotifier {
    pub fn new(webhook_url: String, username: Option<String>) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .context("failed to build reqwest client for Discord")?;
        Ok(Self {
            client,
            webhook_url,
            username,
        })
    }

    /// Build the Discord webhook JSON payload for an incident.
    fn build_payload(&self, incident: &Incident) -> Value {
        let mut fields = vec![
            json!({ "name": "Severity", "value": incident.severity.label(), "inline": true }),
            json!({ "name": "Category", "value": incident.category, "inline": true }),
        ];
        if !incident.affected.is_empty() {
            fields.push(json!({
                "name": "Affected",
                "value": incident.affected.join(", "),
                "inline": false,
            }));
        }

        let mut embed = json!({
            "title": truncate(&incident.title, 256),
            "description": truncate(&incident.summary, 4000),
            "color": incident.severity.color(),
            "fields": fields,
        });

        if let Some(src) = &incident.source {
            if let Some(url) = &src.url {
                embed["url"] = json!(url);
            }
            let footer = match &src.author {
                Some(author) => format!("{} · {}", src.source, author),
                None => src.source.clone(),
            };
            embed["footer"] = json!({ "text": truncate(&footer, 2048) });
            embed["timestamp"] = json!(src.timestamp.to_rfc3339());
        }

        let mut payload = json!({ "embeds": [embed] });
        if let Some(username) = &self.username {
            payload["username"] = json!(username);
        }
        payload
    }
}

#[async_trait]
impl Notifier for DiscordNotifier {
    fn name(&self) -> &str {
        "discord"
    }

    async fn notify(&self, incident: &Incident) -> Result<()> {
        let payload = self.build_payload(incident);

        for attempt in 1..=MAX_RETRIES {
            let resp = self
                .client
                .post(&self.webhook_url)
                .json(&payload)
                .send()
                .await;

            match resp {
                Ok(r) if r.status().is_success() => return Ok(()),
                Ok(r) if r.status() == reqwest::StatusCode::TOO_MANY_REQUESTS => {
                    // Respect Discord's rate limit hint when present.
                    let retry_after = r
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| v.parse::<f64>().ok())
                        .unwrap_or(1.0);
                    tracing::warn!(attempt, retry_after, "Discord rate limited, backing off");
                    tokio::time::sleep(Duration::from_secs_f64(retry_after)).await;
                }
                Ok(r) => {
                    let status = r.status();
                    let body = r.text().await.unwrap_or_default();
                    anyhow::bail!("Discord webhook returned {status}: {body}");
                }
                Err(e) if attempt < MAX_RETRIES => {
                    tracing::warn!(attempt, error = %e, "Discord request failed, retrying");
                    tokio::time::sleep(Duration::from_secs(attempt as u64)).await;
                }
                Err(e) => return Err(e).context("Discord webhook request failed"),
            }
        }

        anyhow::bail!("Discord webhook failed after {MAX_RETRIES} attempts")
    }
}

/// Truncate a string to at most `max` characters (char-safe), appending an
/// ellipsis when cut.
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{RawMessage, Severity};
    use chrono::Utc;

    fn incident() -> Incident {
        Incident {
            is_incident: true,
            severity: Severity::High,
            category: "breach".into(),
            title: "Data breach".into(),
            summary: "情報漏洩が発生".into(),
            affected: vec!["acme corp".into()],
            source: Some(RawMessage {
                source: "telegram:sec".into(),
                author: Some("alice".into()),
                text: "...".into(),
                url: Some("https://t.me/sec/9".into()),
                timestamp: Utc::now(),
            }),
        }
    }

    #[test]
    fn payload_has_embed_with_severity_color_and_link() {
        let n = DiscordNotifier::new("https://example.com/hook".into(), Some("mon".into())).unwrap();
        let p = n.build_payload(&incident());
        let embed = &p["embeds"][0];
        assert_eq!(embed["color"], Severity::High.color());
        assert_eq!(embed["url"], "https://t.me/sec/9");
        assert_eq!(p["username"], "mon");
        // Affected field is present.
        let fields = embed["fields"].as_array().unwrap();
        assert!(fields.iter().any(|f| f["name"] == "Affected"));
    }

    #[test]
    fn truncate_is_char_safe() {
        assert_eq!(truncate("日本語テスト", 3), "日本…");
        assert_eq!(truncate("short", 10), "short");
    }
}
