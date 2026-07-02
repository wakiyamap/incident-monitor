//! Configuration: non-secret settings come from a TOML file, secrets come
//! exclusively from environment variables (never committed to the repo).

use anyhow::{Context, Result};
use serde::Deserialize;
use std::path::Path;

/// Top-level configuration loaded from the TOML file.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub telegram: TelegramConfig,
    #[serde(default)]
    pub analyzer: AnalyzerConfig,
    #[serde(default)]
    pub discord: DiscordConfig,
}

impl Config {
    /// Max concurrent analyses in the pipeline.
    pub fn analyzer_concurrency(&self) -> usize {
        self.analyzer.concurrency
    }
}

/// Telegram source settings (non-secret). `api_id`/`api_hash` are secrets and
/// come from the environment via [`Secrets`].
#[derive(Debug, Clone, Deserialize, Default)]
pub struct TelegramConfig {
    /// Channels to monitor, by @username or numeric id (as a string).
    #[serde(default)]
    pub channels: Vec<String>,
    /// Path to the persisted session file.
    #[serde(default = "default_session_path")]
    pub session_path: String,
}

fn default_session_path() -> String {
    "session.session".to_string()
}

/// LLM analyzer settings (non-secret).
#[derive(Debug, Clone, Deserialize)]
pub struct AnalyzerConfig {
    /// Claude model id.
    #[serde(default = "default_model")]
    pub model: String,
    /// Max tokens for the model response.
    #[serde(default = "default_max_tokens")]
    pub max_tokens: u32,
    /// Skip analysis for messages shorter than this many characters.
    #[serde(default = "default_min_len")]
    pub min_text_len: usize,
    /// Max concurrent analyses in flight.
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self {
            model: default_model(),
            max_tokens: default_max_tokens(),
            min_text_len: default_min_len(),
            concurrency: default_concurrency(),
        }
    }
}

fn default_concurrency() -> usize {
    4
}

fn default_model() -> String {
    // Cost-effective default; override in config with e.g. "claude-opus-4-8"
    // for higher accuracy.
    "claude-haiku-4-5".to_string()
}

fn default_max_tokens() -> u32 {
    1024
}

fn default_min_len() -> usize {
    16
}

/// Discord notifier settings (non-secret). Webhook URL is a secret.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct DiscordConfig {
    /// Optional username override for the webhook message.
    #[serde(default)]
    pub username: Option<String>,
}

impl Config {
    /// Load configuration from a TOML file path.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file {}", path.display()))?;
        let cfg: Config = toml::from_str(&text)
            .with_context(|| format!("failed to parse config file {}", path.display()))?;
        Ok(cfg)
    }
}

/// Secrets sourced only from environment variables.
#[derive(Debug, Clone)]
pub struct Secrets {
    pub tg_api_id: i32,
    pub tg_api_hash: String,
    pub anthropic_api_key: String,
    pub discord_webhook_url: String,
}

impl Secrets {
    /// Read all required secrets from the environment.
    pub fn from_env() -> Result<Self> {
        let tg_api_id = env_var("TG_API_ID")?
            .parse::<i32>()
            .context("TG_API_ID must be an integer")?;
        Ok(Self {
            tg_api_id,
            tg_api_hash: env_var("TG_API_HASH")?,
            anthropic_api_key: env_var("ANTHROPIC_API_KEY")?,
            discord_webhook_url: env_var("DISCORD_WEBHOOK_URL")?,
        })
    }
}

fn env_var(key: &str) -> Result<String> {
    std::env::var(key).with_context(|| format!("missing required environment variable {key}"))
}
