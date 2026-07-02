//! incident-monitor: watch Telegram security channels, analyze messages with
//! Claude, and notify Discord.

mod analyzer;
mod config;
mod domain;
mod notifier;
mod pipeline;
mod source;

use std::sync::Arc;

use anyhow::{Context, Result};
use tracing_subscriber::{fmt, EnvFilter};

use crate::analyzer::ClaudeAnalyzer;
use crate::config::{Config, Secrets};
use crate::domain::{Analyzer, Notifier, Source};
use crate::notifier::DiscordNotifier;
use crate::source::TelegramSource;

const DEFAULT_CONFIG_PATH: &str = "config.toml";

#[tokio::main]
async fn main() -> Result<()> {
    // Load .env if present (secrets); ignore if absent.
    let _ = dotenvy::dotenv();
    init_tracing();

    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("login") => run_login().await,
        Some("run") | None => run_daemon().await,
        Some(other) => {
            anyhow::bail!("unknown command '{other}'. Usage: incident-monitor [run|login]");
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("incident_monitor=info,warn"));
    fmt().with_env_filter(filter).init();
}

/// Interactive Telegram login to create/refresh the session file.
async fn run_login() -> Result<()> {
    let cfg = Config::load(config_path()).unwrap_or_default();
    let secrets = Secrets::from_env()?;
    source::login(
        &cfg.telegram.session_path,
        secrets.tg_api_id,
        &secrets.tg_api_hash,
    )
    .await
}

/// Run the monitoring daemon.
async fn run_daemon() -> Result<()> {
    let cfg = Config::load(config_path())
        .with_context(|| format!("failed to load config ({})", config_path()))?;
    let secrets = Secrets::from_env()?;

    // Build components behind their trait objects.
    let analyzer: Arc<dyn Analyzer> = Arc::new(ClaudeAnalyzer::new(
        secrets.anthropic_api_key.clone(),
        cfg.analyzer.model.clone(),
        cfg.analyzer.max_tokens,
        cfg.analyzer.min_text_len,
    )?);

    let notifiers: Vec<Arc<dyn Notifier>> = vec![Arc::new(DiscordNotifier::new(
        secrets.discord_webhook_url.clone(),
        cfg.discord.username.clone(),
    )?)];

    let source: Arc<dyn Source> = Arc::new(TelegramSource::new(
        cfg.telegram.session_path.clone(),
        secrets.tg_api_id,
        cfg.telegram.channels.clone(),
    ));

    let (tx, rx) = tokio::sync::mpsc::channel(256);

    // Spawn the source; it feeds RawMessages into the pipeline.
    let source_task = {
        let source = Arc::clone(&source);
        tokio::spawn(async move {
            if let Err(e) = source.run(tx).await {
                tracing::error!(source = source.name(), error = %e, "source stopped");
            }
        })
    };

    let pipeline = pipeline::Pipeline::new(analyzer, notifiers, cfg.analyzer_concurrency());
    let pipeline_task = tokio::spawn(pipeline.run(rx));

    tracing::info!("incident-monitor running; press Ctrl+C to stop");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutdown signal received");
        }
        _ = source_task => {
            tracing::warn!("source task ended");
        }
        _ = pipeline_task => {
            tracing::warn!("pipeline task ended");
        }
    }

    Ok(())
}

fn config_path() -> String {
    std::env::var("INCIDENT_MONITOR_CONFIG").unwrap_or_else(|_| DEFAULT_CONFIG_PATH.to_string())
}
