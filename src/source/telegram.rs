//! Telegram source using grammers (MTProto, user account).
//!
//! The session is persisted to a SQLite file so the daemon can reconnect
//! without a fresh interactive login. Use [`login`] once to sign in.

use std::io::{self, Write};
use std::sync::Arc;

use anyhow::{Context, Result};
use async_trait::async_trait;
use grammers_client::client::UpdatesConfiguration;
use grammers_client::update::Update;
use grammers_client::{Client, SignInError};
use grammers_mtsender::SenderPool;
use grammers_session::storages::SqliteSession;
use tokio::sync::mpsc;

use crate::domain::{RawMessage, Source};

/// A running Telegram connection: the client plus the background sender-pool
/// task and update receiver.
struct Connection {
    client: Client,
    handle: grammers_mtsender::SenderPoolFatHandle,
    pool_task: tokio::task::JoinHandle<()>,
    updates: mpsc::UnboundedReceiver<grammers_session::updates::UpdatesLike>,
}

/// Open the session file and start the sender pool.
async fn connect(session_path: &str, api_id: i32) -> Result<Connection> {
    let session = Arc::new(
        SqliteSession::open(session_path)
            .await
            .with_context(|| format!("failed to open session file {session_path}"))?,
    );
    let SenderPool {
        runner,
        updates,
        handle,
    } = SenderPool::new(Arc::clone(&session), api_id);
    let pool_task = tokio::spawn(runner.run());
    let client = Client::new(handle.clone());
    Ok(Connection {
        client,
        handle,
        pool_task,
        updates,
    })
}

/// Interactive first-time login. Prompts for phone, code, and optional 2FA
/// password, then persists the session so the daemon can reconnect.
pub async fn login(session_path: &str, api_id: i32, api_hash: &str) -> Result<()> {
    let conn = connect(session_path, api_id).await?;

    if conn.client.is_authorized().await? {
        println!("Already signed in ({session_path}).");
        shutdown(conn).await;
        return Ok(());
    }

    let phone = prompt("Phone number (international format, e.g. +8190...): ")?;
    let token = conn
        .client
        .request_login_code(&phone, api_hash)
        .await
        .context("failed to request login code")?;
    let code = prompt("Login code: ")?;

    match conn.client.sign_in(&token, &code).await {
        Ok(user) => println!("Signed in as {}.", user.first_name().unwrap_or("(unknown)")),
        Err(SignInError::PasswordRequired(password_token)) => {
            let password = prompt("2FA password: ")?;
            let user = conn
                .client
                .check_password(password_token, password)
                .await
                .context("2FA password check failed")?;
            println!("Signed in as {}.", user.first_name().unwrap_or("(unknown)"));
        }
        Err(e) => return Err(anyhow::anyhow!("sign-in failed: {e}")),
    }

    println!("Session saved to {session_path}.");
    shutdown(conn).await;
    Ok(())
}

/// Gracefully stop the sender pool.
async fn shutdown(conn: Connection) {
    conn.handle.quit();
    let _ = conn.pool_task.await;
}

fn prompt(label: &str) -> Result<String> {
    print!("{label}");
    io::stdout().flush().ok();
    let mut buf = String::new();
    io::stdin()
        .read_line(&mut buf)
        .context("failed to read from stdin")?;
    Ok(buf.trim().to_string())
}

pub struct TelegramSource {
    session_path: String,
    api_id: i32,
    /// Normalized channel matchers (lowercased, without a leading `@`).
    /// Empty means "monitor every channel this account receives updates from".
    channels: Vec<String>,
}

impl TelegramSource {
    pub fn new(session_path: String, api_id: i32, channels: Vec<String>) -> Self {
        let channels = channels
            .into_iter()
            .map(|c| c.trim().trim_start_matches('@').to_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        Self {
            session_path,
            api_id,
            channels,
        }
    }

    /// Whether a message from `peer` matches the configured channel filter.
    fn matches(&self, peer: &grammers_client::peer::Peer) -> bool {
        if self.channels.is_empty() {
            return true;
        }
        let bare_id = peer.id().bare_id().to_string();
        self.channels.iter().any(|want| {
            peer.username()
                .map(|u| u.eq_ignore_ascii_case(want))
                .unwrap_or(false)
                || want == &bare_id
        })
    }
}

#[async_trait]
impl Source for TelegramSource {
    fn name(&self) -> &str {
        "telegram"
    }

    async fn run(&self, tx: mpsc::Sender<RawMessage>) -> Result<()> {
        let mut backoff = std::time::Duration::from_secs(1);
        let max_backoff = std::time::Duration::from_secs(60);

        loop {
            match self.stream_once(&tx).await? {
                StreamOutcome::ReceiverClosed => return Ok(()),
                StreamOutcome::Disconnected => {
                    tracing::warn!(?backoff, "telegram disconnected, reconnecting");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(max_backoff);
                }
            }
        }
    }
}

/// Result of a single streaming session (see [`TelegramSource::stream_once`]).
enum StreamOutcome {
    /// The pipeline receiver was dropped; shut down cleanly.
    ReceiverClosed,
    /// The update stream errored; the caller should reconnect.
    Disconnected,
}

impl TelegramSource {
    /// Connect once and stream until the receiver closes or the stream errors.
    /// Returns `Err` only for permanent failures (e.g. not signed in).
    async fn stream_once(&self, tx: &mpsc::Sender<RawMessage>) -> Result<StreamOutcome> {
        let conn = connect(&self.session_path, self.api_id).await?;

        if !conn.client.is_authorized().await? {
            shutdown(conn).await;
            anyhow::bail!(
                "not signed in; run `incident-monitor login` first to create {}",
                self.session_path
            );
        }

        // Skip backlog: start from pristine update state so we only process
        // messages that arrive after startup.
        let mut stream = conn
            .client
            .stream_updates(
                conn.updates,
                UpdatesConfiguration {
                    catch_up: false,
                    ..Default::default()
                },
            )
            .await;

        tracing::info!(channels = ?self.channels, "telegram: streaming updates");

        loop {
            let update = match stream.next().await {
                Ok(u) => u,
                Err(e) => {
                    tracing::warn!(error = %e, "telegram update stream error");
                    stream.sync_update_state().await;
                    return Ok(StreamOutcome::Disconnected);
                }
            };
            if let Update::NewMessage(message) = update {
                if message.outgoing() {
                    continue;
                }
                let Some(peer) = message.peer() else { continue };
                if !self.matches(peer) {
                    continue;
                }
                let raw = self.to_raw(&message, peer);
                if tx.send(raw).await.is_err() {
                    // Receiver dropped: pipeline is shutting down.
                    stream.sync_update_state().await;
                    return Ok(StreamOutcome::ReceiverClosed);
                }
            }
        }
    }
}

impl TelegramSource {
    fn to_raw(
        &self,
        message: &grammers_client::message::Message,
        peer: &grammers_client::peer::Peer,
    ) -> RawMessage {
        let channel = peer
            .username()
            .map(str::to_string)
            .or_else(|| peer.name().map(str::to_string))
            .unwrap_or_else(|| peer.id().bare_id().to_string());

        let url = match peer.username() {
            Some(username) => Some(format!("https://t.me/{username}/{}", message.id())),
            None => Some(format!(
                "https://t.me/c/{}/{}",
                peer.id().bare_id(),
                message.id()
            )),
        };

        let author = message
            .sender()
            .and_then(|s| s.name())
            .map(str::to_string);

        RawMessage {
            source: format!("telegram:{channel}"),
            author,
            text: message.text().to_string(),
            url,
            timestamp: message.date(),
        }
    }
}
