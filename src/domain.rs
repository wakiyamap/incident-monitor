//! Core domain types and the extension traits (`Source`, `Analyzer`, `Notifier`)
//! that keep information sources, LLM analysis, and notification sinks decoupled.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

/// A raw message pulled from an information source, before analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawMessage {
    /// Logical origin, e.g. `"telegram:durov"`.
    pub source: String,
    /// Author/sender display name, when available.
    pub author: Option<String>,
    /// Message body text.
    pub text: String,
    /// Permalink back to the original message, when available.
    pub url: Option<String>,
    /// When the message was posted.
    pub timestamp: DateTime<Utc>,
}

/// Severity of an analyzed incident. Ordered from most to least urgent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    /// Discord embed color (RGB) associated with the severity.
    pub fn color(self) -> u32 {
        match self {
            Severity::Critical => 0xD32F2F, // red
            Severity::High => 0xF57C00,     // orange
            Severity::Medium => 0xFBC02D,   // amber
            Severity::Low => 0x388E3C,      // green
            Severity::Info => 0x1976D2,     // blue
        }
    }

    /// Short uppercase label for display.
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        }
    }
}

/// The structured result of analyzing a [`RawMessage`] with an [`Analyzer`].
///
/// The `analysis` fields are produced by the LLM; `source` carries the original
/// message so notifiers can re-surface the permalink and context.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    /// Whether this message warrants a notification. Non-incidents are dropped.
    pub is_incident: bool,
    /// Assessed severity.
    pub severity: Severity,
    /// Free-form category, e.g. `"vulnerability"`, `"breach"`, `"exploit"`.
    pub category: String,
    /// Short headline.
    pub title: String,
    /// Japanese summary of the incident.
    pub summary: String,
    /// Affected products, vendors, or scope.
    #[serde(default)]
    pub affected: Vec<String>,
    /// The originating message (not part of the LLM schema; attached afterwards).
    #[serde(skip)]
    pub source: Option<RawMessage>,
}

/// An information source that emits [`RawMessage`]s onto a channel until it
/// stops or errors.
#[async_trait]
pub trait Source: Send + Sync {
    /// Human-readable name for logging.
    fn name(&self) -> &str;

    /// Run the source, sending messages to `tx`. Returns when the source ends;
    /// long-running sources loop internally.
    async fn run(&self, tx: mpsc::Sender<RawMessage>) -> anyhow::Result<()>;
}

/// Analyzes a raw message into a structured [`Incident`].
#[async_trait]
pub trait Analyzer: Send + Sync {
    async fn analyze(&self, msg: &RawMessage) -> anyhow::Result<Incident>;
}

/// A notification sink that delivers incidents to some destination.
#[async_trait]
pub trait Notifier: Send + Sync {
    /// Human-readable name for logging.
    fn name(&self) -> &str;

    async fn notify(&self, incident: &Incident) -> anyhow::Result<()>;
}
