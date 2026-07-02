//! Central pipeline: receives [`RawMessage`]s, analyzes each into an
//! [`Incident`], and fans confirmed incidents out to all notifiers.

use std::collections::HashSet;
use std::sync::Arc;

use tokio::sync::{mpsc, Mutex, Semaphore};

use crate::domain::{Analyzer, Notifier, RawMessage};

pub struct Pipeline {
    analyzer: Arc<dyn Analyzer>,
    notifiers: Vec<Arc<dyn Notifier>>,
    /// Max concurrent analyses in flight.
    concurrency: usize,
    /// Recently seen message URLs, to avoid double-processing.
    seen: Arc<Mutex<HashSet<String>>>,
}

impl Pipeline {
    pub fn new(
        analyzer: Arc<dyn Analyzer>,
        notifiers: Vec<Arc<dyn Notifier>>,
        concurrency: usize,
    ) -> Self {
        Self {
            analyzer,
            notifiers,
            concurrency: concurrency.max(1),
            seen: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    /// Consume messages until the sender side closes.
    pub async fn run(self, mut rx: mpsc::Receiver<RawMessage>) {
        let sem = Arc::new(Semaphore::new(self.concurrency));

        while let Some(msg) = rx.recv().await {
            if self.is_duplicate(&msg).await {
                continue;
            }

            let permit = Arc::clone(&sem)
                .acquire_owned()
                .await
                .expect("semaphore closed");
            let analyzer = Arc::clone(&self.analyzer);
            let notifiers = self.notifiers.clone();

            tokio::spawn(async move {
                let _permit = permit; // held until this task completes
                process_one(analyzer, notifiers, msg).await;
            });
        }

        tracing::info!("pipeline: input channel closed, draining");
    }

    /// Returns true if this message's URL was already seen (best-effort dedup).
    async fn is_duplicate(&self, msg: &RawMessage) -> bool {
        let Some(url) = &msg.url else { return false };
        let mut seen = self.seen.lock().await;
        // Bound memory: forget old entries once the set grows large.
        if seen.len() > 10_000 {
            seen.clear();
        }
        !seen.insert(url.clone())
    }
}

/// Analyze one message and, if it is an incident, notify every sink. Errors are
/// logged and isolated so one failure never stops the pipeline.
async fn process_one(
    analyzer: Arc<dyn Analyzer>,
    notifiers: Vec<Arc<dyn Notifier>>,
    msg: RawMessage,
) {
    let incident = match analyzer.analyze(&msg).await {
        Ok(i) => i,
        Err(e) => {
            tracing::error!(source = %msg.source, error = %e, "analysis failed");
            return;
        }
    };

    if !incident.is_incident {
        tracing::debug!(source = %msg.source, "not an incident, skipping");
        return;
    }

    tracing::info!(
        source = %msg.source,
        severity = incident.severity.label(),
        title = %incident.title,
        "incident detected"
    );

    for notifier in &notifiers {
        if let Err(e) = notifier.notify(&incident).await {
            tracing::error!(notifier = notifier.name(), error = %e, "notification failed");
        }
    }
}
