//! Notification sinks. Currently only Discord, but new sinks implement the
//! [`crate::domain::Notifier`] trait.

pub mod discord;

pub use discord::DiscordNotifier;
