//! Information sources. Currently only Telegram, but new sources implement the
//! [`crate::domain::Source`] trait.

pub mod telegram;

pub use telegram::{login, TelegramSource};
