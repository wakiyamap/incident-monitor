//! LLM analyzers. Currently only Claude, but new providers implement the
//! [`crate::domain::Analyzer`] trait.

pub mod claude;

pub use claude::ClaudeAnalyzer;
