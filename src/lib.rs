pub mod adapters;
pub mod catalog;
pub mod cli;
pub mod config;
pub mod detect;
pub mod fs_atomic;
pub mod git_store;
pub mod paths;
pub mod reconcile;
pub mod state;

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum TackError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("I/O error at {path}: {source}")]
    IoAt {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("invalid {label} {value:?}: {reason}")]
    InvalidIdentifier {
        label: String,
        value: String,
        reason: String,
    },

    #[error("invalid path {path}: {reason}")]
    InvalidPath { path: PathBuf, reason: String },

    #[error("symlink loop detected at {path} (exceeded {max_hops} hops)")]
    SymlinkLoop { path: PathBuf, max_hops: usize },

    #[error(
        "source-protection violation: refusing to delete {candidate} because it overlaps protected root {protected}"
    )]
    SourceProtection {
        candidate: PathBuf,
        protected: PathBuf,
    },

    #[error("lock already held at {path}: {source}")]
    LockUnavailable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("command `{program}` failed: {message}")]
    CommandFailed { program: String, message: String },

    #[error("configuration error{}: {message}", path.as_ref().map(|p| format!(" in {}", p.display())).unwrap_or_default())]
    Config {
        path: Option<PathBuf>,
        message: String,
    },

    #[error("state error: {message}")]
    State { message: String },

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

pub type Result<T> = std::result::Result<T, TackError>;
