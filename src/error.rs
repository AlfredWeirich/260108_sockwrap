//! Error types for `sockwrap`.

use std::io;
use std::path::PathBuf;

use thiserror::Error;

/// Unified error type returned by `sockwrap` operations.
#[derive(Debug, Error)]
pub enum SockWrapError {
    /// Underlying I/O error from the operating system.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// Unix socket path exceeds the conservative maximum length.
    #[error("socket path length {len} exceeds maximum {max} bytes")]
    PathTooLong {
        /// Actual byte length of the path.
        len: usize,
        /// Maximum allowed byte length.
        max: usize,
    },

    /// Existing filesystem entry at the target socket path is not a Unix socket.
    #[error("refusing to remove non-socket file at {0}")]
    NotASocket(PathBuf),

    /// Internal synchronization lock was poisoned by a panicked thread.
    #[error("internal receive lock poisoned")]
    LockPoisoned,

    /// Incoming or outgoing stream frame exceeds the configured maximum size.
    #[error("frame length {len} exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Actual frame byte length.
        len: usize,
        /// Configured maximum frame byte length.
        max: usize,
    },

    /// Postcard serialization or deserialization error.
    #[cfg(feature = "postcard")]
    #[error("postcard codec error: {0}")]
    Postcard(#[from] postcard::Error),

    /// rkyv serialization, validation, or deserialization error.
    #[cfg(feature = "rkyv")]
    #[error("rkyv codec error: {0}")]
    Rkyv(String),
}

/// Convenience `Result` alias using [`SockWrapError`].
pub type Result<T> = std::result::Result<T, SockWrapError>;
