//! Error types for [`sockwrap`](crate).
//!
//! Raw byte-level socket constructors and datagram operations return [`std::io::Result`]
//! for direct interoperability with standard library code. Framed stream operations and
//! optional codec methods (`postcard`, `rkyv`) return [`Result<T>`], backed by
//! [`SockWrapError`].

use std::io;
use std::path::PathBuf;

use thiserror::Error;

/// Unified error type returned by framed stream and codec operations in `sockwrap`.
#[derive(Debug, Error)]
pub enum SockWrapError {
    /// An underlying operating-system I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// A Unix domain socket path exceeded the conservative OS-safe byte limit.
    #[error("socket path length {len} exceeds maximum {max} bytes")]
    PathTooLong {
        /// Actual byte length of the supplied path.
        len: usize,
        /// Maximum allowed byte length.
        max: usize,
    },

    /// The target Unix socket path already exists and is not a socket file.
    ///
    /// `sockwrap` refuses to unlink regular files, directories, or symlinks to
    /// prevent accidental data loss.
    #[error("refusing to remove non-socket file at {0}")]
    NotASocket(PathBuf),

    /// An internal synchronization mutex was poisoned because a thread panicked
    /// while holding it.
    #[error("internal receive lock poisoned")]
    LockPoisoned,

    /// An outgoing or incoming stream frame exceeded the configured maximum payload size.
    #[error("frame length {len} exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Actual payload length in bytes.
        len: usize,
        /// Configured upper bound in bytes.
        max: usize,
    },

    /// A `postcard` serialization or deserialization error.
    ///
    /// Available when the `postcard` Cargo feature is enabled.
    #[cfg(feature = "postcard")]
    #[error("postcard codec error: {0}")]
    Postcard(#[from] postcard::Error),

    /// An `rkyv` serialization, bytecheck validation, or deserialization error.
    ///
    /// Available when the `rkyv` Cargo feature is enabled.
    #[cfg(feature = "rkyv")]
    #[error("rkyv codec error: {0}")]
    Rkyv(String),
}

/// Convenience `Result` type alias using [`SockWrapError`] as the error variant.
pub type Result<T> = std::result::Result<T, SockWrapError>;
