//! Error types for [`sockwrap`](crate).
//!
//! Raw byte-level socket constructors and datagram operations return [`std::io::Result`]
//! for direct interoperability with standard library code. Framed stream operations and
//! optional codec methods (`postcard`, `rkyv`) return [`Result<T>`], backed by
//! [`SockWrapError`].

use std::io;

use thiserror::Error;

/// Unified error type returned by framed stream and codec operations in `sockwrap`.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum SockWrapError {
    /// An underlying operating-system I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// An internal synchronization mutex was poisoned because a thread panicked
    /// while holding it.
    #[error("internal lock poisoned")]
    LockPoisoned,

    /// An outgoing or incoming stream frame exceeded the configured maximum payload size.
    #[error("frame length {len} exceeds maximum {max} bytes")]
    FrameTooLarge {
        /// Actual payload length in bytes.
        len: usize,
        /// Configured upper bound in bytes.
        max: usize,
    },

    /// Stream framing became desynchronized after an oversized frame or a mid-frame
    /// read error/timeout. The connection can no longer be read safely and must be closed.
    #[error("stream framing desynchronized; connection must be closed")]
    StreamCorrupted,

    /// Attempted to split an async connection handle while other clones are still alive.
    ///
    /// Available when the `tokio` Cargo feature is enabled.
    #[cfg(feature = "tokio")]
    #[error("cannot split connection handle while other clones exist")]
    HandleShared,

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
