//! Cancel-safe, length-prefixed asynchronous stream wrappers for TCP and Unix Domain sockets.
//!
//! Uses the exact same wire format as the synchronous [`crate::stream`] module
//! (`u32` big-endian length prefix + payload, bounded by `max_frame_size`), so sync and
//! async endpoints are 100% wire-compatible.

pub mod framing;
pub mod tcp;
pub mod unix;

pub use framing::{AsyncFrameReader, AsyncFrameWriter};
pub use tcp::{AsyncTcpReadHalf, AsyncTcpStreamConn, AsyncTcpStreamListener, AsyncTcpWriteHalf};
pub use unix::{
    AsyncUnixReadHalf, AsyncUnixStreamConn, AsyncUnixStreamListener, AsyncUnixWriteHalf,
};
