//! Asynchronous `tokio`-based socket wrappers (opt-in via the `tokio` Cargo feature).
//!
//! All async stream and datagram operations are designed for **cancel-safety** (`tokio::select!`)
//! using persistent [`bytes::BytesMut`] read buffers and zero-copy [`bytes::Bytes`] frames,
//! without holding synchronous locks across `.await` points.

pub mod datagram;
pub mod stream;

pub use datagram::{
    AsyncUdpClient, AsyncUdpServer, AsyncUnixClientBound, AsyncUnixClientUnbound, AsyncUnixServer,
};
pub use stream::{
    AsyncFrameReader, AsyncFrameWriter, AsyncTcpReadHalf, AsyncTcpStreamConn,
    AsyncTcpStreamListener, AsyncTcpWriteHalf, AsyncUnixReadHalf, AsyncUnixStreamConn,
    AsyncUnixStreamListener, AsyncUnixWriteHalf,
};
