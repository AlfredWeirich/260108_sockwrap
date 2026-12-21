//! Length-prefixed framed stream wrappers for Unix domain streams and TCP.

pub mod framing;
pub mod tcp;
pub mod unix;

pub use framing::DEFAULT_MAX_FRAME_SIZE;
pub use tcp::{TcpStreamConn, TcpStreamListener};
pub use unix::{UnixStreamConn, UnixStreamListener};
