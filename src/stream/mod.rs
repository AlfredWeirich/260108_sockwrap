//! Length-prefixed framed stream wrappers for Unix Domain streams and TCP.
//!
//! Unlike datagrams, byte streams (`UnixStream`, `TcpStream`) do not preserve message
//! boundaries natively. This module layers a simple, bounded length-prefixed frame format
//! (`u32` big-endian payload length followed by payload bytes) on top of standard streams:
//!
//! - [`framing`]: low-level `Read`/`Write` framing primitives and [`DEFAULT_MAX_FRAME_SIZE`].
//! - [`unix`]: [`UnixStreamListener`] (with RAII socket-file cleanup) and [`UnixStreamConn`].
//! - [`tcp`]: [`TcpStreamListener`] and [`TcpStreamConn`].

pub mod framing;
pub mod tcp;
pub mod unix;

pub use framing::DEFAULT_MAX_FRAME_SIZE;
pub use tcp::{TcpStreamConn, TcpStreamListener};
pub use unix::{UnixStreamConn, UnixStreamListener};
