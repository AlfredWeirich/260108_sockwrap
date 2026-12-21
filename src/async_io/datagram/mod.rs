//! Asynchronous datagram socket wrappers for Unix Domain Sockets and UDP.
//!
//! All receive operations are cancel-safe (`tokio::select!`), timeouts run on Tokio's
//! timer wheel (`tokio::time::timeout`) without OS `SO_RCVTIMEO` syscalls, and stale-packet
//! draining uses native nonblocking `try_recv_from` without toggling `O_NONBLOCK`.

pub mod udp;
pub mod unix;

pub use udp::{AsyncUdpClient, AsyncUdpServer};
pub use unix::{AsyncUnixClientBound, AsyncUnixClientUnbound, AsyncUnixServer};
