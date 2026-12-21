//! Datagram socket wrappers for Unix Domain Sockets and UDP.
//!
//! Datagram sockets preserve message boundaries natively and do not establish persistent
//! connections. Each send transmits one discrete packet, and each receive returns at most
//! one packet (truncated if the caller's buffer is smaller than the datagram).
//!
//! - [`unix`]: Local IPC via `UnixDatagram`, with RAII socket-file cleanup and safe
//!   stale-socket removal.
//! - [`udp`]: IPv4/IPv6 datagrams via `UdpSocket`, with serialized request/reply support.

pub mod udp;
pub mod unix;

pub use udp::{UdpClient, UdpServer};
pub use unix::{UnixClientBound, UnixClientUnbound, UnixServer, unique_tmp_socket_path};
