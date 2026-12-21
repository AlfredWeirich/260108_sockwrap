//! # sockwrap
//!
//! An ergonomic, thread-safe wrapper around standard-library **Unix Domain** and **IP**
//! sockets on Unix-like operating systems (Linux, macOS, BSD).
//!
//! `sockwrap` covers both **datagram** sockets (message-oriented, connectionless) and
//! **length-prefixed framed stream** sockets (connection-oriented, `u32` big-endian framing),
//! with opt-in binary serialization via `postcard` and `rkyv`.
//!
//! ## Transport Overview
//!
//! | Transport | Module | Types | Message Boundaries | RAII File Cleanup |
//! |---|---|---|---|---|
//! | Unix Domain Datagram | [`datagram::unix`] | [`UnixServer`] ([`Server`]), [`UnixClientBound`] ([`ClientBound`]), [`UnixClientUnbound`] ([`ClientUnbound`]) | Native datagrams | Yes (unless [`UnixServer::persist`]) |
//! | UDP Datagram (IPv4/IPv6) | [`datagram::udp`] | [`UdpServer`], [`UdpClient`] | Native datagrams | N/A |
//! | Framed Unix Stream | [`stream::unix`] | [`UnixStreamListener`], [`UnixStreamConn`] | `u32` BE length prefix | Yes (unless [`UnixStreamListener::persist`]) |
//! | Framed TCP Stream | [`stream::tcp`] | [`TcpStreamListener`], [`TcpStreamConn`] | `u32` BE length prefix | N/A |
//!
//! ## Cargo Features
//!
//! Default features are empty (`default = []`), keeping the core dependency footprint minimal.
//!
//! - `postcard` — enables `send_postcard`, `recv_postcard`, `reply_postcard`, and
//!   `request_reply_postcard` across all socket types, plus [`codec`] helpers.
//! - `rkyv` — enables `send_rkyv`, `recv_rkyv`, `reply_rkyv`, and `request_reply_rkyv`
//!   across all socket types, plus validated zero-copy access helpers in [`codec`].
//! - `tokio` — enables cancel-safe asynchronous framed TCP & Unix streams and async UDP &
//!   Unix datagrams (`async_io`) backed by `tokio` and `bytes::Bytes` / `BytesMut`, including
//!   lock-free `into_split()` and generic `*_until` graceful-shutdown helpers.
//! - `tracing` — enables optional `#[tracing::instrument]` spans on core sync and async
//!   operations.
//!
//! ## Design Guarantees
//! - **RAII cleanup:** bound Unix socket files are unlinked automatically when the last
//!   cloned handle drops, unless `persist()` was called.
//! - **Safe stale-socket cleanup:** `bind()` only removes an existing filesystem entry if it
//!   is actually a Unix socket (`FileTypeExt::is_socket`), preventing accidental deletion of
//!   regular files.
//! - **Serialized receives & writes:** handles are cheaply `Clone`-able (`Arc`-backed).
//!   Concurrent receives and `request_reply()` sequences are serialized internally, and
//!   framed stream writes are serialized so frames never interleave.
//! - **Exact timeout hygiene:** `request_reply()` temporarily overrides the read timeout and
//!   restores the exact base `Option<Duration>` under the receive lock without sub-millisecond
//!   truncation or race conditions.
//!
//! ## Quick Start (Unix Domain Datagram)
//!
//! ```no_run
//! use std::time::Duration;
//! use sockwrap::{ClientBound, Server, unique_tmp_socket_path};
//!
//! let server_path = unique_tmp_socket_path("example_srv");
//! let server = Server::bind(&server_path)?;
//! let client = ClientBound::bind_tmp("example_cli")?;
//!
//! client.send_to(b"hello", server.path())?;
//!
//! let mut buf = [0u8; 64];
//! let (n, peer) = server.recv_from(&mut buf)?;
//! server.reply(&buf[..n], &peer)?;
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! ## Quick Start (Framed TCP Stream)
//!
//! ```no_run
//! use std::time::Duration;
//! use sockwrap::{TcpStreamConn, TcpStreamListener};
//!
//! let listener = TcpStreamListener::bind("127.0.0.1:0")?;
//! let addr = listener.local_addr()?;
//!
//! let client = TcpStreamConn::connect(addr)?;
//! let (server_conn, _peer) = listener.accept()?;
//!
//! client.send_frame(b"ping")?;
//! let req = server_conn.recv_frame()?;
//! server_conn.send_frame(&req)?;
//! let reply = client.recv_frame()?;
//! assert_eq!(reply, b"ping");
//! # Ok::<(), sockwrap::SockWrapError>(())
//! ```

#![warn(missing_docs)]

#[cfg(not(unix))]
compile_error!("sockwrap requires a Unix-like operating system (Linux, macOS, BSD)");

#[cfg(feature = "tokio")]
pub mod async_io;
pub mod codec;
pub mod datagram;
pub mod error;
pub mod stream;

/// Unix domain socket peer address (`std::os::unix::net::SocketAddr`).
pub type UnixSocketAddr = std::os::unix::net::SocketAddr;

/// IPv4/IPv6 socket address (`std::net::SocketAddr`), used by UDP and TCP wrappers.
pub type IpSocketAddr = std::net::SocketAddr;

/// Backwards-compatible re-export of [`UnixSocketAddr`].
///
/// Prefer [`UnixSocketAddr`] or [`IpSocketAddr`] in new code to avoid ambiguity
/// between Unix domain and IP socket addresses.
pub use std::os::unix::net::SocketAddr;

pub use datagram::udp::{UdpClient, UdpServer};
pub use datagram::unix::{
    UnixClientBound, UnixClientBound as ClientBound, UnixClientUnbound,
    UnixClientUnbound as ClientUnbound, UnixServer, UnixServer as Server, unique_tmp_socket_path,
};
pub use error::{Result, SockWrapError};
pub use stream::framing::DEFAULT_MAX_FRAME_SIZE;
pub use stream::tcp::{TcpStreamConn, TcpStreamListener};
pub use stream::unix::{UnixStreamConn, UnixStreamListener};

#[cfg(feature = "tokio")]
pub use async_io::{
    AsyncFrameReader, AsyncFrameWriter, AsyncTcpReadHalf, AsyncTcpStreamConn,
    AsyncTcpStreamListener, AsyncTcpWriteHalf, AsyncUdpClient, AsyncUdpServer,
    AsyncUnixClientBound, AsyncUnixClientUnbound, AsyncUnixReadHalf, AsyncUnixServer,
    AsyncUnixStreamConn, AsyncUnixStreamListener, AsyncUnixWriteHalf,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::fs;
    use std::io::Cursor;
    use std::path::PathBuf;
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn test_automatic_cleanup() {
        let path: PathBuf;
        {
            let server = Server::bind(unique_tmp_socket_path("cleanup")).unwrap();
            path = server.path().to_path_buf();
            assert!(path.exists(), "Socket file should exist after bind");
        }
        assert!(!path.exists(), "Socket file should be removed on drop");
    }

    #[test]
    fn test_persistence() {
        let path: PathBuf;
        {
            let server = Server::bind(unique_tmp_socket_path("persist")).unwrap();
            path = server.path().to_path_buf();
            server.persist();
        }
        assert!(path.exists(), "Socket file should still exist if persisted");
        let _ = fs::remove_file(path);
    }

    #[test]
    fn test_refuses_to_remove_regular_file() {
        let tmp = unique_tmp_socket_path("regular_file");
        fs::write(&tmp, "not a socket").unwrap();
        let err = Server::bind(&tmp).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert!(tmp.exists(), "Regular file must not be deleted");
        let _ = fs::remove_file(tmp);
    }

    #[test]
    fn test_stale_socket_removal() {
        let tmp = unique_tmp_socket_path("stale_sock");
        {
            let stale = Server::bind(&tmp).unwrap();
            stale.persist();
        }
        assert!(tmp.exists());
        let _server = Server::bind(&tmp).unwrap();
        assert!(tmp.exists());
    }

    #[test]
    fn test_path_too_long() {
        let long_path = env::temp_dir().join("a".repeat(200));
        assert!(Server::bind(long_path).is_err());
    }

    #[test]
    fn test_unbound_client() {
        let server_path = unique_tmp_socket_path("unbound_srv");
        let server = Server::bind(&server_path).unwrap();
        let client = ClientUnbound::new().unwrap();

        client.send_to(b"hello", &server_path).unwrap();

        let mut buf = [0u8; 16];
        let (n, peer) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello");
        assert!(!server.reply_if_pathname(b"hi", &peer).unwrap());
    }

    #[test]
    fn test_full_cycle() {
        let srv_path = unique_tmp_socket_path("full_cycle_srv");
        let server = Server::bind(&srv_path).unwrap();
        let client = ClientBound::bind_tmp("full_cycle_cli").unwrap();

        let s_handle = server.clone();
        let t = thread::spawn(move || {
            let mut buf = [0u8; 128];
            let (n, peer) = s_handle.recv_from(&mut buf).unwrap();
            s_handle.reply_if_pathname(&buf[..n], &peer).unwrap();
        });

        let mut r_buf = [0u8; 128];
        let (n, _) = client
            .request_reply(&srv_path, b"hello", &mut r_buf, Duration::from_secs(1))
            .unwrap();
        assert_eq!(&r_buf[..n], b"hello");
        t.join().unwrap();
    }

    #[test]
    fn test_timeout_restoration() {
        // Bind a real server that intentionally never replies so `request_reply`
        // actually sends, sets the 20ms timeout, times out, and restores the 200ms base timeout.
        let silent_srv = Server::bind(unique_tmp_socket_path("silent_srv")).unwrap();
        let client = ClientBound::bind_tmp("timeout_restore").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();

        let mut buf = [0u8; 10];
        let req_start = Instant::now();
        let err = client
            .request_reply(
                silent_srv.path(),
                b"ping",
                &mut buf,
                Duration::from_millis(20),
            )
            .unwrap_err();
        assert!(
            err.kind() == std::io::ErrorKind::WouldBlock
                || err.kind() == std::io::ErrorKind::TimedOut
        );
        assert!(req_start.elapsed() < Duration::from_millis(150));

        let now = Instant::now();
        let _ = client.recv_from(&mut buf);
        assert!(
            now.elapsed() >= Duration::from_millis(150),
            "Timeout was not restored to 200ms"
        );
    }

    #[test]
    fn test_framing_roundtrip_and_limit() {
        let mut wire = Vec::new();
        stream::framing::write_frame(&mut wire, b"hello framed world", 64).unwrap();

        let mut cursor = Cursor::new(&wire);
        let decoded = stream::framing::read_frame(&mut cursor, 64).unwrap();
        assert_eq!(decoded, b"hello framed world");

        let mut cursor_small = Cursor::new(&wire);
        let err = stream::framing::read_frame(&mut cursor_small, 4).unwrap_err();
        assert!(matches!(
            err,
            SockWrapError::FrameTooLarge { len: 18, max: 4 }
        ));

        let mut out = Vec::new();
        let err = stream::framing::write_frame(&mut out, b"12345", 4).unwrap_err();
        assert!(matches!(
            err,
            SockWrapError::FrameTooLarge { len: 5, max: 4 }
        ));
    }

    #[test]
    fn test_udp_roundtrip() {
        let server = UdpServer::bind("127.0.0.1:0").unwrap();
        let srv_addr = server.local_addr().unwrap();
        let client = UdpClient::bind_ephemeral().unwrap();

        let s = server.clone();
        let t = thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, peer) = s.recv_from(&mut buf).unwrap();
            s.reply(&buf[..n], peer).unwrap();
        });

        let mut reply = [0u8; 64];
        let (n, _) = client
            .request_reply(srv_addr, b"udp-ping", &mut reply, Duration::from_secs(1))
            .unwrap();
        assert_eq!(&reply[..n], b"udp-ping");
        t.join().unwrap();
    }

    #[test]
    fn test_unix_stream_framed_roundtrip() {
        let path = unique_tmp_socket_path("unix_stream");
        let listener = UnixStreamListener::bind(&path).unwrap();

        let l = listener.clone();
        let t = thread::spawn(move || {
            let (conn, _) = l.accept().unwrap();
            let req = conn.recv_frame().unwrap();
            conn.send_frame(&req).unwrap();
        });

        let client = UnixStreamConn::connect(&path).unwrap();
        let resp = client
            .request_reply(b"unix-stream-hello", Duration::from_secs(1))
            .unwrap();
        assert_eq!(resp, b"unix-stream-hello");
        t.join().unwrap();
    }

    #[test]
    fn test_tcp_stream_framed_roundtrip() {
        let listener = TcpStreamListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let l = listener.clone();
        let t = thread::spawn(move || {
            let (conn, _) = l.accept().unwrap();
            let req = conn.recv_frame().unwrap();
            conn.send_frame(&req).unwrap();
        });

        let client = TcpStreamConn::connect(addr).unwrap();
        let resp = client
            .request_reply(b"tcp-stream-hello", Duration::from_secs(1))
            .unwrap();
        assert_eq!(resp, b"tcp-stream-hello");
        t.join().unwrap();
    }

    #[test]
    fn test_stream_idle_timeout_is_recoverable() {
        let listener = TcpStreamListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let t = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            // Sleep longer than the client's first read timeout, then send a valid frame.
            thread::sleep(Duration::from_millis(80));
            conn.send_frame(b"delayed-ok").unwrap();
        });

        let client = TcpStreamConn::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(25)))
            .unwrap();

        // Idle timeout before any header byte arrives must NOT corrupt the stream.
        let err = client.recv_frame().unwrap_err();
        assert!(
            matches!(
                err,
                SockWrapError::Io(ref io_err)
                    if io_err.kind() == std::io::ErrorKind::WouldBlock
                        || io_err.kind() == std::io::ErrorKind::TimedOut
            ),
            "expected idle timeout, got {err:?}"
        );
        assert!(
            !client.is_corrupted(),
            "idle timeout must not mark stream corrupted"
        );

        // Next read with sufficient timeout should receive the frame cleanly.
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let msg = client.recv_frame().unwrap();
        assert_eq!(msg, b"delayed-ok");
        t.join().unwrap();
    }

    #[test]
    fn test_stream_frame_too_large_corrupts_connection() {
        let listener = TcpStreamListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let t = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            conn.send_frame(&[0xAB; 32]).unwrap();
        });

        let client = TcpStreamConn::connect(addr).unwrap().with_max_frame_size(8);
        let err = client.recv_frame().unwrap_err();
        assert!(matches!(
            err,
            SockWrapError::FrameTooLarge { len: 32, max: 8 }
        ));
        assert!(client.is_corrupted());

        // Subsequent reads and request_reply must fail fast with StreamCorrupted.
        assert!(matches!(
            client.recv_frame(),
            Err(SockWrapError::StreamCorrupted)
        ));
        assert!(matches!(
            client.request_reply(b"hi", Duration::from_millis(50)),
            Err(SockWrapError::StreamCorrupted)
        ));
        t.join().unwrap();
    }

    #[test]
    fn test_stream_mid_frame_timeout_corrupts_connection() {
        use std::io::Write;
        use std::net::TcpListener;

        let raw_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = raw_listener.local_addr().unwrap();

        let t = thread::spawn(move || {
            let (mut raw_stream, _) = raw_listener.accept().unwrap();
            // Write only 2 bytes of the 4-byte length prefix and pause so the client times out mid-header.
            raw_stream.write_all(&[0x00, 0x00]).unwrap();
            raw_stream.flush().unwrap();
            thread::sleep(Duration::from_millis(120));
        });

        let client = TcpStreamConn::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(30)))
            .unwrap();

        let err = client.recv_frame().unwrap_err();
        assert!(
            matches!(
                err,
                SockWrapError::Io(ref io_err)
                    if io_err.kind() == std::io::ErrorKind::WouldBlock
                        || io_err.kind() == std::io::ErrorKind::TimedOut
            ),
            "expected mid-frame timeout, got {err:?}"
        );
        assert!(
            client.is_corrupted(),
            "mid-frame timeout must mark stream corrupted"
        );
        assert!(matches!(
            client.recv_frame(),
            Err(SockWrapError::StreamCorrupted)
        ));
        t.join().unwrap();
    }

    #[test]
    fn test_unix_datagram_bind_rejects_active_socket() {
        let path = unique_tmp_socket_path("active_dgram");
        let server = Server::bind(&path).unwrap();

        let err = Server::bind(&path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);

        // Original server must still be intact and reachable.
        let client = ClientUnbound::new().unwrap();
        client.send_to(b"still-alive", &path).unwrap();
        let mut buf = [0u8; 32];
        let (n, _) = server.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"still-alive");
    }

    #[test]
    fn test_unix_stream_bind_rejects_active_socket() {
        let path = unique_tmp_socket_path("active_stream");
        let _listener = UnixStreamListener::bind(&path).unwrap();

        let err = UnixStreamListener::bind(&path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    }

    #[test]
    fn test_unix_stream_stale_socket_removal_and_cleanup() {
        let path = unique_tmp_socket_path("stale_stream");
        {
            let stale = UnixStreamListener::bind(&path).unwrap();
            stale.persist();
        }
        assert!(path.exists());
        {
            let _fresh = UnixStreamListener::bind(&path).unwrap();
            assert!(path.exists());
        }
        assert!(
            !path.exists(),
            "UnixStreamListener socket should be unlinked on drop"
        );
    }

    #[test]
    fn test_drop_does_not_unlink_replaced_socket_inode() {
        let path = unique_tmp_socket_path("inode_guard");
        let server1 = Server::bind(&path).unwrap();

        // Simulate external replacement of the socket file at the same path (new inode).
        fs::remove_file(&path).unwrap();
        let server2 = Server::bind(&path).unwrap();

        // Dropping server1 must NOT delete server2's socket file.
        drop(server1);
        assert!(
            path.exists(),
            "server1 drop must not unlink server2's socket inode"
        );

        let client = ClientUnbound::new().unwrap();
        client.send_to(b"to-srv2", &path).unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = server2.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"to-srv2");

        // Dropping server2 must now clean up its own socket file.
        drop(server2);
        assert!(!path.exists());
    }

    #[test]
    fn test_request_reply_zero_timeout_does_not_send_tcp() {
        let listener = TcpStreamListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let client = TcpStreamConn::connect(addr).unwrap();
        let (server_conn, _) = listener.accept().unwrap();
        server_conn
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();

        let err = client.request_reply(b"should-not-send", Duration::ZERO).unwrap_err();
        assert!(matches!(
            err,
            SockWrapError::Io(ref io_err) if io_err.kind() == std::io::ErrorKind::InvalidInput
        ));

        // Server must receive nothing because timeout validation happened before write_frame.
        let srv_err = server_conn.recv_frame().unwrap_err();
        assert!(matches!(
            srv_err,
            SockWrapError::Io(ref io_err)
                if io_err.kind() == std::io::ErrorKind::WouldBlock
                    || io_err.kind() == std::io::ErrorKind::TimedOut
        ));
    }

    #[test]
    fn test_request_reply_zero_timeout_does_not_send_udp() {
        let server = UdpServer::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let srv_addr = server.local_addr().unwrap();

        let client = UdpClient::bind_ephemeral().unwrap();
        let mut buf = [0u8; 32];
        let err = client
            .request_reply(srv_addr, b"should-not-send", &mut buf, Duration::ZERO)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let srv_err = server.recv_from(&mut buf).unwrap_err();
        assert!(
            srv_err.kind() == std::io::ErrorKind::WouldBlock
                || srv_err.kind() == std::io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn test_request_reply_zero_timeout_does_not_send_unix() {
        let path = unique_tmp_socket_path("zero_to_unix");
        let server = Server::bind(&path).unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();

        let client = ClientBound::bind_tmp("zero_to_cli").unwrap();
        let mut buf = [0u8; 32];
        let err = client
            .request_reply(&path, b"should-not-send", &mut buf, Duration::ZERO)
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let srv_err = server.recv_from(&mut buf).unwrap_err();
        assert!(
            srv_err.kind() == std::io::ErrorKind::WouldBlock
                || srv_err.kind() == std::io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn test_udp_request_reply_ignores_stray_peer_and_drains_stale() {
        let server = UdpServer::bind("127.0.0.1:0").unwrap();
        let srv_addr = server.local_addr().unwrap();
        let client = UdpClient::bind("127.0.0.1:0").unwrap();
        let cli_addr = client.local_addr().unwrap();
        let intruder = UdpClient::bind("127.0.0.1:0").unwrap();

        // 1) Queue a stale datagram before request_reply starts.
        intruder.send_to(b"stale-before", cli_addr).unwrap();
        thread::sleep(Duration::from_millis(10));

        // 2) Server waits for request, intruder injects a spoofed packet mid-flight, then server replies.
        let s = server.clone();
        let intr = intruder.clone();
        let t = thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (_n, peer) = s.recv_from(&mut buf).unwrap();
            intr.send_to(b"spoofed-midflight", peer).unwrap();
            thread::sleep(Duration::from_millis(15));
            s.reply(b"real-udp-reply", peer).unwrap();
        });

        let mut reply = [0u8; 64];
        let (n, peer) = client
            .request_reply(srv_addr, b"ping", &mut reply, Duration::from_secs(1))
            .unwrap();
        assert_eq!(peer, srv_addr);
        assert_eq!(&reply[..n], b"real-udp-reply");
        t.join().unwrap();
    }

    #[test]
    fn test_unix_request_reply_ignores_stray_peer_and_drains_stale() {
        let srv_path = unique_tmp_socket_path("unix_peer_srv");
        let server = Server::bind(&srv_path).unwrap();
        let client = ClientBound::bind_tmp("unix_peer_cli").unwrap();
        let intruder = ClientBound::bind_tmp("unix_peer_intr").unwrap();

        // 1) Queue a stale datagram before request_reply starts.
        intruder.send_to(b"stale-before", client.path()).unwrap();
        thread::sleep(Duration::from_millis(10));

        // 2) Server receives request, intruder injects spoofed packet mid-flight, then server replies.
        let s = server.clone();
        let intr = intruder.clone();
        let cli_path = client.path().to_path_buf();
        let t = thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (_n, peer) = s.recv_from(&mut buf).unwrap();
            intr.send_to(b"spoofed-midflight", &cli_path).unwrap();
            thread::sleep(Duration::from_millis(15));
            s.reply(b"real-unix-reply", &peer).unwrap();
        });

        let mut reply = [0u8; 64];
        let (n, _peer) = client
            .request_reply(&srv_path, b"ping", &mut reply, Duration::from_secs(1))
            .unwrap();
        assert_eq!(&reply[..n], b"real-unix-reply");
        t.join().unwrap();
    }

    #[test]
    fn test_write_frame_coalesces_vectored_and_handles_partial_writes() {
        use std::io::{self, IoSlice, Write};

        struct RecordingWriter {
            buf: Vec<u8>,
            max_per_call: usize,
            vectored_calls: usize,
        }

        impl Write for RecordingWriter {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                let take = data.len().min(self.max_per_call);
                self.buf.extend_from_slice(&data[..take]);
                Ok(take)
            }

            fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
                self.vectored_calls += 1;
                let mut remaining = self.max_per_call;
                let mut total = 0;
                for slice in bufs {
                    if remaining == 0 {
                        break;
                    }
                    let take = slice.len().min(remaining);
                    self.buf.extend_from_slice(&slice[..take]);
                    remaining -= take;
                    total += take;
                }
                Ok(total)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // 1) Normal path: header + payload written in ONE single write_vectored call.
        let mut full = RecordingWriter {
            buf: Vec::new(),
            max_per_call: usize::MAX,
            vectored_calls: 0,
        };
        stream::framing::write_frame(&mut full, b"vectored-payload", 64).unwrap();
        assert_eq!(full.vectored_calls, 1);
        let decoded = stream::framing::read_frame(&mut Cursor::new(&full.buf), 64).unwrap();
        assert_eq!(decoded, b"vectored-payload");

        // 2) Short-write path: only 2 bytes accepted per syscall must still produce an intact frame.
        let mut partial = RecordingWriter {
            buf: Vec::new(),
            max_per_call: 2,
            vectored_calls: 0,
        };
        stream::framing::write_frame(&mut partial, b"short-write-test", 64).unwrap();
        assert!(partial.vectored_calls >= 2);
        let decoded = stream::framing::read_frame(&mut Cursor::new(&partial.buf), 64).unwrap();
        assert_eq!(decoded, b"short-write-test");

        // 3) Empty payload frame roundtrip.
        let mut empty = Vec::new();
        stream::framing::write_frame(&mut empty, b"", 64).unwrap();
        assert_eq!(empty.len(), 4);
        let decoded = stream::framing::read_frame(&mut Cursor::new(&empty), 64).unwrap();
        assert!(decoded.is_empty());
    }

    #[test]
    fn test_write_side_partial_failure_corruption_tracking() {
        use std::io::{self, Write};

        struct FailAfterN {
            remaining_before_err: usize,
        }

        impl Write for FailAfterN {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                if self.remaining_before_err == 0 {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "simulated timeout"));
                }
                let n = data.len().min(self.remaining_before_err);
                self.remaining_before_err -= n;
                Ok(n)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // 1) Failure at 0 bytes written -> NOT corrupted.
        let mut zero_writer = FailAfterN {
            remaining_before_err: 0,
        };
        let (_err, corrupted) =
            stream::framing::write_frame_checked(&mut zero_writer, b"hello", 64).unwrap_err();
        assert!(!corrupted);

        // 2) Oversized frame rejected before writing -> NOT corrupted.
        let mut ok_writer = Vec::new();
        let (err, corrupted) =
            stream::framing::write_frame_checked(&mut ok_writer, b"too-long", 3).unwrap_err();
        assert!(matches!(err, SockWrapError::FrameTooLarge { .. }));
        assert!(!corrupted);

        // 3) Failure after >= 1 byte written -> CORRUPTED.
        let mut partial_writer = FailAfterN {
            remaining_before_err: 3,
        };
        let (_err, corrupted) =
            stream::framing::write_frame_checked(&mut partial_writer, b"hello", 64).unwrap_err();
        assert!(corrupted);

        // 4) Integration check on TcpStreamConn: nonblocking partial write of a huge payload
        //    overflows the OS send buffer mid-frame and marks the connection corrupted.
        let listener = TcpStreamListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStreamConn::connect(addr)
            .unwrap()
            .with_max_frame_size(16 * 1024 * 1024);
        let (_srv_conn, _) = listener.accept().unwrap();

        // Pre-write validation failure (`FrameTooLarge`) must NOT corrupt the connection.
        let small_limit_client = client.clone().with_max_frame_size(4);
        assert!(matches!(
            small_limit_client.send_frame(b"12345"),
            Err(SockWrapError::FrameTooLarge { .. })
        ));
        assert!(!client.is_corrupted());
        client.set_max_frame_size(16 * 1024 * 1024);

        client.set_nonblocking(true).unwrap();
        let huge = vec![0x55u8; 8 * 1024 * 1024];
        let err = client.send_frame(&huge).unwrap_err();
        assert!(matches!(err, SockWrapError::Io(_)));
        assert!(client.is_corrupted());
        assert!(matches!(
            client.send_frame(b"tiny"),
            Err(SockWrapError::StreamCorrupted)
        ));
    }

    #[test]
    fn test_stream_request_reply_into_reuses_buffer() {
        let listener = TcpStreamListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let t = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            for _ in 0..2 {
                let req = conn.recv_frame().unwrap();
                conn.send_frame(&req).unwrap();
            }
        });

        let client = TcpStreamConn::connect(addr).unwrap();
        let mut reply_buf = Vec::with_capacity(64);
        let initial_cap = reply_buf.capacity();

        let n1 = client
            .request_reply_into(b"first", &mut reply_buf, Duration::from_secs(1))
            .unwrap();
        assert_eq!(&reply_buf[..n1], b"first");

        let n2 = client
            .request_reply_into(b"second-message", &mut reply_buf, Duration::from_secs(1))
            .unwrap();
        assert_eq!(&reply_buf[..n2], b"second-message");
        assert_eq!(reply_buf.capacity(), initial_cap);
        t.join().unwrap();
    }

    #[test]
    fn test_unix_socket_set_mode() {
        use std::os::unix::fs::PermissionsExt;

        let dgram_path = unique_tmp_socket_path("mode_dgram");
        let server = Server::bind(&dgram_path).unwrap();
        server.set_mode(0o600).unwrap();
        let mode = fs::symlink_metadata(&dgram_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let stream_path = unique_tmp_socket_path("mode_stream");
        let listener = UnixStreamListener::bind(&stream_path).unwrap();
        listener.set_mode(0o600).unwrap();
        let mode = fs::symlink_metadata(&stream_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(feature = "postcard")]
    #[test]
    fn test_postcard_with_buf_socket_roundtrip() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Item {
            id: u32,
            label: String,
        }

        let listener = TcpStreamListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let t = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            let item: Item = conn.recv_postcard().unwrap();
            let mut scratch = [0u8; 128];
            conn.send_postcard_with_buf(&item, &mut scratch).unwrap();
        });

        let client = TcpStreamConn::connect(addr).unwrap();
        let mut scratch = [0u8; 128];
        let sent = Item {
            id: 7,
            label: "zero-alloc-send".into(),
        };
        client.send_postcard_with_buf(&sent, &mut scratch).unwrap();
        let got: Item = client.recv_postcard().unwrap();
        assert_eq!(got, sent);
        t.join().unwrap();
    }

    #[cfg(feature = "rkyv")]
    #[test]
    fn test_rkyv_zero_copy_stream_borrowed_and_unaligned() {
        #[derive(Debug, PartialEq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct Telemetry {
            seq: u64,
            tag: String,
        }

        // 1) Zero-copy borrowed receive over framed TCP reusing AlignedVec.
        let listener = TcpStreamListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let t = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            for seq in 1..=2u64 {
                conn.send_rkyv(&Telemetry {
                    seq,
                    tag: format!("pkt-{seq}"),
                })
                .unwrap();
            }
        });

        let client = TcpStreamConn::connect(addr).unwrap();
        let mut aligned_buf = codec::rkyv_codec::RkyvAlignedVec::new();
        for expected in 1..=2u64 {
            let archived = client
                .recv_rkyv_borrowed::<Telemetry>(&mut aligned_buf)
                .unwrap();
            assert_eq!(archived.seq.to_native(), expected);
            assert_eq!(archived.tag.as_str(), format!("pkt-{expected}"));
        }
        t.join().unwrap();

        // 2) Unaligned slice fallback in rkyv_codec::from_bytes.
        let sample = Telemetry {
            seq: 123,
            tag: "unaligned".into(),
        };
        let encoded = codec::rkyv_codec::to_bytes(&sample).unwrap();
        let mut shifted = Vec::with_capacity(encoded.len() + 1);
        shifted.push(0xFF);
        shifted.extend_from_slice(&encoded);
        let decoded: Telemetry = codec::rkyv_codec::from_bytes(&shifted[1..]).unwrap();
        assert_eq!(decoded, sample);
    }

    #[test]
    fn test_address_type_aliases() {
        let server = UdpServer::bind("127.0.0.1:0").unwrap();
        let ip_addr: IpSocketAddr = server.local_addr().unwrap();
        assert!(ip_addr.is_ipv4());

        let path = unique_tmp_socket_path("addr_alias");
        let unix_srv = Server::bind(&path).unwrap();
        let client = ClientUnbound::new().unwrap();
        client.send_to(b"x", &path).unwrap();
        let mut buf = [0u8; 4];
        let (_n, unix_addr): (usize, UnixSocketAddr) = unix_srv.recv_from(&mut buf).unwrap();
        assert!(unix_addr.is_unnamed());
    }

    #[test]
    fn test_concurrent_framed_tcp_writes_do_not_interleave() {
        let listener = TcpStreamListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let num_threads = 4usize;
        let frames_per_thread = 25usize;
        let total_frames = num_threads * frames_per_thread;

        let server_thread = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            let mut received = Vec::with_capacity(total_frames);
            for _ in 0..total_frames {
                received.push(conn.recv_frame().unwrap());
            }
            received
        });

        let client = TcpStreamConn::connect(addr).unwrap();
        let mut senders = Vec::with_capacity(num_threads);
        for tid in 0..num_threads {
            let c = client.clone();
            senders.push(thread::spawn(move || {
                for seq in 0..frames_per_thread {
                    let payload = format!("t{tid}:seq{seq}:{}", "x".repeat(64));
                    c.send_frame(payload.as_bytes()).unwrap();
                }
            }));
        }

        for s in senders {
            s.join().unwrap();
        }

        let frames = server_thread.join().unwrap();
        assert_eq!(frames.len(), total_frames);
        for frame in &frames {
            let text = std::str::from_utf8(frame).expect("frame corrupted/interleaved");
            assert!(text.starts_with('t') && text.ends_with(&"x".repeat(64)));
        }
    }

    #[test]
    fn test_udp_ipv6_ephemeral_roundtrip() {
        let Ok(server) = UdpServer::bind("[::1]:0") else {
            // Skip cleanly on hosts without IPv6 loopback enabled.
            return;
        };
        let srv_addr = server.local_addr().unwrap();
        let client = UdpClient::bind_ephemeral_v6().unwrap();

        let s = server.clone();
        let t = thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, peer) = s.recv_from(&mut buf).unwrap();
            s.reply(&buf[..n], peer).unwrap();
        });

        let mut reply = [0u8; 64];
        let (n, _) = client
            .request_reply(srv_addr, b"udp-v6", &mut reply, Duration::from_secs(1))
            .unwrap();
        assert_eq!(&reply[..n], b"udp-v6");
        t.join().unwrap();
    }

    #[cfg(feature = "postcard")]
    #[test]
    fn test_udp_postcard_request_reply() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Req {
            val: i32,
        }
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Resp {
            doubled: i32,
        }

        let server = UdpServer::bind("127.0.0.1:0").unwrap();
        let srv_addr = server.local_addr().unwrap();
        let client = UdpClient::bind_ephemeral().unwrap();

        let s = server.clone();
        let t = thread::spawn(move || {
            let mut buf = [0u8; 128];
            let (req, peer): (Req, _) = s.recv_postcard(&mut buf).unwrap();
            s.reply_postcard(&Resp { doubled: req.val * 2 }, peer)
                .unwrap();
        });

        let mut reply_buf = [0u8; 128];
        let (resp, _): (Resp, _) = client
            .request_reply_postcard(srv_addr, &Req { val: 21 }, &mut reply_buf, Duration::from_secs(1))
            .unwrap();
        assert_eq!(resp, Resp { doubled: 42 });
        t.join().unwrap();
    }

    #[cfg(feature = "postcard")]
    #[test]
    fn test_unix_stream_postcard_request_reply() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Packet {
            name: String,
        }

        let path = unique_tmp_socket_path("uds_stream_pc");
        let listener = UnixStreamListener::bind(&path).unwrap();

        let t = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            let req: Packet = conn.recv_postcard().unwrap();
            conn.send_postcard(&Packet {
                name: format!("ack:{}", req.name),
            })
            .unwrap();
        });

        let client = UnixStreamConn::connect(&path).unwrap();
        let resp: Packet = client
            .request_reply_postcard(&Packet { name: "ok".into() }, Duration::from_secs(1))
            .unwrap();
        assert_eq!(resp, Packet { name: "ack:ok".into() });
        t.join().unwrap();
    }

    #[cfg(feature = "rkyv")]
    #[test]
    fn test_unix_datagram_rkyv_request_reply() {
        #[derive(Debug, PartialEq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct Echo {
            n: u32,
            msg: String,
        }

        let srv_path = unique_tmp_socket_path("uds_dgram_rkyv");
        let server = Server::bind(&srv_path).unwrap();
        let client = ClientBound::bind_tmp("uds_dgram_rkyv_c").unwrap();

        let s = server.clone();
        let t = thread::spawn(move || {
            let mut buf = [0u8; 256];
            let (req, peer): (Echo, _) = s.recv_rkyv(&mut buf).unwrap();
            s.reply_rkyv(
                &Echo {
                    n: req.n + 1,
                    msg: req.msg,
                },
                &peer,
            )
            .unwrap();
        });

        let mut reply_buf = [0u8; 256];
        let (resp, _): (Echo, _) = client
            .request_reply_rkyv(
                &srv_path,
                &Echo {
                    n: 10,
                    msg: "rkyv-uds".into(),
                },
                &mut reply_buf,
                Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(
            resp,
            Echo {
                n: 11,
                msg: "rkyv-uds".into()
            }
        );
        t.join().unwrap();
    }

    #[cfg(feature = "rkyv")]
    #[test]
    fn test_unix_stream_rkyv_request_reply() {
        #[derive(Debug, PartialEq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct Echo {
            n: u32,
        }

        let path = unique_tmp_socket_path("uds_stream_rkyv");
        let listener = UnixStreamListener::bind(&path).unwrap();

        let t = thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            let req: Echo = conn.recv_rkyv().unwrap();
            conn.send_rkyv(&Echo { n: req.n * 3 }).unwrap();
        });

        let client = UnixStreamConn::connect(&path).unwrap();
        let resp: Echo = client
            .request_reply_rkyv(&Echo { n: 9 }, Duration::from_secs(1))
            .unwrap();
        assert_eq!(resp, Echo { n: 27 });
        t.join().unwrap();
    }

    #[cfg(feature = "postcard")]
    #[test]
    fn test_postcard_codec_roundtrip() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Msg {
            id: u32,
            text: String,
        }

        let input = Msg {
            id: 42,
            text: "hello postcard".to_string(),
        };
        let encoded = codec::postcard_codec::to_vec(&input).unwrap();
        let decoded: Msg = codec::postcard_codec::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, input);
    }

    #[cfg(feature = "rkyv")]
    #[test]
    fn test_rkyv_codec_roundtrip() {
        #[derive(Debug, PartialEq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct Msg {
            id: u32,
            text: String,
        }

        let input = Msg {
            id: 99,
            text: "hello rkyv".to_string(),
        };
        let encoded = codec::rkyv_codec::to_bytes(&input).unwrap();

        // Zero-copy validated access on aligned buffer
        let archived = codec::rkyv_codec::access::<Msg>(&encoded).unwrap();
        assert_eq!(archived.id.to_native(), 99);
        assert_eq!(archived.text.as_str(), "hello rkyv");

        // Full deserialization from arbitrary slice
        let decoded: Msg = codec::rkyv_codec::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, input);
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_tcp_stream_roundtrip_and_request_reply() {
        let listener = AsyncTcpStreamListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let req = conn.recv_frame().await.unwrap();
            conn.send_frame(&req).await.unwrap();
            conn.shutdown().await.unwrap();
        });

        let client = AsyncTcpStreamConn::connect_timeout(addr, Duration::from_secs(1))
            .await
            .unwrap();
        client.set_nodelay(true).await.unwrap();
        assert!(client.local_addr().is_some());
        assert_eq!(client.peer_addr(), Some(addr));

        let resp = client
            .request_reply(b"async-tcp-hello", Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(&resp[..], b"async-tcp-hello");
        server_task.await.unwrap();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_unix_stream_roundtrip_close_and_active_guard() {
        use std::os::unix::fs::PermissionsExt;

        let path = unique_tmp_socket_path("async_uds_stream");
        let listener = AsyncUnixStreamListener::bind(&path).await.unwrap();
        listener.set_mode(0o600).await.unwrap();
        let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Binding a second active listener on the same path must fail with AddrInUse.
        let err = AsyncUnixStreamListener::bind(&path).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);

        let l = listener.clone();
        let server_task = tokio::spawn(async move {
            // Note: the `AddrInUse` liveness probe above briefly connected and closed;
            // loop past any zero-byte probe connection until the real client sends a frame.
            loop {
                let (conn, _) = l.accept().await.unwrap();
                match conn.recv_frame().await {
                    Ok(req) => {
                        conn.send_frame(&req).await.unwrap();
                        break;
                    }
                    Err(SockWrapError::Io(e))
                        if e.kind() == std::io::ErrorKind::UnexpectedEof =>
                    {
                        continue;
                    }
                    Err(e) => panic!("unexpected server error: {e}"),
                }
            }
        });

        let client = AsyncUnixStreamConn::connect(&path).await.unwrap();
        let resp = client
            .request_reply(b"async-uds-hello", Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(&resp[..], b"async-uds-hello");
        server_task.await.unwrap();

        // Explicit non-blocking async close unlinks the socket file.
        listener.close().await.unwrap();
        assert!(!path.exists());
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_recv_frame_cancel_safe_mid_header_and_mid_payload() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::TcpListener;

        let raw_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = raw_listener.local_addr().unwrap();

        let payload = b"hello-cancel-safe!";
        let len_be = (payload.len() as u32).to_be_bytes();

        let peer_task = tokio::spawn(async move {
            let (mut sock, _) = raw_listener.accept().await.unwrap();
            // 1) Send only first 2 bytes of header, then pause so receiver cancels mid-header.
            sock.write_all(&len_be[..2]).await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;

            // 2) Send remaining 2 header bytes + first 6 payload bytes, then pause so receiver cancels mid-payload.
            sock.write_all(&len_be[2..]).await.unwrap();
            sock.write_all(&payload[..6]).await.unwrap();
            sock.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;

            // 3) Send the remaining payload bytes.
            sock.write_all(&payload[6..]).await.unwrap();
            sock.flush().await.unwrap();
        });

        let conn = AsyncTcpStreamConn::connect(addr).await.unwrap();
        let (mut reader, _writer) = conn.into_split().unwrap();

        // Cancel #1: mid-header
        let r1 = tokio::time::timeout(Duration::from_millis(20), reader.recv_frame()).await;
        assert!(r1.is_err(), "expected timeout mid-header");
        assert!(!reader.is_corrupted());

        // Cancel #2: mid-payload
        let r2 = tokio::time::timeout(Duration::from_millis(45), reader.recv_frame()).await;
        assert!(r2.is_err(), "expected timeout mid-payload");
        assert!(!reader.is_corrupted());

        // Completion #3: all buffered bytes are intact and the full frame decodes cleanly!
        let frame = tokio::time::timeout(Duration::from_secs(1), reader.recv_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&frame[..], payload);
        assert!(!reader.is_corrupted());
        peer_task.await.unwrap();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_into_split_and_shared_handle_error() {
        let listener = AsyncTcpStreamListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = conn.into_split().unwrap();
            let msg = r.recv_frame().await.unwrap();
            w.send_frame(&msg).await.unwrap();
        });

        let client = AsyncTcpStreamConn::connect(addr).await.unwrap();
        let cloned = client.clone();

        // Cannot split while another clone exists.
        assert!(matches!(
            cloned.into_split(),
            Err(SockWrapError::HandleShared)
        ));

        // Now `client` is the sole owner -> split succeeds.
        let (mut reader, mut writer) = client.into_split().unwrap();
        writer.send_frame(b"split-ok").await.unwrap();
        let reply = reader.recv_frame().await.unwrap();
        assert_eq!(&reply[..], b"split-ok");
        server_task.await.unwrap();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_frame_too_large_and_zero_timeout() {
        let listener = AsyncTcpStreamListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            conn.send_frame(&[0x42; 32]).await.unwrap();
        });

        let client = AsyncTcpStreamConn::connect(addr)
            .await
            .unwrap()
            .with_max_frame_size(8);

        // Zero timeout fails immediately without sending.
        let zero_err = client
            .request_reply(b"nope", Duration::ZERO)
            .await
            .unwrap_err();
        assert!(matches!(
            zero_err,
            SockWrapError::Io(ref e) if e.kind() == std::io::ErrorKind::InvalidInput
        ));

        // Oversized incoming frame returns FrameTooLarge and corrupts the reader.
        let err = client.recv_frame().await.unwrap_err();
        assert!(matches!(
            err,
            SockWrapError::FrameTooLarge { len: 32, max: 8 }
        ));
        assert!(client.is_corrupted().await);
        assert!(matches!(
            client.recv_frame().await,
            Err(SockWrapError::StreamCorrupted)
        ));
        server_task.await.unwrap();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_sync_async_tcp_wire_compatibility() {
        let listener = AsyncTcpStreamListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // Sync client talking to an Async server!
        let sync_thread = thread::spawn(move || {
            let sync_client = TcpStreamConn::connect(addr).unwrap();
            sync_client
                .request_reply(b"sync-to-async", Duration::from_secs(1))
                .unwrap()
        });

        let (async_conn, _) = listener.accept().await.unwrap();
        let req = async_conn.recv_frame().await.unwrap();
        assert_eq!(&req[..], b"sync-to-async");
        async_conn.send_frame(b"async-to-sync").await.unwrap();

        let sync_reply = sync_thread.join().unwrap();
        assert_eq!(sync_reply, b"async-to-sync");
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_udp_roundtrip_and_ipv6() {
        // IPv4 roundtrip
        let server = AsyncUdpServer::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = server.local_addr().unwrap();
        let client = AsyncUdpClient::bind_ephemeral().await.unwrap();

        let s = server.clone();
        let t = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, peer) = s.recv_from(&mut buf).await.unwrap();
            s.reply(&buf[..n], peer).await.unwrap();
        });

        let mut reply = [0u8; 64];
        let (n, from) = client
            .request_reply(srv_addr, b"async-udp-v4", &mut reply, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(from, srv_addr);
        assert_eq!(&reply[..n], b"async-udp-v4");
        t.await.unwrap();

        // IPv6 loopback roundtrip (skip cleanly if host has no IPv6 loopback)
        if let Ok(v6_srv) = AsyncUdpServer::bind("[::1]:0").await {
            let v6_addr = v6_srv.local_addr().unwrap();
            let v6_cli = AsyncUdpClient::bind_ephemeral_v6().await.unwrap();
            let s6 = v6_srv.clone();
            let t6 = tokio::spawn(async move {
                let mut buf = [0u8; 64];
                let (n, peer) = s6.recv_from(&mut buf).await.unwrap();
                s6.reply(&buf[..n], peer).await.unwrap();
            });
            let (n, _) = v6_cli
                .request_reply(v6_addr, b"async-udp-v6", &mut reply, Duration::from_secs(1))
                .await
                .unwrap();
            assert_eq!(&reply[..n], b"async-udp-v6");
            t6.await.unwrap();
        }
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_udp_request_reply_ignores_stray_peer_and_drains_stale() {
        let server = AsyncUdpServer::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = server.local_addr().unwrap();
        let client = AsyncUdpClient::bind("127.0.0.1:0").await.unwrap();
        let cli_addr = client.local_addr().unwrap();
        let intruder = AsyncUdpClient::bind("127.0.0.1:0").await.unwrap();

        // Stale packet queued before request_reply starts.
        intruder.send_to(b"stale-udp", cli_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;

        let s = server.clone();
        let intr = intruder.clone();
        let t = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (_n, peer) = s.recv_from(&mut buf).await.unwrap();
            intr.send_to(b"spoofed-udp", peer).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            s.reply(b"real-async-udp", peer).await.unwrap();
        });

        let mut reply = [0u8; 64];
        let (n, peer) = client
            .request_reply(srv_addr, b"ping", &mut reply, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(peer, srv_addr);
        assert_eq!(&reply[..n], b"real-async-udp");
        t.await.unwrap();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_unix_dgram_roundtrip_active_guard_and_close() {
        use std::os::unix::fs::PermissionsExt;

        let srv_path = unique_tmp_socket_path("async_uds_dg");
        let server = AsyncUnixServer::bind(&srv_path).await.unwrap();
        server.set_mode(0o600).await.unwrap();
        let mode = fs::symlink_metadata(&srv_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Active socket cannot be hijacked.
        let err = AsyncUnixServer::bind(&srv_path).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);

        let client = AsyncUnixClientBound::bind_tmp("async_uds_dg_c")
            .await
            .unwrap();
        let cli_path = client.path().to_path_buf();

        let s = server.clone();
        let t = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, peer) = s.recv_from(&mut buf).await.unwrap();
            assert!(s.reply(&buf[..n], &peer).await.unwrap());
        });

        let mut reply = [0u8; 64];
        let (n, _) = client
            .request_reply(&srv_path, b"async-uds-dg", &mut reply, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(&reply[..n], b"async-uds-dg");
        t.await.unwrap();

        client.close().await.unwrap();
        assert!(!cli_path.exists());
        server.close().await.unwrap();
        assert!(!srv_path.exists());
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_unix_dgram_unbound_client() {
        let srv_path = unique_tmp_socket_path("async_uds_unb");
        let server = AsyncUnixServer::bind(&srv_path).await.unwrap();
        let client = AsyncUnixClientUnbound::new().unwrap();

        client.send_to(b"fire-and-forget", &srv_path).await.unwrap();

        let mut buf = [0u8; 32];
        let (n, peer) = server.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"fire-and-forget");
        assert!(!server.reply(b"ignored", &peer).await.unwrap());
        server.close().await.unwrap();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_unix_dgram_request_reply_ignores_stray_peer_and_drains_stale() {
        let srv_path = unique_tmp_socket_path("async_uds_peer");
        let server = AsyncUnixServer::bind(&srv_path).await.unwrap();
        let client = AsyncUnixClientBound::bind_tmp("async_uds_p_c")
            .await
            .unwrap();
        let intruder = AsyncUnixClientBound::bind_tmp("async_uds_p_i")
            .await
            .unwrap();

        intruder
            .send_to(b"stale-uds", client.path())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;

        let s = server.clone();
        let intr = intruder.clone();
        let cli_path = client.path().to_path_buf();
        let t = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (_n, peer) = s.recv_from(&mut buf).await.unwrap();
            intr.send_to(b"spoofed-uds", &cli_path).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            s.reply(b"real-async-uds", &peer).await.unwrap();
        });

        let mut reply = [0u8; 64];
        let (n, _) = client
            .request_reply(&srv_path, b"ping", &mut reply, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(&reply[..n], b"real-async-uds");
        t.await.unwrap();

        intruder.close().await.unwrap();
        client.close().await.unwrap();
        server.close().await.unwrap();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_datagram_zero_timeout_does_not_send() {
        // UDP
        let udp_srv = AsyncUdpServer::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let udp_cli = AsyncUdpClient::bind_ephemeral().await.unwrap();
        let mut buf = [0u8; 32];
        let err = udp_cli
            .request_reply(udp_addr, b"no-send", &mut buf, Duration::ZERO)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            tokio::time::timeout(Duration::from_millis(40), udp_srv.recv_from(&mut buf))
                .await
                .is_err()
        );

        // Unix Datagram
        let uds_path = unique_tmp_socket_path("async_zero_to");
        let uds_srv = AsyncUnixServer::bind(&uds_path).await.unwrap();
        let uds_cli = AsyncUnixClientBound::bind_tmp("async_zero_c")
            .await
            .unwrap();
        let err = uds_cli
            .request_reply(&uds_path, b"no-send", &mut buf, Duration::ZERO)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            tokio::time::timeout(Duration::from_millis(40), uds_srv.recv_from(&mut buf))
                .await
                .is_err()
        );

        uds_cli.close().await.unwrap();
        uds_srv.close().await.unwrap();
    }

    #[cfg(feature = "tokio")]
    #[tokio::test]
    async fn test_async_until_graceful_cancellation_with_watch() {
        let (tx, mut rx) = tokio::sync::watch::channel(false);

        // 1) Listener accept_until exits cleanly with Ok(None) on watch signal.
        let listener = AsyncTcpStreamListener::bind("127.0.0.1:0").await.unwrap();
        let mut rx_listener = rx.clone();
        let accept_task = tokio::spawn(async move {
            listener
                .accept_until(rx_listener.wait_for(|&stopped| stopped))
                .await
        });

        // 2) UDP recv_from_until exits cleanly with Ok(None) on watch signal.
        let udp_srv = AsyncUdpServer::bind("127.0.0.1:0").await.unwrap();
        let udp_task = tokio::spawn(async move {
            let mut buf = [0u8; 32];
            udp_srv
                .recv_from_until(&mut buf, rx.wait_for(|&stopped| stopped))
                .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        tx.send(true).unwrap();

        assert!(accept_task.await.unwrap().unwrap().is_none());
        assert!(udp_task.await.unwrap().unwrap().is_none());
    }

    #[cfg(all(feature = "tokio", feature = "postcard"))]
    #[tokio::test]
    async fn test_async_postcard_across_stream_and_datagram() {
        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct Msg {
            id: u32,
            text: String,
        }

        // Async TCP stream (including split send_postcard_with_buf)
        let listener = AsyncTcpStreamListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let t = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let (mut r, mut w) = conn.into_split().unwrap();
            let req: Msg = r.recv_postcard().await.unwrap();
            let mut scratch = [0u8; 128];
            w.send_postcard_with_buf(&req, &mut scratch).await.unwrap();
        });

        let cli = AsyncTcpStreamConn::connect(addr).await.unwrap();
        let input = Msg {
            id: 7,
            text: "async-postcard".into(),
        };
        let resp: Msg = cli
            .request_reply_postcard(&input, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(resp, input);
        t.await.unwrap();

        // Async UDP datagram
        let udp_srv = AsyncUdpServer::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let s = udp_srv.clone();
        let tu = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (req, peer): (Msg, _) = s.recv_postcard(&mut buf).await.unwrap();
            s.reply_postcard(&req, peer).await.unwrap();
        });

        let udp_cli = AsyncUdpClient::bind_ephemeral().await.unwrap();
        let mut rbuf = [0u8; 128];
        let (resp, _): (Msg, _) = udp_cli
            .request_reply_postcard(udp_addr, &input, &mut rbuf, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(resp, input);
        tu.await.unwrap();
    }

    #[cfg(all(feature = "tokio", feature = "rkyv"))]
    #[tokio::test]
    async fn test_async_rkyv_zero_copy_stream_and_unix_datagram() {
        #[derive(Debug, PartialEq, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
        struct Sample {
            seq: u64,
            tag: String,
        }

        // Async Unix stream + zero-copy recv_rkyv_borrowed
        let uds_stream_path = unique_tmp_socket_path("async_rkyv_s");
        let listener = AsyncUnixStreamListener::bind(&uds_stream_path).await.unwrap();
        let l = listener.clone();
        let ts = tokio::spawn(async move {
            let (conn, _) = l.accept().await.unwrap();
            let mut aligned = codec::rkyv_codec::RkyvAlignedVec::new();
            let archived = conn.recv_rkyv_borrowed::<Sample>(&mut aligned).await.unwrap();
            assert_eq!(archived.seq.to_native(), 42);
            assert_eq!(archived.tag.as_str(), "borrowed-async");
            conn.send_rkyv(&Sample {
                seq: 43,
                tag: "reply".into(),
            })
            .await
            .unwrap();
        });

        let cli = AsyncUnixStreamConn::connect(&uds_stream_path).await.unwrap();
        let resp: Sample = cli
            .request_reply_rkyv(
                &Sample {
                    seq: 42,
                    tag: "borrowed-async".into(),
                },
                Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert_eq!(
            resp,
            Sample {
                seq: 43,
                tag: "reply".into()
            }
        );
        ts.await.unwrap();
        listener.close().await.unwrap();

        // Async Unix datagram + rkyv
        let uds_dg_path = unique_tmp_socket_path("async_rkyv_dg");
        let srv = AsyncUnixServer::bind(&uds_dg_path).await.unwrap();
        let dg_cli = AsyncUnixClientBound::bind_tmp("async_rkyv_c")
            .await
            .unwrap();
        let s = srv.clone();
        let td = tokio::spawn(async move {
            let mut buf = [0u8; 256];
            let (req, peer): (Sample, _) = s.recv_rkyv(&mut buf).await.unwrap();
            s.reply_rkyv(&req, &peer).await.unwrap();
        });

        let mut rbuf = [0u8; 256];
        let want = Sample {
            seq: 99,
            tag: "uds-dg-rkyv".into(),
        };
        let (got, _): (Sample, _) = dg_cli
            .request_reply_rkyv(&uds_dg_path, &want, &mut rbuf, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(got, want);
        td.await.unwrap();
        dg_cli.close().await.unwrap();
        srv.close().await.unwrap();
    }
}
