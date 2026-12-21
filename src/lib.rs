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

pub mod codec;
pub mod datagram;
pub mod error;
pub mod stream;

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
}
