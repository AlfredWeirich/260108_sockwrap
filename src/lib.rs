//! # datagramm
//!
//! A robust, zero-dependency wrapper for Unix Domain **datagram** sockets.
//!
//! ## What this crate provides
//! - [`Server`]: bind to a pathname socket and receive datagrams from peers.
//! - [`ClientBound`]: bind to a unique pathname (or user-specified path) so the peer can reply.
//! - [`ClientUnbound`]: send-only client without a filesystem pathname (anonymous peer).
//!
//! ## Design goals
//! - **RAII cleanup**: bound socket path is removed on drop (best-effort) unless persisted.
//! - **Thread-safe receive semantics**: `recv_from` and request/reply sequences are serialized.
//! - **Timeout hygiene**: `request_reply` temporarily overrides read timeout and restores it.
//!
//! ## Platform notes
//! - Targets Unix-like OSes with `std::os::unix::net::UnixDatagram` (Linux, macOS).
//! - Socket path length is capped to avoid OS-specific limits and errors.
//!
//! ## Example
//! ```no_run
//! use datagramm::{ClientBound, Server, unique_tmp_socket_path};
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

#![warn(missing_docs)]

#[cfg(not(unix))]
compile_error!("datagramm requires a Unix-like operating system (Unix domain sockets)");

use std::env;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use std::os::unix::net::SocketAddr;

/// Monotonic per-process counter used to generate unique client socket paths.
static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Conservative maximum socket-path length in bytes.
///
/// Many platforms impose limits on `sockaddr_un.sun_path` (often around ~104 bytes).
/// This wrapper uses a conservative cap to fail fast with a clear error.
const MAX_SOCK_PATH_LEN: usize = 100;

/// Create a unique client socket path under the system temp directory.
///
/// The returned path is suitable for `ClientBound::bind_tmp()`
/// and avoids collisions between multiple instances and threads.
///
/// ## How uniqueness is ensured
/// - Uses the current process ID (PID)
/// - Uses a monotonic per-process counter (`UNIQUE_COUNTER`)
///
/// ## Example
/// `prefix_12345_0.sock`, `prefix_12345_1.sock`, ...
#[must_use]
pub fn unique_tmp_socket_path(prefix: &str) -> PathBuf {
    let mut path = env::temp_dir();
    let pid = std::process::id();
    let count = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
    path.push(format!("{prefix}_{pid}_{count}.sock"));
    path
}

/// Shared, reference-counted socket state used by both servers and bound clients.
///
/// This type is intentionally hidden behind `Arc` in public wrappers.
/// The wrappers implement the user-facing API surface while `SharedState`
/// centralizes lifecycle and synchronization.
#[derive(Debug)]
struct SharedState {
    /// The underlying Unix datagram socket.
    sock: UnixDatagram,

    /// Filesystem path the socket is bound to.
    ///
    /// For unbound sockets (`ClientUnbound`) no path exists and this structure is not used.
    path: PathBuf,

    /// Controls whether `path` should be removed when the last reference is dropped.
    ///
    /// - Default: `true` (best-effort cleanup)
    /// - `persist()`: sets to `false`
    unlink_on_drop: AtomicBool,

    /// Serializes receive operations and any temporary read-timeout changes.
    ///
    /// Why this exists:
    /// - Concurrent `recv_from()` calls can nondeterministically "steal" datagrams.
    /// - `request_reply()` temporarily overrides the socket read timeout and must
    ///   not race with other recv operations that rely on a stable timeout.
    recv_lock: Mutex<()>,

    /// The "base" read timeout (in ms) set by `set_read_timeout`.
    ///
    /// This is restored after `request_reply()` finishes its temporary timeout.
    /// `0` means "no timeout" (blocking).
    base_timeout_ms: AtomicU64,
}

impl Drop for SharedState {
    fn drop(&mut self) {
        if self.unlink_on_drop.load(Ordering::Relaxed) {
            // Best-effort cleanup:
            // - Socket files can remain if process is killed abruptly.
            // - Removal can fail if permissions or filesystem state changed.
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl SharedState {
    /// Bind a Unix datagram socket to the given filesystem `path`.
    ///
    /// This function also removes any stale filesystem entry at `path` before binding.
    ///
    /// ## Errors
    /// - `InvalidInput` if the path length exceeds `MAX_SOCK_PATH_LEN` bytes.
    /// - Any I/O error from removing an existing file (except NotFound).
    /// - Any error returned by `UnixDatagram::bind`.
    fn bind(path: PathBuf) -> io::Result<Arc<Self>> {
        // Use bytes length because OS socket APIs consider the raw `sun_path` bytes.
        if path.as_os_str().as_bytes().len() >= MAX_SOCK_PATH_LEN {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "Socket path too long",
            ));
        }

        // Remove stale file/socket if present. This is common after crashes or SIGKILL.
        match fs::remove_file(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        let sock = UnixDatagram::bind(&path)?;

        Ok(Arc::new(SharedState {
            sock,
            path,
            unlink_on_drop: AtomicBool::new(true),
            recv_lock: Mutex::new(()),
            base_timeout_ms: AtomicU64::new(0),
        }))
    }
}

/// Convert an optional duration into milliseconds for storage.
///
/// Convention: `None` maps to `0` (meaning "blocking/no timeout").
fn dur_to_ms(dur: Option<Duration>) -> u64 {
    dur.map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Convert stored milliseconds back to `Option<Duration>`.
///
/// Convention: `0` maps to `None` (meaning "blocking/no timeout").
fn ms_to_dur(ms: u64) -> Option<Duration> {
    if ms == 0 {
        None
    } else {
        Some(Duration::from_millis(ms))
    }
}

// ==============================================================================
// SERVER
// ==============================================================================

/// A Unix Domain Datagram server bound to a filesystem path.
///
/// A `Server` is typically used in a loop calling `recv_from()`, then optionally
/// replying to the sender if the sender has a pathname (i.e., is a bound client).
///
/// ## Lifecycle & cleanup
/// - By default, the socket file is removed when the last `Server` handle is dropped.
/// - Call `persist()` to disable automatic unlinking.
#[derive(Debug, Clone)]
pub struct Server {
    inner: Arc<SharedState>,
}

impl Server {
    /// Bind a server socket to `path`.
    ///
    /// If a stale filesystem entry exists at `path`, it will be removed first.
    pub fn bind<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        Ok(Self {
            inner: SharedState::bind(path.as_ref().to_path_buf())?,
        })
    }

    /// Return the filesystem path this server is bound to.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Prevent automatic removal of the socket file on drop.
    ///
    /// Use this when the socket path should remain after process exit
    /// (e.g., managed externally or reused).
    pub fn persist(&self) {
        self.inner.unlink_on_drop.store(false, Ordering::Relaxed);
    }

    /// Receive a single datagram into `buf`, returning the size and the sender address.
    ///
    /// This method is serialized via an internal lock to prevent concurrent receives
    /// from competing for datagrams and to avoid racing with temporary timeout changes.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let _lock = self
            .inner
            .recv_lock
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;
        self.inner.sock.recv_from(buf)
    }

    /// Send a datagram to the provided destination `path`.
    pub fn send_to<P: AsRef<Path>>(&self, data: &[u8], path: P) -> io::Result<usize> {
        self.inner.sock.send_to(data, path.as_ref())
    }

    /// Reply to `peer` only if it is a pathname address.
    ///
    /// Unbound clients do not have a pathname and therefore cannot receive replies.
    ///
    /// Returns `Ok(true)` if a reply was sent, `Ok(false)` if the peer is anonymous.
    pub fn reply_if_pathname(&self, data: &[u8], peer: &SocketAddr) -> io::Result<bool> {
        if let Some(path) = peer.as_pathname() {
            self.inner.sock.send_to(data, path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Alias for `reply_if_pathname`.
    pub fn reply(&self, data: &[u8], peer: &SocketAddr) -> io::Result<bool> {
        self.reply_if_pathname(data, peer)
    }

    /// Set the socket read timeout.
    ///
    /// Passing `None` clears the read timeout (blocking receives).
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner
            .base_timeout_ms
            .store(dur_to_ms(dur), Ordering::Relaxed);
        self.inner.sock.set_read_timeout(dur)
    }
}

// ==============================================================================
// BOUND CLIENT
// ==============================================================================

/// A client bound to its own filesystem pathname.
///
/// A `ClientBound` can receive replies because the server can address it by path.
/// This is appropriate for request/reply patterns.
///
/// ## Cleanup
/// - By default, the client socket file is removed when the last handle is dropped.
/// - Call `persist()` to keep the file on disk.
#[derive(Debug, Clone)]
pub struct ClientBound {
    inner: Arc<SharedState>,
}

impl ClientBound {
    /// Bind the client socket to a specific filesystem path.
    ///
    /// Removes any stale entry at that path before binding.
    pub fn bind<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        Ok(Self {
            inner: SharedState::bind(path.as_ref().to_path_buf())?,
        })
    }

    /// Bind the client socket to a unique path in the system temp directory.
    ///
    /// See `unique_tmp_socket_path` for uniqueness details.
    pub fn bind_tmp(prefix: &str) -> io::Result<Self> {
        Self::bind(unique_tmp_socket_path(prefix))
    }

    /// Return the filesystem path this client is bound to.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Prevent automatic removal of the socket file on drop.
    pub fn persist(&self) {
        self.inner.unlink_on_drop.store(false, Ordering::Relaxed);
    }

    /// Send a datagram to the destination `path`.
    pub fn send_to<P: AsRef<Path>>(&self, data: &[u8], path: P) -> io::Result<usize> {
        self.inner.sock.send_to(data, path.as_ref())
    }

    /// Receive a datagram and return the size and sender address.
    ///
    /// Serialized via the internal lock to avoid concurrent receive races.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let _lock = self
            .inner
            .recv_lock
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;
        self.inner.sock.recv_from(buf)
    }

    /// Send `req` to `server_path` and wait for a single reply up to `timeout`.
    ///
    /// This method:
    /// 1. Serializes the entire request/reply sequence with `recv_lock`.
    /// 2. Temporarily sets the socket read timeout to `timeout`.
    /// 3. Restores the previously configured "base" timeout after receiving (or error).
    ///
    /// ## Notes
    /// - Only safe for one in-flight request per `ClientBound` due to datagram semantics.
    /// - If you need concurrent requests, use separate client sockets (per request/thread)
    ///   or implement an application-level correlation ID.
    pub fn request_reply<P: AsRef<Path>>(
        &self,
        server_path: P,
        req: &[u8],
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<(usize, SocketAddr)> {
        let _lock = self
            .inner
            .recv_lock
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;

        // Send request datagram
        self.inner.sock.send_to(req, server_path.as_ref())?;

        // Set temporary timeout for the reply receive
        self.inner.sock.set_read_timeout(Some(timeout))?;
        let result = self.inner.sock.recv_from(reply_buf);

        // Restore original timeout from atomic backup (best-effort)
        let original_ms = self.inner.base_timeout_ms.load(Ordering::Relaxed);
        let _ = self.inner.sock.set_read_timeout(ms_to_dur(original_ms));

        result
    }

    /// Set the socket read timeout and store it as the "base" timeout for restoration.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner
            .base_timeout_ms
            .store(dur_to_ms(dur), Ordering::Relaxed);
        self.inner.sock.set_read_timeout(dur)
    }
}

// ==============================================================================
// UNBOUND CLIENT
// ==============================================================================

/// A send-only client using an unbound Unix datagram socket.
///
/// Unbound clients:
/// - have no filesystem pathname
/// - do not create a socket file
/// - cannot receive replies (peers see them as anonymous addresses)
///
/// This is ideal for fire-and-forget patterns such as logging, telemetry, or events.
#[derive(Debug, Clone)]
pub struct ClientUnbound {
    sock: Arc<UnixDatagram>,
}

impl ClientUnbound {
    /// Create a new unbound datagram socket.
    ///
    /// No filesystem entry is created, so no unlink/cleanup is required.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            sock: Arc::new(UnixDatagram::unbound()?),
        })
    }

    /// Send a datagram to the destination `path`.
    pub fn send_to<P: AsRef<Path>>(&self, data: &[u8], path: P) -> io::Result<usize> {
        self.sock.send_to(data, path.as_ref())
    }
}

// --- TESTS ---

#[cfg(test)]
mod tests {
    use super::*;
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
    fn test_stale_file_removal() {
        let tmp = unique_tmp_socket_path("stale");
        fs::write(&tmp, "not a socket").unwrap();
        let _server = Server::bind(&tmp).unwrap();
        assert!(tmp.exists());
    }

    #[test]
    fn test_path_too_long() {
        let long_path = env::temp_dir().join("a".repeat(200));
        assert!(Server::bind(long_path).is_err());
    }

    #[test]
    fn test_full_cycle() {
        let srv_path = unique_tmp_socket_path("full_cycle_srv");
        let server = Server::bind(&srv_path).unwrap();
        let client = ClientBound::bind_tmp("full_cycle_cli").unwrap();

        let s_handle = server.clone();
        thread::spawn(move || {
            let mut buf = [0u8; 128];
            let (n, peer) = s_handle.recv_from(&mut buf).unwrap();
            s_handle.reply_if_pathname(&buf[..n], &peer).unwrap();
        });

        let mut r_buf = [0u8; 128];
        let (n, _) = client
            .request_reply(&srv_path, b"hello", &mut r_buf, Duration::from_secs(1))
            .unwrap();
        assert_eq!(&r_buf[..n], b"hello");
    }

    #[test]
    fn test_timeout_restoration() {
        let client = ClientBound::bind_tmp("timeout_restore").unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();

        let mut buf = [0u8; 10];
        let _ = client.request_reply("/dev/null", b"p", &mut buf, Duration::from_millis(10));

        let now = Instant::now();
        let _ = client.recv_from(&mut buf);
        assert!(
            now.elapsed() >= Duration::from_millis(150),
            "Timeout was not restored to 200ms"
        );
    }
}
