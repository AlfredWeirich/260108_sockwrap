//! Unix Domain datagram (`SOCK_DGRAM`) wrappers with RAII cleanup and serialized request/reply.
//!
//! This module provides three complementary handles:
//! - [`UnixServer`]: binds to a known filesystem pathname and receives datagrams from peers.
//! - [`UnixClientBound`]: binds to its own pathname (often via [`UnixClientBound::bind_tmp`])
//!   so servers can send replies back.
//! - [`UnixClientUnbound`]: creates an anonymous, send-only socket with no filesystem entry
//!   (ideal for fire-and-forget logging or telemetry).

use std::env;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[cfg(feature = "postcard")]
use serde::{Serialize, de::DeserializeOwned};

#[cfg(feature = "rkyv")]
use rkyv::{
    Archive, Archived, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize,
    api::high::{HighDeserializer, HighSerializer, HighValidator},
    bytecheck::CheckBytes,
    rancor::Error as RancorError,
    ser::allocator::ArenaHandle,
    util::AlignedVec,
};

#[cfg(any(feature = "postcard", feature = "rkyv"))]
use crate::error::Result;

/// Monotonic per-process counter used to generate unique client socket paths.
static UNIQUE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Maximum usable Unix domain socket path length in bytes (excluding the trailing NUL).
///
/// - Linux (`sun_path` = 108 bytes): 107 bytes
/// - macOS / BSD (`sun_path` = 104 bytes): 103 bytes
#[cfg(target_os = "linux")]
pub(crate) const MAX_SOCK_PATH_LEN: usize = 107;

/// Maximum usable Unix domain socket path length in bytes (excluding the trailing NUL).
///
/// - Linux (`sun_path` = 108 bytes): 107 bytes
/// - macOS / BSD (`sun_path` = 104 bytes): 103 bytes
#[cfg(not(target_os = "linux"))]
pub(crate) const MAX_SOCK_PATH_LEN: usize = 103;

/// Generate a unique socket path under [`std::env::temp_dir`].
///
/// Uniqueness is guaranteed across processes via the current PID and within the same
/// process via a monotonic atomic counter, producing filenames of the form
/// `<prefix>_<pid>_<counter>.sock`.
///
/// # Note on macOS Path Lengths
/// On macOS, `env::temp_dir()` often returns a ~50-byte path (`/var/folders/.../T/`).
/// Keep `prefix` short so the full path stays under 100 bytes.
///
/// # Examples
/// ```
/// use sockwrap::unique_tmp_socket_path;
///
/// let p1 = unique_tmp_socket_path("cli");
/// let p2 = unique_tmp_socket_path("cli");
/// assert_ne!(p1, p2);
/// ```
#[must_use]
pub fn unique_tmp_socket_path(prefix: &str) -> PathBuf {
    let mut path = env::temp_dir();
    let pid = std::process::id();
    let count = UNIQUE_COUNTER.fetch_add(1, Ordering::Relaxed);
    path.push(format!("{prefix}_{pid}_{count}.sock"));
    path
}

/// Distinguishes Unix socket types when probing an existing socket path for liveness.
#[derive(Debug, Clone, Copy)]
pub(crate) enum UnixSocketKind {
    Datagram,
    Stream,
}

/// Read `(dev, ino)` for `path` so `Drop` can verify ownership before unlinking.
pub(crate) fn socket_file_id(path: &Path) -> Option<(u64, u64)> {
    fs::symlink_metadata(path)
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

/// Remove `path` only if its current `(dev, ino)` still matches `expected_id`.
///
/// Prevents a delayed `Drop` of an older server from deleting a newer server's socket file.
pub(crate) fn unlink_if_same_inode(path: &Path, expected_id: Option<(u64, u64)>) {
    if let Some((expected_dev, expected_ino)) = expected_id {
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.dev() == expected_dev && meta.ino() == expected_ino {
                let _ = fs::remove_file(path);
            }
        }
    } else {
        let _ = fs::remove_file(path);
    }
}

/// Validate a Unix socket path length and safely remove a *stale* socket file if present.
///
/// - Refuses to remove non-socket filesystem entries (`AlreadyExists`).
/// - Probes existing socket files to ensure no live process is bound (`AddrInUse`).
/// - Only removes the socket file when the OS confirms `ConnectionRefused` (stale/orphaned).
pub(crate) fn prepare_unix_socket_path(path: &Path, kind: UnixSocketKind) -> io::Result<()> {
    if path.as_os_str().as_bytes().len() > MAX_SOCK_PATH_LEN {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("Socket path exceeds maximum length of {MAX_SOCK_PATH_LEN} bytes"),
        ));
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!("refusing to remove non-socket file at {}", path.display()),
                ));
            }

            let probe_result = match kind {
                UnixSocketKind::Stream => UnixStream::connect(path).map(|_| ()),
                UnixSocketKind::Datagram => UnixDatagram::unbound()?.connect(path),
            };

            match probe_result {
                Ok(()) => {
                    return Err(io::Error::new(
                        ErrorKind::AddrInUse,
                        format!("socket already in use at {}", path.display()),
                    ));
                }
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    fs::remove_file(path)?;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    Ok(())
}

/// Shared, reference-counted socket state used by [`UnixServer`] and [`UnixClientBound`].
#[derive(Debug)]
struct SharedState {
    sock: UnixDatagram,
    path: PathBuf,
    file_id: Option<(u64, u64)>,
    unlink_on_drop: AtomicBool,
    nonblocking: AtomicBool,
    recv_state: Mutex<Option<Duration>>,
}

impl Drop for SharedState {
    fn drop(&mut self) {
        if self.unlink_on_drop.load(Ordering::Relaxed) {
            unlink_if_same_inode(&self.path, self.file_id);
        }
    }
}

fn paths_match(actual: &Path, expected: &Path) -> bool {
    if actual == expected {
        return true;
    }
    match (fs::canonicalize(actual), fs::canonicalize(expected)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

impl SharedState {
    fn bind(path: PathBuf) -> io::Result<Arc<Self>> {
        prepare_unix_socket_path(&path, UnixSocketKind::Datagram)?;
        let sock = UnixDatagram::bind(&path)?;
        let file_id = socket_file_id(&path);

        Ok(Arc::new(SharedState {
            sock,
            path,
            file_id,
            unlink_on_drop: AtomicBool::new(true),
            nonblocking: AtomicBool::new(false),
            recv_state: Mutex::new(None),
        }))
    }

    fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        let _guard = self
            .recv_state
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;
        self.sock.set_nonblocking(nonblocking)?;
        self.nonblocking.store(nonblocking, Ordering::Relaxed);
        Ok(())
    }

    fn drain_pending_locked(&self) -> io::Result<usize> {
        let was_nonblocking = self.nonblocking.load(Ordering::Relaxed);
        if !was_nonblocking {
            self.sock.set_nonblocking(true)?;
        }

        let mut drained = 0usize;
        let mut scratch = [0u8; 1];
        let loop_res = loop {
            match self.sock.recv_from(&mut scratch) {
                Ok(_) => drained += 1,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break Ok(drained),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => break Err(e),
            }
        };

        if !was_nonblocking {
            let _ = self.sock.set_nonblocking(false);
        }
        loop_res
    }

    fn drain_pending(&self) -> io::Result<usize> {
        let _guard = self
            .recv_state
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;
        self.drain_pending_locked()
    }

    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        let mut base = self
            .recv_state
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;
        self.sock.set_read_timeout(dur)?;
        *base = dur;
        Ok(())
    }

    fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let _guard = self
            .recv_state
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;
        self.sock.recv_from(buf)
    }

    fn request_reply<P: AsRef<Path>>(
        &self,
        server_path: P,
        req: &[u8],
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<(usize, SocketAddr)> {
        let expected_path = server_path.as_ref();
        let base = self
            .recv_state
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;

        // Validate and apply the temporary timeout BEFORE sending anything on the wire.
        self.sock.set_read_timeout(Some(timeout))?;

        // Discard any stale datagrams queued from earlier timed-out requests or stray peers.
        if let Err(e) = self.drain_pending_locked() {
            let _ = self.sock.set_read_timeout(*base);
            return Err(e);
        }

        if let Err(e) = self.sock.send_to(req, expected_path) {
            let _ = self.sock.set_read_timeout(*base);
            return Err(e);
        }

        let deadline = Instant::now() + timeout;
        let result = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "request_reply timed out waiting for expected peer",
                ));
            }

            if let Err(e) = self.sock.set_read_timeout(Some(remaining)) {
                break Err(e);
            }

            match self.sock.recv_from(reply_buf) {
                Ok((n, peer)) => {
                    if peer
                        .as_pathname()
                        .is_some_and(|p| paths_match(p, expected_path))
                    {
                        break Ok((n, peer));
                    }
                    // Ignore datagrams from unexpected or anonymous peers until deadline.
                }
                Err(e) => break Err(e),
            }
        };

        let _ = self.sock.set_read_timeout(*base);
        result
    }
}

// ==============================================================================
// UNIX DATAGRAM SERVER
// ==============================================================================

/// A Unix Domain datagram server bound to a filesystem pathname.
///
/// Cloning a `UnixServer` is cheap (backed by [`Arc`]) and shares the same underlying
/// socket and receive lock across threads.
///
/// # Lifecycle & Cleanup
/// - By default, the bound socket file is removed (best-effort) when the last handle drops.
/// - Call [`persist`](Self::persist) to keep the socket file on disk after drop.
#[derive(Debug, Clone)]
pub struct UnixServer {
    inner: Arc<SharedState>,
}

impl UnixServer {
    /// Bind a new Unix Domain datagram server to `path`.
    ///
    /// If a stale (orphaned) Unix socket file already exists at `path`, it is removed
    /// before binding.
    ///
    /// # Errors
    /// - [`ErrorKind::InvalidInput`] if `path` exceeds the platform limit (`103` bytes on
    ///   macOS/BSD, `107` bytes on Linux).
    /// - [`ErrorKind::AlreadyExists`] if a non-socket file exists at `path`.
    /// - [`ErrorKind::AddrInUse`] if an active server is already bound to `path`.
    /// - Any OS error returned by [`UnixDatagram::bind`] or filesystem metadata checks.
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(path), err))]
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

    /// Prevent automatic removal of the socket file when the last handle drops.
    pub fn persist(&self) {
        self.inner.unlink_on_drop.store(false, Ordering::Relaxed);
    }

    /// Set Unix permission bits on the bound socket file (e.g. `0o600` for owner-only access).
    ///
    /// # Errors
    /// Returns any OS error from [`fs::set_permissions`].
    pub fn set_mode(&self, mode: u32) -> io::Result<()> {
        fs::set_permissions(&self.inner.path, fs::Permissions::from_mode(mode))
    }

    /// Receive a single datagram into `buf`, returning the byte count and sender address.
    ///
    /// Serialized via an internal mutex so concurrent callers do not race with each other
    /// or with read-timeout changes.
    ///
    /// # Truncation
    /// If an incoming datagram is larger than `buf.len()`, the OS silently truncates it to
    /// `buf.len()` bytes and discards the remainder. Size `buf` for the largest expected message.
    ///
    /// # Errors
    /// Returns an I/O error on timeout (`WouldBlock`/`TimedOut`), poisoned lock, or OS failure.
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, buf), err))]
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf)
    }

    /// Send a datagram containing `data` to the socket at `path`.
    ///
    /// Returns the number of bytes written.
    ///
    /// # Errors
    /// Returns any I/O error from [`UnixDatagram::send_to`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, data, path), fields(len = data.len()), err))]
    pub fn send_to<P: AsRef<Path>>(&self, data: &[u8], path: P) -> io::Result<usize> {
        self.inner.sock.send_to(data, path.as_ref())
    }

    /// Reply to `peer` if and only if `peer` is bound to a filesystem pathname.
    ///
    /// Unbound clients have an anonymous address and cannot receive replies.
    /// Returns `Ok(true)` if the reply was sent, or `Ok(false)` if `peer` is anonymous.
    ///
    /// # Errors
    /// Returns any I/O error from [`UnixDatagram::send_to`].
    pub fn reply_if_pathname(&self, data: &[u8], peer: &SocketAddr) -> io::Result<bool> {
        if let Some(path) = peer.as_pathname() {
            self.inner.sock.send_to(data, path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Convenience alias for [`reply_if_pathname`](Self::reply_if_pathname).
    ///
    /// # Errors
    /// Returns any I/O error from [`UnixDatagram::send_to`].
    pub fn reply(&self, data: &[u8], peer: &SocketAddr) -> io::Result<bool> {
        self.reply_if_pathname(data, peer)
    }

    /// Set the socket read timeout. Passing `None` restores blocking reads.
    ///
    /// Acquires the internal receive lock so timeout updates never race with active receives.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if `dur` is `Some(Duration::ZERO)`, or any OS error.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(dur)
    }

    /// Set the socket write timeout. Passing `None` clears the timeout.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if `dur` is `Some(Duration::ZERO)`, or any OS error.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_write_timeout(dur)
    }

    /// Move the underlying socket into or out of nonblocking mode.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::set_nonblocking`].
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.set_nonblocking(nonblocking)
    }

    /// Serialize `msg` with `postcard` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] on encoding failure or
    /// [`crate::SockWrapError::Io`] on socket send failure.
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, path)?)
    }

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] if `buf` is too small or encoding fails,
    /// or [`crate::SockWrapError::Io`] on socket send failure.
    #[cfg(feature = "postcard")]
    pub fn send_postcard_with_buf<T: Serialize, P: AsRef<Path>>(
        &self,
        msg: &T,
        buf: &mut [u8],
        path: P,
    ) -> Result<usize> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        Ok(self.send_to(encoded, path)?)
    }

    /// Receive a datagram into `buf` and deserialize it as `T` using `postcard`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Io`] on receive failure or
    /// [`crate::SockWrapError::Postcard`] on decoding failure.
    #[cfg(feature = "postcard")]
    pub fn recv_postcard<T: DeserializeOwned>(&self, buf: &mut [u8]) -> Result<(T, SocketAddr)> {
        let (n, peer) = self.recv_from(buf)?;
        let msg = crate::codec::postcard_codec::from_bytes(&buf[..n])?;
        Ok((msg, peer))
    }

    /// Serialize `msg` with `postcard` and reply to `peer` if it has a pathname.
    ///
    /// Returns `Ok(true)` if sent, `Ok(false)` if `peer` is anonymous.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn reply_postcard<T: Serialize>(&self, msg: &T, peer: &SocketAddr) -> Result<bool> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.reply_if_pathname(&bytes, peer)?)
    }

    /// Serialize `msg` with `rkyv` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] on encoding failure or
    /// [`crate::SockWrapError::Io`] on socket send failure.
    #[cfg(feature = "rkyv")]
    pub fn send_rkyv<T, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, path)?)
    }

    /// Receive a datagram into `buf`, validate it with `bytecheck`, and deserialize `T` using `rkyv`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Io`] on receive failure or
    /// [`crate::SockWrapError::Rkyv`] on validation/deserialization failure.
    #[cfg(feature = "rkyv")]
    pub fn recv_rkyv<T>(&self, buf: &mut [u8]) -> Result<(T, SocketAddr)>
    where
        T: Archive,
        Archived<T>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + RkyvDeserialize<T, HighDeserializer<RancorError>>,
    {
        let (n, peer) = self.recv_from(buf)?;
        let msg = crate::codec::rkyv_codec::from_bytes(&buf[..n])?;
        Ok((msg, peer))
    }

    /// Serialize `msg` with `rkyv` and reply to `peer` if it has a pathname.
    ///
    /// Returns `Ok(true)` if sent, `Ok(false)` if `peer` is anonymous.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub fn reply_rkyv<T>(&self, msg: &T, peer: &SocketAddr) -> Result<bool>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.reply_if_pathname(&bytes, peer)?)
    }
}

impl AsFd for UnixServer {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.sock.as_fd()
    }
}

impl AsRawFd for UnixServer {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.sock.as_raw_fd()
    }
}

// ==============================================================================
// UNIX DATAGRAM BOUND CLIENT
// ==============================================================================

/// A Unix Domain datagram client bound to its own filesystem pathname.
///
/// Because this client has a pathname, servers can address replies back to it via
/// [`UnixServer::reply`]. Cloning is cheap (`Arc`-backed) and shares the same socket
/// and receive lock.
///
/// # Lifecycle & Cleanup
/// The client's socket file is unlinked automatically when the last handle drops,
/// unless [`persist`](Self::persist) is called.
#[derive(Debug, Clone)]
pub struct UnixClientBound {
    inner: Arc<SharedState>,
}

impl UnixClientBound {
    /// Bind the client socket to a specific filesystem `path`.
    ///
    /// Safely removes any stale Unix socket file at `path`; refuses to delete regular files
    /// or hijack active sockets.
    ///
    /// # Errors
    /// - [`ErrorKind::InvalidInput`] if `path` exceeds the platform limit (`103` bytes on
    ///   macOS/BSD, `107` bytes on Linux).
    /// - [`ErrorKind::AlreadyExists`] if a non-socket file exists at `path`.
    /// - [`ErrorKind::AddrInUse`] if an active socket is already bound to `path`.
    /// - Any OS error from [`UnixDatagram::bind`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(path), err))]
    pub fn bind<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        Ok(Self {
            inner: SharedState::bind(path.as_ref().to_path_buf())?,
        })
    }

    /// Bind the client socket to a unique temporary path created via [`unique_tmp_socket_path`].
    ///
    /// # Errors
    /// Returns any error from [`bind`](Self::bind).
    pub fn bind_tmp(prefix: &str) -> io::Result<Self> {
        Self::bind(unique_tmp_socket_path(prefix))
    }

    /// Return the filesystem path this client is bound to.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Prevent automatic removal of the socket file when the last handle drops.
    pub fn persist(&self) {
        self.inner.unlink_on_drop.store(false, Ordering::Relaxed);
    }

    /// Set Unix permission bits on the bound socket file (e.g. `0o600` for owner-only access).
    ///
    /// # Errors
    /// Returns any OS error from [`fs::set_permissions`].
    pub fn set_mode(&self, mode: u32) -> io::Result<()> {
        fs::set_permissions(&self.inner.path, fs::Permissions::from_mode(mode))
    }

    /// Send a datagram containing `data` to `path`.
    ///
    /// # Errors
    /// Returns any I/O error from [`UnixDatagram::send_to`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, data, path), fields(len = data.len()), err))]
    pub fn send_to<P: AsRef<Path>>(&self, data: &[u8], path: P) -> io::Result<usize> {
        self.inner.sock.send_to(data, path.as_ref())
    }

    /// Receive a single datagram into `buf`, returning byte count and sender address.
    ///
    /// # Truncation
    /// If an incoming datagram is larger than `buf.len()`, the OS silently truncates it to
    /// `buf.len()` bytes and discards the remainder.
    ///
    /// # Errors
    /// Returns an I/O error on timeout, poisoned lock, or OS failure.
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, buf), err))]
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf)
    }

    /// Send `req` to `server_path` and wait for a single reply within `timeout`.
    ///
    /// The entire send-then-receive sequence runs under the internal receive lock,
    /// temporarily sets the socket read timeout to `timeout`, and restores the previously
    /// configured base timeout afterward.
    ///
    /// # Stale & Stray Replies
    /// Before sending `req`, any datagrams already queued in the kernel receive buffer are
    /// drained automatically, and incoming packets from unexpected or anonymous peers are
    /// ignored until `timeout` expires. However, if a late reply from `server_path` arrives
    /// *after* a subsequent `request_reply` has already sent its new request to the same
    /// server, application-level correlation IDs are still required to distinguish them.
    ///
    /// # Errors
    /// Returns an I/O error if sending fails, `timeout` is zero, the receive times out,
    /// or the internal lock is poisoned.
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, server_path, req, reply_buf), fields(req_len = req.len()), err))]
    pub fn request_reply<P: AsRef<Path>>(
        &self,
        server_path: P,
        req: &[u8],
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<(usize, SocketAddr)> {
        self.inner
            .request_reply(server_path, req, reply_buf, timeout)
    }

    /// Drain and discard any datagrams currently buffered in the kernel receive queue.
    ///
    /// Returns the number of discarded datagrams.
    ///
    /// # Errors
    /// Returns any I/O error encountered while draining or toggling nonblocking mode.
    pub fn drain_pending(&self) -> io::Result<usize> {
        self.inner.drain_pending()
    }

    /// Set the socket read timeout and record it as the base timeout restored after
    /// [`request_reply`](Self::request_reply).
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if `dur` is `Some(Duration::ZERO)`, or any OS error.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(dur)
    }

    /// Set the socket write timeout.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if `dur` is `Some(Duration::ZERO)`, or any OS error.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_write_timeout(dur)
    }

    /// Move the underlying socket into or out of nonblocking mode.
    ///
    /// # Note
    /// When nonblocking mode (`O_NONBLOCK`) is enabled, socket read timeouts are ignored by the
    /// OS and [`request_reply`](Self::request_reply) returns `WouldBlock` immediately rather than
    /// waiting for `timeout`.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::set_nonblocking`].
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.set_nonblocking(nonblocking)
    }

    /// Serialize `msg` with `postcard` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, path)?)
    }

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn send_postcard_with_buf<T: Serialize, P: AsRef<Path>>(
        &self,
        msg: &T,
        buf: &mut [u8],
        path: P,
    ) -> Result<usize> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        Ok(self.send_to(encoded, path)?)
    }

    /// Receive a datagram into `buf` and deserialize it as `T` using `postcard`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Io`] or [`crate::SockWrapError::Postcard`].
    #[cfg(feature = "postcard")]
    pub fn recv_postcard<T: DeserializeOwned>(&self, buf: &mut [u8]) -> Result<(T, SocketAddr)> {
        let (n, peer) = self.recv_from(buf)?;
        let msg = crate::codec::postcard_codec::from_bytes(&buf[..n])?;
        Ok((msg, peer))
    }

    /// Send a `postcard`-encoded request to `server_path` and decode the reply within `timeout`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn request_reply_postcard<Req, Resp, P>(
        &self,
        server_path: P,
        req: &Req,
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> Result<(Resp, SocketAddr)>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
        P: AsRef<Path>,
    {
        let req_bytes = crate::codec::postcard_codec::to_vec(req)?;
        let (n, peer) = self.request_reply(server_path, &req_bytes, reply_buf, timeout)?;
        let resp = crate::codec::postcard_codec::from_bytes(&reply_buf[..n])?;
        Ok((resp, peer))
    }

    /// Serialize `msg` with `rkyv` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub fn send_rkyv<T, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, path)?)
    }

    /// Receive a datagram into `buf`, validate it, and deserialize `T` using `rkyv`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Io`] or [`crate::SockWrapError::Rkyv`].
    #[cfg(feature = "rkyv")]
    pub fn recv_rkyv<T>(&self, buf: &mut [u8]) -> Result<(T, SocketAddr)>
    where
        T: Archive,
        Archived<T>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + RkyvDeserialize<T, HighDeserializer<RancorError>>,
    {
        let (n, peer) = self.recv_from(buf)?;
        let msg = crate::codec::rkyv_codec::from_bytes(&buf[..n])?;
        Ok((msg, peer))
    }

    /// Send an `rkyv`-encoded request to `server_path` and decode the reply within `timeout`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub fn request_reply_rkyv<Req, Resp, P>(
        &self,
        server_path: P,
        req: &Req,
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> Result<(Resp, SocketAddr)>
    where
        Req: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
        Resp: Archive,
        Archived<Resp>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + RkyvDeserialize<Resp, HighDeserializer<RancorError>>,
        P: AsRef<Path>,
    {
        let req_bytes = crate::codec::rkyv_codec::to_bytes(req)?;
        let (n, peer) = self.request_reply(server_path, &req_bytes, reply_buf, timeout)?;
        let resp = crate::codec::rkyv_codec::from_bytes(&reply_buf[..n])?;
        Ok((resp, peer))
    }
}

impl AsFd for UnixClientBound {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.sock.as_fd()
    }
}

impl AsRawFd for UnixClientBound {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.sock.as_raw_fd()
    }
}

// ==============================================================================
// UNIX DATAGRAM UNBOUND CLIENT
// ==============================================================================

/// A send-only client backed by an unbound (anonymous) Unix Domain datagram socket.
///
/// Unbound clients create no filesystem entry, require no cleanup, and cannot receive
/// replies. This makes them ideal for fire-and-forget logging, metrics, and event dispatch.
#[derive(Debug, Clone)]
pub struct UnixClientUnbound {
    sock: Arc<UnixDatagram>,
}

impl UnixClientUnbound {
    /// Create a new unbound Unix Domain datagram socket.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::unbound`].
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            sock: Arc::new(UnixDatagram::unbound()?),
        })
    }

    /// Send a datagram containing `data` to the socket at `path`.
    ///
    /// # Errors
    /// Returns any I/O error from [`UnixDatagram::send_to`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, data, path), fields(len = data.len()), err))]
    pub fn send_to<P: AsRef<Path>>(&self, data: &[u8], path: P) -> io::Result<usize> {
        self.sock.send_to(data, path.as_ref())
    }

    /// Set the socket write timeout.
    ///
    /// # Errors
    /// Returns [`ErrorKind::InvalidInput`] if `dur` is `Some(Duration::ZERO)`, or any OS error.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.sock.set_write_timeout(dur)
    }

    /// Move the underlying socket into or out of nonblocking mode.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::set_nonblocking`].
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.sock.set_nonblocking(nonblocking)
    }

    /// Serialize `msg` with `postcard` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, path)?)
    }

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn send_postcard_with_buf<T: Serialize, P: AsRef<Path>>(
        &self,
        msg: &T,
        buf: &mut [u8],
        path: P,
    ) -> Result<usize> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        Ok(self.send_to(encoded, path)?)
    }

    /// Serialize `msg` with `rkyv` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub fn send_rkyv<T, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, path)?)
    }
}

impl AsFd for UnixClientUnbound {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.sock.as_fd()
    }
}

impl AsRawFd for UnixClientUnbound {
    fn as_raw_fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }
}
