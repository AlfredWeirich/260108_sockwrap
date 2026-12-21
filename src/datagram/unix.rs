//! Unix Domain datagram socket wrappers with RAII cleanup and thread-safe request/reply.

use std::env;
use std::fs;
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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

/// Conservative maximum socket-path length in bytes.
///
/// Many platforms impose limits on `sockaddr_un.sun_path` (often around ~104 bytes).
/// This wrapper uses a conservative cap to fail fast with a clear error.
pub(crate) const MAX_SOCK_PATH_LEN: usize = 100;

/// Create a unique client socket path under the system temp directory.
///
/// The returned path is suitable for [`UnixClientBound::bind_tmp`]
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

/// Validate a Unix socket path length and safely remove a stale socket file if present.
///
/// Refuses to remove non-socket filesystem entries to prevent accidental data loss.
pub(crate) fn prepare_unix_socket_path(path: &Path) -> io::Result<()> {
    if path.as_os_str().as_bytes().len() >= MAX_SOCK_PATH_LEN {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Socket path too long",
        ));
    }

    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_socket() {
                fs::remove_file(path)?;
            } else {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!("refusing to remove non-socket file at {}", path.display()),
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    Ok(())
}

/// Shared, reference-counted socket state used by both servers and bound clients.
#[derive(Debug)]
struct SharedState {
    /// The underlying Unix datagram socket.
    sock: UnixDatagram,

    /// Filesystem path the socket is bound to.
    path: PathBuf,

    /// Controls whether `path` should be removed when the last reference is dropped.
    unlink_on_drop: AtomicBool,

    /// Serializes receive operations and stores the configured "base" read timeout.
    ///
    /// Keeping the base timeout inside the lock prevents races between `set_read_timeout()`
    /// and `request_reply()`, and preserves sub-millisecond `Duration` precision.
    recv_state: Mutex<Option<Duration>>,
}

impl Drop for SharedState {
    fn drop(&mut self) {
        if self.unlink_on_drop.load(Ordering::Relaxed) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

impl SharedState {
    fn bind(path: PathBuf) -> io::Result<Arc<Self>> {
        prepare_unix_socket_path(&path)?;
        let sock = UnixDatagram::bind(&path)?;

        Ok(Arc::new(SharedState {
            sock,
            path,
            unlink_on_drop: AtomicBool::new(true),
            recv_state: Mutex::new(None),
        }))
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
        let base = self
            .recv_state
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;

        self.sock.send_to(req, server_path.as_ref())?;
        self.sock.set_read_timeout(Some(timeout))?;
        let result = self.sock.recv_from(reply_buf);

        // Restore original base timeout (best-effort).
        let _ = self.sock.set_read_timeout(*base);
        result
    }
}

// ==============================================================================
// UNIX DATAGRAM SERVER
// ==============================================================================

/// A Unix Domain Datagram server bound to a filesystem path.
///
/// ## Lifecycle & cleanup
/// - By default, the socket file is removed when the last handle is dropped.
/// - Call [`persist`](Self::persist) to disable automatic unlinking.
#[derive(Debug, Clone)]
pub struct UnixServer {
    inner: Arc<SharedState>,
}

impl UnixServer {
    /// Bind a server socket to `path`.
    ///
    /// If a stale Unix socket file exists at `path`, it is removed first.
    /// Returns `AlreadyExists` if a non-socket file exists at `path`.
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
    pub fn persist(&self) {
        self.inner.unlink_on_drop.store(false, Ordering::Relaxed);
    }

    /// Receive a single datagram into `buf`, returning the size and the sender address.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf)
    }

    /// Send a datagram to the provided destination `path`.
    pub fn send_to<P: AsRef<Path>>(&self, data: &[u8], path: P) -> io::Result<usize> {
        self.inner.sock.send_to(data, path.as_ref())
    }

    /// Reply to `peer` only if it is a pathname address.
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

    /// Alias for [`reply_if_pathname`](Self::reply_if_pathname).
    pub fn reply(&self, data: &[u8], peer: &SocketAddr) -> io::Result<bool> {
        self.reply_if_pathname(data, peer)
    }

    /// Set the socket read timeout. Passing `None` clears the timeout (blocking).
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(dur)
    }

    /// Set the socket write timeout. Passing `None` clears the timeout.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_write_timeout(dur)
    }

    /// Move the underlying socket into or out of nonblocking mode.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.sock.set_nonblocking(nonblocking)
    }

    /// Serialize `msg` with `postcard` and send it to `path`.
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, path)?)
    }

    /// Receive a datagram into `buf` and deserialize it with `postcard`.
    #[cfg(feature = "postcard")]
    pub fn recv_postcard<T: DeserializeOwned>(&self, buf: &mut [u8]) -> Result<(T, SocketAddr)> {
        let (n, peer) = self.recv_from(buf)?;
        let msg = crate::codec::postcard_codec::from_bytes(&buf[..n])?;
        Ok((msg, peer))
    }

    /// Serialize `msg` with `postcard` and reply to `peer` if it has a pathname.
    #[cfg(feature = "postcard")]
    pub fn reply_postcard<T: Serialize>(&self, msg: &T, peer: &SocketAddr) -> Result<bool> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.reply_if_pathname(&bytes, peer)?)
    }

    /// Serialize `msg` with `rkyv` and send it to `path`.
    #[cfg(feature = "rkyv")]
    pub fn send_rkyv<T, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, path)?)
    }

    /// Receive a datagram into `buf` and deserialize it with `rkyv`.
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

/// A client bound to its own filesystem pathname, enabling request/reply over UDS datagrams.
#[derive(Debug, Clone)]
pub struct UnixClientBound {
    inner: Arc<SharedState>,
}

impl UnixClientBound {
    /// Bind the client socket to a specific filesystem path.
    pub fn bind<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        Ok(Self {
            inner: SharedState::bind(path.as_ref().to_path_buf())?,
        })
    }

    /// Bind the client socket to a unique path in the system temp directory.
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
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf)
    }

    /// Send `req` to `server_path` and wait for a single reply up to `timeout`.
    ///
    /// Note: After a timeout, a late reply from the server may remain buffered in the
    /// kernel and be read by a subsequent receive unless application-level correlation IDs
    /// are used.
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

    /// Set the socket read timeout and store it as the "base" timeout for restoration.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(dur)
    }

    /// Set the socket write timeout.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_write_timeout(dur)
    }

    /// Move the underlying socket into or out of nonblocking mode.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.sock.set_nonblocking(nonblocking)
    }

    /// Serialize `msg` with `postcard` and send it to `path`.
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, path)?)
    }

    /// Receive a datagram into `buf` and deserialize it with `postcard`.
    #[cfg(feature = "postcard")]
    pub fn recv_postcard<T: DeserializeOwned>(&self, buf: &mut [u8]) -> Result<(T, SocketAddr)> {
        let (n, peer) = self.recv_from(buf)?;
        let msg = crate::codec::postcard_codec::from_bytes(&buf[..n])?;
        Ok((msg, peer))
    }

    /// Send a `postcard`-encoded request and decode the reply within `timeout`.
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
    #[cfg(feature = "rkyv")]
    pub fn send_rkyv<T, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, path)?)
    }

    /// Receive a datagram into `buf` and deserialize it with `rkyv`.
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

    /// Send an `rkyv`-encoded request and decode the reply within `timeout`.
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

/// A send-only client using an unbound Unix datagram socket.
#[derive(Debug, Clone)]
pub struct UnixClientUnbound {
    sock: Arc<UnixDatagram>,
}

impl UnixClientUnbound {
    /// Create a new unbound datagram socket.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            sock: Arc::new(UnixDatagram::unbound()?),
        })
    }

    /// Send a datagram to the destination `path`.
    pub fn send_to<P: AsRef<Path>>(&self, data: &[u8], path: P) -> io::Result<usize> {
        self.sock.send_to(data, path.as_ref())
    }

    /// Set the socket write timeout.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.sock.set_write_timeout(dur)
    }

    /// Move the underlying socket into or out of nonblocking mode.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.sock.set_nonblocking(nonblocking)
    }

    /// Serialize `msg` with `postcard` and send it to `path`.
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, path)?)
    }

    /// Serialize `msg` with `rkyv` and send it to `path`.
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
