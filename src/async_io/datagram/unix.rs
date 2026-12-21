//! Asynchronous Unix Domain datagram (`SOCK_DGRAM`) wrappers with non-blocking lifecycle
//! management, RAII inode-checked cleanup, and peer-verified `request_reply`.

use std::fs::Permissions;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::fs;
use tokio::net::UnixDatagram;
use tokio::net::unix::SocketAddr;
use tokio::sync::Mutex;
use tokio::time::{Instant, timeout as tokio_timeout};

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

use crate::async_io::select_cancel;
use crate::async_io::stream::unix::{async_socket_file_id, async_unlink_if_same_inode};
use crate::datagram::unix::{MAX_SOCK_PATH_LEN, unique_tmp_socket_path, unlink_if_same_inode};
#[cfg(any(feature = "postcard", feature = "rkyv"))]
use crate::error::Result;

/// Asynchronously validate a Unix datagram socket path and remove a *stale* socket if present.
async fn prepare_async_unix_dgram_path(path: &Path) -> io::Result<()> {
    if path.as_os_str().as_bytes().len() > MAX_SOCK_PATH_LEN {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("Socket path exceeds maximum length of {MAX_SOCK_PATH_LEN} bytes"),
        ));
    }

    match fs::symlink_metadata(path).await {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!("refusing to remove non-socket file at {}", path.display()),
                ));
            }

            let probe = UnixDatagram::unbound()?;
            match probe.connect(path) {
                Ok(()) => {
                    return Err(io::Error::new(
                        ErrorKind::AddrInUse,
                        format!("socket already in use at {}", path.display()),
                    ));
                }
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    fs::remove_file(path).await?;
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

async fn async_paths_match(
    actual: &Path,
    expected: &Path,
    expected_canonical: Option<&Path>,
) -> bool {
    if actual == expected {
        return true;
    }
    if let Some(exp_canon) = expected_canonical {
        if let Ok(act_canon) = fs::canonicalize(actual).await {
            return act_canon == exp_canon;
        }
    }
    false
}

#[derive(Debug)]
struct SharedAsyncUnixDgramState {
    sock: UnixDatagram,
    path: PathBuf,
    file_id: Option<(u64, u64)>,
    unlink_on_drop: AtomicBool,
    recv_lock: Mutex<()>,
}

impl Drop for SharedAsyncUnixDgramState {
    fn drop(&mut self) {
        if self.unlink_on_drop.load(Ordering::Relaxed) {
            unlink_if_same_inode(&self.path, self.file_id);
        }
    }
}

impl SharedAsyncUnixDgramState {
    async fn bind(path: PathBuf) -> io::Result<Arc<Self>> {
        prepare_async_unix_dgram_path(&path).await?;
        let sock = UnixDatagram::bind(&path)?;
        let file_id = async_socket_file_id(&path).await;
        Ok(Arc::new(Self {
            sock,
            path,
            file_id,
            unlink_on_drop: AtomicBool::new(true),
            recv_lock: Mutex::new(()),
        }))
    }

    fn drain_pending_locked(&self) -> io::Result<usize> {
        let mut drained = 0usize;
        let mut scratch = [0u8; 1];
        loop {
            match self.sock.try_recv_from(&mut scratch) {
                Ok(_) => drained += 1,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(drained),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    async fn drain_pending(&self) -> io::Result<usize> {
        let _guard = self.recv_lock.lock().await;
        self.drain_pending_locked()
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        let _guard = self.recv_lock.lock().await;
        self.sock.recv_from(buf).await
    }

    async fn request_reply<P: AsRef<Path>>(
        &self,
        server_path: P,
        req: &[u8],
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<(usize, SocketAddr)> {
        if timeout.is_zero() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "request_reply timeout must be non-zero",
            ));
        }

        let expected_path = server_path.as_ref();
        // Canonicalize target once outside the hot receive loop (for macOS `/tmp` symlinks).
        let expected_canonical = fs::canonicalize(expected_path).await.ok();

        let _guard = self.recv_lock.lock().await;

        self.drain_pending_locked()?;

        let deadline = Instant::now() + timeout;
        tokio_timeout(timeout, self.sock.send_to(req, expected_path))
            .await
            .map_err(|_| {
                io::Error::new(ErrorKind::TimedOut, "request_reply timed out while sending")
            })??;

        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    ErrorKind::TimedOut,
                    "request_reply timed out waiting for expected peer",
                ));
            }

            let (n, peer) = tokio_timeout(remaining, self.sock.recv_from(reply_buf))
                .await
                .map_err(|_| {
                    io::Error::new(
                        ErrorKind::TimedOut,
                        "request_reply timed out waiting for expected peer",
                    )
                })??;

            if let Some(peer_path) = peer.as_pathname() {
                if async_paths_match(peer_path, expected_path, expected_canonical.as_deref()).await
                {
                    return Ok((n, peer));
                }
            }
            // Ignore datagrams from unexpected or anonymous peers until deadline.
        }
    }
}

/// An asynchronous Unix Domain datagram server bound to a filesystem pathname.
///
/// Cloning is cheap (`Arc`-backed). Call [`close`](Self::close) for non-blocking async
/// socket file cleanup; dropping without `close()` falls back to inode-checked RAII cleanup.
#[derive(Debug, Clone)]
pub struct AsyncUnixServer {
    inner: Arc<SharedAsyncUnixDgramState>,
}

impl AsyncUnixServer {
    /// Asynchronously bind a Unix Domain datagram server to `path`.
    ///
    /// Safely removes a stale Unix socket file if present; refuses to delete regular files
    /// or hijack an active server.
    ///
    /// # Errors
    /// - `InvalidInput` if `path` exceeds the platform limit (`103` bytes on macOS/BSD,
    ///   `107` bytes on Linux).
    /// - `AlreadyExists` if a non-socket file exists at `path`.
    /// - `AddrInUse` if an active socket is already bound to `path`.
    /// - Any OS error from [`UnixDatagram::bind`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(path), err))]
    pub async fn bind<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        Ok(Self {
            inner: SharedAsyncUnixDgramState::bind(path.as_ref().to_path_buf()).await?,
        })
    }

    /// Return the filesystem path this server is bound to.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Prevent automatic removal of the socket file on [`close`](Self::close) or drop.
    pub fn persist(&self) {
        self.inner.unlink_on_drop.store(false, Ordering::Relaxed);
    }

    /// Asynchronously set Unix permission bits on the bound socket file (e.g. `0o600`).
    ///
    /// # Errors
    /// Returns any OS error from [`tokio::fs::set_permissions`].
    pub async fn set_mode(&self, mode: u32) -> io::Result<()> {
        fs::set_permissions(&self.inner.path, Permissions::from_mode(mode)).await
    }

    /// Receive a single datagram into `buf`, returning byte count and sender address.
    ///
    /// # Cancel-Safety
    /// This method is cancel-safe and can be used directly inside `tokio::select!`.
    ///
    /// # Truncation
    /// If an incoming datagram is larger than `buf.len()`, the OS silently truncates it to
    /// `buf.len()` bytes and discards the remainder.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::recv_from`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, buf), err))]
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }

    /// Receive a single datagram into `buf`, or return `Ok(None)` as soon as `cancel` completes.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::recv_from`].
    pub async fn recv_from_until<F: Future>(
        &self,
        buf: &mut [u8],
        cancel: F,
    ) -> io::Result<Option<(usize, SocketAddr)>> {
        select_cancel(cancel, self.recv_from(buf)).await
    }

    /// Send a datagram containing `data` to `path`.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::send_to`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, data, path), fields(len = data.len()), err))]
    pub async fn send_to<P: AsRef<Path>>(&self, data: &[u8], path: P) -> io::Result<usize> {
        self.inner.sock.send_to(data, path.as_ref()).await
    }

    /// Reply to `peer` if and only if `peer` is bound to a filesystem pathname.
    ///
    /// Returns `Ok(true)` if the reply was sent, or `Ok(false)` if `peer` is anonymous.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::send_to`].
    pub async fn reply_if_pathname(&self, data: &[u8], peer: &SocketAddr) -> io::Result<bool> {
        if let Some(path) = peer.as_pathname() {
            self.inner.sock.send_to(data, path).await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Convenience alias for [`reply_if_pathname`](Self::reply_if_pathname).
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::send_to`].
    pub async fn reply(&self, data: &[u8], peer: &SocketAddr) -> io::Result<bool> {
        self.reply_if_pathname(data, peer).await
    }

    /// Serialize `msg` with `postcard` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard<T: Serialize, P: AsRef<Path>>(
        &self,
        msg: &T,
        path: P,
    ) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, path).await?)
    }

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard_with_buf<T: Serialize, P: AsRef<Path>>(
        &self,
        msg: &T,
        buf: &mut [u8],
        path: P,
    ) -> Result<usize> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        Ok(self.send_to(encoded, path).await?)
    }

    /// Receive a datagram into `buf` and deserialize it as `T` using `postcard`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Io`] or [`crate::SockWrapError::Postcard`].
    #[cfg(feature = "postcard")]
    pub async fn recv_postcard<T: DeserializeOwned>(
        &self,
        buf: &mut [u8],
    ) -> Result<(T, SocketAddr)> {
        let (n, peer) = self.recv_from(buf).await?;
        let msg = crate::codec::postcard_codec::from_bytes(&buf[..n])?;
        Ok((msg, peer))
    }

    /// Serialize `msg` with `postcard` and reply to `peer` if it has a pathname.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn reply_postcard<T: Serialize>(&self, msg: &T, peer: &SocketAddr) -> Result<bool> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.reply_if_pathname(&bytes, peer).await?)
    }

    /// Serialize `msg` with `rkyv` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn send_rkyv<T, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, path).await?)
    }

    /// Receive a datagram into `buf`, validate it, and deserialize `T` using `rkyv`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Io`] or [`crate::SockWrapError::Rkyv`].
    #[cfg(feature = "rkyv")]
    pub async fn recv_rkyv<T>(&self, buf: &mut [u8]) -> Result<(T, SocketAddr)>
    where
        T: Archive,
        Archived<T>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + RkyvDeserialize<T, HighDeserializer<RancorError>>,
    {
        let (n, peer) = self.recv_from(buf).await?;
        let msg = crate::codec::rkyv_codec::from_bytes(&buf[..n])?;
        Ok((msg, peer))
    }

    /// Serialize `msg` with `rkyv` and reply to `peer` if it has a pathname.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn reply_rkyv<T>(&self, msg: &T, peer: &SocketAddr) -> Result<bool>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.reply_if_pathname(&bytes, peer).await?)
    }

    /// Close this server handle and, if it is the last live handle and not persisted,
    /// asynchronously unlink the bound socket file via `tokio::fs` after verifying its inode.
    ///
    /// # Errors
    /// Returns any OS error encountered while removing the socket file.
    pub async fn close(self) -> io::Result<()> {
        if let Ok(shared) = Arc::try_unwrap(self.inner) {
            let should_unlink = shared.unlink_on_drop.swap(false, Ordering::AcqRel);
            let path = shared.path.clone();
            let file_id = shared.file_id;
            drop(shared);
            if should_unlink {
                async_unlink_if_same_inode(&path, file_id).await?;
            }
        }
        Ok(())
    }
}

/// An asynchronous Unix Domain datagram client bound to its own filesystem pathname.
///
/// Cloning is cheap (`Arc`-backed). Call [`close`](Self::close) for non-blocking async
/// socket file cleanup; dropping without `close()` falls back to inode-checked RAII cleanup.
#[derive(Debug, Clone)]
pub struct AsyncUnixClientBound {
    inner: Arc<SharedAsyncUnixDgramState>,
}

impl AsyncUnixClientBound {
    /// Asynchronously bind the client socket to `path`.
    ///
    /// # Errors
    /// - `InvalidInput` if `path` exceeds the platform limit (`103` bytes on macOS/BSD,
    ///   `107` bytes on Linux).
    /// - `AlreadyExists` if a non-socket file exists at `path`.
    /// - `AddrInUse` if an active socket is already bound to `path`.
    /// - Any OS error from [`UnixDatagram::bind`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(path), err))]
    pub async fn bind<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        Ok(Self {
            inner: SharedAsyncUnixDgramState::bind(path.as_ref().to_path_buf()).await?,
        })
    }

    /// Asynchronously bind the client socket to a unique temporary path created via
    /// [`unique_tmp_socket_path`].
    ///
    /// # Errors
    /// Returns any error from [`bind`](Self::bind).
    pub async fn bind_tmp(prefix: &str) -> io::Result<Self> {
        Self::bind(unique_tmp_socket_path(prefix)).await
    }

    /// Return the filesystem path this client is bound to.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.inner.path
    }

    /// Prevent automatic removal of the socket file on [`close`](Self::close) or drop.
    pub fn persist(&self) {
        self.inner.unlink_on_drop.store(false, Ordering::Relaxed);
    }

    /// Asynchronously set Unix permission bits on the bound socket file (e.g. `0o600`).
    ///
    /// # Errors
    /// Returns any OS error from [`tokio::fs::set_permissions`].
    pub async fn set_mode(&self, mode: u32) -> io::Result<()> {
        fs::set_permissions(&self.inner.path, Permissions::from_mode(mode)).await
    }

    /// Send a datagram containing `data` to `path`.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::send_to`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, data, path), fields(len = data.len()), err))]
    pub async fn send_to<P: AsRef<Path>>(&self, data: &[u8], path: P) -> io::Result<usize> {
        self.inner.sock.send_to(data, path.as_ref()).await
    }

    /// Receive a single datagram into `buf`, returning byte count and sender address.
    ///
    /// # Cancel-Safety
    /// This method is cancel-safe and can be used directly inside `tokio::select!`.
    ///
    /// # Truncation
    /// If an incoming datagram is larger than `buf.len()`, the OS silently truncates it to
    /// `buf.len()` bytes and discards the remainder.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::recv_from`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, buf), err))]
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }

    /// Receive a single datagram into `buf`, or return `Ok(None)` as soon as `cancel` completes.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::recv_from`].
    pub async fn recv_from_until<F: Future>(
        &self,
        buf: &mut [u8],
        cancel: F,
    ) -> io::Result<Option<(usize, SocketAddr)>> {
        select_cancel(cancel, self.recv_from(buf)).await
    }

    /// Drain and discard any datagrams currently buffered in the kernel receive queue.
    ///
    /// Returns the number of discarded datagrams.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::try_recv_from`].
    pub async fn drain_pending(&self) -> io::Result<usize> {
        self.inner.drain_pending().await
    }

    /// Send `req` to `server_path` and wait for a reply from that peer within `timeout`.
    ///
    /// Before sending, any stale queued datagrams are drained via nonblocking `try_recv_from`.
    /// Incoming packets from unexpected or anonymous peers are ignored until `timeout` elapses.
    ///
    /// # Errors
    /// - `InvalidInput` if `timeout` is zero.
    /// - `TimedOut` if the deadline elapses before a reply from `server_path` arrives.
    /// - Any OS error from sending or receiving.
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, server_path, req, reply_buf), fields(len = req.len()), err))]
    pub async fn request_reply<P: AsRef<Path>>(
        &self,
        server_path: P,
        req: &[u8],
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<(usize, SocketAddr)> {
        self.inner
            .request_reply(server_path, req, reply_buf, timeout)
            .await
    }

    /// Serialize `msg` with `postcard` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard<T: Serialize, P: AsRef<Path>>(
        &self,
        msg: &T,
        path: P,
    ) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, path).await?)
    }

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard_with_buf<T: Serialize, P: AsRef<Path>>(
        &self,
        msg: &T,
        buf: &mut [u8],
        path: P,
    ) -> Result<usize> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        Ok(self.send_to(encoded, path).await?)
    }

    /// Receive a datagram into `buf` and deserialize it as `T` using `postcard`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Io`] or [`crate::SockWrapError::Postcard`].
    #[cfg(feature = "postcard")]
    pub async fn recv_postcard<T: DeserializeOwned>(
        &self,
        buf: &mut [u8],
    ) -> Result<(T, SocketAddr)> {
        let (n, peer) = self.recv_from(buf).await?;
        let msg = crate::codec::postcard_codec::from_bytes(&buf[..n])?;
        Ok((msg, peer))
    }

    /// Send a `postcard`-encoded request to `server_path` and decode the reply within `timeout`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn request_reply_postcard<Req, Resp, P>(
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
        let (n, peer) = self
            .request_reply(server_path, &req_bytes, reply_buf, timeout)
            .await?;
        let resp = crate::codec::postcard_codec::from_bytes(&reply_buf[..n])?;
        Ok((resp, peer))
    }

    /// Serialize `msg` with `rkyv` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn send_rkyv<T, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, path).await?)
    }

    /// Receive a datagram into `buf`, validate it, and deserialize `T` using `rkyv`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Io`] or [`crate::SockWrapError::Rkyv`].
    #[cfg(feature = "rkyv")]
    pub async fn recv_rkyv<T>(&self, buf: &mut [u8]) -> Result<(T, SocketAddr)>
    where
        T: Archive,
        Archived<T>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + RkyvDeserialize<T, HighDeserializer<RancorError>>,
    {
        let (n, peer) = self.recv_from(buf).await?;
        let msg = crate::codec::rkyv_codec::from_bytes(&buf[..n])?;
        Ok((msg, peer))
    }

    /// Send an `rkyv`-encoded request to `server_path` and decode the reply within `timeout`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn request_reply_rkyv<Req, Resp, P>(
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
        let (n, peer) = self
            .request_reply(server_path, &req_bytes, reply_buf, timeout)
            .await?;
        let resp = crate::codec::rkyv_codec::from_bytes(&reply_buf[..n])?;
        Ok((resp, peer))
    }

    /// Close this client handle and, if it is the last live handle and not persisted,
    /// asynchronously unlink the bound socket file via `tokio::fs` after verifying its inode.
    ///
    /// # Errors
    /// Returns any OS error encountered while removing the socket file.
    pub async fn close(self) -> io::Result<()> {
        if let Ok(shared) = Arc::try_unwrap(self.inner) {
            let should_unlink = shared.unlink_on_drop.swap(false, Ordering::AcqRel);
            let path = shared.path.clone();
            let file_id = shared.file_id;
            drop(shared);
            if should_unlink {
                async_unlink_if_same_inode(&path, file_id).await?;
            }
        }
        Ok(())
    }
}

/// An asynchronous send-only client backed by an unbound (anonymous) Unix Domain datagram socket.
///
/// Creates no filesystem entry, requires no cleanup, and cannot receive replies. Ideal for
/// high-throughput fire-and-forget telemetry or actor `cast` notifications.
#[derive(Debug, Clone)]
pub struct AsyncUnixClientUnbound {
    sock: Arc<UnixDatagram>,
}

impl AsyncUnixClientUnbound {
    /// Create a new unbound asynchronous Unix Domain datagram socket.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::unbound`].
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            sock: Arc::new(UnixDatagram::unbound()?),
        })
    }

    /// Send a datagram containing `data` to `path`.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixDatagram::send_to`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, data, path), fields(len = data.len()), err))]
    pub async fn send_to<P: AsRef<Path>>(&self, data: &[u8], path: P) -> io::Result<usize> {
        self.sock.send_to(data, path.as_ref()).await
    }

    /// Serialize `msg` with `postcard` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard<T: Serialize, P: AsRef<Path>>(
        &self,
        msg: &T,
        path: P,
    ) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, path).await?)
    }

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard_with_buf<T: Serialize, P: AsRef<Path>>(
        &self,
        msg: &T,
        buf: &mut [u8],
        path: P,
    ) -> Result<usize> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        Ok(self.send_to(encoded, path).await?)
    }

    /// Serialize `msg` with `rkyv` and send it to `path`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn send_rkyv<T, P: AsRef<Path>>(&self, msg: &T, path: P) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, path).await?)
    }
}
