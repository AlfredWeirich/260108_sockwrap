//! Cancel-safe, length-prefixed asynchronous Unix Domain stream listener and connection wrappers.
//!
//! All filesystem operations in [`AsyncUnixStreamListener::bind`], [`AsyncUnixStreamListener::set_mode`],
//! and [`AsyncUnixStreamListener::close`] use non-blocking `tokio::fs` / `tokio::net` calls,
//! while retaining a best-effort `(dev, ino)`-verified `Drop` fallback so socket files are
//! never leaked if a handle is dropped without calling `close().await`.

use std::fs::Permissions;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::fs;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf, SocketAddr};
use tokio::net::{UnixListener, UnixStream};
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
use crate::async_io::stream::framing::{AsyncFrameReader, AsyncFrameWriter};
use crate::datagram::unix::{MAX_SOCK_PATH_LEN, unlink_if_same_inode};
use crate::error::{Result, SockWrapError};
use crate::stream::framing::DEFAULT_MAX_FRAME_SIZE;

/// Lock-free read half produced by [`AsyncUnixStreamConn::into_split`].
pub type AsyncUnixReadHalf = AsyncFrameReader<OwnedReadHalf>;

/// Lock-free write half produced by [`AsyncUnixStreamConn::into_split`].
pub type AsyncUnixWriteHalf = AsyncFrameWriter<OwnedWriteHalf>;

/// Asynchronously validate a Unix stream socket path and remove a *stale* socket if present.
///
/// Uses non-blocking `tokio::fs` and `tokio::net::UnixStream::connect` so the Tokio executor
/// is never blocked on filesystem or liveness probes.
async fn prepare_async_unix_stream_path(path: &Path) -> io::Result<()> {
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

            match UnixStream::connect(path).await {
                Ok(_) => {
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

pub(crate) async fn async_socket_file_id(path: &Path) -> Option<(u64, u64)> {
    fs::symlink_metadata(path)
        .await
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

pub(crate) async fn async_unlink_if_same_inode(
    path: &Path,
    expected_id: Option<(u64, u64)>,
) -> io::Result<()> {
    if let Some((expected_dev, expected_ino)) = expected_id {
        match fs::symlink_metadata(path).await {
            Ok(meta) if meta.dev() == expected_dev && meta.ino() == expected_ino => {
                match fs::remove_file(path).await {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(e),
                }
            }
            Ok(_) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    } else {
        match fs::remove_file(path).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[derive(Debug)]
struct SharedAsyncUnixListener {
    listener: UnixListener,
    path: PathBuf,
    file_id: Option<(u64, u64)>,
    unlink_on_drop: AtomicBool,
    max_frame_size: AtomicUsize,
}

impl Drop for SharedAsyncUnixListener {
    fn drop(&mut self) {
        if self.unlink_on_drop.load(Ordering::Relaxed) {
            unlink_if_same_inode(&self.path, self.file_id);
        }
    }
}

/// An asynchronous Unix Domain stream listener with RAII cleanup and inode-verified unlinking.
///
/// Cloning is cheap (`Arc`-backed). Call [`close`](Self::close) for fully non-blocking
/// async socket file cleanup; dropping without `close()` falls back to best-effort RAII cleanup.
#[derive(Debug, Clone)]
pub struct AsyncUnixStreamListener {
    inner: Arc<SharedAsyncUnixListener>,
}

impl AsyncUnixStreamListener {
    /// Asynchronously bind a Unix stream listener to `path`.
    ///
    /// Safely removes a stale Unix socket file if present; refuses to delete regular files
    /// or hijack an active listener.
    ///
    /// # Errors
    /// - `InvalidInput` if `path` exceeds the platform limit (`103` bytes on macOS/BSD,
    ///   `107` bytes on Linux).
    /// - `AlreadyExists` if a non-socket file exists at `path`.
    /// - `AddrInUse` if an active listener is already bound to `path`.
    /// - Any OS error from [`UnixListener::bind`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(path), err))]
    pub async fn bind<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        prepare_async_unix_stream_path(&path).await?;
        let listener = UnixListener::bind(&path)?;
        let file_id = async_socket_file_id(&path).await;
        Ok(Self {
            inner: Arc::new(SharedAsyncUnixListener {
                listener,
                path,
                file_id,
                unlink_on_drop: AtomicBool::new(true),
                max_frame_size: AtomicUsize::new(DEFAULT_MAX_FRAME_SIZE),
            }),
        })
    }

    /// Configure the maximum frame size (in bytes) inherited by accepted [`AsyncUnixStreamConn`]s.
    #[must_use]
    pub fn with_max_frame_size(self, max_bytes: usize) -> Self {
        self.inner
            .max_frame_size
            .store(max_bytes, Ordering::Relaxed);
        self
    }

    /// Return the filesystem path this listener is bound to.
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

    /// Accept a new incoming Unix stream connection.
    ///
    /// # Cancel-Safety
    /// This method is cancel-safe and can be used directly inside `tokio::select!`.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixListener::accept`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self), err))]
    pub async fn accept(&self) -> io::Result<(AsyncUnixStreamConn, SocketAddr)> {
        let (stream, addr) = self.inner.listener.accept().await?;
        let max_frame_size = self.inner.max_frame_size.load(Ordering::Relaxed);
        Ok((AsyncUnixStreamConn::from_tokio(stream, max_frame_size), addr))
    }

    /// Accept a new incoming Unix stream connection, or return `Ok(None)` as soon as `cancel` completes.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixListener::accept`].
    pub async fn accept_until<F: Future>(
        &self,
        cancel: F,
    ) -> io::Result<Option<(AsyncUnixStreamConn, SocketAddr)>> {
        select_cancel(cancel, self.accept()).await
    }

    /// Close this listener handle and, if it is the last live handle and not persisted,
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

#[derive(Debug)]
struct SharedAsyncUnixConn {
    reader: Mutex<AsyncUnixReadHalf>,
    writer: Mutex<AsyncUnixWriteHalf>,
    max_frame_size: AtomicUsize,
}

/// An asynchronous, cancel-safe, length-prefixed Unix Domain stream connection.
///
/// Cloning is cheap (`Arc`-backed). Call [`into_split`](Self::into_split) before cloning
/// to obtain lock-free `(AsyncUnixReadHalf, AsyncUnixWriteHalf)` halves for actor/task loops.
#[derive(Debug, Clone)]
pub struct AsyncUnixStreamConn {
    inner: Arc<SharedAsyncUnixConn>,
}

impl AsyncUnixStreamConn {
    /// Asynchronously connect to a Unix stream listener at `path` using [`DEFAULT_MAX_FRAME_SIZE`].
    ///
    /// # Errors
    /// Returns any OS error from [`UnixStream::connect`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(path), err))]
    pub async fn connect<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let stream = UnixStream::connect(path).await?;
        Ok(Self::from_tokio(stream, DEFAULT_MAX_FRAME_SIZE))
    }

    /// Asynchronously connect to a Unix stream listener at `path` within `timeout`.
    ///
    /// # Errors
    /// - `InvalidInput` if `timeout` is zero.
    /// - `TimedOut` if the connection deadline elapses.
    /// - Any OS error from [`UnixStream::connect`].
    pub async fn connect_timeout<P: AsRef<Path>>(path: P, timeout: Duration) -> io::Result<Self> {
        if timeout.is_zero() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "connect timeout must be non-zero",
            ));
        }
        let stream = tokio_timeout(timeout, UnixStream::connect(path))
            .await
            .map_err(|_| io::Error::new(ErrorKind::TimedOut, "Unix connect timed out"))??;
        Ok(Self::from_tokio(stream, DEFAULT_MAX_FRAME_SIZE))
    }

    /// Wrap an existing [`tokio::net::UnixStream`] with an explicit maximum frame size in bytes.
    #[must_use]
    pub fn from_tokio(stream: UnixStream, max_frame_size: usize) -> Self {
        let (read_half, write_half) = stream.into_split();
        Self {
            inner: Arc::new(SharedAsyncUnixConn {
                reader: Mutex::new(AsyncFrameReader::new(read_half, max_frame_size)),
                writer: Mutex::new(AsyncFrameWriter::new(write_half, max_frame_size)),
                max_frame_size: AtomicUsize::new(max_frame_size),
            }),
        }
    }

    /// Configure the maximum frame size in bytes (builder style).
    #[must_use]
    pub fn with_max_frame_size(self, max_bytes: usize) -> Self {
        self.set_max_frame_size(max_bytes);
        self
    }

    /// Update the maximum frame size in bytes for subsequent sends and receives.
    pub fn set_max_frame_size(&self, max_bytes: usize) {
        self.inner
            .max_frame_size
            .store(max_bytes, Ordering::Relaxed);
    }

    /// Return the currently configured maximum frame size in bytes.
    #[must_use]
    pub fn max_frame_size(&self) -> usize {
        self.inner.max_frame_size.load(Ordering::Relaxed)
    }

    /// Return `true` if either read or write framing has been corrupted and the connection
    /// must be closed.
    pub async fn is_corrupted(&self) -> bool {
        let r_bad = self.inner.reader.lock().await.is_corrupted();
        let w_bad = self.inner.writer.lock().await.is_corrupted();
        r_bad || w_bad
    }

    /// Send a single length-prefixed frame containing `payload`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::StreamCorrupted`], [`SockWrapError::FrameTooLarge`],
    /// or [`SockWrapError::Io`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, payload), fields(len = payload.len()), err))]
    pub async fn send_frame(&self, payload: &[u8]) -> Result<()> {
        let mut writer = self.inner.writer.lock().await;
        writer
            .send_frame_with_limit(payload, self.max_frame_size())
            .await
    }

    /// Receive a single length-prefixed frame as a zero-copy [`Bytes`] buffer.
    ///
    /// # Cancel-Safety
    /// This method is **100% cancel-safe** and can be used directly inside `tokio::select!`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::StreamCorrupted`], [`SockWrapError::FrameTooLarge`],
    /// or [`SockWrapError::Io`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self), err))]
    pub async fn recv_frame(&self) -> Result<Bytes> {
        let mut reader = self.inner.reader.lock().await;
        reader.recv_frame_with_limit(self.max_frame_size()).await
    }

    /// Receive a single frame or return `Ok(None)` as soon as `cancel` completes.
    ///
    /// # Errors
    /// Returns any error from [`recv_frame`](Self::recv_frame).
    pub async fn recv_frame_until<F: Future>(&self, cancel: F) -> Result<Option<Bytes>> {
        select_cancel(cancel, self.recv_frame()).await
    }

    /// Send `req` as a frame and wait for a single reply frame within `timeout`.
    ///
    /// # Errors
    /// - [`SockWrapError::Io`] (`InvalidInput` if `timeout` is zero, `TimedOut` if the deadline elapses).
    /// - [`SockWrapError::StreamCorrupted`] or [`SockWrapError::FrameTooLarge`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, req), fields(len = req.len()), err))]
    pub async fn request_reply(&self, req: &[u8], timeout: Duration) -> Result<Bytes> {
        if timeout.is_zero() {
            return Err(SockWrapError::Io(io::Error::new(
                ErrorKind::InvalidInput,
                "request_reply timeout must be non-zero",
            )));
        }

        let deadline = Instant::now() + timeout;
        let max_size = self.max_frame_size();

        let mut reader = self.inner.reader.lock().await;
        if reader.is_corrupted() {
            return Err(SockWrapError::StreamCorrupted);
        }

        {
            let mut writer = self.inner.writer.lock().await;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(SockWrapError::Io(io::Error::new(
                    ErrorKind::TimedOut,
                    "request_reply timed out before send",
                )));
            }
            tokio_timeout(remaining, writer.send_frame_with_limit(req, max_size))
                .await
                .map_err(|_| {
                    SockWrapError::Io(io::Error::new(
                        ErrorKind::TimedOut,
                        "request_reply timed out while sending",
                    ))
                })??;
        }

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(SockWrapError::Io(io::Error::new(
                ErrorKind::TimedOut,
                "request_reply timed out waiting for reply",
            )));
        }

        tokio_timeout(remaining, reader.recv_frame_with_limit(max_size))
            .await
            .map_err(|_| {
                SockWrapError::Io(io::Error::new(
                    ErrorKind::TimedOut,
                    "request_reply timed out waiting for reply",
                ))
            })?
    }

    /// Gracefully shut down the write half of this Unix stream connection.
    ///
    /// # Errors
    /// Returns any OS error from [`AsyncFrameWriter::shutdown`].
    pub async fn shutdown(&self) -> io::Result<()> {
        let mut writer = self.inner.writer.lock().await;
        writer.shutdown().await
    }

    /// Consume this connection and split it into lock-free read and write halves.
    ///
    /// # Errors
    /// Returns [`SockWrapError::HandleShared`] if other clones of this handle still exist.
    pub fn into_split(self) -> Result<(AsyncUnixReadHalf, AsyncUnixWriteHalf)> {
        let shared = Arc::try_unwrap(self.inner).map_err(|_| SockWrapError::HandleShared)?;
        let max_size = shared.max_frame_size.load(Ordering::Relaxed);
        let mut reader = shared.reader.into_inner();
        let mut writer = shared.writer.into_inner();
        reader.set_max_frame_size(max_size);
        writer.set_max_frame_size(max_size);
        Ok((reader, writer))
    }

    /// Serialize `msg` with `postcard` and send it as a length-prefixed frame.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Postcard`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard<T: Serialize>(&self, msg: &T) -> Result<()> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        self.send_frame(&bytes).await
    }

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it as a length-prefixed frame.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Postcard`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard_with_buf<T: Serialize>(&self, msg: &T, buf: &mut [u8]) -> Result<()> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        self.send_frame(encoded).await
    }

    /// Receive a length-prefixed frame and deserialize it as `T` using `postcard`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Postcard`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn recv_postcard<T: DeserializeOwned>(&self) -> Result<T> {
        let bytes = self.recv_frame().await?;
        crate::codec::postcard_codec::from_bytes(&bytes)
    }

    /// Send a `postcard`-encoded request frame and decode the reply frame within `timeout`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Postcard`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn request_reply_postcard<Req, Resp>(
        &self,
        req: &Req,
        timeout: Duration,
    ) -> Result<Resp>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
    {
        let req_bytes = crate::codec::postcard_codec::to_vec(req)?;
        let resp_bytes = self.request_reply(&req_bytes, timeout).await?;
        crate::codec::postcard_codec::from_bytes(&resp_bytes)
    }

    /// Serialize `msg` with `rkyv` and send it as a length-prefixed frame.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Rkyv`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn send_rkyv<T>(&self, msg: &T) -> Result<()>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        self.send_frame(&bytes).await
    }

    /// Receive a length-prefixed frame into a 16-byte aligned buffer (`AlignedVec`).
    ///
    /// # Errors
    /// Returns [`SockWrapError::StreamCorrupted`], [`SockWrapError::FrameTooLarge`],
    /// or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn recv_frame_aligned(&self, buf: &mut AlignedVec) -> Result<usize> {
        let frame = self.recv_frame().await?;
        buf.clear();
        buf.extend_from_slice(&frame);
        Ok(frame.len())
    }

    /// Receive a length-prefixed frame into `buf`, validate it with `bytecheck`, and borrow
    /// `&Archived<T>` directly without deserializing into an owned `T`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Rkyv`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn recv_rkyv_borrowed<'a, T>(&self, buf: &'a mut AlignedVec) -> Result<&'a Archived<T>>
    where
        T: Archive,
        Archived<T>: 'a + for<'b> CheckBytes<HighValidator<'b, RancorError>>,
    {
        let n = self.recv_frame_aligned(buf).await?;
        crate::codec::rkyv_codec::access::<T>(&buf[..n])
    }

    /// Receive a length-prefixed frame, validate it, and deserialize `T` using `rkyv`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Rkyv`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn recv_rkyv<T>(&self) -> Result<T>
    where
        T: Archive,
        Archived<T>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + RkyvDeserialize<T, HighDeserializer<RancorError>>,
    {
        let bytes = self.recv_frame().await?;
        crate::codec::rkyv_codec::from_bytes(&bytes)
    }

    /// Send an `rkyv`-encoded request frame and decode the reply frame within `timeout`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Rkyv`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn request_reply_rkyv<Req, Resp>(&self, req: &Req, timeout: Duration) -> Result<Resp>
    where
        Req: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
        Resp: Archive,
        Archived<Resp>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + RkyvDeserialize<Resp, HighDeserializer<RancorError>>,
    {
        let req_bytes = crate::codec::rkyv_codec::to_bytes(req)?;
        let resp_bytes = self.request_reply(&req_bytes, timeout).await?;
        crate::codec::rkyv_codec::from_bytes(&resp_bytes)
    }
}
