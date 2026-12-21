//! Cancel-safe, length-prefixed asynchronous TCP stream listener and connection wrappers.

use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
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
use crate::error::{Result, SockWrapError};
use crate::stream::framing::DEFAULT_MAX_FRAME_SIZE;

/// Lock-free read half produced by [`AsyncTcpStreamConn::into_split`].
pub type AsyncTcpReadHalf = AsyncFrameReader<OwnedReadHalf>;

/// Lock-free write half produced by [`AsyncTcpStreamConn::into_split`].
pub type AsyncTcpWriteHalf = AsyncFrameWriter<OwnedWriteHalf>;

#[derive(Debug)]
struct SharedAsyncTcpListener {
    listener: TcpListener,
    max_frame_size: AtomicUsize,
}

/// An asynchronous TCP listener producing cancel-safe, length-prefixed [`AsyncTcpStreamConn`]s.
///
/// Cloning is cheap (`Arc`-backed) and shares the same underlying [`TcpListener`].
#[derive(Debug, Clone)]
pub struct AsyncTcpStreamListener {
    inner: Arc<SharedAsyncTcpListener>,
}

impl AsyncTcpStreamListener {
    /// Bind an asynchronous TCP listener to `addr` (e.g. `"127.0.0.1:8080"` or `"[::]:0"`).
    ///
    /// # Errors
    /// Returns any OS error from [`TcpListener::bind`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(addr), err))]
    pub async fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        Ok(Self {
            inner: Arc::new(SharedAsyncTcpListener {
                listener,
                max_frame_size: AtomicUsize::new(DEFAULT_MAX_FRAME_SIZE),
            }),
        })
    }

    /// Configure the maximum frame size (in bytes) inherited by accepted [`AsyncTcpStreamConn`]s.
    #[must_use]
    pub fn with_max_frame_size(self, max_bytes: usize) -> Self {
        self.inner
            .max_frame_size
            .store(max_bytes, Ordering::Relaxed);
        self
    }

    /// Return the local socket address this listener is bound to.
    ///
    /// # Errors
    /// Returns any OS error from [`TcpListener::local_addr`].
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.listener.local_addr()
    }

    /// Accept a new incoming TCP connection.
    ///
    /// # Cancel-Safety
    /// This method is cancel-safe and can be used directly inside `tokio::select!`.
    ///
    /// # Errors
    /// Returns any OS error from [`TcpListener::accept`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self), err))]
    pub async fn accept(&self) -> io::Result<(AsyncTcpStreamConn, SocketAddr)> {
        let (stream, addr) = self.inner.listener.accept().await?;
        let max_frame_size = self.inner.max_frame_size.load(Ordering::Relaxed);
        Ok((AsyncTcpStreamConn::from_tokio(stream, max_frame_size), addr))
    }

    /// Accept a new incoming TCP connection, or return `Ok(None)` as soon as `cancel` completes.
    ///
    /// # Errors
    /// Returns any OS error from [`TcpListener::accept`].
    pub async fn accept_until<F: Future>(
        &self,
        cancel: F,
    ) -> io::Result<Option<(AsyncTcpStreamConn, SocketAddr)>> {
        select_cancel(cancel, self.accept()).await
    }
}

#[derive(Debug)]
struct SharedAsyncTcpConn {
    reader: Mutex<AsyncTcpReadHalf>,
    writer: Mutex<AsyncTcpWriteHalf>,
    max_frame_size: AtomicUsize,
    local_addr: Option<SocketAddr>,
    peer_addr: Option<SocketAddr>,
}

/// An asynchronous, cancel-safe, length-prefixed TCP connection.
///
/// Cloning is cheap (`Arc`-backed) and allows concurrent full-duplex sends and receives
/// across Tokio tasks via independent [`tokio::sync::Mutex`] read and write halves.
///
/// For lock-free actor/task pipelines (e.g. pairing a reader task with a bounded `mpsc`
/// writer task), call [`into_split`](Self::into_split) before cloning.
#[derive(Debug, Clone)]
pub struct AsyncTcpStreamConn {
    inner: Arc<SharedAsyncTcpConn>,
}

impl AsyncTcpStreamConn {
    /// Open an asynchronous TCP connection to `addr` using [`DEFAULT_MAX_FRAME_SIZE`].
    ///
    /// # Errors
    /// Returns any OS error from [`TcpStream::connect`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(addr), err))]
    pub async fn connect<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        let stream = TcpStream::connect(addr).await?;
        Ok(Self::from_tokio(stream, DEFAULT_MAX_FRAME_SIZE))
    }

    /// Open an asynchronous TCP connection to `addr`, failing with `TimedOut` if it does
    /// not complete within `timeout`.
    ///
    /// # Errors
    /// - `InvalidInput` if `timeout` is zero.
    /// - `TimedOut` if the connection deadline elapses.
    /// - Any OS error from [`TcpStream::connect`].
    pub async fn connect_timeout<A: ToSocketAddrs>(addr: A, timeout: Duration) -> io::Result<Self> {
        if timeout.is_zero() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "connect timeout must be non-zero",
            ));
        }
        let stream = tokio_timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(ErrorKind::TimedOut, "TCP connect timed out"))??;
        Ok(Self::from_tokio(stream, DEFAULT_MAX_FRAME_SIZE))
    }

    /// Wrap an existing [`tokio::net::TcpStream`] with an explicit maximum frame size in bytes.
    #[must_use]
    pub fn from_tokio(stream: TcpStream, max_frame_size: usize) -> Self {
        let local_addr = stream.local_addr().ok();
        let peer_addr = stream.peer_addr().ok();
        let (read_half, write_half) = stream.into_split();
        Self {
            inner: Arc::new(SharedAsyncTcpConn {
                reader: Mutex::new(AsyncFrameReader::new(read_half, max_frame_size)),
                writer: Mutex::new(AsyncFrameWriter::new(write_half, max_frame_size)),
                max_frame_size: AtomicUsize::new(max_frame_size),
                local_addr,
                peer_addr,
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

    /// Return the cached local socket address of this connection, if available.
    #[must_use]
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.local_addr
    }

    /// Return the cached remote peer socket address of this connection, if available.
    #[must_use]
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.peer_addr
    }

    /// Set the `TCP_NODELAY` option (disables Nagle's algorithm when `true`).
    ///
    /// # Errors
    /// Returns any OS error from [`TcpStream::set_nodelay`].
    pub async fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        let writer = self.inner.writer.lock().await;
        writer.get_ref().as_ref().set_nodelay(nodelay)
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
    /// Validates `timeout` before sending anything on the wire and uses Tokio's timer wheel
    /// (`tokio::time::timeout`) without modifying OS socket timeouts.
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

        // Fixed lock order (reader -> writer) prevents AB-BA deadlocks.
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

    /// Gracefully shut down the write half of this TCP connection.
    ///
    /// # Errors
    /// Returns any OS error from [`AsyncFrameWriter::shutdown`].
    pub async fn shutdown(&self) -> io::Result<()> {
        let mut writer = self.inner.writer.lock().await;
        writer.shutdown().await
    }

    /// Consume this connection and split it into lock-free read and write halves.
    ///
    /// Ideal for actor/task architectures where one task pumps incoming frames via
    /// `tokio::select!` and another owns outgoing writes without mutex contention.
    ///
    /// # Errors
    /// Returns [`SockWrapError::HandleShared`] if other clones of this handle still exist.
    pub fn into_split(self) -> Result<(AsyncTcpReadHalf, AsyncTcpWriteHalf)> {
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
