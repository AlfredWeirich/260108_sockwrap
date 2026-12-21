//! Framed Unix Domain stream (`SOCK_STREAM`) listener and connection wrappers.
//!
//! [`UnixStreamListener`] provides RAII socket-file cleanup and safe stale-socket removal,
//! while [`UnixStreamConn`] provides thread-safe, length-prefixed message exchange over an
//! established Unix stream connection.

use std::fs;
use std::io;
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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

use crate::datagram::unix::prepare_unix_socket_path;
use crate::error::{Result, SockWrapError};
use crate::stream::framing::{DEFAULT_MAX_FRAME_SIZE, read_frame, read_frame_into, write_frame};

#[derive(Debug)]
struct SharedUnixListener {
    listener: UnixListener,
    path: PathBuf,
    unlink_on_drop: AtomicBool,
    max_frame_size: AtomicUsize,
}

impl Drop for SharedUnixListener {
    fn drop(&mut self) {
        if self.unlink_on_drop.load(Ordering::Relaxed) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// A Unix Domain stream listener bound to a filesystem pathname with RAII cleanup.
///
/// Cloning is cheap (`Arc`-backed). The bound socket file is removed automatically when the
/// last handle drops unless [`persist`](Self::persist) is called.
#[derive(Debug, Clone)]
pub struct UnixStreamListener {
    inner: Arc<SharedUnixListener>,
}

impl UnixStreamListener {
    /// Bind a Unix stream listener to `path`.
    ///
    /// Safely removes a stale Unix socket file if present; refuses to delete regular files.
    ///
    /// # Errors
    /// - `InvalidInput` if `path` is 100 bytes or longer.
    /// - `AlreadyExists` if a non-socket file exists at `path`.
    /// - Any OS error from [`UnixListener::bind`].
    pub fn bind<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        prepare_unix_socket_path(&path)?;
        let listener = UnixListener::bind(&path)?;
        Ok(Self {
            inner: Arc::new(SharedUnixListener {
                listener,
                path,
                unlink_on_drop: AtomicBool::new(true),
                max_frame_size: AtomicUsize::new(DEFAULT_MAX_FRAME_SIZE),
            }),
        })
    }

    /// Configure the maximum frame size (in bytes) inherited by accepted [`UnixStreamConn`]s.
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

    /// Prevent automatic removal of the socket file when the last handle drops.
    pub fn persist(&self) {
        self.inner.unlink_on_drop.store(false, Ordering::Relaxed);
    }

    /// Move the listener into or out of nonblocking mode.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixListener::set_nonblocking`].
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.listener.set_nonblocking(nonblocking)
    }

    /// Accept a new incoming connection, returning a framed [`UnixStreamConn`] and peer address.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixListener::accept`].
    pub fn accept(&self) -> io::Result<(UnixStreamConn, SocketAddr)> {
        let (stream, addr) = self.inner.listener.accept()?;
        let max_frame_size = self.inner.max_frame_size.load(Ordering::Relaxed);
        Ok((UnixStreamConn::from_std(stream, max_frame_size), addr))
    }
}

impl AsFd for UnixStreamListener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.listener.as_fd()
    }
}

impl AsRawFd for UnixStreamListener {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.listener.as_raw_fd()
    }
}

#[derive(Debug)]
struct SharedUnixConn {
    stream: UnixStream,
    write_lock: Mutex<()>,
    recv_state: Mutex<Option<Duration>>,
    max_frame_size: AtomicUsize,
}

/// A thread-safe, length-prefixed Unix Domain stream connection.
///
/// Cloning is cheap (`Arc`-backed). Separate internal read and write locks allow full-duplex
/// concurrent sends and receives without interleaving frame bytes, while [`request_reply`]
/// acquires them in a fixed order to prevent deadlocks.
///
/// [`request_reply`]: Self::request_reply
#[derive(Debug, Clone)]
pub struct UnixStreamConn {
    inner: Arc<SharedUnixConn>,
}

impl UnixStreamConn {
    /// Connect to a Unix stream listener at `path` using [`DEFAULT_MAX_FRAME_SIZE`].
    ///
    /// # Errors
    /// Returns any OS error from [`UnixStream::connect`].
    pub fn connect<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        Ok(Self::from_std(stream, DEFAULT_MAX_FRAME_SIZE))
    }

    /// Wrap an existing [`UnixStream`] with an explicit maximum frame size in bytes.
    #[must_use]
    pub fn from_std(stream: UnixStream, max_frame_size: usize) -> Self {
        Self {
            inner: Arc::new(SharedUnixConn {
                stream,
                write_lock: Mutex::new(()),
                recv_state: Mutex::new(None),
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

    /// Send a single length-prefixed frame containing `payload`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::FrameTooLarge`], [`SockWrapError::LockPoisoned`],
    /// or [`SockWrapError::Io`].
    pub fn send_frame(&self, payload: &[u8]) -> Result<()> {
        let _wguard = self
            .inner
            .write_lock
            .lock()
            .map_err(|_| SockWrapError::LockPoisoned)?;
        let mut stream = &self.inner.stream;
        write_frame(&mut stream, payload, self.max_frame_size())
    }

    /// Receive a single length-prefixed frame into a newly allocated `Vec<u8>`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::FrameTooLarge`], [`SockWrapError::LockPoisoned`],
    /// or [`SockWrapError::Io`] (including `UnexpectedEof` if the peer closed the connection).
    pub fn recv_frame(&self) -> Result<Vec<u8>> {
        let _rguard = self
            .inner
            .recv_state
            .lock()
            .map_err(|_| SockWrapError::LockPoisoned)?;
        let mut stream = &self.inner.stream;
        read_frame(&mut stream, self.max_frame_size())
    }

    /// Receive a single length-prefixed frame into `buf`, reusing its allocation.
    ///
    /// Returns the number of payload bytes read.
    ///
    /// # Errors
    /// Returns [`SockWrapError::FrameTooLarge`], [`SockWrapError::LockPoisoned`],
    /// or [`SockWrapError::Io`].
    pub fn recv_frame_into(&self, buf: &mut Vec<u8>) -> Result<usize> {
        let _rguard = self
            .inner
            .recv_state
            .lock()
            .map_err(|_| SockWrapError::LockPoisoned)?;
        let mut stream = &self.inner.stream;
        read_frame_into(&mut stream, buf, self.max_frame_size())
    }

    /// Send `req` as a frame and wait for a single reply frame within `timeout`.
    ///
    /// Temporarily overrides the read timeout under the receive lock and restores the
    /// previously configured base timeout afterward.
    ///
    /// # Errors
    /// Returns [`SockWrapError::FrameTooLarge`], [`SockWrapError::LockPoisoned`],
    /// or [`SockWrapError::Io`] (e.g. on timeout or peer disconnect).
    pub fn request_reply(&self, req: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        let base = self
            .inner
            .recv_state
            .lock()
            .map_err(|_| SockWrapError::LockPoisoned)?;

        {
            let _wguard = self
                .inner
                .write_lock
                .lock()
                .map_err(|_| SockWrapError::LockPoisoned)?;
            let mut stream = &self.inner.stream;
            write_frame(&mut stream, req, self.max_frame_size())?;
        }

        self.inner.stream.set_read_timeout(Some(timeout))?;
        let mut stream = &self.inner.stream;
        let result = read_frame(&mut stream, self.max_frame_size());
        let _ = self.inner.stream.set_read_timeout(*base);
        result
    }

    /// Set the read timeout and record it as the base timeout restored after
    /// [`request_reply`](Self::request_reply).
    ///
    /// # Errors
    /// Returns `InvalidInput` if `dur` is `Some(Duration::ZERO)`, or any OS error.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        let mut base = self
            .inner
            .recv_state
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;
        self.inner.stream.set_read_timeout(dur)?;
        *base = dur;
        Ok(())
    }

    /// Set the write timeout.
    ///
    /// # Errors
    /// Returns `InvalidInput` if `dur` is `Some(Duration::ZERO)`, or any OS error.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.stream.set_write_timeout(dur)
    }

    /// Move the underlying stream into or out of nonblocking mode.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixStream::set_nonblocking`].
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.stream.set_nonblocking(nonblocking)
    }

    /// Shut down the read, write, or both halves of this connection.
    ///
    /// # Errors
    /// Returns any OS error from [`UnixStream::shutdown`].
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.stream.shutdown(how)
    }

    /// Serialize `msg` with `postcard` and send it as a length-prefixed frame.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Postcard`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], or [`SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize>(&self, msg: &T) -> Result<()> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        self.send_frame(&bytes)
    }

    /// Receive a length-prefixed frame and deserialize it as `T` using `postcard`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::FrameTooLarge`], [`SockWrapError::LockPoisoned`],
    /// [`SockWrapError::Io`], or [`SockWrapError::Postcard`].
    #[cfg(feature = "postcard")]
    pub fn recv_postcard<T: DeserializeOwned>(&self) -> Result<T> {
        let bytes = self.recv_frame()?;
        crate::codec::postcard_codec::from_bytes(&bytes)
    }

    /// Send a `postcard`-encoded request frame and decode the reply frame within `timeout`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Postcard`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], or [`SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn request_reply_postcard<Req, Resp>(&self, req: &Req, timeout: Duration) -> Result<Resp>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
    {
        let req_bytes = crate::codec::postcard_codec::to_vec(req)?;
        let resp_bytes = self.request_reply(&req_bytes, timeout)?;
        crate::codec::postcard_codec::from_bytes(&resp_bytes)
    }

    /// Serialize `msg` with `rkyv` and send it as a length-prefixed frame.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Rkyv`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub fn send_rkyv<T>(&self, msg: &T) -> Result<()>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        self.send_frame(&bytes)
    }

    /// Receive a length-prefixed frame, validate it, and deserialize `T` using `rkyv`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::FrameTooLarge`], [`SockWrapError::LockPoisoned`],
    /// [`SockWrapError::Io`], or [`SockWrapError::Rkyv`].
    #[cfg(feature = "rkyv")]
    pub fn recv_rkyv<T>(&self) -> Result<T>
    where
        T: Archive,
        Archived<T>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + RkyvDeserialize<T, HighDeserializer<RancorError>>,
    {
        let bytes = self.recv_frame()?;
        crate::codec::rkyv_codec::from_bytes(&bytes)
    }

    /// Send an `rkyv`-encoded request frame and decode the reply frame within `timeout`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Rkyv`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub fn request_reply_rkyv<Req, Resp>(&self, req: &Req, timeout: Duration) -> Result<Resp>
    where
        Req: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
        Resp: Archive,
        Archived<Resp>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + RkyvDeserialize<Resp, HighDeserializer<RancorError>>,
    {
        let req_bytes = crate::codec::rkyv_codec::to_bytes(req)?;
        let resp_bytes = self.request_reply(&req_bytes, timeout)?;
        crate::codec::rkyv_codec::from_bytes(&resp_bytes)
    }
}

impl AsFd for UnixStreamConn {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.stream.as_fd()
    }
}

impl AsRawFd for UnixStreamConn {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.stream.as_raw_fd()
    }
}
