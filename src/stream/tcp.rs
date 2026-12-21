//! Framed TCP (`SOCK_STREAM`) listener and connection wrappers.
//!
//! [`TcpStreamListener`] accepts incoming IPv4/IPv6 TCP connections and wraps each in a
//! length-prefixed [`TcpStreamConn`] supporting bounded frame I/O, serialized `request_reply`,
//! and optional `postcard` / `rkyv` codecs.

use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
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

use crate::error::{Result, SockWrapError};
use crate::stream::framing::{
    DEFAULT_MAX_FRAME_SIZE, read_frame_into_checked, write_frame_checked,
};

#[derive(Debug)]
struct SharedTcpListener {
    listener: TcpListener,
    max_frame_size: AtomicUsize,
}

/// A TCP stream listener producing length-prefixed [`TcpStreamConn`] connections.
///
/// Cloning is cheap (`Arc`-backed) and shares the same underlying [`TcpListener`].
#[derive(Debug, Clone)]
pub struct TcpStreamListener {
    inner: Arc<SharedTcpListener>,
}

impl TcpStreamListener {
    /// Bind a TCP listener to `addr` (e.g. `"127.0.0.1:8080"` or `"[::]:0"`).
    ///
    /// # Errors
    /// Returns any I/O error from [`TcpListener::bind`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(addr), err))]
    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        Ok(Self {
            inner: Arc::new(SharedTcpListener {
                listener,
                max_frame_size: AtomicUsize::new(DEFAULT_MAX_FRAME_SIZE),
            }),
        })
    }

    /// Configure the maximum frame size (in bytes) inherited by accepted [`TcpStreamConn`]s.
    #[must_use]
    pub fn with_max_frame_size(self, max_bytes: usize) -> Self {
        self.inner
            .max_frame_size
            .store(max_bytes, Ordering::Relaxed);
        self
    }

    /// Return the local socket address this listener is bound to (useful when binding port `0`).
    ///
    /// # Errors
    /// Returns any OS error from [`TcpListener::local_addr`].
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.listener.local_addr()
    }

    /// Move the listener into or out of nonblocking mode.
    ///
    /// # Errors
    /// Returns any OS error from [`TcpListener::set_nonblocking`].
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.listener.set_nonblocking(nonblocking)
    }

    /// Accept a new incoming TCP connection, returning a framed [`TcpStreamConn`] and peer address.
    ///
    /// # Errors
    /// Returns any OS error from [`TcpListener::accept`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self), err))]
    pub fn accept(&self) -> io::Result<(TcpStreamConn, SocketAddr)> {
        let (stream, addr) = self.inner.listener.accept()?;
        let max_frame_size = self.inner.max_frame_size.load(Ordering::Relaxed);
        Ok((TcpStreamConn::from_std(stream, max_frame_size), addr))
    }
}

impl AsFd for TcpStreamListener {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.listener.as_fd()
    }
}

impl AsRawFd for TcpStreamListener {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.listener.as_raw_fd()
    }
}

#[derive(Debug, Default)]
struct RecvState {
    base_timeout: Option<Duration>,
    corrupted: bool,
}

#[derive(Debug)]
struct SharedTcpConn {
    stream: TcpStream,
    /// Serializes frame writes and tracks write-side framing corruption (`true` = corrupted).
    write_lock: Mutex<bool>,
    recv_state: Mutex<RecvState>,
    max_frame_size: AtomicUsize,
}

/// A thread-safe, length-prefixed TCP connection.
///
/// Cloning is cheap (`Arc`-backed). Separate internal read and write locks allow full-duplex
/// concurrent sends and receives without interleaving frame bytes, while [`request_reply`]
/// acquires them in a fixed order to prevent deadlocks.
///
/// [`request_reply`]: Self::request_reply
#[derive(Debug, Clone)]
pub struct TcpStreamConn {
    inner: Arc<SharedTcpConn>,
}

impl TcpStreamConn {
    /// Open a TCP connection to `addr` using [`DEFAULT_MAX_FRAME_SIZE`].
    ///
    /// # Errors
    /// Returns any I/O error from [`TcpStream::connect`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(addr), err))]
    pub fn connect<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        Ok(Self::from_std(stream, DEFAULT_MAX_FRAME_SIZE))
    }

    /// Open a TCP connection to `addr` with a connection timeout.
    ///
    /// # Errors
    /// Returns any I/O error from [`TcpStream::connect_timeout`].
    pub fn connect_timeout(addr: &SocketAddr, timeout: Duration) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(addr, timeout)?;
        Ok(Self::from_std(stream, DEFAULT_MAX_FRAME_SIZE))
    }

    /// Wrap an existing [`TcpStream`] with an explicit maximum frame size in bytes.
    #[must_use]
    pub fn from_std(stream: TcpStream, max_frame_size: usize) -> Self {
        Self {
            inner: Arc::new(SharedTcpConn {
                stream,
                write_lock: Mutex::new(false),
                recv_state: Mutex::new(RecvState::default()),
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

    /// Return `true` if either read or write stream framing has been desynchronized
    /// (e.g., after an oversized frame or a mid-frame timeout/partial-write error)
    /// and the connection must be closed.
    #[must_use]
    pub fn is_corrupted(&self) -> bool {
        let r_bad = self
            .inner
            .recv_state
            .lock()
            .map(|state| state.corrupted)
            .unwrap_or(true);
        let w_bad = self
            .inner
            .write_lock
            .lock()
            .map(|corrupted| *corrupted)
            .unwrap_or(true);
        r_bad || w_bad
    }

    /// Return the local socket address of this connection.
    ///
    /// # Errors
    /// Returns any OS error from [`TcpStream::local_addr`].
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.stream.local_addr()
    }

    /// Return the remote peer socket address of this connection.
    ///
    /// # Errors
    /// Returns any OS error from [`TcpStream::peer_addr`].
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.stream.peer_addr()
    }

    /// Set the `TCP_NODELAY` option (disables Nagle's algorithm when `true`).
    ///
    /// # Errors
    /// Returns any OS error from [`TcpStream::set_nodelay`].
    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.inner.stream.set_nodelay(nodelay)
    }

    /// Send a single length-prefixed frame containing `payload`.
    ///
    /// If a partial write error occurs mid-frame, the write half is marked corrupted so
    /// subsequent sends return [`SockWrapError::StreamCorrupted`].
    ///
    /// # Errors
    /// Returns [`SockWrapError::StreamCorrupted`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], or [`SockWrapError::Io`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, payload), fields(payload_len = payload.len()), err))]
    pub fn send_frame(&self, payload: &[u8]) -> Result<()> {
        let mut w_corrupted = self
            .inner
            .write_lock
            .lock()
            .map_err(|_| SockWrapError::LockPoisoned)?;
        if *w_corrupted {
            return Err(SockWrapError::StreamCorrupted);
        }
        let mut stream = &self.inner.stream;
        match write_frame_checked(&mut stream, payload, self.max_frame_size()) {
            Ok(()) => Ok(()),
            Err((err, corrupted)) => {
                if corrupted {
                    *w_corrupted = true;
                }
                Err(err)
            }
        }
    }

    /// Receive a single length-prefixed frame into a newly allocated `Vec<u8>`.
    ///
    /// An idle timeout before the first header byte is received leaves the stream aligned
    /// and recoverable. An oversized frame or mid-frame read error marks the connection
    /// corrupted so subsequent reads return [`SockWrapError::StreamCorrupted`].
    ///
    /// # Errors
    /// Returns [`SockWrapError::StreamCorrupted`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], or [`SockWrapError::Io`].
    pub fn recv_frame(&self) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        self.recv_frame_into(&mut buf)?;
        Ok(buf)
    }

    /// Receive a single length-prefixed frame into `buf`, reusing its allocation.
    ///
    /// Returns the number of payload bytes read.
    ///
    /// # Errors
    /// Returns [`SockWrapError::StreamCorrupted`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], or [`SockWrapError::Io`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, buf), err))]
    pub fn recv_frame_into(&self, buf: &mut Vec<u8>) -> Result<usize> {
        let mut state = self
            .inner
            .recv_state
            .lock()
            .map_err(|_| SockWrapError::LockPoisoned)?;
        if state.corrupted {
            return Err(SockWrapError::StreamCorrupted);
        }
        let mut stream = &self.inner.stream;
        match read_frame_into_checked(&mut stream, buf, self.max_frame_size()) {
            Ok(n) => Ok(n),
            Err((err, corrupted)) => {
                if corrupted {
                    state.corrupted = true;
                }
                Err(err)
            }
        }
    }

    /// Send `req` as a frame and wait for a single reply frame within `timeout`.
    ///
    /// Temporarily overrides the read timeout under the receive lock and restores the
    /// previously configured base timeout afterward.
    ///
    /// # Errors
    /// Returns [`SockWrapError::StreamCorrupted`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], or [`SockWrapError::Io`].
    pub fn request_reply(&self, req: &[u8], timeout: Duration) -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        self.request_reply_into(req, &mut buf, timeout)?;
        Ok(buf)
    }

    /// Send `req` as a frame and read a single reply frame into `reply_buf` within `timeout`,
    /// reusing `reply_buf`'s allocation.
    ///
    /// Returns the number of payload bytes read.
    ///
    /// # Errors
    /// Returns [`SockWrapError::StreamCorrupted`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], or [`SockWrapError::Io`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, req, reply_buf), fields(req_len = req.len()), err))]
    pub fn request_reply_into(
        &self,
        req: &[u8],
        reply_buf: &mut Vec<u8>,
        timeout: Duration,
    ) -> Result<usize> {
        let mut state = self
            .inner
            .recv_state
            .lock()
            .map_err(|_| SockWrapError::LockPoisoned)?;
        if state.corrupted {
            return Err(SockWrapError::StreamCorrupted);
        }

        // Validate and apply the temporary timeout BEFORE sending the request frame.
        self.inner.stream.set_read_timeout(Some(timeout))?;

        let write_res = match self.inner.write_lock.lock() {
            Ok(mut w_corrupted) => {
                if *w_corrupted {
                    Err(SockWrapError::StreamCorrupted)
                } else {
                    let mut stream = &self.inner.stream;
                    match write_frame_checked(&mut stream, req, self.max_frame_size()) {
                        Ok(()) => Ok(()),
                        Err((err, corrupted)) => {
                            if corrupted {
                                *w_corrupted = true;
                            }
                            Err(err)
                        }
                    }
                }
            }
            Err(_) => Err(SockWrapError::LockPoisoned),
        };
        if let Err(e) = write_res {
            let _ = self.inner.stream.set_read_timeout(state.base_timeout);
            return Err(e);
        }

        let mut stream = &self.inner.stream;
        let result = match read_frame_into_checked(&mut stream, reply_buf, self.max_frame_size()) {
            Ok(n) => Ok(n),
            Err((err, corrupted)) => {
                if corrupted {
                    state.corrupted = true;
                }
                Err(err)
            }
        };
        let _ = self.inner.stream.set_read_timeout(state.base_timeout);
        result
    }

    /// Set the read timeout and record it as the base timeout restored after
    /// [`request_reply`](Self::request_reply).
    ///
    /// # Errors
    /// Returns [`SockWrapError::LockPoisoned`] or [`SockWrapError::Io`] (e.g. `InvalidInput`
    /// if `dur` is `Some(Duration::ZERO)`).
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> Result<()> {
        let mut state = self
            .inner
            .recv_state
            .lock()
            .map_err(|_| SockWrapError::LockPoisoned)?;
        self.inner.stream.set_read_timeout(dur)?;
        state.base_timeout = dur;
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
    /// # Note
    /// When nonblocking mode (`O_NONBLOCK`) is enabled, read timeouts are ignored by the OS and
    /// [`request_reply`](Self::request_reply) returns `WouldBlock` immediately rather than waiting.
    ///
    /// # Errors
    /// Returns any OS error from [`TcpStream::set_nonblocking`].
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.stream.set_nonblocking(nonblocking)
    }

    /// Shut down the read, write, or both halves of this connection.
    ///
    /// # Errors
    /// Returns any OS error from [`TcpStream::shutdown`].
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

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it as a length-prefixed frame.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Postcard`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], or [`SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn send_postcard_with_buf<T: Serialize>(&self, msg: &T, buf: &mut [u8]) -> Result<()> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        self.send_frame(encoded)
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

    /// Receive a length-prefixed frame directly into a 16-byte aligned buffer (`AlignedVec`).
    ///
    /// Reusing `buf` across calls avoids heap allocations and enables zero-copy `rkyv` access.
    ///
    /// # Errors
    /// Returns [`SockWrapError::StreamCorrupted`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub fn recv_frame_aligned(&self, buf: &mut AlignedVec) -> Result<usize> {
        let mut state = self
            .inner
            .recv_state
            .lock()
            .map_err(|_| SockWrapError::LockPoisoned)?;
        if state.corrupted {
            return Err(SockWrapError::StreamCorrupted);
        }
        let mut stream = &self.inner.stream;
        match crate::stream::framing::read_frame_into_aligned_checked(
            &mut stream,
            buf,
            self.max_frame_size(),
        ) {
            Ok(n) => Ok(n),
            Err((err, corrupted)) => {
                if corrupted {
                    state.corrupted = true;
                }
                Err(err)
            }
        }
    }

    /// Receive a length-prefixed frame into `buf`, validate it with `bytecheck`, and borrow
    /// the archived representation `&Archived<T>` directly without copying or deserializing.
    ///
    /// # Errors
    /// Returns [`SockWrapError::StreamCorrupted`], [`SockWrapError::FrameTooLarge`],
    /// [`SockWrapError::LockPoisoned`], [`SockWrapError::Io`], or [`SockWrapError::Rkyv`].
    #[cfg(feature = "rkyv")]
    pub fn recv_rkyv_borrowed<'a, T>(&self, buf: &'a mut AlignedVec) -> Result<&'a Archived<T>>
    where
        T: Archive,
        Archived<T>: for<'b> CheckBytes<HighValidator<'b, RancorError>>,
    {
        let n = self.recv_frame_aligned(buf)?;
        crate::codec::rkyv_codec::access::<T>(&buf[..n])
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

impl AsFd for TcpStreamConn {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.stream.as_fd()
    }
}

impl AsRawFd for TcpStreamConn {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.stream.as_raw_fd()
    }
}
