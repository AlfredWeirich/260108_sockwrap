//! Framed TCP stream listener and connection wrappers.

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
use crate::stream::framing::{DEFAULT_MAX_FRAME_SIZE, read_frame, read_frame_into, write_frame};

#[derive(Debug)]
struct SharedTcpListener {
    listener: TcpListener,
    max_frame_size: AtomicUsize,
}

/// A TCP stream listener producing length-prefixed [`TcpStreamConn`] connections.
#[derive(Debug, Clone)]
pub struct TcpStreamListener {
    inner: Arc<SharedTcpListener>,
}

impl TcpStreamListener {
    /// Bind a TCP listener to `addr`.
    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        let listener = TcpListener::bind(addr)?;
        Ok(Self {
            inner: Arc::new(SharedTcpListener {
                listener,
                max_frame_size: AtomicUsize::new(DEFAULT_MAX_FRAME_SIZE),
            }),
        })
    }

    /// Configure the maximum frame size inherited by accepted connections.
    #[must_use]
    pub fn with_max_frame_size(self, max_bytes: usize) -> Self {
        self.inner
            .max_frame_size
            .store(max_bytes, Ordering::Relaxed);
        self
    }

    /// Return the local socket address this listener is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.listener.local_addr()
    }

    /// Move the listener into or out of nonblocking mode.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.listener.set_nonblocking(nonblocking)
    }

    /// Accept a new incoming TCP connection.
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

#[derive(Debug)]
struct SharedTcpConn {
    stream: TcpStream,
    write_lock: Mutex<()>,
    recv_state: Mutex<Option<Duration>>,
    max_frame_size: AtomicUsize,
}

/// A framed TCP connection supporting length-prefixed messages.
#[derive(Debug, Clone)]
pub struct TcpStreamConn {
    inner: Arc<SharedTcpConn>,
}

impl TcpStreamConn {
    /// Open a TCP connection to `addr`.
    pub fn connect<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        Ok(Self::from_std(stream, DEFAULT_MAX_FRAME_SIZE))
    }

    /// Open a TCP connection to `addr` with a connection timeout.
    pub fn connect_timeout(addr: &SocketAddr, timeout: Duration) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(addr, timeout)?;
        Ok(Self::from_std(stream, DEFAULT_MAX_FRAME_SIZE))
    }

    /// Wrap an existing `std::net::TcpStream` with the given max frame size.
    #[must_use]
    pub fn from_std(stream: TcpStream, max_frame_size: usize) -> Self {
        Self {
            inner: Arc::new(SharedTcpConn {
                stream,
                write_lock: Mutex::new(()),
                recv_state: Mutex::new(None),
                max_frame_size: AtomicUsize::new(max_frame_size),
            }),
        }
    }

    /// Configure the maximum frame size for this connection (builder style).
    #[must_use]
    pub fn with_max_frame_size(self, max_bytes: usize) -> Self {
        self.set_max_frame_size(max_bytes);
        self
    }

    /// Update the maximum frame size for this connection.
    pub fn set_max_frame_size(&self, max_bytes: usize) {
        self.inner
            .max_frame_size
            .store(max_bytes, Ordering::Relaxed);
    }

    /// Return the configured maximum frame size in bytes.
    #[must_use]
    pub fn max_frame_size(&self) -> usize {
        self.inner.max_frame_size.load(Ordering::Relaxed)
    }

    /// Return the local socket address of this connection.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.stream.local_addr()
    }

    /// Return the remote peer socket address of this connection.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.stream.peer_addr()
    }

    /// Set the `TCP_NODELAY` option on the underlying socket.
    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        self.inner.stream.set_nodelay(nodelay)
    }

    /// Send a single length-prefixed frame.
    pub fn send_frame(&self, payload: &[u8]) -> Result<()> {
        let _wguard = self
            .inner
            .write_lock
            .lock()
            .map_err(|_| SockWrapError::LockPoisoned)?;
        let mut stream = &self.inner.stream;
        write_frame(&mut stream, payload, self.max_frame_size())
    }

    /// Receive a single length-prefixed frame into a new `Vec<u8>`.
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
    pub fn recv_frame_into(&self, buf: &mut Vec<u8>) -> Result<usize> {
        let _rguard = self
            .inner
            .recv_state
            .lock()
            .map_err(|_| SockWrapError::LockPoisoned)?;
        let mut stream = &self.inner.stream;
        read_frame_into(&mut stream, buf, self.max_frame_size())
    }

    /// Send a request frame and wait for a single reply frame within `timeout`.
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

    /// Set the read timeout and store it as the base timeout for restoration.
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
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.stream.set_write_timeout(dur)
    }

    /// Move the underlying stream into or out of nonblocking mode.
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.stream.set_nonblocking(nonblocking)
    }

    /// Shut down the read, write, or both halves of this connection.
    pub fn shutdown(&self, how: Shutdown) -> io::Result<()> {
        self.inner.stream.shutdown(how)
    }

    /// Serialize `msg` with `postcard` and send it as a frame.
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize>(&self, msg: &T) -> Result<()> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        self.send_frame(&bytes)
    }

    /// Receive a frame and deserialize it with `postcard`.
    #[cfg(feature = "postcard")]
    pub fn recv_postcard<T: DeserializeOwned>(&self) -> Result<T> {
        let bytes = self.recv_frame()?;
        crate::codec::postcard_codec::from_bytes(&bytes)
    }

    /// Send a `postcard`-encoded request frame and decode the reply frame within `timeout`.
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

    /// Serialize `msg` with `rkyv` and send it as a frame.
    #[cfg(feature = "rkyv")]
    pub fn send_rkyv<T>(&self, msg: &T) -> Result<()>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        self.send_frame(&bytes)
    }

    /// Receive a frame and deserialize it with `rkyv`.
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
