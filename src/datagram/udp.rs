//! UDP datagram wrappers (IPv4 & IPv6) with serialized receives and timeout-safe request/reply.
//!
//! Both [`UdpServer`] and [`UdpClient`] wrap an [`Arc`]-shared [`UdpSocket`] with an internal
//! receive mutex that serializes `recv_from` / `request_reply` calls and keeps the base read
//! timeout consistent across temporary overrides.

use std::io::{self, ErrorKind};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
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

#[derive(Debug)]
struct SharedUdpState {
    sock: UdpSocket,
    nonblocking: AtomicBool,
    recv_state: Mutex<Option<Duration>>,
}

impl SharedUdpState {
    fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Arc<Self>> {
        let sock = UdpSocket::bind(addr)?;
        Ok(Arc::new(Self {
            sock,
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

    fn request_reply<A: ToSocketAddrs>(
        &self,
        addr: A,
        req: &[u8],
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<(usize, SocketAddr)> {
        // Resolve destination before acquiring `recv_state` to avoid blocking DNS under lock.
        let target = addr.to_socket_addrs()?.next().ok_or_else(|| {
            io::Error::new(
                ErrorKind::InvalidInput,
                "could not resolve destination socket address",
            )
        })?;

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

        if let Err(e) = self.sock.send_to(req, target) {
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
                    let matches_target = peer == target
                        || (target.ip().is_unspecified() && peer.port() == target.port());
                    if matches_target {
                        break Ok((n, peer));
                    }
                    // Ignore datagrams from unexpected peers until deadline.
                }
                Err(e) => break Err(e),
            }
        };

        let _ = self.sock.set_read_timeout(*base);
        result
    }
}

/// A thread-safe UDP datagram server bound to an IPv4 or IPv6 address.
///
/// Cloning is cheap (`Arc`-backed) and shares the same underlying socket and receive lock.
#[derive(Debug, Clone)]
pub struct UdpServer {
    inner: Arc<SharedUdpState>,
}

impl UdpServer {
    /// Bind a UDP server socket to `addr` (e.g. `"127.0.0.1:9000"` or `"[::1]:0"`).
    ///
    /// # Errors
    /// Returns any I/O error from [`UdpSocket::bind`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(addr), err))]
    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        Ok(Self {
            inner: SharedUdpState::bind(addr)?,
        })
    }

    /// Return the local socket address this server is bound to (useful when binding port `0`).
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::local_addr`].
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.sock.local_addr()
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

    /// Send a datagram containing `data` to `addr`.
    ///
    /// # Errors
    /// Returns any I/O error from [`UdpSocket::send_to`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, data, addr), fields(len = data.len()), err))]
    pub fn send_to<A: ToSocketAddrs>(&self, data: &[u8], addr: A) -> io::Result<usize> {
        self.inner.sock.send_to(data, addr)
    }

    /// Reply directly to a peer address obtained from [`recv_from`](Self::recv_from).
    ///
    /// # Errors
    /// Returns any I/O error from [`UdpSocket::send_to`].
    pub fn reply(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        self.inner.sock.send_to(data, peer)
    }

    /// Set the socket read timeout. Passing `None` restores blocking reads.
    ///
    /// # Errors
    /// Returns `InvalidInput` if `dur` is `Some(Duration::ZERO)`, or any OS error.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(dur)
    }

    /// Set the socket write timeout.
    ///
    /// # Errors
    /// Returns `InvalidInput` if `dur` is `Some(Duration::ZERO)`, or any OS error.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_write_timeout(dur)
    }

    /// Move the underlying socket into or out of nonblocking mode.
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::set_nonblocking`].
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.set_nonblocking(nonblocking)
    }

    /// Serialize `msg` with `postcard` and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize, A: ToSocketAddrs>(&self, msg: &T, addr: A) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, addr)?)
    }

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn send_postcard_with_buf<T: Serialize, A: ToSocketAddrs>(
        &self,
        msg: &T,
        buf: &mut [u8],
        addr: A,
    ) -> Result<usize> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        Ok(self.send_to(encoded, addr)?)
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

    /// Serialize `msg` with `postcard` and reply to `peer`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn reply_postcard<T: Serialize>(&self, msg: &T, peer: SocketAddr) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.reply(&bytes, peer)?)
    }

    /// Serialize `msg` with `rkyv` and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub fn send_rkyv<T, A: ToSocketAddrs>(&self, msg: &T, addr: A) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, addr)?)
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

    /// Serialize `msg` with `rkyv` and reply to `peer`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub fn reply_rkyv<T>(&self, msg: &T, peer: SocketAddr) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.reply(&bytes, peer)?)
    }
}

impl AsFd for UdpServer {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.sock.as_fd()
    }
}

impl AsRawFd for UdpServer {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.sock.as_raw_fd()
    }
}

/// A thread-safe UDP datagram client supporting serialized request/reply semantics.
///
/// Cloning is cheap (`Arc`-backed) and shares the same underlying socket and receive lock.
#[derive(Debug, Clone)]
pub struct UdpClient {
    inner: Arc<SharedUdpState>,
}

impl UdpClient {
    /// Bind a UDP client socket to an explicit local `addr`.
    ///
    /// # Errors
    /// Returns any I/O error from [`UdpSocket::bind`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(addr), err))]
    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        Ok(Self {
            inner: SharedUdpState::bind(addr)?,
        })
    }

    /// Bind an ephemeral IPv4 UDP client socket on `0.0.0.0:0`.
    ///
    /// # Errors
    /// Returns any I/O error from [`UdpSocket::bind`].
    pub fn bind_ephemeral() -> io::Result<Self> {
        Self::bind("0.0.0.0:0")
    }

    /// Bind an ephemeral IPv6 UDP client socket on `[::]:0`.
    ///
    /// # Errors
    /// Returns any I/O error from [`UdpSocket::bind`].
    pub fn bind_ephemeral_v6() -> io::Result<Self> {
        Self::bind("[::]:0")
    }

    /// Return the local socket address this client is bound to.
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::local_addr`].
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.sock.local_addr()
    }

    /// Send a datagram containing `data` to `addr`.
    ///
    /// # Errors
    /// Returns any I/O error from [`UdpSocket::send_to`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, data, addr), fields(len = data.len()), err))]
    pub fn send_to<A: ToSocketAddrs>(&self, data: &[u8], addr: A) -> io::Result<usize> {
        self.inner.sock.send_to(data, addr)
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

    /// Send `req` to `addr` and wait for a single reply within `timeout`.
    ///
    /// Temporarily overrides the socket read timeout under the receive lock and restores
    /// the previously configured base timeout afterward.
    ///
    /// # Errors
    /// Returns an I/O error on send failure, zero timeout, receive timeout, or poisoned lock.
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, addr, req, reply_buf), fields(req_len = req.len()), err))]
    pub fn request_reply<A: ToSocketAddrs>(
        &self,
        addr: A,
        req: &[u8],
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<(usize, SocketAddr)> {
        self.inner.request_reply(addr, req, reply_buf, timeout)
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
    /// Returns `InvalidInput` if `dur` is `Some(Duration::ZERO)`, or any OS error.
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(dur)
    }

    /// Set the socket write timeout.
    ///
    /// # Errors
    /// Returns `InvalidInput` if `dur` is `Some(Duration::ZERO)`, or any OS error.
    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_write_timeout(dur)
    }

    /// Move the underlying socket into or out of nonblocking mode.
    ///
    /// # Note
    /// When nonblocking mode (`O_NONBLOCK`) is enabled, read timeouts are ignored by the OS and
    /// [`request_reply`](Self::request_reply) returns `WouldBlock` immediately rather than waiting.
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::set_nonblocking`].
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.set_nonblocking(nonblocking)
    }

    /// Serialize `msg` with `postcard` and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize, A: ToSocketAddrs>(&self, msg: &T, addr: A) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, addr)?)
    }

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn send_postcard_with_buf<T: Serialize, A: ToSocketAddrs>(
        &self,
        msg: &T,
        buf: &mut [u8],
        addr: A,
    ) -> Result<usize> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        Ok(self.send_to(encoded, addr)?)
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

    /// Send a `postcard`-encoded request to `addr` and decode the reply within `timeout`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub fn request_reply_postcard<Req, Resp, A>(
        &self,
        addr: A,
        req: &Req,
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> Result<(Resp, SocketAddr)>
    where
        Req: Serialize,
        Resp: DeserializeOwned,
        A: ToSocketAddrs,
    {
        let req_bytes = crate::codec::postcard_codec::to_vec(req)?;
        let (n, peer) = self.request_reply(addr, &req_bytes, reply_buf, timeout)?;
        let resp = crate::codec::postcard_codec::from_bytes(&reply_buf[..n])?;
        Ok((resp, peer))
    }

    /// Serialize `msg` with `rkyv` and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub fn send_rkyv<T, A: ToSocketAddrs>(&self, msg: &T, addr: A) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, addr)?)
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

    /// Send an `rkyv`-encoded request to `addr` and decode the reply within `timeout`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub fn request_reply_rkyv<Req, Resp, A>(
        &self,
        addr: A,
        req: &Req,
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> Result<(Resp, SocketAddr)>
    where
        Req: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
        Resp: Archive,
        Archived<Resp>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + RkyvDeserialize<Resp, HighDeserializer<RancorError>>,
        A: ToSocketAddrs,
    {
        let req_bytes = crate::codec::rkyv_codec::to_bytes(req)?;
        let (n, peer) = self.request_reply(addr, &req_bytes, reply_buf, timeout)?;
        let resp = crate::codec::rkyv_codec::from_bytes(&reply_buf[..n])?;
        Ok((resp, peer))
    }
}

impl AsFd for UdpClient {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.sock.as_fd()
    }
}

impl AsRawFd for UdpClient {
    fn as_raw_fd(&self) -> RawFd {
        self.inner.sock.as_raw_fd()
    }
}
