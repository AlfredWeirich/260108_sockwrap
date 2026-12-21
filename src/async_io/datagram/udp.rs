//! Asynchronous UDP datagram wrappers (IPv4 & IPv6) with serialized receives and
//! peer-verified, timeout-safe `request_reply`.

use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{ToSocketAddrs, UdpSocket, lookup_host};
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
#[cfg(any(feature = "postcard", feature = "rkyv"))]
use crate::error::Result;

#[derive(Debug)]
struct SharedAsyncUdpState {
    sock: UdpSocket,
    recv_lock: Mutex<()>,
}

impl SharedAsyncUdpState {
    async fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Arc<Self>> {
        let sock = UdpSocket::bind(addr).await?;
        Ok(Arc::new(Self {
            sock,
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

    async fn request_reply<A: ToSocketAddrs>(
        &self,
        addr: A,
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

        // Resolve destination asynchronously BEFORE acquiring `recv_lock`.
        let target = lookup_host(addr).await?.next().ok_or_else(|| {
            io::Error::new(
                ErrorKind::InvalidInput,
                "could not resolve destination socket address",
            )
        })?;

        let _guard = self.recv_lock.lock().await;

        // Discard any stale datagrams queued before sending our request.
        self.drain_pending_locked()?;

        let deadline = Instant::now() + timeout;
        tokio_timeout(timeout, self.sock.send_to(req, target))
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

            let matches_target = peer == target
                || (target.ip().is_unspecified() && peer.port() == target.port());
            if matches_target {
                return Ok((n, peer));
            }
            // Ignore datagrams from unexpected peers until deadline.
        }
    }
}

/// An asynchronous UDP datagram server bound to an IPv4 or IPv6 address.
///
/// Cloning is cheap (`Arc`-backed) and shares the same underlying [`UdpSocket`]
/// and receive lock across Tokio tasks.
#[derive(Debug, Clone)]
pub struct AsyncUdpServer {
    inner: Arc<SharedAsyncUdpState>,
}

impl AsyncUdpServer {
    /// Bind an asynchronous UDP server socket to `addr` (e.g. `"127.0.0.1:9000"` or `"[::1]:0"`).
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::bind`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(addr), err))]
    pub async fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        Ok(Self {
            inner: SharedAsyncUdpState::bind(addr).await?,
        })
    }

    /// Return the local socket address this server is bound to.
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::local_addr`].
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.sock.local_addr()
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
    /// Returns any OS error from [`UdpSocket::recv_from`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, buf), err))]
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }

    /// Receive a single datagram into `buf`, or return `Ok(None)` as soon as `cancel` completes.
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::recv_from`].
    pub async fn recv_from_until<F: Future>(
        &self,
        buf: &mut [u8],
        cancel: F,
    ) -> io::Result<Option<(usize, SocketAddr)>> {
        select_cancel(cancel, self.recv_from(buf)).await
    }

    /// Send a datagram containing `data` to `addr`.
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::send_to`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, data, addr), fields(len = data.len()), err))]
    pub async fn send_to<A: ToSocketAddrs>(&self, data: &[u8], addr: A) -> io::Result<usize> {
        self.inner.sock.send_to(data, addr).await
    }

    /// Reply directly to a peer address obtained from [`recv_from`](Self::recv_from).
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::send_to`].
    pub async fn reply(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        self.inner.sock.send_to(data, peer).await
    }

    /// Serialize `msg` with `postcard` and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard<T: Serialize, A: ToSocketAddrs>(
        &self,
        msg: &T,
        addr: A,
    ) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, addr).await?)
    }

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard_with_buf<T: Serialize, A: ToSocketAddrs>(
        &self,
        msg: &T,
        buf: &mut [u8],
        addr: A,
    ) -> Result<usize> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        Ok(self.send_to(encoded, addr).await?)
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

    /// Serialize `msg` with `postcard` and reply to `peer`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn reply_postcard<T: Serialize>(&self, msg: &T, peer: SocketAddr) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.reply(&bytes, peer).await?)
    }

    /// Serialize `msg` with `rkyv` and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn send_rkyv<T, A: ToSocketAddrs>(&self, msg: &T, addr: A) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, addr).await?)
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

    /// Serialize `msg` with `rkyv` and reply to `peer`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn reply_rkyv<T>(&self, msg: &T, peer: SocketAddr) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.reply(&bytes, peer).await?)
    }
}

/// An asynchronous UDP datagram client supporting serialized, peer-verified `request_reply`.
///
/// Cloning is cheap (`Arc`-backed) and shares the same underlying socket and receive lock.
#[derive(Debug, Clone)]
pub struct AsyncUdpClient {
    inner: Arc<SharedAsyncUdpState>,
}

impl AsyncUdpClient {
    /// Bind an asynchronous UDP client socket to an explicit local `addr`.
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::bind`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(addr), err))]
    pub async fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        Ok(Self {
            inner: SharedAsyncUdpState::bind(addr).await?,
        })
    }

    /// Bind an ephemeral IPv4 UDP client socket on `0.0.0.0:0`.
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::bind`].
    pub async fn bind_ephemeral() -> io::Result<Self> {
        Self::bind("0.0.0.0:0").await
    }

    /// Bind an ephemeral IPv6 UDP client socket on `[::]:0`.
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::bind`].
    pub async fn bind_ephemeral_v6() -> io::Result<Self> {
        Self::bind("[::]:0").await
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
    /// Returns any OS error from [`UdpSocket::send_to`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, data, addr), fields(len = data.len()), err))]
    pub async fn send_to<A: ToSocketAddrs>(&self, data: &[u8], addr: A) -> io::Result<usize> {
        self.inner.sock.send_to(data, addr).await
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
    /// Returns any OS error from [`UdpSocket::recv_from`].
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, buf), err))]
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf).await
    }

    /// Receive a single datagram into `buf`, or return `Ok(None)` as soon as `cancel` completes.
    ///
    /// # Errors
    /// Returns any OS error from [`UdpSocket::recv_from`].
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
    /// Returns any OS error from [`UdpSocket::try_recv_from`].
    pub async fn drain_pending(&self) -> io::Result<usize> {
        self.inner.drain_pending().await
    }

    /// Send `req` to `addr` and wait for a reply from the resolved target within `timeout`.
    ///
    /// Before sending, any stale queued datagrams are drained via nonblocking `try_recv_from`.
    /// Incoming packets from unexpected peers are ignored until `timeout` elapses.
    ///
    /// # Errors
    /// - `InvalidInput` if `timeout` is zero or `addr` cannot be resolved.
    /// - `TimedOut` if the deadline elapses before a reply from `addr` arrives.
    /// - Any OS error from sending or receiving.
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, addr, req, reply_buf), fields(len = req.len()), err))]
    pub async fn request_reply<A: ToSocketAddrs>(
        &self,
        addr: A,
        req: &[u8],
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<(usize, SocketAddr)> {
        self.inner.request_reply(addr, req, reply_buf, timeout).await
    }

    /// Serialize `msg` with `postcard` and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard<T: Serialize, A: ToSocketAddrs>(
        &self,
        msg: &T,
        addr: A,
    ) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, addr).await?)
    }

    /// Serialize `msg` into caller-provided `buf` with `postcard` (zero heap allocation)
    /// and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard_with_buf<T: Serialize, A: ToSocketAddrs>(
        &self,
        msg: &T,
        buf: &mut [u8],
        addr: A,
    ) -> Result<usize> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        Ok(self.send_to(encoded, addr).await?)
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

    /// Send a `postcard`-encoded request to `addr` and decode the reply within `timeout`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn request_reply_postcard<Req, Resp, A>(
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
        let (n, peer) = self
            .request_reply(addr, &req_bytes, reply_buf, timeout)
            .await?;
        let resp = crate::codec::postcard_codec::from_bytes(&reply_buf[..n])?;
        Ok((resp, peer))
    }

    /// Serialize `msg` with `rkyv` and send it to `addr`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn send_rkyv<T, A: ToSocketAddrs>(&self, msg: &T, addr: A) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, addr).await?)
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

    /// Send an `rkyv`-encoded request to `addr` and decode the reply within `timeout`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] or [`crate::SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn request_reply_rkyv<Req, Resp, A>(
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
        let (n, peer) = self
            .request_reply(addr, &req_bytes, reply_buf, timeout)
            .await?;
        let resp = crate::codec::rkyv_codec::from_bytes(&reply_buf[..n])?;
        Ok((resp, peer))
    }
}
