//! UDP datagram socket wrappers with thread-safe receive serialization and request/reply.

use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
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

#[derive(Debug)]
struct SharedUdpState {
    sock: UdpSocket,
    recv_state: Mutex<Option<Duration>>,
}

impl SharedUdpState {
    fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Arc<Self>> {
        let sock = UdpSocket::bind(addr)?;
        Ok(Arc::new(Self {
            sock,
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

    fn request_reply<A: ToSocketAddrs>(
        &self,
        addr: A,
        req: &[u8],
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<(usize, SocketAddr)> {
        let base = self
            .recv_state
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;

        self.sock.send_to(req, addr)?;
        self.sock.set_read_timeout(Some(timeout))?;
        let result = self.sock.recv_from(reply_buf);

        let _ = self.sock.set_read_timeout(*base);
        result
    }
}

/// A UDP datagram server bound to an IPv4 or IPv6 socket address.
#[derive(Debug, Clone)]
pub struct UdpServer {
    inner: Arc<SharedUdpState>,
}

impl UdpServer {
    /// Bind a UDP server socket to `addr`.
    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        Ok(Self {
            inner: SharedUdpState::bind(addr)?,
        })
    }

    /// Return the local socket address this server is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.sock.local_addr()
    }

    /// Receive a single datagram into `buf`, returning byte count and sender address.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf)
    }

    /// Send a datagram to `addr`.
    pub fn send_to<A: ToSocketAddrs>(&self, data: &[u8], addr: A) -> io::Result<usize> {
        self.inner.sock.send_to(data, addr)
    }

    /// Reply to a specific peer address.
    pub fn reply(&self, data: &[u8], peer: SocketAddr) -> io::Result<usize> {
        self.inner.sock.send_to(data, peer)
    }

    /// Set the socket read timeout. Passing `None` clears the timeout.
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

    /// Serialize `msg` with `postcard` and send it to `addr`.
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize, A: ToSocketAddrs>(&self, msg: &T, addr: A) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, addr)?)
    }

    /// Receive a datagram into `buf` and deserialize it with `postcard`.
    #[cfg(feature = "postcard")]
    pub fn recv_postcard<T: DeserializeOwned>(&self, buf: &mut [u8]) -> Result<(T, SocketAddr)> {
        let (n, peer) = self.recv_from(buf)?;
        let msg = crate::codec::postcard_codec::from_bytes(&buf[..n])?;
        Ok((msg, peer))
    }

    /// Serialize `msg` with `postcard` and reply to `peer`.
    #[cfg(feature = "postcard")]
    pub fn reply_postcard<T: Serialize>(&self, msg: &T, peer: SocketAddr) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.reply(&bytes, peer)?)
    }

    /// Serialize `msg` with `rkyv` and send it to `addr`.
    #[cfg(feature = "rkyv")]
    pub fn send_rkyv<T, A: ToSocketAddrs>(&self, msg: &T, addr: A) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, addr)?)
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

    /// Serialize `msg` with `rkyv` and reply to `peer`.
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

/// A UDP datagram client supporting serialized request/reply semantics.
#[derive(Debug, Clone)]
pub struct UdpClient {
    inner: Arc<SharedUdpState>,
}

impl UdpClient {
    /// Bind a UDP client socket to `addr`.
    pub fn bind<A: ToSocketAddrs>(addr: A) -> io::Result<Self> {
        Ok(Self {
            inner: SharedUdpState::bind(addr)?,
        })
    }

    /// Bind an ephemeral IPv4 UDP client socket (`0.0.0.0:0`).
    pub fn bind_ephemeral() -> io::Result<Self> {
        Self::bind("0.0.0.0:0")
    }

    /// Bind an ephemeral IPv6 UDP client socket (`[::]:0`).
    pub fn bind_ephemeral_v6() -> io::Result<Self> {
        Self::bind("[::]:0")
    }

    /// Return the local socket address this client is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.sock.local_addr()
    }

    /// Send a datagram to `addr`.
    pub fn send_to<A: ToSocketAddrs>(&self, data: &[u8], addr: A) -> io::Result<usize> {
        self.inner.sock.send_to(data, addr)
    }

    /// Receive a datagram into `buf`, returning byte count and sender address.
    pub fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.inner.recv_from(buf)
    }

    /// Send `req` to `addr` and wait for a single reply up to `timeout`.
    pub fn request_reply<A: ToSocketAddrs>(
        &self,
        addr: A,
        req: &[u8],
        reply_buf: &mut [u8],
        timeout: Duration,
    ) -> io::Result<(usize, SocketAddr)> {
        self.inner.request_reply(addr, req, reply_buf, timeout)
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

    /// Serialize `msg` with `postcard` and send it to `addr`.
    #[cfg(feature = "postcard")]
    pub fn send_postcard<T: Serialize, A: ToSocketAddrs>(&self, msg: &T, addr: A) -> Result<usize> {
        let bytes = crate::codec::postcard_codec::to_vec(msg)?;
        Ok(self.send_to(&bytes, addr)?)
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
    #[cfg(feature = "rkyv")]
    pub fn send_rkyv<T, A: ToSocketAddrs>(&self, msg: &T, addr: A) -> Result<usize>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        Ok(self.send_to(&bytes, addr)?)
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
