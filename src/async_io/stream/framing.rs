//! Cancel-safe asynchronous binary framing (`u32` big-endian length + payload).
//!
//! # Cancel-Safety Guarantees
//! - [`AsyncFrameReader::recv_frame`] stores all bytes read from the kernel in an internal
//!   [`BytesMut`] buffer across `.await` points. Dropping the future mid-header or mid-payload
//!   inside `tokio::select!` or `tokio::time::timeout` never loses bytes and never
//!   desynchronizes the stream.
//! - [`AsyncFrameWriter::send_frame`] writes header + payload via vectored I/O (`poll_write_vectored`)
//!   with zero extra heap allocations. An internal RAII drop guard marks the writer corrupted
//!   if a future is cancelled or fails *after* writing partial bytes to the wire.

use std::future::{Future, poll_fn};
use std::io::{self, ErrorKind, IoSlice};
use std::pin::Pin;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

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
use crate::error::{Result, SockWrapError};

/// Initial capacity reserved for the internal [`BytesMut`] read buffer.
const INITIAL_READ_BUF_CAP: usize = 4096;

/// Cancel-safe, lock-free asynchronous frame reader over any [`AsyncRead`] stream half.
///
/// Obtained directly via [`AsyncFrameReader::new`] or by splitting an async connection
/// (`into_split()`). Designed for direct use in `tokio::select!` loops (for example,
/// alongside `otp-actor`'s `ActorScope::cancelled()`).
#[derive(Debug)]
pub struct AsyncFrameReader<R> {
    reader: R,
    buf: BytesMut,
    max_frame_size: usize,
    corrupted: bool,
}

impl<R> AsyncFrameReader<R> {
    /// Wrap `reader` with a persistent read buffer and `max_frame_size` upper bound.
    #[must_use]
    pub fn new(reader: R, max_frame_size: usize) -> Self {
        Self {
            reader,
            buf: BytesMut::with_capacity(INITIAL_READ_BUF_CAP),
            max_frame_size,
            corrupted: false,
        }
    }

    /// Update the maximum accepted frame payload size in bytes.
    pub fn set_max_frame_size(&mut self, max_bytes: usize) {
        self.max_frame_size = max_bytes;
    }

    /// Return the configured maximum frame payload size in bytes.
    #[must_use]
    pub fn max_frame_size(&self) -> usize {
        self.max_frame_size
    }

    /// Return `true` if a protocol error (oversized frame or truncated frame at EOF)
    /// has permanently desynchronized this reader.
    #[must_use]
    pub fn is_corrupted(&self) -> bool {
        self.corrupted
    }

    /// Borrow the underlying async reader.
    #[must_use]
    pub fn get_ref(&self) -> &R {
        &self.reader
    }

    /// Consume this wrapper and return the underlying reader.
    #[must_use]
    pub fn into_inner(self) -> R {
        self.reader
    }
}

impl<R: AsyncRead + Unpin> AsyncFrameReader<R> {
    /// Receive a single length-prefixed frame as a zero-copy [`Bytes`] buffer.
    ///
    /// # Cancel-Safety
    /// This method is **100% cancel-safe**. If the returned future is dropped inside
    /// `tokio::select!` or `tokio::time::timeout` before a full frame arrives, all bytes
    /// already read remain buffered inside `self` and will be resumed cleanly by the next
    /// `recv_frame().await` call.
    ///
    /// # Errors
    /// - [`SockWrapError::StreamCorrupted`] if a prior protocol violation corrupted framing.
    /// - [`SockWrapError::FrameTooLarge`] if the declared length exceeds `max_frame_size`.
    /// - [`SockWrapError::Io`] on peer close (`UnexpectedEof`) or OS read errors.
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self), err))]
    pub async fn recv_frame(&mut self) -> Result<Bytes> {
        self.recv_frame_with_limit(self.max_frame_size).await
    }

    /// Receive a single frame or return `Ok(None)` as soon as `cancel` completes.
    ///
    /// Because [`recv_frame`](Self::recv_frame) is cancel-safe, cancelling mid-frame never
    /// loses bytes or desynchronizes the stream.
    ///
    /// # Errors
    /// Returns any error from [`recv_frame`](Self::recv_frame).
    pub async fn recv_frame_until<F: Future>(&mut self, cancel: F) -> Result<Option<Bytes>> {
        select_cancel(cancel, self.recv_frame()).await
    }

    /// Receive a frame and deserialize it as `T` using `postcard`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Postcard`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn recv_postcard<T: DeserializeOwned>(&mut self) -> Result<T> {
        let bytes = self.recv_frame().await?;
        crate::codec::postcard_codec::from_bytes(&bytes)
    }

    /// Receive a frame and copy it into a 16-byte aligned [`AlignedVec`], returning byte length.
    ///
    /// Reusing `buf` across calls avoids repeated heap allocations and enables zero-copy
    /// `rkyv` access via [`recv_rkyv_borrowed`](Self::recv_rkyv_borrowed).
    ///
    /// # Errors
    /// Returns [`SockWrapError::StreamCorrupted`], [`SockWrapError::FrameTooLarge`],
    /// or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn recv_frame_aligned(&mut self, buf: &mut AlignedVec) -> Result<usize> {
        let frame = self.recv_frame().await?;
        buf.clear();
        buf.extend_from_slice(&frame);
        Ok(frame.len())
    }

    /// Receive a frame into `buf`, validate it with `bytecheck`, and borrow `&Archived<T>`
    /// directly without deserializing into an owned `T`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Rkyv`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn recv_rkyv_borrowed<'a, T>(&mut self, buf: &'a mut AlignedVec) -> Result<&'a Archived<T>>
    where
        T: Archive,
        Archived<T>: 'a + for<'b> CheckBytes<HighValidator<'b, RancorError>>,
    {
        let n = self.recv_frame_aligned(buf).await?;
        crate::codec::rkyv_codec::access::<T>(&buf[..n])
    }

    /// Receive a frame, validate it with `bytecheck`, and deserialize `T` using `rkyv`.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Rkyv`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn recv_rkyv<T>(&mut self) -> Result<T>
    where
        T: Archive,
        Archived<T>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + RkyvDeserialize<T, HighDeserializer<RancorError>>,
    {
        let bytes = self.recv_frame().await?;
        crate::codec::rkyv_codec::from_bytes(&bytes)
    }

    /// Receive a single frame enforcing an explicit per-call `max_frame_size` limit.
    pub(crate) async fn recv_frame_with_limit(&mut self, max_frame_size: usize) -> Result<Bytes> {
        if self.corrupted {
            return Err(SockWrapError::StreamCorrupted);
        }

        loop {
            if self.buf.len() >= 4 {
                let len =
                    u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]])
                        as usize;

                if len > max_frame_size {
                    self.corrupted = true;
                    return Err(SockWrapError::FrameTooLarge {
                        len,
                        max: max_frame_size,
                    });
                }

                let total = 4usize.checked_add(len).ok_or_else(|| {
                    self.corrupted = true;
                    SockWrapError::FrameTooLarge {
                        len,
                        max: max_frame_size,
                    }
                })?;

                if self.buf.len() >= total {
                    self.buf.advance(4);
                    return Ok(self.buf.split_to(len).freeze());
                }

                // Reserve exact headroom for the remainder of the frame.
                self.buf.reserve(total - self.buf.len());
            } else if self.buf.capacity() - self.buf.len() < 4 {
                self.buf.reserve(INITIAL_READ_BUF_CAP);
            }

            let n = self.reader.read_buf(&mut self.buf).await?;
            if n == 0 {
                if !self.buf.is_empty() {
                    self.corrupted = true;
                }
                return Err(SockWrapError::Io(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "peer closed connection",
                )));
            }
        }
    }
}

/// Drop guard that marks `AsyncFrameWriter` corrupted if a write future is dropped
/// or returns an error *after* at least one byte of a frame was already written.
struct WriteCorruptionGuard<'a> {
    corrupted: &'a mut bool,
    started: bool,
}

impl Drop for WriteCorruptionGuard<'_> {
    fn drop(&mut self) {
        if self.started {
            *self.corrupted = true;
        }
    }
}

/// Lock-free asynchronous frame writer over any [`AsyncWrite`] stream half.
///
/// Uses vectored I/O (`poll_write_vectored`) to coalesce the 4-byte length header and
/// payload without intermediate heap allocations.
#[derive(Debug)]
pub struct AsyncFrameWriter<W> {
    writer: W,
    max_frame_size: usize,
    corrupted: bool,
}

impl<W> AsyncFrameWriter<W> {
    /// Wrap `writer` with the given `max_frame_size` upper bound.
    #[must_use]
    pub fn new(writer: W, max_frame_size: usize) -> Self {
        Self {
            writer,
            max_frame_size,
            corrupted: false,
        }
    }

    /// Update the maximum outgoing frame payload size in bytes.
    pub fn set_max_frame_size(&mut self, max_bytes: usize) {
        self.max_frame_size = max_bytes;
    }

    /// Return the configured maximum outgoing frame payload size in bytes.
    #[must_use]
    pub fn max_frame_size(&self) -> usize {
        self.max_frame_size
    }

    /// Return `true` if a partial write error or mid-write cancellation desynchronized
    /// outgoing framing on this writer.
    #[must_use]
    pub fn is_corrupted(&self) -> bool {
        self.corrupted
    }

    /// Borrow the underlying async writer.
    #[must_use]
    pub fn get_ref(&self) -> &W {
        &self.writer
    }

    /// Consume this wrapper and return the underlying writer.
    #[must_use]
    pub fn into_inner(self) -> W {
        self.writer
    }
}

impl<W: AsyncWrite + Unpin> AsyncFrameWriter<W> {
    /// Send a single length-prefixed frame using vectored async I/O and flush.
    ///
    /// # Cancellation Behavior
    /// If the returned future is cancelled *before* any byte is written, the writer stays
    /// healthy. If cancelled *after* partial bytes were written, the writer is deterministically
    /// marked corrupted so subsequent sends fail fast with [`SockWrapError::StreamCorrupted`].
    ///
    /// # Errors
    /// - [`SockWrapError::StreamCorrupted`] if a prior partial write desynchronized the stream.
    /// - [`SockWrapError::FrameTooLarge`] if `payload.len()` exceeds `max_frame_size` or `u32::MAX`.
    /// - [`SockWrapError::Io`] on OS write or flush errors.
    #[cfg_attr(feature = "tracing", tracing::instrument(skip(self, payload), fields(len = payload.len()), err))]
    pub async fn send_frame(&mut self, payload: &[u8]) -> Result<()> {
        self.send_frame_with_limit(payload, self.max_frame_size)
            .await
    }

    /// Serialize `msg` with `postcard` and send it as a length-prefixed frame.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Postcard`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "postcard")]
    pub async fn send_postcard<T: Serialize>(&mut self, msg: &T) -> Result<()> {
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
    pub async fn send_postcard_with_buf<T: Serialize>(
        &mut self,
        msg: &T,
        buf: &mut [u8],
    ) -> Result<()> {
        let encoded = crate::codec::postcard_codec::to_slice(msg, buf)?;
        self.send_frame(encoded).await
    }

    /// Serialize `msg` with `rkyv` and send it as a length-prefixed frame.
    ///
    /// # Errors
    /// Returns [`SockWrapError::Rkyv`], [`SockWrapError::StreamCorrupted`],
    /// [`SockWrapError::FrameTooLarge`], or [`SockWrapError::Io`].
    #[cfg(feature = "rkyv")]
    pub async fn send_rkyv<T>(&mut self, msg: &T) -> Result<()>
    where
        T: for<'a> RkyvSerialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        let bytes = crate::codec::rkyv_codec::to_bytes(msg)?;
        self.send_frame(&bytes).await
    }

    /// Send a single frame enforcing an explicit per-call `max_frame_size` limit.
    pub(crate) async fn send_frame_with_limit(
        &mut self,
        payload: &[u8],
        max_frame_size: usize,
    ) -> Result<()> {
        if self.corrupted {
            return Err(SockWrapError::StreamCorrupted);
        }

        let effective_max = max_frame_size.min(u32::MAX as usize);
        if payload.len() > effective_max {
            return Err(SockWrapError::FrameTooLarge {
                len: payload.len(),
                max: effective_max,
            });
        }

        let len_be = (payload.len() as u32).to_be_bytes();
        let total = len_be.len() + payload.len();
        let mut written = 0usize;

        let mut guard = WriteCorruptionGuard {
            corrupted: &mut self.corrupted,
            started: false,
        };

        while written < total {
            let n = poll_fn(|cx| {
                let pinned = Pin::new(&mut self.writer);
                if written < len_be.len() {
                    let bufs = [IoSlice::new(&len_be[written..]), IoSlice::new(payload)];
                    pinned.poll_write_vectored(cx, &bufs)
                } else {
                    pinned.poll_write(cx, &payload[written - len_be.len()..])
                }
            })
            .await?;

            if n == 0 {
                return Err(SockWrapError::Io(io::Error::new(
                    ErrorKind::WriteZero,
                    "failed to write whole frame",
                )));
            }

            written += n;
            guard.started = true;
        }

        self.writer.flush().await?;
        guard.started = false;
        Ok(())
    }

    /// Gracefully shut down the write half of the underlying stream.
    ///
    /// # Errors
    /// Returns any OS error from [`AsyncWriteExt::shutdown`].
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.writer.shutdown().await
    }
}
