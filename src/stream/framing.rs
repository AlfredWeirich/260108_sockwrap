//! Length-prefixed binary framing (`u32` big-endian length + payload).
//!
//! # Wire Format
//! Each frame on the wire consists of:
//! 1. A 4-byte unsigned big-endian integer (`u32`) specifying the payload length in bytes.
//! 2. Exactly that many raw payload bytes.
//!
//! All functions enforce a configurable `max_frame_size` upper bound to protect against
//! accidental or malicious oversized allocations.

use std::io::{self, ErrorKind, IoSlice, Read, Write};

use crate::error::{Result, SockWrapError};

/// Default maximum frame payload size (4 MiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;

/// Internal helper that writes a length-prefixed frame and reports whether an error
/// occurred *after* writing at least one byte (`corrupted = true`).
///
/// If validation fails (`FrameTooLarge`) or the very first write fails with `0` bytes
/// written (e.g. immediate `WouldBlock`), `corrupted` is `false`.
pub(crate) fn write_frame_checked<W: Write>(
    writer: &mut W,
    payload: &[u8],
    max_frame_size: usize,
) -> std::result::Result<(), (SockWrapError, bool)> {
    let effective_max = max_frame_size.min(u32::MAX as usize);
    if payload.len() > effective_max {
        return Err((
            SockWrapError::FrameTooLarge {
                len: payload.len(),
                max: effective_max,
            },
            false,
        ));
    }

    let len_be = (payload.len() as u32).to_be_bytes();
    let total = len_be.len() + payload.len();
    let mut written = 0usize;

    while written < total {
        let res = if written < len_be.len() {
            let bufs = [IoSlice::new(&len_be[written..]), IoSlice::new(payload)];
            writer.write_vectored(&bufs)
        } else {
            writer.write(&payload[written - len_be.len()..])
        };

        match res {
            Ok(0) => {
                return Err((
                    SockWrapError::Io(io::Error::new(
                        ErrorKind::WriteZero,
                        "failed to write whole frame",
                    )),
                    written > 0,
                ));
            }
            Ok(n) => written += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err((SockWrapError::Io(e), written > 0)),
        }
    }

    if let Err(e) = writer.flush() {
        return Err((SockWrapError::Io(e), written > 0));
    }
    Ok(())
}

/// Write a single length-prefixed frame (`u32` big-endian length followed by `payload`)
/// using vectored I/O (`write_vectored`) and flush `writer`.
///
/// Using [`Write::write_vectored`] coalesces the 4-byte length prefix and payload into a
/// single syscall (`writev`) whenever supported by `writer`, avoiding extra syscalls and
/// TCP Nagle / delayed-ACK stalls.
///
/// # Errors
/// - [`SockWrapError::FrameTooLarge`] if `payload.len()` exceeds `max_frame_size` or `u32::MAX`.
/// - [`SockWrapError::Io`] if writing or flushing fails (including `WriteZero`).
///
/// # Examples
/// ```
/// use std::io::Cursor;
/// use sockwrap::stream::framing::{read_frame, write_frame};
///
/// let mut wire = Vec::new();
/// write_frame(&mut wire, b"hello", 1024)?;
///
/// let mut reader = Cursor::new(&wire);
/// assert_eq!(read_frame(&mut reader, 1024)?, b"hello");
/// # Ok::<(), sockwrap::SockWrapError>(())
/// ```
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8], max_frame_size: usize) -> Result<()> {
    write_frame_checked(writer, payload, max_frame_size).map_err(|(err, _)| err)
}

/// Shared header reader for framed streams.
///
/// Reads the first byte separately so an idle timeout (`WouldBlock`/`TimedOut`) before a
/// frame begins leaves the stream synchronized (`corrupted = false`). Once at least one
/// byte is consumed, any subsequent error or oversized length marks `corrupted = true`.
fn read_frame_len_checked<R: Read>(
    reader: &mut R,
    max_frame_size: usize,
) -> std::result::Result<usize, (SockWrapError, bool)> {
    let mut len_buf = [0u8; 4];

    loop {
        match reader.read(&mut len_buf[..1]) {
            Ok(0) => {
                return Err((
                    SockWrapError::Io(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "peer closed connection before frame header",
                    )),
                    false,
                ));
            }
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err((SockWrapError::Io(e), false)),
        }
    }

    if let Err(e) = reader.read_exact(&mut len_buf[1..]) {
        return Err((SockWrapError::Io(e), true));
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len > max_frame_size {
        return Err((
            SockWrapError::FrameTooLarge {
                len,
                max: max_frame_size,
            },
            true,
        ));
    }

    Ok(len)
}

/// Internal helper that reads a length-prefixed frame into `Vec<u8>` and reports whether
/// an error occurred *after* consuming at least one byte from `reader` (`corrupted = true`).
pub(crate) fn read_frame_into_checked<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_frame_size: usize,
) -> std::result::Result<usize, (SockWrapError, bool)> {
    let len = read_frame_len_checked(reader, max_frame_size)?;
    buf.resize(len, 0);
    if let Err(e) = reader.read_exact(buf) {
        return Err((SockWrapError::Io(e), true));
    }
    Ok(len)
}

/// Read a single length-prefixed frame into `buf`, resizing `buf` to match the frame length.
///
/// Reusing `buf` across calls avoids repeated heap allocations on hot receive loops.
/// Returns the number of payload bytes read.
///
/// # Errors
/// - [`SockWrapError::FrameTooLarge`] if the declared frame length exceeds `max_frame_size`.
/// - [`SockWrapError::Io`] on EOF (`UnexpectedEof`), timeout, or other I/O failures.
pub fn read_frame_into<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max_frame_size: usize,
) -> Result<usize> {
    read_frame_into_checked(reader, buf, max_frame_size).map_err(|(err, _)| err)
}

/// Read a single length-prefixed frame into a newly allocated `Vec<u8>`.
///
/// # Errors
/// - [`SockWrapError::FrameTooLarge`] if the declared frame length exceeds `max_frame_size`.
/// - [`SockWrapError::Io`] on EOF (`UnexpectedEof`), timeout, or other I/O failures.
pub fn read_frame<R: Read>(reader: &mut R, max_frame_size: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    read_frame_into(reader, &mut buf, max_frame_size)?;
    Ok(buf)
}

/// Internal helper that reads a length-prefixed frame directly into a 16-byte aligned
/// [`rkyv::util::AlignedVec`] for zero-copy `rkyv` access, reporting stream corruption.
#[cfg(feature = "rkyv")]
pub(crate) fn read_frame_into_aligned_checked<R: Read>(
    reader: &mut R,
    buf: &mut rkyv::util::AlignedVec,
    max_frame_size: usize,
) -> std::result::Result<usize, (SockWrapError, bool)> {
    let len = read_frame_len_checked(reader, max_frame_size)?;
    buf.resize(len, 0);
    if let Err(e) = reader.read_exact(buf.as_mut_slice()) {
        return Err((SockWrapError::Io(e), true));
    }
    Ok(len)
}
