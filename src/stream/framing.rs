//! Length-prefixed binary framing (`u32` big-endian length + payload).
//!
//! # Wire Format
//! Each frame on the wire consists of:
//! 1. A 4-byte unsigned big-endian integer (`u32`) specifying the payload length in bytes.
//! 2. Exactly that many raw payload bytes.
//!
//! All functions enforce a configurable `max_frame_size` upper bound to protect against
//! accidental or malicious oversized allocations.

use std::io::{Read, Write};

use crate::error::{Result, SockWrapError};

/// Default maximum frame payload size (4 MiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;

/// Write a single length-prefixed frame (`u32` big-endian length followed by `payload`)
/// and flush `writer`.
///
/// # Errors
/// - [`SockWrapError::FrameTooLarge`] if `payload.len()` exceeds `max_frame_size` or `u32::MAX`.
/// - [`SockWrapError::Io`] if writing or flushing fails.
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
    let effective_max = max_frame_size.min(u32::MAX as usize);
    if payload.len() > effective_max {
        return Err(SockWrapError::FrameTooLarge {
            len: payload.len(),
            max: effective_max,
        });
    }

    let len_be = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_be)?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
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
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;

    if len > max_frame_size {
        return Err(SockWrapError::FrameTooLarge {
            len,
            max: max_frame_size,
        });
    }

    buf.resize(len, 0);
    reader.read_exact(buf)?;
    Ok(len)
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
