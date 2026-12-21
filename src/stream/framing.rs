//! Length-prefixed binary framing (`u32` big-endian length + payload).

use std::io::{Read, Write};

use crate::error::{Result, SockWrapError};

/// Default maximum frame payload size (4 MiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;

/// Write a single length-prefixed frame (`u32` big-endian length followed by `payload`).
///
/// Returns [`SockWrapError::FrameTooLarge`] if `payload.len()` exceeds `max_frame_size`
/// or `u32::MAX`.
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

/// Read a single length-prefixed frame into `buf`, resizing `buf` to the exact frame length.
///
/// Reusing `buf` across calls avoids repeated heap allocations.
/// Returns the number of payload bytes read.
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
pub fn read_frame<R: Read>(reader: &mut R, max_frame_size: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    read_frame_into(reader, &mut buf, max_frame_size)?;
    Ok(buf)
}
