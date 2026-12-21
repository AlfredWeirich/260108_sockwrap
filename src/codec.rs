//! Optional binary serialization helpers for `postcard` and `rkyv`.
//!
//! Both codecs are strictly opt-in via Cargo features so that the core crate remains
//! minimal when raw byte transport is all you need:
//!
//! - **`postcard`** (`--features postcard`): compact, `serde`-based binary encoding ideal
//!   for small datagrams and framed RPC payloads.
//! - **`rkyv`** (`--features rkyv`): high-performance archive format supporting both
//!   validated deserialization (`rkyv_codec::from_bytes`) and zero-copy validated access
//!   (`rkyv_codec::access`).

#[cfg(feature = "postcard")]
pub mod postcard_codec {
    //! `postcard` encoding and decoding helpers.

    use serde::Serialize;
    use serde::de::DeserializeOwned;

    use crate::error::Result;

    /// Serialize `value` into a newly allocated `Vec<u8>` using `postcard`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] if serialization fails.
    ///
    /// # Examples
    /// ```
    /// use serde::{Deserialize, Serialize};
    /// use sockwrap::codec::postcard_codec;
    ///
    /// #[derive(Debug, PartialEq, Serialize, Deserialize)]
    /// struct Ping { seq: u32 }
    ///
    /// let bytes = postcard_codec::to_vec(&Ping { seq: 1 })?;
    /// let decoded: Ping = postcard_codec::from_bytes(&bytes)?;
    /// assert_eq!(decoded, Ping { seq: 1 });
    /// # Ok::<(), sockwrap::SockWrapError>(())
    /// ```
    pub fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>> {
        Ok(postcard::to_stdvec(value)?)
    }

    /// Serialize `value` directly into a caller-provided slice `buf`, avoiding heap allocation.
    ///
    /// Returns the subslice of `buf` containing the encoded bytes.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] if `buf` is too small or serialization fails.
    pub fn to_slice<'a, T: Serialize>(value: &T, buf: &'a mut [u8]) -> Result<&'a mut [u8]> {
        Ok(postcard::to_slice(value, buf)?)
    }

    /// Deserialize a value of type `T` from `bytes` using `postcard`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Postcard`] if `bytes` is malformed or truncated.
    pub fn from_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
        Ok(postcard::from_bytes(bytes)?)
    }
}

#[cfg(feature = "rkyv")]
pub mod rkyv_codec {
    //! `rkyv` encoding, validated deserialization, and zero-copy access helpers.

    use rkyv::api::high::{HighDeserializer, HighSerializer, HighValidator};
    use rkyv::bytecheck::CheckBytes;
    use rkyv::rancor::Error as RancorError;
    use rkyv::ser::allocator::ArenaHandle;
    use rkyv::util::AlignedVec;
    use rkyv::{Archive, Archived, Deserialize, Serialize};

    use crate::error::{Result, SockWrapError};

    /// Re-export of [`rkyv::util::AlignedVec`] for callers that want aligned buffers
    /// suitable for zero-copy [`access`].
    pub use rkyv::util::AlignedVec as RkyvAlignedVec;

    /// Serialize `value` into an aligned byte buffer using `rkyv`.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] if serialization fails.
    ///
    /// # Examples
    /// ```
    /// use rkyv::{Archive, Deserialize, Serialize};
    /// use sockwrap::codec::rkyv_codec;
    ///
    /// #[derive(Debug, PartialEq, Archive, Serialize, Deserialize)]
    /// struct Ping { seq: u32 }
    ///
    /// let bytes = rkyv_codec::to_bytes(&Ping { seq: 7 })?;
    /// let archived = rkyv_codec::access::<Ping>(&bytes)?;
    /// assert_eq!(archived.seq.to_native(), 7);
    ///
    /// let decoded: Ping = rkyv_codec::from_bytes(&bytes)?;
    /// assert_eq!(decoded, Ping { seq: 7 });
    /// # Ok::<(), sockwrap::SockWrapError>(())
    /// ```
    pub fn to_bytes<T>(value: &T) -> Result<AlignedVec>
    where
        T: for<'a> Serialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        rkyv::to_bytes::<RancorError>(value).map_err(|e| SockWrapError::Rkyv(e.to_string()))
    }

    /// Validate and deserialize `T` from an arbitrary byte slice `bytes` using `rkyv`.
    ///
    /// If `bytes` already satisfies the alignment of `Archived<T>`, deserialization runs
    /// directly without copying or allocating. Otherwise, `bytes` is copied into a 16-byte
    /// aligned [`AlignedVec`] before running full `bytecheck` validation and deserialization.
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] if validation or deserialization fails.
    pub fn from_bytes<T>(bytes: &[u8]) -> Result<T>
    where
        T: Archive,
        Archived<T>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + Deserialize<T, HighDeserializer<RancorError>>,
    {
        let align = std::mem::align_of::<Archived<T>>();
        if (bytes.as_ptr() as usize).is_multiple_of(align) {
            rkyv::from_bytes::<T, RancorError>(bytes)
                .map_err(|e| SockWrapError::Rkyv(e.to_string()))
        } else {
            let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
            aligned.extend_from_slice(bytes);
            rkyv::from_bytes::<T, RancorError>(&aligned)
                .map_err(|e| SockWrapError::Rkyv(e.to_string()))
        }
    }

    /// Validate and borrow the archived representation of `T` directly from `bytes` (zero-copy).
    ///
    /// # Alignment Requirement
    /// `bytes` must satisfy the alignment requirements of `Archived<T>` (for instance,
    /// backed by [`RkyvAlignedVec`]). For unaligned buffers, prefer [`from_bytes`].
    ///
    /// # Errors
    /// Returns [`crate::SockWrapError::Rkyv`] if `bytes` is misaligned or fails `bytecheck`
    /// validation.
    pub fn access<T>(bytes: &[u8]) -> Result<&Archived<T>>
    where
        T: Archive,
        Archived<T>: for<'a> CheckBytes<HighValidator<'a, RancorError>>,
    {
        rkyv::access::<Archived<T>, RancorError>(bytes)
            .map_err(|e| SockWrapError::Rkyv(e.to_string()))
    }
}
