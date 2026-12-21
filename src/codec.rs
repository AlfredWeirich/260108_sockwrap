//! Optional serialization helpers for `postcard` and `rkyv`.
//!
//! Enable via Cargo features:
//! - `postcard`: compact `serde`-based binary encoding.
//! - `rkyv`: zero-copy archive encoding and validated deserialization.

#[cfg(feature = "postcard")]
pub mod postcard_codec {
    //! `postcard` encoding and decoding helpers.

    use serde::Serialize;
    use serde::de::DeserializeOwned;

    use crate::error::Result;

    /// Serialize `value` into a newly allocated `Vec<u8>` using `postcard`.
    pub fn to_vec<T: Serialize>(value: &T) -> Result<Vec<u8>> {
        Ok(postcard::to_stdvec(value)?)
    }

    /// Serialize `value` into the provided `buf`, returning the written slice.
    pub fn to_slice<'a, T: Serialize>(value: &T, buf: &'a mut [u8]) -> Result<&'a mut [u8]> {
        Ok(postcard::to_slice(value, buf)?)
    }

    /// Deserialize a value of type `T` from `bytes` using `postcard`.
    pub fn from_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
        Ok(postcard::from_bytes(bytes)?)
    }
}

#[cfg(feature = "rkyv")]
pub mod rkyv_codec {
    //! `rkyv` encoding, decoding, and zero-copy access helpers.

    use rkyv::api::high::{HighDeserializer, HighSerializer, HighValidator};
    use rkyv::bytecheck::CheckBytes;
    use rkyv::rancor::Error as RancorError;
    use rkyv::ser::allocator::ArenaHandle;
    use rkyv::util::AlignedVec;
    use rkyv::{Archive, Archived, Deserialize, Serialize};

    use crate::error::{Result, SockWrapError};

    /// Re-export of [`rkyv::util::AlignedVec`] for callers needing aligned receive buffers.
    pub use rkyv::util::AlignedVec as RkyvAlignedVec;

    /// Serialize `value` into an aligned byte buffer using `rkyv`.
    pub fn to_bytes<T>(value: &T) -> Result<AlignedVec>
    where
        T: for<'a> Serialize<HighSerializer<AlignedVec, ArenaHandle<'a>, RancorError>>,
    {
        rkyv::to_bytes::<RancorError>(value).map_err(|e| SockWrapError::Rkyv(e.to_string()))
    }

    /// Deserialize `T` from `bytes` using `rkyv` with full bytecheck validation.
    ///
    /// Copies `bytes` into an [`AlignedVec`] if needed so unaligned socket buffers
    /// always succeed safely.
    pub fn from_bytes<T>(bytes: &[u8]) -> Result<T>
    where
        T: Archive,
        Archived<T>: for<'a> CheckBytes<HighValidator<'a, RancorError>>
            + Deserialize<T, HighDeserializer<RancorError>>,
    {
        let mut aligned = AlignedVec::<16>::with_capacity(bytes.len());
        aligned.extend_from_slice(bytes);
        rkyv::from_bytes::<T, RancorError>(&aligned)
            .map_err(|e| SockWrapError::Rkyv(e.to_string()))
    }

    /// Validate and borrow the archived representation of `T` directly from `bytes` (zero-copy).
    ///
    /// Note: `bytes` must satisfy the alignment requirements of `Archived<T>`
    /// (for example, backed by [`RkyvAlignedVec`]).
    pub fn access<T>(bytes: &[u8]) -> Result<&Archived<T>>
    where
        T: Archive,
        Archived<T>: for<'a> CheckBytes<HighValidator<'a, RancorError>>,
    {
        rkyv::access::<Archived<T>, RancorError>(bytes)
            .map_err(|e| SockWrapError::Rkyv(e.to_string()))
    }
}
