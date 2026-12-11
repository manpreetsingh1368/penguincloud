//! Shared wire-format framing. This crate does not process keys.

#![forbid(unsafe_code)]

use std::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    InvalidHeader,
    UnsupportedVersion,
    UnsupportedSuite,
    TooLarge,
}

const MAGIC: [u8; 4] = *b"PCFL";
const VERSION: u16 = 2;
const SUITE: u16 = 2;
const CHUNK_BYTES: u64 = 1024 * 1024;

pub const MAX_PLAINTEXT_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Size of the fixed PCFL prefix shared across supported versions.
pub const HEADER_BYTES: usize = 16;
pub const STREAM_NONCE_BYTES: usize = 19;
pub const MAX_HEADER_BYTES: usize = HEADER_BYTES + STREAM_NONCE_BYTES;
pub const FILE_TAG_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileSuite {
    LegacyAesGcm,
    StreamXChaCha20,
}

pub struct Header {
    bytes: [u8; HEADER_BYTES],
    plaintext_len: u64,
    suite: FileSuite,
}

impl Header {
    pub fn new(plaintext_len: u64) -> Result<Self, HeaderError> {
        let mut bytes = [0; HEADER_BYTES];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4..6].copy_from_slice(&VERSION.to_be_bytes());
        bytes[6..8].copy_from_slice(&SUITE.to_be_bytes());
        bytes[8..].copy_from_slice(&plaintext_len.to_be_bytes());
        Self::parse(bytes)
    }

    pub fn parse(bytes: [u8; HEADER_BYTES]) -> Result<Self, HeaderError> {
        let (prefix, encoded_len) = bytes.split_at(8);
        if prefix[..4] != MAGIC {
            return Err(HeaderError::InvalidHeader);
        }
        let suite = match (&prefix[4..6], &prefix[6..8]) {
            ([0, 1], [0, 1]) => FileSuite::LegacyAesGcm,
            ([0, 2], [0, 2]) => FileSuite::StreamXChaCha20,
            ([0, 1] | [0, 2], _) => return Err(HeaderError::UnsupportedSuite),
            _ => return Err(HeaderError::UnsupportedVersion),
        };
        let plaintext_len = u64::from_be_bytes(encoded_len.try_into().expect("8 length bytes"));
        if plaintext_len > MAX_PLAINTEXT_BYTES {
            return Err(HeaderError::TooLarge);
        }
        Ok(Self {
            bytes,
            plaintext_len,
            suite,
        })
    }

    pub fn bytes(&self) -> &[u8; HEADER_BYTES] {
        &self.bytes
    }

    pub fn suite(&self) -> FileSuite {
        self.suite
    }

    /// Length of the complete PCFL object, including headers and authentication tags.
    pub fn object_len(&self) -> u64 {
        let header_bytes = match self.suite {
            FileSuite::LegacyAesGcm => HEADER_BYTES,
            FileSuite::StreamXChaCha20 => MAX_HEADER_BYTES,
        };
        header_bytes as u64 + self.plaintext_len + FILE_TAG_BYTES as u64 * self.chunk_indices().end
    }

    pub fn chunk_indices(&self) -> Range<u64> {
        0..self.plaintext_len.div_ceil(CHUNK_BYTES).max(1)
    }

    /// Return the plaintext length of the record at a valid index.
    ///
    /// Panics if the index is outside `chunk_indices()`.
    pub fn chunk_len(&self, index: u64) -> usize {
        assert!(self.chunk_indices().contains(&index));
        (self.plaintext_len - index * CHUNK_BYTES).min(CHUNK_BYTES) as usize
    }
}

/// Limits for the local development relay.
pub const MAX_RELAY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_RELAY_OBJECTS: usize = 128;
pub const SYNC_HEADER_BYTES: usize = 20;
pub const SYNC_METADATA_BYTES: usize = 112;
pub const MAX_SYNC_PATH_BYTES: usize = 4096;
pub const SYNC_TAG_BYTES: usize = 16;
pub const SYNC_PREFIX: [u8; 6] = *b"PCSY\0\x01";

/// Locate the PCFL payload in a v1 sync envelope without opening its metadata.
pub fn sync_payload_offset(bytes: &[u8]) -> Option<usize> {
    let header = bytes.first_chunk::<SYNC_HEADER_BYTES>()?;
    if header[..6] != SYNC_PREFIX {
        return None;
    }
    let length = u16::from_be_bytes([header[6], header[7]]) as usize;
    let minimum = SYNC_METADATA_BYTES + SYNC_TAG_BYTES;
    if !(minimum + 1..=minimum + MAX_SYNC_PATH_BYTES).contains(&length) {
        return None;
    }
    let offset = SYNC_HEADER_BYTES + length;
    let payload = bytes.get(offset..)?;
    let header = Header::parse(*payload.first_chunk::<HEADER_BYTES>()?).ok()?;
    (payload.len() as u64 == header.object_len()).then_some(offset)
}
