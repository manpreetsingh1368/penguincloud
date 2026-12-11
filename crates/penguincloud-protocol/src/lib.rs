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
const VERSION: u16 = 1;
const SUITE: u16 = 1;
const CHUNK_BYTES: u64 = 1024 * 1024;

pub const MAX_PLAINTEXT_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub const HEADER_BYTES: usize = 16;

pub struct Header {
    bytes: [u8; HEADER_BYTES],
    plaintext_len: u64,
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
        if prefix[4..6] != VERSION.to_be_bytes() {
            return Err(HeaderError::UnsupportedVersion);
        }
        if prefix[6..8] != SUITE.to_be_bytes() {
            return Err(HeaderError::UnsupportedSuite);
        }
        let plaintext_len = u64::from_be_bytes(encoded_len.try_into().expect("8 length bytes"));
        if plaintext_len > MAX_PLAINTEXT_BYTES {
            return Err(HeaderError::TooLarge);
        }
        Ok(Self {
            bytes,
            plaintext_len,
        })
    }

    pub fn bytes(&self) -> &[u8; HEADER_BYTES] {
        &self.bytes
    }

    /// Length of the complete v1 object, including its header and authentication tags.
    pub fn object_len(&self) -> u64 {
        HEADER_BYTES as u64 + self.plaintext_len + 16 * self.chunk_indices().end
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

    pub fn record_context(&self, index: u64) -> ([u8; 12], [u8; HEADER_BYTES + 8]) {
        let index = index.to_be_bytes();
        let mut nonce = [0; 12];
        nonce[4..].copy_from_slice(&index);
        let mut aad = [0; HEADER_BYTES + 8];
        aad[..HEADER_BYTES].copy_from_slice(&self.bytes);
        aad[HEADER_BYTES..].copy_from_slice(&index);
        (nonce, aad)
    }
}
