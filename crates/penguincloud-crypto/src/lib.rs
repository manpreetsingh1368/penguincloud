//! Local authenticated encryption for the PenguinCloud file format.
//!
//! Use an existing, trusted output directory. Both operations publish a new
//! file after successfully processing the complete stream. Each operation
//! buffers at most one 1 MiB chunk. It reads to EOF and performs blocking I/O.
//!
//! ```
//! use penguincloud_crypto::{decrypt, encrypt};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let directory = tempfile::tempdir()?;
//! let encrypted = directory.path().join("note.pcfl");
//! let restored = directory.path().join("note.txt");
//! let plaintext = b"private note";
//!
//! let key = encrypt(plaintext.as_slice(), plaintext.len() as u64, &encrypted)?;
//! decrypt(std::fs::File::open(encrypted)?, &key, &restored)?;
//! assert_eq!(std::fs::read(restored)?, plaintext);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

use std::{
    error::Error,
    fmt,
    io::{self, Read, Write},
    path::Path,
};

use aead_stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit, Tag};
use chacha20poly1305::XChaCha20Poly1305;
use rand::{RngCore, rngs::OsRng};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub use penguincloud_protocol::MAX_PLAINTEXT_BYTES;
use penguincloud_protocol::{
    FILE_TAG_BYTES, FileSuite, HEADER_BYTES, Header, HeaderError, MAX_HEADER_BYTES,
    STREAM_NONCE_BYTES,
};

/// A file-version key. Store it in a trusted key store or wrap it for persistence.
pub struct FileKey(Zeroizing<[u8; 32]>);

impl FileKey {
    /// Import the expected key from trusted key storage.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(bytes);
        Self(key)
    }

    /// Borrow the secret for key wrapping. Keep any copies private and clear them after use.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }

    fn generate() -> Result<Self, CryptoError> {
        let mut key = Zeroizing::new([0; 32]);
        OsRng
            .try_fill_bytes(key.as_mut())
            .map_err(|_| CryptoError::KeyGeneration)?;
        Ok(Self(key))
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum CryptoError {
    Io(io::ErrorKind),
    KeyGeneration,
    InvalidHeader,
    UnsupportedVersion,
    UnsupportedSuite,
    TooLarge,
    Truncated,
    TrailingData,
    EncryptionFailed,
    AuthenticationFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::Io(kind) => return write!(formatter, "file I/O failed ({kind})"),
            Self::KeyGeneration => "could not generate a file key",
            Self::InvalidHeader => "invalid PenguinCloud file header",
            Self::UnsupportedVersion => "unsupported file format version",
            Self::UnsupportedSuite => "unsupported file encryption suite",
            Self::TooLarge => "file exceeds the format size limit",
            Self::Truncated => "input ended before the declared length",
            Self::TrailingData => "input contains data after the declared length",
            Self::EncryptionFailed => "could not encrypt a file chunk",
            Self::AuthenticationFailed => "file authentication failed",
        };
        formatter.write_str(message)
    }
}

impl Error for CryptoError {}

impl From<io::Error> for CryptoError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl From<HeaderError> for CryptoError {
    fn from(error: HeaderError) -> Self {
        match error {
            HeaderError::InvalidHeader => Self::InvalidHeader,
            HeaderError::UnsupportedVersion => Self::UnsupportedVersion,
            HeaderError::UnsupportedSuite => Self::UnsupportedSuite,
            HeaderError::TooLarge => Self::TooLarge,
        }
    }
}

/// Encrypt exactly `plaintext_len` bytes and return a freshly generated file key.
///
/// The destination must be a new path inside a trusted directory. On failure,
/// the staging file is discarded. Keep the returned key to decrypt the output.
pub fn encrypt(
    mut source: impl Read,
    plaintext_len: u64,
    destination: impl AsRef<Path>,
) -> Result<FileKey, CryptoError> {
    let header = Header::new(plaintext_len)?;
    let key = FileKey::generate()?;
    let mut nonce = [0; STREAM_NONCE_BYTES];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| CryptoError::KeyGeneration)?;
    let destination = destination.as_ref();
    let mut staged = stage(destination)?;
    encrypt_stream(&mut source, &mut staged, &header, &key, &nonce)?;
    publish(staged, destination)?;
    Ok(key)
}

/// Verify a complete encrypted stream before publishing its plaintext.
///
/// The destination must be a new path inside a trusted directory. Verified
/// chunks are temporarily staged with private permissions on disk.
pub fn decrypt(
    mut source: impl Read,
    key: &FileKey,
    destination: impl AsRef<Path>,
) -> Result<(), CryptoError> {
    let mut bytes = [0; HEADER_BYTES];
    read_exact(&mut source, &mut bytes)?;
    let header = Header::parse(bytes)?;

    let destination = destination.as_ref();
    let mut staged = stage(destination)?;
    match header.suite() {
        FileSuite::LegacyAesGcm => decrypt_legacy(&mut source, &mut staged, &header, key)?,
        FileSuite::StreamXChaCha20 => decrypt_stream(&mut source, &mut staged, &header, key)?,
    }
    expect_eof(&mut source)?;
    publish(staged, destination)
}

fn encrypt_stream(
    source: &mut impl Read,
    destination: &mut impl Write,
    header: &Header,
    key: &FileKey,
    nonce: &[u8; STREAM_NONCE_BYTES],
) -> Result<(), CryptoError> {
    let aad = stream_header(header, nonce);
    destination.write_all(&aad)?;
    let mut stream =
        EncryptorBE32::<XChaCha20Poly1305>::new(key.expose_secret().into(), nonce.into());
    let mut buffer = Zeroizing::new(Vec::with_capacity(header.chunk_len(0) + FILE_TAG_BYTES));
    let last = header.chunk_indices().end - 1;

    for index in 0..last {
        buffer.resize(header.chunk_len(index), 0);
        read_exact(source, &mut buffer)?;
        stream
            .encrypt_next_in_place(&aad, &mut *buffer)
            .map_err(|_| CryptoError::EncryptionFailed)?;
        destination.write_all(&buffer)?;
    }
    buffer.resize(header.chunk_len(last), 0);
    read_exact(source, &mut buffer)?;
    expect_eof(source)?;
    stream
        .encrypt_last_in_place(&aad, &mut *buffer)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    destination.write_all(&buffer)?;
    Ok(())
}

fn decrypt_stream(
    source: &mut impl Read,
    destination: &mut impl Write,
    header: &Header,
    key: &FileKey,
) -> Result<(), CryptoError> {
    let mut nonce = [0; STREAM_NONCE_BYTES];
    read_exact(source, &mut nonce)?;
    let aad = stream_header(header, &nonce);
    let mut stream =
        DecryptorBE32::<XChaCha20Poly1305>::new(key.expose_secret().into(), (&nonce).into());
    let mut buffer = Zeroizing::new(Vec::with_capacity(header.chunk_len(0) + FILE_TAG_BYTES));
    let last = header.chunk_indices().end - 1;

    for index in 0..last {
        buffer.resize(header.chunk_len(index) + FILE_TAG_BYTES, 0);
        read_exact(source, &mut buffer)?;
        stream
            .decrypt_next_in_place(&aad, &mut *buffer)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        destination.write_all(&buffer)?;
    }
    buffer.resize(header.chunk_len(last) + FILE_TAG_BYTES, 0);
    read_exact(source, &mut buffer)?;
    stream
        .decrypt_last_in_place(&aad, &mut *buffer)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    destination.write_all(&buffer)?;
    Ok(())
}

fn stream_header(header: &Header, nonce: &[u8; STREAM_NONCE_BYTES]) -> [u8; MAX_HEADER_BYTES] {
    let mut bytes = [0; MAX_HEADER_BYTES];
    bytes[..HEADER_BYTES].copy_from_slice(header.bytes());
    bytes[HEADER_BYTES..].copy_from_slice(nonce);
    bytes
}

fn decrypt_legacy(
    source: &mut impl Read,
    destination: &mut impl Write,
    header: &Header,
    key: &FileKey,
) -> Result<(), CryptoError> {
    let mut buffer = Zeroizing::new(vec![0; header.chunk_len(0)]);
    let cipher = Aes256Gcm::new(key.expose_secret().into());
    for index in header.chunk_indices() {
        let chunk = &mut buffer[..header.chunk_len(index)];
        let mut tag = Tag::default();
        read_exact(source, chunk)?;
        read_exact(source, &mut tag)?;
        let (nonce, aad) = legacy_record_context(header, index);
        cipher
            .decrypt_inout_detached((&nonce).into(), &aad, chunk.into(), &tag)
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        destination.write_all(chunk)?;
    }
    Ok(())
}

fn legacy_record_context(header: &Header, index: u64) -> ([u8; 12], [u8; HEADER_BYTES + 8]) {
    let index = index.to_be_bytes();
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&index);
    let mut aad = [0; HEADER_BYTES + 8];
    aad[..HEADER_BYTES].copy_from_slice(header.bytes());
    aad[HEADER_BYTES..].copy_from_slice(&index);
    (nonce, aad)
}

fn read_exact(source: &mut impl Read, bytes: &mut [u8]) -> Result<(), CryptoError> {
    source
        .read_exact(bytes)
        .map_err(|error| match error.kind() {
            io::ErrorKind::UnexpectedEof => CryptoError::Truncated,
            _ => error.into(),
        })
}

fn expect_eof(source: &mut impl Read) -> Result<(), CryptoError> {
    let mut extra = Zeroizing::new([0; 1]);
    loop {
        match source.read(extra.as_mut()) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(CryptoError::TrailingData),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

fn stage(destination: &Path) -> io::Result<NamedTempFile> {
    let directory = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    NamedTempFile::new_in(directory)
}

fn publish(staged: NamedTempFile, destination: &Path) -> Result<(), CryptoError> {
    staged.as_file().sync_all()?;
    staged
        .persist_noclobber(destination)
        .map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod vectors;
