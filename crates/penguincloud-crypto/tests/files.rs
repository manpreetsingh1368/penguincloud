use std::{fs, io, path::Path};

use penguincloud_crypto::{CryptoError, FileKey, MAX_PLAINTEXT_BYTES, decrypt, encrypt};

use penguincloud_protocol::{HEADER_BYTES, MAX_HEADER_BYTES};
const CHUNK_BYTES: usize = 1024 * 1024;
const RECORD_BYTES: usize = CHUNK_BYTES + 16;

#[test]
fn encrypts_with_fresh_keys_and_round_trips() {
    let directory = tempfile::tempdir().unwrap();
    let plaintext = b"local plaintext";
    let first = directory.path().join("first.pcfl");
    let second = directory.path().join("second.pcfl");
    let restored = directory.path().join("restored");

    let key = encrypt(&plaintext[..], plaintext.len() as u64, &first).unwrap();
    let second_key = encrypt(&plaintext[..], plaintext.len() as u64, &second).unwrap();
    assert!(key.expose_secret() != second_key.expose_secret());
    assert_ne!(fs::read(&first).unwrap(), fs::read(&second).unwrap());
    assert!(matches!(
        decrypt(fs::File::open(&first).unwrap(), &second_key, &restored),
        Err(CryptoError::AuthenticationFailed)
    ));
    assert!(!restored.exists());

    decrypt(fs::File::open(&first).unwrap(), &key, &restored).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), plaintext);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(restored).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }
}

#[test]
fn rejects_invalid_headers_and_truncated_streams() {
    let directory = tempfile::tempdir().unwrap();
    let encrypted_path = directory.path().join("encrypted");
    let output = directory.path().join("output");
    let key = encrypt(&b"abc"[..], 3, &encrypted_path).unwrap();
    let encrypted = fs::read(&encrypted_path).unwrap();

    for (offset, expected) in [
        (0, CryptoError::InvalidHeader),
        (5, CryptoError::UnsupportedVersion),
        (7, CryptoError::UnsupportedSuite),
        (8, CryptoError::TooLarge),
    ] {
        let mut modified = encrypted.clone();
        modified[offset] ^= 0x80;
        assert_rejected(&modified, &key, &output, &expected);
    }

    for length in [0, HEADER_BYTES - 1, HEADER_BYTES, encrypted.len() - 1] {
        assert_rejected(&encrypted[..length], &key, &output, &CryptoError::Truncated);
    }
}

#[test]
fn rejects_mutation_reordering_duplication_and_extra_records() {
    let directory = tempfile::tempdir().unwrap();
    let encrypted_path = directory.path().join("encrypted");
    let output = directory.path().join("output");
    let plaintext = vec![b'x'; CHUNK_BYTES * 2];
    let key = encrypt(
        plaintext.as_slice(),
        plaintext.len() as u64,
        &encrypted_path,
    )
    .unwrap();
    let encrypted = fs::read(&encrypted_path).unwrap();
    let (header, records) = encrypted.split_at(MAX_HEADER_BYTES);
    let (first, second) = records.split_at(RECORD_BYTES);

    for offset in [
        HEADER_BYTES - 1,
        HEADER_BYTES,
        MAX_HEADER_BYTES,
        encrypted.len() - 1,
    ] {
        let mut modified = encrypted.clone();
        modified[offset] ^= 1;
        assert_rejected(&modified, &key, &output, &CryptoError::AuthenticationFailed);
    }

    for (records, expected) in [
        ([second, first].concat(), CryptoError::AuthenticationFailed),
        ([first, first].concat(), CryptoError::AuthenticationFailed),
        (first.to_vec(), CryptoError::Truncated),
        ([first, second, second].concat(), CryptoError::TrailingData),
    ] {
        assert_rejected(&[header, &records].concat(), &key, &output, &expected);
    }
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn encryption_rejects_wrong_lengths_without_publishing_data() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("output");
    assert!(matches!(
        encrypt(&b""[..], 1, &output),
        Err(CryptoError::Truncated)
    ));
    assert!(matches!(
        encrypt(&b"x"[..], 0, &output),
        Err(CryptoError::TrailingData)
    ));
    assert!(matches!(
        encrypt(&b""[..], MAX_PLAINTEXT_BYTES + 1, &output),
        Err(CryptoError::TooLarge)
    ));
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn neither_operation_replaces_an_existing_destination() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("output");
    let encrypted = directory.path().join("encrypted");
    fs::write(&output, b"existing").unwrap();
    let key = encrypt(&b"new"[..], 3, &encrypted).unwrap();

    assert!(matches!(
        encrypt(&b"new"[..], 3, &output),
        Err(CryptoError::Io(io::ErrorKind::AlreadyExists))
    ));
    let ciphertext = fs::read(encrypted).unwrap();
    assert!(matches!(
        decrypt(ciphertext.as_slice(), &key, &output),
        Err(CryptoError::Io(io::ErrorKind::AlreadyExists))
    ));
    assert!(matches!(
        decrypt(&ciphertext[..ciphertext.len() - 1], &key, &output),
        Err(CryptoError::Truncated)
    ));
    assert_eq!(fs::read(output).unwrap(), b"existing");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
}

fn assert_rejected(ciphertext: &[u8], key: &FileKey, output: &Path, expected: &CryptoError) {
    let actual = decrypt(ciphertext, key, output).unwrap_err();
    assert_eq!(
        std::mem::discriminant(&actual),
        std::mem::discriminant(expected),
        "{actual}"
    );
    assert!(!output.exists());
}
