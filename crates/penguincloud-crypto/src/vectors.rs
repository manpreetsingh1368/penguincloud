use sha2::{Digest, Sha256};

use super::*;

// Generated independently with Python cryptography 49.0.0's AESGCM.
#[test]
fn version_one_interoperability_vectors() {
    let key = FileKey::from_bytes(&std::array::from_fn(|index| index as u8));
    let vectors = [
        (
            0,
            "270f10fe68f1a4d09a433b0a3ee5de41bed18cb68ce33fd80cfc3a8cc9a26c5b",
        ),
        (
            13,
            "5eaeea28776ac7588559b916bc95709f11a6a9d38197f0a917b9572753205391",
        ),
        (
            1_048_576,
            "faf5aded0e94ff7ff90ad3c1589acb71a89ab101f45ee885327b538bab18a0e0",
        ),
        (
            1_048_593,
            "5d0329b0e62b5717c89756cc495077e5cfeda95f1992b7ab814e94b3c985836b",
        ),
    ];
    let directory = tempfile::tempdir().unwrap();

    for (length, digest) in vectors {
        let plaintext: Vec<_> = (0..length).map(|index| (index % 251) as u8).collect();
        let mut prefix = *Header::new(length as u64).unwrap().bytes();
        prefix[4..8].copy_from_slice(&[0, 1, 0, 1]);
        let header = Header::parse(prefix).unwrap();
        let mut encrypted = prefix.to_vec();
        let cipher = Aes256Gcm::new(key.expose_secret().into());
        for (index, chunk) in header.chunk_indices().zip(
            plaintext
                .chunks(1_048_576)
                .chain(plaintext.is_empty().then_some(&[][..])),
        ) {
            let mut chunk = chunk.to_vec();
            let (nonce, aad) = legacy_record_context(&header, index);
            let tag = cipher
                .encrypt_inout_detached((&nonce).into(), &aad, chunk.as_mut_slice().into())
                .unwrap();
            encrypted.extend_from_slice(&chunk);
            encrypted.extend_from_slice(&tag);
        }
        assert_eq!(format!("{:x}", Sha256::digest(&encrypted)), digest);

        let output = directory.path().join(length.to_string());
        decrypt(encrypted.as_slice(), &key, &output).unwrap();
        assert_eq!(std::fs::read(output).unwrap(), plaintext);
    }
}

// XChaCha20-Poly1305 reference records produced independently with libsodium,
// using the documented STREAM BE32 nonce layout.
#[test]
fn version_two_interoperability_vectors() {
    let key = FileKey::from_bytes(&std::array::from_fn(|index| index as u8));
    let nonce = std::array::from_fn(|index| index as u8);
    let vectors = [
        (
            0,
            "370fdb1f1d6d734f7c15c67ee7bfb868f0ed30e4878df3f5486b580b1a022154",
        ),
        (
            13,
            "85b06ac52cc33cfb04aa71d2e87b74d3a5d3cf955cfe12a503afe824a600af66",
        ),
        (
            1_048_576,
            "4d63c9f46bb7463924f85858ae3da2887c58746d89f6524a056cf4738afd7252",
        ),
        (
            1_048_593,
            "cbfce2ac64b1c2987b6b3c8f87e48345a453d802db37b5029175dde6f695b10f",
        ),
    ];
    let directory = tempfile::tempdir().unwrap();
    for (length, digest) in vectors {
        let plaintext: Vec<_> = (0..length).map(|index| (index % 251) as u8).collect();
        let header = Header::new(length as u64).unwrap();
        let mut encrypted = Vec::new();
        encrypt_stream(
            &mut plaintext.as_slice(),
            &mut encrypted,
            &header,
            &key,
            &nonce,
        )
        .unwrap();
        assert_eq!(encrypted.len() as u64, header.object_len());
        assert_eq!(format!("{:x}", Sha256::digest(&encrypted)), digest);
        let output = directory.path().join(length.to_string());
        decrypt(encrypted.as_slice(), &key, &output).unwrap();
        assert_eq!(std::fs::read(output).unwrap(), plaintext);
    }
}

#[test]
fn rejects_a_terminal_record_without_the_stream_final_flag() {
    let key = FileKey::from_bytes(&[7; 32]);
    let nonce = [13; STREAM_NONCE_BYTES];
    let header = Header::new(3).unwrap();
    let aad = stream_header(&header, &nonce);
    let mut stream =
        EncryptorBE32::<XChaCha20Poly1305>::new(key.expose_secret().into(), (&nonce).into());
    let mut record = b"end".to_vec();
    stream.encrypt_next_in_place(&aad, &mut record).unwrap();
    let mut wire = aad.to_vec();
    wire.extend_from_slice(&record);
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("output");
    assert!(matches!(
        decrypt(wire.as_slice(), &key, &output),
        Err(CryptoError::AuthenticationFailed)
    ));
    assert!(!output.exists());
}
