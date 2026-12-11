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
        let header = Header::new(length as u64).unwrap();
        let mut encrypted = Vec::new();
        encrypt_records(&mut plaintext.as_slice(), &mut encrypted, &header, &key).unwrap();
        assert_eq!(format!("{:x}", Sha256::digest(&encrypted)), digest);

        let output = directory.path().join(length.to_string());
        decrypt(encrypted.as_slice(), &key, &output).unwrap();
        assert_eq!(std::fs::read(output).unwrap(), plaintext);
    }
}
