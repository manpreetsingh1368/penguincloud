use std::{fmt, fs};

use aes_gcm::{AeadInOut, Aes256Gcm, KeyInit, Tag};
use hkdf::Hkdf;
use penguincloud_crypto::{FileKey, decrypt, encrypt};
use penguincloud_protocol::{
    FILE_TAG_BYTES, MAX_HEADER_BYTES, MAX_RELAY_BYTES, MAX_SYNC_PATH_BYTES, SYNC_HEADER_BYTES,
    SYNC_METADATA_BYTES, SYNC_PREFIX, SYNC_TAG_BYTES, sync_payload_offset,
};
use rand::{RngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Error, Result, files::validate_path};

pub(crate) const MAX_FILE_BYTES: usize = MAX_RELAY_BYTES
    - SYNC_HEADER_BYTES
    - SYNC_METADATA_BYTES
    - SYNC_TAG_BYTES
    - MAX_SYNC_PATH_BYTES
    - MAX_HEADER_BYTES
    - 2 * FILE_TAG_BYTES; // At most two PCFL record tags within the relay limit.

const KEY_CONTEXT: &[u8] = b"PenguinCloud PCSY v1 metadata key";

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct Id([u8; 16]);

impl Id {
    pub(crate) fn generate() -> Result<Self> {
        let mut bytes = [0; 16];
        random(&mut bytes)?;
        if bytes == [0; 16] {
            return Err(Error::Random);
        }
        Ok(Self(bytes))
    }

    pub(crate) fn parse(encoded: &str) -> Result<Self> {
        let mut bytes = [0; 16];
        hex::decode_to_slice(encoded, &mut bytes).map_err(|_| Error::Revision)?;
        let id = Self(bytes);
        if bytes == [0; 16] || id.to_string() != encoded {
            return Err(Error::Revision);
        }
        Ok(id)
    }
}

impl fmt::Display for Id {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

pub(crate) fn random(bytes: &mut [u8]) -> Result<()> {
    OsRng.try_fill_bytes(bytes).map_err(|_| Error::Random)
}

pub(crate) type Hash = [u8; 32];

pub(crate) fn digest(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Revision {
    pub(crate) id: Id,
    pub(crate) parent: Option<Id>,
    pub(crate) path: String,
    pub(crate) digest: Hash,
    pub(crate) wire_digest: Hash,
}

pub(crate) struct Vault(Zeroizing<[u8; 32]>);

impl Vault {
    pub(crate) fn new(key: Zeroizing<[u8; 32]>) -> Self {
        Self(key)
    }

    pub(crate) fn fingerprint(&self) -> Hash {
        let mut hash = Sha256::new();
        hash.update(b"PenguinCloud local vault identity v1");
        hash.update(self.0.as_slice());
        hash.finalize().into()
    }

    pub(crate) fn seal(
        &self,
        id: Id,
        parent: Option<Id>,
        path: &str,
        data: &[u8],
        scratch: &std::path::Path,
    ) -> Result<Vec<u8>> {
        validate_path(path)?;
        if data.len() > MAX_FILE_BYTES {
            return Err(Error::Limit);
        }
        let temp = tempfile::tempdir_in(scratch)?;
        let output = temp.path().join("ciphertext");
        let file_key = encrypt(data, data.len() as u64, &output)?;
        let payload = fs::read(output)?;

        let mut metadata = Zeroizing::new(Vec::with_capacity(SYNC_METADATA_BYTES + path.len()));
        metadata.extend_from_slice(&parent.map_or([0; 16], |parent| parent.0));
        metadata.extend_from_slice(&digest(data));
        metadata.extend_from_slice(file_key.expose_secret());
        metadata.extend_from_slice(&digest(&payload));
        metadata.extend_from_slice(path.as_bytes());

        let mut header = [0; SYNC_HEADER_BYTES];
        header[..6].copy_from_slice(&SYNC_PREFIX);
        header[6..8].copy_from_slice(&((metadata.len() + SYNC_TAG_BYTES) as u16).to_be_bytes());
        let mut nonce = [0; 12];
        random(&mut nonce)?;
        header[8..].copy_from_slice(&nonce);
        let tag = self
            .cipher(id)?
            .encrypt_inout_detached(
                (&nonce).into(),
                &associated_data(&header, id),
                metadata.as_mut_slice().into(),
            )
            .map_err(|_| Error::Revision)?;

        let mut wire =
            Vec::with_capacity(header.len() + metadata.len() + tag.len() + payload.len());
        wire.extend_from_slice(&header);
        wire.extend_from_slice(&metadata);
        wire.extend_from_slice(&tag);
        wire.extend_from_slice(&payload);
        Ok(wire)
    }

    pub(crate) fn inspect(&self, id: Id, wire: &[u8]) -> Result<Revision> {
        self.open(id, wire).map(|(revision, _, _)| revision)
    }

    pub(crate) fn content(
        &self,
        expected: &Revision,
        wire: &[u8],
        scratch: &std::path::Path,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let (revision, key, payload) = self.open(expected.id, wire)?;
        if &revision != expected {
            return Err(Error::Revision);
        }

        let temp = tempfile::tempdir_in(scratch)?;
        let output = temp.path().join("plaintext");
        decrypt(payload, &key, &output)?;
        let plaintext = Zeroizing::new(fs::read(output)?);
        if digest(&plaintext) != expected.digest {
            return Err(Error::Revision);
        }
        Ok(plaintext)
    }

    fn open<'a>(&self, id: Id, wire: &'a [u8]) -> Result<(Revision, FileKey, &'a [u8])> {
        if wire.len() > MAX_RELAY_BYTES {
            return Err(Error::Limit);
        }
        let offset = sync_payload_offset(wire).ok_or(Error::Revision)?;
        let header: &[u8; SYNC_HEADER_BYTES] = wire[..SYNC_HEADER_BYTES]
            .try_into()
            .map_err(|_| Error::Revision)?;
        let (metadata, tag) =
            wire[SYNC_HEADER_BYTES..offset].split_at(offset - SYNC_HEADER_BYTES - SYNC_TAG_BYTES);
        let mut metadata = Zeroizing::new(metadata.to_vec());
        let tag: Tag = tag.try_into().map_err(|_| Error::Revision)?;
        let nonce: &[u8; 12] = header[8..].try_into().map_err(|_| Error::Revision)?;
        self.cipher(id)?
            .decrypt_inout_detached(
                nonce.into(),
                &associated_data(header, id),
                metadata.as_mut_slice().into(),
                &tag,
            )
            .map_err(|_| Error::Revision)?;

        let parent: [u8; 16] = metadata[..16].try_into().map_err(|_| Error::Revision)?;
        let parent = (parent != [0; 16]).then_some(Id(parent));
        let hash = metadata[16..48].try_into().map_err(|_| Error::Revision)?;
        let key = FileKey::from_bytes(metadata[48..80].try_into().map_err(|_| Error::Revision)?);
        let payload = &wire[offset..];
        if metadata[80..112] != digest(payload) {
            return Err(Error::Revision);
        }
        let path =
            std::str::from_utf8(&metadata[SYNC_METADATA_BYTES..]).map_err(|_| Error::Revision)?;
        validate_path(path)?;
        let revision = Revision {
            id,
            parent,
            path: path.to_owned(),
            digest: hash,
            wire_digest: digest(wire),
        };
        Ok((revision, key, payload))
    }

    fn cipher(&self, id: Id) -> Result<Aes256Gcm> {
        let kdf = Hkdf::<Sha256>::new(None, self.0.as_slice());
        let mut key = Zeroizing::new([0; 32]);
        kdf.expand_multi_info(&[KEY_CONTEXT, &id.0], key.as_mut())
            .map_err(|_| Error::Revision)?;
        Ok(Aes256Gcm::new((&*key).into()))
    }
}

fn associated_data(header: &[u8; SYNC_HEADER_BYTES], id: Id) -> [u8; SYNC_HEADER_BYTES + 16] {
    let mut aad = [0; SYNC_HEADER_BYTES + 16];
    aad[..SYNC_HEADER_BYTES].copy_from_slice(header);
    aad[SYNC_HEADER_BYTES..].copy_from_slice(&id.0);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticates_metadata_payload_and_id() {
        let scratch = tempfile::tempdir().unwrap();
        let vault = Vault::new(Zeroizing::new([1; 32]));
        let wrong = Vault::new(Zeroizing::new([2; 32]));
        let id = Id::generate().unwrap();
        let wire = vault
            .seal(id, None, "one.txt", b"secret", scratch.path())
            .unwrap();
        let revision = vault.inspect(id, &wire).unwrap();
        assert_eq!(revision.path, "one.txt");
        assert_eq!(
            vault
                .content(&revision, &wire, scratch.path())
                .unwrap()
                .as_slice(),
            b"secret"
        );
        assert!(matches!(wrong.inspect(id, &wire), Err(Error::Revision)));
        assert!(matches!(
            vault.inspect(Id::generate().unwrap(), &wire),
            Err(Error::Revision)
        ));

        for index in [8, SYNC_HEADER_BYTES, wire.len() - 1] {
            let mut tampered = wire.clone();
            tampered[index] ^= 1;
            assert!(matches!(vault.inspect(id, &tampered), Err(Error::Revision)));
        }
        assert!(matches!(
            vault.seal(id, None, "../outside", b"secret", scratch.path()),
            Err(Error::Revision),
        ));
    }
}
