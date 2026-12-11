use std::{env, io, path::Path, sync::Arc};

use axum::http::{HeaderMap, header};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

use crate::object_store::{ObjectId, ObjectStore, hex_digit};

const DIRECTORY: &str = "PENGUINCLOUD_OBJECT_DIR";
const CREDENTIALS: &str = "PENGUINCLOUD_DEV_TOKEN_HASHES";
const MAX_OWNERS: usize = 16;
const MAX_OPERATIONS: usize = 4;

#[derive(Clone)]
pub struct DevelopmentStorage {
    pub(crate) store: Arc<ObjectStore>,
    pub(crate) operations: Arc<Semaphore>,
    credentials: Arc<[Credential]>,
}

struct Credential {
    owner: ObjectId,
    hash: [u8; 32],
}

impl DevelopmentStorage {
    /// Enable storage only when both development storage settings are present.
    pub fn from_env() -> io::Result<Option<Self>> {
        match (env::var_os(DIRECTORY), env::var_os(CREDENTIALS)) {
            (None, None) => Ok(None),
            (Some(path), Some(hashes)) => {
                let hashes = hashes.to_str().ok_or_else(invalid_credentials)?;
                Self::open(Path::new(&path), hashes).map(Some)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "set both PENGUINCLOUD_OBJECT_DIR and PENGUINCLOUD_DEV_TOKEN_HASHES",
            )),
        }
    }

    /// Open a private local directory and configure development bearer-token hashes.
    ///
    /// Supply comma-separated `owner=sha256` entries. Owners are 32 lowercase
    /// hex characters, and hashes are 64 lowercase hex characters. Each hash
    /// is over the ASCII representation of a random 32-byte hex bearer token.
    pub fn open(path: &Path, hashes: &str) -> io::Result<Self> {
        let mut credentials: Vec<Credential> = Vec::new();
        for (index, entry) in hashes.split(',').enumerate() {
            if index == MAX_OWNERS {
                return Err(invalid_credentials());
            }
            let (owner, hash) = entry.split_once('=').ok_or_else(invalid_credentials)?;
            let owner = ObjectId::parse(owner.as_bytes()).ok_or_else(invalid_credentials)?;
            let hash = decode_hash(hash.as_bytes()).ok_or_else(invalid_credentials)?;
            if credentials
                .iter()
                .any(|entry| entry.owner == owner || entry.hash == hash)
            {
                return Err(invalid_credentials());
            }
            credentials.push(Credential { owner, hash });
        }
        Ok(Self {
            store: Arc::new(ObjectStore::open(path)?),
            operations: Arc::new(Semaphore::new(MAX_OPERATIONS)),
            credentials: credentials.into(),
        })
    }

    pub(crate) fn authenticate(&self, headers: &HeaderMap) -> Option<ObjectId> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let value = values.next()?.as_bytes();
        if values.next().is_some() {
            return None;
        }
        let (scheme, token) = value.split_at_checked(7)?;
        if !scheme.eq_ignore_ascii_case(b"bearer ")
            || token.len() != 64
            || !token.iter().all(|&byte| hex_digit(byte).is_some())
        {
            return None;
        }
        let candidate: [u8; 32] = Sha256::digest(token).into();
        let mut owner = None;
        for credential in self.credentials.iter() {
            if bool::from(credential.hash.ct_eq(&candidate)) {
                owner = Some(credential.owner);
            }
        }
        owner
    }
}

fn decode_hash(value: &[u8]) -> Option<[u8; 32]> {
    let pairs = <&[u8; 64]>::try_from(value).ok()?.as_chunks::<2>().0;
    let mut hash = [0; 32];
    for (byte, &[high, low]) in hash.iter_mut().zip(pairs) {
        *byte = (hex_digit(high)? << 4) | hex_digit(low)?;
    }
    Some(hash)
}

fn invalid_credentials() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "PENGUINCLOUD_DEV_TOKEN_HASHES requires 1 to 16 distinct owner=sha256 entries",
    )
}
