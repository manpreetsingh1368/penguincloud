use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Mutex,
};

use penguincloud_protocol::{MAX_RELAY_BYTES, MAX_RELAY_OBJECTS};
use tempfile::Builder;

const LOCK_NAME: &str = ".penguincloud.lock";
const STAGING_PREFIX: &str = ".upload-";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct ObjectId([u8; 32]);

impl ObjectId {
    pub(crate) fn parse(value: &[u8]) -> Option<Self> {
        let bytes: [u8; 32] = value.try_into().ok()?;
        bytes
            .iter()
            .all(|&byte| hex_digit(byte).is_some())
            .then_some(Self(bytes))
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("validated ASCII object ID")
    }
}

pub(crate) fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Collection {
    Objects,
    Sync,
}

impl Collection {
    fn prefix(self) -> &'static str {
        match self {
            Self::Objects => "",
            Self::Sync => "sync-",
        }
    }
}

pub(crate) enum StoreError {
    NotFound,
    Conflict,
    Full,
    Unavailable,
}

pub(crate) enum PutOutcome {
    Created,
    AlreadyPresent,
}

pub(crate) struct ObjectStore {
    root: PathBuf,
    directory: File,
    _lock: File,
    used_slots: Mutex<usize>,
}

impl ObjectStore {
    pub(crate) fn open(root: &Path) -> io::Result<Self> {
        if !root.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "storage root must be absolute",
            ));
        }
        match DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = fs::symlink_metadata(root)?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "storage root must be a private directory",
            ));
        }

        let lock_path = root.join(LOCK_NAME);
        match fs::symlink_metadata(&lock_path) {
            Ok(metadata) if !metadata.is_file() => return Err(io::ErrorKind::InvalidData.into()),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(lock_path)?;
        lock.try_lock().map_err(io::Error::from)?;
        let mut used_slots = 0;
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            if entry.file_name() == LOCK_NAME {
                continue;
            }
            let name = entry.file_name();
            let name = name.to_str().ok_or(io::ErrorKind::InvalidData)?;
            let known = name.starts_with(STAGING_PREFIX)
                || name
                    .strip_prefix(Collection::Sync.prefix())
                    .unwrap_or(name)
                    .split_once('-')
                    .is_some_and(|(owner, id)| {
                        ObjectId::parse(owner.as_bytes()).is_some()
                            && ObjectId::parse(id.as_bytes()).is_some()
                    });
            if !known || !entry.file_type()?.is_file() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let metadata = entry.metadata()?;
            if metadata.len() > MAX_RELAY_BYTES as u64 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            used_slots += 1;
            if used_slots > MAX_RELAY_OBJECTS {
                return Err(io::ErrorKind::StorageFull.into());
            }
        }
        Ok(Self {
            root: root.to_owned(),
            directory: File::open(root)?,
            _lock: lock,
            used_slots: Mutex::new(used_slots),
        })
    }

    pub(crate) fn get(
        &self,
        collection: Collection,
        owner: ObjectId,
        id: ObjectId,
    ) -> Result<Vec<u8>, StoreError> {
        let path = self.path(collection, owner, id);
        let metadata = fs::symlink_metadata(&path).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => StoreError::NotFound,
            _ => StoreError::Unavailable,
        })?;
        if !metadata.is_file() || metadata.len() > MAX_RELAY_BYTES as u64 {
            return Err(StoreError::Unavailable);
        }
        let file = File::open(path).map_err(|_| StoreError::Unavailable)?;
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_RELAY_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| StoreError::Unavailable)?;
        if bytes.len() > MAX_RELAY_BYTES {
            return Err(StoreError::Unavailable);
        }
        Ok(bytes)
    }

    pub(crate) fn put(
        &self,
        collection: Collection,
        owner: ObjectId,
        id: ObjectId,
        bytes: &[u8],
    ) -> Result<PutOutcome, StoreError> {
        let mut used_slots = self
            .used_slots
            .lock()
            .map_err(|_| StoreError::Unavailable)?;
        match self.get(collection, owner, id) {
            Ok(existing) if existing == bytes => {
                self.directory
                    .sync_all()
                    .map_err(|_| StoreError::Unavailable)?;
                return Ok(PutOutcome::AlreadyPresent);
            }
            Ok(_) => return Err(StoreError::Conflict),
            Err(StoreError::NotFound) => {}
            Err(error) => return Err(error),
        }
        if *used_slots >= MAX_RELAY_OBJECTS {
            return Err(StoreError::Full);
        }

        let mut staged = Builder::new()
            .prefix(STAGING_PREFIX)
            .tempfile_in(&self.root)
            .map_err(|_| StoreError::Unavailable)?;
        staged
            .write_all(bytes)
            .map_err(|_| StoreError::Unavailable)?;
        staged
            .as_file()
            .sync_all()
            .map_err(|_| StoreError::Unavailable)?;
        staged
            .persist_noclobber(self.path(collection, owner, id))
            .map_err(|_| StoreError::Unavailable)?;
        *used_slots += 1;
        self.directory
            .sync_all()
            .map_err(|_| StoreError::Unavailable)?;
        Ok(PutOutcome::Created)
    }

    pub(crate) fn list_sync(&self, owner: ObjectId) -> Result<Vec<String>, StoreError> {
        let prefix = format!("{}{}-", Collection::Sync.prefix(), owner.as_str());
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|_| StoreError::Unavailable)? {
            let entry = entry.map_err(|_| StoreError::Unavailable)?;
            let name = entry.file_name();
            if let Some(id) = name
                .to_str()
                .and_then(|name| name.strip_prefix(&prefix))
                .and_then(|id| ObjectId::parse(id.as_bytes()))
            {
                ids.push(id.as_str().to_owned());
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    fn path(&self, collection: Collection, owner: ObjectId, id: ObjectId) -> PathBuf {
        self.root.join(format!(
            "{}{}-{}",
            collection.prefix(),
            owner.as_str(),
            id.as_str()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_counts_existing_objects_and_staging_after_reopen() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().join("objects");
        let owner = ObjectId::parse(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
        let store = ObjectStore::open(&root).unwrap();
        drop(store);
        for index in 0..MAX_RELAY_OBJECTS - 1 {
            fs::write(
                root.join(format!("{}-{index:032x}", owner.as_str())),
                b"stored",
            )
            .unwrap();
        }
        fs::write(root.join(".upload-interrupted"), b"partial").unwrap();
        let store = ObjectStore::open(&root).unwrap();
        let existing = ObjectId::parse(b"00000000000000000000000000000000").unwrap();
        let new = ObjectId::parse(b"ffffffffffffffffffffffffffffffff").unwrap();

        assert!(matches!(
            store.put(Collection::Objects, owner, new, b"new"),
            Err(StoreError::Full)
        ));
        assert!(matches!(
            store.put(Collection::Objects, owner, existing, b"stored"),
            Ok(PutOutcome::AlreadyPresent)
        ));
        assert!(matches!(
            store.put(Collection::Objects, owner, existing, b"new"),
            Err(StoreError::Conflict)
        ));
    }
}
