use std::{
    fs::{File, Metadata},
    io::{self, Read, Write},
    os::{fd::OwnedFd, unix::fs::MetadataExt},
    path::Path,
};

use penguincloud_protocol::MAX_SYNC_PATH_BYTES;
use rustix::{
    fs::{self, AtFlags, Dir, FileType, Mode, OFlags, RenameFlags},
    io::Errno,
};
use zeroize::Zeroizing;

use crate::{
    Error, Result,
    envelope::{Hash, Id, MAX_FILE_BYTES, digest},
};

const HISTORY: &str = ".penguincloud-history";
const CONFLICTS: &str = "PenguinCloud Conflicts";
const MAX_DEPTH: usize = 32;
const MAX_SCAN_ENTRIES: usize = 4096;
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const FILE: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const PRIVATE_FILE: Mode = Mode::RUSR.union(Mode::WUSR);
const PRIVATE_DIRECTORY: Mode = PRIVATE_FILE.union(Mode::XUSR);

pub(crate) struct Files {
    root: OwnedFd,
    history: OwnedFd,
    conflicts: OwnedFd,
}

pub(crate) fn validate_path(path: &str) -> Result<()> {
    let mut segments = path.split('/');
    let first = segments.next().ok_or(Error::Revision)?;
    if path.len() > MAX_SYNC_PATH_BYTES || [HISTORY, CONFLICTS].contains(&first) {
        return Err(Error::Revision);
    }
    for (index, segment) in std::iter::once(first).chain(segments).enumerate() {
        if index == MAX_DEPTH
            || segment.is_empty()
            || segment.len() > 255
            || segment == "."
            || segment == ".."
            || segment.chars().any(char::is_control)
        {
            return Err(Error::Revision);
        }
    }
    Ok(())
}

impl Files {
    pub(crate) fn open(root: &Path) -> Result<Self> {
        let root = fs::open(root, DIRECTORY, Mode::empty())?;
        let history = open_or_create(&root, HISTORY)?;
        let conflicts = open_or_create(&root, CONFLICTS)?;
        for directory in [&history, &conflicts] {
            if fs::fstat(directory)?.st_mode & 0o077 != 0 {
                return Err(Error::Configuration);
            }
        }
        Ok(Self {
            root,
            history,
            conflicts,
        })
    }

    pub(crate) fn lock(&self) -> Result<File> {
        let fd = fs::openat(
            &self.history,
            "daemon.lock",
            OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            PRIVATE_FILE,
        )?;
        let lock = File::from(fd);
        if !lock.metadata()?.is_file() {
            return Err(Error::Configuration);
        }
        lock.try_lock().map_err(io::Error::from)?;
        Ok(lock)
    }

    pub(crate) fn check_root(&self, path: &Path) -> Result<()> {
        let current = fs::open(path, DIRECTORY, Mode::empty())?;
        let actual = fs::fstat(current)?;
        let expected = fs::fstat(&self.root)?;
        if actual.st_ino != expected.st_ino || actual.st_dev != expected.st_dev {
            return Err(Error::Changed);
        }
        Ok(())
    }

    pub(crate) fn scan(&self) -> Result<Vec<String>> {
        let mut entries = 0;
        let mut files = Vec::new();
        scan_dir(&self.root, "", &mut entries, &mut files)?;
        files.sort_unstable();
        Ok(files)
    }

    pub(crate) fn read(&self, path: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let (parent, name) = match parent_at(&self.root, path, false) {
            Ok(location) => location,
            Err(error) if inaccessible_path(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        read_at(&parent, name)
    }

    /// Publish a verified revision. A displaced inode remains in private history.
    /// Return false when a changed destination needs conflict handling.
    pub(crate) fn apply(
        &self,
        id: Id,
        path: &str,
        data: &[u8],
        expected: Option<Hash>,
    ) -> Result<bool> {
        let (parent, name) = match parent_at(&self.root, path, true) {
            Ok(location) => location,
            Err(error) if inaccessible_path(&error) => return Ok(false),
            Err(error) => return Err(error),
        };
        let before = match read_at(&parent, name) {
            Ok(before) => before,
            Err(Error::Changed | Error::Limit) => return Ok(false),
            Err(error) => return Err(error),
        };
        if before.as_deref().map(|bytes| digest(bytes)) != expected {
            return Ok(false);
        }
        let flags = if expected.is_some() {
            RenameFlags::EXCHANGE
        } else {
            RenameFlags::NOREPLACE
        };
        let staging = self.publish(&parent, name, id, data, flags)?;
        let Some(staging) = staging else {
            return Ok(false);
        };

        if let Some(expected) = expected {
            let displaced = read_at(&self.history, &staging);
            if !matches!(displaced, Ok(Some(bytes)) if digest(&bytes) == expected) {
                tracing::warn!("a concurrent destination change was preserved in local history");
            }
        }
        Ok(true)
    }

    pub(crate) fn conflict(&self, id: Id, path: &str, data: &[u8]) -> Result<()> {
        let directory = open_or_create(&self.conflicts, &id.to_string())?;
        let (parent, name) = parent_at(&directory, path, true)?;
        if self
            .publish(&parent, name, id, data, RenameFlags::NOREPLACE)?
            .is_none()
        {
            let existing = read_at(&parent, name)?.ok_or(Error::Changed)?;
            if digest(&existing) != digest(data) {
                // Keep an edited conflict copy and preserve this revision in a sibling revision directory.
                let alternative =
                    open_or_create(&self.conflicts, &format!("{id}-{}", Id::generate()?))?;
                let (parent, name) = parent_at(&alternative, path, true)?;
                if self
                    .publish(&parent, name, id, data, RenameFlags::NOREPLACE)?
                    .is_none()
                {
                    return Err(Error::Changed);
                }
            }
        }
        Ok(())
    }

    fn publish(
        &self,
        parent: &OwnedFd,
        name: &str,
        id: Id,
        data: &[u8],
        flags: RenameFlags,
    ) -> Result<Option<String>> {
        let staging = format!("{id}-{}", Id::generate()?);
        let staged = fs::openat(
            &self.history,
            &staging,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
            PRIVATE_FILE,
        )?;
        let mut file = File::from(staged);
        if let Err(error) = file.write_all(data).and_then(|()| file.sync_all()) {
            let _ = fs::unlinkat(&self.history, &staging, AtFlags::empty());
            return Err(error.into());
        }
        // Persist the staging directory entry before an exchange can put an old inode there.
        fs::fsync(&self.history)?;
        if flags == RenameFlags::EXCHANGE
            && !matches!(
                fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW),
                Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
            )
        {
            fs::unlinkat(&self.history, &staging, AtFlags::empty())?;
            return Ok(None);
        }
        match fs::renameat_with(&self.history, &staging, parent, name, flags) {
            Ok(()) => {
                fs::fsync(parent)?;
                fs::fsync(&self.history)?;
                Ok(Some(staging))
            }
            Err(Errno::EXIST | Errno::NOENT | Errno::NOTDIR | Errno::ISDIR) => {
                fs::unlinkat(&self.history, &staging, AtFlags::empty())?;
                Ok(None)
            }
            Err(error) => {
                let _ = fs::unlinkat(&self.history, &staging, AtFlags::empty());
                Err(error.into())
            }
        }
    }
}

fn scan_dir(
    directory: &OwnedFd,
    prefix: &str,
    entries: &mut usize,
    files: &mut Vec<String>,
) -> Result<()> {
    for entry in Dir::read_from(directory)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        if [".", ".."].contains(&name) {
            continue;
        }
        *entries += 1;
        if *entries > MAX_SCAN_ENTRIES {
            return Err(Error::Limit);
        }
        let path = if prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{prefix}/{name}")
        };
        if validate_path(&path).is_err() {
            continue;
        }
        let stat = match fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => continue,
            Err(error) => return Err(error.into()),
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => match fs::openat(directory, name, DIRECTORY, Mode::empty()) {
                Ok(child) => scan_dir(&child, &path, entries, files)?,
                Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => {}
                Err(error) => return Err(error.into()),
            },
            FileType::RegularFile
                if stat.st_size >= 0 && stat.st_size as u64 <= MAX_FILE_BYTES as u64 =>
            {
                files.push(path)
            }
            _ => {}
        }
    }
    Ok(())
}

fn parent_at<'a>(root: &OwnedFd, path: &'a str, create: bool) -> Result<(OwnedFd, &'a str)> {
    validate_path(path)?;
    let mut directory = fs::openat(root, ".", DIRECTORY, Mode::empty())?;
    let (parents, name) = path.rsplit_once('/').unwrap_or(("", path));
    for segment in parents.split('/').filter(|segment| !segment.is_empty()) {
        directory = if create {
            open_or_create(&directory, segment)?
        } else {
            fs::openat(&directory, segment, DIRECTORY, Mode::empty())?
        };
    }
    Ok((directory, name))
}

fn open_or_create(parent: &OwnedFd, name: &str) -> Result<OwnedFd> {
    match fs::mkdirat(parent, name, PRIVATE_DIRECTORY) {
        Ok(()) => fs::fsync(parent)?,
        Err(Errno::EXIST) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(fs::openat(parent, name, DIRECTORY, Mode::empty())?)
}

fn read_at(parent: &OwnedFd, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile => {}
        Ok(_) => return Err(Error::Changed),
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let fd = match fs::openat(parent, name, FILE, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP | Errno::NOTDIR | Errno::NXIO) => return Err(Error::Changed),
        Err(error) => return Err(error.into()),
    };
    let file = File::from(fd);
    let before = file.metadata()?;
    if !before.is_file() {
        return Err(Error::Changed);
    }
    if before.len() > MAX_FILE_BYTES as u64 {
        return Err(Error::Limit);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(before.len() as usize));
    (&file)
        .take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    if bytes.len() > MAX_FILE_BYTES
        || before.len() != bytes.len() as u64
        || identity(&before) != identity(&after)
    {
        return Err(Error::Changed);
    }
    Ok(Some(bytes))
}

fn identity(metadata: &Metadata) -> (u64, i64, i64, i64, i64) {
    (
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

fn inaccessible_path(error: &Error) -> bool {
    matches!(error, Error::Io(error) if matches!(
        error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    ) || error.raw_os_error() == Some(Errno::LOOP.raw_os_error()))
}
