use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    fs::{self, DirBuilder, File, OpenOptions},
    io::Read,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use rustix::fs::{Mode, OFlags};
use zeroize::Zeroizing;

use crate::{
    Error, Result,
    envelope::{Id, Revision, Vault, digest},
    files::Files,
    remote::Remote,
    state::{Revisions, State},
};

/// Local paths and loopback endpoint for a development vault.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub root: PathBuf,
    pub state: PathBuf,
    pub endpoint: String,
    pub token_file: PathBuf,
    pub vault_key_file: PathBuf,
}

pub struct Daemon {
    remote: Remote,
    vault: Vault,
    files: Files,
    state: State,
    scratch: PathBuf,
    _root_lock: File,
    root: PathBuf,
}

impl Settings {
    /// Read a private JSON profile containing paths to the development credentials.
    pub fn from_file(path: &Path) -> Result<Self> {
        let bytes = read_secret(path, 16 * 1024)?;
        serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)
    }

    /// Validate a candidate desktop profile without opening it for sync or changing local data.
    pub fn validate(&self) -> Result<()> {
        let (remote, vault) = self.credentials()?;
        let root = prospective_path(&self.root)?;
        let state = prospective_path(&self.state)?;
        self.validate_layout(&root, &state)?;
        match fs::symlink_metadata(&self.state) {
            Ok(_) if !private_directory(&self.state)? => return Err(Error::Configuration),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        State::validate_existing(&state, &root, remote.endpoint(), vault.fingerprint())
    }

    fn validate_layout(&self, root: &Path, state: &Path) -> Result<()> {
        if root.starts_with(state)
            || state.starts_with(root)
            || fs::canonicalize(&self.token_file)?.starts_with(root)
            || fs::canonicalize(&self.vault_key_file)?.starts_with(root)
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }

    fn credentials(&self) -> Result<(Remote, Vault)> {
        if [
            &self.root,
            &self.state,
            &self.token_file,
            &self.vault_key_file,
        ]
        .iter()
        .any(|path| !path.is_absolute())
        {
            return Err(Error::Configuration);
        }
        let token = read_secret(&self.token_file, 65)?;
        let token = std::str::from_utf8(&token).map_err(|_| Error::Configuration)?;
        let remote = Remote::new(&self.endpoint, token.strip_suffix('\n').unwrap_or(token))?;
        let key = read_secret(&self.vault_key_file, 32)?;
        let mut vault_key = Zeroizing::new([0; 32]);
        if key.len() != vault_key.len() {
            return Err(Error::Configuration);
        }
        vault_key.copy_from_slice(&key);
        let vault = Vault::new(vault_key);

        Ok((remote, vault))
    }
}

fn prospective_path(path: &Path) -> Result<PathBuf> {
    if path
        .components()
        .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(Error::Configuration);
    }
    let mut ancestor = path;
    loop {
        match fs::canonicalize(ancestor) {
            Ok(resolved) => {
                let remainder = path
                    .strip_prefix(ancestor)
                    .map_err(|_| Error::Configuration)?;
                return Ok(if remainder.as_os_str().is_empty() {
                    resolved
                } else {
                    resolved.join(remainder)
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                ancestor = ancestor.parent().ok_or(Error::Configuration)?;
            }
            Err(error) => return Err(error.into()),
        }
    }
}

impl Daemon {
    pub fn open(settings: Settings) -> Result<Self> {
        let (remote, vault) = settings.credentials()?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&settings.root)?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&settings.state)?;
        let root = fs::canonicalize(&settings.root)?;
        let scratch = fs::canonicalize(&settings.state)?;
        settings.validate_layout(&root, &scratch)?;
        if !private_directory(&settings.state)? {
            return Err(Error::Configuration);
        }
        let lock = exclusive_lock(&scratch.join("daemon.lock"))?;
        // Hold a lock in the root as well, so two state directories cannot sync the same tree.
        let files = Files::open(&root)?;
        let root_lock = files.lock()?;
        let state = State::open(
            &scratch,
            lock,
            &root,
            remote.endpoint(),
            vault.fingerprint(),
        )?;
        Ok(Self {
            remote,
            vault,
            files,
            state,
            scratch,
            _root_lock: root_lock,
            root,
        })
    }

    /// Perform a completed scan or return a recoverable error. Safe to call again.
    pub fn reconcile(&mut self) -> Result<()> {
        self.reconcile_until(&AtomicBool::new(false))
    }

    /// Reconcile until the pass finishes or a shutdown is requested.
    pub fn reconcile_until(&mut self, stop: &AtomicBool) -> Result<()> {
        self.files.check_root(&self.root)?;
        let ids = self.remote.list()?;
        let mut revisions = self.state.revisions()?;
        if revisions.keys().any(|id| !ids.contains(id)) {
            return Err(Error::Rollback);
        }

        let mut unseen = Vec::new();
        for id in ids {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            if let Entry::Vacant(entry) = revisions.entry(id) {
                let wire = self.remote.get(id)?;
                let revision = self.vault.inspect(id, &wire)?;
                entry.insert(revision.clone());
                unseen.push(revision);
            }
        }
        validate_graph(&revisions)?;
        self.state.remember(&unseen)?;

        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.flush_pending(&mut revisions)?;
        let remote_heads = heads(&revisions);
        for path in self.files.scan()? {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            let bytes = match self.files.read(&path) {
                Ok(Some(bytes)) => bytes,
                Ok(None) | Err(Error::Changed | Error::Limit) => continue,
                Err(error) => return Err(error),
            };
            let hash = digest(&bytes);
            let baseline = self.state.baseline(&path)?;
            if let Some(id) = baseline {
                let revision = revisions.get(&id).ok_or(Error::State)?;
                if revision.digest == hash {
                    continue;
                }
            }

            // A prior download may have reached disk before SQLite recorded it.
            if let Some(existing) = remote_heads
                .get(&path)
                .into_iter()
                .flatten()
                .map(|id| &revisions[id])
                .find(|revision| {
                    revision.digest == hash && follows(&revisions, revision.id, baseline)
                })
            {
                self.state.apply(existing)?;
                continue;
            }

            let id = Id::generate()?;
            let wire = self
                .vault
                .seal(id, baseline, &path, &bytes, &self.scratch)?;
            self.state.queue(id, &wire)?;
            self.flush_pending(&mut revisions)?;
        }

        for (path, candidates) in heads(&revisions) {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            self.pull(&path, &candidates, &revisions, stop)?;
        }
        Ok(())
    }

    fn flush_pending(&mut self, revisions: &mut Revisions) -> Result<()> {
        let Some((id, wire)) = self.state.pending()? else {
            return Ok(());
        };
        let revision = self.vault.inspect(id, &wire)?;
        if revisions.get(&id).is_some_and(|known| known != &revision)
            || revision.parent.is_some_and(|parent| {
                revisions
                    .get(&parent)
                    .is_none_or(|older| older.path != revision.path)
            })
        {
            return Err(Error::Revision);
        }
        self.remote.put(id, wire)?;
        self.state.acknowledge(&revision)?;
        revisions.insert(id, revision);
        Ok(())
    }

    fn pull(
        &self,
        path: &str,
        candidates: &[Id],
        revisions: &Revisions,
        stop: &AtomicBool,
    ) -> Result<()> {
        let mut baseline = self.state.baseline(path)?;
        let (local, blocked) = match self.files.read(path) {
            Ok(bytes) => (bytes.as_deref().map(|data| digest(data)), false),
            Err(Error::Changed | Error::Limit) => (None, true),
            Err(error) => return Err(error),
        };
        let expected = baseline
            .map(|id| {
                revisions
                    .get(&id)
                    .map(|entry| entry.digest)
                    .ok_or(Error::State)
            })
            .transpose()?;
        if !blocked && local == expected {
            // Only advance the main file when there is a single compatible head. An unsynced
            // local deletion appears as None with a nonempty baseline, and is preserved.
            let compatible = candidates
                .iter()
                .copied()
                .filter(|id| follows(revisions, *id, baseline));
            let mut unique = compatible.peekable();
            if let Some(id) = unique.next()
                && unique.peek().is_none()
                && baseline != Some(id)
            {
                let revision = &revisions[&id];
                let plaintext = self.download(revision)?;
                if self.files.apply(id, path, &plaintext, expected)? {
                    self.state.apply(revision)?;
                    baseline = Some(id);
                }
            }
        }

        for &id in candidates {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            if baseline == Some(id) || self.state.has_conflict(id)? {
                continue;
            }
            let revision = &revisions[&id];
            let plaintext = self.download(revision)?;
            self.files.conflict(id, path, &plaintext)?;
            self.state.mark_conflict(id)?;
            tracing::warn!("a remote revision was saved as a conflict copy");
        }
        Ok(())
    }

    fn download(&self, revision: &Revision) -> Result<Zeroizing<Vec<u8>>> {
        let wire = self.remote.get(revision.id)?;
        self.vault.content(revision, &wire, &self.scratch)
    }
}

fn heads(revisions: &Revisions) -> BTreeMap<String, Vec<Id>> {
    let parents: BTreeSet<_> = revisions
        .values()
        .filter_map(|revision| revision.parent)
        .collect();
    let mut heads = BTreeMap::<String, Vec<Id>>::new();
    for revision in revisions.values() {
        if !parents.contains(&revision.id) {
            heads
                .entry(revision.path.clone())
                .or_default()
                .push(revision.id);
        }
    }
    heads
}

fn follows(revisions: &Revisions, mut head: Id, baseline: Option<Id>) -> bool {
    let Some(baseline) = baseline else {
        return true;
    };
    for _ in 0..=revisions.len() {
        if head == baseline {
            return true;
        }
        match revisions.get(&head).and_then(|revision| revision.parent) {
            Some(parent) => head = parent,
            None => break,
        }
    }
    false
}

fn validate_graph(revisions: &Revisions) -> Result<()> {
    for revision in revisions.values() {
        let mut current = revision;
        let mut depth = 0;
        while let Some(parent) = current.parent {
            depth += 1;
            let older = revisions.get(&parent).ok_or(Error::Revision)?;
            if older.path != revision.path || depth >= revisions.len() {
                return Err(Error::Revision);
            }
            current = older;
        }
    }
    Ok(())
}

pub(crate) fn private_directory(path: &Path) -> Result<bool> {
    let metadata = fs::symlink_metadata(path)?;
    Ok(metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0)
}

fn read_secret(path: &Path, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let file = File::from(fd);
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(Error::Configuration);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(limit + 1));
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(Error::Configuration);
    }
    Ok(bytes)
}

fn exclusive_lock(path: &Path) -> Result<File> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    lock.try_lock().map_err(std::io::Error::from)?;
    Ok(lock)
}
