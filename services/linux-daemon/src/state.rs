use std::{collections::BTreeMap, fs::File, path::Path};

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, params};

use crate::{
    Error, Result,
    envelope::{Hash, Id, Revision},
    files::validate_path,
};

pub(crate) type Revisions = BTreeMap<Id, Revision>;

pub(crate) struct State {
    db: Connection,
    _lock: File,
}

impl State {
    pub(crate) fn open(
        directory: &Path,
        lock: File,
        root: &Path,
        endpoint: &str,
        fingerprint: Hash,
    ) -> Result<Self> {
        let db = Connection::open(directory.join("sync.sqlite3"))?;
        db.execute_batch(
            "PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS identity (
                slot INTEGER PRIMARY KEY CHECK (slot = 1),
                root BLOB NOT NULL, endpoint TEXT NOT NULL, fingerprint BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS revisions (
                id TEXT PRIMARY KEY, parent TEXT, path TEXT NOT NULL,
                digest BLOB NOT NULL, wire_digest BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS files (
                path TEXT PRIMARY KEY, revision TEXT NOT NULL REFERENCES revisions(id)
             );
             CREATE TABLE IF NOT EXISTS conflicts (
                revision TEXT PRIMARY KEY REFERENCES revisions(id)
             );
             CREATE TABLE IF NOT EXISTS pending (
                slot INTEGER PRIMARY KEY CHECK (slot = 1),
                id TEXT NOT NULL, wire BLOB NOT NULL
             );",
        )?;
        let root = root.as_os_str().as_encoded_bytes();
        db.execute(
            "INSERT INTO identity VALUES (1, ?1, ?2, ?3) ON CONFLICT(slot) DO NOTHING",
            params![root, endpoint, fingerprint],
        )?;
        validate_identity(&db, root, endpoint, fingerprint)?;
        Ok(Self { db, _lock: lock })
    }

    pub(crate) fn validate_existing(
        directory: &Path,
        root: &Path,
        endpoint: &str,
        fingerprint: Hash,
    ) -> Result<()> {
        let path = directory.join("sync.sqlite3");
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => return Err(Error::Configuration),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.into()),
        }
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        validate_identity(
            &db,
            root.as_os_str().as_encoded_bytes(),
            endpoint,
            fingerprint,
        )
    }

    pub(crate) fn revisions(&self) -> Result<Revisions> {
        let mut query = self
            .db
            .prepare("SELECT id, parent, path, digest, wire_digest FROM revisions")?;
        let mut rows = query.query([])?;
        let mut revisions = Revisions::new();
        while let Some(row) = rows.next()? {
            let revision = decode_revision(row)?;
            revisions.insert(revision.id, revision);
        }
        Ok(revisions)
    }

    pub(crate) fn remember(&mut self, revisions: &[Revision]) -> Result<()> {
        let transaction = self.db.transaction()?;
        for revision in revisions {
            insert_revision(&transaction, revision)?;
        }
        transaction.commit()?;
        Ok(())
    }

    pub(crate) fn baseline(&self, path: &str) -> Result<Option<Id>> {
        let id: Option<String> = self
            .db
            .query_row(
                "SELECT revision FROM files WHERE path = ?1",
                [path],
                |row| row.get(0),
            )
            .optional()?;
        id.as_deref().map(Id::parse).transpose()
    }

    pub(crate) fn apply(&self, revision: &Revision) -> Result<()> {
        apply_revision(&self.db, revision)
    }

    pub(crate) fn has_conflict(&self, id: Id) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS (SELECT 1 FROM conflicts WHERE revision = ?1)",
            [id.to_string()],
            |row| row.get(0),
        )?)
    }

    pub(crate) fn mark_conflict(&self, id: Id) -> Result<()> {
        self.db.execute(
            "INSERT OR IGNORE INTO conflicts VALUES (?1)",
            [id.to_string()],
        )?;
        Ok(())
    }

    pub(crate) fn queue(&self, id: Id, wire: &[u8]) -> Result<()> {
        self.db.execute(
            "INSERT INTO pending VALUES (1, ?1, ?2)",
            params![id.to_string(), wire],
        )?;
        Ok(())
    }

    pub(crate) fn pending(&self) -> Result<Option<(Id, Vec<u8>)>> {
        let pending: Option<(String, Vec<u8>)> = self
            .db
            .query_row("SELECT id, wire FROM pending WHERE slot = 1", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        pending
            .map(|(id, wire)| Ok((Id::parse(&id)?, wire)))
            .transpose()
    }

    pub(crate) fn acknowledge(&mut self, revision: &Revision) -> Result<()> {
        let transaction = self.db.transaction()?;
        insert_revision(&transaction, revision)?;
        apply_revision(&transaction, revision)?;
        transaction.execute("DELETE FROM pending WHERE slot = 1", [])?;
        transaction.commit()?;
        Ok(())
    }
}

fn validate_identity(
    db: &Connection,
    root: &[u8],
    endpoint: &str,
    fingerprint: Hash,
) -> Result<()> {
    let same: bool = db.query_row(
        "SELECT root = ?1 AND endpoint = ?2 AND fingerprint = ?3 FROM identity WHERE slot = 1",
        params![root, endpoint, fingerprint],
        |row| row.get(0),
    )?;
    if !same {
        return Err(Error::State);
    }
    Ok(())
}

fn insert_revision(db: &Connection, revision: &Revision) -> Result<()> {
    db.execute(
        "INSERT INTO revisions VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(id) DO NOTHING",
        params![
            revision.id.to_string(),
            revision.parent.map(|parent| parent.to_string()),
            revision.path,
            revision.digest,
            revision.wire_digest
        ],
    )?;
    Ok(())
}

fn apply_revision(db: &Connection, revision: &Revision) -> Result<()> {
    db.execute(
        "INSERT INTO files VALUES (?1, ?2) ON CONFLICT(path) DO UPDATE SET revision = excluded.revision",
        params![revision.path, revision.id.to_string()],
    )?;
    Ok(())
}

fn decode_revision(row: &Row<'_>) -> Result<Revision> {
    let id: String = row.get(0)?;
    let parent: Option<String> = row.get(1)?;
    let path: String = row.get(2)?;
    validate_path(&path)?;
    Ok(Revision {
        id: Id::parse(&id)?,
        parent: parent.as_deref().map(Id::parse).transpose()?,
        path,
        digest: row.get(3)?,
        wire_digest: row.get(4)?,
    })
}
