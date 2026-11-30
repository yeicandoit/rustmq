use std::{
    collections::BTreeSet,
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use anyhow::{Context, Result};
use rocksdb::{
    BlockBasedOptions, ChecksumType, ColumnFamilyDescriptor, DBCompressionType, DBRecoveryMode,
    IteratorMode, Options, ReadOptions, WriteOptions, DB,
};

mod log_store;
mod state_machine;

pub use log_store::RocksLogStore;
pub use state_machine::{open_rocks_storage, RocksStateMachine};

pub const CF_RAFT_LOG: &str = "raft_log";
pub const CF_RAFT_VOTE: &str = "raft_vote";
pub const CF_RAFT_COMMITTED: &str = "raft_committed";
pub const CF_STATE_MACHINE: &str = "state_machine";
pub const CF_MEMBERSHIP: &str = "membership";
pub const CF_SNAPSHOT: &str = "snapshot";

pub const REQUIRED_COLUMN_FAMILIES: [&str; 6] = [
    CF_RAFT_LOG,
    CF_RAFT_VOTE,
    CF_RAFT_COMMITTED,
    CF_STATE_MACHINE,
    CF_MEMBERSHIP,
    CF_SNAPSHOT,
];

const DEFAULT_COLUMN_FAMILY: &str = "default";

/// Shared RocksDB handle for the persistent OpenRaft stores.
///
/// Each durability domain has a dedicated column family. Unknown column
/// families cause startup to fail so a newer or incompatible store cannot be
/// opened while silently ignoring consensus state.
#[derive(Default)]
struct StoreHealth {
    failed: AtomicBool,
    first_failure: Mutex<Option<String>>,
}

#[derive(Clone)]
pub struct RocksRaftStore {
    db: Arc<DB>,
    path: Arc<PathBuf>,
    health: Arc<StoreHealth>,
}

impl RocksRaftStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if path.as_os_str().is_empty() {
            anyhow::bail!("RocksDB Raft storage path must not be empty");
        }

        let existing_database = path.join("CURRENT").exists();
        let mut database_options = Options::default();
        database_options.create_if_missing(true);
        database_options.create_missing_column_families(!existing_database);
        // Consensus writes always use a synced WAL. Full fsync and absolute WAL
        // recovery trade metadata-write latency for refusing acknowledged state
        // loss or a truncated/corrupt WAL after a crash.
        database_options.set_use_fsync(true);
        database_options.set_wal_recovery_mode(DBRecoveryMode::AbsoluteConsistency);
        database_options.set_manual_wal_flush(false);
        database_options.set_paranoid_checks(true);
        database_options.set_atomic_flush(true);

        if existing_database {
            let existing = DB::list_cf(&database_options, path)
                .with_context(|| format!("list RocksDB column families in {}", path.display()))?;
            let allowed = all_column_families().into_iter().collect::<BTreeSet<_>>();
            let unknown = existing
                .iter()
                .filter(|name| !allowed.contains(name.as_str()))
                .cloned()
                .collect::<Vec<_>>();
            if !unknown.is_empty() {
                anyhow::bail!(
                    "RocksDB Raft store {} contains unknown column families: {unknown:?}",
                    path.display()
                );
            }
            let existing = existing.into_iter().collect::<BTreeSet<_>>();
            let missing = REQUIRED_COLUMN_FAMILIES
                .into_iter()
                .filter(|name| !existing.contains(*name))
                .collect::<Vec<_>>();
            if !missing.is_empty() {
                anyhow::bail!(
                    "RocksDB Raft store {} is missing required column families: {missing:?}",
                    path.display()
                );
            }
        }

        let descriptors = all_column_families()
            .into_iter()
            .map(|name| ColumnFamilyDescriptor::new(name, column_family_options(name)))
            .collect::<Vec<_>>();
        let db = DB::open_cf_descriptors(&database_options, path, descriptors)
            .with_context(|| format!("open RocksDB Raft store {}", path.display()))?;

        for name in REQUIRED_COLUMN_FAMILIES {
            if db.cf_handle(name).is_none() {
                anyhow::bail!(
                    "RocksDB Raft store {} is missing required column family {name}",
                    path.display()
                );
            }
        }
        verify_all_checksums(&db, path)?;

        Ok(Self {
            db: Arc::new(db),
            path: Arc::new(path.to_path_buf()),
            health: Arc::new(StoreHealth::default()),
        })
    }

    #[must_use]
    fn db(&self) -> &DB {
        &self.db
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        self.path.as_ref()
    }

    /// Refuse every subsequent consensus-store operation after the first
    /// physical or serialization failure. Continuing with only part of the
    /// Raft state available could acknowledge split or rolled-back state.
    pub(crate) fn ensure_healthy(&self) -> std::result::Result<(), io::Error> {
        if !self.health.failed.load(Ordering::Acquire) {
            return Ok(());
        }
        let reason = self
            .health
            .first_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
            .unwrap_or_else(|| "unknown storage failure".to_owned());
        Err(io::Error::other(format!(
            "RocksDB Raft store is fail-closed after: {reason}"
        )))
    }

    pub(crate) fn fail(&self, operation: &str, error: impl std::fmt::Display) -> io::Error {
        let reason = format!("{operation}: {error}");
        if !self.health.failed.swap(true, Ordering::AcqRel) {
            *self
                .health
                .first_failure
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reason.clone());
        }
        io::Error::other(format!("RocksDB Raft store failure: {reason}"))
    }

    #[cfg(test)]
    fn failure_reason(&self) -> Option<String> {
        self.health
            .first_failure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[must_use]
pub fn all_column_families() -> Vec<&'static str> {
    let mut names = Vec::with_capacity(REQUIRED_COLUMN_FAMILIES.len() + 1);
    names.push(DEFAULT_COLUMN_FAMILY);
    names.extend(REQUIRED_COLUMN_FAMILIES);
    names
}

/// Every acknowledged consensus mutation is appended to the WAL and fsynced
/// before OpenRaft's completion callback runs.
pub(super) fn durable_write_options() -> WriteOptions {
    let mut options = WriteOptions::default();
    options.set_sync(true);
    options.disable_wal(false);
    options
}

fn verify_all_checksums(db: &DB, path: &Path) -> Result<()> {
    for name in all_column_families() {
        let cf = db.cf_handle(name).with_context(|| {
            format!(
                "RocksDB Raft store {} is missing column family {name}",
                path.display()
            )
        })?;
        let mut read_options = ReadOptions::default();
        read_options.set_verify_checksums(true);
        for item in db.iterator_cf_opt(&cf, read_options, IteratorMode::Start) {
            let (key, _) = item.with_context(|| {
                format!(
                    "verify RocksDB checksums in column family {name} at {}",
                    path.display()
                )
            })?;
            if name == DEFAULT_COLUMN_FAMILY {
                anyhow::bail!(
                    "RocksDB Raft store {} contains unexpected data in the default column family (key length {})",
                    path.display(),
                    key.len()
                );
            }
        }
    }
    Ok(())
}

fn column_family_options(name: &str) -> Options {
    let mut options = Options::default();
    let mut block_options = BlockBasedOptions::default();
    block_options.set_checksum_type(ChecksumType::CRC32c);
    options.set_block_based_table_factory(&block_options);
    if matches!(name, CF_RAFT_LOG | CF_STATE_MACHINE | CF_SNAPSHOT) {
        options.set_compression_type(DBCompressionType::Lz4);
    } else {
        options.set_compression_type(DBCompressionType::None);
    }
    options
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_reopens_and_isolates_required_column_families() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let path = directory.path().join("raft");
        let store = RocksRaftStore::open(&path).expect("create RocksDB Raft store");

        let mut actual = DB::list_cf(&Options::default(), &path)
            .expect("list column families")
            .into_iter()
            .collect::<BTreeSet<_>>();
        let expected = all_column_families()
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        assert_eq!(actual, expected);

        for (index, name) in REQUIRED_COLUMN_FAMILIES.into_iter().enumerate() {
            let cf = store.db().cf_handle(name).expect("required column family");
            store
                .db()
                .put_cf(&cf, b"same-key", [index as u8])
                .expect("write isolated column family value");
        }
        for (index, name) in REQUIRED_COLUMN_FAMILIES.into_iter().enumerate() {
            let cf = store.db().cf_handle(name).expect("required column family");
            assert_eq!(
                store
                    .db()
                    .get_cf(&cf, b"same-key")
                    .expect("read isolated column family value"),
                Some(vec![index as u8])
            );
        }

        drop(store);
        let reopened = RocksRaftStore::open(&path).expect("reopen RocksDB Raft store");
        actual = DB::list_cf(&Options::default(), reopened.path())
            .expect("list reopened column families")
            .into_iter()
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn rejects_an_existing_database_missing_required_column_families() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let path = directory.path().join("incomplete");
        drop(DB::open_default(&path).expect("create incomplete RocksDB"));

        let error = RocksRaftStore::open(&path)
            .err()
            .expect("missing consensus column families must fail");
        assert!(error
            .to_string()
            .contains("missing required column families"));
    }

    #[test]
    fn rejects_unknown_column_families() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let path = directory.path().join("unknown");
        let mut options = Options::default();
        options.create_if_missing(true);
        options.create_missing_column_families(true);
        let db = DB::open_cf(&options, &path, ["unknown_state"])
            .expect("create RocksDB with unknown column family");
        drop(db);

        let error = RocksRaftStore::open(&path)
            .err()
            .expect("unknown column family must fail");
        assert!(error.to_string().contains("unknown column families"));
    }

    #[test]
    fn holds_an_exclusive_process_lock_for_the_store_directory() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let store = RocksRaftStore::open(directory.path()).expect("open first RocksDB handle");

        let error = RocksRaftStore::open(directory.path())
            .err()
            .expect("second RocksDB handle must be rejected");
        assert!(
            error.to_string().contains("open RocksDB Raft store"),
            "unexpected lock error: {error:#}"
        );

        drop(store);
        RocksRaftStore::open(directory.path()).expect("lock is released after store drop");
    }

    #[test]
    fn rejects_data_in_the_unused_default_column_family() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let path = directory.path().join("default-data");
        let store = RocksRaftStore::open(&path).expect("create RocksDB Raft store");
        let default_cf = store
            .db()
            .cf_handle(DEFAULT_COLUMN_FAMILY)
            .expect("default column family");
        store
            .db()
            .put_cf(&default_cf, b"unexpected", b"data")
            .expect("inject unexpected default data");
        drop(default_cf);
        drop(store);

        let error = RocksRaftStore::open(&path)
            .err()
            .expect("unexpected default data must fail startup");
        assert!(error.to_string().contains("default column family"));
    }
}
