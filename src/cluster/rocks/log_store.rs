use std::{
    fmt::Debug,
    io,
    ops::{Bound, RangeBounds},
};

use openraft::{
    storage::{LogFlushed, RaftLogStorage},
    Entry, ErrorSubject, ErrorVerb, LogId, LogState, RaftLogId, RaftLogReader, StorageError, Vote,
};
use rocksdb::{Direction, IteratorMode, WriteBatch};

use super::{durable_write_options, RocksRaftStore, CF_RAFT_COMMITTED, CF_RAFT_LOG, CF_RAFT_VOTE};
use crate::cluster::{MetadataRaftConfig, NodeId};

const LAST_PURGED_KEY: &[u8] = b"last_purged";
const VOTE_KEY: &[u8] = b"vote";
const COMMITTED_KEY: &[u8] = b"committed";
const ENTRY_PREFIX: u8 = 1;

#[derive(Clone)]
pub struct RocksLogStore {
    store: RocksRaftStore,
}

impl RocksLogStore {
    #[must_use]
    pub fn new(store: RocksRaftStore) -> Self {
        Self { store }
    }

    fn read_value<T>(&self, column_family: &str, key: &[u8]) -> Result<Option<T>, io::Error>
    where
        T: serde::de::DeserializeOwned,
    {
        self.store.ensure_healthy()?;
        let cf = self.store.db().cf_handle(column_family).ok_or_else(|| {
            self.store.fail(
                "resolve column family",
                missing_column_family(column_family),
            )
        })?;
        self.store
            .db()
            .get_cf(&cf, key)
            .map_err(|error| self.store.fail("read consensus value", error))?
            .map(|bytes| {
                rmp_serde::from_slice(&bytes)
                    .map_err(|error| self.store.fail("decode consensus value", error))
            })
            .transpose()
    }

    fn write_value<T>(&self, column_family: &str, key: &[u8], value: &T) -> Result<(), io::Error>
    where
        T: serde::Serialize,
    {
        self.store.ensure_healthy()?;
        let cf = self.store.db().cf_handle(column_family).ok_or_else(|| {
            self.store.fail(
                "resolve column family",
                missing_column_family(column_family),
            )
        })?;
        let bytes = rmp_serde::to_vec_named(value)
            .map_err(|error| self.store.fail("encode consensus value", error))?;
        self.store
            .db()
            .put_cf_opt(&cf, key, bytes, &durable_write_options())
            .map_err(|error| self.store.fail("durably write consensus value", error))
    }

    fn read_entries<RB>(&self, range: RB) -> Result<Vec<Entry<MetadataRaftConfig>>, io::Error>
    where
        RB: RangeBounds<u64>,
    {
        self.store.ensure_healthy()?;
        let start = match range.start_bound() {
            Bound::Included(index) => *index,
            Bound::Excluded(index) => index.checked_add(1).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "log range start overflow")
            })?,
            Bound::Unbounded => 0,
        };
        let cf = self.store.db().cf_handle(CF_RAFT_LOG).ok_or_else(|| {
            self.store.fail(
                "resolve log column family",
                missing_column_family(CF_RAFT_LOG),
            )
        })?;
        let start_key = entry_key(start);
        let iterator = self
            .store
            .db()
            .iterator_cf(&cf, IteratorMode::From(&start_key, Direction::Forward));
        let mut entries = Vec::new();
        for item in iterator {
            let (key, value) =
                item.map_err(|error| self.store.fail("iterate consensus log", error))?;
            let Some(index) = entry_index(&key) else {
                continue;
            };
            if !range.contains(&index) {
                break;
            }
            entries.push(
                rmp_serde::from_slice(&value)
                    .map_err(|error| self.store.fail("decode consensus log entry", error))?,
            );
        }
        Ok(entries)
    }

    fn last_log_id(&self) -> Result<Option<LogId<NodeId>>, io::Error> {
        self.store.ensure_healthy()?;
        let cf = self.store.db().cf_handle(CF_RAFT_LOG).ok_or_else(|| {
            self.store.fail(
                "resolve log column family",
                missing_column_family(CF_RAFT_LOG),
            )
        })?;
        for item in self.store.db().iterator_cf(&cf, IteratorMode::End) {
            let (key, value) =
                item.map_err(|error| self.store.fail("scan last consensus log", error))?;
            if entry_index(&key).is_some() {
                let entry: Entry<MetadataRaftConfig> = rmp_serde::from_slice(&value)
                    .map_err(|error| self.store.fail("decode last consensus log", error))?;
                return Ok(Some(*entry.get_log_id()));
            }
        }
        Ok(None)
    }

    /// Check the first key past the applied prefix, without decoding log payloads.
    /// Read the purge marker *after* the seek: concurrent compaction cannot hide
    /// a newer acknowledged entry by moving it from the log to last-purged.
    pub(super) fn no_log_after(&self, index: u64) -> io::Result<bool> {
        self.store.ensure_healthy()?;
        let cf = self.store.db().cf_handle(CF_RAFT_LOG).ok_or_else(|| {
            self.store
                .fail("resolve log", missing_column_family(CF_RAFT_LOG))
        })?;
        if let Some(next) = index.checked_add(1) {
            let mut iter = self.store.db().raw_iterator_cf(&cf);
            iter.seek(entry_key(next));
            let newer = iter.key().and_then(entry_index).is_some();
            iter.status()
                .map_err(|e| self.store.fail("inspect witness log suffix", e))?;
            if newer {
                return Ok(false);
            }
        }
        Ok(self
            .read_value::<LogId<NodeId>>(CF_RAFT_LOG, LAST_PURGED_KEY)?
            .is_none_or(|id| id.index <= index))
    }
    fn append_entries<I>(&self, entries: I) -> Result<(), io::Error>
    where
        I: IntoIterator<Item = Entry<MetadataRaftConfig>>,
    {
        self.store.ensure_healthy()?;
        let cf = self.store.db().cf_handle(CF_RAFT_LOG).ok_or_else(|| {
            self.store.fail(
                "resolve log column family",
                missing_column_family(CF_RAFT_LOG),
            )
        })?;
        let mut batch = WriteBatch::default();
        for entry in entries {
            let bytes = rmp_serde::to_vec_named(&entry)
                .map_err(|error| self.store.fail("encode consensus log entry", error))?;
            batch.put_cf(&cf, entry_key(entry.log_id.index), bytes);
        }
        self.write_batch(batch)
    }

    fn write_batch(&self, batch: WriteBatch) -> Result<(), io::Error> {
        self.store.ensure_healthy()?;
        self.store
            .db()
            .write_opt(batch, &durable_write_options())
            .map_err(|error| self.store.fail("durably write consensus log batch", error))
    }

    pub(super) fn validate(&self) -> Result<(), io::Error> {
        self.store.ensure_healthy()?;
        let log_cf = self.store.db().cf_handle(CF_RAFT_LOG).ok_or_else(|| {
            self.store.fail(
                "resolve log column family",
                missing_column_family(CF_RAFT_LOG),
            )
        })?;
        // Big-endian entry keys sort by index, before LAST_PURGED_KEY. Keep
        // the first ID for the boundary check in this same iterator view.
        let mut first = None;
        let mut previous = None;
        for item in self.store.db().iterator_cf(&log_cf, IteratorMode::Start) {
            let (key, value) =
                item.map_err(|error| self.store.fail("scan consensus log at startup", error))?;
            if key.as_ref() == LAST_PURGED_KEY {
                let purged = rmp_serde::from_slice::<LogId<NodeId>>(&value).map_err(|error| {
                    self.store
                        .fail("decode last-purged log ID at startup", error)
                })?;
                if let Some(first) = first {
                    self.validate_successor(purged, first)?;
                }
            } else if let Some(index) = entry_index(&key) {
                let entry: Entry<MetadataRaftConfig> = rmp_serde::from_slice(&value)
                    .map_err(|error| self.store.fail("decode consensus log at startup", error))?;
                if entry.log_id.index != index {
                    return Err(self.store.fail(
                        "validate consensus log at startup",
                        format!(
                            "entry key index {index} does not match encoded index {}",
                            entry.log_id.index
                        ),
                    ));
                }
                if let Some(previous) = previous {
                    self.validate_successor(previous, entry.log_id)?;
                } else {
                    first = Some(entry.log_id);
                }
                previous = Some(entry.log_id);
            } else {
                return Err(self.store.fail(
                    "validate consensus log at startup",
                    "unknown key in raft_log column family",
                ));
            }
        }

        self.validate_singleton_column_family(CF_RAFT_VOTE, VOTE_KEY)?;
        self.validate_singleton_column_family(CF_RAFT_COMMITTED, COMMITTED_KEY)?;
        let _: Option<Vote<NodeId>> = self.read_value(CF_RAFT_VOTE, VOTE_KEY)?;
        let _: Option<Option<LogId<NodeId>>> = self.read_value(CF_RAFT_COMMITTED, COMMITTED_KEY)?;
        Ok(())
    }

    fn validate_successor(&self, previous: LogId<NodeId>, next: LogId<NodeId>) -> io::Result<()> {
        if previous.index.checked_add(1) != Some(next.index) {
            return Err(self.store.fail(
                "validate consensus log at startup",
                format!("nonconsecutive log indexes: {previous} followed by {next}"),
            ));
        }
        if previous.leader_id.term > next.leader_id.term {
            return Err(self.store.fail(
                "validate consensus log at startup",
                format!("leader term decreased: {previous} followed by {next}"),
            ));
        }
        Ok(())
    }
    fn validate_singleton_column_family(
        &self,
        column_family: &str,
        expected_key: &[u8],
    ) -> Result<(), io::Error> {
        let cf = self.store.db().cf_handle(column_family).ok_or_else(|| {
            self.store.fail(
                "resolve singleton column family",
                missing_column_family(column_family),
            )
        })?;
        for item in self.store.db().iterator_cf(&cf, IteratorMode::Start) {
            let (key, _) = item.map_err(|error| {
                self.store
                    .fail("scan singleton column family at startup", error)
            })?;
            if key.as_ref() != expected_key {
                return Err(self.store.fail(
                    "validate singleton column family at startup",
                    format!("unknown key in {column_family} column family"),
                ));
            }
        }
        Ok(())
    }
}

impl RaftLogReader<MetadataRaftConfig> for RocksLogStore {
    async fn try_get_log_entries<RB>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<MetadataRaftConfig>>, StorageError<NodeId>>
    where
        RB: RangeBounds<u64> + Clone + Debug + Send,
    {
        self.read_entries(range).map_err(read_logs_error)
    }
}

impl RaftLogStorage<MetadataRaftConfig> for RocksLogStore {
    type LogReader = Self;

    async fn get_log_state(
        &mut self,
    ) -> Result<LogState<MetadataRaftConfig>, StorageError<NodeId>> {
        let last_purged_log_id = self
            .read_value(CF_RAFT_LOG, LAST_PURGED_KEY)
            .map_err(read_logs_error)?;
        let last_log_id = self
            .last_log_id()
            .map_err(read_logs_error)?
            .or(last_purged_log_id);
        Ok(LogState {
            last_purged_log_id,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<(), StorageError<NodeId>> {
        self.write_value(CF_RAFT_VOTE, VOTE_KEY, vote)
            .map_err(write_vote_error)
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>, StorageError<NodeId>> {
        self.read_value(CF_RAFT_VOTE, VOTE_KEY)
            .map_err(read_vote_error)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<NodeId>>,
    ) -> Result<(), StorageError<NodeId>> {
        self.write_value(CF_RAFT_COMMITTED, COMMITTED_KEY, &committed)
            .map_err(write_logs_error)
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<NodeId>>, StorageError<NodeId>> {
        Ok(self
            .read_value::<Option<LogId<NodeId>>>(CF_RAFT_COMMITTED, COMMITTED_KEY)
            .map_err(read_logs_error)?
            .flatten())
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<MetadataRaftConfig>,
    ) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<MetadataRaftConfig>> + Send,
        I::IntoIter: Send,
    {
        match self.append_entries(entries) {
            Ok(()) => {
                callback.log_io_completed(Ok(()));
                Ok(())
            }
            Err(error) => {
                callback.log_io_completed(Err(io::Error::other(error.to_string())));
                Err(write_logs_error(error))
            }
        }
    }

    async fn truncate(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        self.store.ensure_healthy().map_err(write_logs_error)?;
        let cf = self.store.db().cf_handle(CF_RAFT_LOG).ok_or_else(|| {
            write_logs_error(self.store.fail(
                "resolve log column family",
                missing_column_family(CF_RAFT_LOG),
            ))
        })?;
        let mut batch = WriteBatch::default();
        let start = entry_key(log_id.index);
        for item in self
            .store
            .db()
            .iterator_cf(&cf, IteratorMode::From(&start, Direction::Forward))
        {
            let (key, _) = item.map_err(|error| {
                read_logs_error(self.store.fail("iterate logs for truncation", error))
            })?;
            if entry_index(&key).is_none() {
                continue;
            }
            batch.delete_cf(&cf, key);
        }
        self.write_batch(batch).map_err(write_logs_error)
    }

    async fn purge(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let current: Option<LogId<NodeId>> = self
            .read_value(CF_RAFT_LOG, LAST_PURGED_KEY)
            .map_err(read_logs_error)?;
        if current.as_ref() > Some(&log_id) {
            return Err(write_logs_error(io::Error::new(
                io::ErrorKind::InvalidData,
                "last-purged log ID moved backwards",
            )));
        }

        let cf = self.store.db().cf_handle(CF_RAFT_LOG).ok_or_else(|| {
            write_logs_error(self.store.fail(
                "resolve log column family",
                missing_column_family(CF_RAFT_LOG),
            ))
        })?;
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &cf,
            LAST_PURGED_KEY,
            rmp_serde::to_vec_named(&log_id).map_err(|error| {
                write_logs_error(self.store.fail("encode last-purged log ID", error))
            })?,
        );
        for item in self.store.db().iterator_cf(&cf, IteratorMode::Start) {
            let (key, _) = item.map_err(|error| {
                read_logs_error(self.store.fail("iterate logs for purge", error))
            })?;
            let Some(index) = entry_index(&key) else {
                continue;
            };
            if index > log_id.index {
                break;
            }
            batch.delete_cf(&cf, key);
        }
        self.write_batch(batch).map_err(write_logs_error)
    }
}

fn entry_key(index: u64) -> [u8; 9] {
    let mut key = [0_u8; 9];
    key[0] = ENTRY_PREFIX;
    key[1..].copy_from_slice(&index.to_be_bytes());
    key
}

fn entry_index(key: &[u8]) -> Option<u64> {
    if key.len() != 9 || key[0] != ENTRY_PREFIX {
        return None;
    }
    let bytes: [u8; 8] = key[1..].try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
}

fn read_logs_error(error: io::Error) -> StorageError<NodeId> {
    StorageError::from_io_error(ErrorSubject::Logs, ErrorVerb::Read, error)
}

fn write_logs_error(error: io::Error) -> StorageError<NodeId> {
    StorageError::from_io_error(ErrorSubject::Logs, ErrorVerb::Write, error)
}

fn read_vote_error(error: io::Error) -> StorageError<NodeId> {
    StorageError::from_io_error(ErrorSubject::Vote, ErrorVerb::Read, error)
}

fn write_vote_error(error: io::Error) -> StorageError<NodeId> {
    StorageError::from_io_error(ErrorSubject::Vote, ErrorVerb::Write, error)
}

fn missing_column_family(name: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("missing RocksDB column family {name}"),
    )
}

#[cfg(test)]
mod tests {
    use openraft::{CommittedLeaderId, EntryPayload};

    use super::*;

    fn entry(index: u64) -> Entry<MetadataRaftConfig> {
        Entry {
            log_id: LogId::new(CommittedLeaderId::new(1, NodeId::new(1)), index),
            payload: EntryPayload::Blank,
        }
    }

    // Seed durable IDs directly so the same startup path sees both plausible
    // stores and states (e.g. an overlapping purge) that purge() cannot write.
    fn validate_fixture(purged: Option<(u64, u64)>, retained: &[(u64, u64)]) -> io::Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let log = RocksLogStore::new(RocksRaftStore::open(dir.path()).unwrap());
        let id = |(term, index)| LogId::new(CommittedLeaderId::new(term, NodeId::new(1)), index);
        if let Some(purged) = purged {
            log.write_value(CF_RAFT_LOG, LAST_PURGED_KEY, &id(purged))
                .unwrap();
        }
        log.append_entries(retained.iter().map(|&pair| Entry {
            log_id: id(pair),
            payload: EntryPayload::Blank,
        }))
        .unwrap();
        log.validate()
    }
    #[test]
    fn startup_rejects_holes_between_retained_entries() {
        let err = validate_fixture(None, &[(1, 7), (1, 8), (2, 10)]).unwrap_err();
        assert!(err.to_string().contains("nonconsecutive log indexes"));
    }
    #[test]
    fn startup_rejects_gaps_and_overlap_at_purge_boundary() {
        for first in [6, 7, 9] {
            let err = validate_fixture(Some((2, 7)), &[(2, first)]).unwrap_err();
            assert!(err.to_string().contains("nonconsecutive log indexes"));
        }
    }
    #[test]
    fn startup_rejects_decreasing_terms_within_log_and_after_purge() {
        for err in [
            validate_fixture(None, &[(2, 8), (4, 9), (3, 10)]).unwrap_err(),
            validate_fixture(Some((4, 8)), &[(3, 9)]).unwrap_err(),
        ] {
            assert!(err.to_string().contains("leader term decreased"));
        }
    }
    #[test]
    fn startup_accepts_empty_fully_purged_and_contiguous_logs() {
        validate_fixture(None, &[]).unwrap();
        validate_fixture(Some((3, u64::MAX)), &[]).unwrap();
        validate_fixture(None, &[(1, 7), (1, 8), (4, 9)]).unwrap();
        validate_fixture(Some((2, 7)), &[(2, 8), (4, 9)]).unwrap();
    }
    #[tokio::test]
    async fn unseen_committed_suffix_disqualifies_a_witness_even_after_purge_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut log = RocksLogStore::new(RocksRaftStore::open(dir.path()).unwrap());
        log.append_entries([entry(7)]).unwrap();
        assert!(log.no_log_after(7).unwrap());
        log.append_entries([entry(8)]).unwrap();
        // It is too early to rely on the local commit index or state machine.
        assert!(!log.no_log_after(7).unwrap());
        log.save_committed(Some(entry(8).log_id)).await.unwrap();
        log.purge(entry(8).log_id).await.unwrap();
        assert!(!log.no_log_after(7).unwrap());
        drop(log);
        let reopened = RocksLogStore::new(RocksRaftStore::open(dir.path()).unwrap());
        assert!(!reopened.no_log_after(7).unwrap());
        assert!(reopened.no_log_after(8).unwrap());
    }
    #[tokio::test]
    async fn malformed_consensus_data_latches_the_store_fail_closed() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let store = RocksRaftStore::open(directory.path()).expect("open RocksDB");
        let log_cf = store
            .db()
            .cf_handle(CF_RAFT_LOG)
            .expect("log column family");
        store
            .db()
            .put_cf(&log_cf, entry_key(7), b"not-messagepack")
            .expect("inject malformed log entry");
        let mut log = RocksLogStore::new(store.clone());

        assert!(log.try_get_log_entries(7..=7).await.is_err());
        assert!(store
            .failure_reason()
            .expect("latched storage failure")
            .contains("decode consensus log entry"));

        store
            .db()
            .delete_cf(&log_cf, entry_key(7))
            .expect("repair malformed bytes outside store API");
        assert!(log.save_vote(&Vote::new(1, NodeId::new(1))).await.is_err());
        assert!(log.try_get_log_entries(..).await.is_err());
    }

    #[tokio::test]
    async fn atomically_appends_truncates_purges_and_recovers_log_state() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let store = RocksRaftStore::open(directory.path()).expect("open RocksDB");
        let mut log = RocksLogStore::new(store.clone());

        log.append_entries([entry(1), entry(2), entry(3)])
            .expect("append durable log batch");
        assert_eq!(
            log.try_get_log_entries(1..=3)
                .await
                .expect("read logs")
                .len(),
            3
        );

        log.truncate(entry(3).log_id).await.expect("truncate log");
        assert_eq!(
            log.try_get_log_entries(..)
                .await
                .expect("read truncated logs")
                .into_iter()
                .map(|entry| entry.log_id.index)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
        log.purge(entry(1).log_id).await.expect("purge log");
        assert!(log.purge(entry(0).log_id).await.is_err());
        assert_eq!(
            log.get_log_state().await.expect("read log state"),
            LogState {
                last_purged_log_id: Some(entry(1).log_id),
                last_log_id: Some(entry(2).log_id),
            }
        );

        let vote = Vote::new_committed(2, NodeId::new(1));
        log.save_vote(&vote).await.expect("save vote");
        log.save_committed(Some(entry(2).log_id))
            .await
            .expect("save committed");
        drop(log);
        drop(store);

        let reopened = RocksRaftStore::open(directory.path()).expect("reopen RocksDB");
        let mut recovered = RocksLogStore::new(reopened);
        assert_eq!(
            recovered.read_vote().await.expect("recover vote"),
            Some(vote)
        );
        assert_eq!(
            recovered.read_committed().await.expect("recover committed"),
            Some(entry(2).log_id)
        );
        assert_eq!(
            recovered.get_log_state().await.expect("recover log state"),
            LogState {
                last_purged_log_id: Some(entry(1).log_id),
                last_log_id: Some(entry(2).log_id),
            }
        );
    }
}
