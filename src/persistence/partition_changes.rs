//! A process-local replay window attached to one pinned source snapshot.
use super::*;
use crate::cluster::forward::key_partition;
use std::{collections::VecDeque, sync::Weak};

// One capture per writer. Bounds apply to retained key/value bytes and the number
// of batches and rows, even if a consumer never polls. This is not a durable WAL.
const WINDOW_BYTES: usize = 8 * 1024 * 1024;
const WINDOW_BATCHES: usize = 256;
const BATCH_ROWS: usize = 4096;

struct Row {
    prefix: &'static str,
    key: Box<str>,
    revision: u64,
    value: Option<Vec<u8>>,
}
pub(super) struct RawBatch {
    bytes: usize,
    rows: Vec<Row>,
}
impl RawBatch {
    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }
    pub(super) fn operation(&self, index: usize) -> Result<StoreOperation> {
        let row = &self.rows[index];
        partition_snapshot::decode_business_record(
            row.prefix,
            &row.key,
            row.revision,
            row.value.as_deref(),
        )
    }
}
pub(super) struct PendingBatch {
    partition: u32,
    batch: Option<RawBatch>,
}
impl PendingBatch {
    pub(super) fn new(partition: u32) -> Self {
        Self {
            partition,
            batch: Some(RawBatch {
                bytes: 0,
                rows: Vec::new(),
            }),
        }
    }
    pub(super) fn observe(&mut self, op: &StoreOperation, value: Option<Vec<u8>>) {
        let Some(batch) = self.batch.as_mut() else {
            return;
        };
        use StoreOperation::*;
        let (prefix, key) = match op {
            PutSession { client_id, .. } | DeleteSession { client_id, .. } => {
                (SESSION_REVISION_PREFIX, client_id)
            }
            PutRetained { topic, .. } | DeleteRetained { topic, .. } => {
                (RETAINED_REVISION_PREFIX, topic)
            }
            PutWill { client_id, .. } | DeleteWill { client_id, .. } => {
                (WILL_REVISION_PREFIX, client_id)
            }
            _ => return, // No management records or credentials in business catch-up.
        };
        if key_partition(key) != self.partition {
            return;
        }
        let cost = key.len() + value.as_ref().map_or(0, Vec::capacity) + std::mem::size_of::<Row>();
        if batch.rows.len() >= BATCH_ROWS || cost > WINDOW_BYTES - batch.bytes {
            self.batch = None; // Never split or omit part of a redb commit.
            return;
        }
        batch.bytes += cost;
        batch.rows.push(Row {
            prefix,
            key: key.as_str().into(),
            revision: op.revision(),
            value,
        });
    }
}
pub(super) struct Capture {
    pub(super) partition: u32,
    token: Weak<()>,
    last: u64,
    bytes: usize,
    batches: VecDeque<Arc<RawBatch>>,
}
impl Capture {
    pub(super) fn new(partition: u32, token: Weak<()>) -> Self {
        Self {
            partition,
            token,
            last: 0,
            bytes: 0,
            batches: VecDeque::new(),
        }
    }
    pub(super) fn active(&self) -> bool {
        self.token.strong_count() != 0
    }
    pub(super) fn matches(&self, token: &Weak<()>) -> bool {
        self.token.ptr_eq(token)
    }
    pub(super) fn append(&mut self, pending: PendingBatch) -> bool {
        let Some(batch) = pending.batch else {
            return false;
        };
        if batch.rows.is_empty() {
            return true;
        }
        let Some(last) = self.last.checked_add(1) else {
            return false;
        };
        while self.batches.len() >= WINDOW_BATCHES || batch.bytes > WINDOW_BYTES - self.bytes {
            self.bytes -= self
                .batches
                .pop_front()
                .expect("nonempty full window")
                .bytes;
        }
        self.last = last;
        self.bytes += batch.bytes;
        self.batches.push_back(Arc::new(batch));
        true
    }
    pub(super) fn read_after(&self, after: u64) -> Result<Option<Arc<RawBatch>>> {
        let base = self.last - self.batches.len() as u64;
        anyhow::ensure!(
            (base..=self.last).contains(&after),
            "partition replay gap; take a new snapshot"
        );
        Ok(self.batches.get((after - base) as usize).cloned())
    }
}

/// Clone to checkpoint a position before applying its next batch. Positions are
/// scoped to this capture and cannot be used on another snapshot or after restart.
#[derive(Clone)]
pub struct PartitionChanges {
    sender: mpsc::SyncSender<StoreCommand>,
    pub(super) token: Arc<()>,
    after: u64,
}
impl PartitionChanges {
    pub(super) fn new(sender: mpsc::SyncSender<StoreCommand>, token: Arc<()>) -> Self {
        Self {
            sender,
            token,
            after: 0,
        }
    }
    pub fn position(&self) -> u64 {
        self.after
    }
    /// Return one entire partition-local portion of a commit. None means up to
    /// date at this writer-queue boundary, not a seal or a cutover confirmation.
    pub fn next_batch(&mut self) -> Result<Option<Vec<StoreOperation>>> {
        let Some(batch) = self.read_raw()? else {
            return Ok(None);
        };
        let ops = (0..batch.len())
            .map(|i| batch.operation(i))
            .collect::<Result<_>>()?;
        self.advance();
        Ok(Some(ops))
    }
    pub(super) fn read_raw(&self) -> Result<Option<Arc<RawBatch>>> {
        WriterStore::request(&self.sender, |ack| StoreCommand::ReadCapture {
            token: Arc::downgrade(&self.token),
            after: self.after,
            ack,
        })
    }
    pub(super) fn advance(&mut self) {
        self.after += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: &str = "snapshot_client";
    fn config(dir: &tempfile::TempDir) -> PersistenceConfig {
        PersistenceConfig {
            enabled: true,
            path: dir.path().join("source.redb"),
            sync: false,
            ..Default::default()
        }
    }
    fn put(revision: u64) -> StoreOperation {
        StoreOperation::PutRetained {
            topic: KEY.into(),
            record: PersistentRetained {
                revision,
                publish: PersistentPublish {
                    topic: KEY.into(),
                    packet_id: None,
                    dup: false,
                    qos: 0,
                    retain: true,
                    payload: vec![revision as u8],
                    expires_at_epoch_ms: None,
                    subscription_identifiers: vec![],
                },
            },
        }
    }
    fn delete(revision: u64) -> StoreOperation {
        StoreOperation::DeleteRetained {
            topic: KEY.into(),
            revision,
        }
    }
    #[test]
    fn snapshot_and_tail_cover_async_writer_batches_without_gaps_or_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(&dir);
        let (store, _) = open_store(&cfg).unwrap();
        let p = key_partition(KEY);
        store.apply(vec![put(10)]).unwrap();
        let (base, mut tail) = store.partition_catch_up(p).unwrap();
        assert!(store.partition_catch_up(p).is_err());
        let mut checkpoint = tail.clone();
        // Lower revisions on different keys are valid. Revisions are not stream positions.
        store
            .apply(vec![
                put(11),
                put(10),
                StoreOperation::DeleteSession {
                    client_id: KEY.into(),
                    revision: 2,
                },
                StoreOperation::DeleteDashboardUser {
                    username: KEY.into(),
                    revision: 4,
                },
            ])
            .unwrap();
        let other = "forward/other-1522";
        assert_ne!(key_partition(other), p);
        store
            .apply(vec![
                put(11),
                StoreOperation::DeleteWill {
                    client_id: other.into(),
                    revision: 4,
                },
            ])
            .unwrap();
        store.apply(vec![delete(12)]).unwrap();
        let mut revisions = Vec::new();
        base.visit(|op| {
            revisions.push(op.revision());
            Ok(())
        })
        .unwrap();
        assert_eq!(revisions, [10]);
        for reader in [&mut tail, &mut checkpoint] {
            let ops = reader.next_batch().unwrap().unwrap();
            assert!(
                matches!(&ops[..], [StoreOperation::PutRetained { record, .. }, StoreOperation::DeleteSession { revision: 2, .. }] if record.publish.payload == [11])
            );
            assert!(matches!(
                &reader.next_batch().unwrap().unwrap()[..],
                [StoreOperation::DeleteRetained { revision: 12, .. }]
            ));
            assert!(reader.next_batch().unwrap().is_none());
            assert_eq!(reader.position(), 2);
        }
        drop(base);
        drop(store);
        let (store, _) = open_store(&cfg).unwrap();
        let (_, mut fresh) = store.partition_catch_up(p).unwrap();
        assert!(fresh.next_batch().unwrap().is_none());
        assert!(tail.next_batch().is_err());
    }
    #[test]
    fn slow_reader_detects_eviction_while_current_reader_continues() {
        let token = Arc::new(());
        let partition = key_partition(KEY);
        let mut capture = Capture::new(partition, Arc::downgrade(&token));
        for n in 0..=WINDOW_BATCHES {
            let mut batch = PendingBatch::new(partition);
            batch.observe(&delete(n as u64 + 1), None);
            assert!(capture.append(batch));
        }
        assert!(capture.read_after(0).is_err());
        assert_eq!(capture.read_after(1).unwrap().unwrap().rows[0].revision, 2);
        assert!(capture.read_after(capture.last).unwrap().is_none());
    }
    #[test]
    fn byte_budget_evicts_whole_batches_and_rejects_oversized_values() {
        let token = Arc::new(());
        let p = key_partition(KEY);
        let mut capture = Capture::new(p, Arc::downgrade(&token));
        let batch = |bytes| {
            let mut pending = PendingBatch::new(p);
            pending.observe(&put(1), Some(vec![0; bytes]));
            pending
        };
        assert!(capture.append(batch(WINDOW_BYTES / 2)));
        assert!(capture.append(batch(WINDOW_BYTES / 2)));
        assert!(capture.read_after(0).is_err());
        assert!(capture.read_after(1).unwrap().is_some());
        assert!(!capture.append(batch(WINDOW_BYTES)));
    }
    #[test]
    fn invalid_value_never_returns_a_partial_batch_or_advances_the_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = open_store(&config(&dir)).unwrap();
        let (_, mut tail) = store.partition_catch_up(key_partition(KEY)).unwrap();
        let mut invalid = put(2);
        if let StoreOperation::PutRetained { record, .. } = &mut invalid {
            record.publish.topic = "other".into();
        }
        store.apply(vec![put(1), invalid]).unwrap();
        assert!(tail
            .next_batch()
            .unwrap_err()
            .to_string()
            .contains("key/topic mismatch"));
        assert_eq!(tail.position(), 0);
    }
    #[test]
    fn oversized_commit_invalidates_only_the_capture() {
        let dir = tempfile::tempdir().unwrap();
        let (store, _) = open_store(&config(&dir)).unwrap();
        let p = key_partition(KEY);
        let (_, mut old) = store.partition_catch_up(p).unwrap();
        store
            .apply((1..=BATCH_ROWS as u64 + 1).map(delete).collect())
            .unwrap();
        let (fresh, _) = store.partition_catch_up(p).unwrap();
        assert!(old.next_batch().is_err());
        let mut rows = vec![];
        fresh
            .visit(|op| {
                rows.push(op.revision());
                Ok(())
            })
            .unwrap();
        assert_eq!(rows, [BATCH_ROWS as u64 + 1]);
    }
}
