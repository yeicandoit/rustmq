//! V1 wire format: concatenate chunks, then split on LF. Each UTF-8 JSON object
//! has a `type`. `snapshot_begin` names the format, version and partition. Stage
//! its records until `snapshot_end`. Stage each subsequent `transaction_begin`
//! through its matching `transaction_end` (capture-local position starting at 1).
//! A put carries a typed persistence `record` including revision; a delete carries
//! its revision. Discard unfinished units on error or disconnect. No end-of-stream
//! or cutover guarantee is implied by catching up.
use super::{partition_snapshot::SnapshotCursor, *};
use std::sync::Weak;
use tokio::task::JoinHandle;

const CHUNK_BYTES: usize = 64 * 1024;
const SNAPSHOT_ROW_BYTES: usize = 8 * 1024 * 1024; // key + stored JSON before decoding

pub(crate) use replica_stage::ReplicaStage;
mod replica_stage;
const FORMAT: &str = "rustmq.partition";
const VERSION: u32 = 1;
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Frame {
    SnapshotBegin {
        format: String,
        version: u32,
        partition: u32,
    },
    SnapshotEnd {},
    TransactionBegin {
        position: u64,
    },
    TransactionEnd {
        position: u64,
    },
    PutSession {
        client_id: String,
        record: PersistentSession,
    },
    DeleteSession {
        client_id: String,
        revision: u64,
    },
    PutWill {
        client_id: String,
        record: PersistentPendingWill,
    },
    DeleteWill {
        client_id: String,
        revision: u64,
    },
    PutRetained {
        topic: String,
        record: PersistentRetained,
    },
    DeleteRetained {
        topic: String,
        revision: u64,
    },
}
impl Frame {
    fn business(op: StoreOperation) -> Result<Self> {
        use StoreOperation::*;
        Ok(match op {
            PutSession { client_id, record } => Self::PutSession { client_id, record },
            DeleteSession {
                client_id,
                revision,
            } => Self::DeleteSession {
                client_id,
                revision,
            },
            PutWill { client_id, record } => Self::PutWill { client_id, record },
            DeleteWill {
                client_id,
                revision,
            } => Self::DeleteWill {
                client_id,
                revision,
            },
            PutRetained { topic, record } => Self::PutRetained { topic, record },
            DeleteRetained { topic, revision } => Self::DeleteRetained { topic, revision },
            _ => bail!("non-business partition operation"),
        })
    }
    fn line(&self) -> Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

struct Source {
    snapshot: Option<PartitionSnapshot>,
    cursor: Option<SnapshotCursor>,
    changes: PartitionChanges,
    batch: Option<(Arc<RawBatch>, usize)>,
    live: Weak<()>,
}
impl Source {
    fn next_frame(&mut self) -> Result<Option<Frame>> {
        if let Some(snapshot) = self.snapshot.take() {
            self.cursor = Some(SnapshotCursor::new(&snapshot)?);
        }
        if let Some(cursor) = &mut self.cursor {
            if let Some(op) = cursor.next(SNAPSHOT_ROW_BYTES, || self.live.strong_count() == 0)? {
                return Frame::business(op).map(Some);
            }
            self.cursor = None;
            return Ok(Some(Frame::SnapshotEnd {}));
        }
        if let Some((batch, i)) = &mut self.batch {
            if *i < batch.len() {
                let op = batch.operation(*i)?;
                *i += 1;
                return Frame::business(op).map(Some);
            }
            self.batch = None;
            self.changes.advance();
            return Ok(Some(Frame::TransactionEnd {
                position: self.changes.position(),
            }));
        }
        let Some(batch) = self.changes.read_raw()? else {
            return Ok(None);
        };
        self.batch = Some((batch, 0));
        Ok(Some(Frame::TransactionBegin {
            position: self.changes.position() + 1,
        }))
    }
}

type ReadFrame = JoinHandle<Result<(Source, Option<Vec<u8>>)>>;
/// Pull-based source of LF-delimited UTF-8 JSON frames (`rustmq.partition` v1).
/// Snapshot rows are limited to 8 MiB of key plus stored JSON. At most one frame
/// and one replay batch are buffered, independent of snapshot size.
/// No background polling. An error is terminal: restart with
/// a fresh capture. Dropping a read future keeps its pending frame in the export.
pub struct PartitionExport {
    _live: Arc<()>,
    source: Option<Source>,
    pending: Option<ReadFrame>,
    frame: std::vec::IntoIter<u8>,
}
impl Drop for PartitionExport {
    fn drop(&mut self) {
        // Cancel queued work. A running blocking read finishes its single frame;
        // a sparse snapshot scan also checks `live` between index entries.
        if let Some(task) = &self.pending {
            task.abort();
        }
    }
}
impl PartitionExport {
    /// Requires the paired, unadvanced cursor from the same `partition_catch_up`.
    pub fn new(snapshot: PartitionSnapshot, changes: PartitionChanges) -> Result<Self> {
        anyhow::ensure!(
            snapshot.capture.ptr_eq(&Arc::downgrade(&changes.token)) && changes.position() == 0,
            "expected paired snapshot and initial change cursor"
        );
        let frame = Frame::SnapshotBegin {
            format: FORMAT.into(),
            version: VERSION,
            partition: snapshot.partition(),
        }
        .line()?
        .into_iter();
        let live = Arc::new(());
        Ok(Self {
            source: Some(Source {
                snapshot: Some(snapshot),
                cursor: None,
                changes,
                batch: None,
                live: Arc::downgrade(&live),
            }),
            pending: None,
            frame,
            _live: live,
        })
    }
    /// Return up to 64 KiB. `None` means caught up at this read only.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        if self.frame.len() == 0 {
            if self.pending.is_none() {
                let mut source = self.source.take().context("partition export failed")?;
                self.pending = Some(tokio::task::spawn_blocking(move || {
                    let bytes = source.next_frame()?.map(|f| f.line()).transpose()?;
                    Ok((source, bytes))
                }));
            }
            let result = self.pending.as_mut().unwrap().await;
            self.pending = None;
            let (source, bytes) = result??;
            self.source = Some(source);
            let Some(bytes) = bytes else { return Ok(None) };
            self.frame = bytes.into_iter();
        }
        let chunk = self.frame.by_ref().take(CHUNK_BYTES).collect();
        if self.frame.len() == 0 {
            self.frame = Vec::new().into_iter();
        }
        Ok(Some(chunk))
    }
}

#[cfg(test)]
mod tests;
