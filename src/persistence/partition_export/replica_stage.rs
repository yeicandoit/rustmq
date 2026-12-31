//! Isolated target for one V1 capture. The caller owns the private directory,
//! including cleanup. Never resume a stream after restart/error: read the last
//! committed image if needed, and start a new capture in a fresh directory.
use super::*;
use crate::cluster::forward::{key_partition, PARTITION_COUNT};
use crate::cluster::runtime::MigrationStreamId;
use anyhow::ensure;
use redb::{backends::FileBackend, StorageBackend, WriteTransaction};
use std::{
    io,
    path::{Path, PathBuf},
};

const IMAGE: &str = "replica.redb";
const STREAM: &str = "replica/stream";
const POSITION: &str = "replica/position";
const PARTITION: &str = "replica/partition";
const FRAME_BYTES: usize = 16 << 20;
const UNIT_BYTES: usize = 64 << 20;
const UNIT_ROWS: usize = 65_536;
const IMAGE_KEYS: usize = 262_144; // includes tombstones across committed deltas
const FILE_BYTES: u64 = 256 << 20;

// Logical row budgets alone don't bound B-tree overhead or old redb pages.
#[derive(Debug)]
struct CappedFile(FileBackend);
impl StorageBackend for CappedFile {
    fn len(&self) -> io::Result<u64> {
        self.0.len()
    }
    fn read(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        check_extent(offset.saturating_add(len as u64))?;
        self.0.read(offset, len)
    }
    fn sync_data(&self, eventual: bool) -> io::Result<()> {
        self.0.sync_data(eventual)
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        check_extent(len)?;
        self.0.set_len(len)
    }
    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        check_extent(offset.saturating_add(data.len() as u64))?;
        self.0.write(offset, data)
    }
}
fn check_extent(end: u64) -> io::Result<()> {
    if end > FILE_BYTES {
        Err(io::Error::other("replica file size limit"))
    } else {
        Ok(())
    }
}

fn validate_id(id: MigrationStreamId) -> Result<()> {
    ensure!(
        id.partition < PARTITION_COUNT
            && id.migration_id != 0
            && id.source_epoch != 0
            && id.source.is_set()
            && id.target.is_set()
            && id.source != id.target,
        "invalid replica stream identity"
    );
    Ok(())
}

// The caller owns the private capture directory. Reject links anywhere in its path.
// On Linux pin each verified directory before looking up the next component, so
// renaming a checked directory cannot redirect creation or recovery.
fn image_file(directory: &Path, create: bool) -> Result<fs::File> {
    use std::path::Component;
    let mut path = PathBuf::new();
    #[cfg(target_os = "linux")]
    let mut pinned = None;
    for part in std::path::absolute(directory)?.components() {
        ensure!(
            part != Component::ParentDir,
            "invalid replica directory traversal"
        );
        path.push(part);
        if matches!(part, Component::Prefix(_)) {
            continue;
        }
        let metadata = fs::symlink_metadata(&path)?;
        ensure!(metadata.is_dir(), "invalid replica directory");
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let dir = fs::File::open(&path)?;
            verify_inode(&metadata, &dir.metadata()?)?;
            path = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
            pinned = Some(dir);
        }
    }
    path.push(IMAGE);
    let mut options = fs::File::options();
    options.read(true).write(true);
    let file = if create {
        options.create_new(true).open(path)?
    } else {
        let metadata = fs::symlink_metadata(&path)?;
        ensure!(metadata.is_file(), "invalid replica image file");
        let file = options.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let opened = file.metadata()?;
            verify_inode(&metadata, &opened)?;
            ensure!(opened.nlink() == 1, "linked replica image");
        }
        file
    };
    #[cfg(target_os = "linux")]
    drop(pinned);
    Ok(file)
}
#[cfg(unix)]
fn verify_inode(before: &fs::Metadata, after: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    ensure!(
        (before.dev(), before.ino()) == (after.dev(), after.ino()),
        "replica path changed"
    );
    Ok(())
}
struct Unit {
    tx: WriteTransaction,
    position: u64,
    bytes: usize,
    rows: usize,
    // SnapshotCursor visits session, Will, retained, each in key order.
    last: Option<(u8, String)>,
}

/// Synchronous LF-framed receiver. A complete snapshot has position zero.
/// Drop aborts an unfinished unit. An error is terminal for this receiver.
pub(crate) struct ReplicaStage {
    // Drop the writer before Database::drop attempts its maintenance transaction.
    unit: Option<Unit>,
    db: Database,
    image_keys: usize,
    partition: u32,
    stream: Option<MigrationStreamId>,
    committed: Option<u64>,
    line: Vec<u8>,
    failed: bool,
}
impl ReplicaStage {
    #[cfg(test)]
    pub(crate) fn open(directory: &Path, partition: u32) -> Result<Self> {
        Self::create(directory, partition, None)
    }
    pub(crate) fn open_bound(directory: &Path, id: MigrationStreamId) -> Result<Self> {
        validate_id(id)?;
        Self::create(directory, id.partition, Some(id))
    }
    /// Inspect one closed quarantine image, never reattach its writer or serve it.
    pub(crate) fn recover_position(directory: &Path, expected: MigrationStreamId) -> Result<u64> {
        validate_id(expected)?;
        let backend = CappedFile(FileBackend::new(image_file(directory, false)?)?);
        // redb 2.6.3's backend constructor reopens nonempty files, but initializes
        // empty ones. Check the locked backend before allowing redb to access it.
        ensure!(
            (1..=FILE_BYTES).contains(&backend.len()?),
            "invalid replica image size"
        );
        // redb 2.6.3 asserts some on-disk invariants (e.g. the header layout
        // fits in the file). Keep all redb state local; discard it on unwind.
        std::panic::catch_unwind(move || Self::inspect(backend, expected))
            .map_err(|_| anyhow::anyhow!("corrupt replica image"))?
    }
    fn inspect(backend: CappedFile, expected: MigrationStreamId) -> Result<u64> {
        let db = Database::builder().create_with_backend(backend)?;
        let read = db.begin_read()?;
        for table in [SESSIONS, WILLS, RETAINED] {
            read.open_table(table)?;
        }
        let meta = read.open_table(META)?;
        // Compare the exact, bounded encoding written by the snapshot. Do not
        // deserialize an arbitrarily sized identity or accept unknown fields.
        ensure!(
            meta.get(STREAM)?
                .context("missing replica identity")?
                .value()
                == serde_json::to_vec(&expected)?,
            "replica identity mismatch"
        );
        ensure!(
            meta.get(PARTITION)?
                .context("missing replica partition")?
                .value()
                == serde_json::to_vec(&expected.partition)?,
            "replica partition mismatch"
        );
        let position = meta.get(POSITION)?.context("missing replica position")?;
        ensure!(
            position.value().len() <= 20,
            "invalid replica position length"
        );
        Ok(serde_json::from_slice(position.value())?)
    }
    fn create(directory: &Path, partition: u32, stream: Option<MigrationStreamId>) -> Result<Self> {
        ensure!(partition < PARTITION_COUNT, "invalid replica partition");
        let file = image_file(directory, true)?;
        let db = Database::builder().create_with_backend(CappedFile(FileBackend::new(file)?))?;
        Ok(Self {
            db,
            image_keys: 0,
            partition,
            stream,
            committed: None,
            unit: None,
            line: Vec::new(),
            failed: false,
        })
    }
    pub(crate) fn has_snapshot(&self) -> bool {
        self.committed.is_some()
    }
    pub(crate) fn position(&self) -> Option<u64> {
        if self.failed || self.unit.is_some() || !self.line.is_empty() {
            None
        } else {
            self.committed
        }
    }
    pub(crate) fn push(&mut self, bytes: &[u8]) -> Result<()> {
        ensure!(!self.failed, "replica stage failed; restart capture");
        let result = self.consume(bytes);
        if result.is_err() {
            self.failed = true;
            self.unit = None; // abort, even if earlier rows in this push were accepted
            self.line = Vec::new();
        }
        result
    }
    fn consume(&mut self, bytes: &[u8]) -> Result<()> {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            ensure!(
                part.len() <= FRAME_BYTES - self.line.len(),
                "replica frame size limit"
            );
            self.line.extend_from_slice(part);
            if part.ends_with(b"\n") {
                let size = self.line.len();
                let frame = serde_json::from_slice(&self.line).context("invalid replica frame")?;
                self.line.clear();
                self.accept(frame, size)?;
            }
        }
        Ok(())
    }
    fn accept(&mut self, frame: Frame, size: usize) -> Result<()> {
        match frame {
            Frame::SnapshotBegin {
                format,
                version,
                partition,
            } => {
                ensure!(
                    self.unit.is_none()
                        && self.committed.is_none()
                        && format == FORMAT
                        && version == VERSION
                        && partition == self.partition,
                    "unexpected replica snapshot header"
                );
                self.begin(0)?;
            }
            Frame::TransactionBegin { position } => {
                ensure!(
                    self.unit.is_none()
                        && self.committed.and_then(|p| p.checked_add(1)) == Some(position),
                    "unexpected replica transaction position"
                );
                self.begin(position)?;
            }
            Frame::SnapshotEnd {} => self.finish(0)?,
            Frame::TransactionEnd { position } => {
                ensure!(position != 0, "invalid replica transaction end");
                self.finish(position)?;
            }
            row => {
                let unit = self.unit.as_mut().context("replica row outside unit")?;
                ensure!(
                    unit.rows < UNIT_ROWS && size <= UNIT_BYTES - unit.bytes,
                    "replica unit size limit"
                );
                unit.rows += 1;
                unit.bytes += size;
                unit.apply(self.partition, row, &mut self.image_keys)?;
            }
        }
        Ok(())
    }
    fn begin(&mut self, position: u64) -> Result<()> {
        let tx = self.db.begin_write()?;
        if position == 0 {
            for table in [SESSIONS, WILLS, RETAINED] {
                tx.open_table(table)?;
            }
            let mut meta = tx.open_table(META)?;
            meta.insert(PARTITION, serde_json::to_vec(&self.partition)?.as_slice())?;
            if let Some(id) = self.stream {
                meta.insert(STREAM, serde_json::to_vec(&id)?.as_slice())?;
            }
        }
        self.unit = Some(Unit {
            tx,
            position,
            bytes: 0,
            rows: 0,
            last: None,
        });
        Ok(())
    }
    fn finish(&mut self, position: u64) -> Result<()> {
        let unit = self.unit.take().context("replica end outside unit")?;
        ensure!(
            unit.position == position && (position == 0 || unit.rows > 0),
            "unexpected replica end or empty delta"
        );
        unit.tx
            .open_table(META)?
            .insert(POSITION, serde_json::to_vec(&position)?.as_slice())?;
        unit.tx.commit()?;
        self.committed = Some(position);
        Ok(())
    }
}
impl Unit {
    fn apply(&mut self, partition: u32, row: Frame, image_keys: &mut usize) -> Result<()> {
        let (family, table, prefix, id, revision, value) = match row {
            Frame::PutSession { client_id, record } => {
                validate_session(&client_id, &record)?;
                (
                    0,
                    SESSIONS,
                    SESSION_REVISION_PREFIX,
                    client_id,
                    record.revision,
                    Some(serde_json::to_vec(&record)?),
                )
            }
            Frame::DeleteSession {
                client_id,
                revision,
            } => {
                validate_client_id(&client_id)?;
                (
                    0,
                    SESSIONS,
                    SESSION_REVISION_PREFIX,
                    client_id,
                    revision,
                    None,
                )
            }
            Frame::PutWill { client_id, record } => {
                validate_pending_will(&client_id, &record)?;
                (
                    1,
                    WILLS,
                    WILL_REVISION_PREFIX,
                    client_id,
                    record.revision,
                    Some(serde_json::to_vec(&record)?),
                )
            }
            Frame::DeleteWill {
                client_id,
                revision,
            } => {
                validate_client_id(&client_id)?;
                (1, WILLS, WILL_REVISION_PREFIX, client_id, revision, None)
            }
            Frame::PutRetained { topic, record } => {
                validate_retained(&topic, &record)?;
                (
                    2,
                    RETAINED,
                    RETAINED_REVISION_PREFIX,
                    topic,
                    record.revision,
                    Some(serde_json::to_vec(&record)?),
                )
            }
            Frame::DeleteRetained { topic, revision } => {
                validate_topic_name(&topic)?;
                (2, RETAINED, RETAINED_REVISION_PREFIX, topic, revision, None)
            }
            _ => bail!("expected replica business row"),
        };
        ensure!(
            key_partition(&id) == partition,
            "wrong replica row partition"
        );
        ensure!(
            (1..u64::MAX).contains(&revision),
            "invalid replica revision"
        );
        if self.position == 0 {
            ensure!(
                self.last
                    .as_ref()
                    .is_none_or(|(f, k)| (*f, k.as_str()) < (family, id.as_str())),
                "duplicate or unordered snapshot row"
            );
        }
        let key = format!("{prefix}{id}");
        let mut meta = self.tx.open_table(META)?;
        if let Some(prev) = meta.get(key.as_str())? {
            ensure!(
                revision > serde_json::from_slice::<u64>(prev.value())?,
                "stale replica revision"
            );
        } else {
            ensure!(*image_keys < IMAGE_KEYS, "replica image key limit");
            *image_keys += 1; // Any subsequent error is terminal for this capture.
        }
        let mut values = self.tx.open_table(table)?;
        if let Some(value) = value {
            values.insert(id.as_str(), value.as_slice())?;
        } else {
            values.remove(id.as_str())?;
        }
        meta.insert(key.as_str(), serde_json::to_vec(&revision)?.as_slice())?;
        if self.position == 0 {
            self.last = Some((family, id));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
