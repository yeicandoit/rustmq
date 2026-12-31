//! Target-side migration admission. Images are quarantined by capture and are never
//! selected by the serving broker, including after a successful transport ACK.
use super::*;
use crate::{
    cluster::network::{MigrationFuture, MigrationReceiver, MigrationSession},
    persistence::ReplicaStage,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

const MAX_CAPTURES: usize = 8;
#[derive(Clone)]
pub(super) struct ReplicaReceiver {
    group: Arc<MetadataGroup<RocksStateMachine>>,
    network: ClusterNetworkFactory,
    local: NodeId,
    budget: Duration,
    root: PathBuf,
    slot: Arc<Semaphore>,
    enabled: Arc<AtomicBool>,
}
impl ReplicaReceiver {
    pub(super) fn new(
        config: &ClusterConfig,
        group: Arc<MetadataGroup<RocksStateMachine>>,
        network: ClusterNetworkFactory,
    ) -> Self {
        Self {
            group,
            network,
            local: NodeId::new(config.node_id),
            budget: Duration::from_millis(config.rpc_timeout_ms),
            root: config.data_dir.join("business-replicas-v1"),
            slot: Arc::new(Semaphore::new(1)),
            enabled: Arc::default(),
        }
    }
    pub(super) fn enable(&self) {
        self.enabled.store(true, Ordering::Release);
    }
    async fn authorize(&self, id: MigrationStreamId) -> Result<()> {
        anyhow::ensure!(
            self.enabled.load(Ordering::Acquire)
                && id.target == self.local
                && id.source != self.local,
            "replica receiver not enabled for this target"
        );
        super::super::forward::leader_read(self.local, &self.group, &self.network, self.budget)
            .await?;
        let epoch = self
            .group
            .state_machine()
            .export_epoch(id.partition, id.migration_id, id.source, self.local)
            .await?;
        anyhow::ensure!(id.source_epoch == epoch, "stale migration source epoch");
        Ok(())
    }
    async fn acquire_slot(&self) -> Result<OwnedSemaphorePermit> {
        // A previous connection may already have sent its last response while its
        // blocking worker is still aborting a transaction. Admit the replacement
        // only after that worker releases the slot, within the OPEN deadline.
        tokio::time::timeout(self.budget / 2, self.slot.clone().acquire_owned())
            .await
            .context("replica receiver busy")?
            .context("replica receiver closed")
    }
    async fn begin(&self, id: MigrationStreamId) -> Result<Box<dyn MigrationSession>> {
        let permit = self.acquire_slot().await?;
        self.authorize(id).await?;
        let root = self.root.clone();
        let image = tokio::task::spawn_blocking(move || Image::new(&root, id, permit)).await??;
        Ok(Box::new(Session {
            receiver: self.clone(),
            id,
            image: Some(image),
            next: 0,
        }))
    }
    async fn inspect<T: Send + 'static>(
        &self,
        scope: MigrationStreamId,
        inspect: impl FnOnce(&Path) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = self.acquire_slot().await?;
        let authorize = || async {
            tokio::time::timeout(self.budget, self.authorize(scope))
                .await
                .context("replica inspection authority timed out")?
        };
        authorize().await?;
        let root = self.root.clone();
        let result = tokio::task::spawn_blocking(move || {
            // A cancelled caller must not free the slot before the DB closes.
            let _permit = permit;
            inspect(&root)
        })
        .await??;
        authorize().await?;
        Ok(result)
    }
}
impl ClusterRuntime {
    /// Inspect a closed local image; its position is not a cutover acknowledgment.
    pub async fn replica_capture_position(&self, id: MigrationStreamId) -> Result<u64> {
        self.replica_receiver
            .inspect(id, move |root| {
                ReplicaStage::recover_position(&capture_path(root, id), id)
            })
            .await
    }
    /// Discover closed local captures for one currently authorized migration.
    /// Sorted by capture ID, not recency. Positions from different captures are unrelated.
    pub async fn replica_capture_positions(
        &self,
        partition: u32,
        migration_id: u64,
        source: NodeId,
        source_epoch: u64,
    ) -> Result<Vec<(MigrationStreamId, u64)>> {
        let scope = MigrationStreamId {
            partition,
            migration_id,
            source,
            source_epoch,
            target: self.replica_receiver.local,
            capture_id: [0; 16], // authorize checks migration scope, not individual captures
        };
        self.replica_receiver
            .inspect(scope, move |root| discover(root, scope))
            .await
    }
}
impl MigrationReceiver for ReplicaReceiver {
    fn open(&self, id: MigrationStreamId) -> MigrationFuture<'_, Box<dyn MigrationSession>> {
        Box::pin(async move { self.begin(id).await.map_err(|e| e.to_string()) })
    }
}
fn capture_prefix(id: MigrationStreamId) -> String {
    format!(
        "p{}-m{}-s{}-e{}-t{}-",
        id.partition, id.migration_id, id.source, id.source_epoch, id.target
    )
}
fn capture_path(root: &Path, id: MigrationStreamId) -> PathBuf {
    root.join(format!(
        "{}{:032x}",
        capture_prefix(id),
        u128::from_be_bytes(id.capture_id)
    ))
}
fn discover(root: &Path, scope: MigrationStreamId) -> Result<Vec<(MigrationStreamId, u64)>> {
    match fs::symlink_metadata(root) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        meta => anyhow::ensure!(meta?.is_dir(), "invalid replica image directory"),
    }
    let prefix = capture_prefix(scope);
    let mut found = Vec::new();
    for (index, entry) in fs::read_dir(root)?.enumerate() {
        anyhow::ensure!(index < MAX_CAPTURES, "replica capture quota exceeded");
        let entry = entry?;
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|n| n.strip_prefix(&prefix)) else {
            continue;
        };
        anyhow::ensure!(
            suffix.len() == 32
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid replica capture name"
        );
        let id = MigrationStreamId {
            capture_id: u128::from_str_radix(suffix, 16)?.to_be_bytes(),
            ..scope
        };
        found.push((id, ReplicaStage::recover_position(&entry.path(), id)?));
    }
    found.sort_unstable_by_key(|(id, _)| id.capture_id);
    Ok(found)
}
struct Image {
    stage: Option<ReplicaStage>,
    path: PathBuf,
    _permit: OwnedSemaphorePermit,
}
impl Image {
    fn new(root: &Path, id: MigrationStreamId, permit: OwnedSemaphorePermit) -> Result<Self> {
        let mut dir = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        if let Err(e) = dir.create(root) {
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(e.into());
            }
        }
        anyhow::ensure!(
            fs::symlink_metadata(root)?.is_dir(),
            "invalid replica image directory"
        );
        anyhow::ensure!(
            fs::read_dir(root)?.take(MAX_CAPTURES).count() < MAX_CAPTURES,
            "replica capture quota exhausted"
        );
        let path = capture_path(root, id);
        dir.create(&path)
            .context("capture directory already exists or is unavailable")?;
        let mut image = Self {
            stage: None,
            path,
            _permit: permit,
        };
        image.stage = Some(ReplicaStage::open_bound(&image.path, id)?);
        // Persist the directory entries as well as the redb commit before acknowledging an image.
        #[cfg(unix)]
        for d in [
            image.path.as_path(),
            root,
            root.parent().context("missing replica parent")?,
        ] {
            fs::File::open(d)?.sync_all()?;
        }
        Ok(image)
    }
    fn write(&mut self, bytes: &[u8]) -> Result<Option<u64>> {
        let stage = self.stage.as_mut().context("closed replica image")?;
        stage.push(bytes)?;
        Ok(stage.position())
    }
}
impl Drop for Image {
    fn drop(&mut self) {
        let keep = self.stage.as_ref().is_some_and(ReplicaStage::has_snapshot);
        drop(self.stage.take());
        if !keep {
            // Only clean a directory exclusively created by this session. Never prune an older capture.
            let _ = fs::remove_file(self.path.join("replica.redb"));
            let _ = fs::remove_dir(&self.path);
        }
    }
}
struct Session {
    receiver: ReplicaReceiver,
    id: MigrationStreamId,
    image: Option<Image>,
    next: u64,
}
impl Session {
    async fn write(&mut self, sequence: u64, bytes: Vec<u8>) -> Result<Option<u64>> {
        anyhow::ensure!(
            sequence == self.next && !bytes.is_empty(),
            "invalid migration chunk sequence or empty data"
        );
        self.next = sequence
            .checked_add(1)
            .context("migration sequence exhausted")?;
        self.receiver.authorize(self.id).await?;
        let mut image = self.image.take().context("replica image closed")?;
        // If disconnected during disk I/O the worker retains its slot until it exits.
        let (image, pos) = tokio::task::spawn_blocking(move || -> Result<_> {
            let pos = image.write(&bytes)?;
            Ok((image, pos))
        })
        .await??;
        self.image = Some(image);
        Ok(pos)
    }
}
impl MigrationSession for Session {
    fn chunk(&mut self, sequence: u64, bytes: Vec<u8>) -> MigrationFuture<'_, Option<u64>> {
        Box::pin(async move { self.write(sequence, bytes).await.map_err(|e| e.to_string()) })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(image) = self.image.take() {
            // Aborting a large open write transaction and closing the DB can block.
            tokio::task::spawn_blocking(move || drop(image));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id() -> MigrationStreamId {
        MigrationStreamId {
            partition: 7,
            migration_id: 13,
            source: NodeId::new(1),
            target: NodeId::new(2),
            source_epoch: 1,
            capture_id: [9; 16],
        }
    }
    fn permit() -> OwnedSemaphorePermit {
        Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap()
    }
    #[test]
    fn discovery_is_scoped_bounded_and_checks_the_image_not_just_the_name() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("replicas");
        assert!(discover(&root, id()).unwrap().is_empty());
        let earlier_id = MigrationStreamId {
            capture_id: [2; 16],
            ..id()
        };
        let other = MigrationStreamId {
            migration_id: 10,
            ..id()
        };
        for candidate in [id(), other, earlier_id] {
            let mut image = Image::new(&root, candidate, permit()).unwrap();
            image.write(b"{\"type\":\"snapshot_begin\",\"format\":\"rustmq.partition\",\"version\":1,\"partition\":7}\n{\"type\":\"snapshot_end\"}\n").unwrap();
        }
        assert_eq!(discover(&root, id()).unwrap(), [(earlier_id, 0), (id(), 0)]);
        for i in 0..MAX_CAPTURES - 2 {
            fs::create_dir(root.join(i.to_string())).unwrap();
        }
        assert!(discover(&root, id())
            .unwrap_err()
            .to_string()
            .contains("quota"));
        fs::remove_dir(root.join("0")).unwrap();
        fs::rename(
            capture_path(&root, other),
            capture_path(
                &root,
                MigrationStreamId {
                    capture_id: [3; 16],
                    ..id()
                },
            ),
        )
        .unwrap();
        assert!(discover(&root, id())
            .unwrap_err()
            .to_string()
            .contains("identity mismatch"));
    }
    #[test]
    fn incomplete_delta_preserves_committed_image_and_quota_never_evicts() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("replicas");
        let mut image = Image::new(&root, id(), permit()).unwrap();
        let bytes = b"{\"type\":\"snapshot_begin\",\"format\":\"rustmq.partition\",\"version\":1,\"partition\":7}\n{\"type\":\"snapshot_end\"}\n{\"type\":\"transaction_begin\",\"position\":1}\n";
        assert_eq!(image.write(bytes).unwrap(), None);
        let db = image.path.join("replica.redb");
        drop(image);
        assert_eq!(
            ReplicaStage::recover_position(&capture_path(&root, id()), id()).unwrap(),
            0
        );
        assert!(Image::new(&root, id(), permit()).is_err());
        for i in 1..MAX_CAPTURES {
            fs::create_dir(root.join(i.to_string())).unwrap();
        }
        let full = Image::new(
            &root,
            MigrationStreamId {
                capture_id: [8; 16],
                ..id()
            },
            permit(),
        )
        .err()
        .unwrap();
        assert!(full.to_string().contains("quota"));
        assert!(db.is_file());
    }
}
