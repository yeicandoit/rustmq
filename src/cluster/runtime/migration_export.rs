//! Trusted source export and pinned, connection-scoped replica transfer.
use super::*;
use crate::persistence::PartitionExport;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

/// Names one capture, not just the migration: two captures can have different position zeroes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationStreamId {
    pub partition: u32,
    pub migration_id: u64,
    pub source: NodeId,
    pub source_epoch: u64,
    pub target: NodeId,
    pub capture_id: [u8; 16],
}
pub struct MigrationChunk {
    pub stream: MigrationStreamId,
    pub sequence: u64,
    pub bytes: Vec<u8>,
}
pub struct MigrationExport<'a> {
    runtime: &'a ClusterRuntime,
    stream: MigrationStreamId,
    next: u64,
    reader: Option<PartitionExport>,
    pending: Option<Vec<u8>>,
}
impl ClusterRuntime {
    async fn migration_export_epoch(
        &self,
        partition: u32,
        migration_id: u64,
        target: NodeId,
    ) -> Result<u64> {
        let budget = Duration::from_millis(self.config.rpc_timeout_ms);
        let source = NodeId::new(self.config.node_id);
        tokio::time::timeout(budget, async {
            // Partition witnesses authorize forwarding only; an isolated source must
            // not keep exporting after a target leaves or the migration is aborted.
            super::super::forward::leader_read(source, &self.group, &self.network, budget).await?;
            self.state
                .export_epoch(partition, migration_id, source, target)
                .await
        })
        .await
        .context("migration export authority timed out")?
    }
    pub async fn open_migration_export(
        &self,
        partition: u32,
        migration_id: u64,
        target: NodeId,
    ) -> Result<MigrationExport<'_>> {
        let store = self
            .business_store
            .as_ref()
            .context("broker not bound to cluster")?
            .clone();
        let source_epoch = self
            .migration_export_epoch(partition, migration_id, target)
            .await?;
        let mut capture_id = [0; 16];
        SystemRandom::new()
            .fill(&mut capture_id)
            .map_err(|_| anyhow::anyhow!("cannot allocate migration capture ID"))?;
        let reader = tokio::task::spawn_blocking(move || {
            let (base, tail) = store.partition_catch_up(partition)?;
            PartitionExport::new(base, tail)
        })
        .await??;
        Ok(MigrationExport {
            runtime: self,
            stream: MigrationStreamId {
                partition,
                migration_id,
                source: NodeId::new(self.config.node_id),
                source_epoch,
                target,
                capture_id,
            },
            next: 0,
            reader: Some(reader),
            pending: None,
        })
    }
}
impl MigrationExport<'_> {
    /// Errors invalidate the handle. None is an observation of the live tail, never a seal.
    pub async fn next_chunk(&mut self) -> Result<Option<MigrationChunk>> {
        let result = self.read_checked().await;
        if result.is_err() {
            self.pending = None;
            self.reader = None;
        }
        result
    }
    async fn read_checked(&mut self) -> Result<Option<MigrationChunk>> {
        let reader = self.reader.as_mut().context("migration export closed")?;
        if self.pending.is_none() {
            self.pending = reader.next_chunk().await?;
        }
        // Keep bytes across cancellation of the quorum read. No cursor can advance
        // past bytes which the consumer never received.
        let id = self.stream;
        let epoch = self
            .runtime
            .migration_export_epoch(id.partition, id.migration_id, id.target)
            .await?;
        anyhow::ensure!(epoch == id.source_epoch, "migration source epoch changed");
        let Some(bytes) = self.pending.take() else {
            return Ok(None);
        };
        let sequence = self.next;
        self.next = sequence
            .checked_add(1)
            .context("migration export sequence exhausted")?;
        Ok(Some(MigrationChunk {
            stream: id,
            sequence,
            bytes,
        }))
    }
}

/// A transport ACK identifies only a complete isolated image, never a cutover proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransferProgress {
    Chunk {
        sequence: u64,
        replica_position: Option<u64>,
    },
    Idle,
}
pub struct MigrationTransfer<'a> {
    connection: Option<(MigrationExport<'a>, crate::cluster::network::MigrationPush)>,
    stream: MigrationStreamId,
}
impl ClusterRuntime {
    pub async fn open_migration_transfer(
        &self,
        partition: u32,
        migration_id: u64,
        target: NodeId,
    ) -> Result<MigrationTransfer<'_>> {
        let export = self
            .open_migration_export(partition, migration_id, target)
            .await?;
        let stream = export.stream;
        let push = self.network.open_migration_push(stream).await?;
        Ok(MigrationTransfer {
            connection: Some((export, push)),
            stream,
        })
    }
}
impl MigrationTransfer<'_> {
    pub fn stream(&self) -> MigrationStreamId {
        self.stream
    }
    /// Cancellation or any ambiguous ACK closes this capture. Start with a new snapshot.
    pub async fn send_next(&mut self) -> Result<TransferProgress> {
        let (mut export, mut push) = self
            .connection
            .take()
            .context("migration transfer closed")?;
        let progress = match export.next_chunk().await? {
            Some(chunk) => TransferProgress::Chunk {
                sequence: chunk.sequence,
                replica_position: push.send(chunk.sequence, &chunk.bytes).await?,
            },
            None => TransferProgress::Idle,
        };
        self.connection = Some((export, push));
        Ok(progress)
    }
}
