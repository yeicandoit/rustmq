use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Cursor},
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use anyhow::{Context, Result};
use openraft::{
    storage::RaftStateMachine, Entry, EntryPayload, ErrorSubject, ErrorVerb, LogId,
    RaftSnapshotBuilder, Snapshot, SnapshotMeta, StorageError, StoredMembership,
};
use ring::digest::{digest, SHA256};
use rocksdb::{IteratorMode, WriteBatch};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use super::{
    durable_write_options, RocksLogStore, RocksRaftStore, CF_MEMBERSHIP, CF_SNAPSHOT,
    CF_STATE_MACHINE,
};
use crate::cluster::{
    metadata::MetadataStateReader,
    partition::{apply_partition_command, validate_partition_write},
    MetadataCommand, MetadataCommandV1, MetadataNode, MetadataRaftConfig, MetadataRequest,
    MetadataResponse, MetadataResult, MetadataValue, NodeId, PartitionAssignment,
    PartitionFenceError, PartitionMigration, PartitionWriteFence,
};

const APPLICATION_KEY: &[u8] = b"application";
const LAST_APPLIED_KEY: &[u8] = b"last_applied";
const MEMBERSHIP_KEY: &[u8] = b"membership";
const CURRENT_SNAPSHOT_KEY: &[u8] = b"current";
const SNAPSHOT_MAGIC: &[u8; 8] = b"RUSTMQSS";
const SNAPSHOT_FORMAT_VERSION: u16 = 1;
const SNAPSHOT_CODEC_LZ4: u8 = 1;
const SNAPSHOT_HEADER_LEN: usize = 60;
const MAX_SNAPSHOT_UNCOMPRESSED_BYTES: usize = 1024 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct PersistedSnapshotRecord {
    format_version: u16,
    generation: u64,
    meta: SnapshotMeta<NodeId, MetadataNode>,
    data: Vec<u8>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct PersistedApplicationState {
    revision: u64,
    values: BTreeMap<String, MetadataValue>,
    #[serde(default)]
    partition_assignments: BTreeMap<u32, PartitionAssignment>,
    responses: BTreeMap<String, MetadataResponse>,
    #[serde(default)]
    partition_migrations: BTreeMap<u32, PartitionMigration>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct RocksMachineState {
    last_applied: Option<LogId<NodeId>>,
    last_membership: StoredMembership<NodeId, MetadataNode>,
    application: PersistedApplicationState,
}

impl RocksMachineState {
    fn apply(&mut self, request: MetadataRequest) -> MetadataResponse {
        if let Some(response) = self.application.responses.get(&request.request_id) {
            return response.clone();
        }

        let response = if request.request_id.is_empty() {
            MetadataResponse {
                request_id: request.request_id.clone(),
                result: MetadataResult::Rejected {
                    message: "request_id must not be empty".to_owned(),
                },
            }
        } else {
            let result = match request.command {
                MetadataCommand::V1(command) => self.apply_v1(command),
                MetadataCommand::V2(command) => {
                    let committed_nodes = self
                        .last_membership
                        .nodes()
                        .map(|(id, _)| *id)
                        .collect::<BTreeSet<_>>();
                    apply_partition_command(
                        &mut self.application.partition_assignments,
                        &mut self.application.partition_migrations,
                        &mut self.application.revision,
                        &committed_nodes,
                        command,
                    )
                }
            };
            MetadataResponse {
                request_id: request.request_id.clone(),
                result,
            }
        };
        if !request.request_id.is_empty() {
            self.application
                .responses
                .insert(request.request_id, response.clone());
        }
        response
    }

    fn apply_v1(&mut self, command: MetadataCommandV1) -> MetadataResult {
        match command {
            MetadataCommandV1::Put {
                key,
                value,
                expected_revision,
            } => {
                if key.is_empty() {
                    return rejected("metadata key must not be empty");
                }
                if let Some(conflict) = self.check_revision(&key, expected_revision) {
                    return conflict;
                }
                let Some(revision) = self.application.revision.checked_add(1) else {
                    return rejected("metadata revision exhausted");
                };
                self.application.revision = revision;
                let previous_value = self
                    .application
                    .values
                    .insert(key, MetadataValue { revision, value })
                    .map(|previous| previous.value);
                MetadataResult::Applied {
                    revision,
                    previous_value,
                }
            }
            MetadataCommandV1::Delete {
                key,
                expected_revision,
            } => {
                if key.is_empty() {
                    return rejected("metadata key must not be empty");
                }
                if let Some(conflict) = self.check_revision(&key, expected_revision) {
                    return conflict;
                }
                let Some(revision) = self.application.revision.checked_add(1) else {
                    return rejected("metadata revision exhausted");
                };
                self.application.revision = revision;
                let previous_value = self
                    .application
                    .values
                    .remove(&key)
                    .map(|previous| previous.value);
                MetadataResult::Applied {
                    revision,
                    previous_value,
                }
            }
        }
    }

    fn check_revision(&self, key: &str, expected: Option<u64>) -> Option<MetadataResult> {
        let current = self.application.values.get(key);
        let current_revision = current.map_or(0, |value| value.revision);
        expected
            .is_some_and(|revision| revision != current_revision)
            .then(|| MetadataResult::Conflict {
                current_revision,
                current_value: current.map(|value| value.value.clone()),
            })
    }
}

fn rejected(message: &str) -> MetadataResult {
    MetadataResult::Rejected {
        message: message.to_owned(),
    }
}

#[derive(Debug)]
struct StoredSnapshot {
    generation: u64,
    meta: SnapshotMeta<NodeId, MetadataNode>,
    data: Vec<u8>,
}

pub struct RocksStateMachine {
    store: RocksRaftStore,
    state: RwLock<RocksMachineState>,
    snapshot_index: AtomicU64,
    current_snapshot: RwLock<Option<StoredSnapshot>>,
}

impl RocksStateMachine {
    pub fn open(store: RocksRaftStore) -> Result<Self> {
        store
            .ensure_healthy()
            .context("open failed RocksDB Raft state machine")?;
        let state_cf = store
            .db()
            .cf_handle(CF_STATE_MACHINE)
            .context("missing RocksDB state-machine column family")?;
        let membership_cf = store
            .db()
            .cf_handle(CF_MEMBERSHIP)
            .context("missing RocksDB membership column family")?;
        let snapshot_cf = store
            .db()
            .cf_handle(CF_SNAPSHOT)
            .context("missing RocksDB snapshot column family")?;

        validate_column_family_keys(
            &store,
            CF_STATE_MACHINE,
            &[APPLICATION_KEY, LAST_APPLIED_KEY],
        )?;
        validate_column_family_keys(&store, CF_MEMBERSHIP, &[MEMBERSHIP_KEY])?;
        validate_column_family_keys(&store, CF_SNAPSHOT, &[CURRENT_SNAPSHOT_KEY])?;

        let application_record: Option<PersistedApplicationState> =
            read_decoded(store.db().get_cf(&state_cf, APPLICATION_KEY))?;
        let last_applied_record: Option<Option<LogId<NodeId>>> =
            read_decoded(store.db().get_cf(&state_cf, LAST_APPLIED_KEY))?;
        let membership_record: Option<StoredMembership<NodeId, MetadataNode>> =
            read_decoded(store.db().get_cf(&membership_cf, MEMBERSHIP_KEY))?;
        let present_state_records = usize::from(application_record.is_some())
            + usize::from(last_applied_record.is_some())
            + usize::from(membership_record.is_some());
        if present_state_records != 0 && present_state_records != 3 {
            anyhow::bail!(
                "RocksDB state machine has an incomplete record set: application={}, last_applied={}, membership={}",
                application_record.is_some(),
                last_applied_record.is_some(),
                membership_record.is_some()
            );
        }
        let application = application_record.unwrap_or_default();
        let last_applied = last_applied_record.flatten();
        let last_membership = membership_record.unwrap_or_default();
        let snapshot_record: Option<PersistedSnapshotRecord> =
            read_decoded(store.db().get_cf(&snapshot_cf, CURRENT_SNAPSHOT_KEY))?;
        drop(state_cf);
        drop(membership_cf);
        drop(snapshot_cf);

        let (snapshot_index, current_snapshot) = match snapshot_record {
            Some(record) => {
                if record.format_version != SNAPSHOT_FORMAT_VERSION {
                    anyhow::bail!(
                        "unsupported persisted snapshot record version {}",
                        record.format_version
                    );
                }
                let snapshot_state = decode_snapshot(&record.meta, &record.data)
                    .context("validate persisted RocksDB snapshot")?;
                if last_applied < snapshot_state.last_applied {
                    anyhow::bail!(
                        "persisted state machine is behind snapshot {}",
                        record.meta.snapshot_id
                    );
                }
                let generation = record.generation;
                (
                    generation,
                    Some(StoredSnapshot {
                        generation,
                        meta: record.meta,
                        data: record.data,
                    }),
                )
            }
            None => (0, None),
        };

        Ok(Self {
            store,
            state: RwLock::new(RocksMachineState {
                last_applied,
                last_membership,
                application,
            }),
            snapshot_index: AtomicU64::new(snapshot_index),
            current_snapshot: RwLock::new(current_snapshot),
        })
    }

    /// A nonblocking hint for rejecting obsolete requests, never a positive write fence.
    pub(crate) fn try_applied_epoch(&self, partition: u32) -> Result<Option<u64>> {
        self.store.ensure_healthy()?;
        Ok(self.state.try_read().ok().and_then(|state| {
            state
                .application
                .partition_assignments
                .get(&partition)
                .map(|a| a.ownership_epoch)
        }))
    }

    /// Hold the local assignment stable through the synchronous owner-side dispatch.
    pub(crate) async fn with_partition_fence<T>(
        &self,
        read_index: u64,
        fence: PartitionWriteFence,
        dispatch: impl FnOnce() -> T,
    ) -> Result<std::result::Result<T, PartitionFenceError>> {
        let state = self.state.read().await;
        self.store.ensure_healthy()?;
        anyhow::ensure!(
            state
                .last_applied
                .is_some_and(|log| log.index >= read_index),
            "owner has not applied the confirmed metadata read index"
        );
        let members = state.last_membership.nodes().map(|(id, _)| *id).collect();
        Ok(
            validate_partition_write(&state.application.partition_assignments, &members, fence)
                .map(|_| dispatch()),
        )
    }

    fn persist(&self, state: &RocksMachineState) -> Result<(), io::Error> {
        let mut batch = WriteBatch::default();
        self.put_state(&mut batch, state)?;
        self.write_batch(batch)
    }

    fn persist_snapshot(&self, snapshot: &StoredSnapshot) -> Result<(), io::Error> {
        self.store.ensure_healthy()?;
        let snapshot_cf = self.store.db().cf_handle(CF_SNAPSHOT).ok_or_else(|| {
            self.store.fail(
                "resolve snapshot column family",
                missing_column_family(CF_SNAPSHOT),
            )
        })?;
        let record = PersistedSnapshotRecord {
            format_version: SNAPSHOT_FORMAT_VERSION,
            generation: snapshot.generation,
            meta: snapshot.meta.clone(),
            data: snapshot.data.clone(),
        };
        let mut batch = WriteBatch::default();
        batch.put_cf(
            &snapshot_cf,
            CURRENT_SNAPSHOT_KEY,
            rmp_serde::to_vec_named(&record)
                .map_err(|error| self.store.fail("encode current snapshot", error))?,
        );
        self.write_batch(batch)
    }

    fn persist_installed_snapshot(
        &self,
        state: &RocksMachineState,
        snapshot: &StoredSnapshot,
    ) -> Result<(), io::Error> {
        self.store.ensure_healthy()?;
        let snapshot_cf = self.store.db().cf_handle(CF_SNAPSHOT).ok_or_else(|| {
            self.store.fail(
                "resolve snapshot column family",
                missing_column_family(CF_SNAPSHOT),
            )
        })?;
        let record = PersistedSnapshotRecord {
            format_version: SNAPSHOT_FORMAT_VERSION,
            generation: snapshot.generation,
            meta: snapshot.meta.clone(),
            data: snapshot.data.clone(),
        };
        let mut batch = WriteBatch::default();
        self.put_state(&mut batch, state)?;
        batch.put_cf(
            &snapshot_cf,
            CURRENT_SNAPSHOT_KEY,
            rmp_serde::to_vec_named(&record)
                .map_err(|error| self.store.fail("encode installed snapshot", error))?,
        );
        self.write_batch(batch)
    }

    fn put_state(
        &self,
        batch: &mut WriteBatch,
        state: &RocksMachineState,
    ) -> Result<(), io::Error> {
        self.store.ensure_healthy()?;
        let state_cf = self.store.db().cf_handle(CF_STATE_MACHINE).ok_or_else(|| {
            self.store.fail(
                "resolve state-machine column family",
                missing_column_family(CF_STATE_MACHINE),
            )
        })?;
        let membership_cf = self.store.db().cf_handle(CF_MEMBERSHIP).ok_or_else(|| {
            self.store.fail(
                "resolve membership column family",
                missing_column_family(CF_MEMBERSHIP),
            )
        })?;
        batch.put_cf(
            &state_cf,
            APPLICATION_KEY,
            rmp_serde::to_vec_named(&state.application)
                .map_err(|error| self.store.fail("encode application state", error))?,
        );
        batch.put_cf(
            &state_cf,
            LAST_APPLIED_KEY,
            rmp_serde::to_vec_named(&state.last_applied)
                .map_err(|error| self.store.fail("encode last-applied log ID", error))?,
        );
        batch.put_cf(
            &membership_cf,
            MEMBERSHIP_KEY,
            rmp_serde::to_vec_named(&state.last_membership)
                .map_err(|error| self.store.fail("encode membership state", error))?,
        );
        Ok(())
    }

    fn write_batch(&self, batch: WriteBatch) -> Result<(), io::Error> {
        self.store.ensure_healthy()?;
        self.store
            .db()
            .write_opt(batch, &durable_write_options())
            .map_err(|error| self.store.fail("durably write state-machine batch", error))
    }
}

impl MetadataStateReader for RocksStateMachine {
    fn get<'a>(
        &'a self,
        key: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = anyhow::Result<Option<MetadataValue>>> + Send + 'a>,
    > {
        Box::pin(async move {
            self.store.ensure_healthy().map_err(anyhow::Error::from)?;
            Ok(self.state.read().await.application.values.get(key).cloned())
        })
    }

    fn partition_assignment(
        &self,
        partition_id: u32,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = anyhow::Result<Option<PartitionAssignment>>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            self.store.ensure_healthy().map_err(anyhow::Error::from)?;
            Ok(self
                .state
                .read()
                .await
                .application
                .partition_assignments
                .get(&partition_id)
                .cloned())
        })
    }

    fn partition_migration(
        &self,
        partition_id: u32,
    ) -> crate::cluster::metadata::MetadataStateFuture<'_, Option<PartitionMigration>> {
        Box::pin(async move {
            self.store.ensure_healthy()?;
            Ok(self
                .state
                .read()
                .await
                .application
                .partition_migrations
                .get(&partition_id)
                .cloned())
        })
    }

    fn validate_partition_write(
        &self,
        fence: PartitionWriteFence,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = anyhow::Result<
                        std::result::Result<PartitionAssignment, PartitionFenceError>,
                    >,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            self.store.ensure_healthy().map_err(anyhow::Error::from)?;
            let state = self.state.read().await;
            let committed_nodes = state
                .last_membership
                .nodes()
                .map(|(id, _)| *id)
                .collect::<BTreeSet<_>>();
            Ok(validate_partition_write(
                &state.application.partition_assignments,
                &committed_nodes,
                fence,
            ))
        })
    }
}

impl RaftSnapshotBuilder<MetadataRaftConfig> for Arc<RocksStateMachine> {
    async fn build_snapshot(
        &mut self,
    ) -> Result<Snapshot<MetadataRaftConfig>, StorageError<NodeId>> {
        self.store.ensure_healthy().map_err(read_state_error)?;
        let state = self.state.read().await;
        let data = encode_snapshot(&state)
            .map_err(|error| read_state_error(self.store.fail("encode snapshot state", error)))?;
        let last_applied = state.last_applied;
        let last_membership = state.last_membership.clone();
        let generation = self.snapshot_index.fetch_add(1, Ordering::Relaxed) + 1;
        let snapshot_id = last_applied.map_or_else(
            || format!("v{SNAPSHOT_FORMAT_VERSION}---{generation}"),
            |log_id| {
                format!(
                    "v{SNAPSHOT_FORMAT_VERSION}-{}-{}-{generation}",
                    log_id.leader_id, log_id.index
                )
            },
        );
        let meta = SnapshotMeta {
            last_log_id: last_applied,
            last_membership,
            snapshot_id,
        };
        let stored = StoredSnapshot {
            generation,
            meta: meta.clone(),
            data: data.clone(),
        };
        self.persist_snapshot(&stored)
            .map_err(|error| write_snapshot_error(&meta, error))?;
        drop(state);

        let mut current_snapshot = self.current_snapshot.write().await;
        *current_snapshot = Some(stored);
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}

impl RaftStateMachine<MetadataRaftConfig> for Arc<RocksStateMachine> {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<
        (
            Option<LogId<NodeId>>,
            StoredMembership<NodeId, MetadataNode>,
        ),
        StorageError<NodeId>,
    > {
        self.store.ensure_healthy().map_err(read_state_error)?;
        let state = self.state.read().await;
        Ok((state.last_applied, state.last_membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<MetadataResponse>, StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<MetadataRaftConfig>> + Send,
        I::IntoIter: Send,
    {
        self.store.ensure_healthy().map_err(write_state_error)?;
        let mut state = self.state.write().await;
        let mut updated = state.clone();
        let mut responses = Vec::new();
        for entry in entries {
            updated.last_applied = Some(entry.log_id);
            let response = match entry.payload {
                EntryPayload::Blank => MetadataResponse {
                    request_id: String::new(),
                    result: MetadataResult::Noop {
                        revision: updated.application.revision,
                    },
                },
                EntryPayload::Normal(request) => updated.apply(request),
                EntryPayload::Membership(membership) => {
                    updated.last_membership = StoredMembership::new(Some(entry.log_id), membership);
                    MetadataResponse {
                        request_id: String::new(),
                        result: MetadataResult::Noop {
                            revision: updated.application.revision,
                        },
                    }
                }
            };
            responses.push(response);
        }
        self.persist(&updated).map_err(write_state_error)?;
        *state = updated;
        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<NodeId>> {
        self.store.ensure_healthy().map_err(write_state_error)?;
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<NodeId, MetadataNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<NodeId>> {
        self.store
            .ensure_healthy()
            .map_err(|error| write_snapshot_error(meta, error))?;
        let data = snapshot.into_inner();
        let updated =
            decode_snapshot(meta, &data).map_err(|error| read_snapshot_error(meta, error))?;
        let mut state = self.state.write().await;
        if updated.last_applied < state.last_applied {
            return Err(read_snapshot_error(
                meta,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "refusing to install a snapshot older than the applied state",
                ),
            ));
        }

        let generation = self.snapshot_index.fetch_add(1, Ordering::Relaxed) + 1;
        let stored = StoredSnapshot {
            generation,
            meta: meta.clone(),
            data,
        };
        self.persist_installed_snapshot(&updated, &stored)
            .map_err(|error| write_snapshot_error(meta, error))?;

        let mut current_snapshot = self.current_snapshot.write().await;
        *state = updated;
        *current_snapshot = Some(stored);
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<MetadataRaftConfig>>, StorageError<NodeId>> {
        self.store.ensure_healthy().map_err(read_state_error)?;
        Ok(self
            .current_snapshot
            .read()
            .await
            .as_ref()
            .map(|stored| Snapshot {
                meta: stored.meta.clone(),
                snapshot: Box::new(Cursor::new(stored.data.clone())),
            }))
    }
}

fn encode_snapshot(state: &RocksMachineState) -> Result<Vec<u8>, io::Error> {
    let uncompressed = rmp_serde::to_vec_named(state).map_err(io_error)?;
    if uncompressed.len() > MAX_SNAPSHOT_UNCOMPRESSED_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "snapshot is {} bytes, exceeding the {} byte limit",
                uncompressed.len(),
                MAX_SNAPSHOT_UNCOMPRESSED_BYTES
            ),
        ));
    }
    let compressed = lz4_flex::block::compress(&uncompressed);
    let uncompressed_len = u64::try_from(uncompressed.len()).map_err(io_error)?;
    let compressed_len = u64::try_from(compressed.len()).map_err(io_error)?;
    let checksum = digest(&SHA256, &uncompressed);

    let mut encoded = Vec::with_capacity(SNAPSHOT_HEADER_LEN + compressed.len());
    encoded.extend_from_slice(SNAPSHOT_MAGIC);
    encoded.extend_from_slice(&SNAPSHOT_FORMAT_VERSION.to_be_bytes());
    encoded.push(SNAPSHOT_CODEC_LZ4);
    encoded.push(0);
    encoded.extend_from_slice(&uncompressed_len.to_be_bytes());
    encoded.extend_from_slice(&compressed_len.to_be_bytes());
    encoded.extend_from_slice(checksum.as_ref());
    encoded.extend_from_slice(&compressed);
    Ok(encoded)
}

fn decode_snapshot(
    meta: &SnapshotMeta<NodeId, MetadataNode>,
    encoded: &[u8],
) -> Result<RocksMachineState, io::Error> {
    if encoded.len() < SNAPSHOT_HEADER_LEN {
        return Err(invalid_snapshot("snapshot header is truncated"));
    }
    if &encoded[..8] != SNAPSHOT_MAGIC {
        return Err(invalid_snapshot("snapshot magic does not match"));
    }
    let format_version = u16::from_be_bytes(
        encoded[8..10]
            .try_into()
            .map_err(|_| invalid_snapshot("snapshot version is truncated"))?,
    );
    if format_version != SNAPSHOT_FORMAT_VERSION {
        return Err(invalid_snapshot(format!(
            "unsupported snapshot format version {format_version}"
        )));
    }
    if encoded[10] != SNAPSHOT_CODEC_LZ4 {
        return Err(invalid_snapshot(format!(
            "unsupported snapshot compression codec {}",
            encoded[10]
        )));
    }
    if encoded[11] != 0 {
        return Err(invalid_snapshot("snapshot reserved flags are non-zero"));
    }

    let uncompressed_len = u64::from_be_bytes(
        encoded[12..20]
            .try_into()
            .map_err(|_| invalid_snapshot("snapshot size is truncated"))?,
    );
    let compressed_len = u64::from_be_bytes(
        encoded[20..28]
            .try_into()
            .map_err(|_| invalid_snapshot("compressed snapshot size is truncated"))?,
    );
    let uncompressed_len = usize::try_from(uncompressed_len)
        .map_err(|_| invalid_snapshot("snapshot size does not fit this platform"))?;
    let compressed_len = usize::try_from(compressed_len)
        .map_err(|_| invalid_snapshot("compressed snapshot size does not fit this platform"))?;
    if uncompressed_len > MAX_SNAPSHOT_UNCOMPRESSED_BYTES {
        return Err(invalid_snapshot(format!(
            "snapshot declares {uncompressed_len} bytes, exceeding the {MAX_SNAPSHOT_UNCOMPRESSED_BYTES} byte limit"
        )));
    }
    let expected_len = SNAPSHOT_HEADER_LEN
        .checked_add(compressed_len)
        .ok_or_else(|| invalid_snapshot("compressed snapshot size overflow"))?;
    if encoded.len() != expected_len {
        return Err(invalid_snapshot(format!(
            "snapshot length is {}, expected {expected_len}",
            encoded.len()
        )));
    }

    let uncompressed =
        lz4_flex::block::decompress(&encoded[SNAPSHOT_HEADER_LEN..], uncompressed_len)
            .map_err(|error| invalid_snapshot(format!("decompress snapshot: {error}")))?;
    if uncompressed.len() != uncompressed_len {
        return Err(invalid_snapshot(
            "decompressed snapshot length does not match",
        ));
    }
    let expected_checksum = &encoded[28..SNAPSHOT_HEADER_LEN];
    if digest(&SHA256, &uncompressed).as_ref() != expected_checksum {
        return Err(invalid_snapshot("snapshot SHA-256 checksum does not match"));
    }

    let state: RocksMachineState = rmp_serde::from_slice(&uncompressed)
        .map_err(|error| invalid_snapshot(format!("decode snapshot state: {error}")))?;
    if state.last_applied != meta.last_log_id {
        return Err(invalid_snapshot(
            "snapshot last-applied log ID does not match its metadata",
        ));
    }
    if state.last_membership != meta.last_membership {
        return Err(invalid_snapshot(
            "snapshot membership does not match its metadata",
        ));
    }
    Ok(state)
}

fn invalid_snapshot(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn validate_column_family_keys(
    store: &RocksRaftStore,
    column_family: &str,
    known_keys: &[&[u8]],
) -> Result<()> {
    let cf = store
        .db()
        .cf_handle(column_family)
        .with_context(|| format!("missing RocksDB column family {column_family}"))?;
    for item in store.db().iterator_cf(&cf, IteratorMode::Start) {
        let (key, _) =
            item.with_context(|| format!("scan RocksDB column family {column_family} at startup"))?;
        if !known_keys.iter().any(|known| key.as_ref() == *known) {
            anyhow::bail!(
                "RocksDB column family {column_family} contains unknown key 0x{}",
                hex_bytes(&key)
            );
        }
    }
    Ok(())
}

fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

pub fn open_rocks_storage(
    path: impl AsRef<Path>,
) -> Result<(RocksLogStore, Arc<RocksStateMachine>)> {
    let store = RocksRaftStore::open(path)?;
    let log_store = RocksLogStore::new(store.clone());
    log_store
        .validate()
        .context("validate RocksDB Raft log state at startup")?;
    let state_machine = Arc::new(RocksStateMachine::open(store)?);
    Ok((log_store, state_machine))
}

fn read_decoded<T>(value: Result<Option<Vec<u8>>, rocksdb::Error>) -> Result<Option<T>>
where
    T: serde::de::DeserializeOwned,
{
    value
        .context("read RocksDB state")?
        .map(|bytes| rmp_serde::from_slice(&bytes).context("decode RocksDB state"))
        .transpose()
}

fn read_state_error(error: io::Error) -> StorageError<NodeId> {
    StorageError::from_io_error(ErrorSubject::StateMachine, ErrorVerb::Read, error)
}

fn write_state_error(error: io::Error) -> StorageError<NodeId> {
    StorageError::from_io_error(ErrorSubject::StateMachine, ErrorVerb::Write, error)
}

fn read_snapshot_error(
    meta: &SnapshotMeta<NodeId, MetadataNode>,
    error: io::Error,
) -> StorageError<NodeId> {
    StorageError::from_io_error(
        ErrorSubject::Snapshot(Some(meta.signature())),
        ErrorVerb::Read,
        error,
    )
}

fn write_snapshot_error(
    meta: &SnapshotMeta<NodeId, MetadataNode>,
    error: io::Error,
) -> StorageError<NodeId> {
    StorageError::from_io_error(
        ErrorSubject::Snapshot(Some(meta.signature())),
        ErrorVerb::Write,
        error,
    )
}

fn missing_column_family(name: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("missing RocksDB column family {name}"),
    )
}

fn io_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}

#[cfg(test)]
mod tests {
    use std::{
        collections::{BTreeMap, BTreeSet},
        time::Duration,
    };

    use openraft::{
        storage::{RaftLogStorage, RaftStateMachine},
        Config as RaftConfig, RaftLogReader, RaftSnapshotBuilder,
    };

    use super::*;
    use crate::cluster::{
        DisconnectedNetworkFactory, MetadataCommandV2, MetadataGroup, PartitionAssignment,
    };

    fn node() -> MetadataNode {
        MetadataNode {
            name: "node-1".to_owned(),
            rpc_addr: Some("127.0.0.1:19001".parse().expect("socket address")),
            management_addr: None,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    fn config() -> Arc<RaftConfig> {
        Arc::new(
            RaftConfig {
                cluster_name: "rocks-recovery-test".to_owned(),
                heartbeat_interval: 50,
                election_timeout_min: 150,
                election_timeout_max: 300,
                snapshot_policy: openraft::SnapshotPolicy::Never,
                ..RaftConfig::default()
            }
            .validate()
            .expect("valid Raft config"),
        )
    }

    #[test]
    fn legacy_application_state_defaults_partition_assignments() {
        #[derive(Serialize)]
        struct LegacyApplicationState {
            revision: u64,
            values: BTreeMap<String, MetadataValue>,
            responses: BTreeMap<String, MetadataResponse>,
        }

        let encoded = rmp_serde::to_vec_named(&LegacyApplicationState {
            revision: 7,
            values: BTreeMap::new(),
            responses: BTreeMap::new(),
        })
        .expect("encode legacy application state");
        let decoded: PersistedApplicationState =
            rmp_serde::from_slice(&encoded).expect("decode legacy application state");
        assert_eq!(decoded.revision, 7);
        assert!(decoded.partition_assignments.is_empty());
        assert!(decoded.partition_migrations.is_empty());
    }

    #[tokio::test]
    async fn incomplete_state_record_set_fails_startup() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let store = RocksRaftStore::open(directory.path()).expect("open RocksDB storage");
        let state_cf = store
            .db()
            .cf_handle(CF_STATE_MACHINE)
            .expect("state-machine column family");
        store
            .db()
            .put_cf(
                &state_cf,
                LAST_APPLIED_KEY,
                rmp_serde::to_vec_named(&None::<LogId<NodeId>>)
                    .expect("encode last-applied marker"),
            )
            .expect("inject incomplete state record set");
        drop(state_cf);
        drop(store);

        let error = open_rocks_storage(directory.path())
            .err()
            .expect("incomplete state records must fail startup");
        assert!(error.to_string().contains("incomplete record set"));
    }

    #[tokio::test]
    async fn corrupted_serialized_state_fails_startup_before_raft_runs() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let store = RocksRaftStore::open(directory.path()).expect("open RocksDB storage");
        let state_cf = store
            .db()
            .cf_handle(CF_STATE_MACHINE)
            .expect("state-machine column family");
        store
            .db()
            .put_cf(&state_cf, APPLICATION_KEY, b"corrupt-messagepack")
            .expect("inject corrupted state");
        drop(state_cf);
        drop(store);

        let error = open_rocks_storage(directory.path())
            .err()
            .expect("corrupted state must fail startup");
        assert!(
            error.to_string().contains("decode RocksDB state"),
            "unexpected corruption error: {error:#}"
        );
    }

    #[tokio::test]
    async fn latched_storage_failure_blocks_cached_metadata_reads() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let store = RocksRaftStore::open(directory.path()).expect("open RocksDB storage");
        let state = RocksStateMachine::open(store.clone()).expect("open state machine");
        let _ = store.fail("injected test failure", "disk I/O failed");

        let error = state
            .get("any-key")
            .await
            .expect_err("cached read must fail after storage failure");
        assert!(error.to_string().contains("fail-closed"));
    }

    #[tokio::test]
    async fn applies_atomically_and_recovers_state_after_restart() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let (log, state) = open_rocks_storage(directory.path()).expect("open RocksDB storage");
        let group = MetadataGroup::new(
            NodeId::new(1),
            config(),
            DisconnectedNetworkFactory,
            log,
            Arc::clone(&state),
        )
        .await
        .expect("start metadata group");
        group
            .bootstrap(BTreeMap::from([(NodeId::new(1), node())]))
            .await
            .expect("bootstrap metadata group");
        group
            .wait_for_leader(Duration::from_secs(3))
            .await
            .expect("elect leader");
        let response = group
            .write(MetadataRequest {
                request_id: "recovery:1".to_owned(),
                command: MetadataCommand::V1(MetadataCommandV1::Put {
                    key: "config/key".to_owned(),
                    value: b"persistent".to_vec(),
                    expected_revision: Some(0),
                }),
            })
            .await
            .expect("write metadata");
        assert!(
            matches!(response.result, MetadataResult::Applied { revision: 1, .. }),
            "unexpected response: {response:?}"
        );
        let assignment_response = group
            .write(MetadataRequest {
                request_id: "recovery:partition:1".to_owned(),
                command: MetadataCommand::V2(MetadataCommandV2::AssignPartition {
                    partition_id: 9,
                    owner: NodeId::new(1),
                    replicas: BTreeSet::from([NodeId::new(1)]),
                    expected_epoch: Some(0),
                }),
            })
            .await
            .expect("write partition assignment");
        assert!(matches!(
            assignment_response.result,
            MetadataResult::PartitionAssigned {
                assignment: PartitionAssignment {
                    ownership_epoch: 1,
                    revision: 2,
                    ..
                },
                previous: None,
            }
        ));
        group.shutdown().await.expect("shutdown first group");
        drop(group);
        drop(state);

        let (recovered_log, recovered_state) =
            open_rocks_storage(directory.path()).expect("reopen RocksDB storage");
        let recovered = MetadataGroup::new(
            NodeId::new(1),
            config(),
            DisconnectedNetworkFactory,
            recovered_log,
            Arc::clone(&recovered_state),
        )
        .await
        .expect("restart metadata group");
        assert!(!recovered
            .bootstrap(BTreeMap::from([(NodeId::new(1), node())]))
            .await
            .expect("idempotent bootstrap after restart"));
        recovered
            .wait_for_leader(Duration::from_secs(3))
            .await
            .expect("re-elect leader");
        assert_eq!(
            recovered
                .get_linearizable("config/key")
                .await
                .expect("read recovered state"),
            Some(MetadataValue {
                revision: 1,
                value: b"persistent".to_vec(),
            })
        );
        assert_eq!(
            recovered
                .partition_assignment_linearizable(9)
                .await
                .expect("read recovered partition assignment"),
            Some(PartitionAssignment {
                partition_id: 9,
                owner: NodeId::new(1),
                replicas: BTreeSet::from([NodeId::new(1)]),
                ownership_epoch: 1,
                revision: 2,
            })
        );
        let duplicate = recovered
            .write(MetadataRequest {
                request_id: "recovery:1".to_owned(),
                command: MetadataCommand::V1(MetadataCommandV1::Delete {
                    key: "config/key".to_owned(),
                    expected_revision: None,
                }),
            })
            .await
            .expect("retry recovered request ID");
        assert!(matches!(
            duplicate.result,
            MetadataResult::Applied { revision: 1, .. }
        ));
        assert_eq!(
            recovered
                .get_linearizable("config/key")
                .await
                .expect("read after duplicate request"),
            Some(MetadataValue {
                revision: 1,
                value: b"persistent".to_vec(),
            })
        );
        assert!(recovered_state
            .state
            .read()
            .await
            .last_membership
            .voter_ids()
            .any(|id| id == NodeId::new(1)));
        recovered
            .shutdown()
            .await
            .expect("shutdown recovered group");
    }

    #[tokio::test]
    async fn builds_transfers_installs_and_recovers_versioned_compressed_snapshot() {
        let source_directory = tempfile::tempdir().expect("source RocksDB directory");
        let (source_log, source_state) =
            open_rocks_storage(source_directory.path()).expect("open source storage");
        let source_group = MetadataGroup::new(
            NodeId::new(1),
            config(),
            DisconnectedNetworkFactory,
            source_log,
            Arc::clone(&source_state),
        )
        .await
        .expect("start source metadata group");
        source_group
            .bootstrap(BTreeMap::from([(NodeId::new(1), node())]))
            .await
            .expect("bootstrap source group");
        source_group
            .wait_for_leader(Duration::from_secs(3))
            .await
            .expect("elect source leader");
        let value = vec![b'x'; 128 * 1024];
        source_group
            .write(MetadataRequest {
                request_id: "snapshot:1".to_owned(),
                command: MetadataCommand::V1(MetadataCommandV1::Put {
                    key: "snapshot/key".to_owned(),
                    value: value.clone(),
                    expected_revision: Some(0),
                }),
            })
            .await
            .expect("write snapshot source state");

        let mut builder = Arc::clone(&source_state);
        let snapshot = builder.build_snapshot().await.expect("build snapshot");
        let encoded = snapshot.snapshot.into_inner();
        assert!(snapshot.meta.snapshot_id.starts_with("v1-"));
        assert_eq!(&encoded[..8], SNAPSHOT_MAGIC);
        assert_eq!(u16::from_be_bytes([encoded[8], encoded[9]]), 1);
        assert_eq!(encoded[10], SNAPSHOT_CODEC_LZ4);
        assert!(
            encoded.len() < value.len() / 4,
            "snapshot was not compressed"
        );

        let mut corrupt = encoded.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        assert!(decode_snapshot(&snapshot.meta, &corrupt).is_err());
        let mut unknown_version = encoded.clone();
        unknown_version[9] = 2;
        assert!(decode_snapshot(&snapshot.meta, &unknown_version).is_err());

        let target_directory = tempfile::tempdir().expect("target RocksDB directory");
        let (target_log, target_state) =
            open_rocks_storage(target_directory.path()).expect("open target storage");
        let mut target_machine = Arc::clone(&target_state);
        target_machine
            .install_snapshot(&snapshot.meta, Box::new(Cursor::new(encoded.clone())))
            .await
            .expect("install transferred snapshot");
        assert_eq!(
            target_state
                .get("snapshot/key")
                .await
                .expect("read installed state"),
            Some(MetadataValue {
                revision: 1,
                value: value.clone(),
            })
        );
        let current = target_machine
            .get_current_snapshot()
            .await
            .expect("read installed snapshot")
            .expect("installed snapshot exists");
        assert_eq!(current.meta, snapshot.meta);
        assert_eq!(current.snapshot.into_inner(), encoded);
        drop(target_machine);
        drop(target_state);
        drop(target_log);

        let (_recovered_log, recovered_state) =
            open_rocks_storage(target_directory.path()).expect("recover installed snapshot");
        assert_eq!(
            recovered_state
                .get("snapshot/key")
                .await
                .expect("read recovered state"),
            Some(MetadataValue { revision: 1, value })
        );
        let mut recovered_machine = Arc::clone(&recovered_state);
        let recovered_snapshot = recovered_machine
            .get_current_snapshot()
            .await
            .expect("read recovered snapshot")
            .expect("snapshot survives restart");
        assert_eq!(recovered_snapshot.meta, snapshot.meta);

        source_group
            .shutdown()
            .await
            .expect("shutdown source metadata group");
    }

    #[tokio::test]
    async fn automatic_snapshot_purges_logs_covered_by_the_snapshot() {
        let directory = tempfile::tempdir().expect("temporary RocksDB directory");
        let (log, state) = open_rocks_storage(directory.path()).expect("open RocksDB storage");
        let mut inspect_log = log.clone();
        let snapshot_config = Arc::new(
            RaftConfig {
                cluster_name: "rocks-snapshot-purge-test".to_owned(),
                heartbeat_interval: 50,
                election_timeout_min: 150,
                election_timeout_max: 300,
                snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(3),
                max_in_snapshot_log_to_keep: 1,
                purge_batch_size: 1,
                ..RaftConfig::default()
            }
            .validate()
            .expect("valid snapshot config"),
        );
        let group = MetadataGroup::new(
            NodeId::new(1),
            snapshot_config,
            DisconnectedNetworkFactory,
            log,
            Arc::clone(&state),
        )
        .await
        .expect("start metadata group");
        group
            .bootstrap(BTreeMap::from([(NodeId::new(1), node())]))
            .await
            .expect("bootstrap metadata group");
        group
            .wait_for_leader(Duration::from_secs(3))
            .await
            .expect("elect leader");
        for index in 0..10 {
            group
                .write(MetadataRequest {
                    request_id: format!("purge:{index}"),
                    command: MetadataCommand::V1(MetadataCommandV1::Put {
                        key: format!("purge/{index}"),
                        value: vec![index],
                        expected_revision: Some(0),
                    }),
                })
                .await
                .expect("write metadata before snapshot");
        }

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let status = group.local_status();
                if status.snapshot.is_some() && status.purged.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("automatic snapshot and log purge");

        let status = group.local_status();
        let snapshot_index = status.snapshot.expect("snapshot status").index;
        let purged_index = status.purged.expect("purged status").index;
        assert!(purged_index < snapshot_index);
        assert!(snapshot_index - purged_index <= 1);
        let log_state = inspect_log.get_log_state().await.expect("read log state");
        assert_eq!(
            log_state.last_purged_log_id.map(|log_id| log_id.index),
            Some(purged_index)
        );
        assert!(inspect_log
            .try_get_log_entries(..=purged_index)
            .await
            .expect("read purged range")
            .is_empty());

        group.shutdown().await.expect("shutdown metadata group");
    }
}
