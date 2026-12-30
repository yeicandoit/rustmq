//! Volatile OpenRaft storage used while bootstrapping the metadata-group API.
//!
//! Cluster mode must use the RocksDB implementation before it is enabled in the
//! server. This implementation exists for deterministic consensus tests and
//! single-process development only.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Debug,
    io::Cursor,
    ops::RangeBounds,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

use openraft::{
    storage::{LogFlushed, RaftLogStorage, RaftStateMachine},
    Entry, EntryPayload, LogId, LogState, RaftLogId, RaftLogReader, RaftSnapshotBuilder, Snapshot,
    SnapshotMeta, StorageError, StorageIOError, StoredMembership, Vote,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, RwLock};

use super::{
    metadata::MetadataStateReader,
    partition::{
        apply_cutover, apply_partition_command, apply_partition_membership, removal,
        validate_partition_write, CutoverAuthority,
    },
    types::{
        MetadataCommand, MetadataCommandV1, MetadataNode, MetadataRaftConfig, MetadataRequest,
        MetadataResponse, MetadataResult, MetadataValue, NodeId, PartitionAssignment,
        PartitionFenceError, PartitionWriteFence,
    },
};

#[derive(Clone, Debug, Default)]
pub struct MemoryLogStore {
    inner: Arc<Mutex<MemoryLogState>>,
}

#[derive(Debug, Default)]
struct MemoryLogState {
    last_purged: Option<LogId<NodeId>>,
    committed: Option<LogId<NodeId>>,
    vote: Option<Vote<NodeId>>,
    entries: BTreeMap<u64, Entry<MetadataRaftConfig>>,
}

impl RaftLogReader<MetadataRaftConfig> for MemoryLogStore {
    async fn try_get_log_entries<RB>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<MetadataRaftConfig>>, StorageError<NodeId>>
    where
        RB: RangeBounds<u64> + Clone + Debug + Send,
    {
        let state = self.inner.lock().await;
        Ok(state
            .entries
            .range(range)
            .map(|(_, entry)| entry.clone())
            .collect())
    }
}

impl RaftLogStorage<MetadataRaftConfig> for MemoryLogStore {
    type LogReader = Self;

    async fn get_log_state(
        &mut self,
    ) -> Result<LogState<MetadataRaftConfig>, StorageError<NodeId>> {
        let state = self.inner.lock().await;
        let last_log_id = state
            .entries
            .last_key_value()
            .map(|(_, entry)| *entry.get_log_id())
            .or(state.last_purged);
        Ok(LogState {
            last_purged_log_id: state.last_purged,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<(), StorageError<NodeId>> {
        self.inner.lock().await.vote = Some(*vote);
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().await.vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<NodeId>>,
    ) -> Result<(), StorageError<NodeId>> {
        self.inner.lock().await.committed = committed;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<NodeId>>, StorageError<NodeId>> {
        Ok(self.inner.lock().await.committed)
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
        let mut state = self.inner.lock().await;
        for entry in entries {
            state.entries.insert(entry.log_id.index, entry);
        }
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut state = self.inner.lock().await;
        state.entries.split_off(&log_id.index);
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut state = self.inner.lock().await;
        if state.last_purged.as_ref() > Some(&log_id) {
            return Err(StorageIOError::write_logs(&std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "last-purged log ID moved backwards",
            ))
            .into());
        }
        state.last_purged = Some(log_id);
        if let Some(next_index) = log_id.index.checked_add(1) {
            state.entries = state.entries.split_off(&next_index);
        } else {
            state.entries.clear();
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
struct MetadataState {
    last_applied: Option<LogId<NodeId>>,
    last_membership: StoredMembership<NodeId, MetadataNode>,
    revision: u64,
    values: BTreeMap<String, MetadataValue>,
    #[serde(default)]
    partition_assignments: BTreeMap<u32, PartitionAssignment>,
    responses: BTreeMap<String, MetadataResponse>,
    #[serde(default)]
    partition_migrations: BTreeMap<u32, super::PartitionMigration>,
    #[serde(default)]
    member_removal: Option<super::types::MemberRemoval>,
}

impl MetadataState {
    fn apply(&mut self, request: MetadataRequest) -> MetadataResponse {
        // Internal commands are idempotent against replicated intent, never client receipts.
        let internal = matches!(request.command, MetadataCommand::V5BeginRemoval { .. });
        if !internal {
            if let Some(response) = self.responses.get(&request.request_id) {
                return response.clone();
            }
        }

        let response = if !internal && request.request_id.is_empty() {
            MetadataResponse {
                request_id: request.request_id.clone(),
                result: MetadataResult::Rejected {
                    message: "request_id must not be empty".to_owned(),
                },
            }
        } else {
            let guarded = matches!(request.command, MetadataCommand::V3(_));
            let result = match request.command {
                MetadataCommand::V5BeginRemoval {
                    node_id,
                    expected_membership,
                } => removal::begin(
                    &mut self.member_removal,
                    &mut self.revision,
                    &self.partition_assignments,
                    &self.last_membership,
                    node_id,
                    expected_membership,
                ),
                MetadataCommand::V1(command) => self.apply_v1(command),
                MetadataCommand::V4Cutover {
                    partition_id,
                    migration_id,
                    sealed_source,
                } => apply_cutover(
                    &mut self.partition_assignments,
                    &mut self.partition_migrations,
                    &mut self.revision,
                    &removal::placement_nodes(&self.last_membership, self.member_removal.as_ref()),
                    partition_id,
                    migration_id,
                    CutoverAuthority::Sealed(sealed_source),
                ),
                MetadataCommand::V2(command) | MetadataCommand::V3(command) => {
                    let placement_nodes = removal::placement_nodes(
                        &self.last_membership,
                        self.member_removal.as_ref(),
                    );
                    apply_partition_command(
                        &mut self.partition_assignments,
                        &mut self.partition_migrations,
                        &mut self.revision,
                        &placement_nodes,
                        command,
                        guarded,
                    )
                }
            };
            MetadataResponse {
                request_id: request.request_id.clone(),
                result,
            }
        };

        if !internal && !request.request_id.is_empty() {
            self.responses.insert(request.request_id, response.clone());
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
                    return MetadataResult::Rejected {
                        message: "metadata key must not be empty".to_owned(),
                    };
                }
                if let Some(conflict) = self.check_revision(&key, expected_revision) {
                    return conflict;
                }
                let Some(revision) = self.revision.checked_add(1) else {
                    return MetadataResult::Rejected {
                        message: "metadata revision exhausted".to_owned(),
                    };
                };
                self.revision = revision;
                let previous_value = self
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
                    return MetadataResult::Rejected {
                        message: "metadata key must not be empty".to_owned(),
                    };
                }
                if let Some(conflict) = self.check_revision(&key, expected_revision) {
                    return conflict;
                }
                let Some(revision) = self.revision.checked_add(1) else {
                    return MetadataResult::Rejected {
                        message: "metadata revision exhausted".to_owned(),
                    };
                };
                self.revision = revision;
                let previous_value = self.values.remove(&key).map(|previous| previous.value);
                MetadataResult::Applied {
                    revision,
                    previous_value,
                }
            }
        }
    }

    fn check_revision(&self, key: &str, expected: Option<u64>) -> Option<MetadataResult> {
        let current = self.values.get(key);
        let current_revision = current.map_or(0, |value| value.revision);
        (expected.is_some_and(|revision| revision != current_revision)).then(|| {
            MetadataResult::Conflict {
                current_revision,
                current_value: current.map(|value| value.value.clone()),
            }
        })
    }
}

#[derive(Debug)]
struct StoredSnapshot {
    meta: SnapshotMeta<NodeId, MetadataNode>,
    data: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct MemoryStateMachine {
    state: RwLock<MetadataState>,
    snapshot_index: AtomicU64,
    current_snapshot: RwLock<Option<StoredSnapshot>>,
}

impl MemoryStateMachine {
    pub async fn get(&self, key: &str) -> Option<MetadataValue> {
        self.state.read().await.values.get(key).cloned()
    }

    pub async fn revision(&self) -> u64 {
        self.state.read().await.revision
    }
}

impl MetadataStateReader for MemoryStateMachine {
    fn get<'a>(
        &'a self,
        key: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = anyhow::Result<Option<MetadataValue>>> + Send + 'a>,
    > {
        Box::pin(async move { Ok(self.get(key).await) })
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
            Ok(self
                .state
                .read()
                .await
                .partition_assignments
                .get(&partition_id)
                .cloned())
        })
    }

    fn member_removal(
        &self,
    ) -> super::metadata::MetadataStateFuture<'_, Option<super::types::MemberRemoval>> {
        Box::pin(async move { Ok(self.state.read().await.member_removal.clone()) })
    }

    fn partition_migration(
        &self,
        partition_id: u32,
    ) -> super::metadata::MetadataStateFuture<'_, Option<super::PartitionMigration>> {
        Box::pin(async move {
            Ok(self
                .state
                .read()
                .await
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
            let state = self.state.read().await;
            let committed_nodes = state
                .last_membership
                .nodes()
                .map(|(id, _)| *id)
                .collect::<BTreeSet<_>>();
            Ok(validate_partition_write(
                &state.partition_assignments,
                &state.partition_migrations,
                &committed_nodes,
                state.member_removal.as_ref(),
                fence,
            ))
        })
    }
}

impl RaftSnapshotBuilder<MetadataRaftConfig> for Arc<MemoryStateMachine> {
    async fn build_snapshot(
        &mut self,
    ) -> Result<Snapshot<MetadataRaftConfig>, StorageError<NodeId>> {
        let state = self.state.read().await;
        let data = serde_json::to_vec(&*state)
            .map_err(|error| StorageIOError::read_state_machine(&error))?;
        let last_applied = state.last_applied;
        let last_membership = state.last_membership.clone();
        let mut current_snapshot = self.current_snapshot.write().await;
        drop(state);

        let index = self.snapshot_index.fetch_add(1, Ordering::Relaxed) + 1;
        let snapshot_id = last_applied.map_or_else(
            || format!("--{index}"),
            |log_id| format!("{}-{}-{index}", log_id.leader_id, log_id.index),
        );
        let meta = SnapshotMeta {
            last_log_id: last_applied,
            last_membership,
            snapshot_id,
        };
        *current_snapshot = Some(StoredSnapshot {
            meta: meta.clone(),
            data: data.clone(),
        });
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(data)),
        })
    }
}

impl RaftStateMachine<MetadataRaftConfig> for Arc<MemoryStateMachine> {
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
        let state = self.state.read().await;
        Ok((state.last_applied, state.last_membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<MetadataResponse>, StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<MetadataRaftConfig>> + Send,
        I::IntoIter: Send,
    {
        let mut responses = Vec::new();
        let mut state = self.state.write().await;
        for entry in entries {
            let response = match entry.payload {
                EntryPayload::Blank => MetadataResponse {
                    request_id: String::new(),
                    result: MetadataResult::Noop {
                        revision: state.revision,
                    },
                },
                EntryPayload::Normal(request) => state.apply(request),
                EntryPayload::Membership(membership) => {
                    let state = &mut *state;
                    apply_partition_membership(
                        &mut state.partition_assignments,
                        &mut state.partition_migrations,
                        &mut state.revision,
                        &state.last_membership,
                        &membership,
                    )
                    .map_err(|err| StorageIOError::write_state_machine(&err))?;
                    removal::finish_if_absent(&mut state.member_removal, &membership);
                    state.last_membership = StoredMembership::new(Some(entry.log_id), membership);
                    MetadataResponse {
                        request_id: String::new(),
                        result: MetadataResult::Noop {
                            revision: state.revision,
                        },
                    }
                }
            };
            state.last_applied = Some(entry.log_id);
            responses.push(response);
        }
        Ok(responses)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<NodeId>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta<NodeId, MetadataNode>,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<NodeId>> {
        let stored = StoredSnapshot {
            meta: meta.clone(),
            data: snapshot.into_inner(),
        };
        let mut new_state: MetadataState = serde_json::from_slice(&stored.data)
            .map_err(|error| StorageIOError::read_snapshot(Some(meta.signature()), &error))?;
        new_state.last_applied = meta.last_log_id;
        new_state.last_membership = meta.last_membership.clone();

        let mut state = self.state.write().await;
        let mut current_snapshot = self.current_snapshot.write().await;
        *state = new_state;
        *current_snapshot = Some(stored);
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<MetadataRaftConfig>>, StorageError<NodeId>> {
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
