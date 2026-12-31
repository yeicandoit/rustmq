use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use openraft::{
    error::{InitializeError, InstallSnapshotError, RPCError, RaftError, Unreachable},
    network::{RPCOption, RaftNetwork, RaftNetworkFactory},
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
    storage::{RaftLogStorage, RaftStateMachine},
    ChangeMembers, Config as RaftConfig, LogId, ServerState,
};
use serde::{Deserialize, Serialize};

use super::{
    partition::rendezvous_partition_candidate,
    types::{
        MetadataCommand, MetadataCommandV2, MetadataNode, MetadataRaft, MetadataRaftConfig,
        MetadataRequest, MetadataResponse, MetadataValue, NodeId,
    },
};

pub type MetadataStateFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;
pub type PartitionFenceValidation =
    std::result::Result<super::PartitionAssignment, super::PartitionFenceError>;

pub trait MetadataStateReader: Send + Sync + 'static {
    fn member_removal(&self) -> MetadataStateFuture<'_, Option<super::MemberRemoval>>;
    fn get<'a>(&'a self, key: &'a str) -> MetadataStateFuture<'a, Option<MetadataValue>>;

    fn partition_assignment(
        &self,
        partition_id: u32,
    ) -> MetadataStateFuture<'_, Option<super::PartitionAssignment>>;

    fn partition_migration(
        &self,
        partition_id: u32,
    ) -> MetadataStateFuture<'_, Option<super::PartitionMigration>>;

    fn validate_partition_write(
        &self,
        fence: super::PartitionWriteFence,
    ) -> MetadataStateFuture<'_, PartitionFenceValidation>;
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ClusterMember {
    pub id: NodeId,
    pub node: MetadataNode,
    pub voter: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RaftRole {
    Learner,
    Follower,
    Candidate,
    Leader,
    Shutdown,
}

impl From<ServerState> for RaftRole {
    fn from(state: ServerState) -> Self {
        match state {
            ServerState::Learner => Self::Learner,
            ServerState::Follower => Self::Follower,
            ServerState::Candidate => Self::Candidate,
            ServerState::Leader => Self::Leader,
            ServerState::Shutdown => Self::Shutdown,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RaftLogStatus {
    pub term: u64,
    pub index: u64,
}

impl From<LogId<NodeId>> for RaftLogStatus {
    fn from(log_id: LogId<NodeId>) -> Self {
        Self {
            term: log_id.leader_id.term,
            index: log_id.index,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RaftVoteStatus {
    pub term: u64,
    pub voted_for: Option<NodeId>,
    pub committed: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RaftMembershipStatus {
    pub log_id: Option<RaftLogStatus>,
    pub joint_voters: Vec<BTreeSet<NodeId>>,
    pub members: Vec<ClusterMember>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MetadataGroupStatus {
    pub node_id: NodeId,
    pub running: bool,
    pub error: Option<String>,
    pub role: RaftRole,
    pub leader: Option<NodeId>,
    pub term: u64,
    pub vote: RaftVoteStatus,
    pub membership: RaftMembershipStatus,
    pub last_log_index: Option<u64>,
    pub last_applied: Option<RaftLogStatus>,
    pub snapshot: Option<RaftLogStatus>,
    pub purged: Option<RaftLogStatus>,
}

#[derive(Clone)]
pub struct MetadataGroup<S> {
    raft: MetadataRaft,
    state_machine: Arc<S>,
    cutover_network: Option<super::ClusterNetworkFactory>,
    membership_ops: Arc<tokio::sync::Mutex<()>>,
}

impl<S> MetadataGroup<S>
where
    S: MetadataStateReader,
{
    pub async fn new<LS, NF>(
        node_id: NodeId,
        config: Arc<RaftConfig>,
        network: NF,
        log_store: LS,
        state_machine: Arc<S>,
    ) -> Result<Self>
    where
        LS: RaftLogStorage<MetadataRaftConfig>,
        NF: RaftNetworkFactory<MetadataRaftConfig>,
        Arc<S>: RaftStateMachine<MetadataRaftConfig>,
    {
        if !node_id.is_set() {
            anyhow::bail!("metadata Raft node ID must not be zero");
        }
        let raft = MetadataRaft::new(
            node_id,
            config,
            network,
            log_store,
            Arc::clone(&state_machine),
        )
        .await
        .context("start metadata Raft node")?;
        Ok(Self {
            raft,
            state_machine,
            cutover_network: None,
            membership_ops: Arc::default(),
        })
    }

    /// Initialize a pristine metadata group. Repeating a successful bootstrap is a no-op.
    pub async fn bootstrap(&self, members: BTreeMap<NodeId, MetadataNode>) -> Result<bool> {
        if self
            .raft
            .is_initialized()
            .await
            .context("inspect metadata Raft initialization state")?
        {
            return Ok(false);
        }

        match self.raft.initialize(members).await {
            Ok(()) => Ok(true),
            Err(RaftError::APIError(InitializeError::NotAllowed(_))) => Ok(false),
            Err(error) => Err(error).context("bootstrap metadata Raft group"),
        }
    }

    pub async fn trigger_election(&self) -> Result<()> {
        self.raft
            .trigger()
            .elect()
            .await
            .context("trigger metadata Raft leader election")
    }

    #[must_use]
    pub async fn leader(&self) -> Option<NodeId> {
        self.raft.current_leader().await
    }

    /// Return this node's latest local OpenRaft metrics without a quorum read.
    #[must_use]
    pub fn local_status(&self) -> MetadataGroupStatus {
        let metrics = self.raft.metrics();
        let metrics = metrics.borrow();
        let voters = metrics
            .membership_config
            .voter_ids()
            .collect::<BTreeSet<_>>();
        let members = metrics
            .membership_config
            .nodes()
            .map(|(id, node)| ClusterMember {
                id: *id,
                node: node.clone(),
                voter: voters.contains(id),
            })
            .collect();
        let vote = RaftVoteStatus {
            term: metrics.vote.leader_id().get_term(),
            voted_for: metrics.vote.leader_id().voted_for(),
            committed: metrics.vote.is_committed(),
        };
        MetadataGroupStatus {
            node_id: metrics.id,
            running: metrics.running_state.is_ok(),
            error: metrics
                .running_state
                .as_ref()
                .err()
                .map(ToString::to_string),
            role: metrics.state.into(),
            leader: metrics.current_leader,
            term: metrics.current_term,
            vote,
            membership: RaftMembershipStatus {
                log_id: (*metrics.membership_config.log_id()).map(Into::into),
                joint_voters: metrics
                    .membership_config
                    .membership()
                    .get_joint_config()
                    .clone(),
                members,
            },
            last_log_index: metrics.last_log_index,
            last_applied: metrics.last_applied.map(Into::into),
            snapshot: metrics.snapshot.map(Into::into),
            purged: metrics.purged.map(Into::into),
        }
    }

    pub async fn wait_for_leader(&self, wait: Duration) -> Result<NodeId> {
        let mut metrics = self.raft.metrics();
        tokio::time::timeout(wait, async {
            loop {
                if let Some(leader) = metrics.borrow().current_leader {
                    return Ok(leader);
                }
                metrics
                    .changed()
                    .await
                    .context("metadata Raft metrics channel closed")?;
            }
        })
        .await
        .context("timed out waiting for metadata Raft leader")?
    }

    pub async fn members_linearizable(&self) -> Result<Vec<ClusterMember>> {
        let (voters, nodes) = self.membership_linearizable().await?;
        Ok(nodes
            .into_iter()
            .map(|(id, node)| ClusterMember {
                id,
                node,
                voter: voters.contains(&id),
            })
            .collect())
    }

    /// Add a learner and wait until it has caught up with the leader.
    ///
    /// Retrying with the same ID and node metadata is safe. Reusing an ID with
    /// different metadata is rejected to avoid redirecting Raft traffic to the
    /// wrong process.
    pub async fn add_learner(
        &self,
        id: NodeId,
        node: MetadataNode,
        catch_up_timeout: Duration,
    ) -> Result<bool> {
        let _guard = self.membership_ops.lock().await;
        self.add_learner_locked(id, node, catch_up_timeout).await
    }
    async fn add_learner_locked(
        &self,
        id: NodeId,
        node: MetadataNode,
        catch_up_timeout: Duration,
    ) -> Result<bool> {
        if !id.is_set() {
            anyhow::bail!("learner node ID must not be zero");
        }
        let (voters, nodes) = self.membership_linearizable().await?;
        let created = match nodes.get(&id) {
            Some(existing) if existing != &node => {
                anyhow::bail!(
                    "node ID {id} already exists with different metadata; remove it before reusing the ID"
                );
            }
            Some(_) if voters.contains(&id) => return Ok(false),
            Some(_) if self.learner_is_caught_up(id) => return Ok(false),
            Some(_) => false,
            None => true,
        };

        anyhow::ensure!(
            self.state_machine.member_removal().await?.is_none(),
            "finish pending member removal before adding a learner"
        );
        tokio::time::timeout(catch_up_timeout, self.raft.add_learner(id, node, true))
            .await
            .with_context(|| format!("timed out waiting for learner {id} to catch up"))?
            .with_context(|| format!("add metadata Raft learner {id}"))?;
        Ok(created)
    }

    /// Replace the voter set through OpenRaft joint consensus.
    ///
    /// New voters are first re-added as blocking learners so promotion only
    /// happens after catch-up. Removed voters remain learners until an explicit
    /// `remove_node` call, which keeps voter changes recoverable.
    pub async fn set_voters(
        &self,
        voters: BTreeSet<NodeId>,
        catch_up_timeout: Duration,
    ) -> Result<bool> {
        let _guard = self.membership_ops.lock().await;
        if voters.is_empty() {
            anyhow::bail!("metadata Raft voter set must not be empty");
        }
        if voters.contains(&NodeId::UNSET) {
            anyhow::bail!("metadata Raft voter ID must not be zero");
        }

        let (current_voters, nodes) = self.membership_linearizable().await?;
        if current_voters == voters {
            return Ok(false);
        }
        anyhow::ensure!(
            self.state_machine.member_removal().await?.is_none(),
            "finish pending member removal before changing voters"
        );
        let unknown = voters
            .iter()
            .filter(|id| !nodes.contains_key(id))
            .copied()
            .collect::<Vec<_>>();
        if !unknown.is_empty() {
            anyhow::bail!("voter nodes must be added as learners first: {unknown:?}");
        }

        for id in voters.difference(&current_voters) {
            let node = nodes
                .get(id)
                .cloned()
                .with_context(|| format!("missing metadata for learner {id}"))?;
            self.add_learner_locked(*id, node, catch_up_timeout).await?;
        }

        self.raft
            .change_membership(voters, true)
            .await
            .context("change metadata Raft voter set")?;
        Ok(true)
    }

    /// Safely remove one member. Voters are demoted through joint consensus
    /// before their node metadata is removed. The last voter cannot be removed.
    pub async fn remove_node(&self, id: NodeId) -> Result<bool> {
        let _guard = self.membership_ops.lock().await;
        let (voters, nodes) = self.membership_linearizable().await?;
        if !nodes.contains_key(&id) {
            return Ok(false);
        }
        anyhow::ensure!(
            voters != BTreeSet::from([id]),
            "cannot remove the last metadata Raft voter"
        );
        let (local, vote, expected_membership) = {
            let metrics = self.raft.metrics();
            let m = metrics.borrow();
            (
                m.id,
                m.vote,
                m.membership_config
                    .log_id()
                    .context("missing membership log ID")?,
            )
        };
        let removal = if let Some(pending) = self.state_machine.member_removal().await? {
            anyhow::ensure!(
                pending.node_id == id,
                "member {} already has a pending removal",
                pending.node_id
            );
            pending
        } else {
            let response = self
                .raft
                .client_write(MetadataRequest {
                    request_id: String::new(),
                    command: MetadataCommand::V5BeginRemoval {
                        node_id: id,
                        expected_membership,
                    },
                })
                .await
                .context("commit partition authority revocation before member removal")?;
            match response.data.result {
                super::MetadataResult::RemovalPrepared { removal } => removal,
                other => anyhow::bail!("could not prepare removal of node {id}: {other:?}"),
            }
        };
        // Every existing owner may accept a forward from `id`. An owner first
        // assigned after this log entry must apply the revocation before its assignment.
        for &owner in &removal.owners {
            if owner == local {
                anyhow::ensure!(
                    self.confirms_removal(id, removal.generation).await?,
                    "local removal intent changed"
                );
            } else {
                self.cutover_network
                    .as_ref()
                    .context("no transport for owner revocation confirmation")?
                    .confirm_removal(owner, id, removal.generation)
                    .await
                    .with_context(|| {
                        format!(
                            "owner {owner} has not confirmed removal of {id}; retry remove_node"
                        )
                    })?;
            }
        }
        // Do not drive membership from a previous term, generation, or voter set
        // after waiting for remote owners. A new leader can resume the same intent.
        let (mut voters, _) = self.membership_linearizable().await?;
        self.check_removal(&removal, vote).await?;
        if voters.remove(&id) {
            anyhow::ensure!(
                !voters.is_empty(),
                "cannot remove the last metadata Raft voter"
            );
            self.raft
                .change_membership(voters, true)
                .await
                .with_context(|| format!("demote metadata Raft voter {id}"))?;
            self.raft.ensure_linearizable().await?;
            self.check_removal(&removal, vote).await?;
        }
        self.raft
            .change_membership(ChangeMembers::RemoveNodes(BTreeSet::from([id])), true)
            .await
            .with_context(|| format!("remove metadata Raft node {id}"))?;
        Ok(true)
    }

    async fn check_removal(
        &self,
        removal: &super::MemberRemoval,
        vote: openraft::Vote<NodeId>,
    ) -> Result<()> {
        anyhow::ensure!(
            self.state_machine.member_removal().await?.as_ref() == Some(removal)
                && self.raft.metrics().borrow().vote == vote,
            "leadership or removal generation changed; retry remove_node"
        );
        Ok(())
    }
    pub(crate) async fn confirms_removal(&self, id: NodeId, generation: u64) -> Result<bool> {
        let local = self.raft.metrics().borrow().id;
        Ok(self.state_machine.member_removal().await?.is_some_and(|r| {
            r.node_id == id && r.generation == generation && r.owners.contains(&local)
        }))
    }
    pub async fn member_removal_linearizable(&self) -> Result<Option<super::MemberRemoval>> {
        self.raft.ensure_linearizable().await?;
        self.state_machine.member_removal().await
    }
    fn learner_is_caught_up(&self, id: NodeId) -> bool {
        let metrics = self.raft.metrics();
        let metrics = metrics.borrow();
        let Some(last_log_index) = metrics.last_log_index else {
            return true;
        };
        metrics
            .replication
            .as_ref()
            .and_then(|replication| replication.get(&id))
            .and_then(|matched| matched.as_ref())
            .is_some_and(|matched| matched.index >= last_log_index)
    }

    async fn membership_linearizable(
        &self,
    ) -> Result<(BTreeSet<NodeId>, BTreeMap<NodeId, MetadataNode>)> {
        self.raft
            .ensure_linearizable()
            .await
            .context("confirm metadata Raft leadership for membership read")?;
        let metrics = self.raft.metrics();
        let metrics = metrics.borrow();
        let voters = metrics.membership_config.voter_ids().collect();
        let nodes = metrics
            .membership_config
            .nodes()
            .map(|(id, node)| (*id, node.clone()))
            .collect();
        Ok((voters, nodes))
    }

    pub(crate) fn with_cutover_network(mut self, network: super::ClusterNetworkFactory) -> Self {
        self.cutover_network = Some(network);
        self
    }
    pub(crate) fn state_machine(&self) -> &S {
        &self.state_machine
    }
    /// Read the applied migration, not a Raft replication metric. On the broker
    /// this lock becomes readable only after existing dispatches have drained
    /// and the Sealing transition has been durably applied to RocksDB.
    pub(crate) async fn confirms_seal(&self, partition: u32, id: u64) -> Result<bool> {
        let local = self.raft.metrics().borrow().id;
        Ok(self
            .state_machine
            .partition_migration(partition)
            .await?
            .is_some_and(|m| {
                m.migration_id == id
                    && m.source.owner == local
                    && m.phase == super::MigrationPhase::Sealing
            }))
    }
    pub async fn write(&self, request: MetadataRequest) -> Result<MetadataResponse> {
        anyhow::ensure!(
            !matches!(request.command, MetadataCommand::V5BeginRemoval { .. }),
            "member revocation requires remove_node"
        );
        let mut request = request.into_proposal();
        if let MetadataCommand::V4Cutover {
            partition_id,
            migration_id,
            sealed_source,
        } = &mut request.command
        {
            let migration = self.partition_migration_linearizable(*partition_id).await?;
            if let Some(m) = migration.filter(|m| {
                m.migration_id == *migration_id && m.phase == super::MigrationPhase::Sealing
            }) {
                let local = self.raft.metrics().borrow().id;
                let confirmed = if m.source.owner == local {
                    self.confirms_seal(*partition_id, *migration_id).await?
                } else {
                    self.cutover_network
                        .as_ref()
                        .context("no transport to confirm the source owner seal")?
                        .confirm_seal(m.source.owner, *partition_id, *migration_id)
                        .await?
                };
                // A delayed apply or lost ACK is retryable using the same request ID.
                // Do not commit a negative receipt. Apply rechecks phase/ID on success.
                anyhow::ensure!(
                    confirmed,
                    "source owner has not confirmed the migration seal; retry cutover"
                );
                *sealed_source = Some(m.source.owner);
            }
        }
        Ok(self
            .raft
            .client_write(request)
            .await
            .context("write metadata through Raft leader")?
            .data)
    }
    pub async fn get_linearizable(&self, key: &str) -> Result<Option<MetadataValue>> {
        self.raft
            .ensure_linearizable()
            .await
            .context("confirm metadata Raft leadership for state read")?;
        self.state_machine.get(key).await
    }

    pub async fn partition_assignment_linearizable(
        &self,
        partition_id: u32,
    ) -> Result<Option<super::PartitionAssignment>> {
        self.raft
            .ensure_linearizable()
            .await
            .context("confirm metadata Raft leadership for partition read")?;
        self.state_machine.partition_assignment(partition_id).await
    }

    /// Recover the latest handoff for this partition, including terminal cleanup/abort.
    pub async fn partition_migration_linearizable(
        &self,
        partition_id: u32,
    ) -> Result<Option<super::PartitionMigration>> {
        self.raft
            .ensure_linearizable()
            .await
            .context("confirm metadata Raft leadership for migration read")?;
        self.state_machine.partition_migration(partition_id).await
    }

    pub async fn validate_partition_write_linearizable(
        &self,
        fence: super::PartitionWriteFence,
    ) -> Result<std::result::Result<super::PartitionAssignment, super::PartitionFenceError>> {
        self.raft
            .ensure_linearizable()
            .await
            .context("confirm metadata Raft leadership for partition fencing")?;
        self.state_machine.validate_partition_write(fence).await
    }

    /// Plan against committed voters. A new partition is assigned immediately;
    /// a changed placement only prepares migration and has no authority until cutover.
    pub async fn assign_partition_rendezvous(
        &self,
        request_id: impl Into<String>,
        partition_id: u32,
        replication_factor: usize,
    ) -> Result<MetadataResponse> {
        let voters = self
            .members_linearizable()
            .await?
            .into_iter()
            .filter(|member| member.voter)
            .map(|member| member.id)
            .collect::<BTreeSet<_>>();
        let candidate = rendezvous_partition_candidate(partition_id, &voters, replication_factor)?;
        let expected_epoch = self
            .partition_assignment_linearizable(partition_id)
            .await?
            .map_or(0, |assignment| assignment.ownership_epoch);
        self.write(MetadataRequest {
            request_id: request_id.into(),
            command: MetadataCommand::V2(MetadataCommandV2::PlanPartition {
                partition_id,
                owner: candidate.owner,
                replicas: candidate.replicas,
                expected_epoch: Some(expected_epoch),
            }),
        })
        .await
    }

    pub async fn shutdown(&self) -> Result<()> {
        self.raft
            .shutdown()
            .await
            .map_err(|error| anyhow::anyhow!("shut down metadata Raft node: {error}"))
    }

    /// Start the authenticated transport without giving callers a raw write handle.
    ///
    /// ```compile_fail,E0624
    /// use rustmq::cluster::{ClusterRuntime, MetadataRequest};
    /// async fn bypass(runtime: &ClusterRuntime, request: MetadataRequest) {
    ///     runtime.group().raft().client_write(request).await.unwrap();
    /// }
    /// ```
    pub async fn spawn_rpc_server(
        &self,
        config: &crate::config::ClusterConfig,
    ) -> Result<super::ClusterRpcServer> {
        super::spawn_cluster_rpc_server(config, self.raft.clone()).await
    }

    pub fn wait(
        &self,
        timeout: Option<Duration>,
    ) -> openraft::metrics::Wait<NodeId, MetadataNode, openraft::TokioRuntime> {
        self.raft.wait(timeout)
    }

    pub async fn trigger_snapshot(&self) -> Result<()> {
        self.raft
            .trigger()
            .snapshot()
            .await
            .context("trigger metadata snapshot")
    }

    #[must_use]
    pub(crate) fn raft(&self) -> &MetadataRaft {
        &self.raft
    }
}

/// A network factory suitable only for a one-member metadata group.
///
/// Any attempted remote RPC fails closed. The authenticated cluster transport
/// replaces this implementation in the static-networking stage.
#[derive(Clone, Debug, Default)]
pub struct DisconnectedNetworkFactory;

#[derive(Clone, Debug)]
pub struct DisconnectedNetwork {
    target: NodeId,
}

impl RaftNetworkFactory<MetadataRaftConfig> for DisconnectedNetworkFactory {
    type Network = DisconnectedNetwork;

    async fn new_client(&mut self, target: NodeId, _node: &MetadataNode) -> Self::Network {
        DisconnectedNetwork { target }
    }
}

impl DisconnectedNetwork {
    fn unavailable<E>(&self) -> RPCError<NodeId, MetadataNode, E>
    where
        E: Error,
    {
        let error = io::Error::new(
            io::ErrorKind::NotConnected,
            format!(
                "cluster transport for node {} is not configured",
                self.target
            ),
        );
        Unreachable::new(&error).into()
    }
}

impl RaftNetwork<MetadataRaftConfig> for DisconnectedNetwork {
    async fn append_entries(
        &mut self,
        _rpc: AppendEntriesRequest<MetadataRaftConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, MetadataNode, RaftError<NodeId>>>
    {
        Err(self.unavailable())
    }

    async fn install_snapshot(
        &mut self,
        _rpc: InstallSnapshotRequest<MetadataRaftConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, MetadataNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        Err(self.unavailable())
    }

    async fn vote(
        &mut self,
        _rpc: VoteRequest<NodeId>,
        _option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, MetadataNode, RaftError<NodeId>>> {
        Err(self.unavailable())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use openraft::error::RemoteError;
    use tokio::sync::RwLock;

    use super::*;
    use crate::cluster::{
        memory::{MemoryLogStore, MemoryStateMachine},
        MetadataCommand, MetadataCommandV1, MetadataResult, PartitionFenceError,
        PartitionWriteFence,
    };

    #[derive(Clone, Default)]
    struct LocalNetworkFactory {
        nodes: Arc<RwLock<BTreeMap<NodeId, MetadataRaft>>>,
    }

    impl LocalNetworkFactory {
        async fn register(&self, id: NodeId, raft: MetadataRaft) {
            self.nodes.write().await.insert(id, raft);
        }
    }

    #[derive(Clone)]
    struct LocalNetwork {
        target: NodeId,
        nodes: Arc<RwLock<BTreeMap<NodeId, MetadataRaft>>>,
    }

    impl LocalNetwork {
        async fn remote<E>(&self) -> Result<MetadataRaft, RPCError<NodeId, MetadataNode, E>>
        where
            E: Error,
        {
            self.nodes
                .read()
                .await
                .get(&self.target)
                .cloned()
                .ok_or_else(|| {
                    let error = io::Error::new(
                        io::ErrorKind::NotConnected,
                        format!("local test node {} is unavailable", self.target),
                    );
                    Unreachable::new(&error).into()
                })
        }
    }

    impl RaftNetworkFactory<MetadataRaftConfig> for LocalNetworkFactory {
        type Network = LocalNetwork;

        async fn new_client(&mut self, target: NodeId, _node: &MetadataNode) -> Self::Network {
            LocalNetwork {
                target,
                nodes: Arc::clone(&self.nodes),
            }
        }
    }

    impl RaftNetwork<MetadataRaftConfig> for LocalNetwork {
        async fn append_entries(
            &mut self,
            rpc: AppendEntriesRequest<MetadataRaftConfig>,
            _option: RPCOption,
        ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, MetadataNode, RaftError<NodeId>>>
        {
            self.remote()
                .await?
                .append_entries(rpc)
                .await
                .map_err(|error| RemoteError::new(self.target, error).into())
        }

        async fn install_snapshot(
            &mut self,
            rpc: InstallSnapshotRequest<MetadataRaftConfig>,
            _option: RPCOption,
        ) -> Result<
            InstallSnapshotResponse<NodeId>,
            RPCError<NodeId, MetadataNode, RaftError<NodeId, InstallSnapshotError>>,
        > {
            self.remote()
                .await?
                .install_snapshot(rpc)
                .await
                .map_err(|error| RemoteError::new(self.target, error).into())
        }

        async fn vote(
            &mut self,
            rpc: VoteRequest<NodeId>,
            _option: RPCOption,
        ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, MetadataNode, RaftError<NodeId>>>
        {
            self.remote()
                .await?
                .vote(rpc)
                .await
                .map_err(|error| RemoteError::new(self.target, error).into())
        }
    }

    fn node(name: &str, port: u16) -> MetadataNode {
        MetadataNode {
            name: name.to_owned(),
            rpc_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)),
            management_addr: None,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    async fn single_node_group() -> MetadataGroup<MemoryStateMachine> {
        let config = RaftConfig {
            cluster_name: "metadata-group-test".to_owned(),
            heartbeat_interval: 50,
            election_timeout_min: 150,
            election_timeout_max: 300,
            snapshot_policy: openraft::SnapshotPolicy::Never,
            ..RaftConfig::default()
        };
        let config = Arc::new(config.validate().expect("valid Raft config"));
        MetadataGroup::new(
            NodeId::new(1),
            config,
            DisconnectedNetworkFactory,
            MemoryLogStore::default(),
            Arc::new(MemoryStateMachine::default()),
        )
        .await
        .expect("start metadata group")
    }

    #[tokio::test]
    async fn single_node_bootstrap_election_members_and_linearizable_io() {
        let group = single_node_group().await;
        let members = BTreeMap::from([(NodeId::new(1), node("node-1", 19_001))]);

        assert!(group.bootstrap(members.clone()).await.expect("bootstrap"));
        assert!(!group.bootstrap(members).await.expect("repeat bootstrap"));
        group.trigger_election().await.expect("trigger election");
        assert_eq!(
            group
                .wait_for_leader(Duration::from_secs(3))
                .await
                .expect("elect leader"),
            NodeId::new(1)
        );
        assert_eq!(group.leader().await, Some(NodeId::new(1)));

        assert_eq!(
            group.members_linearizable().await.expect("read members"),
            vec![ClusterMember {
                id: NodeId::new(1),
                node: node("node-1", 19_001),
                voter: true,
            }]
        );

        let put = MetadataRequest {
            request_id: "client-a:1".to_owned(),
            command: MetadataCommand::V1(MetadataCommandV1::Put {
                key: "config/revision".to_owned(),
                value: b"one".to_vec(),
                expected_revision: Some(0),
            }),
        };
        let first = group.write(put.clone()).await.expect("linearizable write");
        assert_eq!(
            first.result,
            MetadataResult::Applied {
                revision: 1,
                previous_value: None,
            }
        );
        assert_eq!(
            group
                .get_linearizable("config/revision")
                .await
                .expect("linearizable read"),
            Some(MetadataValue {
                revision: 1,
                value: b"one".to_vec(),
            })
        );

        assert_eq!(group.write(put).await.expect("idempotent retry"), first);
        let conflict = group
            .write(MetadataRequest {
                request_id: "client-a:2".to_owned(),
                command: MetadataCommand::V1(MetadataCommandV1::Put {
                    key: "config/revision".to_owned(),
                    value: b"two".to_vec(),
                    expected_revision: Some(0),
                }),
            })
            .await
            .expect("compare-and-set conflict");
        assert_eq!(
            conflict.result,
            MetadataResult::Conflict {
                current_revision: 1,
                current_value: Some(b"one".to_vec()),
            }
        );

        let last_applied = group
            .raft()
            .metrics()
            .borrow()
            .last_applied
            .expect("applied metadata log");
        group
            .raft()
            .trigger()
            .snapshot()
            .await
            .expect("trigger snapshot");
        group
            .raft()
            .wait(Some(Duration::from_secs(3)))
            .snapshot(last_applied, "metadata snapshot")
            .await
            .expect("wait for snapshot");

        let status = group.local_status();
        assert!(status.running);
        assert_eq!(status.error, None);
        assert_eq!(status.node_id, NodeId::new(1));
        assert_eq!(status.role, RaftRole::Leader);
        assert_eq!(status.leader, Some(NodeId::new(1)));
        assert!(status.term >= 1);
        assert_eq!(status.vote.term, status.term);
        assert_eq!(status.vote.voted_for, Some(NodeId::new(1)));
        assert!(status.vote.committed);
        assert_eq!(
            status.membership.joint_voters,
            vec![BTreeSet::from([NodeId::new(1)])]
        );
        assert_eq!(status.membership.members.len(), 1);
        assert_eq!(status.last_log_index, Some(last_applied.index));
        assert_eq!(status.last_applied, Some(last_applied.into()));
        assert_eq!(status.snapshot, Some(last_applied.into()));
        let json = serde_json::to_value(&status).expect("serialize local cluster status");
        assert_eq!(json["leader"], 1);
        assert_eq!(json["term"], status.term);
        assert_eq!(json["vote"]["committed"], true);
        assert!(json["membership"]["members"].is_array());
        assert_eq!(json["last_applied"]["index"], last_applied.index);
        assert_eq!(json["snapshot"]["index"], last_applied.index);

        group.shutdown().await.expect("shutdown metadata group");
    }

    #[tokio::test]
    async fn rendezvous_plans_from_committed_voters_and_commits_assignment() {
        let group = single_node_group().await;
        group
            .bootstrap(BTreeMap::from([(NodeId::new(1), node("node-1", 19_001))]))
            .await
            .expect("bootstrap metadata group");
        group
            .wait_for_leader(Duration::from_secs(3))
            .await
            .expect("elect leader");
        group
            .members_linearizable()
            .await
            .expect("confirm linearizable membership");

        let first = group
            .assign_partition_rendezvous("partition:11:1", 11, 1)
            .await
            .expect("commit rendezvous assignment");
        let MetadataResult::PartitionAssigned { assignment, .. } = first.result else {
            panic!("expected applied partition assignment: {first:?}");
        };
        assert_eq!(assignment.partition_id, 11);
        assert_eq!(assignment.owner, NodeId::new(1));
        assert_eq!(assignment.replicas, BTreeSet::from([NodeId::new(1)]));
        assert_eq!(assignment.ownership_epoch, 1);

        let unchanged = group
            .assign_partition_rendezvous("partition:11:2", 11, 1)
            .await
            .expect("repeat rendezvous assignment");
        assert!(matches!(
            unchanged.result,
            MetadataResult::PartitionUnchanged { assignment }
                if assignment.ownership_epoch == 1
        ));
        assert_eq!(
            group
                .partition_assignment_linearizable(11)
                .await
                .expect("read committed assignment"),
            Some(assignment.clone())
        );
        assert_eq!(
            group
                .validate_partition_write_linearizable(PartitionWriteFence {
                    partition_id: 11,
                    source_node: NodeId::new(1),
                    target_owner: NodeId::new(1),
                    ownership_epoch: 1,
                })
                .await
                .expect("read partition fence"),
            Ok(assignment)
        );
        assert!(matches!(
            group
                .validate_partition_write_linearizable(PartitionWriteFence {
                    partition_id: 11,
                    source_node: NodeId::new(2),
                    target_owner: NodeId::new(1),
                    ownership_epoch: 1,
                })
                .await
                .expect("read rejected partition fence"),
            Err(PartitionFenceError::SourceNotCommitted { .. })
        ));
        assert!(matches!(
            group
                .validate_partition_write_linearizable(PartitionWriteFence {
                    partition_id: 11,
                    source_node: NodeId::new(1),
                    target_owner: NodeId::new(1),
                    ownership_epoch: 0,
                })
                .await
                .expect("read stale partition fence"),
            Err(PartitionFenceError::StaleEpoch {
                current_epoch: 1,
                ..
            })
        ));
        assert!(group
            .assign_partition_rendezvous("partition:11:invalid", 11, 2)
            .await
            .is_err());

        group.shutdown().await.expect("shutdown metadata group");
    }

    async fn local_group(
        id: NodeId,
        network: LocalNetworkFactory,
    ) -> MetadataGroup<MemoryStateMachine> {
        let config = RaftConfig {
            cluster_name: "membership-test".to_owned(),
            heartbeat_interval: 50,
            election_timeout_min: 150,
            election_timeout_max: 300,
            snapshot_policy: openraft::SnapshotPolicy::Never,
            ..RaftConfig::default()
        };
        let group = MetadataGroup::new(
            id,
            Arc::new(config.validate().expect("valid Raft config")),
            network.clone(),
            MemoryLogStore::default(),
            Arc::new(MemoryStateMachine::default()),
        )
        .await
        .expect("start local metadata group");
        network.register(id, group.raft().clone()).await;
        group
    }

    #[tokio::test]
    async fn live_assignment_proposals_prepare_changed_placement_instead_of_switching_owner() {
        let network = LocalNetworkFactory::default();
        let one = NodeId::new(1);
        let two = NodeId::new(2);
        let group = local_group(one, network.clone()).await;
        let peer = local_group(two, network).await;
        let wait = Duration::from_secs(3);
        group
            .bootstrap(BTreeMap::from([(one, node("one", 19001))]))
            .await
            .unwrap();
        group.wait_for_leader(wait).await.unwrap();
        group
            .add_learner(two, node("two", 19002), wait)
            .await
            .unwrap();
        let request = |id: &str, owner| MetadataRequest {
            request_id: id.to_owned(),
            command: MetadataCommand::V2(MetadataCommandV2::AssignPartition {
                partition_id: 7,
                owner,
                replicas: BTreeSet::from([owner]),
                expected_epoch: None,
            }),
        };
        let first = group.write(request("initial", one)).await.unwrap();
        let MetadataResult::PartitionAssigned { assignment, .. } = first.result else {
            panic!("expected initial assignment");
        };
        let second = group.write(request("replan", two)).await.unwrap();
        let MetadataResult::MigrationUpdated { migration } = second.result else {
            panic!("expected a pending migration, not a new owner");
        };
        assert_eq!(migration.phase, crate::cluster::MigrationPhase::Prepare);
        assert_eq!(migration.target_owner, two);
        assert_eq!(
            group.partition_migration_linearizable(7).await.unwrap(),
            Some(migration)
        );
        assert_eq!(
            group.partition_assignment_linearizable(7).await.unwrap(),
            Some(assignment)
        );
        group.shutdown().await.unwrap();
        peer.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn learner_voter_and_removal_lifecycle_is_safe_and_idempotent() {
        let network = LocalNetworkFactory::default();
        let group1 = local_group(NodeId::new(1), network.clone()).await;
        let group2 = local_group(NodeId::new(2), network).await;
        let timeout = Duration::from_secs(3);

        group1
            .bootstrap(BTreeMap::from([(NodeId::new(1), node("node-1", 19_001))]))
            .await
            .expect("bootstrap node 1");
        group1.trigger_election().await.expect("trigger election");
        group1.wait_for_leader(timeout).await.expect("elect node 1");

        assert!(group1
            .add_learner(NodeId::new(2), node("node-2", 19_002), timeout)
            .await
            .expect("add learner"));
        let learner_log_index = group1.raft().metrics().borrow().last_log_index;
        assert!(!group1
            .add_learner(NodeId::new(2), node("node-2", 19_002), timeout)
            .await
            .expect("repeat learner addition"));
        assert_eq!(
            group1.raft().metrics().borrow().last_log_index,
            learner_log_index
        );
        assert_eq!(
            group1.members_linearizable().await.expect("list learner"),
            vec![
                ClusterMember {
                    id: NodeId::new(1),
                    node: node("node-1", 19_001),
                    voter: true,
                },
                ClusterMember {
                    id: NodeId::new(2),
                    node: node("node-2", 19_002),
                    voter: false,
                },
            ]
        );
        assert!(group1
            .add_learner(NodeId::new(2), node("wrong-node", 29_002), timeout)
            .await
            .is_err());

        let voters = BTreeSet::from([NodeId::new(1), NodeId::new(2)]);
        assert!(group1
            .set_voters(voters.clone(), timeout)
            .await
            .expect("promote learner"));
        assert!(!group1
            .set_voters(voters, timeout)
            .await
            .expect("repeat voter change"));
        assert!(group1
            .members_linearizable()
            .await
            .expect("list voters")
            .iter()
            .all(|member| member.voter));

        assert!(group1
            .remove_node(NodeId::new(2))
            .await
            .expect("remove voter"));
        assert!(!group1
            .remove_node(NodeId::new(2))
            .await
            .expect("repeat node removal"));
        assert_eq!(
            group1
                .members_linearizable()
                .await
                .expect("list final membership"),
            vec![ClusterMember {
                id: NodeId::new(1),
                node: node("node-1", 19_001),
                voter: true,
            }]
        );
        assert!(group1.remove_node(NodeId::new(1)).await.is_err());

        group1.shutdown().await.expect("shutdown node 1");
        group2.shutdown().await.expect("shutdown node 2");
    }

    #[tokio::test]
    async fn zero_node_id_is_rejected_before_start() {
        let config = Arc::new(RaftConfig::default().validate().expect("valid config"));
        let result = MetadataGroup::new(
            NodeId::UNSET,
            config,
            DisconnectedNetworkFactory,
            MemoryLogStore::default(),
            Arc::new(MemoryStateMachine::default()),
        )
        .await;
        assert!(result.is_err());
    }
}
