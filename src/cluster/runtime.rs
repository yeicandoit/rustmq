use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{bail, Context, Result};
use tokio::time::{sleep, Instant};

use crate::config::ClusterConfig;

use super::{
    network::spawn_rpc_with_migration_receiver, open_rocks_storage, ClusterMember,
    ClusterNetworkFactory, ClusterRpcServer, MetadataGroup, MetadataNode, MetadataStateReader,
    NodeId, RocksStateMachine,
};

use super::{
    data_transport::DataTransport,
    forward::{ForwardAck, ForwardPublish, OwnerHandler},
};
use crate::{broker::Broker, persistence::DurableStore};
mod migration_export;
mod migration_receive;
pub use migration_export::{
    MigrationChunk, MigrationExport, MigrationStreamId, MigrationTransfer, TransferProgress,
};
use migration_receive::ReplicaReceiver;

pub struct ClusterRuntime {
    group: Arc<MetadataGroup<RocksStateMachine>>,
    server: ClusterRpcServer,
    replica_receiver: Arc<ReplicaReceiver>,
    data: Option<DataTransport>,
    business_store: Option<Arc<dyn DurableStore>>,
    authority_rounds: Arc<AtomicU64>,
    witness_rounds: Arc<AtomicU64>,
    config: ClusterConfig,
    network: ClusterNetworkFactory,
    state: Arc<RocksStateMachine>,
}

impl std::fmt::Debug for ClusterRuntime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ClusterRuntime")
            .field("status", &self.group.local_status())
            .field("rpc_addr", &self.server.local_addr())
            .finish()
    }
}

impl ClusterRuntime {
    /// Metadata-only startup for control-plane clients.
    pub async fn start(config: &ClusterConfig) -> Result<Option<Self>> {
        if !config.enabled {
            return Ok(None);
        }
        config.validate()?;

        let (log_store, state_machine) = open_rocks_storage(&config.data_dir)
            .with_context(|| format!("open cluster storage {}", config.data_dir.display()))?;
        let network = ClusterNetworkFactory::new(config)?;
        let group = Arc::new(
            MetadataGroup::new(
                NodeId::new(config.node_id),
                Arc::new(config.raft_config()?),
                network.clone(),
                log_store,
                Arc::clone(&state_machine),
            )
            .await
            .context("start metadata Raft group")?
            .with_cutover_network(network.clone()),
        );
        let replica_receiver =
            Arc::new(ReplicaReceiver::new(config, group.clone(), network.clone()));
        let server = match spawn_rpc_with_migration_receiver(
            config,
            group.raft().clone(),
            Some(group.clone()),
            Some(replica_receiver.clone()),
        )
        .await
        {
            Ok(server) => server,
            Err(error) => {
                let _ = group.shutdown().await;
                return Err(error).context("start authenticated cluster RPC listener");
            }
        };

        if let Err(error) = prepare_cluster(config, &group).await {
            let server_result = server.shutdown().await;
            let group_result = group.shutdown().await;
            if let Err(shutdown_error) = server_result {
                tracing::warn!(%shutdown_error, "cluster RPC shutdown failed after startup error");
            }
            if let Err(shutdown_error) = group_result {
                tracing::warn!(%shutdown_error, "metadata Raft shutdown failed after startup error");
            }
            return Err(error);
        }

        Ok(Some(Self {
            group,
            server,
            replica_receiver,
            data: None,
            business_store: None,
            authority_rounds: Arc::default(),
            witness_rounds: Arc::default(),
            config: config.clone(),
            network,
            state: state_machine,
        }))
    }

    /// Called only after metadata startup and broker recovery, before MQTT listeners bind.
    pub async fn bind_forwarding(
        &mut self,
        broker: Broker,
        max_payload_bytes: usize,
    ) -> Result<()> {
        anyhow::ensure!(self.data.is_none(), "cluster data listener already started");
        let local = NodeId::new(self.config.node_id);
        let budget = Duration::from_millis(self.config.rpc_timeout_ms);
        if self.config.partition_witnesses {
            // Do not start from a pre-upgrade prefix that could predate an unfenced handoff.
            tokio::time::timeout(
                budget,
                super::forward::leader_read(local, &self.group, &self.network, budget),
            )
            .await
            .context("partition witness activation timed out")??;
        }
        let store = broker.durable_store();
        let handler = OwnerHandler {
            local,
            authority: super::forward::ForwardAuthority::start(
                local,
                self.group.clone(),
                self.network.clone(),
                self.config.max_inflight_rpcs,
                budget,
                self.authority_rounds.clone(),
                self.witness_rounds.clone(),
                self.state.clone(),
                self.config.partition_witnesses,
            ),
            state: self.state.clone(),
            broker,
            max_payload_bytes,
            replay: super::forward::ReplayLedger::new(self.config.forward_dedup_capacity),
        };
        self.data = Some(DataTransport::bind(&self.config, Arc::new(handler)).await?);
        if store.is_enabled() {
            self.replica_receiver.enable();
        }
        self.business_store = Some(store);
        Ok(())
    }

    /// Explicit owner forwarding. Replay protection is bounded and local to the owner process.
    pub async fn forward(&self, target: NodeId, publish: &ForwardPublish) -> Result<ForwardAck> {
        self.data
            .as_ref()
            .context("data forwarding not enabled")?
            .forward(target, publish, &self.state)
            .await
    }

    /// Owner-side proof rounds started, including unsuccessful rounds; never a lease.
    #[must_use]
    pub fn forward_authority_rounds(&self) -> u64 {
        self.authority_rounds.load(Ordering::Relaxed)
    }

    /// Cohorts confirmed directly by the assigned replicas without a leader read.
    pub fn forward_witness_rounds(&self) -> u64 {
        self.witness_rounds.load(Ordering::Relaxed)
    }
    pub fn data_addr(&self) -> Option<std::net::SocketAddr> {
        self.data.as_ref().map(DataTransport::local_addr)
    }

    #[must_use]
    pub fn group(&self) -> &MetadataGroup<RocksStateMachine> {
        &self.group
    }

    #[must_use]
    pub fn rpc_addr(&self) -> std::net::SocketAddr {
        self.server.local_addr()
    }

    pub async fn shutdown(self) -> Result<()> {
        let data_result = match self.data {
            Some(data) => data.shutdown().await,
            None => Ok(()),
        };
        let server_result = self.server.shutdown().await;
        let group_result = self.group.shutdown().await;
        data_result?;
        server_result?;
        group_result
    }
}

async fn prepare_cluster(
    config: &ClusterConfig,
    group: &MetadataGroup<RocksStateMachine>,
) -> Result<()> {
    let initialized = group
        .raft()
        .is_initialized()
        .await
        .context("inspect persisted metadata Raft initialization state")?;
    if !initialized && config.bootstrap {
        group
            .bootstrap(config.initial_metadata_members())
            .await
            .context("bootstrap static metadata Raft group")?;
    }

    let startup_timeout = Duration::from_millis(config.startup_timeout_ms);
    let deadline = Instant::now() + startup_timeout;
    loop {
        let leader = group
            .wait_for_leader(deadline.saturating_duration_since(Instant::now()))
            .await
            .with_context(|| {
                if initialized || config.bootstrap {
                    "wait for static cluster leader"
                } else {
                    "wait for an existing cluster to admit this non-bootstrap node"
                }
            })?;
        if leader != NodeId::new(config.node_id) {
            break;
        }
        match reconcile_static_members(config, group).await {
            Ok(()) => break,
            // A restarted leader can briefly report its old vote until it hears
            // from the new majority. Never treat that vote as write authority.
            Err(error) if leadership_redirect(&error) && Instant::now() < deadline => {
                sleep(Duration::from_millis(25)).await;
            }
            Err(error) => return Err(error),
        }
    }
    wait_for_static_membership(config, group, startup_timeout).await
}

fn leadership_redirect(error: &anyhow::Error) -> bool {
    use openraft::error::{CheckIsLeaderError, ClientWriteError, RaftError};
    type ReadError = RaftError<NodeId, CheckIsLeaderError<NodeId, MetadataNode>>;
    type WriteError = RaftError<NodeId, ClientWriteError<NodeId, MetadataNode>>;
    error
        .downcast_ref::<ReadError>()
        .and_then(RaftError::forward_to_leader)
        .is_some()
        || error
            .downcast_ref::<WriteError>()
            .and_then(RaftError::forward_to_leader)
            .is_some()
}
async fn reconcile_static_members(
    config: &ClusterConfig,
    group: &MetadataGroup<RocksStateMachine>,
) -> Result<()> {
    let current = group
        .members_linearizable()
        .await
        .context("read committed cluster membership before static reconciliation")?;
    validate_committed_members(config, &current)?;
    // Do not promote a previously demoted voter while resuming its removal.
    if group.member_removal_linearizable().await?.is_some() {
        return Ok(());
    }

    let expected = config.initial_metadata_members();
    let current_ids = current
        .iter()
        .map(|member| member.id)
        .collect::<BTreeSet<_>>();
    let catch_up_timeout = Duration::from_millis(config.learner_catch_up_timeout_ms);
    for (id, node) in &expected {
        if !current_ids.contains(id) {
            group
                .add_learner(*id, node.clone(), catch_up_timeout)
                .await
                .with_context(|| format!("add static cluster learner {id}"))?;
        }
    }

    group
        .set_voters(expected.keys().copied().collect(), catch_up_timeout)
        .await
        .context("promote static cluster members to voters")?;
    Ok(())
}

async fn wait_for_static_membership(
    config: &ClusterConfig,
    group: &MetadataGroup<RocksStateMachine>,
    wait: Duration,
) -> Result<()> {
    let deadline = Instant::now() + wait;
    loop {
        let status = group.local_status();
        if status.error.is_some() || !status.running {
            bail!(
                "metadata Raft node stopped while waiting for static membership: {:?}",
                status.error
            );
        }
        let complete = validate_committed_members(config, &status.membership.members)?;
        let resuming = group.state_machine().member_removal().await?.is_some()
            && status
                .membership
                .members
                .iter()
                .any(|member| member.id == status.node_id);
        if resuming || (complete && status.membership.members.iter().all(|member| member.voter)) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "timed out waiting for committed static cluster membership on node {}",
                config.node_id
            );
        }
        sleep(Duration::from_millis(25)).await;
    }
}

fn validate_committed_members(config: &ClusterConfig, current: &[ClusterMember]) -> Result<bool> {
    let expected = config.initial_metadata_members();
    for member in current {
        let Some(configured) = expected.get(&member.id) else {
            bail!(
                "committed cluster member {} is absent from static configuration; remove it through Raft before changing initial_members",
                member.id
            );
        };
        validate_committed_node(member.id, &member.node, configured)?;
    }
    Ok(expected
        .keys()
        .all(|id| current.iter().any(|member| member.id == *id)))
}

fn validate_committed_node(
    id: NodeId,
    committed: &MetadataNode,
    configured: &MetadataNode,
) -> Result<()> {
    if committed.name != configured.name {
        bail!(
            "cluster node {id} committed name {:?} differs from configured name {:?}; remove and re-add the node to rename it",
            committed.name,
            configured.name
        );
    }
    if committed.rpc_addr != configured.rpc_addr {
        bail!(
            "cluster node {id} committed RPC address {:?} differs from configured address {:?}; address changes require explicit remove, configuration update, and learner re-add",
            committed.rpc_addr,
            configured.rpc_addr
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ClusterMemberConfig;

    fn config() -> ClusterConfig {
        ClusterConfig {
            enabled: true,
            bootstrap: true,
            node_id: 1,
            advertise_addr: "127.0.0.1:19001".parse().expect("address"),
            initial_members: vec![ClusterMemberConfig {
                node_id: 1,
                name: "node-1".to_owned(),
                rpc_addr: "127.0.0.1:19001".parse().expect("address"),
                certificate_sha256: "01".repeat(32),
            }],
            certfile: Some("node.pem".into()),
            keyfile: Some("node.key".into()),
            cacertfile: Some("ca.pem".into()),
            ..ClusterConfig::default()
        }
    }

    #[test]
    fn committed_address_changes_and_implicit_removals_fail_closed() {
        let config = config();
        let changed = ClusterMember {
            id: NodeId::new(1),
            node: MetadataNode {
                name: "node-1".to_owned(),
                rpc_addr: Some("127.0.0.1:19002".parse().expect("address")),
                management_addr: None,
                version: "old-version".to_owned(),
            },
            voter: true,
        };
        assert!(validate_committed_members(&config, &[changed])
            .expect_err("address drift must fail")
            .to_string()
            .contains("address changes require explicit remove"));

        let unknown = ClusterMember {
            id: NodeId::new(2),
            node: MetadataNode::default(),
            voter: true,
        };
        assert!(validate_committed_members(&config, &[unknown])
            .expect_err("implicit removal must fail")
            .to_string()
            .contains("absent from static configuration"));
    }
}
