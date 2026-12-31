use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
};

use anyhow::{bail, Result};

mod data_transport;
pub mod forward;
pub mod memory;
pub mod metadata;
pub mod network;
pub mod partition;
pub mod rocks;
pub mod runtime;
pub mod types;

pub use metadata::{
    ClusterMember, DisconnectedNetworkFactory, MetadataGroup, MetadataGroupStatus,
    MetadataStateReader, RaftLogStatus, RaftMembershipStatus, RaftRole, RaftVoteStatus,
};
pub use network::{
    spawn_cluster_rpc_server, ClusterNetwork, ClusterNetworkFactory, ClusterRpcServer,
    CLUSTER_RPC_PROTOCOL_MAX, CLUSTER_RPC_PROTOCOL_MIN,
};
pub use partition::{rendezvous_partition_candidate, PartitionCandidate};
pub use rocks::{
    all_column_families, open_rocks_storage, RocksLogStore, RocksRaftStore, RocksStateMachine,
    CF_MEMBERSHIP, CF_RAFT_COMMITTED, CF_RAFT_LOG, CF_RAFT_VOTE, CF_SNAPSHOT, CF_STATE_MACHINE,
    REQUIRED_COLUMN_FAMILIES,
};
pub use runtime::ClusterRuntime;
pub use types::{
    MemberRemoval, MetadataCommand, MetadataCommandV1, MetadataCommandV2, MetadataNode, MetadataRaft,
    MetadataRaftConfig, MetadataRequest, MetadataResponse, MetadataResult, MetadataValue,
    MigrationPhase, NodeId, PartitionAssignment, PartitionFenceError, PartitionMigration,
    PartitionWriteFence,
};

pub trait Cluster: Send + Sync {
    fn owner(&self, key: &str) -> Result<String>;
    fn is_local(&self, node: &str) -> bool;
    fn members(&self) -> Vec<String>;
}

pub trait MetadataStore: Send + Sync {
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn put(&self, key: &str, value: &[u8]) -> Result<()>;
}

#[derive(Clone, Debug)]
pub struct SingleNodeCluster {
    node_id: String,
}

impl SingleNodeCluster {
    #[must_use]
    pub fn new(node_id: impl Into<String>) -> Self {
        Self {
            node_id: node_id.into(),
        }
    }
}

impl Cluster for SingleNodeCluster {
    fn owner(&self, _key: &str) -> Result<String> {
        Ok(self.node_id.clone())
    }
    fn is_local(&self, node: &str) -> bool {
        node == self.node_id
    }
    fn members(&self) -> Vec<String> {
        vec![self.node_id.clone()]
    }
}

pub fn owner_for_key(key: &str, nodes: &[String]) -> Result<String> {
    if nodes.is_empty() {
        bail!("cluster has no nodes");
    }
    let mut best: Option<(u64, &String)> = None;
    for node in nodes {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        node.hash(&mut hasher);
        let score = hasher.finish();
        if best.is_none_or(|(current, _)| score > current) {
            best = Some((score, node));
        }
    }
    best.map(|(_, node)| node.clone())
        .ok_or_else(|| anyhow::anyhow!("cluster has no nodes"))
}
