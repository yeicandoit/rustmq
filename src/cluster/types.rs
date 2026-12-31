use std::{collections::BTreeSet, fmt, io::Cursor, net::SocketAddr};

use serde::{Deserialize, Serialize};

/// Stable numeric identity of a RustMQ Raft member.
///
/// A node keeps the same ID across restarts and address changes. Zero is reserved
/// for configuration defaults and must not be used by a running cluster member.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(transparent)]
pub struct NodeId(pub u64);

impl NodeId {
    pub const UNSET: Self = Self(0);

    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    #[must_use]
    pub const fn is_set(self) -> bool {
        self.0 != Self::UNSET.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// Advertised addresses and build identity committed in Raft membership.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct MetadataNode {
    /// Human-readable name used in management responses and logs.
    pub name: String,
    /// Address used by other members for Raft and cluster RPC.
    pub rpc_addr: Option<SocketAddr>,
    /// Address used by operators and nodes for management requests.
    pub management_addr: Option<SocketAddr>,
    /// RustMQ build version reported by this member.
    pub version: String,
}

/// A state-machine command with an explicit, serialized schema version.
///
/// New incompatible schemas must add another enum variant instead of changing
/// the wire representation of `V1`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "version", content = "command", rename_all = "snake_case")]
pub enum MetadataCommand {
    V1(MetadataCommandV1),
    V2(MetadataCommandV2),
    /// Same partition operations, with continuous target membership required for cutover.
    V3(MetadataCommandV2),
    V4Cutover {
        partition_id: u32,
        migration_id: u64,
        sealed_source: Option<NodeId>,
    },
    V5BeginRemoval {
        node_id: NodeId,
        expected_membership: openraft::LogId<NodeId>,
    },
}

/// Metadata key-value operations supported by schema version 1.
///
/// `expected_revision` implements compare-and-set. `None` means unconditional,
/// `Some(0)` requires the key to be absent, and any other value requires an
/// exact revision match.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MetadataCommandV1 {
    Put {
        key: String,
        value: Vec<u8>,
        expected_revision: Option<u64>,
    },
    Delete {
        key: String,
        expected_revision: Option<u64>,
    },
}

/// Partition ownership operations introduced by metadata schema version 2.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MetadataCommandV2 {
    AssignPartition {
        partition_id: u32,
        owner: NodeId,
        /// Complete replica set, including the owner.
        replicas: BTreeSet<NodeId>,
        /// `Some(0)` requires no assignment, `Some(n)` requires epoch `n`, and
        /// `None` applies against the latest committed assignment.
        expected_epoch: Option<u64>,
    },
    /// Placement proposal for current callers: create, keep, or prepare a handoff.
    /// Old `AssignPartition` log entries retain their original replay semantics.
    PlanPartition {
        partition_id: u32,
        owner: NodeId,
        replicas: BTreeSet<NodeId>,
        expected_epoch: Option<u64>,
    },
    PrepareMigration {
        partition_id: u32,
        expected_epoch: u64,
        target_owner: NodeId,
        target_replicas: BTreeSet<NodeId>,
    },
    AdvanceMigration {
        partition_id: u32,
        /// The global metadata revision of Prepare; never reused, even after abort.
        migration_id: u64,
        phase: MigrationPhase,
    },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationPhase {
    Prepare,
    CatchUp,
    Cutover,
    /// The caller has finished cleanup; a new handoff may now start.
    Cleanup,
    Aborted,
    Sealing,
}

impl MigrationPhase {
    pub(crate) fn active(self) -> bool {
        !matches!(self, Self::Cleanup | Self::Aborted)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PartitionMigration {
    pub migration_id: u64,
    pub phase: MigrationPhase,
    /// Keep the old placement available to the cleanup worker after cutover.
    pub source: PartitionAssignment,
    pub target_owner: NodeId,
    pub target_replicas: BTreeSet<NodeId>,
    /// False after any target leaves membership, or if an older snapshot lacks proof.
    #[serde(default)]
    pub target_membership_intact: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PartitionAssignment {
    pub partition_id: u32,
    pub owner: NodeId,
    /// Complete replica set, including the owner.
    pub replicas: BTreeSet<NodeId>,
    /// Increases on placement changes and when a removed owner NodeId is readmitted.
    pub ownership_epoch: u64,
    /// Global metadata revision that committed this assignment.
    pub revision: u64,
}

/// Pending revocation and the committed partition owners that must observe it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MemberRemoval {
    pub node_id: NodeId,
    pub generation: u64,
    pub owners: BTreeSet<NodeId>,
}

/// Authority attached to every inter-node partition write.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PartitionWriteFence {
    pub partition_id: u32,
    pub source_node: NodeId,
    pub target_owner: NodeId,
    pub ownership_epoch: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum PartitionFenceError {
    MemberRevoking {
        node_id: NodeId,
        generation: u64,
    },
    AssignmentNotFound {
        partition_id: u32,
    },
    SourceNotCommitted {
        source_node: NodeId,
    },
    TargetNotCommitted {
        target_owner: NodeId,
    },
    NotCurrentOwner {
        target_owner: NodeId,
        current_owner: NodeId,
    },
    StaleEpoch {
        provided_epoch: u64,
        current_epoch: u64,
    },
    PartitionSealed {
        partition_id: u32,
        migration_id: u64,
    },
}

impl fmt::Display for PartitionFenceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemberRevoking {
                node_id,
                generation,
            } => write!(
                formatter,
                "member {node_id} is being removed at generation {generation}"
            ),
            Self::AssignmentNotFound { partition_id } => {
                write!(
                    formatter,
                    "partition {partition_id} has no committed assignment"
                )
            }
            Self::SourceNotCommitted { source_node } => {
                write!(
                    formatter,
                    "source node {source_node} is not a committed member"
                )
            }
            Self::TargetNotCommitted { target_owner } => {
                write!(
                    formatter,
                    "target owner {target_owner} is not a committed member"
                )
            }
            Self::NotCurrentOwner {
                target_owner,
                current_owner,
            } => write!(
                formatter,
                "target owner {target_owner} is stale; current owner is {current_owner}"
            ),
            Self::PartitionSealed {
                partition_id,
                migration_id,
            } => write!(
                formatter,
                "partition {partition_id} is sealed for migration {migration_id}"
            ),
            Self::StaleEpoch {
                provided_epoch,
                current_epoch,
            } => write!(
                formatter,
                "ownership epoch {provided_epoch} is stale; current epoch is {current_epoch}"
            ),
        }
    }
}

impl std::error::Error for PartitionFenceError {}

/// Client write replicated through the metadata Raft group.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MetadataRequest {
    /// Caller-generated stable ID used to make retries idempotent.
    pub request_id: String,
    pub command: MetadataCommand,
}

impl MetadataRequest {
    /// Normalize at leader ingress only, never when replaying committed Raft entries.
    pub(crate) fn into_proposal(mut self) -> Self {
        use MetadataCommand::{V4Cutover, V2, V3};
        self.command = match self.command {
            V2(MetadataCommandV2::AdvanceMigration {
                partition_id,
                migration_id,
                phase: MigrationPhase::Cutover,
            })
            | V3(MetadataCommandV2::AdvanceMigration {
                partition_id,
                migration_id,
                phase: MigrationPhase::Cutover,
            })
            | V4Cutover {
                partition_id,
                migration_id,
                ..
            } => V4Cutover {
                partition_id,
                migration_id,
                sealed_source: None,
            },
            V2(command) | V3(command) => V3(match command {
                MetadataCommandV2::AssignPartition {
                    partition_id,
                    owner,
                    replicas,
                    expected_epoch,
                } => MetadataCommandV2::PlanPartition {
                    partition_id,
                    owner,
                    replicas,
                    expected_epoch,
                },
                other => other,
            }),
            other @ (MetadataCommand::V1(_) | MetadataCommand::V5BeginRemoval { .. }) => other,
        };
        self
    }
}

/// State-machine response returned by OpenRaft after an entry is applied.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MetadataResponse {
    pub request_id: String,
    pub result: MetadataResult,
}

/// A metadata value together with the revision that last changed it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MetadataValue {
    pub revision: u64,
    pub value: Vec<u8>,
}

/// Application-level result. Validation conflicts are data, not Raft errors.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum MetadataResult {
    RemovalPrepared {
        removal: MemberRemoval,
    },
    Applied {
        revision: u64,
        previous_value: Option<Vec<u8>>,
    },
    Conflict {
        current_revision: u64,
        current_value: Option<Vec<u8>>,
    },
    MigrationUpdated {
        migration: PartitionMigration,
    },
    PartitionAssigned {
        assignment: PartitionAssignment,
        previous: Option<PartitionAssignment>,
    },
    PartitionUnchanged {
        assignment: PartitionAssignment,
    },
    PartitionEpochConflict {
        partition_id: u32,
        current: Option<PartitionAssignment>,
    },
    Rejected {
        message: String,
    },
    Noop {
        revision: u64,
    },
}

openraft::declare_raft_types!(
    pub MetadataRaftConfig:
        D = MetadataRequest,
        R = MetadataResponse,
        NodeId = NodeId,
        Node = MetadataNode,
);

pub type MetadataEntry = openraft::Entry<MetadataRaftConfig>;
pub type MetadataRaft = openraft::Raft<MetadataRaftConfig>;

#[cfg(test)]
mod tests {
    use openraft::RaftTypeConfig;

    use super::*;

    fn assert_type_config(config: MetadataRaftConfig) {
        let _: <MetadataRaftConfig as RaftTypeConfig>::D = MetadataRequest {
            request_id: "request-1".to_owned(),
            command: MetadataCommand::V1(MetadataCommandV1::Delete {
                key: "key".to_owned(),
                expected_revision: None,
            }),
        };
        let _: <MetadataRaftConfig as RaftTypeConfig>::R = MetadataResponse {
            request_id: "request-1".to_owned(),
            result: MetadataResult::Applied {
                revision: 1,
                previous_value: None,
            },
        };
        let _: <MetadataRaftConfig as RaftTypeConfig>::NodeId = NodeId::new(1);
        let _: <MetadataRaftConfig as RaftTypeConfig>::Node = MetadataNode::default();
        let _ = config;
    }

    #[test]
    fn raft_type_config_uses_rustmq_metadata_types() {
        assert_type_config(MetadataRaftConfig::default());
    }

    #[test]
    fn node_id_has_stable_numeric_wire_format() {
        let id = NodeId::new(42);
        assert!(id.is_set());
        assert_eq!(id.get(), 42);
        assert_eq!(id.to_string(), "42");
        assert_eq!(serde_json::to_string(&id).expect("serialize node ID"), "42");
        assert_eq!(
            serde_json::from_str::<NodeId>("42").expect("deserialize node ID"),
            id
        );
        assert!(!NodeId::UNSET.is_set());
    }

    #[test]
    fn command_version_and_operation_are_explicit_on_the_wire() {
        let request = MetadataRequest {
            request_id: "client-a:7".to_owned(),
            command: MetadataCommand::V1(MetadataCommandV1::Put {
                key: "management/api-key/a".to_owned(),
                value: vec![1, 2, 3],
                expected_revision: Some(8),
            }),
        };

        let value = serde_json::to_value(&request).expect("serialize request");
        assert_eq!(value["command"]["version"], "v1");
        assert_eq!(value["command"]["command"]["type"], "put");
        assert_eq!(value["command"]["command"]["expected_revision"], 8);
        assert_eq!(
            serde_json::from_value::<MetadataRequest>(value).expect("deserialize request"),
            request
        );
    }

    #[test]
    fn partition_assignment_command_uses_v2_wire_schema() {
        let request = MetadataRequest {
            request_id: "partition:7:1".to_owned(),
            command: MetadataCommand::V2(MetadataCommandV2::AssignPartition {
                partition_id: 7,
                owner: NodeId::new(2),
                replicas: BTreeSet::from([NodeId::new(1), NodeId::new(2)]),
                expected_epoch: Some(4),
            }),
        };

        let value = serde_json::to_value(&request).expect("serialize partition command");
        assert_eq!(value["command"]["version"], "v2");
        assert_eq!(value["command"]["command"]["type"], "assign_partition");
        assert_eq!(value["command"]["command"]["partition_id"], 7);
        assert_eq!(value["command"]["command"]["expected_epoch"], 4);
        assert_eq!(
            serde_json::from_value::<MetadataRequest>(value)
                .expect("deserialize partition command"),
            request
        );
    }

    #[test]
    fn cutover_proposals_never_trust_ingress_proof() {
        let legacy = MetadataCommandV2::AdvanceMigration {
            partition_id: 7,
            migration_id: 42,
            phase: MigrationPhase::Cutover,
        };
        let unsigned = MetadataCommand::V4Cutover {
            partition_id: 7,
            migration_id: 42,
            sealed_source: None,
        };
        for command in [
            MetadataCommand::V2(legacy.clone()),
            MetadataCommand::V3(legacy),
            MetadataCommand::V4Cutover {
                partition_id: 7,
                migration_id: 42,
                sealed_source: Some(NodeId::new(1)),
            },
        ] {
            let request = MetadataRequest {
                request_id: "retry".into(),
                command,
            };
            let proposal: MetadataRequest =
                serde_json::from_slice(&serde_json::to_vec(&request).unwrap()).unwrap();
            assert_eq!(
                proposal.into_proposal(),
                MetadataRequest {
                    request_id: request.request_id,
                    command: unsigned.clone()
                }
            );
        }
    }
    #[test]
    fn unknown_command_versions_fail_closed() {
        let value = serde_json::json!({
            "request_id": "request-2",
            "command": {
                "version": "v3",
                "command": {
                    "type": "delete",
                    "key": "key",
                    "expected_revision": null
                }
            }
        });
        assert!(serde_json::from_value::<MetadataRequest>(value).is_err());
    }
}
