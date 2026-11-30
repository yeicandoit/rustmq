use std::{fmt, io::Cursor, net::SocketAddr};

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

/// Client write replicated through the metadata Raft group.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MetadataRequest {
    /// Caller-generated stable ID used to make retries idempotent.
    pub request_id: String,
    pub command: MetadataCommand,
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
    Applied {
        revision: u64,
        previous_value: Option<Vec<u8>>,
    },
    Conflict {
        current_revision: u64,
        current_value: Option<Vec<u8>>,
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
    fn unknown_command_versions_fail_closed() {
        let value = serde_json::json!({
            "request_id": "request-2",
            "command": {
                "version": "v2",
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
