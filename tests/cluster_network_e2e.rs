use std::{collections::BTreeMap, fmt::Write as _, path::PathBuf, sync::Arc, time::Duration};

use openraft::{Config as RaftConfig, SnapshotPolicy};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustmq::{
    cluster::{
        memory::{MemoryLogStore, MemoryStateMachine},
        ClusterNetworkFactory, DisconnectedNetworkFactory, MetadataCommand, MetadataCommandV1,
        MetadataGroup, MetadataNode, MetadataRequest, MetadataResult, NodeId,
    },
    config::{ClusterConfig, ClusterMemberConfig},
};

struct Identity {
    certfile: PathBuf,
    keyfile: PathBuf,
    certificate_sha256: String,
}

struct StaticMembers<'a> {
    server_addr: std::net::SocketAddr,
    client_addr: std::net::SocketAddr,
    server_identity: &'a Identity,
    client_identity: &'a Identity,
}

fn issue_identity(
    directory: &std::path::Path,
    name: &str,
    ca_certificate: &rcgen::Certificate,
    ca_key: &KeyPair,
) -> Identity {
    let mut params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let key = KeyPair::generate().unwrap();
    let certificate = params.signed_by(&key, ca_certificate, ca_key).unwrap();
    let certfile = directory.join(format!("{name}.pem"));
    let keyfile = directory.join(format!("{name}.key"));
    std::fs::write(&certfile, certificate.pem()).unwrap();
    std::fs::write(&keyfile, key.serialize_pem()).unwrap();
    let digest = ring::digest::digest(&ring::digest::SHA256, certificate.der().as_ref());
    let mut certificate_sha256 = String::with_capacity(64);
    for byte in digest.as_ref() {
        write!(&mut certificate_sha256, "{byte:02x}").unwrap();
    }
    Identity {
        certfile,
        keyfile,
        certificate_sha256,
    }
}

fn cluster_config(
    node_id: u64,
    listen_addr: std::net::SocketAddr,
    advertise_addr: std::net::SocketAddr,
    identity: &Identity,
    members: &StaticMembers<'_>,
    ca_path: PathBuf,
) -> ClusterConfig {
    ClusterConfig {
        enabled: true,
        node_id,
        listen_addr,
        advertise_addr,
        data_dir: PathBuf::from(format!("data/test-cluster-{node_id}")),
        initial_members: vec![
            ClusterMemberConfig {
                node_id: 1,
                name: "node-1".to_owned(),
                rpc_addr: members.server_addr,
                certificate_sha256: members.server_identity.certificate_sha256.clone(),
            },
            ClusterMemberConfig {
                node_id: 2,
                name: "node-2".to_owned(),
                rpc_addr: members.client_addr,
                certificate_sha256: members.client_identity.certificate_sha256.clone(),
            },
        ],
        certfile: Some(identity.certfile.clone()),
        keyfile: Some(identity.keyfile.clone()),
        cacertfile: Some(ca_path),
        connect_timeout_ms: 200,
        rpc_timeout_ms: 800,
        retry_backoff_min_ms: 10,
        retry_backoff_max_ms: 50,
        heartbeat_interval_ms: 50,
        election_timeout_min_ms: 150,
        election_timeout_max_ms: 300,
        ..ClusterConfig::default()
    }
}

fn reserve_address() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

async fn leader_group(server_addr: std::net::SocketAddr) -> MetadataGroup<MemoryStateMachine> {
    let config = Arc::new(
        RaftConfig {
            cluster_name: "cluster-network-e2e".to_owned(),
            heartbeat_interval: 50,
            election_timeout_min: 150,
            election_timeout_max: 300,
            snapshot_policy: SnapshotPolicy::Never,
            ..RaftConfig::default()
        }
        .validate()
        .unwrap(),
    );
    let group = MetadataGroup::new(
        NodeId::new(1),
        config,
        DisconnectedNetworkFactory,
        MemoryLogStore::default(),
        Arc::new(MemoryStateMachine::default()),
    )
    .await
    .unwrap();
    group
        .bootstrap(BTreeMap::from([(
            NodeId::new(1),
            MetadataNode {
                name: "node-1".to_owned(),
                rpc_addr: Some(server_addr),
                management_addr: None,
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
        )]))
        .await
        .unwrap();
    group.trigger_election().await.unwrap();
    group.wait_for_leader(Duration::from_secs(3)).await.unwrap();
    group
}

#[tokio::test]
async fn mtls_transport_reuses_a_connection_for_idempotent_metadata_proposals() {
    let directory = tempfile::tempdir().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let ca_key = KeyPair::generate().unwrap();
    let ca_certificate = ca_params.self_signed(&ca_key).unwrap();
    let ca_path = directory.path().join("cluster-ca.pem");
    std::fs::write(&ca_path, ca_certificate.pem()).unwrap();
    let server_identity = issue_identity(directory.path(), "node-1", &ca_certificate, &ca_key);
    let client_identity = issue_identity(directory.path(), "node-2", &ca_certificate, &ca_key);

    let server_addr = reserve_address();
    let client_addr = reserve_address();
    let members = StaticMembers {
        server_addr,
        client_addr,
        server_identity: &server_identity,
        client_identity: &client_identity,
    };
    let server_config = cluster_config(
        1,
        server_addr,
        server_addr,
        &server_identity,
        &members,
        ca_path.clone(),
    );
    let client_config = cluster_config(
        2,
        "127.0.0.1:0".parse().unwrap(),
        client_addr,
        &client_identity,
        &members,
        ca_path,
    );

    let group = leader_group(server_addr).await;
    let server = group.spawn_rpc_server(&server_config).await.unwrap();
    assert_eq!(server.local_addr(), server_addr);
    let client = ClusterNetworkFactory::new(&client_config).unwrap();
    let request = MetadataRequest {
        request_id: "node-2:proposal-1".to_owned(),
        command: MetadataCommand::V1(MetadataCommandV1::Put {
            key: "cluster/test".to_owned(),
            value: b"value".to_vec(),
            expected_revision: Some(0),
        }),
    };

    let first = client
        .proposal(NodeId::new(1), request.clone())
        .await
        .unwrap();
    assert!(matches!(first.result, MetadataResult::Applied { .. }));
    assert_eq!(
        client.proposal(NodeId::new(1), request).await.unwrap(),
        first,
        "repeating a proposal over the pooled connection must remain idempotent"
    );

    let mut wrong_identity = client_config.clone();
    wrong_identity.initial_members[0].certificate_sha256 = "03".repeat(32);
    let wrong_identity_client = ClusterNetworkFactory::new(&wrong_identity).unwrap();
    let error = wrong_identity_client
        .proposal(
            NodeId::new(1),
            MetadataRequest {
                request_id: "node-2:wrong-server-identity".to_owned(),
                command: MetadataCommand::V1(MetadataCommandV1::Delete {
                    key: "cluster/test".to_owned(),
                    expected_revision: None,
                }),
            },
        )
        .await
        .expect_err("a valid CA chain with the wrong node fingerprint must fail");
    assert!(
        error.to_string().contains("timed out") || error.to_string().contains("fingerprint"),
        "unexpected fingerprint failure: {error:#}"
    );

    server.shutdown().await.unwrap();
    group.shutdown().await.unwrap();
}

#[tokio::test]
async fn raft_transport_installs_snapshot_then_replicates_new_log_entries() {
    let directory = tempfile::tempdir().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let ca_key = KeyPair::generate().unwrap();
    let ca_certificate = ca_params.self_signed(&ca_key).unwrap();
    let ca_path = directory.path().join("cluster-ca.pem");
    std::fs::write(&ca_path, ca_certificate.pem()).unwrap();
    let node1_identity = issue_identity(directory.path(), "node-1", &ca_certificate, &ca_key);
    let node2_identity = issue_identity(directory.path(), "node-2", &ca_certificate, &ca_key);
    let node1_addr = reserve_address();
    let node2_addr = reserve_address();
    let members = StaticMembers {
        server_addr: node1_addr,
        client_addr: node2_addr,
        server_identity: &node1_identity,
        client_identity: &node2_identity,
    };
    let node1_config = cluster_config(
        1,
        node1_addr,
        node1_addr,
        &node1_identity,
        &members,
        ca_path.clone(),
    );
    let node2_config = cluster_config(
        2,
        node2_addr,
        node2_addr,
        &node2_identity,
        &members,
        ca_path,
    );
    let raft_config = Arc::new(
        RaftConfig {
            cluster_name: "cluster-snapshot-e2e".to_owned(),
            heartbeat_interval: 50,
            election_timeout_min: 150,
            election_timeout_max: 300,
            snapshot_policy: SnapshotPolicy::Never,
            max_in_snapshot_log_to_keep: 0,
            purge_batch_size: 1,
            ..RaftConfig::default()
        }
        .validate()
        .unwrap(),
    );

    let node1_state = Arc::new(MemoryStateMachine::default());
    let node1 = MetadataGroup::new(
        NodeId::new(1),
        Arc::clone(&raft_config),
        ClusterNetworkFactory::new(&node1_config).unwrap(),
        MemoryLogStore::default(),
        Arc::clone(&node1_state),
    )
    .await
    .unwrap();
    let node1_server = node1.spawn_rpc_server(&node1_config).await.unwrap();
    node1
        .bootstrap(BTreeMap::from([(
            NodeId::new(1),
            MetadataNode {
                name: "node-1".to_owned(),
                rpc_addr: Some(node1_addr),
                management_addr: None,
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
        )]))
        .await
        .unwrap();
    node1.trigger_election().await.unwrap();
    node1.wait_for_leader(Duration::from_secs(3)).await.unwrap();
    node1.members_linearizable().await.unwrap();
    let initial = MetadataRequest {
        request_id: "node-1:snapshot-value".to_owned(),
        command: MetadataCommand::V1(MetadataCommandV1::Put {
            key: "cluster/snapshot".to_owned(),
            value: b"before".to_vec(),
            expected_revision: Some(0),
        }),
    };
    let before_write = node1
        .local_status()
        .last_applied
        .expect("leader no-op applied before write")
        .index;
    let write_response = node1.write(initial).await.unwrap();
    assert!(
        matches!(
            &write_response.result,
            MetadataResult::Applied { revision: 1, .. }
        ),
        "unexpected write response: {write_response:?}"
    );
    let snapshot_at = node1
        .wait(Some(Duration::from_secs(3)))
        .applied_index_at_least(Some(before_write + 1), "metadata write applied")
        .await
        .unwrap()
        .last_applied
        .expect("last applied log");
    node1.trigger_snapshot().await.unwrap();
    node1
        .wait(Some(Duration::from_secs(3)))
        .snapshot(snapshot_at, "network snapshot")
        .await
        .unwrap();
    node1
        .wait(Some(Duration::from_secs(3)))
        .purged(Some(snapshot_at), "snapshot log purge")
        .await
        .unwrap();

    let node2_state = Arc::new(MemoryStateMachine::default());
    let node2 = MetadataGroup::new(
        NodeId::new(2),
        raft_config,
        ClusterNetworkFactory::new(&node2_config).unwrap(),
        MemoryLogStore::default(),
        Arc::clone(&node2_state),
    )
    .await
    .unwrap();
    let node2_server = node2.spawn_rpc_server(&node2_config).await.unwrap();
    node1
        .add_learner(
            NodeId::new(2),
            MetadataNode {
                name: "node-2".to_owned(),
                rpc_addr: Some(node2_addr),
                management_addr: None,
                version: env!("CARGO_PKG_VERSION").to_owned(),
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if node2_state
                .get("cluster/snapshot")
                .await
                .is_some_and(|value| value.value == b"before")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("install snapshot on learner through cluster RPC");

    node1
        .set_voters(
            std::collections::BTreeSet::from([NodeId::new(1), NodeId::new(2)]),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    let previous_term = node1.local_status().term;
    node1.trigger_election().await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let status = node1.local_status();
            if status.term > previous_term && status.leader == Some(NodeId::new(1)) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("elect leader through Vote RPC after learner promotion");
    let update = MetadataRequest {
        request_id: "node-1:append-after-snapshot".to_owned(),
        command: MetadataCommand::V1(MetadataCommandV1::Put {
            key: "cluster/snapshot".to_owned(),
            value: b"after".to_vec(),
            expected_revision: None,
        }),
    };
    node1.write(update).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if node2_state
                .get("cluster/snapshot")
                .await
                .is_some_and(|value| value.value == b"after")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replicate post-snapshot log through AppendEntries");

    node2_server.shutdown().await.unwrap();
    node1_server.shutdown().await.unwrap();
    node2.shutdown().await.unwrap();
    node1.shutdown().await.unwrap();
}

#[tokio::test]
async fn mtls_transport_rejects_a_client_certificate_from_an_untrusted_ca() {
    let directory = tempfile::tempdir().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
    ];
    let ca_key = KeyPair::generate().unwrap();
    let ca_certificate = ca_params.self_signed(&ca_key).unwrap();
    let ca_path = directory.path().join("cluster-ca.pem");
    std::fs::write(&ca_path, ca_certificate.pem()).unwrap();
    let server_identity = issue_identity(directory.path(), "node-1", &ca_certificate, &ca_key);

    let mut rogue_ca_params = CertificateParams::new(Vec::new()).unwrap();
    rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    rogue_ca_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
    ];
    let rogue_ca_key = KeyPair::generate().unwrap();
    let rogue_ca = rogue_ca_params.self_signed(&rogue_ca_key).unwrap();
    let rogue_identity = issue_identity(directory.path(), "rogue-node-2", &rogue_ca, &rogue_ca_key);

    let server_addr = reserve_address();
    let client_addr = reserve_address();
    let members = StaticMembers {
        server_addr,
        client_addr,
        server_identity: &server_identity,
        client_identity: &rogue_identity,
    };
    let server_config = cluster_config(
        1,
        server_addr,
        server_addr,
        &server_identity,
        &members,
        ca_path.clone(),
    );
    let client_config = cluster_config(
        2,
        "127.0.0.1:0".parse().unwrap(),
        client_addr,
        &rogue_identity,
        &members,
        ca_path,
    );

    let group = leader_group(server_addr).await;
    let server = group.spawn_rpc_server(&server_config).await.unwrap();
    let client = ClusterNetworkFactory::new(&client_config).unwrap();
    let error = client
        .proposal(
            NodeId::new(1),
            MetadataRequest {
                request_id: "rogue:1".to_owned(),
                command: MetadataCommand::V1(MetadataCommandV1::Delete {
                    key: "cluster/test".to_owned(),
                    expected_revision: None,
                }),
            },
        )
        .await
        .expect_err("untrusted client certificate must be rejected");
    assert!(
        error.to_string().contains("timed out")
            || error.to_string().contains("certificate")
            || error.to_string().contains("peer"),
        "unexpected authentication failure: {error:#}"
    );

    server.shutdown().await.unwrap();
    group.shutdown().await.unwrap();
}
