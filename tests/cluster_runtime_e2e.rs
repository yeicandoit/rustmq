use std::{fmt::Write as _, path::PathBuf, time::Duration};

use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustmq::{
    broker::{Broker, Outbound, SubscriptionOptions},
    cluster::{
        forward::{topic_partition, ForwardPublish, ForwardPublisher, ForwardStatus},
        ClusterNetworkFactory, ClusterRuntime, MetadataCommand, MetadataCommandV1,
        MetadataCommandV2, MetadataRequest, MetadataResult, MigrationPhase, NodeId,
        PartitionFenceError,
    },
    config::{ClusterConfig, ClusterMemberConfig},
    protocol::Packet,
};
use tokio::sync::mpsc;

struct Identity {
    certfile: PathBuf,
    keyfile: PathBuf,
    certificate_sha256: String,
}

#[derive(Clone)]
struct Member {
    node_id: u64,
    name: &'static str,
    rpc_addr: std::net::SocketAddr,
    certificate_sha256: String,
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

fn reserve_address() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn cluster_config(
    node_id: u64,
    bootstrap: bool,
    address: std::net::SocketAddr,
    data_dir: PathBuf,
    identity: &Identity,
    ca_path: PathBuf,
    members: &[Member],
) -> ClusterConfig {
    ClusterConfig {
        enabled: true,
        bootstrap,
        node_id,
        listen_addr: address,
        advertise_addr: address,
        data_dir,
        initial_members: members
            .iter()
            .map(|member| ClusterMemberConfig {
                node_id: member.node_id,
                name: member.name.to_owned(),
                rpc_addr: member.rpc_addr,
                certificate_sha256: member.certificate_sha256.clone(),
            })
            .collect(),
        certfile: Some(identity.certfile.clone()),
        keyfile: Some(identity.keyfile.clone()),
        cacertfile: Some(ca_path),
        connect_timeout_ms: 200,
        rpc_timeout_ms: 1_000,
        startup_timeout_ms: 5_000,
        learner_catch_up_timeout_ms: 5_000,
        retry_backoff_min_ms: 10,
        retry_backoff_max_ms: 100,
        heartbeat_interval_ms: 50,
        election_timeout_min_ms: 150,
        election_timeout_max_ms: 300,
        snapshot_threshold: 100,
        ..ClusterConfig::default()
    }
}

fn certificate_fixture() -> (tempfile::TempDir, PathBuf, Identity, Identity) {
    let (directory, ca_path, [one, two]) = identities(["node-1", "node-2"]);
    (directory, ca_path, one, two)
}
fn identities<const N: usize>(names: [&str; N]) -> (tempfile::TempDir, PathBuf, [Identity; N]) {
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
    let nodes = names.map(|name| issue_identity(directory.path(), name, &ca_certificate, &ca_key));
    (directory, ca_path, nodes)
}

#[tokio::test]
async fn existing_single_node_cluster_admits_static_node_and_both_rejoin_after_restart() {
    let (directory, ca_path, node1_identity, node2_identity) = certificate_fixture();
    let node1_addr = reserve_address();
    let node2_addr = reserve_address();
    let node1_member = Member {
        node_id: 1,
        name: "node-1",
        rpc_addr: node1_addr,
        certificate_sha256: node1_identity.certificate_sha256.clone(),
    };
    let node2_member = Member {
        node_id: 2,
        name: "node-2",
        rpc_addr: node2_addr,
        certificate_sha256: node2_identity.certificate_sha256.clone(),
    };
    let node1_data = directory.path().join("node1-data");
    let node2_data = directory.path().join("node2-data");

    let initial = cluster_config(
        1,
        true,
        node1_addr,
        node1_data.clone(),
        &node1_identity,
        ca_path.clone(),
        std::slice::from_ref(&node1_member),
    );
    let runtime = ClusterRuntime::start(&initial)
        .await
        .unwrap()
        .expect("enabled cluster runtime");
    assert_eq!(runtime.group().local_status().leader, Some(NodeId::new(1)));
    runtime
        .group()
        .write(MetadataRequest {
            request_id: "before-join".to_owned(),
            command: MetadataCommand::V1(MetadataCommandV1::Put {
                key: "runtime/test".to_owned(),
                value: b"persisted".to_vec(),
                expected_revision: Some(0),
            }),
        })
        .await
        .unwrap();
    runtime.shutdown().await.unwrap();

    let members = vec![node1_member, node2_member];
    let node1_config = cluster_config(
        1,
        true,
        node1_addr,
        node1_data,
        &node1_identity,
        ca_path.clone(),
        &members,
    );
    let node2_config = cluster_config(
        2,
        false,
        node2_addr,
        node2_data,
        &node2_identity,
        ca_path,
        &members,
    );
    let (node1, node2) = tokio::join!(
        ClusterRuntime::start(&node1_config),
        ClusterRuntime::start(&node2_config)
    );
    let node1 = node1.unwrap().expect("node 1 runtime");
    let node2 = node2.unwrap().expect("node 2 runtime");
    assert_eq!(node1.group().local_status().membership.members.len(), 2);
    assert!(node1
        .group()
        .local_status()
        .membership
        .members
        .iter()
        .all(|member| member.voter));
    assert_eq!(node2.group().local_status().membership.members.len(), 2);
    let value = node1
        .group()
        .get_linearizable("runtime/test")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(value.value, b"persisted");
    let (node1_shutdown, node2_shutdown) = tokio::join!(node1.shutdown(), node2.shutdown());
    node1_shutdown.unwrap();
    node2_shutdown.unwrap();

    let (node1, node2) = tokio::join!(
        ClusterRuntime::start(&node1_config),
        ClusterRuntime::start(&node2_config)
    );
    let node1 = node1.unwrap().expect("restarted node 1 runtime");
    let node2 = node2.unwrap().expect("restarted node 2 runtime");
    assert_eq!(node1.group().local_status().membership.members.len(), 2);
    assert_eq!(node2.group().local_status().membership.members.len(), 2);
    let (node1_shutdown, node2_shutdown) = tokio::join!(node1.shutdown(), node2.shutdown());
    node1_shutdown.unwrap();
    node2_shutdown.unwrap();
}

fn forward_publish(epoch: u64, id: u8, client: &str, topic: &str) -> ForwardPublish {
    ForwardPublish {
        message_id: u128::from(id).to_be_bytes(),
        publisher: ForwardPublisher {
            client_id: client.to_owned(),
            username: None,
            peer_host: "192.0.2.1".parse().unwrap(),
        },
        partition_id: 7,
        ownership_epoch: epoch,
        topic: topic.to_owned(),
        payload: vec![id; 8],
        qos: 0,
        retain: true,
        expires_at_unix_ms: None,
    }
}

// Run on the same partition before and after cutover to exercise both owner proof paths.
async fn assert_shared_forward_rounds(sender: &ClusterRuntime, owner: &ClusterRuntime, epoch: u64) {
    let owner_id = owner.group().local_status().node_id;
    let send = async |id| {
        // No subscriber on the leader; the follower's sole subscriber has No Local.
        let request = ForwardPublish {
            retain: false,
            ..forward_publish(epoch, id, "local-sub", "forward/one-3")
        };
        let ack = sender.forward(owner_id, &request).await.unwrap();
        assert_eq!(ack.message_id, request.message_id);
        assert_eq!(
            ack.status,
            ForwardStatus::Accepted {
                matched: 0,
                accepted: 0,
                retained: false,
            }
        );
    };
    let before = owner.forward_authority_rounds();
    // Poll all independent requests together. Multiple cohorts are fine; a proof per ID isn't.
    tokio::join!(
        send(20),
        send(21),
        send(22),
        send(23),
        send(24),
        send(25),
        send(26),
        send(27),
        send(28),
        send(29),
        send(30),
        send(31),
    );
    let rounds = owner.forward_authority_rounds() - before;
    assert!(
        (1..12).contains(&rounds),
        "12 forwards used {rounds} owner proofs"
    );
}

// Cut over an empty partition so that the stale request carries a formerly valid,
// nonzero epoch rather than testing malformed-input handling with epoch zero.
async fn assign_forward_partition(
    leader: &ClusterRuntime,
    follower: &ClusterRuntime,
) -> (u64, u64) {
    let follower_id = follower.group().local_status().node_id;
    let group = leader.group();
    let leader_id = group.local_status().node_id;
    let write = |id: &str, command| {
        group.write(MetadataRequest {
            request_id: id.to_owned(),
            command: MetadataCommand::V2(command),
        })
    };
    let result = write(
        "initial-placement",
        MetadataCommandV2::AssignPartition {
            partition_id: 7,
            owner: leader_id,
            replicas: [leader_id].into(),
            expected_epoch: Some(0),
        },
    )
    .await
    .unwrap()
    .result;
    let MetadataResult::PartitionAssigned { assignment, .. } = result else {
        panic!("expected initial assignment: {result:?}");
    };
    let old_epoch = assignment.ownership_epoch;
    let placement_log = group.local_status().last_log_index.expect("placement log");
    follower
        .group()
        .wait(Some(Duration::from_secs(5)))
        .applied_index_at_least(Some(placement_log), "follower applied initial placement")
        .await
        .unwrap();
    assert_shared_forward_rounds(follower, leader, old_epoch).await;
    assert_eq!(
        leader.forward_witness_rounds(),
        0,
        "a singleton replica cannot fence a two-voter cluster"
    );
    assert_eq!(group.local_status().last_log_index, Some(placement_log));

    let result = write(
        "move-to-follower",
        MetadataCommandV2::PlanPartition {
            partition_id: 7,
            owner: follower_id,
            replicas: [leader_id, follower_id].into(),
            expected_epoch: Some(old_epoch),
        },
    )
    .await
    .unwrap()
    .result;
    let MetadataResult::MigrationUpdated { migration } = result else {
        panic!("expected prepared migration: {result:?}");
    };
    for (id, phase) in [
        ("catch-up", MigrationPhase::CatchUp),
        ("seal", MigrationPhase::Sealing),
        ("cutover", MigrationPhase::Cutover),
    ] {
        let result = write(
            id,
            MetadataCommandV2::AdvanceMigration {
                partition_id: 7,
                migration_id: migration.migration_id,
                phase,
            },
        )
        .await
        .unwrap()
        .result;
        assert!(
            matches!(result, MetadataResult::MigrationUpdated { migration } if migration.phase == phase)
        );
    }
    let current = group
        .partition_assignment_linearizable(7)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.owner, follower_id);
    assert!(current.ownership_epoch > old_epoch);
    (old_epoch, current.ownership_epoch)
}

#[tokio::test]
async fn concurrent_forwards_to_follower_route_and_retain_only_with_current_authority() {
    let (directory, ca_path, identity1, identity2) = certificate_fixture();
    let members =
        [(1, "node-1", &identity1), (2, "node-2", &identity2)].map(|(node_id, name, identity)| {
            Member {
                node_id,
                name,
                rpc_addr: reserve_address(),
                certificate_sha256: identity.certificate_sha256.clone(),
            }
        });
    let config = |member: &Member, identity: &Identity| {
        cluster_config(
            member.node_id,
            member.node_id == 1,
            member.rpc_addr,
            directory.path().join(member.name),
            identity,
            ca_path.clone(),
            &members,
        )
    };
    let (config1, config2) = (
        config(&members[0], &identity1),
        config(&members[1], &identity2),
    );
    let (broker1, broker2) = (Broker::new(), Broker::new());
    let (node1, node2) = tokio::join!(
        ClusterRuntime::start(&config1),
        ClusterRuntime::start(&config2),
    );
    let mut node1 = node1.unwrap().expect("node 1 runtime");
    let mut node2 = node2.unwrap().expect("node 2 runtime");
    node1.bind_forwarding(broker1.clone(), 1024).await.unwrap();
    node2.bind_forwarding(broker2.clone(), 1024).await.unwrap();
    let leader_id = node1.group().local_status().leader.expect("elected leader");
    let (leader, sender_broker, follower, owner_broker) = match leader_id.get() {
        1 => (node1, broker1, node2, broker2),
        2 => (node2, broker2, node1, broker1),
        id => panic!("unexpected leader {id}"),
    };
    let follower_id = follower.group().local_status().node_id;
    let (old_epoch, epoch) = assign_forward_partition(&leader, &follower).await;
    let last_log = leader
        .group()
        .local_status()
        .last_log_index
        .expect("placement log");
    let wait = Some(Duration::from_secs(5));
    follower
        .group()
        .wait(wait)
        .applied_index_at_least(Some(last_log), "follower applied cutover")
        .await
        .unwrap();

    let (tx, mut deliveries) = mpsc::channel(4);
    let (close, _close_rx) = mpsc::channel(1);
    owner_broker.register("local-sub", false, tx, close);
    owner_broker
        .subscribe_with_options(
            "local-sub",
            "forward/#",
            SubscriptionOptions {
                no_local: true,
                ..SubscriptionOptions::default()
            },
        )
        .unwrap();
    let publish = |id, client: &str, topic: &str| forward_publish(epoch, id, client, topic);
    let first = publish(1, "remote", "forward/one-3");
    let deadline_ms = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64)
        + 90_000;
    let second = ForwardPublish {
        qos: 2,
        expires_at_unix_ms: Some(deadline_ms),
        ..publish(2, "local-sub", "forward/two-1124")
    };
    assert_eq!(topic_partition(&first.topic), 7);
    assert_eq!(topic_partition(&second.topic), 7);
    let (first_ack, second_ack, duplicate_ack) = tokio::join!(
        leader.forward(follower_id, &first),
        leader.forward(follower_id, &second),
        leader.forward(follower_id, &first),
    );
    let (first_ack, second_ack) = (first_ack.unwrap(), second_ack.unwrap());
    assert_eq!(duplicate_ack.unwrap(), first_ack);
    for (ack, request, recipients) in [(&first_ack, &first, 1), (&second_ack, &second, 0)] {
        assert_eq!(ack.message_id, request.message_id);
        assert!(
            matches!(ack.status, ForwardStatus::Accepted { matched, accepted, retained: true } if (matched, accepted) == (recipients, recipients)),
            "unexpected ack: {:?}",
            ack.status
        );
        let retained = owner_broker.get_retained(&request.topic).unwrap();
        assert_eq!(retained.payload, request.payload);
        assert_eq!(retained.summary.qos, request.qos);
        assert!(match (
            request.expires_at_unix_ms,
            retained.summary.expires_at_epoch_ms
        ) {
            (Some(expected), Some(actual)) => expected.abs_diff(actual) <= 5,
            (None, None) => true,
            _ => false,
        });
        assert!(sender_broker.get_retained(&request.topic).is_none());
    }
    let Outbound::Packet(Packet::Publish(delivered)) =
        deliveries.try_recv().expect("live delivery")
    else {
        panic!("expected a forwarded PUBLISH");
    };
    assert_eq!(delivered.topic, first.topic);
    assert_eq!(delivered.payload.as_ref(), first.payload.as_slice());
    assert!(matches!(
        deliveries.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    let qos1 = ForwardPublish {
        qos: 1,
        retain: false,
        ..publish(12, "remote", &first.topic)
    };
    let qos1_ack = leader.forward(follower_id, &qos1).await.unwrap();
    assert_eq!(qos1_ack.message_id, qos1.message_id);
    assert_eq!(
        qos1_ack.status,
        ForwardStatus::Accepted {
            matched: 1,
            accepted: 1,
            retained: false,
        }
    );
    let Outbound::Packet(Packet::Publish(delivered)) =
        deliveries.try_recv().expect("QoS 1 forward")
    else {
        panic!("expected a forwarded PUBLISH");
    };
    assert_eq!(delivered.topic, qos1.topic);
    assert_eq!(delivered.payload.as_ref(), qos1.payload.as_slice());

    let witness_before = follower.forward_witness_rounds();
    assert_shared_forward_rounds(&leader, &follower, epoch).await;
    assert!(
        follower.forward_witness_rounds() > witness_before,
        "the assigned replicas should confirm a stable prefix without a leader read barrier"
    );

    let conflict = ForwardPublish {
        payload: b"conflicting payload".to_vec(),
        ..first.clone()
    };
    let ack = leader.forward(follower_id, &conflict).await.unwrap();
    assert_eq!(ack.message_id, first.message_id);
    assert_eq!(ack.status, ForwardStatus::Invalid);
    assert_eq!(
        owner_broker.get_retained(&first.topic).unwrap().payload,
        first.payload
    );

    // The QoS 2 publish would now match local-sub. Replay must still report its
    // original zero counts, not route again or recompute the acknowledgement.
    owner_broker
        .subscribe_with_options(
            "local-sub",
            "forward/#",
            SubscriptionOptions {
                no_local: false,
                retain_handling: 2,
                ..SubscriptionOptions::default()
            },
        )
        .unwrap();
    for (request, original) in [
        (&first, &first_ack),
        (&qos1, &qos1_ack),
        (&second, &second_ack),
    ] {
        let replay = leader.forward(follower_id, request).await.unwrap();
        assert_eq!(&replay, original);
    }
    assert!(matches!(
        deliveries.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert_eq!(
        leader.group().local_status().last_log_index,
        Some(last_log),
        "successful data forwards must not append metadata"
    );

    // Every rejected request tries to overwrite the first value with a different payload.
    let stale = ForwardPublish {
        ownership_epoch: old_epoch,
        ..publish(3, "remote", &first.topic)
    };
    let missing = ForwardPublish {
        partition_id: 8,
        ..publish(4, "remote", "forward/other-1522")
    };
    let wrong_owner = publish(5, "remote", &first.topic);
    // The sender already knows the cutover epoch, so this fence needs no owner proof.
    let before_stale = follower.forward_authority_rounds();
    let ack = leader.forward(follower_id, &stale).await.unwrap();
    assert_eq!(ack.message_id, stale.message_id);
    assert_eq!(
        ack.status,
        ForwardStatus::Fenced {
            error: PartitionFenceError::StaleEpoch {
                provided_epoch: old_epoch,
                current_epoch: epoch,
            }
        }
    );
    assert_eq!(follower.forward_authority_rounds(), before_stale);
    for (source, target, request, expected) in [
        (
            &leader,
            follower_id,
            &missing,
            PartitionFenceError::AssignmentNotFound { partition_id: 8 },
        ),
        (
            &follower,
            leader_id,
            &wrong_owner,
            PartitionFenceError::NotCurrentOwner {
                target_owner: leader_id,
                current_owner: follower_id,
            },
        ),
    ] {
        let ack = source.forward(target, request).await.unwrap();
        assert_eq!(ack.message_id, request.message_id);
        let ForwardStatus::Fenced { error } = ack.status else {
            panic!("expected fence: {:?}", ack.status);
        };
        assert_eq!(error, expected);
    }
    for invalid in [
        ForwardPublish {
            partition_id: 8,
            ..publish(8, "remote", &first.topic)
        },
        ForwardPublish {
            qos: 3,
            ..publish(9, "remote", &first.topic)
        },
        ForwardPublish {
            payload: vec![0; 1025],
            ..publish(10, "remote", &first.topic)
        },
    ] {
        assert_eq!(
            leader.forward(follower_id, &invalid).await.unwrap().status,
            ForwardStatus::Invalid
        );
    }
    owner_broker
        .bans()
        .create(
            rustmq::banned::NewBan {
                kind: rustmq::banned::BanKind::Username,
                who: "blocked".into(),
                by: "test".into(),
                reason: "owner recheck".into(),
                at_epoch_s: 1,
                until_epoch_s: None,
            },
            1,
        )
        .unwrap();
    let mut banned = publish(11, "remote", &first.topic);
    banned.publisher.username = Some("blocked".into());
    assert_eq!(
        leader.forward(follower_id, &banned).await.unwrap().status,
        ForwardStatus::Banned
    );

    let expired = ForwardPublish {
        expires_at_unix_ms: Some(1),
        ..publish(6, "remote", &first.topic)
    };
    let ack = leader.forward(follower_id, &expired).await.unwrap();
    assert_eq!(ack.message_id, expired.message_id);
    assert!(matches!(ack.status, ForwardStatus::Expired));
    assert_eq!(
        owner_broker.get_retained(&first.topic).unwrap().payload,
        first.payload
    );
    assert!(sender_broker.get_retained(&first.topic).is_none());
    assert!(matches!(
        deliveries.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    // Stop only the metadata leader. Both Quinn endpoints stay up, so a transport
    // failure cannot masquerade as a fail-closed response from the surviving owner.
    leader.group().shutdown().await.unwrap();
    follower
        .group()
        .wait(wait)
        .metrics(|m| m.current_leader.is_none(), "survivor lost its leader")
        .await
        .unwrap();
    let isolated = publish(7, "remote", &first.topic);
    for request in [&isolated, &first, &second] {
        let ack = leader.forward(follower_id, request).await.unwrap();
        assert_eq!(ack.message_id, request.message_id);
        assert_eq!(ack.status, ForwardStatus::Unavailable);
    }
    // Even without quorum, the locally applied epoch is enough to reject an
    // older epoch. Reuse an accepted ID to exercise fence precedence on replay.
    let stale_replay = ForwardPublish {
        ownership_epoch: old_epoch,
        ..first.clone()
    };
    let ack = leader.forward(follower_id, &stale_replay).await.unwrap();
    assert_eq!(ack.message_id, stale_replay.message_id);
    assert_eq!(
        ack.status,
        ForwardStatus::Fenced {
            error: PartitionFenceError::StaleEpoch {
                provided_epoch: old_epoch,
                current_epoch: epoch,
            }
        }
    );
    assert_eq!(
        owner_broker.get_retained(&first.topic).unwrap().payload,
        first.payload
    );
    assert!(matches!(
        deliveries.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));

    let (a, b) = tokio::join!(leader.shutdown(), follower.shutdown());
    a.unwrap();
    b.unwrap();
}

#[tokio::test]
async fn restart_rejects_committed_address_change_without_remove_and_readd() {
    let (directory, ca_path, node1_identity, _) = certificate_fixture();
    let original_addr = reserve_address();
    let original_member = Member {
        node_id: 1,
        name: "node-1",
        rpc_addr: original_addr,
        certificate_sha256: node1_identity.certificate_sha256.clone(),
    };
    let data_dir = directory.path().join("address-change-data");
    let original = cluster_config(
        1,
        true,
        original_addr,
        data_dir.clone(),
        &node1_identity,
        ca_path.clone(),
        &[original_member],
    );
    ClusterRuntime::start(&original)
        .await
        .unwrap()
        .unwrap()
        .shutdown()
        .await
        .unwrap();

    let changed_addr = reserve_address();
    let changed_member = Member {
        node_id: 1,
        name: "node-1",
        rpc_addr: changed_addr,
        certificate_sha256: node1_identity.certificate_sha256.clone(),
    };
    let changed = cluster_config(
        1,
        true,
        changed_addr,
        data_dir,
        &node1_identity,
        ca_path,
        &[changed_member],
    );
    let error = ClusterRuntime::start(&changed)
        .await
        .expect_err("committed address drift must fail");
    assert!(
        error
            .to_string()
            .contains("address changes require explicit remove"),
        "unexpected address-change error: {error:#}"
    );
}

async fn three_node_cluster(
    partition_witnesses: bool,
) -> (tempfile::TempDir, [ClusterConfig; 3], [ClusterRuntime; 3]) {
    let (dir, configs) = three_node_configs(partition_witnesses);
    let nodes = start_three(&configs).await;
    (dir, configs, nodes)
}
fn three_node_configs(partition_witnesses: bool) -> (tempfile::TempDir, [ClusterConfig; 3]) {
    let names = ["node-1", "node-2", "node-3"];
    let (dir, ca, ids) = identities(names);
    let members = [0, 1, 2].map(|i| Member {
        node_id: i as u64 + 1,
        name: names[i],
        rpc_addr: reserve_address(),
        certificate_sha256: ids[i].certificate_sha256.clone(),
    });
    let configs = [0, 1, 2].map(|i| {
        let mut config = cluster_config(
            members[i].node_id,
            i == 0,
            members[i].rpc_addr,
            dir.path().join(names[i]),
            &ids[i],
            ca.clone(),
            &members,
        );
        config.partition_witnesses = partition_witnesses;
        config
    });
    (dir, configs)
}
async fn start_three(configs: &[ClusterConfig; 3]) -> [ClusterRuntime; 3] {
    let (a, b, c) = tokio::join!(
        ClusterRuntime::start(&configs[0]),
        ClusterRuntime::start(&configs[1]),
        ClusterRuntime::start(&configs[2])
    );
    [a, b, c].map(|node| node.unwrap().unwrap())
}
#[tokio::test]
async fn rolling_restart_commits_with_one_voter_offline_and_rejoins_at_committed_index() {
    let (_dir, configs, nodes) = three_node_cluster(false).await;
    let initial_leader = nodes[0].group().local_status().leader.unwrap().get() as usize - 1;
    let mut nodes = nodes.map(Some);
    let mut revision = 0;
    let key = "rolling/progress";
    let wait = Duration::from_secs(5);
    for (step, offline) in [
        (initial_leader + 1) % 3,
        initial_leader,
        (initial_leader + 2) % 3,
    ]
    .into_iter()
    .enumerate()
    {
        nodes[offline].take().unwrap().shutdown().await.unwrap();
        // A follower can still report the departed leader until its election timeout.
        let leader = tokio::time::timeout(wait, async {
            loop {
                for node in nodes.iter().flatten() {
                    let status = node.group().local_status();
                    if status.leader == Some(status.node_id)
                        && node.group().get_linearizable(key).await.is_ok()
                    {
                        return node;
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("remaining voters must establish leadership");
        let value = vec![step as u8];
        let result = leader
            .group()
            .write(MetadataRequest {
                request_id: format!("rolling-{step}"),
                command: MetadataCommand::V1(MetadataCommandV1::Put {
                    key: key.into(),
                    value: value.clone(),
                    expected_revision: Some(revision),
                }),
            })
            .await
            .unwrap()
            .result;
        let MetadataResult::Applied {
            revision: next,
            previous_value,
        } = result
        else {
            panic!("remaining voters did not commit update: {result:?}");
        };
        assert_eq!(previous_value, step.checked_sub(1).map(|i| vec![i as u8]));
        assert!(next > revision);
        revision = next;
        assert_eq!(
            leader
                .group()
                .get_linearizable(key)
                .await
                .unwrap()
                .unwrap()
                .value,
            value
        );
        let committed = leader.group().local_status().last_applied.unwrap().index;
        let restarted = ClusterRuntime::start(&configs[offline])
            .await
            .unwrap()
            .unwrap();
        restarted
            .group()
            .wait(Some(wait))
            .applied_index_at_least(Some(committed), "rejoined voter applied offline update")
            .await
            .unwrap();
        nodes[offline] = Some(restarted);
    }
    for node in nodes.into_iter().flatten() {
        node.shutdown().await.unwrap();
    }
}
#[tokio::test]
async fn two_followers_confirm_a_forward_without_the_metadata_leader() {
    let (_dir, _configs, mut nodes) = three_node_cluster(false).await;
    for n in &mut nodes {
        n.bind_forwarding(Broker::new(), 1024).await.unwrap();
    }
    let leader_id = nodes[0].group().local_status().leader.unwrap();
    let leader = &nodes[leader_id.get() as usize - 1];
    let replicas: Vec<_> = nodes
        .iter()
        .filter(|n| n.group().local_status().node_id != leader_id)
        .collect();
    let (owner, sender) = (replicas[0], replicas[1]);
    let owner_id = owner.group().local_status().node_id;
    let assignment = leader
        .group()
        .write(MetadataRequest {
            request_id: "followers-only".into(),
            command: MetadataCommand::V2(MetadataCommandV2::AssignPartition {
                partition_id: 7,
                owner: owner_id,
                replicas: [owner_id, sender.group().local_status().node_id].into(),
                expected_epoch: Some(0),
            }),
        })
        .await
        .unwrap();
    let MetadataResult::PartitionAssigned { assignment, .. } = assignment.result else {
        panic!("assignment failed")
    };
    let index = leader.group().local_status().last_log_index;
    for n in &replicas {
        n.group()
            .wait(Some(Duration::from_secs(5)))
            .applied_index_at_least(index, "replica applied placement")
            .await
            .unwrap();
    }
    let publish = forward_publish(assignment.ownership_epoch, 71, "publisher", "forward/one-3");
    assert!(matches!(
        sender.forward(owner_id, &publish).await.unwrap().status,
        ForwardStatus::Accepted { .. }
    ));
    assert_eq!(owner.forward_witness_rounds(), 1);
    assert_eq!(leader.group().local_status().last_log_index, index);
    for node in nodes {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn learner_replicas_confirm_after_losing_all_metadata_voters() {
    let (_dir, _, mut nodes) = three_node_cluster(true).await;
    for node in &mut nodes {
        node.bind_forwarding(Broker::new(), 1024).await.unwrap();
    }
    let leader_id = nodes[0].group().local_status().leader.unwrap();
    let mut nodes = Vec::from(nodes);
    let sender = nodes.remove(leader_id.get() as usize - 1);
    let owner = nodes.pop().unwrap();
    let witness = nodes.pop().unwrap();
    let owner_id = owner.group().local_status().node_id;
    let group = sender.group();
    let wait = Duration::from_secs(5);
    group.set_voters([leader_id].into(), wait).await.unwrap();
    let reply = group
        .write(MetadataRequest {
            request_id: "learners-only".into(),
            command: MetadataCommand::V2(MetadataCommandV2::AssignPartition {
                partition_id: 7,
                owner: owner_id,
                replicas: [owner_id, witness.group().local_status().node_id].into(),
                expected_epoch: Some(0),
            }),
        })
        .await
        .unwrap();
    let MetadataResult::PartitionAssigned { assignment, .. } = reply.result else {
        panic!("expected placement")
    };
    for node in [&owner, &witness] {
        node.group()
            .wait(Some(wait))
            .applied_index_at_least(
                group.local_status().last_log_index,
                "learner applied placement",
            )
            .await
            .unwrap();
    }
    // Stop Raft only: the source still has an authenticated data connection to the owner.
    group.shutdown().await.unwrap();
    let publish = forward_publish(assignment.ownership_epoch, 72, "publisher", "forward/one-3");
    let first = sender.forward(owner_id, &publish).await.unwrap();
    assert!(matches!(first.status, ForwardStatus::Accepted { .. }));
    assert_eq!(sender.forward(owner_id, &publish).await.unwrap(), first);
    assert_eq!(owner.forward_witness_rounds(), 2);
    witness.group().shutdown().await.unwrap();
    assert_eq!(
        sender.forward(owner_id, &publish).await.unwrap().status,
        ForwardStatus::Unavailable
    );
    assert_eq!(owner.forward_witness_rounds(), 2);
    for node in [owner, witness, sender] {
        node.shutdown().await.unwrap();
    }
}
#[tokio::test]
async fn sealed_follower_requires_live_confirmation_before_rpc_cutover() {
    let (_dir, configs, nodes) = three_node_cluster(true).await;
    let leader_id = nodes[0].group().local_status().leader.unwrap();
    let mut nodes = Vec::from(nodes);
    let mut leader = nodes.remove(leader_id.get() as usize - 1);
    let mut source = nodes.pop().unwrap();
    let mut target = nodes.pop().unwrap();
    let source_id = source.group().local_status().node_id;
    let target_id = target.group().local_status().node_id;
    let source_config = &configs[source_id.get() as usize - 1];
    let mut client_config = configs[target_id.get() as usize - 1].clone();
    // Let the leader's inner ConfirmSeal RPC time out before the outer Proposal.
    client_config.rpc_timeout_ms *= 5;
    let client = ClusterNetworkFactory::new(&client_config).unwrap();
    let broker = Broker::new();
    target.bind_forwarding(broker.clone(), 1024).await.unwrap();
    source.bind_forwarding(Broker::new(), 1024).await.unwrap();
    leader.bind_forwarding(Broker::new(), 1024).await.unwrap();
    let group = leader.group();
    let write = |id: &str, command| {
        group.write(MetadataRequest {
            request_id: id.into(),
            command: MetadataCommand::V2(command),
        })
    };
    let replicas = [source_id, target_id].into();
    let MetadataResult::PartitionAssigned { assignment, .. } = write(
        "place",
        MetadataCommandV2::AssignPartition {
            partition_id: 7,
            owner: source_id,
            replicas,
            expected_epoch: Some(0),
        },
    )
    .await
    .unwrap()
    .result
    else {
        panic!("expected source placement")
    };
    let wait_applied = async |node: &ClusterRuntime| {
        node.group()
            .wait(Some(Duration::from_secs(5)))
            .applied_index_at_least(
                group.local_status().last_log_index,
                "applied placement or migration",
            )
            .await
            .unwrap();
    };
    wait_applied(&source).await;
    wait_applied(&target).await;
    let epoch = assignment.ownership_epoch;
    let publish = |id| forward_publish(epoch, id, "publisher", "forward/one-3");
    let original = publish(1);
    assert!(matches!(
        leader.forward(source_id, &original).await.unwrap().status,
        ForwardStatus::Accepted { .. }
    ));
    let MetadataResult::MigrationUpdated { migration } = write(
        "move",
        MetadataCommandV2::PlanPartition {
            partition_id: 7,
            owner: target_id,
            replicas: assignment.replicas.clone(),
            expected_epoch: Some(epoch),
        },
    )
    .await
    .unwrap()
    .result
    else {
        panic!("expected migration plan")
    };
    let migration_id = migration.migration_id;
    for (id, phase) in [
        ("catch-up", MigrationPhase::CatchUp),
        ("seal", MigrationPhase::Sealing),
    ] {
        let result = write(
            id,
            MetadataCommandV2::AdvanceMigration {
                partition_id: 7,
                migration_id,
                phase,
            },
        )
        .await
        .unwrap()
        .result;
        assert!(
            matches!(result, MetadataResult::MigrationUpdated { migration } if migration.phase == phase)
        );
    }
    wait_applied(&source).await;
    let assert_sealed = async |request: &ForwardPublish| {
        let ack = leader.forward(source_id, request).await.unwrap();
        assert_eq!(ack.message_id, request.message_id);
        assert_eq!(
            ack.status,
            ForwardStatus::Fenced {
                error: PartitionFenceError::PartitionSealed {
                    partition_id: 7,
                    migration_id
                }
            }
        );
    };
    assert_sealed(&original).await;
    assert_sealed(&publish(2)).await;
    source.shutdown().await.unwrap();

    let current = async || {
        group
            .partition_assignment_linearizable(7)
            .await
            .unwrap()
            .unwrap()
    };
    assert_eq!(current().await, assignment); // The surviving voters still have quorum.
    let cutover = MetadataRequest {
        request_id: "cutover".into(),
        command: MetadataCommand::V4Cutover {
            partition_id: 7,
            migration_id,
            sealed_source: Some(source_id),
        },
    };
    let err = client
        .proposal(leader_id, cutover.clone())
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .starts_with("remote metadata proposal failed:"),
        "expected leader rejection, got {err:#}"
    );
    assert_eq!(current().await, assignment);
    assert_eq!(
        group
            .partition_migration_linearizable(7)
            .await
            .unwrap()
            .unwrap()
            .phase,
        MigrationPhase::Sealing
    );

    let mut source = ClusterRuntime::start(source_config).await.unwrap().unwrap();
    source.bind_forwarding(Broker::new(), 1024).await.unwrap();
    assert_sealed(&original).await;
    assert_sealed(&publish(3)).await;
    let receipt = client.proposal(leader_id, cutover.clone()).await.unwrap();
    assert!(
        matches!(&receipt.result, MetadataResult::MigrationUpdated { migration } if migration.phase == MigrationPhase::Cutover && migration.migration_id == migration_id)
    );
    let moved = current().await;
    assert_eq!((moved.owner, moved.ownership_epoch), (target_id, epoch + 1));
    assert_eq!(client.proposal(leader_id, cutover).await.unwrap(), receipt);
    assert_eq!(current().await, moved);
    wait_applied(&target).await;
    let (tx, mut deliveries) = mpsc::channel(1);
    let (close, _close_rx) = mpsc::channel(1);
    broker.register("sub", false, tx, close);
    broker.subscribe("sub", &original.topic, 0).unwrap();
    let next = forward_publish(moved.ownership_epoch, 4, "publisher", &original.topic);
    assert_eq!(
        leader.forward(target_id, &next).await.unwrap().status,
        ForwardStatus::Accepted {
            matched: 1,
            accepted: 1,
            retained: true
        }
    );
    let Outbound::Packet(Packet::Publish(delivered)) = deliveries.try_recv().unwrap() else {
        panic!("expected target delivery")
    };
    assert_eq!(delivered.topic, next.topic);
    assert_eq!(delivered.payload.as_ref(), next.payload.as_slice());
    for node in [source, target, leader] {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn member_removal_waits_for_offline_owner_and_fences_forwards() {
    let (_dir, configs, nodes) = three_node_cluster(true).await;
    let leader_id = nodes[0].group().local_status().leader.unwrap();
    let mut nodes = Vec::from(nodes);
    let mut leader = nodes.remove(leader_id.get() as usize - 1);
    let mut a = nodes.pop().unwrap();
    let b = nodes.pop().unwrap();
    let a_id = a.group().local_status().node_id;
    let b_id = b.group().local_status().node_id;
    leader.bind_forwarding(Broker::new(), 1024).await.unwrap();
    a.bind_forwarding(Broker::new(), 1024).await.unwrap();
    let group = leader.group();

    let client = ClusterNetworkFactory::new(&configs[a_id.get() as usize - 1]).unwrap();
    let err = client
        .proposal(
            leader_id,
            MetadataRequest {
                request_id: "forged-removal".into(),
                command: MetadataCommand::V5BeginRemoval {
                    node_id: a_id,
                    expected_membership: openraft::LogId::new(
                        openraft::CommittedLeaderId::new(1, leader_id),
                        1,
                    ),
                },
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "remote metadata proposal failed: member revocation requires remove_node"
    );
    assert_eq!(group.member_removal_linearizable().await.unwrap(), None);

    let place = async |owner, topic: &str| {
        let partition_id = topic_partition(topic);
        let result = group
            .write(MetadataRequest {
                request_id: format!("place/{partition_id}"),
                command: MetadataCommand::V2(MetadataCommandV2::AssignPartition {
                    partition_id,
                    owner,
                    replicas: [owner].into(),
                    expected_epoch: Some(0),
                }),
            })
            .await
            .unwrap()
            .result;
        let MetadataResult::PartitionAssigned { assignment, .. } = result else {
            panic!("could not place partition {partition_id}: {result:?}")
        };
        assert_eq!(assignment.owner, owner);
        ForwardPublish {
            partition_id,
            ..forward_publish(assignment.ownership_epoch, 1, "publisher", topic)
        }
    };
    let to_a = place(a_id, "removal/to-a").await;
    let from_a = place(leader_id, "removal/from-a").await;
    place(b_id, "removal/offline").await;
    let wait_applied = async |node: &ClusterRuntime| {
        node.group()
            .wait(Some(Duration::from_secs(5)))
            .applied_index_at_least(
                group.local_status().last_log_index,
                "owner applied metadata",
            )
            .await
            .unwrap();
    };
    wait_applied(&a).await;
    wait_applied(&b).await;
    // These exact requests have receipts on different live owners.
    for (sender, owner, request) in [(&leader, a_id, &to_a), (&a, leader_id, &from_a)] {
        assert!(matches!(
            sender.forward(owner, request).await.unwrap().status,
            ForwardStatus::Accepted { retained: true, .. }
        ));
    }
    b.shutdown().await.unwrap();
    let err = group.remove_node(a_id).await.unwrap_err();
    assert!(
        err.to_string()
            .contains(&format!("owner {b_id} has not confirmed removal of {a_id}")),
        "{err:#}"
    );
    assert!(group
        .members_linearizable()
        .await
        .unwrap()
        .iter()
        .any(|m| m.id == a_id && m.voter));
    let pending = group.member_removal_linearizable().await.unwrap().unwrap();
    assert_eq!(pending.node_id, a_id);
    assert!(pending.generation > 0);
    assert_eq!(pending.owners, [a_id, b_id, leader_id].into());
    // A competing removal cannot replace the frozen plan.
    assert!(group.remove_node(b_id).await.is_err());
    assert_eq!(
        group.member_removal_linearizable().await.unwrap(),
        Some(pending.clone())
    );
    wait_applied(&a).await;
    let check_fences = async |sender: &ClusterRuntime,
                              owner,
                              original: &ForwardPublish,
                              fresh_id: u128,
                              error: PartitionFenceError| {
        let fresh = ForwardPublish {
            message_id: fresh_id.to_be_bytes(),
            ..original.clone()
        };
        for request in [original, &fresh] {
            let ack = sender.forward(owner, request).await.unwrap();
            assert_eq!(ack.message_id, request.message_id);
            assert_eq!(
                ack.status,
                ForwardStatus::Fenced {
                    error: error.clone()
                }
            );
        }
    };
    let revoking = PartitionFenceError::MemberRevoking {
        node_id: a_id,
        generation: pending.generation,
    };
    check_fences(&leader, a_id, &to_a, 2, revoking.clone()).await;
    check_fences(&a, leader_id, &from_a, 2, revoking).await;

    let b = ClusterRuntime::start(&configs[b_id.get() as usize - 1])
        .await
        .unwrap()
        .unwrap();
    wait_applied(&b).await;
    assert!(group.remove_node(a_id).await.unwrap());
    assert_eq!(group.member_removal_linearizable().await.unwrap(), None);
    assert!(!group.remove_node(a_id).await.unwrap());
    check_fences(
        &a,
        leader_id,
        &from_a,
        3,
        PartitionFenceError::SourceNotCommitted { source_node: a_id },
    )
    .await;
    for node in [a, b, leader] {
        node.shutdown().await.unwrap();
    }
}

#[test]
fn full_restart_resumes_pending_removal_without_promoting_the_learner() {
    // Drop the first executor as on process exit, including Raft replication
    // workers for the offline learner that may still be unwinding after shutdown.
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    };
    let (_dir, cfg, id, pending) = runtime().block_on(async {
        let (_dir, cfg, nodes) = three_node_cluster(true).await;
        let leader_id = nodes[0].group().local_status().leader.unwrap();
        let mut nodes = Vec::from(nodes);
        let leader = nodes.remove(leader_id.get() as usize - 1);
        let retiring = nodes.pop().unwrap();
        let other = nodes.pop().unwrap();
        let id = retiring.group().local_status().node_id;
        let group = leader.group();
        group
            .set_voters(
                [leader_id, other.group().local_status().node_id].into(),
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        let result = group
            .write(MetadataRequest {
                request_id: "place-on-learner".into(),
                command: MetadataCommand::V2(MetadataCommandV2::AssignPartition {
                    partition_id: 7,
                    owner: id,
                    replicas: [id].into(),
                    expected_epoch: Some(0),
                }),
            })
            .await
            .unwrap();
        assert!(matches!(
            result.result,
            MetadataResult::PartitionAssigned { .. }
        ));
        retiring.shutdown().await.unwrap();
        assert!(group.remove_node(id).await.is_err());
        let pending = group.member_removal_linearizable().await.unwrap().unwrap();
        assert_eq!(pending.owners, [id].into());
        let (a, b) = tokio::join!(leader.shutdown(), other.shutdown());
        a.unwrap();
        b.unwrap();
        (_dir, cfg, id, pending)
    });
    runtime().block_on(async {
        let nodes = start_three(&cfg).await;
        let leader_id = nodes[0].group().local_status().leader.unwrap();
        let group = nodes[leader_id.get() as usize - 1].group();
        assert_eq!(
            group.member_removal_linearizable().await.unwrap(),
            Some(pending)
        );
        assert!(
            !group
                .members_linearizable()
                .await
                .unwrap()
                .iter()
                .find(|m| m.id == id)
                .unwrap()
                .voter
        );
        assert!(group.remove_node(id).await.unwrap());
        assert!(group
            .members_linearizable()
            .await
            .unwrap()
            .iter()
            .all(|m| m.id != id));
        for n in nodes {
            n.shutdown().await.unwrap();
        }
    });
}

#[tokio::test]
async fn migration_export_binds_chunks_to_one_capture_and_stops_after_replan() {
    let (dir, configs, nodes) = three_node_cluster(true).await;
    let leader_id = nodes[0].group().local_status().leader.unwrap();
    let mut nodes = Vec::from(nodes);
    let mut leader = nodes.remove(leader_id.get() as usize - 1);
    let mut source = nodes.pop().unwrap();
    let mut target = nodes.pop().unwrap();
    let source_id = source.group().local_status().node_id;
    let target_id = target.group().local_status().node_id;
    let target_broker = Broker::with_persistence(
        32,
        128,
        &rustmq::config::PersistenceConfig {
            enabled: true,
            path: dir.path().join("target-live.redb"),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    target
        .bind_forwarding(target_broker.clone(), 1024)
        .await
        .unwrap();
    let source_broker = Broker::with_persistence(
        32,
        128,
        &rustmq::config::PersistenceConfig {
            enabled: true,
            path: dir.path().join("source.redb"),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    source.bind_forwarding(source_broker, 1024).await.unwrap();
    leader.bind_forwarding(Broker::new(), 1024).await.unwrap();
    let group = leader.group();
    let write = async |id: &str, command| {
        group
            .write(MetadataRequest {
                request_id: id.into(),
                command: MetadataCommand::V2(command),
            })
            .await
            .unwrap()
            .result
    };
    let MetadataResult::PartitionAssigned { assignment, .. } = write(
        "place",
        MetadataCommandV2::AssignPartition {
            partition_id: 7,
            owner: source_id,
            replicas: [source_id].into(),
            expected_epoch: Some(0),
        },
    )
    .await
    else {
        panic!("expected assignment")
    };
    let epoch = assignment.ownership_epoch;
    let plan = async |id: &str| {
        let MetadataResult::MigrationUpdated { migration } = write(
            id,
            MetadataCommandV2::PlanPartition {
                partition_id: 7,
                owner: target_id,
                replicas: [target_id].into(),
                expected_epoch: Some(epoch),
            },
        )
        .await
        else {
            panic!("expected plan")
        };
        migration.migration_id
    };
    let advance = async |id: &str, migration_id, phase| {
        assert!(
            matches!(write(id, MetadataCommandV2::AdvanceMigration { partition_id: 7, migration_id, phase }).await, MetadataResult::MigrationUpdated { migration } if migration.phase == phase)
        );
    };
    let publish = async |id| {
        assert!(matches!(
            leader
                .forward(
                    source_id,
                    &forward_publish(epoch, id, "sender", "forward/one-3")
                )
                .await
                .unwrap()
                .status,
            ForwardStatus::Accepted { .. }
        ));
    };
    let first = plan("move").await;
    assert!(source
        .open_migration_export(7, first, target_id)
        .await
        .is_err());
    advance("catch", first, MigrationPhase::CatchUp).await;
    assert!(source
        .open_migration_export(7, first, leader_id)
        .await
        .is_err());
    assert!(leader
        .open_migration_export(7, first, target_id)
        .await
        .is_err());
    publish(1).await;
    let mut stream = source
        .open_migration_export(7, first, target_id)
        .await
        .unwrap();
    let begin = stream.next_chunk().await.unwrap().unwrap();
    assert_eq!(begin.sequence, 0);
    let id = begin.stream;
    assert_eq!(
        (
            id.partition,
            id.migration_id,
            id.source,
            id.source_epoch,
            id.target
        ),
        (7, first, source_id, epoch, target_id)
    );
    publish(2).await;
    for (sequence, expected) in [
        "put_retained",
        "snapshot_end",
        "transaction_begin",
        "put_retained",
        "transaction_end",
    ]
    .into_iter()
    .enumerate()
    {
        let chunk = stream.next_chunk().await.unwrap().unwrap();
        assert_eq!(chunk.stream, id);
        assert_eq!(chunk.sequence, sequence as u64 + 1);
        let frame: serde_json::Value = serde_json::from_slice(&chunk.bytes).unwrap();
        assert_eq!(frame["type"], expected);
    }
    assert!(stream.next_chunk().await.unwrap().is_none());
    advance("seal", first, MigrationPhase::Sealing).await;
    assert!(stream.next_chunk().await.unwrap().is_none());
    let source_client = ClusterNetworkFactory::new(&configs[source_id.get() as usize - 1]).unwrap();
    // The target validates each chunk even when sent directly, bypassing the source export API.
    let mut raw = source_client.open_migration_push(id).await.unwrap();
    advance("abort", first, MigrationPhase::Aborted).await;
    assert!(raw.send(0, b"{\"type\":\"snapshot_begin\",\"version\":1,\"format\":\"rustmq.partition\",\"partition\":7}\n").await.is_err());
    let second = plan("replan").await;
    advance("catch-again", second, MigrationPhase::CatchUp).await;
    assert_ne!(first, second);
    assert!(stream.next_chunk().await.is_err());
    assert!(source
        .open_migration_export(7, first, target_id)
        .await
        .is_err());
    use rustmq::cluster::runtime::{MigrationStreamId, TransferProgress};
    let leader_client = ClusterNetworkFactory::new(&configs[leader_id.get() as usize - 1]).unwrap();
    let second_id = MigrationStreamId {
        migration_id: second,
        capture_id: [0; 16],
        ..id
    };
    let wrong_owner = leader_client
        .open_migration_push(MigrationStreamId {
            source: leader_id,
            ..second_id
        })
        .await
        .err()
        .unwrap();
    assert!(
        wrong_owner
            .to_string()
            .contains("source assignment changed"),
        "{wrong_owner:#}"
    );
    let wrong_epoch = source_client
        .open_migration_push(MigrationStreamId {
            source_epoch: epoch + 1,
            ..second_id
        })
        .await
        .err()
        .unwrap();
    assert!(
        wrong_epoch
            .to_string()
            .contains("stale migration source epoch"),
        "{wrong_epoch:#}"
    );
    let mut transfer = source
        .open_migration_transfer(7, second, target_id)
        .await
        .unwrap();
    let installed = transfer.stream();
    for (seq, pos) in [None, None, Some(0)].into_iter().enumerate() {
        assert_eq!(
            transfer.send_next().await.unwrap(),
            TransferProgress::Chunk {
                sequence: seq as u64,
                replica_position: pos
            }
        );
    }
    publish(3).await;
    for (seq, pos) in [None, None, Some(1)].into_iter().enumerate() {
        assert_eq!(
            transfer.send_next().await.unwrap(),
            TransferProgress::Chunk {
                sequence: 3 + seq as u64,
                replica_position: pos
            }
        );
    }
    assert_eq!(transfer.send_next().await.unwrap(), TransferProgress::Idle);
    assert!(target_broker.get_retained("forward/one-3").is_none());
    drop(transfer);
    assert_eq!(target.replica_capture_position(installed).await.unwrap(), 1);
    assert!(source.replica_capture_position(installed).await.is_err());
    // A fresh target runtime must recover from the quarantine DB, not its transport ACK.
    target.shutdown().await.unwrap();
    let mut target = ClusterRuntime::start(&configs[target_id.get() as usize - 1])
        .await
        .unwrap()
        .unwrap();
    assert!(target.replica_capture_position(installed).await.is_err());
    target
        .bind_forwarding(target_broker.clone(), 1024)
        .await
        .unwrap();
    assert_eq!(target.replica_capture_position(installed).await.unwrap(), 1);
    assert!(target_broker.get_retained("forward/one-3").is_none());
    assert_eq!(
        target
            .replica_capture_positions(7, second, source_id, epoch)
            .await
            .unwrap(),
        [(installed, 1)]
    );
    assert!(target
        .replica_capture_positions(7, second, source_id, epoch + 1)
        .await
        .is_err());
    let mut fresh = source
        .open_migration_export(7, second, target_id)
        .await
        .unwrap();
    let resumed = fresh.next_chunk().await.unwrap().unwrap();
    assert_eq!((resumed.stream.migration_id, resumed.sequence), (second, 0));
    assert_ne!(resumed.stream.capture_id, id.capture_id);
    assert!(target
        .replica_capture_position(resumed.stream)
        .await
        .is_err());
    let stale = target.replica_capture_position(id).await.unwrap_err();
    assert!(
        stale
            .to_string()
            .contains("migration is not open for export"),
        "{stale:#}"
    );
    leader.group().shutdown().await.unwrap();
    // One surviving voter must not obtain a new export barrier by itself.
    target.group().shutdown().await.unwrap();
    assert!(fresh.next_chunk().await.is_err());
    drop(fresh);
    drop(stream);
    for node in [source, target, leader] {
        node.shutdown().await.unwrap();
    }
    // Reopen the isolated image after shutdown. The incomplete raw capture was discarded.
    let root = configs[target_id.get() as usize - 1]
        .data_dir
        .join("business-replicas-v1");
    let images: Vec<_> = std::fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(images.len(), 1);
    assert!(images[0]
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .ends_with(&format!(
            "{:032x}",
            u128::from_be_bytes(installed.capture_id)
        )));
    let db = redb::Database::open(images[0].join("replica.redb")).unwrap();
    let tx = db.begin_read().unwrap();
    let meta = tx
        .open_table(redb::TableDefinition::<&str, &[u8]>::new("meta"))
        .unwrap();
    assert_eq!(meta.get("replica/position").unwrap().unwrap().value(), b"1");
    let retained = tx
        .open_table(redb::TableDefinition::<&str, &[u8]>::new("retained"))
        .unwrap();
    let record: rustmq::persistence::PersistentRetained =
        serde_json::from_slice(retained.get("forward/one-3").unwrap().unwrap().value()).unwrap();
    assert_eq!(record.publish.payload, vec![3; 8]);
}

#[tokio::test]
async fn metadata_write_waits_for_quorum_and_retry_preserves_its_revision() {
    let (_dir, configs, nodes) = three_node_cluster(false).await;
    let leader_id = nodes[0].group().local_status().leader.unwrap();
    let mut nodes = Vec::from(nodes);
    let leader = nodes.remove(leader_id.get() as usize - 1);
    let returning = nodes.pop().unwrap();
    let cfg = &configs[returning.group().local_status().node_id.get() as usize - 1];
    let group = leader.group();
    let key = "quorum/retry";
    let put = |id: &str, expected, value| MetadataRequest {
        request_id: id.into(),
        command: MetadataCommand::V1(MetadataCommandV1::Put {
            key: key.into(),
            value: vec![value],
            expected_revision: Some(expected),
        }),
    };
    let wait = Duration::from_secs(5);
    tokio::time::timeout(Duration::from_secs(30), async {
        let MetadataResult::Applied { revision: base, .. } = group.write(put("quorum-base", 0, 1)).await.unwrap().result else { panic!("baseline write was not applied") };
        let (one, two) = tokio::join!(returning.shutdown(), nodes.pop().unwrap().shutdown());
        one.unwrap();
        two.unwrap();
        let before = group.local_status().last_log_index.unwrap();
        let update = put("quorum-update", base, 2);
        // Drive the proposal until the leader actually appends it. A timeout
        // before submission would not demonstrate the quorum boundary.
        let pending = group.write(update.clone());
        tokio::pin!(pending);
        let observe = group.wait(Some(wait));
        tokio::select! {
            result = &mut pending => panic!("write completed before majority recovery: {result:?}"),
            seen = observe.log_index_at_least(Some(before + 1), "isolated leader appended proposal") => { seen.unwrap(); }
        }
        assert!(tokio::time::timeout(Duration::from_millis(cfg.election_timeout_max_ms * 2), &mut pending).await.is_err());
        assert!(group.local_status().last_applied.unwrap().index <= before);
        let peer = ClusterRuntime::start(cfg).await.unwrap().unwrap();
        let receipt = pending.await.unwrap();
        assert_eq!(receipt.result, MetadataResult::Applied { revision: base + 1, previous_value: Some(vec![1]) });
        assert_eq!(group.write(update).await.unwrap(), receipt);
        let value = group.get_linearizable(key).await.unwrap().unwrap();
        assert_eq!((value.revision, value.value), (base + 1, vec![2]));
        assert!(matches!(group.write(put("quorum-next", base + 1, 3)).await.unwrap().result, MetadataResult::Applied { revision, .. } if revision == base + 2));
        peer.shutdown().await.unwrap();
    }).await.expect("quorum recovery timed out");
    leader.shutdown().await.unwrap();
}
#[tokio::test]
async fn offline_voter_installs_snapshot_after_leader_purges_its_missing_write() {
    use rustmq::cluster::{open_rocks_storage, MetadataStateReader, MetadataValue};
    let (_dir, mut configs) = three_node_configs(false);
    for cfg in &mut configs {
        cfg.snapshot_log_retention = 0;
    }
    let wait = Duration::from_secs(5);
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut nodes = Vec::from(start_three(&configs).await);
        let id = nodes[0].group().local_status().leader.unwrap();
        let primary = nodes.remove(id.get() as usize - 1);
        let leader = primary.group();
        let third = nodes.pop().unwrap();
        let second = nodes.pop().unwrap();
        let lagging = &configs[third.group().local_status().node_id.get() as usize - 1];
        assert_eq!(
            leader
                .members_linearizable()
                .await
                .unwrap()
                .iter()
                .filter(|m| m.voter)
                .count(),
            3
        );
        let before = leader.local_status().last_log_index.unwrap();
        third
            .group()
            .wait(Some(wait))
            .applied_index_at_least(Some(before), "voter caught up before outage")
            .await
            .unwrap();
        assert!(third.group().local_status().snapshot.is_none());
        third.shutdown().await.unwrap();

        let key = "snapshot/offline-voter";
        let value = b"written while offline";
        let result = leader
            .write(MetadataRequest {
                request_id: "offline-voter-write".into(),
                command: MetadataCommand::V1(MetadataCommandV1::Put {
                    key: key.into(),
                    value: value.to_vec(),
                    expected_revision: Some(0),
                }),
            })
            .await
            .unwrap()
            .result;
        let MetadataResult::Applied { revision, .. } = result else {
            panic!("write failed: {result:?}")
        };
        let at = leader
            .wait(Some(wait))
            .applied_index_at_least(Some(before + 1), "offline write applied")
            .await
            .unwrap()
            .last_applied
            .unwrap();
        leader.trigger_snapshot().await.unwrap();
        leader
            .wait(Some(wait))
            .snapshot(at, "leader snapshot includes offline write")
            .await
            .unwrap();
        leader
            .wait(Some(wait))
            .purged(Some(at), "missing write no longer available for log replay")
            .await
            .unwrap();

        let restarted = ClusterRuntime::start(lagging).await.unwrap().unwrap();
        let metrics = restarted
            .group()
            .wait(Some(wait))
            .snapshot(at, "restarted voter installed leader snapshot")
            .await
            .unwrap();
        // Not enough entries exist for this voter's LogsSinceLast policy to build one.
        assert!(metrics.last_log_index.unwrap() + 1 < lagging.snapshot_threshold);
        restarted.shutdown().await.unwrap();
        let (_log, state) = open_rocks_storage(&lagging.data_dir).unwrap();
        assert_eq!(
            state.get(key).await.unwrap(),
            Some(MetadataValue {
                revision,
                value: value.to_vec()
            })
        );
        second.shutdown().await.unwrap();
        primary.shutdown().await.unwrap();
    })
    .await
    .expect("three-voter snapshot recovery must finish");
}
