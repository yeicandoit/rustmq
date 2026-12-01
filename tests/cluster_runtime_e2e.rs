use std::{fmt::Write as _, path::PathBuf, time::Duration};

use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use rustmq::{
    broker::{Broker, Outbound, SubscriptionOptions},
    cluster::{
        forward::{topic_partition, ForwardPublish, ForwardPublisher, ForwardStatus},
        ClusterRuntime, MetadataCommand, MetadataCommandV1, MetadataCommandV2, MetadataRequest,
        MetadataResult, MigrationPhase, NodeId, PartitionFenceError,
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
    let node1 = issue_identity(directory.path(), "node-1", &ca_certificate, &ca_key);
    let node2 = issue_identity(directory.path(), "node-2", &ca_certificate, &ca_key);
    (directory, ca_path, node1, node2)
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
    assert_eq!(group.local_status().last_log_index, Some(placement_log));

    let result = write(
        "move-to-follower",
        MetadataCommandV2::PlanPartition {
            partition_id: 7,
            owner: follower_id,
            replicas: [follower_id].into(),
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

    assert_shared_forward_rounds(&leader, &follower, epoch).await;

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
