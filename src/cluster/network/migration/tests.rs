use super::*;
use crate::{
    cluster::{
        memory::{MemoryLogStore, MemoryStateMachine},
        DisconnectedNetworkFactory,
    },
    config::ClusterMemberConfig,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use tokio::sync::Notify;

fn id() -> MigrationStreamId {
    MigrationStreamId {
        partition: 3,
        migration_id: 22,
        source: NodeId::new(1),
        source_epoch: 7,
        target: NodeId::new(2),
        capture_id: [9; 16],
    }
}
struct Receiver(Arc<Notify>);
struct Session(Arc<Notify>);
impl MigrationReceiver for Receiver {
    fn open(&self, stream: MigrationStreamId) -> MigrationFuture<'_, Box<dyn MigrationSession>> {
        assert_eq!(stream, id());
        Box::pin(async { Ok(Box::new(Session(self.0.clone())) as _) })
    }
}
impl MigrationSession for Session {
    fn chunk(&mut self, seq: u64, bytes: Vec<u8>) -> MigrationFuture<'_, Option<u64>> {
        Box::pin(async move {
            match (seq, bytes.as_slice()) {
                (0, b"first") => Ok(None),
                (1, buf) if buf == vec![0xab; MAX_CHUNK] => Ok(Some(73)),
                _ => Err("capture rejected chunk".into()),
            }
        })
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

fn configs(dir: &std::path::Path) -> (ClusterConfig, ClusterConfig) {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = params.self_signed(&ca_key).unwrap();
    let ca_path = dir.join("ca.pem");
    std::fs::write(&ca_path, ca.pem()).unwrap();
    let mut members = vec![];
    let mut node = |node_id| {
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .signed_by(&key, &ca, &ca_key)
            .unwrap();
        let certfile = dir.join(format!("{node_id}.pem"));
        let keyfile = dir.join(format!("{node_id}.key"));
        std::fs::write(&certfile, cert.pem()).unwrap();
        std::fs::write(&keyfile, key.serialize_pem()).unwrap();
        let addr = format!("127.0.0.1:{node_id}").parse().unwrap();
        members.push(ClusterMemberConfig {
            node_id,
            name: format!("node-{node_id}"),
            rpc_addr: addr,
            certificate_sha256: ring::digest::digest(&ring::digest::SHA256, cert.der().as_ref())
                .as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
        });
        ClusterConfig {
            node_id,
            enabled: true,
            certfile: Some(certfile),
            keyfile: Some(keyfile),
            cacertfile: Some(ca_path.clone()),
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            advertise_addr: addr,
            max_inflight_rpcs: 1,
            ..Default::default()
        }
    };
    let mut client = node(1);
    let mut server = node(2);
    client.initial_members = members.clone();
    server.initial_members = members;
    (client, server)
}

#[tokio::test]
async fn pinned_push_coexists_with_pooled_rpc_and_does_not_retry() {
    let dir = tempfile::tempdir().unwrap();
    let (mut config, target) = configs(dir.path());
    let raft = MetadataRaft::new(
        id().target,
        Arc::new(target.raft_config().unwrap()),
        DisconnectedNetworkFactory,
        MemoryLogStore::default(),
        Arc::new(MemoryStateMachine::default()),
    )
    .await
    .unwrap();
    let dropped = Arc::new(Notify::new());
    let server = spawn_rpc_with_migration_receiver(
        &target,
        raft.clone(),
        None,
        Some(Arc::new(Receiver(dropped.clone()))),
    )
    .await
    .unwrap();
    config.initial_members[1].rpc_addr = server.local_addr();
    let client = ClusterNetworkFactory::new(&config).unwrap();
    assert!(!client.confirm_seal(id().target, 3, 22).await.unwrap()); // fill the sole pooled RPC slot
    let mut push = client.open_migration_push(id()).await.unwrap();
    assert!(!client.confirm_seal(id().target, 3, 22).await.unwrap());
    assert!(push.send(0, &vec![0; MAX_CHUNK + 1]).await.is_err());
    assert_eq!(push.send(0, b"first").await.unwrap(), None);
    assert_eq!(
        push.send(1, &vec![0xab; MAX_CHUNK]).await.unwrap(),
        Some(73)
    );
    assert_eq!(
        push.send(2, b"unexpected").await.unwrap_err().to_string(),
        "capture rejected chunk"
    );
    assert!(push
        .send(0, b"first")
        .await
        .unwrap_err()
        .to_string()
        .contains("closed"));
    timeout(Duration::from_secs(1), dropped.notified())
        .await
        .unwrap();
    let second = client.open_migration_push(id()).await.unwrap();
    drop(second);
    timeout(Duration::from_secs(1), dropped.notified())
        .await
        .unwrap();
    config.initial_members[1].certificate_sha256 = "33".repeat(32);
    let wrong_pin = ClusterNetworkFactory::new(&config).unwrap();
    let err = wrong_pin.open_migration_push(id()).await.err().unwrap();
    assert!(err.to_string().contains("fingerprint"));
    server.shutdown().await.unwrap();
    raft.shutdown().await.unwrap();
}

#[tokio::test]
async fn rejects_wrong_open_endpoints_and_missing_receiver() {
    let handler = Receiver(Arc::default());
    for (claimed, receiver) in [
        (
            MigrationStreamId {
                source: NodeId::new(3),
                ..id()
            },
            Some(&handler),
        ),
        (
            MigrationStreamId {
                target: NodeId::new(3),
                ..id()
            },
            Some(&handler),
        ),
        (id(), None),
    ] {
        let (mut client, mut server) = tokio::io::duplex(2048);
        write_frame(&mut client, &claimed, HANDSHAKE_FRAME_LIMIT)
            .await
            .unwrap();
        receive(
            &mut server,
            id().source,
            id().target,
            receiver.map(|r| r as _),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        let reply: Result<(), String> = read_frame(&mut client, HANDSHAKE_FRAME_LIMIT)
            .await
            .unwrap();
        assert!(reply.is_err());
    }
}

#[tokio::test]
async fn drops_session_on_oversized_or_stalled_chunk() {
    for oversized in [true, false] {
        let dropped = Arc::new(Notify::new());
        let receiver = Receiver(dropped.clone());
        let (mut client, mut server) = tokio::io::duplex(2048);
        write_frame(&mut client, &id(), HANDSHAKE_FRAME_LIMIT)
            .await
            .unwrap();
        client.write_u64(0).await.unwrap();
        client
            .write_u32(if oversized { MAX_CHUNK as u32 + 1 } else { 1 })
            .await
            .unwrap();
        let err = receive(
            &mut server,
            id().source,
            id().target,
            Some(&receiver),
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert!(err
            .to_string()
            .contains(if oversized { "exceeds" } else { "timed out" }));
        timeout(Duration::from_secs(1), dropped.notified())
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn push_rejects_v5_welcome_before_open() {
    let dir = tempfile::tempdir().unwrap();
    let (mut config, server_config) = configs(dir.path());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    config.initial_members[1].rpc_addr = listener.local_addr().unwrap();
    let acceptor = load_tls_acceptor(&server_config).unwrap();
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(socket).await.unwrap();
        let hello: ProtocolHello = read_frame(&mut tls, HANDSHAKE_FRAME_LIMIT).await.unwrap();
        assert_eq!(hello.mode, ConnectionMode::MigrationPush);
        assert_eq!(hello.min_version, 6);
        write_frame(
            &mut tls,
            &ProtocolWelcome {
                node_id: id().target,
                selected_version: 5,
            },
            HANDSHAKE_FRAME_LIMIT,
        )
        .await
        .unwrap();
        let mut byte = [0];
        assert!(!matches!(
            timeout(Duration::from_secs(1), tls.read(&mut byte))
                .await
                .unwrap(),
            Ok(1)
        ));
    });
    let client = ClusterNetworkFactory::new(&config).unwrap();
    let err = client.open_migration_push(id()).await.err().unwrap();
    assert!(err.to_string().contains("unsupported protocol version 5"));
    server.await.unwrap();
}
