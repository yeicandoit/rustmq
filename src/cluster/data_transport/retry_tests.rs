use super::*;
use crate::{
    cluster::{
        forward::{topic_partition, ForwardPublisher, ForwardStatus},
        open_rocks_storage,
    },
    config::ClusterMemberConfig,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use std::{fmt::Write as _, future::Future, path::Path, pin::Pin};

struct SenderOnly;

impl ForwardHandler for SenderOnly {
    fn handle(
        &self,
        _: NodeId,
        _: ForwardPublish,
    ) -> Pin<Box<dyn Future<Output = ForwardAck> + Send + '_>> {
        panic!("the sender should not receive a forwarded publish")
    }
}

async fn endpoints(dir: &Path, limits: Limits) -> Result<(DataTransport, Endpoint, Pins)> {
    let mut params = CertificateParams::new(Vec::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate()?;
    let ca = params.self_signed(&ca_key)?;
    let roots = dir.join("ca.pem");
    std::fs::write(&roots, ca.pem())?;

    let node = |id: u64| -> Result<(ClusterConfig, ClusterMemberConfig)> {
        let key = KeyPair::generate()?;
        let cert =
            CertificateParams::new(vec!["127.0.0.1".into()])?.signed_by(&key, &ca, &ca_key)?;
        let certfile = dir.join(format!("node-{id}.pem"));
        let keyfile = dir.join(format!("node-{id}.key"));
        std::fs::write(&certfile, cert.pem())?;
        std::fs::write(&keyfile, key.serialize_pem())?;
        let mut certificate_sha256 = String::new();
        for byte in ring::digest::digest(&ring::digest::SHA256, cert.der()).as_ref() {
            write!(certificate_sha256, "{byte:02x}")?;
        }
        let addr = "127.0.0.1:0".parse()?;
        let config = ClusterConfig {
            enabled: true,
            node_id: id,
            listen_addr: addr,
            advertise_addr: addr,
            certfile: Some(certfile),
            keyfile: Some(keyfile),
            cacertfile: Some(roots.clone()),
            rpc_timeout_ms: limits.rpc.as_millis().try_into()?,
            connect_timeout_ms: 5_000,
            ..Default::default()
        };
        let member = ClusterMemberConfig {
            node_id: id,
            name: format!("node-{id}"),
            rpc_addr: addr,
            certificate_sha256,
        };
        Ok((config, member))
    };
    let (mut config, sender) = node(1)?;
    let (remote_config, mut remote) = node(2)?;
    let receiver = bind_endpoint(&remote_config, limits)?;
    remote.rpc_addr = receiver.local_addr()?;
    let pins = Pins::from([(sender.certificate_fingerprint()?, NodeId::new(1))]);
    config.initial_members = vec![sender, remote];
    let data = DataTransport::bind(&config, Arc::new(SenderOnly)).await?;
    Ok((data, receiver, pins))
}

// Compare every serialized field, including publisher identity, binary payload and expiry.
// Exchange::read also requires the request FIN before we can simulate losing its reply.
async fn receive(conn: &Connection, frame: usize, expected: &ForwardPublish) -> Result<Exchange> {
    let mut stream = Exchange::new(conn.accept_bi().await?);
    let request: ForwardPublish = stream.read(frame).await?;
    assert_eq!(
        rmp_serde::to_vec_named(&request)?,
        rmp_serde::to_vec_named(expected)?
    );
    Ok(stream)
}

#[derive(Clone, Copy)]
enum FirstReply {
    ResetStream,
    HoldAck,
    MismatchedAck,
    CloseConnection,
}

async fn exercise(first_reply: FirstReply) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        inflight: 2,
        frame: 64 * 1024,
        connect: Duration::from_secs(5),
        rpc: if matches!(first_reply, FirstReply::HoldAck) {
            Duration::from_secs(2)
        } else {
            Duration::from_secs(30)
        },
    };
    let (data, receiver, pins) = endpoints(dir.path(), limits).await?;
    let (_log, state) = open_rocks_storage(dir.path().join("rocks"))?;
    let topic = "forward/retry";
    let publish = ForwardPublish {
        message_id: *b"retry-message-42",
        publisher: ForwardPublisher {
            client_id: "publisher".into(),
            username: Some("sensor".into()),
            peer_host: [192, 0, 2, 1].into(),
        },
        partition_id: topic_partition(topic),
        ownership_epoch: 7,
        topic: topic.into(),
        payload: (0..=255).cycle().take(4096).collect(),
        qos: 1,
        retain: true,
        expires_at_unix_ms: Some(4_102_444_800_000),
    };
    let accepted = ForwardAck {
        message_id: publish.message_id,
        status: ForwardStatus::Accepted {
            matched: 3,
            accepted: 2,
            retained: true,
        },
    };

    // A caller-side RPC timeout is not evidence that an invalid ACK was rejected.
    // Bound the exchange more tightly than the configured RPC timeout.
    timeout(Duration::from_secs(15), async {
        let call = data.forward(NodeId::new(2), &publish, state.as_ref());
        tokio::pin!(call);
        let peer = async {
            let conn = receiver.accept().await.context("receiver closed")?.await?;
            assert_eq!(authenticated_node(&conn, &pins)?, NodeId::new(1));
            let mut stream = receive(&conn, limits.frame, &publish).await?;
            match first_reply {
                FirstReply::ResetStream | FirstReply::HoldAck => {
                    if matches!(first_reply, FirstReply::HoldAck) {
                        // A silent peer must not consume the whole logical deadline on attempt 1.
                        ensure!(stream.send.stopped().await?.is_some(), "caller did not abandon stalled ACK");
                    }
                    drop(stream);
                    let mut replay = receive(&conn, limits.frame, &publish).await?;
                    replay.write(&accepted, limits.frame).await?;
                    replay.complete = true;
                }
                FirstReply::MismatchedAck => {
                    let mut wrong = accepted.clone();
                    wrong.message_id[15] ^= 1;
                    stream.write(&wrong, limits.frame).await?;
                    stream.complete = true;
                }
                FirstReply::CloseConnection => conn.close(1u32.into(), b"lost after request"),
            }
            Ok::<_, anyhow::Error>(conn)
        };
        let conn = tokio::select! {
            biased;
            conn = peer => conn?,
            result = &mut call => bail!("forward finished before the peer completed its script: {result:?}"),
        };
        // Keep the endpoint and connection alive while polling the caller. Observe forbidden
        // retries directly instead of guessing how long to sleep after sending the reply.
        let result = tokio::select! {
            biased;
            Some(_) = receiver.accept() => bail!("sender redialed after an ambiguous request"),
            Ok(_) = conn.accept_bi() => bail!("sender opened an unexpected request stream"),
            result = &mut call => result,
        };
        match first_reply {
            FirstReply::ResetStream | FirstReply::HoldAck => assert_eq!(result?, accepted),
            FirstReply::MismatchedAck => {
                let err = result.expect_err("mismatched ACK must fail the forward");
                assert!(format!("{err:#}").contains("message_id mismatch"), "{err:#}");
            }
            FirstReply::CloseConnection => assert!(result.is_err(), "lost connection returned {result:?}"),
        }
        Ok::<_, anyhow::Error>(())
    })
    .await.context("forward exchange exceeded the test deadline")??;
    Ok(())
}

#[tokio::test]
async fn lost_ack_replays_the_full_publish_on_the_same_connection() -> Result<()> {
    exercise(FirstReply::ResetStream).await
}

#[tokio::test]
async fn mismatched_ack_fails_without_replay() -> Result<()> {
    exercise(FirstReply::MismatchedAck).await
}

#[tokio::test]
async fn connection_lost_after_request_does_not_redial() -> Result<()> {
    exercise(FirstReply::CloseConnection).await
}

#[tokio::test]
async fn stalled_ack_can_recover_within_the_original_deadline() -> Result<()> {
    exercise(FirstReply::HoldAck).await
}
