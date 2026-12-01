//! Authenticated publish forwarding. One bidirectional stream carries one publish and its ack.
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{bail, ensure, Context, Result};
use quinn::{
    crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig},
    Connecting, Connection, Endpoint, RecvStream, SendStream, TransportConfig,
};
use serde::{de::DeserializeOwned, Serialize};
use tokio::{
    sync::{Mutex, Semaphore},
    task::{JoinError, JoinHandle, JoinSet},
    time::{timeout, timeout_at, Instant},
};
use tokio_rustls::rustls::pki_types::CertificateDer;

use super::{
    forward::{ForwardAck, ForwardHandler, ForwardPublish},
    network::{
        cluster_client_tls, cluster_server_tls, read_frame, verify_local_certificate, write_frame,
    },
    NodeId,
};
use crate::config::ClusterConfig;

mod admission;
#[cfg(test)]
mod retry_tests;

use super::{
    forward::{stale_epoch, REPLAY_WINDOW},
    RocksStateMachine,
};
use admission::Admission;

// v1 peers do not deduplicate ambiguous sends. Never negotiate v1 then replay a stream.
const ALPN: &[u8] = b"rustmq-forward/2";
const MAX_ATTEMPTS: u32 = 3;
const ABORTED: u32 = 1;

type Pins = BTreeMap<[u8; 32], NodeId>;

struct Peer {
    address: SocketAddr,
    connection: Mutex<Option<Connection>>,
}

#[derive(Clone, Copy)]
struct Limits {
    inflight: usize,
    frame: usize,
    connect: Duration,
    rpc: Duration,
}

// Quinn retains closed connections until draining completes. Serialize just the check and
// synchronous registration, never the handshake, so accepts and dials share an exact ceiling.
struct ConnectionBudget {
    capacity: usize,
    gate: std::sync::Mutex<()>,
}

impl ConnectionBudget {
    fn begin(
        &self,
        endpoint: &Endpoint,
        open: impl FnOnce() -> Result<Connecting>,
    ) -> Result<Connecting> {
        let _guard = self
            .gate
            .lock()
            .map_err(|_| anyhow::anyhow!("forward admission lock poisoned"))?;
        ensure!(
            endpoint.open_connections() < self.capacity,
            "forward connection budget exhausted"
        );
        open()
    }
}

pub struct DataTransport {
    endpoint: Endpoint,
    budget: Arc<ConnectionBudget>,
    local_addr: SocketAddr,
    peers: BTreeMap<NodeId, Peer>,
    pins: Arc<Pins>,
    admission: Admission,
    backoff: Duration,
    max_backoff: Duration,
    limits: Limits,
    server: JoinHandle<()>,
}

impl DataTransport {
    pub async fn bind(config: &ClusterConfig, handler: Arc<dyn ForwardHandler>) -> Result<Self> {
        ensure!(config.enabled, "forward transport requires cluster mode");
        config.validate()?; // Also enforces unique member IDs and certificate fingerprints.
        verify_local_certificate(config)?;
        let limits = Limits {
            inflight: config.max_inflight_rpcs,
            frame: config.max_rpc_frame_bytes,
            connect: Duration::from_millis(config.connect_timeout_ms),
            rpc: Duration::from_millis(config.rpc_timeout_ms),
        };
        ensure!(
            limits.inflight <= Semaphore::MAX_PERMITS,
            "forward concurrency exceeds semaphore capacity"
        );
        let mut pins = Pins::new();
        let mut peers = BTreeMap::new();
        // Never authenticate another process presenting the local node's identity.
        for member in config
            .initial_members
            .iter()
            .filter(|m| m.node_id != config.node_id)
        {
            let id = NodeId::new(member.node_id);
            pins.insert(member.certificate_fingerprint()?, id);
            peers.insert(
                id,
                Peer {
                    address: member.rpc_addr,
                    connection: Mutex::new(None),
                },
            );
        }
        let pins = Arc::new(pins);
        let endpoint = bind_endpoint(config, limits)?;
        let local_addr = endpoint.local_addr()?;
        let budget = Arc::new(ConnectionBudget {
            capacity: limits.inflight.saturating_add(peers.len()),
            gate: std::sync::Mutex::new(()),
        });
        let server = tokio::spawn(serve(
            endpoint.clone(),
            budget.clone(),
            pins.clone(),
            handler,
            limits,
        ));
        Ok(Self {
            endpoint,
            budget,
            local_addr,
            peers,
            pins,
            admission: Admission::new(config),
            backoff: Duration::from_millis(config.retry_backoff_min_ms),
            max_backoff: Duration::from_millis(config.retry_backoff_max_ms),
            limits,
            server,
        })
    }

    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// A transport error after a stream has been opened is not proof of non-delivery.
    pub async fn forward(
        &self,
        target: NodeId,
        publish: &ForwardPublish,
        state: &RocksStateMachine,
    ) -> Result<ForwardAck> {
        let deadline = Instant::now() + self.limits.rpc.min(REPLAY_WINDOW / 2);
        let peer = self
            .peers
            .get(&target)
            .with_context(|| format!("forward target {target} is not a remote static member"))?;
        if let Some(ack) = stale_epoch(state, publish)? {
            return Ok(ack);
        }
        // Reject obviously oversized input before retaining it in a wait queue. The encoder
        // also accounts for MessagePack overhead before writing anything to the stream.
        let variable_bytes = publish
            .payload
            .len()
            .saturating_add(publish.topic.len())
            .saturating_add(publish.publisher.client_id.len())
            .saturating_add(publish.publisher.username.as_deref().map_or(0, str::len));
        ensure!(
            variable_bytes <= self.limits.frame,
            "forward exceeds frame limit; not sent"
        );
        let _permit = timeout_at(deadline, self.admission.enter(target, publish.partition_id))
            .await
            .context("forward timed out in queue; not sent")??;
        if let Some(ack) = stale_epoch(state, publish)? {
            return Ok(ack);
        }
        // Authenticate once. Redialing on a retry could reach a restarted owner that has
        // lost its receipts. Holding the original connection pins the owner incarnation.
        let connection = timeout_at(deadline, self.connection(target, peer))
            .await
            .context("forward timed out acquiring connection; not sent")??;
        let mut backoff = self.backoff;
        for attempt in 1..=MAX_ATTEMPTS {
            if let Some(ack) = stale_epoch(state, publish)? {
                return Ok(ack);
            }
            let now = Instant::now();
            ensure!(
                now < deadline,
                "forward deadline elapsed before attempt {attempt}"
            );
            // Leave time for recovery if a peer consumes a request but its ACK stalls.
            let attempt_deadline = if attempt == MAX_ATTEMPTS {
                deadline
            } else {
                now + (deadline - now) / 2
            };
            let error = match timeout_at(
                attempt_deadline,
                send_attempt(&connection, publish, self.limits.frame),
            )
            .await
            {
                Ok(Ok(ack)) => return Ok(ack), // Semantic replies, including fences, are terminal.
                Ok(Err(error)) if !transient_stream_error(&error) => {
                    return Err(error.context("forward exchange not confirmed"));
                }
                Ok(Err(error)) => error,
                Err(elapsed) => anyhow::Error::new(elapsed).context("forward ACK timed out"),
            };
            if attempt == MAX_ATTEMPTS
                || connection.close_reason().is_some()
                || backoff >= deadline.saturating_duration_since(Instant::now())
            {
                return Err(error.context("unconfirmed forward; delivery outcome unknown"));
            }
            tracing::debug!(%target, attempt, %error, "retrying forward stream on same connection");
            tokio::time::sleep(backoff).await;
            backoff = backoff.saturating_mul(2).min(self.max_backoff);
        }
        unreachable!("last attempt always returns")
    }

    async fn connection(&self, target: NodeId, peer: &Peer) -> Result<Connection> {
        let mut slot = peer.connection.lock().await;
        if let Some(connection) = slot.as_ref().filter(|c| c.close_reason().is_none()) {
            return Ok(connection.clone());
        }
        let connecting = self.budget.begin(&self.endpoint, || {
            Ok(self
                .endpoint
                .connect(peer.address, &peer.address.ip().to_string())?)
        })?;
        let connection = timeout(self.limits.connect, connecting)
            .await
            .context("forward TLS handshake timed out")??;
        let actual = authenticated_node(&connection, &self.pins)?;
        ensure!(
            actual == target,
            "forward endpoint for node {target} authenticated as node {actual}"
        );
        *slot = Some(connection.clone());
        Ok(connection)
    }

    pub async fn shutdown(mut self) -> Result<()> {
        self.endpoint.close(0u32.into(), b"shutdown");
        (&mut self.server).await.context("join forward listener")?;
        self.endpoint.wait_idle().await;
        Ok(())
    }
}

async fn send_attempt(
    connection: &Connection,
    publish: &ForwardPublish,
    limit: usize,
) -> Result<ForwardAck> {
    let mut stream = Exchange::new(connection.open_bi().await?);
    stream.write(publish, limit).await?;
    let ack: ForwardAck = stream.read(limit).await?;
    check_correlation(&publish.message_id, &ack.message_id)?;
    stream.complete = true;
    Ok(ack)
}

// Retry a reset/truncated exchange, never a malformed frame, wrong ACK, or TLS failure.
fn transient_stream_error(error: &anyhow::Error) -> bool {
    use std::io::{Error, ErrorKind};
    error.downcast_ref::<Error>().is_some_and(|e| {
        matches!(
            e.kind(),
            ErrorKind::BrokenPipe
                | ErrorKind::ConnectionAborted
                | ErrorKind::ConnectionReset
                | ErrorKind::UnexpectedEof
                | ErrorKind::TimedOut
        )
    }) || matches!(
        error.downcast_ref::<quinn::ReadError>(),
        Some(quinn::ReadError::Reset(_))
    )
}

impl Drop for DataTransport {
    fn drop(&mut self) {
        // The accept task owns its own endpoint handle. Wake it even without explicit shutdown.
        self.endpoint.close(0u32.into(), b"shutdown");
    }
}

fn bind_endpoint(config: &ClusterConfig, limits: Limits) -> Result<Endpoint> {
    let mut server_tls = cluster_server_tls(config, ALPN)?;
    server_tls.max_early_data_size = 0;
    let mut client_tls = cluster_client_tls(config, ALPN)?;
    client_tls.enable_early_data = false;

    let mut server =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls)?));
    let mut client = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls)?));
    let transport = |streams: u32| {
        let mut transport = TransportConfig::default();
        transport.max_concurrent_uni_streams(0u32.into());
        transport.datagram_receive_buffer_size(None);
        transport.max_concurrent_bidi_streams(streams.into());
        Arc::new(transport)
    };
    let streams = u32::try_from(limits.inflight).context("forward stream limit too large")?;
    server.max_incoming(limits.inflight);
    server.transport_config(transport(streams));
    // Only the dialing side initiates requests on a pooled connection.
    client.transport_config(transport(0));
    let mut endpoint = Endpoint::server(server, config.listen_addr)
        .with_context(|| format!("bind forward UDP endpoint {}", config.listen_addr))?;
    endpoint.set_default_client_config(client);
    Ok(endpoint)
}

fn authenticated_node(connection: &Connection, pins: &Pins) -> Result<NodeId> {
    let handshake = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .context("missing forward TLS handshake data")?;
    ensure!(
        handshake.protocol.as_deref() == Some(ALPN),
        "forward ALPN mismatch"
    );
    let chain = connection
        .peer_identity()
        .and_then(|certs| certs.downcast::<Vec<CertificateDer<'static>>>().ok())
        .context("missing forward peer certificate chain")?;
    let leaf = chain
        .first()
        .context("missing forward peer leaf certificate")?;
    let digest = ring::digest::digest(&ring::digest::SHA256, leaf.as_ref());
    pins.get(digest.as_ref())
        .copied()
        .context("forward peer leaf certificate is not a remote static member")
}

async fn serve(
    endpoint: Endpoint,
    budget: Arc<ConnectionBudget>,
    pins: Arc<Pins>,
    handler: Arc<dyn ForwardHandler>,
    limits: Limits,
) {
    let mut connections = JoinSet::new();
    let inbound = Arc::new(Semaphore::new(limits.inflight));
    loop {
        tokio::select! {
            biased;
            joined = connections.join_next(), if !connections.is_empty() => log_task(joined),
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                if connections.len() >= limits.inflight {
                    incoming.refuse();
                    continue;
                }
                let deadline = Instant::now() + limits.connect;
                // Dropping an unaccepted Incoming refuses it without creating a connection task.
                match budget.begin(&endpoint, || Ok(incoming.accept()?)) {
                    Ok(connecting) => {
                        connections.spawn(serve_connection(connecting, deadline, pins.clone(), handler.clone(), inbound.clone(), limits));
                    }
                    Err(error) => tracing::debug!(%error, "forward connection refused"),
                }
            }
        }
    }
    // Endpoint close wakes both pending handshakes and accept_bi. Each connection joins its handlers.
    while !connections.is_empty() {
        log_task(connections.join_next().await);
    }
}

async fn serve_connection(
    connecting: Connecting,
    deadline: Instant,
    pins: Arc<Pins>,
    handler: Arc<dyn ForwardHandler>,
    inbound: Arc<Semaphore>,
    limits: Limits,
) -> Result<()> {
    let connection = timeout_at(deadline, connecting)
        .await
        .context("incoming forward handshake timed out")??;
    let source = authenticated_node(&connection, &pins)?;
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            joined = requests.join_next(), if !requests.is_empty() => log_task(joined),
            opened = connection.accept_bi() => {
                let Ok(pair) = opened else { break };
                let stream = Exchange::new(pair);
                let Ok(permit) = Arc::clone(&inbound).try_acquire_owned() else { continue };
                let deadline = Instant::now() + limits.rpc;
                let handler = handler.clone();
                requests.spawn(async move {
                    let _permit = permit;
                    timeout_at(deadline, handle_stream(stream, source, handler, limits.frame)).await.context("forward handler exchange timed out")?
                });
            }
        }
    }
    requests.shutdown().await;
    Ok(())
}

fn log_task(joined: Option<std::result::Result<Result<()>, JoinError>>) {
    match joined {
        Some(Err(error)) => tracing::warn!(%error, "forward task failed"),
        Some(Ok(Err(error))) => tracing::debug!(%error, "forward exchange ended"),
        _ => {}
    }
}

async fn handle_stream(
    mut stream: Exchange,
    source: NodeId,
    handler: Arc<dyn ForwardHandler>,
    limit: usize,
) -> Result<()> {
    let stopped = stream.send.stopped();
    tokio::select! {
        biased;
        _ = stopped => bail!("forward requester abandoned its response"),
        result = async {
            let publish: ForwardPublish = stream.read(limit).await?;
            let id = publish.message_id;
            let ack = handler.handle(source, publish).await;
            check_correlation(&id, &ack.message_id)?;
            stream.write(&ack, limit).await?;
            stream.complete = true;
            Ok(())
        } => result,
    }
}

fn check_correlation(sent: &[u8; 16], acknowledged: &[u8; 16]) -> Result<()> {
    ensure!(sent == acknowledged, "forward ack message_id mismatch");
    Ok(())
}

// A FIN delimits each half after exactly one length-prefixed MessagePack frame. Quinn normally
// FINs a dropped SendStream; reset it instead on errors, timeout, task abort, or caller cancellation.
struct Exchange {
    send: SendStream,
    recv: RecvStream,
    complete: bool,
}

impl Exchange {
    fn new((send, recv): (SendStream, RecvStream)) -> Self {
        Self {
            send,
            recv,
            complete: false,
        }
    }

    async fn write<T: Serialize>(&mut self, value: &T, limit: usize) -> Result<()> {
        write_frame(&mut self.send, value, limit).await?;
        self.send.finish()?;
        Ok(())
    }

    async fn read<T: DeserializeOwned>(&mut self, limit: usize) -> Result<T> {
        let value = read_frame(&mut self.recv, limit).await?;
        ensure!(
            self.recv.read(&mut [0u8; 1]).await?.is_none(),
            "trailing data after forward frame"
        );
        Ok(value)
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.send.reset(ABORTED.into());
            let _ = self.recv.stop(ABORTED.into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

    #[test]
    fn ack_must_match_all_sixteen_bytes() {
        let sent = [42; 16];
        let mut wrong = sent;
        wrong[15] ^= 1;
        assert!(check_correlation(&sent, &sent).is_ok());
        assert!(check_correlation(&sent, &wrong).is_err());
    }

    // Exercise the real Quinn/rustls type erasure boundary, not a synthetic node ID claim.
    #[tokio::test]
    async fn authenticated_streams_use_remote_leaf_pins_and_enforce_frame_limit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut ca_params = CertificateParams::new(Vec::new())?;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate()?;
        let ca = ca_params.self_signed(&ca_key)?;
        let roots = dir.path().join("ca.pem");
        std::fs::write(&roots, ca.pem())?;
        let limits = Limits {
            inflight: 2,
            frame: 64,
            connect: Duration::from_secs(3),
            rpc: Duration::from_secs(3),
        };
        let node = |name: &str| -> Result<(Endpoint, [u8; 32])> {
            let key = KeyPair::generate()?;
            let cert = CertificateParams::new(vec!["127.0.0.1".to_owned()])?
                .signed_by(&key, &ca, &ca_key)?;
            let certfile = dir.path().join(format!("{name}.pem"));
            let keyfile = dir.path().join(format!("{name}.key"));
            std::fs::write(&certfile, cert.pem())?;
            std::fs::write(&keyfile, key.serialize_pem())?;
            let config = ClusterConfig {
                listen_addr: "127.0.0.1:0".parse()?,
                certfile: Some(certfile),
                keyfile: Some(keyfile),
                cacertfile: Some(roots.clone()),
                ..Default::default()
            };
            let digest = ring::digest::digest(&ring::digest::SHA256, cert.der());
            Ok((bind_endpoint(&config, limits)?, digest.as_ref().try_into()?))
        };
        let (a, pin_a) = node("a")?;
        let (b, pin_b) = node("b")?;
        timeout(Duration::from_secs(5), async {
            let connect = a.connect(b.local_addr()?, "127.0.0.1")?;
            let (dialed, accepted) =
                tokio::try_join!(async { Ok::<_, anyhow::Error>(connect.await?) }, async {
                    Ok(b.accept().await.context("endpoint closed")?.await?)
                },)?;
            let only_a = Pins::from([(pin_a, NodeId::new(1))]);
            let only_b = Pins::from([(pin_b, NodeId::new(2))]);
            assert_eq!(authenticated_node(&accepted, &only_a)?, NodeId::new(1));
            assert_eq!(authenticated_node(&dialed, &only_b)?, NodeId::new(2));
            assert!(authenticated_node(&accepted, &only_b).is_err());
            assert!(authenticated_node(&dialed, &only_a).is_err());

            let mut sender = Exchange::new(dialed.open_bi().await?);
            sender.write(&[7u8; 16], limits.frame).await?;
            let mut receiver = Exchange::new(accepted.accept_bi().await?);
            assert_eq!(receiver.read::<[u8; 16]>(limits.frame).await?, [7; 16]);
            assert!(receiver.write(&[9u8; 16], 4).await.is_err());
            drop(receiver); // reset this exchange, not the pooled connection
            assert!(sender.read::<[u8; 16]>(limits.frame).await.is_err());
            let mut next = Exchange::new(dialed.open_bi().await?);
            next.write(&42u8, limits.frame).await?;
            let mut reply = Exchange::new(accepted.accept_bi().await?);
            let value: u8 = reply.read(limits.frame).await?;
            reply.write(&value, limits.frame).await?;
            reply.complete = true;
            assert_eq!(next.read::<u8>(limits.frame).await?, 42);
            next.complete = true;
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        a.close(0u32.into(), b"test done");
        b.close(0u32.into(), b"test done");
        tokio::join!(a.wait_idle(), b.wait_idle());
        Ok(())
    }
}
