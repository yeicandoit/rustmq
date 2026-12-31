use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    fs::File,
    io::{self, BufReader},
    sync::Arc,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use openraft::{
    error::{InstallSnapshotError, RPCError, RaftError, RemoteError, Unreachable},
    network::{RPCOption, RaftNetwork, RaftNetworkFactory},
    raft::{
        AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest,
        InstallSnapshotResponse, VoteRequest, VoteResponse,
    },
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{watch, Mutex, OwnedSemaphorePermit, Semaphore},
    task::{JoinHandle, JoinSet},
    time::{sleep, timeout, timeout_at, Instant},
};
use tokio_rustls::{
    client::TlsStream as ClientTlsStream,
    rustls::{
        pki_types::ServerName, server::WebPkiClientVerifier, ClientConfig, RootCertStore,
        ServerConfig,
    },
    TlsAcceptor, TlsConnector,
};

use crate::config::ClusterConfig;

use super::{
    MetadataNode, MetadataRaft, MetadataRaftConfig, MetadataRequest, MetadataResponse, NodeId,
};

mod migration;
pub use migration::{MigrationFuture, MigrationPush, MigrationReceiver, MigrationSession};

pub const CLUSTER_RPC_PROTOCOL_MIN: u16 = 1;
pub const CLUSTER_RPC_PROTOCOL_MAX: u16 = 6;
const CLUSTER_RPC_ALPN: &[u8] = b"rustmq-cluster/1";
const HANDSHAKE_FRAME_LIMIT: usize = 64 * 1024;

#[derive(Clone, Copy, Debug)]
struct StaticPeer {
    address: std::net::SocketAddr,
    certificate_sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
enum ConnectionMode {
    #[default]
    Rpc,
    MigrationPush,
}
impl ConnectionMode {
    fn is_rpc(&self) -> bool {
        *self == Self::Rpc
    }
    fn min_version(self) -> u16 {
        match self {
            Self::Rpc => CLUSTER_RPC_PROTOCOL_MIN,
            Self::MigrationPush => 6,
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
struct ProtocolHello {
    min_version: u16,
    max_version: u16,
    node_id: NodeId,
    #[serde(default, skip_serializing_if = "ConnectionMode::is_rpc")]
    mode: ConnectionMode,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ProtocolWelcome {
    selected_version: u16,
    node_id: NodeId,
}

#[derive(Debug, Deserialize, Serialize)]
enum RpcRequest {
    AppendEntries(AppendEntriesRequest<MetadataRaftConfig>),
    InstallSnapshot(InstallSnapshotRequest<MetadataRaftConfig>),
    Vote(VoteRequest<NodeId>),
    Proposal(MetadataRequest),
    /// Obtain a quorum-confirmed commit index, without appending a metadata entry.
    ReadBarrier,
    WitnessPrefix(openraft::LogId<NodeId>),
    ConfirmSeal {
        partition_id: u32,
        migration_id: u64,
    },
    ConfirmRemoval {
        node_id: NodeId,
        generation: u64,
    },
    WitnessPartitionPrefix(openraft::LogId<NodeId>),
}

#[derive(Debug, Deserialize, Serialize)]
enum RpcResponse {
    AppendEntries(Result<AppendEntriesResponse<NodeId>, RaftError<NodeId>>),
    InstallSnapshot(
        Result<InstallSnapshotResponse<NodeId>, RaftError<NodeId, InstallSnapshotError>>,
    ),
    Vote(Result<VoteResponse<NodeId>, RaftError<NodeId>>),
    Proposal(Result<MetadataResponse, String>),
    ProtocolError(String),
    ReadBarrier(Result<u64, String>),
    WitnessPrefix(bool),
    ConfirmSeal(bool),
    ConfirmRemoval(bool),
    WitnessPartitionPrefix(bool),
}

#[derive(Clone)]
pub struct ClusterNetworkFactory {
    client: Arc<ClusterRpcClient>,
}

impl fmt::Debug for ClusterNetworkFactory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClusterNetworkFactory")
            .field("node_id", &self.client.node_id)
            .field("peers", &self.client.peers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl ClusterNetworkFactory {
    pub fn new(config: &ClusterConfig) -> Result<Self> {
        config.validate()?;
        verify_local_certificate(config)?;
        let connector = load_tls_connector(config)?;
        let peers = config
            .initial_members
            .iter()
            .map(|member| {
                Ok((
                    NodeId::new(member.node_id),
                    StaticPeer {
                        address: member.rpc_addr,
                        certificate_sha256: member.certificate_fingerprint()?,
                    },
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let connections = peers
            .keys()
            .copied()
            .filter(|id| *id != NodeId::new(config.node_id))
            .map(|id| (id, Arc::new(Mutex::new(None))))
            .collect();
        Ok(Self {
            client: Arc::new(ClusterRpcClient {
                node_id: NodeId::new(config.node_id),
                peers,
                connector,
                connections,
                connect_timeout: Duration::from_millis(config.connect_timeout_ms),
                rpc_timeout: Duration::from_millis(config.rpc_timeout_ms),
                retry_backoff_min: Duration::from_millis(config.retry_backoff_min_ms),
                retry_backoff_max: Duration::from_millis(config.retry_backoff_max_ms),
                frame_limit: config.max_rpc_frame_bytes,
                concurrency: Arc::new(Semaphore::new(config.max_inflight_rpcs)),
            }),
        })
    }

    pub(crate) async fn confirm_removal(
        &self,
        owner: NodeId,
        node_id: NodeId,
        generation: u64,
    ) -> Result<()> {
        // Followers may not yet have applied the leader's prepare. Only a matching
        // applied intent is positive evidence. Keep all attempts under one deadline.
        timeout(self.client.rpc_timeout, async {
            loop {
                match self
                    .client
                    .request(
                        owner,
                        RpcRequest::ConfirmRemoval {
                            node_id,
                            generation,
                        },
                    )
                    .await?
                {
                    RpcResponse::ConfirmRemoval(true) => return Ok(()),
                    RpcResponse::ConfirmRemoval(false) => {
                        sleep(self.client.retry_backoff_min).await
                    }
                    other => bail!("unexpected revocation confirmation: {}", other.kind()),
                }
            }
        })
        .await
        .context("timed out waiting for committed revocation")?
    }
    pub(crate) async fn confirm_seal(
        &self,
        owner: NodeId,
        partition_id: u32,
        migration_id: u64,
    ) -> Result<bool> {
        match self
            .client
            .request(
                owner,
                RpcRequest::ConfirmSeal {
                    partition_id,
                    migration_id,
                },
            )
            .await?
        {
            RpcResponse::ConfirmSeal(sealed) => Ok(sealed),
            other => bail!(
                "source owner did not confirm migration seal: {}",
                other.kind()
            ),
        }
    }
    pub(crate) async fn witness_prefix(
        &self,
        target: NodeId,
        prefix: openraft::LogId<NodeId>,
        partition_witnesses: bool,
    ) -> bool {
        if partition_witnesses {
            return matches!(
                self.client
                    .request(target, RpcRequest::WitnessPartitionPrefix(prefix))
                    .await,
                Ok(RpcResponse::WitnessPartitionPrefix(true))
            );
        }
        matches!(
            self.client
                .request(target, RpcRequest::WitnessPrefix(prefix))
                .await,
            Ok(RpcResponse::WitnessPrefix(true))
        )
    }
    pub(crate) async fn read_barrier(&self, target: NodeId) -> Result<u64> {
        match self.client.request(target, RpcRequest::ReadBarrier).await? {
            RpcResponse::ReadBarrier(Ok(index)) => Ok(index),
            RpcResponse::ReadBarrier(Err(error)) => bail!("remote read barrier failed: {error}"),
            other => bail!("unexpected read barrier reply: {}", other.kind()),
        }
    }

    pub async fn proposal(
        &self,
        target: NodeId,
        request: MetadataRequest,
    ) -> Result<MetadataResponse> {
        match self
            .client
            .request(target, RpcRequest::Proposal(request))
            .await?
        {
            RpcResponse::Proposal(Ok(response)) => Ok(response),
            RpcResponse::Proposal(Err(error)) | RpcResponse::ProtocolError(error) => {
                bail!("remote metadata proposal failed: {error}")
            }
            response => bail!("unexpected cluster RPC response: {}", response.kind()),
        }
    }
}

impl RaftNetworkFactory<MetadataRaftConfig> for ClusterNetworkFactory {
    type Network = ClusterNetwork;

    async fn new_client(&mut self, target: NodeId, node: &MetadataNode) -> Self::Network {
        ClusterNetwork {
            target,
            advertised_addr: node.rpc_addr,
            client: Arc::clone(&self.client),
        }
    }
}

pub struct ClusterNetwork {
    target: NodeId,
    advertised_addr: Option<std::net::SocketAddr>,
    client: Arc<ClusterRpcClient>,
}

impl fmt::Debug for ClusterNetwork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClusterNetwork")
            .field("target", &self.target)
            .field("advertised_addr", &self.advertised_addr)
            .finish()
    }
}

impl RaftNetwork<MetadataRaftConfig> for ClusterNetwork {
    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<MetadataRaftConfig>,
        _option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, MetadataNode, RaftError<NodeId>>>
    {
        self.verify_advertised_addr()?;
        match self
            .client
            .request(self.target, RpcRequest::AppendEntries(rpc))
            .await
            .map_err(|error| unreachable_rpc(&error))?
        {
            RpcResponse::AppendEntries(Ok(response)) => Ok(response),
            RpcResponse::AppendEntries(Err(error)) => {
                Err(RemoteError::new(self.target, error).into())
            }
            response => Err(protocol_rpc_error(self.target, response.kind())),
        }
    }

    async fn install_snapshot(
        &mut self,
        rpc: InstallSnapshotRequest<MetadataRaftConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, MetadataNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        self.verify_advertised_addr()?;
        match self
            .client
            .request(self.target, RpcRequest::InstallSnapshot(rpc))
            .await
            .map_err(|error| unreachable_rpc(&error))?
        {
            RpcResponse::InstallSnapshot(Ok(response)) => Ok(response),
            RpcResponse::InstallSnapshot(Err(error)) => {
                Err(RemoteError::new(self.target, error).into())
            }
            response => Err(protocol_rpc_error(self.target, response.kind())),
        }
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        _option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, MetadataNode, RaftError<NodeId>>> {
        self.verify_advertised_addr()?;
        match self
            .client
            .request(self.target, RpcRequest::Vote(rpc))
            .await
            .map_err(|error| unreachable_rpc(&error))?
        {
            RpcResponse::Vote(Ok(response)) => Ok(response),
            RpcResponse::Vote(Err(error)) => Err(RemoteError::new(self.target, error).into()),
            response => Err(protocol_rpc_error(self.target, response.kind())),
        }
    }
}

impl ClusterNetwork {
    fn verify_advertised_addr<E>(&self) -> Result<(), RPCError<NodeId, MetadataNode, E>>
    where
        E: Error,
    {
        let configured = self.client.peers.get(&self.target).map(|peer| peer.address);
        if configured.is_some() && configured == self.advertised_addr {
            return Ok(());
        }
        let error = io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "Raft node {} advertised address {:?} does not match static cluster address {:?}",
                self.target, self.advertised_addr, configured
            ),
        );
        Err(Unreachable::new(&error).into())
    }
}

type VersionedStream = (ClientTlsStream<TcpStream>, u16);
struct ClusterRpcClient {
    node_id: NodeId,
    peers: BTreeMap<NodeId, StaticPeer>,
    connector: TlsConnector,
    connections: BTreeMap<NodeId, Arc<Mutex<Option<VersionedStream>>>>,
    connect_timeout: Duration,
    rpc_timeout: Duration,
    retry_backoff_min: Duration,
    retry_backoff_max: Duration,
    frame_limit: usize,
    concurrency: Arc<Semaphore>,
}

impl ClusterRpcClient {
    async fn request(&self, target: NodeId, request: RpcRequest) -> Result<RpcResponse> {
        if target == self.node_id {
            bail!("cluster RPC target must not be the local node");
        }
        let peer = self
            .peers
            .get(&target)
            .copied()
            .with_context(|| format!("cluster RPC target {target} is not a static member"))?;
        let connection = self
            .connections
            .get(&target)
            .cloned()
            .with_context(|| format!("cluster RPC target {target} has no connection slot"))?;
        let deadline = Instant::now() + self.rpc_timeout;
        let _permit = self.acquire(deadline).await?;
        let mut backoff = self.retry_backoff_min;

        loop {
            let attempt = async {
                let mut guard = connection.lock().await;
                // Take the stream out until a full reply has been consumed. A cancelled
                // barrier (or any other RPC) must not leave a half-read reply in the pool.
                let (mut stream, version) = match guard.take() {
                    Some(stream) => stream,
                    None => self.connect(target, peer, ConnectionMode::Rpc).await?,
                };
                if version < 5 && matches!(&request, RpcRequest::WitnessPartitionPrefix(_)) {
                    *guard = Some((stream, version));
                    return Ok(RpcResponse::WitnessPartitionPrefix(false));
                }
                if version < 4 && matches!(&request, RpcRequest::ConfirmRemoval { .. }) {
                    *guard = Some((stream, version));
                    return Ok(RpcResponse::ProtocolError(
                        "confirm removal requires cluster RPC v4".into(),
                    ));
                }
                if version < 3 && matches!(&request, RpcRequest::ConfirmSeal { .. }) {
                    *guard = Some((stream, version));
                    return Ok(RpcResponse::ProtocolError(
                        "confirm seal requires cluster RPC v3".into(),
                    ));
                }
                if version < 2 && matches!(&request, RpcRequest::WitnessPrefix(_)) {
                    *guard = Some((stream, version));
                    return Ok(RpcResponse::WitnessPrefix(false));
                }
                write_frame(&mut stream, &request, self.frame_limit).await?;
                let response = read_frame(&mut stream, self.frame_limit).await?;
                *guard = Some((stream, version));
                Ok::<_, anyhow::Error>(response)
            };

            match timeout_at(deadline, attempt).await {
                Ok(Ok(response)) => return Ok(response),
                Ok(Err(error)) if Instant::now() < deadline => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    sleep(backoff.min(remaining)).await;
                    backoff = backoff.saturating_mul(2).min(self.retry_backoff_max);
                    tracing::debug!(target = %target, %error, "retrying cluster RPC transport");
                }
                Ok(Err(error)) => return Err(error),
                Err(_) => bail!("cluster RPC to node {target} timed out"),
            }
        }
    }

    async fn acquire(&self, deadline: Instant) -> Result<OwnedSemaphorePermit> {
        timeout_at(deadline, Arc::clone(&self.concurrency).acquire_owned())
            .await
            .context("timed out waiting for cluster RPC concurrency permit")?
            .context("cluster RPC concurrency limiter closed")
    }

    async fn connect(
        &self,
        target: NodeId,
        peer: StaticPeer,
        mode: ConnectionMode,
    ) -> Result<VersionedStream> {
        let address = peer.address;
        let tcp = timeout(self.connect_timeout, TcpStream::connect(address))
            .await
            .with_context(|| format!("timed out connecting to cluster node {target}"))?
            .with_context(|| format!("connect to cluster node {target} at {address}"))?;
        tcp.set_nodelay(true)
            .with_context(|| format!("enable TCP_NODELAY for cluster node {target}"))?;
        let server_name = ServerName::IpAddress(address.ip().into());
        let mut tls = timeout(
            self.connect_timeout,
            self.connector.connect(server_name, tcp),
        )
        .await
        .with_context(|| format!("timed out authenticating cluster node {target}"))?
        .with_context(|| format!("authenticate cluster node {target}"))?;
        verify_peer_certificate(
            tls.get_ref().1.peer_certificates(),
            peer.certificate_sha256,
            target,
        )?;
        write_frame(
            &mut tls,
            &ProtocolHello {
                mode,
                min_version: mode.min_version(),
                max_version: CLUSTER_RPC_PROTOCOL_MAX,
                node_id: self.node_id,
            },
            HANDSHAKE_FRAME_LIMIT,
        )
        .await
        .context("send cluster protocol hello")?;
        let welcome: ProtocolWelcome = read_frame(&mut tls, HANDSHAKE_FRAME_LIMIT)
            .await
            .context("read cluster protocol welcome")?;
        if welcome.node_id != target {
            bail!(
                "cluster endpoint at {address} identified as node {}, expected {target}",
                welcome.node_id
            );
        }
        if !(mode.min_version()..=CLUSTER_RPC_PROTOCOL_MAX).contains(&welcome.selected_version) {
            bail!(
                "cluster node {target} selected unsupported protocol version {}",
                welcome.selected_version
            );
        }
        Ok((tls, welcome.selected_version))
    }
}

pub struct ClusterRpcServer {
    local_addr: std::net::SocketAddr,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl fmt::Debug for ClusterRpcServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClusterRpcServer")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl ClusterRpcServer {
    #[must_use]
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(self) -> Result<()> {
        let _ = self.shutdown.send(true);
        self.task.await.context("join cluster RPC server task")?
    }
}

pub async fn spawn_cluster_rpc_server(
    config: &ClusterConfig,
    raft: MetadataRaft,
) -> Result<ClusterRpcServer> {
    spawn_rpc_with_migration_receiver(config, raft, None, None).await
}
pub(super) async fn spawn_rpc_with_migration_receiver(
    config: &ClusterConfig,
    raft: MetadataRaft,
    group: Option<Arc<super::MetadataGroup<super::RocksStateMachine>>>,
    receiver: Option<Arc<dyn MigrationReceiver>>,
) -> Result<ClusterRpcServer> {
    config.validate()?;
    let acceptor = load_tls_acceptor(config)?;
    let listener = TcpListener::bind(config.listen_addr)
        .await
        .with_context(|| format!("bind cluster RPC listener {}", config.listen_addr))?;
    let local_addr = listener
        .local_addr()
        .context("read cluster RPC listener address")?;
    let local_node_id = NodeId::new(config.node_id);
    let members = config
        .initial_members
        .iter()
        .map(|member| {
            Ok((
                NodeId::new(member.node_id),
                member.certificate_fingerprint()?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let frame_limit = config.max_rpc_frame_bytes;
    let handshake_limit = Arc::new(Semaphore::new(config.max_inflight_rpcs));
    let server = Arc::new(ServerContext {
        acceptor,
        local_node_id,
        members,
        raft,
        frame_limit,
        group,
        receiver,
        budget: Duration::from_millis(config.rpc_timeout_ms),
        rpc_limit: Semaphore::new(config.max_inflight_rpcs),
        push_limit: Semaphore::new(config.max_inflight_rpcs),
    });
    let (shutdown, mut shutdown_rx) = watch::channel(false);

    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (stream, peer_addr) = accepted.context("accept cluster RPC connection")?;
                    let permit = match Arc::clone(&handshake_limit).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            tracing::warn!(%peer_addr, "rejecting cluster RPC connection at concurrency limit");
                            continue;
                        }
                    };
                    let server = server.clone();
                    connections.spawn(async move {
                        if let Err(error) = serve_connection(stream, &server, permit).await {
                            tracing::debug!(%peer_addr, %error, "cluster RPC connection closed");
                        }
                    });
                }
                joined = connections.join_next(), if !connections.is_empty() => {
                    if let Some(Err(error)) = joined {
                        tracing::warn!(%error, "cluster RPC connection task failed");
                    }
                }
            }
        }
        connections.abort_all();
        while connections.join_next().await.is_some() {}
        Ok(())
    });

    Ok(ClusterRpcServer {
        local_addr,
        shutdown,
        task,
    })
}

struct ServerContext {
    acceptor: TlsAcceptor,
    local_node_id: NodeId,
    members: BTreeMap<NodeId, [u8; 32]>,
    raft: MetadataRaft,
    frame_limit: usize,
    group: Option<Arc<super::MetadataGroup<super::RocksStateMachine>>>,
    receiver: Option<Arc<dyn MigrationReceiver>>,
    budget: Duration,
    rpc_limit: Semaphore,
    push_limit: Semaphore,
}
async fn authenticated_hello(
    stream: TcpStream,
    server: &ServerContext,
) -> Result<(tokio_rustls::server::TlsStream<TcpStream>, ProtocolHello)> {
    let local_node_id = server.local_node_id;
    stream
        .set_nodelay(true)
        .context("enable cluster TCP_NODELAY")?;
    let mut tls = server
        .acceptor
        .accept(stream)
        .await
        .context("authenticate cluster RPC client")?;
    let peer_certificates = tls
        .get_ref()
        .1
        .peer_certificates()
        .context("cluster RPC client did not present a certificate")?;
    let peer_certificate = peer_certificates
        .first()
        .context("cluster RPC client certificate chain is empty")?
        .as_ref()
        .to_vec();
    let hello: ProtocolHello = read_frame(&mut tls, HANDSHAKE_FRAME_LIMIT)
        .await
        .context("read cluster protocol hello")?;
    if hello.node_id == local_node_id {
        bail!("cluster RPC client must not claim local node ID {local_node_id}");
    }
    let expected_fingerprint = server
        .members
        .get(&hello.node_id)
        .copied()
        .with_context(|| {
            format!(
                "cluster RPC client node {} is not an allowed peer",
                hello.node_id
            )
        })?;
    verify_certificate_bytes(&peer_certificate, expected_fingerprint, hello.node_id)?;
    Ok((tls, hello))
}
async fn serve_connection(
    stream: TcpStream,
    server: &ServerContext,
    handshake: OwnedSemaphorePermit,
) -> Result<()> {
    let (mut tls, hello) = timeout(server.budget, authenticated_hello(stream, server))
        .await
        .context("cluster hello timed out")??;
    let selected_version = negotiate_version(
        hello.min_version.max(hello.mode.min_version()),
        hello.max_version,
    )?;
    // Never wait for a class slot while holding a handshake or Raft slot.
    let _permit = match hello.mode {
        ConnectionMode::Rpc => &server.rpc_limit,
        ConnectionMode::MigrationPush => &server.push_limit,
    }
    .try_acquire()
    .context("cluster connection limit reached")?;
    drop(handshake);
    let local_node_id = server.local_node_id;
    let frame_limit = server.frame_limit;

    timeout(
        server.budget,
        write_frame(
            &mut tls,
            &ProtocolWelcome {
                selected_version,
                node_id: local_node_id,
            },
            HANDSHAKE_FRAME_LIMIT,
        ),
    )
    .await
    .context("cluster welcome timed out")?
    .context("write cluster protocol welcome")?;
    if hello.mode == ConnectionMode::MigrationPush {
        return migration::receive(
            &mut tls,
            hello.node_id,
            local_node_id,
            server.receiver.as_deref(),
            server.budget,
        )
        .await;
    }

    loop {
        let request = match read_frame(&mut tls, frame_limit).await {
            Ok(request) => request,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(error) => return Err(error).context("read cluster RPC request"),
        };
        let response = if selected_version < 5
            && matches!(&request, RpcRequest::WitnessPartitionPrefix(_))
        {
            RpcResponse::ProtocolError("partition witnesses require cluster RPC v5".into())
        } else if selected_version < 4 && matches!(&request, RpcRequest::ConfirmRemoval { .. }) {
            RpcResponse::ProtocolError("confirm removal requires cluster RPC v4".into())
        } else if selected_version < 3 && matches!(&request, RpcRequest::ConfirmSeal { .. }) {
            RpcResponse::ProtocolError("confirm seal requires cluster RPC v3".into())
        } else if selected_version < 2 && matches!(&request, RpcRequest::WitnessPrefix(_)) {
            RpcResponse::ProtocolError("witness requires cluster RPC v2".into())
        } else {
            dispatch_request(&server.raft, server.group.as_deref(), request).await
        };
        write_frame(&mut tls, &response, frame_limit)
            .await
            .context("write cluster RPC response")?;
    }
}

async fn dispatch_request(
    raft: &MetadataRaft,
    group: Option<&super::MetadataGroup<super::RocksStateMachine>>,
    request: RpcRequest,
) -> RpcResponse {
    match request {
        RpcRequest::AppendEntries(request) => {
            RpcResponse::AppendEntries(raft.append_entries(request).await)
        }
        RpcRequest::InstallSnapshot(request) => {
            RpcResponse::InstallSnapshot(raft.install_snapshot(request).await)
        }
        RpcRequest::Vote(request) => RpcResponse::Vote(raft.vote(request).await),
        RpcRequest::WitnessPartitionPrefix(prefix) => {
            RpcResponse::WitnessPartitionPrefix(match group {
                Some(g) => confirm_prefix(raft, g.state_machine(), prefix, true).await,
                None => false,
            })
        }
        RpcRequest::WitnessPrefix(prefix) => {
            let confirmed = match group {
                Some(group) => confirm_prefix(raft, group.state_machine(), prefix, false).await,
                _ => false,
            };
            RpcResponse::WitnessPrefix(confirmed)
        }
        RpcRequest::ReadBarrier => {
            RpcResponse::ReadBarrier(quorum_index(raft).await.map_err(|e| e.to_string()))
        }
        RpcRequest::ConfirmSeal {
            partition_id,
            migration_id,
        } => RpcResponse::ConfirmSeal(match group {
            Some(g) => g
                .confirms_seal(partition_id, migration_id)
                .await
                .unwrap_or(false),
            None => false,
        }),
        RpcRequest::ConfirmRemoval {
            node_id,
            generation,
        } => RpcResponse::ConfirmRemoval(match group {
            Some(g) => g
                .confirms_removal(node_id, generation)
                .await
                .unwrap_or(false),
            None => false,
        }),
        RpcRequest::Proposal(request)
            if matches!(
                request.command,
                super::MetadataCommand::V5BeginRemoval { .. }
            ) =>
        {
            RpcResponse::Proposal(Err("member revocation requires remove_node".into()))
        }
        RpcRequest::Proposal(request) => RpcResponse::Proposal(match group {
            Some(g) => g.write(request).await.map_err(|e| e.to_string()),
            // Metadata-only servers have no source proof provider. Normalization
            // removes caller-supplied proofs; a fresh cutover will fail closed.
            None => raft
                .client_write(request.into_proposal())
                .await
                .map(|r| r.data)
                .map_err(|e| e.to_string()),
        }),
    }
}

pub(crate) async fn confirm_prefix(
    raft: &MetadataRaft,
    state: &super::RocksStateMachine,
    prefix: openraft::LogId<NodeId>,
    partition_witnesses: bool,
) -> bool {
    if !matches!(state.witness_prefix(prefix).await, Ok(true)) {
        return false;
    }
    // Sample the core *after* storage. A newer leader can replace a conflicting
    // log suffix during snapshot installation, but cannot restore an older vote.
    raft.with_raft_state(move |s| {
        if partition_witnesses {
            // Equal committed LogIds bind the entire applied assignment and membership.
            // A failed election need not invalidate this partition's authority.
            return s.committed == Some(prefix)
                && s.membership_state
                    .effective()
                    .membership()
                    .get_joint_config()
                    .len()
                    == 1;
        }
        let vote = *s.vote_ref();
        s.committed == Some(prefix)
            && vote.is_committed()
            && openraft::CommittedLeaderId::from(vote) == prefix.leader_id
    })
    .await
    .unwrap_or(false)
}
pub(crate) async fn quorum_index(raft: &MetadataRaft) -> Result<u64> {
    let (read, _) = raft.get_read_log_id().await?;
    Ok(read
        .context("metadata group has no committed read index")?
        .index)
}

fn negotiate_version(peer_min: u16, peer_max: u16) -> Result<u16> {
    if peer_min > peer_max {
        bail!("cluster protocol version range is invalid: {peer_min}..={peer_max}");
    }
    let selected = peer_max.min(CLUSTER_RPC_PROTOCOL_MAX);
    if selected < peer_min || selected < CLUSTER_RPC_PROTOCOL_MIN {
        bail!(
            "cluster protocol versions do not overlap: peer={peer_min}..={peer_max}, local={}..={}",
            CLUSTER_RPC_PROTOCOL_MIN,
            CLUSTER_RPC_PROTOCOL_MAX
        );
    }
    Ok(selected)
}

// Enforce the wire limit during serialization, before buffering an oversized publish.
struct FrameBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl io::Write for FrameBuffer {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cluster frame exceeds limit",
            ));
        }
        self.bytes
            .try_reserve(bytes.len())
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) async fn write_frame<W, T>(writer: &mut W, value: &T, limit: usize) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut buffer = FrameBuffer {
        bytes: Vec::new(),
        limit: limit.min(u32::MAX as usize),
    };
    rmp_serde::encode::write_named(&mut buffer, value)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let body = buffer.bytes;
    if body.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty cluster frame",
        ));
    }
    writer.write_u32(body.len() as u32).await?;
    writer.write_all(&body).await?;
    writer.flush().await
}

pub(super) async fn read_frame<R, T>(reader: &mut R, limit: usize) -> io::Result<T>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let length = reader.read_u32().await? as usize;
    if length == 0 || length > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("cluster RPC frame size {length} exceeds limit {limit}"),
        ));
    }
    let mut body = vec![0_u8; length];
    reader.read_exact(&mut body).await?;
    let mut decoder = rmp_serde::Deserializer::new(io::Cursor::new(body));
    let value = T::deserialize(&mut decoder)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    if decoder.position() != length as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing bytes in cluster frame",
        ));
    }
    Ok(value)
}

fn load_tls_acceptor(config: &ClusterConfig) -> Result<TlsAcceptor> {
    Ok(TlsAcceptor::from(Arc::new(cluster_server_tls(
        config,
        CLUSTER_RPC_ALPN,
    )?)))
}

pub(super) fn cluster_server_tls(config: &ClusterConfig, alpn: &[u8]) -> Result<ServerConfig> {
    let certificates = load_certificates(
        config
            .certfile
            .as_ref()
            .context("cluster certfile is required")?,
        "cluster node certificate",
    )?;
    let private_key = load_private_key(
        config
            .keyfile
            .as_ref()
            .context("cluster keyfile is required")?,
        "cluster node private key",
    )?;
    let roots = load_root_store(
        config
            .cacertfile
            .as_ref()
            .context("cluster cacertfile is required")?,
        "cluster CA",
    )?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .context("configure cluster client certificate verification")?;
    let mut tls = ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, private_key)
        .context("configure cluster server certificate and private key")?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    Ok(tls)
}

fn load_tls_connector(config: &ClusterConfig) -> Result<TlsConnector> {
    Ok(TlsConnector::from(Arc::new(cluster_client_tls(
        config,
        CLUSTER_RPC_ALPN,
    )?)))
}

pub(super) fn cluster_client_tls(config: &ClusterConfig, alpn: &[u8]) -> Result<ClientConfig> {
    let certificates = load_certificates(
        config
            .certfile
            .as_ref()
            .context("cluster certfile is required")?,
        "cluster node certificate",
    )?;
    let private_key = load_private_key(
        config
            .keyfile
            .as_ref()
            .context("cluster keyfile is required")?,
        "cluster node private key",
    )?;
    let roots = load_root_store(
        config
            .cacertfile
            .as_ref()
            .context("cluster cacertfile is required")?,
        "cluster CA",
    )?;
    let mut tls = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(certificates, private_key)
        .context("configure cluster client certificate and private key")?;
    tls.alpn_protocols = vec![alpn.to_vec()];
    Ok(tls)
}

fn load_certificates(
    path: &std::path::Path,
    label: &str,
) -> Result<Vec<tokio_rustls::rustls::pki_types::CertificateDer<'static>>> {
    let mut reader = BufReader::new(
        File::open(path).with_context(|| format!("open {label} {}", path.display()))?,
    );
    let certificates = rustls_pemfile::certs(&mut reader)
        .collect::<io::Result<Vec<_>>>()
        .with_context(|| format!("read {label}"))?;
    if certificates.is_empty() {
        bail!("{label} file contains no certificates");
    }
    Ok(certificates)
}

fn load_private_key(
    path: &std::path::Path,
    label: &str,
) -> Result<tokio_rustls::rustls::pki_types::PrivateKeyDer<'static>> {
    let mut reader = BufReader::new(
        File::open(path).with_context(|| format!("open {label} {}", path.display()))?,
    );
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("read {label}"))?
        .with_context(|| format!("{label} file contains no private key"))
}

fn load_root_store(path: &std::path::Path, label: &str) -> Result<RootCertStore> {
    let mut reader = BufReader::new(
        File::open(path).with_context(|| format!("open {label} {}", path.display()))?,
    );
    let mut roots = RootCertStore::empty();
    for certificate in rustls_pemfile::certs(&mut reader) {
        roots
            .add(certificate.with_context(|| format!("read {label} certificate"))?)
            .with_context(|| format!("add {label} certificate"))?;
    }
    if roots.is_empty() {
        bail!("{label} file contains no certificates");
    }
    Ok(roots)
}

pub(super) fn verify_local_certificate(config: &ClusterConfig) -> Result<()> {
    let local = config
        .initial_members
        .iter()
        .find(|member| member.node_id == config.node_id)
        .context("local node is absent from static cluster membership")?;
    let certificates = load_certificates(
        config
            .certfile
            .as_ref()
            .context("cluster certfile is required")?,
        "cluster node certificate",
    )?;
    verify_certificate_bytes(
        certificates
            .first()
            .context("cluster node certificate chain is empty")?
            .as_ref(),
        local.certificate_fingerprint()?,
        NodeId::new(config.node_id),
    )
    .context("verify local cluster certificate identity")
}

fn verify_peer_certificate(
    certificates: Option<&[tokio_rustls::rustls::pki_types::CertificateDer<'static>]>,
    expected: [u8; 32],
    node_id: NodeId,
) -> Result<()> {
    let certificate = certificates
        .and_then(|certificates| certificates.first())
        .with_context(|| format!("cluster node {node_id} did not present a leaf certificate"))?;
    verify_certificate_bytes(certificate.as_ref(), expected, node_id)
}

fn verify_certificate_bytes(certificate: &[u8], expected: [u8; 32], node_id: NodeId) -> Result<()> {
    let actual = ring::digest::digest(&ring::digest::SHA256, certificate);
    if actual.as_ref().ct_eq(&expected).unwrap_u8() != 1 {
        bail!("cluster node {node_id} certificate fingerprint does not match static membership");
    }
    Ok(())
}

fn unreachable_rpc<E>(error: impl fmt::Display) -> RPCError<NodeId, MetadataNode, E>
where
    E: Error,
{
    let error = io::Error::new(io::ErrorKind::NotConnected, error.to_string());
    Unreachable::new(&error).into()
}

fn protocol_rpc_error<E>(
    target: NodeId,
    response_kind: &'static str,
) -> RPCError<NodeId, MetadataNode, E>
where
    E: Error,
{
    let error = io::Error::new(
        io::ErrorKind::InvalidData,
        format!("cluster node {target} returned unexpected {response_kind} response"),
    );
    Unreachable::new(&error).into()
}

impl RpcResponse {
    fn kind(&self) -> &'static str {
        match self {
            Self::AppendEntries(_) => "append_entries",
            Self::InstallSnapshot(_) => "install_snapshot",
            Self::Vote(_) => "vote",
            Self::Proposal(_) => "proposal",
            Self::ConfirmRemoval(_) => "confirm_removal",
            Self::ConfirmSeal(_) => "confirm_seal",
            Self::WitnessPartitionPrefix(_) => "witness_partition_prefix",
            Self::WitnessPrefix(_) => "witness_prefix",
            Self::ReadBarrier(_) => "read_barrier",
            Self::ProtocolError(_) => "protocol_error",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_negotiation_selects_the_highest_common_version() {
        assert_eq!(negotiate_version(1, 1).expect("compatible version"), 1);
        assert_eq!(negotiate_version(1, 2).unwrap(), 2);
        assert_eq!(negotiate_version(1, 3).unwrap(), 3);
        assert_eq!(negotiate_version(1, 4).unwrap(), 4);
        assert_eq!(negotiate_version(1, 5).unwrap(), 5);
        assert_eq!(negotiate_version(6, 7).unwrap(), 6);
        assert!(negotiate_version(7, 7).is_err());
        assert!(negotiate_version(2, 1).is_err());
    }

    #[tokio::test]
    async fn frame_codec_round_trips_and_rejects_oversized_frames() {
        let (mut writer, mut reader) = tokio::io::duplex(1024);
        let request = ProtocolHello {
            mode: ConnectionMode::Rpc,
            min_version: 1,
            max_version: 1,
            node_id: NodeId::new(7),
        };
        write_frame(&mut writer, &request, 1024)
            .await
            .expect("write frame");
        let decoded: ProtocolHello = read_frame(&mut reader, 1024).await.expect("read frame");
        assert_eq!(decoded.node_id, NodeId::new(7));

        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer.write_u32(17).await.expect("write length");
        assert_eq!(
            read_frame::<_, ProtocolHello>(&mut reader, 16)
                .await
                .expect_err("oversized frame must fail")
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}
