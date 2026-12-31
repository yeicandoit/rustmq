use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use openraft::{Config as RaftConfig, SnapshotPolicy};
use serde::{Deserialize, Serialize};

use crate::cluster::{MetadataNode, NodeId};

use crate::authorization::{AuthorizationConfig, DenyAction, NoMatch};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    pub mqtt: MqttConfig,
    pub mqtt_tls: MqttTlsConfig,
    pub mqtt_ws: MqttWsConfig,
    pub mqtt_quic: MqttQuicConfig,
    pub http: HttpConfig,
    pub management: ManagementConfig,
    pub flapping_detect: FlappingConfig,
    pub auth: AuthConfig,
    pub authorization: AuthorizationConfig,
    pub persistence: PersistenceConfig,
    pub cluster: ClusterConfig,
    pub node: NodeConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct MqttConfig {
    pub bind: String,
    pub max_packet_size: usize,
    pub max_topic_alias: u16,
    pub outbound_queue: usize,
    pub inflight_limit: usize,
    pub offline_queue_limit: usize,
    pub retry_interval_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct MqttTlsConfig {
    pub enabled: bool,
    pub bind: String,
    pub certfile: Option<PathBuf>,
    pub keyfile: Option<PathBuf>,
    pub verify_peer: bool,
    pub cacertfile: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct MqttWsConfig {
    pub enabled: bool,
    pub bind: String,
    pub path: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct MqttQuicConfig {
    pub enabled: bool,
    pub bind: String,
    pub certfile: Option<PathBuf>,
    pub keyfile: Option<PathBuf>,
    pub verify_peer: bool,
    pub cacertfile: Option<PathBuf>,
    pub enable_0rtt: bool,
    pub migration_enabled: bool,
    pub peer_bidi_stream_count: u16,
    pub idle_timeout_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct HttpConfig {
    pub bind: String,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ManagementConfig {
    pub enabled: bool,
    pub api_key: Option<String>,
    pub api_secret: Option<String>,
    pub api_key_bootstrap_file: Option<PathBuf>,
    pub bearer_enabled: bool,
    pub dashboard_username: Option<String>,
    pub dashboard_password: Option<String>,
    pub bearer_token_ttl_ms: u64,
    pub bearer_max_tokens: usize,
    pub max_page_limit: usize,
    pub max_body_bytes: usize,
}

impl Default for ManagementConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_key: None,
            api_secret: None,
            api_key_bootstrap_file: None,
            bearer_enabled: false,
            dashboard_username: None,
            dashboard_password: None,
            bearer_token_ttl_ms: 60 * 60 * 1000,
            bearer_max_tokens: 10_000,
            max_page_limit: 10_000,
            max_body_bytes: 1024 * 1024,
        }
    }
}

impl fmt::Debug for ManagementConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ManagementConfig")
            .field("enabled", &self.enabled)
            .field("api_key_configured", &self.api_key.is_some())
            .field("api_secret_configured", &self.api_secret.is_some())
            .field(
                "api_key_bootstrap_file_configured",
                &self.api_key_bootstrap_file.is_some(),
            )
            .field("bearer_enabled", &self.bearer_enabled)
            .field(
                "dashboard_username_configured",
                &self.dashboard_username.is_some(),
            )
            .field(
                "dashboard_password_configured",
                &self.dashboard_password.is_some(),
            )
            .field("bearer_token_ttl_ms", &self.bearer_token_ttl_ms)
            .field("bearer_max_tokens", &self.bearer_max_tokens)
            .field("max_page_limit", &self.max_page_limit)
            .field("max_body_bytes", &self.max_body_bytes)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct FlappingConfig {
    pub enabled: bool,
    pub window_time_ms: u64,
    pub max_count: usize,
    pub ban_time_ms: u64,
}

impl Default for FlappingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            window_time_ms: 60_000,
            max_count: 15,
            ban_time_ms: 5 * 60 * 1000,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct AuthConfig {
    pub username: Option<String>,
    pub password: Option<String>,
    pub timeout_ms: u64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            username: None,
            password: None,
            timeout_ms: 15_000,
        }
    }
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthConfig")
            .field("username_configured", &self.username.is_some())
            .field("password_configured", &self.password.is_some())
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct PersistenceConfig {
    pub enabled: bool,
    pub path: PathBuf,
    pub sync: bool,
    pub writer_queue_capacity: usize,
}

impl Default for PersistenceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: PathBuf::from("data/rustmq.redb"),
            sync: true,
            writer_queue_capacity: 1024,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ClusterMemberConfig {
    pub node_id: u64,
    pub name: String,
    pub rpc_addr: SocketAddr,
    pub certificate_sha256: String,
}

impl ClusterMemberConfig {
    pub fn certificate_fingerprint(&self) -> Result<[u8; 32]> {
        let value = self.certificate_sha256.as_bytes();
        if value.len() != 64 {
            anyhow::bail!(
                "cluster member {} certificate_sha256 must contain 64 hexadecimal characters",
                self.node_id
            );
        }
        let mut fingerprint = [0_u8; 32];
        for (index, pair) in value.chunks_exact(2).enumerate() {
            let text = std::str::from_utf8(pair).context("read certificate fingerprint")?;
            fingerprint[index] = u8::from_str_radix(text, 16).with_context(|| {
                format!(
                    "cluster member {} certificate_sha256 contains non-hexadecimal characters",
                    self.node_id
                )
            })?;
        }
        Ok(fingerprint)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct ClusterConfig {
    pub enabled: bool,
    pub bootstrap: bool,
    pub node_id: u64,
    pub listen_addr: SocketAddr,
    pub advertise_addr: SocketAddr,
    pub data_dir: PathBuf,
    pub initial_members: Vec<ClusterMemberConfig>,
    pub certfile: Option<PathBuf>,
    pub keyfile: Option<PathBuf>,
    pub cacertfile: Option<PathBuf>,
    pub connect_timeout_ms: u64,
    pub rpc_timeout_ms: u64,
    pub startup_timeout_ms: u64,
    pub learner_catch_up_timeout_ms: u64,
    pub retry_backoff_min_ms: u64,
    pub retry_backoff_max_ms: u64,
    pub heartbeat_interval_ms: u64,
    pub election_timeout_min_ms: u64,
    pub election_timeout_max_ms: u64,
    pub snapshot_threshold: u64,
    /// Number of entries already covered by a snapshot to retain for log replication.
    pub snapshot_log_retention: u64,
    pub snapshot_max_chunk_bytes: u64,
    pub max_rpc_frame_bytes: usize,
    pub max_inflight_rpcs: usize,
    /// Maximum active plus waiting logical forwards to one destination.
    pub forward_node_capacity: usize,
    /// Maximum active plus waiting logical forwards to one partition at one destination.
    pub forward_partition_capacity: usize,
    /// Maximum entries in the owner's forward deduplication cache.
    pub forward_dedup_capacity: usize,
    /// Enable only after every metadata writer enforces seal and removal confirmations.
    pub partition_witnesses: bool,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bootstrap: false,
            node_id: 0,
            listen_addr: "0.0.0.0:18700"
                .parse()
                .expect("valid cluster listen address"),
            advertise_addr: "127.0.0.1:18700"
                .parse()
                .expect("valid cluster advertise address"),
            data_dir: PathBuf::from("data/cluster"),
            initial_members: Vec::new(),
            certfile: None,
            keyfile: None,
            cacertfile: None,
            connect_timeout_ms: 1_000,
            rpc_timeout_ms: 5_000,
            startup_timeout_ms: 30_000,
            learner_catch_up_timeout_ms: 30_000,
            retry_backoff_min_ms: 100,
            retry_backoff_max_ms: 5_000,
            heartbeat_interval_ms: 500,
            election_timeout_min_ms: 1_500,
            election_timeout_max_ms: 3_000,
            snapshot_threshold: 10_000,
            snapshot_log_retention: 1_000,
            snapshot_max_chunk_bytes: 3 * 1024 * 1024,
            max_rpc_frame_bytes: 16 * 1024 * 1024,
            max_inflight_rpcs: 64,
            forward_node_capacity: 128,
            forward_partition_capacity: 32,
            forward_dedup_capacity: 65_536,
            partition_witnesses: false,
        }
    }
}

impl ClusterConfig {
    pub fn validate(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.node_id == 0 {
            anyhow::bail!("cluster node_id must be greater than zero");
        }
        if self.advertise_addr.ip().is_unspecified() {
            anyhow::bail!("cluster advertise_addr must not use an unspecified IP address");
        }
        if self.data_dir.as_os_str().is_empty() {
            anyhow::bail!("cluster data_dir must not be empty");
        }
        for (name, path) in [
            ("certfile", self.certfile.as_ref()),
            ("keyfile", self.keyfile.as_ref()),
            ("cacertfile", self.cacertfile.as_ref()),
        ] {
            let Some(path) = path else {
                anyhow::bail!("cluster {name} is required when cluster mode is enabled");
            };
            if path.as_os_str().is_empty() {
                anyhow::bail!("cluster {name} must not be empty");
            }
        }
        if self.initial_members.is_empty() {
            anyhow::bail!("cluster initial_members must not be empty");
        }

        let mut ids = BTreeSet::new();
        let mut addresses = BTreeSet::new();
        let mut fingerprints = BTreeSet::new();
        let mut local_member = None;
        for member in &self.initial_members {
            if member.node_id == 0 {
                anyhow::bail!("cluster member node_id must be greater than zero");
            }
            if member.name.trim().is_empty() {
                anyhow::bail!("cluster member {} name must not be empty", member.node_id);
            }
            if member.rpc_addr.ip().is_unspecified() {
                anyhow::bail!(
                    "cluster member {} rpc_addr must not use an unspecified IP address",
                    member.node_id
                );
            }
            if !ids.insert(member.node_id) {
                anyhow::bail!("duplicate cluster member node_id {}", member.node_id);
            }
            if !addresses.insert(member.rpc_addr) {
                anyhow::bail!("duplicate cluster member rpc_addr {}", member.rpc_addr);
            }
            let fingerprint = member.certificate_fingerprint()?;
            if !fingerprints.insert(fingerprint) {
                anyhow::bail!(
                    "duplicate cluster member certificate_sha256 for node {}",
                    member.node_id
                );
            }
            if member.node_id == self.node_id {
                local_member = Some(member);
            }
        }
        let Some(local_member) = local_member else {
            anyhow::bail!(
                "cluster initial_members must contain local node_id {}",
                self.node_id
            );
        };
        if local_member.rpc_addr != self.advertise_addr {
            anyhow::bail!(
                "local cluster member rpc_addr {} must match advertise_addr {}",
                local_member.rpc_addr,
                self.advertise_addr
            );
        }

        for (name, value) in [
            ("connect_timeout_ms", self.connect_timeout_ms),
            ("rpc_timeout_ms", self.rpc_timeout_ms),
            ("startup_timeout_ms", self.startup_timeout_ms),
            (
                "learner_catch_up_timeout_ms",
                self.learner_catch_up_timeout_ms,
            ),
            ("retry_backoff_min_ms", self.retry_backoff_min_ms),
            ("retry_backoff_max_ms", self.retry_backoff_max_ms),
            ("heartbeat_interval_ms", self.heartbeat_interval_ms),
            ("election_timeout_min_ms", self.election_timeout_min_ms),
            ("election_timeout_max_ms", self.election_timeout_max_ms),
            ("snapshot_threshold", self.snapshot_threshold),
            ("snapshot_max_chunk_bytes", self.snapshot_max_chunk_bytes),
        ] {
            if value == 0 {
                anyhow::bail!("cluster {name} must be greater than zero");
            }
        }
        if self.retry_backoff_min_ms > self.retry_backoff_max_ms {
            anyhow::bail!("cluster retry_backoff_min_ms must not exceed retry_backoff_max_ms");
        }
        if self.heartbeat_interval_ms >= self.election_timeout_min_ms {
            anyhow::bail!(
                "cluster heartbeat_interval_ms must be less than election_timeout_min_ms"
            );
        }
        if self.election_timeout_min_ms >= self.election_timeout_max_ms {
            anyhow::bail!(
                "cluster election_timeout_min_ms must be less than election_timeout_max_ms"
            );
        }
        if self.max_rpc_frame_bytes == 0 {
            anyhow::bail!("cluster max_rpc_frame_bytes must be greater than zero");
        }
        if self.max_rpc_frame_bytes as u64 <= self.snapshot_max_chunk_bytes {
            anyhow::bail!("cluster max_rpc_frame_bytes must exceed snapshot_max_chunk_bytes");
        }
        for (name, value) in [
            ("max_inflight_rpcs", self.max_inflight_rpcs),
            ("forward_node_capacity", self.forward_node_capacity),
            (
                "forward_partition_capacity",
                self.forward_partition_capacity,
            ),
            ("forward_dedup_capacity", self.forward_dedup_capacity),
        ] {
            if value == 0 {
                anyhow::bail!("cluster {name} must be greater than zero");
            }
        }
        if self.forward_partition_capacity > self.forward_node_capacity {
            anyhow::bail!(
                "cluster forward_partition_capacity must not exceed forward_node_capacity"
            );
        }
        self.raft_config()?;
        Ok(())
    }

    fn apply_snapshot_env(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        for (name, field) in [
            (
                "RUSTMQ_CLUSTER_SNAPSHOT_THRESHOLD",
                &mut self.snapshot_threshold,
            ),
            (
                "RUSTMQ_CLUSTER_SNAPSHOT_LOG_RETENTION",
                &mut self.snapshot_log_retention,
            ),
            (
                "RUSTMQ_CLUSTER_SNAPSHOT_MAX_CHUNK_BYTES",
                &mut self.snapshot_max_chunk_bytes,
            ),
        ] {
            if let Some(value) = get(name) {
                *field = value.parse().context(name)?;
            }
        }
        Ok(())
    }
    fn apply_forward_capacity_env(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        for (name, field) in [
            (
                "RUSTMQ_CLUSTER_FORWARD_NODE_CAPACITY",
                &mut self.forward_node_capacity,
            ),
            (
                "RUSTMQ_CLUSTER_FORWARD_PARTITION_CAPACITY",
                &mut self.forward_partition_capacity,
            ),
            (
                "RUSTMQ_CLUSTER_FORWARD_DEDUP_CAPACITY",
                &mut self.forward_dedup_capacity,
            ),
        ] {
            if let Some(value) = get(name) {
                *field = value.parse().context(name)?;
            }
        }
        Ok(())
    }

    pub fn raft_config(&self) -> Result<RaftConfig> {
        RaftConfig {
            cluster_name: "rustmq-metadata".to_owned(),
            heartbeat_interval: self.heartbeat_interval_ms,
            election_timeout_min: self.election_timeout_min_ms,
            election_timeout_max: self.election_timeout_max_ms,
            install_snapshot_timeout: self.rpc_timeout_ms,
            snapshot_policy: SnapshotPolicy::LogsSinceLast(self.snapshot_threshold),
            snapshot_max_chunk_size: self.snapshot_max_chunk_bytes,
            max_in_snapshot_log_to_keep: self.snapshot_log_retention,
            ..RaftConfig::default()
        }
        .validate()
        .context("validate OpenRaft cluster configuration")
    }

    pub fn initial_metadata_members(&self) -> BTreeMap<NodeId, MetadataNode> {
        self.initial_members
            .iter()
            .map(|member| {
                (
                    NodeId::new(member.node_id),
                    MetadataNode {
                        name: member.name.clone(),
                        rpc_addr: Some(member.rpc_addr),
                        management_addr: None,
                        version: env!("CARGO_PKG_VERSION").to_owned(),
                    },
                )
            })
            .collect()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct NodeConfig {
    pub id: String,
}

impl Default for MqttConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0:1883".to_owned(),
            max_packet_size: 1024 * 1024,
            max_topic_alias: u16::MAX,
            outbound_queue: 1024,
            inflight_limit: 32,
            offline_queue_limit: 1024,
            retry_interval_ms: 30_000,
        }
    }
}

impl Default for MqttTlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: "0.0.0.0:8883".to_owned(),
            certfile: None,
            keyfile: None,
            verify_peer: false,
            cacertfile: None,
        }
    }
}

impl Default for MqttWsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: "0.0.0.0:8083".to_owned(),
            path: "/mqtt".to_owned(),
        }
    }
}

impl Default for MqttQuicConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: "0.0.0.0:14567".to_owned(),
            certfile: None,
            keyfile: None,
            verify_peer: false,
            cacertfile: None,
            enable_0rtt: true,
            migration_enabled: true,
            peer_bidi_stream_count: 10,
            idle_timeout_ms: 15_000,
        }
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            bind: "0.0.0.0:18083".to_owned(),
        }
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self {
            id: "rustmq@localhost".to_owned(),
        }
    }
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let mut config = if path.exists() {
            let content = fs::read_to_string(path)
                .with_context(|| format!("read config {}", path.display()))?;
            toml::from_str(&content).context("parse TOML config")?
        } else {
            Self::default()
        };
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_BIND") {
            config.mqtt.bind = value;
        }
        if let Ok(value) = std::env::var("RUSTMQ_HTTP_BIND") {
            config.http.bind = value;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MANAGEMENT_ENABLED") {
            config.management.enabled = value.parse().context("RUSTMQ_MANAGEMENT_ENABLED")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MANAGEMENT_API_KEY") {
            config.management.api_key = Some(value);
        }
        if let Ok(value) = std::env::var("RUSTMQ_MANAGEMENT_API_SECRET") {
            config.management.api_secret = Some(value);
        }
        if let Some(value) = std::env::var_os("RUSTMQ_MANAGEMENT_API_KEY_BOOTSTRAP_FILE") {
            config.management.api_key_bootstrap_file = Some(PathBuf::from(value));
        }
        if let Ok(value) = std::env::var("RUSTMQ_MANAGEMENT_BEARER_ENABLED") {
            config.management.bearer_enabled =
                value.parse().context("RUSTMQ_MANAGEMENT_BEARER_ENABLED")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MANAGEMENT_DASHBOARD_USERNAME") {
            config.management.dashboard_username = Some(value);
        }
        if let Ok(value) = std::env::var("RUSTMQ_MANAGEMENT_DASHBOARD_PASSWORD") {
            config.management.dashboard_password = Some(value);
        }
        if let Ok(value) = std::env::var("RUSTMQ_MANAGEMENT_BEARER_TOKEN_TTL_MS") {
            config.management.bearer_token_ttl_ms = value
                .parse()
                .context("RUSTMQ_MANAGEMENT_BEARER_TOKEN_TTL_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MANAGEMENT_BEARER_MAX_TOKENS") {
            config.management.bearer_max_tokens = value
                .parse()
                .context("RUSTMQ_MANAGEMENT_BEARER_MAX_TOKENS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MANAGEMENT_MAX_PAGE_LIMIT") {
            config.management.max_page_limit =
                value.parse().context("RUSTMQ_MANAGEMENT_MAX_PAGE_LIMIT")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MANAGEMENT_MAX_BODY_BYTES") {
            config.management.max_body_bytes =
                value.parse().context("RUSTMQ_MANAGEMENT_MAX_BODY_BYTES")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_FLAPPING_DETECT_ENABLED") {
            config.flapping_detect.enabled =
                value.parse().context("RUSTMQ_FLAPPING_DETECT_ENABLED")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_FLAPPING_DETECT_WINDOW_TIME_MS") {
            config.flapping_detect.window_time_ms = value
                .parse()
                .context("RUSTMQ_FLAPPING_DETECT_WINDOW_TIME_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_FLAPPING_DETECT_MAX_COUNT") {
            config.flapping_detect.max_count =
                value.parse().context("RUSTMQ_FLAPPING_DETECT_MAX_COUNT")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_FLAPPING_DETECT_BAN_TIME_MS") {
            config.flapping_detect.ban_time_ms = value
                .parse()
                .context("RUSTMQ_FLAPPING_DETECT_BAN_TIME_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_TLS_ENABLED") {
            config.mqtt_tls.enabled = value.parse().context("RUSTMQ_MQTT_TLS_ENABLED")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_TLS_BIND") {
            config.mqtt_tls.bind = value;
        }
        if let Some(value) = std::env::var_os("RUSTMQ_MQTT_TLS_CERTFILE") {
            config.mqtt_tls.certfile = Some(PathBuf::from(value));
        }
        if let Some(value) = std::env::var_os("RUSTMQ_MQTT_TLS_KEYFILE") {
            config.mqtt_tls.keyfile = Some(PathBuf::from(value));
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_TLS_VERIFY_PEER") {
            config.mqtt_tls.verify_peer = value.parse().context("RUSTMQ_MQTT_TLS_VERIFY_PEER")?;
        }
        if let Some(value) = std::env::var_os("RUSTMQ_MQTT_TLS_CACERTFILE") {
            config.mqtt_tls.cacertfile = Some(PathBuf::from(value));
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_WS_ENABLED") {
            config.mqtt_ws.enabled = value.parse().context("RUSTMQ_MQTT_WS_ENABLED")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_WS_BIND") {
            config.mqtt_ws.bind = value;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_WS_PATH") {
            config.mqtt_ws.path = value;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_QUIC_ENABLED") {
            config.mqtt_quic.enabled = value.parse().context("RUSTMQ_MQTT_QUIC_ENABLED")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_QUIC_BIND") {
            config.mqtt_quic.bind = value;
        }
        if let Some(value) = std::env::var_os("RUSTMQ_MQTT_QUIC_CERTFILE") {
            config.mqtt_quic.certfile = Some(PathBuf::from(value));
        }
        if let Some(value) = std::env::var_os("RUSTMQ_MQTT_QUIC_KEYFILE") {
            config.mqtt_quic.keyfile = Some(PathBuf::from(value));
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_QUIC_VERIFY_PEER") {
            config.mqtt_quic.verify_peer = value.parse().context("RUSTMQ_MQTT_QUIC_VERIFY_PEER")?;
        }
        if let Some(value) = std::env::var_os("RUSTMQ_MQTT_QUIC_CACERTFILE") {
            config.mqtt_quic.cacertfile = Some(PathBuf::from(value));
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_QUIC_ENABLE_0RTT") {
            config.mqtt_quic.enable_0rtt = value.parse().context("RUSTMQ_MQTT_QUIC_ENABLE_0RTT")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_QUIC_MIGRATION_ENABLED") {
            config.mqtt_quic.migration_enabled = value
                .parse()
                .context("RUSTMQ_MQTT_QUIC_MIGRATION_ENABLED")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_QUIC_PEER_BIDI_STREAM_COUNT") {
            config.mqtt_quic.peer_bidi_stream_count = value
                .parse()
                .context("RUSTMQ_MQTT_QUIC_PEER_BIDI_STREAM_COUNT")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MQTT_QUIC_IDLE_TIMEOUT_MS") {
            config.mqtt_quic.idle_timeout_ms =
                value.parse().context("RUSTMQ_MQTT_QUIC_IDLE_TIMEOUT_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MAX_PACKET_SIZE") {
            config.mqtt.max_packet_size = value.parse().context("RUSTMQ_MAX_PACKET_SIZE")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_MAX_TOPIC_ALIAS") {
            config.mqtt.max_topic_alias = value.parse().context("RUSTMQ_MAX_TOPIC_ALIAS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_INFLIGHT_LIMIT") {
            config.mqtt.inflight_limit = value.parse().context("RUSTMQ_INFLIGHT_LIMIT")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_OFFLINE_QUEUE_LIMIT") {
            config.mqtt.offline_queue_limit =
                value.parse().context("RUSTMQ_OFFLINE_QUEUE_LIMIT")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_RETRY_INTERVAL_MS") {
            config.mqtt.retry_interval_ms = value.parse().context("RUSTMQ_RETRY_INTERVAL_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_USERNAME") {
            config.auth.username = Some(value);
        }
        if let Ok(value) = std::env::var("RUSTMQ_PASSWORD") {
            config.auth.password = Some(value);
        }
        if let Ok(value) = std::env::var("RUSTMQ_AUTH_TIMEOUT_MS") {
            config.auth.timeout_ms = value.parse().context("RUSTMQ_AUTH_TIMEOUT_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_AUTHZ_NO_MATCH") {
            config.authorization.no_match =
                value.parse::<NoMatch>().context("RUSTMQ_AUTHZ_NO_MATCH")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_AUTHZ_DENY_ACTION") {
            config.authorization.deny_action = value
                .parse::<DenyAction>()
                .context("RUSTMQ_AUTHZ_DENY_ACTION")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_AUTHZ_CACHE_CAPACITY") {
            config.authorization.cache_capacity =
                value.parse().context("RUSTMQ_AUTHZ_CACHE_CAPACITY")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_PERSISTENCE_ENABLED") {
            config.persistence.enabled = value.parse().context("RUSTMQ_PERSISTENCE_ENABLED")?;
        }
        if let Some(value) = std::env::var_os("RUSTMQ_PERSISTENCE_PATH") {
            config.persistence.path = PathBuf::from(value);
        }
        if let Ok(value) = std::env::var("RUSTMQ_PERSISTENCE_SYNC") {
            config.persistence.sync = value.parse().context("RUSTMQ_PERSISTENCE_SYNC")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_PERSISTENCE_WRITER_QUEUE_CAPACITY") {
            config.persistence.writer_queue_capacity = value
                .parse()
                .context("RUSTMQ_PERSISTENCE_WRITER_QUEUE_CAPACITY")?;
        }
        if config.persistence.path.as_os_str().is_empty() {
            anyhow::bail!("persistence path must not be empty");
        }
        if config.persistence.writer_queue_capacity == 0 {
            anyhow::bail!("persistence writer_queue_capacity must be greater than zero");
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_ENABLED") {
            config.cluster.enabled = value.parse().context("RUSTMQ_CLUSTER_ENABLED")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_BOOTSTRAP") {
            config.cluster.bootstrap = value.parse().context("RUSTMQ_CLUSTER_BOOTSTRAP")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_NODE_ID") {
            config.cluster.node_id = value.parse().context("RUSTMQ_CLUSTER_NODE_ID")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_LISTEN_ADDR") {
            config.cluster.listen_addr = value.parse().context("RUSTMQ_CLUSTER_LISTEN_ADDR")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_ADVERTISE_ADDR") {
            config.cluster.advertise_addr =
                value.parse().context("RUSTMQ_CLUSTER_ADVERTISE_ADDR")?;
        }
        if let Some(value) = std::env::var_os("RUSTMQ_CLUSTER_DATA_DIR") {
            config.cluster.data_dir = PathBuf::from(value);
        }
        if let Some(value) = std::env::var_os("RUSTMQ_CLUSTER_CERTFILE") {
            config.cluster.certfile = Some(PathBuf::from(value));
        }
        if let Some(value) = std::env::var_os("RUSTMQ_CLUSTER_KEYFILE") {
            config.cluster.keyfile = Some(PathBuf::from(value));
        }
        if let Some(value) = std::env::var_os("RUSTMQ_CLUSTER_CACERTFILE") {
            config.cluster.cacertfile = Some(PathBuf::from(value));
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_CONNECT_TIMEOUT_MS") {
            config.cluster.connect_timeout_ms =
                value.parse().context("RUSTMQ_CLUSTER_CONNECT_TIMEOUT_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_RPC_TIMEOUT_MS") {
            config.cluster.rpc_timeout_ms =
                value.parse().context("RUSTMQ_CLUSTER_RPC_TIMEOUT_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_STARTUP_TIMEOUT_MS") {
            config.cluster.startup_timeout_ms =
                value.parse().context("RUSTMQ_CLUSTER_STARTUP_TIMEOUT_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_LEARNER_CATCH_UP_TIMEOUT_MS") {
            config.cluster.learner_catch_up_timeout_ms = value
                .parse()
                .context("RUSTMQ_CLUSTER_LEARNER_CATCH_UP_TIMEOUT_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_RETRY_BACKOFF_MIN_MS") {
            config.cluster.retry_backoff_min_ms = value
                .parse()
                .context("RUSTMQ_CLUSTER_RETRY_BACKOFF_MIN_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_RETRY_BACKOFF_MAX_MS") {
            config.cluster.retry_backoff_max_ms = value
                .parse()
                .context("RUSTMQ_CLUSTER_RETRY_BACKOFF_MAX_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_HEARTBEAT_INTERVAL_MS") {
            config.cluster.heartbeat_interval_ms = value
                .parse()
                .context("RUSTMQ_CLUSTER_HEARTBEAT_INTERVAL_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_ELECTION_TIMEOUT_MIN_MS") {
            config.cluster.election_timeout_min_ms = value
                .parse()
                .context("RUSTMQ_CLUSTER_ELECTION_TIMEOUT_MIN_MS")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_ELECTION_TIMEOUT_MAX_MS") {
            config.cluster.election_timeout_max_ms = value
                .parse()
                .context("RUSTMQ_CLUSTER_ELECTION_TIMEOUT_MAX_MS")?;
        }
        config
            .cluster
            .apply_snapshot_env(|name| std::env::var(name).ok())?;
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_MAX_RPC_FRAME_BYTES") {
            config.cluster.max_rpc_frame_bytes = value
                .parse()
                .context("RUSTMQ_CLUSTER_MAX_RPC_FRAME_BYTES")?;
        }
        if let Ok(value) = std::env::var("RUSTMQ_CLUSTER_MAX_INFLIGHT_RPCS") {
            config.cluster.max_inflight_rpcs =
                value.parse().context("RUSTMQ_CLUSTER_MAX_INFLIGHT_RPCS")?;
        }
        config
            .cluster
            .apply_forward_capacity_env(|name| std::env::var(name).ok())?;
        if let Ok(value) = std::env::var("RUSTMQ_NODE_ID") {
            config.node.id = value;
        }
        config.validate_flapping()?;
        config.validate_management()?;
        config.cluster.validate()?;
        Ok(config)
    }

    pub fn validate_flapping(&self) -> Result<()> {
        if self.flapping_detect.window_time_ms == 0 {
            anyhow::bail!("flapping_detect window_time_ms must be greater than zero");
        }
        if self.flapping_detect.ban_time_ms == 0 {
            anyhow::bail!("flapping_detect ban_time_ms must be greater than zero");
        }
        Ok(())
    }

    pub fn validate_management(&self) -> Result<()> {
        if !self.management.enabled {
            return Ok(());
        }
        if self.management.max_page_limit == 0 {
            anyhow::bail!("management max_page_limit must be greater than zero");
        }
        if self.management.max_body_bytes == 0 {
            anyhow::bail!("management max_body_bytes must be greater than zero");
        }
        let (Some(api_key), Some(api_secret)) = (
            self.management.api_key.as_deref(),
            self.management.api_secret.as_deref(),
        ) else {
            anyhow::bail!("management api_key and api_secret are required when enabled");
        };
        if api_key.is_empty() || api_secret.is_empty() {
            anyhow::bail!("management api_key and api_secret must not be empty");
        }
        if api_key.len() > 1024 || api_secret.len() > 1024 {
            anyhow::bail!("management api_key and api_secret must not exceed 1024 bytes");
        }
        if self
            .management
            .api_key_bootstrap_file
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            anyhow::bail!("management api_key_bootstrap_file must not be empty");
        }
        if self.management.bearer_enabled {
            let (Some(username), Some(password)) = (
                self.management.dashboard_username.as_deref(),
                self.management.dashboard_password.as_deref(),
            ) else {
                anyhow::bail!(
                    "management dashboard_username and dashboard_password are required when bearer authentication is enabled"
                );
            };
            crate::dashboard_users::validate_username(username).map_err(|error| {
                anyhow::anyhow!("invalid management dashboard_username: {error:?}")
            })?;
            crate::dashboard_users::validate_password(password).map_err(|error| {
                anyhow::anyhow!("invalid management dashboard_password: {error:?}")
            })?;
            if self.management.bearer_token_ttl_ms == 0 {
                anyhow::bail!("management bearer_token_ttl_ms must be greater than zero");
            }
            if self.management.bearer_max_tokens == 0 {
                anyhow::bail!("management bearer_max_tokens must be greater than zero");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_cluster_config() -> ClusterConfig {
        ClusterConfig {
            enabled: true,
            node_id: 2,
            listen_addr: "0.0.0.0:18702".parse().expect("listen address"),
            advertise_addr: "10.0.0.2:18702".parse().expect("advertise address"),
            data_dir: PathBuf::from("data/cluster-2"),
            initial_members: vec![
                ClusterMemberConfig {
                    node_id: 1,
                    name: "rustmq-1".to_owned(),
                    rpc_addr: "10.0.0.1:18701".parse().expect("member address"),
                    certificate_sha256: "01".repeat(32),
                },
                ClusterMemberConfig {
                    node_id: 2,
                    name: "rustmq-2".to_owned(),
                    rpc_addr: "10.0.0.2:18702".parse().expect("member address"),
                    certificate_sha256: "02".repeat(32),
                },
                ClusterMemberConfig {
                    node_id: 3,
                    name: "rustmq-3".to_owned(),
                    rpc_addr: "10.0.0.3:18703".parse().expect("member address"),
                    certificate_sha256: "03".repeat(32),
                },
            ],
            certfile: Some(PathBuf::from("node.pem")),
            keyfile: Some(PathBuf::from("node.key")),
            cacertfile: Some(PathBuf::from("cluster-ca.pem")),
            ..ClusterConfig::default()
        }
    }

    #[test]
    fn cluster_config_maps_static_members_and_raft_tuning() {
        let config = valid_cluster_config();
        config.validate().expect("valid cluster config");

        let members = config.initial_metadata_members();
        assert_eq!(members.len(), 3);
        assert_eq!(members[&NodeId::new(2)].name, "rustmq-2");
        assert_eq!(
            members[&NodeId::new(2)].rpc_addr,
            Some(config.advertise_addr)
        );

        let raft = config.raft_config().expect("valid OpenRaft config");
        assert_eq!(raft.heartbeat_interval, config.heartbeat_interval_ms);
        assert_eq!(raft.election_timeout_min, config.election_timeout_min_ms);
        assert_eq!(raft.election_timeout_max, config.election_timeout_max_ms);
        assert_eq!(
            raft.snapshot_policy,
            SnapshotPolicy::LogsSinceLast(config.snapshot_threshold)
        );
        assert_eq!(
            raft.snapshot_max_chunk_size,
            config.snapshot_max_chunk_bytes
        );
    }

    #[test]
    fn snapshot_log_retention_preserves_default_and_allows_zero() {
        for (text, expected) in [
            ("", RaftConfig::default().max_in_snapshot_log_to_keep),
            ("snapshot_log_retention=0", 0),
            ("snapshot_log_retention=13", 13),
        ] {
            let config: ClusterConfig = toml::from_str(text).unwrap();
            assert_eq!(
                config.raft_config().unwrap().max_in_snapshot_log_to_keep,
                expected
            );
        }
        let mut config = valid_cluster_config();
        let name = "RUSTMQ_CLUSTER_SNAPSHOT_LOG_RETENTION";
        config
            .apply_snapshot_env(|key| (key == name).then(|| "7".into()))
            .unwrap();
        assert_eq!(config.raft_config().unwrap().max_in_snapshot_log_to_keep, 7);
        assert!(config
            .apply_snapshot_env(|key| (key == name).then(|| "-1".into()))
            .unwrap_err()
            .to_string()
            .contains(name));
        assert!(toml::from_str::<ClusterConfig>("snapshot_log_retention=-1").is_err());
    }
    #[test]
    fn enabled_cluster_config_rejects_unsafe_identity_and_timing() {
        let mut config = valid_cluster_config();
        config.initial_members[1].rpc_addr = "10.0.0.9:18709".parse().expect("member address");
        assert!(config
            .validate()
            .expect_err("local address mismatch must fail")
            .to_string()
            .contains("must match advertise_addr"));

        let mut config = valid_cluster_config();
        config.heartbeat_interval_ms = config.election_timeout_min_ms;
        assert!(config
            .validate()
            .expect_err("unsafe Raft timing must fail")
            .to_string()
            .contains("heartbeat_interval_ms"));

        let mut config = valid_cluster_config();
        config
            .initial_members
            .push(config.initial_members[0].clone());
        assert!(config
            .validate()
            .expect_err("duplicate member identity must fail")
            .to_string()
            .contains("duplicate cluster member node_id"));

        let mut config = valid_cluster_config();
        config.initial_members[0].certificate_sha256 = "not-a-sha256".to_owned();
        assert!(config
            .validate()
            .expect_err("malformed certificate fingerprint must fail")
            .to_string()
            .contains("certificate_sha256"));
    }

    #[test]
    fn cluster_toml_parses_static_members() {
        let config: Config = toml::from_str(
            r#"
                [cluster]
                enabled = true
                node_id = 2
                listen_addr = "0.0.0.0:18702"
                advertise_addr = "10.0.0.2:18702"
                data_dir = "data/cluster-2"
                certfile = "node.pem"
                keyfile = "node.key"
                cacertfile = "cluster-ca.pem"

                [[cluster.initial_members]]
                node_id = 1
                name = "rustmq-1"
                rpc_addr = "10.0.0.1:18701"
                certificate_sha256 = "0101010101010101010101010101010101010101010101010101010101010101"

                [[cluster.initial_members]]
                node_id = 2
                name = "rustmq-2"
                rpc_addr = "10.0.0.2:18702"
                certificate_sha256 = "0202020202020202020202020202020202020202020202020202020202020202"
            "#,
        )
        .expect("parse cluster TOML");

        config.cluster.validate().expect("validate cluster TOML");
        assert_eq!(config.cluster.node_id, 2);
        assert_eq!(config.cluster.initial_members.len(), 2);
        assert_eq!(config.cluster.initial_members[0].name, "rustmq-1");
    }

    #[test]
    fn forward_capacities_default_and_allow_toml_and_env_overrides() -> Result<()> {
        let defaults: Config = toml::from_str("[cluster]")?;
        let capacities = |config: &ClusterConfig| {
            (
                config.forward_node_capacity,
                config.forward_partition_capacity,
                config.forward_dedup_capacity,
            )
        };
        assert_eq!(capacities(&defaults.cluster), (128, 32, 65_536));

        let mut config: ClusterConfig = toml::from_str(
            "forward_node_capacity=8\nforward_partition_capacity=3\nforward_dedup_capacity=100",
        )?;
        assert_eq!(capacities(&config), (8, 3, 100));
        config.apply_forward_capacity_env(|name| match name {
            "RUSTMQ_CLUSTER_FORWARD_NODE_CAPACITY" => Some("15".into()),
            "RUSTMQ_CLUSTER_FORWARD_PARTITION_CAPACITY" => Some("4".into()),
            "RUSTMQ_CLUSTER_FORWARD_DEDUP_CAPACITY" => Some("300".into()),
            _ => None,
        })?;
        assert_eq!(capacities(&config), (15, 4, 300));
        let invalid = "RUSTMQ_CLUSTER_FORWARD_DEDUP_CAPACITY";
        assert!(config
            .apply_forward_capacity_env(|name| (name == invalid).then(|| "-1".into()))
            .unwrap_err()
            .to_string()
            .contains(invalid));
        Ok(())
    }

    #[test]
    fn enabled_cluster_rejects_invalid_forward_capacities() {
        for (node, partition, dedup, expected) in [
            (0, 1, 1, "forward_node_capacity"),
            (1, 0, 1, "forward_partition_capacity"),
            (1, 1, 0, "forward_dedup_capacity"),
            (1, 2, 1, "must not exceed forward_node_capacity"),
        ] {
            let config = ClusterConfig {
                forward_node_capacity: node,
                forward_partition_capacity: partition,
                forward_dedup_capacity: dedup,
                ..valid_cluster_config()
            };
            assert!(config
                .validate()
                .unwrap_err()
                .to_string()
                .contains(expected));
        }
        ClusterConfig {
            forward_node_capacity: 1,
            forward_partition_capacity: 1,
            forward_dedup_capacity: 1,
            ..valid_cluster_config()
        }
        .validate()
        .expect("equal partition and node limits are valid");
    }

    #[test]
    fn disabled_cluster_keeps_single_node_defaults_backward_compatible() {
        ClusterConfig::default()
            .validate()
            .expect("disabled cluster config");
    }
}
