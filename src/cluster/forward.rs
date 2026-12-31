//! Explicit node-to-owner acceptance, not cluster-wide subscription routing.
use std::{
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::{NodeId, PartitionFenceError, PartitionWriteFence, RocksStateMachine};
use crate::{broker::Broker, protocol::Publish, topic::validate_topic_name};

mod authority;
mod replay;
pub(super) use authority::{leader_read, ForwardAuthority};
pub(super) use replay::ReplayLedger;

/// Owner receipt lifetime. Automatic sender retries must finish within this window.
pub(super) const REPLAY_WINDOW: Duration = Duration::from_secs(60);

/// Stable 10-bit topic partition for forward protocol v1. Ownership itself is never hash-derived.
pub fn topic_partition(topic: &str) -> u32 {
    key_partition(topic)
}
pub(crate) const PARTITION_COUNT: u32 = 1 << 10;
pub(crate) fn key_partition(key: &str) -> u32 {
    let hash = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
    u32::from(u16::from_be_bytes([hash.as_ref()[0], hash.as_ref()[1]]) >> 6)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForwardPublisher {
    pub client_id: String,
    pub username: Option<String>,
    /// Original MQTT connection address, not the forwarding node's IP.
    pub peer_host: IpAddr,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ForwardPublish {
    pub message_id: [u8; 16],
    pub publisher: ForwardPublisher,
    pub partition_id: u32,
    pub ownership_epoch: u64,
    pub topic: String,
    #[serde(serialize_with = "binary_payload")]
    pub payload: Vec<u8>,
    pub qos: u8,
    pub retain: bool,
    pub expires_at_unix_ms: Option<u64>,
}

fn binary_payload<S: serde::Serializer>(payload: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(payload)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ForwardAck {
    pub message_id: [u8; 16],
    pub status: ForwardStatus,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ForwardStatus {
    Accepted {
        matched: usize,
        accepted: usize,
        retained: bool,
    },
    Fenced {
        error: PartitionFenceError,
    },
    Expired,
    Invalid,
    Banned,
    Unavailable,
}

/// Applied epochs only advance. An older local view can disprove an epoch, never authorize it.
pub(super) fn stale_epoch(
    state: &RocksStateMachine,
    publish: &ForwardPublish,
) -> anyhow::Result<Option<ForwardAck>> {
    Ok(state
        .try_applied_epoch(publish.partition_id)?
        .filter(|epoch| *epoch > publish.ownership_epoch)
        .map(|current_epoch| ForwardAck {
            message_id: publish.message_id,
            status: ForwardStatus::Fenced {
                error: PartitionFenceError::StaleEpoch {
                    provided_epoch: publish.ownership_epoch,
                    current_epoch,
                },
            },
        }))
}

pub(super) trait ForwardHandler: Send + Sync {
    fn handle(
        &self,
        source: NodeId,
        publish: ForwardPublish,
    ) -> Pin<Box<dyn Future<Output = ForwardAck> + Send + '_>>;
}

pub(super) struct OwnerHandler {
    pub local: NodeId,
    pub authority: ForwardAuthority,
    pub state: Arc<RocksStateMachine>,
    pub broker: Broker,
    pub max_payload_bytes: usize,
    pub replay: ReplayLedger,
}

impl ForwardHandler for OwnerHandler {
    fn handle(
        &self,
        source: NodeId,
        publish: ForwardPublish,
    ) -> Pin<Box<dyn Future<Output = ForwardAck> + Send + '_>> {
        Box::pin(async move {
            let id = publish.message_id;
            let status = self.accept(source, publish).await.unwrap_or_else(|error| {
                tracing::debug!(%source, %error, "cannot establish partition write authority");
                ForwardStatus::Unavailable
            });
            ForwardAck {
                message_id: id,
                status,
            }
        })
    }
}

impl ForwardPublisher {
    fn valid(&self) -> bool {
        let mqtt_string = |value: &str| value.len() <= u16::MAX as usize && !value.contains('\0');
        !self.client_id.is_empty()
            && mqtt_string(&self.client_id)
            && self.username.as_deref().is_none_or(mqtt_string)
    }
}

#[cfg(test)]
#[tokio::test]
async fn forward_wire_rejects_invalid_identities_and_extra_values() {
    let mut publisher = ForwardPublisher {
        client_id: "client".into(),
        username: Some("name".into()),
        peer_host: [127, 0, 0, 1].into(),
    };
    assert!(publisher.valid());
    publisher.client_id.push('\0');
    assert!(!publisher.valid());
    publisher.client_id.pop();
    publisher.username.as_mut().unwrap().push('\0');
    assert!(!publisher.valid());

    let ack = ForwardAck {
        message_id: [42; 16],
        status: ForwardStatus::Expired,
    };
    let mut body = rmp_serde::to_vec_named(&ack).unwrap();
    body.push(0); // A second MessagePack value inside the same declared frame.
    let mut frame = (body.len() as u32).to_be_bytes().to_vec();
    frame.extend(body);
    let err = super::network::read_frame::<_, ForwardAck>(&mut frame.as_slice(), 1024)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

impl OwnerHandler {
    async fn accept(&self, source: NodeId, request: ForwardPublish) -> Result<ForwardStatus> {
        if request.qos > 2
            || validate_topic_name(&request.topic).is_err()
            || topic_partition(&request.topic) != request.partition_id
            || request.payload.len() > self.max_payload_bytes
            || !request.publisher.valid()
        {
            return Ok(ForwardStatus::Invalid);
        }
        if let Some(ack) = stale_epoch(&self.state, &request)? {
            return Ok(ack.status);
        }
        let fence = PartitionWriteFence {
            partition_id: request.partition_id,
            source_node: source,
            target_owner: self.local,
            ownership_epoch: request.ownership_epoch,
        };
        // Only requests admitted before this proof began may share its index.
        // Membership, assignment and epoch are still checked separately for each dispatch.
        let index = self
            .authority
            .applied_index(request.partition_id, request.ownership_epoch)
            .await?;
        // Hash the content outside the state-machine guard. Even a replay hit must pass the
        // authoritative fence, which stays held through lookup, dispatch, and recording.
        let identity = replay::Identity::new(source, &request)?;
        Ok(self
            .state
            .with_partition_fence(index, fence, || {
                self.replay
                    .run(identity, Instant::now, || self.dispatch(request))
            })
            .await?
            .unwrap_or_else(|error| ForwardStatus::Fenced { error }))
    }

    fn dispatch(&self, request: ForwardPublish) -> ForwardStatus {
        let Ok(now) = SystemTime::now().duration_since(UNIX_EPOCH) else {
            return ForwardStatus::Unavailable;
        };
        let publisher = request.publisher;
        if self.broker.bans().is_banned(
            &publisher.client_id,
            publisher.username.as_deref(),
            publisher.peer_host,
            now.as_secs(),
        ) {
            return ForwardStatus::Banned;
        }
        let expires_at = match request.expires_at_unix_ms {
            None => None,
            Some(ms) => {
                let Some(ttl) = Duration::from_millis(ms).checked_sub(now) else {
                    return ForwardStatus::Expired;
                };
                if ttl.is_zero() {
                    return ForwardStatus::Expired;
                }
                let Some(deadline) = Instant::now().checked_add(ttl) else {
                    return ForwardStatus::Invalid;
                };
                Some(deadline)
            }
        };
        let Some(outcome) = self.broker.accept_forward(
            &publisher.client_id,
            Publish {
                dup: false,
                qos: request.qos,
                retain: request.retain,
                topic: request.topic,
                packet_id: None,
                payload: request.payload.into(),
                expires_at,
                subscription_identifiers: Vec::new(),
                topic_alias: None,
            },
        ) else {
            return ForwardStatus::Expired;
        };
        ForwardStatus::Accepted {
            matched: outcome.matched,
            accepted: outcome.accepted,
            retained: outcome.retained,
        }
    }
}
