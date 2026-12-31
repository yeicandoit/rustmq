use super::{Broker, DeliveryTarget, InflightPhase, Publish};
use bytes::Bytes;
use serde::Serialize;
use std::{ops::Range, time::Instant};

#[derive(Clone, Copy)]
pub(crate) enum MessageList {
    Queued,
    Inflight,
}

#[derive(Serialize)]
pub(crate) struct MessageSnapshot {
    #[serde(skip)]
    pub(crate) body: Option<Bytes>,
    topic: String,
    qos: u8,
    retain: bool,
    payload_size: usize,
    target: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    packet_id: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    phase: Option<&'static str>,
}
impl MessageSnapshot {
    fn new(
        p: &Publish,
        target: DeliveryTarget,
        phase: Option<InflightPhase>,
        include_payload: bool,
    ) -> Self {
        let (target, stream_id) = match target {
            DeliveryTarget::Control => ("control", None),
            DeliveryTarget::Data { stream, .. } => ("quic_data", Some(stream)),
        };
        Self {
            body: include_payload.then(|| p.payload.clone()),
            topic: p.topic.clone(),
            qos: p.qos,
            retain: p.retain,
            payload_size: p.payload.len(),
            target,
            stream_id,
            packet_id: phase.and(p.packet_id),
            phase: phase.map(|phase| match phase {
                InflightPhase::Ack => "await_puback",
                InflightPhase::Rec => "await_pubrec",
                InflightPhase::Comp => "await_pubcomp",
            }),
        }
    }
}
impl Broker {
    /// Count and copy only the requested window under one read guard. Inspection never
    /// promotes or expires deliveries. Only explicit payload reads take a shared Bytes handle.
    pub(crate) fn client_message_page(
        &self,
        client_id: &str,
        list: MessageList,
        window: Range<usize>,
        include_payload: bool,
    ) -> Option<(usize, Vec<MessageSnapshot>)> {
        let session = self.inner.sessions.get(client_id)?;
        if session.expires_at.is_some_and(|at| at <= Instant::now()) {
            return None;
        }
        let clipped = |len| window.start.min(len)..window.end.min(len);
        let row =
            |p: &Publish, target, phase| MessageSnapshot::new(p, target, phase, include_payload);
        Some(match list {
            MessageList::Queued => {
                let q = &session.offline_queue;
                (
                    q.len(),
                    q.range(clipped(q.len()))
                        .map(|e| row(&e.publish, e.target, None))
                        .collect(),
                )
            }
            MessageList::Inflight => {
                let q = &session.inflight;
                (
                    q.len(),
                    q.range(clipped(q.len()))
                        .map(|e| row(&e.publish, e.target, Some(e.phase)))
                        .collect(),
                )
            }
        })
    }
}
