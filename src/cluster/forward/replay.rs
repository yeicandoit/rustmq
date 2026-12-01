use std::{
    collections::{HashMap, VecDeque},
    hash::{BuildHasher, RandomState},
    io::{self, Write},
    sync::Mutex,
    time::Instant,
};

use ring::digest::{Context, Digest, SHA256};

use super::{ForwardPublish, ForwardStatus, NodeId, REPLAY_WINDOW};

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Key {
    source: NodeId,
    partition: u32,
    epoch: u64,
    id: [u8; 16],
}

pub(super) struct Identity {
    key: Key,
    fingerprint: Digest,
}

impl Identity {
    pub(super) fn new(source: NodeId, publish: &ForwardPublish) -> anyhow::Result<Self> {
        // Hash the typed request, not the peer's choice of wire encoding. MessagePack covers
        // field boundaries and optional values; stream it to avoid a second payload buffer.
        let mut writer = DigestWriter(Context::new(&SHA256));
        rmp_serde::encode::write(&mut writer, publish)?;
        Ok(Self {
            key: Key {
                source,
                partition: publish.partition_id,
                epoch: publish.ownership_epoch,
                id: publish.message_id,
            },
            fingerprint: writer.0.finish(),
        })
    }
}

struct DigestWriter(Context);

impl Write for DigestWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Index {
    receipts: HashMap<Key, (Digest, ForwardStatus)>,
    // One entry per completed receipt, in completion order. Hits don't extend its lifetime.
    completed: VecDeque<(Instant, Key)>,
    in_flight: usize,
}

impl Index {
    fn expire(&mut self, now: Instant) {
        while let Some(&(at, key)) = self.completed.front() {
            if now.saturating_duration_since(at) < REPLAY_WINDOW {
                break;
            }
            self.completed.pop_front();
            self.receipts.remove(&key);
        }
    }
}

pub(in crate::cluster) struct ReplayLedger {
    capacity: usize,
    index: Mutex<Index>,
    // Bounded key locks, independent of the number of peers and outstanding requests.
    lanes: [Mutex<()>; 64],
    hash: RandomState,
}

impl ReplayLedger {
    pub(in crate::cluster) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            index: Mutex::default(),
            lanes: std::array::from_fn(|_| Mutex::new(())),
            hash: RandomState::new(),
        }
    }

    fn lane(&self, key: Key) -> usize {
        self.hash.hash_one(key) as usize % self.lanes.len()
    }

    pub(super) fn run(
        &self,
        Identity { key, fingerprint }: Identity,
        now: impl Fn() -> Instant,
        dispatch: impl FnOnce() -> ForwardStatus,
    ) -> ForwardStatus {
        // If dispatch panicked, we cannot know whether it had an effect. Fail this lane closed.
        let Ok(_lane) = self.lanes[self.lane(key)].lock() else {
            return ForwardStatus::Unavailable;
        };
        {
            let mut index = self.index.lock().expect("replay index poisoned");
            index.expire(now());
            if let Some((original, status)) = index.receipts.get(&key) {
                return if original.as_ref() == fingerprint.as_ref() {
                    status.clone()
                } else {
                    ForwardStatus::Invalid
                };
            }
            if index.receipts.len() + index.in_flight >= self.capacity {
                return ForwardStatus::Unavailable;
            }
            index.in_flight += 1;
        }

        // The metadata guard and the key's lane remain held, but unrelated lanes can dispatch.
        let status = dispatch();
        let mut index = self.index.lock().expect("replay index poisoned");
        index.in_flight -= 1;
        if status != ForwardStatus::Unavailable {
            index.receipts.insert(key, (fingerprint, status.clone()));
            index.completed.push_back((now(), key));
        }
        status
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::forward::ForwardPublisher;
    use std::{sync::mpsc, thread, time::Duration};

    fn publish() -> ForwardPublish {
        ForwardPublish {
            message_id: [17; 16],
            publisher: ForwardPublisher {
                client_id: "client".into(),
                username: None,
                peer_host: [192, 0, 2, 1].into(),
            },
            partition_id: 7,
            ownership_epoch: 3,
            topic: "sensor/temp".into(),
            payload: vec![0, 255],
            qos: 1,
            retain: true,
            expires_at_unix_ms: None,
        }
    }

    fn identity(req: &ForwardPublish) -> Identity {
        Identity::new(NodeId::new(1), req).unwrap()
    }

    fn accepted() -> ForwardStatus {
        ForwardStatus::Accepted {
            matched: 7,
            accepted: 5,
            retained: true,
        }
    }

    #[test]
    fn capacity_preserves_receipts_until_expiry_without_refresh_on_hit() {
        let ledger = ReplayLedger::new(1);
        let req = publish();
        let other_source = || Identity::new(NodeId::new(2), &req).unwrap();
        let start = Instant::now();
        let end = start + REPLAY_WINDOW;
        let before = || end - Duration::from_nanos(1);
        assert_eq!(ledger.run(identity(&req), || start, accepted), accepted());
        assert_eq!(
            ledger.run(other_source(), before, || panic!("full")),
            ForwardStatus::Unavailable
        );
        assert_eq!(
            ledger.run(identity(&req), before, || panic!("hit")),
            accepted()
        );
        assert_eq!(ledger.run(other_source(), || end, accepted), accepted());
        assert_eq!(
            ledger.run(identity(&req), || end, || panic!("full")),
            ForwardStatus::Unavailable
        );
    }

    #[test]
    fn conflicting_content_never_dispatches_or_replaces_the_original() {
        let ledger = ReplayLedger::new(1);
        let req = publish();
        assert_eq!(
            ledger.run(identity(&req), Instant::now, accepted),
            accepted()
        );
        let changes: [fn(&mut ForwardPublish); 8] = [
            |r| r.publisher.client_id.push('x'),
            |r| r.publisher.username = Some(String::new()),
            |r| r.publisher.peer_host = [0u16; 8].into(),
            |r| r.topic.push('x'),
            |r| r.payload[1] = 0,
            |r| r.qos = 2,
            |r| r.retain = false,
            |r| r.expires_at_unix_ms = Some(0),
        ];
        for change in changes {
            let mut conflict = req.clone();
            change(&mut conflict);
            assert_eq!(
                ledger.run(identity(&conflict), Instant::now, || panic!("conflict")),
                ForwardStatus::Invalid
            );
        }
        assert_eq!(
            ledger.run(identity(&req), Instant::now, || panic!("hit")),
            accepted()
        );
    }

    #[test]
    fn unavailable_releases_the_reservation_and_distinct_scopes_do_not_collide() {
        let ledger = ReplayLedger::new(4);
        let req = publish();
        assert_eq!(
            ledger.run(identity(&req), Instant::now, || ForwardStatus::Unavailable),
            ForwardStatus::Unavailable
        );
        assert_eq!(
            ledger.run(identity(&req), Instant::now, accepted),
            accepted()
        );
        let changes: [fn(&mut ForwardPublish); 3] = [
            |r| r.partition_id += 1,
            |r| r.ownership_epoch += 1,
            |r| r.message_id[15] ^= 1,
        ];
        for change in changes {
            let mut other = req.clone();
            change(&mut other);
            assert_eq!(
                ledger.run(identity(&other), Instant::now, || ForwardStatus::Expired),
                ForwardStatus::Expired
            );
        }
    }

    #[test]
    fn concurrent_copies_dispatch_once_and_pending_work_counts_towards_capacity() {
        let ledger = &ReplayLedger::new(2);
        let req = &publish();
        let lane = ledger.lane(identity(req).key);
        let mut other = req.clone();
        // Exercise parallel dispatch across lanes rather than depending on random placement.
        let other = (1u64..)
            .find_map(|i| {
                other.message_id[..8].copy_from_slice(&i.to_be_bytes());
                let id = identity(&other);
                (ledger.lane(id.key) != lane).then_some(id)
            })
            .unwrap();
        let third = (2u64..)
            .find_map(|i| {
                let id = Identity::new(NodeId::new(i), req).unwrap();
                (ledger.lane(id.key) != lane).then_some(id)
            })
            .unwrap();
        let (started, starting) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let timeout = Duration::from_secs(5);
        thread::scope(|scope| {
            let first = scope.spawn(move || {
                ledger.run(identity(req), Instant::now, || {
                    started.send(()).unwrap();
                    released.recv_timeout(timeout).unwrap();
                    accepted()
                })
            });
            starting.recv_timeout(timeout).unwrap();
            let copy = scope
                .spawn(|| ledger.run(identity(req), Instant::now, || panic!("duplicate effect")));
            assert_eq!(ledger.run(other, Instant::now, accepted), accepted());
            assert_eq!(
                ledger.run(third, Instant::now, || panic!("full")),
                ForwardStatus::Unavailable
            );
            release.send(()).unwrap();
            assert_eq!(first.join().unwrap(), accepted());
            assert_eq!(copy.join().unwrap(), accepted());
        });
    }
}
