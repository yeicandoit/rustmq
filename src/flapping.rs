use std::{
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    time::{SystemTime, UNIX_EPOCH},
};

use dashmap::{mapref::entry::Entry, DashMap};

use crate::config::FlappingConfig;

const MAX_TRACKED_CLIENTS: usize = 100_000;

#[derive(Clone, Debug)]
pub struct FlappingDetection {
    pub peer_host: IpAddr,
    pub count: usize,
    pub elapsed_ms: u64,
}

#[derive(Clone, Copy)]
struct FlappingState {
    peer_host: IpAddr,
    started_at_epoch_ms: u64,
    count: usize,
}

struct FlappingDetectorInner {
    clients: DashMap<String, FlappingState>,
    tracked_clients: AtomicUsize,
    last_gc_epoch_ms: AtomicU64,
}

#[derive(Clone)]
pub struct FlappingDetector {
    inner: Arc<FlappingDetectorInner>,
}

impl Default for FlappingDetector {
    fn default() -> Self {
        Self {
            inner: Arc::new(FlappingDetectorInner {
                clients: DashMap::new(),
                tracked_clients: AtomicUsize::new(0),
                last_gc_epoch_ms: AtomicU64::new(0),
            }),
        }
    }
}

impl FlappingDetector {
    #[must_use]
    pub fn detect(
        &self,
        client_id: &str,
        peer_host: IpAddr,
        policy: &FlappingConfig,
    ) -> Option<FlappingDetection> {
        self.detect_at(client_id, peer_host, policy, current_epoch_millis())
    }

    #[must_use]
    pub fn detect_at(
        &self,
        client_id: &str,
        peer_host: IpAddr,
        policy: &FlappingConfig,
        now_epoch_ms: u64,
    ) -> Option<FlappingDetection> {
        if !policy.enabled {
            return None;
        }
        self.purge_if_due(now_epoch_ms, policy.window_time_ms);
        let threshold = policy.max_count.max(1);
        match self.inner.clients.entry(client_id.to_owned()) {
            Entry::Vacant(entry) => {
                if threshold == 1 {
                    return Some(FlappingDetection {
                        peer_host,
                        count: 1,
                        elapsed_ms: 0,
                    });
                }
                if self
                    .inner
                    .tracked_clients
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |tracked| {
                        (tracked < MAX_TRACKED_CLIENTS).then_some(tracked + 1)
                    })
                    .is_err()
                {
                    return None;
                }
                entry.insert(FlappingState {
                    peer_host,
                    started_at_epoch_ms: now_epoch_ms,
                    count: 1,
                });
                None
            }
            Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                let elapsed_ms = now_epoch_ms.saturating_sub(state.started_at_epoch_ms);
                if elapsed_ms >= policy.window_time_ms {
                    *state = FlappingState {
                        peer_host,
                        started_at_epoch_ms: now_epoch_ms,
                        count: 1,
                    };
                    return None;
                }
                state.count = state.count.saturating_add(1);
                state.peer_host = peer_host;
                if state.count < threshold {
                    return None;
                }
                let state = entry.remove();
                self.inner.tracked_clients.fetch_sub(1, Ordering::Relaxed);
                Some(FlappingDetection {
                    peer_host: state.peer_host,
                    count: state.count,
                    elapsed_ms,
                })
            }
        }
    }

    fn purge_if_due(&self, now_epoch_ms: u64, window_time_ms: u64) {
        let previous = self.inner.last_gc_epoch_ms.load(Ordering::Relaxed);
        if now_epoch_ms.saturating_sub(previous) < window_time_ms
            || self
                .inner
                .last_gc_epoch_ms
                .compare_exchange(previous, now_epoch_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        self.inner.clients.retain(|_, state| {
            let keep = now_epoch_ms.saturating_sub(state.started_at_epoch_ms) < window_time_ms;
            if !keep {
                self.inner.tracked_clients.fetch_sub(1, Ordering::Relaxed);
            }
            keep
        });
    }
}

fn current_epoch_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
