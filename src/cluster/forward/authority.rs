//! Share a linearizable read across callers already waiting for it, never across time.
use std::{
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};

use anyhow::{Context, Result};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::{sleep, timeout},
};

use crate::cluster::{
    network::quorum_index, ClusterNetworkFactory, MetadataGroup, NodeId, RocksStateMachine,
};

// This is a collection delay before starting a read, NOT an authority lease.
const COLLECT: Duration = Duration::from_millis(2);
const MAX_COHORT: usize = 256;
type Ticket = oneshot::Sender<Option<u64>>;

pub(in crate::cluster) struct ForwardAuthority {
    pending: mpsc::Sender<Ticket>,
    worker: JoinHandle<()>,
}

impl ForwardAuthority {
    pub(in crate::cluster) fn start(
        local: NodeId,
        group: Arc<MetadataGroup<RocksStateMachine>>,
        network: ClusterNetworkFactory,
        inflight: usize,
        rpc_timeout: Duration,
        rounds: Arc<AtomicU64>,
    ) -> Self {
        let capacity = inflight.clamp(1, MAX_COHORT);
        let (pending, rx) = mpsc::channel(capacity);
        let worker = tokio::spawn(async move {
            run(
                rx,
                capacity,
                COLLECT.min(rpc_timeout / 16),
                rpc_timeout,
                rounds,
                || async {
                    let leader = group.leader().await.context("no known metadata leader")?;
                    let index = if leader == local {
                        quorum_index(group.raft()).await?
                    } else {
                        network.read_barrier(leader).await?
                    };
                    group
                        .wait(Some(rpc_timeout))
                        .applied_index_at_least(Some(index), "owner applied cohort read index")
                        .await?;
                    Ok(index)
                },
            )
            .await
        });
        Self { pending, worker }
    }

    pub(super) async fn applied_index(&self) -> Result<u64> {
        let (ticket, reply) = oneshot::channel();
        self.pending
            .try_send(ticket)
            .context("owner proof queue unavailable")?;
        reply
            .await
            .context("owner proof worker stopped")?
            .context("owner quorum proof unavailable")
    }
}

impl Drop for ForwardAuthority {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

async fn run<F: Future<Output = Result<u64>>>(
    mut rx: mpsc::Receiver<Ticket>,
    capacity: usize,
    collect: Duration,
    budget: Duration,
    rounds: Arc<AtomicU64>,
    mut prove: impl FnMut() -> F,
) {
    let mut cohort = Vec::with_capacity(capacity);
    while let Some(first) = rx.recv().await {
        cohort.push(first);
        if rx.len() < capacity - 1 && !collect.is_zero() {
            sleep(collect).await;
        }
        while cohort.len() < capacity {
            let Ok(ticket) = rx.try_recv() else { break };
            cohort.push(ticket);
        }
        cohort.retain(|ticket| !ticket.is_closed());
        if cohort.is_empty() {
            continue;
        }

        // The cohort is CLOSED before prove() is called. A request enqueued during
        // quorum confirmation or local apply is not covered, even at the same log index.
        // Only the request task can dispatch, never this worker on a cancelled caller's behalf.
        rounds.fetch_add(1, Ordering::Relaxed);
        let index = match timeout(budget, prove()).await {
            Ok(Ok(index)) => Some(index),
            Ok(Err(error)) => {
                tracing::debug!(%error, "forward cohort proof failed");
                None
            }
            Err(_) => {
                tracing::debug!("forward cohort proof timed out");
                None
            }
        };
        for ticket in cohort.drain(..) {
            let _ = ticket.send(index);
        }
    }
}

#[cfg(test)]
mod tests;
