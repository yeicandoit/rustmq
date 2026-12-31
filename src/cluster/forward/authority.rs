//! Share a fresh owner proof across callers already waiting for it, never across batches.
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
type Placement = (u32, u64); // Partition ID and requested ownership epoch.
type Ticket = (Placement, oneshot::Sender<Option<u64>>);

pub(in crate::cluster) struct ForwardAuthority {
    pending: mpsc::Sender<Ticket>,
    worker: JoinHandle<()>,
}

impl ForwardAuthority {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::cluster) fn start(
        local: NodeId,
        group: Arc<MetadataGroup<RocksStateMachine>>,
        network: ClusterNetworkFactory,
        inflight: usize,
        rpc_timeout: Duration,
        rounds: Arc<AtomicU64>,
        witness_rounds: Arc<AtomicU64>,
        state: Arc<RocksStateMachine>,
        partition_witnesses: bool,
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
                |placement| {
                    let (state, group, network, witness_rounds) =
                        (&state, &group, &network, &witness_rounds);
                    async move {
                        if let Some(placement) = placement {
                            if let Ok(Some(index)) = timeout(
                                rpc_timeout / 3,
                                witness(
                                    local,
                                    placement,
                                    state,
                                    group,
                                    network,
                                    partition_witnesses,
                                ),
                            )
                            .await
                            {
                                witness_rounds.fetch_add(1, Ordering::Relaxed);
                                return Ok(index);
                            }
                        }

                        leader_read(local, group, network, rpc_timeout).await
                    }
                },
            )
            .await
        });
        Self { pending, worker }
    }

    pub(super) async fn applied_index(&self, partition: u32, epoch: u64) -> Result<u64> {
        let (ticket, reply) = oneshot::channel();
        self.pending
            .try_send(((partition, epoch), ticket))
            .context("owner proof queue unavailable")?;
        reply
            .await
            .context("owner proof worker stopped")?
            .context("owner quorum proof unavailable")
    }
}

pub(in crate::cluster) async fn leader_read(
    local: NodeId,
    group: &MetadataGroup<RocksStateMachine>,
    network: &ClusterNetworkFactory,
    rpc_timeout: Duration,
) -> Result<u64> {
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
}
// In partition mode the prefix identifies an assignment, not a fresh global
// read index. A completed cutover/removal has already fenced this owner.
async fn witness(
    local: NodeId,
    (partition, epoch): Placement,
    state: &RocksStateMachine,
    group: &MetadataGroup<RocksStateMachine>,
    network: &ClusterNetworkFactory,
    partition_witnesses: bool,
) -> Option<u64> {
    let (prefix, peers, required) = state
        .witness_plan(local, partition, epoch, partition_witnesses)
        .await?;
    if !crate::cluster::network::confirm_prefix(group.raft(), state, prefix, partition_witnesses)
        .await
    {
        return None;
    }
    let mut confirmed = 1;
    if confirmed == required {
        return Some(prefix.index);
    }
    let mut replies = tokio::task::JoinSet::new();
    for id in peers.into_iter().filter(|id| *id != local) {
        let network = network.clone();
        replies.spawn(async move {
            network
                .witness_prefix(id, prefix, partition_witnesses)
                .await
        });
    }
    while let Some(reply) = replies.join_next().await {
        if matches!(reply, Ok(true)) {
            confirmed += 1;
        }
        if confirmed >= required {
            return Some(prefix.index);
        }
        if confirmed + replies.len() < required {
            break;
        }
    }
    None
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
    mut prove: impl FnMut(Option<Placement>) -> F,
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
        cohort.retain(|(_, ticket)| !ticket.is_closed());
        if cohort.is_empty() {
            continue;
        }

        // The cohort is CLOSED before prove() is called. A request enqueued during
        // quorum confirmation or local apply is not covered, even at the same log index.
        // Only the request task can dispatch, never this worker on a cancelled caller's behalf.
        rounds.fetch_add(1, Ordering::Relaxed);
        let first = cohort[0].0;
        let placement = cohort.iter().all(|(p, _)| *p == first).then_some(first);
        let index = match timeout(budget, prove(placement)).await {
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
        for (_, ticket) in cohort.drain(..) {
            let _ = ticket.send(index);
        }
    }
}

#[cfg(test)]
mod tests;
