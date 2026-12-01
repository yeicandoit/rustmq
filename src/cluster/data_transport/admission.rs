//! Sender admission for logical forwards. The caller owns the end-to-end deadline.
use std::{collections::BTreeMap, fmt, sync::Mutex};

use anyhow::{ensure, Result};
use tokio::sync::{Semaphore, SemaphorePermit};

use crate::{cluster::NodeId, config::ClusterConfig};

/// Immediate local overload, distinct from expiry while waiting for an active slot.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum QueueFull {
    Global,
    Node(NodeId),
    Partition(NodeId, u32),
}

impl fmt::Display for QueueFull {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Global => write!(f, "forward global queue full"),
            Self::Node(node) => write!(f, "forward node queue full for node {node}"),
            Self::Partition(node, partition) => {
                write!(
                    f,
                    "forward partition queue full for node {node}, partition {partition}"
                )
            }
        }
    }
}

impl std::error::Error for QueueFull {}

#[derive(Default)]
struct Counts {
    total: usize,
    nodes: BTreeMap<NodeId, usize>,
    partitions: BTreeMap<(NodeId, u32), usize>,
}

pub(super) struct Admission {
    active: Semaphore,
    counts: Mutex<Counts>,
    total_capacity: usize,
    node_capacity: usize,
    partition_capacity: usize,
}

impl Admission {
    pub(super) fn new(config: &ClusterConfig) -> Self {
        Self {
            active: Semaphore::new(config.max_inflight_rpcs),
            counts: Mutex::default(),
            // One node's worth of waiting room shared across all destinations.
            total_capacity: config
                .max_inflight_rpcs
                .saturating_add(config.forward_node_capacity),
            node_capacity: config.forward_node_capacity,
            partition_capacity: config.forward_partition_capacity,
        }
    }

    /// Keep the guard through every attempt and backoff; dropping a waiting future also
    /// releases its reservation. Tokio hands out the active permits in FIFO order.
    pub(super) async fn enter(&self, target: NodeId, partition: u32) -> Result<ForwardGuard<'_>> {
        let reservation = self.reserve(target, partition)?;
        let permit = self.active.acquire().await?;
        Ok(ForwardGuard {
            _reservation: reservation,
            _permit: permit,
        })
    }

    fn reserve(&self, target: NodeId, partition: u32) -> Result<Reservation<'_>> {
        ensure!(
            partition < 1 << 10,
            "forward partition {partition} is not a 10-bit partition ID"
        );
        let mut counts = self.counts.lock().expect("forward admission lock poisoned");
        if counts
            .partitions
            .get(&(target, partition))
            .copied()
            .unwrap_or(0)
            >= self.partition_capacity
        {
            return Err(QueueFull::Partition(target, partition).into());
        }
        if counts.nodes.get(&target).copied().unwrap_or(0) >= self.node_capacity {
            return Err(QueueFull::Node(target).into());
        }
        if counts.total >= self.total_capacity {
            return Err(QueueFull::Global.into());
        }
        // Check every bound before inserting even an empty bucket.
        counts.total += 1;
        *counts.nodes.entry(target).or_default() += 1;
        *counts.partitions.entry((target, partition)).or_default() += 1;
        Ok(Reservation {
            admission: self,
            target,
            partition,
        })
    }
}

#[must_use = "hold the guard for the entire logical forward, including retries"]
pub(super) struct ForwardGuard<'a> {
    _reservation: Reservation<'a>,
    _permit: SemaphorePermit<'a>,
}

struct Reservation<'a> {
    admission: &'a Admission,
    target: NodeId,
    partition: u32,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        fn decrement<K: Ord>(map: &mut BTreeMap<K, usize>, key: &K) {
            let count = map.get_mut(key).expect("live forward reservation");
            *count -= 1;
            if *count == 0 {
                map.remove(key);
            }
        }
        let mut counts = self
            .admission
            .counts
            .lock()
            .expect("forward admission lock poisoned");
        decrement(&mut counts.partitions, &(self.target, self.partition));
        decrement(&mut counts.nodes, &self.target);
        counts.total -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll, Waker},
        time::Duration,
    };

    const A: NodeId = NodeId::new(1);
    const B: NodeId = NodeId::new(2);

    fn admission(active: usize, node: usize, partition: usize) -> Admission {
        Admission::new(&ClusterConfig {
            max_inflight_rpcs: active,
            forward_node_capacity: node,
            forward_partition_capacity: partition,
            ..Default::default()
        })
    }

    // Poll explicitly so queue order and cancellation points do not depend on task scheduling.
    fn poll_once<F: Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        future.poll(&mut Context::from_waker(Waker::noop()))
    }

    fn assert_full(queue: &Admission, node: NodeId, partition: u32, expected: QueueFull) {
        let Poll::Ready(Err(error)) = poll_once(std::pin::pin!(queue.enter(node, partition)))
        else {
            panic!("full queue must reject on the first poll");
        };
        assert_eq!(error.downcast_ref::<QueueFull>(), Some(&expected));
    }

    fn assert_empty(queue: &Admission) {
        let counts = queue.counts.lock().unwrap();
        assert_eq!(counts.total, 0);
        assert!(counts.partitions.is_empty());
        assert!(counts.nodes.is_empty());
    }

    #[tokio::test]
    async fn active_and_waiting_count_until_completion_or_cancellation() -> Result<()> {
        let queue = admission(1, 2, 1);
        let active = queue.enter(A, 0).await?;
        assert_full(&queue, A, 0, QueueFull::Partition(A, 0));
        let mut waiting = Box::pin(queue.enter(A, 1));
        assert!(poll_once(waiting.as_mut()).is_pending());
        assert_full(&queue, A, 1, QueueFull::Partition(A, 1));
        assert_full(&queue, A, 2, QueueFull::Node(A));
        let mut other = Box::pin(queue.enter(B, 0));
        assert!(poll_once(other.as_mut()).is_pending());
        assert_full(&queue, NodeId::new(3), 0, QueueFull::Global);

        drop(waiting);
        let mut replacement = Box::pin(queue.enter(A, 1));
        assert!(poll_once(replacement.as_mut()).is_pending());
        drop(active);
        // The replacement cannot overtake the older waiter for another destination.
        assert!(poll_once(replacement.as_mut()).is_pending());
        let Poll::Ready(next) = poll_once(other.as_mut()) else {
            panic!("older waiter stalled")
        };
        drop(next?);
        let Poll::Ready(last) = poll_once(replacement.as_mut()) else {
            panic!("replacement stalled")
        };
        drop(last?);
        assert_empty(&queue);
        Ok(())
    }

    #[tokio::test]
    async fn cancel_after_handoff_returns_permit_and_bucket() -> Result<()> {
        let queue = admission(1, 2, 1);
        let active = queue.enter(A, 0).await?;
        let mut first = Box::pin(queue.enter(A, 1));
        let mut second = Box::pin(queue.enter(B, 1));
        assert!(poll_once(first.as_mut()).is_pending());
        assert!(poll_once(second.as_mut()).is_pending());
        drop(active);
        drop(first); // Woken by the semaphore, but not yet polled to completion.
        let Poll::Ready(result) = poll_once(second.as_mut()) else {
            panic!("permit lost on cancel")
        };
        drop(result?);
        assert_empty(&queue);
        Ok(())
    }

    #[tokio::test]
    async fn hot_partition_does_not_block_a_different_partition_with_a_free_slot() -> Result<()> {
        let queue = admission(2, 2, 1);
        let hot = queue.enter(A, 1023).await?;
        assert_full(&queue, A, 1023, QueueFull::Partition(A, 1023));
        let Poll::Ready(other) = poll_once(std::pin::pin!(queue.enter(A, 0))) else {
            panic!("unrelated partition stalled")
        };
        drop(other?);
        drop(hot);
        for invalid in [1024, u32::MAX] {
            let error = queue
                .enter(A, invalid)
                .await
                .err()
                .expect("invalid partition admitted");
            assert!(!error.is::<QueueFull>());
        }
        assert_empty(&queue);
        Ok(())
    }

    #[tokio::test]
    async fn caller_deadline_releases_waiting_capacity() -> Result<()> {
        let queue = admission(1, 2, 1);
        let active = queue.enter(A, 0).await?;
        assert!(
            tokio::time::timeout(Duration::from_millis(1), queue.enter(A, 1))
                .await
                .is_err()
        );
        drop(active);
        drop(queue.enter(A, 1).await?);
        assert_empty(&queue);
        Ok(())
    }
}
