use super::*;

const INDEX: u64 = 41;
type ProofGate = oneshot::Sender<Result<()>>;

async fn within<F: Future>(future: F) -> F::Output {
    timeout(Duration::from_secs(5), future)
        .await
        .expect("coordinator did not make progress")
}

fn enqueue(pending: &mpsc::Sender<Ticket>) -> oneshot::Receiver<Option<u64>> {
    let (ticket, reply) = oneshot::channel();
    pending.try_send(((7, 1), ticket)).unwrap();
    reply
}

// Receiving a gate means run() has closed this cohort. Every successful proof
// observes INDEX: a new round means fresh confirmation, not a new log entry.
fn controlled(capacity: usize) -> (ForwardAuthority, mpsc::UnboundedReceiver<ProofGate>) {
    let (pending, rx) = mpsc::channel(capacity);
    let (started, gates) = mpsc::unbounded_channel::<ProofGate>();
    let worker = tokio::spawn(run(
        rx,
        capacity,
        Duration::ZERO,
        Duration::from_secs(60),
        Arc::new(AtomicU64::new(0)),
        move |_| {
            let (gate, release) = oneshot::channel();
            started.send(gate).unwrap();
            async move { release.await?.map(|()| INDEX) }
        },
    ));
    (ForwardAuthority { pending, worker }, gates)
}

#[tokio::test]
async fn pre_cutoff_callers_share_one_proof_but_late_caller_needs_fresh_quorum() {
    const N: usize = 4;
    // Leave room: it is the cutoff, not the size limit, that excludes the late ticket.
    let (authority, mut gates) = controlled(N + 1);
    // No await before all N admissions on this current-thread runtime.
    let active: Vec<_> = (0..N).map(|_| enqueue(&authority.pending)).collect();
    let first = within(gates.recv()).await.unwrap();
    let mut late = enqueue(&authority.pending);

    first.send(Ok(())).unwrap();
    for reply in active {
        assert_eq!(within(reply).await.unwrap(), Some(INDEX));
    }
    let second = within(gates.recv()).await.unwrap();
    assert_eq!(late.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    second.send(Err(anyhow::anyhow!("lost quorum"))).unwrap();
    assert_eq!(within(late).await.unwrap(), None);
    drop(authority);
    assert!(
        within(gates.recv()).await.is_none(),
        "unexpected third proof"
    );
}

#[tokio::test]
async fn abandoned_pending_cohort_never_starts_a_proof() {
    let (pending, rx) = mpsc::channel(2);
    drop(enqueue(&pending));
    drop(enqueue(&pending));
    drop(pending);
    let rounds = Arc::new(AtomicU64::new(0));
    within(run(
        rx,
        2,
        Duration::ZERO,
        Duration::ZERO,
        rounds.clone(),
        |_| async { panic!("no live tickets") },
    ))
    .await;
    assert_eq!(rounds.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn cancelling_active_request_does_not_dispatch_or_strand_next_caller() {
    let (authority, mut gates) = controlled(1);
    let authority = Arc::new(authority);
    let (dispatch, mut dispatched) = oneshot::channel();
    let caller = tokio::spawn({
        let authority = authority.clone();
        async move {
            let index = authority.applied_index(7, 1).await.unwrap();
            dispatch.send(index).unwrap();
        }
    });
    let first = within(gates.recv()).await.unwrap();
    caller.abort();
    assert!(within(caller).await.unwrap_err().is_cancelled());
    let next = enqueue(&authority.pending);
    first.send(Ok(())).unwrap();
    within(gates.recv()).await.unwrap().send(Ok(())).unwrap();
    assert_eq!(within(next).await.unwrap(), Some(INDEX));
    assert_eq!(
        dispatched.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    );
}

#[tokio::test]
async fn timeout_fails_closed_and_next_round_recovers() {
    let (pending, rx) = mpsc::channel(1);
    let rounds = Arc::new(AtomicU64::new(0));
    let mut first = true;
    let worker = tokio::spawn(run(
        rx,
        1,
        Duration::ZERO,
        Duration::ZERO,
        rounds.clone(),
        move |_| {
            let stall = std::mem::take(&mut first);
            async move {
                if stall {
                    std::future::pending::<()>().await;
                }
                Ok(INDEX)
            }
        },
    ));
    assert_eq!(within(enqueue(&pending)).await.unwrap(), None);
    assert_eq!(within(enqueue(&pending)).await.unwrap(), Some(INDEX));
    drop(pending);
    within(worker).await.unwrap();
    assert_eq!(rounds.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn dropping_authority_stops_blocked_proof_and_closes_all_tickets() {
    let (authority, mut gates) = controlled(1);
    let active = enqueue(&authority.pending);
    let mut blocked = within(gates.recv()).await.unwrap();
    // Capacity one allows one active proof AND one pending ticket; a third is refused.
    let pending = enqueue(&authority.pending);
    let err = within(authority.applied_index(7, 1)).await.unwrap_err();
    assert_eq!(err.to_string(), "owner proof queue unavailable");

    drop(authority);
    within(blocked.closed()).await;
    assert!(within(active).await.is_err());
    assert!(within(pending).await.is_err());
    assert!(within(gates.recv()).await.is_none());
}

#[tokio::test]
async fn mixed_batch_requires_leader_read() {
    let (pending, rx) = mpsc::channel(2);
    let first = enqueue(&pending);
    let (ticket, second) = oneshot::channel();
    pending.try_send(((8, 1), ticket)).unwrap();
    drop(pending);
    within(run(
        rx,
        2,
        Duration::ZERO,
        Duration::from_secs(1),
        Arc::default(),
        |partition| async move {
            assert_eq!(partition, None);
            Ok(INDEX)
        },
    ))
    .await;
    for reply in [first, second] {
        assert_eq!(reply.await.unwrap(), Some(INDEX));
    }
}
