use super::*;
use std::sync::mpsc as sync;
use tempfile::TempDir;

const ID: &str = "subscriber";
const CONTROL: DeliveryTarget = DeliveryTarget::Control;

fn persistence(dir: &TempDir) -> PersistenceConfig {
    PersistenceConfig {
        enabled: true,
        sync: true,
        path: dir.path().join("rustmq.redb"),
        ..PersistenceConfig::default()
    }
}

// Read the validated redb record before Broker::recover can normalize it.
fn saved(config: &PersistenceConfig) -> PersistentSession {
    open_store(config).unwrap().1.sessions.remove(ID).unwrap()
}

fn connect(broker: &Broker, resumed: bool) -> (u64, mpsc::Receiver<Outbound>) {
    let (tx, rx) = mpsc::channel(8);
    let (token, present) = broker.register(ID, false, tx, mpsc::channel(1).0);
    assert_eq!(present, resumed);
    (token, rx)
}

fn publish(qos: u8, topic: &str) -> Publish {
    Publish {
        dup: false,
        qos,
        retain: false,
        topic: topic.into(),
        packet_id: None,
        payload: b"body".as_slice().into(),
        expires_at: None,
        subscription_identifiers: Vec::new(),
        topic_alias: None,
    }
}

fn published(rx: &mut mpsc::Receiver<Outbound>, topic: &str, dup: bool) -> u16 {
    let Outbound::Packet(Packet::Publish(p)) = rx.try_recv().unwrap() else {
        panic!("expected PUBLISH");
    };
    assert_eq!(p.topic, topic);
    assert_eq!(p.dup, dup);
    p.packet_id.unwrap()
}

fn pubrel(rx: &mut mpsc::Receiver<Outbound>, id: u16) {
    assert!(matches!(rx.try_recv(), Ok(Outbound::Packet(Packet::PubRel(got))) if got == id));
}

#[test]
fn forward_qos2_only_first_pubrec_changes_the_saved_phase() {
    let dir = tempfile::tempdir().unwrap();
    let config = persistence(&dir);
    let broker = Broker::with_persistence(1, 0, &config, None).unwrap();
    let (_, mut rx) = connect(&broker, false);
    broker.subscribe(ID, "out", 2).unwrap();
    let first = broker.inner.revision.load(Ordering::Relaxed);
    let forward = || broker.accept_forward("source", publish(2, "out")).unwrap();
    assert_eq!(forward().accepted, 1);
    let id = published(&mut rx, "out", false);
    assert_eq!(forward().accepted, 0); // inflight full, queue disabled
    broker.puback(ID, id); // wrong phase
    broker.retry_due(ID, Duration::ZERO);
    assert_eq!(published(&mut rx, "out", true), id);
    // Admission was the only write so far.
    assert_eq!(broker.inner.revision.load(Ordering::Relaxed), first + 1);
    assert!(broker.pubrec(ID, id));
    pubrel(&mut rx, id);
    assert!(broker.pubrec(ID, id));
    pubrel(&mut rx, id);
    broker.retry_due(ID, Duration::ZERO);
    pubrel(&mut rx, id);
    drop(broker);
    let record = saved(&config);
    assert_eq!(record.revision, first + 1);
    assert_eq!(record.inflight.len(), 1);
    assert!(matches!(
        record.inflight[0].phase,
        PersistentInflightPhase::Comp
    ));
    assert_eq!(record.inflight[0].publish.packet_id, Some(id));

    let broker = Broker::with_persistence(1, 0, &config, None).unwrap();
    let (_, mut rx) = connect(&broker, true);
    pubrel(&mut rx, id);
    let completion = broker.inner.revision.load(Ordering::Relaxed);
    broker.pubcomp(ID, id);
    broker.pubcomp(ID, id);
    assert!(!broker.pubrec(ID, id));
    broker.retry_due(ID, Duration::ZERO);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    drop(broker);
    let record = saved(&config);
    assert_eq!(record.revision, completion);
    assert!(record.inflight.is_empty());
}

#[test]
fn data_replacing_control_in_shared_fifo_is_a_durable_eviction() {
    let dir = tempfile::tempdir().unwrap();
    let config = persistence(&dir);
    let broker = Broker::with_persistence(1, 1, &config, None).unwrap();
    let (token, rx) = connect(&broker, false);
    let data = DeliveryTarget::Data {
        connection: token,
        stream: 1,
    };
    assert!(broker.register_data_stream(ID, token, 1, mpsc::channel(2).0, mpsc::channel(1).0));
    let first = broker.inner.revision.load(Ordering::Relaxed);
    drop(rx); // A failed channel send does not undo a durable inflight insertion.
    assert!(!broker.send_or_queue_qos1(ID, CONTROL, publish(1, "inflight")));
    assert!(broker.send_or_queue_qos1(ID, CONTROL, publish(1, "queued")));
    assert!(broker.send_or_queue_qos1(ID, data, publish(2, "replace-control")));
    assert!(broker.send_or_queue_qos1(ID, data, publish(2, "replace-data")));
    drop(broker);
    let record = saved(&config);
    assert_eq!(record.revision, first + 2);
    assert!(record.offline_queue.is_empty());
    let id = record.inflight[0].publish.packet_id.unwrap();

    let broker = Broker::with_persistence(1, 1, &config, None).unwrap();
    let (_, mut rx) = connect(&broker, true);
    assert_eq!(published(&mut rx, "inflight", true), id);
    let completion = broker.inner.revision.load(Ordering::Relaxed);
    broker.puback(ID, id);
    broker.puback(ID, id);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    drop(broker);
    let record = saved(&config);
    assert_eq!(record.revision, completion);
    assert!(record.inflight.is_empty());
}

#[test]
fn data_only_ack_and_promotion_do_not_snapshot_but_control_promotion_does() {
    let dir = tempfile::tempdir().unwrap();
    let config = persistence(&dir);
    let broker = Broker::with_persistence(1, 1, &config, None).unwrap();
    let (token, mut rx) = connect(&broker, false);
    let data = DeliveryTarget::Data {
        connection: token,
        stream: 1,
    };
    let (tx, mut data_rx) = mpsc::channel(2);
    assert!(broker.register_data_stream(ID, token, 1, tx, mpsc::channel(1).0));
    let first = broker.inner.revision.load(Ordering::Relaxed);
    assert!(broker.send_or_queue_qos1(ID, data, publish(2, "data1")));
    assert!(broker.send_or_queue_qos1(ID, data, publish(1, "data2")));
    let id = published(&mut data_rx, "data1", false);
    assert!(broker.pubrec_target(ID, data, id));
    pubrel(&mut data_rx, id);
    broker.pubcomp_target(ID, data, id);
    let id = published(&mut data_rx, "data2", false);
    assert_eq!(broker.inner.revision.load(Ordering::Relaxed), first);
    assert!(broker.send_or_queue_qos1(ID, CONTROL, publish(1, "control")));
    broker.puback_target(ID, data, id);
    let id = published(&mut rx, "control", false);
    drop(broker);
    let record = saved(&config);
    assert_eq!(record.revision, first + 1);
    assert_eq!(record.inflight.len(), 1);
    assert_eq!(record.inflight[0].publish.packet_id, Some(id));
    assert!(record.offline_queue.is_empty());
}

#[test]
fn retry_persists_control_expiration_but_not_data_only_expiration() {
    let dir = tempfile::tempdir().unwrap();
    let config = persistence(&dir);
    let broker = Broker::with_persistence(2, 0, &config, None).unwrap();
    let (token, _rx) = connect(&broker, false);
    let data = DeliveryTarget::Data {
        connection: token,
        stream: 1,
    };
    let (tx, _data_rx) = mpsc::channel(1);
    assert!(broker.register_data_stream(ID, token, 1, tx, mpsc::channel(1).0));
    assert!(broker.send_or_queue_qos1(ID, data, publish(1, "data")));
    assert!(broker.send_or_queue_qos1(ID, CONTROL, publish(1, "control")));
    let next = broker.inner.revision.load(Ordering::Relaxed);
    // Make each retry encounter one due deadline without a wall-clock sleep.
    broker.inner.sessions.get_mut(ID).unwrap().inflight[0]
        .publish
        .expires_at = Some(Instant::now());
    broker.retry_due(ID, Duration::MAX);
    assert_eq!(broker.inner.revision.load(Ordering::Relaxed), next);
    broker.inner.sessions.get_mut(ID).unwrap().inflight[0]
        .publish
        .expires_at = Some(Instant::now());
    broker.retry_due(ID, Duration::MAX);
    drop(broker);
    let record = saved(&config);
    assert_eq!(record.revision, next);
    assert!(record.inflight.is_empty());
}

#[test]
fn zero_expiry_active_will_survives_outbound_handshake_and_fires_on_restart() {
    let dir = tempfile::tempdir().unwrap();
    let config = persistence(&dir);
    let broker = Broker::with_persistence(1, 0, &config, None).unwrap();
    let (tx, mut rx) = mpsc::channel(2);
    broker.register_with_expiry(
        ID,
        ConnectionOptions {
            clean_start: true,
            expiry_interval: 0,
            receive_maximum: 1,
            will: Some(Will {
                topic: "will".into(),
                payload: b"gone".as_slice().into(),
                qos: 0,
                retain: true,
                delay_interval: 60,
                message_expiry_interval: None,
            }),
            publisher_username: None,
            publisher_peerhost: [127, 0, 0, 1].into(),
        },
        tx,
        mpsc::channel(1).0,
    );
    let first = broker.inner.revision.load(Ordering::Relaxed);
    assert!(broker.send_or_queue_qos1(ID, CONTROL, publish(2, "out")));
    let id = published(&mut rx, "out", false);
    assert!(broker.pubrec(ID, id));
    pubrel(&mut rx, id);
    broker.pubcomp(ID, id);
    assert_eq!(broker.inner.revision.load(Ordering::Relaxed), first);
    drop(broker);
    let record = saved(&config);
    assert!(record.inflight.is_empty());
    assert!(record.active_will.is_some());
    let broker = Broker::with_persistence(1, 0, &config, None).unwrap();
    assert!(broker.get_client(ID, "local").is_none());
    assert_eq!(broker.get_retained("will").unwrap().payload, b"gone");
}

// Pause the first Comp write at the synchronous writer boundary. A second PUBREC
// must neither write another Comp nor expose PUBREL while that write is outstanding.
struct PhaseGate {
    entered: sync::Sender<()>,
    release: Mutex<Option<sync::Receiver<()>>>,
}

impl DurableStore for PhaseGate {
    fn apply(&self, ops: Vec<StoreOperation>) -> Result<()> {
        let writes_comp = ops.iter().any(|op| match op {
            StoreOperation::PutSession { record, .. } => record
                .inflight
                .iter()
                .any(|entry| matches!(entry.phase, PersistentInflightPhase::Comp)),
            _ => false,
        });
        if writes_comp {
            let release = self
                .release
                .lock()
                .unwrap()
                .take()
                .expect("unexpected duplicate phase write");
            self.entered.send(()).unwrap();
            release.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        Ok(())
    }
    fn apply_immediate(&self, ops: Vec<StoreOperation>) -> Result<()> {
        self.apply(ops)
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
    fn is_enabled(&self) -> bool {
        true
    }
}

#[test]
fn duplicate_pubrec_waits_for_the_first_transition_before_replying() {
    let (entered, applying) = sync::channel();
    let (release, wait) = sync::channel();
    let gate = PhaseGate {
        entered,
        release: Mutex::new(Some(wait)),
    };
    let broker = Broker::from_store(
        1,
        0,
        Arc::new(gate),
        1,
        HashMap::new(),
        HashMap::new(),
        HashMap::new(),
    );
    let (_, mut rx) = connect(&broker, false);
    assert!(broker.send_or_queue_qos1(ID, CONTROL, publish(2, "out")));
    let id = published(&mut rx, "out", false);
    let broker = &broker;
    std::thread::scope(|scope| {
        scope.spawn(|| assert!(broker.pubrec(ID, id)));
        applying.recv_timeout(Duration::from_secs(5)).unwrap();
        let (started, starting) = sync::sync_channel(0);
        let (done, completed) = sync::channel();
        scope.spawn(move || {
            started.send(()).unwrap();
            assert!(broker.pubrec(ID, id));
            done.send(()).unwrap();
        });
        starting.recv().unwrap();
        let early = completed.recv_timeout(Duration::from_millis(50));
        let before_commit = rx.try_recv();
        release.send(()).unwrap();
        assert!(matches!(early, Err(sync::RecvTimeoutError::Timeout)));
        assert!(matches!(
            before_commit,
            Err(mpsc::error::TryRecvError::Empty)
        ));
        completed.recv_timeout(Duration::from_secs(5)).unwrap();
    });
    pubrel(&mut rx, id);
    pubrel(&mut rx, id);
}

#[test]
fn bulk_unsubscribe_saves_one_session_revision_only_if_changed() {
    let dir = tempfile::tempdir().unwrap();
    let config = persistence(&dir);
    let broker = Broker::with_persistence(1, 0, &config, None).unwrap();
    let (_, _rx) = connect(&broker, false);
    for topic in ["one", "two"] {
        broker.subscribe(ID, topic, 0).unwrap();
    }
    let before = broker.inner.revision.load(Ordering::Relaxed);
    assert_eq!(
        broker
            .admin_unsubscribe_batch(ID, ["one", "two", "one"])
            .unwrap(),
        Some(2)
    );
    assert_eq!(broker.inner.revision.load(Ordering::Relaxed), before + 1);
    assert_eq!(
        broker.admin_unsubscribe_batch(ID, ["one", "two"]).unwrap(),
        Some(0)
    );
    assert_eq!(broker.inner.revision.load(Ordering::Relaxed), before + 1);
}

#[test]
fn bulk_subscribe_commits_the_subscription_set_once_before_retained_delivery() {
    let dir = tempfile::tempdir().unwrap();
    let config = persistence(&dir);
    let broker = Broker::with_persistence(1, 0, &config, None).unwrap();
    let (_, mut rx) = connect(&broker, false);
    broker.publish(Publish {
        retain: true,
        ..publish(1, "state")
    });
    let before = broker.inner.revision.load(Ordering::Relaxed);
    let opts = SubscriptionOptions {
        qos: 1,
        retain_handling: 1,
        ..Default::default()
    };
    let items = [("state", opts), ("other", opts), ("state", opts)];
    broker.admin_subscribe_batch(ID, items).unwrap().unwrap();
    let packet_id = published(&mut rx, "state", false);
    // One revision for all subscriptions, and a separate one for the inflight PUBLISH.
    assert_eq!(broker.inner.revision.load(Ordering::Relaxed), before + 2);
    broker.admin_subscribe_batch(ID, items).unwrap().unwrap();
    assert_eq!(broker.inner.revision.load(Ordering::Relaxed), before + 2);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    drop(broker);
    let record = saved(&config);
    assert_eq!(record.subscriptions.len(), 2);
    assert_eq!(record.inflight.len(), 1);
    assert_eq!(record.inflight[0].publish.packet_id, Some(packet_id));
}

#[tokio::test]
async fn a_pending_keepalive_update_cannot_cross_takeover_or_write_a_session() {
    let dir = tempfile::tempdir().unwrap();
    let config = persistence(&dir);
    let broker = Broker::with_persistence(1, 0, &config, None).unwrap();
    let open = |interval| {
        let (updates, rx) = mpsc::channel(1);
        let (token, _) = broker.register_authorized_with_admin(
            ID,
            None,
            ConnectionOptions {
                clean_start: false,
                expiry_interval: u32::MAX,
                receive_maximum: 1,
                will: None,
                publisher_username: None,
                publisher_peerhost: [127, 0, 0, 1].into(),
            },
            ClientRegistration {
                proto_ver: None,
                sender: mpsc::channel(1).0,
                disconnect: mpsc::channel(1).0,
                administrative_disconnect: mpsc::channel(1).0,
                authorization: None,
                keepalive: Some(LiveKeepalive { interval, updates }),
            },
        );
        (token, rx)
    };
    let (old, mut old_rx) = open(30);
    let (result, ()) = tokio::join!(broker.set_client_keepalive(ID, 7), async {
        let pending = old_rx.recv().await.unwrap();
        let (new, _new_rx) = open(60);
        let revision = broker.inner.revision.load(Ordering::Relaxed);
        pending
            .reply
            .send(broker.apply_client_keepalive(ID, old, pending.interval, "local"))
            .unwrap();
        assert_eq!(broker.get_client(ID, "local").unwrap().keepalive, Some(60));
        assert_eq!(
            broker
                .apply_client_keepalive(ID, new, 9, "local")
                .unwrap()
                .keepalive,
            Some(9)
        );
        assert_eq!(broker.inner.revision.load(Ordering::Relaxed), revision);
    });
    assert!(result.unwrap().is_none());
    drop(broker);
    let restored = Broker::with_persistence(1, 0, &config, None).unwrap();
    let client = restored.get_client(ID, "local").unwrap();
    assert!(!client.online);
    assert!(client.keepalive.is_none());
}
