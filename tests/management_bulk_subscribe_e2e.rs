#[path = "support/management_http.rs"]
mod management_http;

use std::net::SocketAddr;

use management_http::{management_config, request};
use rustmq::{
    broker::{Broker, DeliveryTarget, Outbound, SubscriptionOptions},
    config::Config,
    protocol::{Packet, Publish},
    server::{spawn, RunningServer},
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::mpsc;

const CLIENT: &str = "device";
const NODE: &str = "bulk-node";

async fn start(persistent: bool) -> (TempDir, Config, Broker, RunningServer) {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::write(
        &keys,
        "viewer:viewer-secret:viewer\npub:pub-secret:publisher\n",
    )
    .unwrap();
    let mut cfg = management_config(&keys);
    cfg.node.id = NODE.into();
    cfg.persistence.enabled = persistent;
    cfg.persistence.path = dir.path().join("sessions.redb");
    let broker = Broker::open(&cfg).unwrap();
    let server = spawn(cfg.clone(), broker.clone()).await.unwrap();
    (dir, cfg, broker, server)
}

fn path(id: &str) -> String {
    format!("/api/v5/clients/{id}/subscribe/bulk")
}

async fn admin(addr: SocketAddr, id: &str, batch: Value, expected: u16) -> Value {
    let (status, body) = request(
        addr,
        "POST",
        &path(id),
        "static-admin",
        "static-secret",
        &batch.to_string(),
    )
    .await;
    assert_eq!(status, expected, "POST {}: {body}", path(id));
    serde_json::from_str(&body).unwrap()
}

fn connect(broker: &Broker) -> (u64, bool, mpsc::Receiver<Outbound>) {
    let (tx, rx) = mpsc::channel(16);
    let (token, resumed) = broker.register(CLIENT, false, tx, mpsc::channel(1).0);
    (token, resumed, rx)
}

fn publish(broker: &Broker, sender: &str, topic: &str, qos: u8) {
    broker.publish_from(
        Some(sender),
        Publish {
            dup: false,
            qos,
            retain: true,
            topic: topic.into(),
            packet_id: (qos > 0).then_some(1),
            payload: "sample".into(),
            expires_at: None,
            subscription_identifiers: vec![],
            topic_alias: None,
        },
    );
}

fn expect_publish(rx: &mut mpsc::Receiver<Outbound>, topic: &str, qos: u8, retain: bool) {
    let Outbound::Packet(Packet::Publish(p)) = rx.try_recv().expect("expected a routed PUBLISH")
    else {
        panic!("expected PUBLISH");
    };
    assert_eq!((p.topic.as_str(), p.qos, p.retain), (topic, qos, retain));
    assert_eq!(p.payload.as_ref(), b"sample");
}

fn expect_empty(rx: &mut mpsc::Receiver<Outbound>) {
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn ordered_rows_and_retain_handling_follow_each_occurrence_of_a_filter() {
    let (_dir, _, broker, server) = start(false).await;
    let addr = server.http_addr;
    let (_, _, mut rx) = connect(&broker);
    publish(&broker, "sensor", "state/a", 2);
    let shared = "$share/work/jobs/+";
    let batch = json!([
        {"topic":"state/+", "qos":1, "nl":true, "rap":1, "rh":1},
        {"topic":shared},
        {"topic":"state/+", "qos":2, "nl":1, "rap":true, "rh":1},
        {"topic":"other", "nl":false, "rap":0},
        {"topic":"last", "nl":0, "rap":false}
    ]);
    let result = admin(addr, CLIENT, batch, 200).await;
    let expected = [
        ("state/+", [1, 1, 1, 1]),
        (shared, [0, 0, 0, 0]),
        ("state/+", [2, 1, 1, 1]),
        ("other", [0, 0, 0, 0]),
        ("last", [0, 0, 0, 0]),
    ];
    let rows = result.as_array().unwrap();
    assert_eq!(rows.len(), expected.len());
    for (row, (topic, options)) in rows.iter().zip(expected) {
        assert_eq!(row["node"], NODE);
        assert_eq!(row["clientid"], CLIENT);
        assert_eq!(row["topic"], topic);
        assert_eq!(
            json!([row["qos"], row["nl"], row["rap"], row["rh"]]),
            json!(options)
        );
    }
    // Only the first rh=1 occurrence is new. The replay uses that item's QoS.
    expect_publish(&mut rx, "state/a", 1, true);
    expect_empty(&mut rx);
    admin(addr, CLIENT, json!([{"topic":"state/+", "rh":0}]), 200).await;
    expect_publish(&mut rx, "state/a", 0, true);
    expect_empty(&mut rx);
    publish(&broker, "worker", "jobs/42", 0);
    expect_publish(&mut rx, "jobs/42", 0, false);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn invalid_tail_or_oversized_batch_neither_subscribes_nor_replays() {
    let (_dir, _, broker, server) = start(false).await;
    let addr = server.http_addr;
    let (_, _, mut rx) = connect(&broker);
    publish(&broker, "sensor", "guarded/a", 0);
    let first = json!({"topic":"guarded/#"});
    for bad in [
        json!({}),
        json!({"topic":"bad/#/tail"}),
        json!({"topic":"a","qos":3}),
        json!({"topic":"a","rh":3}),
        json!({"topic":"a","nl":2}),
        json!({"topic":"a","rap":"1"}),
        json!({"topic":"$share/group/a","nl":true}),
    ] {
        admin(addr, CLIENT, json!([first, bad]), 400).await;
        assert!(
            broker.client_subscriptions(CLIENT).unwrap().is_empty(),
            "{bad}"
        );
        expect_empty(&mut rx);
    }
    let batch: Vec<_> = (0..256)
        .map(|n| json!({"topic":format!("limit/{n}")}))
        .collect();
    let mut oversized = batch.clone();
    oversized.insert(0, first);
    admin(addr, CLIENT, json!(oversized), 400).await;
    assert!(broker.client_subscriptions(CLIENT).unwrap().is_empty());
    publish(&broker, "sensor", "guarded/b", 0);
    expect_empty(&mut rx);
    assert_eq!(
        admin(addr, CLIENT, json!(batch), 200)
            .await
            .as_array()
            .unwrap()
            .len(),
        256
    );
    assert_eq!(broker.client_subscriptions(CLIENT).unwrap().len(), 256);
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn only_admin_can_subscribe_and_even_empty_batches_need_an_online_client() {
    let (_dir, _, broker, server) = start(false).await;
    let addr = server.http_addr;
    let (token, _, mut rx) = connect(&broker);
    publish(&broker, "sensor", "guarded", 0);
    for (key, secret, expected) in [
        ("viewer", "viewer-secret", 403),
        ("pub", "pub-secret", 403),
        ("viewer", "wrong", 401),
    ] {
        let (status, body) = request(
            addr,
            "POST",
            &path(CLIENT),
            key,
            secret,
            r#"[{"topic":"guarded"}]"#,
        )
        .await;
        assert_eq!(status, expected, "{key}: {body}");
    }
    assert!(broker.client_subscriptions(CLIENT).unwrap().is_empty());
    expect_empty(&mut rx);
    assert_eq!(admin(addr, CLIENT, json!([]), 200).await, json!([]));
    assert!(broker.unregister(CLIENT, token));
    assert!(broker.client_subscriptions(CLIENT).unwrap().is_empty()); // durable but offline
    for id in [CLIENT, "missing"] {
        for batch in [json!([]), json!([{"topic":"guarded"}])] {
            assert_eq!(
                admin(addr, id, batch, 404).await["code"],
                "CLIENTID_NOT_FOUND"
            );
        }
    }
    assert!(broker.client_subscriptions(CLIENT).unwrap().is_empty());
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn same_filter_on_quic_data_stays_independent_and_only_control_recovers() {
    let (_dir, cfg, broker, server) = start(true).await;
    let (token, _, mut control) = connect(&broker);
    let (tx, mut data) = mpsc::channel(8);
    let target = DeliveryTarget::Data {
        connection: token,
        stream: 7,
    };
    assert!(broker.register_data_stream(CLIENT, token, 7, tx, mpsc::channel(1).0));
    broker
        .subscribe_with_target(CLIENT, target, "device/+", SubscriptionOptions::default())
        .unwrap();
    publish(&broker, "sensor", "device/before", 0);
    expect_publish(&mut data, "device/before", 0, false);
    admin(
        server.http_addr,
        CLIENT,
        json!([{"topic":"device/+","qos":1,"nl":1,"rap":true,"rh":2}]),
        200,
    )
    .await;
    expect_empty(&mut control); // rh=2 suppresses the retained replay
    expect_empty(&mut data);
    publish(&broker, CLIENT, "device/local", 0);
    expect_empty(&mut control); // only control requested No Local
    expect_publish(&mut data, "device/local", 0, false);
    publish(&broker, "sensor", "device/remote", 0);
    expect_publish(&mut control, "device/remote", 0, true);
    expect_publish(&mut data, "device/remote", 0, false);

    server.shutdown().await.unwrap();
    drop(broker);
    let restored = Broker::open(&cfg).unwrap();
    let subs = restored.client_subscriptions(CLIENT).unwrap();
    assert_eq!(subs.len(), 1);
    let sub = &subs[0];
    assert_eq!(
        (
            sub.target,
            sub.topic.as_str(),
            sub.qos,
            sub.nl,
            sub.rap,
            sub.rh
        ),
        ("control", "device/+", 1, true, true, 2)
    );
    let (_, resumed, mut control) = connect(&restored);
    assert!(resumed);
    publish(&restored, "sensor", "device/after", 2);
    expect_publish(&mut control, "device/after", 1, true);
}
