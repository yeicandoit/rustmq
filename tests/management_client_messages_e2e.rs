#[path = "support/management_http.rs"]
mod management_http;

use management_http::{management_config, request};
use rustmq::{
    broker::{Broker, DeliveryTarget, Outbound},
    config::Config,
    protocol::{Packet, Publish},
    server::{spawn, RunningServer},
};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::mpsc;

const ID: &str = "subscriber";
const QUEUE: &str = "mqueue_messages";
const FLIGHT: &str = "inflight_messages";
const VIEWER: (&str, &str) = ("view", "view-secret");
const PUBLISHER: (&str, &str) = ("pub", "pub-secret");

fn config(dir: &TempDir, max_page_limit: usize) -> Config {
    let keys = dir.path().join("keys");
    std::fs::write(&keys, "view:view-secret:viewer\npub:pub-secret:publisher\n").unwrap();
    let mut cfg = management_config(&keys);
    cfg.management.max_page_limit = max_page_limit;
    cfg
}

fn connect(b: &Broker) -> (u64, mpsc::Receiver<Outbound>) {
    let (tx, rx) = mpsc::channel(16);
    let (token, present) = b.register(ID, false, tx, mpsc::channel(1).0);
    assert!(!present);
    (token, rx)
}

fn message(topic: &str, qos: u8, retain: bool, payload: &'static [u8]) -> Publish {
    Publish {
        topic: topic.into(),
        qos,
        retain,
        payload: payload.into(),
        packet_id: None,
        dup: false,
        expires_at: None,
        subscription_identifiers: vec![],
        topic_alias: None,
    }
}

// Obtain packet IDs from the actual outbound PUBLISH, independently of management JSON.
fn published(rx: &mut mpsc::Receiver<Outbound>, topic: &str) -> u16 {
    let Outbound::Packet(Packet::Publish(p)) = rx.try_recv().unwrap() else {
        panic!("expected PUBLISH for {topic}");
    };
    assert_eq!(p.topic, topic);
    p.packet_id.unwrap()
}

fn row(p: &Publish) -> Value {
    json!({"topic":p.topic, "qos":p.qos, "retain":p.retain, "payload_size":p.payload.len(), "target":"control"})
}

fn data_row(p: &Publish, stream: u64) -> Value {
    let mut r = row(p);
    r["target"] = json!("quic_data");
    r["stream_id"] = json!(stream);
    r
}

fn inflight(mut r: Value, packet_id: u16, phase: &str) -> Value {
    r["packet_id"] = json!(packet_id);
    r["phase"] = json!(phase);
    r
}

async fn get(
    s: &RunningServer,
    id: &str,
    endpoint: &str,
    query: &str,
    key: (&str, &str),
    expected: u16,
) -> String {
    let path = format!("/api/v5/clients/{id}/{endpoint}{query}");
    let (status, body) = request(s.http_addr, "GET", &path, key.0, key.1, "").await;
    assert_eq!(status, expected, "GET {path} as {}: {body}", key.0);
    body
}

// Compare complete objects, not selected fields: even a null payload or stream_id is an extra key.
async fn page(
    s: &RunningServer,
    endpoint: &str,
    query: &str,
    n: usize,
    limit: usize,
    all: &[Value],
) {
    let body = get(s, ID, endpoint, query, VIEWER, 200).await;
    let actual: Value = serde_json::from_str(&body).unwrap();
    let start = ((n - 1) * limit).min(all.len());
    let end = (start + limit).min(all.len());
    assert_eq!(
        actual,
        json!({"data": &all[start..end], "meta": {
            "page":n, "limit":limit, "count":all.len(), "hasnext":end < all.len()
        }}),
        "{endpoint}{query}"
    );
}

#[tokio::test]
async fn pages_are_read_only_and_follow_outbound_acknowledgements() {
    let dir = tempfile::tempdir().unwrap();
    let b = Broker::with_limits(2, 8);
    let s = spawn(config(&dir, 2), b.clone()).await.unwrap();
    let (_, mut rx) = connect(&b);
    let a = message("zulu", 1, false, b"secret");
    let b2 = message("alpha", 2, true, b"\xff\x00");
    let c = message("third", 2, false, b"third body");
    let d = message("fourth", 1, true, b"");
    let e = message("fifth", 1, false, b"last");
    for p in [&a, &b2, &c, &d, &e] {
        b.deliver_prepared(ID, p.clone());
    }
    let aid = published(&mut rx, &a.topic);
    let bid = published(&mut rx, &b2.topic);
    let initial = [
        inflight(row(&a), aid, "await_puback"),
        inflight(row(&b2), bid, "await_pubrec"),
    ];
    let queued = [row(&c), row(&d), row(&e)];
    for _ in 0..2 {
        for (endpoint, rows) in [(QUEUE, queued.as_slice()), (FLIGHT, initial.as_slice())] {
            page(&s, endpoint, "", 1, 2, rows).await;
            page(&s, endpoint, "?page=1&limit=1", 1, 1, rows).await;
            page(&s, endpoint, "?page=2&limit=1&payload=none", 2, 1, rows).await;
            page(&s, endpoint, "?page=2", 2, 2, rows).await;
            page(&s, endpoint, "?page=4&limit=1", 4, 1, rows).await;
        }
    }

    b.puback(ID, aid);
    let cid = published(&mut rx, &c.topic);
    let third = inflight(row(&c), cid, "await_pubrec");
    page(&s, FLIGHT, "", 1, 2, &[initial[1].clone(), third.clone()]).await;
    page(&s, QUEUE, "", 1, 2, &queued[1..]).await;
    assert!(b.pubrec(ID, bid));
    assert!(matches!(rx.try_recv(), Ok(Outbound::Packet(Packet::PubRel(id))) if id == bid));
    page(
        &s,
        FLIGHT,
        "",
        1,
        2,
        &[inflight(row(&b2), bid, "await_pubcomp"), third.clone()],
    )
    .await;
    page(&s, QUEUE, "", 1, 2, &queued[1..]).await;
    b.pubcomp(ID, bid);
    let did = published(&mut rx, &d.topic);
    page(
        &s,
        FLIGHT,
        "",
        1,
        2,
        &[third, inflight(row(&d), did, "await_puback")],
    )
    .await;
    page(&s, QUEUE, "", 1, 2, &queued[2..]).await;
    s.shutdown().await.unwrap();
}

#[tokio::test]
async fn query_limits_roles_and_missing_sessions() {
    for (configured, cap) in [(3, 3), (150, 100)] {
        let dir = tempfile::tempdir().unwrap();
        let b = Broker::new();
        let s = spawn(config(&dir, configured), b.clone()).await.unwrap();
        let (_token, _rx) = connect(&b);
        for endpoint in [QUEUE, FLIGHT] {
            page(&s, endpoint, "?payload=none", 1, cap, &[]).await;
            page(&s, endpoint, &format!("?limit={cap}"), 1, cap, &[]).await;
            get(
                &s,
                ID,
                endpoint,
                &format!("?limit={}", cap + 1),
                VIEWER,
                400,
            )
            .await;
            for query in [
                "?payload=other",
                "?payload=",
                "?unknown=1",
                "?limit=0",
                "?page=0",
                "?page=no",
            ] {
                get(&s, ID, endpoint, query, VIEWER, 400).await;
            }
            for mode in ["plain", "base64"] {
                get(&s, ID, endpoint, &format!("?payload={mode}"), VIEWER, 403).await;
                get(
                    &s,
                    "missing",
                    endpoint,
                    &format!("?payload={mode}"),
                    VIEWER,
                    403,
                )
                .await;
                get(
                    &s,
                    ID,
                    endpoint,
                    &format!("?payload={mode}"),
                    PUBLISHER,
                    403,
                )
                .await;
            }
            get(&s, ID, endpoint, "", PUBLISHER, 403).await;
            let missing = get(&s, "missing", endpoint, "", VIEWER, 404).await;
            assert_eq!(
                serde_json::from_str::<Value>(&missing).unwrap()["code"],
                "CLIENTID_NOT_FOUND"
            );
        }
        s.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn offline_session_retains_fifo_and_pubrel_phase_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&dir, 10);
    cfg.mqtt.inflight_limit = 1;
    cfg.persistence.enabled = true;
    cfg.persistence.sync = true;
    cfg.persistence.path = dir.path().join("sessions.redb");
    let b = Broker::open(&cfg).unwrap();
    let s = spawn(cfg.clone(), b.clone()).await.unwrap();
    let (token, mut rx) = connect(&b);
    let first = message("held", 2, true, b"durable");
    let second = message("queued-online", 2, false, b"online");
    let last = message("queued-offline", 1, true, b"offline");
    b.deliver_prepared(ID, first.clone());
    let id = published(&mut rx, &first.topic);
    b.deliver_prepared(ID, second.clone());
    assert!(b.pubrec(ID, id));
    assert!(b.disconnect_normally(ID, token));
    b.deliver_prepared(ID, last.clone());
    let held = [inflight(row(&first), id, "await_pubcomp")];
    let fifo = [row(&second), row(&last)];
    page(&s, FLIGHT, "", 1, 10, &held).await;
    page(&s, QUEUE, "", 1, 10, &fifo).await;
    s.shutdown().await.unwrap();
    drop(b);

    // Reopen the same store and inspect it before any client reconnects.
    let recovered = Broker::open(&cfg).unwrap();
    let s = spawn(cfg, recovered).await.unwrap();
    page(&s, FLIGHT, "", 1, 10, &held).await;
    page(&s, QUEUE, "", 1, 10, &fifo).await;
    s.shutdown().await.unwrap();
}

#[tokio::test]
async fn closing_quic_stream_removes_only_its_deliveries() {
    let dir = tempfile::tempdir().unwrap();
    let b = Broker::with_limits(2, 8);
    let s = spawn(config(&dir, 10), b.clone()).await.unwrap();
    let (connection, mut control_rx) = connect(&b);
    let stream = 12;
    let target = DeliveryTarget::Data { connection, stream };
    let (tx, mut data_rx) = mpsc::channel(4);
    assert!(b.register_data_stream(ID, connection, stream, tx, mpsc::channel(1).0));
    let keep = message("control", 1, false, b"keep");
    let data = message("data", 2, true, b"stream body");
    let stale = message("queued-data", 1, true, b"stale");
    let next = message("queued-control", 2, false, b"next");
    b.deliver_prepared(ID, keep.clone());
    b.deliver_prepared_target(ID, target, data.clone());
    b.deliver_prepared_target(ID, target, stale.clone());
    b.deliver_prepared(ID, next.clone());
    let keep = inflight(
        row(&keep),
        published(&mut control_rx, &keep.topic),
        "await_puback",
    );
    let data = inflight(
        data_row(&data, stream),
        published(&mut data_rx, &data.topic),
        "await_pubrec",
    );
    page(&s, FLIGHT, "", 1, 10, &[keep.clone(), data]).await;
    page(
        &s,
        QUEUE,
        "",
        1,
        10,
        &[data_row(&stale, stream), row(&next)],
    )
    .await;
    b.unregister_data_stream(ID, connection, stream);
    let promoted = inflight(
        row(&next),
        published(&mut control_rx, &next.topic),
        "await_pubrec",
    );
    page(&s, FLIGHT, "", 1, 10, &[keep, promoted]).await;
    page(&s, QUEUE, "", 1, 10, &[]).await;
    s.shutdown().await.unwrap();
}

#[tokio::test]
async fn admin_payload_formats_and_whole_page_budgets() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&dir, 10);
    cfg.management.bearer_enabled = true;
    cfg.management.dashboard_username = Some("ops".into());
    cfg.management.dashboard_password = Some("Test-pass-42".into());
    let b = Broker::with_limits(2, 8);
    let s = spawn(cfg, b.clone()).await.unwrap();
    let (_, _rx) = connect(&b);
    for topic in ["a", "b"] {
        b.deliver_prepared(ID, message(topic, 1, false, b"\xff\0"));
    }
    b.deliver_prepared(ID, message("txt", 1, false, "π\n\"".as_bytes()));
    b.deliver_prepared(ID, message("empty", 1, false, b""));
    let admin = ("static-admin", "static-secret");
    let read = async |endpoint: &str, query: &str, expected| {
        let body = get(&s, ID, endpoint, query, admin, expected).await;
        serde_json::from_str::<Value>(&body).unwrap()
    };
    // Two binary bodies of 2 bytes each encode to 8 bytes altogether.
    let bin = read(FLIGHT, "?payload=base64&max_payload_bytes=8", 200).await;
    for i in [0, 1] {
        assert_eq!(bin["data"][i]["payload"], "/wA=");
    }
    assert_eq!(bin["meta"]["count"], 2);
    for query in [
        "?payload=base64&max_payload_bytes=7",
        "?payload=base64&limit=1&max_payload_bytes=3",
    ] {
        let denied = read(FLIGHT, query, 413).await;
        assert_eq!(denied["code"], "PAYLOAD_TOO_LARGE");
        assert!(denied.get("data").is_none());
    }
    assert_eq!(
        read(FLIGHT, "?payload=plain", 400).await["code"],
        "BAD_REQUEST"
    );
    let plain = read(QUEUE, "?payload=plain&max_payload_bytes=4", 200).await;
    assert_eq!(plain["data"][0]["payload"], "π\n\"");
    assert_eq!(plain["data"][1]["payload"], "");
    read(QUEUE, "?payload=plain&max_payload_bytes=3", 413).await;
    for budget in ["0", "-1", "1048577", "abc"] {
        read(
            QUEUE,
            &format!("?payload=plain&max_payload_bytes={budget}"),
            400,
        )
        .await;
    }
    for query in ["", "?payload=none&max_payload_bytes=1"] {
        let meta = read(QUEUE, query, 200).await;
        assert!(meta["data"][0].get("payload").is_none());
        assert_eq!(meta["data"][0]["payload_size"], 4);
    }
    // Authenticate a Dashboard administrator through the normal Bearer login.
    let (status, reply) = request(
        s.http_addr,
        "POST",
        "/api/v5/login",
        admin.0,
        admin.1,
        r#"{"username":"ops","password":"Test-pass-42"}"#,
    )
    .await;
    assert_eq!(status, 200);
    let login: Value = serde_json::from_str(&reply).unwrap();
    let (status, headers, body) = management_http::request_with_auth(
        s.http_addr,
        "GET",
        &format!("/api/v5/clients/{ID}/{QUEUE}?payload=base64"),
        &format!("Bearer {}", login["token"].as_str().unwrap()),
        "",
    )
    .await;
    assert_eq!(status, 200);
    assert!(headers
        .lines()
        .any(|line| line.eq_ignore_ascii_case("Cache-Control: no-store")));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["data"][0]["payload"],
        "z4AKIg=="
    );
    let mut large = message("large", 1, false, b"");
    large.payload = vec![b'x'; 1_048_577].into();
    b.deliver_prepared(ID, large);
    let too_large = read(QUEUE, "?page=3&limit=1&payload=plain", 413).await;
    assert_eq!(too_large["code"], "PAYLOAD_TOO_LARGE");
    let sizes = read(QUEUE, "?page=3&limit=1", 200).await;
    assert_eq!(sizes["data"][0]["payload_size"], 1_048_577);
    s.shutdown().await.unwrap();
}
