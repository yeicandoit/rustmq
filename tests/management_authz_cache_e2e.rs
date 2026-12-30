#[path = "support/management_http.rs"]
mod management_http;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use management_http::{management_config, request};
use rustmq::{
    broker::Broker,
    protocol::{decode_packet, encode_packet, Packet, ProtocolVersion::V5, Publish},
    server::{spawn, RunningServer},
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

type Key = (&'static str, &'static str);
const ADMIN: Key = ("static-admin", "static-secret");
const VIEWER: Key = ("view", "view-secret");
const PUBLISHER: Key = ("pub", "pub-secret");
const WAIT: Duration = Duration::from_secs(2);

async fn start(limit: usize) -> RunningServer {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::write(&keys, "view:view-secret:viewer\npub:pub-secret:publisher\n").unwrap();
    let mut cfg = management_config(&keys);
    cfg.management.max_page_limit = limit;
    cfg.authorization.rules = serde_json::from_value(json!([
        {"action":"all", "permission":"deny", "topics":["blocked/#"]}
    ]))
    .unwrap();
    spawn(cfg, Broker::new()).await.unwrap()
}

async fn cache(s: &RunningServer, id: &str, method: &str, key: Key, expected: u16) -> Value {
    let path = format!("/api/v5/clients/{id}/authorization/cache");
    let (status, body) = request(s.http_addr, method, &path, key.0, key.1, "").await;
    assert_eq!(status, expected, "{method} {path} as {}: {body}", key.0);
    if status == 204 {
        assert!(body.is_empty());
        Value::Null
    } else {
        serde_json::from_str(&body).unwrap()
    }
}

async fn get(s: &RunningServer, id: &str) -> Value {
    cache(s, id, "GET", ADMIN, 200).await
}

// The broker codec doesn't encode CONNECT or SUBSCRIBE. All fixture frames are <128 bytes.
async fn send_request(c: &mut TcpStream, header: u8, prefix: &[u8], text: &str, suffix: &[u8]) {
    let mut frame = vec![header, 0];
    frame.extend_from_slice(prefix);
    frame.extend_from_slice(&u16::try_from(text.len()).unwrap().to_be_bytes());
    frame.extend_from_slice(text.as_bytes());
    frame.extend_from_slice(suffix);
    assert!(frame.len() - 2 < 128);
    frame[1] = (frame.len() - 2) as u8;
    c.write_all(&frame).await.unwrap();
}

async fn recv(c: &mut TcpStream) -> BytesMut {
    timeout(WAIT, async {
        let mut head = [0; 2];
        c.read_exact(&mut head).await.unwrap();
        assert!(head[1] < 128);
        let mut frame = BytesMut::from(&head[..]);
        frame.resize(2 + usize::from(head[1]), 0);
        c.read_exact(&mut frame[2..]).await.unwrap();
        frame
    })
    .await
    .expect("MQTT response timed out")
}

async fn client(s: &RunningServer, id: &str, resumed: bool) -> TcpStream {
    let mut c = TcpStream::connect(s.mqtt_addr).await.unwrap();
    // MQTT 5, Clean Start=false, Session Expiry Interval=120 seconds.
    send_request(
        &mut c,
        0x10,
        b"\x00\x04MQTT\x05\x00\x00\x1e\x05\x11\x00\x00\x00\x78",
        id,
        &[],
    )
    .await;
    let ack = recv(&mut c).await;
    assert_eq!(ack[0], 0x20);
    assert_eq!(&ack[2..4], &[u8::from(resumed), 0]);
    c
}

async fn expect(c: &mut TcpStream, packet: Packet) {
    assert_eq!(recv(c).await.freeze(), encode_packet(&packet, V5).unwrap());
}

async fn subscribe(c: &mut TcpStream, filter: &str, qos: u8, code: u8) {
    send_request(c, 0x82, &[0, 1, 0], filter, &[qos]).await;
    expect(
        c,
        Packet::SubAck {
            packet_id: 1,
            codes: vec![code],
        },
    )
    .await;
}

async fn publish(c: &mut TcpStream, topic: &str, retain: bool, allowed: bool) {
    let packet = Packet::Publish(Publish {
        topic: topic.into(),
        qos: 1,
        retain,
        payload: "sample".into(),
        packet_id: Some(1),
        dup: false,
        expires_at: None,
        subscription_identifiers: vec![],
        topic_alias: None,
    });
    c.write_all(&encode_packet(&packet, V5).unwrap())
        .await
        .unwrap();
    let ack = if allowed {
        Packet::PubAck(1)
    } else {
        Packet::PubAckReason {
            packet_id: 1,
            reason_code: 0x87,
        }
    };
    expect(c, ack).await;
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

#[tokio::test]
async fn mqtt_decisions_are_mru_and_clear_preserves_acl_and_subscription() {
    let s = start(16).await;
    let mut device = client(&s, "device", false).await;
    assert_eq!(get(&s, "device").await, json!([]));
    let start = now_ms();
    publish(&mut device, "blocked/x", true, false).await;
    subscribe(&mut device, "$share/work/jobs/+", 0, 0).await;
    subscribe(&mut device, "blocked/+", 2, 0x87).await;
    publish(&mut device, "reports", false, true).await;
    let end = now_ms();
    // Separate insertion from both observation and the later cache hit, even at ms resolution.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let first = get(&s, "device").await;
    let expected = [
        (
            json!({"action_type":"publish","qos":1,"retain":false}),
            "reports",
            "allow",
        ),
        (
            json!({"action_type":"subscribe","qos":2}),
            "blocked/+",
            "deny",
        ),
        (
            json!({"action_type":"subscribe","qos":0}),
            "jobs/+",
            "allow",
        ),
        (
            json!({"action_type":"publish","qos":1,"retain":true}),
            "blocked/x",
            "deny",
        ),
    ];
    let rows = first.as_array().unwrap();
    assert_eq!(rows.len(), expected.len());
    for (row, (access, topic, result)) in rows.iter().zip(expected) {
        let time = row["updated_time"].as_u64().unwrap();
        assert!((start..=end).contains(&time), "{row}");
        assert_eq!(
            *row,
            json!({"access":access,"topic":topic,"result":result,"updated_time":time})
        );
    }
    publish(&mut device, "blocked/x", true, false).await;
    assert_eq!(
        get(&s, "device").await,
        json!([rows[3], rows[0], rows[1], rows[2]])
    );
    for _ in 0..2 {
        cache(&s, "device", "DELETE", ADMIN, 204).await;
        assert_eq!(get(&s, "device").await, json!([]));
    }
    let mut peer = client(&s, "peer", false).await;
    publish(&mut peer, "jobs/42", false, true).await;
    let delivery = decode_packet(&mut recv(&mut device).await, V5, 128).unwrap();
    assert!(
        matches!(delivery, Some(Packet::Publish(p)) if p.topic == "jobs/42" && p.payload.as_ref() == b"sample")
    );
    assert_eq!(get(&s, "device").await, json!([]));
    let inserted = now_ms();
    publish(&mut device, "blocked/x", true, false).await;
    let new = get(&s, "device").await;
    let mut denied = rows[3].clone();
    let time = new[0]["updated_time"].as_u64().unwrap();
    assert!((inserted..=now_ms()).contains(&time) && time > end);
    denied["updated_time"] = json!(time);
    assert_eq!(new, json!([denied]));
    s.shutdown().await.unwrap();
}

#[tokio::test]
async fn takeover_and_disconnect_scope_cache_to_the_live_connection() {
    let s = start(16).await;
    let mut old = client(&s, "durable", false).await;
    let mut peer = client(&s, "peer", false).await;
    publish(&mut old, "old", false, true).await;
    publish(&mut peer, "independent", false, true).await;
    assert_eq!(get(&s, "durable").await[0]["topic"], "old");
    let independent = get(&s, "peer").await;
    assert_eq!(independent[0]["topic"], "independent");
    let mut current = client(&s, "durable", true).await;
    timeout(WAIT, old.read_to_end(&mut Vec::new()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(get(&s, "durable").await, json!([]));
    publish(&mut current, "new", false, true).await;
    assert_eq!(get(&s, "durable").await[0]["topic"], "new");
    cache(&s, "durable", "DELETE", ADMIN, 204).await;
    assert_eq!(get(&s, "durable").await, json!([]));
    assert_eq!(get(&s, "peer").await, independent);
    current.write_all(&[0xe0, 0]).await.unwrap();
    timeout(WAIT, current.read_to_end(&mut Vec::new()))
        .await
        .unwrap()
        .unwrap();
    for id in ["durable", "missing"] {
        for method in ["GET", "DELETE"] {
            assert_eq!(
                cache(&s, id, method, ADMIN, 404).await["code"],
                "CLIENTID_NOT_FOUND"
            );
        }
    }
    let _resumed = client(&s, "durable", true).await; // The offline session really existed.
    s.shutdown().await.unwrap();
}

#[tokio::test]
async fn role_checks_and_read_limit_do_not_prevent_admin_clear() {
    let s = start(1).await;
    let mut c = client(&s, "device", false).await;
    publish(&mut c, "report", false, true).await;
    let at_limit = get(&s, "device").await;
    assert_eq!(at_limit.as_array().unwrap().len(), 1);
    assert_eq!(cache(&s, "device", "GET", VIEWER, 200).await, at_limit);
    cache(&s, "device", "DELETE", VIEWER, 403).await;
    for method in ["GET", "DELETE"] {
        cache(&s, "device", method, PUBLISHER, 403).await;
        cache(&s, "device", method, ("view", "wrong"), 401).await;
    }
    assert_eq!(get(&s, "device").await, at_limit);
    publish(&mut c, "report", true, true).await;
    assert_eq!(
        cache(&s, "device", "GET", ADMIN, 503).await["code"],
        "RESOURCE_LIMIT"
    );
    cache(&s, "device", "DELETE", ADMIN, 204).await;
    assert_eq!(get(&s, "device").await, json!([]));
    s.shutdown().await.unwrap();
}
