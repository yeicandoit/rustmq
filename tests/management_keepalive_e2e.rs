#[path = "support/management_http.rs"]
mod management_http;

use std::{net::SocketAddr, time::Duration};

use management_http::{management_config, request};
use rustmq::{
    broker::Broker,
    server::{spawn, RunningServer},
};
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::{sleep, timeout, Instant},
};

const ID: &str = "device";
const ADMIN: (&str, &str) = ("static-admin", "static-secret");
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const PAST_ONE_INTERVAL_GRACE: Duration = Duration::from_millis(2300);

async fn start() -> RunningServer {
    start_with(Broker::new()).await
}

async fn start_with(broker: Broker) -> RunningServer {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::write(
        &keys,
        "viewer:view-secret:viewer\npub:pub-secret:publisher\n",
    )
    .unwrap();
    let mut cfg = management_config(&keys);
    cfg.mqtt.retry_interval_ms = 120_000;
    spawn(cfg, broker).await.unwrap()
}

async fn connect(addr: SocketAddr, keepalive: u16, resumed: bool) -> TcpStream {
    // MQTT 3.1.1 CONNECT with Clean Session = 0 leaves a durable session.
    let mut packet = vec![
        0x10,
        (12 + ID.len()) as u8,
        0,
        4,
        b'M',
        b'Q',
        b'T',
        b'T',
        4,
        0,
    ];
    packet.extend_from_slice(&keepalive.to_be_bytes());
    packet.extend_from_slice(&(ID.len() as u16).to_be_bytes());
    packet.extend_from_slice(ID.as_bytes());
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&packet).await.unwrap();
    let mut ack = [0; 4];
    timeout(IO_TIMEOUT, stream.read_exact(&mut ack))
        .await
        .expect("no CONNACK")
        .unwrap();
    assert_eq!(ack, [0x20, 2, u8::from(resumed), 0]);
    stream
}

async fn expect_eof(stream: &mut TcpStream) {
    let n = timeout(IO_TIMEOUT, stream.read(&mut [0]))
        .await
        .expect("MQTT connection stayed open")
        .unwrap();
    assert_eq!(n, 0, "expected EOF on idle MQTT 3.1.1 connection");
}

async fn ping(stream: &mut TcpStream) {
    stream.write_all(&[0xc0, 0]).await.unwrap();
    let mut reply = [0; 2];
    timeout(IO_TIMEOUT, stream.read_exact(&mut reply))
        .await
        .expect("no PINGRESP")
        .unwrap();
    assert_eq!(reply, [0xd0, 0]);
}

async fn put(addr: SocketAddr, id: &str, auth: (&str, &str), body: &str, expected: u16) -> String {
    let path = format!("/api/v5/clients/{id}/keepalive");
    let (status, reply) = request(addr, "PUT", &path, auth.0, auth.1, body).await;
    assert_eq!(status, expected, "PUT {path} {body}: {reply}");
    reply
}

async fn set(addr: SocketAddr, interval: u16) {
    let reply = put(
        addr,
        ID,
        ADMIN,
        &json!({"interval":interval}).to_string(),
        200,
    )
    .await;
    let snapshot: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(snapshot["clientid"], ID);
    assert_eq!(snapshot["connected"], true);
    assert_eq!(snapshot["keepalive"], interval);
}

async fn get(addr: SocketAddr, path: &str) -> Value {
    let (status, body) = request(addr, "GET", path, ADMIN.0, ADMIN.1, "").await;
    assert_eq!(status, 200, "GET {path}: {body}");
    serde_json::from_str(&body).unwrap()
}

async fn assert_snapshot(addr: SocketAddr, interval: Option<u16>) {
    let detail = get(addr, &format!("/api/v5/clients/{ID}")).await;
    assert_eq!(detail["clientid"], ID);
    assert_eq!(detail["connected"], interval.is_some());
    assert_eq!(detail["durable"], true);
    // Indexing with [] also gives Null for an absent field; require an explicit null.
    assert_eq!(detail.get("keepalive"), Some(&json!(interval)));
    let page = get(
        addr,
        &format!("/api/v5/clients?clientid={ID}&fields=keepalive"),
    )
    .await;
    assert_eq!(page["data"], json!([{"keepalive":interval}]));
}

#[tokio::test]
async fn requests_validate_role_and_interval_and_never_update_an_offline_session() {
    let broker = Broker::new();
    // This session is online in the broker but has no local MQTT socket.
    let (out, _packets) = tokio::sync::mpsc::channel(1);
    let (disconnect, _events) = tokio::sync::mpsc::channel(1);
    broker.register("broker-only", false, out, disconnect);
    let server = start_with(broker).await;
    let addr = server.http_addr;
    let mut stream = connect(server.mqtt_addr, 30, false).await;
    let reply = put(addr, ID, ADMIN, r#"{"interval":65535}"#, 200).await;
    assert_eq!(
        serde_json::from_str::<Value>(&reply).unwrap(),
        get(addr, &format!("/api/v5/clients/{ID}")).await
    );
    for (auth, status) in [
        (("viewer", "view-secret"), 403),
        (("pub", "pub-secret"), 403),
        ((ADMIN.0, "wrong"), 401),
    ] {
        put(addr, ID, auth, r#"{"interval":0}"#, status).await;
    }
    for body in [
        "{}",
        r#"{"interval":null}"#,
        r#"{"interval":"1"}"#,
        r#"{"interval":1.5}"#,
        r#"{"interval":-1}"#,
        r#"{"interval":65536}"#,
    ] {
        put(addr, ID, ADMIN, body, 400).await;
    }
    assert_snapshot(addr, Some(u16::MAX)).await;

    stream.write_all(&[0xe0, 0]).await.unwrap();
    expect_eof(&mut stream).await;
    assert_snapshot(addr, None).await;
    let synthetic = get(addr, "/api/v5/clients/broker-only").await;
    assert_eq!(synthetic["connected"], true);
    for id in [ID, "missing", "broker-only"] {
        let reply = put(addr, id, ADMIN, r#"{"interval":1}"#, 404).await;
        assert_eq!(
            serde_json::from_str::<Value>(&reply).unwrap()["code"],
            "CLIENTID_NOT_FOUND"
        );
    }
    let _resumed = connect(server.mqtt_addr, 17, true).await;
    assert_snapshot(addr, Some(17)).await;
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn shortening_an_idle_connection_starts_a_fresh_grace_period_at_put() {
    let server = start().await;
    let mut stream = connect(server.mqtt_addr, 0, false).await;
    sleep(PAST_ONE_INTERVAL_GRACE).await;
    let started = Instant::now();
    set(server.http_addr, 1).await;
    // Do not send a PINGREQ: that would itself reset the inbound deadline.
    expect_eof(&mut stream).await;
    assert!(
        started.elapsed() >= Duration::from_millis(1100),
        "PUT counted idle time before the request"
    );
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn zero_cancels_the_active_deadline() {
    let server = start().await;
    let mut stream = connect(server.mqtt_addr, 1, false).await;
    set(server.http_addr, 0).await;
    sleep(PAST_ONE_INTERVAL_GRACE).await;
    ping(&mut stream).await;
    assert_snapshot(server.http_addr, Some(0)).await;
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn takeover_does_not_transfer_the_old_connections_override_or_deadline() {
    let server = start().await;
    let mut old = connect(server.mqtt_addr, 30, false).await;
    set(server.http_addr, 1).await;
    let mut new = connect(server.mqtt_addr, 60, true).await;
    expect_eof(&mut old).await;
    assert_snapshot(server.http_addr, Some(60)).await;
    sleep(PAST_ONE_INTERVAL_GRACE).await;
    ping(&mut new).await;
    // After the old task has exited, PUT must still reach the replacement socket.
    set(server.http_addr, 1).await;
    expect_eof(&mut new).await;
    server.shutdown().await.unwrap();
}
