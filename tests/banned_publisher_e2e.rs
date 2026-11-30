use std::{net::SocketAddr, time::Duration};

use bytes::Bytes;
use redb::{Database, Durability, ReadableTable, TableDefinition};
use rustmq::{
    banned::{BanKind, NewBan},
    broker::{Broker, ConnectionOptions},
    config::{Config, PersistenceConfig},
    protocol::Will,
    server::spawn,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

fn frame(header: u8, body: Vec<u8>) -> Vec<u8> {
    assert!(body.len() < 128);
    let mut packet = vec![header, body.len() as u8];
    packet.extend(body);
    packet
}

fn connect_v311(client_id: &str, username: Option<&str>, will: Option<(&str, &[u8])>) -> Vec<u8> {
    let flags = 2 | if will.is_some() { 4 } else { 0 } | if username.is_some() { 0x80 } else { 0 };
    let mut body = vec![0, 4, b'M', b'Q', b'T', b'T', 4, flags, 0, 30];
    body.extend_from_slice(&(client_id.len() as u16).to_be_bytes());
    body.extend_from_slice(client_id.as_bytes());
    if let Some((topic, payload)) = will {
        body.extend_from_slice(&(topic.len() as u16).to_be_bytes());
        body.extend_from_slice(topic.as_bytes());
        body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        body.extend_from_slice(payload);
    }
    if let Some(username) = username {
        body.extend_from_slice(&(username.len() as u16).to_be_bytes());
        body.extend_from_slice(username.as_bytes());
    }
    frame(0x10, body)
}

fn connect_v5_delayed_retained_will(
    client_id: &str,
    username: &str,
    topic: &str,
    payload: &[u8],
    delay_seconds: u32,
) -> Vec<u8> {
    let flags = 2 | 4 | 0x20 | 0x80;
    let mut body = vec![0, 4, b'M', b'Q', b'T', b'T', 5, flags, 0, 30];
    body.extend_from_slice(&[5, 0x11, 0, 0, 0, 5]);
    body.extend_from_slice(&(client_id.len() as u16).to_be_bytes());
    body.extend_from_slice(client_id.as_bytes());
    body.extend_from_slice(&[5, 0x18]);
    body.extend_from_slice(&delay_seconds.to_be_bytes());
    body.extend_from_slice(&(topic.len() as u16).to_be_bytes());
    body.extend_from_slice(topic.as_bytes());
    body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    body.extend_from_slice(payload);
    body.extend_from_slice(&(username.len() as u16).to_be_bytes());
    body.extend_from_slice(username.as_bytes());
    frame(0x10, body)
}

fn subscribe(filter: &str) -> Vec<u8> {
    let mut body = vec![0, 1];
    body.extend_from_slice(&(filter.len() as u16).to_be_bytes());
    body.extend_from_slice(filter.as_bytes());
    body.push(0);
    frame(0x82, body)
}

fn publish(topic: &str, payload: &[u8], qos: u8, packet_id: Option<u16>, retain: bool) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(topic.len() as u16).to_be_bytes());
    body.extend_from_slice(topic.as_bytes());
    if let Some(packet_id) = packet_id {
        body.extend_from_slice(&packet_id.to_be_bytes());
    }
    body.extend_from_slice(payload);
    frame(0x30 | (qos << 1) | u8::from(retain), body)
}

async fn read_packet(stream: &mut TcpStream) -> Vec<u8> {
    let mut first = [0_u8; 1];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut first))
        .await
        .expect("packet read timed out")
        .unwrap();
    let mut encoded = vec![first[0]];
    let mut length = 0_usize;
    let mut multiplier = 1_usize;
    loop {
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        encoded.push(byte[0]);
        length += usize::from(byte[0] & 0x7f) * multiplier;
        if byte[0] & 0x80 == 0 {
            break;
        }
        multiplier *= 128;
    }
    let mut body = vec![0_u8; length];
    stream.read_exact(&mut body).await.unwrap();
    encoded.extend(body);
    encoded
}

async fn open(address: SocketAddr, packet: Vec<u8>) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(&packet).await.unwrap();
    assert_eq!(read_packet(&mut stream).await[0], 0x20);
    stream
}

async fn observer(address: SocketAddr, filter: &str) -> TcpStream {
    let mut stream = open(address, connect_v311("ban-observer", None, None)).await;
    stream.write_all(&subscribe(filter)).await.unwrap();
    assert_eq!(read_packet(&mut stream).await[0], 0x90);
    stream
}

fn add_ban(broker: &Broker, kind: BanKind, who: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    broker
        .bans()
        .create(
            NewBan {
                kind,
                who: who.to_owned(),
                by: "test".to_owned(),
                reason: "publisher filtering".to_owned(),
                at_epoch_s: now,
                until_epoch_s: Some(now + 30),
            },
            now,
        )
        .unwrap();
}

async fn start(config: Config, broker: Broker) -> rustmq::server::RunningServer {
    spawn(config, broker).await.unwrap()
}

fn config() -> Config {
    let mut config = Config::default();
    config.mqtt.bind = "127.0.0.1:0".to_owned();
    config.http.bind = "127.0.0.1:0".to_owned();
    config
}

#[tokio::test]
async fn banned_online_publisher_cannot_route_or_retain_messages() {
    let broker = Broker::new();
    let inspection = broker.clone();
    let running = start(config(), broker).await;
    let mut observer = observer(running.mqtt_addr, "blocked/#").await;
    let mut publisher = open(
        running.mqtt_addr,
        connect_v311("online-publisher", Some("blocked-user"), None),
    )
    .await;
    add_ban(&inspection, BanKind::UsernameRegex, "^blocked-");

    publisher
        .write_all(&publish("blocked/topic", b"denied", 1, Some(7), true))
        .await
        .unwrap();
    assert_eq!(read_packet(&mut publisher).await, [0x40, 2, 0, 7]);
    assert!(inspection.get_retained("blocked/topic").is_none());
    assert!(
        tokio::time::timeout(Duration::from_millis(200), read_packet(&mut observer))
            .await
            .is_err()
    );

    drop(publisher);
    drop(observer);
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn ban_added_between_qos2_publish_and_pubrel_prevents_routing() {
    let broker = Broker::new();
    let inspection = broker.clone();
    let running = start(config(), broker).await;
    let mut observer = observer(running.mqtt_addr, "qos2/blocked").await;
    let mut publisher = open(
        running.mqtt_addr,
        connect_v311("qos2-publisher", None, None),
    )
    .await;

    publisher
        .write_all(&publish("qos2/blocked", b"denied", 2, Some(9), false))
        .await
        .unwrap();
    assert_eq!(read_packet(&mut publisher).await, [0x50, 2, 0, 9]);
    add_ban(&inspection, BanKind::ClientIdRegex, "^qos2-");
    publisher.write_all(&[0x62, 2, 0, 9]).await.unwrap();
    assert_eq!(read_packet(&mut publisher).await, [0x70, 2, 0, 9]);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), read_packet(&mut observer))
            .await
            .is_err()
    );

    drop(publisher);
    drop(observer);
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn banned_client_will_is_suppressed() {
    let broker = Broker::new();
    let inspection = broker.clone();
    let running = start(config(), broker).await;
    let mut observer = observer(running.mqtt_addr, "will/blocked").await;
    let publisher = open(
        running.mqtt_addr,
        connect_v311(
            "will-publisher",
            Some("will-user"),
            Some(("will/blocked", b"must-not-publish")),
        ),
    )
    .await;
    add_ban(&inspection, BanKind::Username, "will-user");
    drop(publisher);

    assert!(
        tokio::time::timeout(Duration::from_millis(250), read_packet(&mut observer))
            .await
            .is_err()
    );
    drop(observer);
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn recovered_delayed_will_keeps_publisher_identity_for_ban_filtering() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = config();
    config.persistence.enabled = true;
    config.persistence.path = directory.path().join("rustmq.redb");

    let broker = Broker::open(&config).unwrap();
    let inspection = broker.clone();
    let running = start(config.clone(), broker).await;
    let publisher = open(
        running.mqtt_addr,
        connect_v5_delayed_retained_will(
            "durable-will-publisher",
            "durable-will-user",
            "will/durable-blocked",
            b"must-not-retain",
            1,
        ),
    )
    .await;
    add_ban(&inspection, BanKind::Username, "durable-will-user");
    drop(inspection);
    drop(publisher);
    tokio::time::sleep(Duration::from_millis(80)).await;
    running.shutdown().await.unwrap();

    tokio::time::sleep(Duration::from_millis(1_050)).await;
    let recovered = Broker::open(&config).unwrap();
    assert!(recovered.get_retained("will/durable-blocked").is_none());
}

#[test]
fn schema_v6_active_will_migrates_publisher_identity() {
    const SESSIONS: TableDefinition<&str, &[u8]> = TableDefinition::new("sessions");
    const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rustmq.redb");
    let persistence = PersistenceConfig {
        enabled: true,
        path: path.clone(),
        sync: true,
        writer_queue_capacity: 32,
    };
    {
        let broker = Broker::with_persistence(8, 8, &persistence, None).unwrap();
        let (outbound, _) = tokio::sync::mpsc::channel(1);
        let (disconnect, _) = tokio::sync::mpsc::channel(1);
        broker.register_authorized_with_expiry(
            "legacy-will",
            Some("legacy-user"),
            ConnectionOptions {
                clean_start: true,
                expiry_interval: 5,
                receive_maximum: 10,
                will: Some(Will {
                    topic: "will/v6-migrated".to_owned(),
                    payload: Bytes::from_static(b"migrated"),
                    qos: 0,
                    retain: true,
                    delay_interval: 0,
                    message_expiry_interval: None,
                }),
                publisher_username: Some("legacy-user".to_owned()),
                publisher_peerhost: "127.0.0.1".parse().unwrap(),
            },
            outbound,
            disconnect,
        );
    }

    let database = Database::create(&path).unwrap();
    let mut transaction = database.begin_write().unwrap();
    transaction.set_durability(Durability::Immediate);
    {
        let mut table = transaction.open_table(SESSIONS).unwrap();
        let encoded = table.get("legacy-will").unwrap().unwrap().value().to_vec();
        let mut record: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        let active = record
            .get_mut("active_will")
            .unwrap()
            .as_object_mut()
            .unwrap();
        active.remove("publisher_username");
        active.remove("publisher_peerhost");
        let encoded = serde_json::to_vec(&record).unwrap();
        table.insert("legacy-will", encoded.as_slice()).unwrap();
    }
    {
        let mut table = transaction.open_table(META).unwrap();
        let encoded = serde_json::to_vec(&6_u32).unwrap();
        table.insert("schema_version", encoded.as_slice()).unwrap();
    }
    transaction.commit().unwrap();
    drop(database);

    let broker = Broker::with_persistence(8, 8, &persistence, None).unwrap();
    assert_eq!(
        broker.get_retained("will/v6-migrated").unwrap().payload,
        b"migrated"
    );
}
