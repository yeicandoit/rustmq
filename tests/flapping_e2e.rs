use std::{net::SocketAddr, time::Duration};

use rustmq::{
    broker::Broker,
    config::{Config, FlappingConfig},
    flapping::FlappingDetector,
    server::spawn,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

fn connect_packet(client_id: &str) -> Vec<u8> {
    let mut body = vec![0, 4, b'M', b'Q', b'T', b'T', 5, 2, 0, 30, 0];
    body.extend_from_slice(&(client_id.len() as u16).to_be_bytes());
    body.extend_from_slice(client_id.as_bytes());
    let mut packet = vec![0x10, body.len() as u8];
    packet.extend(body);
    packet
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

async fn connect(address: SocketAddr, client_id: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(&connect_packet(client_id)).await.unwrap();
    read_packet(&mut stream).await
}

fn flapping_config() -> Config {
    let mut config = Config::default();
    config.mqtt.bind = "127.0.0.1:0".to_owned();
    config.http.bind = "127.0.0.1:0".to_owned();
    config.flapping_detect = FlappingConfig {
        enabled: true,
        window_time_ms: 500,
        max_count: 3,
        ban_time_ms: 1_000,
    };
    config
}

fn assert_connected(connack: &[u8]) {
    assert_eq!(connack.first(), Some(&0x20));
    assert_eq!(connack.get(3), Some(&0));
}

#[tokio::test]
async fn repeated_connections_create_and_expire_automatic_ban() {
    let config = flapping_config();
    let broker = Broker::new();
    let inspection = broker.clone();
    let running = spawn(config, broker).await.unwrap();

    for _ in 0..3 {
        let connack = connect(running.mqtt_addr, "flapping-client").await;
        assert_connected(&connack);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let rejected = connect(running.mqtt_addr, "flapping-client").await;
    assert_eq!(rejected.get(3), Some(&0x8a));
    let bans = inspection
        .bans()
        .list(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap();
    let automatic = bans
        .iter()
        .find(|ban| ban.who == "flapping-client")
        .unwrap();
    assert_eq!(automatic.by, "flapping detector");
    assert_eq!(automatic.reason, "flapping is detected");

    tokio::time::sleep(Duration::from_millis(2_100)).await;
    let accepted = connect(running.mqtt_addr, "flapping-client").await;
    assert_connected(&accepted);
    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn automatic_ban_survives_restart_when_persistence_is_enabled() {
    let directory = tempfile::tempdir().unwrap();
    let mut config = flapping_config();
    config.flapping_detect.ban_time_ms = 10_000;
    config.persistence.enabled = true;
    config.persistence.path = directory.path().join("rustmq.redb");

    let broker = Broker::open(&config).unwrap();
    let running = spawn(config.clone(), broker).await.unwrap();
    for _ in 0..3 {
        assert_connected(&connect(running.mqtt_addr, "durable-flapping").await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    running.shutdown().await.unwrap();

    let broker = Broker::open(&config).unwrap();
    let running = spawn(config, broker).await.unwrap();
    let rejected = connect(running.mqtt_addr, "durable-flapping").await;
    assert_eq!(rejected.get(3), Some(&0x8a));
    running.shutdown().await.unwrap();
}

#[test]
fn detector_resets_expired_windows_and_honors_thresholds() {
    let detector = FlappingDetector::default();
    let policy = FlappingConfig {
        enabled: true,
        window_time_ms: 100,
        max_count: 3,
        ban_time_ms: 1_000,
    };
    let peer = "127.0.0.1".parse().unwrap();

    assert!(detector.detect_at("client", peer, &policy, 1_000).is_none());
    assert!(detector.detect_at("client", peer, &policy, 1_050).is_none());
    assert!(detector.detect_at("other", peer, &policy, 1_100).is_none());
    assert!(detector.detect_at("client", peer, &policy, 1_150).is_none());
    assert!(detector.detect_at("client", peer, &policy, 1_160).is_none());
    let detection = detector
        .detect_at("client", peer, &policy, 1_170)
        .expect("the expired event must start the new detection window");
    assert_eq!(detection.count, 3);
    assert_eq!(detection.elapsed_ms, 20);

    let immediate = FlappingConfig {
        max_count: 0,
        ..policy.clone()
    };
    assert!(detector
        .detect_at("immediate", peer, &immediate, 2_000)
        .is_some());
    let disabled = FlappingConfig {
        enabled: false,
        ..policy
    };
    assert!(detector
        .detect_at("disabled", peer, &disabled, 2_000)
        .is_none());
}
