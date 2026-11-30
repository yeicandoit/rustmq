use std::{net::SocketAddr, path::Path, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use redb::{Database, Durability, ReadableTable, TableDefinition};
use rustmq::{
    broker::Broker,
    config::{Config, PersistenceConfig},
    management_api_keys::ApiKeyRole,
    server::spawn,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

async fn request(
    address: SocketAddr,
    method: &str,
    path: &str,
    api_key: &str,
    secret: &str,
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let credential = STANDARD.encode(format!("{api_key}:{secret}"));
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Basic {credential}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .expect("HTTP response timed out")
        .unwrap();
    let response = String::from_utf8(response).unwrap();
    let status = response.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = response
        .split_once("\r\n\r\n")
        .map_or_else(String::new, |(_, body)| body.to_owned());
    (status, body)
}

fn management_config(bootstrap_file: &Path) -> Config {
    let mut config = Config::default();
    config.mqtt.bind = "127.0.0.1:0".to_owned();
    config.http.bind = "127.0.0.1:0".to_owned();
    config.management.enabled = true;
    config.management.api_key = Some("static-admin".to_owned());
    config.management.api_secret = Some("static-secret".to_owned());
    config.management.api_key_bootstrap_file = Some(bootstrap_file.to_owned());
    config
}

#[tokio::test]
async fn bootstrap_roles_gate_management_routes() {
    let directory = tempfile::tempdir().unwrap();
    let bootstrap = directory.path().join("api-keys.txt");
    std::fs::write(
        &bootstrap,
        "admin-key:admin-secret\nviewer-key:viewer-secret:viewer\npublisher-key:publisher-secret:publisher\n",
    )
    .unwrap();

    let running = spawn(management_config(&bootstrap), Broker::new())
        .await
        .unwrap();
    let address = running.http_addr;

    let (status, _) = request(
        address,
        "GET",
        "/api/v5/clients",
        "viewer-key",
        "viewer-secret",
        "",
    )
    .await;
    assert_eq!(status, 200);

    let publish = r#"{"topic":"bootstrap/test","payload":"value"}"#;
    let (status, body) = request(
        address,
        "POST",
        "/api/v5/publish",
        "viewer-key",
        "viewer-secret",
        publish,
    )
    .await;
    assert_eq!(status, 403);
    assert!(body.contains("FORBIDDEN"));

    let (status, _) = request(
        address,
        "POST",
        "/api/v5/publish",
        "publisher-key",
        "publisher-secret",
        publish,
    )
    .await;
    assert_eq!(status, 202);

    let (status, _) = request(
        address,
        "GET",
        "/api/v5/clients",
        "publisher-key",
        "publisher-secret",
        "",
    )
    .await;
    assert_eq!(status, 403);

    let (status, _) = request(
        address,
        "DELETE",
        "/api/v5/mqtt/retainer/messages",
        "admin-key",
        "admin-secret",
        "",
    )
    .await;
    assert_eq!(status, 204);

    let (status, _) = request(
        address,
        "GET",
        "/api/v5/clients",
        "viewer-key",
        "wrong-secret",
        "",
    )
    .await;
    assert_eq!(status, 401);

    running.shutdown().await.unwrap();
}

#[tokio::test]
async fn malformed_bootstrap_file_fails_before_server_start() {
    let directory = tempfile::tempdir().unwrap();
    let bootstrap = directory.path().join("api-keys.txt");
    std::fs::write(&bootstrap, "key:secret:unknown-role\n").unwrap();

    let error = spawn(management_config(&bootstrap), Broker::new())
        .await
        .err()
        .expect("invalid bootstrap role must fail startup");
    assert!(error.to_string().contains("parse API key bootstrap file"));
}

#[test]
fn dynamic_api_key_role_survives_persistent_restart() {
    let directory = tempfile::tempdir().unwrap();
    let persistence = PersistenceConfig {
        enabled: true,
        path: directory.path().join("rustmq.redb"),
        sync: true,
        writer_queue_capacity: 32,
    };

    let (api_key, secret) = {
        let broker = Broker::with_persistence(8, 8, &persistence, None).unwrap();
        let catalog = broker.api_keys();
        let (view, secret) = catalog
            .create(
                "ViewerAutomation".to_owned(),
                "read-only automation".to_owned(),
                true,
                None,
                1_800_000_000,
                ApiKeyRole::Viewer,
            )
            .unwrap();
        assert_eq!(
            catalog.authorize(&view.api_key, secret.as_bytes(), 1_700_000_000),
            Some(ApiKeyRole::Viewer)
        );
        (view.api_key, secret)
    };

    let broker = Broker::with_persistence(8, 8, &persistence, None).unwrap();
    assert_eq!(
        broker
            .api_keys()
            .authorize(&api_key, secret.as_bytes(), 1_700_000_000),
        Some(ApiKeyRole::Viewer)
    );
}

#[test]
fn schema_v5_api_keys_migrate_to_administrator_role() {
    const API_KEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("api_keys");
    const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rustmq.redb");
    let persistence = PersistenceConfig {
        enabled: true,
        path: path.clone(),
        sync: true,
        writer_queue_capacity: 32,
    };
    let (api_key, secret) = {
        let broker = Broker::with_persistence(8, 8, &persistence, None).unwrap();
        let (view, secret) = broker
            .api_keys()
            .create(
                "LegacyAutomation".to_owned(),
                String::new(),
                true,
                None,
                1_800_000_000,
                ApiKeyRole::Viewer,
            )
            .unwrap();
        (view.api_key, secret)
    };

    let database = Database::create(&path).unwrap();
    let mut transaction = database.begin_write().unwrap();
    transaction.set_durability(Durability::Immediate);
    {
        let mut table = transaction.open_table(API_KEYS).unwrap();
        let encoded = table
            .get("LegacyAutomation")
            .unwrap()
            .unwrap()
            .value()
            .to_vec();
        let mut record: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        let object = record.as_object_mut().unwrap();
        object.remove("role");
        object.remove("bootstrap");
        let encoded = serde_json::to_vec(&record).unwrap();
        table
            .insert("LegacyAutomation", encoded.as_slice())
            .unwrap();
    }
    {
        let mut table = transaction.open_table(META).unwrap();
        let encoded = serde_json::to_vec(&5_u32).unwrap();
        table.insert("schema_version", encoded.as_slice()).unwrap();
    }
    transaction.commit().unwrap();
    drop(database);

    let broker = Broker::with_persistence(8, 8, &persistence, None).unwrap();
    assert_eq!(
        broker
            .api_keys()
            .authorize(&api_key, secret.as_bytes(), 1_700_000_000),
        Some(ApiKeyRole::Administrator)
    );
}

#[test]
fn bootstrap_name_and_public_key_collision_stays_durable() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rustmq.redb");
    let bootstrap = directory.path().join("api-keys.txt");
    std::fs::write(&bootstrap, "bootstrap-1:s1\n3556390ecdca6908:s2:viewer\n").unwrap();
    let persistence = PersistenceConfig {
        enabled: true,
        path,
        sync: true,
        writer_queue_capacity: 32,
    };

    {
        let broker = Broker::with_persistence(8, 8, &persistence, None).unwrap();
        let catalog = broker.api_keys();
        let (dynamic, _) = catalog
            .create(
                "from_bootstrap_file_3a52de058f3a485c".to_owned(),
                String::new(),
                true,
                None,
                1_800_000_000,
                ApiKeyRole::Administrator,
            )
            .unwrap();
        assert_eq!(dynamic.api_key, "3556390ecdca6908");
        catalog
            .load_bootstrap_file(&bootstrap, 1_800_000_001)
            .unwrap();
        assert_eq!(
            catalog.authorize("bootstrap-1", b"s1", 1_700_000_000),
            Some(ApiKeyRole::Administrator)
        );
        assert_eq!(
            catalog.authorize("3556390ecdca6908", b"s2", 1_700_000_000),
            Some(ApiKeyRole::Viewer)
        );
    }

    let broker = Broker::with_persistence(8, 8, &persistence, None).unwrap();
    assert_eq!(
        broker
            .api_keys()
            .authorize("bootstrap-1", b"s1", 1_700_000_000),
        Some(ApiKeyRole::Administrator)
    );
    assert_eq!(
        broker
            .api_keys()
            .authorize("3556390ecdca6908", b"s2", 1_700_000_000),
        Some(ApiKeyRole::Viewer)
    );
}
