#[path = "support/management_http.rs"]
mod management_http;
use management_http::{management_config, request};
use rustmq::{broker::Broker, server::spawn};
use serde_json::{json, Value};
use std::net::SocketAddr;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use tokio::{
    sync::mpsc,
    time::{sleep, Duration},
};

async fn get(addr: SocketAddr, path: &str, expected: u16) -> Value {
    let (status, body) = request(addr, "GET", path, "viewer", "viewer-secret", "").await;
    assert_eq!(status, expected, "{path}: {body}");
    serde_json::from_str(&body).unwrap()
}
fn millis(value: &Value) -> i128 {
    let t = OffsetDateTime::parse(value.as_str().unwrap(), &Rfc3339)
        .unwrap()
        .unix_timestamp_nanos();
    assert_eq!(t % 1_000_000, 0);
    t / 1_000_000
}
#[tokio::test]
async fn lifecycle_times_survive_resume_but_not_restart_and_filter_before_pagination() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::write(&keys, "viewer:viewer-secret:viewer\n").unwrap();
    let mut cfg = management_config(&keys);
    cfg.persistence.enabled = true;
    cfg.persistence.path = dir.path().join("session.redb");
    let broker = Broker::open(&cfg).unwrap();
    let server = spawn(cfg.clone(), broker.clone()).await.unwrap();
    let addr = server.http_addr;
    let open = |id, clean| broker.register(id, clean, mpsc::channel(1).0, mpsc::channel(1).0);
    let (old, _) = open("p", false);
    let detail = "/api/v5/clients/p";
    let first = get(addr, detail, 200).await;
    assert_eq!(first["created_at"], first["connected_at"]);
    let start = millis(&first["created_at"]);
    assert_eq!(first.get("disconnected_at"), Some(&Value::Null));
    sleep(Duration::from_millis(10)).await;
    assert!(broker.disconnect_normally("p", old));
    let off = get(addr, detail, 200).await;
    assert!(millis(&off["disconnected_at"]) > start);
    assert_eq!(off["connected_at"], first["connected_at"]);
    let (_, resumed) = open("p", false);
    assert!(resumed);
    open("a", false);
    assert!(!broker.unregister("p", old));
    let current = get(addr, detail, 200).await;
    assert_eq!(current["created_at"], first["created_at"]);
    assert_eq!(current.get("disconnected_at"), Some(&Value::Null));
    let connected = millis(&current["connected_at"]);
    assert!(connected > start);
    let iso = current["connected_at"].as_str().unwrap();
    let exact = format!("/api/v5/clients?clientid=a&clientid=p&gte_created_at={start}&lte_created_at={start}&gte_connected_at={iso}&lte_connected_at={connected}&limit=1&fields=created_at,connected_at,disconnected_at");
    let page = get(addr, &exact, 200).await;
    assert_eq!(page["meta"]["count"], 1);
    assert_eq!(
        page["data"],
        json!([{"created_at":first["created_at"],"connected_at":iso,"disconnected_at":null}])
    );
    for range in [
        format!("lte_connected_at={}", connected - 1),
        format!("gte_connected_at={}", connected + 1),
        format!("gte_created_at={}", start + 1),
        format!("lte_created_at={}", start - 1),
    ] {
        assert_eq!(
            get(addr, &format!("/api/v5/clients?clientid=p&{range}"), 200).await["data"],
            json!([])
        );
    }
    for range in ["gte_connected_at=bad", "gte_created_at=2&lte_created_at=1"] {
        get(
            addr,
            &format!("/api/v5/clients?clientid=absent&{range}"),
            400,
        )
        .await;
    }
    open("p", true);
    let fresh = get(addr, detail, 200).await;
    assert!(millis(&fresh["created_at"]) > start);
    assert_eq!(fresh["created_at"], fresh["connected_at"]);
    server.shutdown().await.unwrap();
    drop(broker);
    let broker = Broker::open(&cfg).unwrap();
    let server = spawn(cfg, broker.clone()).await.unwrap();
    let addr = server.http_addr;
    let restored = get(addr, "/api/v5/clients/a", 200).await;
    for field in ["created_at", "connected_at", "disconnected_at"] {
        assert_eq!(restored.get(field), Some(&Value::Null));
    }
    assert_eq!(
        get(addr, "/api/v5/clients?gte_created_at=0&clientid=a", 200).await["data"],
        json!([])
    );
    assert!(
        broker
            .register("a", false, mpsc::channel(1).0, mpsc::channel(1).0)
            .1
    );
    let resumed = get(addr, "/api/v5/clients/a", 200).await;
    assert_eq!(resumed.get("created_at"), Some(&Value::Null));
    assert!(millis(&resumed["connected_at"]) >= connected);
    server.shutdown().await.unwrap();
}
