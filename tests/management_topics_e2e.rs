#[path = "support/management_http.rs"]
mod management_http;

use management_http::{management_config, request};
use rustmq::{
    broker::Broker,
    server::{spawn, RunningServer},
};
use serde_json::{json, Value};
use tokio::sync::mpsc;

const NODE: &str = "topics-node";
const SHARED: &str = "$share/workers/jobs/+";
const WILDCARD: &str = "sensors/#";

async fn start(cap: usize) -> (Broker, RunningServer) {
    let directory = tempfile::tempdir().unwrap();
    let keys = directory.path().join("keys.txt");
    std::fs::write(
        &keys,
        "viewer-key:viewer-secret:viewer\npublisher-key:publisher-secret:publisher\n",
    )
    .unwrap();
    let mut config = management_config(&keys);
    config.node.id = NODE.into();
    config.management.max_page_limit = cap;
    let broker = Broker::new();
    let server = spawn(config, broker.clone()).await.unwrap();
    for client in ["alice", "bob"] {
        broker.register(client, false, mpsc::channel(1).0, mpsc::channel(1).0);
    }
    (broker, server)
}

async fn get(server: &RunningServer, suffix: &str, expected_status: u16) -> Value {
    let path = format!("/api/v5/topics{suffix}");
    let (status, body) = request(
        server.http_addr,
        "GET",
        &path,
        "viewer-key",
        "viewer-secret",
        "",
    )
    .await;
    assert_eq!(status, expected_status, "GET {path}: {body}");
    serde_json::from_str(&body).unwrap()
}

fn route(topic: &str) -> Value {
    json!({"topic": topic, "node": NODE})
}

#[tokio::test]
async fn topics_pages_are_sorted_unique_and_filters_are_exact() {
    let (broker, server) = start(100).await;
    for (client, topic) in [
        ("alice", WILDCARD),
        ("bob", SHARED),
        ("alice", "alpha"),
        ("alice", SHARED),
    ] {
        broker.subscribe(client, topic, 0).unwrap();
    }
    for _ in 0..2 {
        let first = get(&server, "?page=1&limit=2", 200).await;
        assert_eq!(first["data"], json!([route(SHARED), route("alpha")]));
        assert_eq!(
            first["meta"],
            json!({"page":1,"limit":2,"count":3,"hasnext":true})
        );
        let second = get(&server, "?page=2&limit=2", 200).await;
        assert_eq!(second["data"], json!([route(WILDCARD)]));
        assert_eq!(
            second["meta"],
            json!({"page":2,"limit":2,"count":3,"hasnext":false})
        );
    }
    let local = get(
        &server,
        "?node=topics-node&topic=%24share/workers/jobs/%2B",
        200,
    )
    .await;
    assert_eq!(local["data"], json!([route(SHARED)]));
    assert_eq!(local["meta"]["count"], 1);
    for suffix in ["?node=topics", "?topic=sensors/42", "?topic=jobs/%2B"] {
        let empty = get(&server, suffix, 200).await;
        assert_eq!(empty["data"], json!([]), "{suffix}");
        assert_eq!(empty["meta"]["count"], 0, "{suffix}");
    }
    assert_eq!(
        get(&server, "?topic=bad/%23/tail", 400).await["code"],
        "INVALID_PARAMETER"
    );
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn topic_detail_tracks_last_unsubscribe_without_matching_wildcards() {
    let (broker, server) = start(100).await;
    for client in ["alice", "bob"] {
        broker.subscribe(client, SHARED, 0).unwrap();
    }
    broker.subscribe("alice", WILDCARD, 0).unwrap();
    assert_eq!(
        get(&server, "/sensors/%23", 200).await,
        json!([route(WILDCARD)])
    );
    assert_eq!(
        get(&server, "/sensors/42", 404).await["code"],
        "TOPIC_NOT_FOUND"
    );
    let path = "/%24share/workers/jobs/%2B";
    assert_eq!(get(&server, path, 200).await, json!([route(SHARED)]));
    broker.unsubscribe("alice", SHARED);
    assert_eq!(get(&server, path, 200).await, json!([route(SHARED)]));
    broker.unsubscribe("bob", SHARED);
    assert_eq!(get(&server, path, 404).await["code"], "TOPIC_NOT_FOUND");
    assert_eq!(
        get(&server, "", 200).await["data"],
        json!([route(WILDCARD)])
    );
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn topics_cap_counts_distinct_routes_before_pagination() {
    let (broker, server) = start(1).await;
    for client in ["alice", "bob"] {
        broker.subscribe(client, SHARED, 0).unwrap();
    }
    assert_eq!(
        get(&server, "?limit=1", 200).await["data"],
        json!([route(SHARED)])
    );
    broker.subscribe("alice", WILDCARD, 0).unwrap();
    assert_eq!(
        get(&server, "?limit=1", 503).await["code"],
        "RESOURCE_LIMIT"
    );
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn topics_list_and_detail_require_read_access() {
    let (broker, server) = start(100).await;
    broker.subscribe("alice", "alpha", 0).unwrap();
    for path in ["/api/v5/topics", "/api/v5/topics/alpha"] {
        for (key, secret, expected) in [
            ("static-admin", "static-secret", 200),
            ("viewer-key", "viewer-secret", 200),
            ("publisher-key", "publisher-secret", 403),
            ("viewer-key", "wrong-secret", 401),
        ] {
            let (status, body) = request(server.http_addr, "GET", path, key, secret, "").await;
            assert_eq!(status, expected, "GET {path} as {key}: {body}");
        }
    }
    server.shutdown().await.unwrap();
}
