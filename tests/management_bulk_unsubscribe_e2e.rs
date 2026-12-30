#[path = "support/management_http.rs"]
mod management_http;

use management_http::{management_config, request};
use rustmq::{
    broker::{Broker, DeliveryTarget, SubscriptionOptions},
    server::spawn,
};
use serde_json::{json, Value};
use tokio::sync::mpsc;

#[tokio::test]
async fn bulk_unsubscribe_validates_then_removes_only_local_control_routes() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::write(
        &keys,
        "viewer:viewer-secret:viewer\npub:pub-secret:publisher\n",
    )
    .unwrap();
    let mut cfg = management_config(&keys);
    cfg.persistence.enabled = true;
    cfg.persistence.path = dir.path().join("sessions.redb");
    let broker = Broker::open(&cfg).unwrap();
    let server = spawn(cfg.clone(), broker.clone()).await.unwrap();
    let (out, _rx) = mpsc::channel(8);
    let (disc, _drx) = mpsc::channel(1);
    let (token, _) = broker.register("one", false, out.clone(), disc.clone());
    broker.register("two", false, out.clone(), disc.clone());
    for topic in ["a/+", "$share/work/a/+", "keep"] {
        broker.subscribe("one", topic, 1).unwrap();
    }
    broker.subscribe("two", "a/+", 1).unwrap();
    assert!(broker.register_data_stream("one", token, 7, out, disc));
    broker
        .subscribe_with_target(
            "one",
            DeliveryTarget::Data {
                connection: token,
                stream: 7,
            },
            "a/+",
            SubscriptionOptions::default(),
        )
        .unwrap();
    let addr = server.http_addr;
    let post = async |id: &str, body: &str, key: &str, secret: &str| {
        request(
            addr,
            "POST",
            &format!("/api/v5/clients/{id}/unsubscribe/bulk"),
            key,
            secret,
            body,
        )
        .await
    };
    let valid =
        r#"[{"topic":"a/+"},{"topic":"$share/work/a/+"},{"topic":"a/+"},{"topic":"absent"}]"#;
    for (key, secret, status) in [
        ("viewer", "viewer-secret", 403),
        ("pub", "pub-secret", 403),
        ("viewer", "bad", 401),
    ] {
        assert_eq!(post("one", valid, key, secret).await.0, status);
    }
    let admin = async |id: &str, body: &str| post(id, body, "static-admin", "static-secret").await;
    for invalid in [
        r#"[{"topic":"a/+"},{"topic":"bad/#/tail"}]"#.to_owned(),
        r#"[{"topic":"a/+"},{}]"#.to_owned(),
        json!(vec![json!({"topic":"a/+"}); 257]).to_string(),
    ] {
        assert_eq!(admin("one", &invalid).await.0, 400);
    }
    assert_eq!(broker.client_subscriptions("one").unwrap().len(), 4);
    assert_eq!(admin("one", "[]").await.0, 204);
    for _ in 0..2 {
        assert_eq!(admin("one", valid).await, (204, String::new()));
    }
    let subs = broker.client_subscriptions("one").unwrap();
    assert_eq!(subs.len(), 2);
    assert!(subs
        .iter()
        .any(|s| s.topic == "keep" && s.target == "control"));
    assert!(subs
        .iter()
        .any(|s| s.topic == "a/+" && s.target == "quic_data"));
    assert_eq!(broker.client_subscriptions("two").unwrap()[0].topic, "a/+");
    // A subscription removed from the session must also stop matching publications.
    let (status, body) = request(
        addr,
        "GET",
        "/api/v5/topics/%24share/work/a/%2B",
        "viewer",
        "viewer-secret",
        "",
    )
    .await;
    assert_eq!(status, 404, "{body}");
    assert!(broker.unregister("one", token));
    for id in ["one", "missing"] {
        let (status, body) = admin(id, r#"[{"topic":"keep"}]"#).await;
        assert_eq!(status, 404);
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["code"],
            "CLIENTID_NOT_FOUND"
        );
    }
    server.shutdown().await.unwrap();
    drop(broker);
    let restored = Broker::open(&cfg).unwrap();
    let saved = restored.client_subscriptions("one").unwrap();
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].topic, "keep");
}
