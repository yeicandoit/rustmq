#[path = "support/management_http.rs"]
mod management_http;

use management_http::{management_config, request};
use rustmq::{
    broker::{Broker, ConnectionOptions},
    server::spawn,
};
use serde_json::{json, Value};
use tokio::sync::mpsc;

#[tokio::test]
async fn repeated_exact_filters_preserve_form_decoding_and_scalar_validation() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::write(&keys, "viewer:viewer-secret:viewer\n").unwrap();
    let broker = Broker::new();
    for (id, username) in [
        ("a+b", Some("x y")),
        ("b,c", Some("u&v=w")),
        ("cc", Some("other")),
        ("d", Some("x y")),
        ("e", None),
        ("f", Some("")),
    ] {
        broker.register_authorized_with_expiry(
            id,
            username,
            ConnectionOptions {
                clean_start: true,
                expiry_interval: 0,
                receive_maximum: 1,
                will: None,
                publisher_peerhost: [127, 0, 0, 1].into(),
                publisher_username: username.map(str::to_owned),
            },
            mpsc::channel(1).0,
            mpsc::channel(1).0,
        );
    }
    let server = spawn(management_config(&keys), broker).await.unwrap();
    let get = async |query: &str, expected| {
        let (status, body) = request(
            server.http_addr,
            "GET",
            &format!("/api/v5/clients?fields=clientid&{query}"),
            "viewer",
            "viewer-secret",
            "",
        )
        .await;
        assert_eq!(status, expected, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()
    };
    let both = "%63lientid=a%2Bb&username=u%26v%3Dw&clientid=b%2Cc&user%6Eame=x+y&clientid=cc&clientid=b%2Cc";
    assert_eq!(
        get(both, 200).await["data"],
        json!([{"clientid":"a+b"},{"clientid":"b,c"}])
    );
    assert_eq!(
        get(&format!("{both}&page=2&limit=1&like_username="), 200).await,
        json!({"data":[{"clientid":"b,c"}],"meta":{"page":2,"limit":1,"count":2,"hasnext":false}})
    );
    assert_eq!(
        get("username=&username=missing", 200).await["data"],
        json!([{"clientid":"f"}])
    );
    assert_eq!(get("clientid=b&clientid=c", 200).await["data"], json!([]));
    for bad in ["page=1&page=2", "clean_start=no", "unknown=1"] {
        let error = get(&format!("{both}&{bad}"), 400).await;
        assert_eq!(error["code"], "BAD_REQUEST");
        assert_eq!(error, get(bad, 400).await);
    }
    let at_limit = vec!["clientid=cc"; 256].join("&");
    assert_eq!(
        get(&at_limit, 200).await["data"],
        json!([{"clientid":"cc"}])
    );
    assert_eq!(
        get(&format!("{at_limit}&username=other"), 400).await["code"],
        "BAD_REQUEST"
    );
    assert_eq!(
        get(&format!("clientid={}", "x".repeat(16384)), 400).await["code"],
        "BAD_REQUEST"
    );
    server.shutdown().await.unwrap();
}
