#[path = "support/management_http.rs"]
mod management_http;

use management_http::{management_config, request};
use rustmq::{broker::Broker, server::spawn};
use serde_json::{json, Value};
use tokio::sync::mpsc;

#[tokio::test]
async fn client_field_selection_preserves_pagination_filters_and_nulls() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys.txt");
    std::fs::write(&keys, "viewer:viewer-secret:viewer\n").unwrap();
    let broker = Broker::new();
    let server = spawn(management_config(&keys), broker.clone())
        .await
        .unwrap();
    for id in ["device-b", "other", "device-a"] {
        broker.register(id, false, mpsc::channel(1).0, mpsc::channel(1).0);
    }
    let addr = server.http_addr;
    let get = async |query: &str, expected| {
        let (status, body) = request(
            addr,
            "GET",
            &format!("/api/v5/clients?{query}"),
            "viewer",
            "viewer-secret",
            "",
        )
        .await;
        assert_eq!(status, expected, "{query}: {body}");
        serde_json::from_str::<Value>(&body).unwrap()
    };
    get("clean_start=invalid", 400).await;
    let full = get("limit=3", 200).await;
    assert_eq!(get("fields=all&limit=3", 200).await, full);
    // Every field emitted by the default snapshot must also be selectable.
    let names = full["data"][0]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(get(&format!("fields={names}&limit=3"), 200).await, full);
    let selected = get(
        "like_clientid=device-&page=2&limit=1&fields=clientid%2Cusername,clientid",
        200,
    )
    .await;
    assert_eq!(
        selected,
        json!({"meta":{"page":2,"limit":1,"count":2,"hasnext":false},"data":[{"clientid":"device-b","username":null}]})
    );
    assert_eq!(
        get("clientid=device-a&fields=connected", 200).await["data"],
        json!([{"connected":true}])
    );
    assert_eq!(
        get("clientid=device-a&fields=", 200).await["data"],
        json!([{}])
    );
    for fields in ["unknown", "all,username", "clientid,unknown"] {
        assert_eq!(
            get(&format!("clientid=absent&fields={fields}"), 400).await["code"],
            "INVALID_PARAMETER"
        );
    }
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn queue_fields_count_only_evictions_for_the_affected_session() {
    use rustmq::broker::ConnectionOptions;

    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys.txt");
    std::fs::write(&keys, "viewer:viewer-secret:viewer\n").unwrap();
    let mut config = management_config(&keys);
    config.persistence.enabled = true;
    config.persistence.path = dir.path().join("queue.redb");
    config.mqtt.inflight_limit = 4;
    config.mqtt.offline_queue_limit = 2;
    let broker = Broker::open(&config).unwrap();
    let server = spawn(config.clone(), broker.clone()).await.unwrap();
    let (out, _packets) = mpsc::channel(8);
    let (disconnect, _events) = mpsc::channel(1);
    let (token, _) = broker.register_with_expiry(
        "slow",
        ConnectionOptions {
            clean_start: true,
            expiry_interval: u32::MAX,
            receive_maximum: 1,
            will: None,
            publisher_username: None,
            publisher_peerhost: [127, 0, 0, 1].into(),
        },
        out.clone(),
        disconnect.clone(),
    );
    broker.register("idle", true, out.clone(), disconnect.clone());
    broker.subscribe("slow", "queued", 1).unwrap();
    let addr = server.http_addr;
    let get = async |path: &str| {
        let (status, body) = request(addr, "GET", path, "viewer", "viewer-secret", "").await;
        assert_eq!(status, 200, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()
    };
    assert_eq!(get("/api/v5/clients/slow").await["clean_start"], true);
    for dropped in [0, 0, 0, 1, 2] {
        let (status, body) = request(
            addr,
            "POST",
            "/api/v5/publish",
            "static-admin",
            "static-secret",
            r#"{"topic":"queued","qos":1,"payload":"data"}"#,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(get("/api/v5/clients/slow").await["mqueue_dropped"], dropped);
    }
    let page = get("/api/v5/clients?clientid=slow&fields=inflight_max,inflight_cnt,receive_maximum,mqueue_max,mqueue_len,mqueue_dropped").await;
    assert_eq!(
        page["data"],
        json!([{"inflight_max":4,"inflight_cnt":1,"receive_maximum":1,"mqueue_max":2,"mqueue_len":2,"mqueue_dropped":2}])
    );
    assert_eq!(get("/api/v5/clients/idle").await["mqueue_dropped"], 0);
    assert!(broker.unregister("slow", token));
    assert_eq!(get("/api/v5/clients/slow").await["mqueue_dropped"], 2);
    let path = "/api/v5/clients?conn_state=offline&clean_start=true&fields=clientid,clean_start";
    assert_eq!(
        get(path).await["data"],
        json!([{"clientid":"slow","clean_start":true}])
    );
    // The resumed connection uses the default Receive Maximum, so the two queued
    // messages can move to inflight without being counted as evictions.
    let (_, resumed) = broker.register("slow", false, out.clone(), disconnect.clone());
    assert!(resumed);
    assert_eq!(get(path).await["data"], json!([]));
    assert_eq!(
        get("/api/v5/clients?clean_start=false&fields=clientid,clean_start").await["data"],
        json!([{"clientid":"slow","clean_start":false}])
    );
    assert_eq!(get("/api/v5/clients/slow").await["mqueue_dropped"], 2);
    server.shutdown().await.unwrap();
    drop(broker);
    let recovered = Broker::open(&config).unwrap();
    let slow = recovered.get_client("slow", "local").unwrap();
    assert_eq!(slow.clean_start, None);
    assert_eq!(slow.mqueue_dropped, 0);
    assert_eq!(slow.mqueue_len, 0);
    assert_eq!(slow.inflight_cnt, 3);
}

#[tokio::test]
async fn connection_metadata_follows_the_wire_connection_and_is_not_persisted() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpSocket,
        time::{timeout, Duration},
    };
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::write(&keys, "viewer:viewer-secret:viewer\n").unwrap();
    let mut config = management_config(&keys);
    config.persistence.enabled = true;
    config.persistence.path = dir.path().join("sessions.redb");
    let server = spawn(config.clone(), Broker::open(&config).unwrap())
        .await
        .unwrap();
    let connect = async |level: u8, source: &str| {
        // Same client ID, Clean Start = 0. Keep the MQTT 5 session for 60 seconds.
        let mut body = vec![0, 4, b'M', b'Q', b'T', b'T', level, 0, 0, 0];
        if level == 5 {
            body.extend_from_slice(&[5, 0x11, 0, 0, 0, 60]);
        }
        body.extend_from_slice(&[0, 1, b'p']);
        let mut packet = vec![0x10, body.len() as u8];
        packet.extend(body);
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind(source.parse().unwrap()).unwrap();
        let mut stream = socket.connect(server.mqtt_addr).await.unwrap();
        stream.write_all(&packet).await.unwrap();
        let mut header = [0; 2];
        timeout(Duration::from_secs(3), async {
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(header[0], 0x20);
            let mut ack = vec![0; header[1] as usize];
            stream.read_exact(&mut ack).await.unwrap();
            assert_eq!(ack[1], 0);
        })
        .await
        .unwrap();
        stream
    };
    let get = async |path: &str, expected| {
        let (status, body) =
            request(server.http_addr, "GET", path, "viewer", "viewer-secret", "").await;
        assert_eq!(status, expected, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()
    };
    let path = "/api/v5/clients?proto_ver=4&clean_start=false&fields=clientid,proto_ver";
    let mut old = connect(4, "127.0.0.1:0").await;
    assert_eq!(
        get(path, 200).await["data"],
        json!([{"clientid":"p","proto_ver":4}])
    );
    old.write_all(&[0xe0, 0]).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(3), old.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0
    );
    assert_eq!(
        get(
            "/api/v5/clients?conn_state=offline&proto_ver=4&fields=proto_ver",
            200
        )
        .await["data"],
        json!([{"proto_ver":4}])
    );
    let old_ip = "/api/v5/clients?ip_address=127.0.0.1&fields=clientid,ip_address";
    assert_eq!(
        get(old_ip, 200).await["data"],
        json!([{"clientid":"p","ip_address":"127.0.0.1"}])
    );
    let current = connect(5, "127.0.0.2:0").await;
    assert_eq!(
        get("/api/v5/clients/p", 200).await["ip_address"],
        "127.0.0.2"
    );
    assert_eq!(get(old_ip, 200).await["data"], json!([]));
    assert_eq!(get("/api/v5/clients/p", 200).await["proto_ver"], 5);
    assert_eq!(
        get("/api/v5/clients?proto_ver=5&fields=proto_ver", 200).await["data"],
        json!([{"proto_ver":5}])
    );
    assert_eq!(get(path, 200).await["data"], json!([]));
    get("/api/v5/clients?proto_ver=invalid", 400).await;
    drop(current);
    server.shutdown().await.unwrap();
    let recovered = Broker::open(&config).unwrap();
    let snapshot = recovered.get_client("p", "local").unwrap();
    assert_eq!(snapshot.proto_ver, None);
    assert_eq!(snapshot.ip_address, None);
}

#[tokio::test]
async fn client_ip_filter_compares_parsed_ipv6_addresses() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
        time::{timeout, Duration},
    };
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys");
    std::fs::write(&keys, "viewer:viewer-secret:viewer\n").unwrap();
    let mut config = management_config(&keys);
    config.mqtt.bind = "[::1]:0".into();
    let broker = Broker::new();
    broker.register("no-peer", false, mpsc::channel(1).0, mpsc::channel(1).0);
    let server = spawn(config, broker).await.unwrap();
    let mut stream = TcpStream::connect(server.mqtt_addr).await.unwrap();
    // MQTT 3.1.1 CONNECT, Clean Session = 1, client ID 'v'.
    stream
        .write_all(b"\x10\x0d\0\x04MQTT\x04\x02\0\0\0\x01v")
        .await
        .unwrap();
    let mut ack = [0; 4];
    timeout(Duration::from_secs(3), stream.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ack, [0x20, 2, 0, 0]);
    let get = async |path: &str, expected| {
        let (status, body) =
            request(server.http_addr, "GET", path, "viewer", "viewer-secret", "").await;
        assert_eq!(status, expected, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()
    };
    let page = get(
        "/api/v5/clients?ip_address=0:0:0:0:0:0:0:1&fields=clientid,ip_address&limit=1",
        200,
    )
    .await;
    assert_eq!(page["meta"]["count"], 1);
    assert_eq!(page["data"], json!([{"clientid":"v","ip_address":"::1"}]));
    assert_eq!(
        get("/api/v5/clients/no-peer", 200).await.get("ip_address"),
        Some(&Value::Null)
    );
    assert_eq!(
        get("/api/v5/clients?ip_address=0.0.0.0", 200).await["data"],
        json!([])
    );
    for invalid in ["localhost", "127.0.0.1:1883", "127.0.0.1/32"] {
        get(&format!("/api/v5/clients?ip_address={invalid}"), 400).await;
    }
    drop(stream);
    server.shutdown().await.unwrap();
}
