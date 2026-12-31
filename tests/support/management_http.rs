use std::{net::SocketAddr, path::Path, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use rustmq::config::Config;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

pub async fn request(
    address: SocketAddr,
    method: &str,
    path: &str,
    api_key: &str,
    secret: &str,
    body: &str,
) -> (u16, String) {
    let credential = STANDARD.encode(format!("{api_key}:{secret}"));
    let (status, _, body) =
        request_with_auth(address, method, path, &format!("Basic {credential}"), body).await;
    (status, body)
}
pub async fn request_with_auth(
    address: SocketAddr,
    method: &str,
    path: &str,
    authorization: &str,
    body: &str,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: {authorization}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    (status, headers.to_owned(), body.to_owned())
}

pub fn management_config(bootstrap_file: &Path) -> Config {
    let mut config = Config::default();
    config.mqtt.bind = "127.0.0.1:0".to_owned();
    config.http.bind = "127.0.0.1:0".to_owned();
    config.management.enabled = true;
    config.management.api_key = Some("static-admin".to_owned());
    config.management.api_secret = Some("static-secret".to_owned());
    config.management.api_key_bootstrap_file = Some(bootstrap_file.to_owned());
    config
}
