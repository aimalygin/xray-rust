use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use xray_config::parse_xray_json;
use xray_proxy::inbound::{read_http_request_head, read_http_response, HttpBody};

use crate::Core;

const CONFIG: &str = r#"{
    "inbounds": [{"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 0}],
    "outbounds": [{"protocol": "freedom"}],
    "policy": {"levels": {"0": {"connIdle": 60}}}
}"#;

#[tokio::test]
async fn truncated_response_cancels_pending_upload() {
    timeout(Duration::from_secs(5), async {
        let config = parse_xray_json(CONFIG).unwrap().config;
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let destination = listener.local_addr().unwrap();
        let mut client = BufReader::new(
            TcpStream::connect(core.inbound_addr(Some("http")).unwrap())
                .await
                .unwrap(),
        );
        // Keep the request body incomplete and its write side open.
        let request = format!(
            "POST http://{destination}/ HTTP/1.1\r\n\
             Content-Length: 4\r\nProxy-Connection: keep-alive\r\n\r\na"
        );
        client
            .get_mut()
            .write_all(request.as_bytes())
            .await
            .unwrap();

        let (origin, _) = listener.accept().await.unwrap();
        let mut origin = BufReader::new(origin);
        let request = read_http_request_head(&mut origin).await.unwrap();
        assert_eq!(request.body, HttpBody::Length(4));
        assert_eq!(origin.read_u8().await.unwrap(), b'a');
        origin
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok")
            .await
            .unwrap();
        origin.get_mut().shutdown().await.unwrap();

        let response = read_http_response(&mut client, "POST").await.unwrap();
        assert_eq!(response.head.body, HttpBody::Length(3));
        let mut body = Vec::new();
        client.read_to_end(&mut body).await.unwrap();
        assert_eq!(body, b"ok");
        assert_eq!(origin.read(&mut [0]).await.unwrap(), 0);
        core.stop().await.unwrap();
    })
    .await
    .expect("a truncated response closes both sockets before connIdle");
}
