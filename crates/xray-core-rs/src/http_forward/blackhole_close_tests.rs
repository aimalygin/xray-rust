use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use xray_config::parse_xray_json;
use xray_proxy::inbound::{read_http_response, HttpBody};

use crate::{ConnectionState, Core};

const CONFIG: &str = r#"{
    "inbounds": [{"tag": "http", "protocol": "http", "listen": "127.0.0.1", "port": 0}],
    "outbounds": [{"tag": "block", "protocol": "blackhole", "settings": {"response": {"type": "http"}}}],
    "policy": {"levels": {"0": {"connIdle": 60}}}
}"#;

#[tokio::test]
async fn host_close_cancels_pending_blackhole_upload() {
    timeout(Duration::from_secs(5), async {
        let config = parse_xray_json(CONFIG).unwrap().config;
        let mut core = Core::new(config).unwrap();
        core.start().await.unwrap();
        let mut client = BufReader::new(
            TcpStream::connect(core.inbound_addr(Some("http")).unwrap())
                .await
                .unwrap(),
        );
        client
            .get_mut()
            .write_all(
                b"POST http://example.test/ HTTP/1.1\r\n\
                  Content-Length: 4\r\nProxy-Connection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();

        // Read the complete early response while the request body is pending.
        let response = read_http_response(&mut client, "POST").await.unwrap();
        assert_eq!(response.head.body, HttpBody::None);
        assert!(response.head.keeps_alive());
        let connections = core.connection_snapshot().connections;
        let [connection] = connections.as_slice() else {
            panic!("expected one active connection, got {connections:?}");
        };
        assert_eq!(connection.state, ConnectionState::Active);
        assert_eq!(connection.outbound_tag.as_deref(), Some("block"));
        core.close_connection(connection.id).unwrap();

        assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
        assert!(core.connection_snapshot().connections.is_empty());
        let accounting = core.outbound_accounting_snapshot().outbounds;
        assert_eq!(accounting[0].completed_connections, 1);
        assert_eq!(accounting[0].host_closed_connections, 1);
        core.stop().await.unwrap();
    })
    .await
    .expect("host close ends the blackhole exchange before connIdle");
}
