use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter, DuplexStream, ReadBuf,
};
use tokio::net::TcpStream;
use tokio::time::timeout;
use xray_routing::Target;
use xray_transport::{
    BoxedTransportStream, HappyEyeballsConfig, ResolvedTcpConnector, TransportDialer,
    TransportError, TransportStream,
};

use crate::Core;

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
const DEADLINE: Duration = Duration::from_secs(5);

struct BufferedCarrier(BufWriter<DuplexStream>);

impl AsyncRead for BufferedCarrier {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, output)
    }
}

impl AsyncWrite for BufferedCarrier {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, input)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl TransportStream for BufferedCarrier {
    fn poll_read_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_read(cx, output)
    }

    fn poll_write_direct(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write(cx, input)
    }
}

struct BufferedConnector(Mutex<Option<BufferedCarrier>>);

#[async_trait::async_trait]
impl ResolvedTcpConnector for BufferedConnector {
    async fn connect_resolved(
        &self,
        _: &Target,
        _: &[SocketAddr],
        _: Option<&HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        let carrier = self.0.lock().unwrap().take().expect("one outbound dial");
        Ok(Box::new(carrier))
    }
}

async fn start_core(conn_idle_secs: u32) -> (Core, DuplexStream) {
    let raw = serde_json::json!({
        "inbounds": [{
            "tag": "socks-in",
            "protocol": "socks",
            "listen": "127.0.0.1",
            "port": 0,
            "sniffing": {"enabled": true, "destOverride": ["http"], "routeOnly": true}
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        "policy": {"levels": {"0": {"connIdle": conn_idle_secs}}}
    });
    let config = xray_config::parse_xray_json(&raw.to_string())
        .unwrap()
        .config;
    // The writer accepts the entire request, but flushing it requires the
    // peer to read repeatedly from the smaller duplex buffer.
    let (stream, peer) = tokio::io::duplex(8);
    let carrier = BufferedCarrier(BufWriter::with_capacity(256, stream));
    let dialer = TransportDialer::system()
        .unwrap()
        .with_resolved_tcp_connector(Arc::new(BufferedConnector(Mutex::new(Some(carrier)))));
    let mut core =
        Core::with_transport_dialer_and_tun_options(config, Arc::new(dialer), Default::default())
            .unwrap();
    core.start().await.unwrap();
    (core, peer)
}

async fn send_request(core: &Core) -> TcpStream {
    timeout(DEADLINE, async {
        let mut client = TcpStream::connect(core.inbound_addr(Some("socks-in")).unwrap())
            .await
            .unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        client
            .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        client.write_all(REQUEST).await.unwrap();
        client
    })
    .await
    .expect("SOCKS negotiation succeeds")
}

async fn start_blocked_flush(peer: &mut DuplexStream) {
    let first = timeout(DEADLINE, peer.read_u8())
        .await
        .expect("the preread flush begins")
        .unwrap();
    assert_eq!(first, REQUEST[0]);
}

async fn expect_client_eof(client: &mut TcpStream) {
    let read = timeout(DEADLINE, client.read(&mut [0]))
        .await
        .expect("SOCKS closes the connection")
        .unwrap();
    assert_eq!(read, 0);
}

#[tokio::test]
async fn socks_preread_flushes_request_while_client_waits_for_reply() {
    let (mut core, mut peer) = start_core(30).await;
    let mut client = send_request(&core).await;
    timeout(DEADLINE, async {
        let mut received = [0; REQUEST.len()];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, REQUEST);
        peer.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
    })
    .await
    .expect("the peer receives the request without further client writes");
    core.stop().await.unwrap();
}

#[tokio::test]
async fn socks_preread_stalled_flush_obeys_connection_idle_timeout() {
    let (mut core, mut peer) = start_core(1).await;
    let mut client = send_request(&core).await;
    start_blocked_flush(&mut peer).await;
    expect_client_eof(&mut client).await;
    assert!(core.connection_snapshot().connections.is_empty());
    core.stop().await.unwrap();
}

#[tokio::test]
async fn socks_preread_host_close_cancels_stalled_flush() {
    let (mut core, mut peer) = start_core(30).await;
    let mut client = send_request(&core).await;
    start_blocked_flush(&mut peer).await;
    let snapshot = core.connection_snapshot();
    core.close_connection(snapshot.connections[0].id).unwrap();
    expect_client_eof(&mut client).await;
    assert!(core.connection_snapshot().connections.is_empty());
    core.stop().await.unwrap();
}

#[tokio::test]
async fn socks_preread_flush_error_ends_connection() {
    let (mut core, mut peer) = start_core(30).await;
    let mut client = send_request(&core).await;
    start_blocked_flush(&mut peer).await;
    drop(peer);
    expect_client_eof(&mut client).await;
    assert!(core.connection_snapshot().connections.is_empty());
    core.stop().await.unwrap();
}
