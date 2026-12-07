//! The TUN DNS proxy's UDP name server, routed to an outbound that dials
//! through `dialerProxy`.

use super::*;
use xray_proxy::vless::{encode_request_header, VlessCommand, VlessRequest};

const ID: &str = "27848739-7e62-4138-9fd3-098a63964b6b";

/// The platform: records every TCP connection's address and keeps its far end.
#[derive(Default)]
struct Platform {
    dials: Mutex<Vec<Target>>,
    peers: Mutex<Vec<tokio::io::DuplexStream>>,
}

#[async_trait]
impl xray_transport::ResolvedTcpConnector for Platform {
    async fn connect_resolved(
        &self,
        target: &Target,
        _: &[SocketAddr],
        _: Option<&xray_transport::HappyEyeballsConfig>,
    ) -> Result<BoxedTransportStream, TransportError> {
        let (near, far) = tokio::io::duplex(64 * 1024);
        self.dials.lock().unwrap().push(target.clone());
        self.peers.lock().unwrap().push(far);
        Ok(Box::new(near))
    }
}

/// A query to the TUN DNS address goes to the UDP name server through a VLESS
/// outbound whose `dialerProxy` is a VLESS hop: the platform sees one
/// connection, to the hop, whose request names the outbound's server by a
/// name the static-only bootstrap cannot look up here.
#[tokio::test]
async fn a_tun_dns_query_through_a_chained_outbound_dials_only_the_hop() {
    let config = serde_json::json!({
        "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
        "dns": {"servers": [{"address": "192.0.2.53", "port": 53}]},
        "outbounds": [
            {"tag": "proxy", "protocol": "vless",
             "settings": {"address": "server.test", "port": 443, "id": ID, "encryption": "none"},
             "streamSettings": {"sockopt": {"dialerProxy": "hop"}}},
            {"tag": "hop", "protocol": "vless",
             "settings": {"address": "127.0.0.1", "port": 443, "id": ID, "encryption": "none"}}
        ]
    });
    let platform = Arc::new(Platform::default());
    let dialer = TransportDialer::system()
        .unwrap()
        .with_resolved_tcp_connector(platform.clone());
    let mut core = Core::with_transport_dialer_and_tun_options(
        parse_xray_json(&config.to_string()).unwrap().config,
        Arc::new(dialer),
        TunRuntimeOptions {
            dns_bootstrap: DnsBootstrapMode::StaticOnly,
            ..Default::default()
        },
    )
    .unwrap();
    core.start().await.unwrap();
    // A TXT query: the proxy forwards it to the name server rather than
    // answering it from the core's resolver, as it does A and AAAA.
    let query = build_dns_query(0x7288, "chained.example", 16, 1);
    core.tun()
        .push_inbound(Bytes::from(ipv4_udp_packet(
            Ipv4Addr::new(10, 10, 0, 2),
            53045,
            Ipv4Addr::new(198, 18, 0, 1),
            53,
            &query,
        )))
        .await
        .unwrap();
    let deadline = TokioInstant::now() + Duration::from_secs(5);
    while platform.dials.lock().unwrap().is_empty() && TokioInstant::now() < deadline {
        sleep(Duration::from_millis(20)).await;
    }
    let dials = platform.dials.lock().unwrap().clone();
    assert_eq!(
        dials,
        [Target::new(
            RoutingTargetAddr::Ip(Ipv4Addr::LOCALHOST.into()),
            443,
            RoutingNetwork::Tcp
        )]
    );
    let mut peer = platform.peers.lock().unwrap().pop().unwrap();
    let expected = encode_request_header(&VlessRequest {
        user_id: Uuid::parse_str(ID).unwrap(),
        command: VlessCommand::Tcp,
        target: Target::new(
            RoutingTargetAddr::Domain("server.test".to_owned()),
            443,
            RoutingNetwork::Tcp,
        ),
        flow: None,
    })
    .unwrap();
    let mut received = vec![0; expected.len()];
    timeout(Duration::from_secs(5), peer.read_exact(&mut received))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, expected);
    core.stop().await.unwrap();
}
