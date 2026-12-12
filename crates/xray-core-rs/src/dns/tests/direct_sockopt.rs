use super::*;
use serde_json::{json, Value};
use xray_transport::{RecordResolver, SrvRecord};

const REWRITTEN: &str = "dns-rewrite.test";
const PHYSICAL: &str = "record-target.test";

struct TxtEndpoint {
    port: u16,
    lookups: AtomicUsize,
}

#[async_trait]
impl RecordResolver for TxtEndpoint {
    async fn lookup_srv(&self, _: &str, _: &str, _: &str) -> io::Result<Vec<SrvRecord>> {
        panic!("expected TXT lookup")
    }

    async fn lookup_txt(&self, name: &str) -> io::Result<Vec<String>> {
        assert_eq!(name, REWRITTEN);
        self.lookups.fetch_add(1, Ordering::Relaxed);
        Ok(vec![format!("{PHYSICAL}:{}", self.port)])
    }
}

fn endpoint(server: SocketAddr) -> (Arc<TxtEndpoint>, Arc<CandidateBootstrapResolver>) {
    let records = Arc::new(TxtEndpoint {
        port: server.port(),
        lookups: AtomicUsize::new(0),
    });
    let bootstrap = Arc::new(CandidateBootstrapResolver {
        expected_domain: PHYSICAL,
        expected_port: server.port(),
        candidates: vec![server],
        calls: AtomicUsize::new(0),
    });
    (records, bootstrap)
}

fn selected(network: &str, address: &str, stream: Value) -> (DnsOutbound, Target) {
    let config = json!({"outbounds": [{
        "protocol": "dns",
        "settings": {"rewriteNetwork": network, "rewriteAddress": address,
                     "rules": [{"action": "Direct"}]},
        "streamSettings": stream
    }]});
    let parsed = xray_config::parse_xray_json(&config.to_string()).unwrap();
    let original = Target::new(
        TargetAddr::Domain("original.test".into()),
        1,
        RoutingNetwork::Udp,
    );
    let outbound = OutboundRouter::new(Arc::new(parsed.config))
        .select_dns_outbound_for_session(None, &original)
        .unwrap()
        .unwrap();
    (outbound, original)
}

#[tokio::test]
async fn tcp_keeps_rewritten_tls_name_and_reuses_one_redirected_connection() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (records, bootstrap) = endpoint(listener.local_addr().unwrap());
    let (client_config, server_config) = dns_tls_configs(REWRITTEN);
    let dialer =
        TransportDialer::with_tls_connector(TlsConnector::with_pinned_client_config(client_config))
            .with_record_resolver(records.clone());
    let executor = DnsDirectExecutor::new(bootstrap.clone(), Arc::new(dialer), Vec::new());
    let (outbound, original) = selected(
        "tcp",
        REWRITTEN,
        json!({
            "security": "tls", "sockopt": {"addressPortStrategy": "TxtPortAndAddress"}
        }),
    );

    let server = async {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut tls = TlsAcceptor::from(server_config).accept(tcp).await.unwrap();
        for _ in 0..2 {
            let len = usize::from(tls.read_u16().await.unwrap());
            let mut query = vec![0; len];
            tls.read_exact(&mut query).await.unwrap();
            send_dns_tcp_message(&mut tls, &dns_response(&query))
                .await
                .unwrap();
        }
    };
    let client = async {
        for id in [21, 22] {
            let query = dns_query(id, "pooled.test");
            let reply = executor
                .exchange_stateless(&outbound, &original, &query)
                .await
                .unwrap();
            assert_eq!(reply, dns_response(&query));
        }
    };
    timeout(Duration::from_secs(3), async {
        tokio::join!(server, client)
    })
    .await
    .unwrap();
    assert_eq!(records.lookups.load(Ordering::Relaxed), 1);
    assert_eq!(bootstrap.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn udp_checks_and_dials_the_endpoint_from_the_record() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server = socket.local_addr().unwrap();
    let (records, bootstrap) = endpoint(server);
    let protector = Arc::new(CountingSocketProtector::default());
    let dialer = Arc::new(
        TransportDialer::system_with_socket_protector(Some(protector.clone()))
            .unwrap()
            .with_record_resolver(records.clone()),
    );
    let (outbound, original) = selected(
        "udp",
        REWRITTEN,
        json!({
            "sockopt": {"addressPortStrategy": "TxtPortAndAddress"}
        }),
    );
    let query = dns_query(31, "answer.test");
    let blocked = DnsDirectExecutor::new(bootstrap.clone(), dialer.clone(), vec![server]);
    let error = blocked
        .exchange_stateless(&outbound, &original, &query)
        .await
        .unwrap_err();
    assert!(
        error.to_string().contains("runtime-local address"),
        "{error}"
    );
    assert_eq!(protector.calls.load(Ordering::Relaxed), 0);

    let allowed = DnsDirectExecutor::new(bootstrap, dialer, Vec::new());
    let respond = async {
        let mut buffer = [0; 512];
        let (len, peer) = socket.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..len], query.as_slice());
        socket
            .send_to(&dns_response(&buffer[..len]), peer)
            .await
            .unwrap();
    };
    let exchange = allowed.exchange_stateless(&outbound, &original, &query);
    let ((), reply) = timeout(Duration::from_secs(3), async {
        tokio::join!(respond, exchange)
    })
    .await
    .unwrap();
    assert_eq!(reply.unwrap(), dns_response(&query));
    assert_eq!(protector.calls.load(Ordering::Relaxed), 1);
    assert_eq!(records.lookups.load(Ordering::Relaxed), 2);
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
#[tokio::test]
async fn tcp_and_udp_apply_the_dns_outbounds_socket_options() {
    let dialer = Arc::new(TransportDialer::system().unwrap());
    let executor = DnsDirectExecutor::new(
        Arc::new(xray_transport::SystemDnsResolver),
        dialer.clone(),
        Vec::new(),
    );
    let query = dns_query(41, "interface.test");
    for network in ["tcp", "udp"] {
        let (outbound, original) = selected(
            network,
            "127.0.0.1",
            json!({
                "sockopt": {"interface": "xray-missing0", "mark": 9}
            }),
        );
        let error = timeout(
            Duration::from_secs(2),
            executor.exchange_stateless(&outbound, &original, &query),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert!(
            error.to_string().contains("failed to bind to interface"),
            "{network}: {error}"
        );
        assert_eq!(outbound.dialer(&dialer).socket_options().unwrap().mark, 9);
    }
}
