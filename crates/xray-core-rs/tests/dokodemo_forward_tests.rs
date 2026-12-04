//! `dokodemo-door` as Xray-core's fixed-destination forwarder
//! (`proxy/dokodemo/dokodemo.go` without `followRedirect`): every TCP
//! connection and UDP flow on the listener is routed to one destination.
use serde_json::{json, Value};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};
use xray_config::parse_xray_json;
use xray_core_rs::{Core, CoreError};
use xray_routing::Network;

const WAIT: Duration = Duration::from_secs(5);

struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn tcp_echo() -> (SocketAddr, Task) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = Task(tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (socket, _) = accepted.unwrap();
                    connections.spawn(async move {
                        let (mut read, mut write) = socket.into_split();
                        let _ = tokio::io::copy(&mut read, &mut write).await;
                    });
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    }));
    (address, task)
}

/// Echoes each datagram, prefixed with the port it came from, so a client
/// can tell its own flow from another's.
async fn udp_echo() -> (SocketAddr, Task) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = Task(tokio::spawn(async move {
        let mut buffer = [0; 2048];
        loop {
            let (n, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let mut reply = peer.port().to_be_bytes().to_vec();
            reply.extend_from_slice(&buffer[..n]);
            socket.send_to(&reply, peer).await.unwrap();
        }
    }));
    (address, task)
}

fn forwarder(settings: Value) -> Value {
    json!({
        "inbounds": [{"tag": "fwd", "protocol": "dokodemo-door", "listen": "127.0.0.1",
            "port": 0, "settings": settings}],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]
    })
}

async fn start(profile: &Value) -> (Core, SocketAddr) {
    let config = parse_xray_json(&profile.to_string()).unwrap().config;
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let addr = core.inbound_addr(Some("fwd")).unwrap();
    (core, addr)
}

async fn tcp_round_trip(proxy: SocketAddr, payload: &[u8]) {
    let mut stream = timeout(WAIT, TcpStream::connect(proxy))
        .await
        .unwrap()
        .unwrap();
    stream.write_all(payload).await.unwrap();
    let mut echoed = vec![0; payload.len()];
    timeout(WAIT, stream.read_exact(&mut echoed))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(echoed, payload);
}

/// Sends `payload` and returns the reply with the port the echo server saw.
async fn udp_round_trip(client: &UdpSocket, proxy: SocketAddr, payload: &[u8]) -> u16 {
    client.send_to(payload, proxy).await.unwrap();
    let mut buffer = [0; 2048];
    let (n, from) = timeout(WAIT, client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    // The reply leaves from the listener the client sent to.
    assert_eq!(from, proxy);
    assert_eq!(&buffer[2..n], payload);
    u16::from_be_bytes([buffer[0], buffer[1]])
}

fn forwarded_udp_flows(core: &Core) -> usize {
    core.connection_snapshot()
        .connections
        .iter()
        .filter(|connection| {
            connection.inbound_tag.as_deref() == Some("fwd") && connection.network == Network::Udp
        })
        .count()
}

#[tokio::test]
async fn tcp_connections_go_to_the_configured_destination() {
    let (echo, _echo) = tcp_echo().await;
    let (mut core, proxy) = start(&forwarder(
        json!({"address": "127.0.0.1", "port": echo.port(), "network": "tcp"}),
    ))
    .await;
    tcp_round_trip(proxy, b"first forwarded connection").await;
    tcp_round_trip(proxy, b"second").await;
    // TCP only: no UDP socket on the port.
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client.send_to(b"nobody", proxy).await.unwrap();
    let mut buffer = [0; 16];
    assert!(
        timeout(Duration::from_millis(300), client.recv_from(&mut buffer))
            .await
            .map_or(true, |received| received.is_err())
    );
    core.stop().await.unwrap();
}

#[tokio::test]
async fn an_absent_address_is_the_loopback_of_the_listener_family() {
    // Xray-core's default destination host for a flow that arrived on
    // 127.0.0.1, with the port given.
    let (echo, _echo) = tcp_echo().await;
    let (mut core, proxy) = start(&forwarder(json!({"port": echo.port()}))).await;
    tcp_round_trip(proxy, b"to loopback").await;
    core.stop().await.unwrap();
}

#[tokio::test]
async fn port_map_entry_for_the_listening_port_replaces_the_destination() {
    let (echo, _echo) = tcp_echo().await;
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let mut profile = forwarder(json!({
        "address": "192.0.2.1", "port": 9,
        "portMap": {port.to_string(): format!("127.0.0.1:{}", echo.port())}
    }));
    profile["inbounds"][0]["port"] = json!(port);
    let (mut core, proxy) = start(&profile).await;
    assert_eq!(proxy.port(), port);
    tcp_round_trip(proxy, b"mapped").await;
    core.stop().await.unwrap();
}

#[tokio::test]
async fn udp_flows_are_kept_per_client_and_answered_from_the_listener() {
    let (echo, _echo) = udp_echo().await;
    let (mut core, proxy) = start(&forwarder(
        json!({"address": "127.0.0.1", "port": echo.port(), "network": "udp"}),
    ))
    .await;
    let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let first_port = udp_round_trip(&first, proxy, b"one").await;
    let second_port = udp_round_trip(&second, proxy, b"two").await;
    // Each client is a flow of its own, with its own outbound socket, and
    // keeps it for later datagrams.
    assert_ne!(first_port, second_port);
    assert_eq!(udp_round_trip(&first, proxy, b"three").await, first_port);
    assert_eq!(udp_round_trip(&second, proxy, b"four").await, second_port);
    assert_eq!(forwarded_udp_flows(&core), 2);
    // UDP only: nothing accepts TCP on the port.
    assert!(TcpStream::connect(proxy).await.is_err());
    core.stop().await.unwrap();
}

#[tokio::test]
async fn tcp_and_udp_share_one_port() {
    // A destination serving TCP and UDP on one port, as a DNS server does.
    let (tcp, _tcp) = tcp_echo().await;
    let udp = UdpSocket::bind(tcp).await.unwrap();
    let _udp = Task(tokio::spawn(async move {
        let mut buffer = [0; 2048];
        loop {
            let (n, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let mut reply = peer.port().to_be_bytes().to_vec();
            reply.extend_from_slice(&buffer[..n]);
            udp.send_to(&reply, peer).await.unwrap();
        }
    }));
    let (mut core, proxy) = start(&forwarder(
        json!({"address": "127.0.0.1", "port": tcp.port(), "network": ["tcp", "udp"]}),
    ))
    .await;
    tcp_round_trip(proxy, b"tcp on the shared port").await;
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    udp_round_trip(&client, proxy, b"udp on the shared port").await;
    tcp_round_trip(proxy, b"tcp again").await;
    core.stop().await.unwrap();
}

fn dns_query(id: u16, name: &str) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    query
}

/// The A records of an answer to `dns_query(id, …)`.
fn dns_answer_ips(id: u16, response: &[u8]) -> Vec<Ipv4Addr> {
    assert_eq!(&response[..2], &id.to_be_bytes());
    assert_eq!(response[3] & 0x0f, 0, "rcode");
    let answers = u16::from_be_bytes([response[6], response[7]]);
    // Skip the question: its name, then type and class.
    let mut at = 12;
    while response[at] != 0 {
        at += 1 + response[at] as usize;
    }
    at += 5;
    let mut ips = Vec::new();
    for _ in 0..answers {
        // A compressed name pointer, type, class, TTL, length, data.
        at += 2;
        let kind = u16::from_be_bytes([response[at], response[at + 1]]);
        let length = u16::from_be_bytes([response[at + 8], response[at + 9]]) as usize;
        at += 10;
        if kind == 1 && length == 4 {
            ips.push(Ipv4Addr::new(
                response[at],
                response[at + 1],
                response[at + 2],
                response[at + 3],
            ));
        }
        at += length;
    }
    ips
}

/// v2rayNG 1.8's local DNS inbound: a forwarder to a public resolver that
/// routing sends to the `dns` outbound by inbound tag. The `dns` outbound
/// answers the A query from the DNS module, here its `hosts`, so the
/// resolver named in the inbound is never reached.
#[tokio::test]
async fn v2rayng_local_dns_inbound_is_answered_through_the_dns_outbound() {
    let profile = json!({
        "dns": {"hosts": {"forward.test": "192.0.2.53"}},
        "inbounds": [{"tag": "dns-in", "port": 0, "listen": "127.0.0.1",
            "protocol": "dokodemo-door",
            "settings": {"address": "1.1.1.1", "port": 53, "network": "tcp,udp"}}],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "dns", "tag": "dns-out"}
        ],
        "routing": {"rules": [
            {"type": "field", "inboundTag": ["dns-in"], "outboundTag": "dns-out"}
        ]}
    });
    let config = parse_xray_json(&profile.to_string()).unwrap().config;
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let proxy = core.inbound_addr(Some("dns-in")).unwrap();
    let expected = vec![Ipv4Addr::new(192, 0, 2, 53)];

    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client
        .send_to(&dns_query(0x5301, "forward.test"), proxy)
        .await
        .unwrap();
    let mut buffer = [0; 1500];
    let (n, from) = timeout(WAIT, client.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(from, proxy);
    assert_eq!(dns_answer_ips(0x5301, &buffer[..n]), expected);

    // DNS over TCP on the same port: two-byte length prefixes.
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let query = dns_query(0x5302, "forward.test");
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&query).await.unwrap();
    let length = timeout(WAIT, stream.read_u16()).await.unwrap().unwrap();
    let mut response = vec![0; length as usize];
    timeout(WAIT, stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dns_answer_ips(0x5302, &response), expected);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn a_forwarder_beyond_loopback_needs_consent_at_start_too() {
    // The parser refuses this listen address; a configuration built in code
    // meets the same rule when the core starts.
    let mut config =
        parse_xray_json(&forwarder(json!({"address": "127.0.0.1", "port": 9})).to_string())
            .unwrap()
            .config;
    config.inbounds[0].listen = "0.0.0.0".to_owned();
    let mut core = Core::new(config).unwrap();
    assert!(matches!(
        core.start().await,
        Err(CoreError::UnauthenticatedLanExposure)
    ));
    assert!(core.inbound_addr(Some("fwd")).is_none());
}

/// The listener is one SOCKS association: at most 128 UDP flows, the least
/// recently active one evicted for a new client.
#[tokio::test]
async fn udp_flows_per_listener_are_capped_with_oldest_evicted() {
    const CAP: usize = 128;
    let (echo, _echo) = udp_echo().await;
    let (mut core, proxy) = start(&forwarder(
        json!({"address": "127.0.0.1", "port": echo.port(), "network": "udp"}),
    ))
    .await;
    let mut clients = Vec::new();
    for index in 0..CAP + 2 {
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        udp_round_trip(&client, proxy, &(index as u32).to_be_bytes()).await;
        clients.push(client);
    }
    timeout(WAIT, async {
        while forwarded_udp_flows(&core) != CAP {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    // The newest clients kept their flows; the first one comes back as a
    // new flow, through a new outbound socket.
    let last = clients.last().unwrap();
    let last_port = udp_round_trip(last, proxy, b"again").await;
    assert_eq!(udp_round_trip(last, proxy, b"and again").await, last_port);
    udp_round_trip(&clients[0], proxy, b"evicted").await;
    sleep(Duration::from_millis(100)).await;
    assert_eq!(forwarded_udp_flows(&core), CAP);
    core.stop().await.unwrap();
}

/// A flow without traffic for the SOCKS UDP idle timeout, 60 seconds, ends
/// and leaves the connection registry.
#[tokio::test]
#[ignore = "waits out the 60 s SOCKS UDP idle timeout"]
async fn udp_flow_ends_after_the_idle_timeout() {
    let (echo, _echo) = udp_echo().await;
    let (mut core, proxy) = start(&forwarder(
        json!({"address": "127.0.0.1", "port": echo.port(), "network": "udp"}),
    ))
    .await;
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = udp_round_trip(&client, proxy, b"before").await;
    sleep(Duration::from_secs(50)).await;
    assert_eq!(forwarded_udp_flows(&core), 1);
    timeout(Duration::from_secs(20), async {
        while forwarded_udp_flows(&core) != 0 {
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    // A later datagram opens a new flow.
    assert_ne!(udp_round_trip(&client, proxy, b"after").await, port);
    core.stop().await.unwrap();
}

/// v2rayN 6.x's `api` inbound forwards to itself and is routed to the tag
/// of an `api` section that no outbound has, for Xray-core's commander.
/// Nothing serves the API here: the connection is closed, and nothing loops
/// back into the listener.
#[tokio::test]
async fn v2rayn_api_inbound_starts_and_its_connections_reach_nothing() {
    let profile = json!({
        "api": {"tag": "api", "services": ["StatsService"]},
        "inbounds": [{"tag": "fwd", "port": 0, "listen": "127.0.0.1",
            "protocol": "dokodemo-door",
            "settings": {"udp": false, "address": "127.0.0.1", "allowTransparent": false}}],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}],
        "routing": {"rules": [{"type": "field", "inboundTag": ["fwd"], "outboundTag": "api"}]}
    });
    let (mut core, proxy) = start(&profile).await;
    let mut stream = TcpStream::connect(proxy).await.unwrap();
    let _ = stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
    let mut buffer = [0; 64];
    let read = timeout(WAIT, stream.read(&mut buffer)).await.unwrap();
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    sleep(Duration::from_millis(100)).await;
    assert!(core.connection_snapshot().connections.len() <= 1);
    core.stop().await.unwrap();
}
