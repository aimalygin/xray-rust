//! The `proxy-protocol` TCP mask, from the parsed profile to the server's
//! socket: whom the header names on each carrier, as Xray-core v26.12.22's
//! `proxyprotocol.Config.WrapConnClient` fills it in.

use super::*;
use serde_json::{json, Value};

const ID: &str = "00010203-0405-0607-0809-0a0b0c0d0e0f";
const UNKNOWN: &str = "PROXY UNKNOWN";

async fn start(outbounds: Vec<Value>) -> Core {
    let raw = json!({
        "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1", "port": 0,
            "settings": {"udp": true}}],
        "outbounds": outbounds,
    })
    .to_string();
    let config = parse_xray_json(&raw)
        .unwrap_or_else(|error| panic!("{raw} should parse: {:?}", error.diagnostics))
        .config;
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    core
}

/// `stream` with a `proxy-protocol` mask under the masks it has.
fn masked(mut stream: Value) -> Value {
    let mask = json!({"type": "proxy-protocol", "settings": {"version": 1}});
    match stream.pointer_mut("/finalmask/tcp") {
        Some(masks) => masks.as_array_mut().unwrap().push(mask),
        None => stream["finalmask"] = json!({"tcp": [mask]}),
    }
    stream
}

fn vless(server: SocketAddr, stream: Value) -> Value {
    json!({"protocol": "vless",
        "settings": {"address": server.ip(), "port": server.port(), "id": ID, "encryption": "none"},
        "streamSettings": masked(stream)})
}

/// The first line of the next connection, and the address it came from.
async fn first_line(listener: &TcpListener) -> (String, SocketAddr) {
    timeout(Duration::from_secs(5), async {
        let (mut accepted, peer) = listener.accept().await.unwrap();
        let mut line = Vec::new();
        while !line.ends_with(b"\r\n") {
            line.push(accepted.read_u8().await.unwrap());
        }
        line.truncate(line.len() - 2);
        (String::from_utf8(line).unwrap(), peer)
    })
    .await
    .expect("the outbound connects and writes the header")
}

/// What a TCP flow through `outbounds`, given the server's address, writes
/// first, with the flow's client and the connection's own address.
async fn tcp_flow(
    outbounds: impl Fn(SocketAddr) -> Vec<Value>,
) -> (String, SocketAddr, SocketAddr, SocketAddr) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server = listener.local_addr().unwrap();
    let mut core = start(outbounds(server)).await;
    let mut client = TcpStream::connect(core.inbound_addr(Some("socks-in")).unwrap())
        .await
        .unwrap();
    let source = client.local_addr().unwrap();
    // No server answers, so CONNECT itself may never be answered either.
    let flow = tokio::spawn(async move {
        client.write_all(&[5, 1, 0]).await.unwrap();
        client.read_exact(&mut [0; 2]).await.unwrap();
        client
            .write_all(&[5, 1, 0, 1, 192, 0, 2, 1, 0, 80])
            .await
            .unwrap();
        client.read_exact(&mut [0; 10]).await?;
        client.write_all(b"payload").await?;
        client.read_u8().await
    });
    let (line, local) = first_line(&listener).await;
    flow.abort();
    core.stop().await.unwrap();
    (line, source, local, server)
}

fn tcp4(source: SocketAddr, destination: SocketAddr) -> String {
    format!(
        "PROXY TCP4 {} {} {} {}",
        source.ip(),
        destination.ip(),
        source.port(),
        destination.port()
    )
}

#[tokio::test]
async fn a_connection_for_one_flow_names_its_client() {
    let sudoku = json!({"type": "sudoku", "settings": {"password": "synthetic"}});
    let header = json!({"type": "header-custom", "settings": {"clients": [[{"packet": [1, 2]}]]}});
    let cut = json!({"type": "fragment",
        "settings": {"packets": "1-3", "length": "1-2", "delay": "0"}});
    for stream in [
        json!({"network": "raw"}),
        json!({"network": "ws"}),
        json!({"network": "httpupgrade"}),
        json!({"network": "raw", "finalmask": {"tcp": [sudoku]}}),
        json!({"network": "raw", "finalmask": {"tcp": [cut, header]}}),
        json!({"network": "raw", "security": "tls", "tlsSettings": {"serverName": "example.com"}}),
        json!({"network": "raw", "security": "reality", "realitySettings": {
            "serverName": "example.com", "fingerprint": "chrome", "shortId": "",
            "publicKey": "Bs4rFAaKvJVfG0HGZH0ZXjD7BPJ8-R-6VCk-PCnaMW0"}}),
    ] {
        let (line, client, _, server) =
            tcp_flow(|server| vec![vless(server, stream.clone())]).await;
        assert_eq!(line, tcp4(client, server), "{stream}");
    }
    for protocol in ["socks", "http", "trojan"] {
        let (line, client, _, server) = tcp_flow(|server| {
            let mut settings = json!({"address": server.ip(), "port": server.port()});
            let mut stream = json!({"network": "raw"});
            if protocol == "trojan" {
                settings["password"] = json!("synthetic");
                stream["security"] = json!("tls");
                stream["tlsSettings"] = json!({"serverName": "example.com"});
            }
            vec![json!({"protocol": protocol, "settings": settings,
                "streamSettings": masked(stream)})]
        })
        .await;
        assert_eq!(line, tcp4(client, server), "{protocol}");
    }
}

/// A connection many flows share names itself.
#[tokio::test]
async fn a_shared_connection_names_its_own_address() {
    for (stream, multiplex) in [
        (json!({"network": "grpc"}), Value::Null),
        (json!({"network": "raw"}), json!({"maxInnerConns": 8})),
    ] {
        let (line, client, local, server) = tcp_flow(|server| {
            let mut outbound = vless(server, stream.clone());
            outbound["settings"]["multiplex"] = multiplex.clone();
            vec![outbound]
        })
        .await;
        assert_ne!(client, local);
        assert_eq!(line, tcp4(local, server), "{stream} {multiplex}");
    }
}

/// Through a chain the outbound's connection has no address of its own, and
/// the one freedom dials carries its own header first.
#[tokio::test]
async fn a_chained_connection_names_no_destination() {
    let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
    let through = json!({"network": "raw", "sockopt": {"dialerProxy": "direct"}});
    let direct = |settings: Value, stream: Value| {
        json!({"tag": "direct", "protocol": "freedom", "settings": settings,
            "streamSettings": stream})
    };
    let (line, client, _, _) =
        tcp_flow(|server| vec![vless(server, through.clone()), direct(json!({}), json!({}))]).await;
    assert_eq!(line, tcp4(client, unspecified));

    let (line, client, _, server) = tcp_flow(|server| {
        vec![
            vless(server, through.clone()),
            direct(json!({}), masked(json!({}))),
        ]
    })
    .await;
    assert_eq!(line, tcp4(client, server));
}

/// A VLESS outbound with `settings` on top, dialing over `network` through
/// the outbound tagged `hop`.
fn through_hop(network: &str, settings: Value) -> Value {
    let mut outbound = json!({"protocol": "vless",
        "settings": {"address": "10.0.0.2", "port": 443, "id": ID, "encryption": "none"},
        "streamSettings": {"network": network, "sockopt": {"dialerProxy": "hop"}}});
    for (key, value) in settings.as_object().unwrap() {
        outbound["settings"][key] = value.clone();
    }
    outbound
}

/// The proxy another outbound dials through names the flow's client on the
/// connection it opens, whatever its protocol.
#[tokio::test]
async fn a_proxy_in_a_chain_names_the_client() {
    let first = through_hop("raw", json!({}));
    for (protocol, network) in [
        ("vless", "raw"),
        ("vless", "ws"),
        ("vless", "httpupgrade"),
        ("socks", "raw"),
    ] {
        let (line, client, _, server) = tcp_flow(|server| {
            let mut hop = match protocol {
                "vless" => vless(server, json!({"network": network})),
                _ => json!({"protocol": protocol,
                    "settings": {"address": server.ip(), "port": server.port()},
                    "streamSettings": masked(json!({"network": network}))}),
            };
            hop["tag"] = json!("hop");
            vec![first.clone(), hop]
        })
        .await;
        assert_eq!(line, tcp4(client, server), "{protocol} over {network}");
    }
}

/// When the outbound that dials through the hop shares the connection between
/// its clients, the hop names none of them, but its own address.
#[tokio::test]
async fn a_proxy_under_a_shared_connection_names_its_own_address() {
    let hops = |server: SocketAddr| {
        let mut vless = vless(server, json!({"network": "raw"}));
        vless["tag"] = json!("hop");
        let socks = json!({"tag": "hop", "protocol": "socks",
            "settings": {"address": server.ip(), "port": server.port()},
            "streamSettings": masked(json!({"network": "raw"}))});
        let freedom = json!({"tag": "hop", "protocol": "freedom",
            "settings": {"redirect": server.to_string()},
            "streamSettings": masked(json!({}))});
        [vless, socks, freedom]
    };
    for (network, settings) in [
        ("raw", json!({"multiplex": {"maxInnerConns": 8}})),
        ("raw", json!({"testpre": 1})),
        ("grpc", json!({})),
    ] {
        for index in 0..3 {
            let (line, client, local, server) = tcp_flow(|server| {
                vec![
                    through_hop(network, settings.clone()),
                    hops(server)[index].clone(),
                ]
            })
            .await;
            assert_ne!(client, local);
            let case = format!("{network} {settings} through hop {index}");
            assert_eq!(line, tcp4(local, server), "{case}");
        }
    }
    // The hop in the middle shares its connection, the first outbound does not.
    let (line, client, local, server) = tcp_flow(|server| {
        let mut middle = through_hop("raw", json!({"multiplex": {"maxInnerConns": 8}}));
        middle["tag"] = json!("middle");
        let mut first = through_hop("raw", json!({}));
        first["streamSettings"]["sockopt"]["dialerProxy"] = json!("middle");
        vec![first, middle, hops(server)[0].clone()]
    })
    .await;
    assert_ne!(client, local);
    assert_eq!(line, tcp4(local, server), "a shared hop in the middle");
}

/// Freedom's own header is the mask's, whose version wins over
/// `proxyProtocol`'s.
#[tokio::test]
async fn freedom_writes_the_masks_header() {
    for settings in [json!({}), json!({"proxyProtocol": 2})] {
        let (line, client, _, server) = tcp_flow(|server| {
            let mut settings = settings.clone();
            settings["redirect"] = json!(server.to_string());
            vec![json!({"protocol": "freedom", "settings": settings,
                "streamSettings": masked(json!({}))})]
        })
        .await;
        assert_eq!(line, tcp4(client, server), "{settings}");
    }
}

/// The header is a TCP one and the client came over UDP, which go-proxyproto
/// turns into no address at all.
#[tokio::test]
async fn a_udp_flows_connection_names_nobody() {
    let plain = |server| vec![vless(server, json!({"network": "raw"}))];
    assert_eq!(udp_flow(plain).await.0, UNKNOWN);
    // Nor does the proxy it goes through, unless the flow shares the
    // connection with others.
    let chain = |settings: Value| {
        move |server| {
            let mut hop = vless(server, json!({"network": "raw"}));
            hop["tag"] = json!("hop");
            vec![through_hop("raw", settings.clone()), hop]
        }
    };
    assert_eq!(udp_flow(chain(json!({}))).await.0, UNKNOWN);
    let shared = json!({"multiplex": {"xudpMaxInnerConns": 8}});
    let (line, local, server) = udp_flow(chain(shared)).await;
    assert_eq!(line, tcp4(local, server));
}

/// What a UDP flow through `outbounds`, given the server's address, writes
/// first, with the connection's own address.
async fn udp_flow(
    outbounds: impl Fn(SocketAddr) -> Vec<Value>,
) -> (String, SocketAddr, SocketAddr) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let server = listener.local_addr().unwrap();
    let mut core = start(outbounds(server)).await;
    let mut control = TcpStream::connect(core.inbound_addr(Some("socks-in")).unwrap())
        .await
        .unwrap();
    let relay = socks5_udp_associate(&mut control).await;
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = Target::new(
        RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        9,
        RoutingNetwork::Udp,
    );
    let request = encode_socks5_udp_datagram(&target, b"datagram").unwrap();
    client.send_to(&request, relay).await.unwrap();
    let (line, local) = first_line(&listener).await;
    core.stop().await.unwrap();
    (line, local, server)
}
