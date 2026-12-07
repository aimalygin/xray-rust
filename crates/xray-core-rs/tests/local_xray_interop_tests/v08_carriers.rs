use super::xhttp_download::json_process;
use super::*;
use serde_json::{json, Value};
use tokio::net::UdpSocket;
use xray_proxy::inbound::{encode_socks5_udp_datagram, parse_socks5_udp_datagram};
use xray_routing::{Network as RouteNetwork, Target, TargetAddr as RouteAddr};
use xray_transport::{SocketHandle, SocketProtector};

const PASSWORD: &str = "synthetic-v08-carrier-test";
const PSK: &str = "AQEBAQEBAQEBAQEBAQEBAQ==";
const PROTOCOLS: [&str; 3] = ["trojan", "shadowsocks", "vmess"];

struct Task(tokio::task::JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}
#[derive(Default)]
struct Protected(AtomicUsize);
impl SocketProtector for Protected {
    fn protect(&self, _: SocketHandle) -> std::io::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
struct Resolver;
#[async_trait::async_trait]
impl DnsResolver for Resolver {
    async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        assert!(matches!(domain, "upload.test" | "download.test"));
        Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
    }
}
pub(super) fn settings(protocol: &str, port: u16) -> Value {
    match protocol {
        "trojan" => json!({"address":"upload.test","port":port,"password":PASSWORD}),
        "shadowsocks" => {
            json!({"address":"upload.test","port":port,"method":"2022-blake3-aes-128-gcm","password":PSK})
        }
        "vmess" => {
            json!({"address":"upload.test","port":port,"id":TEST_UUID,"security":"aes-128-gcm"})
        }
        _ => unreachable!(),
    }
}
pub(super) fn inbound(config: &mut Value, protocol: &str) {
    config["log"]["loglevel"] = "debug".into();
    if config["inbounds"][0]["streamSettings"]["security"] == "reality" {
        config["inbounds"][0]["streamSettings"]["realitySettings"]["show"] = false.into();
    }
    config["inbounds"][0]["protocol"] = protocol.into();
    config["inbounds"][0]["settings"] = match protocol {
        "trojan" => json!({"clients":[{"password":PASSWORD}]}),
        "shadowsocks" => {
            json!({"method":"2022-blake3-aes-128-gcm","password":PSK,"network":"tcp,udp"})
        }
        "vmess" => json!({"clients":[{"id":TEST_UUID}]}),
        _ => unreachable!(),
    };
}
fn profile(protocol: &str, port: u16, stream: Value) -> Value {
    json!({"inbounds":[{"protocol":"socks","tag":"socks-in","listen":"127.0.0.1","port":0,"settings":{"udp":true}}],
        "outbounds":[{"tag":"proxy","protocol":protocol,"settings":settings(protocol,port),"streamSettings":stream}]})
}
async fn socks(
    proxy: SocketAddr,
    command: u8,
    destination: SocketAddr,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    let mut stream = TcpStream::connect(proxy).await?;
    stream.write_all(&[5, 1, 0]).await?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 0]);
    let mut request = vec![5, command, 0, 1, 127, 0, 0, 1];
    request.extend(destination.port().to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply).await?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(std::io::Error::other("SOCKS request rejected"));
    }
    Ok((
        stream,
        SocketAddr::from((
            [reply[4], reply[5], reply[6], reply[7]],
            u16::from_be_bytes([reply[8], reply[9]]),
        )),
    ))
}

pub(super) async fn exercise(config: Value, datagram: bool) -> std::io::Result<()> {
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = tcp.local_addr()?;
    let payload: Vec<u8> = (0..131_077).map(|n| (n * 197 + 31) as u8).collect();
    let _echo = Task(tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        stream.write_all(b"greeting").await.unwrap();
        let (mut reader, mut writer) = stream.split();
        let _ = tokio::io::copy(&mut reader, &mut writer).await;
    }));
    let protector = Arc::new(Protected::default());
    let dialer =
        Arc::new(TransportDialer::system_with_socket_protector(Some(protector.clone())).unwrap());
    let mut core = Core::with_runtime_dependencies(
        parse_xray_json(&config.to_string()).unwrap().config,
        Arc::new(Resolver),
        dialer,
    )
    .unwrap();
    core.start().await.unwrap();
    let result = async {
        let proxy = core.inbound_addr(Some("socks-in")).unwrap();
        let (mut stream, _) = socks(proxy, 1, address).await?;
        let mut greeting = [0; 8];
        stream.read_exact(&mut greeting).await?;
        assert_eq!(&greeting, b"greeting");
        let (mut reader, mut writer) = stream.split();
        let mut response = vec![0; payload.len()];
        tokio::try_join!(
            async {
                writer.write_all(&payload).await?;
                writer.flush().await
            },
            async { reader.read_exact(&mut response).await.map(|_| ()) }
        )?;
        assert_eq!(response, payload);
        if datagram {
            let echo = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let target = Target::new(
                RouteAddr::Ip(Ipv4Addr::LOCALHOST.into()),
                echo.local_addr()?.port(),
                RouteNetwork::Udp,
            );
            let _udp = Task(tokio::spawn(async move {
                let mut bytes = [0; 8192];
                loop {
                    let (n, peer) = echo.recv_from(&mut bytes).await.unwrap();
                    echo.send_to(&bytes[..n], peer).await.unwrap();
                }
            }));
            let (_control, relay) =
                socks(proxy, 3, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            for size in [1, 1200, 4096] {
                let bytes = vec![0xa5; size];
                udp.send_to(&encode_socks5_udp_datagram(&target, &bytes).unwrap(), relay)
                    .await?;
                let mut response = [0; 8192];
                let n = udp.recv(&mut response).await?;
                let packet = parse_socks5_udp_datagram(&response[..n]).unwrap();
                assert_eq!(packet.target, target);
                assert_eq!(packet.payload.as_ref(), bytes);
            }
        }
        assert!(protector.0.load(Ordering::SeqCst) > 0);
        Ok(())
    }
    .await;
    core.stop().await.unwrap();
    assert!(core.connection_snapshot().connections.is_empty());
    result
}

#[tokio::test]
#[ignore = "requires local pinned oracles; run check-v08-carrier-interop.sh"]
async fn v08_carrier_reality_raw_grpc_xhttp_and_udp_mux() {
    let checkout = resolve_xray_checkout();
    let origin_binary = env::var_os("XRAY_VLESS_ENCRYPTION_ORACLE").unwrap();
    let (_origin, origin) = json_process(&origin_binary, &["origin"]);
    for protocol in PROTOCOLS {
        for network in ["raw", "grpc", "xhttp"] {
            let transport = match network {
                "raw" => XrayInboundTransport::Raw,
                "grpc" => XrayInboundTransport::Grpc {
                    service_name: "v08",
                },
                _ => XrayInboundTransport::Xhttp {
                    path: "/split/",
                    mode: "auto",
                    tls_alpn: None,
                },
            };
            let server = start_xray_vless_server_customized(
                &checkout,
                XrayVlessServerConfig {
                    security: XrayInboundSecurity::Reality,
                    transport,
                    flow: None,
                },
                |config| {
                    inbound(config, protocol);
                    config["inbounds"][0]["streamSettings"]["realitySettings"]["dest"] =
                        origin["address"].clone();
                    config["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"] =
                        json!(["encryption-oracle.test"]);
                },
            )
            .await;
            let mut stream = json!({"network":network,"security":"reality","realitySettings":{"serverName":"encryption-oracle.test","fingerprint":"chrome","publicKey":REALITY_PUBLIC_KEY_BASE64,"shortId":REALITY_SHORT_ID_HEX}});
            if network == "grpc" {
                stream["grpcSettings"] = json!({"serviceName":"v08"});
            }
            if network == "xhttp" {
                stream["xhttpSettings"] = json!({"path":"/split/","mode":"stream-one","xPaddingBytes":64,"scMaxEachPostBytes":4096,"scMinPostsIntervalMs":1,"xmux":{"maxConnections":1}});
            }
            // The pinned server's fresh cover-origin detector may consume its
            // first connection. One bounded warmup precedes measured profiles.
            let _ = timeout(
                Duration::from_secs(30),
                exercise(profile(protocol, server.addr.port(), stream.clone()), false),
            )
            .await;
            for mux in [false, true] {
                eprintln!("v08 REALITY {protocol}/{network}, Mux={mux}");
                let mut config = profile(protocol, server.addr.port(), stream.clone());
                if mux {
                    config["outbounds"][0]["mux"] = json!({"enabled":true,"concurrency":if network=="xhttp" {-1} else {4},"xudpConcurrency":4});
                }
                let result = timeout(Duration::from_secs(30), exercise(config, true)).await;
                assert!(
                    matches!(result, Ok(Ok(()))),
                    "{protocol}/{network}/{mux}: {result:?}; {}",
                    server.logs()
                );
            }
        }
    }
}

#[tokio::test]
#[ignore = "requires local pinned oracles; run check-v08-carrier-interop.sh"]
async fn v08_carrier_xhttp_h1_h2_h3_upload_and_independent_download() {
    let checkout = resolve_xray_checkout();
    let bridge_binary = env::var_os("XRAY_DOWNLOAD_ORACLE").unwrap();
    let mut profiles = 0;
    for protocol in PROTOCOLS {
        let server = start_xray_vless_server_customized(
            &checkout,
            XrayVlessServerConfig {
                security: XrayInboundSecurity::None,
                transport: XrayInboundTransport::Xhttp {
                    path: "/split/",
                    mode: "auto",
                    tls_alpn: None,
                },
                flow: None,
            },
            |config| inbound(config, protocol),
        )
        .await;
        let (_bridge, bridge) = json_process(&bridge_binary, &["bridge", &server.addr.to_string()]);
        let endpoint = |version: &str, down: bool| {
            let address: SocketAddr = bridge[if version == "h3" { "h3" } else { "tcp" }]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            json!({"address":if down {"download.test"} else {"upload.test"},"port":address.port(),"network":"xhttp","security":"tls","tlsSettings":{"serverName":"download-oracle.test","alpn":[version],"pinnedPeerCertSha256":bridge["pin"]},"xhttpSettings":{"path":if down {"/download/"} else {"/upload/"},"xPaddingBytes":64,"scMaxEachPostBytes":4096,"scMinPostsIntervalMs":1,"xmux":{"maxConnections":1}}})
        };
        for up in ["http/1.1", "h2", "h3"] {
            for down in [None, Some("http/1.1"), Some("h2"), Some("h3")] {
                for mode in ["packet-up", "stream-up", "stream-one"] {
                    if down.is_some() && mode == "stream-one" {
                        continue;
                    }
                    eprintln!("v08 XHTTP {protocol}/{mode}/{up}->{down:?}");
                    let mut stream = endpoint(up, false);
                    let port = stream
                        .as_object_mut()
                        .unwrap()
                        .remove("port")
                        .unwrap()
                        .as_u64()
                        .unwrap() as u16;
                    stream.as_object_mut().unwrap().remove("address");
                    stream["xhttpSettings"]["mode"] = mode.into();
                    if let Some(down) = down {
                        stream["xhttpSettings"]["downloadSettings"] = endpoint(down, true);
                    }
                    let mut config = profile(protocol, port, stream);
                    // SS native UDP goes directly to Xray's UDP listener, not
                    // the HTTP frontend. A dedicated XUDP pool exercises both
                    // selected HTTP carriers for UDP with all three protocols.
                    config["outbounds"][0]["mux"] =
                        json!({"enabled":true,"concurrency":-1,"xudpConcurrency":4});
                    let result = timeout(Duration::from_secs(30), exercise(config, true)).await;
                    assert!(
                        matches!(result, Ok(Ok(()))),
                        "{protocol}/{mode}/{up}->{down:?}: {result:?}; {}",
                        server.logs()
                    );
                    profiles += 1;
                }
            }
        }
    }
    assert_eq!(profiles, 81);
}

#[tokio::test]
#[ignore = "requires local pinned oracles; run check-v08-carrier-interop.sh"]
async fn v08_carrier_cross_protocol_chains_preserve_server_first_and_large_streams() {
    let checkout = resolve_xray_checkout();
    for hop_protocol in PROTOCOLS {
        let hop = start_xray_vless_server_customized(
            &checkout,
            XrayVlessServerConfig {
                security: XrayInboundSecurity::None,
                transport: XrayInboundTransport::Raw,
                flow: None,
            },
            |config| inbound(config, hop_protocol),
        )
        .await;
        for protocol in PROTOCOLS {
            for network in ["raw", "ws", "grpc", "xhttp"] {
                let transport = match network {
                    "raw" => XrayInboundTransport::Raw,
                    "ws" => XrayInboundTransport::WebSocket { path: "/v08" },
                    "grpc" => XrayInboundTransport::Grpc {
                        service_name: "v08",
                    },
                    _ => XrayInboundTransport::Xhttp {
                        path: "/split/",
                        mode: "stream-one",
                        tls_alpn: None,
                    },
                };
                let server = start_xray_vless_server_customized(
                    &checkout,
                    XrayVlessServerConfig {
                        security: XrayInboundSecurity::None,
                        transport,
                        flow: None,
                    },
                    |config| inbound(config, protocol),
                )
                .await;
                let mut stream = json!({"network":network});
                match network {
                    "ws" => stream["wsSettings"] = json!({"path":"/v08"}),
                    "grpc" => stream["grpcSettings"] = json!({"serviceName":"v08"}),
                    "xhttp" => {
                        stream["xhttpSettings"] = json!({"path":"/split/","mode":"stream-one","xPaddingBytes":64,"scMaxEachPostBytes":4096,"scMinPostsIntervalMs":1,"xmux":{"maxConnections":1}})
                    }
                    _ => {}
                }
                for mux in [false, true] {
                    eprintln!("v08 chain {protocol}/{network} via {hop_protocol}, Mux={mux}");
                    let mut config = profile(protocol, server.addr.port(), stream.clone());
                    config["outbounds"][0]["settings"]["address"] = "127.0.0.1".into();
                    config["outbounds"][0]["proxySettings"] =
                        json!({"tag":"hop","transportLayer":true});
                    let mut hop = json!({"tag":"hop","protocol":hop_protocol,"settings":settings(hop_protocol,hop.addr.port())});
                    if mux {
                        hop["mux"] = json!({"enabled":true,"concurrency":4});
                        if network != "xhttp" {
                            config["outbounds"][0]["mux"] = json!({"enabled":true,"concurrency":4});
                        }
                    }
                    config["outbounds"].as_array_mut().unwrap().push(hop);
                    let result = timeout(Duration::from_secs(30), exercise(config, false)).await;
                    assert!(
                        matches!(result, Ok(Ok(()))),
                        "{protocol}/{network} via {hop_protocol}/{mux}: {result:?}; {}",
                        server.logs()
                    );
                }
            }
        }
    }
}

/// A server name only the hops' Xray-core resolves. This side's resolver
/// panics on it, so a flow that reaches its server proves it went through the
/// hop that `dialerProxy` names.
const HOP_ONLY: &str = "chain-only.test";

/// Lets this hop's Xray-core resolve [`HOP_ONLY`], to loopback.
fn resolves_hop_only(config: &mut Value) {
    config["dns"] = json!({"hosts":{"chain-only.test":"127.0.0.1"}});
    config["outbounds"][0]["settings"]["domainStrategy"] = "UseIPv4".into();
}

fn vless_settings(address: &str, port: u16, flow: &str) -> Value {
    json!({"vnext":[{"address":address,"port":port,
        "users":[{"id":TEST_UUID,"encryption":"none","flow":flow}]}]})
}

fn reality_stream(network: &str) -> Value {
    let mut stream = json!({"network":network,"security":"reality","realitySettings":{
        "serverName":"encryption-oracle.test","fingerprint":"chrome",
        "publicKey":REALITY_PUBLIC_KEY_BASE64,"shortId":REALITY_SHORT_ID_HEX}});
    match network {
        "grpc" => stream["grpcSettings"] = json!({"serviceName":"v08"}),
        "xhttp" => {
            stream["xhttpSettings"] = json!({"path":"/split/","mode":"stream-one","xPaddingBytes":64,"scMaxEachPostBytes":4096,"scMinPostsIntervalMs":1,"xmux":{"maxConnections":1}})
        }
        _ => {}
    }
    stream
}

/// A REALITY server of `protocol` (`vless` keeps the default inbound) over
/// `transport`, whose target is the oracle's origin.
async fn reality_server(
    checkout: &Path,
    origin: &Value,
    protocol: &str,
    transport: XrayInboundTransport,
    flow: Option<&'static str>,
    hop_only: bool,
) -> XrayServer {
    start_xray_vless_server_customized(
        checkout,
        XrayVlessServerConfig {
            security: XrayInboundSecurity::Reality,
            transport,
            flow,
        },
        |config| {
            if protocol != "vless" {
                inbound(config, protocol);
            }
            let settings = &mut config["inbounds"][0]["streamSettings"]["realitySettings"];
            settings["dest"] = origin["address"].clone();
            settings["serverNames"] = json!(["encryption-oracle.test"]);
            settings["show"] = false.into();
            if hop_only {
                resolves_hop_only(config);
            }
        },
    )
    .await
}

/// A raw, unsecured hop server of `protocol` that resolves [`HOP_ONLY`].
async fn hop_server(checkout: &Path, protocol: &str) -> XrayServer {
    start_xray_vless_server_customized(
        checkout,
        XrayVlessServerConfig {
            security: XrayInboundSecurity::None,
            transport: XrayInboundTransport::Raw,
            flow: None,
        },
        |config| {
            if protocol != "vless" {
                inbound(config, protocol);
            }
            resolves_hop_only(config);
        },
    )
    .await
}

/// The outbound of `protocol` a hop runs as, to its server at `upload.test`.
fn hop_outbound(tag: &str, protocol: &str, port: u16) -> Value {
    match protocol {
        "vless" => {
            json!({"tag":tag,"protocol":"vless","settings":vless_settings("upload.test",port,"")})
        }
        "freedom" => json!({"tag":tag,"protocol":"freedom"}),
        _ => json!({"tag":tag,"protocol":protocol,"settings":settings(protocol,port)}),
    }
}

/// Runs `config` once through the chain, then asserts a second run: the
/// first lets a fresh REALITY server's cover-origin detector take its first
/// connection, as the other REALITY cases here do.
async fn exercise_chain(label: &str, config: Value, logs: &[&XrayServer]) {
    eprintln!("v08 REALITY chain: {label}");
    let _ = timeout(Duration::from_secs(30), exercise(config.clone(), false)).await;
    let result = timeout(Duration::from_secs(30), exercise(config, false)).await;
    assert!(
        matches!(result, Ok(Ok(()))),
        "{label}: {result:?}; {}",
        logs.iter()
            .map(|server| server.logs())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[tokio::test]
#[ignore = "requires local pinned oracles; run check-v08-carrier-interop.sh"]
async fn v08_carrier_reality_on_either_end_of_a_dialer_proxy_chain() {
    let checkout = resolve_xray_checkout();
    let origin_binary = env::var_os("XRAY_VLESS_ENCRYPTION_ORACLE").unwrap();
    let (_origin, origin) = json_process(&origin_binary, &["origin"]);

    // REALITY as the outbound that has `dialerProxy`: its handshake runs over
    // the stream the hop returns.
    let cases = [
        ("vless", "raw", Some("xtls-rprx-vision"), "vless"),
        ("trojan", "grpc", None, "trojan"),
        ("vmess", "xhttp", None, "shadowsocks"),
        ("vless", "raw", None, "freedom"),
    ];
    for (protocol, network, flow, hop_protocol) in cases {
        let transport = match network {
            "raw" => XrayInboundTransport::Raw,
            "grpc" => XrayInboundTransport::Grpc {
                service_name: "v08",
            },
            _ => XrayInboundTransport::Xhttp {
                path: "/split/",
                mode: "auto",
                tls_alpn: None,
            },
        };
        let server = reality_server(&checkout, &origin, protocol, transport, flow, false).await;
        let hop = if hop_protocol == "freedom" {
            None
        } else {
            Some(hop_server(&checkout, hop_protocol).await)
        };
        // A freedom hop dials the server itself, from this side's resolver.
        let address = if hop.is_some() {
            HOP_ONLY
        } else {
            "upload.test"
        };
        let mut config = if protocol == "vless" {
            let mut config = profile("trojan", server.addr.port(), reality_stream(network));
            config["outbounds"][0]["protocol"] = "vless".into();
            config["outbounds"][0]["settings"] =
                vless_settings(address, server.addr.port(), flow.unwrap_or(""));
            config
        } else {
            let mut config = profile(protocol, server.addr.port(), reality_stream(network));
            config["outbounds"][0]["settings"]["address"] = address.into();
            config
        };
        config["outbounds"][0]["streamSettings"]["sockopt"] = json!({"dialerProxy":"hop"});
        let hop_port = hop.as_ref().map_or(0, |hop| hop.addr.port());
        config["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(hop_outbound("hop", hop_protocol, hop_port));
        let mut logs = vec![&server];
        logs.extend(hop.as_ref());
        exercise_chain(
            &format!("{protocol}/{network}/{flow:?} via {hop_protocol}"),
            config,
            &logs,
        )
        .await;
    }

    // REALITY as the hop: a VLESS+REALITY server carries the chain.
    let reality_hop = reality_server(
        &checkout,
        &origin,
        "vless",
        XrayInboundTransport::Raw,
        None,
        true,
    )
    .await;
    let reality_hop_outbound = |tag: &str| {
        let mut hop = hop_outbound(tag, "vless", reality_hop.addr.port());
        hop["streamSettings"] = reality_stream("raw");
        hop
    };
    for (protocol, security) in [
        ("vmess", XrayInboundSecurity::None),
        ("trojan", XrayInboundSecurity::Tls),
    ] {
        let server = start_xray_vless_server_customized(
            &checkout,
            XrayVlessServerConfig {
                security,
                transport: XrayInboundTransport::Raw,
                flow: None,
            },
            |config| inbound(config, protocol),
        )
        .await;
        let mut stream = json!({"network":"raw"});
        if security == XrayInboundSecurity::Tls {
            stream["security"] = "tls".into();
            stream["tlsSettings"] = json!({"serverName":TLS_SERVER_NAME,
                "pinnedPeerCertSha256":super::proxy_carriers::certificate_pin(&server)});
        }
        stream["sockopt"] = json!({"dialerProxy":"hop"});
        let mut config = profile(protocol, server.addr.port(), stream);
        config["outbounds"][0]["settings"]["address"] = HOP_ONLY.into();
        config["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(reality_hop_outbound("hop"));
        exercise_chain(
            &format!("{protocol}/{security:?} via VLESS+REALITY"),
            config,
            &[&server, &reality_hop],
        )
        .await;
    }

    // Three hops: Trojan, through VLESS+REALITY, through Shadowsocks. The
    // REALITY outbound both carries a chain and rides one.
    let trojan = hop_server(&checkout, "trojan").await;
    let exit = hop_server(&checkout, "shadowsocks").await;
    let mut config = profile(
        "trojan",
        trojan.addr.port(),
        json!({"network":"raw","sockopt":{"dialerProxy":"middle"}}),
    );
    config["outbounds"][0]["settings"]["address"] = HOP_ONLY.into();
    let mut middle = reality_hop_outbound("middle");
    middle["settings"] = vless_settings(HOP_ONLY, reality_hop.addr.port(), "");
    middle["streamSettings"]["sockopt"] = json!({"dialerProxy":"exit"});
    let outbounds = config["outbounds"].as_array_mut().unwrap();
    outbounds.push(middle);
    outbounds.push(hop_outbound("exit", "shadowsocks", exit.addr.port()));
    exercise_chain(
        "trojan via VLESS+REALITY via shadowsocks",
        config,
        &[&trojan, &reality_hop, &exit],
    )
    .await;
}

/// A hop server of `protocol`, `http` included, that resolves [`HOP_ONLY`].
async fn udp_hop_server(checkout: &Path, protocol: &str) -> XrayServer {
    if protocol != "http" && protocol != "socks" {
        return hop_server(checkout, protocol).await;
    }
    start_xray_vless_server_customized(
        checkout,
        XrayVlessServerConfig {
            security: XrayInboundSecurity::None,
            transport: XrayInboundTransport::Raw,
            flow: None,
        },
        |config| {
            super::proxy_carriers::proxy_inbound(config, protocol);
            resolves_hop_only(config);
        },
    )
    .await
}

fn udp_hop_outbound(protocol: &str, port: u16) -> Value {
    match protocol {
        "http" | "socks" => json!({"tag":"hop","protocol":protocol,"settings":{
            "address":"upload.test","port":port,
            "user":super::proxy_carriers::USER,"pass":super::proxy_carriers::PASS}}),
        _ => hop_outbound("hop", protocol, port),
    }
}

#[tokio::test]
#[ignore = "requires local pinned oracles; run check-v08-carrier-interop.sh"]
async fn v08_carrier_udp_rides_the_outbound_stream_through_a_dialer_proxy_chain() {
    let checkout = resolve_xray_checkout();
    let origin_binary = env::var_os("XRAY_VLESS_ENCRYPTION_ORACLE").unwrap();
    let (_origin, origin) = json_process(&origin_binary, &["origin"]);
    // (outbound, REALITY, Mux, hop): each echoes 1, 1200 and 4096 bytes of
    // UDP, which ride the outbound's own stream through the hop.
    let cases = [
        ("vless", false, false, "vless"),
        ("trojan", false, false, "shadowsocks"),
        ("vmess", false, false, "trojan"),
        ("vless", true, false, "vless"),
        ("trojan", false, true, "vless"),
        ("vless", false, false, "http"),
        ("vless", false, false, "freedom"),
    ];
    for (protocol, reality, mux, hop_protocol) in cases {
        let server = if reality {
            reality_server(
                &checkout,
                &origin,
                protocol,
                XrayInboundTransport::Raw,
                None,
                false,
            )
            .await
        } else {
            start_xray_vless_server_customized(
                &checkout,
                XrayVlessServerConfig {
                    security: XrayInboundSecurity::None,
                    transport: XrayInboundTransport::Raw,
                    flow: None,
                },
                |config| {
                    if protocol != "vless" {
                        inbound(config, protocol);
                    }
                },
            )
            .await
        };
        let hop = if hop_protocol == "freedom" {
            None
        } else {
            Some(udp_hop_server(&checkout, hop_protocol).await)
        };
        // A freedom hop dials the server itself, from this side's resolver.
        let address = if hop.is_some() {
            HOP_ONLY
        } else {
            "upload.test"
        };
        let stream = if reality {
            reality_stream("raw")
        } else {
            json!({"network":"raw"})
        };
        let mut config = profile("trojan", server.addr.port(), stream);
        config["outbounds"][0]["protocol"] = protocol.into();
        config["outbounds"][0]["settings"] = if protocol == "vless" {
            vless_settings(address, server.addr.port(), "")
        } else {
            let mut settings = settings(protocol, server.addr.port());
            settings["address"] = address.into();
            settings
        };
        if mux {
            config["outbounds"][0]["mux"] =
                json!({"enabled":true,"concurrency":4,"xudpConcurrency":4});
        }
        config["outbounds"][0]["streamSettings"]["sockopt"] = json!({"dialerProxy":"hop"});
        let hop_port = hop.as_ref().map_or(0, |hop| hop.addr.port());
        config["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(udp_hop_outbound(hop_protocol, hop_port));
        let label = format!("{protocol}/REALITY={reality}/Mux={mux} UDP via {hop_protocol}");
        eprintln!("v08 chain: {label}");
        if reality {
            let _ = timeout(Duration::from_secs(30), exercise(config.clone(), false)).await;
        }
        let result = timeout(Duration::from_secs(30), exercise(config, true)).await;
        let mut logs = server.logs();
        if let Some(hop) = &hop {
            logs.push('\n');
            logs.push_str(&hop.logs());
        }
        assert!(matches!(result, Ok(Ok(()))), "{label}: {result:?}; {logs}");
    }
}

/// A UDP name server answering every A query with loopback; returns its
/// address and how many queries it answered.
async fn loopback_name_server() -> (SocketAddr, Arc<AtomicUsize>, Task) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let answered = Arc::new(AtomicUsize::new(0));
    let count = answered.clone();
    let task = Task(tokio::spawn(async move {
        let mut query = [0; 512];
        loop {
            let (n, peer) = socket.recv_from(&mut query).await.unwrap();
            // The header, the one question as asked, and an answer pointing at
            // it: A, IN, 60 s, 127.0.0.1.
            let mut reply = query[..n].to_vec();
            reply[2..4].copy_from_slice(&[0x81, 0x80]);
            reply[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
            reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
            count.fetch_add(1, Ordering::SeqCst);
            socket.send_to(&reply, peer).await.unwrap();
        }
    }));
    (address, answered, task)
}

/// The built-in resolver's UDP name server, routed to a VLESS+REALITY
/// outbound that dials through a VLESS hop, answers behind Xray-core: a
/// freedom that looks its destination up with it then reaches the echo.
#[tokio::test]
#[ignore = "requires local pinned oracles; run check-v08-carrier-interop.sh"]
async fn v08_carrier_a_udp_name_server_answers_through_a_dialer_proxy_chain() {
    let checkout = resolve_xray_checkout();
    let origin_binary = env::var_os("XRAY_VLESS_ENCRYPTION_ORACLE").unwrap();
    let (_origin, origin) = json_process(&origin_binary, &["origin"]);
    let server = reality_server(
        &checkout,
        &origin,
        "vless",
        XrayInboundTransport::Raw,
        None,
        false,
    )
    .await;
    let hop = hop_server(&checkout, "vless").await;
    let (name_server, answered, _name_server) = loopback_name_server().await;
    let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    let _echo = Task(tokio::spawn(async move {
        loop {
            let (mut stream, _) = echo.accept().await.unwrap();
            tokio::spawn(async move {
                let (mut reader, mut writer) = stream.split();
                let _ = tokio::io::copy(&mut reader, &mut writer).await;
            });
        }
    }));
    let mut proxy = json!({"tag":"proxy","protocol":"vless",
        "settings":vless_settings(HOP_ONLY, server.addr.port(), ""),
        "streamSettings":reality_stream("raw")});
    proxy["streamSettings"]["sockopt"] = json!({"dialerProxy":"hop"});
    let hop_outbound = json!({"tag":"hop","protocol":"vless",
        "settings":vless_settings("127.0.0.1", hop.addr.port(), "")});
    let config = json!({
        "inbounds":[{"protocol":"socks","tag":"socks-in","listen":"127.0.0.1","port":0}],
        "dns":{"tag":"dns-in","queryStrategy":"UseIPv4",
            "servers":[{"address":"127.0.0.1","port":name_server.port()}]},
        "routing":{"rules":[{"inboundTag":["dns-in"],"outboundTag":"proxy"},
            {"inboundTag":["socks-in"],"outboundTag":"direct"}]},
        "outbounds":[{"tag":"direct","protocol":"freedom","settings":{"domainStrategy":"UseIPv4"}},
            proxy, hop_outbound]});
    // A fresh REALITY server's cover-origin detector may take the first
    // connection: one run first, then the one that counts.
    let _ = timeout(
        Duration::from_secs(30),
        resolve_and_echo(&config, echo_port),
    )
    .await;
    let before = answered.load(Ordering::SeqCst);
    let result = timeout(
        Duration::from_secs(30),
        resolve_and_echo(&config, echo_port),
    )
    .await;
    assert!(
        matches!(result, Ok(Ok(()))),
        "{result:?}; {}\n{}",
        server.logs(),
        hop.logs()
    );
    assert!(
        answered.load(Ordering::SeqCst) > before,
        "the name server answered"
    );
}

/// Opens a core on `config`, asks its SOCKS inbound for a name that only the
/// configured name server answers, and echoes through the connection.
async fn resolve_and_echo(config: &Value, echo_port: u16) -> std::io::Result<()> {
    let mut core = Core::with_transport_dialer_and_tun_options(
        parse_xray_json(&config.to_string()).unwrap().config,
        Arc::new(TransportDialer::system().unwrap()),
        Default::default(),
    )
    .unwrap();
    core.start().await.unwrap();
    let socks_addr = core.inbound_addr(Some("socks-in")).unwrap();
    let result = async {
        let mut stream = TcpStream::connect(socks_addr).await?;
        stream.write_all(&[5, 1, 0]).await?;
        let mut greeting = [0; 2];
        stream.read_exact(&mut greeting).await?;
        let name = b"answered.chain.test";
        let mut request = vec![5, 1, 0, 3, name.len() as u8];
        request.extend_from_slice(name);
        request.extend(echo_port.to_be_bytes());
        stream.write_all(&request).await?;
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).await?;
        if reply[1] != 0 {
            return Err(std::io::Error::other(format!("SOCKS reply {}", reply[1])));
        }
        stream.write_all(b"resolved through the chain").await?;
        let mut echoed = [0; 26];
        stream.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, b"resolved through the chain");
        Ok(())
    }
    .await;
    core.stop().await.unwrap();
    result
}

/// Shadowsocks' and SOCKS' own UDP, which leaves beside their stream, rides
/// the hop's UDP to their server: a UDP echo of 1, 1200 and 4096 bytes each.
/// The server is named `chain-only.test`, which only the hops resolve.
#[tokio::test]
#[ignore = "requires local pinned oracles; run check-v08-carrier-interop.sh"]
async fn v08_carrier_native_udp_rides_the_hops_udp_through_a_dialer_proxy_chain() {
    let checkout = resolve_xray_checkout();
    let cases = [
        ("shadowsocks", "vless"),
        ("shadowsocks", "trojan"),
        ("shadowsocks", "vmess"),
        ("shadowsocks", "shadowsocks"),
        ("shadowsocks", "socks"),
        ("socks", "vless"),
    ];
    for (protocol, hop_protocol) in cases {
        let server = start_xray_vless_server_customized(
            &checkout,
            XrayVlessServerConfig {
                security: XrayInboundSecurity::None,
                transport: XrayInboundTransport::Raw,
                flow: None,
            },
            |config| match protocol {
                "socks" => super::proxy_carriers::proxy_inbound(config, "socks"),
                _ => inbound(config, protocol),
            },
        )
        .await;
        let hop = udp_hop_server(&checkout, hop_protocol).await;
        let mut config = profile("trojan", server.addr.port(), json!({"network":"raw"}));
        config["outbounds"][0]["protocol"] = protocol.into();
        config["outbounds"][0]["settings"] = match protocol {
            "socks" => json!({"address":HOP_ONLY,"port":server.addr.port(),
                "user":super::proxy_carriers::USER,"pass":super::proxy_carriers::PASS}),
            _ => {
                let mut settings = settings(protocol, server.addr.port());
                settings["address"] = HOP_ONLY.into();
                settings
            }
        };
        config["outbounds"][0]["streamSettings"]["sockopt"] = json!({"dialerProxy":"hop"});
        config["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(udp_hop_outbound(hop_protocol, hop.addr.port()));
        let label = format!("{protocol} UDP via {hop_protocol}");
        eprintln!("v08 chain: {label}");
        let result = timeout(Duration::from_secs(30), exercise(config, true)).await;
        assert!(
            matches!(result, Ok(Ok(()))),
            "{label}: {result:?}; {}\n{}",
            server.logs(),
            hop.logs()
        );
    }
}

/// An IPv4 UDP datagram from the TUN app at 10.10.0.2, port `port`.
fn tun_udp_packet(port: u16, target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(target) = target else {
        unreachable!("loopback IPv4 echo servers")
    };
    let mut packet = vec![0; 28 + payload.len()];
    packet[0] = 0x45;
    let total = packet.len() as u16;
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 10, 0, 2]);
    packet[16..20].copy_from_slice(&target.ip().octets());
    let mut sum = packet[..20]
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet[20..22].copy_from_slice(&port.to_be_bytes());
    packet[22..24].copy_from_slice(&target.port().to_be_bytes());
    packet[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    // A zero UDP checksum over IPv4 means none.
    packet[28..].copy_from_slice(payload);
    packet
}

/// The next datagram the TUN sends the app's `port` with `payload`, and its
/// source.
async fn tun_udp_reply(core: &Core, port: u16, payload: &[u8]) -> SocketAddr {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        while let Some(packet) = core.tun().try_poll_outbound().await.unwrap() {
            if packet.len() >= 28
                && packet[9] == 17
                && u16::from_be_bytes([packet[22], packet[23]]) == port
                && &packet[28..] == payload
            {
                return SocketAddr::from((
                    [packet[12], packet[13], packet[14], packet[15]],
                    u16::from_be_bytes([packet[20], packet[21]]),
                ));
            }
        }
        assert!(
            Instant::now() < deadline,
            "no reply to port {port} reached the app"
        );
        sleep(Duration::from_millis(2)).await;
    }
}

/// A loopback echo server that records the peers it hears from.
async fn recording_echo() -> (SocketAddr, Arc<std::sync::Mutex<Vec<SocketAddr>>>, Task) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = socket.local_addr().unwrap();
    let peers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let recorded = peers.clone();
    let task = Task(tokio::spawn(async move {
        let mut bytes = [0; 2048];
        while let Ok((n, peer)) = socket.recv_from(&mut bytes).await {
            {
                let mut peers = recorded.lock().unwrap();
                if !peers.contains(&peer) {
                    peers.push(peer);
                }
            }
            let _ = socket.send_to(&bytes[..n], peer).await;
        }
    }));
    (address, peers, task)
}

/// Full-cone UDP through the TUN against Xray-core's servers: two
/// destinations of one app port reach the server's freedom through one
/// session and leave from one socket, and a datagram a third address sends
/// to that socket reaches the app from that address.
#[tokio::test]
#[ignore = "requires local pinned oracles; run check-v08-carrier-interop.sh"]
async fn v08_carrier_tun_udp_is_full_cone_through_xray() {
    let checkout = resolve_xray_checkout();
    for protocol in ["vless", "trojan", "shadowsocks"] {
        let server = start_xray_vless_server_customized(
            &checkout,
            XrayVlessServerConfig {
                security: XrayInboundSecurity::None,
                transport: XrayInboundTransport::Raw,
                flow: None,
            },
            |config| {
                if protocol != "vless" {
                    inbound(config, protocol);
                }
            },
        )
        .await;
        let outbound_settings = if protocol == "vless" {
            vless_settings("upload.test", server.addr.port(), "")
        } else {
            settings(protocol, server.addr.port())
        };
        let config = json!({"inbounds":[{"protocol":"tun"}],
            "outbounds":[{"protocol":protocol,"settings":outbound_settings}]});
        let mut core = Core::with_runtime_dependencies(
            parse_xray_json(&config.to_string()).unwrap().config,
            Arc::new(Resolver),
            Arc::new(TransportDialer::system_with_socket_protector(None).unwrap()),
        )
        .unwrap();
        core.start().await.unwrap();
        let result = timeout(Duration::from_secs(30), async {
            let (first, first_peers, _first) = recording_echo().await;
            let (second, second_peers, _second) = recording_echo().await;
            for (target, payload) in [(first, &b"one"[..]), (second, b"two"), (first, b"three")] {
                core.tun()
                    .push_inbound(tun_udp_packet(41000, target, payload).into())
                    .await
                    .unwrap();
                assert_eq!(tun_udp_reply(&core, 41000, payload).await, target);
            }
            let peers = first_peers.lock().unwrap().clone();
            assert_eq!(
                peers.len(),
                1,
                "{protocol}: the first destination saw {peers:?}"
            );
            assert_eq!(
                *second_peers.lock().unwrap(),
                peers,
                "{protocol}: both destinations see one server-side socket"
            );
            let third = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            third
                .send_to(b"from a third address", peers[0])
                .await
                .unwrap();
            assert_eq!(
                tun_udp_reply(&core, 41000, b"from a third address").await,
                third.local_addr().unwrap(),
                "{protocol}: a third address reaches the app as itself"
            );
            assert_eq!(core.tun().stats().await.udp_remote_open_events, 1);
        })
        .await;
        core.stop().await.unwrap();
        assert!(result.is_ok(), "{protocol}: timed out; {}", server.logs());
    }
}
