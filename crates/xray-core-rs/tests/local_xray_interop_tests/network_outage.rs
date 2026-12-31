//! How soon flows over a QUIC carrier work again once the network is back.

use super::*;
use std::sync::atomic::AtomicBool;
use tokio::net::UdpSocket;

/// A UDP path that can go away: while it is down it drops every datagram,
/// both ways. Every client socket gets an upstream socket of its own, as a
/// new network gives it a new address.
struct Path {
    address: SocketAddr,
    down: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Path {
    async fn start(server: SocketAddr, delay: Duration) -> Self {
        let front = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
        let address = front.local_addr().unwrap();
        let down = Arc::new(AtomicBool::new(false));
        let gate = down.clone();
        let task = tokio::spawn(async move {
            let mut paths = std::collections::HashMap::<SocketAddr, Arc<UdpSocket>>::new();
            let mut buffer = [0; 65535];
            while let Ok((n, client)) = front.recv_from(&mut buffer).await {
                if gate.load(Ordering::SeqCst) {
                    continue;
                }
                if let std::collections::hash_map::Entry::Vacant(path) = paths.entry(client) {
                    let upstream =
                        Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap());
                    upstream.connect(server).await.unwrap();
                    let (source, output, gate) = (upstream.clone(), front.clone(), gate.clone());
                    tokio::spawn(async move {
                        let mut data = [0; 65535];
                        while let Ok(n) = source.recv(&mut data).await {
                            if gate.load(Ordering::SeqCst) {
                                continue;
                            }
                            let (output, data) = (output.clone(), data[..n].to_vec());
                            tokio::spawn(async move {
                                sleep(delay).await;
                                let _ = output.send_to(&data, client).await;
                            });
                        }
                    });
                    path.insert(upstream);
                }
                let (upstream, data) = (paths[&client].clone(), buffer[..n].to_vec());
                tokio::spawn(async move {
                    sleep(delay).await;
                    let _ = upstream.send(&data).await;
                });
            }
        });
        Self {
            address,
            down,
            task,
        }
    }
}

impl Drop for Path {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    address
}

async fn exchange(client: &mut TcpStream) -> std::io::Result<()> {
    client.write_all(b"a short request").await?;
    let mut answer = [0; 15];
    client.read_exact(&mut answer).await?;
    Ok(())
}

async fn new_flow(socks: SocketAddr, target: SocketAddr) -> Result<TcpStream, String> {
    let mut client = TcpStream::connect(socks).await.map_err(|e| e.to_string())?;
    socks5_connect(&mut client, target).await?;
    exchange(&mut client).await.map_err(|e| e.to_string())?;
    Ok(client)
}

#[derive(Clone, Copy, Debug)]
enum Carrier {
    /// XHTTP over HTTP/3 with this many XMUX connections, or with one flow
    /// on each.
    XhttpH3 {
        connections: i32,
    },
    Hysteria,
}

struct Server {
    xray: XrayServer,
    /// The certificate's SHA-256, which Hysteria has to be given.
    pin: String,
}

impl Server {
    async fn start(hysteria: bool) -> Self {
        use rustls::pki_types::{pem::PemObject, CertificateDer};
        let mut pin = String::new();
        let xray = start_xray_vless_server_customized(
            &resolve_xray_checkout(),
            XrayVlessServerConfig {
                security: XrayInboundSecurity::Tls,
                transport: XrayInboundTransport::Xhttp {
                    path: XHTTP_PATH,
                    mode: "auto",
                    tls_alpn: Some("h3"),
                },
                flow: None,
            },
            |json| {
                let inbound = &mut json["inbounds"][0];
                let tls = &inbound["streamSettings"]["tlsSettings"];
                let certificate = tls["certificates"][0]["certificateFile"].as_str().unwrap();
                let certificate = CertificateDer::from_pem_file(certificate).unwrap();
                use sha2::Digest;
                pin = sha2::Sha256::digest(&certificate)
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect();
                if hysteria {
                    inbound["streamSettings"] = serde_json::json!({
                        "network": "hysteria", "security": "tls",
                        "hysteriaSettings": {"version": 2}, "tlsSettings": tls,
                    });
                    inbound["protocol"] = "hysteria".into();
                    inbound["settings"] =
                        serde_json::json!({"version": 2, "users": [{"auth": "outage"}]});
                    // Xray blocks private destinations for Hysteria.
                    json["outbounds"] = serde_json::json!([{"protocol": "freedom", "settings":
                        {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}]);
                }
            },
        )
        .await;
        Self { xray, pin }
    }

    fn client(&self, carrier: Carrier, address: SocketAddr) -> CoreConfig {
        let Carrier::XhttpH3 { connections } = carrier else {
            return parse_xray_json(
                &serde_json::json!({
                    "inbounds": [{"tag": "socks-in", "protocol": "socks", "listen": "127.0.0.1",
                        "port": 0, "settings": {"auth": "noauth"}}],
                    "outbounds": [{"protocol": "hysteria",
                        "settings": {"version": 2, "address": "127.0.0.1", "port": address.port()},
                        "streamSettings": {"network": "hysteria", "security": "tls",
                            "tlsSettings": {"serverName": TLS_SERVER_NAME, "alpn": ["h3"],
                                "pinnedPeerCertSha256": self.pin},
                            "hysteriaSettings": {"version": 2, "auth": "outage"}}}]
                })
                .to_string(),
            )
            .unwrap()
            .config;
        };
        let mut config = rust_xhttp_core_config(
            address,
            StreamSecurity::Tls(TlsSettings {
                server_name: Some(TLS_SERVER_NAME.to_owned()),
                fingerprint: Some("chrome".to_owned()),
                allow_insecure: true,
                pinned_peer_cert_sha256: Vec::new(),
                verify_peer_cert_by_name: Vec::new(),
                alpn: vec!["h3".to_owned()],
            }),
            XhttpMode::Auto,
        );
        if connections > 0 {
            let StreamTransport::Xhttp(xhttp) = &mut config.outbounds[0].stream.transport else {
                unreachable!()
            };
            let exact = |value| xray_config::XhttpRange {
                from: value,
                to: value,
            };
            xhttp.xmux.max_concurrency = exact(0);
            xhttp.xmux.max_connections = exact(connections);
        }
        config
    }
}

/// How flows fared once the path was up again, in time since then.
#[derive(Debug)]
struct Recovery {
    /// When the flow open all the while had its answer; `None` if it failed.
    open_flow: Option<Duration>,
    /// When the first new flow had passed its data.
    new_flow: Option<Duration>,
    /// When new flows failed, or had taken too long for a client to wait,
    /// and the time each had taken.
    failures: Vec<(Duration, Duration, String)>,
}

/// The connections are left idle for `settled`, and the path is gone for
/// `down`. `quiet` into that flows begin to ask for it; at its end the host
/// reports the new network, and `lag` later the path carries datagrams.
#[derive(Clone, Copy, Debug)]
struct Outage {
    settled: Duration,
    down: Duration,
    quiet: Duration,
    lag: Duration,
}

async fn outage(server: &Server, carrier: Carrier, outage: Outage) -> Recovery {
    let path = Path::start(server.xray.addr, Duration::from_millis(10)).await;
    let config = server.client(carrier, path.address);
    let mut core = Core::new(config).unwrap();
    core.start().await.unwrap();
    let socks = core.inbound_addr(Some("socks-in")).unwrap();
    let echo = echo_server().await;
    // A flow open across the outage, and one that ended before it.
    let mut open = new_flow(socks, echo).await.unwrap();
    drop(new_flow(socks, echo).await.unwrap());
    sleep(outage.settled).await;

    path.down.store(true, Ordering::SeqCst);
    let change = Instant::now() + outage.down;
    let up = change + outage.lag;
    let host = async {
        tokio::time::sleep_until(change).await;
        core.network_changed();
        tokio::time::sleep_until(up).await;
        path.down.store(false, Ordering::SeqCst);
    };
    // Asks once in the outage and waits for the answer.
    let open_flow = async {
        sleep(outage.quiet).await;
        match tokio::time::timeout_at(up + OBSERVED, exchange(&mut open)).await {
            Ok(Ok(())) => Some(Instant::now().saturating_duration_since(up)),
            _ => None,
        }
    };
    // Tries again and again all through it, as a phone's apps do.
    let new_flows = async {
        sleep(outage.quiet).await;
        let (mut first, mut failures) = (None, Vec::new());
        while Instant::now() < up + OBSERVED {
            let started = Instant::now();
            let result = timeout(Duration::from_secs(5), new_flow(socks, echo)).await;
            let since_up = Instant::now().saturating_duration_since(up);
            match result {
                Ok(Ok(_)) => first = first.or(Some(since_up)),
                failed if !since_up.is_zero() => {
                    failures.push((since_up, started.elapsed(), format!("{failed:?}")));
                }
                _ => {}
            }
            sleep(Duration::from_millis(500)).await;
        }
        (first, failures)
    };
    let ((), open_flow, (new_flow, failures)) = tokio::join!(host, open_flow, new_flows);
    drop(open);
    core.stop().await.unwrap();
    Recovery {
        open_flow,
        new_flow,
        failures,
    }
}

/// How long flows are watched for once the path is up.
const OBSERVED: Duration = Duration::from_secs(10);

/// Flows over QUIC carriers work again within a second or two of the
/// network's return, however long it was away, even where the host reports
/// the new network a little before it carries datagrams.
///
/// They used to go on failing for up to fifteen seconds and longer. An open
/// connection lost the one packet it sent from its new address and waited for
/// the probe timeout it had backed off to in the outage; a new flow waited
/// for a dial begun in the outage, which had backed off as far, or was given
/// a connection the server had dropped by then.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires pinned Xray-core checkout/binary"]
async fn flows_over_quic_carriers_come_back_with_the_network() {
    let xhttp = Server::start(false).await;
    let hysteria = Server::start(true).await;
    let lag = Duration::from_millis(300);
    let settled = Duration::from_secs(3);
    let shorter = Outage {
        settled,
        down: Duration::from_secs(15),
        quiet: lag,
        lag,
    };
    // Longer than the 30 s idle timeout, which the server counts from the
    // last packet before the outage and the client from its first into it.
    let longer = Outage {
        settled,
        down: Duration::from_secs(33),
        quiet: Duration::from_secs(20),
        lag,
    };
    let runs = [
        (&xhttp, Carrier::XhttpH3 { connections: 0 }),
        (&xhttp, Carrier::XhttpH3 { connections: 3 }),
        (&hysteria, Carrier::Hysteria),
    ]
    .into_iter()
    .flat_map(|(server, carrier)| {
        [shorter, longer].map(|case| async move {
            let recovery = outage(server, carrier, case).await;
            let line = format!("{carrier:?}, {case:?}: {recovery:.2?}");
            println!("{line}");
            (case, recovery, line)
        })
    });
    let soon = Duration::from_secs(2);
    for (case, recovery, line) in futures_util::future::join_all(runs).await {
        if case.down < Duration::from_secs(30) {
            assert!(recovery.open_flow.is_some_and(|at| at < soon), "{line}");
        }
        assert!(recovery.new_flow.is_some_and(|at| at < soon), "{line}");
        let late = recovery.failures.iter().any(|(at, ..)| *at > soon);
        assert!(!late, "{line}");
    }
}
