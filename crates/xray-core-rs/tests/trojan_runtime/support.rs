#![allow(dead_code)]
use crate::hysteria_support as common;
use common::server as tls;
pub use common::{echo, socks, tcp_echo, udp_echo, Bootstrap, Protector};
use serde_json::{json, Value};
use std::{
    net::SocketAddr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::Duration,
};
use xray_core_rs::Core;
use xray_transport::{TlsConnector, TransportDialer};
pub const PASSWORD: &str = "synthetic-local-trojan-test-password";
pub const DEADLINE: Duration = Duration::from_secs(20);
/// Far longer than sing-box takes from flushing its 101 to the hijack.
const HTTPUPGRADE_ROUND_TRIP: Duration = Duration::from_millis(10);
/// Starts of a reference whose port another socket took, each on a fresh
/// port. The harness picks a port by binding it and lets go for the
/// reference to bind; a parallel test's socket can take it in between
/// ("address already in use").
const PORT_ATTEMPTS: usize = 5;
/// Restarts on the same port, which a client knows, 100 ms apart: about two
/// seconds for another socket to let go of it.
const RESTART_ATTEMPTS: usize = 20;

pub fn independent_reference() -> bool {
    match std::env::var("XRAY_CLIENT_PROTOCOL_REFERENCE").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("xray") => false,
        Ok("sing-box") => true,
        _ => panic!("unknown client protocol reference"),
    }
}

/// sing-box knows only the SIP004 names of the classic AEAD ciphers, while
/// Xray also accepts aliases such as `chacha20-poly1305` for the same ones.
fn sing_box_shadowsocks_method(method: &str) -> String {
    match method.to_ascii_lowercase().as_str() {
        "aead_aes_128_gcm" => "aes-128-gcm",
        "aead_aes_256_gcm" => "aes-256-gcm",
        "chacha20-poly1305" | "aead_chacha20_poly1305" => "chacha20-ietf-poly1305",
        "xchacha20-poly1305" | "aead_xchacha20_poly1305" => "xchacha20-ietf-poly1305",
        other => other,
    }
    .to_owned()
}

pub fn reference_supports(protocol: &str, network: &str) -> bool {
    !independent_reference()
        || (network != "xhttp" && (protocol != "shadowsocks" || network == "raw"))
}

pub struct ReferenceServer {
    child: Child,
    directory: PathBuf,
    /// The reference's own inbound; `address` may be a relay in front of it.
    listen: SocketAddr,
    pub address: SocketAddr,
    pub connector: TlsConnector,
    pub stream: Value,
    protocol: &'static str,
    settings: Value,
    /// The delaying hop in front of an independent HTTPUpgrade reference.
    latency: Option<common::Task>,
}
impl ReferenceServer {
    pub async fn start(network: &str) -> Self {
        Self::start_protocol(network, None, None, None).await
    }
    pub async fn start_shadowsocks(network: &str, method: &str, identity: bool) -> Self {
        Self::start_protocol(network, Some((method, identity)), None, None).await
    }
    pub async fn start_vmess(network: &str, cipher: &str, experiments: &str) -> Self {
        Self::start_protocol(network, None, Some((cipher, experiments)), None).await
    }
    /// VLESS over TLS with the client `flow`; `encrypted` adds a fresh
    /// X25519 VLESS encryption pair from the reference's `vlessenc`.
    pub async fn start_vless(network: &str, flow: &str, encrypted: bool) -> Self {
        Self::start_protocol(network, None, None, Some((flow, encrypted))).await
    }
    async fn start_protocol(
        network: &str,
        shadowsocks: Option<(&str, bool)>,
        vmess: Option<(&str, &str)>,
        vless: Option<(&str, bool)>,
    ) -> Self {
        for _ in 1..PORT_ATTEMPTS {
            if let Some(server) = Self::try_start_protocol(network, shadowsocks, vmess, vless).await
            {
                return server;
            }
        }
        Self::try_start_protocol(network, shadowsocks, vmess, vless)
            .await
            .expect("the reference's port was taken on every attempt")
    }
    /// A started reference, or `None` when another socket took its port.
    async fn try_start_protocol(
        network: &str,
        shadowsocks: Option<(&str, bool)>,
        vmess: Option<(&str, &str)>,
        vless: Option<(&str, bool)>,
    ) -> Option<Self> {
        let independent = independent_reference();
        assert!(vless.is_none() || !independent);
        assert!(reference_supports(
            if shadowsocks.is_some() {
                "shadowsocks"
            } else {
                "vmess"
            },
            network
        ));
        let binary =
            std::env::var_os("XRAY_CLIENT_PROTOCOL_BINARY").expect("run check-trojan-interop.sh");
        let directory = std::env::temp_dir().join(format!(
            "xray-trojan-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&directory).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let identity = tls::identity();
        std::fs::write(directory.join("cert.pem"), identity.cert_pem).unwrap();
        std::fs::write(directory.join("key.pem"), identity.key_pem).unwrap();
        let listener = crate::loopback_ports::listen([127, 0, 0, 1].into());
        let address = listener.local_addr().unwrap();
        // sing-box's HTTPUpgrade server flushes its 101 before it hijacks the
        // connection and drops the hijacked reader, so the first byte a client
        // sends in that gap is lost. Over a network the 101 and the client's
        // reply are a round trip apart; give loopback that round trip rather
        // than patch the pinned reference.
        let (client_address, latency) = if independent && network == "httpupgrade" {
            let (relay, task) = latency_relay(address, HTTPUPGRADE_ROUND_TRIP).await;
            (relay, Some(task))
        } else {
            (address, None)
        };
        let mut stream = json!({"network":network,"security":"tls","tlsSettings":{"serverName":"localhost","alpn":[if matches!(network,"grpc"|"xhttp") {"h2"} else {"http/1.1"}]}});
        match network {
            "ws" => stream["wsSettings"] = json!({"path":"/trojan"}),
            "httpupgrade" => {
                stream["httpupgradeSettings"] = json!({"path":"/trojan"});
                if independent {
                    // sing-box 1.13.20 rejects nonempty WebSocket keys. Xray's
                    // new defaults can be overridden with this explicit empty
                    // header; keep the positive independent carrier coverage.
                    stream["httpupgradeSettings"]["headers"] = json!({"Sec-Websocket-Key":""});
                }
            }
            "grpc" => stream["grpcSettings"] = json!({"serviceName":"trojan"}),
            "xhttp" => {
                stream["xhttpSettings"] =
                    json!({"path":"/trojan","mode":"stream-one","xmux":{"maxConnections":1}})
            }
            "raw" => {}
            _ => panic!("unknown carrier"),
        }
        if (shadowsocks.is_some() || vmess.is_some()) && network == "raw" {
            stream = json!({"network":"raw"});
        }
        let (protocol, settings, server_settings) = if let Some((flow, encrypted)) = vless {
            let id = "00112233-4455-6677-8899-aabbccddeeff";
            let (decryption, encryption) = if encrypted {
                vless_encryption_pair()
            } else {
                ("none".to_owned(), "none".to_owned())
            };
            // Xray's inbound takes the request flow without the -udp443 suffix.
            let server_flow = flow.trim_end_matches("-udp443");
            (
                "vless",
                json!({"vnext":[{"address":"bootstrap.example","port":client_address.port(),"users":[{"id":id,"flow":flow,"encryption":encryption}]}]}),
                json!({"clients":[{"id":id,"flow":server_flow}],"decryption":decryption}),
            )
        } else if let Some((cipher, experiments)) = vmess {
            let id = "00112233-4455-6677-8899-aabbccddeeff";
            (
                "vmess",
                json!({"address":"bootstrap.example","port":client_address.port(),"id":id,"security":cipher,"experiments":experiments}),
                json!({"clients":[{"id":id}]}),
            )
        } else if let Some((method, identity)) = shadowsocks {
            use base64::{engine::general_purpose::STANDARD, Engine};
            let size = if method.contains("128") { 16 } else { 32 };
            // Classic AEAD methods take a free-text password (EVP_BytesToKey).
            let first = if method.starts_with("2022-") {
                STANDARD.encode(vec![1; size])
            } else {
                assert!(!identity, "classic Shadowsocks has no identity keys");
                "synthetic-local-ss-aead-password:with:colons".to_owned()
            };
            let user = STANDARD.encode(vec![2; size]);
            let password = if identity {
                format!("{first}:{user}")
            } else {
                first.clone()
            };
            let mut server = json!({"method":method,"password":first,"network":"tcp,udp"});
            if identity {
                server["clients"] = json!([{"password":user,"email":"synthetic-user"}]);
            }
            (
                "shadowsocks",
                json!({"address":"bootstrap.example","port":client_address.port(),"method":method,"password":password}),
                server,
            )
        } else {
            (
                "trojan",
                json!({"address":"bootstrap.example","port":client_address.port(),"password":PASSWORD}),
                json!({"clients":[{"password":PASSWORD}]}),
            )
        };
        // A pinned test connector deliberately ignores per-outbound TLS shape.
        // Set its ALPN explicitly while retaining the generated test root.
        let mut client_tls = (*identity
            .connector
            .client_config_for(&tls::tls_settings())
            .unwrap())
        .clone();
        client_tls.alpn_protocols = if matches!(network, "grpc" | "xhttp") {
            vec![b"h2".to_vec()]
        } else {
            vec![b"http/1.1".to_vec()]
        };
        let connector = TlsConnector::with_pinned_client_config(Arc::new(client_tls));
        let mut server_stream = stream.clone();
        server_stream["tlsSettings"]["certificates"] = json!([{"certificateFile":directory.join("cert.pem"),"keyFile":directory.join("key.pem")}]);
        let config = if independent {
            let mut inbound =
                json!({"type":protocol,"listen":"127.0.0.1","listen_port":address.port()});
            match protocol {
                "trojan" => {
                    inbound["users"] = json!([{"name":"synthetic-user","password":PASSWORD}])
                }
                "vmess" => {
                    inbound["users"] = json!([{"name":"synthetic-user","uuid":settings["id"]}])
                }
                "shadowsocks" => {
                    inbound["method"] = json!(sing_box_shadowsocks_method(
                        server_settings["method"].as_str().unwrap()
                    ));
                    inbound["password"] = server_settings["password"].clone();
                    if let Some(users) = server_settings["clients"].as_array() {
                        inbound["users"] = json!(users
                            .iter()
                            .map(|user| json!({"name":user["email"],"password":user["password"]}))
                            .collect::<Vec<_>>());
                    }
                }
                _ => unreachable!(),
            }
            if stream["security"] == "tls" {
                inbound["tls"] = json!({"enabled":true,"server_name":"localhost","alpn":stream["tlsSettings"]["alpn"],"certificate_path":directory.join("cert.pem"),"key_path":directory.join("key.pem")});
            }
            match network {
                "raw" => {}
                "ws" | "httpupgrade" => {
                    inbound["transport"] = json!({"type":network,"path":"/trojan"})
                }
                "grpc" => inbound["transport"] = json!({"type":"grpc","service_name":"trojan"}),
                _ => unreachable!(),
            }
            json!({"log":{"level":"debug","disabled":false},"inbounds":[inbound],"outbounds":[{"type":"direct","tag":"direct"}]})
        } else {
            json!({"log":{"loglevel":"debug"},"inbounds":[{"listen":"127.0.0.1","port":address.port(),"protocol":protocol,"settings":server_settings,"streamSettings":server_stream}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.0/8","::1/128"]}]}}]})
        };
        std::fs::write(
            directory.join("config.json"),
            serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        drop(listener);
        let log = std::fs::File::create(directory.join("server.log")).unwrap();
        let child = Command::new(binary)
            .args(["run", if independent { "-c" } else { "-config" }])
            .arg(directory.join("config.json"))
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut server = Self {
            child,
            directory,
            listen: address,
            address: client_address,
            connector,
            stream,
            protocol,
            settings,
            latency,
        };
        server.wait_ready().await.then_some(server)
    }
    /// Restarts the reference on its port, which a client knows. Another
    /// socket may hold it a moment; it is tried again then.
    pub async fn restart(&mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        for attempt in 1..=RESTART_ATTEMPTS {
            let log = std::fs::File::create(self.directory.join("server.log")).unwrap();
            self.child = Command::new(std::env::var_os("XRAY_CLIENT_PROTOCOL_BINARY").unwrap())
                .args([
                    "run",
                    if independent_reference() {
                        "-c"
                    } else {
                        "-config"
                    },
                ])
                .arg(self.directory.join("config.json"))
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap();
            if self.wait_ready().await {
                return;
            }
            assert!(
                attempt < RESTART_ATTEMPTS,
                "the reference's port stayed taken"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    /// Waits until the reference accepts connections: `false` when it
    /// exited because another socket held its port, a panic when it exited
    /// for anything else.
    async fn wait_ready(&mut self) -> bool {
        let deadline = tokio::time::Instant::now() + DEADLINE;
        loop {
            if self.child.try_wait().unwrap().is_some() {
                let log =
                    std::fs::read_to_string(self.directory.join("server.log")).unwrap_or_default();
                assert!(log.contains("address already in use"), "reference exited");
                return false;
            }
            // Xray's gRPC hub binds its listener in a goroutine after the core
            // reports `started`, so the log line alone can race the first dial.
            if std::fs::read_to_string(self.directory.join("server.log"))
                .unwrap()
                .contains(if independent_reference() {
                    "sing-box started ("
                } else {
                    "core: Xray 26.12.22 started"
                })
                && tokio::net::TcpStream::connect(self.listen).await.is_ok()
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "reference startup timeout"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        true
    }
    pub fn profile(&self) -> Value {
        json!({"inbounds":[
            {"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":0,"settings":{"udp":true}},
            {"tag":"http-in","protocol":"http","listen":"127.0.0.1","port":0},
            {"tag":"tun-in","protocol":"tun"}],
            "outbounds":[{"tag":"proxy","protocol":self.protocol,"settings":self.settings,"streamSettings":self.stream}]})
    }
    pub fn core(&self) -> (Core, Arc<Protector>, Arc<Bootstrap>, Arc<TransportDialer>) {
        let protector = Arc::new(Protector::default());
        let bootstrap = Arc::new(Bootstrap::default());
        let dialer = Arc::new(
            TransportDialer::with_tls_connector(self.connector.clone())
                .with_socket_protector(protector.clone()),
        );
        let config = xray_config::parse_xray_json(&self.profile().to_string())
            .unwrap()
            .config;
        (
            Core::with_runtime_dependencies(config, bootstrap.clone(), dialer.clone()).unwrap(),
            protector,
            bootstrap,
            dialer,
        )
    }
}
/// A loopback hop to `upstream` that delivers what the server writes `delay`
/// late, as a network round trip would; the client's bytes pass at once.
async fn latency_relay(upstream: SocketAddr, delay: Duration) -> (SocketAddr, common::Task) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = common::Task(tokio::spawn(async move {
        let mut connections = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (client, _) = accepted.unwrap();
                    connections.spawn(async move {
                        let Ok(server) = tokio::net::TcpStream::connect(upstream).await else {
                            return;
                        };
                        let _ = client.set_nodelay(true);
                        let _ = server.set_nodelay(true);
                        let (mut client_read, mut client_write) = client.into_split();
                        let (mut server_read, mut server_write) = server.into_split();
                        // Stamped on arrival, so latency does not add up per chunk.
                        let (due, mut delayed) = tokio::sync::mpsc::unbounded_channel();
                        let downlink = async move {
                            let mut buffer = vec![0; 16 * 1024];
                            while let Ok(n @ 1..) = server_read.read(&mut buffer).await {
                                let at = tokio::time::Instant::now() + delay;
                                if due.send((at, buffer[..n].to_vec())).is_err() {
                                    break;
                                }
                            }
                        };
                        let delivery = async move {
                            while let Some((at, bytes)) = delayed.recv().await {
                                tokio::time::sleep_until(at).await;
                                if client_write.write_all(&bytes).await.is_err() {
                                    return;
                                }
                            }
                            let _ = client_write.shutdown().await;
                        };
                        let uplink = async move {
                            let _ = tokio::io::copy(&mut client_read, &mut server_write).await;
                            let _ = server_write.shutdown().await;
                        };
                        tokio::join!(downlink, delivery, uplink);
                    });
                },
                _ = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    }));
    (address, task)
}
/// The first (X25519) decryption/encryption pair printed by `xray vlessenc`.
fn vless_encryption_pair() -> (String, String) {
    let output = Command::new(std::env::var_os("XRAY_CLIENT_PROTOCOL_BINARY").unwrap())
        .arg("vlessenc")
        .output()
        .unwrap();
    assert!(output.status.success(), "vlessenc failed");
    let text = String::from_utf8(output.stdout).unwrap();
    let value = |key: &str| {
        let prefix = format!("\"{key}\": \"");
        let line = text.lines().find(|line| line.starts_with(&prefix)).unwrap();
        line[prefix.len()..line.len() - 1].to_owned()
    };
    (value("decryption"), value("encryption"))
}
impl Drop for ReferenceServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "local protocol reference log:\n{}",
                std::fs::read_to_string(self.directory.join("server.log")).unwrap_or_default()
            );
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
