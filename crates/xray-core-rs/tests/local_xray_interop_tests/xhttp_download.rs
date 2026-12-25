use super::*;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
use xray_core_rs::{
    open_tcp_stream_with_resolver_and_dialer, open_vless_tcp_stream_with_resolver_and_dialer,
    open_vless_udp_stream_with_resolver_and_dialer, OutboundRouter, TcpOutbound, VlessTcpOutbound,
    VlessUdpFraming,
};
use xray_routing::{Network as RouteNetwork, Target, TargetAddr as RouteAddr};
use xray_transport::{SocketHandle, SocketProtector};

pub(super) struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
pub(super) fn json_process(binary: &std::ffi::OsStr, args: &[&str]) -> (Process, Value) {
    let mut process = Process(
        Command::new(binary)
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(process.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let value = serde_json::from_str(&line).expect("oracle process must report ready endpoints");
    (process, value)
}

#[derive(Default)]
struct Resolver(Mutex<Vec<String>>);
#[async_trait::async_trait]
impl DnsResolver for Resolver {
    async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        assert!(matches!(domain, "upload.test" | "download.test"));
        self.0.lock().unwrap().push(domain.to_owned());
        Ok(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
    }
}
#[derive(Default)]
struct Protector(AtomicUsize);
impl SocketProtector for Protector {
    fn protect(&self, _: SocketHandle) -> std::io::Result<()> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}
struct Task(tokio::task::JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn greeting_echo(
    outbound: &VlessTcpOutbound,
    resolver: &Resolver,
    dialer: &TransportDialer,
) -> std::io::Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let payload: Vec<u8> = (0..16387).map(|n| (n * 197 + 31) as u8).collect();
    let size = payload.len();
    let _server = Task(tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"greeting").await.unwrap();
        let mut buffer = vec![0; size];
        stream.read_exact(&mut buffer).await.unwrap();
        stream.write_all(&buffer).await.unwrap();
    }));
    let target = Target::new(RouteAddr::Ip(addr.ip()), addr.port(), RouteNetwork::Tcp);
    let mut stream =
        open_vless_tcp_stream_with_resolver_and_dialer(outbound, &target, resolver, dialer)
            .await
            .map_err(std::io::Error::other)?;
    let mut greeting = [0; 8];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(&greeting, b"greeting");
    stream.write_all(&payload).await?;
    stream.flush().await?;
    let mut received = vec![0; size];
    stream.read_exact(&mut received).await?;
    assert_eq!(received.as_ref(), payload);
    Ok(())
}

async fn warm_up_download_reality(xray: &XrayServer, outbound: &VlessTcpOutbound) {
    // Match the existing REALITY interop gate: a fresh Go listener's first
    // cover-origin detector contact can consume a connection with an early
    // EOF. Warm the exact split carrier before the measured session matrix.
    // These pools, DNS observations and tickets never enter the assertions
    // below. A second failed probe is a hard failure, not a matrix retry.
    let resolver = Resolver::default();
    let dialer = TransportDialer::system().unwrap();
    let first = timeout(
        selected_reality_server_warmup_timeout(),
        greeting_echo(outbound, &resolver, &dialer),
    )
    .await;
    if matches!(first, Ok(Ok(()))) {
        return;
    }
    let second = timeout(
        selected_reality_server_warmup_timeout(),
        greeting_echo(outbound, &resolver, &dialer),
    )
    .await;
    assert!(
        matches!(second, Ok(Ok(()))),
        "split REALITY detector warmup failed: first={first:?}, second={second:?}; {}",
        xray.logs()
    );
}

async fn datagram(outbound: &VlessTcpOutbound, resolver: &Resolver, dialer: &TransportDialer) {
    use xray_proxy::vless::{
        encode_udp_packet, encode_xudp_new_packet, read_udp_packet, read_xudp_packet,
    };
    let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = socket.local_addr().unwrap();
    let _server = Task(tokio::spawn(async move {
        let mut buf = [0; 1024];
        let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
        socket.send_to(&buf[..n], peer).await.unwrap();
    }));
    let target = Target::new(RouteAddr::Ip(addr.ip()), addr.port(), RouteNetwork::Udp);
    let (mut stream, framing) =
        open_vless_udp_stream_with_resolver_and_dialer(outbound, &target, resolver, dialer)
            .await
            .unwrap();
    let payload = b"independent download UDP";
    let wire = if framing == VlessUdpFraming::Xudp {
        encode_xudp_new_packet(&target, payload, [0; 8]).unwrap()
    } else {
        encode_udp_packet(payload).unwrap()
    };
    stream.write_all(&wire).await.unwrap();
    stream.flush().await.unwrap();
    let received = if framing == VlessUdpFraming::Xudp {
        read_xudp_packet(&mut stream).await.unwrap().payload
    } else {
        read_udp_packet(&mut stream).await.unwrap()
    };
    assert_eq!(received.as_ref(), payload);
}

type ActiveTunnels = Arc<Mutex<Vec<(String, tokio::sync::oneshot::Sender<()>)>>>;

struct SocksHop {
    addr: SocketAddr,
    targets: Arc<Mutex<Vec<String>>>,
    block_upload: Arc<AtomicBool>,
    block_download: Arc<AtomicBool>,
    active: ActiveTunnels,
    _task: Task,
}

impl SocksHop {
    async fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let targets = Arc::new(Mutex::new(Vec::new()));
        let block_upload = Arc::new(AtomicBool::new(false));
        let block_download = Arc::new(AtomicBool::new(false));
        let active = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&targets);
        let block_upload_hop = Arc::clone(&block_upload);
        let block_download_hop = Arc::clone(&block_download);
        let active_hop = Arc::clone(&active);
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                while connections.try_join_next().is_some() {}
                let recorded = Arc::clone(&recorded);
                let block_upload = Arc::clone(&block_upload_hop);
                let block_download = Arc::clone(&block_download_hop);
                let active = Arc::clone(&active_hop);
                connections.spawn(async move {
                    let _ = serve_socks_hop(stream, recorded, block_upload, block_download, active)
                        .await;
                });
            }
        });
        Self {
            addr,
            targets,
            block_upload,
            block_download,
            active,
            _task: Task(task),
        }
    }

    fn targets(&self) -> Vec<String> {
        self.targets.lock().unwrap().clone()
    }

    fn block_download_now(&self) {
        self.block_download.store(true, Ordering::SeqCst);
        let mut active = self.active.lock().unwrap();
        let mut remaining = Vec::new();
        for (host, abort) in active.drain(..) {
            if host == "download.test" {
                let _ = abort.send(());
            } else {
                remaining.push((host, abort));
            }
        }
        *active = remaining;
    }
}

async fn serve_socks_hop(
    mut stream: TcpStream,
    targets: Arc<Mutex<Vec<String>>>,
    block_upload: Arc<AtomicBool>,
    block_download: Arc<AtomicBool>,
    active: ActiveTunnels,
) -> std::io::Result<()> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await?;
    stream.write_all(&[5, 0]).await?;
    let mut request = [0u8; 4];
    stream.read_exact(&mut request).await?;
    if request[0] != 5 || request[1] != 1 {
        stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    let host = match request[3] {
        1 => {
            let mut bytes = [0u8; 4];
            stream.read_exact(&mut bytes).await?;
            Ipv4Addr::from(bytes).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut bytes = vec![0u8; len[0] as usize];
            stream.read_exact(&mut bytes).await?;
            String::from_utf8(bytes).unwrap_or_default()
        }
        4 => {
            let mut bytes = [0u8; 16];
            stream.read_exact(&mut bytes).await?;
            std::net::Ipv6Addr::from(bytes).to_string()
        }
        _ => {
            stream.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            return Ok(());
        }
    };
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);
    targets.lock().unwrap().push(format!("{host}:{port}"));
    if (block_upload.load(Ordering::SeqCst) && host == "upload.test")
        || (block_download.load(Ordering::SeqCst) && host == "download.test")
    {
        stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    if !matches!(host.as_str(), "upload.test" | "download.test") {
        stream.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Ok(());
    }
    let mut upstream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    let (abort_tx, abort_rx) = tokio::sync::oneshot::channel::<()>();
    active.lock().unwrap().push((host, abort_tx));
    stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream) => {}
        _ = abort_rx => {}
    }
    Ok(())
}

const SPLIT_REALITY_NAME: &str = "encryption-oracle.test";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SplitChainSecurity {
    None,
    TlsH1,
    TlsH2,
    Reality,
}

impl SplitChainSecurity {
    fn apply(self, settings: &mut Value, pin: Option<&str>) {
        match self {
            Self::None => {}
            Self::TlsH1 | Self::TlsH2 => {
                let alpn = if self == Self::TlsH1 {
                    "http/1.1"
                } else {
                    "h2"
                };
                settings["security"] = json!("tls");
                settings["tlsSettings"] = json!({
                    "serverName": TLS_SERVER_NAME,
                    "alpn": [alpn],
                    "pinnedPeerCertSha256": pin.expect("TLS split chain requires its pinned certificate")
                });
            }
            Self::Reality => {
                settings["security"] = json!("reality");
                settings["realitySettings"] = json!({
                    "serverName": SPLIT_REALITY_NAME,
                    "fingerprint": "chrome",
                    "publicKey": REALITY_PUBLIC_KEY_BASE64,
                    "shortId": REALITY_SHORT_ID_HEX
                });
            }
        }
    }
}

fn split_download_chain_config(
    xray_port: u16,
    hop_port: u16,
    penetrate: bool,
    security: SplitChainSecurity,
    pin: Option<&str>,
) -> serde_json::Value {
    let xhttp = |mode: Option<&str>| {
        let mut settings = json!({
            "path": "/split/",
            "xPaddingBytes": 64,
            "scMaxEachPostBytes": 4096,
            "scMinPostsIntervalMs": 1,
            "xmux": {"maxConnections": 1}
        });
        if let Some(mode) = mode {
            settings["mode"] = json!(mode);
        }
        settings
    };
    let mut upload = json!({
        "network": "xhttp",
        "sockopt": {"dialerProxy": "hop", "penetrate": penetrate},
        "xhttpSettings": {
            "mode": "packet-up",
            "path": "/split/",
            "xPaddingBytes": 64,
            "scMaxEachPostBytes": 4096,
            "scMinPostsIntervalMs": 1,
            "xmux": {"maxConnections": 1},
            "downloadSettings": {
                "address": "download.test",
                "port": xray_port,
                "network": "xhttp",
                "xhttpSettings": xhttp(None)
            }
        }
    });
    security.apply(&mut upload, pin);
    security.apply(&mut upload["xhttpSettings"]["downloadSettings"], pin);
    json!({
        "outbounds": [
            {
                "tag": "split",
                "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "upload.test",
                    "port": xray_port,
                    "users": [{"id": TEST_UUID, "encryption": "none"}]
                }]},
                "streamSettings": upload
            },
            {
                "tag": "hop",
                "protocol": "socks",
                "settings": {"address": "127.0.0.1", "port": hop_port}
            }
        ]
    })
}

fn split_proxy_target_config(
    xray_port: u16,
    security: SplitChainSecurity,
    pin: Option<&str>,
) -> serde_json::Value {
    let xhttp = |mode: Option<&str>| {
        let mut settings = json!({
            "path": "/split/",
            "xPaddingBytes": 64,
            "scMaxEachPostBytes": 4096,
            "scMinPostsIntervalMs": 1,
            "xmux": {"maxConnections": 1}
        });
        if let Some(mode) = mode {
            settings["mode"] = json!(mode);
        }
        settings
    };
    let mut stream = json!({
        "network": "xhttp",
        "xhttpSettings": {
            "mode": "packet-up",
            "path": "/split/",
            "xPaddingBytes": 64,
            "scMaxEachPostBytes": 4096,
            "scMinPostsIntervalMs": 1,
            "xmux": {"maxConnections": 1},
            "downloadSettings": {
                "address": "download.test",
                "port": xray_port,
                "network": "xhttp",
                "xhttpSettings": xhttp(None)
            }
        }
    });
    security.apply(&mut stream, pin);
    security.apply(&mut stream["xhttpSettings"]["downloadSettings"], pin);
    json!({
        "outbounds": [
            {
                "tag": "entry",
                "protocol": "freedom",
                "settings": {},
                "streamSettings": {"sockopt": {"dialerProxy": "split"}}
            },
            {
                "tag": "split",
                "protocol": "vless",
                "settings": {"vnext": [{
                    "address": "upload.test",
                    "port": xray_port,
                    "users": [{"id": TEST_UUID, "encryption": "none"}]
                }]},
                "streamSettings": stream
            }
        ]
    })
}

async fn split_proxy_target_flow(
    xray_port: u16,
    security: SplitChainSecurity,
    pin: Option<&str>,
) -> (std::io::Result<()>, Vec<String>) {
    let raw = split_proxy_target_config(xray_port, security, pin);
    let parsed = parse_xray_json(&raw.to_string()).expect("split proxy target config parses");
    let router = OutboundRouter::new(Arc::new(parsed.config));
    let tcp = router
        .select_tcp_outbound()
        .expect("split proxy target chain compiles");
    match &tcp {
        TcpOutbound::Chained { outbound, proxy } => {
            assert!(matches!(outbound.as_ref(), TcpOutbound::Freedom(_)));
            assert!(matches!(proxy.as_ref(), TcpOutbound::Vless(_)));
        }
        _ => panic!("the first freedom outbound must target the split outbound"),
    }
    let resolver = Resolver::default();
    let dialer = TransportDialer::system().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = listener.local_addr().unwrap();
    let _echo = Task(tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buffer = [0u8; 4096];
        loop {
            let Ok(n) = stream.read(&mut buffer).await else {
                return;
            };
            if n == 0 || stream.write_all(&buffer[..n]).await.is_err() {
                return;
            }
        }
    }));
    let target = Target::new(
        RouteAddr::Ip(echo_addr.ip()),
        echo_addr.port(),
        RouteNetwork::Tcp,
    );
    let result = timeout(Duration::from_secs(25), async {
        let mut state = 0x9e3779b97f4a7c15u64;
        let payload: Vec<u8> = (0..32768)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        let mut stream =
            open_tcp_stream_with_resolver_and_dialer(&tcp, &target, &resolver, &dialer)
                .await
                .map_err(std::io::Error::other)?;
        stream.write_all(&payload).await?;
        stream.flush().await?;
        let mut received = vec![0; payload.len()];
        stream.read_exact(&mut received).await?;
        assert_eq!(received, payload);
        Ok::<(), std::io::Error>(())
    })
    .await
    .unwrap_or_else(|_| {
        Err(std::io::Error::new(
            ErrorKind::TimedOut,
            "split proxy target flow timed out",
        ))
    });
    let queries = resolver.0.lock().unwrap().clone();
    (result, queries)
}

#[allow(clippy::too_many_arguments)]
async fn split_download_chain_flow(
    xray_port: u16,
    penetrate: bool,
    block_upload: bool,
    block_download: bool,
    block_download_after_first: bool,
    security: SplitChainSecurity,
    pin: Option<&str>,
    flows: usize,
) -> (
    std::io::Result<()>,
    Option<bool>,
    Vec<String>,
    Vec<String>,
    SocksHop,
) {
    let hop = SocksHop::start().await;
    hop.block_upload.store(block_upload, Ordering::SeqCst);
    hop.block_download.store(block_download, Ordering::SeqCst);
    let raw = split_download_chain_config(xray_port, hop.addr.port(), penetrate, security, pin);
    let parsed = parse_xray_json(&raw.to_string()).expect("split chain config parses");
    let router = OutboundRouter::new(Arc::new(parsed.config));
    let tcp = router.select_tcp_outbound().expect("split chain compiles");
    let resolver = Resolver::default();
    let dialer = TransportDialer::system().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = listener.local_addr().unwrap();
    let _echo = Task(tokio::spawn(async move {
        let mut echoes = tokio::task::JoinSet::new();
        for _ in 0..flows {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            echoes.spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    let Ok(n) = stream.read(&mut buffer).await else {
                        return;
                    };
                    if n == 0 || stream.write_all(&buffer[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
        while echoes.join_next().await.is_some() {}
    }));
    let target = Target::new(
        RouteAddr::Ip(echo_addr.ip()),
        echo_addr.port(),
        RouteNetwork::Tcp,
    );
    let mut first_flow_ok = None;
    let result = timeout(Duration::from_secs(25), async {
        for flow_index in 0..flows {
            let flow_result = async {
                let mut state = 0x9e3779b97f4a7c15u64 ^ (flow_index as u64);
                if state == 0 {
                    state = 1;
                }
                let payload: Vec<u8> = (0..32768)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        (state >> 24) as u8
                    })
                    .collect();
                let mut stream =
                    open_tcp_stream_with_resolver_and_dialer(&tcp, &target, &resolver, &dialer)
                        .await
                        .map_err(std::io::Error::other)?;
                stream.write_all(&payload).await?;
                stream.flush().await?;
                let mut received = vec![0; payload.len()];
                stream.read_exact(&mut received).await?;
                assert_eq!(received, payload);
                Ok::<(), std::io::Error>(())
            }
            .await;
            if flow_index == 0 {
                first_flow_ok = Some(flow_result.is_ok());
                if block_download_after_first {
                    if let Err(error) = flow_result {
                        return Err(error);
                    }
                    hop.block_download_now();
                    continue;
                }
            }
            flow_result?;
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .unwrap_or_else(|_| {
        Err(std::io::Error::new(
            ErrorKind::TimedOut,
            "split chain flow timed out",
        ))
    });
    let queries = resolver.0.lock().unwrap().clone();
    (result, first_flow_ok, hop.targets(), queries, hop)
}

fn assert_hop_targets(
    targets: &[String],
    xray_port: u16,
    expect_upload: Option<bool>,
    expect_download: Option<bool>,
    flows: usize,
    label: &str,
) {
    let upload = format!("upload.test:{xray_port}");
    let download = format!("download.test:{xray_port}");
    assert!(!targets.is_empty(), "{label}: the hop saw no connections");
    assert!(
        targets.len() <= flows * 2,
        "{label}: the hop saw more connections than flows allow: {targets:?}"
    );
    for target in targets {
        assert!(
            target == &upload || target == &download,
            "{label}: unexpected hop target {target}"
        );
    }
    for target in [&upload, &download] {
        assert!(
            targets.iter().filter(|seen| *seen == target).count() <= flows,
            "{label}: duplicate hop target {target} beyond flow count: {targets:?}"
        );
    }
    if let Some(expect_upload) = expect_upload {
        assert_eq!(
            targets.iter().any(|target| target == &upload),
            expect_upload,
            "{label}: upload target presence"
        );
    }
    if let Some(expect_download) = expect_download {
        assert_eq!(
            targets.iter().any(|target| target == &download),
            expect_download,
            "{label}: download target presence"
        );
    }
}

#[tokio::test]
#[ignore = "requires pinned Xray-core checkout/binary and loopback process execution"]
async fn split_download_chain_runs_through_hop_without_direct_bypass() {
    let checkout = resolve_xray_checkout();
    let xray = start_xray_vless_server(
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
    )
    .await;

    let start = tokio::time::Instant::now();
    let (result, _first_flow_ok, targets, queries, _hop) = split_download_chain_flow(
        xray.addr.port(),
        true,
        false,
        false,
        false,
        SplitChainSecurity::None,
        None,
        2,
    )
    .await;
    assert!(
        result.is_ok(),
        "penetrated split chain should carry upload and download: {result:?}; {}",
        xray.logs()
    );
    assert_hop_targets(
        &targets,
        xray.addr.port(),
        Some(true),
        Some(true),
        2,
        "penetrated unblocked",
    );
    assert!(
        queries.is_empty(),
        "penetrated chain must not resolve upload/download locally: {queries:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(15));

    let start = tokio::time::Instant::now();
    let (result, first_flow_ok, targets, queries, _hop) = split_download_chain_flow(
        xray.addr.port(),
        true,
        false,
        false,
        true,
        SplitChainSecurity::None,
        None,
        2,
    )
    .await;
    assert_eq!(
        first_flow_ok,
        Some(true),
        "the first flow must complete through the open hop before the block"
    );
    assert!(
        result.is_err(),
        "blocking download on the hop after the first flow, including the open tunnel, must fail the next flow without direct fallback"
    );
    assert_ne!(
        result.as_ref().unwrap_err().kind(),
        ErrorKind::TimedOut,
        "blocked reused download must fail promptly, not time out: {result:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_hop_targets(
        &targets,
        xray.addr.port(),
        Some(true),
        Some(true),
        2,
        "penetrated download blocked after first flow",
    );
    let download_target = format!("download.test:{}", xray.addr.port());
    assert_eq!(
        targets
            .iter()
            .filter(|target| *target == &download_target)
            .count(),
        2,
        "the second flow must attempt a fresh download CONNECT through the hop: {targets:?}"
    );
    assert!(
        queries.is_empty(),
        "the blocked second flow must not resolve download locally: {queries:?}"
    );

    let start = tokio::time::Instant::now();
    let (result, _first_flow_ok, targets, queries, _hop) = split_download_chain_flow(
        xray.addr.port(),
        true,
        false,
        true,
        false,
        SplitChainSecurity::None,
        None,
        1,
    )
    .await;
    assert!(
        result.is_err(),
        "a blocked download chain must fail without a direct fallback"
    );
    assert_ne!(
        result.as_ref().unwrap_err().kind(),
        ErrorKind::TimedOut,
        "blocked download must fail promptly, not time out: {result:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_hop_targets(
        &targets,
        xray.addr.port(),
        None,
        Some(true),
        1,
        "penetrated download blocked",
    );
    assert!(queries.is_empty());

    let start = tokio::time::Instant::now();
    let (result, _first_flow_ok, targets, queries, _hop) = split_download_chain_flow(
        xray.addr.port(),
        false,
        false,
        false,
        false,
        SplitChainSecurity::None,
        None,
        2,
    )
    .await;
    assert!(
        result.is_ok(),
        "direct download leg should work beside a chained upload: {result:?}; {}",
        xray.logs()
    );
    assert_hop_targets(
        &targets,
        xray.addr.port(),
        Some(true),
        Some(false),
        2,
        "direct download",
    );
    assert!(!queries.is_empty());
    assert!(
        queries.iter().all(|query| query == "download.test"),
        "only the direct download leg resolves locally: {queries:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(15));

    let (result, _first_flow_ok, targets, queries, _hop) = split_download_chain_flow(
        xray.addr.port(),
        false,
        false,
        true,
        false,
        SplitChainSecurity::None,
        None,
        1,
    )
    .await;
    assert!(
        result.is_ok(),
        "direct download should not be affected by a blocked chain target: {result:?}; {}",
        xray.logs()
    );
    assert_hop_targets(
        &targets,
        xray.addr.port(),
        Some(true),
        Some(false),
        1,
        "direct download blocked hop",
    );
    assert!(!queries.is_empty());
    assert!(
        queries.iter().all(|query| query == "download.test"),
        "only the direct download leg resolves locally: {queries:?}"
    );

    let start = tokio::time::Instant::now();
    let (result, _first_flow_ok, targets, queries, _hop) = split_download_chain_flow(
        xray.addr.port(),
        false,
        true,
        false,
        false,
        SplitChainSecurity::None,
        None,
        1,
    )
    .await;
    assert!(
        result.is_err(),
        "a blocked upload chain must fail without a direct fallback"
    );
    assert_ne!(result.as_ref().unwrap_err().kind(), ErrorKind::TimedOut);
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_hop_targets(
        &targets,
        xray.addr.port(),
        Some(true),
        Some(false),
        1,
        "direct download upload blocked",
    );
    assert!(!queries.iter().any(|query| query == "upload.test"));

    let (result, queries) =
        split_proxy_target_flow(xray.addr.port(), SplitChainSecurity::None, None).await;
    assert!(
        result.is_ok(),
        "a freedom outbound must use the split outbound as its proxy target: {result:?}; {}",
        xray.logs()
    );
    assert!(
        queries.iter().any(|query| query == "upload.test")
            && queries.iter().any(|query| query == "download.test"),
        "split proxy target must resolve both carrier servers locally: {queries:?}"
    );
    assert!(
        queries
            .iter()
            .all(|query| matches!(query.as_str(), "upload.test" | "download.test")),
        "split proxy target resolved an unexpected name: {queries:?}"
    );
}

#[tokio::test]
#[ignore = "requires guarded Xray, encryption oracle origin and pinned Xray-core checkout/binary; run scripts/check-xhttp-download-oracle.sh"]
async fn split_download_chain_secured_profiles_and_proxy_target_against_real_xray() {
    let checkout = resolve_xray_checkout();
    let encryption_oracle =
        env::var_os("XRAY_VLESS_ENCRYPTION_ORACLE").expect("guarded encryption oracle");
    let (_origin, origin) = json_process(&encryption_oracle, &["origin"]);
    for (security, server_security, tls_alpn) in [
        (
            SplitChainSecurity::TlsH1,
            XrayInboundSecurity::Tls,
            Some("http/1.1"),
        ),
        (
            SplitChainSecurity::TlsH2,
            XrayInboundSecurity::Tls,
            Some("h2"),
        ),
        (
            SplitChainSecurity::Reality,
            XrayInboundSecurity::Reality,
            None,
        ),
    ] {
        let origin_address = origin["address"].clone();
        let xray = start_xray_vless_server_customized(
            &checkout,
            XrayVlessServerConfig {
                security: server_security,
                transport: XrayInboundTransport::Xhttp {
                    path: "/split/",
                    mode: "auto",
                    tls_alpn,
                },
                flow: None,
            },
            |config| {
                if server_security == XrayInboundSecurity::Reality {
                    let settings = &mut config["inbounds"][0]["streamSettings"]["realitySettings"];
                    settings["dest"] = origin_address;
                    settings["serverNames"] = json!([SPLIT_REALITY_NAME]);
                    settings["show"] = false.into();
                }
            },
        )
        .await;
        let pin = (server_security == XrayInboundSecurity::Tls)
            .then(|| super::proxy_carriers::certificate_pin(&xray));
        let pin = pin.as_deref();
        if security == SplitChainSecurity::Reality {
            // A fresh Go REALITY listener may consume its first connection in
            // the cover-origin detector. This bounded warmup is not asserted;
            // the measured flows below still have to succeed.
            let _ = timeout(
                Duration::from_secs(15),
                split_download_chain_flow(
                    xray.addr.port(),
                    true,
                    false,
                    false,
                    false,
                    security,
                    pin,
                    1,
                ),
            )
            .await;
        }

        let start = tokio::time::Instant::now();
        let (result, _first_flow_ok, targets, queries, _hop) = split_download_chain_flow(
            xray.addr.port(),
            true,
            false,
            false,
            false,
            security,
            pin,
            2,
        )
        .await;
        assert!(
            result.is_ok(),
            "{security:?} penetrated split chain should carry both legs over the hop: {result:?}; {}",
            xray.logs()
        );
        assert_hop_targets(
            &targets,
            xray.addr.port(),
            Some(true),
            Some(true),
            2,
            &format!("{security:?} penetrated unblocked"),
        );
        assert!(
            queries.is_empty(),
            "{security:?} penetrated chain must not resolve locally: {queries:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(15));

        let start = tokio::time::Instant::now();
        let (result, _first_flow_ok, targets, queries, _hop) =
            split_download_chain_flow(xray.addr.port(), true, false, true, false, security, pin, 1)
                .await;
        assert!(
            result.is_err(),
            "{security:?} blocked penetrated download must fail without direct fallback"
        );
        assert_ne!(
            result.as_ref().unwrap_err().kind(),
            ErrorKind::TimedOut,
            "{security:?} blocked download must fail promptly: {result:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_hop_targets(
            &targets,
            xray.addr.port(),
            None,
            Some(true),
            1,
            &format!("{security:?} penetrated download blocked"),
        );
        assert!(queries.is_empty());

        let (result, _first_flow_ok, targets, queries, _hop) = split_download_chain_flow(
            xray.addr.port(),
            false,
            false,
            false,
            false,
            security,
            pin,
            1,
        )
        .await;
        assert!(
            result.is_ok(),
            "{security:?} direct download leg should work beside chained upload: {result:?}; {}",
            xray.logs()
        );
        assert_hop_targets(
            &targets,
            xray.addr.port(),
            Some(true),
            Some(false),
            1,
            &format!("{security:?} direct download"),
        );
        assert!(
            !queries.is_empty() && queries.iter().all(|query| query == "download.test"),
            "{security:?} only the direct download leg resolves locally: {queries:?}"
        );

        let (result, queries) = split_proxy_target_flow(xray.addr.port(), security, pin).await;
        assert!(
            result.is_ok(),
            "{security:?} split outbound as a freedom proxy target: {result:?}; {}",
            xray.logs()
        );
        assert!(
            queries.iter().any(|query| query == "upload.test")
                && queries.iter().any(|query| query == "download.test"),
            "{security:?} split proxy target must resolve both carrier servers: {queries:?}"
        );
        assert!(
            queries
                .iter()
                .all(|query| matches!(query.as_str(), "upload.test" | "download.test")),
            "{security:?} split proxy target resolved an unexpected name: {queries:?}"
        );
    }
}

fn split_download_proxy_config(
    xray_port: u16,
    upload_hop_port: Option<u16>,
    download_hop_port: Option<u16>,
    penetrate: bool,
    download_proxy_tag: Option<&str>,
) -> Value {
    let xhttp = json!({
        "path": "/split/",
        "xPaddingBytes": 64,
        "scMaxEachPostBytes": 4096,
        "scMinPostsIntervalMs": 1,
        "xmux": {"maxConnections": 1}
    });
    let mut download = json!({
        "address": "download.test",
        "port": xray_port,
        "network": "xhttp",
        "xhttpSettings": xhttp
    });
    if let Some(tag) = download_proxy_tag {
        download["sockopt"] = json!({"dialerProxy": tag});
    }
    let mut upload = json!({
        "network": "xhttp",
        "security": "none",
        "xhttpSettings": {
            "mode": "packet-up",
            "path": "/split/",
            "xPaddingBytes": 64,
            "scMaxEachPostBytes": 4096,
            "scMinPostsIntervalMs": 1,
            "xmux": {"maxConnections": 1},
            "downloadSettings": download
        }
    });
    if penetrate {
        upload["sockopt"] = json!({"dialerProxy": "A", "penetrate": true});
    } else if upload_hop_port.is_some() {
        upload["sockopt"] = json!({"dialerProxy": "A"});
    }
    let mut outbounds = vec![json!({
        "tag": "split",
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": "upload.test",
            "port": xray_port,
            "users": [{"id": TEST_UUID, "encryption": "none"}]
        }]},
        "streamSettings": upload
    })];
    if let Some(port) = upload_hop_port {
        outbounds.push(json!({
            "tag": "A",
            "protocol": "socks",
            "settings": {"address": "127.0.0.1", "port": port}
        }));
    }
    if let Some(port) = download_hop_port {
        outbounds.push(json!({
            "tag": "B",
            "protocol": "socks",
            "settings": {"address": "127.0.0.1", "port": port}
        }));
    }
    json!({"outbounds": outbounds})
}

async fn split_download_proxy_flow(
    xray_port: u16,
    upload_chained: bool,
    download_chained: bool,
    penetrate: bool,
    missing_download_proxy: bool,
    block_download: bool,
) -> (std::io::Result<()>, Vec<String>, Vec<String>, Vec<String>) {
    let up_hop = SocksHop::start().await;
    let down_hop = SocksHop::start().await;
    down_hop
        .block_download
        .store(block_download, Ordering::SeqCst);
    let download_proxy_tag = if penetrate && missing_download_proxy {
        Some("missing")
    } else if download_chained {
        Some("B")
    } else {
        None
    };
    let raw = split_download_proxy_config(
        xray_port,
        (upload_chained || penetrate).then(|| up_hop.addr.port()),
        download_chained.then(|| down_hop.addr.port()),
        penetrate,
        download_proxy_tag,
    );
    let parsed = parse_xray_json(&raw.to_string()).expect("split download proxy config parses");
    let router = OutboundRouter::new(Arc::new(parsed.config));
    let tcp = router
        .select_tcp_outbound()
        .expect("split download proxy compiles");
    let resolver = Resolver::default();
    let dialer = TransportDialer::system().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = listener.local_addr().unwrap();
    let _echo = Task(tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let mut buffer = [0u8; 4096];
        loop {
            let Ok(n) = stream.read(&mut buffer).await else {
                return;
            };
            if n == 0 || stream.write_all(&buffer[..n]).await.is_err() {
                return;
            }
        }
    }));
    let target = Target::new(
        RouteAddr::Ip(echo_addr.ip()),
        echo_addr.port(),
        RouteNetwork::Tcp,
    );
    let result = timeout(Duration::from_secs(25), async {
        let mut state = 0x9e3779b97f4a7c15u64;
        let payload: Vec<u8> = (0..32768)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        let mut stream =
            open_tcp_stream_with_resolver_and_dialer(&tcp, &target, &resolver, &dialer)
                .await
                .map_err(std::io::Error::other)?;
        stream.write_all(&payload).await?;
        stream.flush().await?;
        let mut received = vec![0; payload.len()];
        stream.read_exact(&mut received).await?;
        assert_eq!(received, payload);
        Ok::<(), std::io::Error>(())
    })
    .await
    .unwrap_or_else(|_| {
        Err(std::io::Error::new(
            ErrorKind::TimedOut,
            "split download proxy flow timed out",
        ))
    });
    let queries = resolver.0.lock().unwrap().clone();
    (result, up_hop.targets(), down_hop.targets(), queries)
}

#[tokio::test]
#[ignore = "requires pinned Xray-core checkout/binary and loopback process execution"]
async fn split_download_dialer_proxy_routes_only_download_and_respects_penetrate() {
    let checkout = resolve_xray_checkout();
    let xray = start_xray_vless_server(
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
    )
    .await;

    let start = tokio::time::Instant::now();
    let (result, up_targets, down_targets, queries) =
        split_download_proxy_flow(xray.addr.port(), false, true, false, false, false).await;
    assert!(
        result.is_ok(),
        "download-only dialerProxy must carry the download leg through the hop: {result:?}; {}",
        xray.logs()
    );
    assert!(up_targets.is_empty());
    assert_hop_targets(
        &down_targets,
        xray.addr.port(),
        Some(false),
        Some(true),
        1,
        "download-only dialerProxy",
    );
    assert!(
        !queries.is_empty() && queries.iter().all(|query| query == "upload.test"),
        "only the direct upload leg resolves locally: {queries:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(15));

    let (result, up_targets, down_targets, queries) =
        split_download_proxy_flow(xray.addr.port(), true, true, false, false, false).await;
    assert!(
        result.is_ok(),
        "separate upload and download dialerProxy tags must stay independent: {result:?}; {}",
        xray.logs()
    );
    assert_hop_targets(
        &up_targets,
        xray.addr.port(),
        Some(true),
        Some(false),
        1,
        "A: upload chain beside download dialerProxy B",
    );
    assert_hop_targets(
        &down_targets,
        xray.addr.port(),
        Some(false),
        Some(true),
        1,
        "B: download dialerProxy beside upload chain A",
    );
    let upload_only = format!("upload.test:{}", xray.addr.port());
    let download_only = format!("download.test:{}", xray.addr.port());
    assert_eq!(
        up_targets,
        vec![upload_only.clone()],
        "penetrate=false: SocksHop A must see only the upload leg"
    );
    assert_eq!(
        down_targets,
        vec![download_only.clone()],
        "penetrate=false: SocksHop B must see only the download leg"
    );
    assert!(queries.is_empty());

    let start = tokio::time::Instant::now();
    let (result, up_targets, down_targets, queries) =
        split_download_proxy_flow(xray.addr.port(), true, true, false, false, true).await;
    assert!(
        result.is_err(),
        "a blocked download hop must fail without a direct fallback"
    );
    assert_ne!(
        result.as_ref().unwrap_err().kind(),
        ErrorKind::TimedOut,
        "blocked download hop must fail promptly: {result:?}"
    );
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(
        up_targets
            .iter()
            .all(|target| target == &format!("upload.test:{}", xray.addr.port())),
        "the upload chain may only reach upload.test: {up_targets:?}"
    );
    assert_hop_targets(
        &down_targets,
        xray.addr.port(),
        Some(false),
        Some(true),
        1,
        "blocked download hop",
    );
    assert!(queries.is_empty());

    let (result, up_targets, down_targets, queries) =
        split_download_proxy_flow(xray.addr.port(), true, false, true, true, false).await;
    assert!(
        result.is_ok(),
        "penetrate=true must ignore the download leg's own dialerProxy tag: {result:?}; {}",
        xray.logs()
    );
    assert_hop_targets(
        &up_targets,
        xray.addr.port(),
        Some(true),
        Some(true),
        1,
        "penetrated upload chain A for both legs",
    );
    let mut expected_penetrated = vec![upload_only, download_only];
    expected_penetrated.sort();
    let mut penetrated_targets = up_targets;
    penetrated_targets.sort();
    assert_eq!(
        penetrated_targets, expected_penetrated,
        "penetrate=true: SocksHop A must see upload and download legs"
    );
    assert!(
        down_targets.is_empty(),
        "penetrate=true: SocksHop B must stay unused"
    );
    assert!(queries.is_empty());
}

#[tokio::test]
#[ignore = "requires guarded Xray, local TLS H1/H2/H3 bridge and REALITY origin; run scripts/check-xhttp-download-oracle.sh"]
async fn full_xray_download_carrier_matrix() {
    let checkout = resolve_xray_checkout();
    let bridge_binary = env::var_os("XRAY_DOWNLOAD_ORACLE").expect("guarded download oracle");
    let encryption_oracle =
        env::var_os("XRAY_VLESS_ENCRYPTION_ORACLE").expect("guarded encryption oracle");
    let (_origin, origin) = json_process(&encryption_oracle, &["origin"]);
    let output = Command::new(&encryption_oracle)
        .args(["keypair", "x25519"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let keys: Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut profiles = 0;
    for protection in ["plain", "tls", "reality"] {
        for encryption_flow in ["none", "encrypted", "vision"] {
            let encrypted = encryption_flow != "none";
            let vision = encryption_flow == "vision";
            let xray = start_xray_vless_server_customized(
                &checkout,
                XrayVlessServerConfig {
                    security: if protection == "reality" {
                        XrayInboundSecurity::Reality
                    } else {
                        XrayInboundSecurity::None
                    },
                    transport: XrayInboundTransport::Xhttp {
                        path: "/split/",
                        mode: "auto",
                        tls_alpn: None,
                    },
                    flow: vision.then_some("xtls-rprx-vision"),
                },
                |config| {
                    if encrypted {
                        config["inbounds"][0]["settings"]["decryption"] = format!(
                            "mlkem768x25519plus.random.600s.{}",
                            keys["private"].as_str().unwrap()
                        )
                        .into();
                    }
                    if protection == "reality" {
                        let r = &mut config["inbounds"][0]["streamSettings"]["realitySettings"];
                        r["dest"] = origin["address"].clone();
                        r["serverNames"] = json!(["encryption-oracle.test"]);
                        r["show"] = false.into();
                    }
                },
            )
            .await;
            let bridge = (protection == "tls")
                .then(|| json_process(&bridge_binary, &["bridge", &xray.addr.to_string()]));
            let versions = if protection == "tls" {
                vec!["http/1.1", "h2", "h3"]
            } else if protection == "reality" {
                vec!["h2"]
            } else {
                vec!["http/1.1"]
            };
            for up_version in &versions {
                for down_version in &versions {
                    for mode in ["packet-up", "stream-up"] {
                        eprintln!("checking {protection}/{encryption_flow}/{mode}/{up_version}->{down_version}");
                        let endpoint = |version: &str, down: bool| -> Value {
                            let mut s = json!({"network":"xhttp","security": "none", "xhttpSettings":{"path":"/split/", "xPaddingBytes":64,"scMaxEachPostBytes":4096,"scMinPostsIntervalMs":1, "xmux":{"maxConnections":1}}});
                            let port = if let Some((_, bridge)) = &bridge {
                                let addr: SocketAddr = bridge
                                    [if version == "h3" { "h3" } else { "tcp" }]
                                .as_str()
                                .unwrap()
                                .parse()
                                .unwrap();
                                s["security"] = "tls".into();
                                s["tlsSettings"] = json!({"serverName":"download-oracle.test","alpn":[version],"pinnedPeerCertSha256":bridge["pin"]});
                                s["xhttpSettings"]["path"] =
                                    if down { "/download/" } else { "/upload/" }.into();
                                addr.port()
                            } else {
                                if protection == "reality" {
                                    s["security"] = "reality".into();
                                    s["realitySettings"] = json!({"serverName":"encryption-oracle.test","fingerprint":"chrome","publicKey":REALITY_PUBLIC_KEY_BASE64,"shortId":REALITY_SHORT_ID_HEX});
                                }
                                xray.addr.port()
                            };
                            s["address"] =
                                if down { "download.test" } else { "upload.test" }.into();
                            s["port"] = port.into();
                            s
                        };
                        let mut upload = endpoint(up_version, false);
                        let port = upload.as_object_mut().unwrap().remove("port").unwrap();
                        upload.as_object_mut().unwrap().remove("address");
                        upload["xhttpSettings"]["mode"] = mode.into();
                        upload["xhttpSettings"]["downloadSettings"] = endpoint(down_version, true);
                        let encryption = if encrypted {
                            format!(
                                "mlkem768x25519plus.random.0rtt.{}",
                                keys["public"].as_str().unwrap()
                            )
                        } else {
                            "none".to_owned()
                        };
                        let mut user = json!({"id":TEST_UUID,"encryption":encryption});
                        if vision {
                            user["flow"] = "xtls-rprx-vision".into();
                        }
                        let parsed = parse_xray_json(&json!({"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"upload.test","port":port,"users":[user]}]},"streamSettings":upload}]}).to_string()).unwrap();
                        if protection == "reality" {
                            let TcpOutbound::Vless(warmup) =
                                OutboundRouter::new(Arc::new(parsed.config.clone()))
                                    .select_tcp_outbound()
                                    .unwrap()
                            else {
                                panic!("VLESS")
                            };
                            warm_up_download_reality(&xray, &warmup).await;
                        }
                        let TcpOutbound::Vless(outbound) =
                            OutboundRouter::new(Arc::new(parsed.config))
                                .select_tcp_outbound()
                                .unwrap()
                        else {
                            panic!("VLESS")
                        };
                        let resolver = Resolver::default();
                        let protector = Arc::new(Protector::default());
                        let dialer =
                            TransportDialer::system_with_socket_protector(Some(protector.clone()))
                                .unwrap();
                        let result = timeout(Duration::from_secs(25), async {
                            // First flow obtains a ticket. Later flows reuse both pools and the
                            // authenticated ticket; simultaneous flows exercise separate leases.
                            greeting_echo(&outbound, &resolver, &dialer).await?;
                            tokio::try_join!(
                                greeting_echo(&outbound, &resolver, &dialer),
                                greeting_echo(&outbound, &resolver, &dialer)
                            )?;
                            datagram(&outbound, &resolver, &dialer).await;
                            Ok::<(), std::io::Error>(())
                        })
                        .await;
                        assert!(matches!(result, Ok(Ok(()))),"{protection}/{encryption_flow}/{mode}/{up_version}->{down_version}: {result:?}; {}",xray.logs());
                        let queries = resolver.0.lock().unwrap();
                        assert_eq!(queries.iter().filter(|q| *q == "upload.test").count(), 4);
                        assert_eq!(queries.iter().filter(|q| *q == "download.test").count(), 4);
                        assert!(
                            protector.0.load(Ordering::SeqCst) >= 2,
                            "both carriers must use socket protection"
                        );
                        profiles += 1;
                        eprintln!("split profile {profiles}: {protection}/{encryption_flow}/{mode}/{up_version}->{down_version} passed");
                    }
                }
            }
        }
    }
    assert_eq!(profiles, 66);
    eprintln!(
        "XHTTP download full-Xray matrix: {profiles} profiles, {} application flows passed",
        profiles * 4
    );
}
