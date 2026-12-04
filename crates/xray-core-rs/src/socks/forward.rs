//! The `dokodemo-door` forwarder: Xray-core's `proxy/dokodemo/dokodemo.go`
//! without `followRedirect`. A TCP and/or UDP listener on one port whose
//! every flow is routed to one fixed destination through the handlers SOCKS
//! uses, so routing, sniffing, DNS/FakeDNS, the `dns` outbound and the
//! connection registry behave as they do for a SOCKS flow.
use super::*;
use std::io;
use xray_config::{ForwardSettings, InboundConfig};
use xray_routing::Network;

/// Concurrent TCP connections per forwarder, as for a TPROXY listener; a
/// connection beyond it is closed on accept.
const MAX_TCP_CONNECTIONS: usize = 1024;

pub(crate) struct Bound {
    pub addr: SocketAddr,
    tcp: Option<TcpListener>,
    udp: Option<UdpSocket>,
    settings: ForwardSettings,
}

/// Binds the forwarder's sockets: TCP first, then UDP on the port TCP took,
/// so an ephemeral port is the same for both.
pub(crate) async fn bind(
    inbound: &InboundConfig,
    settings: &ForwardSettings,
) -> Result<Bound, crate::CoreError> {
    if !settings.tcp && !settings.udp {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a dokodemo-door forwarder needs at least one network",
        )
        .into());
    }
    let (tcp, mut addr) = if settings.tcp {
        let listener = TcpListener::bind((inbound.listen.as_str(), inbound.port)).await?;
        let addr = listener.local_addr()?;
        (Some(listener), Some(addr))
    } else {
        (None, None)
    };
    let udp = if settings.udp {
        let socket = match addr {
            Some(addr) => UdpSocket::bind(addr).await?,
            None => UdpSocket::bind((inbound.listen.as_str(), inbound.port)).await?,
        };
        addr = Some(socket.local_addr()?);
        Some(socket)
    } else {
        None
    };
    let addr = addr.ok_or_else(|| io::Error::other("forwarder bound no socket"))?;
    Ok(Bound {
        addr,
        tcp,
        udp,
        settings: settings.clone(),
    })
}

/// Where a flow that arrived on `local` goes, as Xray-core's `Process`
/// decides without `followRedirect`: the configured address, else the
/// loopback address of `local`'s family; the configured port, else `local`'s.
fn destination(settings: &ForwardSettings, local: SocketAddr, network: Network) -> Target {
    let addr = match &settings.address {
        Some(xray_config::TargetAddr::Ip(ip)) => TargetAddr::Ip(*ip),
        Some(xray_config::TargetAddr::Domain(domain)) => TargetAddr::Domain(domain.clone()),
        None => TargetAddr::Ip(if local.ip().to_canonical().is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        }),
    };
    let port = if settings.port == 0 {
        local.port()
    } else {
        settings.port
    };
    Target::new(addr, port, network)
}

pub(crate) async fn serve(bound: Bound, context: ListenerContext, shutdown: watch::Receiver<bool>) {
    let mut tasks = JoinSet::new();
    let settings = Arc::new(bound.settings);
    if let Some(tcp) = bound.tcp {
        tasks.spawn(serve_tcp(
            tcp,
            Arc::clone(&settings),
            context.clone(),
            shutdown.clone(),
        ));
    }
    if let Some(udp) = bound.udp {
        let target = destination(&settings, bound.addr, Network::Udp);
        tasks.spawn(serve_udp(
            Arc::new(udp),
            bound.addr,
            target,
            context,
            shutdown.clone(),
        ));
    }
    let mut shutdown = shutdown;
    loop {
        if *shutdown.borrow() || tasks.is_empty() {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = tasks.join_next() => {}
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn serve_tcp(
    listener: TcpListener,
    settings: Arc<ForwardSettings>,
    context: ListenerContext,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut connections = JoinSet::new();
    let mut backoff = AcceptBackoff::new();
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        if accept_error_wants_backoff(error.kind()) {
                            let delay = backoff.next_delay();
                            tokio::select! {
                                _ = shutdown.changed() => break,
                                _ = tokio::time::sleep(delay) => {}
                            }
                        }
                        continue;
                    }
                };
                backoff.reset();
                if connections.len() >= MAX_TCP_CONNECTIONS {
                    continue;
                }
                let Ok(local) = stream.local_addr() else {
                    continue;
                };
                if stream.set_nodelay(true).is_err() {
                    continue;
                }
                let target = destination(&settings, local, Network::Tcp);
                let ctx = context.clone();
                connections.spawn(async move {
                    handle_socks_connect::<false>(
                        stream,
                        target,
                        None,
                        ctx.inbound_tag,
                        ctx.config,
                        ctx.router,
                        ctx.dns,
                        ctx.dialer,
                        ctx.sniffing,
                        ctx.policy,
                        ctx.logger,
                        ctx.registry,
                    )
                    .await;
                });
            }
        }
    }
    connections.abort_all();
    while connections.join_next().await.is_some() {}
}

/// One flow per client address, each relayed by the SOCKS UDP bridge and
/// bounded by a SOCKS association's limits: the listener is one
/// association of at most [`SOCKS_UDP_MAX_FLOWS_PER_ASSOCIATION`] flows,
/// evicting its least recently active one, inside the shared global flow
/// and pending-open budgets; each flow queues at most
/// [`SOCKS_UDP_FLOW_QUEUE`] datagrams and ends after
/// [`SOCKS_UDP_FLOW_IDLE_TIMEOUT`] without traffic.
async fn serve_udp(
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    target: Target,
    context: ListenerContext,
    shutdown: watch::Receiver<bool>,
) {
    serve_udp_with_budgets(
        socket,
        local,
        target,
        context,
        shutdown,
        SocksUdpBudgets::default(),
    )
    .await;
}

async fn serve_udp_with_budgets(
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    target: Target,
    context: ListenerContext,
    mut shutdown: watch::Receiver<bool>,
    budgets: SocksUdpBudgets,
) {
    let mut buffer = vec![0; SOCKS_UDP_BUFFER_SIZE];
    let mut flows = HashMap::<(SocketAddr, Target), SocksUdpFlowEntry>::new();
    let mut tasks = JoinSet::new();
    let mut activity_sequence = 0u64;
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            joined = tasks.join_next_with_id(), if !tasks.is_empty() => {
                match joined {
                    Some(Ok((id, key))) => remove_socks_udp_flow_by_task_id(&mut flows, id, Some(&key)),
                    Some(Err(error)) => remove_socks_udp_flow_by_task_id(&mut flows, error.id(), None),
                    None => {}
                }
            }
            received = socket.recv_from(&mut buffer) => {
                // An ICMP error a send provoked can surface here; the
                // listener stays up.
                let Ok((len, client)) = received else {
                    continue;
                };
                if len == 0 {
                    continue;
                }
                let key = (client, target.clone());
                activity_sequence = activity_sequence.wrapping_add(1);
                if let Some(flow) = flows.get_mut(&key) {
                    match flow.sender.try_send(Bytes::copy_from_slice(&buffer[..len])) {
                        Ok(()) => {
                            flow.last_activity = activity_sequence;
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Full(_)) => continue,
                        Err(mpsc::error::TrySendError::Closed(_)) => {}
                    }
                    if let Some(flow) = flows.remove(&key) {
                        flow.abort_handle.abort();
                    }
                }
                // Count aborted tasks until they are joined: eviction
                // releases a permit before the task's buffers are reclaimed.
                if tasks.len() >= SOCKS_UDP_MAX_FLOWS_GLOBAL {
                    continue;
                }
                let Some(permits) = admit_socks_udp_flow(&mut flows, &budgets, &context.logger) else {
                    continue;
                };
                let (sender, receiver) = mpsc::channel(SOCKS_UDP_FLOW_QUEUE);
                if sender.try_send(Bytes::copy_from_slice(&buffer[..len])).is_err() {
                    continue;
                }
                let flow_context = SocksUdpFlowContext {
                    reply: UdpReply::Listener(Arc::clone(&socket)),
                    client_addr: client,
                    local_addr: Some(local),
                    user: None,
                    inbound_tag: context.inbound_tag.clone(),
                    config: Arc::clone(&context.config),
                    outbound_router: Arc::clone(&context.router),
                    dns_resolvers: context.dns.clone(),
                    transport_dialer: Arc::clone(&context.dialer),
                    sniffing: context.sniffing.clone(),
                    runtime_logger: context.logger.clone(),
                    connection_registry: Arc::clone(&context.registry),
                };
                let flow_target = target.clone();
                let flow_shutdown = shutdown.clone();
                let completed_key = key.clone();
                let abort_handle = tasks.spawn(async move {
                    bridge_socks_udp_flow(
                        flow_target,
                        flow_context,
                        receiver,
                        flow_shutdown,
                        permits.pending_open,
                    )
                    .await;
                    completed_key
                });
                flows.insert(
                    key,
                    SocksUdpFlowEntry {
                        sender,
                        task_id: abort_handle.id(),
                        abort_handle,
                        last_activity: activity_sequence,
                        global_permit: permits.global,
                    },
                );
            }
        }
    }
    for (_, flow) in flows.drain() {
        flow.abort_handle.abort();
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(address: Option<&str>, port: u16) -> ForwardSettings {
        ForwardSettings {
            tcp: true,
            udp: true,
            address: address.map(|address| {
                address.parse().map_or_else(
                    |_| xray_config::TargetAddr::Domain(address.to_owned()),
                    xray_config::TargetAddr::Ip,
                )
            }),
            port,
        }
    }

    #[test]
    fn destination_defaults_follow_xray_core() {
        let v4: SocketAddr = "127.0.0.1:10853".parse().unwrap();
        let v6: SocketAddr = "[::1]:10853".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:10853".parse().unwrap();
        let fixed = settings(Some("1.1.1.1"), 53);
        assert_eq!(
            destination(&fixed, v6, Network::Udp),
            Target::new(TargetAddr::Ip("1.1.1.1".parse().unwrap()), 53, Network::Udp)
        );
        let domain = settings(Some("dns.example"), 0);
        assert_eq!(
            destination(&domain, v4, Network::Tcp),
            Target::new(
                TargetAddr::Domain("dns.example".into()),
                10853,
                Network::Tcp
            )
        );
        let none = settings(None, 8080);
        assert_eq!(
            destination(&none, v4, Network::Tcp).addr,
            TargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            destination(&none, mapped, Network::Tcp).addr,
            TargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
        );
        assert_eq!(
            destination(&none, v6, Network::Tcp).addr,
            TargetAddr::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST))
        );
        assert_eq!(destination(&none, v6, Network::Tcp).port, 8080);
    }
}
