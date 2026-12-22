//! DNS routing happens before an ordinary UDP flow takes a slot. The stack
//! keeps a bounded routing decision for each active DNS tuple. Connections,
//! task permits and packet buffers belong only to work still in progress.

use std::collections::{BTreeMap, BTreeSet};

use super::*;

#[derive(Debug)]
pub(super) struct Choice {
    node: OutboundNodeId,
    // Plain IP tuples need no additional target storage. Retain the original
    // target and sniff result only for mapped or sniffed destinations.
    targets: Option<Box<(Target, TunUdpSniffedTarget)>>,
    activity: Option<Arc<QueryActivity>>,
}

/// Only asynchronous queries share a completion deadline. A host close
/// invalidates this generation, even if a sibling query finishes later.
#[derive(Debug)]
struct QueryActivity(Mutex<Option<TokioInstant>>);

impl QueryActivity {
    fn complete(&self, deadline: Option<TokioInstant>) {
        let mut current = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(previous) = *current {
            *current = deadline.map(|until| previous.max(until));
        }
    }

    fn deadline(&self) -> Option<TokioInstant> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Choice {
    pub(super) fn detached(&self) -> bool {
        self.targets.is_some()
    }

    fn deadline(&self, until: TokioInstant) -> Option<TokioInstant> {
        self.activity.as_ref().map_or(Some(until), |activity| {
            activity.deadline().map(|deadline| deadline.max(until))
        })
    }

    fn ip(node: OutboundNodeId) -> Self {
        Self {
            node,
            targets: None,
            activity: None,
        }
    }

    pub(super) fn into_targets(
        self,
        key: UdpFlowKey,
    ) -> (OutboundNodeId, Target, TunUdpSniffedTarget) {
        let (target, sniffed) = self.targets.map_or_else(
            || {
                let target = raw_target(key);
                let sniffed = TunUdpSniffedTarget::original(&target);
                (target, sniffed)
            },
            |targets| *targets,
        );
        (self.node, target, sniffed)
    }

    fn dial_target(&self, key: UdpFlowKey) -> Target {
        self.targets
            .as_ref()
            .map_or_else(|| raw_target(key), |targets| targets.1.dial_target.clone())
    }
}

fn raw_target(key: UdpFlowKey) -> Target {
    Target::new(
        RoutingTargetAddr::Ip(key.target.addr),
        key.target.port,
        RoutingNetwork::Udp,
    )
}

/// Both halves are trees, so the heap follows the choices kept now. A hash
/// table never gives its buckets back, and one that takes a choice out and
/// puts one in at its limit, as every query here does, grows to four buckets
/// for each choice.
#[derive(Debug, Default)]
struct Choices {
    entries: BTreeMap<UdpFlowKey, (TokioInstant, Choice)>,
    expiry: BTreeSet<(TokioInstant, UdpFlowKey)>,
}

impl Choices {
    fn take(&mut self, key: UdpFlowKey, now: TokioInstant) -> Option<Choice> {
        let (until, choice) = self.entries.remove(&key)?;
        self.expiry.remove(&(until, key));
        (choice.deadline(until)? > now).then_some(choice)
    }

    // Only the earliest DNS decision can be displaced by DNS traffic.
    fn keep(&mut self, key: UdpFlowKey, choice: Choice, until: TokioInstant, limit: usize) {
        if limit == 0 {
            return;
        }
        if self.entries.len() >= limit {
            if let Some((_, oldest)) = self.expiry.pop_first() {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, (until, choice));
        self.expiry.insert((until, key));
    }

    fn prune(&mut self, now: TokioInstant) -> Option<TokioInstant> {
        while let Some(&(until, key)) = self.expiry.first() {
            if until > now {
                return Some(until);
            }
            self.expiry.pop_first();
            if let Some((deadline, choice)) = self.entries.get_mut(&key) {
                if let Some(updated) = choice.deadline(until).filter(|updated| *updated > now) {
                    *deadline = updated;
                    self.expiry.insert((updated, key));
                    continue;
                }
            }
            self.entries.remove(&key);
        }
        None
    }
}

#[derive(Debug)]
struct Pending {
    tx: mpsc::Sender<QueuedDatagram>,
    queued: Arc<QueuedBytes>,
    task: tokio::task::Id,
}

pub(super) struct Completion {
    key: UdpFlowKey,
    original: Bytes,
    first: Bytes,
    rest: UdpIngress,
    choice: Option<Choice>,
}

#[derive(Debug, Default)]
pub(super) struct DnsRoutes {
    choices: Choices,
    pending: HashMap<UdpFlowKey, Pending>,
    pub(super) tasks: JoinSet<Completion>,
}

impl DnsRoutes {
    /// Forgets the choices that have expired, on a housekeeping turn that
    /// runs for another reason. No timer is set for the next expiry: a choice
    /// is checked against the clock where it is taken, so one left past its
    /// time costs only its memory, within the limit on kept choices, until
    /// the loop next wakes. A resolver that takes a new port for each query
    /// never comes back for its choice, and a timer would wake an idle TUN
    /// once for every such query.
    pub(super) fn prune(&mut self, now: TokioInstant) {
        self.choices.prune(now);
    }

    /// Keeps `choice` for its tuple's next datagram within `idle`. With no
    /// timer to forget the expired ones, a full map is pruned first: the
    /// choice that makes room is then an expired one, or else the one that
    /// ends first, by where its query has moved its end and not by the end
    /// it was kept with.
    fn keep(&mut self, key: UdpFlowKey, choice: Choice, idle: Duration, limit: usize) {
        let now = TokioInstant::now();
        if self.choices.entries.len() >= limit {
            self.choices.prune(now);
        }
        self.choices.keep(key, choice, now + idle, limit);
    }

    pub(super) fn failed(&mut self, error: &JoinError) {
        self.pending.retain(|_, pending| pending.task != error.id());
    }
}

pub(super) enum Route {
    Existing,
    Ordinary(Arc<RoutingPolicyState>),
    Selected(Choice),
    Failed,
}

/// Only routes which can reach DNS and need real sniffing or an asynchronous
/// resolver require a pending queue. A concurrent datagram joins that queue
/// without consulting the policy again, even across a live policy update.
#[expect(
    clippy::too_many_arguments,
    reason = "the stack owns admission, pending routes and relay lifetimes"
)]
pub(super) async fn process(
    packet: UdpTunPacket,
    original: Bytes,
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    admission: &mut Option<admission::UdpAdmission>,
    budget: &mut FlowBudgetState,
    context: &TunRuntimeContext,
    shutdown: watch::Receiver<bool>,
    tasks: &mut JoinSet<()>,
) -> TunPacketOutcome {
    let key = UdpFlowKey::new(packet.client, packet.target);
    let route = if flows.contains_key(&key) {
        Route::Existing
    } else if let Some(pending) = budget.dns_routes.pending.get(&key) {
        if !budget.udp_queue_has_room(&pending.queued, packet.payload.len())
            || pending
                .tx
                .try_send(QueuedDatagram::new(
                    Bytes::copy_from_slice(&packet.payload),
                    Arc::clone(&pending.queued),
                ))
                .is_err()
        {
            budget.record_udp_channel_drop();
        }
        return done();
    } else if let Some(choice) = budget.dns_routes.choices.take(key, TokioInstant::now()) {
        Route::Selected(choice)
    } else {
        let router = &context.outbound_router;
        let policy = router.routing_policy_state();
        let raw = raw_target(key);
        if !router.tun_may_select_dns(&policy, context.inbound_tag.as_deref(), &raw) {
            Route::Ordinary(policy)
        } else {
            let restored = context.dns_outbound_runtime.restore_client_target(&raw);
            let sniff = crate::sniffing::should_sniff_udp(
                context.sniffing.as_ref(),
                policy.sniffed_routing.protocol,
            ) && crate::sniffing::may_sniff_udp_payload(&packet.payload);
            if matches!(restored.target.addr, RoutingTargetAddr::Ip(_)) && !sniff {
                match router.select_ip_session_node(
                    &policy,
                    &context.app_route(Some(key.client.socket_addr())),
                    &raw,
                ) {
                    Ok(node) => Route::Selected(Choice::ip(node)),
                    Err(_) => Route::Failed,
                }
            } else if budget.dns_routes.pending.len() >= dns_udp_task_limit(budget.udp_flow_limit())
            {
                // Where a loopback or the default outbound lets every tuple
                // reach DNS, each new QUIC flow waits here for its sniff. A
                // burst of them is not refused for the DNS routes' limit: the
                // tuple gets an ordinary relay, which sniffs and selects in
                // its own task and ends if that selects a DNS outbound.
                Route::Ordinary(policy)
            } else {
                let (tx, rx) = mpsc::channel::<QueuedDatagram>(UDP_BRIDGE_CHANNEL_DEPTH);
                let queued = budget.udp_queued_bytes_for_new_flow();
                let first = Bytes::copy_from_slice(&packet.payload);
                let original = if key.target.port == 443 {
                    Bytes::copy_from_slice(&original)
                } else {
                    Bytes::new()
                };
                let context = context.clone();
                let task = budget.dns_routes.tasks.spawn(async move {
                    let mut shutdown = shutdown;
                    let (sniffed, rest) = sniff_tun_udp_target(
                        &context,
                        &restored.target,
                        restored.provenance,
                        &first,
                        rx.into(),
                        &mut shutdown,
                        policy.sniffed_routing.protocol,
                    )
                    .await;
                    // A suspended platform resolver must release the pending
                    // slot and queue even if the TUN receives no more packets.
                    let choice = tokio::time::timeout(
                        dns_proxy::DNS_PROXY_TOTAL_TIMEOUT,
                        select_node(&context, &policy, key, &sniffed),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .map(|node| Choice {
                        node,
                        targets: Some(Box::new((restored.target, sniffed))),
                        activity: None,
                    });
                    Completion {
                        key,
                        original,
                        first,
                        rest,
                        choice,
                    }
                });
                budget.dns_routes.pending.insert(
                    key,
                    Pending {
                        tx,
                        queued,
                        task: task.id(),
                    },
                );
                return done();
            }
        }
    };
    dispatch(
        route, packet, original, flows, admission, budget, context, shutdown, tasks,
    )
    .await
}

pub(super) async fn select_node(
    context: &TunRuntimeContext,
    policy: &RoutingPolicyState,
    key: UdpFlowKey,
    sniffed: &TunUdpSniffedTarget,
) -> Result<OutboundNodeId, crate::CoreError> {
    let route = xray_config::RouteContext {
        protocol: sniffed.protocol.map(crate::sniffing::SniffedProtocol::name),
        ..context.app_route(Some(key.client.socket_addr()))
    };
    context
        .outbound_router
        .select_configured_node_with_resolver_in_policy(
            policy,
            &route,
            &sniffed.route_target,
            &sniffed.dial_target,
            context.dns_resolver.as_ref(),
        )
        .await
}

pub(super) async fn complete(
    completion: Completion,
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    admission: &mut Option<admission::UdpAdmission>,
    budget: &mut FlowBudgetState,
    context: &TunRuntimeContext,
    shutdown: &watch::Receiver<bool>,
    tasks: &mut JoinSet<()>,
) -> TunPacketOutcome {
    let Completion {
        key,
        mut original,
        first,
        mut rest,
        choice,
    } = completion;
    budget.dns_routes.pending.remove(&key);
    let mut packets = VecDeque::from([first]);
    rest.drain_ready(|payload| packets.push_back(payload));
    let mut route = choice.map_or(Route::Failed, Route::Selected);
    while let Some(payload) = packets.pop_front() {
        let packet = UdpTunPacket {
            client: key.client.into_endpoint(),
            target: key.target.into_endpoint(),
            payload,
        };
        if matches!(
            dispatch(
                route,
                packet,
                std::mem::take(&mut original),
                flows,
                admission,
                budget,
                context,
                shutdown.clone(),
                tasks
            )
            .await,
            TunPacketOutcome::QueueClosed
        ) {
            return TunPacketOutcome::QueueClosed;
        }
        if packets.is_empty() {
            break;
        }
        route = if flows.contains_key(&key) {
            Route::Existing
        } else {
            budget
                .dns_routes
                .choices
                .take(key, TokioInstant::now())
                .map_or(Route::Failed, Route::Selected)
        };
    }
    done()
}

fn done() -> TunPacketOutcome {
    TunPacketOutcome::Continue {
        tcp_stack_dirty: false,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "a routed packet may start a relay or an independent DNS query"
)]
async fn dispatch(
    route: Route,
    packet: UdpTunPacket,
    original: Bytes,
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    admission: &mut Option<admission::UdpAdmission>,
    budget: &mut FlowBudgetState,
    context: &TunRuntimeContext,
    shutdown: watch::Receiver<bool>,
    tasks: &mut JoinSet<()>,
) -> TunPacketOutcome {
    let key = UdpFlowKey::new(packet.client, packet.target);
    let router = &context.outbound_router;
    let mut idle = UDP_IDLE_TIMEOUT;
    let selected = match &route {
        Route::Selected(choice)
            if router
                .graph()
                .node(choice.node)
                .is_some_and(|node| node.kind() == OutboundNodeKind::Dns) =>
        {
            router.factory().cached_dns_outbound(choice.node).map(Some)
        }
        _ => Ok(None),
    };
    let is_dns = matches!(selected, Ok(Some(_)));
    let cacheable = selected.is_ok();
    let action = match selected {
        Ok(Some(handler)) => {
            idle = idle.min(handler.conn_idle_timeout());
            dns_proxy::udp_action(&context.dns_mode, &packet, Some(handler))
        }
        Ok(None) if !matches!(route, Route::Failed) => {
            if context.dns_mode.handles_endpoint(packet.target) {
                dns_proxy::udp_action(&context.dns_mode, &packet, None)
            } else {
                DnsUdpAction::Pass
            }
        }
        _ => {
            context.tun.record_udp_open_error();
            dns_proxy::dns_error_reply_packet(&packet, DNS_RCODE_SERVFAIL)
                .map(DnsUdpAction::Reply)
                .unwrap_or(DnsUdpAction::Drop)
        }
    };
    if matches!(action, DnsUdpAction::Pass) {
        handle_udp_packet(
            route, packet, original, flows, budget, context, shutdown, tasks,
        );
        if let Some(state) = admission.as_mut() {
            state.bind(key, flows);
        }
        return done();
    }
    let mut query = None;
    if let Route::Selected(mut choice) = route {
        if is_dns {
            let target = choice.dial_target(key);
            let leaf = router
                .graph()
                .node(choice.node)
                .expect("routed outbound node");
            let lease = context.connection_registry.register(
                context.inbound_tag.clone(),
                leaf.tag().map(str::to_owned),
                target.clone(),
            );
            lease.mark_active();
            lease.traffic().record_uplink(packet.payload.len() as u64);
            let activity = matches!(action, DnsUdpAction::Outbound { .. }).then(|| {
                Arc::clone(choice.activity.get_or_insert_with(|| {
                    Arc::new(QueryActivity(Mutex::new(Some(TokioInstant::now() + idle))))
                }))
            });
            query = Some((target, lease, activity));
        }
        if cacheable {
            budget
                .dns_routes
                .keep(key, choice, idle, budget.udp_flow_limit());
        }
    }
    let reply = match action {
        DnsUdpAction::Drop => None,
        DnsUdpAction::Pass => unreachable!(),
        DnsUdpAction::Reply(reply) => Some(reply),
        DnsUdpAction::Proxy(_) | DnsUdpAction::Outbound { .. } => {
            if let Some((dns, global)) = try_acquire_dns_udp_task_permits(
                &context.dns_udp_task_permits,
                &context.udp_task_permits,
            ) {
                let packet = packet.detached();
                let context = context.clone();
                match action {
                    DnsUdpAction::Proxy(plan) => tasks.spawn(dns_proxy::bridge_udp_query(
                        plan, packet, context, shutdown, global, dns,
                    )),
                    DnsUdpAction::Outbound { outbound, decision } => {
                        let (target, lease, activity) = query.take().expect("routed DNS query");
                        let activity = activity.expect("asynchronous DNS query");
                        tasks.spawn(async move {
                            let mut close = lease.close_receiver();
                            let exchange = dns_proxy::bridge_dns_outbound_udp_query(
                                outbound, decision, target, lease.traffic(), packet, context,
                                shutdown, global, dns,
                            );
                            tokio::select! {
                                biased;
                                () = wait_for_connection_close(&mut close) => activity.complete(None),
                                () = exchange => activity.complete(Some(TokioInstant::now() + idle)),
                            }
                        })
                    }
                    _ => unreachable!(),
                };
                None
            } else {
                budget.record_udp_budget_drop();
                dns_proxy::dns_error_reply_packet(&packet, DNS_RCODE_SERVFAIL)
            }
        }
    };
    if let Some(reply) = reply {
        if let Some((_, lease, _)) = query {
            let len = dns_proxy::dns_udp_path_payload_cap(reply.len(), packet.target);
            lease.traffic().record_downlink(len as u64);
        }
        if matches!(
            context.tun.push_outbound(reply).await,
            Err(TunError::QueueClosed)
        ) {
            return TunPacketOutcome::QueueClosed;
        }
    }
    done()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_choices_bound_refresh_and_expire_independently_of_packets() {
        let config = xray_config::parse_xray_json(r#"{"outbounds":[{"protocol":"dns"}]}"#)
            .unwrap()
            .config;
        let router = OutboundRouter::new(Arc::new(config));
        let node = router.graph().default_node().unwrap();
        let tuple = |port| {
            UdpFlowKey::new(
                IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), port),
                IpEndpoint::new(IpAddress::v4(198, 18, 0, 1), 53),
            )
        };
        let mut choices = Choices::default();
        let now = TokioInstant::now();
        let first = now + Duration::from_secs(1);
        let second = now + Duration::from_secs(2);
        let last = now + Duration::from_secs(3);
        choices.keep(tuple(1), Choice::ip(node), first, 2);
        choices.keep(tuple(2), Choice::ip(node), second, 2);
        let refreshed = choices.take(tuple(1), now).unwrap();
        choices.keep(tuple(1), refreshed, last, 2);
        assert_eq!(choices.prune(first), Some(second));
        choices.keep(tuple(3), Choice::ip(node), last, 2);
        assert!(choices.take(tuple(2), first).is_none());
        assert_eq!(choices.entries.len(), 2);
        assert_eq!(choices.expiry.len(), 2);
        assert_eq!(choices.prune(second), Some(last));
        assert_eq!(choices.prune(last), None);
        assert!(choices.entries.is_empty());

        let mut live = Choice::ip(node);
        let activity = Arc::new(QueryActivity(Mutex::new(Some(first))));
        live.activity = Some(Arc::clone(&activity));
        choices.keep(tuple(4), live, first, 2);
        activity.complete(Some(last));
        assert_eq!(choices.prune(second), Some(last));
        activity.complete(None);
        activity.complete(Some(last));
        assert!(choices.take(tuple(4), first).is_none());
        choices.keep(tuple(4), Choice::ip(node), last, 2);
        assert!(choices.take(tuple(4), last).is_none());
        assert!(choices.expiry.is_empty());
    }

    /// A query still in flight moves its choice's end past the one the
    /// choice was kept with. With no timer to forget expired choices, a full
    /// map must still give up an expired one before that live one.
    #[tokio::test(start_paused = true)]
    async fn full_map_gives_up_an_expired_choice_before_a_live_one() {
        let config = xray_config::parse_xray_json(r#"{"outbounds":[{"protocol":"dns"}]}"#)
            .unwrap()
            .config;
        let router = OutboundRouter::new(Arc::new(config));
        let node = router.graph().default_node().unwrap();
        let tuple = |port| {
            UdpFlowKey::new(
                IpEndpoint::new(IpAddress::v4(10, 0, 0, 2), port),
                IpEndpoint::new(IpAddress::v4(198, 18, 0, 1), 53),
            )
        };
        let idle = Duration::from_secs(60);
        let mut routes = DnsRoutes::default();
        let start = TokioInstant::now();

        // Kept first, so the map lists it as the first to end, and its query
        // then runs two seconds longer.
        let mut live = Choice::ip(node);
        let activity = Arc::new(QueryActivity(Mutex::new(Some(start + idle))));
        live.activity = Some(Arc::clone(&activity));
        routes.keep(tuple(1), live, idle, 2);
        tokio::time::advance(Duration::from_secs(1)).await;
        routes.keep(tuple(2), Choice::ip(node), idle, 2);
        activity.complete(Some(start + idle + Duration::from_secs(2)));

        // The second has ended and the first has not.
        tokio::time::advance(idle + Duration::from_millis(500)).await;
        routes.keep(tuple(3), Choice::ip(node), idle, 2);
        let now = TokioInstant::now();
        assert!(routes.choices.take(tuple(2), now).is_none());
        assert!(routes.choices.take(tuple(1), now).is_some());
        assert!(routes.choices.take(tuple(3), now).is_some());
    }

    /// A loopback beside a DNS outbound lets every tuple reach DNS, so each
    /// new QUIC flow is a pending route while its ClientHello is sniffed. A
    /// burst past the limit on those must not cost the flows their relays.
    #[tokio::test(start_paused = true)]
    async fn burst_past_the_pending_routes_opens_ordinary_relays() {
        let config = xray_config::parse_xray_json(
            r#"{
            "inbounds":[{"tag":"tun-in","protocol":"tun",
                "sniffing":{"enabled":true,"destOverride":["quic"],"routeOnly":true}}],
            "outbounds":[
                {"tag":"block","protocol":"blackhole"},
                {"tag":"lb","protocol":"loopback","settings":{"inboundTag":"again"}},
                {"tag":"dns-out","protocol":"dns"}
            ],
            "routing":{"rules":[
                {"inboundTag":["tun-in"],"outboundTag":"lb"},
                {"inboundTag":["again"],"port":53,"outboundTag":"dns-out"}
            ]}
        }"#,
        )
        .unwrap()
        .config;
        let mut core = crate::Core::with_tun_runtime_options(
            config,
            TunRuntimeOptions::with_profile(TunRuntimeProfile::LowMemory),
        )
        .unwrap();
        core.start().await.unwrap();
        let pending = dns_udp_task_limit(LOW_MEMORY_FLOW_BUDGET_POLICY.udp.max_active_flows);
        assert_eq!(pending, 32);

        // The first of the two datagrams of one ClientHello: its sniff waits
        // for the second, which never comes.
        let initial: Vec<u8> =
            include_str!("../../../../tests/fixtures/quic/xray-chrome-parrot-client-initials.hex")
                .lines()
                .next()
                .map(|line| {
                    (0..line.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
                        .collect()
                })
                .unwrap();
        let send = |client_port: u16, port: u16| {
            let packet = build_ipv4_udp_packet(
                Ipv4Addr::new(10, 10, 0, 2),
                client_port,
                Ipv4Addr::new(192, 0, 2, 10),
                port,
                &initial,
            )
            .unwrap();
            let tun = core.tun();
            async move {
                tun.push_inbound(packet).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        for tuple in 0..pending as u16 {
            send(50_000 + tuple, 443).await;
        }
        assert_eq!(core.tun().stats().await.active_udp_flows, 0);

        // Past the limit: one tuple the rules send to the DNS outbound, which
        // a relay cannot serve, and one they send to an ordinary outbound.
        send(51_000, 53).await;
        send(51_001, 443).await;
        let stats = core.tun().stats().await;
        assert_eq!(
            stats.udp_budget_drops, 0,
            "a flow was refused for the limit"
        );
        assert_eq!(stats.active_udp_flows, 2);

        // Every sniff gives up. The relay that selected the DNS outbound ends
        // and all the other tuples have theirs.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let stats = core.tun().stats().await;
        assert_eq!(stats.udp_open_errors, 1);
        assert_eq!(stats.active_udp_flows, pending as u64 + 1);
        assert_eq!(stats.udp_budget_drops, 0);
        core.stop().await.unwrap();
    }
}
