//! DNS routing happens before an ordinary UDP flow takes a slot. The stack
//! keeps a bounded routing decision for each active DNS tuple. Connections,
//! task permits and packet buffers belong only to work still in progress.

use std::collections::BTreeSet;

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

#[derive(Debug, Default)]
struct Choices {
    entries: HashMap<UdpFlowKey, (TokioInstant, Choice)>,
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
    pub(super) fn prune(&mut self, now: TokioInstant) -> Option<TokioInstant> {
        self.choices.prune(now)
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
                budget.record_udp_budget_drop();
                Route::Failed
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
            budget.dns_routes.choices.keep(
                key,
                choice,
                TokioInstant::now() + idle,
                budget.udp_flow_limit(),
            );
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
}
