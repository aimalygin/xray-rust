use super::*;

#[expect(
    clippy::too_many_arguments,
    reason = "TUN flow owns stack identity, routing, queues and shutdown"
)]
pub(super) async fn bridge(
    key: UdpFlowKey,
    generation: u64,
    target: Target,
    outbound: UdpOutbound,
    node: OutboundNodeId,
    context: TunRuntimeContext,
    from_stack: UdpIngress,
    mut shutdown: watch::Receiver<bool>,
    first_payload: Bytes,
    connection: ConnectionLease,
    mut connection_close: watch::Receiver<bool>,
) {
    // A full-cone flow shares its client port's session on this outbound,
    // or opens it.
    let cone_node = udp_session_cone_node(outbound.full_cone(&target), key, &target, node);
    let (first_payload, from_stack, connection) = if cone_node != 0 {
        let led = Box::pin(lead_or_join_udp_leg(
            &context,
            key,
            generation,
            cone_node,
            &target,
            crate::debug_log::udp_outbound_label(&outbound),
            first_payload,
            from_stack,
            connection,
        ))
        .await;
        match led {
            Some(led) => led,
            None => return,
        }
    } else {
        (first_payload, from_stack, connection)
    };
    let traffic = connection.traffic();
    {
        let flow = async {
            let session = crate::outbound::datagram::open_within_handshake(
                &context.config,
                &outbound,
                &target,
                context.dns_resolver.as_ref(),
                context.bootstrap_dns_resolver(),
                &context.transport_dialer,
                udp_flow_global_id(key, cone_node, cone_node != 0),
            )
            .await
            .inspect_err(|error| {
                context.tun.record_udp_open_error();
                context.outbound_router.report_open_error(node, error);
                crate::debug_log::log_udp_open_error(
                    &context.runtime_logger,
                    &target,
                    crate::debug_log::udp_outbound_label(&outbound),
                    error,
                );
            })?;
            connection.mark_active();
            context.tun.record_udp_remote_open(target.port == 443);
            crate::debug_log::log_access_accepted(
                &context.runtime_logger,
                "tun",
                &target,
                crate::debug_log::udp_outbound_label(&outbound),
            );
            crate::outbound::datagram::relay_udp(
                &session,
                &target,
                from_stack,
                first_payload,
                &traffic,
                UDP_IDLE_TIMEOUT,
                Some(&context.tun),
                cone_node != 0,
                |joined, payload: Bytes, max_payload| {
                    let context = &context;
                    let key = joined_flow_key(key, joined);
                    async move {
                        reject_oversize_udp_datagram(context, key, &payload, max_payload).await;
                    }
                },
                |several, source, payload| {
                    let stack = &context.stack_tx;
                    // A flow that is no full-cone leg, to a name or on a
                    // session for one destination, answers every reply as
                    // its destination, as it always did. On a leg, a reply
                    // that may name a peer the app knows by a fake address
                    // is dropped.
                    let source = if cone_node == 0 {
                        Some(udp_flow_reply_source(key, Some(&source), false))
                    } else {
                        udp_leg_reply_source(key, Some(&source), several)
                    };
                    let event = source.map(|source| StackEvent::UdpDatagram {
                        client: key.client.into_endpoint(),
                        source,
                        payload,
                    });
                    async move {
                        let Some(event) = event else {
                            return Ok(());
                        };
                        stack
                            .send(event)
                            .await
                            .map_err(|_| std::io::Error::other("TUN stack closed"))
                    }
                },
            )
            .await
        };
        if !*shutdown.borrow() && !*connection_close.borrow() {
            tokio::select! {
                biased;
                () = wait_for_connection_close(&mut connection_close) => {},
                _ = shutdown.changed() => {},
                result = flow => {
                    let _ = result;
                },
            }
        }
    }
    let _ = context
        .stack_tx
        .send(StackEvent::UdpClosed { key, generation })
        .await;
    connection.finish();
}
