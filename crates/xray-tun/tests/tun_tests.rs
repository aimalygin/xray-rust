use bytes::Bytes;
use xray_tun::{
    TunConfig, TunEndpoint, TunError, TunStats, TunTcpBufferState, TunTcpFlowSummaryEvent,
    TunTcpOpenErrorEvent, TunTcpRemoteWriteSlowEvent, TunTcpSlowFlowEvent, TunTcpSlowFlowKind,
    TunUdpQuicBlockedEvent, TunUdpResponseGapEvent, TunUdpSlowFlowEvent,
};

#[tokio::test]
async fn tun_endpoint_moves_packets_in_both_directions() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 2,
    });

    tun.push_inbound(Bytes::from_static(&[0x45, 0, 0, 20]))
        .await
        .unwrap();
    assert_eq!(
        tun.poll_inbound().await.unwrap(),
        Bytes::from_static(&[0x45, 0, 0, 20])
    );

    tun.push_outbound(Bytes::from_static(&[0x60, 0, 0, 0]))
        .await
        .unwrap();
    assert_eq!(
        tun.poll_outbound().await.unwrap(),
        Bytes::from_static(&[0x60, 0, 0, 0])
    );
}

#[tokio::test]
async fn poll_outbound_batch_drains_up_to_limit() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 8,
    });
    for byte in 0..5u8 {
        tun.push_outbound(Bytes::from(vec![byte; 4])).await.unwrap();
    }

    let batch = tun.poll_outbound_batch(3).await.unwrap();
    assert_eq!(batch.len(), 3);
    assert_eq!(batch[0][0], 0);
    assert_eq!(batch[2][0], 2);

    let rest = tun.poll_outbound_batch(8).await.unwrap();
    assert_eq!(rest.len(), 2);
}

#[tokio::test]
async fn poll_outbound_batch_waits_for_first_packet() {
    let tun = std::sync::Arc::new(TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 8,
    }));
    let pusher = std::sync::Arc::clone(&tun);
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        pusher
            .push_outbound(Bytes::from_static(b"late"))
            .await
            .unwrap();
    });

    let batch = tun.poll_outbound_batch(4).await.unwrap();
    assert_eq!(batch.len(), 1);
    assert_eq!(&batch[0][..], b"late");
}

#[tokio::test]
async fn try_poll_outbound_does_not_wait_for_a_concurrent_blocking_poll() {
    let tun = std::sync::Arc::new(TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 8,
    }));
    let waiting_tun = std::sync::Arc::clone(&tun);
    let waiter = tokio::spawn(async move { waiting_tun.poll_outbound_batch(1).await });

    // Let the spawned poll acquire the receiver and wait for its first packet.
    tokio::task::yield_now().await;

    let immediate = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        tun.try_poll_outbound(),
    )
    .await
    .expect("try_poll_outbound must never wait for the receiver lock")
    .expect("queue remains open");
    assert_eq!(immediate, None);

    let retained = Bytes::from_static(b"retained");
    tun.push_outbound(retained.clone())
        .await
        .expect("queue remains open");
    let batch = tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .expect("blocking poll should receive the retained packet")
        .expect("blocking poll task should not panic")
        .expect("queue remains open");
    assert_eq!(batch, vec![retained]);
}

#[tokio::test]
async fn poll_outbound_batch_reports_queue_closed() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 8,
    });
    tun.close();
    assert_eq!(tun.poll_outbound_batch(4).await, Err(TunError::QueueClosed));
}

#[test]
fn tun_endpoint_reports_configured_mtu() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1400,
        queue_depth: 8,
    });
    assert_eq!(tun.mtu(), 1400);
}

#[tokio::test]
async fn tun_endpoint_rejects_oversized_packet() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 4,
        queue_depth: 1,
    });

    let err = tun
        .push_inbound(Bytes::from_static(&[1, 2, 3, 4, 5]))
        .await
        .unwrap_err();
    assert_eq!(err, TunError::PacketTooLarge { len: 5, mtu: 4 });
}

#[tokio::test]
async fn tun_endpoint_treats_zero_queue_depth_as_one() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 0,
    });

    tun.push_inbound(Bytes::from_static(&[0x45])).await.unwrap();
    assert_eq!(
        tun.poll_inbound().await.unwrap(),
        Bytes::from_static(&[0x45])
    );
    assert_eq!(tun.stats().await.inbound_queue_depth, 1);
    assert_eq!(tun.stats().await.outbound_queue_depth, 1);
}

#[tokio::test]
async fn tun_endpoint_supports_split_queue_depths_and_tracks_peak_occupancy() {
    let tun = TunEndpoint::new_with_queue_depths(
        TunConfig {
            mtu: 1500,
            queue_depth: 1,
        },
        1,
        3,
    );

    tun.push_inbound(Bytes::from_static(&[1])).await.unwrap();
    tun.push_outbound(Bytes::from_static(&[2])).await.unwrap();
    tun.push_outbound(Bytes::from_static(&[3])).await.unwrap();

    let stats = tun.stats().await;
    assert_eq!(stats.inbound_queue_depth, 1);
    assert_eq!(stats.outbound_queue_depth, 3);
    assert_eq!(stats.inbound_queue_max_packets, 1);
    assert_eq!(stats.outbound_queue_max_packets, 2);
}

#[tokio::test]
async fn tun_endpoint_rejects_packets_when_queue_is_full() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.push_inbound(Bytes::from_static(&[1])).await.unwrap();
    let err = tun
        .push_inbound(Bytes::from_static(&[2]))
        .await
        .unwrap_err();

    assert_eq!(err, TunError::QueueFull);
}

#[tokio::test]
async fn tun_endpoint_try_poll_returns_none_when_queue_is_empty() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    assert_eq!(tun.try_poll_outbound().await.unwrap(), None);
}

#[tokio::test]
async fn tun_endpoint_try_poll_returns_queued_packet() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.push_outbound(Bytes::from_static(&[1, 2, 3]))
        .await
        .unwrap();

    assert_eq!(
        tun.try_poll_outbound().await.unwrap(),
        Some(Bytes::from_static(&[1, 2, 3]))
    );
}

#[tokio::test]
async fn tun_endpoint_stats_track_accepted_and_dropped_packets() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 2,
        queue_depth: 1,
    });

    tun.push_inbound(Bytes::from_static(&[1])).await.unwrap();
    tun.push_outbound(Bytes::from_static(&[2])).await.unwrap();
    let oversized = tun.push_inbound(Bytes::from_static(&[1, 2, 3])).await;
    let full = tun.push_inbound(Bytes::from_static(&[3])).await;

    assert_eq!(
        oversized.unwrap_err(),
        TunError::PacketTooLarge { len: 3, mtu: 2 }
    );
    assert_eq!(full.unwrap_err(), TunError::QueueFull);
    assert_eq!(
        tun.stats().await,
        TunStats {
            inbound_packets: 1,
            outbound_packets: 1,
            dropped_packets: 2,
            inbound_dropped_packets: 2,
            outbound_dropped_packets: 0,
            inbound_queue_depth: 1,
            outbound_queue_depth: 1,
            inbound_queue_max_packets: 1,
            outbound_queue_max_packets: 1,
            ..TunStats::default()
        }
    );
}

#[tokio::test]
async fn tun_endpoint_stats_track_outbound_dropped_packets() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 2,
        queue_depth: 1,
    });

    tun.push_outbound(Bytes::from_static(&[1])).await.unwrap();
    let oversized = tun.push_outbound(Bytes::from_static(&[1, 2, 3])).await;
    let full = tun.push_outbound(Bytes::from_static(&[2])).await;

    assert_eq!(
        oversized.unwrap_err(),
        TunError::PacketTooLarge { len: 3, mtu: 2 }
    );
    assert_eq!(full.unwrap_err(), TunError::QueueFull);
    assert_eq!(
        tun.stats().await,
        TunStats {
            inbound_packets: 0,
            outbound_packets: 1,
            dropped_packets: 2,
            inbound_dropped_packets: 0,
            outbound_dropped_packets: 2,
            inbound_queue_depth: 1,
            outbound_queue_depth: 1,
            inbound_queue_max_packets: 0,
            outbound_queue_max_packets: 1,
            ..TunStats::default()
        }
    );
}

#[tokio::test]
async fn tun_endpoint_stats_track_tcp_bridge_counters() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.record_tcp_stack_to_remote(120);
    tun.record_tcp_remote_written(100);
    tun.record_tcp_remote_read(80);
    tun.record_tcp_stack_to_remote_backpressure();
    tun.record_tcp_remote_to_stack_backpressure();
    tun.record_tcp_remote_write_batch(3, 96);
    tun.record_tcp_remote_write_batch(5, 160);
    tun.record_tcp_remote_write_wait(12);
    tun.record_tcp_remote_write_wait(30);
    tun.record_tcp_remote_flush_wait(7);
    tun.record_tcp_remote_flush_wait(11);
    tun.record_tcp_buffer_state(TunTcpBufferState {
        remote_bytes: 4096,
        remote_flows: 3,
        remote_max_bytes: 2048,
        upload_bytes: 8192,
        upload_max_bytes: 8192,
        total_bytes: 12_288,
        per_flow_limit_bytes: 2 * 1024 * 1024,
        hard_limit_bytes: 40 * 1024 * 1024,
        pressure_active: false,
    });
    tun.record_tcp_buffer_state(TunTcpBufferState {
        remote_bytes: 1024,
        remote_flows: 1,
        remote_max_bytes: 512,
        upload_bytes: 2048,
        upload_max_bytes: 8192,
        total_bytes: 3072,
        per_flow_limit_bytes: 1024 * 1024,
        hard_limit_bytes: 40 * 1024 * 1024,
        pressure_active: true,
    });
    tun.record_tcp_remote_write_error();
    tun.record_tcp_remote_closed();
    tun.record_tcp_remote_read_error();
    tun.record_tcp_open_error();
    tun.record_tcp_open_timing(120, false);
    tun.record_tcp_open_timing(80, true);
    tun.record_tcp_first_byte_timing(300, false);
    tun.record_tcp_first_byte_timing(250, true);
    tun.record_tun_fd_write_batch(3);
    tun.record_tun_fd_write_batch(7);

    assert_eq!(
        tun.stats().await,
        TunStats {
            inbound_packets: 0,
            outbound_packets: 0,
            dropped_packets: 0,
            inbound_dropped_packets: 0,
            outbound_dropped_packets: 0,
            tcp_stack_to_remote_bytes: 120,
            tcp_remote_written_bytes: 100,
            tcp_remote_read_bytes: 80,
            tcp_backpressure_events: 2,
            tcp_stack_to_remote_backpressure_events: 1,
            tcp_remote_to_stack_backpressure_events: 1,
            tcp_remote_write_batches: 2,
            tcp_remote_write_batch_messages: 8,
            tcp_remote_write_batch_max_messages: 5,
            tcp_remote_write_batch_max_bytes: 160,
            tcp_remote_write_wait_events: 2,
            tcp_remote_write_wait_ms_total: 42,
            tcp_remote_write_wait_ms_max: 30,
            tcp_remote_flush_wait_events: 2,
            tcp_remote_flush_wait_ms_total: 18,
            tcp_remote_flush_wait_ms_max: 11,
            tcp_pending_remote_bytes: 1024,
            tcp_pending_remote_flows: 1,
            tcp_pending_remote_max_bytes: 512,
            tcp_pending_upload_bytes: 2048,
            tcp_pending_upload_max_bytes: 8192,
            tcp_pending_total_bytes: 3072,
            tcp_remote_buffer_limit_bytes: 1024 * 1024,
            tcp_buffer_hard_limit_bytes: 40 * 1024 * 1024,
            tcp_remote_buffer_pressure_active: true,
            tcp_remote_write_errors: 1,
            tcp_remote_closed_events: 1,
            tcp_remote_read_errors: 1,
            tcp_open_errors: 1,
            tcp_open_events: 2,
            tcp_open_duration_ms_total: 200,
            tcp_open_duration_ms_max: 120,
            tcp_first_byte_events: 2,
            tcp_first_byte_duration_ms_total: 550,
            tcp_first_byte_duration_ms_max: 300,
            tcp443_open_events: 1,
            tcp443_open_duration_ms_total: 80,
            tcp443_open_duration_ms_max: 80,
            tcp443_first_byte_events: 1,
            tcp443_first_byte_duration_ms_total: 250,
            tcp443_first_byte_duration_ms_max: 250,
            inbound_queue_depth: 1,
            outbound_queue_depth: 1,
            tun_fd_write_batches: 2,
            tun_fd_write_batch_packets: 10,
            tun_fd_write_batch_max_packets: 7,
            ..TunStats::default()
        }
    );
}

#[tokio::test]
async fn tun_endpoint_buffers_tcp_slow_flow_events_in_fifo_order() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.record_tcp_slow_flow_event(TunTcpSlowFlowEvent {
        kind: TunTcpSlowFlowKind::Open,
        target: "192.0.2.34:443".to_owned(),
        open_duration_ms: 1_200,
        first_byte_duration_ms: 0,
    });
    tun.record_tcp_slow_flow_event(TunTcpSlowFlowEvent {
        kind: TunTcpSlowFlowKind::FirstByte,
        target: "speedtest.example:443".to_owned(),
        open_duration_ms: 450,
        first_byte_duration_ms: 1_800,
    });

    assert_eq!(
        tun.poll_tcp_slow_flow_event(),
        Some(TunTcpSlowFlowEvent {
            kind: TunTcpSlowFlowKind::Open,
            target: "192.0.2.34:443".to_owned(),
            open_duration_ms: 1_200,
            first_byte_duration_ms: 0,
        })
    );
    assert_eq!(
        tun.poll_tcp_slow_flow_event(),
        Some(TunTcpSlowFlowEvent {
            kind: TunTcpSlowFlowKind::FirstByte,
            target: "speedtest.example:443".to_owned(),
            open_duration_ms: 450,
            first_byte_duration_ms: 1_800,
        })
    );
    assert_eq!(tun.poll_tcp_slow_flow_event(), None);
}

#[tokio::test]
async fn tun_endpoint_buffers_tcp_remote_write_slow_events_in_fifo_order() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.record_tcp_remote_write_slow_event(TunTcpRemoteWriteSlowEvent {
        target: "speedtest.example:443".to_owned(),
        outbound_tag: Some("proxy".to_owned()),
        duration_ms: 2_400,
        bytes: 2 * 1024 * 1024,
        messages: 257,
    });
    tun.record_tcp_remote_write_slow_event(TunTcpRemoteWriteSlowEvent {
        target: "cdn.example:443".to_owned(),
        outbound_tag: None,
        duration_ms: 750,
        bytes: 65_536,
        messages: 4,
    });

    assert_eq!(
        tun.poll_tcp_remote_write_slow_event(),
        Some(TunTcpRemoteWriteSlowEvent {
            target: "speedtest.example:443".to_owned(),
            outbound_tag: Some("proxy".to_owned()),
            duration_ms: 2_400,
            bytes: 2 * 1024 * 1024,
            messages: 257,
        })
    );
    assert_eq!(
        tun.poll_tcp_remote_write_slow_event(),
        Some(TunTcpRemoteWriteSlowEvent {
            target: "cdn.example:443".to_owned(),
            outbound_tag: None,
            duration_ms: 750,
            bytes: 65_536,
            messages: 4,
        })
    );
    assert_eq!(tun.poll_tcp_remote_write_slow_event(), None);
}

#[tokio::test]
async fn tun_endpoint_buffers_tcp_open_error_events_in_fifo_order() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.record_tcp_open_error_event(TunTcpOpenErrorEvent {
        target: "youtube.example:443".to_owned(),
        outbound_tag: Some("proxy".to_owned()),
        error: "tcp connect failed: Network is unreachable".to_owned(),
        category: "unreachable",
    });
    tun.record_tcp_open_error_event(TunTcpOpenErrorEvent {
        target: "203.0.113.10:32134".to_owned(),
        outbound_tag: None,
        error: "socket protect callback returned false".to_owned(),
        category: "protect",
    });

    assert_eq!(
        tun.poll_tcp_open_error_event(),
        Some(TunTcpOpenErrorEvent {
            target: "youtube.example:443".to_owned(),
            outbound_tag: Some("proxy".to_owned()),
            error: "tcp connect failed: Network is unreachable".to_owned(),
            category: "unreachable",
        })
    );
    assert_eq!(
        tun.poll_tcp_open_error_event(),
        Some(TunTcpOpenErrorEvent {
            target: "203.0.113.10:32134".to_owned(),
            outbound_tag: None,
            error: "socket protect callback returned false".to_owned(),
            category: "protect",
        })
    );
    assert_eq!(tun.poll_tcp_open_error_event(), None);
}

#[tokio::test]
async fn tun_endpoint_buffers_udp_slow_flow_events_in_fifo_order() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.record_udp_slow_flow_event(TunUdpSlowFlowEvent {
        target: "speedtest.example:443".to_owned(),
        first_response_duration_ms: 1_200,
        written_bytes: 1_350,
        read_bytes: 1_180,
    });
    tun.record_udp_slow_flow_event(TunUdpSlowFlowEvent {
        target: "cdn.example:443".to_owned(),
        first_response_duration_ms: 2_400,
        written_bytes: 2_700,
        read_bytes: 1_420,
    });

    assert_eq!(
        tun.poll_udp_slow_flow_event(),
        Some(TunUdpSlowFlowEvent {
            target: "speedtest.example:443".to_owned(),
            first_response_duration_ms: 1_200,
            written_bytes: 1_350,
            read_bytes: 1_180,
        })
    );
    assert_eq!(
        tun.poll_udp_slow_flow_event(),
        Some(TunUdpSlowFlowEvent {
            target: "cdn.example:443".to_owned(),
            first_response_duration_ms: 2_400,
            written_bytes: 2_700,
            read_bytes: 1_420,
        })
    );
    assert_eq!(tun.poll_udp_slow_flow_event(), None);
}

#[tokio::test]
async fn tun_endpoint_buffers_udp_response_gap_events_in_fifo_order() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.record_udp_response_gap_event(TunUdpResponseGapEvent {
        target: "speedtest.example:443".to_owned(),
        response_gap_duration_ms: 1_500,
        written_bytes: 2_400,
        read_bytes: 1_180,
    });
    tun.record_udp_response_gap_event(TunUdpResponseGapEvent {
        target: "cdn.example:443".to_owned(),
        response_gap_duration_ms: 3_100,
        written_bytes: 4_800,
        read_bytes: 1_420,
    });

    assert_eq!(
        tun.poll_udp_response_gap_event(),
        Some(TunUdpResponseGapEvent {
            target: "speedtest.example:443".to_owned(),
            response_gap_duration_ms: 1_500,
            written_bytes: 2_400,
            read_bytes: 1_180,
        })
    );
    assert_eq!(
        tun.poll_udp_response_gap_event(),
        Some(TunUdpResponseGapEvent {
            target: "cdn.example:443".to_owned(),
            response_gap_duration_ms: 3_100,
            written_bytes: 4_800,
            read_bytes: 1_420,
        })
    );
    assert_eq!(tun.poll_udp_response_gap_event(), None);
}

#[tokio::test]
async fn tun_endpoint_buffers_udp_quic_blocked_events_in_fifo_order() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.record_udp_quic_blocked_event(TunUdpQuicBlockedEvent {
        target: "192.0.2.1:443".to_owned(),
        bytes: 1_200,
    });
    tun.record_udp_quic_blocked_event(TunUdpQuicBlockedEvent {
        target: "speedtest.example:443".to_owned(),
        bytes: 482,
    });

    assert_eq!(
        tun.poll_udp_quic_blocked_event(),
        Some(TunUdpQuicBlockedEvent {
            target: "192.0.2.1:443".to_owned(),
            bytes: 1_200,
        })
    );
    assert_eq!(
        tun.poll_udp_quic_blocked_event(),
        Some(TunUdpQuicBlockedEvent {
            target: "speedtest.example:443".to_owned(),
            bytes: 482,
        })
    );
    assert_eq!(tun.poll_udp_quic_blocked_event(), None);
}

#[tokio::test]
async fn tun_endpoint_buffers_tcp_flow_summary_events_in_fifo_order() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.record_tcp_flow_summary_event(TunTcpFlowSummaryEvent {
        target: "speedtest.example:443".to_owned(),
        outbound_tag: Some("proxy".to_owned()),
        closed: false,
        duration_ms: 1_250,
        open_duration_ms: 320,
        first_byte_duration_ms: 520,
        remote_read_bytes: 1_048_576,
        ms_to_64kib: 340,
        ms_to_128kib: 420,
        ms_to_256kib: 610,
        ms_to_512kib: 610,
        ms_to_1mib: 1_250,
    });
    tun.record_tcp_flow_summary_event(TunTcpFlowSummaryEvent {
        target: "cdn.example:443".to_owned(),
        outbound_tag: None,
        closed: true,
        duration_ms: 3_288,
        open_duration_ms: 330,
        first_byte_duration_ms: 650,
        remote_read_bytes: 786_432,
        ms_to_64kib: 800,
        ms_to_128kib: 1_100,
        ms_to_256kib: 1_450,
        ms_to_512kib: 1_900,
        ms_to_1mib: 0,
    });

    assert_eq!(
        tun.poll_tcp_flow_summary_event(),
        Some(TunTcpFlowSummaryEvent {
            target: "speedtest.example:443".to_owned(),
            outbound_tag: Some("proxy".to_owned()),
            closed: false,
            duration_ms: 1_250,
            open_duration_ms: 320,
            first_byte_duration_ms: 520,
            remote_read_bytes: 1_048_576,
            ms_to_64kib: 340,
            ms_to_128kib: 420,
            ms_to_256kib: 610,
            ms_to_512kib: 610,
            ms_to_1mib: 1_250,
        })
    );
    assert_eq!(
        tun.poll_tcp_flow_summary_event(),
        Some(TunTcpFlowSummaryEvent {
            target: "cdn.example:443".to_owned(),
            outbound_tag: None,
            closed: true,
            duration_ms: 3_288,
            open_duration_ms: 330,
            first_byte_duration_ms: 650,
            remote_read_bytes: 786_432,
            ms_to_64kib: 800,
            ms_to_128kib: 1_100,
            ms_to_256kib: 1_450,
            ms_to_512kib: 1_900,
            ms_to_1mib: 0,
        })
    );
    assert_eq!(tun.poll_tcp_flow_summary_event(), None);
}

#[tokio::test]
async fn tun_endpoint_stats_track_flow_budget_counters() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.record_flow_budget(12, 34, 256, 5, 6, 7);
    tun.record_udp_remote_open(false);
    tun.record_udp_remote_open(true);
    tun.record_udp_remote_written(1200);
    tun.record_udp_remote_written(300);
    tun.record_udp_remote_read(4096);
    tun.record_udp_open_error();
    tun.record_udp_vision_udp443_rejection();
    tun.record_udp_remote_write_error();
    tun.record_udp_remote_read_error();
    tun.record_udp_remote_closed();
    tun.record_udp_quic_blocked();

    assert_eq!(
        tun.stats().await,
        TunStats {
            dropped_packets: 1,
            inbound_dropped_packets: 1,
            active_tcp_flows: 12,
            active_udp_flows: 34,
            udp_flow_limit: 256,
            udp_budget_drops: 5,
            udp_evicted_flows: 6,
            udp_channel_dropped_packets: 7,
            udp_remote_open_events: 2,
            udp_remote_udp443_open_events: 1,
            udp_remote_written_bytes: 1500,
            udp_remote_read_bytes: 4096,
            udp_open_errors: 1,
            udp_vision_udp443_rejections: 1,
            udp_remote_write_errors: 1,
            udp_remote_read_errors: 1,
            udp_remote_closed_events: 1,
            udp_quic_blocked_packets: 1,
            inbound_queue_depth: 1,
            outbound_queue_depth: 1,
            ..TunStats::default()
        }
    );
}

#[tokio::test]
async fn tun_endpoint_poll_returns_queue_closed_after_close() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.close();

    assert_eq!(tun.poll_inbound().await.unwrap_err(), TunError::QueueClosed);
    assert_eq!(
        tun.poll_outbound().await.unwrap_err(),
        TunError::QueueClosed
    );
}

#[tokio::test]
async fn tun_endpoint_rejects_pushes_after_close() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.close();

    assert_eq!(
        tun.push_inbound(Bytes::from_static(&[1]))
            .await
            .unwrap_err(),
        TunError::QueueClosed
    );
    assert_eq!(
        tun.push_outbound(Bytes::from_static(&[2]))
            .await
            .unwrap_err(),
        TunError::QueueClosed
    );
}

#[tokio::test]
async fn tun_endpoint_drains_queued_packet_after_close_then_reports_closed() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 1,
    });

    tun.push_inbound(Bytes::from_static(&[0x45])).await.unwrap();
    tun.close();

    assert_eq!(
        tun.poll_inbound().await.unwrap(),
        Bytes::from_static(&[0x45])
    );
    assert_eq!(tun.poll_inbound().await.unwrap_err(), TunError::QueueClosed);
}

#[tokio::test]
async fn tun_fd_pump_failure_counters_start_at_zero_and_increment() {
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 4,
    });

    let initial = tun.stats().await;
    assert_eq!(initial.tun_fd_read_loop_exits, 0);
    assert_eq!(initial.tun_fd_write_loop_exits, 0);
    assert_eq!(initial.tun_fd_transient_io_errors, 0);

    tun.record_tun_fd_read_loop_exit();
    tun.record_tun_fd_write_loop_exit();
    tun.record_tun_fd_transient_io_error();
    tun.record_tun_fd_transient_io_error();

    let stats = tun.stats().await;
    assert_eq!(stats.tun_fd_read_loop_exits, 1);
    assert_eq!(stats.tun_fd_write_loop_exits, 1);
    assert_eq!(stats.tun_fd_transient_io_errors, 2);
}

#[tokio::test]
async fn jumbo_mtu_queue_holds_the_bytes_of_a_1500_byte_queue_and_frees_them() {
    // 4 slots × 1500 bytes, raised to one full 9000-byte packet: a second
    // jumbo packet or a fourth 2500-byte one does not fit, while small
    // packets still get every slot of the depth.
    let tun = TunEndpoint::new_with_queue_depths(
        TunConfig {
            mtu: 9000,
            queue_depth: 4,
        },
        4,
        4,
    );
    tun.push_outbound(Bytes::from(vec![0x45; 9000]))
        .await
        .unwrap();
    assert_eq!(
        tun.push_outbound(Bytes::from(vec![0x45; 9000])).await,
        Err(TunError::QueueFull)
    );
    assert_eq!(tun.poll_outbound().await.unwrap().len(), 9000);
    tun.push_outbound(Bytes::from(vec![0x45; 9000]))
        .await
        .unwrap();
    assert_eq!(
        tun.try_poll_outbound().await.unwrap().map(|p| p.len()),
        Some(9000)
    );

    for _ in 0..4 {
        tun.push_inbound(Bytes::from(vec![0x45; 1500]))
            .await
            .unwrap();
    }
    assert_eq!(
        tun.push_inbound(Bytes::from_static(&[0x45; 40])).await,
        Err(TunError::QueueFull)
    );
    tun.poll_inbound().await.unwrap();
    tun.push_inbound(Bytes::from(vec![0x45; 1500]))
        .await
        .unwrap();

    for _ in 0..3 {
        tun.push_outbound(Bytes::from(vec![0x45; 2500]))
            .await
            .unwrap();
    }
    assert_eq!(
        tun.push_outbound(Bytes::from(vec![0x45; 2500])).await,
        Err(TunError::QueueFull)
    );
    assert_eq!(tun.poll_outbound_batch(8).await.unwrap().len(), 3);
    for _ in 0..3 {
        tun.push_outbound(Bytes::from(vec![0x45; 2500]))
            .await
            .unwrap();
    }
}

/// Whether `push` is still waiting after the scheduler has had time to run it.
async fn still_waiting<F: std::future::Future + Unpin>(push: &mut F) -> bool {
    tokio::time::timeout(std::time::Duration::from_millis(30), push)
        .await
        .is_err()
}

#[tokio::test]
async fn waiting_push_waits_for_byte_room_without_dropping() {
    // A 9000-byte MTU in 12 slots of 1500 bytes: two packets fill the bytes.
    let tun = TunEndpoint::new(TunConfig {
        mtu: 9000,
        queue_depth: 12,
    });
    for index in 0..2u8 {
        tun.push_inbound_waiting(Bytes::from(vec![index; 9000]))
            .await
            .unwrap();
    }
    let mut push = Box::pin(tun.push_inbound_waiting(Bytes::from(vec![2; 9000])));
    assert!(still_waiting(&mut push).await);
    assert_eq!(tun.stats().await.inbound_dropped_packets, 0);

    assert_eq!(tun.poll_inbound().await.unwrap()[0], 0);
    tokio::time::timeout(std::time::Duration::from_secs(1), push)
        .await
        .expect("room releases the waiting push")
        .unwrap();
    for index in 1..3u8 {
        assert_eq!(tun.poll_inbound().await.unwrap()[0], index);
    }
    let stats = tun.stats().await;
    assert_eq!(
        (stats.inbound_packets, stats.inbound_dropped_packets),
        (3, 0)
    );
    assert_eq!(stats.dropped_packets, 0);

    // Close wakes a waiting push.
    for _ in 0..2 {
        tun.push_inbound(Bytes::from(vec![0; 9000])).await.unwrap();
    }
    let mut push = Box::pin(tun.push_inbound_waiting(Bytes::from(vec![0; 9000])));
    assert!(still_waiting(&mut push).await);
    tun.close();
    let closed = tokio::time::timeout(std::time::Duration::from_secs(1), push)
        .await
        .expect("close wakes the waiting push");
    assert_eq!(closed, Err(TunError::QueueClosed));
    assert_eq!(tun.stats().await.inbound_dropped_packets, 0);
}

#[tokio::test]
async fn waiting_push_waits_for_a_slot_without_dropping() {
    // Two slots and 3000 bytes: small packets fill the slots first.
    let tun = TunEndpoint::new(TunConfig {
        mtu: 1500,
        queue_depth: 2,
    });
    for index in 0..2u8 {
        tun.push_inbound_waiting(Bytes::from(vec![0x45, index]))
            .await
            .unwrap();
    }
    let mut push = Box::pin(tun.push_inbound_waiting(Bytes::from(vec![0x45, 2])));
    assert!(still_waiting(&mut push).await);

    assert_eq!(tun.poll_inbound().await.unwrap()[1], 0);
    tokio::time::timeout(std::time::Duration::from_secs(1), push)
        .await
        .expect("a free slot releases the waiting push")
        .unwrap();
    let stats = tun.stats().await;
    assert_eq!(
        (stats.inbound_packets, stats.inbound_dropped_packets),
        (3, 0)
    );

    // An oversize packet is still dropped and counted, and a waiting push
    // that is dropped leaves nothing behind.
    assert!(matches!(
        tun.push_inbound_waiting(Bytes::from(vec![0; 1501])).await,
        Err(TunError::PacketTooLarge { .. })
    ));
    let mut cancelled = Box::pin(tun.push_inbound_waiting(Bytes::from(vec![0x45, 3])));
    assert!(still_waiting(&mut cancelled).await);
    drop(cancelled);
    assert_eq!(tun.poll_inbound().await.unwrap()[1], 1);
    assert_eq!(tun.poll_inbound().await.unwrap()[1], 2);
    assert_eq!(tun.stats().await.inbound_dropped_packets, 1);
}

#[tokio::test]
async fn plain_push_still_drops_and_counts_on_a_full_queue() {
    // What the packet-pump backend's `xray_tun_push_packet` calls: no wait.
    let tun = TunEndpoint::new(TunConfig {
        mtu: 9000,
        queue_depth: 12,
    });
    for _ in 0..2 {
        tun.push_inbound(Bytes::from(vec![0; 9000])).await.unwrap();
    }
    let full = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        tun.push_inbound(Bytes::from(vec![0; 9000])),
    )
    .await
    .expect("a plain push never waits");
    assert_eq!(full, Err(TunError::QueueFull));
    let stats = tun.stats().await;
    assert_eq!(
        (stats.inbound_dropped_packets, stats.dropped_packets),
        (1, 1)
    );
}
