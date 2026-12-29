mod admission;
mod blackhole;
mod datagram;

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant as StdInstant;

use bytes::{Bytes, BytesMut};
use futures_util::FutureExt as _;
use smoltcp::iface::{
    Config as InterfaceConfig, Interface, PollIngressSingleResult, PollResult, SocketHandle,
    SocketSet,
};
use smoltcp::phy::{
    Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken,
};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpEndpoint};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::{AbortHandle, JoinError, JoinSet};
use tokio::time::{sleep, Duration, Instant as TokioInstant};
use xray_config::{CoreConfig, DnsServerConfig, DomainStrategy, InboundSniffingConfig};
use xray_routing::{Network as RoutingNetwork, Target, TargetAddr as RoutingTargetAddr};
use xray_transport::{
    dns_response_matches_query, protect_udp_socket, BoxedTransportStream, DnsLookup,
    DnsQueryStrategy as TransportDnsQueryStrategy, DnsQueryTransport, DnsResolver, TlsConnector,
    TransportDialer, TransportError,
};
use xray_tun::{
    TunEndpoint, TunError, TunTcpBufferState, TunTcpFlowSummaryEvent, TunTcpOpenErrorEvent,
    TunTcpRemoteWriteSlowEvent, TunTcpSlowFlowEvent, TunTcpSlowFlowKind, TunUdpResponseGapEvent,
    TunUdpSlowFlowEvent,
};

use crate::connection::{
    wait_for_connection_close, ConnectionLease, ConnectionRegistry, ConnectionTraffic,
};
use crate::dns_outbound_runtime::{FakeIpTargetProvenance, RestoredClientTarget};
use crate::error_category::ErrorCategory;
use crate::fake_dns::FakeIpMapper;
use crate::outbound::{
    absorb_udp_datagrams_until, final_rules, open_tcp_stream_with_resolvers_and_dialer,
    open_vless_udp_stream_with_resolver_dialer_and_options, proxy_protocol, DnsOutbound,
    DomainStrategyResolver, FreedomOutbound, InboundSource, OutboundNodeId, OutboundNodeKind,
    RoutingPolicyState, TcpOutbound, TcpSessionOutbound, UdpOutbound, UdpSessionOutbound,
    VlessTcpOutbound, VlessUdpFraming, VlessUdpOpenOptions,
};
use crate::policy::{await_with_optional_timeout, tcp_outbound_policy};
use crate::policy::{effective_policy_for_level, EffectivePolicy};
use crate::udp_ingress::{
    joined_datagram_len, sniff_udp_flow, Ingress, QueuedBytes, QueuedDatagram, UdpIngress,
};
use crate::{
    OutboundRouter, RuntimeLogger, TunAdmissionPolicy, TunRuntimeOptions, TunRuntimeProfile,
};
use xray_proxy::vless::{
    encode_udp_packet, encode_xudp_keep_packet, encode_xudp_new_packet, UdpResponseReader,
};

const DEFAULT_RANDOM_SEED: u64 = 0x7872_6179_7275_7374;
const ICMPV4_PROTOCOL: u8 = 1;
const ICMPV6_PROTOCOL: u8 = 58;
const TCP_PROTOCOL: u8 = 6;
const UDP_PROTOCOL: u8 = 17;
pub(crate) const DNS_PORT: u16 = 53;
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;
const DNS_RCODE_NOERROR: u16 = 0;
const DNS_RCODE_SERVFAIL: u16 = 2;
pub(crate) const TUN_DNS_ANCHOR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
pub(crate) const TUN_CLIENT_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const TCP_BUFFER_SIZE: usize = 32 * 1024;
/// Receive buffer a TUN TCP socket starts with, until its bridge takes the
/// client's data: room for a TLS ClientHello or an HTTP request. The send
/// buffer starts empty, until the remote's first data.
const TCP_INITIAL_RX_BUFFER_SIZE: usize = 8 * 1024;
/// IPv4 and TCP headers without options: the largest MSS a link MTU admits.
const TCP_IPV4_HEADERS_LEN: usize = 40;
const STACK_EVENT_CHANNEL_DEPTH: usize = 64;
const TCP_BRIDGE_CHANNEL_DEPTH: usize = 256;
const MOBILE_TCP_BRIDGE_CHANNEL_DEPTH: usize = 128;
const LOW_MEMORY_TCP_BRIDGE_CHANNEL_DEPTH: usize = 64;
const PACKET_TRANSPORT_UPLOAD_QUEUE_PACKETS: NonZeroUsize = NonZeroUsize::new(8).unwrap();
const PACKET_TRANSPORT_UPLOAD_BATCH_BYTES: usize = 64 * 1024;
// Burst-heavy UDP (DNS fan-out, QUIC fallback retries) overflows a 64-deep
// channel and surfaces as udp_channel_dropped_packets. The profile's byte
// limits (`UdpFlowBudgetPolicy`) bound the same queues by size.
const UDP_BRIDGE_CHANNEL_DEPTH: usize = 256;
/// What one UDP flow's queue may hold on the mobile profiles: the whole
/// channel of datagrams from a 1500-byte MTU (1,472 payload bytes each over
/// IPv4), so the byte limit takes away none of the burst the queue absorbs
/// there. The runtime-wide limit is what bounds memory.
const UDP_FLOW_QUEUE_BYTES: usize = 384 * 1024;
/// What every UDP flow may queue whatever the other flows hold: a few
/// datagrams, so flows that fill the runtime-wide limit do not starve the
/// rest. An empty queue also takes one datagram larger than this.
const UDP_FLOW_QUEUE_FLOOR_BYTES: usize = 8 * 1024;
const BRIDGE_READ_BUFFER_SIZE: usize = 16 * 1024;
// A small pipeline hides stack/task scheduling latency without allowing an
// unread application to fill a multi-megabyte queue for every TCP flow.
const TCP_DOWNLOAD_CHUNK_SIZE: usize = 64 * 1024;
const TCP_REMOTE_PREFETCH_LIMIT: usize = 4 * TCP_DOWNLOAD_CHUNK_SIZE;
/// The least a TCP flow may read from its remote at once on a profile with a
/// download budget ([`TcpRemoteBufferPolicy::download_budget_bytes`]), and
/// what its first read takes there: every flow may hold this much whatever
/// the others hold, so none waits on the rest.
const TCP_DOWNLOAD_MIN_GRANT: usize = 16 * 1024;
/// The least an uploading TCP flow may hold on a profile with an upload budget
/// ([`TcpRemoteBufferPolicy::upload_budget_bytes`]), whatever the others hold:
/// one full receive buffer of its socket.
const TCP_UPLOAD_MIN_SHARE: usize = TCP_BUFFER_SIZE;
const TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES: usize = TCP_BRIDGE_CHANNEL_DEPTH + 1;
const MOBILE_TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES: usize = MOBILE_TCP_BRIDGE_CHANNEL_DEPTH + 1;
const LOW_MEMORY_TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES: usize =
    LOW_MEMORY_TCP_BRIDGE_CHANNEL_DEPTH + 1;
const TCP_BRIDGE_WRITE_BATCH_MAX_BYTES: usize = 2 * 1024 * 1024;
const MOBILE_TCP_BRIDGE_WRITE_BATCH_MAX_BYTES: usize = 1024 * 1024;
const LOW_MEMORY_TCP_BRIDGE_WRITE_BATCH_MAX_BYTES: usize = 256 * 1024;
// Bytes one TCP flow may hold between smoltcp and its outbound, including the
// batch being written. Outbounds carry their own bandwidth-delay buffering
// (kernel socket, QUIC/H2 windows, XHTTP pipes); a deeper TUN queue only holds
// memory while a slow outbound drains. The message-count limit alone allowed
// 8 MiB per flow, which XHTTP packet-up uploads filled.
const TCP_BRIDGE_FLOW_MAX_BYTES: usize = 512 * 1024;
const MOBILE_TCP_BRIDGE_FLOW_MAX_BYTES: usize = 256 * 1024;
const LOW_MEMORY_TCP_BRIDGE_FLOW_MAX_BYTES: usize = 128 * 1024;
// Upload chunks are coalesced into writes of at most this many bytes.
const TCP_BRIDGE_COALESCE_BYTES: usize = 64 * 1024;
/// How long a TCP flow's upload may be quiet before its bridge gives back
/// the buffer it coalesces chunks in.
const TCP_BRIDGE_COALESCE_BUFFER_IDLE: Duration = Duration::from_secs(1);
const MAX_TUN_INBOUND_DRAIN_PER_TICK: usize = 256;
const MAX_BRIDGE_TASK_COMPLETIONS_PER_TICK: usize = 64;
const MAX_UDP_TASK_COMPLETIONS_PER_TICK: usize = MAX_TUN_INBOUND_DRAIN_PER_TICK + 1;
/// A page load or a tunnel that has just started asks for sixty names and more
/// in one moment, each for A and AAAA. A query past the limit is answered with
/// SERVFAIL at once, so the limit has room for such a burst. Each waiting
/// query holds heap while its upstream does not answer, so it has no more.
const MAX_DNS_UDP_TASKS: usize = 128;
const MAX_DNS_TCP_FLOWS: usize = 32;
const TCP_REMOTE_DRAIN_MAX_PASSES_PER_TICK: usize = 4;
const TCP_REMOTE_DRAIN_MAX_BYTES_PER_TICK: usize = 4 * 1024 * 1024;
/// The least time between two housekeeping turns of the TUN loop: the
/// close-wait sweep, the DNS connection pool prune and the buffer statistics.
/// It is not a tick: see [`TunHousekeeping`].
const TUN_FLOW_STATS_INTERVAL: Duration = Duration::from_secs(1);
/// How long a TCP flow's send buffer must sit empty, with nothing from the
/// remote waiting for it, before the socket gives the buffer back, counted from
/// the first housekeeping turn that finds it so. That turn runs at most a
/// second after the flow's last activity, so the buffer goes four to five
/// seconds after it: a flow that pauses between bursts keeps it.
const TCP_SEND_BUFFER_IDLE: Duration = Duration::from_secs(4);
const TUN_BACKPRESSURE_RETRY_INTERVAL: Duration = Duration::from_millis(25);
/// How long a TUN TCP socket whose side is closed waits for the app to close
/// its own, as Xray-core's `tcpLinger`.
const TUN_TCP_LINGER: Duration = Duration::from_secs(30);
/// How long a TUN TCP socket whose bridge is gone may keep what the app does
/// not take: data it does not read, or a FIN it does not acknowledge. Four
/// minutes, the time Xray-core gives a segment the system does not
/// acknowledge (`tcpGiveUpTicks`).
const TUN_TCP_GIVE_UP: Duration = Duration::from_secs(4 * 60);
const TCP_SLOW_FLOW_THRESHOLD_MS: u64 = 500;
const TCP_REMOTE_WRITE_SLOW_THRESHOLD_MS: u64 = 500;
const TCP_FLOW_SUMMARY_64KIB_BYTES: u64 = 64 * 1024;
const TCP_FLOW_SUMMARY_128KIB_BYTES: u64 = 128 * 1024;
const TCP_FLOW_SUMMARY_256KIB_BYTES: u64 = 256 * 1024;
const TCP_FLOW_SUMMARY_MIN_BYTES: u64 = 512 * 1024;
const TCP_FLOW_SUMMARY_MILESTONE_BYTES: u64 = 1024 * 1024;
const UDP_SLOW_FLOW_THRESHOLD_MS: u64 = 500;
const UDP_RESPONSE_GAP_THRESHOLD_MS: u64 = 500;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// How many sends in a row a full-cone leg with several destinations may
/// fail, with no send and no receive succeeding in between, before it ends:
/// the path under its socket is gone, and a new leg finds the new one.
const UDP_LEG_MAX_SEND_FAILURES: u8 = 8;

#[cfg(test)]
#[path = "tun_backpressure_tests.rs"]
mod backpressure_tests;

#[cfg(test)]
#[path = "tun_idle_tests.rs"]
mod idle_tests;

#[path = "tun_download.rs"]
mod download;
use download::{
    read_remote_batch, send_remote_data, send_remote_data_granted, DownloadCompletion,
    DownloadDelivery, PendingDownload, RemoteReadEnd,
};

#[path = "tun_dns.rs"]
mod dns_proxy;
mod dns_routes;
use dns_proxy::{DnsTcpAction, DnsUdpAction, TunDnsMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpRemoteBufferPolicy {
    /// What the flows that are downloading may hold together in the TUN:
    /// bytes read from their remotes that the app has not taken into a
    /// socket yet, and bytes such a flow was allowed to read and has not
    /// delivered yet. A flow is downloading while its reads fill what they
    /// may take ([`read_filled_its_limit`]): such flows share the budget,
    /// each up to `download_budget_bytes /
    /// flows`, at most [`TCP_REMOTE_PREFETCH_LIMIT`]. Every other flow (one
    /// that has just opened, waits on its remote or sits idle) reads
    /// [`TCP_DOWNLOAD_MIN_GRANT`] at a time once its queue is empty, outside
    /// the budget, so idle flows take none of it and the downloads of `n`
    /// flows hold at most `download_budget_bytes + n *
    /// TCP_DOWNLOAD_MIN_GRANT`. `None` leaves each flow its own
    /// [`TCP_REMOTE_PREFETCH_LIMIT`].
    download_budget_bytes: Option<usize>,
    /// What the flows that are uploading may hold together: bytes read from
    /// the app that their outbounds have not taken. Flows with bytes waiting
    /// share the budget, each up to `upload_budget_bytes / flows`, at least
    /// [`TCP_UPLOAD_MIN_SHARE`] and at most the profile's own limit for one
    /// flow. An idle flow takes none of it. `None` leaves each flow the
    /// profile's limit.
    upload_budget_bytes: Option<usize>,
    normal_per_flow_bytes: usize,
    pressure_per_flow_bytes: usize,
    pressure_start_total_bytes: usize,
    pressure_release_total_bytes: usize,
    hard_total_bytes: usize,
}

const MOBILE_TCP_REMOTE_BUFFER_POLICY: TcpRemoteBufferPolicy = TcpRemoteBufferPolicy {
    // An iOS packet tunnel is killed at about 50 MB for everything it holds.
    // Up to 16 flows keep their whole prefetch; 256 hold at most 4 + 4 MiB.
    download_budget_bytes: Some(4 * 1024 * 1024),
    // Half of it for uploads: up to 8 flows keep their 256 KiB. What waits
    // here waits once more in the buffer that coalesces it.
    upload_budget_bytes: Some(2 * 1024 * 1024),
    // Per-flow ceiling matches desktop so a single bulk stream (speedtest) is
    // not capped early; totals stay inside NetworkExtension memory limits.
    normal_per_flow_bytes: 4 * 1024 * 1024,
    pressure_per_flow_bytes: 2 * 1024 * 1024,
    pressure_start_total_bytes: 24 * 1024 * 1024,
    pressure_release_total_bytes: 16 * 1024 * 1024,
    hard_total_bytes: 40 * 1024 * 1024,
};

const DESKTOP_TCP_REMOTE_BUFFER_POLICY: TcpRemoteBufferPolicy = TcpRemoteBufferPolicy {
    download_budget_bytes: None,
    upload_budget_bytes: None,
    normal_per_flow_bytes: 4 * 1024 * 1024,
    pressure_per_flow_bytes: 2 * 1024 * 1024,
    pressure_start_total_bytes: 96 * 1024 * 1024,
    pressure_release_total_bytes: 64 * 1024 * 1024,
    hard_total_bytes: 160 * 1024 * 1024,
};

const MOBILE_PLUS_TCP_REMOTE_BUFFER_POLICY: TcpRemoteBufferPolicy = TcpRemoteBufferPolicy {
    download_budget_bytes: Some(8 * 1024 * 1024),
    upload_budget_bytes: Some(4 * 1024 * 1024),
    normal_per_flow_bytes: MOBILE_TCP_REMOTE_BUFFER_POLICY.normal_per_flow_bytes,
    pressure_per_flow_bytes: MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_per_flow_bytes,
    pressure_start_total_bytes: 30 * 1024 * 1024,
    pressure_release_total_bytes: 20 * 1024 * 1024,
    hard_total_bytes: MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UdpFlowBudgetPolicy {
    max_active_flows: usize,
    /// Payload bytes one flow's queue to its bridge may hold.
    max_queued_bytes_per_flow: usize,
    /// Payload bytes the queues of all flows may hold together, except what
    /// each flow may hold below [`UDP_FLOW_QUEUE_FLOOR_BYTES`]. A datagram
    /// over a limit is dropped like one that finds its queue full.
    max_queued_bytes_total: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpFlowBudgetPolicy {
    max_active_flows: usize,
    max_pending_opens: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FlowBudgetPolicy {
    tcp_remote: TcpRemoteBufferPolicy,
    tcp: TcpFlowBudgetPolicy,
    udp: UdpFlowBudgetPolicy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpUploadBridgePolicy {
    channel_depth: usize,
    batch: TcpUploadBatchPolicy,
    max_flow_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpUploadBatchPolicy {
    max_batch_messages: usize,
    max_batch_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TunRuntimePolicy {
    flows: FlowBudgetPolicy,
    tcp_upload: TcpUploadBridgePolicy,
}

const MOBILE_FLOW_BUDGET_POLICY: FlowBudgetPolicy = FlowBudgetPolicy {
    tcp_remote: MOBILE_TCP_REMOTE_BUFFER_POLICY,
    tcp: TcpFlowBudgetPolicy {
        // Every smoltcp TCP flow owns a 32 KiB send buffer and a receive
        // buffer of max(32 KiB, 4 × MSS). Pending opens also retain TLS
        // state, so bound both dimensions independently.
        max_active_flows: 256,
        max_pending_opens: 64,
    },
    udp: UdpFlowBudgetPolicy {
        // Speedtests and DNS-heavy bursts easily exceed 256 concurrent UDP
        // flows; dropping fresh flows shows up as failed probes.
        max_active_flows: 512,
        // 512 full queues would hold 192 MiB.
        max_queued_bytes_per_flow: UDP_FLOW_QUEUE_BYTES,
        max_queued_bytes_total: 4 * 1024 * 1024,
    },
};

const MOBILE_PLUS_FLOW_BUDGET_POLICY: FlowBudgetPolicy = FlowBudgetPolicy {
    tcp_remote: MOBILE_PLUS_TCP_REMOTE_BUFFER_POLICY,
    tcp: TcpFlowBudgetPolicy {
        max_active_flows: 384,
        max_pending_opens: 96,
    },
    udp: UdpFlowBudgetPolicy {
        max_active_flows: 512,
        max_queued_bytes_per_flow: UDP_FLOW_QUEUE_BYTES,
        max_queued_bytes_total: 8 * 1024 * 1024,
    },
};

const DESKTOP_FLOW_BUDGET_POLICY: FlowBudgetPolicy = FlowBudgetPolicy {
    tcp_remote: DESKTOP_TCP_REMOTE_BUFFER_POLICY,
    tcp: TcpFlowBudgetPolicy {
        max_active_flows: 2048,
        max_pending_opens: 512,
    },
    udp: UdpFlowBudgetPolicy {
        max_active_flows: 1024,
        max_queued_bytes_per_flow: 512 * 1024,
        max_queued_bytes_total: 64 * 1024 * 1024,
    },
};

const LOW_MEMORY_FLOW_BUDGET_POLICY: FlowBudgetPolicy = FlowBudgetPolicy {
    tcp_remote: TcpRemoteBufferPolicy {
        download_budget_bytes: Some(2 * 1024 * 1024),
        upload_budget_bytes: Some(1024 * 1024),
        normal_per_flow_bytes: 1024 * 1024,
        pressure_per_flow_bytes: 512 * 1024,
        pressure_start_total_bytes: 12 * 1024 * 1024,
        pressure_release_total_bytes: 8 * 1024 * 1024,
        hard_total_bytes: 20 * 1024 * 1024,
    },
    tcp: TcpFlowBudgetPolicy {
        max_active_flows: 128,
        max_pending_opens: 32,
    },
    udp: UdpFlowBudgetPolicy {
        max_active_flows: 128,
        max_queued_bytes_per_flow: UDP_FLOW_QUEUE_BYTES,
        max_queued_bytes_total: 2 * 1024 * 1024,
    },
};

const THROUGHPUT_FLOW_BUDGET_POLICY: FlowBudgetPolicy = FlowBudgetPolicy {
    tcp_remote: DESKTOP_TCP_REMOTE_BUFFER_POLICY,
    tcp: TcpFlowBudgetPolicy {
        max_active_flows: 4096,
        max_pending_opens: 1024,
    },
    udp: UdpFlowBudgetPolicy {
        max_active_flows: 2048,
        max_queued_bytes_per_flow: 1024 * 1024,
        max_queued_bytes_total: 128 * 1024 * 1024,
    },
};

const DEFAULT_TCP_UPLOAD_BRIDGE_POLICY: TcpUploadBridgePolicy = TcpUploadBridgePolicy {
    channel_depth: TCP_BRIDGE_CHANNEL_DEPTH,
    batch: TcpUploadBatchPolicy {
        max_batch_messages: TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES,
        max_batch_bytes: TCP_BRIDGE_WRITE_BATCH_MAX_BYTES,
    },
    max_flow_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
};

const MOBILE_TCP_UPLOAD_BRIDGE_POLICY: TcpUploadBridgePolicy = TcpUploadBridgePolicy {
    channel_depth: MOBILE_TCP_BRIDGE_CHANNEL_DEPTH,
    batch: TcpUploadBatchPolicy {
        max_batch_messages: MOBILE_TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES,
        max_batch_bytes: MOBILE_TCP_BRIDGE_WRITE_BATCH_MAX_BYTES,
    },
    max_flow_bytes: MOBILE_TCP_BRIDGE_FLOW_MAX_BYTES,
};

const LOW_MEMORY_TCP_UPLOAD_BRIDGE_POLICY: TcpUploadBridgePolicy = TcpUploadBridgePolicy {
    channel_depth: LOW_MEMORY_TCP_BRIDGE_CHANNEL_DEPTH,
    batch: TcpUploadBatchPolicy {
        max_batch_messages: LOW_MEMORY_TCP_BRIDGE_WRITE_BATCH_MAX_MESSAGES,
        max_batch_bytes: LOW_MEMORY_TCP_BRIDGE_WRITE_BATCH_MAX_BYTES,
    },
    max_flow_bytes: LOW_MEMORY_TCP_BRIDGE_FLOW_MAX_BYTES,
};

const MOBILE_TUN_RUNTIME_POLICY: TunRuntimePolicy = TunRuntimePolicy {
    flows: MOBILE_FLOW_BUDGET_POLICY,
    tcp_upload: MOBILE_TCP_UPLOAD_BRIDGE_POLICY,
};

const MOBILE_PLUS_TUN_RUNTIME_POLICY: TunRuntimePolicy = TunRuntimePolicy {
    flows: MOBILE_PLUS_FLOW_BUDGET_POLICY,
    tcp_upload: MOBILE_TCP_UPLOAD_BRIDGE_POLICY,
};

const DESKTOP_TUN_RUNTIME_POLICY: TunRuntimePolicy = TunRuntimePolicy {
    flows: DESKTOP_FLOW_BUDGET_POLICY,
    tcp_upload: DEFAULT_TCP_UPLOAD_BRIDGE_POLICY,
};

const LOW_MEMORY_TUN_RUNTIME_POLICY: TunRuntimePolicy = TunRuntimePolicy {
    flows: LOW_MEMORY_FLOW_BUDGET_POLICY,
    tcp_upload: LOW_MEMORY_TCP_UPLOAD_BRIDGE_POLICY,
};

const THROUGHPUT_TUN_RUNTIME_POLICY: TunRuntimePolicy = TunRuntimePolicy {
    flows: THROUGHPUT_FLOW_BUDGET_POLICY,
    tcp_upload: DEFAULT_TCP_UPLOAD_BRIDGE_POLICY,
};

#[cfg(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
const TUN_RUNTIME_POLICY: TunRuntimePolicy = MOBILE_TUN_RUNTIME_POLICY;

#[cfg(not(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
)))]
const TUN_RUNTIME_POLICY: TunRuntimePolicy = DESKTOP_TUN_RUNTIME_POLICY;

/// How many TCP flows of a TUN with this profile may wait for their
/// outbound's open at once; past that, a new one is refused.
pub(crate) fn tcp_pending_open_limit(profile: TunRuntimeProfile) -> usize {
    tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile))
        .flows
        .tcp
        .max_pending_opens
}

fn tun_runtime_policy_for_options(options: TunRuntimeOptions) -> TunRuntimePolicy {
    match options.profile {
        TunRuntimeProfile::Default => TUN_RUNTIME_POLICY,
        TunRuntimeProfile::Mobile => MOBILE_TUN_RUNTIME_POLICY,
        TunRuntimeProfile::MobilePlus => MOBILE_PLUS_TUN_RUNTIME_POLICY,
        TunRuntimeProfile::Desktop => DESKTOP_TUN_RUNTIME_POLICY,
        TunRuntimeProfile::LowMemory => LOW_MEMORY_TUN_RUNTIME_POLICY,
        TunRuntimeProfile::Throughput => THROUGHPUT_TUN_RUNTIME_POLICY,
    }
}

#[derive(Debug)]
struct TcpRemoteBufferState {
    policy: TcpRemoteBufferPolicy,
    pending_total_bytes: usize,
    pending_flow_count: usize,
    pressure_active: bool,
    /// Bytes flows were allowed to read from their remotes and have not
    /// delivered yet, on a profile with a download budget.
    granted_total_bytes: usize,
    /// Flows that hold download bytes: pending or granted.
    download_flow_count: usize,
}

impl TcpRemoteBufferState {
    fn new(policy: TcpRemoteBufferPolicy) -> Self {
        Self {
            policy,
            pending_total_bytes: 0,
            pending_flow_count: 0,
            pressure_active: false,
            granted_total_bytes: 0,
            download_flow_count: 0,
        }
    }

    /// What the downloads hold toward the budget.
    fn download_held_bytes(&self) -> usize {
        self.pending_total_bytes
            .saturating_add(self.granted_total_bytes)
    }

    /// How many bytes a flow may read from its remote next, and whether the
    /// grant counts against the download budget, or `None` while it is to
    /// wait. `pending`: the bytes in its queue; `granted`: its counted grant
    /// not yet delivered; `downloading`: what its last read says, as
    /// [`TcpRemoteBufferPolicy::download_budget_bytes`] defines it.
    ///
    /// Without a download budget, a full chunk once the queue has room for
    /// one under [`TCP_REMOTE_PREFETCH_LIMIT`]. With one, a downloading flow
    /// reads its share of the budget in whole grants; any other reads
    /// [`TCP_DOWNLOAD_MIN_GRANT`] once its queue is empty, outside the
    /// budget.
    fn download_grant(
        &self,
        pending: usize,
        granted: usize,
        downloading: bool,
    ) -> Option<(usize, bool)> {
        let Some(budget) = self.policy.download_budget_bytes else {
            return (pending <= TCP_REMOTE_PREFETCH_LIMIT - TCP_DOWNLOAD_CHUNK_SIZE)
                .then_some((TCP_DOWNLOAD_CHUNK_SIZE, false));
        };
        let held = pending.saturating_add(granted);
        if downloading {
            let flows = self.download_flow_count + usize::from(held == 0);
            let share =
                (budget / flows.max(1)).clamp(TCP_DOWNLOAD_MIN_GRANT, TCP_REMOTE_PREFETCH_LIMIT);
            // Two reads in flight per share keep a flow's queue from running
            // dry while its next read is on the way.
            let mut grant = (share / 2).clamp(TCP_DOWNLOAD_MIN_GRANT, TCP_DOWNLOAD_CHUNK_SIZE);
            // After the first read, the next one tops the queue up to a whole
            // grant, so the reads after it fill the share exactly.
            if held < grant && grant - held >= TCP_DOWNLOAD_MIN_GRANT {
                grant -= held;
            }
            // A grant waits for room for all of it: smaller reads would cost
            // more per byte.
            let room = share
                .saturating_sub(held)
                .min(budget.saturating_sub(self.download_held_bytes()));
            if grant <= room {
                return Some((grant, true));
            }
        }
        (held == 0).then_some((TCP_DOWNLOAD_MIN_GRANT, false))
    }

    fn record_download_grant(&mut self, held_before: usize, grant: usize) {
        self.granted_total_bytes = self.granted_total_bytes.saturating_add(grant);
        self.record_download_held(held_before, held_before.saturating_add(grant));
    }

    /// `bytes` of a flow's grant were delivered, or will not be.
    fn release_download_grant(&mut self, bytes: usize) {
        self.granted_total_bytes = self.granted_total_bytes.saturating_sub(bytes);
    }

    /// Counts the flows that hold download bytes as one goes from holding
    /// `before` to `after`.
    fn record_download_held(&mut self, before: usize, after: usize) {
        match (before > 0, after > 0) {
            (false, true) => self.download_flow_count = self.download_flow_count.saturating_add(1),
            (true, false) => self.download_flow_count = self.download_flow_count.saturating_sub(1),
            _ => {}
        }
    }

    #[cfg(test)]
    fn can_enqueue_remote_data(&self, flow_pending_bytes: usize, data_len: usize) -> bool {
        let next_total_bytes = self.pending_total_bytes.saturating_add(data_len);
        if next_total_bytes > self.policy.hard_total_bytes {
            return false;
        }

        flow_pending_bytes.saturating_add(data_len) <= self.per_flow_limit()
    }

    fn record_pending_remote_enqueue(&mut self, flow_pending_bytes: usize, data_len: usize) {
        if data_len == 0 {
            return;
        }

        self.pending_total_bytes = self.pending_total_bytes.saturating_add(data_len);
        if flow_pending_bytes == 0 {
            self.pending_flow_count = self.pending_flow_count.saturating_add(1);
        }
        self.refresh_pressure_state();
    }

    fn record_pending_remote_dequeue(&mut self, flow_pending_bytes: usize, data_len: usize) {
        let removed_bytes = data_len.min(flow_pending_bytes);
        if removed_bytes == 0 {
            return;
        }

        self.pending_total_bytes = self.pending_total_bytes.saturating_sub(removed_bytes);
        if removed_bytes == flow_pending_bytes {
            self.pending_flow_count = self.pending_flow_count.saturating_sub(1);
        }
        self.refresh_pressure_state();
    }

    fn record_pending_remote_remove_flow(&mut self, flow_pending_bytes: usize) {
        if flow_pending_bytes == 0 {
            return;
        }

        self.pending_total_bytes = self.pending_total_bytes.saturating_sub(flow_pending_bytes);
        self.pending_flow_count = self.pending_flow_count.saturating_sub(1);
        self.refresh_pressure_state();
    }

    fn pending_total_bytes(&self) -> usize {
        self.pending_total_bytes
    }

    fn pending_flow_count(&self) -> usize {
        self.pending_flow_count
    }

    fn per_flow_limit(&self) -> usize {
        if self.pressure_active {
            self.policy.pressure_per_flow_bytes
        } else {
            self.policy.normal_per_flow_bytes
        }
    }

    fn pressure_active(&self) -> bool {
        self.pressure_active
    }

    fn refresh_pressure_state(&mut self) {
        self.refresh_pressure_state_for_total(self.pending_total_bytes);
    }

    fn refresh_pressure_state_for_total(&mut self, pending_total_bytes: usize) {
        if self.pressure_active {
            if pending_total_bytes <= self.policy.pressure_release_total_bytes {
                self.pressure_active = false;
            }
        } else if pending_total_bytes >= self.policy.pressure_start_total_bytes {
            self.pressure_active = true;
        }
    }
}

#[derive(Debug, Default)]
struct TcpUploadBufferState {
    pending_bytes: AtomicUsize,
    pending_max_bytes: AtomicUsize,
    capacity_waiting: AtomicBool,
    capacity_available: tokio::sync::Notify,
}

impl TcpUploadBufferState {
    fn reserve(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }

        let pending = self
            .pending_bytes
            .fetch_add(bytes, Ordering::Relaxed)
            .saturating_add(bytes);
        self.pending_max_bytes.fetch_max(pending, Ordering::Relaxed);
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }

        let _ = self
            .pending_bytes
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |pending| {
                Some(pending.saturating_sub(bytes))
            });
        // Only wake a stack that encountered backpressure. Normal traffic
        // must not schedule a second actor turn for every released packet.
        if self.capacity_waiting.swap(false, Ordering::SeqCst) {
            self.capacity_available.notify_one();
        }
    }

    fn pending_bytes(&self) -> usize {
        self.pending_bytes.load(Ordering::SeqCst)
    }

    fn pending_max_bytes(&self) -> usize {
        self.pending_max_bytes.load(Ordering::Relaxed)
    }
}

#[derive(Debug)]
struct TcpUploadReservation {
    state: Arc<TcpUploadBufferState>,
    flow: Option<Arc<AtomicUsize>>,
    bytes: usize,
}

impl TcpUploadReservation {
    #[cfg(test)]
    fn new(state: Arc<TcpUploadBufferState>, bytes: usize) -> Self {
        Self::for_flow(state, None, bytes)
    }

    fn for_flow(
        state: Arc<TcpUploadBufferState>,
        flow: Option<Arc<AtomicUsize>>,
        bytes: usize,
    ) -> Self {
        if let Some(flow) = &flow {
            flow.fetch_add(bytes, Ordering::SeqCst);
        }
        state.reserve(bytes);
        Self { state, flow, bytes }
    }
}

impl Drop for TcpUploadReservation {
    fn drop(&mut self) {
        // Lower the flow's count before the global release, which may wake the
        // stack: the woken stack must already see this flow's freed room.
        if let Some(flow) = &self.flow {
            flow.fetch_sub(self.bytes, Ordering::SeqCst);
        }
        self.state.release(self.bytes);
    }
}

#[derive(Debug)]
struct StackToRemoteData {
    data: Bytes,
    reservation: Option<TcpUploadReservation>,
}

impl StackToRemoteData {
    fn tracked(data: Bytes, reservation: TcpUploadReservation) -> Self {
        Self {
            data,
            reservation: Some(reservation),
        }
    }

    #[cfg(test)]
    fn untracked(data: Bytes) -> Self {
        Self {
            data,
            reservation: None,
        }
    }

    fn len(&self) -> usize {
        self.data.len()
    }
}

#[derive(Debug)]
struct FlowBudgetState {
    policy: FlowBudgetPolicy,
    tcp_remote: TcpRemoteBufferState,
    tcp_upload: Arc<TcpUploadBufferState>,
    udp_sequence: u64,
    dns_routes: dns_routes::DnsRoutes,
    udp_budget_drops: u64,
    /// UDP flows evicted for new ones, destinations joined to a full-cone
    /// leg among them.
    udp_evicted_flows: u64,
    udp_channel_dropped_packets: u64,
    /// The full-cone leg of each client port and outbound, so a new flow
    /// finds it without a look through the table.
    udp_cone_legs: UdpConeLegs,
    /// The connections of the destinations joined to full-cone legs, so the
    /// host lists each and can close it alone; their bytes count on the
    /// leg's. One whose destination is gone goes at the next housekeeping
    /// turn.
    udp_joined_leases: HashMap<UdpFlowKey, ConnectionLease>,
    /// When joined destinations were last swept for idleness, and the UDP
    /// sequence then: one not used since is forgotten at the next sweep.
    udp_idle_sweep: (TokioInstant, u64),
    /// Payload bytes queued to the bridges of all UDP flows.
    udp_queued_bytes: Arc<AtomicUsize>,
    /// Set by the latest remote write pass when a closed remote's FIN waits
    /// for the client's handshake ACK.
    tcp_fin_waits_for_handshake: bool,
    /// Only bridges still uploading after a server FIN. If both FINs
    /// arrived with an unread tail, keep the original receive ring here
    /// beyond smoltcp's TIME-WAIT expiry, until upload has room again.
    tcp_half_closed: HashMap<SocketHandle, Option<Box<tcp::Socket<'static>>>>,
}

impl FakeIpMapper {
    fn fake_dns_response(
        &mut self,
        query: &[u8],
        respond_nodata_for_unsupported: bool,
    ) -> Option<Bytes> {
        let question = parse_dns_question(query)?;
        if question.domain == "." {
            return Some(build_dns_response(
                query,
                &question,
                None,
                self.ttl(),
                DNS_RCODE_NOERROR,
            ));
        }
        if question.qtype == DNS_TYPE_A && question.qclass == DNS_CLASS_IN {
            if !self.answers(false) {
                return Some(build_dns_response(
                    query,
                    &question,
                    None,
                    self.ttl(),
                    DNS_RCODE_NOERROR,
                ));
            }
            let (ip, rcode) = match self.answer_ipv4(&question.domain) {
                Ok(ip) => (Some(ip), DNS_RCODE_NOERROR),
                Err(crate::fake_dns::FakeIpv4Error::NoData) => (None, DNS_RCODE_NOERROR),
                Err(crate::fake_dns::FakeIpv4Error::Unavailable) => (None, DNS_RCODE_SERVFAIL),
            };
            return Some(build_dns_response(query, &question, ip, self.ttl(), rcode));
        }

        if matches!(question.qtype, DNS_TYPE_A | DNS_TYPE_AAAA) || respond_nodata_for_unsupported {
            return Some(build_dns_response(
                query,
                &question,
                None,
                self.ttl(),
                DNS_RCODE_NOERROR,
            ));
        }

        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DnsQuestion {
    domain: String,
    question_end: usize,
    qtype: u16,
    qclass: u16,
}

#[derive(Debug)]
enum UdpFlowAdmission {
    Existing,
    /// `permit` is the task permit of the flow evicted to make room, taken
    /// out of the table with it: the new flow holds it from here on, and the
    /// pool is never asked in between.
    Admit {
        sequence: u64,
        permit: Option<FlowPermit>,
    },
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TunWaitPlan {
    /// How long the loop may sleep before something is due; `None` when
    /// nothing is, and only packets, events or tasks wake it.
    duration: Option<Duration>,
    drive_tcp_stack_on_expiry: bool,
}

/// How long the TUN loop sleeps: until the earliest of the housekeeping turn
/// `housekeeping_wait` away, smoltcp's next timer and the retry of stalled
/// work, with no periodic tick.
fn tun_wait_plan(
    smoltcp_deadline: Option<Instant>,
    now: Instant,
    housekeeping_wait: Option<Duration>,
    has_delayed_stack_events: bool,
    has_pending_outbound: bool,
) -> TunWaitPlan {
    let mut plan = TunWaitPlan {
        duration: housekeeping_wait,
        drive_tcp_stack_on_expiry: false,
    };

    if has_pending_outbound {
        plan.duration = Some(
            plan.duration
                .map_or(TUN_BACKPRESSURE_RETRY_INTERVAL, |duration| {
                    duration.min(TUN_BACKPRESSURE_RETRY_INTERVAL)
                }),
        );
        return plan;
    }

    if let Some(deadline) = smoltcp_deadline {
        let micros = deadline
            .total_micros()
            .saturating_sub(now.total_micros())
            .max(0) as u64;
        let wait = Duration::from_micros(micros);
        if plan.duration.is_none_or(|duration| wait <= duration) {
            plan.duration = Some(wait);
            plan.drive_tcp_stack_on_expiry = true;
        }
    }

    if has_delayed_stack_events
        && plan
            .duration
            .is_none_or(|duration| TUN_BACKPRESSURE_RETRY_INTERVAL <= duration)
    {
        plan.duration = Some(TUN_BACKPRESSURE_RETRY_INTERVAL);
        plan.drive_tcp_stack_on_expiry = true;
    }

    plan
}

/// When the TUN loop runs its housekeeping turn: the close-wait sweep, the
/// DNS TCP connection pool prune and the buffer statistics.
///
/// A turn runs at most once per [`TUN_FLOW_STATS_INTERVAL`], on whichever
/// wakeup finds one due. The loop sets a timer for one only while something
/// needs it: activity since the last turn, which the next one must see; upload
/// bytes buffered towards an outbound, whose release does not wake the loop;
/// or the earliest close-wait, pooled-connection expiry or idle send buffer
/// release the last turn left.
/// An idle TUN, with no flows or with idle ones, is not woken at all.
#[derive(Debug, Clone, Copy)]
struct TunHousekeeping {
    last_run: TokioInstant,
    /// The loop did something since the last turn that no turn has seen.
    pending: bool,
    /// The earliest close-wait, pooled-connection expiry or idle send buffer
    /// release the last turn left.
    deadline: Option<TokioInstant>,
}

impl TunHousekeeping {
    fn new(now: TokioInstant) -> Self {
        Self {
            last_run: now,
            pending: false,
            deadline: None,
        }
    }

    fn is_due(&self, now: TokioInstant) -> bool {
        now.saturating_duration_since(self.last_run) >= TUN_FLOW_STATS_INTERVAL
    }

    /// When the next turn is to run, if anything needs one. `buffered`: TCP
    /// upload bytes wait for their outbound.
    fn next_run(&self, buffered: bool) -> Option<TokioInstant> {
        let earliest = self.last_run + TUN_FLOW_STATS_INTERVAL;
        if self.pending || buffered {
            return Some(earliest);
        }
        self.deadline.map(|deadline| deadline.max(earliest))
    }

    /// Records the turn that ran at `now` and left `deadline`.
    fn ran(&mut self, now: TokioInstant, deadline: Option<TokioInstant>) {
        self.last_run = now;
        self.pending = false;
        self.deadline = deadline;
    }

    /// Records that the loop did something, after any turn in the same
    /// iteration: the turn may have run before it.
    fn record_activity(&mut self) {
        self.pending = true;
    }
}

impl FlowBudgetState {
    fn new(policy: FlowBudgetPolicy) -> Self {
        Self {
            policy,
            tcp_remote: TcpRemoteBufferState::new(policy.tcp_remote),
            tcp_upload: Arc::new(TcpUploadBufferState::default()),
            udp_sequence: 0,
            dns_routes: dns_routes::DnsRoutes::default(),
            udp_budget_drops: 0,
            udp_evicted_flows: 0,
            udp_channel_dropped_packets: 0,
            udp_cone_legs: HashMap::new(),
            udp_joined_leases: HashMap::new(),
            udp_idle_sweep: (TokioInstant::now(), 0),
            udp_queued_bytes: Arc::new(AtomicUsize::new(0)),
            tcp_fin_waits_for_handshake: false,
            tcp_half_closed: HashMap::new(),
        }
    }

    fn can_enqueue_remote_data(&mut self, flow_pending_bytes: usize, data_len: usize) -> bool {
        self.refresh_tcp_pressure_state();
        if self.pending_tcp_buffer_bytes().saturating_add(data_len)
            > self.policy.tcp_remote.hard_total_bytes
        {
            return false;
        }

        flow_pending_bytes.saturating_add(data_len) <= self.per_flow_limit()
    }

    fn record_pending_remote_enqueue(&mut self, flow_pending_bytes: usize, data_len: usize) {
        self.tcp_remote
            .record_pending_remote_enqueue(flow_pending_bytes, data_len);
        self.refresh_tcp_pressure_state();
    }

    fn record_pending_remote_dequeue(&mut self, flow_pending_bytes: usize, data_len: usize) {
        self.tcp_remote
            .record_pending_remote_dequeue(flow_pending_bytes, data_len);
        self.refresh_tcp_pressure_state();
    }

    fn record_pending_remote_remove_flow(&mut self, flow_pending_bytes: usize) {
        self.tcp_remote
            .record_pending_remote_remove_flow(flow_pending_bytes);
        self.refresh_tcp_pressure_state();
    }

    #[cfg(test)]
    fn try_reserve_pending_upload(&mut self, data_len: usize) -> bool {
        if !self.can_reserve_pending_upload(data_len) {
            return false;
        }

        self.tcp_upload.reserve(data_len);
        self.refresh_tcp_pressure_state();
        true
    }

    fn reserve_pending_upload(
        &mut self,
        data_len: usize,
        flow: Option<Arc<AtomicUsize>>,
    ) -> Option<TcpUploadReservation> {
        if !self.can_reserve_pending_upload(data_len) {
            return None;
        }

        let reservation = TcpUploadReservation::for_flow(self.tcp_upload.clone(), flow, data_len);
        self.refresh_tcp_pressure_state();
        Some(reservation)
    }

    fn can_reserve_pending_upload(&mut self, data_len: usize) -> bool {
        self.refresh_tcp_pressure_state();
        self.pending_tcp_buffer_bytes().saturating_add(data_len)
            <= self.policy.tcp_remote.hard_total_bytes
    }

    #[cfg(test)]
    fn record_pending_upload_dequeue(&mut self, data_len: usize) {
        self.tcp_upload.release(data_len);
        self.refresh_tcp_pressure_state();
    }

    fn pending_total_bytes(&self) -> usize {
        self.tcp_remote.pending_total_bytes()
    }

    fn pending_upload_bytes(&self) -> usize {
        self.tcp_upload.pending_bytes()
    }

    fn pending_upload_max_bytes(&self) -> usize {
        self.tcp_upload.pending_max_bytes()
    }

    fn pending_tcp_buffer_bytes(&self) -> usize {
        self.tcp_remote
            .pending_total_bytes()
            .saturating_add(self.tcp_upload.pending_bytes())
    }

    fn pending_flow_count(&self) -> usize {
        self.tcp_remote.pending_flow_count()
    }

    fn per_flow_limit(&self) -> usize {
        self.tcp_remote.per_flow_limit()
    }

    fn pressure_active(&self) -> bool {
        self.tcp_remote.pressure_active()
    }

    fn hard_total_bytes(&self) -> usize {
        self.policy.tcp_remote.hard_total_bytes
    }

    fn available_upload_bytes(&self) -> usize {
        self.policy
            .tcp_remote
            .hard_total_bytes
            .saturating_sub(self.pending_tcp_buffer_bytes())
    }

    /// The most one flow may hold towards its outbound while `uploading`
    /// flows have bytes waiting for theirs.
    fn upload_share(&self, uploading: usize) -> usize {
        self.policy
            .tcp_remote
            .upload_budget_bytes
            .map_or(usize::MAX, |budget| {
                (budget / uploading.max(1)).max(TCP_UPLOAD_MIN_SHARE)
            })
    }

    fn refresh_tcp_pressure_state(&mut self) {
        self.tcp_remote
            .refresh_pressure_state_for_total(self.pending_tcp_buffer_bytes());
    }

    fn udp_flow_limit(&self) -> usize {
        self.policy.udp.max_active_flows
    }

    fn udp_budget_drops(&self) -> u64 {
        self.udp_budget_drops
    }

    fn udp_evicted_flows(&self) -> u64 {
        self.udp_evicted_flows
    }

    fn udp_channel_dropped_packets(&self) -> u64 {
        self.udp_channel_dropped_packets
    }

    fn admit_udp_flow(
        &mut self,
        flows: &mut HashMap<UdpFlowKey, UdpFlow>,
        key: UdpFlowKey,
    ) -> UdpFlowAdmission {
        let sequence = self.next_udp_sequence();
        if let Some(flow) = flows.get_mut(&key) {
            flow.last_used_sequence = sequence;
            // A leg counts as used whenever one of its destinations is.
            if flow.is_joined() {
                let leg = self
                    .udp_cone_legs
                    .get(&udp_cone_leg_slot(key.client, flow.cone_node));
                if let Some(leg) = leg.and_then(|target| {
                    flows.get_mut(&UdpFlowKey {
                        client: key.client,
                        target: *target,
                    })
                }) {
                    leg.last_used_sequence = sequence;
                }
            }
            return UdpFlowAdmission::Existing;
        }

        let limit = self.policy.udp.max_active_flows;
        if limit == 0 {
            self.udp_budget_drops = self.udp_budget_drops.saturating_add(1);
            return UdpFlowAdmission::Drop;
        }

        let mut permit = None;
        if flows.len() >= limit {
            if let Some(oldest_key) = flows
                .iter()
                .min_by_key(|(_, flow)| flow.last_used_sequence)
                .map(|(key, _)| *key)
            {
                permit = remove_udp_flow_and_joined(
                    flows,
                    &mut self.udp_cone_legs,
                    &self.udp_joined_leases,
                    oldest_key,
                )
                .and_then(|mut evicted| evicted.permit.take());
                self.udp_evicted_flows = self.udp_evicted_flows.saturating_add(1);
            }
        }

        if flows.len() >= limit {
            self.udp_budget_drops = self.udp_budget_drops.saturating_add(1);
            return UdpFlowAdmission::Drop;
        }

        UdpFlowAdmission::Admit { sequence, permit }
    }

    /// Forgets the destinations joined to a full-cone leg that no datagram
    /// went to for a whole idle period, as such a flow of its own would have
    /// closed; the next datagram to one is admitted and routed again. Runs
    /// once per [`UDP_IDLE_TIMEOUT`]; returns when the next sweep is due, if
    /// any destination is joined. Each housekeeping turn also forgets those
    /// the host closed, and lets go of the connections of those gone.
    fn sweep_idle_joined_udp_flows(
        &mut self,
        flows: &mut HashMap<UdpFlowKey, UdpFlow>,
        now: TokioInstant,
    ) -> Option<TokioInstant> {
        let (swept, mark) = self.udp_idle_sweep;
        let sweep_idle = now.saturating_duration_since(swept) >= UDP_IDLE_TIMEOUT;
        self.udp_joined_leases.retain(|key, lease| {
            let Some(flow) = flows.get(key).filter(|flow| flow.is_joined()) else {
                return false;
            };
            if (sweep_idle && flow.last_used_sequence <= mark) || *lease.close_receiver().borrow() {
                flows.remove(key);
                return false;
            }
            true
        });
        if self.udp_joined_leases.is_empty() {
            return None;
        }
        if sweep_idle {
            self.udp_idle_sweep = (now, self.udp_sequence);
        }
        Some(self.udp_idle_sweep.0 + UDP_IDLE_TIMEOUT)
    }

    fn record_udp_channel_drop(&mut self) {
        self.udp_channel_dropped_packets = self.udp_channel_dropped_packets.saturating_add(1);
    }

    /// The byte count of a new flow's datagram queue, in this runtime's total.
    fn udp_queued_bytes_for_new_flow(&self) -> Arc<QueuedBytes> {
        Arc::new(QueuedBytes::new(Arc::clone(&self.udp_queued_bytes)))
    }

    /// Whether `len` more payload bytes fit in a flow's queue that holds
    /// `queued`. The flow's own limit always applies. Below it, the queue
    /// may fill to [`UDP_FLOW_QUEUE_FLOOR_BYTES`], and an empty one take a
    /// datagram, whatever the other flows hold; past that, the queues of all
    /// flows share the runtime-wide limit. A few flows that fill it, such as
    /// a bulk QUIC upload to a slow outbound, so leave the others a queue.
    fn udp_queue_has_room(&self, queued: &QueuedBytes, len: usize) -> bool {
        let policy = self.policy.udp;
        let flow = queued.flow();
        let after = flow.saturating_add(len);
        after <= policy.max_queued_bytes_per_flow
            && (flow == 0
                || after <= UDP_FLOW_QUEUE_FLOOR_BYTES
                || queued.total().saturating_add(len) <= policy.max_queued_bytes_total)
    }

    fn record_udp_budget_drop(&mut self) {
        self.udp_budget_drops = self.udp_budget_drops.saturating_add(1);
    }

    fn next_udp_sequence(&mut self) -> u64 {
        self.udp_sequence = self.udp_sequence.saturating_add(1);
        self.udp_sequence
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunPacketOutcome {
    Continue { tcp_stack_dirty: bool },
    QueueClosed,
}

impl TunPacketOutcome {
    fn tcp_stack_dirty(self) -> Option<bool> {
        match self {
            Self::Continue { tcp_stack_dirty } => Some(tcp_stack_dirty),
            Self::QueueClosed => None,
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "TUN runtime task receives shared dependencies explicitly"
)]
pub(crate) async fn serve_tun_endpoint(
    tun: Arc<TunEndpoint>,
    inbound_tag: Option<String>,
    sniffing: Option<InboundSniffingConfig>,
    inbound_policy: EffectivePolicy,
    config: Arc<CoreConfig>,
    outbound_router: Arc<OutboundRouter>,
    dns_resolver: Arc<dyn DnsResolver>,
    dns_bootstrap_resolver: Option<Arc<dyn DnsResolver>>,
    dns_outbound_runtime: Arc<crate::dns_outbound_runtime::DnsOutboundRuntime>,
    dns_query_transport: Option<Arc<dyn DnsQueryTransport>>,
    transport_dialer: Arc<TransportDialer>,
    connection_registry: Arc<ConnectionRegistry>,
    tun_runtime_options: TunRuntimeOptions,
    tun_admission: Option<TunAdmissionPolicy>,
    runtime_logger: RuntimeLogger,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut device = PacketDevice::new(tun.mtu());
    let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
    iface_config.random_seed = DEFAULT_RANDOM_SEED;
    let mut iface = Interface::new(iface_config, &mut device, Instant::now());
    iface.set_any_ip(true);
    let mut sockets = SocketSet::new(Vec::new());
    let mut tcp_listeners = HashMap::new();
    let mut tcp_flows = HashMap::new();
    let mut bridge_tasks = JoinSet::new();
    let mut udp_tasks = JoinSet::new();
    let runtime_policy = tun_runtime_policy_for_options(tun_runtime_options);
    let tcp_pending_open_permits =
        Arc::new(Semaphore::new(runtime_policy.flows.tcp.max_pending_opens));
    let dns_tcp_flow_permits = Arc::new(Semaphore::new(dns_tcp_flow_limit(
        runtime_policy.flows.tcp.max_active_flows,
    )));
    let dns_tcp_connection_pool = Arc::new(
        dns_proxy::DnsTcpConnectionPool::new(tun_runtime_options.profile)
            .following_network_changes(transport_dialer.network_changes()),
    );
    let tcp_flow_generation = Arc::new(AtomicU64::new(0));
    let udp_task_limit = runtime_policy.flows.udp.max_active_flows;
    let udp_task_permits = Arc::new(Semaphore::new(udp_task_pool_size(udp_task_limit)));
    let dns_udp_task_permits = Arc::new(Semaphore::new(dns_udp_task_limit(udp_task_limit)));
    let mut flow_budget_state = FlowBudgetState::new(runtime_policy.flows);
    let upload_capacity = Arc::clone(&flow_budget_state.tcp_upload);
    let mut udp_flows = HashMap::new();
    let mut udp_admission = tun_admission
        .clone()
        .map(|policy| admission::UdpAdmission::new(policy, udp_task_limit));
    let mut delayed_stack_events = VecDeque::new();
    let mut tcp_close_waits = HashMap::new();
    let (stack_tx, mut stack_rx) = mpsc::channel(STACK_EVENT_CHANNEL_DEPTH);
    let fake_ip_mapper = dns_outbound_runtime.fake_ip_mapper();
    let dns_mode = TunDnsMode::from_config(config.as_ref(), fake_ip_mapper);
    let dns_tls_connector = TlsConnector::system()
        .map(Arc::new)
        .map_err(|error| Arc::<str>::from(error.to_string()));
    let runtime_context = TunRuntimeContext {
        inbound_tag,
        sniffing,
        inbound_policy,
        config,
        outbound_router,
        dns_resolver,
        dns_bootstrap_resolver,
        dns_outbound_runtime,
        dns_query_transport,
        dns_tls_connector,
        transport_dialer,
        connection_registry,
        stack_tx,
        tcp_download_serial: Arc::new(tokio::sync::Mutex::new(())),
        tun: Arc::clone(&tun),
        tun_runtime_options,
        tun_admission,
        runtime_policy,
        tcp_pending_open_permits,
        dns_tcp_flow_permits,
        dns_tcp_connection_pool,
        tcp_flow_generation,
        udp_task_permits,
        dns_udp_task_permits,
        dns_mode,
        runtime_logger,
    };
    let mut housekeeping = TunHousekeeping::new(TokioInstant::now());
    let mut next_smoltcp_deadline = None;
    let mut tcp_stack_dirty = false;
    // Statistics start out right, the UDP flow limit among them, without a
    // first turn.
    record_flow_budget_stats(tun.as_ref(), &mut flow_budget_state, &tcp_flows, 0);

    'runtime: loop {
        let now = TokioInstant::now();
        let housekeeping_wait = housekeeping
            .next_run(flow_budget_state.pending_upload_bytes() > 0)
            .map(|at| at.saturating_duration_since(now));
        let sleep_for = tun_wait_plan(
            next_smoltcp_deadline,
            Instant::now(),
            housekeeping_wait,
            !delayed_stack_events.is_empty(),
            device.has_pending_outbound(),
        );
        let mut timer_expired = false;
        let mut tcp_stack_driven = false;

        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            packet = tun.poll_inbound() => {
                match packet {
                    Ok(packet) => {
                        match process_tun_packet(
                            packet,
                            &tun,
                            &mut iface,
                            &mut sockets,
                            &mut tcp_listeners,
                            &mut tcp_flows,
                            &mut udp_flows,
                            &mut udp_admission,
                            &mut flow_budget_state,
                            &runtime_context,
                            shutdown.clone(),
                            &mut bridge_tasks,
                            &mut udp_tasks,
                            &mut device,
                        )
                        .await
                        .tcp_stack_dirty()
                        {
                            Some(dirty) => tcp_stack_dirty |= dirty,
                            None => break,
                        }
                    }
                    Err(TunError::QueueClosed) => break,
                    Err(_) => {}
                }
            }
            event = stack_rx.recv() => {
                if let Some(event) = event {
                    tcp_stack_dirty |= apply_or_delay_stack_event(
                        event,
                        &mut delayed_stack_events,
                        &mut tcp_flows,
                        &mut flow_budget_state,
                        &mut udp_flows,
                        &mut device,
                        Some(tun.as_ref()),
                    );
                }
            }
            completion = async {
                match udp_admission.as_mut() {
                    Some(state) if !state.tasks.is_empty() => state.tasks.join_next().await,
                    _ => std::future::pending().await,
                }
            } => {
                if let (Some(state), Some(completion)) = (udp_admission.as_mut(), completion) {
                    state.complete(completion);
                }
            }
            result = flow_budget_state.dns_routes.tasks.join_next(), if !flow_budget_state.dns_routes.tasks.is_empty() => {
                match result {
                    Some(Ok(completion)) => {
                        let outcome = dns_routes::complete(
                            completion,
                            &mut udp_flows,
                            &mut udp_admission,
                            &mut flow_budget_state,
                            &runtime_context,
                            &shutdown,
                            &mut udp_tasks,
                        ).await;
                        if matches!(outcome, TunPacketOutcome::QueueClosed) {
                            break;
                        }
                    }
                    Some(Err(error)) => {
                        flow_budget_state.dns_routes.failed(&error);
                        log_bridge_task_result(Err(error), &runtime_context.runtime_logger);
                    }
                    None => {}
                }
            }
            () = upload_capacity.capacity_available.notified() => {
                tcp_stack_dirty = true;
            }
            joined = bridge_tasks.join_next(), if !bridge_tasks.is_empty() => {
                if let Some(result) = joined {
                    log_bridge_task_result(result, &runtime_context.runtime_logger);
                }
            }
            joined = udp_tasks.join_next(), if !udp_tasks.is_empty() => {
                if let Some(result) = joined {
                    log_bridge_task_result(result, &runtime_context.runtime_logger);
                }
            }
            () = sleep(sleep_for.duration.unwrap_or_default()), if sleep_for.duration.is_some() => {
                timer_expired = true;
            }
        }
        #[cfg(test)]
        idle_tests::count_loop_turn();
        let mut activity = !timer_expired;
        activity |= drain_completed_tasks(
            &mut bridge_tasks,
            &runtime_context.runtime_logger,
            MAX_BRIDGE_TASK_COMPLETIONS_PER_TICK,
        ) > 0;
        activity |= drain_completed_tasks(
            &mut udp_tasks,
            &runtime_context.runtime_logger,
            MAX_UDP_TASK_COMPLETIONS_PER_TICK,
        ) > 0;

        for _ in 0..MAX_TUN_INBOUND_DRAIN_PER_TICK {
            let packet = match udp_admission
                .as_mut()
                .and_then(admission::UdpAdmission::pop_ready)
            {
                Some(packet) => Ok(Some(packet)),
                None => tun.try_poll_inbound().await,
            };
            match packet {
                Ok(Some(packet)) => {
                    activity = true;
                    match process_tun_packet(
                        packet,
                        &tun,
                        &mut iface,
                        &mut sockets,
                        &mut tcp_listeners,
                        &mut tcp_flows,
                        &mut udp_flows,
                        &mut udp_admission,
                        &mut flow_budget_state,
                        &runtime_context,
                        shutdown.clone(),
                        &mut bridge_tasks,
                        &mut udp_tasks,
                        &mut device,
                    )
                    .await
                    .tcp_stack_dirty()
                    {
                        Some(dirty) => tcp_stack_dirty |= dirty,
                        None => break 'runtime,
                    }
                }
                Ok(None) => break,
                Err(TunError::QueueClosed) => break 'runtime,
                Err(_) => {}
            }
        }

        tcp_stack_dirty |= drain_stack_events(
            &mut stack_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            Some(tun.as_ref()),
        );
        let housekeeping_now = TokioInstant::now();
        let housekeeping_due = housekeeping.is_due(housekeeping_now);
        if housekeeping_due {
            tcp_stack_dirty |= abort_stalled_closed_tcp_flows(
                &mut sockets,
                &tcp_flows,
                &mut tcp_close_waits,
                housekeeping_now,
            );
        }
        activity |= tcp_stack_dirty;
        let outbound_backpressured = match flush_tun_outbound(&tun, &mut device).await {
            TunOutboundFlush::Complete => false,
            TunOutboundFlush::Backpressured => true,
            TunOutboundFlush::QueueClosed => break,
        };
        if !outbound_backpressured
            && (tcp_stack_dirty || (timer_expired && sleep_for.drive_tcp_stack_on_expiry))
        {
            drive_tun_tcp_stack(
                &tun,
                &mut iface,
                &mut device,
                &mut sockets,
                &mut tcp_listeners,
                &mut tcp_flows,
                &mut flow_budget_state,
                &runtime_context,
                shutdown.clone(),
                &mut bridge_tasks,
                tcp_stack_dirty,
            );
            tcp_stack_driven = true;
            tcp_stack_dirty = false;

            if drain_stack_events(
                &mut stack_rx,
                &mut delayed_stack_events,
                &mut tcp_flows,
                &mut flow_budget_state,
                &mut udp_flows,
                &mut device,
                Some(tun.as_ref()),
            ) {
                drive_tun_tcp_stack(
                    &tun,
                    &mut iface,
                    &mut device,
                    &mut sockets,
                    &mut tcp_listeners,
                    &mut tcp_flows,
                    &mut flow_budget_state,
                    &runtime_context,
                    shutdown.clone(),
                    &mut bridge_tasks,
                    true,
                );
                tcp_stack_driven = true;
            }
        }
        if tcp_stack_driven {
            activity = true;
            let now = Instant::now();
            next_smoltcp_deadline = iface.poll_at(now, &sockets);
        }

        let active_udp_tasks = udp_task_pool_size(udp_task_limit)
            .saturating_sub(runtime_context.udp_task_permits.available_permits());
        record_flow_counts(
            tun.as_ref(),
            &flow_budget_state,
            tcp_flows.len(),
            active_udp_tasks,
        );
        if housekeeping_due {
            let pool = &runtime_context.dns_tcp_connection_pool;
            pool.prune_expired(TokioInstant::now());
            let send_buffer_release =
                release_idle_tcp_send_buffers(&mut sockets, &mut tcp_flows, housekeeping_now);
            let udp_idle_sweep =
                flow_budget_state.sweep_idle_joined_udp_flows(&mut udp_flows, housekeeping_now);
            record_flow_budget_stats(
                tun.as_ref(),
                &mut flow_budget_state,
                &tcp_flows,
                active_udp_tasks,
            );
            flow_budget_state.dns_routes.prune(housekeeping_now);
            let deadline = [
                close_wait_deadline(&tcp_close_waits),
                pool.next_expiry(),
                send_buffer_release,
                udp_idle_sweep,
            ]
            .into_iter()
            .flatten()
            .min();
            housekeeping.ran(housekeeping_now, deadline);
        }
        if activity {
            housekeeping.record_activity();
        }

        let outbound_closed = matches!(
            flush_tun_outbound(&tun, &mut device).await,
            TunOutboundFlush::QueueClosed
        );
        tun.record_tun_loop_turn(std::mem::take(&mut device.stack_polls));
        if outbound_closed {
            break;
        }
    }

    bridge_tasks.abort_all();
    udp_tasks.abort_all();
    flow_budget_state.dns_routes.tasks.shutdown().await;
    while bridge_tasks.join_next().await.is_some() {}
    while udp_tasks.join_next().await.is_some() {}
}

fn log_bridge_task_result(result: Result<(), JoinError>, runtime_logger: &RuntimeLogger) {
    if let Err(error) = result {
        if error.is_cancelled() {
            return;
        }
        runtime_logger
            .error(|| format!("Debug tunBridgeTask failed error={}", ErrorCategory::Panic));
    }
}

fn drain_completed_tasks(
    tasks: &mut JoinSet<()>,
    runtime_logger: &RuntimeLogger,
    max_completions: usize,
) -> usize {
    let mut drained = 0usize;
    for _ in 0..max_completions {
        let Some(result) = tasks.try_join_next() else {
            break;
        };
        log_bridge_task_result(result, runtime_logger);
        drained += 1;
    }
    drained
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunOutboundFlush {
    Complete,
    Backpressured,
    QueueClosed,
}

async fn flush_tun_outbound(tun: &TunEndpoint, device: &mut PacketDevice) -> TunOutboundFlush {
    while let Some(packet) = device.front_outbound().cloned() {
        match tun.push_outbound(packet).await {
            Ok(()) => {
                device.pop_outbound();
            }
            Err(TunError::QueueFull) => return TunOutboundFlush::Backpressured,
            Err(TunError::QueueClosed) => return TunOutboundFlush::QueueClosed,
            Err(TunError::PacketTooLarge { .. }) => {
                device.pop_outbound();
            }
        }
    }
    TunOutboundFlush::Complete
}

#[expect(
    clippy::too_many_arguments,
    reason = "TUN stack drive owns the mutable packet-stack state"
)]
fn drive_tun_tcp_stack(
    tun: &TunEndpoint,
    iface: &mut Interface,
    device: &mut PacketDevice,
    sockets: &mut SocketSet<'static>,
    tcp_listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    context: &TunRuntimeContext,
    shutdown: watch::Receiver<bool>,
    bridge_tasks: &mut JoinSet<()>,
    tcp_state_dirty: bool,
) {
    if tcp_state_dirty || flow_budget_state.pending_total_bytes() > 0 {
        drain_tcp_remote_data_to_sockets(iface, device, sockets, tcp_flows, flow_budget_state);
    }

    // Split `Interface::poll` around the socket reads. Egress builds the ACKs
    // for the segments ingress just accepted; built before the reads, they
    // advertise the receive window still holding that data. A kernel sender
    // does not put a partial segment into a window below one MSS, so it would
    // wait for the window update of a later turn, which tokio's millisecond
    // timer delays by up to 1 ms for every full-window burst.
    let now = Instant::now();
    device.stack_polls += 1;
    iface.poll_maintenance(now);
    while iface.poll_ingress_single(now, device, sockets) != PollIngressSingleResult::None {}
    open_ready_tcp_flows(
        sockets,
        tcp_listeners,
        tcp_flows,
        context,
        shutdown,
        bridge_tasks,
    );
    read_socket_data_to_remote(tun, sockets, tcp_flows, flow_budget_state);
    while iface.poll_egress(now, device, sockets) != PollResult::None {}
    cleanup_closed_tcp_flows(sockets, tcp_flows, flow_budget_state);
}

#[allow(clippy::too_many_arguments)]
async fn process_tun_packet(
    packet: Bytes,
    tun: &TunEndpoint,
    iface: &mut Interface,
    sockets: &mut SocketSet<'static>,
    tcp_listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    udp_admission: &mut Option<admission::UdpAdmission>,
    flow_budget_state: &mut FlowBudgetState,
    context: &TunRuntimeContext,
    shutdown: watch::Receiver<bool>,
    bridge_tasks: &mut JoinSet<()>,
    udp_tasks: &mut JoinSet<()>,
    device: &mut PacketDevice,
) -> TunPacketOutcome {
    if !valid_tun_ip_packet(&packet) {
        return TunPacketOutcome::Continue {
            tcp_stack_dirty: false,
        };
    }
    if context.tun_admission.is_some() && !admission::supported_packet(&packet) {
        return TunPacketOutcome::Continue {
            tcp_stack_dirty: false,
        };
    }
    if let Some(reply) = icmp_echo_reply(&packet) {
        return match tun.push_outbound(reply).await {
            Err(TunError::QueueClosed) => TunPacketOutcome::QueueClosed,
            Ok(()) | Err(TunError::QueueFull | TunError::PacketTooLarge { .. }) => {
                TunPacketOutcome::Continue {
                    tcp_stack_dirty: false,
                }
            }
        };
    }
    if let Some(udp_packet) = parse_udp_packet(&packet) {
        if let Some(state) = udp_admission.as_mut() {
            if !state.allow(
                &udp_packet,
                &packet,
                udp_flows,
                &context.tcp_flow_generation,
                shutdown.clone(),
            ) {
                return TunPacketOutcome::Continue {
                    tcp_stack_dirty: false,
                };
            }
        }
        return dns_routes::process(
            udp_packet,
            packet,
            udp_flows,
            udp_admission,
            flow_budget_state,
            context,
            shutdown,
            udp_tasks,
        )
        .await;
    }
    if let Some(endpoint) = tcp_syn_destination(&packet) {
        admit_tcp_listener(sockets, tcp_listeners, tcp_flows.len(), endpoint, context);
        device.push_inbound(packet);
        device.stack_polls += 1;
        iface.poll(Instant::now(), device, sockets);
        open_ready_tcp_flows(
            sockets,
            tcp_listeners,
            tcp_flows,
            context,
            shutdown,
            bridge_tasks,
        );
        return TunPacketOutcome::Continue {
            tcp_stack_dirty: true,
        };
    }
    device.push_inbound(packet);
    TunPacketOutcome::Continue {
        tcp_stack_dirty: true,
    }
}

fn valid_tun_ip_packet(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            if packet.len() < 20 {
                return false;
            }
            let header_len = usize::from(packet[0] & 0x0f) * 4;
            if header_len < 20 || packet.len() < header_len {
                return false;
            }
            let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            total_len >= header_len
                && packet.len() >= total_len
                && internet_checksum(&packet[..header_len]) == 0
        }
        Some(6) => {
            if packet.len() < 40 {
                return false;
            }
            let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            packet.len() >= 40 + payload_len
        }
        _ => false,
    }
}

#[derive(Clone)]
struct TunRuntimeContext {
    inbound_tag: Option<String>,
    sniffing: Option<InboundSniffingConfig>,
    inbound_policy: EffectivePolicy,
    config: Arc<CoreConfig>,
    outbound_router: Arc<OutboundRouter>,
    dns_resolver: Arc<dyn DnsResolver>,
    dns_bootstrap_resolver: Option<Arc<dyn DnsResolver>>,
    dns_outbound_runtime: Arc<crate::dns_outbound_runtime::DnsOutboundRuntime>,
    dns_query_transport: Option<Arc<dyn DnsQueryTransport>>,
    dns_tls_connector: Result<Arc<TlsConnector>, Arc<str>>,
    transport_dialer: Arc<TransportDialer>,
    connection_registry: Arc<ConnectionRegistry>,
    stack_tx: mpsc::Sender<StackEvent>,
    tcp_download_serial: Arc<tokio::sync::Mutex<()>>,
    tun: Arc<TunEndpoint>,
    tun_runtime_options: TunRuntimeOptions,
    tun_admission: Option<TunAdmissionPolicy>,
    runtime_policy: TunRuntimePolicy,
    tcp_pending_open_permits: Arc<Semaphore>,
    dns_tcp_flow_permits: Arc<Semaphore>,
    dns_tcp_connection_pool: Arc<dns_proxy::DnsTcpConnectionPool>,
    tcp_flow_generation: Arc<AtomicU64>,
    udp_task_permits: Arc<Semaphore>,
    dns_udp_task_permits: Arc<Semaphore>,
    dns_mode: TunDnsMode,
    runtime_logger: RuntimeLogger,
}

fn dns_udp_task_limit(global_udp_task_limit: usize) -> usize {
    if global_udp_task_limit == 0 {
        return 0;
    }
    (global_udp_task_limit / 2).clamp(1, MAX_DNS_UDP_TASKS)
}

/// The size of `udp_task_permits`: a full flow table and every DNS query task
/// at once. Each flow in the table holds a permit and hands it over on
/// eviction, so a pool of the flow limit alone stays empty while the table is
/// full and no DNS query gets a permit; and a DNS task that borrowed from
/// such a pool takes the permit of a flow the table still has room for.
fn udp_task_pool_size(udp_flow_limit: usize) -> usize {
    udp_flow_limit.saturating_add(dns_udp_task_limit(udp_flow_limit))
}

/// The two permits a DNS query task holds: one of its own pool, which bounds
/// the queries, and one of the pool it shares with the UDP flows.
fn try_acquire_dns_udp_task_permits(
    dns_permits: &Arc<Semaphore>,
    task_permits: &Arc<Semaphore>,
) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
    let dns_permit = Arc::clone(dns_permits).try_acquire_owned().ok()?;
    let task_permit = Arc::clone(task_permits).try_acquire_owned().ok()?;
    Some((dns_permit, task_permit))
}

fn dns_tcp_flow_limit(global_tcp_flow_limit: usize) -> usize {
    if global_tcp_flow_limit == 0 {
        return 0;
    }
    (global_tcp_flow_limit / 8).clamp(1, MAX_DNS_TCP_FLOWS)
}

impl TunRuntimeContext {
    async fn send_remote_data(
        &self,
        handle: SocketHandle,
        generation: u64,
        data: Bytes,
    ) -> Result<(), ()> {
        send_remote_data(
            &self.stack_tx,
            &self.tcp_download_serial,
            handle,
            generation,
            data,
        )
        .await
    }

    fn bootstrap_dns_resolver(&self) -> &dyn DnsResolver {
        self.dns_bootstrap_resolver
            .as_deref()
            .unwrap_or(self.dns_resolver.as_ref())
    }

    fn target_from_endpoint(
        &self,
        endpoint: IpEndpoint,
        network: RoutingNetwork,
    ) -> Option<Target> {
        self.restored_target_from_endpoint(endpoint, network)
            .map(|restored| restored.target)
    }

    fn restored_target_from_endpoint(
        &self,
        endpoint: IpEndpoint,
        network: RoutingNetwork,
    ) -> Option<RestoredClientTarget> {
        let target = target_from_endpoint_with_network(endpoint, network)?;
        Some(self.dns_outbound_runtime.restore_client_target(&target))
    }

    /// The route of an app's flow: the TUN inbound and the app's address.
    fn app_route(&self, client: Option<SocketAddr>) -> xray_config::RouteContext<'_> {
        xray_config::RouteContext {
            source: client,
            ..xray_config::RouteContext::inbound(self.inbound_tag.as_deref())
        }
    }
}

#[derive(Debug)]
struct TcpFlow {
    generation: u64,
    to_remote: Option<mpsc::Sender<StackToRemoteData>>,
    task: Option<AbortHandle>,
    remote_open: bool,
    upload_queue_packets: Option<NonZeroUsize>,
    /// Bytes read from smoltcp whose upload reservation is still live.
    upload_pending: Arc<AtomicUsize>,
    upload_max_bytes: usize,
    pending_remote: VecDeque<Bytes>,
    pending_remote_bytes: usize,
    /// Bytes this flow was allowed to read from its remote and has not
    /// delivered yet and that count against the download budget: only a
    /// flow whose last read filled its limit gets such a grant.
    remote_granted_bytes: u32,
    /// The most the flow's outstanding read may take. Both read sizes
    /// are bounded by `TCP_DOWNLOAD_CHUNK_SIZE`.
    remote_read_limit: u32,
    /// The flow is downloading, by what its last read found (see
    /// [`TcpRemoteBufferPolicy::download_budget_bytes`]).
    remote_read_full: bool,
    has_deferred_remote_data: bool,
    pending_remote_delivery: Option<DownloadDelivery>,
    remote_closed: bool,
    remote_aborted: bool,
    /// The housekeeping turn that first found this flow's send buffer idle
    /// since the remote last had data for it.
    send_buffer_idle_since: Option<TokioInstant>,
}

impl TcpFlow {
    /// Bytes this flow may still read from smoltcp toward its outbound, when
    /// `share` is its part of the upload budget.
    fn upload_room(&self, share: usize) -> usize {
        self.upload_max_bytes
            .min(share)
            .saturating_sub(self.upload_pending.load(Ordering::SeqCst))
    }

    fn upload_queue_full(&self) -> bool {
        self.to_remote.as_ref().is_some_and(|sender| {
            self.upload_queue_packets.is_some_and(|limit| {
                !sender.is_closed() && sender.max_capacity() - sender.capacity() >= limit.get()
            })
        })
    }
}

impl Drop for TcpFlow {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

struct TcpListenerState {
    handle: SocketHandle,
}

#[derive(Clone)]
enum TcpBridgeDestination {
    Standard {
        /// The target dialed, and what it was before fake-IP restoration.
        restored: RestoredClientTarget,
        /// The sniffed domain routing sees in place of the dialed target,
        /// when `routeOnly` keeps an IP address dialed.
        route_target: Option<Target>,
    },
    DnsProxy {
        client_target: Target,
        plan: Arc<dns_proxy::DnsProxyPlan>,
    },
}

enum ReadyTcpFlow {
    Bridge(TcpBridgeDestination),
    FakeDns(Arc<Mutex<FakeIpMapper>>),
    Reject(&'static str, ErrorCategory),
    Closed,
}

enum AdmittedTcpFlow {
    Bridge {
        destination: TcpBridgeDestination,
        permits: TcpBridgePermits,
    },
    FakeDns {
        mapper: Arc<Mutex<FakeIpMapper>>,
        permit: OwnedSemaphorePermit,
    },
}

struct TcpBridgePermits {
    pending_open: OwnedSemaphorePermit,
    dns_flow: Option<OwnedSemaphorePermit>,
}

struct TcpDialCandidate {
    target: Target,
    /// What routing sees, when it is not `target`.
    route_target: Option<Target>,
    dns_upstream: Option<dns_proxy::DnsProxyUpstream>,
}

impl TcpBridgeDestination {
    fn standard(restored: RestoredClientTarget) -> Self {
        Self::Standard {
            restored,
            route_target: None,
        }
    }

    fn client_target(&self) -> &Target {
        match self {
            Self::Standard { restored, .. } => &restored.target,
            Self::DnsProxy {
                client_target: target,
                ..
            } => target,
        }
    }

    fn dial_candidates(&self) -> Vec<TcpDialCandidate> {
        match self {
            Self::Standard {
                restored,
                route_target,
            } => vec![TcpDialCandidate {
                target: restored.target.clone(),
                route_target: route_target.clone(),
                dns_upstream: None,
            }],
            Self::DnsProxy { plan, .. } => plan
                .upstreams()
                .iter()
                .map(|upstream| TcpDialCandidate {
                    target: upstream.target(RoutingNetwork::Tcp),
                    route_target: None,
                    dns_upstream: Some(upstream.clone()),
                })
                .collect(),
        }
    }

    fn is_dns_proxy(&self) -> bool {
        matches!(self, Self::DnsProxy { .. })
    }
}

struct TcpBridgeCloseGuard {
    handle: SocketHandle,
    generation: u64,
    stack_tx: mpsc::Sender<StackEvent>,
    armed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TcpBridgeTermination {
    Graceful,
    HostClosed,
}

impl TcpBridgeCloseGuard {
    fn new(handle: SocketHandle, generation: u64, stack_tx: mpsc::Sender<StackEvent>) -> Self {
        Self {
            handle,
            generation,
            stack_tx,
            armed: true,
        }
    }

    async fn open_for_sniffing(&mut self, handshake: Duration) -> bool {
        let opened = StackEvent::RemoteOpened {
            handle: self.handle,
            generation: self.generation,
            upload_queue_packets: None,
        };
        match tokio::time::timeout(handshake, self.stack_tx.send(opened)).await {
            Ok(result) => result.is_ok(),
            Err(_) => {
                // A full stack queue would lose the guard's best-effort abort
                // on drop. Wait for room, still cancellable by TUN shutdown.
                self.abort().await;
                false
            }
        }
    }

    async fn close(&mut self) {
        if !self.armed {
            return;
        }
        let _ = self
            .stack_tx
            .send(StackEvent::RemoteClosed {
                handle: self.handle,
                generation: self.generation,
            })
            .await;
        self.armed = false;
    }

    async fn abort(&mut self) {
        if !self.armed {
            return;
        }
        let _ = self
            .stack_tx
            .send(StackEvent::RemoteAborted {
                handle: self.handle,
                generation: self.generation,
            })
            .await;
        self.armed = false;
    }
}

impl Drop for TcpBridgeCloseGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.stack_tx.try_send(StackEvent::RemoteAborted {
                handle: self.handle,
                generation: self.generation,
            });
        }
    }
}

/// One destination of a TUN client port: a leg, whose task relays it, or a
/// destination joined to a full-cone leg of the same port, whose datagrams
/// go into that leg's queue (see [`crate::udp_cone`]).
#[derive(Debug)]
struct UdpFlow {
    to_remote: mpsc::Sender<QueuedDatagram>,
    /// The payload bytes waiting in `to_remote`.
    queued: Arc<QueuedBytes>,
    /// The flow's own generation; with [`UDP_JOINED`] set for a joined
    /// destination, so that its task's close does not remove it.
    generation: u64,
    last_used_sequence: u64,
    task: Option<AbortHandle>,
    /// One of `udp_task_permits`, held for as long as the flow is in the
    /// table: removing the flow frees its capacity at once, and an eviction
    /// hands it to the flow that takes the place. A joined destination,
    /// which has no task, and a flow that a test puts into the table by hand
    /// have none.
    permit: Option<FlowPermit>,
    /// For a full-cone leg, the [`udp_cone_node`] of its outbound, which the
    /// port's other destinations to that outbound join; for a joined
    /// destination, that of its leg; else zero.
    cone_node: u64,
}

/// The mark of a joined destination's generation.
const UDP_JOINED: u64 = 1 << 63;

impl UdpFlow {
    fn is_joined(&self) -> bool {
        self.generation & UDP_JOINED != 0
    }
}

/// One permit of a semaphore, as [`OwnedSemaphorePermit`] holds it, in half
/// the room: a UDP flow's task permit is always a single one.
#[derive(Debug)]
struct FlowPermit(Arc<Semaphore>);

impl From<OwnedSemaphorePermit> for FlowPermit {
    fn from(permit: OwnedSemaphorePermit) -> Self {
        debug_assert_eq!(permit.num_permits(), 1);
        let semaphore = Arc::clone(permit.semaphore());
        permit.forget();
        Self(semaphore)
    }
}

impl Drop for FlowPermit {
    fn drop(&mut self) {
        self.0.add_permits(1);
    }
}

/// The full-cone leg of each client port and outbound: the target its
/// flow is keyed by, under the port and the leg's [`udp_cone_node`].
type UdpConeLegs = HashMap<u64, EndpointKey>;

/// Where `client`'s leg to the outbound of `node` sits among
/// [`UdpConeLegs`]: one word for the two, so the index takes as little room
/// per leg as it can. A leg found there is checked against its flow entry.
fn udp_cone_leg_slot(client: EndpointKey, node: u64) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    client.hash(&mut hasher);
    node.hash(&mut hasher);
    hasher.finish()
}

/// Removes `key`'s flow, and for a full-cone leg its place among `legs` and
/// the destinations joined to it, whose queue it was. Every joined
/// destination keeps a connection among `joined`, so with none there the
/// table is not looked through: one removal, as for any flow.
fn remove_udp_flow_and_joined(
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    legs: &mut UdpConeLegs,
    joined: &HashMap<UdpFlowKey, ConnectionLease>,
    key: UdpFlowKey,
) -> Option<UdpFlow> {
    let removed = flows.remove(&key)?;
    if removed.cone_node != 0 && !removed.is_joined() {
        let slot = udp_cone_leg_slot(key.client, removed.cone_node);
        if legs.get(&slot) == Some(&key.target) {
            legs.remove(&slot);
        }
        if joined.is_empty() {
            return Some(removed);
        }
        flows.retain(|other, flow| {
            other.client != key.client
                || !flow.is_joined()
                || !flow.to_remote.same_channel(&removed.to_remote)
        });
    }
    Some(removed)
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct UdpFlowKey {
    client: EndpointKey,
    target: EndpointKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct EndpointKey {
    addr: IpAddr,
    port: u16,
}

impl UdpFlowKey {
    fn new(client: IpEndpoint, target: IpEndpoint) -> Self {
        Self {
            client: EndpointKey::from_endpoint(client),
            target: EndpointKey::from_endpoint(target),
        }
    }
}

impl EndpointKey {
    fn from_endpoint(endpoint: IpEndpoint) -> Self {
        Self {
            addr: match endpoint.addr {
                IpAddress::Ipv4(ip) => IpAddr::V4(ip),
                IpAddress::Ipv6(ip) => IpAddr::V6(ip),
            },
            port: endpoint.port,
        }
    }

    fn into_endpoint(self) -> IpEndpoint {
        IpEndpoint::new(IpAddress::from(self.addr), self.port)
    }

    fn socket_addr(self) -> SocketAddr {
        SocketAddr::new(self.addr, self.port)
    }
}

impl From<SocketAddr> for EndpointKey {
    fn from(addr: SocketAddr) -> Self {
        Self {
            addr: addr.ip(),
            port: addr.port(),
        }
    }
}

/// The key of the destination `joined` of `key`'s client port, or `key`
/// for the leg's own.
fn joined_flow_key(key: UdpFlowKey, joined: Option<SocketAddr>) -> UdpFlowKey {
    joined.map_or(key, |original| UdpFlowKey {
        client: key.client,
        target: original.into(),
    })
}

/// The address a reply from `source`, a socket's peer, reaches the app from
/// on the full-cone leg of `key`; `None` drops it. Every destination of a leg
/// is dialed at the app's own address, so a reply names its sender as it is:
/// a destination of the port, or a stranger. An IPv4-mapped sender of an IPv4
/// app is that IPv4 address. An unspecified address, port 0 or an address of
/// the other family names nobody the app can hear from: it answers as the
/// leg's destination while the leg has only that one, as the base delivered
/// every reply, and is dropped once it has had `several`.
fn udp_leg_reply_addr(key: UdpFlowKey, source: SocketAddr, several: bool) -> Option<IpEndpoint> {
    let addr = match key.client.addr {
        IpAddr::V4(_) => source.ip().to_canonical(),
        IpAddr::V6(_) => source.ip(),
    };
    if addr.is_unspecified() || source.port() == 0 || addr.is_ipv4() != key.client.addr.is_ipv4() {
        return (!several).then(|| key.target.into_endpoint());
    }
    Some(
        EndpointKey {
            addr,
            port: source.port(),
        }
        .into_endpoint(),
    )
}

/// [`udp_leg_reply_addr`] for the source a session names. A frame that
/// names no address, or a name, answers as the leg's destination while the
/// leg has only that one, as in Xray-core's TUN, and is dropped once it has
/// `several`.
fn udp_leg_reply_source(
    key: UdpFlowKey,
    source: Option<&Target>,
    several: bool,
) -> Option<IpEndpoint> {
    match source {
        Some(Target {
            addr: RoutingTargetAddr::Ip(ip),
            port,
            ..
        }) => udp_leg_reply_addr(key, SocketAddr::new(*ip, *port), several),
        _ => (!several).then(|| key.target.into_endpoint()),
    }
}

/// Logs a reply a full-cone leg with several destinations could not tell
/// whose it is.
fn log_dropped_udp_leg_reply(context: &TunRuntimeContext) {
    context
        .runtime_logger
        .debug(|| "Debug udpLegReplyDropped reason=no sender".to_owned());
}

/// The address a reply from `source` reaches the app from on the flow of
/// `key` when it is no full-cone leg, as every flow's did before: as the
/// destination, or through VLESS XUDP, whose frames name an address,
/// `as_named`, as that address when it is one.
fn udp_flow_reply_source(key: UdpFlowKey, source: Option<&Target>, as_named: bool) -> IpEndpoint {
    match source {
        Some(Target {
            addr: RoutingTargetAddr::Ip(ip),
            port,
            ..
        }) if as_named => EndpointKey {
            addr: *ip,
            port: *port,
        }
        .into_endpoint(),
        _ => key.target.into_endpoint(),
    }
}

/// What the flow of `key` to `target` through an outbound session,
/// `full_cone` for it, shares its client port's leg by: the outbound's
/// [`udp_cone_node`] when the target is the app's own address. Any other
/// stays a flow of its own: a name, a fake IP restored or one sniffing put in
/// place of the address, whose server resolves it and whose replies come from
/// an address this side never learns; or an address the app knows by
/// another. On a leg a reply then names its sender as the app knows it, and
/// no two destinations of a port share a dial address.
fn udp_session_cone_node(
    full_cone: bool,
    key: UdpFlowKey,
    target: &Target,
    node: OutboundNodeId,
) -> u64 {
    let own =
        target.port == key.target.port && target.addr == RoutingTargetAddr::Ip(key.target.addr);
    if full_cone && own {
        udp_cone_node(node, 0)
    } else {
        0
    }
}

/// Tells the TUN loop that a full-cone leg of `client` no longer keeps the
/// joined destination `original` of `generation`, so the next datagram to it
/// is routed again. A destination registered again under another generation,
/// including one that rejoined this same leg, is left in place. A full event
/// queue leaves the destination until the leg ends.
fn forget_udp_destination(
    context: &TunRuntimeContext,
    client: EndpointKey,
    original: SocketAddr,
    generation: u64,
) {
    let _ = context.stack_tx.try_send(StackEvent::UdpForget {
        key: UdpFlowKey {
            client,
            target: original.into(),
        },
        generation,
    });
}

/// Asks the TUN loop to join the flow `key` to its client port's leg to
/// the outbound `node`.
async fn request_udp_join(
    context: &TunRuntimeContext,
    key: UdpFlowKey,
    generation: u64,
    node: u64,
    joining: UdpJoining,
) -> UdpJoinReply {
    let (reply, joined) = oneshot::channel();
    let request = UdpJoinRequest {
        key,
        generation,
        node,
        joining,
        reply,
    };
    if context
        .stack_tx
        .send(StackEvent::UdpJoin(Box::new(request)))
        .await
        .is_err()
    {
        return UdpJoinReply::Failed;
    }
    joined.await.unwrap_or(UdpJoinReply::Failed)
}

/// Asks to join the flow `key` to `target`, full cone to the outbound of
/// `cone_node`, to its client port's leg to that outbound. Gives
/// `first_payload`, `from_stack` and `connection` back when the flow is that
/// leg and opens it; `None` when it is done, having joined the leg, its
/// datagrams moved to the leg's queue in order by the TUN loop, and written
/// its access line as accepted through `outbound`, or having failed to. The
/// joined destination keeps `connection` in the TUN loop, so the host still
/// lists it and can close it alone.
#[expect(
    clippy::too_many_arguments,
    reason = "the flow hands its queue, first datagram and connection over when it joins"
)]
async fn lead_or_join_udp_leg(
    context: &TunRuntimeContext,
    key: UdpFlowKey,
    generation: u64,
    cone_node: u64,
    target: &Target,
    outbound: &'static str,
    first_payload: Bytes,
    from_stack: UdpIngress,
    connection: ConnectionLease,
) -> Option<(Bytes, UdpIngress, ConnectionLease)> {
    let joining = UdpJoining {
        connection,
        first_payload,
        from_stack,
    };
    match request_udp_join(context, key, generation, cone_node, joining).await {
        UdpJoinReply::Leg(joining) => Some((
            joining.first_payload,
            joining.from_stack,
            joining.connection,
        )),
        UdpJoinReply::Joined => {
            crate::debug_log::log_access_accepted(&context.runtime_logger, "tun", target, outbound);
            None
        }
        UdpJoinReply::Failed => None,
    }
}

fn endpoint_socket_addr(endpoint: IpEndpoint) -> SocketAddr {
    EndpointKey::from_endpoint(endpoint).socket_addr()
}

#[derive(Debug)]
struct UdpTunPacket {
    client: IpEndpoint,
    target: IpEndpoint,
    payload: Bytes,
}

impl UdpTunPacket {
    /// The packet with a payload of its own. A packet read from a TUN
    /// descriptor shares one read buffer with the packets around it (64 KiB
    /// on Darwin and Linux), and a payload kept past the packet's turn would
    /// keep all of it alive.
    fn detached(&self) -> Self {
        Self {
            payload: Bytes::copy_from_slice(&self.payload),
            client: self.client,
            target: self.target,
        }
    }
}

#[derive(Debug)]
enum StackEvent {
    RemoteOpened {
        handle: SocketHandle,
        generation: u64,
        upload_queue_packets: Option<NonZeroUsize>,
    },
    RemoteData {
        handle: SocketHandle,
        generation: u64,
        data: Bytes,
        delivery: DownloadDelivery,
    },
    RemoteHalfClosed {
        handle: SocketHandle,
        generation: u64,
    },
    RemoteClosed {
        handle: SocketHandle,
        generation: u64,
    },
    RemoteAborted {
        handle: SocketHandle,
        generation: u64,
    },
    UdpDatagram {
        client: IpEndpoint,
        source: IpEndpoint,
        payload: Bytes,
    },
    UdpClosed {
        key: UdpFlowKey,
        generation: u64,
    },
    /// A flow routed to a full-cone outbound asks to join the port's leg
    /// to it; see [`join_udp_flow`].
    UdpJoin(Box<UdpJoinRequest>),
    /// A full-cone leg no longer keeps the joined destination `key` of this
    /// generation: the one stored with the datagram that failed. A later
    /// registration of the same key keeps its place and its connection.
    UdpForget {
        key: UdpFlowKey,
        generation: u64,
    },
}

#[derive(Debug)]
struct UdpJoinRequest {
    key: UdpFlowKey,
    generation: u64,
    node: u64,
    joining: UdpJoining,
    reply: oneshot::Sender<UdpJoinReply>,
}

/// What a flow asking to join a leg holds: its connection, the datagram in
/// hand and its queue, the datagrams sniffing read ahead first.
#[derive(Debug)]
struct UdpJoining {
    connection: ConnectionLease,
    first_payload: Bytes,
    from_stack: UdpIngress,
}

#[derive(Debug)]
enum UdpJoinReply {
    /// The flow is now the port's leg to that outbound: what it held back.
    Leg(UdpJoining),
    /// The flow joined a leg: its datagrams went, and go, to the leg's queue.
    Joined,
    /// The flow is gone; its datagrams drop.
    Failed,
}

/// Joins the flow `request` names to its client port's full-cone leg to
/// the same outbound, or makes it that leg when the port has none. The
/// joining flow keeps its key and generation, marked joined, and from here
/// on queues its datagrams, each behind its address and that generation,
/// into the leg's queue.
fn join_udp_flow(
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    budget: &mut FlowBudgetState,
    request: UdpJoinRequest,
) {
    let UdpJoinRequest {
        key,
        generation,
        node,
        joining,
        reply,
    } = request;
    if flows
        .get(&key)
        .is_none_or(|flow| flow.generation != generation)
    {
        let _ = reply.send(UdpJoinReply::Failed);
        return;
    }
    let leg = budget
        .udp_cone_legs
        .get(&udp_cone_leg_slot(key.client, node))
        .map(|target| UdpFlowKey {
            client: key.client,
            target: *target,
        })
        .filter(|leg| *leg != key)
        .and_then(|leg| flows.get(&leg).map(|flow| (leg, flow)))
        .filter(|(_, flow)| {
            flow.cone_node == node && !flow.is_joined() && !flow.to_remote.is_closed()
        })
        .map(|(leg, flow)| (leg, flow.to_remote.clone(), Arc::clone(&flow.queued)));
    let Some(flow) = flows.get_mut(&key) else {
        return;
    };
    let Some((leg, to_remote, queued)) = leg else {
        flow.cone_node = node;
        budget
            .udp_cone_legs
            .insert(udp_cone_leg_slot(key.client, node), key.target);
        let _ = reply.send(UdpJoinReply::Leg(joining));
        return;
    };
    // The datagram in hand, then those queued, go to the leg's queue in the
    // order the app sent them, before the loop forwards the destination's
    // next datagram there. The room rule counts the address, the generation
    // and the payload, which are the bytes the queue holds. The generation
    // is the one stored on the joined flow, including [`UDP_JOINED`].
    let UdpJoining {
        connection,
        first_payload,
        mut from_stack,
    } = joining;
    let original = key.target.socket_addr();
    let joined_generation = generation | UDP_JOINED;
    let mut forward = |payload: Bytes| {
        if !budget.udp_queue_has_room(&queued, joined_datagram_len(original, payload.len()))
            || to_remote
                .try_send(QueuedDatagram::to(
                    original,
                    joined_generation,
                    &payload,
                    Arc::clone(&queued),
                ))
                .is_err()
        {
            budget.record_udp_channel_drop();
        }
    };
    forward(first_payload);
    from_stack.drain_ready(&mut forward);
    drop(from_stack);
    // The task ends once it hears; its permit goes back to the pool, and
    // its handle goes without aborting it.
    flow.task = None;
    flow.permit = None;
    flow.to_remote = to_remote;
    flow.queued = queued;
    flow.generation |= UDP_JOINED;
    // The node of the leg it joined, to find the leg by.
    flow.cone_node = node;
    connection.mark_active();
    budget.udp_joined_leases.insert(key, connection);
    // The leg counts as used when its new destination last was.
    let used = flow.last_used_sequence;
    if let Some(leg) = flows.get_mut(&leg) {
        leg.last_used_sequence = leg.last_used_sequence.max(used);
    }
    let _ = reply.send(UdpJoinReply::Joined);
}

fn open_ready_tcp_flows(
    sockets: &mut SocketSet<'static>,
    listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    context: &TunRuntimeContext,
    shutdown: watch::Receiver<bool>,
    bridge_tasks: &mut JoinSet<()>,
) {
    let ready = listeners
        .iter()
        .filter_map(|(endpoint, listener)| {
            let socket = sockets.get::<tcp::Socket>(listener.handle);
            if socket.is_listening() || flows.contains_key(&listener.handle) {
                return None;
            }
            let Some(local_endpoint) = socket.local_endpoint() else {
                return Some((*endpoint, ReadyTcpFlow::Closed));
            };
            let Some(raw) = target_from_endpoint_with_network(local_endpoint, RoutingNetwork::Tcp)
            else {
                return Some((
                    *endpoint,
                    ReadyTcpFlow::Reject("TUN TCP target is invalid", ErrorCategory::Protocol),
                ));
            };
            // A local DNS adapter can take the flow immediately only if routing
            // cannot select a DNS handler, even after the client is sniffed.
            let action = if context.dns_mode.handles_endpoint(local_endpoint)
                && context.outbound_router.tun_may_select_dns(
                    &context.outbound_router.routing_policy_state(),
                    context.inbound_tag.as_deref(),
                    &raw,
                ) {
                DnsTcpAction::Pass
            } else {
                dns_proxy::tcp_action(&context.dns_mode, local_endpoint, None)
            };
            let ready = match action {
                DnsTcpAction::Pass => ReadyTcpFlow::Bridge(TcpBridgeDestination::standard(
                    context.dns_outbound_runtime.restore_client_target(&raw),
                )),
                DnsTcpAction::Proxy(plan) => ReadyTcpFlow::Bridge(TcpBridgeDestination::DnsProxy {
                    client_target: raw,
                    plan,
                }),
                DnsTcpAction::FakeIp(mapper) => ReadyTcpFlow::FakeDns(mapper),
                DnsTcpAction::Reject => {
                    ReadyTcpFlow::Reject("TUN DNS TCP proxy is unavailable", ErrorCategory::Dns)
                }
                DnsTcpAction::Outbound(_) => unreachable!("no DNS handler was passed"),
            };
            Some((*endpoint, ready))
        })
        .collect::<Vec<_>>();

    for (endpoint, ready) in ready {
        let Some(listener) = listeners.remove(&endpoint) else {
            continue;
        };
        let handle = listener.handle;
        let generation = context.tcp_flow_generation.fetch_add(1, Ordering::Relaxed);
        let admitted = match ready {
            ReadyTcpFlow::Bridge(destination) => {
                let dns_flow_permit = if destination.is_dns_proxy() {
                    match Arc::clone(&context.dns_tcp_flow_permits).try_acquire_owned() {
                        Ok(permit) => Some(permit),
                        Err(_) => {
                            record_tcp_admission_rejection(
                                context,
                                endpoint,
                                "TUN DNS TCP flow limit reached",
                                ErrorCategory::Limit,
                            );
                            insert_aborted_tcp_flow(handle, generation, flows);
                            continue;
                        }
                    }
                } else {
                    None
                };
                let pending_open_permit =
                    match Arc::clone(&context.tcp_pending_open_permits).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            record_tcp_admission_rejection(
                                context,
                                endpoint,
                                "TUN TCP pending-open limit reached",
                                ErrorCategory::Limit,
                            );
                            insert_aborted_tcp_flow(handle, generation, flows);
                            continue;
                        }
                    };
                AdmittedTcpFlow::Bridge {
                    destination,
                    permits: TcpBridgePermits {
                        pending_open: pending_open_permit,
                        dns_flow: dns_flow_permit,
                    },
                }
            }
            ReadyTcpFlow::FakeDns(mapper) => {
                let permit = match Arc::clone(&context.dns_tcp_flow_permits).try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        record_tcp_admission_rejection(
                            context,
                            endpoint,
                            "TUN fake DNS TCP flow limit reached",
                            ErrorCategory::Limit,
                        );
                        insert_aborted_tcp_flow(handle, generation, flows);
                        continue;
                    }
                };
                AdmittedTcpFlow::FakeDns { mapper, permit }
            }
            ReadyTcpFlow::Reject(reason, category) => {
                record_tcp_endpoint_rejection(context, endpoint, reason, category);
                insert_aborted_tcp_flow(handle, generation, flows);
                continue;
            }
            ReadyTcpFlow::Closed => {
                sockets.remove(handle);
                continue;
            }
        };
        let (to_remote, from_stack) =
            mpsc::channel(context.runtime_policy.tcp_upload.channel_depth);
        // Clones within this flow (including parallel DNS lookups) share the
        // serial gate; unrelated TCP flows must never share it.
        let context = TunRuntimeContext {
            tcp_download_serial: Arc::new(tokio::sync::Mutex::new(())),
            ..context.clone()
        };
        flows.insert(
            handle,
            TcpFlow {
                generation,
                to_remote: Some(to_remote),
                task: None,
                remote_open: false,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: context.runtime_policy.tcp_upload.max_flow_bytes,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                remote_granted_bytes: 0,
                remote_read_limit: first_download_read(context.runtime_policy.flows.tcp_remote)
                    as u32,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );
        let raw_tuple = context.tun_admission.as_ref().and_then(|_| {
            sockets
                .get::<tcp::Socket>(handle)
                .remote_endpoint()
                .map(|source| admission::raw_flow(generation, TCP_PROTOCOL, source, endpoint))
        });
        let task = match admitted {
            AdmittedTcpFlow::Bridge {
                destination,
                permits,
            } => match destination {
                TcpBridgeDestination::DnsProxy {
                    client_target,
                    plan,
                } => {
                    let TcpBridgePermits {
                        pending_open,
                        dns_flow,
                    } = permits;
                    spawn_admitted_tcp_bridge(
                        bridge_tasks,
                        &context,
                        raw_tuple,
                        shutdown.clone(),
                        handle,
                        generation,
                        dns_proxy::bridge_raw_dns_tcp_flow(
                            handle,
                            generation,
                            client_target,
                            plan,
                            context.clone(),
                            from_stack,
                            shutdown.clone(),
                            pending_open,
                            dns_flow,
                            false,
                            VecDeque::new(),
                        ),
                    )
                }
                destination => {
                    let client = sockets
                        .get::<tcp::Socket>(handle)
                        .remote_endpoint()
                        .map(endpoint_socket_addr);
                    spawn_admitted_tcp_bridge(
                        bridge_tasks,
                        &context,
                        raw_tuple,
                        shutdown.clone(),
                        handle,
                        generation,
                        bridge_tcp_flow(
                            handle,
                            generation,
                            destination,
                            context.clone(),
                            from_stack,
                            shutdown.clone(),
                            permits,
                            client,
                            endpoint,
                        ),
                    )
                }
            },
            AdmittedTcpFlow::FakeDns { mapper, permit } => spawn_admitted_tcp_bridge(
                bridge_tasks,
                &context,
                raw_tuple,
                shutdown.clone(),
                handle,
                generation,
                dns_proxy::bridge_fake_ip_tcp_flow(
                    handle,
                    generation,
                    mapper,
                    context.clone(),
                    from_stack,
                    shutdown.clone(),
                    permit,
                    false,
                    VecDeque::new(),
                ),
            ),
        };
        if let Some(flow) = flows.get_mut(&handle) {
            flow.task = Some(task);
        } else {
            task.abort();
        }
    }
}

// Keep the original concrete bridge future on the disabled path. Combining
// all DNS/standard bridge futures into one async match would enlarge every TCP
// task to the largest DNS variant, even when no admission callback is installed.
fn spawn_admitted_tcp_bridge<F>(
    tasks: &mut JoinSet<()>,
    context: &TunRuntimeContext,
    flow: Option<crate::TunFlow>,
    shutdown: watch::Receiver<bool>,
    handle: SocketHandle,
    generation: u64,
    bridge: F,
) -> AbortHandle
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let Some(policy) = context.tun_admission.clone() else {
        return tasks.spawn(bridge);
    };
    let stack_tx = context.stack_tx.clone();
    // Boxed: held by the task below as it is, the bridge would be in it
    // twice, once as the task received it and once where it awaits it.
    let bridge = Box::pin(bridge);
    tasks.spawn(async move {
        let mut guard = TcpBridgeCloseGuard::new(handle, generation, stack_tx);
        let allowed = match flow {
            Some(flow) => policy.admit(flow, shutdown).await,
            None => false,
        };
        if !allowed {
            guard.abort().await;
            return;
        }
        guard.armed = false;
        bridge.await;
    })
}

fn insert_aborted_tcp_flow(
    handle: SocketHandle,
    generation: u64,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
) {
    let (to_remote, from_stack) = mpsc::channel(1);
    drop(from_stack);
    flows.insert(
        handle,
        TcpFlow {
            generation,
            to_remote: Some(to_remote),
            task: None,
            remote_open: false,
            upload_queue_packets: None,
            upload_pending: Arc::default(),
            upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
            pending_remote: VecDeque::new(),
            pending_remote_bytes: 0,
            remote_granted_bytes: 0,
            remote_read_limit: 0,
            remote_read_full: false,
            has_deferred_remote_data: false,
            pending_remote_delivery: None,
            remote_closed: false,
            remote_aborted: true,
            send_buffer_idle_since: None,
        },
    );
}

fn target_from_endpoint_with_network(
    endpoint: IpEndpoint,
    network: RoutingNetwork,
) -> Option<Target> {
    let ip = match endpoint.addr {
        IpAddress::Ipv4(ip) => IpAddr::V4(ip),
        IpAddress::Ipv6(ip) => IpAddr::V6(ip),
    };
    Some(Target::new(
        RoutingTargetAddr::Ip(ip),
        endpoint.port,
        network,
    ))
}

fn normalize_dns_domain(domain: &str) -> Option<String> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    (!domain.is_empty()).then_some(domain)
}

fn parse_dns_question(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if flags & 0x8000 != 0 {
        return None;
    }
    let question_count = u16::from_be_bytes([packet[4], packet[5]]);
    if question_count != 1 {
        return None;
    }

    let mut offset = 12usize;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*packet.get(offset)?);
        offset += 1;
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 || len > 63 {
            return None;
        }
        let label_end = offset.checked_add(len)?;
        let label = std::str::from_utf8(packet.get(offset..label_end)?).ok()?;
        labels.push(label.to_owned());
        offset = label_end;
    }

    let qtype = u16::from_be_bytes([*packet.get(offset)?, *packet.get(offset + 1)?]);
    let qclass = u16::from_be_bytes([*packet.get(offset + 2)?, *packet.get(offset + 3)?]);
    let joined = labels.join(".");
    let domain = if joined.is_empty() {
        ".".to_owned()
    } else {
        normalize_dns_domain(&joined)?
    };

    Some(DnsQuestion {
        domain,
        question_end: offset + 4,
        qtype,
        qclass,
    })
}

fn build_dns_response(
    query: &[u8],
    question: &DnsQuestion,
    answer: Option<Ipv4Addr>,
    ttl: u32,
    rcode: u16,
) -> Bytes {
    let has_answer =
        rcode == DNS_RCODE_NOERROR && answer.is_some() && question.qclass == DNS_CLASS_IN;
    let request_flags = u16::from_be_bytes([query[2], query[3]]);
    let response_flags = 0x8000 | (request_flags & 0x0100) | 0x0080 | (rcode & 0x000f);
    let mut response = Vec::with_capacity(question.question_end + 16);
    response.extend_from_slice(&query[0..2]);
    response.extend_from_slice(&response_flags.to_be_bytes());
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&(has_answer as u16).to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&0_u16.to_be_bytes());
    response.extend_from_slice(&query[12..question.question_end]);

    if let Some(ip) = answer.filter(|_| has_answer) {
        response.extend_from_slice(&[0xc0, 0x0c]);
        response.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
        response.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&4_u16.to_be_bytes());
        response.extend_from_slice(&ip.octets());
    }

    Bytes::from(response)
}

fn drain_stack_events(
    stack_rx: &mut mpsc::Receiver<StackEvent>,
    delayed_stack_events: &mut VecDeque<StackEvent>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    device: &mut PacketDevice,
    tun: Option<&TunEndpoint>,
) -> bool {
    let mut tcp_stack_dirty = false;

    // Retry each deferred flow once. A blocked flow goes to the back instead
    // of preventing delivery to every other flow and to UDP/control events.
    for _ in 0..delayed_stack_events.len() {
        let event = delayed_stack_events.pop_front().expect("deferred event");
        tcp_stack_dirty |= apply_or_delay_stack_event(
            event,
            delayed_stack_events,
            tcp_flows,
            flow_budget_state,
            udp_flows,
            device,
            tun,
        );
    }

    // Bound work even when producers keep refilling the shared channel.
    for _ in 0..STACK_EVENT_CHANNEL_DEPTH {
        let Ok(event) = stack_rx.try_recv() else {
            break;
        };
        tcp_stack_dirty |= apply_or_delay_stack_event(
            event,
            delayed_stack_events,
            tcp_flows,
            flow_budget_state,
            udp_flows,
            device,
            tun,
        );
    }

    tcp_stack_dirty
}

fn apply_or_delay_stack_event(
    event: StackEvent,
    delayed_stack_events: &mut VecDeque<StackEvent>,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    device: &mut PacketDevice,
    tun: Option<&TunEndpoint>,
) -> bool {
    let tcp_stack_dirty = !matches!(
        &event,
        StackEvent::UdpDatagram { .. }
            | StackEvent::UdpClosed { .. }
            | StackEvent::UdpJoin(_)
            | StackEvent::UdpForget { .. }
    );
    match try_apply_stack_event(event, tcp_flows, flow_budget_state, udp_flows, device) {
        Ok(()) => {}
        Err(event) => {
            if let Some(tun) = tun {
                tun.record_tcp_remote_to_stack_backpressure();
            }
            delayed_stack_events.push_back(event);
        }
    }
    tcp_stack_dirty
}

fn try_apply_stack_event(
    event: StackEvent,
    tcp_flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    device: &mut PacketDevice,
) -> Result<(), StackEvent> {
    match event {
        StackEvent::RemoteOpened {
            handle,
            generation,
            upload_queue_packets,
        } => {
            if let Some(flow) = tcp_flows
                .get_mut(&handle)
                .filter(|flow| flow.generation == generation)
            {
                flow.remote_open = true;
                flow.upload_queue_packets = upload_queue_packets;
            }
        }
        StackEvent::RemoteData {
            handle,
            generation,
            data,
            delivery,
        } => {
            let Some(flow) = tcp_flows
                .get_mut(&handle)
                .filter(|flow| flow.generation == generation)
            else {
                return Ok(());
            };
            if flow.remote_aborted {
                flow.has_deferred_remote_data = false;
                return Ok(());
            }
            if !flow_budget_state.can_enqueue_remote_data(flow.pending_remote_bytes, data.len()) {
                flow.has_deferred_remote_data = true;
                return Err(StackEvent::RemoteData {
                    handle,
                    generation,
                    data,
                    delivery,
                });
            }
            flow.has_deferred_remote_data = false;
            let pending_before = flow.pending_remote_bytes;
            let held_before = pending_before.saturating_add(flow.remote_granted_bytes as usize);
            // A grant is for one read, however much the read found: what it
            // did not use goes back to the budget. A read that took all its
            // limit allowed says the remote had more; a DNS frame, which
            // does not follow the limit, does not.
            let grant = std::mem::take(&mut flow.remote_granted_bytes) as usize;
            flow_budget_state.tcp_remote.release_download_grant(grant);
            flow.remote_read_full =
                read_filled_its_limit(flow.remote_read_limit as usize, data.len());
            let next_pending_bytes = pending_before.saturating_add(data.len());
            flow.pending_remote_bytes = next_pending_bytes;
            flow_budget_state.record_pending_remote_enqueue(pending_before, data.len());
            flow_budget_state.tcp_remote.record_download_held(
                held_before,
                next_pending_bytes.saturating_add(flow.remote_granted_bytes as usize),
            );
            flow.pending_remote.push_back(data);
            debug_assert!(flow.pending_remote_delivery.is_none());
            flow.pending_remote_delivery = Some(delivery);
            acknowledge_remote_data(flow, flow_budget_state);
        }
        StackEvent::RemoteHalfClosed { handle, generation } => {
            if let Some(flow) = tcp_flows
                .get_mut(&handle)
                .filter(|flow| flow.generation == generation)
            {
                flow.remote_closed = true;
                release_remote_grant(flow, flow_budget_state);
                flow_budget_state.tcp_half_closed.insert(handle, None);
            }
        }
        StackEvent::RemoteClosed { handle, generation } => {
            if let Some(flow) = tcp_flows
                .get_mut(&handle)
                .filter(|flow| flow.generation == generation)
            {
                flow.remote_closed = true;
                flow_budget_state.tcp_half_closed.remove(&handle);
                release_remote_grant(flow, flow_budget_state);
            }
        }
        StackEvent::RemoteAborted { handle, generation } => {
            if let Some(flow) = tcp_flows
                .get_mut(&handle)
                .filter(|flow| flow.generation == generation)
            {
                flow.remote_aborted = true;
                flow_budget_state.tcp_half_closed.remove(&handle);
                release_remote_grant(flow, flow_budget_state);
                flow.pending_remote_delivery = None;
            }
        }
        StackEvent::UdpDatagram {
            client,
            source,
            payload,
        } => {
            if let Some(packet) = build_udp_packet(source, client, &payload) {
                device.push_outbound(packet);
            }
        }
        StackEvent::UdpClosed { key, generation } => {
            remove_udp_flow_generation(
                udp_flows,
                &mut flow_budget_state.udp_cone_legs,
                &flow_budget_state.udp_joined_leases,
                key,
                generation,
            );
        }
        StackEvent::UdpJoin(request) => join_udp_flow(udp_flows, flow_budget_state, *request),
        StackEvent::UdpForget { key, generation } => {
            if udp_flows
                .get(&key)
                .is_some_and(|flow| flow.is_joined() && flow.generation == generation)
            {
                udp_flows.remove(&key);
                flow_budget_state.udp_joined_leases.remove(&key);
            }
        }
    }
    Ok(())
}

fn remove_udp_flow_generation(
    udp_flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    legs: &mut UdpConeLegs,
    joined: &HashMap<UdpFlowKey, ConnectionLease>,
    key: UdpFlowKey,
    generation: u64,
) -> bool {
    if udp_flows
        .get(&key)
        .is_none_or(|flow| flow.generation != generation)
    {
        return false;
    }
    remove_udp_flow_and_joined(udp_flows, legs, joined, key);
    true
}

fn record_flow_budget_stats(
    tun: &TunEndpoint,
    flow_budget_state: &mut FlowBudgetState,
    flows: &HashMap<SocketHandle, TcpFlow>,
    active_udp_tasks: usize,
) {
    flow_budget_state.refresh_tcp_pressure_state();
    let mut max_pending_bytes = 0usize;

    for flow in flows.values() {
        if flow.pending_remote_bytes > 0 {
            max_pending_bytes = max_pending_bytes.max(flow.pending_remote_bytes);
        }
    }

    tun.record_tcp_buffer_state(TunTcpBufferState {
        remote_bytes: flow_budget_state.pending_total_bytes(),
        remote_flows: flow_budget_state.pending_flow_count(),
        remote_max_bytes: max_pending_bytes,
        upload_bytes: flow_budget_state.pending_upload_bytes(),
        upload_max_bytes: flow_budget_state.pending_upload_max_bytes(),
        total_bytes: flow_budget_state.pending_tcp_buffer_bytes(),
        per_flow_limit_bytes: flow_budget_state.per_flow_limit(),
        hard_limit_bytes: flow_budget_state.hard_total_bytes(),
        pressure_active: flow_budget_state.pressure_active(),
    });
    record_flow_counts(tun, flow_budget_state, flows.len(), active_udp_tasks);
}

fn record_flow_counts(
    tun: &TunEndpoint,
    flow_budget_state: &FlowBudgetState,
    tcp_flows: usize,
    udp_flows: usize,
) {
    tun.record_flow_budget(
        tcp_flows,
        udp_flows,
        flow_budget_state.udp_flow_limit(),
        flow_budget_state.udp_budget_drops(),
        flow_budget_state.udp_evicted_flows(),
        flow_budget_state.udp_channel_dropped_packets(),
    );
}

fn drain_tcp_remote_data_to_sockets(
    iface: &mut Interface,
    device: &mut PacketDevice,
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
) {
    let mut drained_bytes = 0usize;
    let mut polled_after_stall = false;

    for _ in 0..TCP_REMOTE_DRAIN_MAX_PASSES_PER_TICK {
        let written = write_remote_data_to_sockets(sockets, flows, flow_budget_state);
        drained_bytes = drained_bytes.saturating_add(written);

        // A remote that closed before the client's handshake ACK (such as a
        // blackhole) waits like pending data: this pass ran before the stack
        // processed that ACK, so poll and retry instead of stalling an idle
        // client until its next segment.
        let has_pending_remote_data = flow_budget_state.pending_total_bytes() > 0
            || flow_budget_state.tcp_fin_waits_for_handshake;
        if written == 0 && !has_pending_remote_data {
            break;
        }
        if written == 0 && polled_after_stall {
            break;
        }

        device.stack_polls += 1;
        iface.poll(Instant::now(), device, sockets);

        if drained_bytes >= TCP_REMOTE_DRAIN_MAX_BYTES_PER_TICK {
            break;
        }
        polled_after_stall = written == 0;
    }
}

fn write_remote_data_to_sockets(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
) -> usize {
    let mut written_bytes = 0usize;
    flow_budget_state.tcp_fin_waits_for_handshake = false;

    for (handle, flow) in flows {
        let socket = sockets.get_mut::<tcp::Socket>(*handle);
        if flow.remote_aborted {
            socket.abort();
            continue;
        }
        if !flow.pending_remote.is_empty() {
            flow.send_buffer_idle_since = None;
            grow_tcp_send_buffer(socket);
        }
        while socket.can_send() {
            let Some(front) = flow.pending_remote.front_mut() else {
                break;
            };
            let written = match socket.send_slice(front) {
                Ok(written) => written,
                Err(_) => {
                    socket.abort();
                    break;
                }
            };
            if written == 0 {
                break;
            }
            written_bytes = written_bytes.saturating_add(written);
            let pending_before = flow.pending_remote_bytes;
            let whole = written == front.len();
            if whole {
                flow.pending_remote_bytes = flow.pending_remote_bytes.saturating_sub(front.len());
                flow_budget_state.record_pending_remote_dequeue(pending_before, front.len());
                flow.pending_remote.pop_front();
            } else {
                *front = front.slice(written..);
                flow.pending_remote_bytes = flow.pending_remote_bytes.saturating_sub(written);
                flow_budget_state.record_pending_remote_dequeue(pending_before, written);
            }
            flow_budget_state.tcp_remote.record_download_held(
                pending_before.saturating_add(flow.remote_granted_bytes as usize),
                flow.pending_remote_bytes
                    .saturating_add(flow.remote_granted_bytes as usize),
            );
            if !whole {
                break;
            }
        }
        acknowledge_remote_data(flow, flow_budget_state);
        if flow.remote_closed && flow.pending_remote.is_empty() && !flow.has_deferred_remote_data {
            if socket.may_send() {
                if flow_budget_state.tcp_half_closed.contains_key(handle) {
                    // With crossed FINs, a LAST-ACK socket can close with
                    // bytes still in its ring. Drain them in CLOSE-WAIT.
                    if socket.state() == tcp::State::CloseWait && socket.can_recv() {
                        continue;
                    }
                    // ACK a tail arriving with FIN before TIME-WAIT cleanup
                    // can take the receive ring out of the polling set.
                    socket.set_ack_delay(None);
                }
                socket.close();
            } else if socket.state() == tcp::State::SynReceived {
                // smoltcp cannot send FIN while its SYN is unacknowledged.
                flow_budget_state.tcp_fin_waits_for_handshake = true;
            }
        }
    }

    written_bytes
}

fn acknowledge_remote_data(flow: &mut TcpFlow, flow_budget_state: &mut FlowBudgetState) {
    // Reserve room for the next read before letting its producer read again:
    // a full chunk under the flow's own prefetch limit, or on a profile with
    // a download budget what the flow's share of it leaves.
    if flow.remote_closed {
        flow.pending_remote_delivery = None;
        return;
    }
    if flow.pending_remote_delivery.is_none() {
        return;
    }
    let Some((grant, counted)) = flow_budget_state.tcp_remote.download_grant(
        flow.pending_remote_bytes,
        flow.remote_granted_bytes as usize,
        flow.remote_read_full,
    ) else {
        return;
    };
    let Some(delivery) = flow.pending_remote_delivery.take() else {
        return;
    };
    if counted {
        let held_before = flow
            .pending_remote_bytes
            .saturating_add(flow.remote_granted_bytes as usize);
        flow.remote_granted_bytes += grant as u32;
        flow_budget_state
            .tcp_remote
            .record_download_grant(held_before, grant);
    }
    flow.remote_read_limit = grant as u32;
    if !delivery.complete(grant) {
        release_remote_grant(flow, flow_budget_state);
    }
}

/// Whether a read that was allowed `limit` bytes and found `len` says its
/// flow is downloading: it took all it was allowed, so the remote had more.
/// A read that found less, however much, says the remote is the slower side,
/// and a flow that then goes idle must not keep a share of the budget.
fn read_filled_its_limit(limit: usize, len: usize) -> bool {
    limit > 0 && len == limit
}

/// What a TCP flow's first read from its remote may take: on a profile with
/// a download budget only what every flow may hold whatever the others do.
fn first_download_read(policy: TcpRemoteBufferPolicy) -> usize {
    if policy.download_budget_bytes.is_some() {
        TCP_DOWNLOAD_MIN_GRANT
    } else {
        TCP_DOWNLOAD_CHUNK_SIZE
    }
}

/// Gives back what a flow whose remote has ended was allowed to read.
fn release_remote_grant(flow: &mut TcpFlow, flow_budget_state: &mut FlowBudgetState) {
    let granted = std::mem::take(&mut flow.remote_granted_bytes) as usize;
    if granted == 0 {
        return;
    }
    flow_budget_state.tcp_remote.release_download_grant(granted);
    flow_budget_state.tcp_remote.record_download_held(
        flow.pending_remote_bytes.saturating_add(granted),
        flow.pending_remote_bytes,
    );
}

fn read_socket_data_to_remote(
    tun: &TunEndpoint,
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
) {
    let rx_buffer_size = tcp_rx_buffer_size(tun.mtu());
    flow_budget_state
        .tcp_upload
        .capacity_waiting
        .store(false, Ordering::SeqCst);
    // Without a budget the share does not depend on how many flows upload.
    let uploading = if flow_budget_state
        .policy
        .tcp_remote
        .upload_budget_bytes
        .is_some()
    {
        flows
            .values()
            .filter(|flow| flow.upload_pending.load(Ordering::Relaxed) > 0)
            .count()
    } else {
        0
    };
    let upload_share = flow_budget_state.upload_share(uploading);
    for (handle, flow) in flows {
        // Until the remote stream exists, leave client data in smoltcp's fixed
        // receive window instead of growing the bridge upload queues.
        if !flow.remote_open {
            continue;
        }
        let Some(to_remote) = flow.to_remote.as_ref() else {
            continue;
        };
        let socket = sockets.get_mut::<tcp::Socket>(*handle);
        // A parked socket no longer takes part in TCP polling. Drain it
        // through the same channel and byte reservations as a live socket.
        let mut parked = if socket.state() == tcp::State::Closed {
            flow_budget_state
                .tcp_half_closed
                .get_mut(handle)
                .and_then(Option::take)
        } else {
            None
        };
        if socket.can_recv() && socket.state() != tcp::State::TimeWait {
            grow_tcp_recv_buffer(socket, rx_buffer_size);
        }
        let socket = parked.as_deref_mut().unwrap_or(socket);
        while socket.can_recv() {
            if flow.upload_queue_full() {
                flow_budget_state
                    .tcp_upload
                    .capacity_waiting
                    .store(true, Ordering::SeqCst);
                if flow.upload_queue_full() {
                    tun.record_tcp_stack_to_remote_backpressure();
                    break;
                }
            }
            let mut max_read = flow_budget_state
                .available_upload_bytes()
                .min(rx_buffer_size)
                .min(flow.upload_room(upload_share));
            if max_read == 0 {
                flow_budget_state
                    .tcp_upload
                    .capacity_waiting
                    .store(true, Ordering::SeqCst);
                // Release can race with arming the wakeup. Check again after
                // registration so already-freed capacity cannot be missed.
                max_read = flow_budget_state
                    .available_upload_bytes()
                    .min(rx_buffer_size)
                    .min(flow.upload_room(upload_share));
            }
            if max_read == 0 {
                tun.record_tcp_stack_to_remote_backpressure();
                break;
            }
            let permit = match to_remote.try_reserve().or_else(|error| {
                if matches!(error, mpsc::error::TrySendError::Full(_)) {
                    flow_budget_state
                        .tcp_upload
                        .capacity_waiting
                        .store(true, Ordering::SeqCst);
                    to_remote.try_reserve()
                } else {
                    Err(error)
                }
            }) {
                Ok(permit) => permit,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    tun.record_tcp_stack_to_remote_backpressure();
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    socket.abort();
                    break;
                }
            };
            let data = match socket.recv(|data| {
                let len = data.len().min(max_read);
                (len, Bytes::copy_from_slice(&data[..len]))
            }) {
                Ok(data) => data,
                Err(_) => {
                    socket.abort();
                    break;
                }
            };
            if data.is_empty() {
                break;
            }
            let Some(reservation) = flow_budget_state
                .reserve_pending_upload(data.len(), Some(Arc::clone(&flow.upload_pending)))
            else {
                tun.record_tcp_stack_to_remote_backpressure();
                socket.abort();
                break;
            };
            tun.record_tcp_stack_to_remote(data.len());
            permit.send(StackToRemoteData::tracked(data, reservation));
        }
        // may_recv remains true while bytes preceding FIN are buffered. Drop
        // the sole sender only after draining them, including under pressure;
        // the bridge then consumes the queued tail before shutting down upload.
        if !socket.may_recv()
            && matches!(
                socket.state(),
                tcp::State::CloseWait
                    | tcp::State::Closing
                    | tcp::State::LastAck
                    | tcp::State::TimeWait
            )
        {
            flow.to_remote = None;
        } else if let Some(socket) = parked {
            flow_budget_state
                .tcp_half_closed
                .insert(*handle, Some(socket));
        }
    }
}

fn cleanup_closed_tcp_flows(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    flow_budget_state: &mut FlowBudgetState,
) {
    let closed = flows
        .iter()
        .filter_map(|(&handle, flow)| {
            let socket = sockets.get_mut::<tcp::Socket>(handle);
            if socket.is_open() {
                return None;
            }
            if let Some(parked) = flow_budget_state.tcp_half_closed.get_mut(&handle) {
                // Both FINs can be on the wire while the writer still
                // flushes data. Its terminal event releases the flow.
                if socket.state() == tcp::State::TimeWait {
                    // Egress sent the final ACK. Release both buffers now
                    // unless backpressure left bytes in the receive ring.
                    let mut finished = std::mem::replace(
                        socket,
                        tcp::Socket::new(
                            tcp::SocketBuffer::new(Vec::new()),
                            tcp::SocketBuffer::new(Vec::new()),
                        ),
                    );
                    if finished.can_recv() {
                        finished.shrink_send_buffer(Vec::new());
                        *parked = Some(Box::new(finished));
                    }
                }
                if (parked.is_some() || flow.to_remote.is_none())
                    && !flow.task.as_ref().is_some_and(AbortHandle::is_finished)
                {
                    return None;
                }
            }
            Some(handle)
        })
        .collect::<Vec<_>>();

    for handle in closed {
        flow_budget_state.tcp_half_closed.remove(&handle);
        if let Some(mut flow) = flows.remove(&handle) {
            release_remote_grant(&mut flow, flow_budget_state);
            flow_budget_state
                .tcp_remote
                .record_download_held(flow.pending_remote_bytes, 0);
            flow_budget_state.record_pending_remote_remove_flow(flow.pending_remote_bytes);
        }
        sockets.remove(handle);
    }
}

/// Since when a TUN TCP flow whose bridge is gone has come no closer to its
/// end.
#[derive(Debug, Clone, Copy)]
struct TcpCloseWait {
    /// A socket handle is used again, by a flow of another generation.
    generation: u64,
    state: tcp::State,
    /// The bytes of the remote the app has not acknowledged yet.
    undelivered: usize,
    since: TokioInstant,
}

impl TcpCloseWait {
    /// How long a flow may wait in `state`: see
    /// [`abort_stalled_closed_tcp_flows`].
    fn bound(state: tcp::State) -> Duration {
        if state == tcp::State::FinWait2 {
            TUN_TCP_LINGER
        } else {
            TUN_TCP_GIVE_UP
        }
    }

    fn deadline(&self) -> TokioInstant {
        self.since + Self::bound(self.state)
    }
}

/// When the first of `waits` runs out, if any flow waits: the TUN loop has a
/// turn then, as nothing else may wake it.
fn close_wait_deadline(waits: &HashMap<SocketHandle, TcpCloseWait>) -> Option<TokioInstant> {
    waits.values().map(TcpCloseWait::deadline).min()
}

/// Aborts the sockets of the flows whose bridge is gone and that the app does
/// not let end: smoltcp has no timer for them, and each would keep its
/// buffers and its place under the flow limit for as long as the app keeps
/// its side as it is.
///
/// A bridge that still accepts upload is not stalled. A server FIN leaves
/// the client free to keep sending, and that bridge ends on client FIN,
/// cancel, or `uplinkOnly`. These bounds apply once the bridge has closed
/// its receive side, which closes `to_remote`.
///
/// In FIN-WAIT-2 everything is delivered and nothing more goes either way,
/// and the socket is given `TUN_TCP_LINGER`. Before that the app still has
/// data to read or a FIN to acknowledge, and the socket is given
/// `TUN_TCP_GIVE_UP` since it last took any of it. `waits` holds since when
/// each one waits. True when a socket was aborted and the stack has a reset
/// to send.
fn abort_stalled_closed_tcp_flows(
    sockets: &mut SocketSet<'static>,
    flows: &HashMap<SocketHandle, TcpFlow>,
    waits: &mut HashMap<SocketHandle, TcpCloseWait>,
    now: TokioInstant,
) -> bool {
    waits.retain(|handle, _| flows.contains_key(handle));
    let mut aborted = false;
    for (handle, flow) in flows {
        let socket = sockets.get_mut::<tcp::Socket>(*handle);
        let state = socket.state();
        if (state != tcp::State::FinWait2 && !(flow.remote_closed && socket.is_open()))
            || flow
                .to_remote
                .as_ref()
                .is_some_and(|sender| !sender.is_closed())
        {
            waits.remove(handle);
            continue;
        }
        let undelivered = flow
            .pending_remote_bytes
            .saturating_add(socket.send_queue());
        let wait = waits.entry(*handle).or_insert(TcpCloseWait {
            generation: flow.generation,
            state,
            undelivered,
            since: now,
        });
        if (wait.generation, wait.state, wait.undelivered) != (flow.generation, state, undelivered)
        {
            *wait = TcpCloseWait {
                generation: flow.generation,
                state,
                undelivered,
                since: now,
            };
        }
        if now >= wait.deadline() {
            socket.abort();
            waits.remove(handle);
            aborted = true;
        }
    }
    aborted
}

fn elapsed_ms_since(start: &StdInstant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

async fn open_tcp_bridge_stream(
    outbound: &TcpOutbound,
    target: &Target,
    dns_upstream: Option<&dns_proxy::DnsProxyUpstream>,
    context: &TunRuntimeContext,
    source: Option<InboundSource>,
) -> Result<BoxedTransportStream, crate::CoreError> {
    if let Some(upstream) = dns_upstream {
        if upstream.managed_query_kind().is_some() {
            return dns_proxy::open_managed_dns_tcp_bridge(upstream, context);
        }
        if upstream.is_local() {
            let candidates = dns_proxy::resolve_freedom_dns_upstreams(upstream, context).await?;
            return Ok(crate::dns::open_local_dns_tcp_stream(
                context.transport_dialer.as_ref(),
                target,
                &candidates,
            )
            .await?);
        }
        match outbound {
            TcpOutbound::Freedom(_) => {
                let candidates =
                    dns_proxy::resolve_freedom_dns_upstreams(upstream, context).await?;
                return Ok(crate::dns::open_routed_freedom_dns_tcp_stream(
                    &outbound.freedom_dialer(&context.transport_dialer),
                    target,
                    &candidates,
                    outbound.freedom_happy_eyeballs(),
                )
                .await?);
            }
            TcpOutbound::Trojan(_)
            | TcpOutbound::Socks(_)
            | TcpOutbound::Http(_)
            | TcpOutbound::Vmess(_)
            | TcpOutbound::Shadowsocks2022(_)
            | TcpOutbound::Vless(_)
            | TcpOutbound::Hysteria(_)
            | TcpOutbound::Wireguard(_)
                if upstream
                    .socket_addr()
                    .is_some_and(socket_addr_has_nonzero_scope) =>
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "scoped IPv6 DNS upstream cannot be encoded in a VLESS target",
                )
                .into());
            }
            TcpOutbound::Trojan(_)
            | TcpOutbound::Socks(_)
            | TcpOutbound::Http(_)
            | TcpOutbound::Vmess(_)
            | TcpOutbound::Shadowsocks2022(_)
            | TcpOutbound::Vless(_)
            | TcpOutbound::Hysteria(_)
            | TcpOutbound::Wireguard(_)
            | TcpOutbound::Masque(_) => {}
            TcpOutbound::Chained { .. } => {
                if matches!(
                    outbound.primary(),
                    TcpOutbound::Vless(_)
                        | TcpOutbound::Trojan(_)
                        | TcpOutbound::Socks(_)
                        | TcpOutbound::Http(_)
                        | TcpOutbound::Vmess(_)
                        | TcpOutbound::Shadowsocks2022(_)
                ) && upstream
                    .socket_addr()
                    .is_some_and(socket_addr_has_nonzero_scope)
                {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "scoped IPv6 DNS upstream cannot be encoded in a VLESS target",
                    )
                    .into());
                }
            }
        }
    }
    let destination_resolver = match outbound.primary() {
        TcpOutbound::Freedom(_) => context.dns_resolver.as_ref(),
        TcpOutbound::Trojan(_)
        | TcpOutbound::Socks(_)
        | TcpOutbound::Http(_)
        | TcpOutbound::Vmess(_)
        | TcpOutbound::Shadowsocks2022(_)
        | TcpOutbound::Vless(_)
        | TcpOutbound::Hysteria(_)
        // MASQUE resolves destinations through its tunnel.
        | TcpOutbound::Masque(_) => context.bootstrap_dns_resolver(),
        TcpOutbound::Wireguard(_) => context.dns_resolver.as_ref(),
        TcpOutbound::Chained { .. } => unreachable!("primary outbound is never a chain wrapper"),
    };
    open_tcp_stream_with_resolvers_and_dialer(
        outbound,
        target,
        destination_resolver,
        context.bootstrap_dns_resolver(),
        &context.transport_dialer,
        source.as_ref(),
    )
    .await
}

fn socket_addr_has_nonzero_scope(addr: SocketAddr) -> bool {
    matches!(addr, SocketAddr::V6(addr) if addr.scope_id() != 0)
}

/// What a TCP flow is once it is open, for the rest of its life.
#[expect(
    clippy::large_enum_variant,
    reason = "the relay's state lives in the flow's task, which has room for it either way; \
              boxed, every flow would hold one allocation more"
)]
enum OpenTcpFlow {
    /// A relay to the outbound's stream.
    Bridge(OpenTcpBridge),
    /// A flow the DNS outbound serves.
    Dns(std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>),
}

/// A TCP flow's task: [`open_tcp_flow`], then what that returns.
#[expect(
    clippy::too_many_arguments,
    reason = "a TUN TCP flow receives its identity and shared runtime state explicitly"
)]
fn bridge_tcp_flow(
    handle: SocketHandle,
    generation: u64,
    destination: TcpBridgeDestination,
    context: TunRuntimeContext,
    from_stack: mpsc::Receiver<StackToRemoteData>,
    shutdown: watch::Receiver<bool>,
    permits: TcpBridgePermits,
    client: Option<SocketAddr>,
    endpoint: IpEndpoint,
) -> impl std::future::Future<Output = ()> + Send + 'static {
    serve_tcp_flow(open_tcp_flow(
        handle,
        generation,
        destination,
        context,
        from_stack,
        shutdown,
        permits,
        client,
        endpoint,
    ))
}

/// A TCP flow's task: `open` makes the flow, and what it returns carries it.
///
/// The open is boxed and the box is gone when the relay starts, so the task
/// is no larger than a relay for as long as the flow lives; see
/// [`bridge_tcp_flow_inner`].
fn serve_tcp_flow<F>(open: F) -> impl std::future::Future<Output = ()> + Send + 'static
where
    F: std::future::Future<Output = Option<OpenTcpFlow>> + Send + 'static,
{
    // Boxed here and not in the task: an argument of the task's future would
    // stay in it, moved out of and empty, for as long as the task lives.
    let open = Box::pin(open);
    async move {
        // The box ends with this statement.
        let mut flow = open.await;
        // Run where it is: moved into the arm, the relay's state would be in
        // the task twice.
        match &mut flow {
            Some(OpenTcpFlow::Bridge(bridge)) => bridge.run().await,
            Some(OpenTcpFlow::Dns(served)) => served.await,
            None => {}
        }
    }
}

/// Everything of a TCP flow up to its relay: sniffs it when the inbound asks
/// for that, hands it to the DNS outbound when routing sends it there, and
/// otherwise opens its outbound. `None` when the flow ended there.
#[expect(
    clippy::too_many_arguments,
    reason = "a TUN TCP flow receives its identity and shared runtime state explicitly"
)]
async fn open_tcp_flow(
    handle: SocketHandle,
    generation: u64,
    mut destination: TcpBridgeDestination,
    context: TunRuntimeContext,
    mut from_stack: mpsc::Receiver<StackToRemoteData>,
    mut shutdown: watch::Receiver<bool>,
    permits: TcpBridgePermits,
    client: Option<SocketAddr>,
    endpoint: IpEndpoint,
) -> Option<OpenTcpFlow> {
    let mut close_guard = TcpBridgeCloseGuard::new(handle, generation, context.stack_tx.clone());
    let mut client_already_opened = false;
    let mut initial_upload = VecDeque::new();
    let mut protocol = None;
    let mut attributes = None;
    if let TcpBridgeDestination::Standard { restored, .. } = &destination {
        let provenance = restored.provenance;
        let sniffed_routing = context.outbound_router.sniffed_routing();
        let sniffing_config = context
            .sniffing
            .as_ref()
            .filter(|config| should_sniff_tun_tcp(Some(config), provenance, sniffed_routing.tcp()));
        if let Some(sniffing_config) = sniffing_config {
            let opened = tokio::select! {
                biased;
                () = wait_for_tun_shutdown(&mut shutdown) => false,
                opened = close_guard.open_for_sniffing(context.inbound_policy.handshake) => opened,
            };
            if !opened {
                return None;
            }
            client_already_opened = true;
            let Some((upload, sniffed)) = read_tun_tcp_sniff_payload(
                &mut from_stack,
                &mut shutdown,
                sniffing_config,
                &restored.target,
                sniffed_routing.attributes,
            )
            .await
            else {
                close_guard.close().await;
                return None;
            };
            initial_upload = upload;
            attributes = sniffed.attributes;
            if let Some(sniffed) = sniffed.sniffed {
                protocol = Some(sniffed.protocol);
                if let Some(sniffed) = sniffed
                    .target
                    .and_then(|target| sniffed_tun_tcp_destination(restored, target))
                {
                    destination = sniffed;
                }
            }
        }
        protocol = crate::sniffing::routing_protocol(
            protocol,
            provenance == FakeIpTargetProvenance::Mapped,
            context.sniffing.as_ref(),
        );
    }

    let client_target = destination.client_target();
    let TcpBridgeDestination::Standard { route_target, .. } = &destination else {
        unreachable!("only ordinary TCP flows need a route after sniffing")
    };
    let route = xray_config::RouteContext {
        protocol: protocol.map(crate::sniffing::SniffedProtocol::name),
        attributes: attributes.as_ref(),
        ..context.app_route(client)
    };
    let node = tokio::select! {
        biased;
        () = wait_for_tun_shutdown(&mut shutdown) => return None,
        result = context.outbound_router.select_session_node_with_resolver(
            &route, route_target.as_ref().unwrap_or(client_target), client_target,
            context.dns_resolver.as_ref(),
        ) => result,
    };
    let Ok(node) = node else {
        record_tcp_target_rejection(
            &context,
            client_target,
            "TUN TCP outbound selection failed",
            ErrorCategory::Routing,
        );
        close_guard.abort().await;
        return None;
    };
    let action = if context.outbound_router.graph().node(node)?.kind() == OutboundNodeKind::Dns {
        match context.outbound_router.factory().cached_dns_outbound(node) {
            Ok(outbound) => DnsTcpAction::Outbound(outbound),
            Err(_) => {
                record_tcp_target_rejection(
                    &context,
                    client_target,
                    "TUN DNS TCP outbound is unavailable",
                    ErrorCategory::Routing,
                );
                close_guard.abort().await;
                return None;
            }
        }
    } else {
        dns_proxy::tcp_action(&context.dns_mode, endpoint, None)
    };
    let TcpBridgePermits {
        pending_open,
        dns_flow,
    } = permits;
    debug_assert!(dns_flow.is_none());
    if !matches!(action, DnsTcpAction::Pass) {
        if matches!(action, DnsTcpAction::Reject) {
            record_tcp_target_rejection(
                &context,
                client_target,
                "TUN DNS TCP proxy is unavailable",
                ErrorCategory::Dns,
            );
            close_guard.abort().await;
            return None;
        }
        let Ok(permit) = Arc::clone(&context.dns_tcp_flow_permits).try_acquire_owned() else {
            record_tcp_target_rejection(
                &context,
                client_target,
                "TUN DNS TCP flow limit reached",
                ErrorCategory::Limit,
            );
            close_guard.abort().await;
            return None;
        };
        // Each DNS bridge owns its close guard.
        close_guard.armed = false;
        let served: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> = match action {
            DnsTcpAction::Outbound(outbound) => Box::pin(dns_proxy::bridge_dns_outbound_tcp_flow(
                handle,
                generation,
                client_target.clone(),
                outbound,
                context,
                from_stack,
                shutdown,
                Some(pending_open),
                Some(permit),
                client_already_opened,
                initial_upload,
            )),
            DnsTcpAction::Proxy(plan) => Box::pin(dns_proxy::bridge_raw_dns_tcp_flow(
                handle,
                generation,
                target_from_endpoint_with_network(endpoint, RoutingNetwork::Tcp)?,
                plan,
                context,
                from_stack,
                shutdown,
                pending_open,
                Some(permit),
                client_already_opened,
                initial_upload,
            )),
            DnsTcpAction::FakeIp(mapper) => {
                drop(pending_open);
                Box::pin(dns_proxy::bridge_fake_ip_tcp_flow(
                    handle,
                    generation,
                    mapper,
                    context,
                    from_stack,
                    shutdown,
                    permit,
                    client_already_opened,
                    initial_upload,
                ))
            }
            DnsTcpAction::Pass | DnsTcpAction::Reject => unreachable!(),
        };
        return Some(OpenTcpFlow::Dns(served));
    }
    open_tcp_bridge(
        handle,
        generation,
        destination,
        context,
        from_stack,
        shutdown,
        Some(pending_open),
        None,
        close_guard,
        client_already_opened,
        true,
        None,
        None,
        initial_upload,
        client.map(InboundSource::tcp),
        Some(node),
    )
    .await
    .map(OpenTcpFlow::Bridge)
}

/// TUN opens a TCP flow before routing to sniff it, as Xray-core's
/// dispatcher sniffs every flow: for `destOverride` whatever its destination,
/// unless it is a fake IP whose domain the fake DNS knows, and for its
/// protocol and attributes when routing asks for them.
fn should_sniff_tun_tcp(
    config: Option<&InboundSniffingConfig>,
    provenance: FakeIpTargetProvenance,
    routes_by_sniffing: bool,
) -> bool {
    (crate::socks::fake_ip_allows_content_sniffing(provenance) || routes_by_sniffing)
        && crate::sniffing::should_sniff_tcp(config, routes_by_sniffing)
}

/// The destination a TCP flow takes from the domain sniffing named, or
/// `None` to keep its own. As in Xray-core, the sniffed domain routes the
/// flow and is dialed unless `routeOnly` keeps the original. A fake IP whose
/// domain the fake DNS knows keeps that domain, and one it does not know
/// dials the sniffed domain even under `routeOnly`, its address leading
/// nowhere.
fn sniffed_tun_tcp_destination(
    restored: &RestoredClientTarget,
    sniffed: crate::sniffing::SniffedTarget,
) -> Option<TcpBridgeDestination> {
    let provenance = restored.provenance;
    if !crate::socks::fake_ip_allows_content_sniffing(provenance) {
        return None;
    }
    let sniffed = crate::socks::apply_fake_ip_sniffed_dial_precedence(provenance, sniffed);
    let route_target =
        (sniffed.route_target != sniffed.dial_target).then_some(sniffed.route_target);
    Some(TcpBridgeDestination::Standard {
        restored: RestoredClientTarget {
            target: sniffed.dial_target,
            provenance,
        },
        route_target,
    })
}

async fn read_tun_tcp_sniff_payload(
    from_stack: &mut mpsc::Receiver<StackToRemoteData>,
    shutdown: &mut watch::Receiver<bool>,
    config: &InboundSniffingConfig,
    target: &Target,
    record_attributes: bool,
) -> Option<(VecDeque<StackToRemoteData>, crate::sniffing::TcpSniffed)> {
    let mut initial_upload = VecDeque::new();
    let mut sniff_buffer = BytesMut::with_capacity(crate::sniffing::TCP_SNIFF_BUFFER_SIZE);
    let timeout = sleep(crate::sniffing::TCP_SNIFF_WAIT);
    tokio::pin!(timeout);

    loop {
        let data = tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return None;
                        }
                        continue;
                    }
        () = &mut timeout => {
                        let sniffed = crate::sniffing::sniff_tcp_initial_payload(
                            config,
                            target,
                            &sniff_buffer,
                            true,
                            record_attributes,
                        )
                        .done();
                        return Some((initial_upload, sniffed));
                    }
                    data = from_stack.recv() => match data {
                        Some(data) => data,
                        // The client closed before the sniffer had enough:
                        // what it sent still goes to the destination, which
                        // then sees the close. With nothing sent there is
                        // nothing to carry.
                        None if initial_upload.is_empty() => return None,
                        None => {
                            let sniffed = crate::sniffing::sniff_tcp_initial_payload(
                                config,
                                target,
                                &sniff_buffer,
                                true,
                                record_attributes,
                            )
                            .done();
                            return Some((initial_upload, sniffed));
                        }
                    },
                };
        let full = crate::sniffing::append_tcp_sniff_segment(&mut sniff_buffer, &data.data);
        initial_upload.push_back(data);
        if let crate::sniffing::TcpSniff::Done(sniffed) = crate::sniffing::sniff_tcp_initial_payload(
            config,
            target,
            &sniff_buffer,
            full,
            record_attributes,
        ) {
            return Some((initial_upload, sniffed));
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "transparent DNS fallback transfers already-open client state into the generic bridge"
)]
async fn bridge_preopened_dns_tcp_flow(
    handle: SocketHandle,
    generation: u64,
    client_target: Target,
    plan: Arc<dns_proxy::DnsProxyPlan>,
    context: TunRuntimeContext,
    from_stack: mpsc::Receiver<StackToRemoteData>,
    shutdown: watch::Receiver<bool>,
    dns_flow_permit: Option<OwnedSemaphorePermit>,
    close_guard: TcpBridgeCloseGuard,
    initial_upload: VecDeque<StackToRemoteData>,
    client_upload_allowed: bool,
    idle_timeout_override: Option<Duration>,
    operation_timeout_override: Option<Duration>,
) {
    bridge_tcp_flow_inner(
        handle,
        generation,
        TcpBridgeDestination::DnsProxy {
            client_target,
            plan,
        },
        context,
        from_stack,
        shutdown,
        None,
        dns_flow_permit,
        close_guard,
        true,
        client_upload_allowed,
        idle_timeout_override,
        operation_timeout_override,
        initial_upload,
        None,
        None,
    )
    .await;
}

/// What a TCP relay uses of the runtime. The whole of [`TunRuntimeContext`] is
/// several times this, and with the inbound's tag and sniffing settings it
/// holds heap of its own, copied for each flow: the open needs it, and it
/// ends with the open.
struct TcpBridgeRuntime {
    tun: Arc<TunEndpoint>,
    stack_tx: mpsc::Sender<StackEvent>,
    download_serial: Arc<tokio::sync::Mutex<()>>,
    upload_policy: TcpUploadBatchPolicy,
    /// Policy values are whole seconds. Store both half-close bounds
    /// in the space of one Duration on every relay.
    downlink_only_secs: u64,
    uplink_only_secs: u64,
    /// What the flow's first read from its remote may take; the stack sets
    /// each later one.
    first_download_read: usize,
}

/// A TCP flow whose outbound is open: what its relay holds for as long as the
/// flow lives, and all that its task holds once the open is over.
struct OpenTcpBridge {
    /// Held until the flow ends, when dropping it takes the connection out
    /// of the registry. The first field, so that it is the first dropped:
    /// the connection leaves the registry before its stream closes.
    _connection: ConnectionLease,
    connection_close: watch::Receiver<bool>,
    traffic: Arc<ConnectionTraffic>,
    handle: SocketHandle,
    generation: u64,
    client_target: Target,
    runtime: TcpBridgeRuntime,
    from_stack: mpsc::Receiver<StackToRemoteData>,
    shutdown: watch::Receiver<bool>,
    remote_reader: tokio::io::ReadHalf<xray_transport::BoxedTransportStream>,
    remote_writer: tokio::io::WriteHalf<xray_transport::BoxedTransportStream>,
    outbound_tag: Option<String>,
    /// Only a runtime asked for TCP timings has them.
    timing: Option<Box<TcpFirstByteTimingEnabled>>,
    idle_timeout: Duration,
    operation_timeout: Option<Duration>,
    client_upload_allowed: bool,
    close_guard: TcpBridgeCloseGuard,
    _dns_flow_permit: Option<OwnedSemaphorePermit>,
}

impl OpenTcpBridge {
    /// Relays until the flow ends, then closes its socket in the stack.
    async fn run(&mut self) {
        let termination = match &mut self.timing {
            Some(timing) => {
                bridge_tcp_flow_loop(
                    self.handle,
                    self.generation,
                    &self.client_target,
                    &self.runtime,
                    &mut self.from_stack,
                    &mut self.shutdown,
                    &mut self.remote_reader,
                    &mut self.remote_writer,
                    self.outbound_tag.as_deref(),
                    timing.as_mut(),
                    self.idle_timeout,
                    self.operation_timeout,
                    self.client_upload_allowed,
                    &mut self.connection_close,
                    &self.traffic,
                )
                .await
            }
            None => {
                bridge_tcp_flow_loop(
                    self.handle,
                    self.generation,
                    &self.client_target,
                    &self.runtime,
                    &mut self.from_stack,
                    &mut self.shutdown,
                    &mut self.remote_reader,
                    &mut self.remote_writer,
                    self.outbound_tag.as_deref(),
                    &mut TcpFirstByteTimingDisabled,
                    self.idle_timeout,
                    self.operation_timeout,
                    self.client_upload_allowed,
                    &mut self.connection_close,
                    &self.traffic,
                )
                .await
            }
        };
        // The relay is over, and the stack is told so before anything else:
        // it finds the queue closed and resets a client that still sends,
        // instead of queueing bytes nobody will take, and what was queued
        // gives its share of the upload budget back.
        self.from_stack.close();
        while self.from_stack.try_recv().is_ok() {}
        match termination {
            TcpBridgeTermination::Graceful => {
                let _ =
                    await_with_optional_timeout(self.operation_timeout, self.close_guard.close())
                        .await;
            }
            TcpBridgeTermination::HostClosed => {
                let _ =
                    await_with_optional_timeout(self.operation_timeout, self.close_guard.abort())
                        .await;
            }
        }
    }
}

/// Opens a flow's outbound and relays it: [`open_tcp_bridge`], then
/// [`OpenTcpBridge::run`].
///
/// The open is boxed and the box is gone when the relay starts. Routing, the
/// dial and every handshake on its way take several times the room a relay
/// does, and a future that ran them and then the relay stayed that large for
/// as long as the flow lived.
#[expect(
    clippy::too_many_arguments,
    reason = "generic bridge state is shared with the pre-opened transparent DNS handoff"
)]
fn bridge_tcp_flow_inner(
    handle: SocketHandle,
    generation: u64,
    destination: TcpBridgeDestination,
    context: TunRuntimeContext,
    from_stack: mpsc::Receiver<StackToRemoteData>,
    shutdown: watch::Receiver<bool>,
    pending_open: Option<OwnedSemaphorePermit>,
    dns_flow_permit: Option<OwnedSemaphorePermit>,
    close_guard: TcpBridgeCloseGuard,
    client_already_opened: bool,
    client_upload_allowed: bool,
    idle_timeout_override: Option<Duration>,
    operation_timeout_override: Option<Duration>,
    initial_upload: VecDeque<StackToRemoteData>,
    source: Option<InboundSource>,
    selected: Option<OutboundNodeId>,
) -> impl std::future::Future<Output = ()> + Send {
    // Boxed here: as arguments of the returned future these would stay in
    // it, moved out of and empty, for as long as the flow lives.
    let open = Box::pin(open_tcp_bridge(
        handle,
        generation,
        destination,
        context,
        from_stack,
        shutdown,
        pending_open,
        dns_flow_permit,
        close_guard,
        client_already_opened,
        client_upload_allowed,
        idle_timeout_override,
        operation_timeout_override,
        initial_upload,
        source,
        selected,
    ));
    async move {
        // The box ends with this statement.
        let mut bridge = open.await;
        if let Some(bridge) = &mut bridge {
            bridge.run().await;
        }
    }
}

/// Everything of a TCP flow up to its relay: routes it, opens its outbound,
/// tells the stack, and sends on what the client sent while it waited.
/// `None` when the flow ended there.
#[expect(
    clippy::too_many_arguments,
    reason = "generic bridge state is shared with the pre-opened transparent DNS handoff"
)]
async fn open_tcp_bridge(
    handle: SocketHandle,
    generation: u64,
    destination: TcpBridgeDestination,
    context: TunRuntimeContext,
    from_stack: mpsc::Receiver<StackToRemoteData>,
    mut shutdown: watch::Receiver<bool>,
    pending_open: Option<OwnedSemaphorePermit>,
    dns_flow_permit: Option<OwnedSemaphorePermit>,
    mut close_guard: TcpBridgeCloseGuard,
    client_already_opened: bool,
    client_upload_allowed: bool,
    idle_timeout_override: Option<Duration>,
    operation_timeout_override: Option<Duration>,
    mut initial_upload: VecDeque<StackToRemoteData>,
    source: Option<InboundSource>,
    mut selected: Option<OutboundNodeId>,
) -> Option<OpenTcpBridge> {
    let collect_tcp_timings = context.tun_runtime_options.collect_tcp_timings;
    let tcp_timing_start = collect_tcp_timings.then(StdInstant::now);
    let client_target = destination.client_target().clone();
    let is_dns_proxy = destination.is_dns_proxy();
    let is_tcp443 = client_target.port == 443;
    let dns_operation_timeout =
        operation_timeout_override.unwrap_or(dns_proxy::DNS_TCP_PROXY_TOTAL_TIMEOUT);
    let dns_deadline = is_dns_proxy.then(|| TokioInstant::now() + dns_operation_timeout);
    let mut opened = None;
    let mut last_failure = None;

    let dial_candidates = destination.dial_candidates();
    let dial_candidate_count = dial_candidates.len();
    for (candidate_index, candidate) in dial_candidates.into_iter().enumerate() {
        let dial_target = candidate.target;
        let route_target = candidate.route_target;
        let dns_upstream = candidate.dns_upstream;
        let routing_inbound_tag = dns_upstream
            .as_ref()
            .map(dns_proxy::DnsProxyUpstream::inbound_tag)
            .or(context.inbound_tag.as_deref());
        // A query sent on to a configured DNS server is the built-in DNS's
        // own, with no app behind it.
        let candidate_deadline = dns_deadline.map(|total_deadline| {
            let now = TokioInstant::now();
            let remaining = total_deadline.saturating_duration_since(now);
            let remaining_candidate_count = dial_candidate_count.saturating_sub(candidate_index);
            let divisor = u32::try_from(remaining_candidate_count.max(1)).unwrap_or(u32::MAX);
            now + (remaining / divisor).min(dns_proxy::DNS_TCP_PROXY_ATTEMPT_TIMEOUT)
        });
        let selection_remaining = candidate_deadline
            .map(|deadline| deadline.saturating_duration_since(TokioInstant::now()));
        if selection_remaining.is_some_and(|remaining| remaining.is_zero()) {
            last_failure = Some((
                "DNS TCP proxy deadline elapsed".to_owned(),
                ErrorCategory::Timeout,
                None,
            ));
            break;
        }
        let outbound_result = if let Some(node) = selected.take() {
            context
                .outbound_router
                .tcp_session_outbound_for_node(node, true)
                .map(|selected| (selected.outbound, selected.tag, Some(node)))
        } else if dns_upstream
            .as_ref()
            .is_some_and(dns_proxy::DnsProxyUpstream::skip_bridge_routing)
        {
            Ok((
                TcpSessionOutbound::Transport(TcpOutbound::Freedom(FreedomOutbound::default())),
                None,
                None,
            ))
        } else {
            debug_assert!(is_dns_proxy);
            context
                .outbound_router
                .select_tcp_outbound_for_session_with_tag(
                    &xray_config::RouteContext::inbound(routing_inbound_tag),
                    &dial_target,
                    true,
                )
                .map(|selection| {
                    (
                        TcpSessionOutbound::Transport(selection.outbound),
                        selection.tag,
                        Some(selection.node),
                    )
                })
        };
        let (outbound, outbound_tag, outbound_node) = match outbound_result {
            Ok((TcpSessionOutbound::Transport(outbound), tag, node)) => (outbound, tag, node),
            Ok((TcpSessionOutbound::Blackhole(blackhole), outbound_tag, _)) => {
                drop(pending_open);
                blackhole::finish_blackholed_tcp_flow(
                    blackhole::BlackholedTcpFlow {
                        handle,
                        generation,
                        blackhole,
                        outbound_tag,
                        client_target: &client_target,
                        routing_inbound_tag,
                        client_already_opened,
                    },
                    &context,
                    from_stack,
                    shutdown,
                    close_guard,
                )
                .await;
                return None;
            }
            // A DNS handler is not a byte-stream transport for this flow.
            Ok((TcpSessionOutbound::Dns(_), _, _)) => {
                let error = crate::CoreError::NoSupportedOutbound;
                last_failure = Some((error.to_string(), ErrorCategory::from(&error), None));
                continue;
            }
            Err(error) => {
                last_failure = Some((error.to_string(), ErrorCategory::from(&error), None));
                continue;
            }
        };
        let connection = context.connection_registry.register(
            context.inbound_tag.clone(),
            outbound_tag.clone(),
            client_target.clone(),
        );
        let mut connection_close = connection.close_receiver();
        let (policy_timeout, _) =
            tcp_outbound_policy(&context.config, context.inbound_policy, &outbound);
        let open_timeout = match candidate_deadline {
            Some(deadline) => {
                let remaining = deadline.saturating_duration_since(TokioInstant::now());
                if remaining.is_zero() {
                    last_failure = Some((
                        "DNS TCP proxy candidate deadline elapsed".to_owned(),
                        ErrorCategory::Timeout,
                        outbound_tag,
                    ));
                    if dns_deadline.is_some_and(|total_deadline| {
                        total_deadline
                            .saturating_duration_since(TokioInstant::now())
                            .is_zero()
                    }) {
                        break;
                    }
                    continue;
                }
                let dns_timeout = dns_proxy::DNS_TCP_PROXY_ATTEMPT_TIMEOUT.min(remaining);
                Some(policy_timeout.map_or(dns_timeout, |timeout| timeout.min(dns_timeout)))
            }
            None => policy_timeout,
        };
        let open_result = tokio::select! {
            biased;
            () = wait_for_tun_shutdown(&mut shutdown) => return None,
            () = wait_for_connection_close(&mut connection_close) => return None,
            result = await_with_optional_timeout(
                open_timeout,
                open_tcp_bridge_stream(
                    &outbound,
                    &dial_target,
                    dns_upstream.as_ref(),
                    &context,
                    source,
                ),
            ) => result,
        };
        match open_result {
            Some(Ok(stream)) => {
                opened = Some((
                    stream,
                    outbound,
                    outbound_tag,
                    dial_target,
                    route_target,
                    routing_inbound_tag.map(ToOwned::to_owned),
                    connection,
                    connection_close,
                ));
                break;
            }
            Some(Err(error)) => {
                if let Some(node) = outbound_node {
                    context.outbound_router.report_open_error(node, &error);
                }
                last_failure = Some((error.to_string(), ErrorCategory::from(&error), outbound_tag));
            }
            None => {
                let elapsed_timeout = open_timeout.expect("a TCP open deadline elapsed");
                // A DNS upstream's share of the query deadline can be shorter
                // than the outbound's handshake, and says nothing about it.
                if let (Some(node), None) = (outbound_node, candidate_deadline) {
                    context.outbound_router.report_open_timeout(node);
                }
                last_failure = Some((
                    format!(
                        "outbound open timed out after {} ms",
                        elapsed_timeout.as_millis()
                    ),
                    ErrorCategory::Timeout,
                    outbound_tag,
                ));
            }
        }
    }
    drop(pending_open);
    let Some((
        stream,
        outbound,
        outbound_tag,
        dial_target,
        route_target,
        routing_inbound_tag,
        connection,
        mut connection_close,
    )) = opened
    else {
        let (error, category, outbound_tag) = last_failure.unwrap_or_else(|| {
            (
                "no usable DNS TCP upstream configured".to_owned(),
                ErrorCategory::Config,
                None,
            )
        });
        if context.runtime_logger.is_enabled() {
            let outbound_log_label = if outbound_tag.is_some() {
                "<configured>"
            } else {
                "untagged"
            };
            crate::debug_log::log_access_rejected(
                &context.runtime_logger,
                "tun",
                &client_target,
                category,
            );
            context.runtime_logger.error(|| {
                format!(
                    "Debug tcpOpenError target={} outbound={outbound_log_label} error={category}",
                    crate::debug_log::target_label(&client_target)
                )
            });
        }
        context.tun.record_tcp_open_error();
        record_tcp_open_error_event(
            context.tun.as_ref(),
            &client_target,
            outbound_tag.as_deref(),
            &error,
            category,
        );
        if is_dns_proxy {
            let _ =
                tokio::time::timeout(dns_proxy::DNS_TCP_PROXY_TOTAL_TIMEOUT, close_guard.abort())
                    .await;
        } else {
            close_guard.close().await;
        }
        return None;
    };
    let bridge_idle_timeout = idle_timeout_override.unwrap_or_else(|| match outbound.primary() {
        // Freedom's own timer runs at its level beside the inbound's.
        TcpOutbound::Freedom(freedom) => context
            .inbound_policy
            .conn_idle
            .min(effective_policy_for_level(&context.config, Some(freedom.level())).conn_idle),
        _ => context.inbound_policy.conn_idle,
    });
    let bridge_operation_timeout =
        is_dns_proxy.then_some(bridge_idle_timeout.min(dns_operation_timeout));
    connection.mark_active();
    let packet_transport = matches!(
        outbound.primary(),
        TcpOutbound::Hysteria(_) | TcpOutbound::Wireguard(_)
    );
    // QUIC and the WireGuard TCP stack already have send windows. A short
    // bridge queue feeds them without keeping another 8 MiB per flow in TUN.
    let upload_queue_packets = packet_transport.then_some(PACKET_TRANSPORT_UPLOAD_QUEUE_PACKETS);
    if (!client_already_opened || packet_transport)
        && !matches!(
            tokio::select! {
                biased;
                () = wait_for_connection_close(&mut connection_close) => None,
                result = await_with_optional_timeout(
                    bridge_operation_timeout,
                    context
                        .stack_tx
                        .send(StackEvent::RemoteOpened { handle, generation, upload_queue_packets }),
                ) => result,
            },
            Some(Ok(()))
        )
    {
        return None;
    }
    if context.runtime_logger.is_enabled() {
        let outbound_label = outbound_tag
            .as_deref()
            .unwrap_or_else(|| crate::debug_log::tcp_outbound_label(&outbound));
        crate::debug_log::log_route_decision(
            &context.runtime_logger,
            crate::debug_log::RouteDecisionLog {
                inbound_tag: routing_inbound_tag.as_deref(),
                network: client_target.network,
                original_target: &client_target,
                sniffed_protocol: None,
                route_target: route_target.as_ref().unwrap_or(&dial_target),
                dial_target: &dial_target,
                selected_outbound: outbound_label,
            },
        );
        crate::debug_log::log_access_accepted(
            &context.runtime_logger,
            "tun",
            &client_target,
            outbound_label,
        );
    }
    let tcp_open_duration_ms = if let Some(start) = tcp_timing_start.as_ref() {
        let duration_ms = elapsed_ms_since(start);
        context.tun.record_tcp_open_timing(duration_ms, is_tcp443);
        record_tcp_slow_flow_event(
            context.tun.as_ref(),
            &client_target,
            TunTcpSlowFlowKind::Open,
            duration_ms,
            0,
        );
        Some(duration_ms)
    } else {
        None
    };
    let connection_traffic = connection.traffic();
    let (remote_reader, mut remote_writer) = tokio::io::split(stream);
    if !initial_upload.is_empty()
        && !matches!(
            tokio::select! {
                biased;
                () = wait_for_connection_close(&mut connection_close) => None,
                result = await_with_optional_timeout(
                    bridge_operation_timeout,
                    write_prebuffered_stack_data(
                        &mut remote_writer,
                        &dial_target,
                        outbound_tag.as_deref(),
                        &mut initial_upload,
                        context.tun.as_ref(),
                        connection_traffic.as_ref(),
                    ),
                ) => result,
            },
            Some(Ok(()))
        )
    {
        context.tun.record_tcp_remote_write_error();
        let _ = await_with_optional_timeout(bridge_operation_timeout, close_guard.close()).await;
        return None;
    }
    let mut upload_policy = context.runtime_policy.tcp_upload.batch;
    if packet_transport {
        // These transports already buffer and packetize writes. Multi-megabyte
        // bridge batches only duplicate their queued data and retain large
        // allocations until the last packet is acknowledged.
        upload_policy.max_batch_bytes = upload_policy
            .max_batch_bytes
            .min(PACKET_TRANSPORT_UPLOAD_BATCH_BYTES);
    }
    let first_download_read = first_download_read(context.runtime_policy.flows.tcp_remote);
    let runtime = TcpBridgeRuntime {
        tun: context.tun,
        stack_tx: context.stack_tx,
        download_serial: context.tcp_download_serial,
        upload_policy,
        downlink_only_secs: context.inbound_policy.downlink_only.as_secs(),
        uplink_only_secs: context.inbound_policy.uplink_only.as_secs(),
        first_download_read,
    };
    let timing = match (tcp_timing_start, tcp_open_duration_ms) {
        (Some(start), Some(open_duration_ms)) => Some(Box::new(TcpFirstByteTimingEnabled::new(
            start,
            is_tcp443,
            open_duration_ms,
            outbound_tag.clone(),
        ))),
        _ => None,
    };
    Some(OpenTcpBridge {
        _connection: connection,
        connection_close,
        traffic: connection_traffic,
        handle,
        generation,
        client_target,
        runtime,
        from_stack,
        shutdown,
        remote_reader,
        remote_writer,
        outbound_tag,
        timing,
        idle_timeout: bridge_idle_timeout,
        operation_timeout: bridge_operation_timeout,
        client_upload_allowed,
        close_guard,
        _dns_flow_permit: dns_flow_permit,
    })
}

async fn wait_for_tun_shutdown(shutdown: &mut watch::Receiver<bool>) {
    if *shutdown.borrow() {
        return;
    }
    while shutdown.changed().await.is_ok() {
        if *shutdown.borrow() {
            return;
        }
    }
}

async fn write_prebuffered_stack_data<W>(
    remote_writer: &mut W,
    target: &Target,
    outbound_tag: Option<&str>,
    initial_upload: &mut VecDeque<StackToRemoteData>,
    tun: &TunEndpoint,
    traffic: &ConnectionTraffic,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let write_start = StdInstant::now();
    let mut bytes = 0usize;
    let mut messages = 0usize;
    let mut reservations = Vec::with_capacity(initial_upload.len());
    while let Some(mut data) = initial_upload.pop_front() {
        remote_writer.write_all(&data.data).await?;
        bytes = bytes.saturating_add(data.len());
        messages = messages.saturating_add(1);
        if let Some(reservation) = data.reservation.take() {
            reservations.push(reservation);
        }
    }
    let write_duration_ms = elapsed_ms_since(&write_start);
    tun.record_tcp_remote_write_wait(write_duration_ms);
    record_tcp_remote_write_slow_event(
        tun,
        target,
        outbound_tag,
        write_duration_ms,
        bytes,
        messages,
    );
    tun.record_tcp_remote_written(bytes);
    traffic.record_uplink(bytes as u64);
    let flush_start = StdInstant::now();
    remote_writer.flush().await?;
    tun.record_tcp_remote_flush_wait(elapsed_ms_since(&flush_start));
    tun.record_tcp_remote_write_batch(messages, bytes);
    drop(reservations);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn bridge_tcp_flow_loop<R, W, T>(
    handle: SocketHandle,
    generation: u64,
    target: &Target,
    runtime: &TcpBridgeRuntime,
    from_stack: &mut mpsc::Receiver<StackToRemoteData>,
    shutdown: &mut watch::Receiver<bool>,
    remote_reader: &mut R,
    remote_writer: &mut W,
    outbound_tag: Option<&str>,
    timing: &mut T,
    idle_timeout: Duration,
    operation_timeout: Option<Duration>,
    client_upload_allowed: bool,
    connection_close: &mut watch::Receiver<bool>,
    traffic: &ConnectionTraffic,
) -> TcpBridgeTermination
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    T: TcpFirstByteTiming,
{
    let mut pending_download: Option<PendingDownload<'_>> = None;
    let mut download_read_limit = runtime.first_download_read;
    let mut remote_read_end = None;
    let mut upload_open = true;
    let mut download_open = true;
    let mut active_idle_timeout = idle_timeout;
    let upload_policy = runtime.upload_policy;
    let mut upload_batch = BytesMut::new();
    let mut upload_reservations = Vec::new();
    // Keep the current upload batch alive across download/cancellation polls,
    // but return to select after each completed batch. An unbounded upload
    // loop consumes the task's cooperative budget before download can run.
    let idle_sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(idle_sleep);

    let termination = 'bridge: loop {
        let upload = async {
            let Some(data) = recv_stack_upload(from_stack, &mut upload_batch).await else {
                // Half-close the transport after its queued upload drains. Keep
                // reading: a server may generate its response only after EOF.
                return match await_with_optional_timeout(
                    operation_timeout,
                    remote_writer.shutdown(),
                )
                .await
                {
                    Some(Ok(())) => Ok(false),
                    _ => {
                        runtime.tun.record_tcp_remote_write_error();
                        Err(())
                    }
                };
            };
            if !client_upload_allowed {
                return Err(());
            }
            let write = await_with_optional_timeout(
                operation_timeout,
                write_stack_batch_to_remote(
                    remote_writer,
                    target,
                    outbound_tag,
                    data,
                    from_stack,
                    runtime.tun.as_ref(),
                    upload_policy,
                    &mut upload_batch,
                    &mut upload_reservations,
                    Some(traffic),
                ),
            )
            .await;
            if !matches!(write, Some(Ok(()))) {
                runtime.tun.record_tcp_remote_write_error();
                return Err(());
            }
            Ok(true)
        };
        tokio::pin!(upload);
        loop {
            if pending_download.is_none() {
                if let Some(end) = remote_read_end.take() {
                    match end {
                        RemoteReadEnd::Closed => {
                            runtime.tun.record_tcp_remote_closed();
                            download_open = false;
                            // The last bytes are already queued. FIN follows
                            // them. Upload continues until the client finishes,
                            // the flow is cancelled, or uplinkOnly elapses.
                            if !upload_open || !client_upload_allowed {
                                break 'bridge TcpBridgeTermination::Graceful;
                            }
                            // The stack channel can be full. Continue polling
                            // the upload and cancellation while FIN waits.
                            pending_download = Some(Box::pin(await_with_optional_timeout(
                                operation_timeout,
                                async {
                                    runtime
                                        .stack_tx
                                        .send(StackEvent::RemoteHalfClosed { handle, generation })
                                        .await
                                        .map(|()| DownloadCompletion::FinSent)
                                        .map_err(|_| ())
                                },
                            )));
                            active_idle_timeout =
                                idle_timeout.min(Duration::from_secs(runtime.uplink_only_secs));
                            idle_sleep
                                .as_mut()
                                .reset(TokioInstant::now() + active_idle_timeout);
                        }
                        RemoteReadEnd::Failed => {
                            // A failed read is not a half-close. Stop both
                            // directions and let the caller clean up.
                            runtime.tun.record_tcp_remote_read_error();
                            break 'bridge TcpBridgeTermination::Graceful;
                        }
                    }
                }
            }
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break 'bridge TcpBridgeTermination::Graceful;
                    }
                }
                () = wait_for_connection_close(connection_close) => {
                    break 'bridge TcpBridgeTermination::HostClosed;
                }
                () = &mut idle_sleep => break 'bridge TcpBridgeTermination::Graceful,
                wrote = &mut upload, if upload_open => {
                    match wrote {
                        Ok(true) => {},
                        Ok(false) => {
                            upload_open = false;
                            if !download_open {
                                break 'bridge TcpBridgeTermination::Graceful;
                            }
                            // Packet-up transports may leave their independent
                            // download open after upload EOF. Apply the configured
                            // one-direction inactivity bound, refreshed by replies.
                            active_idle_timeout = idle_timeout.min(Duration::from_secs(runtime.downlink_only_secs));
                        },
                        Err(()) => break 'bridge TcpBridgeTermination::Graceful,
                    }
                    idle_sleep.as_mut().reset(TokioInstant::now() + active_idle_timeout);
                    break;
                }
                delivered = async { pending_download.as_mut().expect("pending download").await }, if pending_download.is_some() => {
                    pending_download = None;
                    match delivered {
                        Some(Ok(DownloadCompletion::ReadGrant(grant))) => {
                            download_read_limit = grant.clamp(1, TCP_DOWNLOAD_CHUNK_SIZE);
                        }
                        Some(Ok(DownloadCompletion::FinSent)) => {}
                        _ => break 'bridge TcpBridgeTermination::Graceful,
                    }
                    idle_sleep.as_mut().reset(TokioInstant::now() + active_idle_timeout);
                }
                (data, end) = read_remote_batch(remote_reader, download_read_limit), if pending_download.is_none() && download_open => {
                    remote_read_end = end;
                    let read = data.len();
                    if read == 0 {
                        continue;
                    }
                    timing.record_first_byte(runtime.tun.as_ref(), target);
                    runtime.tun.record_tcp_remote_read(read);
                    traffic.record_downlink(read as u64);
                    timing.record_remote_read(runtime.tun.as_ref(), target, read);
                    pending_download = Some(Box::pin(await_with_optional_timeout(
                        operation_timeout,
                        async {
                            send_remote_data_granted(
                                &runtime.stack_tx,
                                &runtime.download_serial,
                                handle,
                                generation,
                                data,
                            )
                            .await
                            .map(DownloadCompletion::ReadGrant)
                        },
                    )));
                    idle_sleep
                        .as_mut()
                        .reset(TokioInstant::now() + active_idle_timeout);
                }
            }
        }
    };

    timing.record_flow_summary(runtime.tun.as_ref(), target, true);
    termination
}

fn record_tcp_open_error_event(
    tun: &TunEndpoint,
    target: &Target,
    outbound_tag: Option<&str>,
    error: impl std::fmt::Display,
    category: ErrorCategory,
) {
    tun.record_tcp_open_error_event(TunTcpOpenErrorEvent {
        target: slow_flow_target_label(target),
        outbound_tag: outbound_tag.map(ToOwned::to_owned),
        error: error.to_string(),
        category: category.label(),
    });
}

fn record_tcp_slow_flow_event(
    tun: &TunEndpoint,
    target: &Target,
    kind: TunTcpSlowFlowKind,
    open_duration_ms: u64,
    first_byte_duration_ms: u64,
) {
    let measured_duration_ms = match kind {
        TunTcpSlowFlowKind::Open => open_duration_ms,
        TunTcpSlowFlowKind::FirstByte => first_byte_duration_ms,
    };
    if measured_duration_ms <= TCP_SLOW_FLOW_THRESHOLD_MS {
        return;
    }

    tun.record_tcp_slow_flow_event(TunTcpSlowFlowEvent {
        kind,
        target: slow_flow_target_label(target),
        open_duration_ms,
        first_byte_duration_ms,
    });
}

fn record_tcp_remote_write_slow_event(
    tun: &TunEndpoint,
    target: &Target,
    outbound_tag: Option<&str>,
    duration_ms: u64,
    bytes: usize,
    messages: usize,
) {
    if duration_ms <= TCP_REMOTE_WRITE_SLOW_THRESHOLD_MS {
        return;
    }

    tun.record_tcp_remote_write_slow_event(TunTcpRemoteWriteSlowEvent {
        target: slow_flow_target_label(target),
        outbound_tag: outbound_tag.map(ToOwned::to_owned),
        duration_ms,
        bytes: bytes as u64,
        messages: messages as u64,
    });
}

#[allow(clippy::too_many_arguments)]
fn record_tcp_flow_summary_event(
    tun: &TunEndpoint,
    target: &Target,
    outbound_tag: Option<&str>,
    closed: bool,
    duration_ms: u64,
    open_duration_ms: u64,
    first_byte_duration_ms: u64,
    remote_read_bytes: u64,
    ms_to_64kib: u64,
    ms_to_128kib: u64,
    ms_to_256kib: u64,
    ms_to_512kib: u64,
    ms_to_1mib: u64,
) {
    if remote_read_bytes < TCP_FLOW_SUMMARY_MIN_BYTES {
        return;
    }

    tun.record_tcp_flow_summary_event(TunTcpFlowSummaryEvent {
        target: slow_flow_target_label(target),
        outbound_tag: outbound_tag.map(ToOwned::to_owned),
        closed,
        duration_ms,
        open_duration_ms,
        first_byte_duration_ms,
        remote_read_bytes,
        ms_to_64kib,
        ms_to_128kib,
        ms_to_256kib,
        ms_to_512kib,
        ms_to_1mib,
    });
}

fn record_udp_slow_flow_event(
    tun: &TunEndpoint,
    target: &Target,
    first_response_duration_ms: u64,
    written_bytes: u64,
    read_bytes: u64,
) {
    if target.port != 443 {
        return;
    }
    if first_response_duration_ms <= UDP_SLOW_FLOW_THRESHOLD_MS {
        return;
    }

    tun.record_udp_slow_flow_event(TunUdpSlowFlowEvent {
        target: slow_flow_target_label(target),
        first_response_duration_ms,
        written_bytes,
        read_bytes,
    });
}

fn record_udp_response_gap_event(
    tun: &TunEndpoint,
    target: &Target,
    response_gap_duration_ms: u64,
    written_bytes: u64,
    read_bytes: u64,
) {
    if target.port != 443 {
        return;
    }
    if response_gap_duration_ms <= UDP_RESPONSE_GAP_THRESHOLD_MS {
        return;
    }

    tun.record_udp_response_gap_event(TunUdpResponseGapEvent {
        target: slow_flow_target_label(target),
        response_gap_duration_ms,
        written_bytes,
        read_bytes,
    });
}

fn slow_flow_target_label(target: &Target) -> String {
    match &target.addr {
        RoutingTargetAddr::Ip(IpAddr::V6(ip)) => format!("[{ip}]:{}", target.port),
        RoutingTargetAddr::Ip(ip) => format!("{ip}:{}", target.port),
        RoutingTargetAddr::Domain(domain) => format!("{domain}:{}", target.port),
    }
}

trait TcpFirstByteTiming {
    fn record_first_byte(&mut self, tun: &TunEndpoint, target: &Target);
    fn record_remote_read(&mut self, tun: &TunEndpoint, target: &Target, bytes: usize);
    fn record_flow_summary(&mut self, tun: &TunEndpoint, target: &Target, closed: bool);
}

struct TcpFirstByteTimingDisabled;

impl TcpFirstByteTiming for TcpFirstByteTimingDisabled {
    #[inline]
    fn record_first_byte(&mut self, _tun: &TunEndpoint, _target: &Target) {}

    #[inline]
    fn record_remote_read(&mut self, _tun: &TunEndpoint, _target: &Target, _bytes: usize) {}

    #[inline]
    fn record_flow_summary(&mut self, _tun: &TunEndpoint, _target: &Target, _closed: bool) {}
}

struct TcpFirstByteTimingEnabled {
    start: StdInstant,
    is_tcp443: bool,
    outbound_tag: Option<String>,
    open_duration_ms: u64,
    first_byte_duration_ms: u64,
    remote_read_bytes: u64,
    ms_to_64kib: u64,
    ms_to_128kib: u64,
    ms_to_256kib: u64,
    ms_to_512kib: u64,
    ms_to_1mib: u64,
    recorded: bool,
    milestone_512kib_recorded: bool,
    milestone_1mib_recorded: bool,
}

impl TcpFirstByteTimingEnabled {
    fn new(
        start: StdInstant,
        is_tcp443: bool,
        open_duration_ms: u64,
        outbound_tag: Option<String>,
    ) -> Self {
        Self {
            start,
            is_tcp443,
            outbound_tag,
            open_duration_ms,
            first_byte_duration_ms: 0,
            remote_read_bytes: 0,
            ms_to_64kib: 0,
            ms_to_128kib: 0,
            ms_to_256kib: 0,
            ms_to_512kib: 0,
            ms_to_1mib: 0,
            recorded: false,
            milestone_512kib_recorded: false,
            milestone_1mib_recorded: false,
        }
    }
}

impl TcpFirstByteTiming for TcpFirstByteTimingEnabled {
    #[inline]
    fn record_first_byte(&mut self, tun: &TunEndpoint, target: &Target) {
        if self.recorded {
            return;
        }
        let first_byte_duration_ms = elapsed_ms_since(&self.start);
        self.first_byte_duration_ms = first_byte_duration_ms;
        tun.record_tcp_first_byte_timing(first_byte_duration_ms, self.is_tcp443);
        record_tcp_slow_flow_event(
            tun,
            target,
            TunTcpSlowFlowKind::FirstByte,
            self.open_duration_ms,
            first_byte_duration_ms,
        );
        self.recorded = true;
    }

    #[inline]
    fn record_remote_read(&mut self, tun: &TunEndpoint, target: &Target, bytes: usize) {
        let previous_read_bytes = self.remote_read_bytes;
        let read_bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
        self.remote_read_bytes = self.remote_read_bytes.saturating_add(read_bytes);

        if self.ms_to_64kib == 0
            && previous_read_bytes < TCP_FLOW_SUMMARY_64KIB_BYTES
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_64KIB_BYTES
        {
            self.ms_to_64kib = elapsed_ms_since(&self.start);
        }
        if self.ms_to_128kib == 0
            && previous_read_bytes < TCP_FLOW_SUMMARY_128KIB_BYTES
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_128KIB_BYTES
        {
            self.ms_to_128kib = elapsed_ms_since(&self.start);
        }
        if self.ms_to_256kib == 0
            && previous_read_bytes < TCP_FLOW_SUMMARY_256KIB_BYTES
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_256KIB_BYTES
        {
            self.ms_to_256kib = elapsed_ms_since(&self.start);
        }
        if self.ms_to_512kib == 0
            && previous_read_bytes < TCP_FLOW_SUMMARY_MIN_BYTES
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_MIN_BYTES
        {
            self.ms_to_512kib = elapsed_ms_since(&self.start);
        }
        if self.ms_to_1mib == 0
            && previous_read_bytes < TCP_FLOW_SUMMARY_MILESTONE_BYTES
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_MILESTONE_BYTES
        {
            self.ms_to_1mib = elapsed_ms_since(&self.start);
        }

        if !self.milestone_512kib_recorded && self.remote_read_bytes >= TCP_FLOW_SUMMARY_MIN_BYTES {
            self.milestone_512kib_recorded = true;
            self.record_flow_summary(tun, target, false);
        }
        if !self.milestone_1mib_recorded
            && self.remote_read_bytes >= TCP_FLOW_SUMMARY_MILESTONE_BYTES
        {
            self.milestone_1mib_recorded = true;
            self.record_flow_summary(tun, target, false);
        }
    }

    #[inline]
    fn record_flow_summary(&mut self, tun: &TunEndpoint, target: &Target, closed: bool) {
        record_tcp_flow_summary_event(
            tun,
            target,
            self.outbound_tag.as_deref(),
            closed,
            elapsed_ms_since(&self.start),
            self.open_duration_ms,
            self.first_byte_duration_ms,
            self.remote_read_bytes,
            self.ms_to_64kib,
            self.ms_to_128kib,
            self.ms_to_256kib,
            self.ms_to_512kib,
            self.ms_to_1mib,
        );
    }
}

trait UdpFirstResponseTiming {
    fn record_written(&mut self, bytes: usize);
    fn record_first_response(&mut self, tun: &TunEndpoint, target: &Target, read_bytes: usize);
}

struct UdpFirstResponseTimingDisabled;

impl UdpFirstResponseTiming for UdpFirstResponseTimingDisabled {
    #[inline]
    fn record_written(&mut self, _bytes: usize) {}

    #[inline]
    fn record_first_response(&mut self, _tun: &TunEndpoint, _target: &Target, _read_bytes: usize) {}
}

struct UdpFirstResponseTimingEnabled {
    start: StdInstant,
    written_bytes: u64,
    pending_gap_start: Option<StdInstant>,
    pending_gap_written_bytes: u64,
    recorded: bool,
}

impl UdpFirstResponseTimingEnabled {
    fn new(start: StdInstant) -> Self {
        Self {
            start,
            written_bytes: 0,
            pending_gap_start: None,
            pending_gap_written_bytes: 0,
            recorded: false,
        }
    }
}

impl UdpFirstResponseTiming for UdpFirstResponseTimingEnabled {
    #[inline]
    fn record_written(&mut self, bytes: usize) {
        if !self.recorded {
            self.written_bytes = self.written_bytes.saturating_add(bytes as u64);
            return;
        }
        if self.pending_gap_start.is_none() {
            self.pending_gap_start = Some(StdInstant::now());
        }
        self.pending_gap_written_bytes =
            self.pending_gap_written_bytes.saturating_add(bytes as u64);
    }

    #[inline]
    fn record_first_response(&mut self, tun: &TunEndpoint, target: &Target, read_bytes: usize) {
        if !self.recorded {
            self.recorded = true;
            record_udp_slow_flow_event(
                tun,
                target,
                elapsed_ms_since(&self.start),
                self.written_bytes,
                read_bytes as u64,
            );
            return;
        }

        let Some(gap_start) = self.pending_gap_start.take() else {
            return;
        };
        let written_bytes = self.pending_gap_written_bytes;
        self.pending_gap_written_bytes = 0;
        record_udp_response_gap_event(
            tun,
            target,
            elapsed_ms_since(&gap_start),
            written_bytes,
            read_bytes as u64,
        );
    }
}

/// The client's next upload chunk. The buffer `batch` coalesces chunks in is
/// kept while chunks keep coming, and given back once none has come for
/// [`TCP_BRIDGE_COALESCE_BUFFER_IDLE`] or the upload ends, so a flow whose
/// upload is idle holds none.
async fn recv_stack_upload(
    from_stack: &mut mpsc::Receiver<StackToRemoteData>,
    batch: &mut BytesMut,
) -> Option<StackToRemoteData> {
    if batch.capacity() > 0 {
        // `recv` is cancel safe: a chunk is never lost to the timeout.
        if let Ok(Some(data)) =
            tokio::time::timeout(TCP_BRIDGE_COALESCE_BUFFER_IDLE, from_stack.recv()).await
        {
            return Some(data);
        }
        *batch = BytesMut::new();
    }
    from_stack.recv().await
}

#[expect(
    clippy::too_many_arguments,
    reason = "upload batching keeps reusable scratch state and diagnostics explicit"
)]
async fn write_stack_batch_to_remote<W>(
    remote_writer: &mut W,
    target: &Target,
    outbound_tag: Option<&str>,
    first: StackToRemoteData,
    from_stack: &mut mpsc::Receiver<StackToRemoteData>,
    tun: &TunEndpoint,
    policy: TcpUploadBatchPolicy,
    batch: &mut BytesMut,
    reservations: &mut Vec<TcpUploadReservation>,
    traffic: Option<&ConnectionTraffic>,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    batch.clear();
    reservations.clear();

    let can_batch_more = policy.max_batch_messages > 1 && first.len() < policy.max_batch_bytes;
    let second = can_batch_more.then(|| from_stack.try_recv().ok()).flatten();

    if second.is_none() {
        let batch_bytes = first.len();
        let write_start = StdInstant::now();
        let write_result = remote_writer.write_all(&first.data).await;
        let write_duration_ms = elapsed_ms_since(&write_start);
        tun.record_tcp_remote_write_wait(write_duration_ms);
        record_tcp_remote_write_slow_event(
            tun,
            target,
            outbound_tag,
            write_duration_ms,
            batch_bytes,
            1,
        );
        write_result?;
        tun.record_tcp_remote_written(batch_bytes);
        if let Some(traffic) = traffic {
            traffic.record_uplink(batch_bytes as u64);
        }
        let flush_start = StdInstant::now();
        let flush_result = remote_writer.flush().await;
        tun.record_tcp_remote_flush_wait(elapsed_ms_since(&flush_start));
        flush_result?;
        tun.record_tcp_remote_write_batch(1, batch_bytes);
        return Ok(());
    }

    let mut batch_messages = 0usize;
    let mut batch_bytes = 0usize;
    let write_start = StdInstant::now();
    let mut write_result = Ok(());
    let mut queued = second;
    let mut next = Some(first);
    while let Some(mut item) = next.take() {
        if let Some(reservation) = item.reservation.take() {
            reservations.push(reservation);
        }
        batch_messages = batch_messages.saturating_add(1);
        batch_bytes = batch_bytes.saturating_add(item.data.len());
        // Coalesce chunks into writes of up to TCP_BRIDGE_COALESCE_BYTES. The
        // copy buffer never grows past that, so it is reused rather than
        // reallocated as fresh pages for every batch.
        if batch.len() + item.data.len() > TCP_BRIDGE_COALESCE_BYTES && !batch.is_empty() {
            write_result = remote_writer.write_all(batch).await;
            batch.clear();
            if write_result.is_err() {
                break;
            }
        }
        if item.data.len() > TCP_BRIDGE_COALESCE_BYTES {
            write_result = remote_writer.write_all(&item.data).await;
            if write_result.is_err() {
                break;
            }
        } else {
            batch.extend_from_slice(&item.data);
        }
        if batch_messages >= policy.max_batch_messages || batch_bytes >= policy.max_batch_bytes {
            break;
        }
        next = queued.take().or_else(|| from_stack.try_recv().ok());
    }
    if write_result.is_ok() && !batch.is_empty() {
        write_result = remote_writer.write_all(batch).await;
    }
    batch.clear();
    let write_duration_ms = elapsed_ms_since(&write_start);
    tun.record_tcp_remote_write_wait(write_duration_ms);
    record_tcp_remote_write_slow_event(
        tun,
        target,
        outbound_tag,
        write_duration_ms,
        batch_bytes,
        batch_messages,
    );
    write_result?;
    tun.record_tcp_remote_written(batch_bytes);
    if let Some(traffic) = traffic {
        traffic.record_uplink(batch_bytes as u64);
    }
    let flush_start = StdInstant::now();
    let flush_result = remote_writer.flush().await;
    tun.record_tcp_remote_flush_wait(elapsed_ms_since(&flush_start));
    flush_result?;
    tun.record_tcp_remote_write_batch(batch_messages, batch_bytes);
    // The written bytes no longer occupy the flow's upload budget. Holding the
    // reservations until the next batch would stall a stack that waits for
    // this flow's room before reading the data which starts that batch.
    reservations.clear();
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "a UDP relay takes its route and the stack's queue and permit state"
)]
fn handle_udp_packet(
    route: dns_routes::Route,
    packet: UdpTunPacket,
    original_packet: Bytes,
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    flow_budget_state: &mut FlowBudgetState,
    context: &TunRuntimeContext,
    shutdown: watch::Receiver<bool>,
    udp_tasks: &mut JoinSet<()>,
) {
    let key = UdpFlowKey::new(packet.client, packet.target);

    match flow_budget_state.admit_udp_flow(flows, key) {
        UdpFlowAdmission::Existing => {}
        UdpFlowAdmission::Admit { sequence, permit } => {
            let udp_timing_start = context
                .tun_runtime_options
                .collect_tcp_timings
                .then(StdInstant::now);
            // Only UDP/443 can need this for an ICMP rejection. Pending
            // asynchronous routes have already detached their packet.
            let original_packet = if key.target.port != 443 {
                Bytes::new()
            } else if matches!(&route, dns_routes::Route::Selected(choice) if choice.detached()) {
                original_packet
            } else {
                Bytes::copy_from_slice(&original_packet)
            };
            let opened = open_udp_flow(
                flows,
                key,
                sequence,
                permit,
                &context.udp_task_permits,
                flow_budget_state,
                udp_tasks,
                &context.stack_tx,
                |from_stack| {
                    bridge_udp_flow(
                        key,
                        sequence,
                        route,
                        original_packet,
                        context.clone(),
                        from_stack,
                        shutdown,
                        udp_timing_start,
                    )
                },
            );
            if !opened {
                return;
            }
        }
        UdpFlowAdmission::Drop => return,
    }

    forward_udp_payload(flows, key, packet.payload, flow_budget_state);
}

/// Puts an admitted flow into the table and starts its bridge on the queue
/// the flow's datagrams go to. The flow holds `evicted_permit`, the permit of
/// the flow it takes the place of, or else one of `task_permits`; false when
/// there is neither, and the datagram that asked for the flow is dropped.
#[expect(
    clippy::too_many_arguments,
    reason = "the flow table, its permit pool and its task set are separate borrows of the TUN loop"
)]
fn open_udp_flow<B>(
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    key: UdpFlowKey,
    generation: u64,
    evicted_permit: Option<FlowPermit>,
    task_permits: &Arc<Semaphore>,
    flow_budget_state: &mut FlowBudgetState,
    udp_tasks: &mut JoinSet<()>,
    stack_tx: &mpsc::Sender<StackEvent>,
    bridge: impl FnOnce(UdpIngress) -> B,
) -> bool
where
    B: std::future::Future<Output = ()> + Send + 'static,
{
    let Some(permit) = evicted_permit.or_else(|| {
        try_acquire_udp_task_permit(task_permits, flow_budget_state).map(FlowPermit::from)
    }) else {
        return false;
    };
    let (to_remote, from_stack) = mpsc::channel(UDP_BRIDGE_CHANNEL_DEPTH);
    // Boxed so the task holds the bridge once: `close_udp_flow_after` keeps
    // its argument and the `catch_unwind` wrapper around it, and inline the
    // bridge would take its size in both.
    let task = udp_tasks.spawn(close_udp_flow_after(
        stack_tx.clone(),
        key,
        generation,
        Box::pin(bridge(from_stack.into())),
    ));
    flows.insert(
        key,
        UdpFlow {
            to_remote,
            queued: flow_budget_state.udp_queued_bytes_for_new_flow(),
            generation,
            last_used_sequence: generation,
            task: Some(task),
            permit: Some(permit),
            cone_node: 0,
        },
    );
    true
}

/// Queues one datagram for an admitted flow. A full queue, by datagrams or
/// by the profile's byte limits, drops only this datagram and keeps the flow,
/// as Xray's TUN packet queue does; a closed queue means the bridge task
/// ended, so the flow is forgotten.
fn forward_udp_payload(
    flows: &mut HashMap<UdpFlowKey, UdpFlow>,
    key: UdpFlowKey,
    payload: Bytes,
    flow_budget_state: &mut FlowBudgetState,
) {
    let Some(flow) = flows.get(&key) else {
        return;
    };
    // A joined destination's datagram stores its address and registration
    // generation with the payload. A flow's own datagram stays the payload.
    let original = flow.is_joined().then(|| key.target.socket_addr());
    let len = match original {
        Some(original) => joined_datagram_len(original, payload.len()),
        None => payload.len(),
    };
    if !flow_budget_state.udp_queue_has_room(&flow.queued, len) {
        flow_budget_state.record_udp_channel_drop();
        return;
    }
    // The queue may hold the datagram for a while: give it its own
    // allocation instead of a share of the TUN read buffer.
    let datagram = match original {
        Some(original) => QueuedDatagram::to(
            original,
            flow.generation,
            &payload,
            Arc::clone(&flow.queued),
        ),
        None => QueuedDatagram::new(Bytes::copy_from_slice(&payload), Arc::clone(&flow.queued)),
    };
    match flow.to_remote.try_send(datagram) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => flow_budget_state.record_udp_channel_drop(),
        Err(mpsc::error::TrySendError::Closed(_)) => {
            flow_budget_state.record_udp_channel_drop();
            remove_udp_flow_and_joined(
                flows,
                &mut flow_budget_state.udp_cone_legs,
                &flow_budget_state.udp_joined_leases,
                key,
            );
        }
    }
}

fn try_acquire_udp_task_permit(
    permits: &Arc<Semaphore>,
    flow_budget_state: &mut FlowBudgetState,
) -> Option<OwnedSemaphorePermit> {
    match Arc::clone(permits).try_acquire_owned() {
        Ok(permit) => Some(permit),
        Err(_) => {
            flow_budget_state.record_udp_budget_drop();
            None
        }
    }
}

/// Ends a UDP flow once its bridge is over, whichever way: returned with or
/// without a close of its own, or panicked. The flow would otherwise keep its
/// place in the table, and its task permit, until the next datagram found the
/// queue closed and was dropped for it. A close sent twice is harmless: the
/// table no longer has the generation.
async fn close_udp_flow_after(
    stack_tx: mpsc::Sender<StackEvent>,
    key: UdpFlowKey,
    generation: u64,
    bridge: impl std::future::Future<Output = ()>,
) {
    // The bridge is not polled again after a panic and is dropped here, so no
    // state it left half-changed is seen. The panic goes on to the task's
    // `JoinError` once the flow is closed.
    let outcome = AssertUnwindSafe(bridge).catch_unwind().await;
    let _ = stack_tx
        .send(StackEvent::UdpClosed { key, generation })
        .await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "UDP bridge owns flow identity, routing, cancellation, and timing state"
)]
async fn bridge_udp_flow(
    key: UdpFlowKey,
    generation: u64,
    route: dns_routes::Route,
    first_packet: Bytes,
    mut context: TunRuntimeContext,
    mut from_stack: UdpIngress,
    mut shutdown: watch::Receiver<bool>,
    udp_timing_start: Option<StdInstant>,
) {
    let Some(first_payload) = read_first_tun_udp_payload(&mut from_stack, &mut shutdown).await
    else {
        return;
    };
    let (node, target, sniffed_target, from_stack) = match route {
        dns_routes::Route::Selected(choice) => {
            let (node, target, sniffed) = choice.into_targets(key);
            (node, target, sniffed, from_stack)
        }
        dns_routes::Route::Ordinary(policy) => {
            let Some(restored) = context
                .restored_target_from_endpoint(key.target.into_endpoint(), RoutingNetwork::Udp)
            else {
                return;
            };
            let (sniffed, from_stack) = sniff_tun_udp_target(
                &context,
                &restored.target,
                restored.provenance,
                &first_payload,
                from_stack,
                &mut shutdown,
                policy.sniffed_routing.protocol,
            )
            .await;
            let Ok(node) = dns_routes::select_node(&context, &policy, key, &sniffed).await else {
                crate::debug_log::log_access_rejected(
                    &context.runtime_logger,
                    "tun",
                    &sniffed.route_target,
                    ErrorCategory::Routing,
                );
                context.tun.record_udp_open_error();
                return;
            };
            (node, restored.target, sniffed, from_stack)
        }
        dns_routes::Route::Existing | dns_routes::Route::Failed => {
            unreachable!("only a new relay is admitted")
        }
    };
    let sniffed_protocol = sniffed_target.sniffed_protocol;
    let route_target = sniffed_target.route_target;
    let dial_target = sniffed_target.dial_target;
    let selected = match context
        .outbound_router
        .udp_session_outbound_for_node(node, true)
    {
        Ok(selected) => selected,
        Err(error) => {
            context.tun.record_udp_open_error();
            crate::debug_log::log_access_rejected(
                &context.runtime_logger,
                "tun",
                &route_target,
                &error,
            );
            return;
        }
    };
    if matches!(selected.outbound, UdpSessionOutbound::Dns(_)) {
        // Only a relay admitted while every pending DNS route was taken gets
        // here: a DNS outbound answers queries on its own path, which this
        // relay's table slot is not part of. Its datagrams are lost; one that
        // comes once the relay is gone is routed anew.
        context.tun.record_udp_open_error();
        crate::debug_log::log_access_rejected(
            &context.runtime_logger,
            "tun",
            &route_target,
            ErrorCategory::Limit,
        );
        return;
    }
    if context.runtime_logger.is_enabled() {
        let selected_outbound =
            selected
                .tag
                .as_deref()
                .unwrap_or_else(|| match &selected.outbound {
                    UdpSessionOutbound::Transport(outbound) => {
                        crate::debug_log::udp_outbound_label(outbound)
                    }
                    UdpSessionOutbound::Dns(_) => "dns",
                    UdpSessionOutbound::Blackhole(_) => "blackhole",
                });
        crate::debug_log::log_route_decision(
            &context.runtime_logger,
            crate::debug_log::RouteDecisionLog {
                inbound_tag: context.inbound_tag.as_deref(),
                network: target.network,
                original_target: &target,
                sniffed_protocol,
                route_target: &route_target,
                dial_target: &dial_target,
                selected_outbound,
            },
        );
    }

    let connection = context.connection_registry.register(
        context.inbound_tag.clone(),
        selected.tag.clone(),
        dial_target.clone(),
    );
    let connection_close = connection.close_receiver();
    let outbound = match selected.outbound {
        UdpSessionOutbound::Transport(outbound) => outbound,
        UdpSessionOutbound::Dns(_) => unreachable!("the DNS handler consumed its flow"),
        UdpSessionOutbound::Blackhole(blackhole) => {
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_accepted(
                    &context.runtime_logger,
                    "tun",
                    &dial_target,
                    "blackhole",
                );
            }
            drop(first_payload);
            drop(first_packet);
            blackhole::absorb_blackholed_udp_flow(
                key, generation, blackhole, &context, from_stack, shutdown, connection,
            )
            .await;
            return;
        }
    };

    // A chain's outbound opens through its hops, with this flow's dialer.
    let outbound = match outbound
        .into_flow(
            &dial_target,
            context.bootstrap_dns_resolver(),
            &context.transport_dialer,
            // The flow's client, as the TCP path names its own.
            Some(InboundSource::udp(key.client.socket_addr())),
        )
        .await
    {
        Ok((outbound, None)) => outbound,
        Ok((outbound, Some(chained))) => {
            context.transport_dialer = Arc::new(chained);
            outbound
        }
        Err(error) => {
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_rejected(
                    &context.runtime_logger,
                    "tun",
                    &dial_target,
                    &error,
                );
            }
            context.tun.record_udp_open_error();
            return;
        }
    };
    if dial_target.port == 443 {
        if let UdpOutbound::Vless(outbound) = &outbound {
            if outbound.blocks_udp443() && !outbound.udp_uses_mux(&dial_target) {
                if let Some(reply) = icmp_port_unreachable_reply(&first_packet) {
                    let _ = context.tun.push_outbound(reply).await;
                }
                if context.runtime_logger.is_enabled() {
                    crate::debug_log::log_access_rejected(
                        &context.runtime_logger,
                        "tun",
                        &dial_target,
                        ErrorCategory::Udp443,
                    );
                }
                context.tun.record_udp_vision_udp443_rejection();
                return;
            }
        }
    }
    // Only the rejection above answers the first packet; the flow may last
    // for minutes.
    drop(first_packet);

    match outbound {
        UdpOutbound::Freedom(freedom) => {
            let domain_strategy = freedom.domain_strategy().for_original_ip(key.target.addr);
            // Replies still come from the flow's own destination.
            let dial_target = freedom.redirect(&dial_target).unwrap_or(dial_target);
            bridge_udp_freedom_flow(
                key,
                generation,
                dial_target,
                domain_strategy,
                selected.node,
                freedom,
                context,
                from_stack,
                shutdown,
                udp_timing_start,
                first_payload,
                connection,
                connection_close,
            )
            .await;
        }
        UdpOutbound::Vless(outbound) if !outbound.udp_uses_mux(&dial_target) => {
            bridge_udp_vless_flow(
                key,
                generation,
                dial_target,
                outbound,
                selected.node,
                context,
                from_stack,
                shutdown,
                udp_timing_start,
                first_payload,
                connection,
                connection_close,
            )
            .await;
        }
        // Trojan, SOCKS, VMess, Shadowsocks, Hysteria, WireGuard, and VLESS
        // flows owned by its Mux pool share the datagram relay.
        outbound => {
            datagram::bridge(
                key,
                generation,
                dial_target,
                outbound,
                selected.node,
                context,
                from_stack,
                shutdown,
                first_payload,
                connection,
                connection_close,
            )
            .await
        }
    }
}

async fn read_first_tun_udp_payload(
    from_stack: &mut UdpIngress,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<Bytes> {
    tokio::select! {
        changed = shutdown.changed() => {
            if changed.is_err() || *shutdown.borrow() {
                None
            } else {
                from_stack.recv().await
            }
        }
        payload = from_stack.recv() => payload,
    }
}

#[derive(Debug)]
struct TunUdpSniffedTarget {
    route_target: Target,
    dial_target: Target,
    sniffed_protocol: Option<xray_config::SniffingDestination>,
    /// The protocol routing sees.
    protocol: Option<crate::sniffing::SniffedProtocol>,
}

impl TunUdpSniffedTarget {
    fn original(target: &Target) -> Self {
        Self {
            route_target: target.clone(),
            dial_target: target.clone(),
            sniffed_protocol: None,
            protocol: None,
        }
    }

    fn from_sniffed(
        target: &Target,
        provenance: FakeIpTargetProvenance,
        sniffed: Option<crate::sniffing::Sniffed>,
    ) -> Self {
        let protocol = sniffed.as_ref().map(|sniffed| sniffed.protocol);
        let Some(mut sniffed) = sniffed
            .and_then(|sniffed| sniffed.target)
            .filter(|_| provenance != FakeIpTargetProvenance::Mapped)
        else {
            return Self {
                protocol,
                ..Self::original(target)
            };
        };
        if provenance == FakeIpTargetProvenance::InPoolUnmapped {
            sniffed.dial_target = sniffed.route_target.clone();
        }
        let sniffed_protocol = Some(sniffed.protocol);
        Self {
            route_target: sniffed.route_target,
            dial_target: sniffed.dial_target,
            sniffed_protocol,
            protocol,
        }
    }
}

async fn sniff_tun_udp_target(
    context: &TunRuntimeContext,
    target: &Target,
    provenance: FakeIpTargetProvenance,
    first_payload: &[u8],
    from_stack: UdpIngress,
    shutdown: &mut watch::Receiver<bool>,
    routes_by_protocol: bool,
) -> (TunUdpSniffedTarget, UdpIngress) {
    let mapped = provenance == FakeIpTargetProvenance::Mapped;
    let config = context
        .sniffing
        .as_ref()
        .filter(|_| !mapped || routes_by_protocol)
        .filter(|config| crate::sniffing::should_sniff_udp(Some(config), routes_by_protocol));
    let (sniffed, from_stack) = match config {
        Some(config) => sniff_udp_flow(config, target, first_payload, from_stack, shutdown).await,
        None => (None, from_stack),
    };
    let mut sniffed = TunUdpSniffedTarget::from_sniffed(target, provenance, sniffed);
    sniffed.protocol =
        crate::sniffing::routing_protocol(sniffed.protocol, mapped, context.sniffing.as_ref());
    (sniffed, from_stack)
}

#[expect(
    clippy::too_many_arguments,
    reason = "UDP freedom bridge receives bounded per-flow runtime state explicitly"
)]
async fn bridge_udp_freedom_flow(
    key: UdpFlowKey,
    generation: u64,
    target: Target,
    domain_strategy: DomainStrategy,
    node: OutboundNodeId,
    freedom: FreedomOutbound,
    context: TunRuntimeContext,
    mut from_stack: UdpIngress,
    mut shutdown: watch::Receiver<bool>,
    udp_timing_start: Option<StdInstant>,
    first_payload: Bytes,
    connection: ConnectionLease,
    mut connection_close: watch::Receiver<bool>,
) {
    let resolver = DomainStrategyResolver::new(context.dns_resolver.as_ref(), domain_strategy);
    let rules = freedom.final_rules();
    let resolved = tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        result = final_rules::resolve_udp_destination(&target, &resolver, rules) => result,
    };
    let (target_addr, addresses) = match resolved {
        Ok(resolved) => resolved,
        Err(error) => {
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_rejected(
                    &context.runtime_logger,
                    "tun",
                    &target,
                    &error,
                );
            }
            context.tun.record_udp_open_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
    };
    if let Some(rule) = final_rules::blocking_rule(rules, xray_config::Network::Udp, addresses) {
        // Xray-core holds the blocked flow, discarding its datagrams, so they
        // are not dispatched again until the block delay passes.
        let deadline = TokioInstant::now() + final_rules::block_delay(rule);
        drop(first_payload);
        connection.mark_active();
        for payload in final_rules::reply_datagrams(rule) {
            let _ = context
                .stack_tx
                .send(StackEvent::UdpDatagram {
                    client: key.client.into_endpoint(),
                    source: key.target.into_endpoint(),
                    payload,
                })
                .await;
        }
        absorb_udp_datagrams_until(
            &mut from_stack,
            &mut shutdown,
            &mut connection_close,
            UDP_IDLE_TIMEOUT,
            Some(deadline),
        )
        .await;
        let _ = context
            .stack_tx
            .send(StackEvent::UdpClosed { key, generation })
            .await;
        connection.finish();
        return;
    }
    // A plain freedom flow shares its client port's socket of this address
    // family, or opens it. Boxed, as the open: the relay holds no more.
    // Only a destination dialed at the app's own address shares a socket:
    // a reply then names it as the app knows it. One dialed elsewhere, a fake
    // address resolved or a sniffed name, stays a flow of its own.
    let full_cone = freedom.udp_full_cone() && target_addr == key.target.socket_addr();
    let (first_payload, from_stack, connection) = if full_cone {
        let family = if target_addr.is_ipv4() { 4 } else { 6 };
        let led = Box::pin(lead_or_join_udp_leg(
            &context,
            key,
            generation,
            udp_cone_node(node, family),
            &target,
            "freedom",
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
    let bind_addr = match target_addr {
        SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let socket = match tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        result = UdpSocket::bind(bind_addr) => result,
    } {
        Ok(socket) => socket,
        Err(error) => {
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_rejected(
                    &context.runtime_logger,
                    "tun",
                    &target,
                    &error,
                );
            }
            context.tun.record_udp_open_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
    };
    // The socket takes freedom's socket options, as Xray-core's does.
    let dialer = freedom.dialer(&context.transport_dialer);
    if protect_udp_socket(&socket, dialer.socket_protector()).is_err() {
        if context.runtime_logger.is_enabled() {
            crate::debug_log::log_access_rejected(
                &context.runtime_logger,
                "tun",
                &target,
                ErrorCategory::Protect,
            );
        }
        context.tun.record_udp_open_error();
        let _ = context
            .stack_tx
            .send(StackEvent::UdpClosed { key, generation })
            .await;
        return;
    }
    // Under `finalmask.udp`, every datagram of the flow, the PROXY header
    // and the noises included, goes through the masks.
    let masked = tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        result = freedom.udp_socket(socket, target_addr, dialer.socket_protector_arc()) => result,
    };
    let socket = match masked {
        Ok(socket) => socket,
        Err(error) => {
            if context.runtime_logger.is_enabled() {
                crate::debug_log::log_access_rejected(
                    &context.runtime_logger,
                    "tun",
                    &target,
                    &error,
                );
            }
            context.tun.record_udp_open_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
    };
    if let Some(version) = freedom.proxy_protocol() {
        // Xray-core writes the header as a datagram of its own.
        let header = proxy_protocol::header(
            version,
            Some(InboundSource::udp(key.client.socket_addr())),
            RoutingNetwork::Udp,
            target_addr,
        );
        let sent = tokio::select! {
            biased;
            () = wait_for_connection_close(&mut connection_close) => return,
            result = socket.send_to(&header, target_addr) => result,
        };
        if sent.is_err() {
            context.tun.record_udp_remote_write_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
    }
    // Xray-core's noise writer goes after the header, before the payload.
    let noise_sent = tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        result = freedom.send_udp_noises(&socket, target_addr) => result,
    };
    let Ok(noise_len) = noise_sent else {
        context.tun.record_udp_remote_write_error();
        let _ = context
            .stack_tx
            .send(StackEvent::UdpClosed { key, generation })
            .await;
        return;
    };
    connection.mark_active();
    let traffic = connection.traffic();
    traffic.record_uplink(noise_len);
    context.tun.record_udp_remote_open(target.port == 443);
    if context.runtime_logger.is_enabled() {
        crate::debug_log::log_access_accepted(&context.runtime_logger, "tun", &target, "freedom");
    }
    if let Some(start) = udp_timing_start {
        let mut timing = UdpFirstResponseTimingEnabled::new(start);
        bridge_udp_freedom_flow_loop(
            key,
            generation,
            full_cone,
            target,
            target_addr,
            socket,
            rules,
            context,
            from_stack,
            shutdown,
            &mut timing,
            first_payload,
            connection,
            connection_close,
            Arc::clone(&traffic),
        )
        .await;
    } else {
        let mut timing = UdpFirstResponseTimingDisabled;
        bridge_udp_freedom_flow_loop(
            key,
            generation,
            full_cone,
            target,
            target_addr,
            socket,
            rules,
            context,
            from_stack,
            shutdown,
            &mut timing,
            first_payload,
            connection,
            connection_close,
            Arc::clone(&traffic),
        )
        .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn bridge_udp_freedom_flow_loop<T>(
    key: UdpFlowKey,
    generation: u64,
    full_cone: bool,
    target: Target,
    target_addr: SocketAddr,
    socket: crate::outbound::FreedomUdpSocket,
    rules: &[xray_config::FreedomFinalRule],
    context: TunRuntimeContext,
    mut from_stack: UdpIngress,
    mut shutdown: watch::Receiver<bool>,
    timing: &mut T,
    first_payload: Bytes,
    connection: ConnectionLease,
    mut connection_close: watch::Receiver<bool>,
    traffic: Arc<ConnectionTraffic>,
) where
    T: UdpFirstResponseTiming,
{
    let client = key.client.into_endpoint();
    let response_source = key.target.into_endpoint();
    // Whether a destination joined this leg.
    let mut several = false;
    let mut send_failures = 0u8;
    let mut masked_buffer = Vec::new();
    let first_payload_len = first_payload.len();
    let first_sent = tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        result = async {
            #[cfg(test)]
            if let Some(error) = backpressure_tests::take_freedom_udp_first_send_error() {
                return Err(error.await.expect("test supplies the first send error"));
            }
            socket.send_to(&first_payload, target_addr).await
        } => result,
    };
    match first_sent {
        Ok(_) => {
            context.tun.record_udp_remote_written(first_payload_len);
            traffic.record_uplink(first_payload_len as u64);
            timing.record_written(first_payload_len);
        }
        Err(error) => {
            context.tun.record_udp_remote_write_error();
            // Socket pressure drops the first datagram too, including when
            // other destinations have already joined this leg.
            if error.raw_os_error() != Some(libc::ENOBUFS) {
                let _ = context
                    .stack_tx
                    .send(StackEvent::UdpClosed { key, generation })
                    .await;
                return;
            }
        }
    }

    let mut idle_at = TokioInstant::now() + UDP_IDLE_TIMEOUT;
    let mut rearm_idle = false;
    loop {
        // Every turn re-arms the idle timer, as it always did, but one
        // that only dropped a datagram a full-cone leg could not send.
        if rearm_idle {
            idle_at = TokioInstant::now() + UDP_IDLE_TIMEOUT;
        }
        rearm_idle = true;
        tokio::select! {
            biased;
            () = wait_for_connection_close(&mut connection_close) => break,
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep_until(idle_at) => {
                break;
            }
            item = from_stack.recv_tagged() => {
                let Some(item) = item else {
                    break;
                };
                // A joined destination is dialed at the app's own address.
                let (payload, joined) = match item {
                    Ingress::Own(payload) => (payload, None),
                    Ingress::To(original, joined_generation, payload) => {
                        several = true;
                        (payload, Some((original, joined_generation)))
                    }
                };
                let payload_len = payload.len();
                let destination = joined.map(|(original, _)| original).unwrap_or(target_addr);
                if let Err(error) = socket.send_to(&payload, destination).await {
                    context.tun.record_udp_remote_write_error();
                    // A full send buffer drops the datagram, as a full queue
                    // would, and says nothing of the path or the destination.
                    if error.raw_os_error() == Some(libc::ENOBUFS) {
                        rearm_idle = false;
                        continue;
                    }
                    // One destination's error, such as an unreachable host,
                    // drops its datagram on a leg with several, and a joined
                    // one is routed again with its next. A flow, or a socket
                    // whose sends all fail, ends.
                    send_failures = send_failures.saturating_add(1);
                    if !several || send_failures >= UDP_LEG_MAX_SEND_FAILURES {
                        break;
                    }
                    if let Some((original, joined_generation)) = joined {
                        forget_udp_destination(&context, key.client, original, joined_generation);
                    }
                    rearm_idle = false;
                    continue;
                }
                send_failures = 0;
                context.tun.record_udp_remote_written(payload_len);
                traffic.record_uplink(payload_len as u64);
                timing.record_written(payload_len);
            }
            received = socket.recv_datagram::<BRIDGE_READ_BUFFER_SIZE>(&mut masked_buffer) => {
                let Ok((payload, source)) = received else {
                    context.tun.record_udp_remote_read_error();
                    break;
                };
                let len = payload.len();
                send_failures = 0;
                if final_rules::blocks(rules, xray_config::Network::Udp, source) {
                    continue;
                }
                // On a full-cone leg every destination is dialed at the
                // app's own address, so a reply names its sender as it is. A
                // flow that is no full-cone leg answers every reply as its
                // destination, as it always did.
                let source = if !full_cone || source == target_addr {
                    response_source
                } else {
                    match udp_leg_reply_addr(key, source, several) {
                        Some(source) => source,
                        None => {
                            log_dropped_udp_leg_reply(&context);
                            continue;
                        }
                    }
                };
                timing.record_first_response(context.tun.as_ref(), &target, len);
                context.tun.record_udp_remote_read(len);
                traffic.record_downlink(len as u64);
                if context
                    .stack_tx
                    .send(StackEvent::UdpDatagram {
                        client,
                        source,
                        payload,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
    // No destination joins a leg that has ended.
    drop(from_stack);

    let _ = context
        .stack_tx
        .send(StackEvent::UdpClosed { key, generation })
        .await;
    connection.finish();
}

#[expect(
    clippy::too_many_arguments,
    reason = "flow bridge task receives shared runtime state explicitly"
)]
async fn bridge_udp_vless_flow(
    key: UdpFlowKey,
    generation: u64,
    target: Target,
    outbound: Box<VlessTcpOutbound>,
    node: OutboundNodeId,
    context: TunRuntimeContext,
    from_stack: UdpIngress,
    shutdown: watch::Receiver<bool>,
    udp_timing_start: Option<StdInstant>,
    first_payload: Bytes,
    connection: ConnectionLease,
    mut connection_close: watch::Receiver<bool>,
) {
    // Regular xtls-rprx-vision cannot carry UDP/443 (QUIC); reject it
    // unconditionally as upstream xray-core does. xtls-rprx-vision-udp443 still
    // allows it. This is the backstop for any packet that reaches VLESS opening
    // without the flow-level ICMP rejection running first.
    // On XUDP the flow shares its client port's association to this
    // outbound, or opens it.
    let cone_node = udp_session_cone_node(outbound.udp_full_cone(&target), key, &target, node);
    let (first_payload, from_stack, connection) = if cone_node != 0 {
        let led = Box::pin(lead_or_join_udp_leg(
            &context,
            key,
            generation,
            cone_node,
            &target,
            "vless",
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
    let options = VlessUdpOpenOptions::default();
    let open_timeout =
        effective_policy_for_level(&context.config, Some(outbound.user().level)).handshake;
    let opened = tokio::select! {
        biased;
        () = wait_for_connection_close(&mut connection_close) => return,
        // Boxed so the open does not stay in the flow's task once it relays.
        result = crate::outbound::datagram::within_handshake(
            open_timeout,
            Box::pin(open_vless_udp_stream_with_resolver_dialer_and_options(
                &outbound,
                &target,
                context.bootstrap_dns_resolver(),
                &context.transport_dialer,
                options,
            )),
        ) => result,
    };
    let (stream, framing) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            context.outbound_router.report_open_error(node, &error);
            crate::debug_log::log_udp_open_error(&context.runtime_logger, &target, "vless", &error);
            context.tun.record_udp_open_error();
            if matches!(error, crate::CoreError::VisionUdp443Rejected) {
                context.tun.record_udp_vision_udp443_rejection();
            }
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
    };
    connection.mark_active();
    let traffic = connection.traffic();
    context.tun.record_udp_remote_open(target.port == 443);
    if context.runtime_logger.is_enabled() {
        crate::debug_log::log_access_accepted(&context.runtime_logger, "tun", &target, "vless");
    }

    let (mut remote_reader, mut remote_writer) = tokio::io::split(stream);
    if let Some(start) = udp_timing_start {
        let mut timing = UdpFirstResponseTimingEnabled::new(start);
        bridge_udp_vless_flow_loop(
            key,
            generation,
            cone_node,
            target,
            context,
            from_stack,
            shutdown,
            framing,
            &mut remote_reader,
            &mut remote_writer,
            &mut timing,
            first_payload,
            connection,
            connection_close,
            Arc::clone(&traffic),
        )
        .await;
    } else {
        let mut timing = UdpFirstResponseTimingDisabled;
        bridge_udp_vless_flow_loop(
            key,
            generation,
            cone_node,
            target,
            context,
            from_stack,
            shutdown,
            framing,
            &mut remote_reader,
            &mut remote_writer,
            &mut timing,
            first_payload,
            connection,
            connection_close,
            Arc::clone(&traffic),
        )
        .await;
    }
}

/// The largest datagram a VLESS UDP stream relays intact. Xray servers read
/// one into an 8 KiB buffer: a larger XUDP frame ends the stream
/// (`common/mux/reader.go`), and a larger length-prefixed one leaves the
/// server as several datagrams (`proxy/vless/encoding/addons.go`).
pub(crate) const VLESS_UDP_MAX_PAYLOAD: usize = xray_proxy::mux::MAX_PAYLOAD;

/// Drops one datagram that its outbound path cannot carry, as a router would,
/// and sends the host the path MTU so a sender that sets DF (QUIC, PMTU
/// discovery) shrinks its datagrams; the flow stays up.
async fn reject_oversize_udp_datagram(
    context: &TunRuntimeContext,
    key: UdpFlowKey,
    payload: &[u8],
    max_payload: usize,
) {
    context.tun.record_udp_oversize_datagram();
    crate::outbound::datagram::log_oversize_udp_datagram(
        &context.runtime_logger,
        "tun",
        payload.len(),
        max_payload,
    );
    if let Some(reply) = icmp_packet_too_big_reply(
        key.client.into_endpoint(),
        key.target.into_endpoint(),
        payload,
        max_payload,
    ) {
        let _ = context.tun.push_outbound(reply).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn bridge_udp_vless_flow_loop<R, W, T>(
    key: UdpFlowKey,
    generation: u64,
    cone_node: u64,
    target: Target,
    context: TunRuntimeContext,
    mut from_stack: UdpIngress,
    mut shutdown: watch::Receiver<bool>,
    framing: VlessUdpFraming,
    remote_reader: &mut R,
    remote_writer: &mut W,
    timing: &mut T,
    first_payload: Bytes,
    connection: ConnectionLease,
    mut connection_close: watch::Receiver<bool>,
    traffic: Arc<ConnectionTraffic>,
) where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    T: UdpFirstResponseTiming,
{
    let client = key.client.into_endpoint();
    let global_id = udp_flow_global_id(key, cone_node, cone_node != 0);
    // Whether a destination joined this leg.
    let mut several = false;
    let mut sent_xudp_new = false;
    let first_payload_len = first_payload.len();
    // An oversize first datagram is dropped like any later one; the stream
    // then opens with the next datagram that fits.
    let frame = if first_payload_len > VLESS_UDP_MAX_PAYLOAD {
        reject_oversize_udp_datagram(&context, key, &first_payload, VLESS_UDP_MAX_PAYLOAD).await;
        None
    } else {
        let frame = match framing {
            VlessUdpFraming::LengthPrefixed => encode_udp_packet(&first_payload),
            VlessUdpFraming::Xudp => {
                sent_xudp_new = true;
                encode_xudp_new_packet(&target, &first_payload, global_id)
            }
        };
        let Ok(frame) = frame else {
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        };
        Some(frame)
    };
    if let Some(frame) = frame {
        let first_write = tokio::select! {
            biased;
            () = wait_for_connection_close(&mut connection_close) => return,
            result = remote_writer.write_all(&frame) => result,
        };
        if first_write.is_err() {
            context.tun.record_udp_remote_write_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
        let first_flush = tokio::select! {
            biased;
            () = wait_for_connection_close(&mut connection_close) => return,
            result = remote_writer.flush() => result,
        };
        if first_flush.is_err() {
            context.tun.record_udp_remote_write_error();
            let _ = context
                .stack_tx
                .send(StackEvent::UdpClosed { key, generation })
                .await;
            return;
        }
        context.tun.record_udp_remote_written(first_payload_len);
        traffic.record_uplink(first_payload_len as u64);
        timing.record_written(first_payload_len);
    }

    // The read below loses to every other branch it is still waiting in;
    // the bytes it took wait here for the next one.
    let mut responses = UdpResponseReader::default();
    let mut idle_at = TokioInstant::now() + UDP_IDLE_TIMEOUT;
    let mut rearm_idle = true;
    loop {
        // Every turn re-arms the idle timer, as it always did, but one
        // that only dropped a datagram a full-cone leg could not send.
        if rearm_idle {
            idle_at = TokioInstant::now() + UDP_IDLE_TIMEOUT;
        }
        rearm_idle = true;
        tokio::select! {
            biased;
            () = wait_for_connection_close(&mut connection_close) => break,
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep_until(idle_at) => {
                break;
            }
            item = from_stack.recv_tagged() => {
                let Some(item) = item else {
                    break;
                };
                let (payload, joined) = match item {
                    Ingress::Own(payload) => (payload, None),
                    // Only XUDP names a datagram's address; a joined
                    // destination is dialed at the app's own address.
                    Ingress::To(original, _, payload) if framing == VlessUdpFraming::Xudp => {
                        several = true;
                        (payload, Some(original))
                    }
                    Ingress::To(original, joined_generation, _) => {
                        forget_udp_destination(&context, key.client, original, joined_generation);
                        continue;
                    }
                };
                let joined_target = joined.map(|original| {
                    Target::new(
                        RoutingTargetAddr::Ip(original.ip()),
                        original.port(),
                        RoutingNetwork::Udp,
                    )
                });
                let to = joined_target.as_ref().unwrap_or(&target);
                let payload_len = payload.len();
                if payload_len > VLESS_UDP_MAX_PAYLOAD {
                    let key = joined_flow_key(key, joined);
                    reject_oversize_udp_datagram(&context, key, &payload, VLESS_UDP_MAX_PAYLOAD)
                        .await;
                    continue;
                }
                let frame = match framing {
                    VlessUdpFraming::LengthPrefixed => encode_udp_packet(&payload),
                    VlessUdpFraming::Xudp => {
                        if sent_xudp_new {
                            encode_xudp_keep_packet(Some(to), &payload)
                        } else {
                            sent_xudp_new = true;
                            encode_xudp_new_packet(to, &payload, global_id)
                        }
                    }
                };
                // A datagram XUDP refuses, such as an empty one, drops on a leg
                // with several destinations; a flow ends, as before.
                let Ok(frame) = frame else {
                    if several {
                        rearm_idle = false;
                        continue;
                    }
                    break;
                };
                if remote_writer.write_all(&frame).await.is_err() {
                    context.tun.record_udp_remote_write_error();
                    break;
                }
                if remote_writer.flush().await.is_err() {
                    context.tun.record_udp_remote_write_error();
                    break;
                }
                context.tun.record_udp_remote_written(payload_len);
                traffic.record_uplink(payload_len as u64);
                timing.record_written(payload_len);
            }
            packet = read_vless_udp_response(&mut responses, remote_reader, framing) => {
                let (source, payload) = match packet {
                    Ok(packet) => packet,
                    Err(error) => {
                        if error.kind() == std::io::ErrorKind::UnexpectedEof {
                            context.tun.record_udp_remote_closed();
                        } else {
                            context.tun.record_udp_remote_read_error();
                        }
                        break;
                    }
                };
                timing.record_first_response(context.tun.as_ref(), &target, payload.len());
                context.tun.record_udp_remote_read(payload.len());
                traffic.record_downlink(payload.len() as u64);
                // A flow that is no full-cone leg, to a name or on native
                // UDP, relays as it always did: an address a frame names as
                // itself, else as the destination.
                let source = if cone_node == 0 {
                    udp_flow_reply_source(key, source.as_ref(), true)
                } else {
                    match udp_leg_reply_source(key, source.as_ref(), several) {
                        Some(source) => source,
                        None => {
                            log_dropped_udp_leg_reply(&context);
                            continue;
                        }
                    }
                };
                if context
                    .stack_tx
                    .send(StackEvent::UdpDatagram {
                        client,
                        source,
                        payload,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
    // No destination joins a leg that has ended.
    drop(from_stack);

    let _ = context
        .stack_tx
        .send(StackEvent::UdpClosed { key, generation })
        .await;
    connection.finish();
}

fn admit_tcp_listener(
    sockets: &mut SocketSet<'static>,
    listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    active_flow_count: usize,
    endpoint: IpEndpoint,
    context: &TunRuntimeContext,
) {
    if listeners.contains_key(&endpoint) {
        return;
    }

    if !tcp_listener_capacity_available(
        context.runtime_policy.flows.tcp,
        active_flow_count,
        listeners.len(),
    ) {
        record_tcp_admission_rejection(
            context,
            endpoint,
            "TUN TCP flow limit reached",
            ErrorCategory::Limit,
        );
        return;
    }

    add_tcp_listener(sockets, listeners, endpoint, context.tun.mtu());
}

/// Receive buffer of a TUN TCP socket. Linux, Android and Darwin senders put
/// only whole segments into the advertised window, so a window smaller than a
/// few MSS stalls them on every burst; 32 KiB covers that up to MTU ~8232.
fn tcp_rx_buffer_size(mtu: usize) -> usize {
    TCP_BUFFER_SIZE.max(4 * mtu.saturating_sub(TCP_IPV4_HEADERS_LEN))
}

/// Receive buffer a TUN TCP socket starts with: two segments at least. The
/// SYN fixes the window scale from the buffer's size, so a socket whose full
/// buffer needs a scale starts with all of it.
fn tcp_initial_rx_buffer_size(mtu: usize) -> usize {
    let full = tcp_rx_buffer_size(mtu);
    if full > usize::from(u16::MAX) {
        return full;
    }
    TCP_INITIAL_RX_BUFFER_SIZE
        .max(2 * mtu.saturating_sub(TCP_IPV4_HEADERS_LEN))
        .min(full)
}

/// Gives a socket its full receive buffer once its bridge reads the client's
/// first data. A flow whose client has sent nothing, such as a SYN that is
/// never completed, keeps the initial one. The larger window goes out as a
/// window update.
fn grow_tcp_recv_buffer(socket: &mut tcp::Socket<'static>, size: usize) {
    if socket.recv_capacity() < size {
        socket.grow_recv_buffer(vec![0; size]);
    }
}

/// Gives a socket its send buffer once the remote has data for it.
fn grow_tcp_send_buffer(socket: &mut tcp::Socket<'static>) {
    if socket.send_capacity() < TCP_BUFFER_SIZE {
        socket.grow_send_buffer(vec![0; TCP_BUFFER_SIZE]);
    }
}

/// Gives back the send buffer of each flow whose remote has had nothing for
/// it for [`TCP_SEND_BUFFER_IDLE`] and whose bytes the app has all
/// acknowledged, on the housekeeping turn at `now`. A long-lived quiet flow (a
/// push channel, a keep-alive connection) otherwise holds its 32 KiB until it
/// closes; [`grow_tcp_send_buffer`] gives it a new one with the remote's next
/// bytes. The receive buffer stays: the window it advertised cannot be taken
/// back.
///
/// Returns when the earliest buffer still held by an idle flow is due, for the
/// housekeeping turn that gives it back: the TUN loop has no periodic tick,
/// so a quiet flow is otherwise never looked at again.
fn release_idle_tcp_send_buffers(
    sockets: &mut SocketSet<'static>,
    flows: &mut HashMap<SocketHandle, TcpFlow>,
    now: TokioInstant,
) -> Option<TokioInstant> {
    let mut next_release: Option<TokioInstant> = None;
    for (handle, flow) in flows {
        let socket = sockets.get_mut::<tcp::Socket>(*handle);
        if socket.send_capacity() == 0 {
            flow.send_buffer_idle_since = None;
            continue;
        }
        if !flow.pending_remote.is_empty()
            || flow.has_deferred_remote_data
            || socket.send_queue() > 0
        {
            flow.send_buffer_idle_since = None;
            continue;
        }
        let idle_since = *flow.send_buffer_idle_since.get_or_insert(now);
        let due = idle_since + TCP_SEND_BUFFER_IDLE;
        if now < due {
            next_release = Some(next_release.map_or(due, |next| next.min(due)));
            continue;
        }
        // The send queue is empty, so smoltcp takes the empty buffer.
        socket.shrink_send_buffer(Vec::new());
        flow.send_buffer_idle_since = None;
    }
    next_release
}

fn tcp_listener_capacity_available(
    policy: TcpFlowBudgetPolicy,
    active_flow_count: usize,
    listener_count: usize,
) -> bool {
    active_flow_count.saturating_add(listener_count) < policy.max_active_flows
}

fn add_tcp_listener(
    sockets: &mut SocketSet<'static>,
    listeners: &mut HashMap<IpEndpoint, TcpListenerState>,
    endpoint: IpEndpoint,
    mtu: usize,
) {
    // A socket takes its full buffers only when it carries data: a SYN that
    // is never completed, or a flow whose outbound does not connect, holds
    // a few KiB instead of two buffers of 32 KiB.
    let mut socket = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; tcp_initial_rx_buffer_size(mtu)]),
        tcp::SocketBuffer::new(Vec::new()),
    );
    socket.set_nagle_enabled(false);
    // This socket terminates the host's local TUN link. Keep its existing
    // policy explicit when WireGuard enables smoltcp's Internet TCP features.
    // It asks for none of the loss recovery, the shorter retransmission timer
    // and the ACK without delay in a gap the assembler dropped that the
    // WireGuard and MASQUE stacks set on their sockets.
    socket.set_congestion_control(tcp::CongestionControl::None);
    if socket.listen(endpoint).is_ok() {
        listeners.insert(
            endpoint,
            TcpListenerState {
                handle: sockets.add(socket),
            },
        );
    }
}

fn record_tcp_admission_rejection(
    context: &TunRuntimeContext,
    endpoint: IpEndpoint,
    reason: &'static str,
    category: ErrorCategory,
) {
    let Some(target) = context.target_from_endpoint(endpoint, RoutingNetwork::Tcp) else {
        return;
    };

    record_tcp_target_rejection(context, &target, reason, category);
}

fn record_tcp_endpoint_rejection(
    context: &TunRuntimeContext,
    endpoint: IpEndpoint,
    reason: &'static str,
    category: ErrorCategory,
) {
    let Some(target) = target_from_endpoint_with_network(endpoint, RoutingNetwork::Tcp) else {
        return;
    };

    record_tcp_target_rejection(context, &target, reason, category);
}

fn record_tcp_target_rejection(
    context: &TunRuntimeContext,
    target: &Target,
    reason: &'static str,
    category: ErrorCategory,
) {
    context.tun.record_tcp_open_error();
    record_tcp_open_error_event(context.tun.as_ref(), target, None, reason, category);
    if context.runtime_logger.is_enabled() {
        crate::debug_log::log_access_rejected(&context.runtime_logger, "tun", target, category);
        context.runtime_logger.error(|| {
            format!(
                "Debug tcpOpenError target={} outbound=unselected error={category}",
                crate::debug_log::target_label(target)
            )
        });
    }
}

#[cfg(test)]
fn ipv4_udp_payload_for_destination(packet: &Bytes, destination_port: u16) -> Option<Bytes> {
    let parsed = parse_ipv4_udp_packet(packet)?;
    (parsed.target.port == destination_port).then_some(parsed.payload)
}

fn parse_udp_packet(packet: &Bytes) -> Option<UdpTunPacket> {
    match packet.first()? >> 4 {
        4 => parse_ipv4_udp_packet(packet),
        6 => parse_ipv6_udp_packet(packet),
        _ => None,
    }
}

fn parse_ipv4_udp_packet(packet: &Bytes) -> Option<UdpTunPacket> {
    let bytes = packet.as_ref();
    if bytes.len() < 28 {
        return None;
    }

    let header_len = usize::from(bytes[0] & 0x0f) * 4;
    if header_len < 20 || bytes.len() < header_len + 8 || bytes[9] != UDP_PROTOCOL {
        return None;
    }

    let fragment = u16::from_be_bytes([bytes[6], bytes[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }

    let total_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if total_len < header_len + 8 || bytes.len() < total_len {
        return None;
    }

    let udp = &bytes[header_len..total_len];
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp.len() < udp_len {
        return None;
    }

    let source = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]);
    let destination = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]);
    let checksum = u16::from_be_bytes([udp[6], udp[7]]);
    if checksum != 0 && ipv4_udp_checksum(source, destination, &udp[..udp_len]) != 0 {
        return None;
    }

    Some(UdpTunPacket {
        client: IpEndpoint::new(
            IpAddress::Ipv4(source),
            u16::from_be_bytes([udp[0], udp[1]]),
        ),
        target: IpEndpoint::new(
            IpAddress::Ipv4(destination),
            u16::from_be_bytes([udp[2], udp[3]]),
        ),
        payload: packet.slice(header_len + 8..header_len + udp_len),
    })
}

fn parse_ipv6_udp_packet(packet: &Bytes) -> Option<UdpTunPacket> {
    let bytes = packet.as_ref();
    if bytes.len() < 48 || bytes[6] != UDP_PROTOCOL {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
    if payload_len < 8 || bytes.len() < 40 + payload_len {
        return None;
    }

    let source = <[u8; 16]>::try_from(&bytes[8..24]).ok()?;
    let destination = <[u8; 16]>::try_from(&bytes[24..40]).ok()?;
    let udp = &bytes[40..40 + payload_len];
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp.len() < udp_len {
        return None;
    }
    if ipv6_transport_checksum(source, destination, UDP_PROTOCOL, &udp[..udp_len]) != 0 {
        return None;
    }

    Some(UdpTunPacket {
        client: IpEndpoint::new(
            IpAddress::Ipv6(Ipv6Addr::from(source)),
            u16::from_be_bytes([udp[0], udp[1]]),
        ),
        target: IpEndpoint::new(
            IpAddress::Ipv6(Ipv6Addr::from(destination)),
            u16::from_be_bytes([udp[2], udp[3]]),
        ),
        payload: packet.slice(48..40 + udp_len),
    })
}

fn build_udp_packet(source: IpEndpoint, destination: IpEndpoint, payload: &[u8]) -> Option<Bytes> {
    match (source.addr, destination.addr) {
        (IpAddress::Ipv4(source_addr), IpAddress::Ipv4(destination_addr)) => build_ipv4_udp_packet(
            source_addr,
            source.port,
            destination_addr,
            destination.port,
            payload,
        ),
        (IpAddress::Ipv6(source_addr), IpAddress::Ipv6(destination_addr)) => build_ipv6_udp_packet(
            source_addr,
            source.port,
            destination_addr,
            destination.port,
            payload,
        ),
        _ => None,
    }
}

/// The next reply on a VLESS UDP stream, with the address an XUDP frame
/// names it from.
async fn read_vless_udp_response<R>(
    responses: &mut UdpResponseReader,
    reader: &mut R,
    framing: VlessUdpFraming,
) -> std::io::Result<(Option<Target>, Bytes)>
where
    R: AsyncRead + Unpin,
{
    match framing {
        VlessUdpFraming::LengthPrefixed => {
            let payload = responses.read_udp_packet(reader).await?;
            Ok((None, payload))
        }
        VlessUdpFraming::Xudp => {
            let packet = responses.read_xudp_packet(reader).await?;
            Ok((packet.source, packet.payload))
        }
    }
}

fn build_ipv4_udp_packet(
    source: Ipv4Addr,
    source_port: u16,
    destination: Ipv4Addr,
    destination_port: u16,
    payload: &[u8],
) -> Option<Bytes> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 20usize.checked_add(udp_len)?;
    let total_len = u16::try_from(total_len).ok()?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;

    let mut packet = vec![0; usize::from(total_len)];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total_len.to_be_bytes());
    packet[8] = 64;
    packet[9] = UDP_PROTOCOL;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());
    let ip_checksum = internet_checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    let udp = &mut packet[20..];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let checksum = nonzero_udp_checksum(ipv4_udp_checksum(source, destination, udp));
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(packet))
}

fn build_ipv6_udp_packet(
    source: Ipv6Addr,
    source_port: u16,
    destination: Ipv6Addr,
    destination_port: u16,
    payload: &[u8],
) -> Option<Bytes> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let udp_len_u16 = u16::try_from(udp_len).ok()?;
    let mut packet = vec![0; 40 + udp_len];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    packet[6] = UDP_PROTOCOL;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&destination.octets());

    let udp = &mut packet[40..];
    udp[0..2].copy_from_slice(&source_port.to_be_bytes());
    udp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len_u16.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let checksum = nonzero_udp_checksum(ipv6_transport_checksum(
        source.octets(),
        destination.octets(),
        UDP_PROTOCOL,
        udp,
    ));
    udp[6..8].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(packet))
}

fn tcp_syn_destination(packet: &[u8]) -> Option<IpEndpoint> {
    match packet.first()? >> 4 {
        4 => ipv4_tcp_syn_destination(packet),
        6 => ipv6_tcp_syn_destination(packet),
        _ => None,
    }
}

fn ipv4_tcp_syn_destination(packet: &[u8]) -> Option<IpEndpoint> {
    if packet.len() < 40 {
        return None;
    }

    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + 20 {
        return None;
    }
    if packet[9] != TCP_PROTOCOL {
        return None;
    }

    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }

    let tcp = &packet[header_len..];
    if !is_initial_tcp_syn(tcp) {
        return None;
    }

    let dst_addr = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    Some(IpEndpoint::new(IpAddress::Ipv4(dst_addr), dst_port))
}

fn ipv6_tcp_syn_destination(packet: &[u8]) -> Option<IpEndpoint> {
    if packet.len() < 60 || packet[6] != TCP_PROTOCOL {
        return None;
    }

    let tcp = &packet[40..];
    if !is_initial_tcp_syn(tcp) {
        return None;
    }

    let dst_addr = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    Some(IpEndpoint::new(IpAddress::Ipv6(dst_addr), dst_port))
}

fn is_initial_tcp_syn(tcp: &[u8]) -> bool {
    if tcp.len() < 20 {
        return false;
    }
    let flags = tcp[13];
    flags & 0x02 != 0 && flags & 0x10 == 0
}

fn icmp_echo_reply(packet: &[u8]) -> Option<Bytes> {
    match packet.first()? >> 4 {
        4 => ipv4_icmp_echo_reply(packet),
        6 => ipv6_icmp_echo_reply(packet),
        _ => None,
    }
}

fn icmp_port_unreachable_reply(packet: &[u8]) -> Option<Bytes> {
    match packet.first()? >> 4 {
        4 => ipv4_icmp_udp_error(packet, IcmpUdpError::PortUnreachable),
        6 => ipv6_icmp_udp_error(packet, IcmpUdpError::PortUnreachable),
        _ => None,
    }
}

/// An ICMP error about a UDP datagram the host sent into the TUN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IcmpUdpError {
    PortUnreachable,
    /// IPv4 "fragmentation needed" or IPv6 "packet too big" carrying the
    /// largest IP packet the path admits.
    PacketTooBig {
        mtu: u32,
    },
}

const IPV4_UDP_HEADERS_LEN: usize = 28;
const IPV6_UDP_HEADERS_LEN: usize = 48;
/// IPv6 hosts ignore a "packet too big" below the minimum link MTU (RFC 8021).
const IPV6_MIN_MTU: u32 = 1280;
/// The IPv4 minimum Linux keeps as a path MTU (`min_pmtu`).
const IPV4_MIN_PMTU: u32 = 552;

/// Rebuilds the datagram `client` sent to `target` and answers it with the
/// path MTU that `max_payload` leaves. `None` when no host would honour it,
/// and the datagram is still dropped.
fn icmp_packet_too_big_reply(
    client: IpEndpoint,
    target: IpEndpoint,
    payload: &[u8],
    max_payload: usize,
) -> Option<Bytes> {
    let original = build_udp_packet(client, target, payload)?;
    match client.addr {
        IpAddress::Ipv4(_) => {
            let mtu = u32::try_from(max_payload.checked_add(IPV4_UDP_HEADERS_LEN)?)
                .ok()?
                .min(u32::from(u16::MAX));
            (mtu >= IPV4_MIN_PMTU)
                .then(|| ipv4_icmp_udp_error(&original, IcmpUdpError::PacketTooBig { mtu }))?
        }
        IpAddress::Ipv6(_) => {
            let mtu = u32::try_from(max_payload.checked_add(IPV6_UDP_HEADERS_LEN)?).ok()?;
            (mtu >= IPV6_MIN_MTU)
                .then(|| ipv6_icmp_udp_error(&original, IcmpUdpError::PacketTooBig { mtu }))?
        }
    }
}

fn ipv4_icmp_echo_reply(packet: &[u8]) -> Option<Bytes> {
    if packet.len() < 28 {
        return None;
    }

    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + 8 {
        return None;
    }
    if packet[9] != ICMPV4_PROTOCOL {
        return None;
    }
    if internet_checksum(&packet[..header_len]) != 0 {
        return None;
    }

    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }

    let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_len < header_len + 8 || packet.len() < total_len {
        return None;
    }

    let icmp = &packet[header_len..total_len];
    if icmp[0] != 8 || icmp[1] != 0 || internet_checksum(icmp) != 0 {
        return None;
    }

    let icmp_len = icmp.len();
    let total_len = 20 + icmp_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x45;
    reply[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    reply[8] = 64;
    reply[9] = ICMPV4_PROTOCOL;
    reply[12..16].copy_from_slice(&packet[16..20]);
    reply[16..20].copy_from_slice(&packet[12..16]);

    reply[20..].copy_from_slice(icmp);
    reply[20] = 0;
    reply[22] = 0;
    reply[23] = 0;
    let icmp_checksum = internet_checksum(&reply[20..]);
    reply[22..24].copy_from_slice(&icmp_checksum.to_be_bytes());
    let ip_checksum = internet_checksum(&reply[..20]);
    reply[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

fn ipv6_icmp_echo_reply(packet: &[u8]) -> Option<Bytes> {
    if packet.len() < 48 || packet[6] != ICMPV6_PROTOCOL {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_len < 8 || packet.len() < 40 + payload_len {
        return None;
    }

    let source = <[u8; 16]>::try_from(&packet[8..24]).ok()?;
    let destination = <[u8; 16]>::try_from(&packet[24..40]).ok()?;
    let icmp = &packet[40..40 + payload_len];
    if icmp[0] != 128
        || icmp[1] != 0
        || ipv6_transport_checksum(source, destination, ICMPV6_PROTOCOL, icmp) != 0
    {
        return None;
    }

    let total_len = 40 + payload_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x60;
    reply[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    reply[6] = ICMPV6_PROTOCOL;
    reply[7] = 64;
    reply[8..24].copy_from_slice(&destination);
    reply[24..40].copy_from_slice(&source);

    reply[40..].copy_from_slice(icmp);
    reply[40] = 129;
    reply[42] = 0;
    reply[43] = 0;
    let checksum = ipv6_transport_checksum(destination, source, ICMPV6_PROTOCOL, &reply[40..]);
    reply[42..44].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

fn ipv4_icmp_udp_error(packet: &[u8], error: IcmpUdpError) -> Option<Bytes> {
    if packet.len() < 28 {
        return None;
    }

    let header_len = usize::from(packet[0] & 0x0f) * 4;
    if header_len < 20 || packet.len() < header_len + 8 || packet[9] != UDP_PROTOCOL {
        return None;
    }

    let fragment = u16::from_be_bytes([packet[6], packet[7]]);
    if fragment & 0x3fff != 0 {
        return None;
    }

    let original_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if original_len < header_len + 8 || packet.len() < original_len {
        return None;
    }

    let quote_len = (header_len + 8).min(original_len);
    let icmp_len = 8 + quote_len;
    let total_len = 20 + icmp_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x45;
    reply[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    reply[8] = 64;
    reply[9] = ICMPV4_PROTOCOL;
    reply[12..16].copy_from_slice(&packet[16..20]);
    reply[16..20].copy_from_slice(&packet[12..16]);

    {
        let icmp = &mut reply[20..];
        icmp[0] = 3;
        match error {
            IcmpUdpError::PortUnreachable => icmp[1] = 3,
            IcmpUdpError::PacketTooBig { mtu } => {
                icmp[1] = 4;
                icmp[6..8].copy_from_slice(&(mtu as u16).to_be_bytes());
            }
        }
        icmp[8..].copy_from_slice(&packet[..quote_len]);
        let checksum = internet_checksum(icmp);
        icmp[2..4].copy_from_slice(&checksum.to_be_bytes());
    }

    let ip_checksum = internet_checksum(&reply[..20]);
    reply[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

fn ipv6_icmp_udp_error(packet: &[u8], error: IcmpUdpError) -> Option<Bytes> {
    if packet.len() < 48 || packet[6] != UDP_PROTOCOL {
        return None;
    }

    let payload_len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_len < 8 || packet.len() < 40 + payload_len {
        return None;
    }

    let source = <[u8; 16]>::try_from(&packet[8..24]).ok()?;
    let destination = <[u8; 16]>::try_from(&packet[24..40]).ok()?;
    let original_len = 40 + payload_len;
    let quote_len = original_len.min(1232);
    let icmp_len = 8 + quote_len;
    let total_len = 40 + icmp_len;
    let mut reply = vec![0; total_len];
    reply[0] = 0x60;
    reply[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    reply[6] = ICMPV6_PROTOCOL;
    reply[7] = 64;
    reply[8..24].copy_from_slice(&destination);
    reply[24..40].copy_from_slice(&source);

    {
        let icmp = &mut reply[40..];
        match error {
            IcmpUdpError::PortUnreachable => {
                icmp[0] = 1;
                icmp[1] = 4;
            }
            IcmpUdpError::PacketTooBig { mtu } => {
                icmp[0] = 2;
                icmp[4..8].copy_from_slice(&mtu.to_be_bytes());
            }
        }
        icmp[8..].copy_from_slice(&packet[..quote_len]);
    }

    let checksum = ipv6_transport_checksum(destination, source, ICMPV6_PROTOCOL, &reply[40..]);
    reply[42..44].copy_from_slice(&checksum.to_be_bytes());

    Some(Bytes::from(reply))
}

fn internet_checksum(data: &[u8]) -> u16 {
    internet_checksum_slices([data])
}

fn internet_checksum_slices<'a>(parts: impl IntoIterator<Item = &'a [u8]>) -> u16 {
    let mut sum = 0u64;
    let mut odd_byte = None;

    for mut part in parts {
        if let Some(high) = odd_byte.take() {
            let Some((&low, rest)) = part.split_first() else {
                odd_byte = Some(high);
                continue;
            };
            sum += u64::from(u16::from_be_bytes([high, low]));
            part = rest;
        }

        let mut chunks = part.chunks_exact(2);
        for chunk in &mut chunks {
            sum += u64::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        if let Some(&byte) = chunks.remainder().first() {
            odd_byte = Some(byte);
        }
    }

    if let Some(byte) = odd_byte {
        sum += u64::from(byte) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_udp_checksum(source: Ipv4Addr, destination: Ipv4Addr, udp: &[u8]) -> u16 {
    let source = source.octets();
    let destination = destination.octets();
    let protocol = [0, UDP_PROTOCOL];
    let udp_len = (udp.len() as u16).to_be_bytes();
    internet_checksum_slices([
        source.as_slice(),
        destination.as_slice(),
        protocol.as_slice(),
        udp_len.as_slice(),
        udp,
    ])
}

fn nonzero_udp_checksum(checksum: u16) -> u16 {
    if checksum == 0 {
        u16::MAX
    } else {
        checksum
    }
}

/// What a client port's flows share a full-cone leg by: the outbound node
/// they route to and, for freedom, whose socket has one family, the family.
fn udp_cone_node(node: OutboundNodeId, family: u8) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    node.hash(&mut hasher);
    family.hash(&mut hasher);
    // Zero marks a flow that is not a full-cone leg.
    hasher.finish() | 1
}

/// The XUDP Global ID of a UDP flow, keyed BLAKE3 under a key drawn once
/// per process, as Xray-core's is of the source alone. A full-cone leg's
/// is of its client port and outbound, so the server keeps one socket for
/// every destination of the port, and gives it back to the next leg of the
/// port when this one idles out. A flow to one destination, such as a
/// Mux.Cool child, names its destination too: two of them must not take
/// over each other's server socket.
fn udp_flow_global_id(key: UdpFlowKey, cone_node: u64, full_cone: bool) -> [u8; 8] {
    static KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    let mut hasher = blake3::Hasher::new_keyed(KEY.get_or_init(rand::random));
    let mut endpoint = |endpoint: EndpointKey| {
        match endpoint.addr {
            IpAddr::V4(ip) => hasher.update(&ip.octets()),
            IpAddr::V6(ip) => hasher.update(&ip.octets()),
        };
        hasher.update(&endpoint.port.to_be_bytes());
    };
    endpoint(key.client);
    if !full_cone {
        endpoint(key.target);
    }
    hasher.update(&cone_node.to_be_bytes());
    let mut id = [0; 8];
    hasher.finalize_xof().fill(&mut id);
    // Xray-core ignores an empty Global ID.
    if id == [0; 8] {
        id[7] = 1;
    }
    id
}

fn ipv6_transport_checksum(
    source: [u8; 16],
    destination: [u8; 16],
    next_header: u8,
    payload: &[u8],
) -> u16 {
    let payload_len = (payload.len() as u32).to_be_bytes();
    let protocol = [0, 0, 0, next_header];
    internet_checksum_slices([
        source.as_slice(),
        destination.as_slice(),
        payload_len.as_slice(),
        protocol.as_slice(),
        payload,
    ])
}

#[derive(Debug)]
pub(crate) struct PacketDevice {
    mtu: usize,
    inbound: VecDeque<Bytes>,
    outbound: VecDeque<Bytes>,
    /// Stack polls of the current loop turn, handed to `TunStats` at its end.
    stack_polls: u64,
}

impl PacketDevice {
    pub(crate) fn new(mtu: usize) -> Self {
        Self {
            mtu,
            inbound: VecDeque::new(),
            outbound: VecDeque::new(),
            stack_polls: 0,
        }
    }

    pub(crate) fn push_inbound(&mut self, packet: Bytes) {
        self.inbound.push_back(packet);
    }

    pub(crate) fn push_outbound(&mut self, packet: Bytes) {
        self.outbound.push_back(packet);
    }

    fn front_outbound(&self) -> Option<&Bytes> {
        self.outbound.front()
    }

    fn has_pending_outbound(&self) -> bool {
        !self.outbound.is_empty()
    }

    pub(crate) fn pop_outbound(&mut self) -> Option<Bytes> {
        self.outbound.pop_front()
    }
}

impl Device for PacketDevice {
    type RxToken<'a>
        = PacketRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = PacketTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.inbound.pop_front()?;
        Some((
            PacketRxToken { packet },
            PacketTxToken {
                mtu: self.mtu,
                outbound: &mut self.outbound,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(PacketTxToken {
            mtu: self.mtu,
            outbound: &mut self.outbound,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities.max_burst_size = None;
        capabilities.checksum = packet_device_checksums();
        capabilities
    }
}

/// Checksums the TUN stack computes for what it sends and does not verify
/// again for what it receives. Packets come from the host's own network
/// stack, which computed them, through memory; `valid_tun_ip_packet` has
/// checked the IPv4 header checksum before a packet reaches the stack, and
/// verifying TCP's again would cost a pass over every uploaded byte.
/// Xray-core's TUN inbound verifies neither; a host that writes packets
/// other devices sent it must rely on their links to have checked them
/// (docs/ffi.md, "Packet APIs").
fn packet_device_checksums() -> ChecksumCapabilities {
    let mut checksums = ChecksumCapabilities::default();
    checksums.ipv4 = Checksum::Tx;
    checksums.tcp = Checksum::Tx;
    checksums
}

#[derive(Debug)]
pub(crate) struct PacketRxToken {
    packet: Bytes,
}

impl RxToken for PacketRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.packet)
    }
}

#[derive(Debug)]
pub(crate) struct PacketTxToken<'a> {
    mtu: usize,
    outbound: &'a mut VecDeque<Bytes>,
}

impl TxToken for PacketTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut packet = vec![0; len.min(self.mtu)];
        let result = f(&mut packet);
        self.outbound.push_back(Bytes::from(packet));
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::AsyncWrite;
    use xray_config::DnsQueryStrategy as ConfigDnsQueryStrategy;

    const NORMAL_TCP_REMOTE_PENDING_LIMIT: usize = 4 * 1024 * 1024;
    const PRESSURE_TCP_REMOTE_PENDING_LIMIT: usize = 2 * 1024 * 1024;

    fn test_fake_ip_mapper(
        network: Ipv4Addr,
        prefix: u8,
        pool_size: u32,
        ttl: u32,
        query_strategy: ConfigDnsQueryStrategy,
    ) -> FakeIpMapper {
        let config = xray_config::DnsFakeIpConfig {
            enabled: true,
            ipv4_pool: xray_config::IpCidr::new(IpAddr::V4(network), prefix).unwrap(),
            pool_size,
            ttl,
        };
        FakeIpMapper::from_config_with_start(
            &config,
            query_strategy,
            &[TUN_DNS_ANCHOR, TUN_CLIENT_IPV4],
            0,
        )
        .unwrap()
    }

    #[derive(Debug, Default)]
    struct CountingWrite {
        written: Vec<u8>,
        writes: usize,
        flushes: usize,
    }

    impl AsyncWrite for CountingWrite {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            input: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes += 1;
            self.written.extend_from_slice(input);
            Poll::Ready(Ok(input.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn mobile_tcp_flow_budget_state() -> TcpRemoteBufferState {
        TcpRemoteBufferState::new(MOBILE_TCP_REMOTE_BUFFER_POLICY)
    }

    fn test_tcp443_target() -> Target {
        Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        )
    }

    fn stack_to_remote_data(data: Bytes) -> StackToRemoteData {
        StackToRemoteData::untracked(data)
    }

    #[tokio::test]
    async fn optional_bridge_operation_timeout_bounds_pending_dns_io() {
        assert_eq!(
            await_with_optional_timeout(None, std::future::ready(7_u8)).await,
            Some(7)
        );
        assert!(await_with_optional_timeout(
            Some(Duration::from_millis(10)),
            std::future::pending::<()>(),
        )
        .await
        .is_none());
    }

    #[test]
    fn tcp_slow_flow_event_records_slow_tcp_targets() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let tcp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );
        let tcp8443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            8443,
            RoutingNetwork::Tcp,
        );

        record_tcp_slow_flow_event(
            &tun,
            &tcp443,
            TunTcpSlowFlowKind::Open,
            TCP_SLOW_FLOW_THRESHOLD_MS,
            0,
        );
        record_tcp_slow_flow_event(
            &tun,
            &tcp8443,
            TunTcpSlowFlowKind::Open,
            TCP_SLOW_FLOW_THRESHOLD_MS + 1,
            0,
        );
        record_tcp_slow_flow_event(
            &tun,
            &tcp443,
            TunTcpSlowFlowKind::FirstByte,
            450,
            TCP_SLOW_FLOW_THRESHOLD_MS + 1,
        );

        assert_eq!(
            tun.poll_tcp_slow_flow_event(),
            Some(TunTcpSlowFlowEvent {
                kind: TunTcpSlowFlowKind::Open,
                target: "speedtest.example:8443".to_owned(),
                open_duration_ms: TCP_SLOW_FLOW_THRESHOLD_MS + 1,
                first_byte_duration_ms: 0,
            })
        );
        assert_eq!(
            tun.poll_tcp_slow_flow_event(),
            Some(TunTcpSlowFlowEvent {
                kind: TunTcpSlowFlowKind::FirstByte,
                target: "speedtest.example:443".to_owned(),
                open_duration_ms: 450,
                first_byte_duration_ms: TCP_SLOW_FLOW_THRESHOLD_MS + 1,
            })
        );
        assert_eq!(tun.poll_tcp_slow_flow_event(), None);
    }

    /// The most the future of a TCP flow's task may take: what the task holds
    /// for as long as the flow is open. It is the relay: 2,112 bytes in the
    /// library and 2,200 in this test build, on macOS and Linux alike. It
    /// was 10,320 while the task ran the open too. With the task's header of
    /// 192 bytes the allocator of macOS and iOS makes it 2,560 bytes, which
    /// holds up to 2,368.
    const TCP_FLOW_TASK_LIMIT: usize = 2304;

    #[test]
    fn a_tcp_flow_task_is_no_larger_than_its_relay() {
        let task = serve_tcp_flow(std::future::pending::<Option<OpenTcpFlow>>());
        let size = std::mem::size_of_val(&task);
        println!("the future of a TCP flow's task takes {size} bytes");
        assert!(
            size <= TCP_FLOW_TASK_LIMIT,
            "the future of a TCP flow's task takes {size} bytes"
        );
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn half_close_state_does_not_enlarge_every_tcp_flow() {
        let flow = std::mem::size_of::<TcpFlow>();
        let runtime = std::mem::size_of::<TcpBridgeRuntime>();
        println!("TcpFlow {flow} bytes, TcpBridgeRuntime {runtime} bytes");
        assert!(flow <= 136);
        assert!(runtime <= 72);
    }

    /// The size of the future an async function of that many arguments
    /// returns, without calling it.
    macro_rules! returned_size {
        ($name:ident, $($arg:ident),*) => {
            fn $name<Function, Returned, $($arg),*>(_: Function) -> usize
            where
                Function: FnOnce($($arg),*) -> Returned,
            {
                std::mem::size_of::<Returned>()
            }
        };
    }
    returned_size!(returned_size_8, A1, A2, A3, A4, A5, A6, A7, A8);
    returned_size!(
        returned_size_11,
        A1,
        A2,
        A3,
        A4,
        A5,
        A6,
        A7,
        A8,
        A9,
        A10,
        A11
    );
    returned_size!(
        returned_size_12,
        A1,
        A2,
        A3,
        A4,
        A5,
        A6,
        A7,
        A8,
        A9,
        A10,
        A11,
        A12
    );
    returned_size!(
        returned_size_13,
        A1,
        A2,
        A3,
        A4,
        A5,
        A6,
        A7,
        A8,
        A9,
        A10,
        A11,
        A12,
        A13
    );

    /// The most the future of a UDP flow's bridge may take: what a flow's
    /// task holds, beside the task's own header, for as long as the flow is
    /// open. It was 10,144 bytes before UDP legs went full cone, which the
    /// allocator of macOS and iOS makes 10,240, and is held to that.
    const UDP_FLOW_BRIDGE_LIMIT: usize = 10240;

    #[test]
    fn a_udp_flow_bridge_is_no_larger_than_before_full_cone() {
        let sizes = [
            ("flow", returned_size_8(bridge_udp_flow)),
            ("freedom", returned_size_13(bridge_udp_freedom_flow)),
            ("vless", returned_size_12(bridge_udp_vless_flow)),
            ("datagram", returned_size_11(datagram::bridge)),
        ];
        println!("UDP flow bridge futures: {sizes:?}");
        assert!(
            sizes[0].1 <= UDP_FLOW_BRIDGE_LIMIT,
            "the future of a UDP flow's bridge takes {} bytes",
            sizes[0].1
        );
    }

    #[test]
    fn tcp_open_error_event_records_target_outbound_and_error() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = Target::new(
            RoutingTargetAddr::Domain("youtube.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );

        record_tcp_open_error_event(
            &tun,
            &target,
            Some("proxy"),
            "tcp connect failed: Network is unreachable",
            ErrorCategory::Unreachable,
        );

        assert_eq!(
            tun.poll_tcp_open_error_event(),
            Some(xray_tun::TunTcpOpenErrorEvent {
                target: "youtube.example:443".to_owned(),
                outbound_tag: Some("proxy".to_owned()),
                error: "tcp connect failed: Network is unreachable".to_owned(),
                category: "unreachable",
            })
        );
        assert_eq!(tun.poll_tcp_open_error_event(), None);
    }

    #[test]
    fn tcp_slow_flow_event_uses_500ms_threshold_for_tcp_targets() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let tcp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );

        record_tcp_slow_flow_event(&tun, &tcp443, TunTcpSlowFlowKind::Open, 500, 0);
        assert_eq!(tun.poll_tcp_slow_flow_event(), None);

        record_tcp_slow_flow_event(&tun, &tcp443, TunTcpSlowFlowKind::Open, 501, 0);
        assert_eq!(
            tun.poll_tcp_slow_flow_event(),
            Some(TunTcpSlowFlowEvent {
                kind: TunTcpSlowFlowKind::Open,
                target: "speedtest.example:443".to_owned(),
                open_duration_ms: 501,
                first_byte_duration_ms: 0,
            })
        );
        assert_eq!(tun.poll_tcp_slow_flow_event(), None);
    }

    #[test]
    fn tcp_remote_write_slow_event_uses_500ms_threshold_for_tcp_targets() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let tcp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );
        let tcp8443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            8443,
            RoutingNetwork::Tcp,
        );

        record_tcp_remote_write_slow_event(&tun, &tcp443, Some("proxy"), 500, 2_048, 2);
        record_tcp_remote_write_slow_event(&tun, &tcp8443, Some("proxy"), 501, 2_048, 2);
        assert_eq!(
            tun.poll_tcp_remote_write_slow_event(),
            Some(TunTcpRemoteWriteSlowEvent {
                target: "speedtest.example:8443".to_owned(),
                outbound_tag: Some("proxy".to_owned()),
                duration_ms: 501,
                bytes: 2_048,
                messages: 2,
            })
        );

        record_tcp_remote_write_slow_event(&tun, &tcp443, Some("proxy"), 501, 2 * 1024 * 1024, 257);
        assert_eq!(
            tun.poll_tcp_remote_write_slow_event(),
            Some(TunTcpRemoteWriteSlowEvent {
                target: "speedtest.example:443".to_owned(),
                outbound_tag: Some("proxy".to_owned()),
                duration_ms: 501,
                bytes: 2 * 1024 * 1024,
                messages: 257,
            })
        );
        assert_eq!(tun.poll_tcp_remote_write_slow_event(), None);
    }

    #[test]
    fn tcp_flow_summary_event_records_large_tcp_flows() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let tcp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );
        let tcp8443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            8443,
            RoutingNetwork::Tcp,
        );

        record_tcp_flow_summary_event(
            &tun,
            &tcp8443,
            Some("proxy"),
            true,
            3_000,
            300,
            500,
            TCP_FLOW_SUMMARY_MIN_BYTES,
            700,
            750,
            800,
            900,
            0,
        );
        record_tcp_flow_summary_event(
            &tun,
            &tcp443,
            Some("proxy"),
            true,
            3_000,
            300,
            500,
            TCP_FLOW_SUMMARY_MIN_BYTES - 1,
            700,
            750,
            800,
            900,
            0,
        );
        record_tcp_flow_summary_event(
            &tun,
            &tcp443,
            Some("proxy"),
            true,
            3_288,
            320,
            650,
            TCP_FLOW_SUMMARY_MIN_BYTES,
            850,
            1_050,
            1_400,
            1_900,
            0,
        );

        assert_eq!(
            tun.poll_tcp_flow_summary_event(),
            Some(TunTcpFlowSummaryEvent {
                target: "speedtest.example:8443".to_owned(),
                outbound_tag: Some("proxy".to_owned()),
                closed: true,
                duration_ms: 3_000,
                open_duration_ms: 300,
                first_byte_duration_ms: 500,
                remote_read_bytes: TCP_FLOW_SUMMARY_MIN_BYTES,
                ms_to_64kib: 700,
                ms_to_128kib: 750,
                ms_to_256kib: 800,
                ms_to_512kib: 900,
                ms_to_1mib: 0,
            })
        );
        assert_eq!(
            tun.poll_tcp_flow_summary_event(),
            Some(TunTcpFlowSummaryEvent {
                target: "speedtest.example:443".to_owned(),
                outbound_tag: Some("proxy".to_owned()),
                closed: true,
                duration_ms: 3_288,
                open_duration_ms: 320,
                first_byte_duration_ms: 650,
                remote_read_bytes: TCP_FLOW_SUMMARY_MIN_BYTES,
                ms_to_64kib: 850,
                ms_to_128kib: 1_050,
                ms_to_256kib: 1_400,
                ms_to_512kib: 1_900,
                ms_to_1mib: 0,
            })
        );
        assert_eq!(tun.poll_tcp_flow_summary_event(), None);
    }

    #[test]
    fn tcp_flow_summary_timing_records_early_thresholds_and_outbound_tag() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Tcp,
        );
        let start = StdInstant::now() - Duration::from_millis(100);
        let mut timing = TcpFirstByteTimingEnabled::new(start, true, 30, Some("proxy".to_owned()));

        timing.record_first_byte(&tun, &target);
        timing.record_remote_read(&tun, &target, TCP_FLOW_SUMMARY_64KIB_BYTES as usize);
        timing.record_remote_read(&tun, &target, TCP_FLOW_SUMMARY_64KIB_BYTES as usize);
        timing.record_remote_read(
            &tun,
            &target,
            (TCP_FLOW_SUMMARY_MIN_BYTES - TCP_FLOW_SUMMARY_128KIB_BYTES) as usize,
        );

        let Some(summary) = tun.poll_tcp_flow_summary_event() else {
            panic!("expected TCP flow summary after crossing 512KiB");
        };
        assert_eq!(summary.target, "speedtest.example:443");
        assert_eq!(summary.outbound_tag.as_deref(), Some("proxy"));
        assert!(!summary.closed);
        assert_eq!(summary.remote_read_bytes, TCP_FLOW_SUMMARY_MIN_BYTES);
        assert!(summary.ms_to_64kib >= 100);
        assert!(summary.ms_to_128kib >= 100);
        assert!(summary.ms_to_256kib >= 100);
        assert!(summary.ms_to_512kib >= 100);
        assert_eq!(summary.ms_to_1mib, 0);
        assert_eq!(tun.poll_tcp_flow_summary_event(), None);
    }

    #[test]
    fn udp_slow_flow_event_records_only_slow_udp443_targets() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let udp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Udp,
        );
        let udp8443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            8443,
            RoutingNetwork::Udp,
        );

        record_udp_slow_flow_event(&tun, &udp443, UDP_SLOW_FLOW_THRESHOLD_MS, 1_200, 900);
        record_udp_slow_flow_event(&tun, &udp8443, UDP_SLOW_FLOW_THRESHOLD_MS + 1, 1_200, 900);
        record_udp_slow_flow_event(&tun, &udp443, UDP_SLOW_FLOW_THRESHOLD_MS + 1, 2_400, 1_400);

        assert_eq!(
            tun.poll_udp_slow_flow_event(),
            Some(TunUdpSlowFlowEvent {
                target: "speedtest.example:443".to_owned(),
                first_response_duration_ms: UDP_SLOW_FLOW_THRESHOLD_MS + 1,
                written_bytes: 2_400,
                read_bytes: 1_400,
            })
        );
        assert_eq!(tun.poll_udp_slow_flow_event(), None);
    }

    #[test]
    fn udp_response_gap_event_records_only_slow_udp443_targets() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let udp443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            443,
            RoutingNetwork::Udp,
        );
        let udp8443 = Target::new(
            RoutingTargetAddr::Domain("speedtest.example".to_owned()),
            8443,
            RoutingNetwork::Udp,
        );

        record_udp_response_gap_event(&tun, &udp443, UDP_RESPONSE_GAP_THRESHOLD_MS, 1_200, 900);
        record_udp_response_gap_event(
            &tun,
            &udp8443,
            UDP_RESPONSE_GAP_THRESHOLD_MS + 1,
            1_200,
            900,
        );
        record_udp_response_gap_event(
            &tun,
            &udp443,
            UDP_RESPONSE_GAP_THRESHOLD_MS + 1,
            2_400,
            1_400,
        );

        assert_eq!(
            tun.poll_udp_response_gap_event(),
            Some(TunUdpResponseGapEvent {
                target: "speedtest.example:443".to_owned(),
                response_gap_duration_ms: UDP_RESPONSE_GAP_THRESHOLD_MS + 1,
                written_bytes: 2_400,
                read_bytes: 1_400,
            })
        );
        assert_eq!(tun.poll_udp_response_gap_event(), None);
    }

    #[tokio::test]
    async fn stack_to_remote_write_batches_queued_chunks_before_flushing() {
        let (tx, mut rx) = mpsc::channel(TCP_BRIDGE_CHANNEL_DEPTH);
        tx.try_send(stack_to_remote_data(Bytes::from_static(b"two")))
            .unwrap();
        tx.try_send(stack_to_remote_data(Bytes::from_static(b"three")))
            .unwrap();
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(Bytes::from_static(b"one")),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY.batch,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        assert_eq!(writer.written, b"onetwothree");
        assert_eq!(writer.writes, 1);
        assert_eq!(writer.flushes, 1);
        let stats = tun.stats().await;
        assert_eq!(stats.tcp_remote_written_bytes, b"onetwothree".len() as u64);
        assert_eq!(stats.tcp_remote_write_batches, 1);
        assert_eq!(stats.tcp_remote_write_batch_messages, 3);
        assert_eq!(stats.tcp_remote_write_batch_max_messages, 3);
        assert_eq!(
            stats.tcp_remote_write_batch_max_bytes,
            b"onetwothree".len() as u64
        );
        assert_eq!(stats.tcp_remote_write_wait_events, 1);
        assert_eq!(stats.tcp_remote_flush_wait_events, 1);
    }

    #[tokio::test]
    async fn stack_to_remote_single_chunk_avoids_batch_copy_buffer() {
        let (_tx, mut rx) = mpsc::channel(1);
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(Bytes::from_static(b"one")),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY.batch,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        assert_eq!(batch.capacity(), 0);
    }

    #[tokio::test]
    async fn stack_to_remote_batch_reuses_copy_buffer() {
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();
        let mut allocated_capacity = None;

        for _ in 0..2 {
            let (tx, mut rx) = mpsc::channel(1);
            tx.try_send(stack_to_remote_data(Bytes::from_static(b"two")))
                .unwrap();
            write_stack_batch_to_remote(
                &mut writer,
                &target,
                Some("proxy"),
                stack_to_remote_data(Bytes::from_static(b"one")),
                &mut rx,
                &tun,
                DEFAULT_TCP_UPLOAD_BRIDGE_POLICY.batch,
                &mut batch,
                &mut reservations,
                None,
            )
            .await
            .unwrap();
            allocated_capacity.get_or_insert(batch.capacity());
        }

        assert_eq!(Some(batch.capacity()), allocated_capacity);
    }

    #[tokio::test]
    async fn stack_to_remote_write_batch_uses_low_memory_upload_byte_limit() {
        let chunk = Bytes::from_static(&[0x5a; 16 * 1024]);
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::LowMemory,
        ))
        .tcp_upload
        .batch;
        let (tx, mut rx) = mpsc::channel(TCP_BRIDGE_CHANNEL_DEPTH);
        for _ in 0..TCP_BRIDGE_CHANNEL_DEPTH {
            tx.try_send(stack_to_remote_data(chunk.clone())).unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(chunk),
            &mut rx,
            &tun,
            policy,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        let stats = tun.stats().await;
        assert_eq!(stats.tcp_remote_write_batches, 1);
        assert_eq!(stats.tcp_remote_write_batch_max_messages, 16);
        assert_eq!(stats.tcp_remote_write_batch_max_bytes, 256 * 1024);
        assert_eq!(writer.written.len(), 256 * 1024);
    }

    #[tokio::test]
    async fn stack_to_remote_write_batch_drains_a_full_channel_before_flushing() {
        let (tx, mut rx) = mpsc::channel(TCP_BRIDGE_CHANNEL_DEPTH);
        for _ in 0..TCP_BRIDGE_CHANNEL_DEPTH {
            tx.try_send(stack_to_remote_data(Bytes::from_static(&[0x5a; 1024])))
                .unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(Bytes::from_static(&[0x7b; 1024])),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY.batch,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        let stats = tun.stats().await;
        assert_eq!(stats.tcp_remote_write_batches, 1);
        assert_eq!(
            stats.tcp_remote_write_batch_messages,
            TCP_BRIDGE_CHANNEL_DEPTH as u64 + 1
        );
        assert_eq!(
            stats.tcp_remote_write_batch_max_bytes,
            ((TCP_BRIDGE_CHANNEL_DEPTH + 1) * 1024) as u64
        );
        assert_eq!(writer.flushes, 1);
    }

    #[tokio::test]
    async fn stack_to_remote_write_batch_drains_larger_tcp_upload_burst_before_flushing() {
        let expected_queued_messages = 256usize;
        let (tx, mut rx) = mpsc::channel(expected_queued_messages);
        for _ in 0..expected_queued_messages {
            tx.try_send(stack_to_remote_data(Bytes::from_static(&[0x5a; 1024])))
                .unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(Bytes::from_static(&[0x7b; 1024])),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY.batch,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        let stats = tun.stats().await;
        assert_eq!(stats.tcp_remote_write_batches, 1);
        assert_eq!(stats.tcp_remote_write_batch_messages, 257);
        assert_eq!(stats.tcp_remote_write_batch_max_bytes, 257 * 1024);
        assert_eq!(writer.flushes, 1);
    }

    #[tokio::test]
    async fn stack_to_remote_write_batch_allows_two_mib_before_flushing() {
        let chunk = Bytes::from_static(&[0x5a; 16 * 1024]);
        let (tx, mut rx) = mpsc::channel(TCP_BRIDGE_CHANNEL_DEPTH);
        for _ in 0..TCP_BRIDGE_CHANNEL_DEPTH {
            tx.try_send(stack_to_remote_data(chunk.clone())).unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let target = test_tcp443_target();
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(chunk),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY.batch,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        let stats = tun.stats().await;
        assert_eq!(stats.tcp_remote_write_batches, 1);
        assert_eq!(stats.tcp_remote_write_batch_messages, 128);
        assert_eq!(stats.tcp_remote_write_batch_max_bytes, 2 * 1024 * 1024);
        assert_eq!(writer.flushes, 1);
    }

    #[test]
    fn packet_device_receives_queued_inbound_packet() {
        let mut device = PacketDevice::new(1500);
        device.push_inbound(Bytes::from_static(&[0x45, 0x00, 0x00, 0x14]));

        let (rx, _) = device.receive(Instant::from_millis(0)).unwrap();

        rx.consume(|packet| assert_eq!(packet, &[0x45, 0x00, 0x00, 0x14]));
    }

    #[test]
    fn tun_tcp_stack_trusts_host_checksums_and_computes_its_own() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 7);
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), 443);
        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);

        let mut syn =
            build_ipv4_tcp_packet(client_ip, 49_152, server_ip, 443, 1_000, 0, TCP_SYN, &[]);
        // Not the TCP checksum the SYN needs; the IPv4 header stays valid.
        syn[36] ^= 0xff;
        assert!(valid_tun_ip_packet(&syn));
        device.push_inbound(Bytes::from(syn));
        iface.poll(Instant::now(), &mut device, &mut sockets);

        let syn_ack = device.pop_outbound().expect("the SYN is answered");
        assert_eq!(internet_checksum(&syn_ack[..20]), 0, "IPv4 header checksum");
        let tcp = ipv4_tcp_header_and_payload(&syn_ack).unwrap();
        assert_eq!(
            ipv4_tcp_checksum(server_ip, client_ip, tcp),
            0,
            "TCP checksum"
        );
    }

    #[test]
    fn packet_device_transmits_outbound_packet() {
        let mut device = PacketDevice::new(1500);

        let tx = device.transmit(Instant::from_millis(0)).unwrap();
        tx.consume(4, |packet| {
            packet.copy_from_slice(&[0x45, 0x00, 0x00, 0x14])
        });

        assert_eq!(
            device.pop_outbound(),
            Some(Bytes::from_static(&[0x45, 0x00, 0x00, 0x14]))
        );
    }

    /// One flow as the stack sees it: its queue, its counted grant, the limit
    /// of its outstanding read, and whether its last read filled its limit.
    #[derive(Debug, Clone, Copy, Default)]
    struct SimFlow {
        pending: usize,
        granted: usize,
        limit: usize,
        full: bool,
        reading: bool,
    }

    impl SimFlow {
        fn new(policy: TcpRemoteBufferPolicy) -> Self {
            Self {
                limit: first_download_read(policy),
                reading: true,
                ..Self::default()
            }
        }

        /// The flow's outstanding read delivers `available` bytes or its
        /// limit, whichever is less, as `try_apply_stack_event` takes it.
        fn deliver(&mut self, state: &mut TcpRemoteBufferState, available: usize) {
            assert!(self.reading);
            let len = available.min(self.limit);
            let before = self.pending + self.granted;
            let granted = std::mem::take(&mut self.granted);
            state.release_download_grant(granted);
            self.full = read_filled_its_limit(self.limit, len);
            if len > 0 {
                state.record_pending_remote_enqueue(self.pending, len);
            }
            self.pending += len;
            state.record_download_held(before, self.pending);
            self.reading = false;
        }

        /// The app takes `bytes` of the queue.
        fn drain(&mut self, state: &mut TcpRemoteBufferState, bytes: usize) {
            let bytes = bytes.min(self.pending);
            if bytes == 0 {
                return;
            }
            let before = self.pending + self.granted;
            state.record_pending_remote_dequeue(self.pending, bytes);
            self.pending -= bytes;
            state.record_download_held(before, self.pending + self.granted);
        }

        /// `acknowledge_remote_data`: true when the flow may read again.
        fn acknowledge(&mut self, state: &mut TcpRemoteBufferState) -> bool {
            if self.reading {
                return false;
            }
            let Some((grant, counted)) =
                state.download_grant(self.pending, self.granted, self.full)
            else {
                return false;
            };
            if counted {
                state.record_download_grant(self.pending + self.granted, grant);
                self.granted += grant;
            }
            self.limit = grant;
            self.reading = true;
            true
        }
    }

    /// Bulk flows whose remotes always have more and whose app takes
    /// nothing, until no flow may read: what the downloads then hold.
    fn fill(state: &mut TcpRemoteBufferState, flows: &mut [SimFlow]) {
        loop {
            let mut progressed = false;
            for flow in flows.iter_mut() {
                if flow.reading {
                    flow.deliver(state, usize::MAX);
                    progressed = true;
                }
                progressed |= flow.acknowledge(state);
            }
            if !progressed {
                break;
            }
        }
    }

    const MOBILE_BUDGETS: [TcpRemoteBufferPolicy; 3] = [
        MOBILE_TCP_REMOTE_BUFFER_POLICY,
        MOBILE_PLUS_TCP_REMOTE_BUFFER_POLICY,
        LOW_MEMORY_FLOW_BUDGET_POLICY.tcp_remote,
    ];

    #[test]
    fn download_budget_bounds_what_any_number_of_flows_hold() {
        for policy in MOBILE_BUDGETS {
            let budget = policy.download_budget_bytes.expect("a mobile budget");
            for flows in [1, 8, 16, 32, 64, 110, 128, 256, 384, 1024] {
                let mut state = TcpRemoteBufferState::new(policy);
                let mut sim = vec![SimFlow::new(policy); flows];
                fill(&mut state, &mut sim);
                let held = state.download_held_bytes();
                assert!(
                    held <= budget + flows * TCP_DOWNLOAD_MIN_GRANT,
                    "{flows} flows hold {held} of {budget}"
                );
                assert!(sim.iter().all(|f| f.pending >= TCP_DOWNLOAD_MIN_GRANT));
                assert!(sim.iter().all(|f| f.pending <= TCP_REMOTE_PREFETCH_LIMIT));
                if flows * TCP_REMOTE_PREFETCH_LIMIT <= budget {
                    // Few flows keep the whole prefetch they had without a budget.
                    assert!(sim.iter().all(|f| f.pending == TCP_REMOTE_PREFETCH_LIMIT));
                }
            }
        }
    }

    /// Flows that each fetched one short response and went idle take none of
    /// the budget: one bulk flow beside 200 of them still reads 64 KiB at a
    /// time up to its whole 256 KiB queue.
    #[test]
    fn idle_flows_leave_a_bulk_flow_its_whole_prefetch() {
        let policy = MOBILE_TCP_REMOTE_BUFFER_POLICY;
        let mut state = TcpRemoteBufferState::new(policy);
        let mut idle = vec![SimFlow::new(policy); 200];
        for flow in &mut idle {
            flow.deliver(&mut state, 1024);
            flow.drain(&mut state, 1024);
            assert!(flow.acknowledge(&mut state));
            // Its next read waits on a remote that has nothing.
        }
        assert_eq!(state.download_held_bytes(), 0);
        assert_eq!(state.download_flow_count, 0);
        let mut bulk = [SimFlow::new(policy)];
        fill(&mut state, &mut bulk);
        assert_eq!(bulk[0].pending, TCP_REMOTE_PREFETCH_LIMIT);
        // The app takes one chunk: the flow reads a full chunk again.
        bulk[0].drain(&mut state, TCP_DOWNLOAD_CHUNK_SIZE);
        assert!(bulk[0].acknowledge(&mut state));
        assert_eq!(bulk[0].limit, TCP_DOWNLOAD_CHUNK_SIZE);
    }

    /// Idle flows that all wake at once with remotes that have more stay
    /// within the bound.
    #[test]
    fn idle_flows_waking_at_once_stay_within_the_bound() {
        for policy in MOBILE_BUDGETS {
            let budget = policy.download_budget_bytes.expect("a mobile budget");
            let mut state = TcpRemoteBufferState::new(policy);
            let mut flows = vec![SimFlow::new(policy); 300];
            for flow in &mut flows {
                flow.deliver(&mut state, 512);
                flow.drain(&mut state, 512);
                assert!(flow.acknowledge(&mut state));
            }
            fill(&mut state, &mut flows);
            assert!(state.download_held_bytes() <= budget + 300 * TCP_DOWNLOAD_MIN_GRANT);
        }
    }

    /// A flow whose remote delivers at least the floor per turn, but never
    /// enough to fill a larger read, keeps reading: it is never starved.
    #[test]
    fn a_remote_limited_flow_keeps_reading() {
        let policy = MOBILE_TCP_REMOTE_BUFFER_POLICY;
        let mut state = TcpRemoteBufferState::new(policy);
        // The rest of the budget is held by stalled bulk flows.
        let mut stalled = vec![SimFlow::new(policy); 64];
        fill(&mut state, &mut stalled);
        let mut flow = SimFlow::new(policy);
        let mut read = 0;
        for _ in 0..100 {
            let before = flow.pending;
            flow.deliver(&mut state, 20 * 1024);
            read += flow.pending - before;
            flow.drain(&mut state, usize::MAX);
            assert!(flow.acknowledge(&mut state), "the flow may read again");
        }
        assert!(read >= 100 * TCP_DOWNLOAD_MIN_GRANT, "{read}");
    }

    #[test]
    fn profiles_without_a_download_budget_keep_the_per_flow_prefetch() {
        for policy in [
            DESKTOP_TCP_REMOTE_BUFFER_POLICY,
            THROUGHPUT_FLOW_BUDGET_POLICY.tcp_remote,
        ] {
            assert_eq!(policy.download_budget_bytes, None);
            assert_eq!(first_download_read(policy), TCP_DOWNLOAD_CHUNK_SIZE);
            let state = TcpRemoteBufferState::new(policy);
            for full in [false, true] {
                assert_eq!(
                    state.download_grant(192 * 1024, 0, full),
                    Some((TCP_DOWNLOAD_CHUNK_SIZE, false))
                );
                assert_eq!(state.download_grant(192 * 1024 + 1, 0, full), None);
            }
        }
        assert_eq!(
            first_download_read(MOBILE_TCP_REMOTE_BUFFER_POLICY),
            TCP_DOWNLOAD_MIN_GRANT
        );
    }

    #[test]
    fn mobile_remote_buffer_policy_uses_4mib_normal_with_memory_pressure_budgets() {
        assert_eq!(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.normal_per_flow_bytes,
            NORMAL_TCP_REMOTE_PENDING_LIMIT
        );
        assert_eq!(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_per_flow_bytes,
            PRESSURE_TCP_REMOTE_PENDING_LIMIT
        );
        assert_eq!(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_start_total_bytes,
            24 * 1024 * 1024
        );
        assert_eq!(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_release_total_bytes,
            16 * 1024 * 1024
        );
        assert_eq!(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes,
            40 * 1024 * 1024
        );
    }

    #[test]
    fn flow_budget_state_uses_hysteresis_for_memory_pressure() {
        let mut state = mobile_tcp_flow_budget_state();

        assert_eq!(state.per_flow_limit(), NORMAL_TCP_REMOTE_PENDING_LIMIT);

        state.record_pending_remote_enqueue(0, 24 * 1024 * 1024);
        assert_eq!(state.per_flow_limit(), PRESSURE_TCP_REMOTE_PENDING_LIMIT);

        state.record_pending_remote_dequeue(24 * 1024 * 1024, 8 * 1024 * 1024 - 1);
        assert_eq!(state.per_flow_limit(), PRESSURE_TCP_REMOTE_PENDING_LIMIT);

        state.record_pending_remote_dequeue(16 * 1024 * 1024 + 1, 1);
        assert_eq!(state.per_flow_limit(), NORMAL_TCP_REMOTE_PENDING_LIMIT);
    }

    #[test]
    fn flow_budget_state_rejects_data_over_hard_total_budget() {
        let mut state = mobile_tcp_flow_budget_state();
        state.record_pending_remote_enqueue(0, MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes);

        assert!(!state.can_enqueue_remote_data(0, 1));
    }

    #[test]
    fn flow_budget_state_applies_pressure_limit_after_soft_budget() {
        let mut state = mobile_tcp_flow_budget_state();
        state.record_pending_remote_enqueue(
            0,
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_start_total_bytes,
        );

        assert!(!state.can_enqueue_remote_data(PRESSURE_TCP_REMOTE_PENDING_LIMIT, 1));
        assert!(state.can_enqueue_remote_data(PRESSURE_TCP_REMOTE_PENDING_LIMIT - 1, 1));
    }

    #[test]
    fn flow_budget_state_allows_full_per_flow_budget_below_soft_budget() {
        let state = mobile_tcp_flow_budget_state();

        assert!(state.can_enqueue_remote_data(1024 * 1024, 1024 * 1024));
        assert!(!state.can_enqueue_remote_data(NORMAL_TCP_REMOTE_PENDING_LIMIT, 1));
    }

    #[test]
    fn flow_budget_state_tracks_total_pending_bytes_without_flow_scans() {
        let mut state = mobile_tcp_flow_budget_state();

        state.record_pending_remote_enqueue(0, 4096);
        state.record_pending_remote_enqueue(4096, 2048);
        state.record_pending_remote_dequeue(6144, 1024);

        assert_eq!(state.pending_total_bytes(), 5120);
        assert_eq!(state.pending_flow_count(), 1);
    }

    #[test]
    fn flow_budget_state_removes_pending_bytes_when_flow_is_cleaned_up() {
        let mut state = mobile_tcp_flow_budget_state();

        state.record_pending_remote_enqueue(0, 4096);
        state.record_pending_remote_remove_flow(4096);

        assert_eq!(state.pending_total_bytes(), 0);
        assert_eq!(state.pending_flow_count(), 0);
        assert_eq!(state.per_flow_limit(), NORMAL_TCP_REMOTE_PENDING_LIMIT);
    }

    #[test]
    fn low_memory_tcp_flow_budget_caps_active_flows_and_pending_opens() {
        let policy = LOW_MEMORY_FLOW_BUDGET_POLICY.tcp;

        assert_eq!(policy.max_active_flows, 128);
        assert_eq!(policy.max_pending_opens, 32);
        assert!(tcp_listener_capacity_available(policy, 127, 0));
        assert!(!tcp_listener_capacity_available(policy, 127, 1));
        assert!(!tcp_listener_capacity_available(policy, 128, 0));
    }

    #[test]
    fn dns_udp_task_limit_reserves_capacity_for_ordinary_udp_flows() {
        assert_eq!(dns_udp_task_limit(0), 0);
        assert_eq!(dns_udp_task_limit(1), 1);
        assert_eq!(
            dns_udp_task_limit(LOW_MEMORY_FLOW_BUDGET_POLICY.udp.max_active_flows),
            64
        );
        assert_eq!(
            dns_udp_task_limit(MOBILE_FLOW_BUDGET_POLICY.udp.max_active_flows),
            128
        );
        assert_eq!(
            dns_udp_task_limit(THROUGHPUT_FLOW_BUDGET_POLICY.udp.max_active_flows),
            128
        );
    }

    fn test_flow_budget(max_active_udp_flows: usize) -> FlowBudgetState {
        FlowBudgetState::new(FlowBudgetPolicy {
            tcp_remote: MOBILE_TCP_REMOTE_BUFFER_POLICY,
            tcp: MOBILE_FLOW_BUDGET_POLICY.tcp,
            udp: UdpFlowBudgetPolicy {
                max_active_flows: max_active_udp_flows,
                ..MOBILE_FLOW_BUDGET_POLICY.udp
            },
        })
    }

    fn test_udp_key(octet: u8) -> UdpFlowKey {
        UdpFlowKey {
            client: EndpointKey {
                addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)),
                port: 40_000 + u16::from(octet),
            },
            target: EndpointKey {
                addr: IpAddr::V4(Ipv4Addr::new(203, 0, 113, octet)),
                port: 443,
            },
        }
    }

    fn insert_udp_flow(
        flows: &mut HashMap<UdpFlowKey, UdpFlow>,
        key: UdpFlowKey,
        last_used_sequence: u64,
    ) {
        let (to_remote, _from_stack) = mpsc::channel(1);
        flows.insert(
            key,
            UdpFlow {
                to_remote,
                queued: Arc::new(QueuedBytes::new(Arc::default())),
                generation: last_used_sequence,
                last_used_sequence,
                task: None,
                permit: None,
                cone_node: 0,
            },
        );
    }

    #[test]
    fn idle_wait_plan_sets_no_timer() {
        let now = Instant::from_millis(1_000);

        let plan = tun_wait_plan(None, now, None, false, false);

        assert_eq!(
            plan,
            TunWaitPlan {
                duration: None,
                drive_tcp_stack_on_expiry: false,
            }
        );
    }

    #[test]
    fn housekeeping_wait_defers_stack_drive_until_smoltcp_deadline() {
        let now = Instant::from_millis(1_000);

        let plan = tun_wait_plan(None, now, Some(TUN_FLOW_STATS_INTERVAL), false, false);

        assert_eq!(
            plan,
            TunWaitPlan {
                duration: Some(TUN_FLOW_STATS_INTERVAL),
                drive_tcp_stack_on_expiry: false,
            }
        );
    }

    #[test]
    fn distant_smoltcp_deadline_is_waited_for_without_a_tick() {
        let now = Instant::from_millis(1_000);
        // A retransmission backed off to three seconds, past any
        // housekeeping turn, and with no turn needed at all.
        let deadline = Instant::from_millis(4_000);

        for housekeeping_wait in [None, Some(Duration::from_secs(5))] {
            assert_eq!(
                tun_wait_plan(Some(deadline), now, housekeeping_wait, false, false),
                TunWaitPlan {
                    duration: Some(Duration::from_secs(3)),
                    drive_tcp_stack_on_expiry: true,
                }
            );
        }
        assert_eq!(
            tun_wait_plan(
                Some(deadline),
                now,
                Some(TUN_FLOW_STATS_INTERVAL),
                false,
                false
            ),
            TunWaitPlan {
                duration: Some(TUN_FLOW_STATS_INTERVAL),
                drive_tcp_stack_on_expiry: false,
            }
        );
    }

    #[test]
    fn smoltcp_deadline_schedules_stack_drive_without_fixed_polling() {
        let now = Instant::from_millis(1_000);

        let plan = tun_wait_plan(
            Some(Instant::from_millis(1_010)),
            now,
            Some(TUN_FLOW_STATS_INTERVAL),
            false,
            false,
        );

        assert_eq!(
            plan,
            TunWaitPlan {
                duration: Some(Duration::from_millis(10)),
                drive_tcp_stack_on_expiry: true,
            }
        );
    }

    #[test]
    fn outbound_backpressure_defers_tcp_drive_until_queued_packets_are_flushed() {
        let now = Instant::from_millis(1_000);

        for housekeeping_wait in [None, Some(TUN_FLOW_STATS_INTERVAL)] {
            let plan = tun_wait_plan(
                Some(Instant::from_millis(0)),
                now,
                housekeeping_wait,
                false,
                true,
            );

            assert_eq!(
                plan,
                TunWaitPlan {
                    duration: Some(TUN_BACKPRESSURE_RETRY_INTERVAL),
                    drive_tcp_stack_on_expiry: false,
                }
            );
        }
    }

    #[tokio::test]
    async fn outbound_backpressure_preserves_packet_order_for_retry() {
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let filler = Bytes::from_static(b"filler");
        let first = Bytes::from_static(b"first");
        let second = Bytes::from_static(b"second");
        tun.push_outbound(filler.clone()).await.unwrap();
        let mut device = PacketDevice::new(1500);
        device.push_outbound(first.clone());
        device.push_outbound(second.clone());

        assert_eq!(
            flush_tun_outbound(&tun, &mut device).await,
            TunOutboundFlush::Backpressured
        );
        assert_eq!(device.front_outbound(), Some(&first));
        assert_eq!(tun.poll_outbound().await.unwrap(), filler);

        assert_eq!(
            flush_tun_outbound(&tun, &mut device).await,
            TunOutboundFlush::Backpressured
        );
        assert_eq!(device.front_outbound(), Some(&second));
        assert_eq!(tun.poll_outbound().await.unwrap(), first);

        assert_eq!(
            flush_tun_outbound(&tun, &mut device).await,
            TunOutboundFlush::Complete
        );
        assert!(!device.has_pending_outbound());
        assert_eq!(tun.poll_outbound().await.unwrap(), second);
    }

    #[tokio::test]
    async fn completed_bridge_task_drain_is_bounded_per_tick() {
        let mut tasks = JoinSet::new();
        let completed = Arc::new(AtomicUsize::new(0));
        let task_count = MAX_BRIDGE_TASK_COMPLETIONS_PER_TICK + 3;
        for _ in 0..task_count {
            let completed = Arc::clone(&completed);
            tasks.spawn(async move {
                completed.fetch_add(1, Ordering::Release);
            });
        }
        while completed.load(Ordering::Acquire) < task_count {
            tokio::task::yield_now().await;
        }

        let drained = drain_completed_tasks(
            &mut tasks,
            &RuntimeLogger::disabled(),
            MAX_BRIDGE_TASK_COMPLETIONS_PER_TICK,
        );

        assert_eq!(drained, MAX_BRIDGE_TASK_COMPLETIONS_PER_TICK);
    }

    #[tokio::test]
    async fn completed_udp_task_drain_covers_maximum_spawn_burst() {
        let mut tasks = JoinSet::new();
        let completed = Arc::new(AtomicUsize::new(0));
        for _ in 0..MAX_UDP_TASK_COMPLETIONS_PER_TICK {
            let completed = Arc::clone(&completed);
            tasks.spawn(async move {
                completed.fetch_add(1, Ordering::Release);
            });
        }
        while completed.load(Ordering::Acquire) < MAX_UDP_TASK_COMPLETIONS_PER_TICK {
            tokio::task::yield_now().await;
        }

        let drained = drain_completed_tasks(
            &mut tasks,
            &RuntimeLogger::disabled(),
            MAX_UDP_TASK_COMPLETIONS_PER_TICK,
        );

        assert_eq!(drained, MAX_UDP_TASK_COMPLETIONS_PER_TICK);
        assert!(tasks.is_empty());
    }

    #[tokio::test]
    async fn udp_flow_eviction_aborts_owned_bridge_task() {
        let mut tasks = JoinSet::<()>::new();
        let task = tasks.spawn(std::future::pending::<()>());
        let oldest_key = test_udp_key(1);
        let mut flows = HashMap::new();
        let (to_remote, _from_stack) = mpsc::channel(1);
        flows.insert(
            oldest_key,
            UdpFlow {
                to_remote,
                queued: Arc::new(QueuedBytes::new(Arc::default())),
                generation: 1,
                last_used_sequence: 1,
                task: Some(task),
                permit: None,
                cone_node: 0,
            },
        );
        let mut budget = test_flow_budget(1);

        let _ = budget.admit_udp_flow(&mut flows, test_udp_key(2));
        let joined = tokio::time::timeout(Duration::from_secs(1), tasks.join_next())
            .await
            .unwrap()
            .unwrap();

        assert!(joined.unwrap_err().is_cancelled());
    }

    /// A flow of the client port 10.0.0.1:40001 to 203.0.113.1:`port`,
    /// with its queue's receiver.
    fn cone_flow(
        flows: &mut HashMap<UdpFlowKey, UdpFlow>,
        port: u16,
        generation: u64,
    ) -> (UdpFlowKey, mpsc::Receiver<QueuedDatagram>) {
        let mut key = test_udp_key(1);
        key.target.port = port;
        let (to_remote, from_stack) = mpsc::channel(8);
        flows.insert(
            key,
            UdpFlow {
                to_remote,
                queued: Arc::new(QueuedBytes::new(Arc::default())),
                generation,
                last_used_sequence: generation,
                task: None,
                permit: None,
                cone_node: 0,
            },
        );
        (key, from_stack)
    }

    fn join(
        flows: &mut HashMap<UdpFlowKey, UdpFlow>,
        budget: &mut FlowBudgetState,
        key: UdpFlowKey,
        generation: u64,
        node: u64,
    ) -> UdpJoinReply {
        join_with(
            flows,
            budget,
            key,
            generation,
            node,
            Bytes::new(),
            Vec::new(),
        )
    }

    /// [`join`] for a flow holding `first` in hand and `queued` in its queue.
    fn join_with(
        flows: &mut HashMap<UdpFlowKey, UdpFlow>,
        budget: &mut FlowBudgetState,
        key: UdpFlowKey,
        generation: u64,
        node: u64,
        first: Bytes,
        queued: Vec<Bytes>,
    ) -> UdpJoinReply {
        let (reply, mut replied) = oneshot::channel();
        let registry = Arc::new(crate::connection::ConnectionRegistry::new());
        let connection = registry.register(
            None,
            None,
            Target::new(
                RoutingTargetAddr::Ip(key.target.addr),
                key.target.port,
                RoutingNetwork::Udp,
            ),
        );
        let (tx, rx) = mpsc::channel(queued.len().max(1));
        let counted = Arc::new(QueuedBytes::new(Arc::default()));
        for payload in queued {
            tx.try_send(QueuedDatagram::new(payload, Arc::clone(&counted)))
                .unwrap();
        }
        join_udp_flow(
            flows,
            budget,
            UdpJoinRequest {
                key,
                generation,
                node,
                joining: UdpJoining {
                    connection,
                    first_payload: first,
                    from_stack: UdpIngress::from(rx),
                },
                reply,
            },
        );
        replied.try_recv().unwrap()
    }

    fn apply_udp_forget(
        flows: &mut HashMap<UdpFlowKey, UdpFlow>,
        budget: &mut FlowBudgetState,
        key: UdpFlowKey,
        generation: u64,
    ) {
        let mut tcp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);
        try_apply_stack_event(
            StackEvent::UdpForget { key, generation },
            &mut tcp_flows,
            budget,
            flows,
            &mut device,
        )
        .expect("a UDP forget applies");
    }

    #[test]
    fn a_port_routed_to_one_full_cone_outbound_shares_one_leg() {
        let mut flows = HashMap::new();
        let mut budget = test_flow_budget(16);
        let (leg, leg_queue) = cone_flow(&mut flows, 1000, 1);
        let (second, _) = cone_flow(&mut flows, 2000, 2);
        let (other_node, _other_queue) = cone_flow(&mut flows, 3000, 3);
        assert!(matches!(
            join(&mut flows, &mut budget, leg, 1, 7),
            UdpJoinReply::Leg(_)
        ));
        assert_eq!(flows[&leg].cone_node, 7);
        assert!(matches!(
            join(&mut flows, &mut budget, second, 2, 7),
            UdpJoinReply::Joined
        ));
        // Another outbound gets a leg of its own.
        assert!(matches!(
            join(&mut flows, &mut budget, other_node, 3, 9),
            UdpJoinReply::Leg(_)
        ));
        // A request from a flow that is gone, or of another generation, fails.
        assert!(matches!(
            join(&mut flows, &mut budget, second, 2, 7),
            UdpJoinReply::Failed
        ));

        let joined = &flows[&second];
        assert!(joined.is_joined() && joined.task.is_none() && joined.permit.is_none());
        assert!(joined.to_remote.same_channel(&flows[&leg].to_remote));
        // The leg's queue holds the joined destination's datagrams, each
        // behind its address and the generation it joined under.
        forward_udp_payload(
            &mut flows,
            second,
            Bytes::from_static(b"to 2000"),
            &mut budget,
        );
        let mut ingress = UdpIngress::from(leg_queue);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            // The datagram the flow held when it joined, then the next.
            for payload in [&b""[..], b"to 2000"] {
                assert_eq!(
                    ingress.recv_tagged().await,
                    Some(Ingress::To(
                        second.target.socket_addr(),
                        2 | UDP_JOINED,
                        Bytes::copy_from_slice(payload)
                    ))
                );
            }
        });

        // The port's leg to each outbound is found at once.
        assert_eq!(
            budget.udp_cone_legs.get(&udp_cone_leg_slot(leg.client, 7)),
            Some(&leg.target)
        );
        assert_eq!(
            budget.udp_cone_legs.get(&udp_cone_leg_slot(leg.client, 9)),
            Some(&other_node.target)
        );
        // The leg's close takes its joined destinations with it, and its
        // place, and leaves the other leg.
        assert!(remove_udp_flow_generation(
            &mut flows,
            &mut budget.udp_cone_legs,
            &budget.udp_joined_leases,
            leg,
            1
        ));
        assert!(!flows.contains_key(&second));
        assert!(flows.contains_key(&other_node));
        assert_eq!(
            budget.udp_cone_legs.get(&udp_cone_leg_slot(leg.client, 7)),
            None
        );
        // A joined destination's own task ending removes nothing.
        let (third, _) = cone_flow(&mut flows, 4000, 4);
        assert!(matches!(
            join(&mut flows, &mut budget, third, 4, 9),
            UdpJoinReply::Joined
        ));
        assert!(!remove_udp_flow_generation(
            &mut flows,
            &mut budget.udp_cone_legs,
            &budget.udp_joined_leases,
            third,
            4
        ));
        assert!(flows.contains_key(&third));
    }

    /// One app port sends to a.example and b.example by their fake
    /// addresses, both routed to one outbound session, which hands the names
    /// to the server, and to 192.0.2.9 and 192.0.2.10 by address. This is
    /// the TUN loop's and the legs' part: each `bridge` asks for the cone
    /// node it gets here, and the TUN stack is handed the address it maps a
    /// reply's source to, as below. The VLESS XUDP relay maps replies the
    /// same way.
    #[test]
    fn names_handed_to_the_server_keep_flows_of_their_own_and_addresses_share_a_leg() {
        let config = xray_config::parse_xray_json(r#"{"outbounds":[{"protocol":"freedom"}]}"#)
            .unwrap()
            .config;
        let graph = crate::outbound::OutboundGraph::new(Arc::new(config));
        let node = graph.nodes()[0].id();
        let udp = |addr: RoutingTargetAddr, port| Target::new(addr, port, RoutingNetwork::Udp);
        let name = |name: &str| udp(RoutingTargetAddr::Domain(name.to_owned()), 3478);
        let ip = |text: &str| udp(RoutingTargetAddr::Ip(text.parse().unwrap()), 3478);
        let flow = |target: &str| {
            let mut key = test_udp_key(1);
            key.target = EndpointKey {
                addr: target.parse().unwrap(),
                port: 3478,
            };
            key
        };
        let endpoint = |text: &str| {
            EndpointKey {
                addr: text.parse().unwrap(),
                port: 3478,
            }
            .into_endpoint()
        };
        let (first, second) = (name("a.example"), name("b.example"));
        let (first_flow, second_flow) = (flow("198.18.0.1"), flow("198.18.0.2"));

        // The names do not share a leg: each is a flow of its own.
        assert_eq!(udp_session_cone_node(true, first_flow, &first, node), 0);
        assert_eq!(udp_session_cone_node(true, second_flow, &second, node), 0);
        // Each gets its replies, which an Xray-core server names as it was
        // asked, from its own fake address.
        for as_named in [false, true] {
            assert_eq!(
                udp_flow_reply_source(first_flow, Some(&first), as_named),
                endpoint("198.18.0.1")
            );
            assert_eq!(
                udp_flow_reply_source(second_flow, Some(&second), as_named),
                endpoint("198.18.0.2")
            );
        }
        // A reply from an address the server never named for it, neither
        // destination's: on a flow of its own it belongs to that flow, which
        // relays it as the base did. Classic Shadowsocks and Trojan servers
        // name every reply by the remote's resolved address. A session
        // outbound answers it as the destination; VLESS XUDP as itself.
        let stranger = ip("203.0.113.7");
        assert_eq!(
            udp_flow_reply_source(first_flow, Some(&stranger), false),
            endpoint("198.18.0.1")
        );
        assert_eq!(
            udp_flow_reply_source(second_flow, Some(&stranger), false),
            endpoint("198.18.0.2")
        );
        assert_eq!(
            udp_flow_reply_source(first_flow, Some(&stranger), true),
            endpoint("203.0.113.7")
        );
        // A reply named by no address goes back as the destination.
        for as_named in [false, true] {
            assert_eq!(
                udp_flow_reply_source(second_flow, None, as_named),
                endpoint("198.18.0.2")
            );
        }

        // The same port's destinations by address share one leg; one the
        // app knows by another address than it is dialed at does not.
        let (leg_target, joined) = (ip("192.0.2.9"), ip("192.0.2.10"));
        let (leg_flow, joined_flow) = (flow("192.0.2.9"), flow("192.0.2.10"));
        let leg = udp_session_cone_node(true, leg_flow, &leg_target, node);
        assert_ne!(leg, 0);
        assert_eq!(udp_session_cone_node(true, joined_flow, &joined, node), leg);
        assert_eq!(udp_session_cone_node(false, joined_flow, &joined, node), 0);
        assert_eq!(udp_session_cone_node(true, first_flow, &joined, node), 0);
        // Each reply arrives from its real address; a stranger's is stamped
        // as neither destination but comes from its own.
        for source in ["192.0.2.9", "192.0.2.10", "203.0.113.7"] {
            assert_eq!(
                udp_leg_reply_source(leg_flow, Some(&ip(source)), true),
                Some(endpoint(source))
            );
        }
    }

    /// A flow of its own, to a name or dialed elsewhere than the app's
    /// address, presents a Global ID of its destination as well as its port,
    /// never the port's full-cone ID: Xray-core's server hands a socket to
    /// the latest session presenting an ID (`common/mux/server.go`), and the
    /// leg would lose its own.
    #[test]
    fn a_flow_of_its_own_never_presents_its_ports_cone_id() {
        let key = test_udp_key(3);
        let node = 0x51;
        let cone = udp_flow_global_id(key, node, true);
        let own = udp_flow_global_id(key, 0, false);
        assert_ne!(own, cone);
        assert_ne!(own, [0; 8]);
        // The port's cone ID is the same for each of its destinations; a
        // flow of its own is not.
        let mut other = key;
        other.target.port += 1;
        assert_eq!(udp_flow_global_id(other, node, true), cone);
        assert_ne!(udp_flow_global_id(other, 0, false), own);
        // Nor is it the same port's cone ID through another outbound.
        assert_ne!(udp_flow_global_id(key, node + 2, true), cone);
    }

    #[test]
    fn a_leg_names_a_reply_by_its_canonical_sender_and_drops_one_naming_nobody() {
        let key = test_udp_key(7);
        let primary = key.target.into_endpoint();
        let addr = |text: &str| text.parse::<SocketAddr>().unwrap();
        let mapped = addr("[::ffff:192.0.2.5]:3478");
        // An IPv4-mapped sender of an IPv4 app is the IPv4 address.
        assert_eq!(
            udp_leg_reply_addr(key, mapped, true),
            Some(EndpointKey::from(addr("192.0.2.5:3478")).into_endpoint())
        );
        let mut v6 = key;
        v6.client.addr = "fd00::2".parse().unwrap();
        assert_eq!(
            udp_leg_reply_addr(v6, mapped, true),
            Some(EndpointKey::from(mapped).into_endpoint())
        );
        assert_eq!(
            udp_leg_reply_addr(v6, addr("192.0.2.5:3478"), false),
            Some(v6.target.into_endpoint())
        );
        assert_eq!(udp_leg_reply_addr(v6, addr("192.0.2.5:3478"), true), None);
        // An unspecified address or port 0 names nobody: the destination on
        // a leg with one, dropped on a leg with several.
        // So does an address of the other family than the app's.
        for nobody in [
            addr("0.0.0.0:3478"),
            addr("192.0.2.5:0"),
            addr("[::]:3478"),
            addr("[2001:db8::5]:3478"),
        ] {
            assert_eq!(udp_leg_reply_addr(key, nobody, false), Some(primary));
            assert_eq!(udp_leg_reply_addr(key, nobody, true), None);
        }
        let name = Target::new(
            RoutingTargetAddr::Domain("a.example".into()),
            3478,
            RoutingNetwork::Udp,
        );
        assert_eq!(udp_leg_reply_source(key, Some(&name), false), Some(primary));
        assert_eq!(udp_leg_reply_source(key, Some(&name), true), None);
        assert_eq!(udp_leg_reply_source(key, None, false), Some(primary));
        assert_eq!(udp_leg_reply_source(key, None, true), None);
    }

    /// The datagram in hand when a flow joins, those in its queue, and those
    /// the loop forwards after reach the leg's queue in the order the app
    /// sent them.
    #[test]
    fn a_joining_destination_keeps_its_order() {
        let mut flows = HashMap::new();
        let mut budget = test_flow_budget(8);
        let (leg, leg_queue) = cone_flow(&mut flows, 1, 1);
        assert!(matches!(
            join(&mut flows, &mut budget, leg, 1, 7),
            UdpJoinReply::Leg(_)
        ));
        let (second, _) = cone_flow(&mut flows, 2, 2);
        let datagram = |n: u8| Bytes::from(vec![n; 4]);
        assert!(matches!(
            join_with(
                &mut flows,
                &mut budget,
                second,
                2,
                7,
                datagram(1),
                vec![datagram(2), datagram(3)],
            ),
            UdpJoinReply::Joined
        ));
        for n in [4, 5] {
            forward_udp_payload(&mut flows, second, datagram(n), &mut budget);
        }
        let mut ingress = UdpIngress::from(leg_queue);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            for n in 1..=5 {
                assert_eq!(
                    ingress.recv_tagged().await,
                    Some(Ingress::To(
                        second.target.socket_addr(),
                        2 | UDP_JOINED,
                        datagram(n)
                    ))
                );
            }
        });
    }

    /// A delayed forget can arrive after the same destination joins the same leg again.
    #[tokio::test]
    async fn a_stale_udp_forget_keeps_a_destination_that_rejoined_the_same_leg() {
        let mut flows = HashMap::new();
        let mut budget = test_flow_budget(8);
        let (leg, leg_queue) = cone_flow(&mut flows, 1000, 1);
        assert!(matches!(
            join(&mut flows, &mut budget, leg, 1, 7),
            UdpJoinReply::Leg(_)
        ));
        let mut ingress = UdpIngress::from(leg_queue);
        let (key, _) = cone_flow(&mut flows, 2000, 4);
        assert!(matches!(
            join(&mut flows, &mut budget, key, 4, 7),
            UdpJoinReply::Joined
        ));
        let old = flows[&key].generation;
        forward_udp_payload(&mut flows, key, Bytes::from_static(b"delayed"), &mut budget);
        assert_eq!(
            ingress.recv_tagged().await,
            Some(Ingress::To(key.target.socket_addr(), old, Bytes::new()))
        );
        apply_udp_forget(&mut flows, &mut budget, key, old);
        assert!(!flows.contains_key(&key));
        assert!(!budget.udp_joined_leases.contains_key(&key));

        let (replacement, _) = cone_flow(&mut flows, 2000, 8);
        assert_eq!(replacement, key);
        assert!(matches!(
            join(&mut flows, &mut budget, replacement, 8, 7),
            UdpJoinReply::Joined
        ));
        let new = flows[&key].generation;
        assert_ne!(old, new);
        let Some(Ingress::To(original, delayed, payload)) = ingress.recv_tagged().await else {
            panic!("expected the old destination's queued datagram");
        };
        assert_eq!(
            (original, delayed, payload.as_ref()),
            (key.target.socket_addr(), old, &b"delayed"[..])
        );
        apply_udp_forget(&mut flows, &mut budget, key, delayed);
        apply_udp_forget(&mut flows, &mut budget, key, 8);
        apply_udp_forget(&mut flows, &mut budget, leg, 1);
        assert_eq!(flows[&key].generation, new);
        assert!(budget.udp_joined_leases.contains_key(&key));
        assert!(flows[&key].to_remote.same_channel(&flows[&leg].to_remote));
        assert_eq!(
            ingress.recv_tagged().await,
            Some(Ingress::To(key.target.socket_addr(), new, Bytes::new()))
        );

        apply_udp_forget(&mut flows, &mut budget, key, new);
        assert!(!flows.contains_key(&key));
        assert!(budget.udp_joined_leases.is_empty());
        assert!(flows.contains_key(&leg));
    }

    #[test]
    fn joined_queue_admission_counts_the_destination_prefix() {
        let mut flows = HashMap::new();
        let mut budget = test_flow_budget(8);
        let (leg, mut packets) = cone_flow(&mut flows, 1, 1);
        let (joined, _receiver) = cone_flow(&mut flows, 2, 2);
        assert!(matches!(
            join(&mut flows, &mut budget, leg, 1, 7),
            UdpJoinReply::Leg(_)
        ));
        let limit = joined_datagram_len(joined.target.socket_addr(), 1);
        assert_eq!(limit, 1 + 7 + 8);
        budget.policy.udp.max_queued_bytes_per_flow = limit;
        assert!(matches!(
            join_with(
                &mut flows,
                &mut budget,
                joined,
                2,
                7,
                Bytes::from_static(b"ab"),
                Vec::new()
            ),
            UdpJoinReply::Joined
        ));
        assert_eq!(budget.udp_channel_dropped_packets, 1);
        assert_eq!(flows[&leg].queued.flow(), 0);

        forward_udp_payload(&mut flows, joined, Bytes::from_static(b"ab"), &mut budget);
        assert_eq!(budget.udp_channel_dropped_packets, 2);
        forward_udp_payload(&mut flows, joined, Bytes::from_static(b"a"), &mut budget);
        assert_eq!(flows[&leg].queued.flow(), limit);
        drop(packets.try_recv().unwrap());
        assert_eq!(flows[&leg].queued.flow(), 0);
        forward_udp_payload(&mut flows, leg, Bytes::from_static(b"ab"), &mut budget);
        assert_eq!(budget.udp_channel_dropped_packets, 2);
        assert_eq!(flows[&leg].queued.flow(), 2);
    }

    #[test]
    fn a_joined_destination_unused_for_an_idle_period_is_forgotten() {
        let mut flows = HashMap::new();
        let mut budget = test_flow_budget(8);
        let (leg, _queue) = cone_flow(&mut flows, 1, 1);
        assert!(matches!(
            join(&mut flows, &mut budget, leg, 1, 7),
            UdpJoinReply::Leg(_)
        ));
        let mut joined = Vec::new();
        let mut receivers = Vec::new();
        for port in [2, 3] {
            let (key, receiver) = cone_flow(&mut flows, port, u64::from(port));
            receivers.push(receiver);
            assert!(matches!(
                join(&mut flows, &mut budget, key, u64::from(port), 7),
                UdpJoinReply::Joined
            ));
            joined.push(key);
        }
        budget.udp_sequence = 3;
        let start = TokioInstant::now();
        budget.udp_idle_sweep = (start, 0);
        // Within the period nothing is swept; the next sweep is due.
        assert_eq!(
            budget.sweep_idle_joined_udp_flows(&mut flows, start),
            Some(start + UDP_IDLE_TIMEOUT)
        );
        // A period on, the sweep marks what was used until then.
        let first = start + UDP_IDLE_TIMEOUT;
        budget.sweep_idle_joined_udp_flows(&mut flows, first);
        assert_eq!(flows.len(), 3);
        // One joined destination is used in the next period, the other not.
        assert!(matches!(
            budget.admit_udp_flow(&mut flows, joined[1]),
            UdpFlowAdmission::Existing
        ));
        let second = first + UDP_IDLE_TIMEOUT;
        assert_eq!(
            budget.sweep_idle_joined_udp_flows(&mut flows, second),
            Some(second + UDP_IDLE_TIMEOUT)
        );
        assert!(!flows.contains_key(&joined[0]));
        assert!(flows.contains_key(&joined[1]));
        assert!(!budget.udp_joined_leases.contains_key(&joined[0]));
        assert!(budget.udp_joined_leases.contains_key(&joined[1]));
        assert_eq!(
            budget.sweep_idle_joined_udp_flows(&mut flows, second + UDP_IDLE_TIMEOUT),
            None
        );
        assert!(budget.udp_joined_leases.is_empty());
        // The leg itself idles out on its own timer, not here.
        assert!(flows.contains_key(&leg));
    }

    #[test]
    fn a_full_table_evicts_by_use_and_a_leg_counts_as_used_by_its_destinations() {
        let mut flows = HashMap::new();
        let mut budget = test_flow_budget(8);
        let (leg, _queue) = cone_flow(&mut flows, 1, 0);
        assert!(matches!(
            join(&mut flows, &mut budget, leg, 0, 7),
            UdpJoinReply::Leg(_)
        ));
        let mut receivers = Vec::new();
        let mut joined = Vec::new();
        for port in 2..9 {
            let mut key = leg;
            key.target.port = port;
            let UdpFlowAdmission::Admit { sequence, permit } =
                budget.admit_udp_flow(&mut flows, key)
            else {
                panic!("port {port} was not admitted");
            };
            assert!(permit.is_none());
            let (_, receiver) = cone_flow(&mut flows, port, sequence);
            receivers.push(receiver);
            assert!(matches!(
                join(&mut flows, &mut budget, key, sequence, 7),
                UdpJoinReply::Joined
            ));
            joined.push(key);
        }
        // The table is full. The last joined destination is used again, so
        // the leg, used no more since it opened, counts as used then; the
        // oldest joined destination goes for a new flow, not the leg.
        assert_eq!(flows.len(), 8);
        let last = *joined.last().unwrap();
        assert!(matches!(
            budget.admit_udp_flow(&mut flows, last),
            UdpFlowAdmission::Existing
        ));
        let other = test_udp_key(2);
        assert!(matches!(
            budget.admit_udp_flow(&mut flows, other),
            UdpFlowAdmission::Admit { permit: None, .. }
        ));
        assert!(flows.contains_key(&leg));
        assert!(!flows.contains_key(&joined[0]));
        assert_eq!(flows.len(), 7);
        // No count of its own bounds a port: its destinations fill the
        // table up to the profile's limit, as flows of their own did.
        assert_eq!(budget.udp_evicted_flows(), 1);
    }

    #[test]
    fn udp_flow_eviction_hands_its_task_permit_to_the_new_flow() {
        let permits = Arc::new(Semaphore::new(1));
        let mut budget = test_flow_budget(1);
        let mut flows = HashMap::new();
        insert_udp_flow(&mut flows, test_udp_key(1), 1);
        flows.get_mut(&test_udp_key(1)).unwrap().permit =
            Some(Arc::clone(&permits).try_acquire_owned().unwrap().into());

        let UdpFlowAdmission::Admit { permit, .. } =
            budget.admit_udp_flow(&mut flows, test_udp_key(2))
        else {
            panic!("a full table admits the new flow in place of the oldest");
        };

        // The pool is still empty: the evicted flow's bridge task has not
        // been dropped yet, and nothing else could have been acquired.
        assert_eq!(permits.available_permits(), 0);
        assert!(
            permit.is_some(),
            "the new flow must take the evicted flow's permit over"
        );
        assert_eq!(budget.udp_budget_drops(), 0);
        drop(permit);
        assert_eq!(permits.available_permits(), 1);
    }

    #[test]
    fn removing_a_udp_flow_frees_its_task_permit_at_once() {
        let permits = Arc::new(Semaphore::new(1));
        let key = test_udp_key(1);
        let mut flows = HashMap::new();
        insert_udp_flow(&mut flows, key, 1);
        flows.get_mut(&key).unwrap().permit =
            Some(Arc::clone(&permits).try_acquire_owned().unwrap().into());

        assert!(remove_udp_flow_generation(
            &mut flows,
            &mut UdpConeLegs::new(),
            &HashMap::new(),
            key,
            1
        ));

        assert_eq!(permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn a_udp_bridge_that_returns_without_a_close_still_ends_its_flow() {
        let key = test_udp_key(1);
        let mut flows = HashMap::new();
        insert_udp_flow(&mut flows, key, 7);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);

        // As the bridges that return on the host's close of the connection.
        close_udp_flow_after(stack_tx, key, 7, async {}).await;

        let event = stack_rx.try_recv().expect("the flow was not closed");
        let mut tcp_flows = HashMap::new();
        let mut budget = test_flow_budget(1);
        let mut device = PacketDevice::new(1500);
        assert!(
            try_apply_stack_event(event, &mut tcp_flows, &mut budget, &mut flows, &mut device)
                .is_ok()
        );
        assert!(flows.is_empty(), "the ended flow kept its place");
    }

    #[tokio::test]
    async fn a_udp_bridge_that_panics_still_ends_its_flow() {
        let key = test_udp_key(1);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);

        let joined = tokio::spawn(close_udp_flow_after(stack_tx, key, 7, async {
            panic!("the bridge failed");
        }))
        .await;

        assert!(joined.unwrap_err().is_panic(), "the panic was swallowed");
        assert!(matches!(
            stack_rx.try_recv(),
            Ok(StackEvent::UdpClosed { key: closed, generation: 7 }) if closed == key
        ));
    }

    /// The flow table of a TUN loop with the pools its tasks draw from, and
    /// bridges that hand the first datagram of their flow to `first_payloads`.
    struct UdpFlowTable {
        flows: HashMap<UdpFlowKey, UdpFlow>,
        budget: FlowBudgetState,
        task_permits: Arc<Semaphore>,
        dns_permits: Arc<Semaphore>,
        udp_tasks: JoinSet<()>,
        stack_tx: mpsc::Sender<StackEvent>,
        first_payloads_tx: mpsc::Sender<Bytes>,
        first_payloads: mpsc::Receiver<Bytes>,
    }

    impl UdpFlowTable {
        fn new(flow_limit: usize, task_permits: usize) -> Self {
            let (stack_tx, _stack_rx) = mpsc::channel(1);
            let (first_payloads_tx, first_payloads) = mpsc::channel(flow_limit.max(1));
            Self {
                flows: HashMap::new(),
                budget: test_flow_budget(flow_limit),
                task_permits: Arc::new(Semaphore::new(task_permits)),
                dns_permits: Arc::new(Semaphore::new(dns_udp_task_limit(flow_limit))),
                udp_tasks: JoinSet::new(),
                stack_tx,
                first_payloads_tx,
                first_payloads,
            }
        }

        /// A datagram from the TUN, as `handle_udp_packet` takes it once it
        /// has the target of a new flow.
        fn datagram(&mut self, key: UdpFlowKey, payload: &'static [u8]) {
            match self.budget.admit_udp_flow(&mut self.flows, key) {
                UdpFlowAdmission::Existing => {}
                UdpFlowAdmission::Admit { sequence, permit } => {
                    let first_payloads = self.first_payloads_tx.clone();
                    let opened = open_udp_flow(
                        &mut self.flows,
                        key,
                        sequence,
                        permit,
                        &self.task_permits,
                        &mut self.budget,
                        &mut self.udp_tasks,
                        &self.stack_tx,
                        |mut from_stack| async move {
                            if let Some(payload) = from_stack.recv().await {
                                let _ = first_payloads.send(payload).await;
                            }
                            std::future::pending::<()>().await;
                        },
                    );
                    if !opened {
                        return;
                    }
                }
                UdpFlowAdmission::Drop => return,
            }
            forward_udp_payload(
                &mut self.flows,
                key,
                Bytes::from_static(payload),
                &mut self.budget,
            );
        }

        /// The first datagram of a flow, once its bridge has taken it; none
        /// when no bridge takes one.
        async fn first_payload(&mut self) -> Option<Bytes> {
            tokio::time::timeout(Duration::from_secs(5), self.first_payloads.recv())
                .await
                .ok()
                .flatten()
        }

        fn dns_query(&self) -> Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)> {
            try_acquire_dns_udp_task_permits(&self.dns_permits, &self.task_permits)
        }
    }

    #[tokio::test]
    async fn a_udp_flow_that_evicts_another_keeps_its_first_datagram() {
        // One permit: the new flow has it from the evicted one or not at all.
        let mut table = UdpFlowTable::new(1, 1);
        table.datagram(test_udp_key(1), b"first flow");
        assert_eq!(table.first_payload().await.unwrap(), "first flow");

        table.datagram(test_udp_key(2), b"second flow");

        assert_eq!(table.flows.len(), 1);
        assert!(
            table.flows[&test_udp_key(2)].permit.is_some(),
            "the new flow must hold the evicted flow's permit"
        );
        assert_eq!(table.task_permits.available_permits(), 0);
        assert_eq!(table.budget.udp_budget_drops(), 0);
        assert_eq!(table.first_payload().await.unwrap(), "second flow");
    }

    #[tokio::test]
    async fn a_full_udp_flow_table_leaves_permits_for_dns_queries() {
        const FLOW_LIMIT: usize = 8;
        let mut table = UdpFlowTable::new(FLOW_LIMIT, udp_task_pool_size(FLOW_LIMIT));
        for octet in 1..=FLOW_LIMIT as u8 {
            table.datagram(test_udp_key(octet), b"flow");
        }
        assert_eq!(table.flows.len(), FLOW_LIMIT);

        let queries: Vec<_> = (0..dns_udp_task_limit(FLOW_LIMIT))
            .map(|_| table.dns_query())
            .collect();

        assert!(
            queries.iter().all(Option::is_some),
            "a full flow table must not take the permits of the DNS queries"
        );
        assert!(
            table.dns_query().is_none(),
            "the queries have their own limit"
        );
    }

    #[tokio::test]
    async fn dns_queries_in_flight_take_no_room_from_udp_flows() {
        const FLOW_LIMIT: usize = 8;
        let mut table = UdpFlowTable::new(FLOW_LIMIT, udp_task_pool_size(FLOW_LIMIT));
        let queries: Vec<_> = (0..dns_udp_task_limit(FLOW_LIMIT))
            .map(|_| table.dns_query())
            .collect();
        assert!(queries.iter().all(Option::is_some));

        // The table has room up to its limit, so no flow is evicted for the
        // next one, and each needs a permit of the pool.
        for octet in 1..=FLOW_LIMIT as u8 {
            table.datagram(test_udp_key(octet), b"flow");
            assert!(
                table.flows.contains_key(&test_udp_key(octet)),
                "flow {octet} found no permit while the table had room"
            );
            assert_eq!(table.first_payload().await.unwrap(), "flow");
        }

        assert_eq!(table.flows.len(), FLOW_LIMIT);
        assert_eq!(table.budget.udp_budget_drops(), 0);
        assert_eq!(table.budget.udp_evicted_flows(), 0);
    }

    #[test]
    fn udp_task_permit_caps_pending_and_active_bridges() {
        let permits = Arc::new(Semaphore::new(1));
        let mut budget = test_flow_budget(1);
        let _first = try_acquire_udp_task_permit(&permits, &mut budget).unwrap();

        let second = try_acquire_udp_task_permit(&permits, &mut budget);

        assert!(second.is_none() && budget.udp_budget_drops() == 1);
    }

    #[test]
    fn stale_udp_close_does_not_remove_replacement_generation() {
        let key = test_udp_key(1);
        let mut flows = HashMap::new();
        insert_udp_flow(&mut flows, key, 2);

        let removed = remove_udp_flow_generation(
            &mut flows,
            &mut UdpConeLegs::new(),
            &HashMap::new(),
            key,
            1,
        );

        assert!(!removed && flows.contains_key(&key));
    }

    #[test]
    fn mobile_flow_budget_keeps_udp_capacity_high_but_bounded() {
        assert_eq!(MOBILE_FLOW_BUDGET_POLICY.udp.max_active_flows, 512);
        assert_eq!(DESKTOP_FLOW_BUDGET_POLICY.udp.max_active_flows, 1024);
    }

    #[test]
    fn low_memory_profile_reduces_tun_flow_budgets() {
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::LowMemory,
        ));

        assert_eq!(policy.flows.udp.max_active_flows, 128);
        assert_eq!(policy.flows.tcp_remote.normal_per_flow_bytes, 1024 * 1024);
        assert_eq!(policy.flows.tcp_remote.hard_total_bytes, 20 * 1024 * 1024);
    }

    #[test]
    fn low_memory_profile_reduces_tcp_upload_bridge_limits() {
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::LowMemory,
        ));

        assert_eq!(policy.tcp_upload.channel_depth, 64);
        assert_eq!(policy.tcp_upload.batch.max_batch_messages, 65);
        assert_eq!(policy.tcp_upload.batch.max_batch_bytes, 256 * 1024);
        assert_eq!(policy.tcp_upload.max_flow_bytes, 128 * 1024);
    }

    #[test]
    fn mobile_profiles_use_reduced_tcp_upload_bridge_limits() {
        for profile in [TunRuntimeProfile::Mobile, TunRuntimeProfile::MobilePlus] {
            let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile));

            assert_eq!(policy.tcp_upload.channel_depth, 128);
            assert_eq!(policy.tcp_upload.batch.max_batch_messages, 129);
            assert_eq!(policy.tcp_upload.batch.max_batch_bytes, 1024 * 1024);
            assert_eq!(policy.tcp_upload.max_flow_bytes, 256 * 1024);
        }
    }

    #[test]
    fn every_profile_bounds_queued_upload_bytes_per_flow() {
        for profile in [
            TunRuntimeProfile::Default,
            TunRuntimeProfile::Mobile,
            TunRuntimeProfile::MobilePlus,
            TunRuntimeProfile::Desktop,
            TunRuntimeProfile::LowMemory,
            TunRuntimeProfile::Throughput,
        ] {
            let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile));
            // The message-count bound alone admits channel_depth × 32 KiB.
            assert!(
                policy.tcp_upload.max_flow_bytes <= 512 * 1024,
                "{profile:?}"
            );
            assert!(
                policy.tcp_upload.max_flow_bytes
                    < policy.tcp_upload.channel_depth * TCP_BUFFER_SIZE,
                "{profile:?}"
            );
        }
    }

    #[test]
    fn every_profile_bounds_queued_udp_bytes() {
        let mut last = None;
        for profile in [
            TunRuntimeProfile::LowMemory,
            TunRuntimeProfile::Mobile,
            TunRuntimeProfile::MobilePlus,
            TunRuntimeProfile::Desktop,
            TunRuntimeProfile::Throughput,
        ] {
            let udp = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(profile))
                .flows
                .udp;
            // A flow's queue holds a full channel of datagrams from a
            // 1500-byte MTU, as it did before it was bounded in bytes.
            assert!(
                udp.max_queued_bytes_per_flow >= UDP_BRIDGE_CHANNEL_DEPTH * (1500 - 28),
                "{profile:?}"
            );
            assert!(
                udp.max_queued_bytes_per_flow < UDP_BRIDGE_CHANNEL_DEPTH * 64 * 1024,
                "{profile:?}"
            );
            assert!(
                UDP_FLOW_QUEUE_FLOOR_BYTES < udp.max_queued_bytes_per_flow,
                "{profile:?}"
            );
            // The total binds well before every flow fills its queue.
            assert!(
                udp.max_queued_bytes_total < udp.max_active_flows * udp.max_queued_bytes_per_flow,
                "{profile:?}"
            );
            if let Some((per_flow, total)) = last {
                assert!(udp.max_queued_bytes_per_flow >= per_flow, "{profile:?}");
                assert!(udp.max_queued_bytes_total >= total, "{profile:?}");
            }
            last = Some((udp.max_queued_bytes_per_flow, udp.max_queued_bytes_total));
        }
        // With every flow holding its floor beside the total, inside the
        // 50 MB an iOS Network Extension may use (at a 1500-byte MTU; an
        // empty queue may take one datagram larger than the floor).
        const fn most_queued(udp: UdpFlowBudgetPolicy) -> usize {
            udp.max_queued_bytes_total + udp.max_active_flows * UDP_FLOW_QUEUE_FLOOR_BYTES
        }
        const {
            assert!(most_queued(MOBILE_TUN_RUNTIME_POLICY.flows.udp) <= 8 * 1024 * 1024);
            assert!(most_queued(MOBILE_PLUS_TUN_RUNTIME_POLICY.flows.udp) <= 12 * 1024 * 1024);
        }
    }

    #[test]
    fn flow_upload_reservations_free_the_flow_before_the_shared_budget() {
        let mut budget = test_flow_budget(256);
        let pending = Arc::new(AtomicUsize::new(0));
        let flow_room = |pending: &Arc<AtomicUsize>| {
            (64 * 1024usize).saturating_sub(pending.load(Ordering::SeqCst))
        };

        let first = budget
            .reserve_pending_upload(32 * 1024, Some(Arc::clone(&pending)))
            .unwrap();
        let second = budget
            .reserve_pending_upload(32 * 1024, Some(Arc::clone(&pending)))
            .unwrap();
        assert_eq!(flow_room(&pending), 0);
        assert_eq!(budget.pending_upload_bytes(), 64 * 1024);

        drop(first);
        assert_eq!(flow_room(&pending), 32 * 1024);
        assert_eq!(budget.pending_upload_bytes(), 32 * 1024);
        drop(second);
        assert_eq!(pending.load(Ordering::SeqCst), 0);
        assert_eq!(budget.pending_upload_bytes(), 0);
    }

    #[tokio::test]
    async fn stack_to_remote_batch_releases_flow_room_after_writing() {
        let state = Arc::new(TcpUploadBufferState::default());
        let pending = Arc::new(AtomicUsize::new(0));
        let tracked = |len: usize| {
            StackToRemoteData::tracked(
                Bytes::from(vec![0x5a; len]),
                TcpUploadReservation::for_flow(Arc::clone(&state), Some(Arc::clone(&pending)), len),
            )
        };
        let (tx, mut rx) = mpsc::channel(4);
        for _ in 0..3 {
            tx.try_send(tracked(32 * 1024)).unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();

        write_stack_batch_to_remote(
            &mut writer,
            &test_tcp443_target(),
            Some("proxy"),
            tracked(32 * 1024),
            &mut rx,
            &tun,
            DEFAULT_TCP_UPLOAD_BRIDGE_POLICY.batch,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();

        assert_eq!(writer.written.len(), 128 * 1024);
        // A stack waiting for this flow's room must not wait for another batch.
        assert_eq!(pending.load(Ordering::SeqCst), 0);
        assert_eq!(state.pending_bytes(), 0);
        assert!(reservations.is_empty());
        // Coalesced writes never grow the reused copy buffer past their size.
        assert!(batch.is_empty());
        assert!(batch.capacity() <= 2 * TCP_BRIDGE_COALESCE_BYTES);
        assert_eq!(writer.writes, 2);
    }

    #[tokio::test]
    async fn stack_to_remote_writes_large_bursts_as_bounded_coalesced_writes() {
        let policy = LOW_MEMORY_TCP_UPLOAD_BRIDGE_POLICY.batch;
        let chunk = Bytes::from_static(&[0x5a; 32 * 1024]);
        let (tx, mut rx) = mpsc::channel(16);
        for _ in 0..11 {
            tx.try_send(stack_to_remote_data(chunk.clone())).unwrap();
        }
        let mut writer = CountingWrite::default();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let mut batch = BytesMut::new();
        let mut reservations = Vec::new();
        let target = test_tcp443_target();

        // The 256 KiB batch limit ends the first batch after eight chunks,
        // written as four 64 KiB writes and one flush.
        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(chunk.clone()),
            &mut rx,
            &tun,
            policy,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();
        assert_eq!(writer.written.len(), 8 * 32 * 1024);
        assert_eq!(writer.writes, 4);
        assert_eq!(writer.flushes, 1);
        let capacity = batch.capacity();
        assert!(capacity > 0);
        assert!(capacity <= 2 * TCP_BRIDGE_COALESCE_BYTES);

        // The next batch reuses the same buffer, also when it empties the
        // queue: a steady upload does not allocate it again for every batch.
        write_stack_batch_to_remote(
            &mut writer,
            &target,
            Some("proxy"),
            stack_to_remote_data(chunk),
            &mut rx,
            &tun,
            policy,
            &mut batch,
            &mut reservations,
            None,
        )
        .await
        .unwrap();
        assert!(rx.is_empty());
        assert_eq!(batch.capacity(), capacity);
        assert_eq!(writer.written.len(), 13 * 32 * 1024);
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_upload_gives_back_its_coalescing_buffer() {
        let (tx, mut rx) = mpsc::channel(4);
        let mut batch = BytesMut::with_capacity(TCP_BRIDGE_COALESCE_BYTES);

        // A chunk that comes within the idle time keeps the buffer.
        let sender = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(TCP_BRIDGE_COALESCE_BUFFER_IDLE / 2).await;
            sender
                .send(stack_to_remote_data(Bytes::from_static(b"soon")))
                .await
                .unwrap();
        });
        let data = recv_stack_upload(&mut rx, &mut batch).await.unwrap();
        assert_eq!(data.data.as_ref(), b"soon");
        assert!(batch.capacity() >= TCP_BRIDGE_COALESCE_BYTES);

        // A quiet upload gives it back and still takes the next chunk.
        let sender = tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(TCP_BRIDGE_COALESCE_BUFFER_IDLE * 3).await;
            sender
                .send(stack_to_remote_data(Bytes::from_static(b"later")))
                .await
                .unwrap();
        });
        let started = tokio::time::Instant::now();
        let data = recv_stack_upload(&mut rx, &mut batch).await.unwrap();
        assert_eq!(data.data.as_ref(), b"later");
        assert_eq!(started.elapsed(), TCP_BRIDGE_COALESCE_BUFFER_IDLE * 3);
        assert_eq!(batch.capacity(), 0);

        // So does an upload that ends.
        let mut batch = BytesMut::with_capacity(TCP_BRIDGE_COALESCE_BYTES);
        drop(tx);
        assert!(recv_stack_upload(&mut rx, &mut batch).await.is_none());
        assert_eq!(batch.capacity(), 0);
    }

    #[test]
    fn low_memory_runtime_policy_groups_tun_budgets() {
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::LowMemory,
        ));

        assert_eq!(policy.flows.udp.max_active_flows, 128);
        assert_eq!(policy.flows.tcp_remote.normal_per_flow_bytes, 1024 * 1024);
        assert_eq!(policy.tcp_upload.channel_depth, 64);
        assert_eq!(policy.tcp_upload.batch.max_batch_bytes, 256 * 1024);
    }

    #[test]
    fn mobile_plus_profile_uses_mobile_total_budget_with_larger_pressure_window() {
        let policy = tun_runtime_policy_for_options(TunRuntimeOptions::with_profile(
            TunRuntimeProfile::MobilePlus,
        ));

        assert_eq!(
            policy.flows.tcp_remote.normal_per_flow_bytes,
            MOBILE_TCP_REMOTE_BUFFER_POLICY.normal_per_flow_bytes
        );
        assert_eq!(
            policy.flows.tcp_remote.pressure_per_flow_bytes,
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_per_flow_bytes
        );
        assert_eq!(
            policy.flows.tcp_remote.pressure_start_total_bytes,
            30 * 1024 * 1024
        );
        assert_eq!(
            policy.flows.tcp_remote.pressure_release_total_bytes,
            20 * 1024 * 1024
        );
        assert_eq!(policy.flows.tcp_remote.hard_total_bytes, 40 * 1024 * 1024);
        assert_eq!(policy.flows.udp.max_active_flows, 512);
        assert_eq!(policy.tcp_upload, MOBILE_TCP_UPLOAD_BRIDGE_POLICY);
    }

    #[test]
    fn flow_budget_accepts_existing_udp_flow_without_eviction() {
        let mut budget = test_flow_budget(1);
        let mut flows = HashMap::new();
        let key = test_udp_key(1);
        let UdpFlowAdmission::Admit { sequence, .. } = budget.admit_udp_flow(&mut flows, key)
        else {
            panic!("first packet should admit a new UDP flow");
        };
        insert_udp_flow(&mut flows, key, sequence);

        let admission = budget.admit_udp_flow(&mut flows, key);

        assert!(matches!(admission, UdpFlowAdmission::Existing));
        assert_eq!(flows.len(), 1);
        assert_eq!(budget.udp_budget_drops(), 0);
        assert_eq!(budget.udp_evicted_flows(), 0);
    }

    #[test]
    fn flow_budget_evicts_oldest_udp_flow_when_limit_is_full() {
        let mut budget = test_flow_budget(2);
        let mut flows = HashMap::new();
        let oldest = test_udp_key(1);
        let newest = test_udp_key(2);
        insert_udp_flow(&mut flows, oldest, 1);
        insert_udp_flow(&mut flows, newest, 2);

        let admitted = budget.admit_udp_flow(&mut flows, test_udp_key(3));

        assert!(matches!(admitted, UdpFlowAdmission::Admit { .. }));
        assert!(!flows.contains_key(&oldest));
        assert!(flows.contains_key(&newest));
        assert_eq!(budget.udp_evicted_flows(), 1);
        assert_eq!(budget.udp_budget_drops(), 0);
    }

    #[test]
    fn flow_budget_drops_new_udp_flow_when_limit_is_zero() {
        let mut budget = test_flow_budget(0);
        let mut flows = HashMap::new();

        let admitted = budget.admit_udp_flow(&mut flows, test_udp_key(1));

        assert!(matches!(admitted, UdpFlowAdmission::Drop));
        assert!(flows.is_empty());
        assert_eq!(budget.udp_budget_drops(), 1);
        assert_eq!(budget.udp_evicted_flows(), 0);
    }

    #[test]
    fn flow_budget_counts_upload_bytes_against_tcp_hard_budget() {
        let mut budget = test_flow_budget(256);

        assert!(budget.try_reserve_pending_upload(MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes));
        assert!(!budget.can_enqueue_remote_data(0, 1));

        budget.record_pending_upload_dequeue(MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes);

        assert!(budget.can_enqueue_remote_data(0, 1));
    }

    #[test]
    fn flow_budget_counts_upload_bytes_for_pressure_hysteresis() {
        let mut budget = test_flow_budget(256);

        assert_eq!(budget.per_flow_limit(), NORMAL_TCP_REMOTE_PENDING_LIMIT);

        assert!(budget.try_reserve_pending_upload(
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_start_total_bytes
        ));
        assert_eq!(budget.per_flow_limit(), PRESSURE_TCP_REMOTE_PENDING_LIMIT);

        budget.record_pending_upload_dequeue(8 * 1024 * 1024 - 1);
        assert_eq!(budget.per_flow_limit(), PRESSURE_TCP_REMOTE_PENDING_LIMIT);

        budget.record_pending_upload_dequeue(1);
        assert_eq!(budget.per_flow_limit(), NORMAL_TCP_REMOTE_PENDING_LIMIT);
    }

    #[test]
    fn tcp_listener_socket_keeps_the_local_link_policy() {
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(Ipv4Addr::new(203, 0, 113, 7)), 443);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let socket = sockets.get::<tcp::Socket>(listeners.get(&endpoint).unwrap().handle);
        // The tunnels' stacks turn these on for a lossy path; the host's
        // own link keeps what it had.
        assert_eq!(socket.congestion_control(), tcp::CongestionControl::None);
        assert!(!socket.loss_recovery());
        assert!(!socket.quick_ack());
    }

    #[tokio::test]
    async fn upload_tcp_data_stops_at_the_flow_byte_limit_and_resumes_after_writing() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 7);
        let client_port = 49_152;
        let server_port = 443;
        let client_seq = 1_000u32;
        let payload: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), server_port);

        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let handle = listeners.get(&endpoint).unwrap().handle;
        let packet = |seq: u32, ack: u32, flags: u8, data: &[u8]| {
            Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                client_port,
                server_ip,
                server_port,
                seq,
                ack,
                flags,
                data,
            ))
        };
        device.push_inbound(packet(client_seq, 0, TCP_SYN, &[]));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let server_seq = ipv4_tcp_sequence(&device.pop_outbound().unwrap()).unwrap();
        device.push_inbound(packet(client_seq + 1, server_seq + 1, TCP_ACK, &[]));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        while device.pop_outbound().is_some() {}
        device.push_inbound(packet(client_seq + 1, server_seq + 1, TCP_ACK, &payload));
        iface.poll(Instant::now(), &mut device, &mut sockets);

        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let (to_remote, mut from_stack) = mpsc::channel(8);
        let mut flow_budget_state = test_flow_budget(256);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: 400,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );

        let mut received = Vec::new();
        for expected in [400, 400, 224] {
            read_socket_data_to_remote(&tun, &mut sockets, &mut tcp_flows, &mut flow_budget_state);
            let message = from_stack.try_recv().unwrap();
            assert_eq!(message.data.len(), expected);
            assert!(
                from_stack.try_recv().is_err(),
                "the flow limit admits no second message"
            );
            assert_eq!(
                tcp_flows[&handle].upload_pending.load(Ordering::SeqCst),
                expected
            );
            received.extend_from_slice(&message.data);
            // Writing the message releases its reservation and the flow's room.
            drop(message);
            assert_eq!(tcp_flows[&handle].upload_pending.load(Ordering::SeqCst), 0);
        }
        assert_eq!(received, payload);
        assert!(!sockets.get::<tcp::Socket>(handle).can_recv());
        assert_eq!(flow_budget_state.pending_upload_bytes(), 0);
        assert!(tun.stats().await.tcp_stack_to_remote_backpressure_events >= 2);
    }

    #[tokio::test]
    async fn an_upload_stops_at_its_share_of_the_budget_and_resumes_when_others_drain() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 7);
        let client_port = 49_152;
        let server_port = 443;
        let client_seq = 1_000u32;
        let payload: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), server_port);

        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let handle = listeners.get(&endpoint).unwrap().handle;
        let packet = |seq: u32, ack: u32, flags: u8, data: &[u8]| {
            Bytes::from(build_ipv4_tcp_packet(
                client_ip,
                client_port,
                server_ip,
                server_port,
                seq,
                ack,
                flags,
                data,
            ))
        };
        device.push_inbound(packet(client_seq, 0, TCP_SYN, &[]));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let server_seq = ipv4_tcp_sequence(&device.pop_outbound().unwrap()).unwrap();
        device.push_inbound(packet(client_seq + 1, server_seq + 1, TCP_ACK, &[]));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        while device.pop_outbound().is_some() {}
        device.push_inbound(packet(client_seq + 1, server_seq + 1, TCP_ACK, &payload));
        iface.poll(Instant::now(), &mut device, &mut sockets);

        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let (to_remote, mut from_stack) = mpsc::channel(8);
        let mut flow_budget_state = test_flow_budget(256);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: MOBILE_TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );

        // 199 more flows wait for their outbounds, and this one holds all but
        // 400 bytes of the least share.
        let waiting: Vec<_> = (0..199)
            .map(|_| {
                let handle = sockets.add(tcp::Socket::new(
                    tcp::SocketBuffer::new(Vec::new()),
                    tcp::SocketBuffer::new(Vec::new()),
                ));
                tcp_flows.insert(
                    handle,
                    TcpFlow {
                        generation: 1,
                        to_remote: None,
                        task: None,
                        remote_open: false,
                        upload_queue_packets: None,
                        upload_pending: Arc::new(AtomicUsize::new(1)),
                        upload_max_bytes: MOBILE_TCP_BRIDGE_FLOW_MAX_BYTES,
                        pending_remote: VecDeque::new(),
                        pending_remote_bytes: 0,
                        remote_granted_bytes: 0,
                        remote_read_limit: 0,
                        remote_read_full: false,
                        has_deferred_remote_data: false,
                        pending_remote_delivery: None,
                        remote_closed: false,
                        remote_aborted: false,
                        send_buffer_idle_since: None,
                    },
                );
                handle
            })
            .collect();
        tcp_flows[&handle]
            .upload_pending
            .store(TCP_UPLOAD_MIN_SHARE - 400, Ordering::SeqCst);

        read_socket_data_to_remote(&tun, &mut sockets, &mut tcp_flows, &mut flow_budget_state);
        let first = from_stack.try_recv().unwrap();
        assert_eq!(&first.data[..], &payload[..400]);
        assert!(from_stack.try_recv().is_err(), "the share is used up");
        assert!(
            flow_budget_state
                .tcp_upload
                .capacity_waiting
                .load(Ordering::SeqCst),
            "a release wakes the stack for the rest"
        );

        // The others drain: the same flow, still holding all it held, goes on.
        for handle in waiting {
            tcp_flows[&handle].upload_pending.store(0, Ordering::SeqCst);
        }
        read_socket_data_to_remote(&tun, &mut sockets, &mut tcp_flows, &mut flow_budget_state);
        assert_eq!(&from_stack.try_recv().unwrap().data[..], &payload[400..]);
        assert!(!sockets.get::<tcp::Socket>(handle).can_recv());
    }

    #[test]
    fn uploading_flows_share_a_budget_on_the_mobile_profiles() {
        for policy in MOBILE_BUDGETS {
            let mut state = test_flow_budget(256);
            state.policy.tcp_remote = policy;
            let budget = policy.upload_budget_bytes.expect("a mobile budget");
            assert!(state.upload_share(0) >= MOBILE_TCP_BRIDGE_FLOW_MAX_BYTES);
            assert!(state.upload_share(4) >= MOBILE_TCP_BRIDGE_FLOW_MAX_BYTES);
            for flows in 1..=300 {
                let share = state.upload_share(flows);
                assert!(share >= TCP_UPLOAD_MIN_SHARE);
                assert!(share * flows <= budget.max(flows * TCP_UPLOAD_MIN_SHARE));
            }
        }
        let mut state = test_flow_budget(256);
        state.policy.tcp_remote = DESKTOP_TCP_REMOTE_BUFFER_POLICY;
        assert_eq!(state.upload_share(2048), usize::MAX);
    }

    #[tokio::test]
    async fn upload_tcp_data_and_fin_backpressure_when_combined_budget_is_full() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 7);
        let client_port = 49_152;
        let server_port = 443;
        let client_seq = 1_000u32;
        let payload = [0x5a; 1024];
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), server_port);

        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let handle = listeners.get(&endpoint).unwrap().handle;

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq,
            0,
            TCP_SYN,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let syn_ack = device.pop_outbound().unwrap();
        let server_seq = ipv4_tcp_sequence(&syn_ack).unwrap();

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq + 1,
            server_seq + 1,
            TCP_ACK,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        while device.pop_outbound().is_some() {}

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq + 1,
            server_seq + 1,
            TCP_ACK | 0x01,
            &payload,
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);

        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let (to_remote, mut from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state
            .record_pending_remote_enqueue(0, MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );

        read_socket_data_to_remote(&tun, &mut sockets, &mut tcp_flows, &mut flow_budget_state);

        assert!(from_stack.try_recv().is_err());
        assert_eq!(flow_budget_state.pending_upload_bytes(), 0);
        let stats = tun.stats().await;
        assert_eq!(stats.tcp_stack_to_remote_bytes, 0);
        assert_eq!(stats.tcp_stack_to_remote_backpressure_events, 1);
        assert!(tcp_flows[&handle].to_remote.is_some());
        assert!(sockets.get::<tcp::Socket>(handle).can_recv());
        flow_budget_state
            .record_pending_remote_remove_flow(MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes);
        read_socket_data_to_remote(&tun, &mut sockets, &mut tcp_flows, &mut flow_budget_state);
        assert!(tcp_flows[&handle].to_remote.is_none());
        assert_eq!(from_stack.recv().await.unwrap().data.as_ref(), &payload);
        assert!(
            from_stack.recv().await.is_none(),
            "EOF must follow the queued tail"
        );
        assert_eq!(flow_budget_state.pending_upload_bytes(), 0);
    }

    #[test]
    fn remote_tcp_data_is_deferred_when_pending_flow_buffer_is_full() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state.record_pending_remote_enqueue(0, NORMAL_TCP_REMOTE_PENDING_LIMIT);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: NORMAL_TCP_REMOTE_PENDING_LIMIT,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);
        let mut delayed_stack_events = VecDeque::new();
        stack_tx
            .try_send(StackEvent::RemoteData {
                handle,
                generation: 1,
                data: Bytes::from_static(&[1, 2, 3, 4]),
                delivery: DownloadDelivery::test(),
            })
            .unwrap();

        drain_stack_events(
            &mut stack_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            None,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert!(flow.pending_remote.is_empty());
        assert_eq!(flow.pending_remote_bytes, NORMAL_TCP_REMOTE_PENDING_LIMIT);
        assert_eq!(delayed_stack_events.len(), 1);
    }

    #[test]
    fn an_idle_flow_gives_back_its_send_buffer() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let mut flow_budget_state = test_flow_budget(256);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: None,
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );
        let send_capacity =
            |sockets: &SocketSet<'static>| sockets.get::<tcp::Socket>(handle).send_capacity();

        let start = TokioInstant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);

        // The first turn that finds the flow idle starts the wait and asks for
        // the turn that gives the buffer back.
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut tcp_flows, at(0)),
            Some(at(0) + TCP_SEND_BUFFER_IDLE)
        );
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut tcp_flows, at(1)),
            Some(at(0) + TCP_SEND_BUFFER_IDLE)
        );
        assert_eq!(send_capacity(&sockets), TCP_BUFFER_SIZE);

        // Data from the remote starts the wait again.
        tcp_flows.get_mut(&handle).unwrap().has_deferred_remote_data = true;
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut tcp_flows, at(3)),
            None
        );
        assert_eq!(tcp_flows[&handle].send_buffer_idle_since, None);
        tcp_flows.get_mut(&handle).unwrap().has_deferred_remote_data = false;
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut tcp_flows, at(5)),
            Some(at(5) + TCP_SEND_BUFFER_IDLE)
        );
        assert_eq!(send_capacity(&sockets), TCP_BUFFER_SIZE);
        assert_eq!(
            release_idle_tcp_send_buffers(
                &mut sockets,
                &mut tcp_flows,
                at(5) + TCP_SEND_BUFFER_IDLE
            ),
            None
        );
        assert_eq!(send_capacity(&sockets), 0);
        assert_eq!(tcp_flows[&handle].send_buffer_idle_since, None);

        // A flow without a send buffer asks for no turn.
        assert_eq!(
            release_idle_tcp_send_buffers(&mut sockets, &mut tcp_flows, at(60)),
            None
        );

        // The remote's next bytes give the socket a buffer again.
        let flow = tcp_flows.get_mut(&handle).unwrap();
        flow.pending_remote
            .push_back(Bytes::from_static(&[1, 2, 3, 4]));
        flow.pending_remote_bytes = 4;
        flow_budget_state.record_pending_remote_enqueue(0, 4);
        write_remote_data_to_sockets(&mut sockets, &mut tcp_flows, &mut flow_budget_state);
        assert_eq!(send_capacity(&sockets), TCP_BUFFER_SIZE);
    }

    #[test]
    fn deferred_remote_tcp_data_is_applied_after_pending_flow_buffer_has_room() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);
        let (_stack_tx, mut stack_rx) = mpsc::channel(1);
        let mut delayed_stack_events = VecDeque::from([StackEvent::RemoteData {
            handle,
            generation: 1,
            data: Bytes::from_static(&[1, 2, 3, 4]),
            delivery: DownloadDelivery::test(),
        }]);

        drain_stack_events(
            &mut stack_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            None,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert_eq!(flow.pending_remote.len(), 1);
        assert_eq!(flow.pending_remote_bytes, 4);
        assert!(delayed_stack_events.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_sniff_open_aborts_when_the_stack_queue_drains() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(Vec::new()),
            tcp::SocketBuffer::new(Vec::new()),
        ));
        let (tx, mut rx) = mpsc::channel(1);
        tx.try_send(StackEvent::RemoteClosed {
            handle,
            generation: 1,
        })
        .unwrap();
        let mut guard = TcpBridgeCloseGuard::new(handle, 2, tx);
        let open = guard.open_for_sniffing(Duration::from_secs(1));
        tokio::pin!(open);
        // Keep the channel full past the handshake deadline. The task must
        // stay until it can send an abort for this socket generation.
        assert!(tokio::time::timeout(Duration::from_secs(2), &mut open)
            .await
            .is_err());
        assert!(matches!(
            rx.recv().await,
            Some(StackEvent::RemoteClosed { generation: 1, .. })
        ));
        assert!(!open.await);
        assert!(
            matches!(rx.try_recv(), Ok(StackEvent::RemoteAborted { handle: h, generation: 2 }) if h == handle)
        );
    }

    #[test]
    fn stale_tcp_events_do_not_mutate_a_reused_socket_handle() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut tcp_flows = HashMap::from([(
            handle,
            TcpFlow {
                generation: 2,
                to_remote: Some(to_remote),
                task: None,
                remote_open: false,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        )]);
        let mut flow_budget_state = test_flow_budget(256);
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);

        for event in [
            StackEvent::RemoteOpened {
                handle,
                generation: 1,
                upload_queue_packets: Some(PACKET_TRANSPORT_UPLOAD_QUEUE_PACKETS),
            },
            StackEvent::RemoteData {
                handle,
                generation: 1,
                data: Bytes::from_static(b"stale"),
                delivery: DownloadDelivery::test(),
            },
            StackEvent::RemoteHalfClosed {
                handle,
                generation: 1,
            },
            StackEvent::RemoteClosed {
                handle,
                generation: 1,
            },
            StackEvent::RemoteAborted {
                handle,
                generation: 1,
            },
        ] {
            try_apply_stack_event(
                event,
                &mut tcp_flows,
                &mut flow_budget_state,
                &mut udp_flows,
                &mut device,
            )
            .unwrap();
        }

        let flow = tcp_flows.get(&handle).unwrap();
        assert!(!flow.remote_open);
        assert!(flow_budget_state.tcp_half_closed.is_empty());
        assert_eq!(flow.upload_queue_packets, None);
        assert!(!flow.remote_closed);
        assert!(!flow.remote_aborted);
        assert!(flow.pending_remote.is_empty());
        assert_eq!(flow_budget_state.pending_total_bytes(), 0);
    }

    #[tokio::test]
    async fn dropping_tcp_flow_aborts_task_and_releases_pending_open_permit() {
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let mut tasks = JoinSet::new();
        let task = tasks.spawn(async move {
            let _permit = permit;
            std::future::pending::<()>().await;
        });
        let (to_remote, _from_stack) = mpsc::channel(1);
        let flow = TcpFlow {
            generation: 1,
            to_remote: Some(to_remote),
            task: Some(task),
            remote_open: false,
            upload_queue_packets: None,
            upload_pending: Arc::default(),
            upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
            pending_remote: VecDeque::new(),
            pending_remote_bytes: 0,
            remote_granted_bytes: 0,
            remote_read_limit: 0,
            remote_read_full: false,
            has_deferred_remote_data: false,
            pending_remote_delivery: None,
            remote_closed: false,
            remote_aborted: false,
            send_buffer_idle_since: None,
        };

        drop(flow);

        let reacquired = tokio::time::timeout(
            Duration::from_millis(100),
            Arc::clone(&semaphore).acquire_owned(),
        )
        .await
        .expect("aborted bridge task should release its permit")
        .unwrap();
        drop(reacquired);
        assert!(tasks.join_next().await.unwrap().unwrap_err().is_cancelled());
    }

    #[test]
    fn scoped_ipv6_dns_upstreams_are_detected_before_vless_encoding() {
        assert!(socket_addr_has_nonzero_scope(
            "[fe80::53%2]:5353".parse().unwrap()
        ));
        assert!(!socket_addr_has_nonzero_scope(
            "[2001:db8::53]:5353".parse().unwrap()
        ));
        assert!(!socket_addr_has_nonzero_scope(
            "192.0.2.53:5353".parse().unwrap()
        ));
    }

    #[test]
    fn remote_tcp_data_can_exceed_1mib_below_soft_budget() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state.record_pending_remote_enqueue(0, 1024 * 1024);
        let mut pending_remote = VecDeque::new();
        pending_remote.push_back(Bytes::from(vec![0; 1024 * 1024]));
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote,
                pending_remote_bytes: 1024 * 1024,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);
        let mut delayed_stack_events = VecDeque::new();
        stack_tx
            .try_send(StackEvent::RemoteData {
                handle,
                generation: 1,
                data: Bytes::from_static(&[1, 2, 3, 4]),
                delivery: DownloadDelivery::test(),
            })
            .unwrap();

        drain_stack_events(
            &mut stack_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            None,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert_eq!(flow.pending_remote.len(), 2);
        assert_eq!(flow.pending_remote_bytes, 1024 * 1024 + 4);
        assert!(delayed_stack_events.is_empty());
    }

    #[test]
    fn remote_tcp_data_is_deferred_when_hard_total_budget_is_full() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state
            .record_pending_remote_enqueue(0, MOBILE_TCP_REMOTE_BUFFER_POLICY.hard_total_bytes);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);
        let mut delayed_stack_events = VecDeque::new();
        stack_tx
            .try_send(StackEvent::RemoteData {
                handle,
                generation: 1,
                data: Bytes::from_static(&[1, 2, 3, 4]),
                delivery: DownloadDelivery::test(),
            })
            .unwrap();

        drain_stack_events(
            &mut stack_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            None,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert!(flow.pending_remote.is_empty());
        assert_eq!(flow.pending_remote_bytes, 0);
        assert_eq!(delayed_stack_events.len(), 1);
    }

    #[test]
    fn remote_tcp_data_is_deferred_for_large_flow_while_pressure_is_active() {
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
            tcp::SocketBuffer::new(vec![0; TCP_BUFFER_SIZE]),
        ));
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state.record_pending_remote_enqueue(
            0,
            MOBILE_TCP_REMOTE_BUFFER_POLICY.pressure_start_total_bytes,
        );
        let mut pending_remote = VecDeque::new();
        pending_remote.push_back(Bytes::from(vec![0; PRESSURE_TCP_REMOTE_PENDING_LIMIT]));
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote,
                pending_remote_bytes: PRESSURE_TCP_REMOTE_PENDING_LIMIT,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );
        let mut udp_flows = HashMap::new();
        let mut device = PacketDevice::new(1500);
        let (stack_tx, mut stack_rx) = mpsc::channel(1);
        let mut delayed_stack_events = VecDeque::new();
        stack_tx
            .try_send(StackEvent::RemoteData {
                handle,
                generation: 1,
                data: Bytes::from_static(&[1, 2, 3, 4]),
                delivery: DownloadDelivery::test(),
            })
            .unwrap();

        drain_stack_events(
            &mut stack_rx,
            &mut delayed_stack_events,
            &mut tcp_flows,
            &mut flow_budget_state,
            &mut udp_flows,
            &mut device,
            None,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert_eq!(flow.pending_remote.len(), 1);
        assert_eq!(flow.pending_remote_bytes, PRESSURE_TCP_REMOTE_PENDING_LIMIT);
        assert_eq!(delayed_stack_events.len(), 1);
    }

    #[test]
    fn remote_tcp_drain_polls_queued_ack_after_send_buffer_stalls() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 7);
        let client_port = 49_152;
        let server_port = 443;
        let client_seq = 1_000u32;
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), server_port);

        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let handle = listeners.get(&endpoint).unwrap().handle;

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq,
            0,
            TCP_SYN,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let syn_ack = device.pop_outbound().unwrap();
        let server_seq = ipv4_tcp_sequence(&syn_ack).unwrap();

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq + 1,
            server_seq + 1,
            TCP_ACK,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        while device.pop_outbound().is_some() {}

        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut pending_remote = VecDeque::new();
        pending_remote.push_back(Bytes::from(vec![0x5a; TCP_BUFFER_SIZE]));
        let mut flow_budget_state = test_flow_budget(256);
        flow_budget_state.record_pending_remote_enqueue(0, TCP_BUFFER_SIZE);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: true,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote,
                pending_remote_bytes: TCP_BUFFER_SIZE,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: false,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );

        assert_eq!(
            write_remote_data_to_sockets(&mut sockets, &mut tcp_flows, &mut flow_budget_state),
            TCP_BUFFER_SIZE
        );
        iface.poll(Instant::now(), &mut device, &mut sockets);

        let mut sent_payload_bytes = 0usize;
        while let Some(packet) = device.pop_outbound() {
            sent_payload_bytes += ipv4_tcp_payload_len(&packet).unwrap_or(0);
        }
        assert!(sent_payload_bytes >= 1024);

        {
            let flow = tcp_flows.get_mut(&handle).unwrap();
            flow.pending_remote.push_back(Bytes::from(vec![0x7b; 1024]));
            flow.pending_remote_bytes = 1024;
        }
        flow_budget_state.record_pending_remote_enqueue(0, 1024);
        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq + 1,
            server_seq + 1 + sent_payload_bytes as u32,
            TCP_ACK,
            &[],
        )));

        drain_tcp_remote_data_to_sockets(
            &mut iface,
            &mut device,
            &mut sockets,
            &mut tcp_flows,
            &mut flow_budget_state,
        );

        let flow = tcp_flows.get(&handle).unwrap();
        assert!(flow.pending_remote.is_empty());
        assert_eq!(flow.pending_remote_bytes, 0);
        assert_eq!(flow_budget_state.pending_total_bytes(), 0);
    }

    #[test]
    fn remote_tcp_drain_closes_after_queued_handshake_ack() {
        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let server_ip = Ipv4Addr::new(203, 0, 113, 7);
        let client_port = 49_152;
        let server_port = 443;
        let client_seq = 1_000u32;
        let endpoint = IpEndpoint::new(IpAddress::Ipv4(server_ip), server_port);

        let mut device = PacketDevice::new(1500);
        let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
        iface_config.random_seed = DEFAULT_RANDOM_SEED;
        let mut iface = Interface::new(iface_config, &mut device, Instant::now());
        iface.set_any_ip(true);
        let mut sockets = SocketSet::new(Vec::new());
        let mut listeners = HashMap::new();
        add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
        let handle = listeners.get(&endpoint).unwrap().handle;

        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq,
            0,
            TCP_SYN,
            &[],
        )));
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let syn_ack = device.pop_outbound().unwrap();
        let server_seq = ipv4_tcp_sequence(&syn_ack).unwrap();

        // The remote closed with nothing to send (for example a blackhole)
        // before the client's handshake ACK arrived.
        let (to_remote, _from_stack) = mpsc::channel(1);
        let mut flow_budget_state = test_flow_budget(256);
        let mut tcp_flows = HashMap::new();
        tcp_flows.insert(
            handle,
            TcpFlow {
                generation: 1,
                to_remote: Some(to_remote),
                task: None,
                remote_open: false,
                upload_queue_packets: None,
                upload_pending: Arc::default(),
                upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                pending_remote: VecDeque::new(),
                pending_remote_bytes: 0,
                remote_granted_bytes: 0,
                remote_read_limit: 0,
                remote_read_full: false,
                has_deferred_remote_data: false,
                pending_remote_delivery: None,
                remote_closed: true,
                remote_aborted: false,
                send_buffer_idle_since: None,
            },
        );
        assert_eq!(
            write_remote_data_to_sockets(&mut sockets, &mut tcp_flows, &mut flow_budget_state),
            0
        );
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::SynReceived
        );

        // As in process_tun_packet, the ACK is queued and first polled by the
        // drain, after its initial write pass.
        device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            client_ip,
            client_port,
            server_ip,
            server_port,
            client_seq + 1,
            server_seq + 1,
            TCP_ACK,
            &[],
        )));
        drain_tcp_remote_data_to_sockets(
            &mut iface,
            &mut device,
            &mut sockets,
            &mut tcp_flows,
            &mut flow_budget_state,
        );
        assert_eq!(
            sockets.get::<tcp::Socket>(handle).state(),
            tcp::State::FinWait1
        );
        iface.poll(Instant::now(), &mut device, &mut sockets);
        let mut sent_fin = false;
        while let Some(packet) = device.pop_outbound() {
            sent_fin |= ipv4_tcp_header_and_payload(&packet).is_some_and(|tcp| tcp[13] & 0x01 != 0);
        }
        assert!(
            sent_fin,
            "the closed remote did not reach the client as FIN"
        );
    }

    /// A TUN TCP flow the app opened with a real smoltcp handshake, and the
    /// app's side of it.
    struct TcpCloseHarness {
        device: PacketDevice,
        iface: Interface,
        sockets: SocketSet<'static>,
        tcp_flows: HashMap<SocketHandle, TcpFlow>,
        flow_budget_state: FlowBudgetState,
        handle: SocketHandle,
        /// The next sequence number of the app, which sends no data.
        client_seq: u32,
        /// The sequence number of the stack's SYN.
        server_seq: u32,
    }

    impl TcpCloseHarness {
        const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 10, 0, 2);
        const SERVER_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
        const CLIENT_PORT: u16 = 49_152;
        const SERVER_PORT: u16 = 443;
        const GENERATION: u64 = 1;

        fn established() -> Self {
            let endpoint = IpEndpoint::new(IpAddress::Ipv4(Self::SERVER_IP), Self::SERVER_PORT);
            let mut device = PacketDevice::new(1500);
            let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
            iface_config.random_seed = DEFAULT_RANDOM_SEED;
            let mut iface = Interface::new(iface_config, &mut device, Instant::now());
            iface.set_any_ip(true);
            let mut sockets = SocketSet::new(Vec::new());
            let mut listeners = HashMap::new();
            add_tcp_listener(&mut sockets, &mut listeners, endpoint, 1500);
            let handle = listeners.get(&endpoint).unwrap().handle;

            let (to_remote, _from_stack) = mpsc::channel(1);
            let tcp_flows = HashMap::from([(
                handle,
                TcpFlow {
                    generation: Self::GENERATION,
                    to_remote: Some(to_remote),
                    task: None,
                    remote_open: false,
                    upload_queue_packets: None,
                    upload_pending: Arc::default(),
                    upload_max_bytes: TCP_BRIDGE_FLOW_MAX_BYTES,
                    pending_remote: VecDeque::new(),
                    pending_remote_bytes: 0,
                    remote_granted_bytes: 0,
                    remote_read_limit: 0,
                    remote_read_full: false,
                    has_deferred_remote_data: false,
                    pending_remote_delivery: None,
                    remote_closed: false,
                    remote_aborted: false,
                    send_buffer_idle_since: None,
                },
            )]);
            let mut harness = Self {
                device,
                iface,
                sockets,
                tcp_flows,
                flow_budget_state: test_flow_budget(256),
                handle,
                client_seq: 1_000,
                server_seq: 0,
            };

            harness.client_sends(0, TCP_SYN);
            harness.client_seq += 1;
            harness.server_seq =
                ipv4_tcp_sequence(&harness.device.pop_outbound().unwrap()).unwrap();
            harness.client_acknowledges(1);
            harness
        }

        fn client_sends(&mut self, acknowledgement: u32, flags: u8) {
            self.device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
                Self::CLIENT_IP,
                Self::CLIENT_PORT,
                Self::SERVER_IP,
                Self::SERVER_PORT,
                self.client_seq,
                acknowledgement,
                flags,
                &[],
            )));
            self.iface
                .poll(Instant::now(), &mut self.device, &mut self.sockets);
        }

        /// The app acknowledges the first `sequence_space` of what the stack
        /// sent: its SYN, then the remote's bytes, then its FIN.
        fn client_acknowledges(&mut self, sequence_space: u32) {
            self.client_sends(self.server_seq + sequence_space, TCP_ACK);
        }

        /// The bridge ended after the remote sent `data`.
        fn remote_closes_after(&mut self, data: &'static [u8]) {
            let flow = self.tcp_flows.get_mut(&self.handle).unwrap();
            if !data.is_empty() {
                self.flow_budget_state
                    .record_pending_remote_enqueue(0, data.len());
                flow.pending_remote.push_back(Bytes::from_static(data));
                flow.pending_remote_bytes = data.len();
            }
            flow.remote_closed = true;
            write_remote_data_to_sockets(
                &mut self.sockets,
                &mut self.tcp_flows,
                &mut self.flow_budget_state,
            );
            self.iface
                .poll(Instant::now(), &mut self.device, &mut self.sockets);
            while self.device.pop_outbound().is_some() {}
        }

        fn state(&self) -> tcp::State {
            self.sockets.get::<tcp::Socket>(self.handle).state()
        }

        fn sweep(
            &mut self,
            waits: &mut HashMap<SocketHandle, TcpCloseWait>,
            now: TokioInstant,
        ) -> bool {
            abort_stalled_closed_tcp_flows(&mut self.sockets, &self.tcp_flows, waits, now)
        }

        /// What the stack does after a sweep aborted the socket: true when
        /// it told the app with a reset and forgot the flow.
        fn resets_and_forgets_the_flow(&mut self) -> bool {
            self.iface
                .poll(Instant::now(), &mut self.device, &mut self.sockets);
            let mut sent_reset = false;
            while let Some(packet) = self.device.pop_outbound() {
                sent_reset |=
                    ipv4_tcp_header_and_payload(&packet).is_some_and(|tcp| tcp[13] & 0x04 != 0);
            }
            cleanup_closed_tcp_flows(
                &mut self.sockets,
                &mut self.tcp_flows,
                &mut self.flow_budget_state,
            );
            sent_reset && self.tcp_flows.is_empty()
        }
    }

    #[test]
    fn a_closed_tcp_flow_the_app_keeps_open_is_reset_after_the_linger() {
        let mut harness = TcpCloseHarness::established();
        // The remote closed and the bridge ended; the app acknowledges the
        // FIN and keeps its own side open.
        harness.remote_closes_after(b"");
        harness.client_acknowledges(2);
        assert_eq!(harness.state(), tcp::State::FinWait2);

        let mut waits = HashMap::new();
        let start = TokioInstant::now();
        assert!(!harness.sweep(&mut waits, start));
        // Nothing else wakes the TUN loop for it: the sweep is due then.
        assert_eq!(close_wait_deadline(&waits), Some(start + TUN_TCP_LINGER));
        assert!(!harness.sweep(&mut waits, start + TUN_TCP_LINGER - Duration::from_secs(1)));
        assert_eq!(harness.state(), tcp::State::FinWait2);

        assert!(harness.sweep(&mut waits, start + TUN_TCP_LINGER));
        assert_eq!(close_wait_deadline(&waits), None);
        assert!(
            harness.resets_and_forgets_the_flow(),
            "the app was not told the connection is gone, or the flow kept its place"
        );
    }

    #[test]
    fn backpressured_upload_survives_time_wait_expiry() {
        let mut h = TcpCloseHarness::established();
        let tun = TunEndpoint::new(xray_tun::TunConfig {
            mtu: 1500,
            queue_depth: 1,
        });
        let (sender, mut rx) = mpsc::channel(1);
        sender
            .try_send(StackToRemoteData::untracked(Bytes::from_static(b"busy")))
            .unwrap();
        let flow = h.tcp_flows.get_mut(&h.handle).unwrap();
        flow.to_remote = Some(sender);
        flow.remote_open = true;
        flow.upload_max_bytes = 2;
        assert_eq!(h.flow_budget_state.tcp_half_closed.capacity(), 0);
        let mut udp = HashMap::new();
        try_apply_stack_event(
            StackEvent::RemoteHalfClosed {
                handle: h.handle,
                generation: TcpCloseHarness::GENERATION,
            },
            &mut h.tcp_flows,
            &mut h.flow_budget_state,
            &mut udp,
            &mut h.device,
        )
        .unwrap();
        h.remote_closes_after(b"");
        h.client_acknowledges(2);
        h.device.push_inbound(Bytes::from(build_ipv4_tcp_packet(
            TcpCloseHarness::CLIENT_IP,
            TcpCloseHarness::CLIENT_PORT,
            TcpCloseHarness::SERVER_IP,
            TcpCloseHarness::SERVER_PORT,
            h.client_seq,
            h.server_seq + 2,
            TCP_ACK | 0x01,
            b"tail",
        )));
        let now = Instant::now();
        h.iface.poll(now, &mut h.device, &mut h.sockets);
        assert_eq!(h.state(), tcp::State::TimeWait);
        let ack = h.device.pop_outbound().expect("final ACK before parking");
        let tcp = ipv4_tcp_header_and_payload(&ack).unwrap();
        assert_eq!(tcp[13] & TCP_ACK, TCP_ACK);
        assert_eq!(tcp[8..12], (h.client_seq + 5).to_be_bytes());
        read_socket_data_to_remote(
            &tun,
            &mut h.sockets,
            &mut h.tcp_flows,
            &mut h.flow_budget_state,
        );
        let ring = h
            .sockets
            .get_mut::<tcp::Socket>(h.handle)
            .peek(4)
            .unwrap()
            .as_ptr();
        cleanup_closed_tcp_flows(&mut h.sockets, &mut h.tcp_flows, &mut h.flow_budget_state);
        let parked = h
            .flow_budget_state
            .tcp_half_closed
            .get_mut(&h.handle)
            .unwrap()
            .as_mut()
            .unwrap();
        assert_eq!(parked.peek(4).unwrap().as_ptr(), ring);
        assert_eq!(parked.send_capacity(), 0);
        assert_eq!(h.flow_budget_state.pending_upload_bytes(), 0);
        h.iface.poll(
            now + smoltcp::time::Duration::from_secs(30),
            &mut h.device,
            &mut h.sockets,
        );
        assert_eq!(h.state(), tcp::State::Closed);
        assert_eq!(rx.try_recv().unwrap().data.as_ref(), b"busy");
        read_socket_data_to_remote(
            &tun,
            &mut h.sockets,
            &mut h.tcp_flows,
            &mut h.flow_budget_state,
        );
        // An in-flight batch holds the entire two-byte flow budget.
        // Moving the ring must not let the next batch escape that limit.
        let first = rx.try_recv().unwrap();
        assert_eq!(first.data.as_ref(), b"ta");
        assert_eq!(h.flow_budget_state.pending_upload_bytes(), 2);
        read_socket_data_to_remote(
            &tun,
            &mut h.sockets,
            &mut h.tcp_flows,
            &mut h.flow_budget_state,
        );
        assert!(rx.is_empty());
        drop(first);
        read_socket_data_to_remote(
            &tun,
            &mut h.sockets,
            &mut h.tcp_flows,
            &mut h.flow_budget_state,
        );
        assert_eq!(rx.try_recv().unwrap().data.as_ref(), b"il");
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        assert_eq!(h.flow_budget_state.pending_upload_bytes(), 0);
        assert!(h.flow_budget_state.tcp_half_closed[&h.handle].is_none());
        cleanup_closed_tcp_flows(&mut h.sockets, &mut h.tcp_flows, &mut h.flow_budget_state);
        assert_eq!(h.tcp_flows.len(), 1, "writer has not finished yet");
        try_apply_stack_event(
            StackEvent::RemoteClosed {
                handle: h.handle,
                generation: TcpCloseHarness::GENERATION,
            },
            &mut h.tcp_flows,
            &mut h.flow_budget_state,
            &mut udp,
            &mut h.device,
        )
        .unwrap();
        cleanup_closed_tcp_flows(&mut h.sockets, &mut h.tcp_flows, &mut h.flow_budget_state);
        assert!(h.tcp_flows.is_empty());
        assert!(h.flow_budget_state.tcp_half_closed.is_empty());
    }

    #[test]
    fn a_half_closed_upload_is_not_reset_while_its_bridge_still_accepts_it() {
        let mut harness = TcpCloseHarness::established();
        // The linger tests drop the bridge receiver. This one still accepts
        // upload, as the relay does after a server FIN.
        let (to_remote, _bridge) = mpsc::channel(1);
        harness
            .tcp_flows
            .get_mut(&harness.handle)
            .unwrap()
            .to_remote = Some(to_remote);
        harness.remote_closes_after(b"");
        harness.client_acknowledges(2);
        assert_eq!(harness.state(), tcp::State::FinWait2);

        let mut waits = HashMap::new();
        let start = TokioInstant::now();
        assert!(!harness.sweep(&mut waits, start + TUN_TCP_LINGER));
        assert!(waits.is_empty());
        assert_eq!(harness.state(), tcp::State::FinWait2);
    }

    #[test]
    fn a_closed_tcp_flow_the_app_stops_taking_is_reset_after_the_give_up() {
        const RESPONSE: &[u8] = b"response";
        let mut harness = TcpCloseHarness::established();
        // The bridge ended with data and a FIN on the way to an app that
        // acknowledges neither, as one that is frozen with a full buffer.
        harness.remote_closes_after(RESPONSE);
        assert_eq!(harness.state(), tcp::State::FinWait1);

        let mut waits = HashMap::new();
        let start = TokioInstant::now();
        assert!(!harness.sweep(&mut waits, start));
        assert_eq!(close_wait_deadline(&waits), Some(start + TUN_TCP_GIVE_UP));
        assert!(
            !harness.sweep(&mut waits, start + TUN_TCP_LINGER),
            "the linger is for a flow that has delivered everything"
        );

        // The app takes the data, not the FIN: the wait starts again.
        let progress = start + TUN_TCP_GIVE_UP - Duration::from_secs(1);
        harness.client_acknowledges(1 + RESPONSE.len() as u32);
        assert_eq!(harness.state(), tcp::State::FinWait1);
        assert!(!harness.sweep(&mut waits, progress));
        assert_eq!(
            close_wait_deadline(&waits),
            Some(progress + TUN_TCP_GIVE_UP)
        );
        assert!(!harness.sweep(&mut waits, start + TUN_TCP_GIVE_UP));
        assert!(!harness.sweep(
            &mut waits,
            progress + TUN_TCP_GIVE_UP - Duration::from_secs(1)
        ));
        assert!(harness.sweep(&mut waits, progress + TUN_TCP_GIVE_UP));
        assert!(
            harness.resets_and_forgets_the_flow(),
            "the app was not told the connection is gone, or the flow kept its place"
        );
    }

    #[test]
    fn a_closed_tcp_flow_does_not_inherit_the_wait_of_its_handle() {
        let mut harness = TcpCloseHarness::established();
        harness.remote_closes_after(b"");
        harness.client_acknowledges(2);
        assert_eq!(harness.state(), tcp::State::FinWait2);
        // The flow that had this handle before waited in the same state, and
        // no sweep ran between its end and this one.
        let start = TokioInstant::now();
        let mut waits = HashMap::from([(
            harness.handle,
            TcpCloseWait {
                generation: TcpCloseHarness::GENERATION - 1,
                state: tcp::State::FinWait2,
                undelivered: 0,
                since: start,
            },
        )]);

        let reused = start + 2 * TUN_TCP_LINGER;
        assert!(
            !harness.sweep(&mut waits, reused),
            "the flow was reset for the time another one waited"
        );
        assert_eq!(harness.state(), tcp::State::FinWait2);
        assert!(!harness.sweep(&mut waits, reused + TUN_TCP_LINGER - Duration::from_secs(1)));
        assert!(harness.sweep(&mut waits, reused + TUN_TCP_LINGER));
    }

    #[test]
    fn an_open_tcp_flow_is_never_reset_for_waiting() {
        let mut harness = TcpCloseHarness::established();
        let mut waits = HashMap::new();
        let start = TokioInstant::now();

        assert!(!harness.sweep(&mut waits, start));
        assert!(!harness.sweep(&mut waits, start + 2 * TUN_TCP_GIVE_UP));

        assert!(waits.is_empty());
        assert_eq!(close_wait_deadline(&waits), None);
        assert_eq!(harness.state(), tcp::State::Established);
    }

    #[test]
    fn fake_ip_mapper_allocates_stable_ipv4_and_restores_domain_mapping() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            60,
            ConfigDnsQueryStrategy::UseIp,
        );

        let first = mapper.allocate_ipv4("Example.COM").unwrap();
        let second = mapper.allocate_ipv4("example.com").unwrap();
        let domain = mapper.domain_for_ipv4(first).unwrap();

        assert_eq!(first, Ipv4Addr::new(198, 18, 0, 3));
        assert_eq!(second, first);
        assert_eq!(domain.as_ref(), "example.com");
    }

    fn tun_udp_sniffed_target(original: &Target, domain: &str) -> crate::sniffing::SniffedTarget {
        let route_target = Target::new(
            RoutingTargetAddr::Domain(domain.to_owned()),
            original.port,
            RoutingNetwork::Udp,
        );
        crate::sniffing::SniffedTarget {
            route_target,
            dial_target: original.clone(),
            protocol: xray_config::SniffingDestination::Quic,
        }
    }

    #[test]
    fn mapped_fake_ip_keeps_tun_udp_target_a_over_sniffed_target_b() {
        let mapped = Target::new(
            RoutingTargetAddr::Domain("mapped-a.example".to_owned()),
            443,
            RoutingNetwork::Udp,
        );
        let result = TunUdpSniffedTarget::from_sniffed(
            &mapped,
            FakeIpTargetProvenance::Mapped,
            Some(crate::sniffing::Sniffed {
                protocol: crate::sniffing::SniffedProtocol::Quic,
                target: Some(tun_udp_sniffed_target(&mapped, "sniffed-b.example")),
            }),
        );

        assert_eq!(result.route_target, mapped);
        assert_eq!(result.dial_target, mapped);
        assert_eq!(result.sniffed_protocol, None);
        assert_eq!(
            result.protocol,
            Some(crate::sniffing::SniffedProtocol::Quic)
        );
    }

    /// A client that sends a few bytes and closes before the sniffer has
    /// seen enough of them: the bytes are kept for the destination rather
    /// than dropped with the flow. One that closes having sent nothing has
    /// nothing to carry.
    #[tokio::test]
    async fn a_close_during_the_sniff_wait_keeps_what_the_client_sent() {
        let config = InboundSniffingConfig {
            enabled: true,
            dest_override: vec![xray_config::SniffingDestination::Http],
            ..Default::default()
        };
        let (_shutdown_tx, mut shutdown) = watch::channel(false);

        let (to_remote, mut from_stack) = mpsc::channel(4);
        to_remote
            .send(stack_to_remote_data(Bytes::from_static(b"QUIT\r\n")))
            .await
            .unwrap();
        drop(to_remote);
        let (upload, _) = tokio::time::timeout(
            Duration::from_secs(5),
            read_tun_tcp_sniff_payload(
                &mut from_stack,
                &mut shutdown,
                &config,
                &test_tcp443_target(),
                false,
            ),
        )
        .await
        .unwrap()
        .expect("the bytes sent before the close are kept");
        let sent: Vec<&[u8]> = upload.iter().map(|chunk| chunk.data.as_ref()).collect();
        assert_eq!(sent, [b"QUIT\r\n"]);

        let (to_remote, mut from_stack) = mpsc::channel::<StackToRemoteData>(4);
        drop(to_remote);
        assert!(read_tun_tcp_sniff_payload(
            &mut from_stack,
            &mut shutdown,
            &config,
            &test_tcp443_target(),
            false,
        )
        .await
        .is_none());
    }

    /// A client whose server speaks first sends nothing: its flow waits
    /// Xray-core's 200 ms for first bytes, then goes on with nothing named.
    #[tokio::test(start_paused = true)]
    async fn a_silent_client_waits_xray_cores_200_ms() {
        let config = InboundSniffingConfig {
            enabled: true,
            dest_override: vec![
                xray_config::SniffingDestination::Http,
                xray_config::SniffingDestination::Tls,
            ],
            ..Default::default()
        };
        let (_shutdown_tx, mut shutdown) = watch::channel(false);
        let (_to_remote, mut from_stack) = mpsc::channel::<StackToRemoteData>(4);

        let started = tokio::time::Instant::now();
        let (upload, sniffed) = read_tun_tcp_sniff_payload(
            &mut from_stack,
            &mut shutdown,
            &config,
            &test_tcp443_target(),
            false,
        )
        .await
        .expect("an open flow that sent nothing still goes on");
        assert_eq!(started.elapsed(), Duration::from_millis(200));
        assert!(upload.is_empty());
        assert_eq!(sniffed.sniffed, None);
    }

    #[test]
    fn mapped_fake_ip_suppresses_tun_tcp_content_sniffing() {
        let config = InboundSniffingConfig {
            enabled: true,
            dest_override: vec![xray_config::SniffingDestination::Http],
            metadata_only: false,
            route_only: false,
            ..Default::default()
        };

        assert!(!should_sniff_tun_tcp(
            Some(&config),
            FakeIpTargetProvenance::Mapped,
            false,
        ));
        assert!(should_sniff_tun_tcp(
            Some(&config),
            FakeIpTargetProvenance::InPoolUnmapped,
            false,
        ));
        // Routing by protocol opens any flow to sniff its protocol.
        assert!(should_sniff_tun_tcp(
            Some(&config),
            FakeIpTargetProvenance::Outside,
            true,
        ));
    }

    #[test]
    fn tun_tcp_flows_to_ip_addresses_are_sniffed_for_dest_override() {
        let config = InboundSniffingConfig {
            enabled: true,
            dest_override: vec![xray_config::SniffingDestination::Tls],
            ..Default::default()
        };
        // As Xray-core's dispatcher sniffs every flow, not only fake IPs.
        assert!(should_sniff_tun_tcp(
            Some(&config),
            FakeIpTargetProvenance::Outside,
            false,
        ));
        // Without an HTTP or TLS override, or with `metadataOnly`, a flow
        // routing does not ask about is not held for its first bytes.
        let quic_only = InboundSniffingConfig {
            dest_override: vec![xray_config::SniffingDestination::Quic],
            ..config.clone()
        };
        assert!(!should_sniff_tun_tcp(
            Some(&quic_only),
            FakeIpTargetProvenance::Outside,
            false,
        ));
        let metadata_only = InboundSniffingConfig {
            metadata_only: true,
            ..config.clone()
        };
        assert!(!should_sniff_tun_tcp(
            Some(&metadata_only),
            FakeIpTargetProvenance::Outside,
            false,
        ));
        let disabled = InboundSniffingConfig {
            enabled: false,
            ..config
        };
        assert!(!should_sniff_tun_tcp(
            Some(&disabled),
            FakeIpTargetProvenance::Outside,
            false,
        ));
        assert!(!should_sniff_tun_tcp(
            None,
            FakeIpTargetProvenance::Outside,
            false,
        ));
    }

    /// The destination a TUN TCP flow to `original` takes from an HTTP
    /// request for `routed.example`, sniffed with `config`.
    fn sniffed_tun_tcp_flow(
        config: &InboundSniffingConfig,
        original: &Target,
        provenance: FakeIpTargetProvenance,
    ) -> Option<(Target, Option<Target>)> {
        let sniffed = crate::sniffing::sniff_tcp_initial_payload(
            config,
            original,
            b"GET / HTTP/1.1\r\nHost: routed.example\r\n\r\n",
            false,
            false,
        )
        .done()
        .sniffed?;
        assert_eq!(sniffed.protocol, crate::sniffing::SniffedProtocol::Http1);
        let restored = RestoredClientTarget {
            target: original.clone(),
            provenance,
        };
        match sniffed_tun_tcp_destination(&restored, sniffed.target?)? {
            TcpBridgeDestination::Standard {
                restored: dialed,
                route_target,
            } => {
                assert_eq!(dialed.provenance, provenance);
                Some((dialed.target, route_target))
            }
            _ => unreachable!("a sniffed TUN TCP flow stays a standard flow"),
        }
    }

    #[test]
    fn tun_tcp_flows_to_ip_addresses_take_the_sniffed_domain() {
        let ip = Target::new(
            RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
            80,
            RoutingNetwork::Tcp,
        );
        let domain = Target::new(
            RoutingTargetAddr::Domain("routed.example".to_owned()),
            80,
            RoutingNetwork::Tcp,
        );
        let sniffing = |route_only| InboundSniffingConfig {
            enabled: true,
            dest_override: vec![xray_config::SniffingDestination::Http],
            route_only,
            ..Default::default()
        };

        // The domain routes the flow, and is dialed unless `routeOnly`
        // keeps the address.
        assert_eq!(
            sniffed_tun_tcp_flow(&sniffing(false), &ip, FakeIpTargetProvenance::Outside),
            Some((domain.clone(), None))
        );
        assert_eq!(
            sniffed_tun_tcp_flow(&sniffing(true), &ip, FakeIpTargetProvenance::Outside),
            Some((ip.clone(), Some(domain.clone())))
        );

        // An unknown fake IP dials the domain even under `routeOnly`, and a
        // known one keeps the domain the fake DNS gave it.
        let fake = Target::new(
            RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(198, 18, 1, 7))),
            80,
            RoutingNetwork::Tcp,
        );
        assert_eq!(
            sniffed_tun_tcp_flow(
                &sniffing(true),
                &fake,
                FakeIpTargetProvenance::InPoolUnmapped
            ),
            Some((domain.clone(), None))
        );
        let mapped = Target::new(
            RoutingTargetAddr::Domain("mapped.example".to_owned()),
            80,
            RoutingNetwork::Tcp,
        );
        assert_eq!(
            sniffed_tun_tcp_flow(&sniffing(false), &mapped, FakeIpTargetProvenance::Mapped),
            None
        );

        // `ipsExcluded` and `domainsExcluded` keep the original destination.
        let mut ips_excluded = xray_config::IpMatcherSet::builder();
        ips_excluded.insert_ip("192.0.2.10".parse().unwrap(), false);
        let excluding_ip = InboundSniffingConfig {
            ips_excluded: ips_excluded.build(),
            ..sniffing(true)
        };
        assert_eq!(
            sniffed_tun_tcp_flow(&excluding_ip, &ip, FakeIpTargetProvenance::Outside),
            None
        );
        let excluding_domain = InboundSniffingConfig {
            domains_excluded: xray_config::compile_domain_matchers(&[
                xray_config::DomainMatcher::Full("routed.example".to_owned()),
            ])
            .unwrap(),
            ..sniffing(false)
        };
        assert_eq!(
            sniffed_tun_tcp_flow(&excluding_domain, &ip, FakeIpTargetProvenance::Outside),
            None
        );
    }

    #[test]
    fn in_pool_unmapped_route_only_uses_sniffed_domain_for_tun_udp_dialing() {
        let raw = Target::new(
            RoutingTargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(198, 18, 1, 7))),
            443,
            RoutingNetwork::Udp,
        );
        let result = TunUdpSniffedTarget::from_sniffed(
            &raw,
            FakeIpTargetProvenance::InPoolUnmapped,
            Some(crate::sniffing::Sniffed {
                protocol: crate::sniffing::SniffedProtocol::Quic,
                target: Some(tun_udp_sniffed_target(&raw, "sniffed.example")),
            }),
        );

        assert_eq!(result.dial_target, result.route_target);
        assert_eq!(
            result.route_target.addr,
            RoutingTargetAddr::Domain("sniffed.example".to_owned())
        );
    }

    #[test]
    fn fake_dns_response_answers_a_query_and_records_mapping() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let query = build_dns_a_query(0x1203, "www.example.com");

        let response = mapper.fake_dns_response(&query, false).unwrap();
        let fake_ip = mapper.domain_for_ipv4(Ipv4Addr::new(198, 18, 0, 3));

        assert_eq!(dns_response_id(&response), Some(0x1203));
        assert_eq!(
            dns_response_answer_ipv4(&response),
            Some(Ipv4Addr::new(198, 18, 0, 3))
        );
        assert_eq!(fake_ip.as_deref(), Some("www.example.com"));
    }

    #[test]
    fn fake_dns_response_use_ipv6_returns_nodata_without_mapping() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIpv6,
        );
        let query = build_dns_a_query(0x1207, "www.example.com");

        let response = mapper.fake_dns_response(&query, false).unwrap();

        assert_eq!(dns_response_id(&response), Some(0x1207));
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(mapper.mapping_count(), 0);
    }

    #[test]
    fn fake_dns_response_returns_nodata_for_https_query_without_recording_mapping() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let query = build_dns_query(0x1204, "www.example.com", 65, DNS_CLASS_IN);

        let response = mapper.fake_dns_response(&query, true).unwrap();

        assert_eq!(u16::from_be_bytes([response[2], response[3]]), 0x8180);
        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(mapper.mapping_count(), 0);
    }

    #[test]
    fn fake_dns_response_returns_nodata_for_aaaa_query() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let query = build_dns_query(0x1205, "www.example.com", DNS_TYPE_AAAA, DNS_CLASS_IN);

        let response = mapper.fake_dns_response(&query, false).unwrap();

        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
    }

    #[test]
    fn fake_dns_response_does_not_allocate_mapping_for_non_in_a_query() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let query = build_dns_query(0x1206, "www.example.com", DNS_TYPE_A, 3);

        let response = mapper.fake_dns_response(&query, false).unwrap();

        assert_eq!(u16::from_be_bytes([response[6], response[7]]), 0);
        assert_eq!(mapper.mapping_count(), 0);
    }

    #[test]
    fn fake_dns_response_leaves_unsupported_query_unhandled_without_local_anchor() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let query = build_dns_query(0x1207, "www.example.com", 65, DNS_CLASS_IN);

        let response = mapper.fake_dns_response(&query, false);

        assert!(response.is_none());
    }

    #[test]
    fn fake_dns_response_refuses_to_reassign_single_entry_pool_before_ttl() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 19, 0, 1),
            32,
            1,
            120,
            ConfigDnsQueryStrategy::UseIp,
        );
        let first_query = build_dns_a_query(0x1208, "first.example.com");
        let second_query = build_dns_a_query(0x1209, "second.example.com");
        mapper.fake_dns_response(&first_query, false).unwrap();

        let response = mapper.fake_dns_response(&second_query, false).unwrap();

        assert_eq!(u16::from_be_bytes([response[2], response[3]]) & 0x000f, 2);
        assert_eq!(dns_response_answer_ipv4(&response), None);
        assert_eq!(
            mapper
                .domain_for_ipv4(Ipv4Addr::new(198, 19, 0, 1))
                .as_deref(),
            Some("first.example.com")
        );
    }

    #[test]
    fn fake_dns_udp_packet_builds_tun_reply_packet() {
        let mut mapper = test_fake_ip_mapper(
            Ipv4Addr::new(198, 18, 0, 0),
            15,
            32_768,
            60,
            ConfigDnsQueryStrategy::UseIp,
        );
        let request = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 10, 0, 2),
            53_000,
            Ipv4Addr::new(1, 1, 1, 1),
            DNS_PORT,
            &build_dns_a_query(0x1203, "www.example.com"),
        )
        .unwrap();
        let parsed = parse_udp_packet(&request).unwrap();
        let response = mapper.fake_dns_response(&parsed.payload, false).unwrap();
        let reply = build_udp_packet(parsed.target, parsed.client, &response).unwrap();

        assert_eq!(
            ipv4_udp_payload_for_destination(&reply, 53_000)
                .as_deref()
                .and_then(dns_response_answer_ipv4),
            Some(Ipv4Addr::new(198, 18, 0, 3))
        );
    }

    #[test]
    fn ipv4_udp_parser_borrows_payload_from_packet_storage() {
        let packet = build_ipv4_udp_packet(
            Ipv4Addr::new(10, 0, 0, 2),
            40_000,
            Ipv4Addr::new(203, 0, 113, 2),
            443,
            b"payload",
        )
        .unwrap();
        let payload_ptr = packet[28..].as_ptr();

        let parsed = parse_udp_packet(&packet).unwrap();

        assert_eq!(parsed.payload.as_ptr(), payload_ptr);
    }

    #[test]
    fn ipv6_udp_parser_borrows_payload_from_packet_storage() {
        let packet = build_ipv6_udp_packet(
            Ipv6Addr::LOCALHOST,
            40_000,
            "2001:db8::1".parse().unwrap(),
            443,
            b"payload",
        )
        .unwrap();
        let payload_ptr = packet[48..].as_ptr();

        let parsed = parse_udp_packet(&packet).unwrap();

        assert_eq!(parsed.payload.as_ptr(), payload_ptr);
    }

    #[test]
    fn incremental_checksum_matches_known_value_across_odd_slices() {
        let packet = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];

        let checksum =
            internet_checksum_slices([&packet[..1], &packet[1..4], &packet[4..7], &packet[7..]]);

        assert_eq!(checksum, 0x220d);
    }

    fn build_dns_a_query(id: u16, domain: &str) -> Vec<u8> {
        build_dns_query(id, domain, DNS_TYPE_A, DNS_CLASS_IN)
    }

    fn build_dns_query(id: u16, domain: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&0x0100_u16.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        for label in domain.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&qtype.to_be_bytes());
        packet.extend_from_slice(&qclass.to_be_bytes());
        packet
    }

    fn dns_response_id(packet: &[u8]) -> Option<u16> {
        Some(u16::from_be_bytes([*packet.first()?, *packet.get(1)?]))
    }

    fn dns_response_answer_ipv4(packet: &[u8]) -> Option<Ipv4Addr> {
        if packet.len() < 16 {
            return None;
        }
        let answer_count = u16::from_be_bytes([packet[6], packet[7]]);
        if answer_count == 0 {
            return None;
        }
        let mut offset = 12usize;
        loop {
            let len = *packet.get(offset)? as usize;
            offset += 1;
            if len == 0 {
                break;
            }
            offset = offset.checked_add(len)?;
            if offset > packet.len() {
                return None;
            }
        }
        offset = offset.checked_add(4)?;
        if packet.get(offset)? & 0xc0 != 0xc0 {
            return None;
        }
        offset = offset.checked_add(2 + 2 + 2 + 4)?;
        let rdlen = u16::from_be_bytes([*packet.get(offset)?, *packet.get(offset + 1)?]);
        offset += 2;
        if rdlen != 4 {
            return None;
        }
        Some(Ipv4Addr::new(
            *packet.get(offset)?,
            *packet.get(offset + 1)?,
            *packet.get(offset + 2)?,
            *packet.get(offset + 3)?,
        ))
    }

    const TCP_SYN: u8 = 0x02;
    const TCP_ACK: u8 = 0x10;

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_ipv4_tcp_packet(
        source: Ipv4Addr,
        source_port: u16,
        destination: Ipv4Addr,
        destination_port: u16,
        sequence: u32,
        acknowledgement: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let total_len = 20 + tcp_len;
        let mut packet = vec![0; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = TCP_PROTOCOL;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());

        let tcp = &mut packet[20..];
        tcp[0..2].copy_from_slice(&source_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&destination_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
        tcp[8..12].copy_from_slice(&acknowledgement.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        tcp[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
        tcp[20..].copy_from_slice(payload);
        let tcp_checksum = ipv4_tcp_checksum(source, destination, tcp);
        tcp[16..18].copy_from_slice(&tcp_checksum.to_be_bytes());

        let ip_checksum = internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

        packet
    }

    fn ipv4_tcp_checksum(source: Ipv4Addr, destination: Ipv4Addr, tcp: &[u8]) -> u16 {
        let mut pseudo = Vec::with_capacity(12 + tcp.len());
        pseudo.extend_from_slice(&source.octets());
        pseudo.extend_from_slice(&destination.octets());
        pseudo.extend_from_slice(&[0, TCP_PROTOCOL]);
        pseudo.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(tcp);
        internet_checksum(&pseudo)
    }

    pub(super) fn ipv4_tcp_sequence(packet: &[u8]) -> Option<u32> {
        let tcp = ipv4_tcp_header_and_payload(packet)?;
        Some(u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]))
    }

    fn ipv4_tcp_payload_len(packet: &[u8]) -> Option<usize> {
        let tcp = ipv4_tcp_header_and_payload(packet)?;
        let header_len = usize::from(tcp[12] >> 4) * 4;
        if header_len < 20 || tcp.len() < header_len {
            return None;
        }
        Some(tcp.len() - header_len)
    }

    fn ipv4_tcp_header_and_payload(packet: &[u8]) -> Option<&[u8]> {
        if packet.len() < 40 || packet[0] >> 4 != 4 || packet[9] != TCP_PROTOCOL {
            return None;
        }
        let header_len = usize::from(packet[0] & 0x0f) * 4;
        let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        if header_len < 20 || total_len < header_len + 20 || packet.len() < total_len {
            return None;
        }
        Some(&packet[header_len..total_len])
    }

    #[test]
    fn tcp_syn_destination_extracts_ipv4_destination() {
        let packet = [
            0x45,
            0x00,
            0x00,
            0x28,
            0x00,
            0x00,
            0x00,
            0x00,
            64,
            TCP_PROTOCOL,
            0x00,
            0x00,
            10,
            10,
            0,
            2,
            127,
            0,
            0,
            1,
            0xc0,
            0x00,
            0x1f,
            0x90,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x50,
            0x02,
            0x04,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        ];

        let endpoint = tcp_syn_destination(&packet).unwrap();

        assert_eq!(endpoint.addr, IpAddress::Ipv4(Ipv4Addr::LOCALHOST));
        assert_eq!(endpoint.port, 8080);
    }

    #[test]
    fn tcp_rx_buffer_holds_four_full_segments_at_every_mtu() {
        assert_eq!(tcp_rx_buffer_size(1500), TCP_BUFFER_SIZE);
        // 32 KiB alone covers four segments up to MTU 8232.
        assert_eq!(tcp_rx_buffer_size(8232), TCP_BUFFER_SIZE);
        assert_eq!(tcp_rx_buffer_size(9000), 4 * 8960);
        for mtu in crate::TunMtu::MIN..=crate::TunMtu::MAX {
            let mtu = mtu as usize;
            let rx = tcp_rx_buffer_size(mtu);
            assert!(rx >= TCP_BUFFER_SIZE);
            assert!(rx >= 4 * (mtu - TCP_IPV4_HEADERS_LEN), "{mtu}");
        }
    }

    #[test]
    fn jumbo_mtu_rx_growth_stays_inside_the_phone_memory_budget() {
        let jumbo = TunRuntimeOptions {
            mtu: crate::TunMtu::new(crate::TunMtu::MAX).unwrap(),
            ..TunRuntimeOptions::default()
        };
        let growth = tcp_rx_buffer_size(jumbo.mtu.get()) - TCP_BUFFER_SIZE;
        for (profile, budget) in [
            (TunRuntimeProfile::LowMemory, 512 * 1024),
            (TunRuntimeProfile::Mobile, 1024 * 1024),
            (TunRuntimeProfile::MobilePlus, 1536 * 1024),
        ] {
            let policy = tun_runtime_policy_for_options(TunRuntimeOptions { profile, ..jumbo });
            let worst = policy.flows.tcp.max_active_flows * growth;
            assert!(worst <= budget, "{profile:?}: {worst}");
        }
    }

    fn assert_quotes_udp_datagram(quote: &[u8], client: IpEndpoint, target: IpEndpoint) {
        let original = build_udp_packet(client, target, &[0; 8]).unwrap();
        let header_len = if quote[0] >> 4 == 4 { 20 } else { 40 };
        // Source/destination addresses and both ports identify the socket.
        assert_eq!(quote[0] >> 4, original[0] >> 4);
        let (addrs, ports) = if header_len == 20 {
            (12..20, 20..24)
        } else {
            (8..40, 40..44)
        };
        assert_eq!(quote[addrs.clone()], original[addrs]);
        assert_eq!(quote[ports.clone()], original[ports]);
    }

    #[test]
    fn oversize_ipv4_datagram_gets_fragmentation_needed_with_the_path_mtu() {
        use smoltcp::wire::{Icmpv4Packet, Ipv4Packet};
        let client = IpEndpoint::new(IpAddress::v4(198, 18, 0, 2), 50_000);
        let target = IpEndpoint::new(IpAddress::v4(203, 0, 113, 9), 443);
        let reply = icmp_packet_too_big_reply(client, target, &[7; 1393], 1392).unwrap();

        let ip = Ipv4Packet::new_checked(&reply[..]).unwrap();
        assert!(ip.verify_checksum());
        assert_eq!(ip.src_addr(), Ipv4Addr::new(203, 0, 113, 9));
        assert_eq!(ip.dst_addr(), Ipv4Addr::new(198, 18, 0, 2));
        let icmp = Icmpv4Packet::new_checked(ip.payload()).unwrap();
        assert!(icmp.verify_checksum());
        assert_eq!((icmp.msg_type(), icmp.msg_code()), (3.into(), 4));
        assert_eq!(&ip.payload()[6..8], &1420u16.to_be_bytes());
        assert_eq!(icmp.data().len(), 28);
        assert_quotes_udp_datagram(icmp.data(), client, target);
    }

    #[test]
    fn oversize_ipv6_datagram_gets_packet_too_big_unless_below_the_minimum_mtu() {
        use smoltcp::wire::{Icmpv6Packet, Ipv6Packet};
        let client = IpEndpoint::new(IpAddress::v6(0xfd00, 0, 0, 0, 0, 0, 0, 2), 50_000);
        let target = IpEndpoint::new(IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9), 443);
        let reply = icmp_packet_too_big_reply(client, target, &[7; 8192], 8152).unwrap();

        let ip = Ipv6Packet::new_checked(&reply[..]).unwrap();
        let icmp = Icmpv6Packet::new_checked(ip.payload()).unwrap();
        assert!(icmp.verify_checksum(&ip.src_addr(), &ip.dst_addr()));
        assert_eq!((icmp.msg_type(), icmp.msg_code()), (2.into(), 0));
        assert_eq!(icmp.pkt_too_big_mtu(), 8200);
        // The quote is capped so the reply fits the IPv6 minimum MTU.
        assert_eq!(reply.len(), 1280);
        assert_quotes_udp_datagram(icmp.payload(), client, target);

        assert!(icmp_packet_too_big_reply(client, target, &[7; 1300], 1231).is_none());
        assert!(icmp_packet_too_big_reply(client, target, &[7; 1300], 1232).is_some());
    }

    #[test]
    fn icmp_reply_is_skipped_for_a_mixed_family_flow() {
        let client = IpEndpoint::new(IpAddress::v4(198, 18, 0, 2), 50_000);
        let target = IpEndpoint::new(IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9), 443);
        assert!(icmp_packet_too_big_reply(client, target, &[7; 1400], 1392).is_none());
    }
}
