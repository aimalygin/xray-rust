use std::fmt;
use std::io;

use xray_proxy::outbound::{HttpClientError, SocksClientError};
use xray_transport::hysteria::HysteriaError;
use xray_transport::masque::MasqueError;
use xray_transport::reality::RealityError;
use xray_transport::stream::Http2ConnectError;
use xray_transport::TransportError;

use crate::{CoreError, StartupProbeError};

/// Why something failed, in one fixed word for the runtime log.
///
/// An error's own text can name a server or a site, which logs keep out. The
/// category comes from the error's type and never from its text, and logging
/// takes nothing but a category, so no address can get in with it.
///
/// It names the cause where the error carries one, so a TLS handshake the peer
/// resets is a `reset`. Transports that keep only the text of their errors,
/// gRPC and XHTTP among them, are a `transport`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorCategory {
    AddressInUse,
    Auth,
    Cancelled,
    Closed,
    Config,
    Denied,
    Dns,
    HttpStatus,
    Io,
    Limit,
    Other,
    Panic,
    Protect,
    Protocol,
    Reality,
    Refused,
    Rejected,
    Reset,
    Routing,
    Timeout,
    Tls,
    Transport,
    Udp443,
    Unreachable,
}

impl ErrorCategory {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::AddressInUse => "address-in-use",
            // The proxy server did not accept the credentials.
            Self::Auth => "auth",
            Self::Cancelled => "cancelled",
            // The peer ended the connection without an error of its own.
            Self::Closed => "closed",
            Self::Config => "config",
            // The system did not permit the operation.
            Self::Denied => "denied",
            Self::Dns => "dns",
            Self::HttpStatus => "http-status",
            Self::Io => "io",
            // A limit of the core, or the system's on open files.
            Self::Limit => "limit",
            Self::Other => "other",
            Self::Panic => "panic",
            // The host could not keep the socket out of its own tunnel.
            Self::Protect => "protect",
            Self::Protocol => "protocol",
            Self::Reality => "reality",
            Self::Refused => "refused",
            // The proxy server answered, and did not take the request.
            Self::Rejected => "rejected",
            Self::Reset => "reset",
            // The rules left the flow without an outbound that can carry it.
            Self::Routing => "routing",
            Self::Timeout => "timeout",
            Self::Tls => "tls",
            Self::Transport => "transport",
            // Vision refuses QUIC so that the app falls back to TCP.
            Self::Udp443 => "udp443",
            Self::Unreachable => "unreachable",
        }
    }
}

impl fmt::Display for ErrorCategory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

impl From<io::ErrorKind> for ErrorCategory {
    fn from(kind: io::ErrorKind) -> Self {
        match kind {
            io::ErrorKind::TimedOut => Self::Timeout,
            io::ErrorKind::ConnectionRefused => Self::Refused,
            io::ErrorKind::ConnectionReset => Self::Reset,
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::WriteZero => Self::Closed,
            // Without a route the system has no source address either.
            io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkDown
            | io::ErrorKind::AddrNotAvailable => Self::Unreachable,
            io::ErrorKind::AddrInUse => Self::AddressInUse,
            io::ErrorKind::PermissionDenied => Self::Denied,
            io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => Self::Protocol,
            _ => Self::Io,
        }
    }
}

impl From<&io::Error> for ErrorCategory {
    fn from(error: &io::Error) -> Self {
        // An error of ours that went through an I/O call keeps its category.
        if let Some(inner) = error.get_ref() {
            if let Some(inner) = inner.downcast_ref::<CoreError>() {
                return inner.into();
            }
            if let Some(inner) = inner.downcast_ref::<TransportError>() {
                return inner.into();
            }
            if let Some(inner) = inner.downcast_ref::<io::Error>() {
                return inner.into();
            }
        }
        #[cfg(unix)]
        if matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
            return Self::Limit;
        }
        error.kind().into()
    }
}

impl From<&TransportError> for ErrorCategory {
    fn from(error: &TransportError) -> Self {
        match error {
            TransportError::NeedsDns(_)
            | TransportError::Dns { .. }
            | TransportError::DnsNameError(..)
            | TransportError::DnsNoData(..)
            | TransportError::DnsRcode(..)
            | TransportError::NoResolvedAddress(..) => Self::Dns,
            TransportError::Tcp(error)
            | TransportError::Kcp(error)
            | TransportError::RealmSocket(error) => error.into(),
            TransportError::SocketProtection(_) => Self::Protect,
            TransportError::Tls(error) => match error.into() {
                Self::Io | Self::Protocol => Self::Tls,
                cause => cause,
            },
            TransportError::TlsConfig(_)
            | TransportError::InvalidTlsServerName(_)
            | TransportError::UnsupportedConnectorConfig(_)
            | TransportError::UnsupportedHttp3Security(_)
            | TransportError::UnsupportedChainedTransport(_)
            | TransportError::UnsupportedRealityFingerprint(_)
            | TransportError::UnsupportedTlsFingerprint(_)
            | TransportError::UnnegotiableTlsFingerprint(_)
            | TransportError::RealityTlsCompletionUnsupported => Self::Config,
            TransportError::HttpUpgradeRejected(_) => Self::Rejected,
            TransportError::ChainedOutbound(_)
            | TransportError::WebSocketProtocol(_)
            | TransportError::Grpc(_)
            | TransportError::Xhttp(_)
            | TransportError::Xdrive(_) => Self::Transport,
            TransportError::Http2Connect(error) => match error {
                Http2ConnectError::Unusable(_) => Self::Closed,
                Http2ConnectError::InvalidField => Self::Protocol,
                Http2ConnectError::Rejected(status) => Self::from_proxy_status(*status),
                Http2ConnectError::Protocol(_) => Self::Transport,
            },
            TransportError::Reality(error) => match error {
                RealityError::ShortIdTooLong
                | RealityError::UnsupportedRealityFingerprint(_)
                | RealityError::RealityFingerprintNotRealityCapable(_)
                | RealityError::InvalidRealityMldsa65VerifyKey { .. } => Self::Config,
                _ => Self::Reality,
            },
        }
    }
}

impl From<&CoreError> for ErrorCategory {
    fn from(error: &CoreError) -> Self {
        match error {
            CoreError::Transport(error) => error.into(),
            CoreError::Io(error) => error.into(),
            CoreError::StartupProbe(error) => error.into(),
            CoreError::Socks(error) => match error {
                SocksClientError::Io(kind) => (*kind).into(),
                SocksClientError::NoAcceptableMethod | SocksClientError::AuthRejected(_) => {
                    Self::Auth
                }
                SocksClientError::RequestRejected(_) => Self::Rejected,
                _ => Self::Protocol,
            },
            CoreError::Http(error) => match error {
                HttpClientError::Io(kind) => (*kind).into(),
                HttpClientError::ConnectionClosed => Self::Closed,
                HttpClientError::ProxyAuthenticationRequired => Self::Auth,
                HttpClientError::Rejected(status) => Self::from_proxy_status(*status),
                _ => Self::Protocol,
            },
            CoreError::Hysteria(error) => match error {
                HysteriaError::Configuration | HysteriaError::TlsConfiguration => Self::Config,
                HysteriaError::SocketProtection => Self::Protect,
                HysteriaError::Timeout => Self::Timeout,
                HysteriaError::Authentication | HysteriaError::AuthenticationHeaders => Self::Auth,
                HysteriaError::Closed => Self::Closed,
                HysteriaError::SessionLimit => Self::Limit,
                HysteriaError::TcpRejected | HysteriaError::UdpUnsupported => Self::Rejected,
                HysteriaError::Connect | HysteriaError::Stream | HysteriaError::DatagramSend => {
                    Self::Transport
                }
                HysteriaError::Target
                | HysteriaError::TcpResponse
                | HysteriaError::DatagramSize => Self::Protocol,
            },
            CoreError::Wireguard(error) => match error {
                xray_wireguard::Error::Configuration => Self::Config,
                xray_wireguard::Error::Closed => Self::Closed,
                xray_wireguard::Error::Busy => Self::Limit,
                xray_wireguard::Error::NoRoute => Self::Routing,
                xray_wireguard::Error::Timeout => Self::Timeout,
                xray_wireguard::Error::Connect => Self::Transport,
                xray_wireguard::Error::PacketTooLarge => Self::Protocol,
                xray_wireguard::Error::SocketProtection => Self::Protect,
                xray_wireguard::Error::Io(error) => error.into(),
            },
            CoreError::Masque(error) => match error {
                MasqueError::Dial(_) | MasqueError::Request(_) => Self::Transport,
                MasqueError::SocketProtection(_) => Self::Protect,
                MasqueError::NoExtendedConnect | MasqueError::NoDatagrams => Self::Rejected,
                MasqueError::Status(status) => Self::from_proxy_status(*status),
                MasqueError::PacketSize(_)
                | MasqueError::NoAddress(_)
                | MasqueError::MtuTooSmall => Self::Protocol,
                MasqueError::Timeout => Self::Timeout,
                MasqueError::Closed(_) => Self::Closed,
            },
            CoreError::Trojan(_) | CoreError::VlessHeader(_) => Self::Protocol,
            CoreError::VisionUdp443Rejected => Self::Udp443,
            CoreError::StartupProbeCancelled => Self::Cancelled,
            CoreError::RoutingDnsAddressLimitExceeded { .. } => Self::Dns,
            CoreError::NoSupportedOutbound
            | CoreError::BlackholeOutbound
            | CoreError::LoopbackOutbound
            | CoreError::LoopbackChainTooLong(_)
            | CoreError::OutboundSelectorGroupNotFound(_)
            | CoreError::OutboundSelectorCandidateNotFound { .. }
            | CoreError::RoutingPolicyOutboundNotFound(_)
            | CoreError::RoutingPolicyBalancerNotFound(_)
            | CoreError::RoutingPolicyBalancerTopologyChanged
            | CoreError::RoutingPolicyRevisionExhausted => Self::Routing,
            CoreError::InvalidTunMtu(_)
            | CoreError::NoSupportedInbound
            | CoreError::UnsupportedTproxyPlatform
            | CoreError::OutboundProxyGraph(_)
            | CoreError::UnsupportedOutboundProxyNetwork(_)
            | CoreError::UnauthenticatedLanExposure
            | CoreError::InvalidFakeIpConfiguration
            | CoreError::InvalidObservatoryProbeUrl
            | CoreError::UnsupportedOutboundNetwork
            | CoreError::UnsupportedOutboundSecurity
            | CoreError::UnsupportedOutboundServerAddress
            | CoreError::UnsupportedOutboundFlow
            | CoreError::InvalidGrpcAuthority(_)
            | CoreError::UnrepresentableGrpcAuthority { .. }
            | CoreError::InvalidGrpcUserAgent(_)
            | CoreError::InvalidXhttpConfiguration(_)
            | CoreError::InvalidXdriveConfiguration(_) => Self::Config,
            CoreError::AlreadyRunning | CoreError::AlreadyStopped => Self::Other,
        }
    }
}

impl From<&StartupProbeError> for ErrorCategory {
    fn from(error: &StartupProbeError) -> Self {
        match error {
            StartupProbeError::UnsupportedUrl => Self::Config,
            StartupProbeError::Timeout { .. } => Self::Timeout,
            StartupProbeError::Core { source, .. } => source.as_ref().into(),
            StartupProbeError::Tls { source, .. } => source.into(),
            StartupProbeError::Io { source, .. } => source.into(),
            StartupProbeError::MalformedHttpResponse(_) => Self::Protocol,
            StartupProbeError::HttpStatus { .. } => Self::HttpStatus,
        }
    }
}

impl ErrorCategory {
    /// What a proxy means by a status other than success.
    fn from_proxy_status(status: u16) -> Self {
        match status {
            401 | 403 | 407 => Self::Auth,
            _ => Self::Rejected,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn category(error: impl Into<CoreError>) -> &'static str {
        ErrorCategory::from(&error.into()).label()
    }

    #[test]
    fn system_errors_are_told_apart() {
        for (kind, label) in [
            (io::ErrorKind::TimedOut, "timeout"),
            (io::ErrorKind::ConnectionRefused, "refused"),
            (io::ErrorKind::ConnectionReset, "reset"),
            (io::ErrorKind::UnexpectedEof, "closed"),
            (io::ErrorKind::NetworkUnreachable, "unreachable"),
            (io::ErrorKind::HostUnreachable, "unreachable"),
            (io::ErrorKind::AddrInUse, "address-in-use"),
            (io::ErrorKind::PermissionDenied, "denied"),
            (io::ErrorKind::Other, "io"),
        ] {
            assert_eq!(category(TransportError::Tcp(kind.into())), label);
            assert_eq!(category(io::Error::from(kind)), label);
        }
    }

    #[cfg(unix)]
    #[test]
    fn exhausted_file_descriptors_are_a_limit() {
        assert_eq!(
            category(io::Error::from_raw_os_error(libc::EMFILE)),
            "limit"
        );
    }

    #[test]
    fn a_handshake_names_its_cause_or_tls() {
        let tls = |kind| category(TransportError::Tls(io::Error::new(kind, "secret.example")));

        assert_eq!(tls(io::ErrorKind::InvalidData), "tls");
        assert_eq!(tls(io::ErrorKind::Other), "tls");
        assert_eq!(tls(io::ErrorKind::ConnectionReset), "reset");
        assert_eq!(tls(io::ErrorKind::TimedOut), "timeout");
        assert_eq!(
            category(TransportError::Reality(RealityError::RealCertificate)),
            "reality"
        );
    }

    #[test]
    fn dns_and_socket_protection_are_named_whatever_failed_in_them() {
        assert_eq!(
            category(TransportError::Dns {
                domain: "secret.example".to_owned(),
                port: 443,
                source: io::ErrorKind::TimedOut.into(),
            }),
            "dns"
        );
        assert_eq!(
            category(TransportError::SocketProtection(
                io::ErrorKind::PermissionDenied.into()
            )),
            "protect"
        );
    }

    #[test]
    fn an_error_inside_an_io_error_keeps_its_category() {
        let inner = TransportError::DnsNameError("secret.example".to_owned(), 443);
        assert_eq!(category(io::Error::other(inner)), "dns");

        let nested = io::Error::other(io::Error::from(io::ErrorKind::ConnectionRefused));
        assert_eq!(category(nested), "refused");
    }

    #[test]
    fn proxy_answers_are_told_from_credentials() {
        assert_eq!(category(SocksClientError::AuthRejected(1)), "auth");
        assert_eq!(category(SocksClientError::RequestRejected(5)), "rejected");
        assert_eq!(category(HttpClientError::Rejected(403)), "auth");
        assert_eq!(category(HttpClientError::Rejected(502)), "rejected");
        assert_eq!(category(HysteriaError::Authentication), "auth");
    }

    #[test]
    fn a_probe_failure_is_the_failure_behind_it() {
        let error = StartupProbeError::Core {
            url: "https://secret.example".to_owned(),
            source: Box::new(CoreError::Io(io::ErrorKind::ConnectionRefused.into())),
        };
        assert_eq!(category(error), "refused");
    }
}
