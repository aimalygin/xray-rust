//! XHTTP wire engines.

mod config;
pub(crate) mod h1;
mod h2;
mod h3;
mod read_gate;
// XDRIVE's storages over HTTP/3 take XHTTP's connections and send their own
// requests on them.
pub(crate) use h3::{connect_h3_candidates, H3Client};
mod padding;
mod request;
mod session;
mod transport;
mod uplink_pipe;

pub use config::{
    XhttpConfig, XhttpConfigInput, XhttpEndpoint, XhttpMetadataPlacement, XhttpMode,
    XhttpModeSelection, XhttpPaddingMethod, XhttpPaddingPlacement, XhttpRange, XhttpScheme,
    XhttpSessionIdConfig, XhttpUplinkDataPlacement,
};
pub(crate) use h2::{
    connect_h2, connect_h2_with_keepalive, connect_h2_with_window, H2Client, H2Error,
    H2ReceiveWindow, H2ResponseBody, H2Upload,
};
pub(crate) use h3::{
    configure_quic_datagram_socket, connect_moving_quic_transport, connect_quic_transport,
    connect_quic_transport_with_datagrams, move_udp_carrier, peer_may_have_forgotten,
    CarrierSocket, H3ConnectConfig, H3Error, QuicSendWindow, QUIC_SEND_WINDOW_FLOOR,
    QUIC_SEND_WINDOW_SAMPLE_BYTES,
};
pub use h3::{H3BbrProfile, H3Congestion, H3QuicConfig, H3QuicVersion, H3UdpHopConfig};
pub use transport::{XhttpConnectTarget, XhttpHttpVersion, XhttpTransport, XhttpXmuxPolicy};

/// Internal HTTP/1.1 engine surface used by XHTTP orchestration and focused
/// integration tests. This is not a standalone HTTP client API.
#[doc(hidden)]
pub mod test_only {
    pub use super::h1::{
        send_fixed_request, start_chunked_request, start_fixed_request, ChunkedUpload, H1Error,
        H1Request, H1ResponseBody, PendingResponse, DEFAULT_MAX_RESPONSE_HEAD_BYTES,
    };
}

/// HTTP/2 engine test surface. Production orchestration imports concrete
/// pieces from this private module once its mode dispatch is wired.
#[doc(hidden)]
pub mod h2_test_only {
    pub use super::h2::{
        connect_h2, connect_h2_with_gate, connect_h2_with_keepalive,
        connect_h2_with_receive_window, connect_h2_with_window, H2Client, H2Error, H2ReceiveWindow,
    };
    pub use super::read_gate::ReadGate;
}

/// HTTP/3 engine test surface. Production orchestration imports concrete
/// pieces from this private module once its UDP mode dispatch is wired.
#[doc(hidden)]
pub mod h3_test_only {
    pub use super::h3::{
        connect_h3, connect_h3_candidates, H3BbrProfile, H3Client, H3Congestion, H3ConnectConfig,
        H3Diagnostics, H3Error, H3PendingResponse, H3QuicConfig, H3QuicVersion, H3ResponseBody,
        H3UdpHopConfig, H3Upload,
    };
}

#[doc(hidden)]
pub mod transport_test_only {
    pub use super::transport::{
        XhttpClock, XhttpDial, XhttpH3Dial, XhttpH3DialFuture, XhttpHttpVersion, XhttpModeDial,
        XhttpTransport, XhttpTransportError, XhttpXmuxPolicy,
    };
}

#[doc(hidden)]
pub mod composer_test_only {
    pub use super::config::{
        NormalizedRange, XhttpConfig, XhttpConfigError, XhttpConfigInput, XhttpEndpoint,
        XhttpMetadataConfig, XhttpMetadataPlacement, XhttpMode, XhttpModeSelection,
        XhttpPaddingConfig, XhttpPaddingMethod, XhttpPaddingPlacement, XhttpRange, XhttpScheme,
        XhttpSessionIdConfig, XhttpUplinkDataConfig, XhttpUplinkDataPlacement,
    };
    pub use super::padding::{draw_range, generate_padding, PaddingError};
    pub use super::request::{
        compose_packet_request, compose_stream_request, XhttpRequest, XhttpRequestBody,
        XhttpRequestError, XhttpStreamBody,
    };
}
