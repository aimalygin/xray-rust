//! The `xmc` finalmask of Xray-core v26.10.31: a TCP carrier dressed as a
//! Minecraft 26.1.2 login. The client sends a handshake and a Login Start
//! for one of its profiles, checks that the server's RSA key is the one the
//! password derives, and sends a shared secret and the password under it.
//! Both sides then switch to AES-128-CFB8. Once the server confirms the
//! profile, a padding schedule copies the lengths of the rest of a login,
//! and the proxied bytes travel in configuration-state custom payload
//! packets.
mod cfb8;
mod handshake;
mod padding;
mod proto;
mod rsa;
mod stream;
#[cfg(test)]
mod testing;

use crate::BoxedTransportStream;
use rand::Rng;
use std::{fmt, io, net::SocketAddr, time::Duration};
pub use stream::XmcStream;

/// A profile the client logs in as. The server must hold the same one, as
/// the session server signed it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct XmcProfile {
    pub username: String,
    pub uuid: [u8; 16],
    pub textures_value: String,
    pub textures_signature: String,
}

/// The mask's settings, with the public key the password derives.
#[derive(Clone)]
pub struct XmcConfig {
    hostname: String,
    profiles: Vec<XmcProfile>,
    password: String,
    key: rsa::PublicKey,
    protocol_version: u32,
    no_padding: bool,
}

impl fmt::Debug for XmcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmcConfig")
            .field("hostname", &self.hostname)
            .field("profiles", &self.profiles)
            .field("password", &"<redacted>")
            .field("protocol_version", &self.protocol_version)
            .field("no_padding", &self.no_padding)
            .finish()
    }
}

impl XmcConfig {
    /// `XMC.Build`: profiles and a password are required, and the password
    /// derives the server's RSA key, which takes a moment.
    pub fn new(
        hostname: impl Into<String>,
        profiles: Vec<XmcProfile>,
        password: impl Into<String>,
    ) -> io::Result<Self> {
        let password = password.into();
        if profiles.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "minecraft profiles are required",
            ));
        }
        if password.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty password",
            ));
        }
        Ok(Self {
            key: rsa::derived_public_key(&password),
            hostname: hostname.into(),
            profiles,
            password,
            protocol_version: 775,
            no_padding: false,
        })
    }

    /// The parsed mask settings: the negotiated protocol row and whether
    /// startup padding is disabled. Zero selects the transport's legacy
    /// baseline row (775), matching the unpinned unit tests.
    pub fn with_options(
        hostname: impl Into<String>,
        profiles: Vec<XmcProfile>,
        password: impl Into<String>,
        protocol_version: u32,
        no_padding: bool,
    ) -> io::Result<Self> {
        let mut config = Self::new(hostname, profiles, password)?;
        config.protocol_version = if protocol_version == 0 {
            775
        } else {
            protocol_version
        };
        config.no_padding = no_padding;
        Ok(config)
    }
}

/// Xray's `handshakeTimeout`: the login's deadline.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(120);

/// Logs in over `inner`, a carrier whose remote end is `remote`, as one of
/// the profiles chosen at random, and returns the carrier for the proxied
/// bytes.
pub async fn connect(
    inner: BoxedTransportStream,
    config: &XmcConfig,
    remote: SocketAddr,
) -> io::Result<XmcStream> {
    let profile = &config.profiles[rand::thread_rng().gen_range(0..config.profiles.len())];
    let schedule = if config.no_padding {
        Vec::new()
    } else {
        padding::client_schedule()
    };
    let mut conn = proto::Conn::new(inner);
    tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        handshake::client(&mut conn, config, remote, profile, &schedule),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "xmc login timed out"))??;
    XmcStream::new(conn)
}

/// A server's bytes as the client reads them: the login's packets before
/// the ciphers, then, under a known key, the stream of custom payloads and
/// keep-alives after it. The first byte picks the read sizes.
#[cfg(feature = "fuzzing")]
pub(crate) async fn fuzz_server(data: &[u8]) {
    use tokio::io::AsyncReadExt;

    const SECRET: [u8; 16] = [0x42; 16];
    let (sizes, data) = crate::fuzzing::read_sizes(data);
    let mut login = proto::Conn::new(crate::fuzzing::Peer::new(data.to_vec(), sizes));
    handshake::fuzz_server_packets(&mut login).await;

    // What the server sends after the login, encrypted as it encrypts.
    let mut wire = data.to_vec();
    cfb8::Cfb8::new(&SECRET, false).apply(&mut wire);
    let carrier: BoxedTransportStream = Box::new(crate::fuzzing::Peer::new(wire, sizes));
    let mut conn = proto::Conn::new(carrier);
    conn.read_cipher = Some(cfb8::Cfb8::new(&SECRET, true));
    conn.write_cipher = Some(cfb8::Cfb8::new(&SECRET, false));
    let Ok(mut stream) = XmcStream::new(conn) else {
        return;
    };
    let mut plain = Vec::new();
    let _ = stream.read_to_end(&mut plain).await;
}
