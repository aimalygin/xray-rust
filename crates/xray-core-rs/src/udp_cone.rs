//! The destinations a full-cone UDP leg serves beside its first one.
//!
//! A TUN client port that sends to several destinations through one
//! outbound shares one leg: one socket, or one session on the outbound's
//! stream. The leg's first destination is its own; each later one joins with
//! the address it is dialed at, kept here so that datagrams to it go there
//! and replies from there reach the app as coming from the address the app
//! sent to.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use bytes::{BufMut, Bytes, BytesMut};
use xray_routing::{Network, Target, TargetAddr};

/// The most destinations one leg keeps beside its first; the least recently
/// used goes first.
pub(crate) const MAX_DESTINATIONS: usize = 64;

/// Where a destination's datagrams go: an address for freedom's socket, a
/// target for an outbound's session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Dial {
    Addr(SocketAddr),
    Target(Target),
}

/// A destination that joins a leg.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Joined {
    /// The address the app sends to.
    pub(crate) original: SocketAddr,
    pub(crate) dial: Dial,
}

impl Joined {
    /// Whether replies from where it is dialed reach the app under another
    /// address: a fake IP, or one that sniffing replaced.
    fn rewritten(&self) -> bool {
        match &self.dial {
            Dial::Addr(addr) => *addr != self.original,
            Dial::Target(target) => {
                target.port != self.original.port()
                    || target.addr != TargetAddr::Ip(self.original.ip())
            }
        }
    }

    pub(crate) fn encode(&self) -> Bytes {
        let mut bytes = BytesMut::with_capacity(64);
        put_addr(&mut bytes, self.original);
        match &self.dial {
            Dial::Addr(addr) => {
                bytes.put_u8(0);
                put_addr(&mut bytes, *addr);
            }
            Dial::Target(target) => match &target.addr {
                TargetAddr::Ip(ip) => {
                    bytes.put_u8(1);
                    put_addr(&mut bytes, SocketAddr::new(*ip, target.port));
                }
                TargetAddr::Domain(domain) => {
                    bytes.put_u8(2);
                    bytes.put_u16(target.port);
                    bytes.put_slice(domain.as_bytes());
                }
            },
        }
        bytes.freeze()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Self> {
        let (original, rest) = take_addr(bytes)?;
        let (&kind, rest) = rest.split_first()?;
        let dial = match kind {
            0 => Dial::Addr(take_addr(rest)?.0),
            1 => {
                let addr = take_addr(rest)?.0;
                Dial::Target(Target::new(
                    TargetAddr::Ip(addr.ip()),
                    addr.port(),
                    Network::Udp,
                ))
            }
            2 => {
                let (port, domain) = rest.split_first_chunk::<2>()?;
                let domain = std::str::from_utf8(domain).ok()?.to_owned();
                Dial::Target(Target::new(
                    TargetAddr::Domain(domain),
                    u16::from_be_bytes(*port),
                    Network::Udp,
                ))
            }
            _ => return None,
        };
        Some(Self { original, dial })
    }
}

/// Writes `addr` as a family byte, the address and the port.
pub(crate) fn put_addr(bytes: &mut impl BufMut, addr: SocketAddr) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            bytes.put_u8(4);
            bytes.put_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            bytes.put_u8(6);
            bytes.put_slice(&ip.octets());
        }
    }
    bytes.put_u16(addr.port());
}

/// Reads an address [`put_addr`] wrote, and what follows it.
pub(crate) fn take_addr(bytes: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (&family, rest) = bytes.split_first()?;
    let (ip, rest) = match family {
        4 => {
            let (ip, rest) = rest.split_first_chunk::<4>()?;
            (IpAddr::V4(Ipv4Addr::from(*ip)), rest)
        }
        6 => {
            let (ip, rest) = rest.split_first_chunk::<16>()?;
            (IpAddr::V6(Ipv6Addr::from(*ip)), rest)
        }
        _ => return None,
    };
    let (port, rest) = rest.split_first_chunk::<2>()?;
    Some((SocketAddr::new(ip, u16::from_be_bytes(*port)), rest))
}

/// Who a reply that is not from the leg's first destination is stamped as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reply {
    /// From a joined destination: the address the app sent to.
    Destination(SocketAddr),
    /// From an address the app does not know under another one: as it is.
    Source(SocketAddr),
    /// As the leg's first destination, as every reply of a flow used to be.
    Primary,
    /// Dropped: it may come from a peer the app knows under a fake address.
    Drop,
}

/// The destinations of one leg beside its first; nothing until one joins,
/// so a leg with one destination holds one empty pointer for them.
#[derive(Debug, Default)]
pub(crate) struct ConeDestinations(Option<Box<Table>>);

#[derive(Debug, Default)]
struct Table {
    entries: HashMap<SocketAddr, Entry>,
    sequence: u64,
    /// Whether any destination joined under another address than the one
    /// it is dialed at; sticky, so it still holds after that one is evicted.
    rewritten: bool,
}

#[derive(Debug)]
struct Entry {
    dial: Dial,
    last_used: u64,
}

impl ConeDestinations {
    /// Adds `joined`; returns the destination evicted to make room for it.
    pub(crate) fn join(&mut self, joined: Joined) -> Option<SocketAddr> {
        let table = self.0.get_or_insert_with(Box::default);
        table.sequence += 1;
        table.rewritten |= joined.rewritten();
        let mut evicted = None;
        if !table.entries.contains_key(&joined.original) && table.entries.len() >= MAX_DESTINATIONS
        {
            evicted = table
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(original, _)| *original);
            if let Some(original) = evicted {
                table.entries.remove(&original);
            }
        }
        table.entries.insert(
            joined.original,
            Entry {
                dial: joined.dial,
                last_used: table.sequence,
            },
        );
        evicted
    }

    /// Where datagrams to `original` go, if it joined and is still kept.
    pub(crate) fn dial(&mut self, original: SocketAddr) -> Option<&Dial> {
        let table = self.0.as_deref_mut()?;
        table.sequence += 1;
        let entry = table.entries.get_mut(&original)?;
        entry.last_used = table.sequence;
        Some(&entry.dial)
    }

    /// How many destinations joined and are still kept.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.0.as_deref().map_or(0, |table| table.entries.len())
    }

    /// Who a reply from `source`, a socket's peer, is stamped as.
    /// `primary_rewritten` tells whether the leg's first destination is
    /// dialed at another address than the app's.
    pub(crate) fn reply_from_addr(&self, source: SocketAddr, primary_rewritten: bool) -> Reply {
        let dial = Dial::Addr(source);
        self.reply(&dial, Some(source), primary_rewritten)
    }

    /// As [`Self::reply_from_addr`], for the source a session names.
    pub(crate) fn reply_from_target(&self, source: &Target, primary_rewritten: bool) -> Reply {
        let addr = match source.addr {
            TargetAddr::Ip(ip) => Some(SocketAddr::new(ip, source.port)),
            TargetAddr::Domain(_) => None,
        };
        // A session's source keeps the network its datagram came with.
        let dial = Dial::Target(Target::new(source.addr.clone(), source.port, Network::Udp));
        self.reply(&dial, addr, primary_rewritten)
    }

    fn reply(&self, dial: &Dial, addr: Option<SocketAddr>, primary_rewritten: bool) -> Reply {
        if let Some(table) = self.0.as_deref() {
            if let Some((original, _)) = table.entries.iter().find(|(_, entry)| entry.dial == *dial)
            {
                return Reply::Destination(*original);
            }
        }
        // As Xray-core's TUN, a reply that names a domain goes back as the
        // first destination.
        let Some(addr) = addr else {
            return Reply::Primary;
        };
        let rewritten = primary_rewritten || self.0.as_deref().is_some_and(|table| table.rewritten);
        if !rewritten {
            Reply::Source(addr)
        } else if self.0.is_none() {
            // A leg that only ever had its first destination answers as
            // that one, as a flow always did.
            Reply::Primary
        } else {
            Reply::Drop
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn plain(text: &str) -> Joined {
        Joined {
            original: addr(text),
            dial: Dial::Addr(addr(text)),
        }
    }

    #[test]
    fn join_records_round_trip() {
        for joined in [
            plain("192.0.2.1:3478"),
            Joined {
                original: addr("[2001:db8::1]:53"),
                dial: Dial::Target(Target::new(
                    TargetAddr::Domain("stun.example".into()),
                    3478,
                    Network::Udp,
                )),
            },
            Joined {
                original: addr("198.18.0.7:443"),
                dial: Dial::Target(Target::new(
                    TargetAddr::Ip("203.0.113.9".parse().unwrap()),
                    443,
                    Network::Udp,
                )),
            },
        ] {
            assert_eq!(Joined::decode(&joined.encode()), Some(joined));
        }
        assert_eq!(Joined::decode(&[9, 1, 2]), None);
    }

    #[test]
    fn a_leg_keeps_at_most_64_destinations_and_evicts_the_least_recently_used() {
        let mut destinations = ConeDestinations::default();
        for port in 0..MAX_DESTINATIONS as u16 {
            assert_eq!(
                destinations.join(plain(&format!("192.0.2.1:{}", port + 1))),
                None
            );
        }
        // The first one is used again, so the second is the oldest.
        assert!(destinations.dial(addr("192.0.2.1:1")).is_some());
        assert_eq!(
            destinations.join(plain("192.0.2.1:1000")),
            Some(addr("192.0.2.1:2"))
        );
        assert_eq!(destinations.len(), MAX_DESTINATIONS);
        assert!(destinations.dial(addr("192.0.2.1:2")).is_none());
        for port in 2000..3000 {
            destinations.join(plain(&format!("192.0.2.1:{port}")));
        }
        assert_eq!(destinations.len(), MAX_DESTINATIONS);
    }

    #[test]
    fn replies_name_the_destination_the_app_sent_to() {
        let mut destinations = ConeDestinations::default();
        // No destination joined: a third address arrives as itself.
        assert_eq!(
            destinations.reply_from_addr(addr("192.0.2.9:3479"), false),
            Reply::Source(addr("192.0.2.9:3479"))
        );
        // ... unless the first destination is a fake one, as before.
        assert_eq!(
            destinations.reply_from_addr(addr("192.0.2.9:3479"), true),
            Reply::Primary
        );
        destinations.join(Joined {
            original: addr("198.18.0.5:3478"),
            dial: Dial::Addr(addr("203.0.113.5:3478")),
        });
        assert_eq!(
            destinations.reply_from_addr(addr("203.0.113.5:3478"), false),
            Reply::Destination(addr("198.18.0.5:3478"))
        );
        // A fake destination joined: an address no destination is dialed at
        // may be one the app knows by a fake address.
        assert_eq!(
            destinations.reply_from_addr(addr("192.0.2.9:3479"), false),
            Reply::Drop
        );
        let domain = Target::new(TargetAddr::Domain("x.example".into()), 1, Network::Udp);
        assert_eq!(
            destinations.reply_from_target(&domain, false),
            Reply::Primary
        );
    }

    #[test]
    fn a_fake_destination_evicted_keeps_unknown_replies_dropped() {
        let mut destinations = ConeDestinations::default();
        destinations.join(Joined {
            original: addr("198.18.0.5:3478"),
            dial: Dial::Addr(addr("203.0.113.5:3478")),
        });
        for port in 0..MAX_DESTINATIONS as u16 {
            destinations.join(plain(&format!("192.0.2.1:{}", port + 1)));
        }
        assert!(destinations.dial(addr("198.18.0.5:3478")).is_none());
        assert_eq!(
            destinations.reply_from_addr(addr("203.0.113.5:3478"), false),
            Reply::Drop
        );
        // A plain destination evicted comes back under its own address.
        let mut plain_only = ConeDestinations::default();
        for port in 0..=MAX_DESTINATIONS as u16 {
            plain_only.join(plain(&format!("192.0.2.1:{}", port + 1)));
        }
        assert_eq!(
            plain_only.reply_from_addr(addr("192.0.2.1:1"), false),
            Reply::Source(addr("192.0.2.1:1"))
        );
    }
}
