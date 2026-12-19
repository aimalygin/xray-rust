//! WireGuard client transport and an independently bounded userspace IP interface.
mod bridge;
mod client;
mod config;
mod io;
mod netstack;
mod ring;
mod stack;
#[cfg(test)]
mod test_wire;

pub use client::{Client, Error, TcpSlot, TcpStream, UdpSendOutcome, UdpSession};
pub use config::{Config, FlowLimits, PeerConfig};
pub use netstack::{Netstack, NetstackPackets};
