//! Loopback ports for the servers that tests start as processes.
//!
//! A harness picks a port by binding it and lets go for the server to bind.
//! Until the server does, the kernel can hand the same port to a parallel
//! test. Xray listens with `SO_REUSEPORT`, so two of them then both start on
//! it and share its connections, and no error tells the tests. One test
//! binary therefore never picks a port twice. The binary's root declares this
//! module, for all its harnesses to share one record.
#![allow(dead_code)]
use std::{
    collections::HashSet,
    net::{IpAddr, TcpListener},
    sync::{Mutex, PoisonError},
};

/// Records `port` as picked; `false` when it was already.
pub fn claim(port: u16) -> bool {
    static PICKED: Mutex<Option<HashSet<u16>>> = Mutex::new(None);
    PICKED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get_or_insert_default()
        .insert(port)
}

/// A listener on `address` whose port no harness of this binary picked
/// before. Dropping it lets the server bind.
pub fn listen(address: IpAddr) -> TcpListener {
    // Held until the pick is made, so the kernel offers other ports.
    let mut picked_before = Vec::new();
    while picked_before.len() < 64 {
        let listener = TcpListener::bind((address, 0)).expect("bind an ephemeral port");
        if claim(listener.local_addr().expect("read its address").port()) {
            return listener;
        }
        picked_before.push(listener);
    }
    panic!("the kernel offered only ports picked before");
}
