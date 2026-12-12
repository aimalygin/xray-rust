//! `socks5_udp_request_header_len` gives the header length
//! `encode_socks5_udp_request` writes, for every kind of address, without
//! allocating: the core asks it for every datagram of a joined destination.
//!
//! A counting allocator in this test binary counts the allocations the
//! current thread makes.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use xray_proxy::outbound::{encode_socks5_udp_request, socks5_udp_request_header_len};
use xray_routing::{Network, Target, TargetAddr};

struct CountingAllocator;

thread_local! {
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = ALLOCATIONS.try_with(|count| count.set(count.get() + 1));
        // SAFETY: forwarded unchanged to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `alloc` above with this layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn allocations() -> usize {
    ALLOCATIONS.with(Cell::get)
}

fn targets() -> Vec<Target> {
    let udp = |addr, port| Target::new(addr, port, Network::Udp);
    vec![
        udp(TargetAddr::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))), 53),
        udp(TargetAddr::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)), 443),
        // IPv4-mapped IPv6 is sent as IPv4.
        udp(
            TargetAddr::Ip(IpAddr::V6(Ipv4Addr::new(192, 0, 2, 10).to_ipv6_mapped())),
            443,
        ),
        udp(TargetAddr::Domain("a".to_owned()), 1),
        udp(TargetAddr::Domain("dns.example".to_owned()), 53),
        udp(TargetAddr::Domain("d".repeat(255)), 53),
        // Refused targets: the same error as the encoder.
        udp(TargetAddr::Domain("d".repeat(256)), 53),
        udp(TargetAddr::Domain(String::new()), 53),
        udp(TargetAddr::Domain("bad name".to_owned()), 53),
        udp(TargetAddr::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)), 0),
    ]
}

#[test]
fn header_length_matches_the_encoder_for_every_address_kind() {
    for target in targets() {
        let encoded = encode_socks5_udp_request(&target, &[]).map(|header| header.len());
        assert_eq!(
            socks5_udp_request_header_len(&target),
            encoded,
            "{target:?}"
        );
    }
}

#[test]
fn header_length_does_not_allocate() {
    let targets = targets();
    let before = allocations();
    let mut total = 0;
    for target in &targets {
        total += socks5_udp_request_header_len(target).unwrap_or(0);
    }
    assert_eq!(allocations(), before, "header length allocated");
    assert_eq!(total, 10 + 22 + 10 + 8 + 18 + 262);
}
