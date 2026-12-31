//! A client whose path goes away and comes back, or is replaced.
//!
//! `Connection::local_address_changed` after an outage: what is unacknowledged
//! by then was lost with the old path, and the backoff it earned says nothing
//! about the new one.

use super::util::*;
use super::*;

const LATENCY: Duration = Duration::from_millis(10);

/// An established pair whose path takes [`LATENCY`] each way.
fn slow_pair(idle_timeout: Option<Duration>) -> (Pair, ConnectionHandle, ConnectionHandle) {
    let transport = || {
        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(idle_timeout.map(|timeout| timeout.try_into().unwrap()));
        Arc::new(transport)
    };
    let mut pair = Pair::new(
        Default::default(),
        ServerConfig {
            transport: transport(),
            ..server_config()
        },
    );
    pair.latency = LATENCY;
    let mut client = client_config();
    client.transport_config(transport());
    let (client_ch, server_ch) = pair.connect_with(client);
    pair.drive();
    (pair, client_ch, server_ch)
}

/// Runs the client until `end` while nothing it sends arrives.
fn lose_everything_until(pair: &mut Pair, end: Instant) {
    loop {
        pair.drive_client();
        pair.server.inbound.clear();
        match pair.client.next_wakeup() {
            Some(wakeup) if wakeup < end => pair.time = pair.time.max(wakeup),
            _ => break,
        }
    }
    pair.time = end;
}

/// A new address for the client, as a rebind of its endpoint gives it.
fn move_client(pair: &mut Pair, client_ch: ConnectionHandle) {
    pair.client.addr = SocketAddr::new(
        Ipv4Addr::LOCALHOST.into(),
        CLIENT_PORTS.lock().unwrap().next().unwrap(),
    );
    pair.client_conn_mut(client_ch).local_address_changed();
}

/// The path is often not up yet when the host reports the new network, so the
/// first packet from the new address is lost too. The next one must follow
/// after an unbacked-off probe timeout: after 15 s without an ACK the timeout
/// had grown to seconds, and the connection sat out all of it on a path that
/// had long been carrying data.
#[test]
fn a_new_local_address_starts_the_probe_backoff_over() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = slow_pair(None);
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    pair.client_send(client_ch, stream)
        .write(b"during the outage")
        .unwrap();
    let change = pair.time + Duration::from_secs(15);
    lose_everything_until(&mut pair, change);

    move_client(&mut pair, client_ch);
    pair.drive_client();
    assert!(!pair.server.inbound.is_empty(), "a probe leaves at once");
    let up = change + Duration::from_millis(100);
    lose_everything_until(&mut pair, up);

    while pair.server_streams(server_ch).accept(Dir::Uni).is_none() {
        assert!(pair.step(), "the connection went idle with its data lost");
        assert!(
            pair.time < up + Duration::from_millis(300),
            "nothing arrived {:?} after the path was up",
            pair.time - up
        );
    }
}

/// What was in flight when the old path went away still fills the congestion
/// window, so only a loss probe can tell the peer of the new address: a plain
/// PING waited for the window like any other packet, and the peer heard of the
/// client no sooner than the backed-off probe timeout.
#[test]
fn a_new_local_address_is_announced_past_a_full_congestion_window() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = slow_pair(None);
    let stream = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let data = [42; 4096];
    while pair.client_send(client_ch, stream).write(&data).is_ok() {
        pair.drive_client();
        pair.server.inbound.clear();
        pair.time += Duration::from_millis(1);
    }
    let change = pair.time + Duration::from_secs(15);
    lose_everything_until(&mut pair, change);
    pair.drive_client();
    assert!(pair.server.inbound.is_empty(), "the window is full");

    move_client(&mut pair, client_ch);
    pair.drive_client();
    assert!(
        !pair.server.inbound.is_empty(),
        "the peer is told of the new address at once"
    );
    pair.drive_server();
    pair.time += LATENCY;
    pair.drive_server();
    assert_eq!(
        pair.server_conn_mut(server_ch).remote_address(),
        pair.client.addr
    );
}

/// What is sent into an outage keeps the client's connection for another idle
/// timeout, but not the server's, which hears nothing of it. The statistics
/// tell the two apart.
#[test]
fn the_peers_idle_deadline_counts_from_the_last_packet_received() {
    let _guard = subscribe();
    let idle = Duration::from_secs(30);
    let (mut pair, client_ch, server_ch) = slow_pair(Some(idle));
    let deadline = |pair: &mut Pair| {
        let stats = pair.client_conn_mut(client_ch).stats();
        stats.peer_idle_deadline.unwrap()
    };
    pair.client_conn_mut(client_ch).ping();
    pair.drive();
    let answered = pair.time;
    assert_eq!(deadline(&mut pair), answered + idle);

    // The outage: a request after twenty seconds, sent again and again.
    pair.time = answered + Duration::from_secs(20);
    pair.client_conn_mut(client_ch).ping();
    lose_everything_until(&mut pair, answered + idle + Duration::from_secs(5));
    assert_eq!(deadline(&mut pair), answered + idle);
    assert!(!pair.client_conn_mut(client_ch).is_closed());
    pair.server.drive(pair.time, pair.client.addr);
    assert!(pair.server_conn_mut(server_ch).is_closed());

    let (mut pair, client_ch, _) = slow_pair(None);
    let stats = pair.client_conn_mut(client_ch).stats();
    assert_eq!(stats.peer_idle_deadline, None);
}
