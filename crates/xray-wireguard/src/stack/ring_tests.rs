//! A flow's send ring through the stack's own loop: when the flow is given
//! one, how far it grows, when it is replaced by a smaller one and when it
//! is given up, and that every byte reaches the far end in order across each
//! of those; and that the flow's pipes give their memory up with it.
//!
//! The stack is driven by hand, one turn of its loop at a time, against a
//! smoltcp interface on the far side of its packet channels, so a test reads
//! the ring a socket holds between any two turns. Its timer never comes due
//! here: a test says when the stack looks at what its flows hold.
use super::*;
use crate::bridge::{Bridge, PIPE_FULL, PIPE_SMALL};
use crate::client::COMMAND_QUEUE;
use crate::test_wire::Wire;
use smoltcp::wire::Ipv4Address;
use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::task::Waker;
use tokio::sync::Semaphore;

const LOCAL: Ipv4Address = Ipv4Address::new(10, 66, 0, 2);
const REMOTE: Ipv4Address = Ipv4Address::new(192, 0, 2, 10);
const PORT: u16 = 80;
const STEP: usize = TCP_SEND_RING_STEP;

/// The bytes `range` of the stream flow `flow` sends.
fn pattern(flow: u8, range: std::ops::Range<usize>) -> Vec<u8> {
    range.map(|at| (at % 251) as u8 ^ flow).collect()
}

struct Rig {
    stack: Stack<Bytes>,
    commands: mpsc::Sender<Command>,
    outgoing: mpsc::Receiver<Bytes>,
    incoming: mpsc::Sender<Bytes>,
    wake: Arc<Notify>,
    places: Arc<Semaphore>,
    flows: Vec<Arc<Flow>>,
    /// Whether the far end is given the stack's packets. While it is not
    /// they wait in `withheld`, and the stack hears nothing back.
    delivering: bool,
    withheld: VecDeque<Bytes>,
    wire: Wire,
    interface: Interface,
    sockets: SocketSet<'static>,
    /// The far end's sockets, in the order flows reach them.
    listeners: Vec<SocketHandle>,
    /// What each has read, and whether it has read the stream's end.
    received: Vec<Vec<u8>>,
    finished: Vec<bool>,
    /// What each has still to send.
    answers: Vec<VecDeque<u8>>,
    replies: VecDeque<Bytes>,
    /// Whether the next of the far end's packets that carries data is kept
    /// in `lost` and not given to the stack.
    losing: bool,
    lost: Option<Bytes>,
    started: Clock,
}

impl Rig {
    fn new(tcp_buffer: usize, listeners: usize) -> Self {
        let wake = Arc::new(Notify::new());
        let (out, outgoing) = mpsc::channel(IP_PACKET_QUEUE);
        let (incoming, input) = mpsc::channel(IP_PACKET_QUEUE);
        let (commands, requests) = mpsc::channel(COMMAND_QUEUE);
        let mut stack = Stack::<Bytes>::new(
            &[IpAddr::from(LOCAL)],
            1280,
            tcp_buffer,
            out,
            input,
            requests,
            wake.clone(),
        );
        stack.buffer_review_period = Duration::from_secs(3600);
        let mut wire = Wire::default();
        let mut interface = Interface::new(
            InterfaceConfig::new(HardwareAddress::Ip),
            &mut wire,
            Instant::ZERO,
        );
        interface.update_ip_addrs(|ips| ips.push(IpCidr::new(REMOTE.into(), 32)).unwrap());
        interface
            .routes_mut()
            .add_default_ipv4_route(REMOTE)
            .unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let listeners: Vec<_> = (0..listeners)
            .map(|_| {
                let mut socket = tcp::Socket::new(
                    tcp::SocketBuffer::new(vec![0; 256 * 1024]),
                    tcp::SocketBuffer::new(vec![0; 4 * 1024]),
                );
                socket.set_ack_delay(None);
                socket.listen(PORT).unwrap();
                sockets.add(socket)
            })
            .collect();
        Self {
            stack,
            commands,
            outgoing,
            incoming,
            wake,
            places: Arc::new(Semaphore::new(listeners.len())),
            flows: Vec::new(),
            delivering: true,
            withheld: VecDeque::new(),
            wire,
            interface,
            sockets,
            received: vec![Vec::new(); listeners.len()],
            finished: vec![false; listeners.len()],
            answers: vec![VecDeque::new(); listeners.len()],
            listeners,
            replies: VecDeque::new(),
            losing: false,
            lost: None,
            started: Clock::now(),
        }
    }

    /// One turn of the stack's loop and of the far end. Returns whether
    /// anything moved.
    fn step(&mut self) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        let mut moved = match self.stack.drive(&mut cx) {
            Poll::Ready(live) => {
                assert!(live, "the stack stopped");
                true
            }
            Poll::Pending => false,
        };
        while let Ok(packet) = self.outgoing.try_recv() {
            self.withheld.push_back(packet);
            moved = true;
        }
        if self.delivering {
            self.wire.rx.extend(self.withheld.drain(..));
        }
        let now = Instant::from_millis(self.started.elapsed().as_millis() as i64);
        loop {
            let polled =
                self.interface.poll(now, &mut self.wire, &mut self.sockets) != PollResult::None;
            let mut read = false;
            for (index, &handle) in self.listeners.iter().enumerate() {
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                while socket.can_recv() {
                    let received = &mut self.received[index];
                    read |= socket
                        .recv(|bytes| {
                            received.extend_from_slice(bytes);
                            (bytes.len(), !bytes.is_empty())
                        })
                        .unwrap();
                }
                let answer = &mut self.answers[index];
                if !answer.is_empty() && socket.can_send() {
                    let sent = socket.send_slice(answer.make_contiguous()).unwrap();
                    answer.drain(..sent);
                    read |= sent != 0;
                }
                if socket.state() == tcp::State::CloseWait {
                    self.finished[index] = true;
                    socket.close();
                    read = true;
                }
            }
            if !polled && !read {
                break;
            }
            moved = true;
        }
        self.replies.extend(self.wire.tx.drain(..));
        while let Some(packet) = self.replies.pop_front() {
            if self.losing && packet.len() > 200 {
                self.losing = false;
                self.lost = Some(packet);
                continue;
            }
            match self.incoming.try_send(packet) {
                Ok(()) => moved = true,
                Err(mpsc::error::TrySendError::Full(packet)) => {
                    self.replies.push_front(packet);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => panic!("the stack stopped"),
            }
        }
        moved
    }

    /// Turns until `done`, for ten seconds at most.
    fn until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let deadline = Clock::now() + Duration::from_secs(10);
        loop {
            let moved = self.step();
            if done(self) {
                return;
            }
            assert!(Clock::now() < deadline, "never came: {what}");
            if !moved {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    /// A turn on which the stack looks at what its flows hold, as it does
    /// when its timer is due.
    fn look(&mut self) {
        self.stack.buffer_review = Some(Clock::now());
        self.step();
    }

    /// Opens a flow to the far end's next socket: its index and the
    /// application's end of it.
    fn open(&mut self) -> (usize, Bridge) {
        let index = self.flows.len();
        let flow = Arc::new(Flow {
            id: index as u64 + 1,
            closed: AtomicBool::new(false),
            reset: AtomicBool::new(false),
            wake: self.wake.clone(),
        });
        self.flows.push(flow.clone());
        let (stream, bridge) = crate::bridge::bridge();
        let (reply, mut ready) = oneshot::channel();
        let command = Command::Tcp {
            local: IpAddr::from(LOCAL),
            remote: SocketAddr::new(IpAddr::from(REMOTE), PORT),
            bridge,
            reply,
            flow,
            permit: self.places.clone().try_acquire_owned().unwrap(),
        };
        assert!(self.commands.try_send(command).is_ok());
        let mut opened = None;
        self.until("the flow opens", |_| {
            opened = ready.try_recv().ok();
            opened.is_some()
        });
        opened.unwrap().expect("the far end listens");
        (index, stream)
    }

    /// Writes all of `data` as the application, turning while the flow
    /// takes no more.
    fn write(&mut self, app: &mut Bridge, data: &[u8]) {
        let written = self.offer(app, data);
        assert_eq!(written, data.len(), "the flow took every byte");
    }

    /// Writes as much of `data` as the flow takes: all of it, unless the
    /// flow stops taking bytes for a hundred turns.
    fn offer(&mut self, app: &mut Bridge, data: &[u8]) -> usize {
        let mut cx = Context::from_waker(Waker::noop());
        let mut written = 0;
        let mut refused = 0;
        while written < data.len() && refused < 100 {
            match Pin::new(&mut *app).poll_write(&mut cx, &data[written..]) {
                Poll::Ready(Ok(n)) => {
                    written += n;
                    refused = 0;
                }
                Poll::Ready(Err(error)) => panic!("the flow refused a write: {error}"),
                Poll::Pending => {
                    if !self.step() {
                        refused += 1;
                    }
                }
            }
        }
        written
    }

    /// Reads `count` bytes as the application.
    fn read(&mut self, app: &mut Bridge, count: usize) -> Vec<u8> {
        let mut cx = Context::from_waker(Waker::noop());
        let mut data = vec![0; count];
        let mut buf = ReadBuf::new(&mut data);
        self.until("the application has its bytes", |_| {
            assert!(!matches!(
                Pin::new(&mut *app).poll_read(&mut cx, &mut buf),
                Poll::Ready(Err(_))
            ));
            buf.remaining() == 0
        });
        data
    }

    /// Drops the application's end and waits for the stack to let the flow
    /// go.
    fn close(&mut self, index: usize, app: Bridge) {
        drop(app);
        self.flows[index].closed.store(true, Ordering::Release);
        self.until("the flow is gone", |rig| {
            !rig.stack.flows.contains_key(&(index as u64 + 1))
        });
    }

    /// The flow's socket and its own record, which agree on the ring.
    fn send_ring(&self, index: usize) -> usize {
        let Some(Entry::Tcp(flow)) = self.stack.flows.get(&(index as u64 + 1)) else {
            panic!("the flow is open");
        };
        let capacity = self
            .stack
            .sockets
            .get::<tcp::Socket>(flow.handle)
            .send_capacity();
        assert_eq!(
            flow.send_ring.as_ref().map_or(0, RingMemory::len),
            capacity,
            "the socket's ring is the one the flow keeps"
        );
        capacity
    }

    /// What the flow's pipes hold: from the stack to the application, and
    /// from the application to the stack.
    fn pipes(&self, index: usize) -> [usize; 2] {
        let Some(Entry::Tcp(flow)) = self.stack.flows.get(&(index as u64 + 1)) else {
            panic!("the flow is open");
        };
        flow.bridge.held()
    }

    /// Whether the flow's receive ring may hold pages, and whether it holds
    /// data beyond a gap.
    fn receive_ring(&self, index: usize) -> (bool, bool) {
        let Some(Entry::Tcp(flow)) = self.stack.flows.get(&(index as u64 + 1)) else {
            panic!("the flow is open");
        };
        let socket = self.stack.sockets.get::<tcp::Socket>(flow.handle);
        (flow.receive_ring_used, socket.has_out_of_order_data())
    }

    fn queued(&self, index: usize) -> usize {
        let Some(Entry::Tcp(flow)) = self.stack.flows.get(&(index as u64 + 1)) else {
            panic!("the flow is open");
        };
        self.stack
            .sockets
            .get::<tcp::Socket>(flow.handle)
            .send_queue()
    }
}

#[test]
fn an_open_flow_has_no_send_ring_until_it_sends_and_gives_it_up_when_quiet() {
    let mut rig = Rig::new(256 * 1024, 1);
    let (flow, mut app) = rig.open();
    rig.look();
    assert_eq!(rig.send_ring(flow), 0, "an idle flow holds no send ring");
    assert_eq!(rig.pipes(flow), [0, 0], "and nothing in its pipes");
    assert!(
        rig.stack.buffer_review.is_none(),
        "and the stack runs no timer for either"
    );

    rig.write(&mut app, &pattern(0, 0..700));
    rig.until("the far end has the request and has said so", |rig| {
        rig.received[0].len() == 700 && rig.queued(flow) == 0
    });
    assert_eq!(rig.send_ring(flow), STEP);
    assert_eq!(rig.pipes(flow), [0, PIPE_SMALL]);
    assert!(rig.stack.buffer_review.is_some());

    // The first look sees that bytes passed; the second, that none did.
    rig.look();
    assert_eq!(rig.send_ring(flow), STEP);
    assert_eq!(rig.pipes(flow), [0, PIPE_SMALL]);
    rig.look();
    assert_eq!(
        rig.send_ring(flow),
        0,
        "the ring of a quiet flow is given up"
    );
    assert_eq!(rig.pipes(flow), [0, 0], "and so is its pipe's memory");
    assert!(rig.stack.buffer_review.is_none());

    // The flow sends again as if it had never had a ring.
    rig.write(&mut app, &pattern(0, 700..90_000));
    rig.until("the far end has the rest and has said so", |rig| {
        rig.received[0].len() == 90_000 && rig.queued(flow) == 0
    });
    assert!(rig.received[0] == pattern(0, 0..90_000));
    assert!((STEP..=128 * 1024).contains(&rig.send_ring(flow)));
    assert_eq!(rig.pipes(flow), [0, PIPE_FULL]);
    rig.look();
    rig.look();
    assert_eq!((rig.send_ring(flow), rig.pipes(flow)), (0, [0, 0]));
}

#[test]
fn a_send_ring_grows_for_bytes_the_application_has_and_to_the_flow_s_share() {
    let mut rig = Rig::new(TCP_SEND_BUDGET, 2);
    let (first, mut first_app) = rig.open();
    let (second, mut second_app) = rig.open();
    // The far end hears nothing from here on, so nothing is acknowledged.
    rig.delivering = false;

    // A ring that is full for want of acknowledgements stays as it is while
    // the application has nothing more.
    rig.write(&mut first_app, &pattern(1, 0..STEP));
    rig.until("the ring is full", |rig| rig.queued(first) == STEP);
    assert_eq!(rig.send_ring(first), STEP);
    for _ in 0..50 {
        rig.step();
    }
    assert_eq!(rig.send_ring(first), STEP);
    // One byte more is what it grows for.
    rig.write(&mut first_app, &pattern(1, STEP..STEP + 1));
    rig.until("the byte is queued", |rig| rig.queued(first) == STEP + 1);
    assert_eq!(rig.send_ring(first), 2 * STEP);

    // Two flows that send share the stack's send budget: each ring grows to
    // its half, step by step, and no further however much is offered.
    let share = TCP_SEND_BUDGET / 2;
    let offered = TCP_SEND_BUDGET;
    let (first_data, second_data) = (pattern(1, 0..offered), pattern(2, 0..offered));
    let (mut first_sent, mut second_sent) = (STEP + 1, 0);
    let mut sizes = vec![rig.send_ring(second)];
    let mut cx = Context::from_waker(Waker::noop());
    let mut stalled = 0;
    // One turn of the stack after each write, so that no size is missed.
    while stalled < 100 {
        let mut moved = false;
        for (app, data, sent) in [
            (&mut first_app, &first_data, &mut first_sent),
            (&mut second_app, &second_data, &mut second_sent),
        ] {
            let end = (*sent + 8 * 1024).min(offered);
            if let Poll::Ready(written) = Pin::new(app).poll_write(&mut cx, &data[*sent..end]) {
                *sent += written.unwrap();
                moved |= *sent < offered;
            }
        }
        moved |= rig.step();
        if sizes.last() != Some(&rig.send_ring(second)) {
            sizes.push(rig.send_ring(second));
        }
        stalled = if moved { 0 } else { stalled + 1 };
    }
    let doubling: Vec<_> = std::iter::once(0)
        .chain(
            (0..)
                .map(|step| STEP << step)
                .take_while(|size| *size <= share),
        )
        .collect();
    assert_eq!(sizes, doubling);
    assert_eq!(sizes.last(), Some(&share));
    assert_eq!(rig.send_ring(first), share);
    assert_eq!((rig.queued(first), rig.queued(second)), (share, share));

    // Every byte the flows took arrives, in order, from rings that were
    // moved under them at every step.
    rig.delivering = true;
    rig.until("the far end has what both flows took", |rig| {
        rig.received[0].len() == first_sent && rig.received[1].len() == second_sent
    });
    assert!(rig.received[0] == first_data[..first_sent]);
    assert!(rig.received[1] == second_data[..second_sent]);
    assert!(first_sent >= share && second_sent >= share);
    drop((first_app, second_app));
}

#[test]
fn a_send_ring_larger_than_the_flow_still_needs_is_replaced_by_a_smaller_one() {
    let buffer = 256 * 1024;
    let mut rig = Rig::new(buffer, 1);
    let (flow, mut app) = rig.open();
    let data = pattern(3, 0..buffer + 64 * 1024);
    rig.delivering = false;
    let mut sent = rig.offer(&mut app, &data);
    assert_eq!(
        rig.send_ring(flow),
        buffer,
        "the ring is at the flow's limit"
    );
    assert_eq!(rig.queued(flow), buffer);
    rig.delivering = true;
    rig.write(&mut app, &data[sent..]);
    sent = data.len();
    rig.until("the far end has the bulk and has said so", |rig| {
        rig.received[0].len() == sent && rig.queued(flow) == 0
    });
    // This look still sees the bulk.
    rig.look();
    assert_eq!(rig.send_ring(flow), buffer);

    // The flow goes on sending a little, and the next look finds bytes of
    // it in the ring: the ring is marked for a smaller one, which it takes
    // once the peer has acknowledged them, not at a look that happens to
    // find it empty.
    let mut stream = data;
    let more = pattern(3, stream.len()..stream.len() + 300);
    rig.delivering = false;
    rig.write(&mut app, &more);
    stream.extend_from_slice(&more);
    rig.until("the bytes are queued", |rig| rig.queued(flow) == 300);
    rig.look();
    assert_eq!(rig.send_ring(flow), buffer);
    rig.delivering = true;
    rig.until("the ring is the smaller one", |rig| {
        rig.send_ring(flow) == STEP
    });
    // The smaller ring carries what follows.
    let more = pattern(3, stream.len()..stream.len() + 1500);
    rig.write(&mut app, &more);
    stream.extend_from_slice(&more);
    rig.until("the far end has the trickle and has said so", |rig| {
        rig.received[0].len() == stream.len() && rig.queued(flow) == 0
    });
    assert!(rig.received[0] == stream);

    rig.look();
    assert_eq!(rig.send_ring(flow), STEP);
    rig.look();
    assert_eq!(rig.send_ring(flow), 0);
}

#[test]
fn an_application_that_closes_is_seen_with_and_without_a_send_ring() {
    let mut rig = Rig::new(256 * 1024, 2);
    let mut cx = Context::from_waker(Waker::noop());

    // Closed before a byte was written: the flow never has a ring.
    let (silent, mut silent_app) = rig.open();
    assert!(Pin::new(&mut silent_app).poll_shutdown(&mut cx).is_ready());
    rig.until("the far end sees the end", |rig| rig.finished[0]);
    assert!(rig.received[0].is_empty());
    assert_eq!(rig.send_ring(silent), 0);

    // Closed right behind its bytes, which the stack reads together with
    // the end: they arrive first.
    let (brief, mut brief_app) = rig.open();
    rig.write(&mut brief_app, b"hello");
    assert!(Pin::new(&mut brief_app).poll_shutdown(&mut cx).is_ready());
    rig.until("the far end sees the bytes and the end", |rig| {
        rig.finished[1]
    });
    assert_eq!(rig.received[1], b"hello");
    // A flow that will send nothing more gives its ring up as soon as its
    // bytes are acknowledged, without a look.
    rig.until("the ring is gone", |rig| rig.send_ring(brief) == 0);
}

#[test]
fn ring_sizes_follow_the_queue() {
    assert_eq!(grown_send_ring(0, 1 << 20), STEP);
    assert_eq!(grown_send_ring(STEP, 1 << 20), 2 * STEP);
    assert_eq!(grown_send_ring(512 * 1024, 1 << 20), 1 << 20);
    // A limit that is no power of two is reached exactly.
    assert_eq!(grown_send_ring(256 * 1024, 352 * 1024), 352 * 1024);
    assert_eq!(grown_send_ring(128 * 1024, 200_000), 200_000);

    assert_eq!(fitting_send_ring(0), 0);
    assert_eq!(fitting_send_ring(1), STEP);
    assert_eq!(fitting_send_ring(STEP / 2), STEP);
    assert_eq!(fitting_send_ring(STEP / 2 + 1), 2 * STEP);
    assert_eq!(fitting_send_ring(100_000), 256 * 1024);
}

#[test]
fn a_flow_that_goes_with_its_rings_leaves_the_stack_nothing_to_look_at() {
    let mut rig = Rig::new(256 * 1024, 2);
    let (first, mut app) = rig.open();
    rig.write(&mut app, b"request");
    rig.answers[0].extend(b"answer");
    assert_eq!(rig.read(&mut app, 6), b"answer");
    // It goes while it has a send ring and memory in its pipes.
    assert_ne!(rig.send_ring(first), 0);
    assert!(rig.stack.buffer_review.is_some());
    rig.close(first, app);
    rig.look();
    assert!(rig.stack.buffer_review.is_none());

    // The next flow's rings are its own, and it reads its own bytes.
    let (second, mut app) = rig.open();
    assert_eq!(rig.send_ring(second), 0);
    rig.answers[1].extend(pattern(5, 0..3000));
    assert!(rig.read(&mut app, 3000) == pattern(5, 0..3000));
    rig.close(second, app);
    rig.look();
    assert!(rig.stack.buffer_review.is_none());
}

#[test]
fn a_quiet_flow_gives_the_pages_of_its_receive_ring_back_and_receives_again() {
    let mut rig = Rig::new(1024 * 1024, 1);
    let (flow, mut app) = rig.open();
    assert_eq!(rig.receive_ring(flow), (false, false));

    let mut read = 0;
    for _ in 0..2 {
        rig.answers[0].extend(pattern(3, read..read + 100_000));
        assert!(rig.read(&mut app, 100_000) == pattern(3, read..read + 100_000));
        read += 100_000;
        // The first look sees that data passed; the second, that none did.
        rig.look();
        assert!(rig.receive_ring(flow).0);
        assert!(rig.stack.buffer_review.is_some());
        rig.look();
        assert!(!rig.receive_ring(flow).0, "a quiet flow holds no pages");
        assert!(rig.stack.buffer_review.is_none());
    }
}

#[test]
fn a_receive_ring_keeps_its_pages_while_data_waits_in_it() {
    let mut rig = Rig::new(1024 * 1024, 1);
    let (flow, mut app) = rig.open();
    rig.answers[0].extend(pattern(4, 0..10_000));
    assert!(rig.read(&mut app, 10_000) == pattern(4, 0..10_000));

    // What the application does not read fills its pipe and then the ring.
    let waiting = 10_000..10_000 + PIPE_FULL + 30_000;
    rig.answers[0].extend(pattern(4, waiting.clone()));
    rig.until("data waits in the ring", |rig| rig.answers[0].is_empty());
    for _ in 0..50 {
        rig.step();
    }
    for _ in 0..3 {
        rig.look();
        assert!(rig.receive_ring(flow).0);
    }
    assert!(rig.read(&mut app, waiting.len()) == pattern(4, waiting.clone()));

    // Behind a gap the queue is empty, and the bytes are in the ring.
    rig.losing = true;
    let beyond = waiting.end..waiting.end + 3_000;
    rig.answers[0].extend(pattern(4, beyond.clone()));
    rig.until("a packet arrives beyond a gap", |rig| {
        rig.receive_ring(flow).1
    });
    for _ in 0..3 {
        rig.look();
        assert_eq!(rig.receive_ring(flow), (true, true));
    }
    let lost = rig.lost.take().expect("a packet was kept");
    rig.replies.push_front(lost);
    assert!(rig.read(&mut app, beyond.len()) == pattern(4, beyond));

    rig.look();
    rig.look();
    assert_eq!(rig.receive_ring(flow), (false, false));
}
