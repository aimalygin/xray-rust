//! A `fakedns` that fakes some names only: its plan, mirroring Xray-core
//! v26.11.9's `sortClients` (`app/dns/dns.go:309-368`), and its answers,
//! mirroring `serialQuery` (`app/dns/dns.go:405-425`) and the client's
//! `QueryIP` (`app/dns/nameserver.go:169-229`).

use super::*;
use crate::dns::fake_split::Entry;
use crate::dns::{FakeAddressSource, FakeDnsPolicy, FakeDnsSplit, FakeSplitDnsResolver};

const FAKE: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const REAL: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

fn fake(domains: Option<&str>) -> FakeDnsPolicy {
    FakeDnsPolicy {
        domains: domains.map(suffix_set).unwrap_or_default(),
        expected_ips: DnsIpFilter::default(),
        unexpected_ips: DnsIpFilter::default(),
        skip_fallback: false,
        final_query: false,
        query_strategy: DnsQueryStrategy::UseIp,
        check_system_routes: false,
    }
}

/// A configured server `192.0.2.<octet>`, matching `domains` when given.
fn real(octet: u8, domains: Option<&str>) -> NameServerPolicy {
    let mut policy = policy(octet);
    policy.domains = domains.map(suffix_set).unwrap_or_default();
    policy
}

/// One `dns.servers` entry, in order.
enum Server {
    Real(NameServerPolicy),
    Fake(FakeDnsPolicy),
}

fn split(servers: Vec<Server>) -> (Vec<NameServerPolicy>, FakeDnsSplit) {
    let mut reals = Vec::new();
    let mut fakes = Vec::new();
    for (position, server) in servers.into_iter().enumerate() {
        match server {
            Server::Real(policy) => reals.push(policy),
            Server::Fake(policy) => fakes.push((position, policy)),
        }
    }
    let count = reals.len();
    (reals, FakeDnsSplit::new(fakes, count))
}

/// The plan as `R<octet>` and `F<index>`.
fn plan(servers: Vec<Server>, domain: &str, disable: bool, disable_if_match: bool) -> Vec<String> {
    let (reals, split) = split(servers);
    let octets: Vec<u8> = reals
        .iter()
        .map(|policy| match policy.server {
            NameServer::Socket(address) => match address.ip() {
                IpAddr::V4(ip) => ip.octets()[3],
                IpAddr::V6(_) => unreachable!(),
            },
            NameServer::Domain { .. } => unreachable!(),
        })
        .collect();
    let compiled = CompiledNameServerPolicies::new(reals);
    split
        .select(&compiled, domain, disable, disable_if_match)
        .into_iter()
        .map(|entry| match entry {
            Entry::Real(index) => format!("R{}", octets[index]),
            Entry::Fake(index) => format!("F{index}"),
        })
        .collect()
}

/// Name, servers, domain, `disableFallback`, `disableFallbackIfMatch`, plan.
type PlanCase = (
    &'static str,
    Vec<Server>,
    &'static str,
    bool,
    bool,
    &'static [&'static str],
);

/// Name, servers, script, `disableFallback`, domain, answer, servers asked.
type AnswerCase = (
    &'static str,
    Vec<Server>,
    Vec<(u8, Scripted)>,
    bool,
    &'static str,
    Result<Vec<IpAddr>, ()>,
    &'static [u8],
);

#[test]
fn the_plan_places_fakedns_as_sort_clients_does() {
    use Server::{Fake as F, Real as R};
    let skip = |mut policy: FakeDnsPolicy| {
        policy.skip_fallback = true;
        policy
    };
    let final_fake = |mut policy: FakeDnsPolicy| {
        policy.final_query = true;
        policy
    };
    let final_real = |mut policy: NameServerPolicy| {
        policy.final_query = true;
        policy
    };
    let skip_real = |mut policy: NameServerPolicy| {
        policy.skip_fallback = true;
        policy
    };
    #[rustfmt::skip]
    let cases: Vec<PlanCase> = vec![
        // Matched domains first, in server order (dns.go:318-339).
        ("matched fakedns first", vec![F(fake(Some("fake.test"))), R(real(1, None)), R(real(2, None))], "a.fake.test", false, false, &["F0", "R1", "R2"]),
        // Fallback walks every entry without skipFallback (dns.go:341-355),
        // fakedns included.
        ("fakedns in fallback", vec![F(fake(Some("fake.test"))), R(real(1, None))], "other.test", false, false, &["F0", "R1"]),
        ("fakedns behind a real server", vec![R(real(1, None)), F(fake(None)), R(real(2, None))], "other.test", false, false, &["R1", "F0", "R2"]),
        ("skipFallback leaves it out", vec![F(skip(fake(Some("fake.test")))), R(real(1, None))], "other.test", false, false, &["R1"]),
        ("skipFallback still matches", vec![F(skip(fake(Some("fake.test")))), R(real(1, None))], "a.fake.test", false, false, &["F0", "R1"]),
        ("a real match comes first", vec![F(fake(Some("fake.test"))), R(real(1, Some("real.test"))), R(real(2, None))], "a.real.test", false, false, &["R1", "F0", "R2"]),
        ("both match, server order", vec![R(real(1, Some("both.test"))), F(fake(Some("both.test")))], "a.both.test", false, false, &["R1", "F0"]),
        // finalQuery ends the plan (dns.go:334-337, 350-353).
        ("finalQuery on matched fakedns", vec![R(real(1, Some("x.test"))), F(final_fake(fake(Some("fake.test")))), R(real(2, None))], "a.fake.test", false, false, &["F0"]),
        ("finalQuery on a real server ahead", vec![R(final_real(real(1, None))), F(fake(None))], "other.test", false, false, &["R1"]),
        // disableFallback: no fallback; an empty plan takes client 0
        // (dns.go:341, 360-366).
        ("disableFallback, matched", vec![R(real(1, None)), F(fake(Some("fake.test")))], "a.fake.test", true, false, &["F0"]),
        ("disableFallback, client 0 is fakedns", vec![F(fake(Some("fake.test"))), R(real(1, None))], "other.test", true, false, &["F0"]),
        ("disableFallback, client 0 is real", vec![R(real(1, None)), F(fake(Some("fake.test")))], "other.test", true, false, &["R1"]),
        // disableFallbackIfMatch (dns.go:341).
        ("disableFallbackIfMatch, matched", vec![R(real(1, Some("real.test"))), F(fake(None))], "a.real.test", false, true, &["R1"]),
        ("disableFallbackIfMatch, unmatched", vec![R(real(1, Some("real.test"))), F(fake(None))], "other.test", false, true, &["R1", "F0"]),
        ("every entry skipped, client 0", vec![F(skip(fake(Some("fake.test")))), R(skip_real(real(1, None)))], "other.test", false, false, &["F0"]),
        ("several fakedns entries", vec![F(fake(Some("one.test"))), R(real(1, None)), F(fake(Some("two.test")))], "a.two.test", false, false, &["F1", "F0", "R1"]),
    ];
    for (name, servers, domain, disable, disable_if_match, expected) in cases {
        assert_eq!(
            plan(servers, domain, disable, disable_if_match),
            expected,
            "{name}"
        );
    }
}

/// Hands out [`FAKE`] and counts how often.
#[derive(Default)]
struct CountingFakes(AtomicUsize);

impl FakeAddressSource for CountingFakes {
    fn fake_ipv4(&self, _domain: &str) -> Option<(Ipv4Addr, Duration)> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Some((FAKE, Duration::from_secs(60)))
    }
}

struct Fixture {
    answering: FakeSplitDnsResolver,
    internal: Arc<FakeSplitDnsResolver>,
    transport: Arc<ScriptedServersTransport>,
    fakes: Arc<CountingFakes>,
}

fn fixture(
    servers: Vec<Server>,
    script: &[(u8, Scripted)],
    disable: bool,
    disable_if_match: bool,
) -> Fixture {
    let transport = Arc::new(ScriptedServersTransport {
        script: script.iter().copied().collect(),
        barrier: None,
        asked: Mutex::new(Vec::new()),
        in_flight: Default::default(),
        peak: Default::default(),
    });
    let (reals, split) = split(servers);
    let compiled = Arc::new(CompiledNameServerPolicies::new(reals));
    let split = Arc::new(split);
    let resolver = || {
        ConfiguredDnsResolver::new(
            DomainHostIndex::default(),
            Vec::new(),
            Arc::new(RejectingResolver),
        )
        .with_name_server_policy_set(Arc::clone(&compiled))
        .with_name_server_fallback_policy(disable, disable_if_match)
        .with_query_transport(transport.clone())
    };
    let internal = Arc::new(FakeSplitDnsResolver::internal(
        resolver(),
        Arc::clone(&split),
    ));
    let fakes = Arc::new(CountingFakes::default());
    let answering =
        FakeSplitDnsResolver::answering(resolver(), split, fakes.clone(), internal.clone());
    Fixture {
        answering,
        internal,
        transport,
        fakes,
    }
}

async fn a(resolver: &dyn DnsResolver, domain: &str) -> Result<Vec<IpAddr>, TransportError> {
    resolver
        .resolve_all_with_strategy(domain, 53, DnsQueryStrategy::UseIpv4)
        .await
        .map(|lookup| lookup.ips().collect())
}

const NOW: Duration = Duration::ZERO;

#[tokio::test]
async fn answers_follow_serial_query_and_internal_lookups_never_fake() {
    use Server::{Fake as F, Real as R};
    let expect_ips = |cidr: &str| {
        let mut policy = fake(Some("fake.test"));
        policy.expected_ips = hard_dns_ip_filter(&[dns_ip_cidr(cidr, 15)]);
        policy
    };
    let ipv6_only = {
        let mut policy = fake(Some("fake.test"));
        policy.query_strategy = DnsQueryStrategy::UseIpv6;
        policy
    };
    let skipped = {
        let mut policy = fake(Some("fake.test"));
        policy.skip_fallback = true;
        policy
    };
    let fake_answer = Ok(vec![IpAddr::V4(FAKE)]);
    let real_answer = Ok(vec![IpAddr::V4(REAL)]);
    #[rustfmt::skip]
    let cases: Vec<AnswerCase> = vec![
        ("fakedns first", vec![F(fake(Some("fake.test"))), R(real(1, None))],
            vec![(1, Scripted::Address(NOW, REAL))], false, "a.fake.test", fake_answer.clone(), &[]),
        ("a real server ahead answers", vec![R(real(1, None)), F(fake(None))],
            vec![(1, Scripted::Address(NOW, REAL))], false, "other.test", real_answer.clone(), &[1]),
        // Any failure of the servers ahead moves on (dns.go:411-423).
        ("ahead: NXDOMAIN", vec![R(real(1, None)), F(fake(None))],
            vec![(1, Scripted::Rcode(NOW, 3))], false, "other.test", fake_answer.clone(), &[1]),
        ("ahead: empty answer", vec![R(real(1, None)), F(fake(None))],
            vec![(1, Scripted::Rcode(NOW, 0))], false, "other.test", fake_answer.clone(), &[1]),
        ("ahead: no response", vec![R(real(1, None)), F(fake(None))],
            vec![(1, Scripted::Error(NOW))], false, "other.test", fake_answer.clone(), &[1]),
        // Servers after a fakedns that answered are never asked.
        ("behind fakedns", vec![R(real(1, None)), F(fake(None)), R(real(2, None))],
            vec![(1, Scripted::Error(NOW)), (2, Scripted::Address(NOW, REAL))], false, "other.test", fake_answer.clone(), &[1]),
        // expectIPs filters the fake answer too (nameserver.go:196-202).
        ("expectIPs keeps the fake", vec![F(expect_ips("198.18.0.0")), R(real(1, None))],
            vec![(1, Scripted::Address(NOW, REAL))], false, "a.fake.test", fake_answer.clone(), &[]),
        ("expectIPs drops the fake", vec![F(expect_ips("10.0.0.0")), R(real(1, None))],
            vec![(1, Scripted::Address(NOW, REAL))], false, "a.fake.test", real_answer.clone(), &[1]),
        // The client's queryStrategy leaves A out (nameserver.go:170-181).
        ("queryStrategy UseIPv6", vec![F(ipv6_only), R(real(1, None))],
            vec![(1, Scripted::Address(NOW, REAL))], false, "a.fake.test", real_answer.clone(), &[1]),
        ("no fakedns in the plan", vec![F(skipped), R(real(1, None))],
            vec![(1, Scripted::Address(NOW, REAL))], false, "other.test", real_answer.clone(), &[1]),
        // A plan of fakedns alone: the answer is fake, internal lookups fail.
        ("disableFallback, fakedns alone", vec![R(real(1, None)), F(fake(Some("fake.test")))],
            vec![(1, Scripted::Address(NOW, REAL))], true, "a.fake.test", fake_answer.clone(), &[]),
    ];
    for (name, servers, script, disable, domain, expected, asked) in cases {
        let fixture = fixture(servers, &script, disable, false);
        let answer = a(&fixture.answering, domain).await;
        assert_eq!(answer.map_err(|_| ()), expected, "{name}: answer");
        assert_eq!(
            *fixture.transport.asked.lock().unwrap(),
            asked,
            "{name}: asked"
        );
        let internal = a(fixture.internal.as_ref(), domain).await;
        assert!(
            internal
                .as_ref()
                .map_or(true, |ips| !ips.contains(&IpAddr::V4(FAKE))),
            "{name}: internal lookup got {internal:?}"
        );
    }
}

#[tokio::test]
async fn an_internal_lookup_skips_fakedns_but_keeps_its_plan() {
    use Server::{Fake as F, Real as R};
    // disableFallback with fakedns as the only match: Xray-core's plan is
    // fakedns alone, which internal lookups skip, so they fail rather than
    // fall to client 0 (dns.go:341, 360-366, 408).
    let fixture = fixture(
        vec![R(real(1, None)), F(fake(Some("fake.test")))],
        &[(1, Scripted::Address(NOW, REAL))],
        true,
        false,
    );
    assert!(a(fixture.internal.as_ref(), "a.fake.test").await.is_err());
    assert!(fixture.transport.asked.lock().unwrap().is_empty());
    assert_eq!(
        a(fixture.internal.as_ref(), "other.test").await.unwrap(),
        [IpAddr::V4(REAL)]
    );
    assert_eq!(fixture.fakes.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_aaaa_query_the_plan_would_fake_is_answered_empty() {
    use Server::{Fake as F, Real as R};
    let fixture = fixture(
        vec![F(fake(Some("fake.test"))), R(real(1, None))],
        &[(1, Scripted::Address(NOW, REAL))],
        false,
        false,
    );
    let answer = fixture
        .answering
        .resolve_all_with_strategy("a.fake.test", 53, DnsQueryStrategy::UseIpv6)
        .await;
    assert!(
        matches!(answer, Err(TransportError::DnsNoData(..))),
        "{answer:?}"
    );
    assert!(fixture.transport.asked.lock().unwrap().is_empty());
    assert_eq!(fixture.fakes.0.load(Ordering::SeqCst), 0);
}
