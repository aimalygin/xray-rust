//! Xray-core's `fakedns` client when it fakes some names only.
//!
//! Xray-core v26.11.9 keeps `fakedns` in `dns.servers` as a client like any
//! other: `sortClients` (`app/dns/dns.go:309-368`) puts it into a name's plan
//! by its `domains`, `skipFallback` and `finalQuery`, and `serialQuery`
//! (`app/dns/dns.go:405-425`) skips it for internal lookups and answers from
//! it for the DNS outbound's queries. This module builds that plan beside the
//! configured servers; it exists only for a config with such a `fakedns`.

use super::*;

/// Hands out the fake addresses of a `fakedns` client.
pub trait FakeAddressSource: Send + Sync {
    /// A fake IPv4 address for `domain` and the TTL to answer it with, or
    /// `None` when the pool has no address to give.
    fn fake_ipv4(&self, domain: &str) -> Option<(Ipv4Addr, Duration)>;

    /// Applies this client's filters. Stateful pools should override this
    /// method to check the candidate before committing or renewing a lease.
    fn fake_ipv4_for_policy(
        &self,
        domain: &str,
        policy: &FakeDnsPolicy,
    ) -> Result<(Ipv4Addr, Duration), FakeIpv4Error> {
        let answer = self.fake_ipv4(domain).ok_or(FakeIpv4Error::Unavailable)?;
        policy
            .accepts_fake_ipv4(answer.0)
            .then_some(answer)
            .ok_or(FakeIpv4Error::NoData)
    }
}

/// Why a fake client could not supply an IPv4 address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeIpv4Error {
    /// The client excludes this address. Continue with the next server.
    NoData,
    /// The pool cannot allocate an address. Fail closed.
    Unavailable,
}

/// One `fakedns` entry of `dns.servers`, with the fields Xray-core's client
/// reads (`app/dns/nameserver.go:169-229`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeDnsPolicy {
    pub domains: DomainMatcherSet,
    pub expected_ips: DnsIpFilter,
    pub unexpected_ips: DnsIpFilter,
    pub skip_fallback: bool,
    pub final_query: bool,
    pub query_strategy: DnsQueryStrategy,
    pub check_system_routes: bool,
}

impl FakeDnsPolicy {
    /// There is one synthetic IPv4 answer, so a preference always retains
    /// it. Each mandatory IP filter must accept the same address.
    pub fn accepts_fake_ipv4(&self, address: Ipv4Addr) -> bool {
        let ip = IpAddr::V4(address);
        (self.expected_ips.is_soft()
            || self.expected_ips.is_empty()
            || self.expected_ips.matches(ip))
            && (self.unexpected_ips.is_soft() || !self.unexpected_ips.matches(ip))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Entry {
    /// A configured server, by its index in [`CompiledNameServerPolicies`].
    Real(usize),
    /// A `fakedns` entry, by its index in [`FakeDnsSplit::fakes`].
    Fake(usize),
}

/// The order of `dns.servers` with its `fakedns` entries in place.
#[derive(Debug)]
pub struct FakeDnsSplit {
    order: Vec<Entry>,
    fakes: Vec<FakeDnsPolicy>,
}

impl FakeDnsSplit {
    /// `fakes` with their positions in `dns.servers` as written; the other
    /// positions hold the `real_count` configured servers in order.
    pub fn new(mut fakes: Vec<(usize, FakeDnsPolicy)>, real_count: usize) -> Self {
        fakes.sort_by_key(|(position, _)| *position);
        let mut order = Vec::with_capacity(real_count + fakes.len());
        let mut reals = 0..real_count;
        for (index, (position, _)) in fakes.iter().enumerate() {
            while order.len() < *position {
                let Some(real) = reals.next() else { break };
                order.push(Entry::Real(real));
            }
            order.push(Entry::Fake(index));
        }
        order.extend(reals.map(Entry::Real));
        Self {
            order,
            fakes: fakes.into_iter().map(|(_, policy)| policy).collect(),
        }
    }

    /// `domains`, `skipFallback` and `finalQuery` of an entry.
    fn traits<'a>(
        &'a self,
        real: &'a CompiledNameServerPolicies,
        entry: Entry,
    ) -> Option<(&'a DomainMatcherSet, bool, bool)> {
        match entry {
            Entry::Real(index) => real
                .get(index)
                .map(|policy| (&policy.domains, policy.skip_fallback, policy.final_query)),
            Entry::Fake(index) => self
                .fakes
                .get(index)
                .map(|policy| (&policy.domains, policy.skip_fallback, policy.final_query)),
        }
    }

    /// Xray-core's `sortClients` (`app/dns/dns.go:309-368`) over every entry.
    pub(super) fn select(
        &self,
        real: &CompiledNameServerPolicies,
        domain: &str,
        disable_fallback: bool,
        disable_fallback_if_match: bool,
    ) -> Vec<Entry> {
        let domain = domain.trim_end_matches('.');
        let mut selected = Vec::with_capacity(self.order.len());
        let mut used = SelectedPolicyTracker::new(self.order.len());
        let mut matched = false;
        for (index, &entry) in self.order.iter().enumerate() {
            let Some((domains, _, final_query)) = self.traits(real, entry) else {
                continue;
            };
            if !domains.matches(domain) {
                continue;
            }
            matched = true;
            used.insert(index);
            selected.push(entry);
            if final_query {
                return selected;
            }
        }
        if !(disable_fallback || disable_fallback_if_match && matched) {
            for (index, &entry) in self.order.iter().enumerate() {
                let Some((_, skip_fallback, final_query)) = self.traits(real, entry) else {
                    continue;
                };
                if used.contains(index) || skip_fallback {
                    continue;
                }
                used.insert(index);
                selected.push(entry);
                if final_query {
                    break;
                }
            }
        }
        if selected.is_empty() {
            selected.extend(self.order.first().copied());
        }
        selected
    }

    /// A later domain match can narrow a plain first FakeDNS client's A
    /// answers when the plan ends before falling back to that first client.
    pub fn has_conditional_ipv4(&self) -> bool {
        self.fakes.iter().any(|policy| {
            !policy.domains.is_empty()
                && (policy.query_strategy == DnsQueryStrategy::UseIpv6
                    || policy.check_system_routes
                    || !policy.expected_ips.is_empty() && !policy.expected_ips.is_soft()
                    || !policy.unexpected_ips.is_empty() && !policy.unexpected_ips.is_soft())
        })
    }

    /// For an imported plain first FakeDNS with no matching real clients,
    /// real servers can only follow that first client in fallback. Only the
    /// fake clients in this plan can supply an application's IPv4 address.
    pub fn every_name_ipv4_clients(
        &self,
        domain: &str,
        disable_fallback: bool,
        disable_fallback_if_match: bool,
    ) -> impl Iterator<Item = &FakeDnsPolicy> {
        self.select(
            &CompiledNameServerPolicies::default(),
            domain,
            disable_fallback,
            disable_fallback_if_match,
        )
        .into_iter()
        .filter_map(move |entry| match entry {
            Entry::Fake(index) => self.fakes.get(index),
            Entry::Real(_) => None,
        })
    }
}

/// A resolver over the configured servers that counts the `fakedns`
/// entries in each plan. Built for internal lookups it skips them, as
/// Xray-core's routing and dialing lookups do (`FakeEnable: false`);
/// built for answering applications it answers from them, as the DNS
/// outbound's lookups do (`proxy/dns/dns.go:319-331`, `FakeEnable: true`).
pub struct FakeSplitDnsResolver {
    inner: ConfiguredDnsResolver,
    split: Arc<FakeDnsSplit>,
    answering: Option<Answering>,
}

struct Answering {
    fakes: Arc<dyn FakeAddressSource>,
    /// Answers a name whose plan has no `fakedns`, which is then the plan of
    /// internal lookups too: the destination resolver with its cache.
    without_fake: Arc<dyn DnsResolver>,
}

impl FakeSplitDnsResolver {
    /// For internal lookups: no fake address ever.
    pub fn internal(inner: ConfiguredDnsResolver, split: Arc<FakeDnsSplit>) -> Self {
        Self {
            inner,
            split,
            answering: None,
        }
    }

    /// For answering applications' A and AAAA queries.
    pub fn answering(
        inner: ConfiguredDnsResolver,
        split: Arc<FakeDnsSplit>,
        fakes: Arc<dyn FakeAddressSource>,
        without_fake: Arc<dyn DnsResolver>,
    ) -> Self {
        Self {
            inner,
            split,
            answering: Some(Answering {
                fakes,
                without_fake,
            }),
        }
    }

    fn plan(&self) -> SplitPlan<'_> {
        SplitPlan {
            split: &self.split,
            answering: self.answering.as_ref(),
        }
    }
}

#[async_trait]
impl DnsResolver for FakeSplitDnsResolver {
    async fn resolve(&self, domain: &str, port: u16) -> Result<SocketAddr, TransportError> {
        self.resolve_all(domain, port)
            .await?
            .first_socket_addr(domain, port)
    }

    async fn resolve_all(&self, domain: &str, port: u16) -> Result<DnsLookup, TransportError> {
        self.resolve_all_with_strategy(domain, port, DnsQueryStrategy::UseIp)
            .await
    }

    async fn resolve_all_with_strategy(
        &self,
        domain: &str,
        port: u16,
        strategy: DnsQueryStrategy,
    ) -> Result<DnsLookup, TransportError> {
        self.inner
            .resolve_all_for_strategy(domain, port, strategy, &self.plan())
            .await
    }
}

struct SplitPlan<'a> {
    split: &'a FakeDnsSplit,
    answering: Option<&'a Answering>,
}

impl ServerPlan for SplitPlan<'_> {
    async fn query(
        &self,
        resolver: &ConfiguredDnsResolver,
        domain: &str,
        query_strategy: DnsQueryStrategy,
    ) -> ConfiguredServersResult {
        let plan = self.split.select(
            &resolver.name_servers,
            domain,
            resolver.disable_fallback,
            resolver.disable_fallback_if_match,
        );
        let Some(answering) = self.answering else {
            // Internal lookups skip `fakedns` (`app/dns/dns.go:408`); a plan
            // of nothing else is Xray-core's empty answer
            // (`mergeQueryErrors`, `app/dns/dns.go:381-383`).
            let real: Vec<usize> = plan
                .iter()
                .filter_map(|entry| match entry {
                    Entry::Real(index) => Some(*index),
                    Entry::Fake(_) => None,
                })
                .collect();
            if real.is_empty() {
                return ConfiguredServersResult::Negative(ConfiguredDnsNegative::NoData);
            }
            return resolver
                .query_configured_servers(domain, &real, query_strategy)
                .await;
        };
        if !plan.iter().any(|entry| matches!(entry, Entry::Fake(_))) {
            let lookup = answering
                .without_fake
                .resolve_all_with_strategy(domain, 0, query_strategy)
                .await;
            return servers_result_from_lookup(lookup);
        }

        // `serialQuery` (`app/dns/dns.go:405-425`): the real servers ahead of
        // a `fakedns` are asked first, and any failure of theirs moves on.
        let mut segment = Vec::new();
        let mut failure = None;
        for entry in plan {
            let index = match entry {
                Entry::Real(index) => {
                    segment.push(index);
                    continue;
                }
                Entry::Fake(index) => index,
            };
            if !segment.is_empty() {
                match resolver
                    .query_configured_servers(domain, &segment, query_strategy)
                    .await
                {
                    ConfiguredServersResult::Answer(answer) => {
                        return ConfiguredServersResult::Answer(answer)
                    }
                    other => failure = Some(other),
                }
                segment.clear();
            }
            let Some(policy) = self.split.fakes.get(index) else {
                continue;
            };
            // The client's own `queryStrategy` and routes
            // (`app/dns/nameserver.go:169-181`): a family it leaves out is an
            // empty answer, and the plan moves on.
            let Some(strategy) =
                query_strategy
                    .intersect(policy.query_strategy)
                    .and_then(|strategy| {
                        if policy.check_system_routes {
                            strategy.intersect(resolver.system_route_strategy()?)
                        } else {
                            Some(strategy)
                        }
                    })
            else {
                failure = Some(ConfiguredServersResult::Negative(
                    ConfiguredDnsNegative::NoData,
                ));
                continue;
            };
            // Fake addresses are IPv4 only: an AAAA query the plan would fake
            // is answered empty, never from a real server after it.
            if strategy == DnsQueryStrategy::UseIpv6 {
                return ConfiguredServersResult::Negative(ConfiguredDnsNegative::NoData);
            }
            match answering.fakes.fake_ipv4_for_policy(domain, policy) {
                Ok((address, ttl)) => {
                    return ConfiguredServersResult::Answer(ConfiguredDnsAddresses {
                        addresses: vec![IpAddr::V4(address)],
                        ttl,
                    });
                }
                Err(FakeIpv4Error::Unavailable) => return ConfiguredServersResult::Unavailable,
                Err(FakeIpv4Error::NoData) => {
                    failure = Some(ConfiguredServersResult::Negative(
                        ConfiguredDnsNegative::NoData,
                    ));
                }
            }
        }
        if !segment.is_empty() {
            return resolver
                .query_configured_servers(domain, &segment, query_strategy)
                .await;
        }
        failure.unwrap_or(ConfiguredServersResult::Negative(
            ConfiguredDnsNegative::NoData,
        ))
    }
}

fn servers_result_from_lookup(
    lookup: Result<DnsLookup, TransportError>,
) -> ConfiguredServersResult {
    match lookup {
        Ok(lookup) => ConfiguredServersResult::Answer(ConfiguredDnsAddresses {
            addresses: lookup.ips().collect(),
            ttl: lookup.ttl().unwrap_or(DNS_STATIC_HOST_TTL),
        }),
        Err(TransportError::DnsNameError(..)) => {
            ConfiguredServersResult::Negative(ConfiguredDnsNegative::NameError)
        }
        Err(TransportError::DnsNoData(..) | TransportError::NoResolvedAddress(..)) => {
            ConfiguredServersResult::Negative(ConfiguredDnsNegative::NoData)
        }
        Err(TransportError::DnsRcode(_, _, rcode)) => {
            ConfiguredServersResult::Negative(ConfiguredDnsNegative::Rcode(rcode))
        }
        Err(_) => ConfiguredServersResult::Unavailable,
    }
}
