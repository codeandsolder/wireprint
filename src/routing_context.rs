use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use hickory_resolver::{TokioResolver, lookup::Lookup, proto::rr::RecordType};
use ipnet::IpNet;
use moka::{Expiry, sync::Cache};
use tokio::time::Instant as TokioInstant;

use crate::dns::bounded_dns_lookup;
use crate::model::{
    Observation, RoutingContext, RoutingContextSnapshot, observation_routing_address,
};
use crate::probe_common::unix_ms;

pub const ROUTING_CONTEXT_VERSION: &str = "builtin-routing-context-v2";
const CYMRU_SOURCE: &str = "team-cymru-ip-to-asn";
const CYMRU_V4_ZONE: &str = "origin.asn.cymru.com";
const CYMRU_V6_ZONE: &str = "origin6.asn.cymru.com";
const CYMRU_ASN_ZONE: &str = "asn.cymru.com";

#[derive(Clone)]
pub struct RoutingContextCollector {
    resolver: Option<Arc<TokioResolver>>,
    init_error: Option<Arc<str>>,
    cache: Cache<IpAddr, Expiring<RoutingContextSnapshot>>,
    as_name_cache: Cache<u32, Expiring<Option<String>>>,
}

#[derive(Clone)]
struct Expiring<T> {
    value: T,
    valid_until: Instant,
}

struct DnsExpiry;

impl<K, T> Expiry<K, Expiring<T>> for DnsExpiry {
    fn expire_after_create(
        &self,
        _key: &K,
        value: &Expiring<T>,
        created_at: Instant,
    ) -> Option<Duration> {
        Some(value.valid_until.saturating_duration_since(created_at))
    }

    fn expire_after_update(
        &self,
        _key: &K,
        value: &Expiring<T>,
        updated_at: Instant,
        _duration_until_expiry: Option<Duration>,
    ) -> Option<Duration> {
        Some(value.valid_until.saturating_duration_since(updated_at))
    }
}

fn dns_cache<K: std::hash::Hash + Eq + Send + Sync + 'static, T: Clone + Send + Sync + 'static>(
    capacity: u64,
) -> Cache<K, Expiring<T>> {
    Cache::builder()
        .max_capacity(capacity)
        .expire_after(DnsExpiry)
        .build()
}

impl fmt::Debug for RoutingContextCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoutingContextCollector")
            .finish_non_exhaustive()
    }
}

impl Default for RoutingContextCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl RoutingContextCollector {
    #[must_use = "the constructed collector is needed to perform lookups"]
    pub fn new() -> Self {
        let built =
            TokioResolver::builder_tokio().and_then(hickory_resolver::ResolverBuilder::build);
        let (resolver, init_error) = match built {
            Ok(resolver) => (Some(Arc::new(resolver)), None),
            Err(error) => (None, Some(Arc::from(error.to_string()))),
        };
        let capacity = resolver
            .as_ref()
            .map_or(0, |resolver| resolver.options().cache_size);
        Self {
            resolver,
            init_error,
            cache: dns_cache(capacity),
            as_name_cache: dns_cache(capacity),
        }
    }

    /// Collect BGP prefix/origin-AS context for one concrete IP address.
    ///
    /// A snapshot is returned even on lookup failure so a routing-context
    /// enrichment outage cannot turn the target probe itself into a failure.
    /// The optional absolute deadline bounds the total network enrichment
    /// budget, retaining origin evidence if ASN-name lookups run out of time.
    pub async fn collect(
        &self,
        address: IpAddr,
        deadline: Option<TokioInstant>,
    ) -> RoutingContextSnapshot {
        if let Some(cached) = self.cache.get(&address) {
            let mut snapshot = cached.value;
            snapshot.lookup_reused = true;
            return snapshot;
        }

        let observed_unix_ms = unix_ms();
        match self
            .collect_uncached(address, observed_unix_ms, deadline)
            .await
        {
            Ok(snapshot) => {
                // Incomplete lookups must be retried, not cached as successful.
                if snapshot.value.error.is_none() {
                    self.cache.insert(address, snapshot.clone());
                }
                snapshot.value
            }
            Err(error) => RoutingContextSnapshot {
                classifier: ROUTING_CONTEXT_VERSION.into(),
                source: CYMRU_SOURCE.into(),
                resource: address.to_string(),
                observed_unix_ms,
                lookup_reused: false,
                contexts: Vec::new(),
                error: Some(format!("{error:#}")),
            },
        }
    }

    async fn collect_uncached(
        &self,
        address: IpAddr,
        observed_unix_ms: u128,
        deadline: Option<TokioInstant>,
    ) -> Result<Expiring<RoutingContextSnapshot>> {
        let query_name = origin_query_name(address);
        let lookup = self.lookup(&query_name, deadline).await?;

        let mut valid_until = lookup.valid_until();
        let mut partial_errors = Vec::new();
        // Keep valid siblings even when a TXT record is malformed or unrelated.
        // A prefix can have multiple origins: retain each distinct (prefix, ASN).
        let mut unique = BTreeMap::<(IpNet, u32), OriginRecord>::new();
        for record in lookup.answers() {
            if let hickory_resolver::proto::rr::RData::TXT(txt) = &record.data {
                let raw = txt_to_string(txt);
                match parse_origin_record(address, &raw) {
                    Ok(origins) => {
                        for origin in origins {
                            let _ = unique.entry((origin.prefix, origin.asn)).or_insert(origin);
                        }
                    }
                    Err(error) => {
                        partial_errors.push(format!("parse origin TXT {raw:?}: {error:#}"));
                    }
                }
            }
        }
        if unique.is_empty() {
            bail!(
                "Team Cymru origin lookup returned no valid TXT records for {address}: {}",
                partial_errors.join("; ")
            );
        }

        let mut contexts = Vec::with_capacity(unique.len());
        for ((_prefix, asn), origin) in unique {
            let as_name = match self.as_name(asn, deadline).await {
                Ok(name) => {
                    valid_until = valid_until.min(name.valid_until);
                    name.value
                }
                Err(error) => {
                    partial_errors.push(format!("AS{asn}: {error:#}"));
                    None
                }
            };
            let mut evidence = vec![
                format!("team-cymru-origin-query:{query_name}"),
                format!("team-cymru-origin-asn:AS{asn}"),
                format!("team-cymru-bgp-prefix:{}", origin.prefix),
            ];
            if let Some(country) = origin.country {
                evidence.push(format!("team-cymru-prefix-country:{country}"));
            }
            if let Some(registry) = origin.registry {
                evidence.push(format!("team-cymru-prefix-registry:{registry}"));
            }
            if let Some(allocated) = origin.allocated {
                evidence.push(format!("team-cymru-prefix-allocated:{allocated}"));
            }
            if as_name.is_some() {
                evidence.push("team-cymru-asn-name".into());
            }
            contexts.push(RoutingContext {
                prefix: Some(origin.prefix.to_string()),
                asn: Some(asn),
                as_name,
                evidence,
            });
        }

        Ok(Expiring {
            valid_until,
            value: RoutingContextSnapshot {
                classifier: ROUTING_CONTEXT_VERSION.into(),
                source: CYMRU_SOURCE.into(),
                resource: address.to_string(),
                observed_unix_ms,
                lookup_reused: false,
                contexts,
                error: (!partial_errors.is_empty()).then(|| partial_errors.join("; ")),
            },
        })
    }

    async fn lookup(&self, query: &str, deadline: Option<TokioInstant>) -> Result<Lookup> {
        let resolver = self.resolver.as_ref().with_context(|| {
            format!(
                "Team Cymru resolver unavailable: {}",
                self.init_error
                    .as_deref()
                    .unwrap_or("unknown resolver init error")
            )
        })?;
        // These are service-owned fully qualified names, not search suffix candidates.
        let name = format!("{query}.");
        bounded_dns_lookup(resolver, &name, RecordType::TXT, deadline)
            .await
            .map_err(anyhow::Error::msg)
            .with_context(|| format!("Team Cymru lookup {query}"))
    }

    async fn as_name(
        &self,
        asn: u32,
        deadline: Option<TokioInstant>,
    ) -> Result<Expiring<Option<String>>> {
        if let Some(cached) = self.as_name_cache.get(&asn) {
            return Ok(cached);
        }

        let query_name = format!("AS{asn}.{CYMRU_ASN_ZONE}");
        let lookup = self.lookup(&query_name, deadline).await?;
        let mut errors = Vec::new();
        for record in lookup.answers() {
            if let hickory_resolver::proto::rr::RData::TXT(txt) = &record.data {
                let raw = txt_to_string(txt);
                match parse_asn_record(&raw) {
                    Ok(Some(parsed)) if parsed.asn == asn => {
                        let name = Expiring {
                            value: parsed.name,
                            valid_until: lookup.valid_until(),
                        };
                        self.as_name_cache.insert(asn, name.clone());
                        return Ok(name);
                    }
                    Ok(_) => {}
                    Err(error) => errors.push(error.to_string()),
                }
            }
        }
        bail!(
            "no matching Team Cymru name record for AS{asn}: {}",
            errors.join("; ")
        )
    }
}

pub async fn enrich_observation(
    observation: &mut Observation,
    collector: &RoutingContextCollector,
    deadline: Option<TokioInstant>,
) {
    let Some(address) = observation_routing_address(observation) else {
        return;
    };
    observation.routing_context_snapshot = Some(collector.collect(address, deadline).await);
}

fn origin_query_name(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => ipv4_origin_query(address),
        IpAddr::V6(address) => ipv6_origin_query(address),
    }
}

fn ipv4_origin_query(address: Ipv4Addr) -> String {
    let octets = address.octets();
    format!(
        "{}.{}.{}.{}.{CYMRU_V4_ZONE}",
        octets[3], octets[2], octets[1], octets[0]
    )
}

fn ipv6_origin_query(address: Ipv6Addr) -> String {
    let mut out = String::with_capacity(32 * 2 + CYMRU_V6_ZONE.len());
    for byte in address.octets().iter().rev() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:x}.{:x}.", byte & 0x0f, byte >> 4);
    }
    out.push_str(CYMRU_V6_ZONE);
    out
}

fn txt_to_string(txt: &hickory_resolver::proto::rr::rdata::TXT) -> String {
    let bytes = txt
        .txt_data
        .iter()
        .flat_map(|part| part.iter().copied())
        .collect::<Vec<_>>();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OriginRecord {
    asn: u32,
    prefix: IpNet,
    country: Option<String>,
    registry: Option<String>,
    allocated: Option<String>,
}

fn parse_origin_record(address: IpAddr, raw: &str) -> Result<Vec<OriginRecord>> {
    let fields = raw.split('|').map(str::trim).collect::<Vec<_>>();
    if fields.len() < 2 {
        bail!("expected at least ASN and prefix fields");
    }
    let prefix = fields[1]
        .parse::<IpNet>()
        .context("invalid BGP prefix")?
        .trunc();
    if !prefix.contains(&address) {
        bail!("BGP prefix {prefix} does not contain queried IP {address}");
    }
    let asns = parse_asn_list(fields[0])?;
    if asns.is_empty() {
        bail!("empty origin ASN list");
    }
    let country = nonempty(fields.get(2).copied());
    let registry = nonempty(fields.get(3).copied());
    let allocated = nonempty(fields.get(4).copied());
    Ok(asns
        .into_iter()
        .map(|asn| OriginRecord {
            asn,
            prefix,
            country: country.clone(),
            registry: registry.clone(),
            allocated: allocated.clone(),
        })
        .collect())
}

fn parse_asn(value: &str) -> Result<u32> {
    let digits = if value
        .get(..2)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("AS"))
    {
        &value[2..]
    } else {
        value
    };
    digits
        .parse::<u32>()
        .with_context(|| format!("parse ASN {value}"))
}

fn parse_asn_list(value: &str) -> Result<Vec<u32>> {
    let mut out = value
        .split_whitespace()
        .map(parse_asn)
        .collect::<Result<Vec<_>>>()?;
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AsnRecord {
    asn: u32,
    name: Option<String>,
}

fn parse_asn_record(raw: &str) -> Result<Option<AsnRecord>> {
    let fields = raw.split('|').map(str::trim).collect::<Vec<_>>();
    if fields.is_empty() || fields[0].is_empty() {
        return Ok(None);
    }
    let asn =
        parse_asn(fields[0]).with_context(|| format!("parse Team Cymru ASN record {raw:?}"))?;
    Ok(Some(AsnRecord {
        asn,
        name: nonempty(fields.get(4).copied()),
    }))
}

fn nonempty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blank_observation() -> Observation {
        Observation {
            target: "https://example.test/".into(),
            observed_unix_ms: 1,
            vantage: None,
            connection_address_family: crate::address_family::AddressFamily::Auto,
            request_profile: "test".into(),
            request_role: None,
            request_provenance: None,
            request_profile_headers: Vec::new(),
            transport_profile: "test".into(),
            transport: None,
            platform: Some("test".into()),
            result: "response".into(),
            elapsed_ms: 1,
            status: None,
            http_version: None,
            transport_protocol: None,
            final_uri: None,
            redirect_chain: Vec::new(),
            remote: None,
            selected_endpoint: None,
            dns: None,
            response_headers: Vec::new(),
            cf_ray_provenance: None,
            path_elements: Vec::new(),
            routing_elements: Vec::new(),
            provider_signals: Vec::new(),
            routing_context_snapshot: None,
            h2_server_preface: None,
            h3_server_fingerprint: None,
            tls_server_morphology: None,
            endpoint_assessment: None,
            body_captured_bytes: None,
            body_prefix_sha256: None,
            body_template_sha256: None,
            body_template_normalizer: None,
            body_prefix: None,
            body_truncated: None,
            outcome: None,
            error: None,
        }
    }

    #[test]
    fn ipv4_query_reverses_octets() {
        assert_eq!(
            origin_query_name("216.90.108.31".parse().unwrap()),
            "31.108.90.216.origin.asn.cymru.com"
        );
    }

    #[test]
    fn ipv6_query_uses_full_reversed_nibbles() {
        let query = origin_query_name("2001:4860:b002::68".parse().unwrap());
        assert!(query.ends_with("origin6.asn.cymru.com"));
        assert!(query.starts_with("8.6.0.0.0.0.0.0."));
        assert_eq!(query.split('.').count(), 36);
    }

    #[test]
    fn origin_parser_preserves_multi_origin_prefixes() {
        let parsed = parse_origin_record(
            "203.0.113.10".parse().unwrap(),
            "64502 64500 64501 64500 | 203.0.113.0/24 | ZZ | test | 2026-01-01",
        )
        .unwrap();
        assert_eq!(
            parsed.iter().map(|record| record.asn).collect::<Vec<_>>(),
            vec![64_500, 64_501, 64_502]
        );
        assert!(
            parsed
                .iter()
                .all(|record| record.prefix.to_string() == "203.0.113.0/24")
        );
    }

    #[test]
    fn origin_prefix_is_canonical_and_contains_the_queried_address() {
        for (ip, raw, expected) in [
            ("203.0.113.10", "64500 | 203.0.113.123/24", "203.0.113.0/24"),
            (
                "2001:db8::10",
                "AS64500 | 2001:db8::ffff/64",
                "2001:db8::/64",
            ),
            ("192.0.2.1", "64500 | 0.0.0.0/0", "0.0.0.0/0"),
            ("2001:db8::1", "64500 | ::/0", "::/0"),
        ] {
            let records = parse_origin_record(ip.parse().unwrap(), raw).unwrap();
            assert_eq!(records[0].prefix.to_string(), expected);
        }
        for raw in [
            "64500 | 198.51.100.0/24",
            "64500 | 2001:db8::/32",
            "64500 | 203.0.113.0/33",
            "64500 | not-a-prefix",
            "SAS64500 | 203.0.113.0/24",
        ] {
            assert!(
                parse_origin_record("203.0.113.10".parse().unwrap(), raw).is_err(),
                "{raw}"
            );
        }
    }

    #[test]
    fn cache_expiry_follows_dns_deadline_on_insert_and_update() {
        let cache = dns_cache(10);
        let fresh = Expiring {
            value: 1,
            valid_until: Instant::now() + Duration::from_secs(60),
        };
        let expired = Expiring {
            value: 2,
            valid_until: Instant::now(),
        };
        cache.insert(1, expired.clone());
        assert!(cache.get(&1).is_none());
        cache.insert(1, fresh);
        assert_eq!(cache.get(&1).map(|entry| entry.value), Some(1));
        cache.insert(1, expired);
        assert!(cache.get(&1).is_none());
    }

    #[test]
    fn asn_parser_keeps_description_without_treating_registry_as_name() {
        let parsed = parse_asn_record(
            "13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US",
        )
        .unwrap()
        .unwrap();
        assert_eq!(parsed.asn, 13_335);
        assert_eq!(
            parsed.name.as_deref(),
            Some("CLOUDFLARENET - Cloudflare, Inc., US")
        );
    }

    #[test]
    fn routing_address_prefers_selected_endpoint_over_actual_peer() {
        let mut observation = blank_observation();
        observation.selected_endpoint = Some("203.0.113.10".into());
        observation.remote = Some("198.51.100.20:443".into());
        assert_eq!(
            observation_routing_address(&observation),
            Some("203.0.113.10".parse().unwrap())
        );
    }

    #[test]
    fn routing_address_falls_back_to_socket_peer() {
        let mut observation = blank_observation();
        observation.remote = Some("[2001:db8::10]:443".into());
        assert_eq!(
            observation_routing_address(&observation),
            Some("2001:db8::10".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn cached_lookup_is_marked_reused_without_changing_observation_time() {
        let collector = RoutingContextCollector {
            resolver: None,
            init_error: None,
            cache: dns_cache(10),
            as_name_cache: dns_cache(10),
        };
        let address: IpAddr = "203.0.113.10".parse().unwrap();
        let snapshot = RoutingContextSnapshot {
            classifier: ROUTING_CONTEXT_VERSION.into(),
            source: CYMRU_SOURCE.into(),
            resource: address.to_string(),
            observed_unix_ms: 123,
            lookup_reused: false,
            contexts: vec![RoutingContext {
                prefix: Some("203.0.113.0/24".into()),
                asn: Some(64_500),
                as_name: Some("TEST-NET".into()),
                evidence: vec!["test".into()],
            }],
            error: None,
        };
        collector.cache.insert(
            address,
            Expiring {
                value: snapshot.clone(),
                valid_until: Instant::now() + Duration::from_secs(60),
            },
        );

        let reused = collector.collect(address, None).await;
        assert!(reused.lookup_reused);
        assert_eq!(reused.observed_unix_ms, 123);
        assert_eq!(reused.contexts, snapshot.contexts);
    }

    #[tokio::test]
    async fn lookup_failures_are_never_reused() {
        let collector = RoutingContextCollector {
            resolver: None,
            init_error: None,
            cache: dns_cache(10),
            as_name_cache: dns_cache(10),
        };
        let address = "203.0.113.10".parse().unwrap();
        for _ in 0..2 {
            let snapshot = collector.collect(address, None).await;
            assert!(snapshot.error.is_some());
            assert!(!snapshot.lookup_reused);
            assert_eq!(snapshot.contexts, [] as [crate::model::RoutingContext; 0]);
            assert!(collector.cache.get(&address).is_none());
        }
    }

    #[test]
    fn endpoint_evidence_copies_collected_context_without_scoring_it() {
        let mut observation = blank_observation();
        observation.selected_endpoint = Some("203.0.113.10".into());
        observation.routing_context_snapshot = Some(RoutingContextSnapshot {
            classifier: ROUTING_CONTEXT_VERSION.into(),
            source: CYMRU_SOURCE.into(),
            resource: "203.0.113.10".into(),
            observed_unix_ms: 123,
            lookup_reused: false,
            contexts: vec![RoutingContext {
                prefix: Some("203.0.113.0/24".into()),
                asn: Some(64_500),
                as_name: Some("TEST-NET".into()),
                evidence: vec!["test".into()],
            }],
            error: None,
        });
        let evidence = crate::model::EndpointEvidence::from(&observation);
        assert_eq!(evidence.routing_context.len(), 1);
        assert_eq!(evidence.routing_context[0].asn, Some(64_500));
    }
}
