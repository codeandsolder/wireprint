use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ipnet::IpNet;

use serde::{Deserialize, Serialize};

use crate::fusion::assess_endpoint;
use crate::model::{
    EndpointEvidence, Observation, RoutingContext, TerminationState, observation_routing_address,
    parse_ip_or_socket,
};

pub const ROUTING_CONTEXT_AUDIT_VERSION: &str = "builtin-routing-context-audit-v3";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutingAuditSample {
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vantage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub contexts: Vec<RoutingContext>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AsnAuditClass {
    PureInSample,
    CrossProviderCollision,
    BroadOrUnresolved,
    InsufficientLabeledHosts,
    Unlabeled,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AsnRoutingAudit {
    pub asn: u32,
    pub class: AsnAuditClass,
    pub as_names: Vec<String>,
    pub distinct_hosts: usize,
    pub labeled_hosts: usize,
    pub unlabeled_hosts: usize,
    pub unlabeled_hostnames: Vec<String>,
    pub providers: BTreeMap<String, usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_provider_host_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_provider_purity: Option<f64>,
    pub provider_conflict_hosts: Vec<String>,
    pub prefixes: Vec<String>,
    pub vantages: Vec<String>,
    pub endpoints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderAsnAudit {
    pub provider: String,
    pub distinct_hosts: usize,
    pub asns: BTreeMap<u32, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostRoutingAudit {
    pub host: String,
    pub providers: Vec<String>,
    pub asns: Vec<u32>,
    pub prefixes: Vec<String>,
    pub vantages: Vec<String>,
    pub endpoints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RoutingContextAudit {
    pub classifier: String,
    pub reference_policy: String,
    pub counting_unit: String,
    pub classification_policy: String,
    pub min_labeled_hosts: usize,
    /// Number of submitted rows, including rejected rows.
    pub sample_count: usize,
    /// Rows contributing at least one valid ASN context.
    pub accepted_sample_count: usize,
    pub distinct_hosts: usize,
    pub distinct_asns: usize,
    pub class_counts: BTreeMap<AsnAuditClass, usize>,
    pub asns: Vec<AsnRoutingAudit>,
    pub providers: Vec<ProviderAsnAudit>,
    pub hosts: Vec<HostRoutingAudit>,
}

#[derive(Default)]
struct AsnBuild<'a> {
    names: BTreeSet<&'a str>,
    hosts: BTreeSet<String>,
    labeled_hosts: BTreeSet<String>,
    unlabeled_hosts: BTreeSet<String>,
    provider_hosts: BTreeMap<&'a str, BTreeSet<String>>,
    host_providers: BTreeMap<String, BTreeSet<&'a str>>,
    prefixes: BTreeSet<IpNet>,
    vantages: BTreeSet<&'a str>,
    endpoints: BTreeSet<IpAddr>,
}

#[derive(Default)]
struct ProviderBuild {
    hosts: BTreeSet<String>,
    asn_hosts: BTreeMap<u32, BTreeSet<String>>,
}

#[derive(Default)]
struct HostBuild<'a> {
    providers: BTreeSet<&'a str>,
    asns: BTreeSet<u32>,
    prefixes: BTreeSet<IpNet>,
    vantages: BTreeSet<&'a str>,
    endpoints: BTreeSet<IpAddr>,
}

// Match URL-derived hostname identities, including IDNA and literal IPs.
// This is a hostname field, not a URL or a socket address.
fn canonical_host(value: &str) -> Option<String> {
    let value = value.trim();
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some(ip.to_string());
    }
    if value.contains('%') {
        return None;
    }
    match url::Host::parse(value).ok()? {
        url::Host::Ipv4(ip) => Some(ip.to_string()),
        url::Host::Ipv6(ip) => Some(ip.to_string()),
        url::Host::Domain(mut host) => {
            host.truncate(host.strip_suffix('.').unwrap_or(&host).len());
            (!host.is_empty()
                && host.len() <= 253
                && host
                    .split('.')
                    .all(|label| !label.is_empty() && label.len() <= 63))
            .then_some(host)
        }
    }
}

#[must_use = "the derived audit samples are returned rather than stored"]
pub fn samples_from_observations(observations: &[Observation]) -> Vec<RoutingAuditSample> {
    observations
        .iter()
        .filter_map(|observation| {
            if observation
                .routing_context_snapshot
                .as_ref()
                .is_none_or(|snapshot| snapshot.contexts.is_empty())
            {
                return None;
            }
            let evidence = EndpointEvidence::from(observation);
            if evidence.routing_context.is_empty() {
                return None;
            }

            // Recompute with the current endpoint-fusion implementation rather
            // than trusting a serialized assessment from an older classifier.
            // RoutingContext is carried through EndpointEvidence but is not a
            // provider evidence channel, so it cannot label its own audit row.
            let assessment = assess_endpoint(&evidence);
            let provider = if assessment.state == TerminationState::SingleCandidate
                && assessment.candidates.len() == 1
            {
                Some(assessment.candidates[0].provider.clone())
            } else {
                None
            };

            let host = observation
                .final_uri
                .as_deref()
                .and_then(crate::model::host_from_url)
                .or_else(|| crate::model::host_from_url(&observation.target))?;
            let endpoint =
                observation_routing_address(observation).map(|address| address.to_string());

            Some(RoutingAuditSample {
                host,
                provider,
                vantage: observation.vantage.clone(),
                endpoint,
                contexts: evidence.routing_context,
            })
        })
        .collect()
}

#[must_use = "the audit results are returned rather than stored"]
#[expect(
    clippy::too_many_lines,
    reason = "the audit is a single corpus accounting pass whose host/ASN/provider invariants are easiest to verify together"
)]
pub fn audit_routing_samples(
    samples: &[RoutingAuditSample],
    min_labeled_hosts: usize,
) -> RoutingContextAudit {
    let min_labeled_hosts = min_labeled_hosts.max(1);

    let mut by_asn = BTreeMap::<u32, AsnBuild<'_>>::new();
    let mut by_provider = BTreeMap::<&str, ProviderBuild>::new();
    let mut by_host = BTreeMap::<String, HostBuild<'_>>::new();
    let mut accepted_sample_count = 0;

    for sample in samples {
        let Some(host) = canonical_host(&sample.host) else {
            continue;
        };
        let address = sample.endpoint.as_deref().and_then(parse_ip_or_socket);
        if sample.endpoint.is_some() && address.is_none() {
            continue;
        }
        let mut contexts = sample
            .contexts
            .iter()
            .filter_map(|context| {
                let asn = context.asn.filter(|asn| *asn != 0)?;
                let prefix = context.validated_prefix(address).ok()?;
                Some((asn, prefix, context.as_name.as_deref()))
            })
            .peekable();
        if contexts.peek().is_none() {
            continue;
        }
        accepted_sample_count += 1;
        let provider = sample
            .provider
            .as_deref()
            .filter(|provider| !provider.trim().is_empty());
        let vantage = sample.vantage.as_deref();
        let host_slot = by_host.entry(host.clone()).or_default();
        host_slot.providers.extend(provider);
        host_slot.vantages.extend(vantage);
        host_slot.endpoints.extend(address);

        let mut sample_asns = BTreeSet::new();
        for (asn, prefix, name) in contexts {
            let slot = by_asn.entry(asn).or_default();
            slot.names.extend(name);
            slot.prefixes.extend(prefix);
            host_slot.prefixes.extend(prefix);
            // Context rows can repeat the same ASN with different prefixes
            // or names. Record all metadata but count the sample's ASN once.
            if !sample_asns.insert(asn) {
                continue;
            }
            let _ = slot.hosts.insert(host.clone());
            slot.vantages.extend(vantage);
            slot.endpoints.extend(address);
            let _ = host_slot.asns.insert(asn);
            if let Some(provider) = provider {
                let _ = slot.labeled_hosts.insert(host.clone());
                let _ = slot
                    .provider_hosts
                    .entry(provider)
                    .or_default()
                    .insert(host.clone());
                let _ = slot
                    .host_providers
                    .entry(host.clone())
                    .or_default()
                    .insert(provider);
            } else {
                let _ = slot.unlabeled_hosts.insert(host.clone());
            }
        }

        if let Some(provider) = provider {
            let provider_slot = by_provider.entry(provider).or_default();
            let _ = provider_slot.hosts.insert(host.clone());
            for asn in sample_asns {
                let _ = provider_slot
                    .asn_hosts
                    .entry(asn)
                    .or_default()
                    .insert(host.clone());
            }
        }
    }

    // A host may have both labeled and unlabeled observations for the same ASN.
    // Labeled evidence wins only for the accounting of that host; this prevents
    // a transient unresolved retry from making an otherwise labeled host broad.
    for slot in by_asn.values_mut() {
        slot.unlabeled_hosts
            .retain(|host| !slot.labeled_hosts.contains(host));
    }

    let mut class_counts = BTreeMap::new();
    let mut asns = Vec::new();
    for (asn, slot) in by_asn {
        let providers = slot
            .provider_hosts
            .iter()
            .map(|(provider, hosts)| ((*provider).to_owned(), hosts.len()))
            .collect::<BTreeMap<_, _>>();
        let top = providers
            .iter()
            .max_by(|left, right| left.1.cmp(right.1).then_with(|| right.0.cmp(left.0)))
            .map(|(provider, count)| (provider.clone(), *count));
        let conflict_hosts = slot
            .host_providers
            .iter()
            .filter(|(_, providers)| providers.len() > 1)
            .map(|(host, _)| host.clone())
            .collect::<Vec<_>>();

        let class = if slot.labeled_hosts.is_empty() {
            AsnAuditClass::Unlabeled
        } else if providers.len() > 1 || !conflict_hosts.is_empty() {
            AsnAuditClass::CrossProviderCollision
        } else if !slot.unlabeled_hosts.is_empty() {
            AsnAuditClass::BroadOrUnresolved
        } else if slot.labeled_hosts.len() < min_labeled_hosts {
            AsnAuditClass::InsufficientLabeledHosts
        } else {
            AsnAuditClass::PureInSample
        };
        *class_counts.entry(class).or_insert(0) += 1;

        #[expect(
            clippy::cast_precision_loss,
            reason = "host counts would need to exceed f64 integer precision before this diagnostic ratio loses information"
        )]
        let top_provider_purity = top
            .as_ref()
            .map(|(_, count)| *count as f64 / slot.labeled_hosts.len() as f64);
        asns.push(AsnRoutingAudit {
            asn,
            class,
            as_names: slot.names.into_iter().map(str::to_owned).collect(),
            distinct_hosts: slot.hosts.len(),
            labeled_hosts: slot.labeled_hosts.len(),
            unlabeled_hosts: slot.unlabeled_hosts.len(),
            unlabeled_hostnames: slot.unlabeled_hosts.into_iter().collect(),
            providers,
            top_provider: top.as_ref().map(|(provider, _)| provider.clone()),
            top_provider_host_count: top.as_ref().map(|(_, count)| *count),
            top_provider_purity,
            provider_conflict_hosts: conflict_hosts,
            prefixes: slot
                .prefixes
                .into_iter()
                .map(|prefix| prefix.to_string())
                .collect(),
            vantages: slot.vantages.into_iter().map(str::to_owned).collect(),
            endpoints: slot
                .endpoints
                .into_iter()
                .map(|address| address.to_string())
                .collect(),
        });
    }

    let providers = by_provider
        .into_iter()
        .map(|(provider, slot)| ProviderAsnAudit {
            provider: provider.to_owned(),
            distinct_hosts: slot.hosts.len(),
            asns: slot
                .asn_hosts
                .into_iter()
                .map(|(asn, hosts)| (asn, hosts.len()))
                .collect(),
        })
        .collect();

    let hosts = by_host
        .into_iter()
        .map(|(host, slot)| HostRoutingAudit {
            host,
            providers: slot.providers.into_iter().map(str::to_owned).collect(),
            asns: slot.asns.into_iter().collect(),
            prefixes: slot
                .prefixes
                .into_iter()
                .map(|prefix| prefix.to_string())
                .collect(),
            vantages: slot.vantages.into_iter().map(str::to_owned).collect(),
            endpoints: slot
                .endpoints
                .into_iter()
                .map(|address| address.to_string())
                .collect(),
        })
        .collect::<Vec<_>>();

    RoutingContextAudit {
        classifier: ROUTING_CONTEXT_AUDIT_VERSION.into(),
        reference_policy: "current single-candidate endpoint fusion only; routing context is excluded from provider inference".into(),
        counting_unit: "distinct_canonical_hostname".into(),
        classification_policy: "pure_in_sample requires exactly one labeled provider, zero unlabeled hosts, no per-host provider conflict, and at least min_labeled_hosts; it is not a mapping recommendation".into(),
        min_labeled_hosts,
        sample_count: samples.len(),
        accepted_sample_count,
        distinct_hosts: hosts.len(),
        distinct_asns: asns.len(),
        class_counts,
        asns,
        providers,
        hosts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(asn: u32) -> RoutingContext {
        RoutingContext {
            prefix: Some("192.0.2.0/24".into()),
            asn: Some(asn),
            as_name: Some(format!("AS{asn}")),
            evidence: Vec::new(),
        }
    }

    fn sample(host: &str, provider: Option<&str>, asn: u32) -> RoutingAuditSample {
        RoutingAuditSample {
            host: host.into(),
            provider: provider.map(str::to_owned),
            vantage: Some("test".into()),
            endpoint: Some("192.0.2.1".into()),
            contexts: vec![context(asn)],
        }
    }

    #[test]
    fn normalized_samples_reject_unrelated_and_invalid_prefixes() {
        let mut sample = sample("a.test", Some("cloudflare"), 13_335);
        sample.contexts[0].prefix = Some("192.0.2.123/24".into());
        let mut unrelated = context(54_113);
        unrelated.prefix = Some("198.51.100.0/24".into());
        let mut invalid = context(64_500);
        invalid.prefix = Some("192.0.2.0/33".into());
        sample.contexts.extend([unrelated, invalid]);
        let audit = audit_routing_samples(&[sample.clone()], 1);
        assert_eq!(audit.distinct_asns, 1);
        assert_eq!(audit.asns[0].prefixes, ["192.0.2.0/24"]);
        sample.endpoint = Some("not-an-ip".into());
        assert_eq!(audit_routing_samples(&[sample], 1).distinct_asns, 0);
    }

    #[test]
    fn canonical_hosts_and_invalid_context_rows_do_not_inflate_support() {
        let mut bad = sample("other.test", Some("akamai"), 54_113);
        bad.contexts[0].prefix = Some("198.51.100.0/24".into());
        let mut missing = sample("missing.test", Some("akamai"), 54_113);
        missing.contexts[0].asn = None;
        let mut zero = sample("reserved.test", Some("akamai"), 0);
        zero.contexts[0].prefix = None;
        let audit = audit_routing_samples(
            &[
                sample("EXAMPLE.TEST.", Some("cloudflare"), 13_335),
                sample("example.test", Some("cloudflare"), 13_335),
                sample("bücher.test", Some("cloudflare"), 13_335),
                sample("xn--bcher-kva.test.", Some("cloudflare"), 13_335),
                sample("bad..test", Some("akamai"), 54_113),
                sample("https://other.test/", Some("akamai"), 54_113),
                bad,
                missing,
                zero,
            ],
            3,
        );
        assert_eq!(audit.sample_count, 9);
        assert_eq!(audit.accepted_sample_count, 4);
        assert_eq!(audit.distinct_hosts, 2);
        assert_eq!(audit.distinct_asns, 1);
        assert_eq!(audit.providers.len(), 1);
        assert_eq!(audit.providers[0].distinct_hosts, 2);
        assert_eq!(audit.asns[0].class, AsnAuditClass::InsufficientLabeledHosts);
    }

    #[test]
    fn canonical_ip_hosts_preserve_metadata_from_repeated_asn_rows() {
        let mut first = sample("2001:0db8:0:0:0:0:0:1", Some("fastly"), 54_113);
        first.endpoint = Some("[2001:db8::1]:443".into());
        first.contexts[0].prefix = Some("2001:db8::1/64".into());
        let mut second_context = first.contexts[0].clone();
        second_context.prefix = Some("2001:db8::/32".into());
        second_context.as_name = Some("alternate".into());
        first.contexts.push(second_context);
        let mut second = first.clone();
        second.host = "[2001:db8::1]".into();
        second.endpoint = Some("[2001:db8::1]:8443".into());
        let audit = audit_routing_samples(&[first, second], 2);
        assert_eq!(audit.distinct_hosts, 1);
        assert_eq!(audit.accepted_sample_count, 2);
        assert_eq!(audit.asns[0].prefixes, ["2001:db8::/32", "2001:db8::/64"]);
        assert_eq!(audit.asns[0].endpoints, ["2001:db8::1"]);
        assert_eq!(audit.asns[0].as_names, ["AS54113", "alternate"]);
        assert_eq!(audit.asns[0].providers["fastly"], 1);
    }

    #[test]
    fn repeated_requests_do_not_inflate_host_counts() {
        let audit = audit_routing_samples(
            &[
                sample("a.test", Some("cloudflare"), 13_335),
                sample("a.test", Some("cloudflare"), 13_335),
            ],
            2,
        );
        let asn = &audit.asns[0];
        assert_eq!(asn.distinct_hosts, 1);
        assert_eq!(asn.labeled_hosts, 1);
        assert_eq!(asn.providers["cloudflare"], 1);
        assert_eq!(asn.class, AsnAuditClass::InsufficientLabeledHosts);
    }

    #[test]
    fn cross_provider_reuse_is_an_explicit_collision() {
        let audit = audit_routing_samples(
            &[
                sample("a.test", Some("fastly"), 54_113),
                sample("b.test", Some("akamai"), 54_113),
            ],
            2,
        );
        let asn = &audit.asns[0];
        assert_eq!(asn.class, AsnAuditClass::CrossProviderCollision);
        assert_eq!(asn.providers.len(), 2);
        assert_eq!(asn.top_provider_purity, Some(0.5));
    }

    #[test]
    fn unlabeled_hosts_keep_an_asn_from_becoming_a_mapping_candidate() {
        let audit = audit_routing_samples(
            &[
                sample("a.test", Some("cloudflare"), 13_335),
                sample("b.test", Some("cloudflare"), 13_335),
                sample("c.test", None, 13_335),
            ],
            2,
        );
        let asn = &audit.asns[0];
        assert_eq!(asn.class, AsnAuditClass::BroadOrUnresolved);
        assert_eq!(asn.labeled_hosts, 2);
        assert_eq!(asn.unlabeled_hosts, 1);
    }

    #[test]
    fn two_distinct_pure_hosts_are_only_pure_in_sample() {
        let audit = audit_routing_samples(
            &[
                sample("a.test", Some("cloudflare"), 13_335),
                sample("b.test", Some("cloudflare"), 13_335),
            ],
            2,
        );
        let asn = &audit.asns[0];
        assert_eq!(asn.class, AsnAuditClass::PureInSample);
        assert_eq!(asn.top_provider_purity, Some(1.0));
    }

    #[test]
    fn labeled_observation_prevents_unresolved_retry_from_counting_as_unlabeled_host() {
        let audit = audit_routing_samples(
            &[
                sample("a.test", None, 13_335),
                sample("a.test", Some("cloudflare"), 13_335),
                sample("b.test", Some("cloudflare"), 13_335),
            ],
            2,
        );
        let asn = &audit.asns[0];
        assert_eq!(asn.unlabeled_hosts, 0);
        assert_eq!(asn.class, AsnAuditClass::PureInSample);
    }
}
