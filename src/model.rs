use std::net::{IpAddr, SocketAddr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::address_family::AddressFamily;
use crate::dns_graph::{CnameGraph, normalize_dns_name};
use crate::h2::H2ServerPreface;
use crate::h3::H3ServerFingerprint;
use crate::tls::TlsServerMorphology;
use crate::transport::TransportProfile;

/// Unbracketed host suitable for socket resolution; preserve absolute DNS names.
pub(crate) fn url_host(url: &url::Url) -> Option<String> {
    Some(match url.host()? {
        url::Host::Domain(host) => host.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    })
}

/// Socket/DNS host as supplied by the URI, including a terminal DNS root dot.
pub(crate) fn lookup_host_from_url(value: &str) -> Option<String> {
    url_host(&url::Url::parse(value).ok()?)
}

/// Canonical identity for evidence grouping, independent of URI syntax.
pub(crate) fn host_from_url(value: &str) -> Option<String> {
    let mut host = lookup_host_from_url(value)?;
    host.truncate(host.trim_end_matches('.').len());
    host.make_ascii_lowercase();
    Some(host)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileSet {
    pub profiles: Vec<RequestProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// Iterate every matching HTTP field in original order without combining values.
pub(crate) fn header_values<'a>(
    headers: &'a [Header],
    name: &str,
) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |header| header.name.eq_ignore_ascii_case(name))
        .map(|header| header.value.as_str())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestProfile {
    pub name: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub provenance: Option<String>,
    #[serde(default)]
    pub headers: Vec<Header>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKind {
    ContentLike,
    Redirect,
    Challenge,
    Captcha,
    ExplicitBlock,
    RateLimited,
    ApplicationError,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Outcome {
    pub kind: OutcomeKind,
    pub classifier: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PathElementRole {
    EdgeProvider,
    ApplicationPlatform,
    OriginService,
    ReverseProxy,
    Cache,
    LoadBalancer,
    ApiGateway,
    ServiceMesh,
    IdentityProxy,
    TrafficManagement,
    Waf,
    SecurityMiddleware,
    BotManagement,
    ServerImplementation,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PathElement {
    pub role: PathElementRole,
    pub product: String,
    pub classifier: String,
    pub evidence: Vec<String>,
}

/// Comparison of reported HTTP header values, not of verified network hops.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CfRayRelation {
    Identical,
    SameIdDifferentColo,
    DifferentIdSameColo,
    DifferentIdDifferentColo,
    MissingResponseRay,
    MultipleValues,
    Unparseable,
}

/// Parsed-looking components do not authenticate the header's author.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfRayHeaderValue {
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ray_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub colo: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CfRayProvenance {
    pub classifier: String,
    pub origin_cf_ray: Vec<CfRayHeaderValue>,
    pub cf_ray: Vec<CfRayHeaderValue>,
    pub relation: CfRayRelation,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ProviderEvidenceChannel {
    ResponseMetadata,
    RoutingDns,
    H2Transport,
    H3Transport,
    TlsMorphology,
}

/// Agreement between an independent DNS snapshot and the selected peer.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoutingSnapshotBinding {
    Matched,
    Divergent,
    #[default]
    Unverified,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderSignal {
    pub provider: String,
    pub channel: ProviderEvidenceChannel,
    pub classifier: String,
    #[serde(default)]
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutingContext {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(alias = "holder", skip_serializing_if = "Option::is_none")]
    pub as_name: Option<String>,
    #[serde(default)]
    pub evidence: Vec<String>,
}

#[derive(Debug)]
pub(crate) struct InvalidRoutingPrefix;

impl RoutingContext {
    pub(crate) fn validated_prefix(
        &self,
        address: Option<IpAddr>,
    ) -> Result<Option<IpNet>, InvalidRoutingPrefix> {
        let Some(prefix) = self.prefix.as_deref() else {
            return Ok(None);
        };
        let net = prefix
            .parse::<IpNet>()
            .map_err(|_| InvalidRoutingPrefix)?
            .trunc();
        if address.is_some_and(|address| !net.contains(&address)) {
            return Err(InvalidRoutingPrefix);
        }
        Ok(Some(net))
    }

    pub(crate) fn canonicalized_for(&self, address: Option<IpAddr>) -> Option<Self> {
        let prefix = self
            .validated_prefix(address)
            .ok()?
            .map(|net| net.to_string());
        Some(Self {
            prefix,
            asn: self.asn,
            as_name: self.as_name.clone(),
            evidence: self.evidence.clone(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutingContextSnapshot {
    pub classifier: String,
    pub source: String,
    pub resource: String,
    pub observed_unix_ms: u128,
    pub lookup_reused: bool,
    #[serde(default)]
    pub contexts: Vec<RoutingContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct EndpointEvidence {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_unix_ms: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vantage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_peer: Option<String>,
    #[serde(default)]
    pub routing_snapshot_binding: RoutingSnapshotBinding,
    #[serde(default)]
    pub response_elements: Vec<PathElement>,
    #[serde(default)]
    pub routing_elements: Vec<PathElement>,
    /// Exact provider DNS evidence proven for the selected peer.
    #[serde(default)]
    pub routing_bound_evidence: Vec<String>,
    #[serde(default)]
    pub provider_signals: Vec<ProviderSignal>,
    #[serde(default)]
    pub routing_context: Vec<RoutingContext>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSupport {
    OriginatingEvidence,
    CrossChannelCorroborated,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TerminationState {
    Unresolved,
    SingleCandidate,
    MultipleCandidates,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderCandidate {
    pub provider: String,
    pub support: ProviderSupport,
    pub originating_channels: Vec<ProviderEvidenceChannel>,
    pub corroborating_channels: Vec<ProviderEvidenceChannel>,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointAssessment {
    pub classifier: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_unix_ms: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vantage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual_peer: Option<String>,
    #[serde(default)]
    pub routing_snapshot_binding: RoutingSnapshotBinding,
    pub state: TerminationState,
    pub candidates: Vec<ProviderCandidate>,
    pub path_elements: Vec<PathElement>,
    pub unanchored_corroborating_signals: Vec<ProviderSignal>,
    pub routing_context: Vec<RoutingContext>,
}

/// An observed DNS CNAME RR with explicit owner and target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsCnameLink {
    pub owner: String,
    pub target: String,
}

/// One independent DNS A or AAAA answer and its unambiguous alias ancestry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsRouteAnswer {
    pub family: AddressFamily,
    pub ips: Vec<String>,
    /// Addresses whose RR owner terminates a provable requested-host chain.
    pub linked_ips: Vec<String>,
    pub cname_chain: Vec<String>,
    pub cname_links: Vec<DnsCnameLink>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsProvenance {
    pub classifier: String,
    pub host: String,
    #[serde(default)]
    pub connection_candidates: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_resolution_unix_ms: Option<u128>,
    pub connection_resolution_reused: bool,
    /// A and AAAA carry distinct result groups; no address/CNAME union voting.
    #[serde(default)]
    pub routing_answers: Vec<DnsRouteAnswer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_snapshot_unix_ms: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_snapshot_error: Option<String>,
}

impl DnsProvenance {
    /// Address membership only: does not certify unrelated CNAMEs.
    #[must_use = "the binding describes how evidence relates to the selected endpoint"]
    pub fn routing_snapshot_binding(
        &self,
        selected_endpoint: Option<&str>,
    ) -> RoutingSnapshotBinding {
        let Some(peer) = selected_endpoint.and_then(|ip| ip.parse::<IpAddr>().ok()) else {
            return RoutingSnapshotBinding::Unverified;
        };
        let observed = self
            .routing_answers
            .iter()
            .filter(|answer| answer.error.is_none())
            .flat_map(|answer| {
                answer.ips.iter().filter_map(|text| {
                    let ip = text.parse::<IpAddr>().ok()?;
                    answer.family.accepts(SocketAddr::new(ip, 0)).then_some(ip)
                })
            });
        let mut binding = RoutingSnapshotBinding::Unverified;
        for ip in observed {
            if ip == peer {
                return RoutingSnapshotBinding::Matched;
            }
            binding = RoutingSnapshotBinding::Divergent;
        }
        binding
    }

    /// Only address-owner-linked alias evidence can vote for termination.
    #[must_use = "only the returned evidence is bound to the selected endpoint"]
    pub fn bound_routing_evidence(&self, selected_endpoint: Option<&str>) -> Vec<String> {
        let Some(peer) = selected_endpoint.and_then(|text| text.parse::<IpAddr>().ok()) else {
            return Vec::new();
        };
        let mut evidence = Vec::new();
        let root = normalize_dns_name(&self.host);
        for answer in &self.routing_answers {
            if answer.error.is_some()
                || !answer.family.accepts(SocketAddr::new(peer, 0))
                || !answer
                    .ips
                    .iter()
                    .any(|text| text.parse::<IpAddr>().ok() == Some(peer))
                || !answer
                    .linked_ips
                    .iter()
                    .any(|text| text.parse::<IpAddr>().ok() == Some(peer))
            {
                continue;
            }
            let (chain, unambiguous) = CnameGraph::new(&answer.cname_links).linear_chain(&root);
            if !unambiguous
                || chain.len() != answer.cname_chain.len()
                || !chain
                    .iter()
                    .zip(&answer.cname_chain)
                    .all(|(name, saved)| *name == normalize_dns_name(saved))
            {
                continue;
            }
            for token in std::iter::once(format!("host:{root}"))
                .chain(chain.into_iter().map(|name| format!("cname:{name}")))
            {
                if !evidence.contains(&token) {
                    evidence.push(token);
                }
            }
        }
        evidence
    }
}

/// A redirect response that caused the probe to attempt another GET.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedirectHop {
    pub from: String,
    pub status: u16,
    pub to: String,
    pub cross_origin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub target: String,
    pub observed_unix_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vantage: Option<String>,
    #[serde(default)]
    pub connection_address_family: AddressFamily,
    pub request_profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_provenance: Option<String>,
    pub request_profile_headers: Vec<Header>,
    pub transport_profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    pub result: String,
    pub elapsed_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_chain: Vec<RedirectHop>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsProvenance>,
    pub response_headers: Vec<Header>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cf_ray_provenance: Option<CfRayProvenance>,
    pub path_elements: Vec<PathElement>,
    #[serde(default)]
    pub routing_elements: Vec<PathElement>,
    #[serde(default)]
    pub provider_signals: Vec<ProviderSignal>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing_context_snapshot: Option<RoutingContextSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_server_preface: Option<H2ServerPreface>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h3_server_fingerprint: Option<H3ServerFingerprint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_server_morphology: Option<TlsServerMorphology>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint_assessment: Option<EndpointAssessment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_captured_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_prefix_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_template_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_template_normalizer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub(crate) fn parse_ip_or_socket(value: &str) -> Option<IpAddr> {
    value
        .parse::<IpAddr>()
        .ok()
        .or_else(|| value.parse::<SocketAddr>().ok().map(|socket| socket.ip()))
}

/// IP whose routing context is relevant to the observation. Prefer the
/// explicitly selected endpoint over the socket peer when both are supplied.
#[must_use = "the returned address identifies the resource to enrich"]
pub fn observation_routing_address(observation: &Observation) -> Option<IpAddr> {
    observation
        .selected_endpoint
        .as_deref()
        .and_then(parse_ip_or_socket)
        .or_else(|| observation.remote.as_deref().and_then(parse_ip_or_socket))
}

impl Observation {
    /// Recompute transport signals when their measured shape is present.
    /// Explicit normalized evidence without a corresponding shape remains
    /// valid input to endpoint fusion; a conflicting cached label does not.
    fn current_provider_signals(&self) -> Vec<ProviderSignal> {
        let mut signals = self
            .provider_signals
            .iter()
            .filter(|signal| match signal.channel {
                ProviderEvidenceChannel::H2Transport => self.h2_server_preface.is_none(),
                ProviderEvidenceChannel::H3Transport => self.h3_server_fingerprint.is_none(),
                ProviderEvidenceChannel::TlsMorphology => self.tls_server_morphology.is_none(),
                ProviderEvidenceChannel::ResponseMetadata => true,
                ProviderEvidenceChannel::RoutingDns => self.dns.is_none(),
            })
            .cloned()
            .collect::<Vec<_>>();
        if let Some(preface) = &self.h2_server_preface {
            signals.extend(crate::h2::provider_signals(&crate::h2::reclassify(preface)));
        }
        if let Some(fingerprint) = &self.h3_server_fingerprint
            && let Ok(refreshed) = crate::h3::reclassify(fingerprint)
        {
            signals.extend(crate::h3::provider_signals(&refreshed));
        }
        if let Some(morphology) = &self.tls_server_morphology {
            signals.extend(crate::tls::provider_signals(&crate::tls::reclassify(
                morphology,
            )));
        }
        signals
    }

    /// Recompute when the underlying DNS graph is available. Otherwise the
    /// normalized participation claims are the only captured routing evidence.
    pub(crate) fn current_routing_elements(&self) -> Vec<PathElement> {
        self.dns
            .as_ref()
            .filter(|dns| !dns.routing_answers.is_empty())
            .map_or_else(
                || self.routing_elements.clone(),
                crate::routing::detect_routing_snapshot_elements,
            )
    }

    /// Retain the original snapshot for replay, but never derive endpoint
    /// context from a snapshot for a different or unidentified resource.
    fn bound_routing_context(&self) -> Vec<RoutingContext> {
        let Some(address) = observation_routing_address(self) else {
            return Vec::new();
        };
        let Some(snapshot) = self.routing_context_snapshot.as_ref() else {
            return Vec::new();
        };
        if snapshot.resource.parse::<IpAddr>().ok() != Some(address) {
            return Vec::new();
        }
        snapshot
            .contexts
            .iter()
            .filter_map(|context| context.canonicalized_for(Some(address)))
            .collect()
    }
}

impl From<&Observation> for EndpointEvidence {
    fn from(observation: &Observation) -> Self {
        Self {
            target: Some(observation.target.clone()),
            observed_unix_ms: Some(observation.observed_unix_ms),
            vantage: observation.vantage.clone(),
            protocol: observation
                .transport_protocol
                .clone()
                .or_else(|| observation.http_version.clone()),
            selected_endpoint: observation.selected_endpoint.clone(),
            actual_peer: observation.remote.clone(),
            routing_snapshot_binding: observation
                .dns
                .as_ref()
                .map_or(RoutingSnapshotBinding::Unverified, |dns| {
                    dns.routing_snapshot_binding(observation.selected_endpoint.as_deref())
                }),
            response_elements: observation.path_elements.clone(),
            routing_elements: observation.current_routing_elements(),
            routing_bound_evidence: observation.dns.as_ref().map_or_default(|dns| {
                dns.bound_routing_evidence(observation.selected_endpoint.as_deref())
            }),
            provider_signals: observation.current_provider_signals(),
            routing_context: observation.bound_routing_context(),
        }
    }
}
