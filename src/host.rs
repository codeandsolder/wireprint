use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::fusion::assess_endpoint;
use crate::model::{EndpointAssessment, EndpointEvidence, Observation, ProviderEvidenceChannel};

pub const HOST_FUSION_VERSION: &str = "builtin-host-v5";
pub const DEFAULT_HOST_FRESHNESS_WINDOW_MS: u128 = 6 * 60 * 60 * 1000;
pub const DEFAULT_SUPPORT_BUCKET_MS: u128 = 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostProviderState {
    Unresolved,
    SingleCurrentProvider,
    MultipleCurrentProvidersOrPathSplit,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostFreshnessBasis {
    TrailingWindow,
    UntimedEvidence,
    NoProviderEvidence,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostProviderSupport {
    OriginatingEvidence,
    CrossChannelCorroborated,
    WithHistoricalCrossChannelCorroboration,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostSupportGroup {
    pub provider: String,
    pub channel: ProviderEvidenceChannel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vantage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_start_unix_ms: Option<u128>,
    pub raw_observations: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_observed_unix_ms: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_observed_unix_ms: Option<u128>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostRouteGroup {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vantage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_start_unix_ms: Option<u128>,
    pub providers: Vec<String>,
    pub raw_observations: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_observed_unix_ms: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_observed_unix_ms: Option<u128>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostProviderMembership {
    pub provider: String,
    pub support: HostProviderSupport,
    pub current_originating_channels: Vec<ProviderEvidenceChannel>,
    pub current_corroborating_channels: Vec<ProviderEvidenceChannel>,
    pub historical_originating_channels: Vec<ProviderEvidenceChannel>,
    pub historical_corroborating_channels: Vec<ProviderEvidenceChannel>,
    pub current_independent_group_count: usize,
    pub historical_independent_group_count: usize,
    pub current_protocols: Vec<String>,
    pub current_vantages: Vec<String>,
    pub current_endpoints: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_observed_unix_ms: Option<u128>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_observed_unix_ms: Option<u128>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HostAssessment {
    pub classifier: String,
    pub host: String,
    pub freshness_window_ms: u128,
    pub support_bucket_ms: u128,
    pub current_basis: HostFreshnessBasis,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_provider_observed_unix_ms: Option<u128>,
    pub state: HostProviderState,
    pub current_provider_set: Vec<String>,
    pub historical_provider_set: Vec<String>,
    pub current_memberships: Vec<HostProviderMembership>,
    pub current_support_groups: Vec<HostSupportGroup>,
    pub historical_support_groups: Vec<HostSupportGroup>,
    pub current_route_groups: Vec<HostRouteGroup>,
    pub raw_endpoint_assessments: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostAggregationConfig {
    pub freshness_window_ms: u128,
    pub support_bucket_ms: u128,
}

impl Default for HostAggregationConfig {
    fn default() -> Self {
        Self {
            freshness_window_ms: DEFAULT_HOST_FRESHNESS_WINDOW_MS,
            support_bucket_ms: DEFAULT_SUPPORT_BUCKET_MS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SupportGroupKey<'a> {
    provider: &'a str,
    channel: ProviderEvidenceChannel,
    protocol: Option<&'a str>,
    vantage: Option<&'a str>,
    endpoint: Option<IpAddr>,
    bucket_start_unix_ms: Option<u128>,
}

#[derive(Debug, Default)]
struct SupportGroupBuilder {
    raw_observations: usize,
    first_observed_unix_ms: Option<u128>,
    last_observed_unix_ms: Option<u128>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct RouteGroupKey<'a> {
    protocol: Option<&'a str>,
    vantage: Option<&'a str>,
    endpoint: Option<IpAddr>,
    bucket_start_unix_ms: Option<u128>,
}

#[derive(Debug, Default)]
struct RouteGroupBuilder<'a> {
    providers: BTreeSet<&'a str>,
    raw_observations: usize,
    first_observed_unix_ms: Option<u128>,
    last_observed_unix_ms: Option<u128>,
}

#[derive(Debug, Default)]
struct MembershipBuilder {
    current_originating_channels: BTreeSet<ProviderEvidenceChannel>,
    current_corroborating_channels: BTreeSet<ProviderEvidenceChannel>,
    historical_originating_channels: BTreeSet<ProviderEvidenceChannel>,
    historical_corroborating_channels: BTreeSet<ProviderEvidenceChannel>,
    current_protocols: BTreeSet<String>,
    current_vantages: BTreeSet<String>,
    current_endpoints: BTreeSet<IpAddr>,
    first_observed_unix_ms: Option<u128>,
    last_observed_unix_ms: Option<u128>,
}

fn update_time_range(first: &mut Option<u128>, last: &mut Option<u128>, value: Option<u128>) {
    let Some(value) = value else {
        return;
    };
    *first = Some(first.map_or(value, |current| current.min(value)));
    *last = Some(last.map_or(value, |current| current.max(value)));
}

fn endpoint(assessment: &EndpointAssessment) -> Option<IpAddr> {
    assessment
        .selected_endpoint
        .as_deref()
        .and_then(crate::model::parse_ip_or_socket)
        .or_else(|| {
            assessment
                .actual_peer
                .as_deref()
                .and_then(crate::model::parse_ip_or_socket)
        })
}

fn bucket_start(value: Option<u128>, bucket_ms: u128) -> Option<u128> {
    let value = value?;
    if bucket_ms == 0 {
        return Some(value);
    }
    Some(value / bucket_ms * bucket_ms)
}

const fn has_provider_candidates(assessment: &EndpointAssessment) -> bool {
    !assessment.candidates.is_empty()
}

fn is_time_current(
    assessment: &EndpointAssessment,
    latest_provider_observed_unix_ms: Option<u128>,
    freshness_window_ms: u128,
) -> bool {
    latest_provider_observed_unix_ms.map_or_else(
        || assessment.observed_unix_ms.is_none(),
        |latest| {
            assessment.observed_unix_ms.is_some_and(|observed| {
                observed <= latest && observed >= latest.saturating_sub(freshness_window_ms)
            })
        },
    )
}

fn is_corroborating_current(
    assessment: &EndpointAssessment,
    latest_provider_observed_unix_ms: Option<u128>,
    freshness_window_ms: u128,
) -> bool {
    latest_provider_observed_unix_ms.map_or_else(
        || assessment.observed_unix_ms.is_none(),
        |latest| {
            assessment
                .observed_unix_ms
                .is_some_and(|observed| observed >= latest.saturating_sub(freshness_window_ms))
        },
    )
}

fn is_current(
    assessment: &EndpointAssessment,
    latest_provider_observed_unix_ms: Option<u128>,
    freshness_window_ms: u128,
) -> bool {
    has_provider_candidates(assessment)
        && is_time_current(
            assessment,
            latest_provider_observed_unix_ms,
            freshness_window_ms,
        )
}

fn collect_support_groups<'a>(
    assessments: impl IntoIterator<Item = &'a EndpointAssessment>,
    bucket_ms: u128,
    unanchored_allowed: &BTreeSet<String>,
) -> Vec<HostSupportGroup> {
    let mut groups = BTreeMap::<SupportGroupKey<'a>, SupportGroupBuilder>::new();
    for assessment in assessments {
        let endpoint = endpoint(assessment);
        // A provider/channel can appear in more than one serialized claim,
        // but the raw observation contributes once to that support group.
        let mut channels = BTreeSet::new();
        for candidate in &assessment.candidates {
            channels.extend(
                candidate
                    .originating_channels
                    .iter()
                    .chain(&candidate.corroborating_channels)
                    .map(|channel| (candidate.provider.as_str(), *channel)),
            );
        }
        channels.extend(
            assessment
                .unanchored_corroborating_signals
                .iter()
                .filter(|signal| {
                    signal.channel == ProviderEvidenceChannel::TlsMorphology
                        && unanchored_allowed.contains(&signal.provider)
                })
                .map(|signal| (signal.provider.as_str(), signal.channel)),
        );
        for (provider, channel) in channels {
            let key = SupportGroupKey {
                provider,
                channel,
                protocol: assessment.protocol.as_deref(),
                vantage: assessment.vantage.as_deref(),
                endpoint,
                bucket_start_unix_ms: bucket_start(assessment.observed_unix_ms, bucket_ms),
            };
            let slot = groups.entry(key).or_default();
            slot.raw_observations += 1;
            update_time_range(
                &mut slot.first_observed_unix_ms,
                &mut slot.last_observed_unix_ms,
                assessment.observed_unix_ms,
            );
        }
    }

    groups
        .into_iter()
        .map(|(key, built)| HostSupportGroup {
            provider: key.provider.to_owned(),
            channel: key.channel,
            protocol: key.protocol.map(str::to_owned),
            vantage: key.vantage.map(str::to_owned),
            endpoint: key.endpoint.map(|ip| ip.to_string()),
            bucket_start_unix_ms: key.bucket_start_unix_ms,
            raw_observations: built.raw_observations,
            first_observed_unix_ms: built.first_observed_unix_ms,
            last_observed_unix_ms: built.last_observed_unix_ms,
        })
        .collect()
}

fn collect_route_groups<'a>(
    assessments: impl IntoIterator<Item = &'a EndpointAssessment>,
    bucket_ms: u128,
) -> Vec<HostRouteGroup> {
    let mut groups = BTreeMap::<RouteGroupKey<'a>, RouteGroupBuilder<'a>>::new();
    for assessment in assessments {
        if assessment.candidates.is_empty() {
            continue;
        }
        let key = RouteGroupKey {
            protocol: assessment.protocol.as_deref(),
            vantage: assessment.vantage.as_deref(),
            endpoint: endpoint(assessment),
            bucket_start_unix_ms: bucket_start(assessment.observed_unix_ms, bucket_ms),
        };
        let slot = groups.entry(key).or_default();
        slot.raw_observations += 1;
        slot.providers.extend(
            assessment
                .candidates
                .iter()
                .map(|candidate| candidate.provider.as_str()),
        );
        update_time_range(
            &mut slot.first_observed_unix_ms,
            &mut slot.last_observed_unix_ms,
            assessment.observed_unix_ms,
        );
    }

    groups
        .into_iter()
        .map(|(key, built)| HostRouteGroup {
            protocol: key.protocol.map(str::to_owned),
            vantage: key.vantage.map(str::to_owned),
            endpoint: key.endpoint.map(|ip| ip.to_string()),
            bucket_start_unix_ms: key.bucket_start_unix_ms,
            providers: built.providers.into_iter().map(str::to_owned).collect(),
            raw_observations: built.raw_observations,
            first_observed_unix_ms: built.first_observed_unix_ms,
            last_observed_unix_ms: built.last_observed_unix_ms,
        })
        .collect()
}

fn count_provider_groups(groups: &[HostSupportGroup], provider: &str) -> usize {
    let first = groups.partition_point(|group| group.provider.as_str() < provider);
    let end = groups[first..].partition_point(|group| group.provider == provider);
    end
}

#[expect(
    clippy::too_many_lines,
    reason = "hostname fusion is one ordered state transition over current, historical, and corroborating evidence"
)]
pub fn aggregate_host(
    host: impl Into<String>,
    assessments: &[EndpointAssessment],
    config: HostAggregationConfig,
) -> HostAssessment {
    let latest_provider_observed_unix_ms = assessments
        .iter()
        .filter(|assessment| has_provider_candidates(assessment))
        .filter_map(|assessment| assessment.observed_unix_ms)
        .max();

    let current_basis = if latest_provider_observed_unix_ms.is_some() {
        HostFreshnessBasis::TrailingWindow
    } else if assessments.iter().any(has_provider_candidates) {
        HostFreshnessBasis::UntimedEvidence
    } else {
        HostFreshnessBasis::NoProviderEvidence
    };

    let current = assessments
        .iter()
        .filter(|assessment| {
            is_current(
                assessment,
                latest_provider_observed_unix_ms,
                config.freshness_window_ms,
            )
        })
        .collect::<Vec<_>>();

    let historical_provider_set = assessments
        .iter()
        .flat_map(|assessment| assessment.candidates.iter())
        .map(|candidate| candidate.provider.clone())
        .collect::<BTreeSet<_>>();
    let current_provider_set = current
        .iter()
        .flat_map(|assessment| assessment.candidates.iter())
        .map(|candidate| candidate.provider.clone())
        .collect::<BTreeSet<_>>();

    let historical_support_groups = collect_support_groups(
        assessments.iter(),
        config.support_bucket_ms,
        &historical_provider_set,
    );
    let current_support_groups = collect_support_groups(
        assessments.iter().filter(|assessment| {
            is_corroborating_current(
                assessment,
                latest_provider_observed_unix_ms,
                config.freshness_window_ms,
            )
        }),
        config.support_bucket_ms,
        &current_provider_set,
    );
    let current_route_groups =
        collect_route_groups(current.iter().copied(), config.support_bucket_ms);

    let mut memberships = BTreeMap::<String, MembershipBuilder>::new();
    for assessment in assessments {
        let current_assessment = is_current(
            assessment,
            latest_provider_observed_unix_ms,
            config.freshness_window_ms,
        );
        let endpoint = endpoint(assessment);
        for candidate in &assessment.candidates {
            let slot = memberships.entry(candidate.provider.clone()).or_default();
            slot.historical_originating_channels
                .extend(candidate.originating_channels.iter().copied());
            slot.historical_corroborating_channels
                .extend(candidate.corroborating_channels.iter().copied());
            update_time_range(
                &mut slot.first_observed_unix_ms,
                &mut slot.last_observed_unix_ms,
                assessment.observed_unix_ms,
            );
            if current_assessment {
                if let Some(protocol) = &assessment.protocol {
                    let _ = slot.current_protocols.insert(protocol.clone());
                }
                slot.current_originating_channels
                    .extend(candidate.originating_channels.iter().copied());
                slot.current_corroborating_channels
                    .extend(candidate.corroborating_channels.iter().copied());
                if let Some(vantage) = &assessment.vantage {
                    let _ = slot.current_vantages.insert(vantage.clone());
                }
                if let Some(endpoint) = endpoint {
                    let _ = slot.current_endpoints.insert(endpoint);
                }
            }
        }
    }

    // Confirmatory-only signals may strengthen a provider that was originated
    // elsewhere on this hostname, but can never create membership themselves.
    for assessment in assessments {
        let current_assessment = is_corroborating_current(
            assessment,
            latest_provider_observed_unix_ms,
            config.freshness_window_ms,
        );
        let assessment_endpoint = endpoint(assessment);
        for signal in &assessment.unanchored_corroborating_signals {
            if signal.channel != ProviderEvidenceChannel::TlsMorphology
                || !historical_provider_set.contains(&signal.provider)
            {
                continue;
            }
            let slot = memberships.entry(signal.provider.clone()).or_default();
            let _ = slot
                .historical_corroborating_channels
                .insert(signal.channel);
            update_time_range(
                &mut slot.first_observed_unix_ms,
                &mut slot.last_observed_unix_ms,
                assessment.observed_unix_ms,
            );
            if current_assessment && current_provider_set.contains(&signal.provider) {
                let _ = slot.current_corroborating_channels.insert(signal.channel);
                if let Some(protocol) = &assessment.protocol {
                    let _ = slot.current_protocols.insert(protocol.clone());
                }
                if let Some(vantage) = &assessment.vantage {
                    let _ = slot.current_vantages.insert(vantage.clone());
                }
                if let Some(endpoint) = assessment_endpoint {
                    let _ = slot.current_endpoints.insert(endpoint);
                }
            }
        }
    }

    let current_memberships = current_provider_set
        .iter()
        .filter_map(|provider| {
            let built = memberships.get(provider)?;
            let current_channels = built
                .current_originating_channels
                .union(&built.current_corroborating_channels)
                .take(2)
                .count();
            let historical_channels = built
                .historical_originating_channels
                .union(&built.historical_corroborating_channels)
                .take(2)
                .count();
            let support = if current_channels >= 2 {
                HostProviderSupport::CrossChannelCorroborated
            } else if historical_channels >= 2 {
                HostProviderSupport::WithHistoricalCrossChannelCorroboration
            } else {
                HostProviderSupport::OriginatingEvidence
            };
            Some(HostProviderMembership {
                provider: provider.clone(),
                support,
                current_originating_channels: built
                    .current_originating_channels
                    .iter()
                    .copied()
                    .collect(),
                current_corroborating_channels: built
                    .current_corroborating_channels
                    .iter()
                    .copied()
                    .collect(),
                historical_originating_channels: built
                    .historical_originating_channels
                    .iter()
                    .copied()
                    .collect(),
                historical_corroborating_channels: built
                    .historical_corroborating_channels
                    .iter()
                    .copied()
                    .collect(),
                current_independent_group_count: count_provider_groups(
                    &current_support_groups,
                    provider,
                ),
                historical_independent_group_count: count_provider_groups(
                    &historical_support_groups,
                    provider,
                ),
                current_protocols: built.current_protocols.iter().cloned().collect(),
                current_vantages: built.current_vantages.iter().cloned().collect(),
                current_endpoints: built
                    .current_endpoints
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                first_observed_unix_ms: built.first_observed_unix_ms,
                last_observed_unix_ms: built.last_observed_unix_ms,
            })
        })
        .collect::<Vec<_>>();

    let state = match current_provider_set.len() {
        0 => HostProviderState::Unresolved,
        1 => HostProviderState::SingleCurrentProvider,
        _ => HostProviderState::MultipleCurrentProvidersOrPathSplit,
    };

    HostAssessment {
        classifier: HOST_FUSION_VERSION.into(),
        host: host.into(),
        freshness_window_ms: config.freshness_window_ms,
        support_bucket_ms: config.support_bucket_ms,
        current_basis,
        latest_provider_observed_unix_ms,
        state,
        current_provider_set: current_provider_set.into_iter().collect(),
        historical_provider_set: historical_provider_set.into_iter().collect(),
        current_memberships,
        current_support_groups,
        historical_support_groups,
        current_route_groups,
        raw_endpoint_assessments: assessments.len(),
    }
}

fn observation_host(observation: &Observation) -> Option<String> {
    observation
        .final_uri
        .as_deref()
        .and_then(crate::model::host_from_url)
        .or_else(|| crate::model::host_from_url(&observation.target))
}

#[must_use = "the aggregated assessments are returned rather than stored"]
pub fn aggregate_observations(
    observations: &[Observation],
    config: HostAggregationConfig,
) -> Vec<HostAssessment> {
    let mut grouped = BTreeMap::<String, Vec<EndpointAssessment>>::new();
    for observation in observations {
        let Some(host) = observation_host(observation) else {
            continue;
        };
        // Stored assessments may have been created by an older fusion policy.
        // Recompute from the original observation so a stale DNS vote cannot
        // resurrect an alternate route into current hostname membership.
        let assessment = assess_endpoint(&EndpointEvidence::from(observation));
        grouped.entry(host).or_default().push(assessment);
    }

    grouped
        .into_iter()
        .map(|(host, assessments)| aggregate_host(host, &assessments, config))
        .collect()
}
