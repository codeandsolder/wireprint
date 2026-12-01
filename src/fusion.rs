use std::collections::{BTreeMap, BTreeSet};

use crate::model::{
    EndpointAssessment, EndpointEvidence, PathElement, PathElementRole, ProviderCandidate,
    ProviderEvidenceChannel, ProviderSupport, TerminationState,
};

pub const ENDPOINT_FUSION_VERSION: &str = "builtin-endpoint-v5";

impl ProviderEvidenceChannel {
    const fn originates_termination(self) -> bool {
        !matches!(self, Self::TlsMorphology)
    }
}

#[derive(Debug, Default)]
struct CandidateBuilder {
    originating: BTreeSet<ProviderEvidenceChannel>,
    corroborating: BTreeSet<ProviderEvidenceChannel>,
    evidence: BTreeSet<String>,
}

fn push_path_element(target: &mut Vec<PathElement>, incoming: &PathElement) {
    if let Some(existing) = target.iter_mut().find(|item| {
        item.role == incoming.role
            && item.product == incoming.product
            && item.classifier == incoming.classifier
    }) {
        for evidence in &incoming.evidence {
            if !existing.evidence.contains(evidence) {
                existing.evidence.push(evidence.clone());
            }
        }
        return;
    }
    target.push(incoming.clone());
}

fn add_signal<'a>(
    candidates: &mut BTreeMap<&'a str, CandidateBuilder>,
    provider: &'a str,
    channel: ProviderEvidenceChannel,
    evidence: impl IntoIterator<Item = String>,
) {
    let slot = candidates.entry(provider).or_default();
    if channel.originates_termination() {
        let _ = slot.originating.insert(channel);
    } else {
        let _ = slot.corroborating.insert(channel);
    }
    slot.evidence.extend(evidence);
}

fn add_routing_elements<'a>(
    candidates: &mut BTreeMap<&'a str, CandidateBuilder>,
    path_elements: &mut Vec<PathElement>,
    evidence: &'a EndpointEvidence,
) {
    for element in &evidence.routing_elements {
        push_path_element(path_elements, element);
        if element.role == PathElementRole::EdgeProvider {
            let bound = element
                .evidence
                .iter()
                .filter(|token| evidence.routing_bound_evidence.contains(*token))
                .cloned();
            let mut bound = bound.peekable();
            if bound.peek().is_some() {
                add_signal(
                    candidates,
                    &element.product,
                    ProviderEvidenceChannel::RoutingDns,
                    bound,
                );
            }
        }
    }
}

fn refine_azure_candidate(candidates: &mut BTreeMap<&str, CandidateBuilder>) {
    // A broad Azure edge namespace can refine to Front Door only when
    // both claims have independent peer-bound DNS evidence. Never transfer
    // a matching A record's broad claim to a divergent AAAA alias.
    if candidates.get("azure-front-door").is_some_and(|specific| {
        specific
            .originating
            .contains(&ProviderEvidenceChannel::RoutingDns)
    }) && candidates.get("azure-cloud-edge").is_some_and(|family| {
        family.originating.len() == 1
            && family
                .originating
                .contains(&ProviderEvidenceChannel::RoutingDns)
            && family.corroborating.is_empty()
    }) && let Some(family) = candidates.remove("azure-cloud-edge")
        && let Some(specific) = candidates.get_mut("azure-front-door")
    {
        specific.evidence.extend(family.evidence);
    }
}

/// Fuse one concrete endpoint/vantage observation without inventing hop order.
///
/// Response metadata, provider-managed DNS names and H2/H3 provider-family signals
/// may originate a termination candidate. TLS morphology is confirmatory-only.
/// Application-platform and middleware path elements remain participation claims
/// and are preserved verbatim rather than being promoted into outer providers.
#[must_use = "the assessment is returned rather than stored"]
pub fn assess_endpoint(evidence: &EndpointEvidence) -> EndpointAssessment {
    let mut candidates = BTreeMap::<&str, CandidateBuilder>::new();
    let mut path_elements = Vec::new();

    for element in &evidence.response_elements {
        push_path_element(&mut path_elements, element);
        if element.role == PathElementRole::EdgeProvider {
            add_signal(
                &mut candidates,
                &element.product,
                ProviderEvidenceChannel::ResponseMetadata,
                element.evidence.clone(),
            );
        }
    }

    add_routing_elements(&mut candidates, &mut path_elements, evidence);

    for signal in &evidence.provider_signals {
        if signal.channel == ProviderEvidenceChannel::RoutingDns {
            let bound = signal
                .evidence
                .iter()
                .filter(|token| evidence.routing_bound_evidence.contains(*token))
                .cloned();
            let mut bound = bound.peekable();
            if bound.peek().is_some() {
                add_signal(&mut candidates, &signal.provider, signal.channel, bound);
            }
            continue;
        }
        if signal.channel.originates_termination() {
            add_signal(
                &mut candidates,
                &signal.provider,
                signal.channel,
                signal.evidence.clone(),
            );
        }
    }

    let mut unanchored = Vec::new();
    for signal in evidence
        .provider_signals
        .iter()
        .filter(|signal| !signal.channel.originates_termination())
    {
        if candidates.contains_key(signal.provider.as_str()) {
            add_signal(
                &mut candidates,
                &signal.provider,
                signal.channel,
                signal.evidence.clone(),
            );
        } else {
            unanchored.push(signal.clone());
        }
    }

    refine_azure_candidate(&mut candidates);

    let candidates = candidates
        .into_iter()
        .map(|(provider, built)| {
            let support = if built.originating.len() + built.corroborating.len() >= 2 {
                ProviderSupport::CrossChannelCorroborated
            } else {
                ProviderSupport::OriginatingEvidence
            };
            ProviderCandidate {
                provider: provider.to_owned(),
                support,
                originating_channels: built.originating.into_iter().collect(),
                corroborating_channels: built.corroborating.into_iter().collect(),
                evidence: built.evidence.into_iter().collect(),
            }
        })
        .collect::<Vec<_>>();

    let state = match candidates.len() {
        0 => TerminationState::Unresolved,
        1 => TerminationState::SingleCandidate,
        _ => TerminationState::MultipleCandidates,
    };

    EndpointAssessment {
        classifier: ENDPOINT_FUSION_VERSION.into(),
        target: evidence.target.clone(),
        observed_unix_ms: evidence.observed_unix_ms,
        vantage: evidence.vantage.clone(),
        protocol: evidence.protocol.clone(),
        selected_endpoint: evidence.selected_endpoint.clone(),
        actual_peer: evidence.actual_peer.clone(),
        routing_snapshot_binding: evidence.routing_snapshot_binding,
        state,
        candidates,
        path_elements,
        unanchored_corroborating_signals: unanchored,
        routing_context: evidence.routing_context.clone(),
    }
}
