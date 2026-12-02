use wireprint::{BodyPrefix, Header, Observation, passive::classify_observation};

#[test]
fn passive_classification_reuses_real_evidence_without_new_requests() -> anyhow::Result<()> {
    let mut observation: Observation =
        serde_json::from_str(include_str!("fixtures/pinterest-snapshot-matched.json"))?;
    let dns_before = serde_json::to_value(&observation.dns)?;
    let peer_before = observation.remote.clone();
    observation.status = Some(403);
    observation.response_headers = vec![
        Header {
            name: "cf-mitigated".into(),
            value: "challenge".into(),
        },
        Header {
            name: "content-type".into(),
            value: "text/html".into(),
        },
    ];
    let body = b"<html>challenge</html>";
    classify_observation(&mut observation, Some(BodyPrefix::Decoded(body)))?;
    assert_eq!(
        observation.outcome.as_ref().map(|outcome| &outcome.kind),
        Some(&wireprint::OutcomeKind::Challenge)
    );
    assert_eq!(observation.body_captured_bytes, Some(body.len()));
    assert!(observation.body_prefix_sha256.is_some());
    assert!(observation.body_template_sha256.is_some());
    assert!(observation.body_prefix.is_none());
    assert!(observation.endpoint_assessment.is_some());
    assert_eq!(observation.remote, peer_before);
    assert_eq!(serde_json::to_value(&observation.dns)?, dns_before);
    let first = serde_json::to_value(&observation)?;
    classify_observation(&mut observation, Some(BodyPrefix::Decoded(body)))?;
    assert_eq!(serde_json::to_value(&observation)?, first);
    Ok(())
}

#[test]
fn replay_only_attributes_routing_context_to_its_bound_resource() -> anyhow::Result<()> {
    use wireprint::{
        EndpointEvidence, RoutingContext, RoutingContextSnapshot, samples_from_observations,
    };
    let mut observation: Observation =
        serde_json::from_str(include_str!("fixtures/pinterest-snapshot-divergent.json"))?;
    let snapshot = RoutingContextSnapshot {
        classifier: "test".into(),
        source: "test".into(),
        resource: "23.197.161.35".into(),
        observed_unix_ms: 1,
        lookup_reused: false,
        contexts: [
            ("23.197.161.123/24", 1),
            ("198.51.100.0/24", 2),
            ("2001:db8::/32", 3),
            ("invalid", 4),
        ]
        .into_iter()
        .map(|(prefix, asn)| RoutingContext {
            prefix: Some(prefix.into()),
            asn: Some(asn),
            as_name: None,
            evidence: Vec::new(),
        })
        .collect(),
        error: None,
    };
    observation.routing_context_snapshot = Some(snapshot.clone());
    let evidence = EndpointEvidence::from(&observation);
    assert_eq!(evidence.routing_context.len(), 1);
    assert_eq!(
        evidence.routing_context[0].prefix.as_deref(),
        Some("23.197.161.0/24")
    );
    let samples = samples_from_observations(std::slice::from_ref(&observation));
    assert_eq!(samples[0].contexts, evidence.routing_context);
    assert_eq!(
        observation.routing_context_snapshot.as_ref(),
        Some(&snapshot)
    );

    observation.selected_endpoint = Some("198.51.100.1".into());
    assert_eq!(
        EndpointEvidence::from(&observation).routing_context,
        [] as [wireprint::RoutingContext; 0]
    );
    assert_eq!(
        samples_from_observations(std::slice::from_ref(&observation)),
        [] as [wireprint::RoutingAuditSample; 0]
    );
    observation.selected_endpoint = None;
    observation.remote = None;
    assert_eq!(
        EndpointEvidence::from(&observation).routing_context,
        [] as [wireprint::RoutingContext; 0]
    );
    Ok(())
}

#[test]
fn raw_transport_shapes_replace_cached_provider_labels() -> anyhow::Result<()> {
    use wireprint::{
        EndpointEvidence, H2Setting, H3FingerprintMatch, H3FingerprintMatchKind,
        ProviderEvidenceChannel, ProviderSignal, classify_h2_preface, classify_h3_quic,
    };
    let mut observation: Observation =
        serde_json::from_str(include_str!("fixtures/pinterest-snapshot-matched.json"))?;
    let mut h2 = classify_h2_preface(
        true,
        vec![
            H2Setting { id: 3, value: 100 },
            H2Setting {
                id: 4,
                value: 65_536,
            },
            H2Setting {
                id: 5,
                value: 16_777_215,
            },
        ],
        Some(2_147_418_112),
        Some(true),
        true,
    );
    h2.classifier = "obsolete".into();
    h2.exact_match = None;
    h2.effective_connection_window = 0;
    h2.control_order.clear();
    observation.h2_server_preface = Some(h2);
    let mut h3 = classify_h3_quic(1, "h3", Vec::new(), &[])?;
    h3.exact_match = Some(H3FingerprintMatch {
        name: "stale".into(),
        kind: H3FingerprintMatchKind::Exact,
        provider_family: Some("fastly".into()),
        implementation_family: None,
    });
    observation.h3_server_fingerprint = Some(h3);
    observation.provider_signals.push(ProviderSignal {
        provider: "fastly".into(),
        channel: ProviderEvidenceChannel::H3Transport,
        classifier: "obsolete".into(),
        evidence: vec!["stale".into()],
    });
    let current = EndpointEvidence::from(&observation).provider_signals;
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].provider, "cloudflare");
    assert_eq!(current[0].channel, ProviderEvidenceChannel::H2Transport);

    classify_observation(&mut observation, None)?;
    assert_eq!(observation.provider_signals, current);
    assert_eq!(
        observation
            .h2_server_preface
            .as_ref()
            .and_then(|preface| preface.exact_match.as_ref())
            .and_then(|matched| matched.provider_family.as_deref()),
        Some("cloudflare")
    );
    assert!(
        observation
            .h3_server_fingerprint
            .as_ref()
            .is_some_and(|fingerprint| fingerprint.exact_match.is_none())
    );
    Ok(())
}

#[test]
fn malformed_saved_h3_wire_cannot_vote_or_partially_modify_replay() -> anyhow::Result<()> {
    use wireprint::{
        EndpointEvidence, ProviderEvidenceChannel, ProviderSignal, QuicTransportParameterWire,
        classify_h3_quic,
    };
    let mut observation: Observation =
        serde_json::from_str(include_str!("fixtures/pinterest-snapshot-matched.json"))?;
    let mut fingerprint = classify_h3_quic(1, "h3", Vec::new(), &[])?;
    fingerprint
        .transport_parameter_wire
        .push(QuicTransportParameterWire {
            id: 27,
            length: 1,
            raw_hex: "+1".into(),
        });
    observation.h3_server_fingerprint = Some(fingerprint);
    observation.provider_signals.push(ProviderSignal {
        provider: "fastly".into(),
        channel: ProviderEvidenceChannel::H3Transport,
        classifier: "obsolete".into(),
        evidence: vec!["stale".into()],
    });
    assert!(
        EndpointEvidence::from(&observation)
            .provider_signals
            .iter()
            .all(|signal| signal.channel != ProviderEvidenceChannel::H3Transport)
    );
    let before = serde_json::to_value(&observation)?;
    assert!(classify_observation(&mut observation, None).is_err());
    assert_eq!(serde_json::to_value(&observation)?, before);
    Ok(())
}

#[test]
fn inconsistent_h2_ack_metadata_cannot_invent_an_ack() {
    let preface = wireprint::classify_h2_preface(true, vec![], Some(1), Some(false), false);
    assert_eq!(preface.control_order, [] as [wireprint::H2ControlFrame; 0]);
    assert!(preface.exact_match.is_none());
}

#[test]
fn opaque_and_bodyless_replay_never_promote_embedded_body_markers() -> anyhow::Result<()> {
    let mut observation: Observation =
        serde_json::from_str(include_str!("fixtures/pinterest-snapshot-matched.json"))?;
    let body = br"<script id=anubis_version></script><script id=anubis_challenge>";
    for (status, headers, opaque) in [
        (
            200,
            vec![Header {
                name: "Content-Type".into(),
                value: "image/png; filename=html".into(),
            }],
            false,
        ),
        (
            200,
            vec![
                Header {
                    name: "Content-Encoding".into(),
                    value: "gzip".into(),
                },
                Header {
                    name: "Content-Type".into(),
                    value: "text/html".into(),
                },
            ],
            true,
        ),
        (
            204,
            vec![Header {
                name: "Content-Type".into(),
                value: "text/html".into(),
            }],
            false,
        ),
    ] {
        observation.status = Some(status);
        observation.response_headers = headers;
        observation.body_truncated = Some(true);
        let prefix = if opaque {
            BodyPrefix::Opaque(body)
        } else {
            BodyPrefix::Decoded(body)
        };
        classify_observation(&mut observation, Some(prefix))?;
        assert_eq!(
            observation.outcome.as_ref().map(|outcome| &outcome.kind),
            Some(&wireprint::OutcomeKind::ContentLike)
        );
        assert!(
            !observation
                .path_elements
                .iter()
                .any(|element| element.product == "anubis")
        );
        assert_eq!(observation.body_captured_bytes, Some(body.len()));
        assert!(observation.body_prefix_sha256.is_some());
        assert!(observation.body_template_sha256.is_none());
        assert!(observation.body_truncated.is_none());
    }
    Ok(())
}

#[test]
fn decoded_browser_capture_keeps_original_wire_coding_headers() -> anyhow::Result<()> {
    let mut observation: Observation =
        serde_json::from_str(include_str!("fixtures/pinterest-snapshot-matched.json"))?;
    let body = br"<script id=anubis_version></script><script id=anubis_challenge>";
    observation.status = Some(200);
    observation.response_headers = vec![
        Header {
            name: "Content-Encoding".into(),
            value: "gzip".into(),
        },
        Header {
            name: "Content-Type".into(),
            value: "text/html".into(),
        },
    ];
    let original = observation.response_headers.clone();
    classify_observation(&mut observation, Some(BodyPrefix::Decoded(body)))?;
    assert_eq!(
        observation.outcome.as_ref().map(|outcome| &outcome.kind),
        Some(&wireprint::OutcomeKind::Challenge)
    );
    assert!(observation.body_template_sha256.is_some());
    assert_eq!(observation.response_headers, original);
    Ok(())
}
