use wireprint::{Header, Observation, passive::classify_observation};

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
    classify_observation(&mut observation, Some(body));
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
    classify_observation(&mut observation, Some(body));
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
    assert!(
        EndpointEvidence::from(&observation)
            .routing_context
            .is_empty()
    );
    assert!(samples_from_observations(std::slice::from_ref(&observation)).is_empty());
    observation.selected_endpoint = None;
    observation.remote = None;
    assert!(
        EndpointEvidence::from(&observation)
            .routing_context
            .is_empty()
    );
    Ok(())
}
