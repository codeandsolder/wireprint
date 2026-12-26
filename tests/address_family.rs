use wireprint::{AddressFamily, Observation};

#[test]
fn legacy_capture_defaults_to_auto_family_without_changing_endpoint_evidence() {
    let raw = include_str!("fixtures/pinterest-snapshot-divergent.json");
    let mut observation: Observation = serde_json::from_str(raw).expect("legacy observation");
    assert_eq!(observation.connection_address_family, AddressFamily::Auto);
    let before = observation
        .endpoint_assessment
        .as_ref()
        .map(|x| &x.candidates);
    assert!(
        before.is_none(),
        "compact fixture only retains source evidence"
    );

    observation.connection_address_family = AddressFamily::Ipv6;
    let json = serde_json::to_value(&observation).expect("serialize selected family");
    assert_eq!(json["connection_address_family"], "ipv6");
    let restored: Observation = serde_json::from_value(json).expect("round-trip new observation");
    assert_eq!(restored.connection_address_family, AddressFamily::Ipv6);
    assert_eq!(restored.selected_endpoint, observation.selected_endpoint);
}

#[test]
fn strict_family_has_no_cross_family_fallback() {
    let addresses = [
        "192.0.2.1:443".parse().expect("IPv4"),
        "[2001:db8::1]:443".parse().expect("IPv6"),
    ];
    assert_eq!(AddressFamily::Ipv4.filter(addresses), [addresses[0]]);
    assert_eq!(AddressFamily::Ipv6.filter(addresses), [addresses[1]]);
    assert_eq!(AddressFamily::Auto.filter(addresses), addresses);
    assert_eq!(
        AddressFamily::Ipv4.filter([addresses[1]]),
        [] as [std::net::SocketAddr; 0]
    );
    assert_eq!(
        AddressFamily::Ipv6.filter([addresses[0]]),
        [] as [std::net::SocketAddr; 0]
    );
}

#[cfg(feature = "active-probes")]
async fn serve_family_fixture(
    listener: tokio::net::TcpListener,
    seen_tx: tokio::sync::mpsc::UnboundedSender<()>,
) -> std::io::Result<()> {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    while let Ok((stream, _)) = listener.accept().await {
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            if stream.read_line(&mut line).await? == 0 || line == "\r\n" {
                break;
            }
        }
        if seen_tx.send(()).is_err() {
            break;
        }
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await?;
    }
    Ok::<(), std::io::Error>(())
}

#[cfg(feature = "active-probes")]
#[tokio::test]
async fn actual_http_connectors_reject_wrong_family_literal() -> anyhow::Result<()> {
    use std::time::Duration;
    use tokio::net::TcpListener;
    use wireprint::{
        BuiltinTransport, HyperRustlsProfileKind, PlatformKind, ProbeConfig, RequestProfile,
        TransportImplementation, TransportProfile, probe_batch,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let target = format!("http://{}/", listener.local_addr()?);
    let (seen_tx, mut seen_rx) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(serve_family_fixture(listener, seen_tx));
    let request = RequestProfile {
        name: "family-test".into(),
        role: None,
        provenance: None,
        headers: Vec::new(),
    };
    let transports = [
        BuiltinTransport::Plain.into_profile(PlatformKind::Macos),
        TransportProfile {
            name: "native-test".into(),
            provenance: None,
            implementation: Some(TransportImplementation::HyperRustls {
                profile: HyperRustlsProfileKind::Reqwest01228CompatibleRustls02342,
            }),
            observations: Vec::new(),
        },
    ];
    for transport in transports {
        let config = ProbeConfig {
            address_family: AddressFamily::Ipv6,
            ..ProbeConfig::default()
        };
        let mut observations = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(3),
            probe_batch(
                &request,
                &transport,
                std::slice::from_ref(&target),
                &config,
                |observation| {
                    observations.push(observation);
                    Ok(())
                },
            ),
        )
        .await??;
        assert_eq!(observations[0].result, "error", "{}", transport.name);
        assert!(observations[0].remote.is_none());
        let config = ProbeConfig {
            address_family: AddressFamily::Ipv4,
            ..config
        };
        let mut observations = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(3),
            probe_batch(
                &request,
                &transport,
                std::slice::from_ref(&target),
                &config,
                |observation| {
                    observations.push(observation);
                    Ok(())
                },
            ),
        )
        .await??;
        assert_eq!(observations[0].status, Some(200), "{}", transport.name);
        let observed = &observations[0];
        let dns = observed
            .dns
            .as_ref()
            .expect("both HTTP transports record DNS");
        assert_eq!(dns.host, "127.0.0.1");
        assert_eq!(dns.connection_candidates, ["127.0.0.1"]);
        assert_eq!(observed.selected_endpoint.as_deref(), Some("127.0.0.1"));
        assert_eq!(
            dns.routing_snapshot_binding(observed.selected_endpoint.as_deref()),
            wireprint::RoutingSnapshotBinding::Matched
        );
        assert!(seen_rx.try_recv().is_ok());
        let targets = [target.clone(), target.clone()];
        let failure = tokio::time::timeout(
            Duration::from_secs(3),
            probe_batch(&request, &transport, &targets, &config, |_| {
                anyhow::bail!("sink stopped")
            }),
        )
        .await?
        .expect_err("sink error propagated");
        assert_eq!(failure.to_string(), "sink stopped");
        assert!(seen_rx.try_recv().is_ok());
        assert!(
            seen_rx.try_recv().is_err(),
            "no second request after sink failure"
        );
    }
    server.abort();
    Ok(())
}
