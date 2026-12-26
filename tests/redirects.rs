#![cfg(feature = "active-probes")]

use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpListener;
use wireprint::{
    BuiltinTransport, Header, HyperRustlsProfileKind, Observation, PlatformKind, ProbeConfig,
    RequestProfile, TransportImplementation, TransportProfile, probe_batch,
};

async fn scripted_responses(listener: TcpListener, responses: Vec<String>) -> Result<Vec<String>> {
    let mut requests = Vec::with_capacity(responses.len());
    for response in responses {
        let (stream, _) = listener.accept().await?;
        let mut stream = BufReader::new(stream);
        let mut request = String::new();
        loop {
            let previous = request.len();
            if stream.read_line(&mut request).await? == 0 || &request[previous..] == "\r\n" {
                break;
            }
        }
        stream.get_mut().write_all(response.as_bytes()).await?;
        requests.push(request);
    }
    Ok(requests)
}

fn redirect(location: &str) -> String {
    format!(
        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

fn has_header(request: &str, name: &str, value: &str) -> bool {
    request
        .lines()
        .filter_map(|line| line.split_once(':'))
        .any(|(key, field)| key.eq_ignore_ascii_case(name) && field.trim() == value)
}

fn redirect_profile() -> RequestProfile {
    RequestProfile {
        name: "redirect-test".into(),
        role: None,
        provenance: None,
        headers: [
            ("Host", "profile.test"),
            ("Authorization", "Bearer test"),
            ("Cookie", "test=1"),
            ("User-Agent", "redirect-test"),
        ]
        .into_iter()
        .map(|(name, value)| Header {
            name: name.into(),
            value: value.into(),
        })
        .collect(),
    }
}

async fn check_redirects(transport: &TransportProfile, limit: usize) -> Result<()> {
    let a = TcpListener::bind("127.0.0.1:0").await?;
    let b = TcpListener::bind("127.0.0.2:0").await?;
    let a_addr = a.local_addr()?;
    let b_addr = b.local_addr()?;
    let target = format!("http://{a_addr}/start");
    let mut a_replies = vec![redirect("/same")];
    if limit >= 1 {
        a_replies.push(redirect(&format!("http://{b_addr}/cross")));
    }
    if limit >= 3 {
        a_replies.push("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into());
    }
    let b_replies = if limit >= 2 {
        vec![redirect(&format!("http://{a_addr}/end"))]
    } else {
        Vec::new()
    };
    let a_server = tokio::spawn(scripted_responses(a, a_replies));
    let b_server = tokio::spawn(scripted_responses(b, b_replies));
    let profile = redirect_profile();
    let config = ProbeConfig {
        max_redirects: limit,
        ..ProbeConfig::default()
    };
    let mut observations = Vec::<Observation>::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        probe_batch(
            &profile,
            transport,
            std::slice::from_ref(&target),
            &config,
            |observation| {
                observations.push(observation);
                Ok(())
            },
        ),
    )
    .await??;
    let (a_requests, b_requests) = tokio::time::timeout(Duration::from_secs(5), async {
        Ok::<_, anyhow::Error>((a_server.await??, b_server.await??))
    })
    .await??;
    let observation = &observations[0];
    assert_eq!(
        observation.redirect_chain.len(),
        limit,
        "{transport:?}: {observation:?}"
    );
    assert_eq!(observation.status, Some(if limit == 3 { 200 } else { 302 }));
    assert_eq!(observation.request_profile_headers, profile.headers);
    let dns = observation.dns.as_ref().expect("HTTP DNS provenance");
    let expected_peer = if limit == 2 { "127.0.0.2" } else { "127.0.0.1" };
    assert_eq!(dns.host, expected_peer);
    assert_eq!(dns.connection_candidates, [expected_peer]);
    assert_eq!(
        observation.selected_endpoint.as_deref(),
        Some(expected_peer)
    );
    assert_eq!(
        dns.routing_snapshot_binding(observation.selected_endpoint.as_deref()),
        wireprint::RoutingSnapshotBinding::Matched
    );
    for request in a_requests.iter().take(2) {
        assert!(has_header(request, "host", "profile.test"), "{request}");
        assert!(
            has_header(request, "authorization", "Bearer test"),
            "{request}"
        );
        assert!(has_header(request, "cookie", "test=1"), "{request}");
        assert!(
            has_header(request, "user-agent", "redirect-test"),
            "{request}"
        );
    }
    if limit >= 1 {
        assert!(!observation.redirect_chain[0].cross_origin);
        assert!(a_requests[1].starts_with("GET /same "));
    }
    if limit == 3 {
        assert!(observation.redirect_chain[1].cross_origin);
        assert!(observation.redirect_chain[2].cross_origin);
        assert_eq!(
            observation.final_uri.as_deref(),
            Some(format!("http://{a_addr}/end").as_str())
        );
        for (request, address) in [(&b_requests[0], b_addr), (&a_requests[2], a_addr)] {
            assert!(
                has_header(request, "host", &address.to_string()),
                "{request}"
            );
            assert!(
                !request.lines().any(|line| line
                    .split_once(':')
                    .is_some_and(|(key, _)| key.eq_ignore_ascii_case("authorization")
                        || key.eq_ignore_ascii_case("cookie"))),
                "{request}"
            );
            assert!(has_header(request, "user-agent", "redirect-test"));
        }
    }
    Ok(())
}

#[tokio::test]
async fn both_http_backends_share_redirect_policy_and_origin_bound_headers() -> Result<()> {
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
        for limit in [0, 1, 2, 3] {
            check_redirects(&transport, limit).await?;
        }
    }
    Ok(())
}
