use std::io;
use std::time::{Duration, Instant};

use anyhow::Result;
use futures_util::TryStreamExt;
use tokio::io::BufReader;
use tokio_util::io::StreamReader;

use crate::address_family::AddressFamily;
use crate::dns::{
    RecordingResolver, RoutingDnsSnapshot, RoutingDnsSnapshotter, build_dns_provenance,
    selected_endpoint,
};
use crate::h2::provider_signals as h2_provider_signals;
use crate::http_redirect::{REQUEST_TIMEOUT, follow_http_redirects, request_headers};
use crate::model::{
    DnsProvenance, Header, Observation, PathElement, RedirectHop, RequestProfile,
    lookup_host_from_url,
};
use crate::probe_common::{
    capture_classified_response, emit_probe_batch, family_bind_address, finalize_observation,
    unix_ms,
};
use crate::routing::detect_routing_snapshot_elements;
use crate::routing_context::{
    RoutingContextCollector, enrich_observation as enrich_routing_context,
};
use crate::transport::{TransportImplementation, TransportProfile};

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub body_bytes: usize,
    pub delay: Duration,
    /// Number of redirects to follow; zero observes the requested response directly.
    pub max_redirects: usize,
    pub address_family: AddressFamily,
    pub vantage: Option<String>,
    pub routing_context_collector: Option<RoutingContextCollector>,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            body_bytes: 64 * 1024,
            delay: Duration::from_millis(250),
            max_redirects: 0,
            address_family: AddressFamily::Auto,
            vantage: None,
            routing_context_collector: None,
        }
    }
}

/// Probe a batch of targets with one request and transport profile.
///
/// # Errors
///
/// Returns an error when the selected transport cannot be configured, its client cannot be built,
/// or the observation sink fails. The sink is called before beginning the next probe.
pub async fn probe_batch(
    profile: &RequestProfile,
    transport: &TransportProfile,
    targets: &[String],
    config: &ProbeConfig,
    emit: impl FnMut(Observation) -> Result<()>,
) -> Result<()> {
    if matches!(
        transport.implementation.as_ref(),
        Some(TransportImplementation::HyperRustls { .. })
    ) {
        return crate::hyper_probe::probe_batch_hyper_rustls(
            profile, transport, targets, config, emit,
        )
        .await;
    }
    let connection_resolver = RecordingResolver::new(config.address_family);
    let routing_resolver = RoutingDnsSnapshotter::new();
    let builder = wreq::Client::builder()
        .tls_info(true)
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(Duration::from_secs(8))
        .dns_resolver(connection_resolver.clone())
        .local_address(family_bind_address(config.address_family));
    // Keep representation decoding in the shared observer, not the HTTP client.
    let client = transport
        .configure(builder)?
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .redirect(wreq::redirect::Policy::none())
        .build()?;
    let context = WreqProbeContext {
        client: &client,
        connection_resolver: &connection_resolver,
        routing_resolver: &routing_resolver,
        profile,
        transport,
        config,
    };
    emit_probe_batch(
        targets,
        config.delay,
        async |target| probe_one(&context, target).await,
        emit,
    )
    .await
}

struct WreqProbeContext<'a> {
    client: &'a wreq::Client,
    connection_resolver: &'a RecordingResolver,
    routing_resolver: &'a RoutingDnsSnapshotter,
    profile: &'a RequestProfile,
    transport: &'a TransportProfile,
    config: &'a ProbeConfig,
}

#[expect(
    clippy::too_many_lines,
    reason = "the request/response evidence state machine is easier to audit when its ordering remains contiguous"
)]
async fn probe_one(context: &WreqProbeContext<'_>, target: &str) -> Observation {
    let connection_resolver = context.connection_resolver;
    let routing_resolver = context.routing_resolver;
    let profile = context.profile;
    let transport = context.transport;
    let vantage = context.config.vantage.clone();
    let routing_context_collector = context.config.routing_context_collector.as_ref();
    let started = Instant::now();
    let observed_unix_ms = unix_ms();
    let deadline = tokio::time::Instant::from_std(started) + REQUEST_TIMEOUT;
    let mut redirect_chain = Vec::new();
    let resolver_cursor = connection_resolver.cursor();
    let target_host = lookup_host_from_url(target);

    let routing_future = async {
        match target_host.as_deref() {
            Some(host) => Some(routing_resolver.capture(host, Some(deadline)).await),
            None => None,
        }
    };

    let request_future = send_request(context, target, deadline, &mut redirect_chain);
    let (response, target_routing) = tokio::join!(request_future, routing_future);
    let response = match response {
        Ok(response) => response,
        Err(error) => {
            let dns = target_host
                .as_deref()
                .zip(target_routing)
                .map(|(host, routing)| {
                    dns_for_host(connection_resolver, host, resolver_cursor, routing)
                });
            let routing_elements = routing_elements_for_dns(dns.as_ref());
            let observation = Observation {
                target: target.into(),
                observed_unix_ms,
                vantage,
                connection_address_family: context.config.address_family,
                request_profile: profile.name.clone(),
                request_role: profile.role.clone(),
                request_provenance: profile.provenance.clone(),
                request_profile_headers: profile.headers.clone(),
                transport_profile: transport.name.clone(),
                transport: Some(transport.clone()),
                platform: transport.platform().map(|value| value.name().into()),
                result: "error".into(),
                elapsed_ms: started.elapsed().as_millis(),
                status: None,
                http_version: None,
                transport_protocol: None,
                final_uri: None,
                redirect_chain,
                remote: None,
                selected_endpoint: None,
                dns,
                response_headers: Vec::new(),
                cf_ray_provenance: None,
                path_elements: Vec::new(),
                routing_elements,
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
                error: Some(format!("{error:#}")),
            };
            return finalize_observation(observation);
        }
    };

    let ReceivedResponse {
        status,
        http_version,
        final_uri,
        remote_addr,
        h2_server_preface,
        captured,
    } = response;
    let final_host = lookup_host_from_url(&final_uri).or_else(|| target_host.clone());
    let remote = remote_addr.map(|value| value.to_string());
    let provider_signals = h2_server_preface
        .as_ref()
        .map_or_default(h2_provider_signals);
    let routing = match (&target_host, &final_host, target_routing) {
        (Some(target_host), Some(final_host), Some(snapshot)) if target_host == final_host => {
            Some(snapshot)
        }
        (_, Some(final_host), _) => {
            Some(routing_resolver.capture(final_host, Some(deadline)).await)
        }
        _ => None,
    };
    let dns = final_host
        .as_deref()
        .zip(routing)
        .map(|(host, routing)| dns_for_host(connection_resolver, host, resolver_cursor, routing));
    let selected_endpoint = selected_endpoint(remote_addr, dns.as_ref());
    let routing_elements = routing_elements_for_dns(dns.as_ref());

    let mut observation = Observation {
        target: target.into(),
        observed_unix_ms,
        vantage,
        connection_address_family: context.config.address_family,
        request_profile: profile.name.clone(),
        request_role: profile.role.clone(),
        request_provenance: profile.provenance.clone(),
        request_profile_headers: profile.headers.clone(),
        transport_profile: transport.name.clone(),
        transport: Some(transport.clone()),
        platform: transport.platform().map(|value| value.name().into()),
        result: if captured.error.is_some() {
            "partial_response"
        } else {
            "response"
        }
        .into(),
        elapsed_ms: started.elapsed().as_millis(),
        status: Some(status),
        http_version: Some(http_version),
        transport_protocol: None,
        final_uri: Some(final_uri),
        redirect_chain,
        remote,
        selected_endpoint,
        dns,
        response_headers: captured.headers,
        cf_ray_provenance: captured.cf_ray_provenance,
        path_elements: captured.path_elements,
        routing_elements,
        provider_signals,
        routing_context_snapshot: None,
        h2_server_preface,
        h3_server_fingerprint: None,
        tls_server_morphology: None,
        endpoint_assessment: None,
        body_captured_bytes: Some(captured.captured_bytes),
        body_prefix_sha256: Some(captured.evidence.sha256),
        body_template_sha256: captured.evidence.template_sha256,
        body_template_normalizer: captured.evidence.template_normalizer,
        body_prefix: captured.evidence.prefix,
        body_truncated: Some(captured.truncated),
        outcome: Some(captured.outcome),
        error: captured.error,
    };
    if let Some(collector) = routing_context_collector {
        enrich_routing_context(&mut observation, collector, Some(deadline)).await;
    }
    finalize_observation(observation)
}

struct ReceivedResponse {
    status: u16,
    http_version: String,
    final_uri: String,
    remote_addr: Option<std::net::SocketAddr>,
    h2_server_preface: Option<crate::h2::H2ServerPreface>,
    captured: crate::probe_common::ClassifiedResponse,
}

async fn send_request(
    context: &WreqProbeContext<'_>,
    target: &str,
    deadline: tokio::time::Instant,
    redirect_chain: &mut Vec<RedirectHop>,
) -> Result<ReceivedResponse> {
    let profile = context.profile;
    let transport = context.transport;
    let auto_encoding = matches!(
        transport.implementation,
        Some(TransportImplementation::Builtin { .. })
    );
    let (response, destination) = follow_http_redirects(
        target,
        context.config.max_redirects,
        deadline,
        redirect_chain,
        async |url, allow_origin_bound| {
            let mut request = context.client.get(url.as_str());
            let range = profile
                .headers
                .iter()
                .any(|header| header.name.eq_ignore_ascii_case("range"));
            for header in request_headers(profile, allow_origin_bound) {
                if !(auto_encoding && range && header.name.eq_ignore_ascii_case("accept-encoding"))
                {
                    request = request.header(header.name.as_str(), header.value.as_str());
                }
            }
            if auto_encoding {
                if range {
                    request = request.header("accept-encoding", "identity");
                } else if !profile
                    .headers
                    .iter()
                    .any(|header| header.name.eq_ignore_ascii_case("accept-encoding"))
                {
                    request = request.header("accept-encoding", "gzip,deflate,br");
                }
            }
            Ok(request.send().await?)
        },
        |response: &wreq::Response| (response.status().as_u16(), response.headers()),
    )
    .await?;

    let status = response.status().as_u16();
    let http_version = format!("{:?}", response.version());
    let final_uri = destination.to_string();
    let remote_addr = response.remote_addr();
    let content_length = response.content_length();
    let h2_server_preface = crate::passive::h2_from_wreq_response(&response);
    let headers = response
        .headers()
        .iter()
        .map(|(key, value)| Header {
            name: key.as_str().to_ascii_lowercase(),
            value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
        })
        .collect::<Vec<_>>();
    let stream = response
        .bytes_stream()
        .map_err(|error| io::Error::other(error.to_string()));
    let reader = BufReader::new(StreamReader::new(stream));
    let captured = capture_classified_response(
        reader,
        headers,
        context.config.body_bytes,
        content_length,
        status,
        Some(deadline),
    )
    .await;

    Ok(ReceivedResponse {
        status,
        http_version,
        final_uri,
        remote_addr,
        h2_server_preface,
        captured,
    })
}

fn dns_for_host(
    connection_resolver: &RecordingResolver,
    host: &str,
    cursor: u64,
    routing: RoutingDnsSnapshot,
) -> DnsProvenance {
    let connection = connection_resolver.latest(host);
    build_dns_provenance(host, cursor, connection.as_ref(), routing)
}

fn routing_elements_for_dns(dns: Option<&DnsProvenance>) -> Vec<PathElement> {
    dns.map_or_default(detect_routing_snapshot_elements)
}
