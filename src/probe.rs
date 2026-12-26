use std::io;
use std::time::Duration;

use anyhow::Result;
use futures_util::TryStreamExt;
use tokio::io::BufReader;
use tokio_util::io::StreamReader;

use crate::address_family::AddressFamily;
use crate::http_probe::{HttpProbeContext, ReceivedResponse, response_headers};
use crate::http_redirect::{REQUEST_TIMEOUT, follow_http_redirects, request_headers};
use crate::model::{Observation, RedirectHop, RequestProfile};
use crate::probe_common::{capture_classified_response, emit_probe_batch, family_bind_address};
use crate::routing_context::RoutingContextCollector;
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
    let context = HttpProbeContext::new(profile, transport, config);
    let builder = wreq::Client::builder()
        .tls_info(true)
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(Duration::from_secs(8))
        .dns_resolver(context.connection_resolver.clone())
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
    emit_probe_batch(
        targets,
        config.delay,
        async |target| {
            context
                .probe(target, async |deadline, redirect_chain| {
                    send_request(&client, &context, target, deadline, redirect_chain).await
                })
                .await
        },
        emit,
    )
    .await
}

async fn send_request(
    client: &wreq::Client,
    context: &HttpProbeContext<'_>,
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
            let mut request = client.get(url.as_str());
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
    let headers = response_headers(response.headers());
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
