use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use bytes::Bytes;
use futures_util::TryStreamExt;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{
        Client,
        connect::{
            HttpConnector, HttpInfo,
            dns::{GaiResolver, Name},
        },
    },
    rt::TokioExecutor,
};
use tokio::io::BufReader;
use tokio_util::io::StreamReader;
use tower_service::Service;
use url::Url;

use crate::address_family::AddressFamily;
use crate::http_redirect::{REQUEST_TIMEOUT, follow_http_redirects, request_headers};
use crate::model::{Header, Observation, RequestProfile};
use crate::probe::ProbeConfig;
use crate::probe_common::{
    capture_classified_response, emit_probe_batch, family_bind_address, finalize_observation,
    unix_ms,
};
use crate::routing_context::enrich_observation as enrich_routing_context;
use crate::transport::{HyperRustlsProfileKind, TransportImplementation, TransportProfile};

#[derive(Clone)]
struct FamilyGaiResolver {
    inner: GaiResolver,
    family: AddressFamily,
}

impl Service<Name> for FamilyGaiResolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let mut inner = self.inner.clone();
        let family = self.family;
        Box::pin(async move {
            let addrs = family.filter(inner.call(name.clone()).await?);
            if addrs.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no {family:?} address resolved for {name}"),
                ));
            }
            Ok(addrs.into_iter())
        })
    }
}

type NativeClient = Client<HttpsConnector<HttpConnector<FamilyGaiResolver>>, Empty<Bytes>>;

pub async fn probe_batch_hyper_rustls(
    profile: &RequestProfile,
    transport: &TransportProfile,
    targets: &[String],
    config: &ProbeConfig,
    emit: impl FnMut(Observation) -> Result<()>,
) -> Result<()> {
    match transport.implementation.as_ref() {
        Some(TransportImplementation::HyperRustls {
            profile: HyperRustlsProfileKind::Reqwest01228CompatibleRustls02342,
        }) => {}
        Some(_) => bail!(
            "transport profile '{}' is not a hyper/rustls transport",
            transport.name
        ),
        None => bail!(
            "transport profile '{}' is observational only and has no runnable implementation",
            transport.name
        ),
    }

    let mut http = HttpConnector::new_with_resolver(FamilyGaiResolver {
        inner: GaiResolver::new(),
        family: config.address_family,
    });
    http.enforce_http(false);
    http.set_local_address(family_bind_address(config.address_family));
    http.set_connect_timeout(Some(Duration::from_secs(8)));
    #[expect(
        deprecated,
        reason = "This named Reqwest 0.12.28 measurement profile intentionally uses the ring TLS provider; substituting another provider would change its observed TLS behavior."
    )]
    let provider = rustls::crypto::ring::default_provider();
    let https = HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(Arc::new(provider))?
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(http);
    let client: NativeClient = Client::builder(TokioExecutor::new()).build(https);
    let context = NativeProbeContext {
        client: &client,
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

struct NativeProbeContext<'a> {
    client: &'a NativeClient,
    profile: &'a RequestProfile,
    transport: &'a TransportProfile,
    config: &'a ProbeConfig,
}

async fn probe_one(context: &NativeProbeContext<'_>, target: &str) -> Observation {
    let started = Instant::now();
    let observed_unix_ms = unix_ms();
    let deadline = tokio::time::Instant::from_std(started) + REQUEST_TIMEOUT;
    let mut redirect_chain = Vec::new();
    let response = follow_http_redirects(
        target,
        context.config.max_redirects,
        deadline,
        &mut redirect_chain,
        async |url, allow_origin_bound| {
            let mut request = Request::builder().method("GET").uri(url.as_str());
            for field in request_headers(context.profile, allow_origin_bound) {
                request = request.header(field.name.as_str(), field.value.as_str());
            }
            Ok(context
                .client
                .request(request.body(Empty::<Bytes>::new())?)
                .await?)
        },
        |response: &hyper::Response<hyper::body::Incoming>| {
            (response.status().as_u16(), response.headers())
        },
    )
    .await;
    let mut observation = match response {
        Ok((response, current)) => {
            finalize_response(
                response,
                context,
                target,
                current,
                observed_unix_ms,
                started,
            )
            .await
        }
        Err(error) => error_observation(
            context,
            target,
            observed_unix_ms,
            started,
            format!("{error:#}"),
        ),
    };
    observation.redirect_chain = redirect_chain;
    observation
}

async fn finalize_response(
    response: hyper::Response<hyper::body::Incoming>,
    context: &NativeProbeContext<'_>,
    target: &str,
    final_url: Url,
    observed_unix_ms: u128,
    started: Instant,
) -> Observation {
    let profile = context.profile;
    let transport = context.transport;
    let body_bytes = context.config.body_bytes;
    let vantage = context.config.vantage.clone();
    let routing_context_collector = context.config.routing_context_collector.as_ref();
    let status = response.status().as_u16();
    let http_version = format!("{:?}", response.version());
    let remote_addr = response
        .extensions()
        .get::<HttpInfo>()
        .map(HttpInfo::remote_addr);
    let remote = remote_addr.map(|value| value.to_string());
    let selected_endpoint = remote_addr.map(|value| value.ip().to_string());
    let content_length = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let headers = response
        .headers()
        .iter()
        .map(|(key, value)| Header {
            name: key.as_str().to_ascii_lowercase(),
            value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
        })
        .collect::<Vec<_>>();

    let stream = response
        .into_body()
        .into_data_stream()
        .map_err(|error| io::Error::other(error.to_string()));
    let reader = BufReader::new(StreamReader::new(stream));
    let captured = capture_classified_response(
        reader,
        headers,
        body_bytes,
        content_length,
        status,
        Some(tokio::time::Instant::from_std(started) + REQUEST_TIMEOUT),
    )
    .await;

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
        platform: None,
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
        final_uri: Some(final_url.to_string()),
        redirect_chain: Vec::new(),
        remote,
        selected_endpoint,
        dns: None,
        response_headers: captured.headers,
        cf_ray_provenance: captured.cf_ray_provenance,
        path_elements: captured.path_elements,
        routing_elements: Vec::new(),
        provider_signals: Vec::new(),
        routing_context_snapshot: None,
        h2_server_preface: None,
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
        enrich_routing_context(
            &mut observation,
            collector,
            Some(tokio::time::Instant::from_std(started) + REQUEST_TIMEOUT),
        )
        .await;
    }
    finalize_observation(observation)
}

fn error_observation(
    context: &NativeProbeContext<'_>,
    target: &str,
    observed_unix_ms: u128,
    started: Instant,
    error: String,
) -> Observation {
    let profile = context.profile;
    let transport = context.transport;
    let vantage = context.config.vantage.clone();
    Observation {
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
        platform: None,
        result: "error".into(),
        elapsed_ms: started.elapsed().as_millis(),
        status: None,
        http_version: None,
        transport_protocol: None,
        final_uri: None,
        redirect_chain: Vec::new(),
        remote: None,
        selected_endpoint: None,
        dns: None,
        response_headers: Vec::new(),
        cf_ray_provenance: None,
        path_elements: Vec::new(),
        routing_elements: Vec::new(),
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
        error: Some(error),
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn native_resolver_does_not_fallback_across_families() {
        use std::str::FromStr;

        use hyper_util::client::legacy::connect::dns::Name;
        use tower_service::Service;

        let ipv4_name = Name::from_str("127.0.0.1").expect("valid literal");
        let mut ipv4 = super::FamilyGaiResolver {
            inner: super::GaiResolver::new(),
            family: super::AddressFamily::Ipv4,
        };
        let v4 = ipv4.call(ipv4_name.clone()).await.expect("IPv4");
        assert!(v4.into_iter().all(|ip| ip.is_ipv4()));

        let mut ipv6 = super::FamilyGaiResolver {
            inner: super::GaiResolver::new(),
            family: super::AddressFamily::Ipv6,
        };
        assert!(ipv6.call(ipv4_name).await.is_err());
        let ipv6_name = Name::from_str("::1").expect("valid literal");
        let v6 = ipv6.call(ipv6_name).await.expect("IPv6");
        assert!(v6.into_iter().all(|ip| ip.is_ipv6()));
    }
}
