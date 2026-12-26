use std::io;
use std::sync::Arc;
use std::time::Duration;

use crate::dns::RecordingResolver;
use crate::http_probe::{HttpProbeContext, ReceivedResponse, response_headers};
use crate::http_redirect::{follow_http_redirects, request_headers};
use crate::model::{Observation, RedirectHop, RequestProfile};
use crate::probe::ProbeConfig;
use crate::probe_common::{capture_classified_response, emit_probe_batch, family_bind_address};
use crate::transport::{HyperRustlsProfileKind, TransportImplementation, TransportProfile};
use anyhow::{Result, bail};
use bytes::Bytes;
use futures_util::TryStreamExt;
use http_body_util::{BodyExt, Empty};
use hyper::{Request, header};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{
        Client,
        connect::{HttpConnector, HttpInfo},
    },
    rt::TokioExecutor,
};
use tokio::io::BufReader;
use tokio_util::io::StreamReader;

type NativeClient = Client<HttpsConnector<HttpConnector<RecordingResolver>>, Empty<Bytes>>;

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

    let context = HttpProbeContext::new(profile, transport, config);
    let mut http = HttpConnector::new_with_resolver(context.connection_resolver.clone());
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
    client: &NativeClient,
    context: &HttpProbeContext<'_>,
    target: &str,
    deadline: tokio::time::Instant,
    redirect_chain: &mut Vec<RedirectHop>,
) -> Result<ReceivedResponse> {
    let (response, destination) = follow_http_redirects(
        target,
        context.config.max_redirects,
        deadline,
        redirect_chain,
        async |url, allow_origin_bound| {
            let mut request = Request::builder().method("GET").uri(url.as_str());
            for field in request_headers(context.profile, allow_origin_bound) {
                request = request.header(field.name.as_str(), field.value.as_str());
            }
            Ok(client.request(request.body(Empty::<Bytes>::new())?).await?)
        },
        |response: &hyper::Response<hyper::body::Incoming>| {
            (response.status().as_u16(), response.headers())
        },
    )
    .await?;

    let status = response.status().as_u16();
    let http_version = format!("{:?}", response.version());
    let remote_addr = response
        .extensions()
        .get::<HttpInfo>()
        .map(HttpInfo::remote_addr);
    let content_length = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let headers = response_headers(response.headers());

    let stream = response
        .into_body()
        .into_data_stream()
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
        final_uri: destination.to_string(),
        remote_addr,
        h2_server_preface: None,
        captured,
    })
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn native_resolver_does_not_fallback_across_families() {
        use std::str::FromStr;

        use hyper_util::client::legacy::connect::dns::Name;
        use tower_service::Service;

        let ipv4_name = Name::from_str("127.0.0.1").expect("valid literal");
        let mut ipv4 = super::RecordingResolver::new(crate::AddressFamily::Ipv4);
        let v4 = ipv4.call(ipv4_name.clone()).await.expect("IPv4");
        assert!(v4.into_iter().all(|ip| ip.is_ipv4()));
        assert_eq!(
            ipv4.latest("127.0.0.1").expect("recorded").candidates,
            ["127.0.0.1"]
        );

        let mut ipv6 = super::RecordingResolver::new(crate::AddressFamily::Ipv6);
        assert!(ipv6.call(ipv4_name).await.is_err());
        let ipv6_name = Name::from_str("::1").expect("valid literal");
        let v6 = ipv6.call(ipv6_name).await.expect("IPv6");
        assert!(v6.into_iter().all(|ip| ip.is_ipv6()));
        assert_eq!(ipv6.latest("::1").expect("recorded").candidates, ["::1"]);
    }
}
