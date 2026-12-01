//! HTTP observation lifecycle shared by the independent wire implementations.

use std::net::SocketAddr;
use std::time::Instant as StdInstant;

use anyhow::Result;
use tokio::time::Instant;

use crate::dns::{
    RecordingResolver, RoutingDnsSnapshotter, build_dns_provenance, selected_endpoint,
};
use crate::h2::{H2ServerPreface, provider_signals};
use crate::http_redirect::REQUEST_TIMEOUT;
use crate::model::{Header, Observation, RedirectHop, RequestProfile, lookup_host_from_url};
use crate::probe::ProbeConfig;
use crate::probe_common::{ClassifiedResponse, finalize_observation, unix_ms};
use crate::routing::detect_routing_snapshot_elements;
use crate::routing_context::enrich_observation;
use crate::transport::TransportProfile;

pub struct ReceivedResponse {
    pub status: u16,
    pub http_version: String,
    pub final_uri: String,
    pub remote_addr: Option<SocketAddr>,
    pub h2_server_preface: Option<H2ServerPreface>,
    pub captured: ClassifiedResponse,
}

pub fn response_headers(headers: &hyper::HeaderMap) -> Vec<Header> {
    headers
        .iter()
        .map(|(key, value)| Header {
            name: key.as_str().to_owned(),
            value: String::from_utf8_lossy(value.as_bytes()).into_owned(),
        })
        .collect()
}

pub struct HttpProbeContext<'a> {
    pub profile: &'a RequestProfile,
    pub transport: &'a TransportProfile,
    pub config: &'a ProbeConfig,
    pub connection_resolver: RecordingResolver,
    routing_resolver: RoutingDnsSnapshotter,
}

impl<'a> HttpProbeContext<'a> {
    pub fn new(
        profile: &'a RequestProfile,
        transport: &'a TransportProfile,
        config: &'a ProbeConfig,
    ) -> Self {
        Self {
            profile,
            transport,
            config,
            connection_resolver: RecordingResolver::new(config.address_family),
            routing_resolver: RoutingDnsSnapshotter::new(),
        }
    }

    pub async fn probe(
        &self,
        target: &str,
        send: impl AsyncFn(Instant, &mut Vec<RedirectHop>) -> Result<ReceivedResponse>,
    ) -> Observation {
        let started = StdInstant::now();
        let observed_unix_ms = unix_ms();
        let deadline = Instant::from_std(started) + REQUEST_TIMEOUT;
        let cursor = self.connection_resolver.cursor();
        let target_host = lookup_host_from_url(target);
        let mut redirect_chain = Vec::new();
        let initial_routing = async {
            match target_host.as_deref() {
                Some(host) => Some(self.routing_resolver.capture(host, Some(deadline)).await),
                None => None,
            }
        };
        // Include body capture in the wire future. Slow diagnostic queries
        // cannot delay the actual HTTP body reads.
        let (received, initial_routing) =
            tokio::join!(send(deadline, &mut redirect_chain), initial_routing);
        let final_host = received
            .as_ref()
            .ok()
            .and_then(|response| lookup_host_from_url(&response.final_uri));
        let host = final_host.as_ref().or(target_host.as_ref());
        let routing = match (host, target_host.as_ref(), initial_routing) {
            (Some(host), Some(initial), Some(snapshot)) if host == initial => Some(snapshot),
            (Some(host), _, _) => Some(self.routing_resolver.capture(host, Some(deadline)).await),
            _ => None,
        };
        let mut observation = self.empty_observation(target, observed_unix_ms, redirect_chain);
        observation.dns = host.zip(routing).map(|(host, routing)| {
            let connection = self.connection_resolver.latest(host);
            build_dns_provenance(host, cursor, connection.as_ref(), routing)
        });
        observation.routing_elements = observation
            .dns
            .as_ref()
            .map_or_default(detect_routing_snapshot_elements);
        match received {
            Ok(response) => apply_response(&mut observation, response),
            Err(error) => observation.error = Some(format!("{error:#}")),
        }
        observation.elapsed_ms = started.elapsed().as_millis();
        if observation.remote.is_some()
            && let Some(collector) = &self.config.routing_context_collector
        {
            enrich_observation(&mut observation, collector, Some(deadline)).await;
        }
        finalize_observation(observation)
    }

    fn empty_observation(
        &self,
        target: &str,
        observed_unix_ms: u128,
        redirect_chain: Vec<RedirectHop>,
    ) -> Observation {
        Observation {
            target: target.into(),
            observed_unix_ms,
            vantage: self.config.vantage.clone(),
            connection_address_family: self.config.address_family,
            request_profile: self.profile.name.clone(),
            request_role: self.profile.role.clone(),
            request_provenance: self.profile.provenance.clone(),
            request_profile_headers: self.profile.headers.clone(),
            transport_profile: self.transport.name.clone(),
            transport: Some(self.transport.clone()),
            platform: self.transport.platform().map(|value| value.name().into()),
            result: "error".into(),
            elapsed_ms: 0,
            status: None,
            http_version: None,
            transport_protocol: None,
            final_uri: None,
            redirect_chain,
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
            error: None,
        }
    }
}

fn apply_response(observation: &mut Observation, response: ReceivedResponse) {
    let captured = response.captured;
    observation.result = if captured.error.is_some() {
        "partial_response"
    } else {
        "response"
    }
    .into();
    observation.status = Some(response.status);
    observation.http_version = Some(response.http_version);
    observation.final_uri = Some(response.final_uri);
    observation.remote = response.remote_addr.map(|address| address.to_string());
    observation.selected_endpoint =
        selected_endpoint(response.remote_addr, observation.dns.as_ref());
    observation.response_headers = captured.headers;
    observation.cf_ray_provenance = captured.cf_ray_provenance;
    observation.path_elements = captured.path_elements;
    observation.provider_signals = response
        .h2_server_preface
        .as_ref()
        .map_or_default(provider_signals);
    observation.h2_server_preface = response.h2_server_preface;
    observation.body_captured_bytes = Some(captured.captured_bytes);
    observation.body_prefix_sha256 = Some(captured.evidence.sha256);
    observation.body_template_sha256 = captured.evidence.template_sha256;
    observation.body_template_normalizer = captured.evidence.template_normalizer;
    observation.body_prefix = captured.evidence.prefix;
    observation.body_truncated = Some(captured.truncated);
    observation.outcome = Some(captured.outcome);
    observation.error = captured.error;
}
