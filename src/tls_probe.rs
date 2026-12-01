use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use btls::ssl::{SslConnector, SslMethod, SslVersion};
use url::Url;

use crate::address_family::AddressFamily;
use crate::dns::{DNS_CAPTURE_VERSION, RoutingDnsSnapshotter};
use crate::fusion::assess_endpoint;
use crate::model::{DnsProvenance, EndpointEvidence, Observation};
use crate::probe_common::{resolve_candidates, unique_ips, unix_ms};
use crate::routing::detect_routing_snapshot_elements;
use crate::routing_context::{
    RoutingContextCollector, enrich_observation as enrich_routing_context,
};
use crate::tls::{
    TlsServerMorphology, captured_morphology, install_message_capture, provider_signals,
};

#[derive(Debug, Clone)]
pub struct TlsProbeConfig {
    pub handshake_timeout: Duration,
    pub post_handshake_window: Duration,
    pub family: AddressFamily,
    pub vantage: Option<String>,
    pub groups: Option<String>,
    pub profile_label: Option<String>,
    pub routing_context_collector: Option<RoutingContextCollector>,
}

impl Default for TlsProbeConfig {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(5),
            post_handshake_window: Duration::from_millis(2_500),
            family: AddressFamily::Auto,
            vantage: None,
            groups: None,
            profile_label: None,
            routing_context_collector: None,
        }
    }
}

/// Observe one TLS 1.3 server handshake and preserve bounded morphology evidence.
///
/// # Errors
///
/// Returns an error for invalid targets, DNS/connectivity failures, certificate/handshake errors, or observer setup failures.
pub async fn probe_tls(target: &str, config: &TlsProbeConfig) -> Result<Observation> {
    let observed_unix_ms = unix_ms();
    let started = Instant::now();
    let url = Url::parse(target).with_context(|| format!("parse TLS target {target}"))?;
    if url.scheme() != "https" {
        bail!("TLS target must use https: {target}");
    }
    let host = crate::model::url_host(&url).context("TLS target has no hostname")?;
    let port = url.port_or_known_default().unwrap_or(443);

    let resolution_unix_ms = unix_ms();
    let candidates = resolve_candidates((&*host, port), config.family).await?;
    let selected_peer = *candidates
        .first()
        .context("no matching TCP address resolved")?;
    let connection_candidates = unique_ips(candidates.iter().map(SocketAddr::ip));

    let routing = RoutingDnsSnapshotter::new().capture(&host).await;
    let dns = DnsProvenance {
        classifier: DNS_CAPTURE_VERSION.into(),
        host: host.trim_end_matches('.').to_ascii_lowercase(),
        connection_candidates,
        connection_resolution_unix_ms: Some(resolution_unix_ms),
        connection_resolution_reused: false,
        routing_answers: routing.answers,
        routing_snapshot_unix_ms: Some(routing.observed_unix_ms),
        routing_snapshot_error: routing.error,
    };
    let routing_elements = detect_routing_snapshot_elements(&dns);

    let blocking = BlockingTlsConfig {
        host,
        selected_peer,
        handshake_timeout: config.handshake_timeout,
        post_handshake_window: config.post_handshake_window,
        groups: config.groups.clone(),
        profile: profile_name(config),
    };
    let result = tokio::task::spawn_blocking(move || observe_tls(blocking))
        .await
        .context("join TLS observer")??;

    let provider_signals = provider_signals(&result.morphology);
    let mut observation = Observation {
        target: target.to_owned(),
        observed_unix_ms,
        vantage: config.vantage.clone(),
        connection_address_family: config.family,
        request_profile: result.morphology.client_profile.clone(),
        request_role: Some("transport-observer".into()),
        request_provenance: Some("wireprint-tls".into()),
        request_profile_headers: Vec::new(),
        transport_profile: "boringssl-tls13".into(),
        transport: None,
        platform: Some(std::env::consts::OS.into()),
        result: "tls_handshake".into(),
        elapsed_ms: started.elapsed().as_millis(),
        status: None,
        http_version: None,
        transport_protocol: Some("TLS/1.3".into()),
        final_uri: Some(target.to_owned()),
        remote: Some(result.actual_peer.ip().to_string()),
        selected_endpoint: Some(selected_peer.ip().to_string()),
        dns: Some(dns),
        response_headers: Vec::new(),
        cf_ray_provenance: None,
        path_elements: Vec::new(),
        routing_elements,
        provider_signals,
        routing_context_snapshot: None,
        h2_server_preface: None,
        h3_server_fingerprint: None,
        tls_server_morphology: Some(result.morphology),
        endpoint_assessment: None,
        body_captured_bytes: None,
        body_prefix_sha256: None,
        body_template_sha256: None,
        body_template_normalizer: None,
        body_prefix: None,
        body_truncated: None,
        outcome: None,
        error: None,
    };
    if let Some(collector) = config.routing_context_collector.as_ref() {
        enrich_routing_context(&mut observation, collector).await;
    }
    observation.endpoint_assessment = Some(assess_endpoint(&EndpointEvidence::from(&observation)));
    Ok(observation)
}

struct BlockingTlsConfig {
    host: String,
    selected_peer: SocketAddr,
    handshake_timeout: Duration,
    post_handshake_window: Duration,
    groups: Option<String>,
    profile: String,
}

struct BlockingTlsResult {
    actual_peer: SocketAddr,
    morphology: TlsServerMorphology,
}

/// Recalculate the socket timeout before each underlying BIO operation.
/// A fixed `SO_RCVTIMEO` alone lets a drip-fed peer extend a handshake forever.
#[derive(Debug)]
struct DeadlineStream {
    stream: TcpStream,
    deadline: Instant,
}

impl DeadlineStream {
    fn remaining(&self) -> io::Result<Duration> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(ErrorKind::TimedOut, "TLS deadline exceeded"));
        }
        Ok(remaining)
    }
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn observe_tls(config: BlockingTlsConfig) -> Result<BlockingTlsResult> {
    let deadline = Instant::now()
        .checked_add(config.handshake_timeout)
        .context("handshake timeout exceeds monotonic clock range")?;
    let tcp = TcpStream::connect_timeout(&config.selected_peer, config.handshake_timeout)
        .with_context(|| format!("connect TCP {}", config.selected_peer))?;
    let actual_peer = tcp.peer_addr()?;
    let tcp = DeadlineStream {
        stream: tcp,
        deadline,
    };

    let mut connector = SslConnector::builder(SslMethod::tls())?;
    connector.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    connector.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    connector.set_alpn_protos(b"\x02h2")?;
    let connector = connector.build();
    let mut ssl = connector.configure()?.into_ssl(&config.host)?;
    ssl.set_permute_extensions(false)?;
    if let Some(groups) = &config.groups {
        ssl.set_curves_list(groups)
            .with_context(|| format!("configure TLS groups {groups}"))?;
    }

    install_message_capture(&mut ssl)?;
    let mut tls = ssl
        .connect(tcp)
        .map_err(|error| anyhow!("TLS handshake failed: {error}"))?;

    // TLS 1.3 NewSessionTicket messages are post-handshake. A read gives
    // BoringSSL a bounded opportunity to consume them; no HTTP request is sent.
    let deadline = Instant::now()
        .checked_add(config.post_handshake_window)
        .context("post-handshake window exceeds monotonic clock range")?;
    tls.get_mut().deadline = deadline;
    let mut byte = [0u8; 1];
    while Instant::now() < deadline {
        match tls.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::UnexpectedEof
                ) =>
            {
                break;
            }
            Err(error) => return Err(error).context("process post-handshake TLS messages"),
        }
    }

    let selected_alpn = tls.ssl().selected_alpn_protocol();
    let mut morphology = captured_morphology(tls.ssl(), config.profile, selected_alpn)?;
    morphology.post_handshake_window_ms = Some(config.post_handshake_window.as_millis());
    Ok(BlockingTlsResult {
        actual_peer,
        morphology,
    })
}

fn profile_name(config: &TlsProbeConfig) -> String {
    if let Some(label) = &config.profile_label {
        return label.clone();
    }
    config.groups.as_ref().map_or_else(
        || "boringssl-h2-tls13-v1".into(),
        |groups| format!("boringssl-h2-tls13-v1:groups={groups}"),
    )
}
