use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use quiche::h3::NameValue;
use tokio::net::UdpSocket;
use tokio::time::Instant as TokioInstant;

use crate::address_family::AddressFamily;
use crate::cf_ray::detect_cf_ray_provenance;
use crate::fusion::assess_endpoint;
use crate::h3::{H3ServerFingerprint, H3Setting, classify_h3_quic, provider_signals};
use crate::model::{DnsProvenance, EndpointEvidence, Header, Observation};
use crate::path::detect_path_elements;
use crate::probe_common::{ResolvedHttpsTarget, resolve_https_target, unix_ms};
use crate::routing::detect_routing_snapshot_elements;
use crate::routing_context::{
    RoutingContextCollector, enrich_observation as enrich_routing_context,
};

const H3_USER_AGENT: &str = "wireprint-h3-observer/1";
const MAX_DATAGRAM_SIZE: usize = 65_535;
const MAX_SEND_DATAGRAM_SIZE: usize = 1_350;

#[derive(Debug, Clone)]
pub struct H3ProbeConfig {
    pub timeout: Duration,
    pub family: AddressFamily,
    pub vantage: Option<String>,
    pub routing_context_collector: Option<RoutingContextCollector>,
}

impl Default for H3ProbeConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(8),
            family: AddressFamily::Auto,
            vantage: None,
            routing_context_collector: None,
        }
    }
}

/// Observe one HTTP/3 endpoint and preserve peer QUIC/H3 wire evidence.
///
/// # Errors
///
/// Returns an error for invalid targets, DNS/connectivity failures, QUIC/H3 protocol errors, or probe timeout.
pub async fn probe_h3(target: &str, config: &H3ProbeConfig) -> Result<Observation> {
    let observed_unix_ms = unix_ms();
    let started = Instant::now();
    let deadline = TokioInstant::from_std(started)
        .checked_add(config.timeout)
        .context("H3 timeout exceeds monotonic clock range")?;
    let timeout_error = || format!("H3 probe timed out after {} ms", config.timeout.as_millis());
    let resolved = tokio::time::timeout_at(deadline, resolve_https_target(target, config.family))
        .await
        .with_context(timeout_error)??;
    let wire = async {
        tokio::time::timeout_at(deadline, observe_h3(&resolved, started))
            .await
            .with_context(timeout_error)?
    };
    let (wire, dns) = tokio::try_join!(wire, async {
        Ok(resolved.capture_dns(Some(deadline)).await)
    },)?;
    let routing_elements = detect_routing_snapshot_elements(&dns);
    let mut observation = success_observation(H3ObservationParts {
        target,
        observed_unix_ms,
        elapsed: wire.elapsed,
        config,
        selected_peer: resolved.peer,
        actual_peer: Some(resolved.peer),
        dns,
        routing_elements,
        status: wire.status,
        response_headers: wire.response_headers,
        fingerprint: wire.fingerprint,
    });
    if let Some(collector) = config.routing_context_collector.as_ref() {
        enrich_routing_context(&mut observation, collector, Some(deadline)).await;
    }
    observation.endpoint_assessment = Some(assess_endpoint(&EndpointEvidence::from(&observation)));
    Ok(observation)
}

struct H3WireObservation {
    elapsed: Duration,
    status: u16,
    response_headers: Vec<Header>,
    fingerprint: H3ServerFingerprint,
}

async fn observe_h3(resolved: &ResolvedHttpsTarget, started: Instant) -> Result<H3WireObservation> {
    let url = &resolved.url;
    let host = &resolved.host;
    let peer = resolved.peer;
    let request = h3_request_headers(url);
    let bind = match peer {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(bind).await?;
    // This observer deliberately does not migrate paths. A connected socket
    // filters unrelated datagrams and provides the actual routed local address.
    socket.connect(peer).await?;
    let local = socket.local_addr()?;

    let mut quic_config = quic_config()?;
    let mut scid_bytes = [0u8; quiche::MAX_CONN_ID_LEN];
    btls::rand::rand_bytes(&mut scid_bytes)?;
    let scid = quiche::ConnectionId::from_ref(&scid_bytes);
    let mut conn = quiche::connect(Some(host), &scid, local, peer, &mut quic_config)?;
    let h3_config = quiche::h3::Config::new();
    let mut h3 = None;
    let mut exchange = H3Exchange::default();
    let mut incoming = vec![0u8; MAX_DATAGRAM_SIZE].into_boxed_slice();
    let mut outgoing = [0u8; MAX_SEND_DATAGRAM_SIZE];

    flush_quic(&socket, &mut conn, &mut outgoing).await?;

    loop {
        if conn.is_closed() {
            let error = conn.local_error().or_else(|| conn.peer_error());
            bail!("QUIC connection closed before final H3 response: {error:?}");
        }

        if conn.is_established() && h3.is_none() {
            h3 = Some(quiche::h3::Connection::with_transport(
                &mut conn, &h3_config,
            )?);
        }

        if let Some(h3_conn) = h3.as_mut() {
            exchange.poll(h3_conn, &mut conn, &request)?;
        }

        if let Some(settings) = h3
            .as_ref()
            .and_then(quiche::h3::Connection::peer_settings_raw)
            && let Some((status, headers)) = exchange.response.take()
        {
            let raw_transport_parameters = conn
                .peer_transport_params_wire()
                .context("peer QUIC transport parameters were not captured")?;
            if raw_transport_parameters.is_empty() {
                bail!("peer QUIC transport parameters were empty");
            }
            let fingerprint = classify_h3_quic(
                quiche::PROTOCOL_VERSION,
                String::from_utf8_lossy(conn.application_proto()).into_owned(),
                settings
                    .iter()
                    .map(|(id, value)| H3Setting {
                        id: *id,
                        value: *value,
                    })
                    .collect(),
                raw_transport_parameters,
            )?;
            return Ok(H3WireObservation {
                elapsed: started.elapsed(),
                status,
                response_headers: headers,
                fingerprint,
            });
        }

        // Polling and stream shutdown can generate control frames. Flush them
        // before waiting for a peer that may depend on the new flow credit.
        flush_quic(&socket, &mut conn, &mut outgoing).await?;
        let received = if let Some(timeout) = conn.timeout() {
            tokio::time::timeout(timeout, socket.recv(&mut incoming)).await
        } else {
            Ok(socket.recv(&mut incoming).await)
        };
        match received {
            Ok(Ok(len)) => {
                let recv_info = quiche::RecvInfo {
                    from: peer,
                    to: local,
                };
                match conn.recv(&mut incoming[..len], recv_info) {
                    Ok(_) | Err(quiche::Error::Done) => {}
                    Err(error) => return Err(error).context("process QUIC datagram"),
                }
            }
            Ok(Err(error)) => return Err(error).context("receive QUIC datagram"),
            Err(_) => conn.on_timeout(),
        }
    }
}

fn h3_request_headers(url: &url::Url) -> [quiche::h3::Header; 6] {
    let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
    let mut path = if url.path().is_empty() {
        "/".to_owned()
    } else {
        url.path().to_owned()
    };
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }

    [
        quiche::h3::Header::new(b":method", b"GET"),
        quiche::h3::Header::new(b":scheme", b"https"),
        quiche::h3::Header::new(b":authority", authority.as_bytes()),
        quiche::h3::Header::new(b":path", path.as_bytes()),
        quiche::h3::Header::new(b"user-agent", H3_USER_AGENT.as_bytes()),
        quiche::h3::Header::new(b"accept", b"*/*"),
    ]
}

#[derive(Default)]
struct H3Exchange {
    request_stream_id: Option<u64>,
    response: Option<(u16, Vec<Header>)>,
}

impl H3Exchange {
    fn poll(
        &mut self,
        h3_conn: &mut quiche::h3::Connection,
        conn: &mut quiche::Connection,
        request: &[quiche::h3::Header],
    ) -> Result<()> {
        if self.request_stream_id.is_none() {
            match h3_conn.send_request(conn, request, true) {
                Ok(stream) => self.request_stream_id = Some(stream),
                Err(
                    quiche::h3::Error::StreamBlocked
                    | quiche::h3::Error::Transport(quiche::Error::StreamLimit),
                ) => {}
                Err(error) => return Err(error).context("send HTTP/3 request"),
            }
        }

        while self.response.is_none() || h3_conn.peer_settings_raw().is_none() {
            match h3_conn.poll(conn) {
                Ok((stream, quiche::h3::Event::Headers { list, .. })) => {
                    if Some(stream) != self.request_stream_id || self.response.is_some() {
                        continue;
                    }
                    let headers = h3_headers(&list);
                    if let Some(status) = final_response_status(&headers)? {
                        self.response = Some((status, headers));
                        if h3_conn.peer_settings_raw().is_some() {
                            break;
                        }
                        // The observer needs final headers and transport evidence,
                        // not a response body. Free flow-control credit while
                        // the peer's SETTINGS stream is still outstanding.
                        match conn.stream_shutdown(
                            stream,
                            quiche::Shutdown::Read,
                            quiche::h3::WireErrorCode::RequestCancelled as u64,
                        ) {
                            Ok(()) | Err(quiche::Error::Done) => {}
                            Err(error) => {
                                return Err(error).context("stop unneeded H3 response body");
                            }
                        }
                    }
                }
                Ok((stream, quiche::h3::Event::Data | quiche::h3::Event::Finished)) => {
                    if Some(stream) == self.request_stream_id && self.response.is_none() {
                        bail!("H3 request produced data or finished before final response headers");
                    }
                }
                Ok((stream, quiche::h3::Event::Reset(error))) => {
                    if Some(stream) == self.request_stream_id && self.response.is_none() {
                        bail!("H3 request reset by peer: {error}");
                    }
                }
                Ok((_id, quiche::h3::Event::GoAway)) => {}
                Ok((_id, quiche::h3::Event::PriorityUpdate)) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(error) => return Err(error).context("poll HTTP/3 events"),
            }
        }

        Ok(())
    }
}

struct H3ObservationParts<'a> {
    target: &'a str,
    observed_unix_ms: u128,
    elapsed: Duration,
    config: &'a H3ProbeConfig,
    selected_peer: SocketAddr,
    actual_peer: Option<SocketAddr>,
    dns: DnsProvenance,
    routing_elements: Vec<crate::model::PathElement>,
    status: u16,
    response_headers: Vec<Header>,
    fingerprint: H3ServerFingerprint,
}

fn success_observation(parts: H3ObservationParts<'_>) -> Observation {
    let provider_signals = provider_signals(&parts.fingerprint);
    let path_elements = detect_path_elements(&parts.response_headers);
    let cf_ray_provenance = detect_cf_ray_provenance(&parts.response_headers);
    Observation {
        target: parts.target.to_owned(),
        observed_unix_ms: parts.observed_unix_ms,
        vantage: parts.config.vantage.clone(),
        connection_address_family: parts.config.family,
        request_profile: "h3-observer".into(),
        request_role: Some("transport-observer".into()),
        request_provenance: Some("wireprint-h3".into()),
        request_profile_headers: vec![
            Header {
                name: "user-agent".into(),
                value: H3_USER_AGENT.into(),
            },
            Header {
                name: "accept".into(),
                value: "*/*".into(),
            },
        ],
        transport_profile: "quiche-h3".into(),
        transport: None,
        platform: Some(std::env::consts::OS.into()),
        result: "response".into(),
        elapsed_ms: parts.elapsed.as_millis(),
        status: Some(parts.status),
        http_version: Some("HTTP/3".into()),
        transport_protocol: Some("HTTP/3".into()),
        final_uri: Some(parts.target.to_owned()),
        redirect_chain: Vec::new(),
        remote: parts.actual_peer.map(|peer| peer.ip().to_string()),
        selected_endpoint: Some(parts.selected_peer.ip().to_string()),
        dns: Some(parts.dns),
        response_headers: parts.response_headers,
        cf_ray_provenance,
        path_elements,
        routing_elements: parts.routing_elements,
        provider_signals,
        routing_context_snapshot: None,
        h2_server_preface: None,
        h3_server_fingerprint: Some(parts.fingerprint),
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

fn quic_config() -> Result<quiche::Config> {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    config.verify_peer(true);
    config.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)?;
    config.set_max_idle_timeout(8_000);
    config.set_max_recv_udp_payload_size(65_527);
    config.set_max_send_udp_payload_size(MAX_SEND_DATAGRAM_SIZE);
    config.set_initial_max_data(10_000_000);
    config.set_initial_max_stream_data_bidi_local(1_000_000);
    config.set_initial_max_stream_data_bidi_remote(1_000_000);
    config.set_initial_max_stream_data_uni(1_000_000);
    config.set_initial_max_streams_bidi(100);
    config.set_initial_max_streams_uni(100);
    config.set_disable_active_migration(true);
    Ok(config)
}

fn final_response_status(headers: &[Header]) -> Result<Option<u16>> {
    let mut statuses = headers.iter().filter(|header| header.name == ":status");
    let value = &statuses.next().context("H3 response has no :status")?.value;
    if statuses.next().is_some()
        || value.len() != 3
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        bail!("invalid H3 response :status");
    }
    match value.parse::<u16>()? {
        100 | 102..=199 => Ok(None),
        status @ 200..=599 => Ok(Some(status)),
        _ => bail!("invalid H3 response status {value}"),
    }
}

fn h3_headers(headers: &[quiche::h3::Header]) -> Vec<Header> {
    headers
        .iter()
        .map(|header| Header {
            name: String::from_utf8_lossy(header.name()).into_owned(),
            value: String::from_utf8_lossy(header.value()).into_owned(),
        })
        .collect()
}

async fn flush_quic(
    socket: &UdpSocket,
    conn: &mut quiche::Connection,
    outgoing: &mut [u8],
) -> Result<()> {
    loop {
        match conn.send(outgoing) {
            Ok((written, info)) => {
                if info.to != socket.peer_addr()? {
                    bail!("QUIC attempted to send outside the selected peer");
                }
                let sent = socket.send(&outgoing[..written]).await?;
                if sent != written {
                    bail!("short QUIC datagram write: sent {sent} of {written} bytes");
                }
            }
            Err(quiche::Error::Done) => return Ok(()),
            Err(error) => return Err(error).context("generate QUIC datagram"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_headers_preserve_ipv6_authority_and_query_without_fragment() -> Result<()> {
        let url = url::Url::parse("https://[2001:db8::1]:8443/path?q=1#fragment")?;
        let headers = h3_request_headers(&url);
        assert_eq!(headers[2].name(), b":authority");
        assert_eq!(headers[2].value(), b"[2001:db8::1]:8443");
        assert_eq!(headers[3].name(), b":path");
        assert_eq!(headers[3].value(), b"/path?q=1");
        Ok(())
    }

    #[tokio::test]
    async fn silent_udp_peer_respects_absolute_deadline() -> Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let target = format!("https://{}/", socket.local_addr()?);
        let config = H3ProbeConfig {
            timeout: Duration::from_millis(250),
            ..H3ProbeConfig::default()
        };
        let mut datagram = [0; MAX_SEND_DATAGRAM_SIZE];
        let (probe, received) = tokio::join!(
            tokio::time::timeout(Duration::from_secs(3), probe_h3(&target, &config)),
            tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut datagram)),
        );
        assert!(received??.0 > 0);
        let error = probe?.expect_err("silent peer cannot produce a response");
        assert!(
            error.to_string().contains("H3 probe timed out"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn only_a_single_valid_final_status_completes_the_response() {
        let header = |value: &str| Header {
            name: ":status".into(),
            value: value.into(),
        };
        for code in ["100", "103", "199"] {
            assert_eq!(final_response_status(&[header(code)]).unwrap(), None);
        }
        for (code, expected) in [("200", 200), ("404", 404), ("599", 599)] {
            assert_eq!(
                final_response_status(&[header(code)]).unwrap(),
                Some(expected)
            );
        }
        for code in ["101", "099", "600", "0200", "+20", "2x0"] {
            assert!(final_response_status(&[header(code)]).is_err(), "{code}");
        }
        assert!(final_response_status(&[]).is_err());
        assert!(final_response_status(&[header("200"), header("404")]).is_err());
    }
}
