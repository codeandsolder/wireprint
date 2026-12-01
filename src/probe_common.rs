//! Shared HTTP response capture and address-resolution primitives.
//!
//! Transport implementations retain their own request, wire and peer evidence.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder, ZlibDecoder};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, BufReader};
use tokio::net::ToSocketAddrs;
use tokio::time::Instant;

use crate::address_family::AddressFamily;
use crate::cf_ray::detect_cf_ray_provenance;
use crate::classify_response;
use crate::dns::{DNS_CAPTURE_VERSION, RoutingDnsSnapshotter};
use crate::model::{
    CfRayProvenance, DnsProvenance, Header, Observation, Outcome, PathElement, url_host,
};
pub use crate::passive::finalize_observation;
use crate::passive::{BodyEvidence, body_evidence, opaque_body_evidence};
use crate::path::detect_path_elements_with_body;

pub fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

// Connectors can bypass their DNS resolver for literal addresses. Enforce
// the same family policy at the socket connector as well.
pub const fn family_bind_address(family: AddressFamily) -> Option<IpAddr> {
    match family {
        AddressFamily::Auto => None,
        AddressFamily::Ipv4 => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        AddressFamily::Ipv6 => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
    }
}

pub fn unique_ips(ips: impl IntoIterator<Item = IpAddr>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for ip in ips {
        if seen.insert(ip) {
            out.push(ip.to_string());
        }
    }
    out
}

/// Resolve and filter before selecting a peer, with no cross-family fallback.
pub async fn resolve_candidates(
    target: impl ToSocketAddrs,
    family: AddressFamily,
) -> Result<Vec<SocketAddr>> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for address in tokio::net::lookup_host(target).await? {
        if family.accepts(address) && seen.insert(address) {
            out.push(address);
        }
    }
    Ok(out)
}

pub async fn emit_probe_batch(
    targets: &[String],
    delay: Duration,
    probe: impl AsyncFn(&str) -> Observation,
    mut emit: impl FnMut(Observation) -> Result<()>,
) -> Result<()> {
    for (index, target) in targets.iter().enumerate() {
        if index > 0 && !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        emit(probe(target).await)?;
    }
    Ok(())
}

pub struct ResolvedHttpsTarget {
    pub url: url::Url,
    pub host: String,
    pub peer: SocketAddr,
    candidates: Vec<SocketAddr>,
    resolution_unix_ms: u128,
}

impl ResolvedHttpsTarget {
    pub async fn capture_dns(&self, deadline: Option<Instant>) -> DnsProvenance {
        let routing = RoutingDnsSnapshotter::new()
            .capture(&self.host, deadline)
            .await;
        DnsProvenance {
            classifier: DNS_CAPTURE_VERSION.into(),
            host: self.host.trim_end_matches('.').to_ascii_lowercase(),
            connection_candidates: unique_ips(self.candidates.iter().map(SocketAddr::ip)),
            connection_resolution_unix_ms: Some(self.resolution_unix_ms),
            connection_resolution_reused: false,
            routing_answers: routing.answers,
            routing_snapshot_unix_ms: Some(routing.observed_unix_ms),
            routing_snapshot_error: routing.error,
        }
    }
}

pub async fn resolve_https_target(
    target: &str,
    family: AddressFamily,
) -> Result<ResolvedHttpsTarget> {
    let url = url::Url::parse(target).with_context(|| format!("parse target {target}"))?;
    if url.scheme() != "https" {
        bail!("target must use https: {target}");
    }
    let host = url_host(&url).context("target has no hostname")?;
    let port = url.port_or_known_default().context("target has no port")?;
    let resolution_unix_ms = unix_ms();
    let candidates = resolve_candidates((&*host, port), family).await?;
    let peer = *candidates.first().context("no matching address resolved")?;
    Ok(ResolvedHttpsTarget {
        url,
        host,
        peer,
        candidates,
        resolution_unix_ms,
    })
}

pub struct CapturedBody {
    pub body: Vec<u8>,
    pub error: Option<String>,
    pub truncated: bool,
}

#[derive(Clone, Copy)]
enum ContentCoding {
    Gzip,
    Brotli,
    Deflate,
}

type BodyReader = Pin<Box<dyn AsyncRead + Send>>;

// Bound decoder nesting (and hence poll recursion and buffering) separately
// from the decoded output byte limit.
const MAX_CONTENT_CODINGS: usize = 16;

fn content_codings(headers: &[Header]) -> Result<Vec<ContentCoding>> {
    let mut codings = Vec::new();
    for coding in headers
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|field| field.value.split(','))
    {
        let coding = coding.trim();
        if coding.is_empty() || coding.eq_ignore_ascii_case("identity") {
            continue;
        }
        if codings.len() == MAX_CONTENT_CODINGS {
            anyhow::bail!("content coding nesting exceeds {MAX_CONTENT_CODINGS}");
        }
        codings.push(
            if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
                ContentCoding::Gzip
            } else if coding.eq_ignore_ascii_case("br") {
                ContentCoding::Brotli
            } else if coding.eq_ignore_ascii_case("deflate") {
                ContentCoding::Deflate
            } else {
                anyhow::bail!("unsupported content coding: {coding}");
            },
        );
    }
    if !codings.is_empty()
        && headers
            .iter()
            .any(|field| field.name.eq_ignore_ascii_case("content-range"))
    {
        anyhow::bail!("cannot decode a partial encoded representation");
    }
    Ok(codings)
}

fn decode_body(mut reader: BodyReader, codings: Vec<ContentCoding>) -> BodyReader {
    for coding in codings.into_iter().rev() {
        let buffered = BufReader::new(reader);
        reader = match coding {
            ContentCoding::Gzip => {
                let mut decoder = GzipDecoder::new(buffered);
                decoder.multiple_members(true);
                Box::pin(decoder)
            }
            ContentCoding::Brotli => Box::pin(BrotliDecoder::new(buffered)),
            ContentCoding::Deflate => Box::pin(ZlibDecoder::new(buffered)),
        };
    }
    reader
}

/// Decode known content codings, remove invalidated representation headers,
/// and read at most `limit` bytes plus one lookahead for truncation.
pub async fn capture_body<R: AsyncBufRead + Send + 'static>(
    reader: R,
    headers: &mut Vec<Header>,
    limit: usize,
    content_length: Option<u64>,
    deadline: Option<Instant>,
) -> CapturedBody {
    let mut reader: BodyReader = Box::pin(reader);
    let mut error = None;
    let decoded = match content_codings(headers) {
        Ok(codings) if !codings.is_empty() => {
            reader = decode_body(reader, codings);
            headers.retain(|field| {
                !field.name.eq_ignore_ascii_case("content-encoding")
                    && !field.name.eq_ignore_ascii_case("content-length")
            });
            true
        }
        Ok(_) => false,
        Err(cause) => {
            error = Some(cause.to_string());
            false
        }
    };

    let mut body = Vec::with_capacity(limit.min(64 * 1024));
    let mut truncated = !decoded && content_length.is_some_and(|length| length > limit as u64);
    let mut chunk = [0_u8; 8192];
    loop {
        let read_limit = (limit - body.len()).saturating_add(1).min(chunk.len());
        let read = reader.read(&mut chunk[..read_limit]);
        let result = if let Some(deadline) = deadline {
            tokio::time::timeout_at(deadline, read)
                .await
                .unwrap_or_else(|_| {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "response body deadline exceeded",
                    ))
                })
        } else {
            read.await
        };
        match result {
            Ok(0) => break,
            Ok(read) => {
                let remaining = limit - body.len();
                if read > remaining {
                    body.extend_from_slice(&chunk[..remaining]);
                    truncated = true;
                    break;
                }
                body.extend_from_slice(&chunk[..read]);
            }
            Err(read_error) => {
                if let Some(previous) = error.as_mut() {
                    use std::fmt::Write as _;
                    let _ = write!(previous, "; {read_error}");
                } else {
                    error = Some(read_error.to_string());
                }
                break;
            }
        }
    }
    CapturedBody {
        body,
        error,
        truncated,
    }
}

pub struct ClassifiedResponse {
    pub headers: Vec<Header>,
    pub captured_bytes: usize,
    pub error: Option<String>,
    pub truncated: bool,
    pub outcome: Outcome,
    pub path_elements: Vec<PathElement>,
    pub cf_ray_provenance: Option<CfRayProvenance>,
    pub evidence: BodyEvidence,
}

/// Decode and classify the exact bounded body both HTTP transports observed.
pub async fn capture_classified_response<R: AsyncBufRead + Send + 'static>(
    reader: R,
    mut headers: Vec<Header>,
    limit: usize,
    content_length: Option<u64>,
    status: u16,
    deadline: Option<Instant>,
) -> ClassifiedResponse {
    let captured =
        if status == 204 || status == 205 || status == 304 || (100..200).contains(&status) {
            CapturedBody {
                body: Vec::new(),
                error: None,
                truncated: false,
            }
        } else {
            capture_body(reader, &mut headers, limit, content_length, deadline).await
        };
    let opaque = headers
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case("content-encoding"))
        .flat_map(|field| field.value.split(','))
        .any(|coding| {
            let coding = coding.trim();
            !coding.is_empty() && !coding.eq_ignore_ascii_case("identity")
        });
    let semantic_body = if opaque {
        &[][..]
    } else {
        captured.body.as_slice()
    };
    let evidence = if opaque {
        opaque_body_evidence(&captured.body)
    } else {
        body_evidence(&headers, &captured.body)
    };
    ClassifiedResponse {
        outcome: classify_response(status, &headers, semantic_body),
        path_elements: detect_path_elements_with_body(&headers, semantic_body),
        cf_ray_provenance: detect_cf_ray_provenance(&headers),
        evidence,
        captured_bytes: captured.body.len(),
        error: captured.error,
        truncated: captured.truncated,
        headers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, value: &str) -> Header {
        Header {
            name: name.into(),
            value: value.into(),
        }
    }

    #[tokio::test]
    async fn bounded_body_read_distinguishes_exact_from_truncated_and_zero_limit() {
        for (limit, expected, truncated) in [
            (4, b"abcd".as_slice(), false),
            (3, b"abc".as_slice(), true),
            (0, b"".as_slice(), true),
        ] {
            let mut headers = vec![];
            let captured = capture_body(
                BufReader::new(io::Cursor::new(b"abcd".to_vec())),
                &mut headers,
                limit,
                None,
                None,
            )
            .await;
            assert_eq!(captured.body, expected);
            assert_eq!(captured.truncated, truncated);
            assert!(captured.error.is_none());
        }
    }

    #[tokio::test]
    async fn decoded_body_strips_invalid_representation_headers() {
        // gzip("hello") with fixed mtime=0
        let gzip: [u8; 25] = [
            31, 139, 8, 0, 0, 0, 0, 0, 2, 3, 203, 72, 205, 201, 201, 7, 0, 134, 166, 16, 54, 5, 0,
            0, 0,
        ];
        let mut headers = vec![
            header("Content-Encoding", "gzip"),
            header("Content-Length", "25"),
            header("Content-Type", "text/plain"),
        ];
        let captured = capture_body(
            BufReader::new(io::Cursor::new(gzip)),
            &mut headers,
            16,
            Some(25),
            None,
        )
        .await;
        assert_eq!(captured.body, b"hello");
        assert_eq!(captured.error, None);
        assert!(!captured.truncated);
        assert_eq!(headers, vec![header("Content-Type", "text/plain")]);
    }

    #[tokio::test]
    async fn stacked_codings_and_multiple_gzip_members_are_decoded_in_reverse_order() -> Result<()>
    {
        use async_compression::tokio::write::{GzipEncoder, ZlibEncoder};
        use tokio::io::AsyncWriteExt as _;
        let mut encoded = Vec::new();
        for part in [b"hello".as_slice(), b" world".as_slice()] {
            let mut gzip = GzipEncoder::new(Vec::new());
            gzip.write_all(part).await?;
            gzip.shutdown().await?;
            encoded.extend(gzip.into_inner());
        }
        let mut zlib = ZlibEncoder::new(Vec::new());
        zlib.write_all(&encoded).await?;
        zlib.shutdown().await?;
        let encoded = zlib.into_inner();
        for mut headers in [
            vec![header("Content-Encoding", "GZip, deflate")],
            vec![
                header("Content-Encoding", "gzip"),
                header("content-encoding", "deflate"),
            ],
        ] {
            let captured = capture_body(
                BufReader::new(io::Cursor::new(encoded.clone())),
                &mut headers,
                64,
                None,
                None,
            )
            .await;
            assert_eq!(captured.body, b"hello world");
            assert!(captured.error.is_none());
            assert!(!captured.truncated);
            assert!(headers.is_empty());
        }
        Ok(())
    }

    #[tokio::test]
    async fn unsupported_and_partial_codings_preserve_raw_evidence() {
        for headers in [
            vec![
                header("Content-Encoding", "gzip, unknown"),
                header("Content-Type", "text/plain"),
            ],
            vec![
                header("Content-Encoding", "gzip"),
                header("Content-Range", "bytes 10-19/100"),
                header("Content-Type", "text/plain"),
            ],
        ] {
            let body = b"_cf_chl_opt /cdn-cgi/challenge-platform/";
            let response = capture_classified_response(
                BufReader::new(io::Cursor::new(body)),
                headers.clone(),
                128,
                None,
                200,
                None,
            )
            .await;
            assert_eq!(response.headers, headers);
            assert!(response.error.is_some());
            assert_eq!(response.captured_bytes, body.len());
            assert_eq!(
                response.outcome.kind,
                crate::model::OutcomeKind::ContentLike
            );
            assert!(response.evidence.prefix.is_none());
            assert!(response.evidence.template_sha256.is_none());
        }
    }

    #[tokio::test]
    async fn bodyless_response_retains_representation_headers_without_false_truncation() {
        let headers = vec![
            header("Content-Encoding", "gzip"),
            header("Content-Length", "1000"),
        ];
        let response = capture_classified_response(
            BufReader::new(tokio::io::empty()),
            headers.clone(),
            64,
            Some(1000),
            304,
            None,
        )
        .await;
        assert_eq!(response.headers, headers);
        assert!(response.error.is_none());
        assert!(!response.truncated);
        assert_eq!(response.captured_bytes, 0);
    }

    #[tokio::test]
    async fn deadline_retains_prefix_when_body_stalls() -> Result<()> {
        use tokio::io::AsyncWriteExt;
        let (reader, mut writer) = tokio::io::duplex(16);
        writer.write_all(b"prefix").await?;
        let captured = capture_body(
            BufReader::new(reader),
            &mut Vec::new(),
            64,
            None,
            Some(Instant::now() + Duration::from_millis(100)),
        )
        .await;
        assert_eq!(captured.body, b"prefix");
        assert_eq!(
            captured.error.as_deref(),
            Some("response body deadline exceeded")
        );
        assert!(!captured.truncated);
        Ok(())
    }

    #[test]
    fn unique_ips_preserves_first_seen_order() {
        let ip = "127.0.0.1".parse().unwrap();
        let other = "::1".parse().unwrap();
        assert_eq!(unique_ips([ip, other, ip]), vec!["127.0.0.1", "::1"]);
    }
}
