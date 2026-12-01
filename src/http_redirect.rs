//! One redirect policy for both comparative HTTP transport backends.

use anyhow::{Context, Result, bail};
use hyper::{HeaderMap, header};
use std::time::Duration;
use tokio::time::Instant;
use url::Url;

use crate::model::{Header, RedirectHop, RequestProfile};

pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

fn supported_target(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
}

fn next_url(current: &Url, status: u16, headers: &HeaderMap) -> Option<Url> {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let mut locations = headers.get_all(header::LOCATION).iter();
    let location = locations.next()?.to_str().ok()?;
    if locations.next().is_some() {
        return None;
    }
    let mut next = current.join(location).ok()?;
    if !supported_target(&next) {
        return None;
    }
    next.set_fragment(None);
    Some(next)
}

fn origin_bound_header(name: &str) -> bool {
    [
        "host",
        "authorization",
        "proxy-authorization",
        "cookie",
        "cookie2",
        "www-authenticate",
        "proxy-authenticate",
        "origin",
        "referer",
    ]
    .iter()
    .any(|field| name.eq_ignore_ascii_case(field))
}

pub fn request_headers(
    profile: &RequestProfile,
    allow_origin_bound: bool,
) -> impl Iterator<Item = &Header> {
    profile
        .headers
        .iter()
        .filter(move |field| allow_origin_bound || !origin_bound_header(&field.name))
}

/// Follow only explicitly allowed redirects, with a single absolute deadline.
/// Stop at an unusable Location or the hop limit, retaining that response.
/// Once a chain crosses an origin, never reintroduce origin-bound headers.
pub async fn follow_http_redirects<R>(
    target: &str,
    max_redirects: usize,
    deadline: Instant,
    history: &mut Vec<RedirectHop>,
    send: impl AsyncFn(&Url, bool) -> Result<R>,
    inspect: impl Fn(&R) -> (u16, &HeaderMap),
) -> Result<(R, Url)> {
    let mut current = Url::parse(target).context("parse HTTP target")?;
    if !supported_target(&current) {
        bail!("HTTP target must use http/https without URL credentials");
    }
    current.set_fragment(None);
    let mut allow_origin_bound = true;
    loop {
        let response = tokio::time::timeout_at(deadline, send(&current, allow_origin_bound))
            .await
            .context("HTTP request deadline exhausted")??;
        if history.len() >= max_redirects {
            return Ok((response, current));
        }
        let (status, headers) = inspect(&response);
        let Some(next) = next_url(&current, status, headers) else {
            return Ok((response, current));
        };
        let cross_origin = current.origin() != next.origin();
        allow_origin_bound &= !cross_origin;
        history.push(RedirectHop {
            from: current.to_string(),
            status,
            to: next.to_string(),
            cross_origin,
        });
        current = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    #[test]
    fn only_unambiguous_http_redirects_are_followable() -> Result<()> {
        let base = Url::parse("https://example.test/a")?;
        let mut headers = HeaderMap::new();
        let _ = headers.insert(header::LOCATION, HeaderValue::from_static("/b#fragment"));
        assert_eq!(
            next_url(&base, 302, &headers).as_ref().map(Url::as_str),
            Some("https://example.test/b")
        );
        for code in [200, 300, 304, 305, 306, 309] {
            assert!(next_url(&base, code, &headers).is_none());
        }
        let _ = headers.append(header::LOCATION, HeaderValue::from_static("/c"));
        assert!(next_url(&base, 302, &headers).is_none());
        for location in [
            "ftp://example.test/",
            "https://user:pass@example.test/",
            "mailto:a@example.test",
        ] {
            let _ = headers.insert(header::LOCATION, HeaderValue::from_str(location)?);
            assert!(next_url(&base, 302, &headers).is_none());
        }
        Ok(())
    }

    #[test]
    fn origin_bound_headers_are_removed_case_insensitively() {
        for name in [
            "Host",
            "Authorization",
            "COOKIE",
            "Cookie2",
            "Proxy-Authorization",
            "Origin",
            "Referer",
        ] {
            assert!(origin_bound_header(name));
        }
        assert!(!origin_bound_header("user-agent"));
        assert!(!origin_bound_header("accept"));
    }
}
