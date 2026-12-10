//! Shared interpretation of captured HTTP representation bytes.

use crate::model::{Header, header_values};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Media {
    Unspecified,
    Text,
    Opaque,
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(&byte))
}

fn media_essence(value: &str) -> Option<(&str, &str)> {
    let (kind, subtype) = value.split(';').next()?.trim_ascii().split_once('/')?;
    (is_token(kind) && is_token(subtype) && kind != "*" && subtype != "*")
        .then_some((kind, subtype))
}

fn textual_type(kind: &str, subtype: &str) -> bool {
    if kind.eq_ignore_ascii_case("text") {
        return true;
    }
    let suffix = subtype.rsplit_once('+').map(|(_, suffix)| suffix);
    if suffix.is_some_and(|suffix| {
        suffix.eq_ignore_ascii_case("json") || suffix.eq_ignore_ascii_case("xml")
    }) {
        return true;
    }
    kind.eq_ignore_ascii_case("application")
        && [
            "json",
            "xml",
            "javascript",
            "ecmascript",
            "x-javascript",
            "x-ecmascript",
            "x-www-form-urlencoded",
        ]
        .iter()
        .any(|name| subtype.eq_ignore_ascii_case(name))
}

fn media(headers: &[Header]) -> Media {
    let mut types = header_values(headers, "content-type");
    let Some(first) = types.next() else {
        return Media::Unspecified;
    };
    let Some((kind, subtype)) = media_essence(first) else {
        return Media::Opaque;
    };
    if !textual_type(kind, subtype)
        || types.any(|value| {
            media_essence(value).is_none_or(|(other_kind, other_subtype)| {
                !kind.eq_ignore_ascii_case(other_kind)
                    || !subtype.eq_ignore_ascii_case(other_subtype)
            })
        })
    {
        return Media::Opaque;
    }
    Media::Text
}

/// Captured bytes and their representation state.
///
/// Original response headers
/// can describe a compressed wire representation even if a browser supplied
/// decoded bytes; the capture owner, not those headers, knows the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyPrefix<'a> {
    /// Content codings have already been decoded (or were absent).
    Decoded(&'a [u8]),
    /// Still encoded or otherwise not established as decoded bytes.
    Opaque(&'a [u8]),
}

impl<'a> BodyPrefix<'a> {
    #[must_use = "the returned slice describes the captured representation"]
    pub const fn bytes(self) -> &'a [u8] {
        match self {
            Self::Decoded(bytes) | Self::Opaque(bytes) => bytes,
        }
    }

    #[must_use = "the returned slice describes the captured representation"]
    pub const fn decoded_bytes(self) -> &'a [u8] {
        match self {
            Self::Decoded(bytes) => bytes,
            Self::Opaque(_) => &[],
        }
    }
}

#[cfg(feature = "active-probes")]
pub fn has_content_coding(headers: &[Header]) -> bool {
    header_values(headers, "content-encoding")
        .flat_map(|value| value.split(','))
        .any(|coding| {
            let coding = coding.trim();
            !coding.is_empty() && !coding.eq_ignore_ascii_case("identity")
        })
}

pub const fn permits_response_body(status: u16) -> bool {
    !matches!(status, 100..=199 | 204 | 205 | 304)
}

/// Allow body markers on textual or untyped captures; explicit opaque
/// media never vote. Untyped input can contain damaged UTF-8 HTML, so
/// semantic scanning is independent from whether its text is persisted.
pub fn semantic_body<'a>(headers: &[Header], body: &'a [u8]) -> &'a [u8] {
    if media(headers) == Media::Opaque {
        &[]
    } else {
        body
    }
}

pub fn is_textual_response(headers: &[Header], body: &[u8]) -> bool {
    match media(headers) {
        Media::Text => true,
        Media::Opaque => false,
        Media::Unspecified => std::str::from_utf8(body).is_ok(),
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

    #[test]
    fn textual_media_is_decided_by_essence_not_substrings_or_parameters() {
        for value in [
            " text/HTML ; charset=utf-8",
            "application/problem+JSON",
            "application/xml",
            "image/svg+xml",
            "application/x-www-form-urlencoded",
            "application/javascript",
        ] {
            assert!(
                is_textual_response(&[header("Content-Type", value)], b"text"),
                "{value}"
            );
        }
        for value in [
            "application/octet-stream; filename=json",
            "application/notjson",
            "application/jsonp",
            "image/png; description=xml",
            "text/",
            "text/*",
            "text/plain,application/json",
            "text /plain",
        ] {
            assert!(
                !is_textual_response(&[header("Content-Type", value)], b"text"),
                "{value}"
            );
        }
    }

    #[test]
    fn ambiguous_types_and_explicit_representation_state() {
        let html = header("Content-Type", "text/html");
        let body = b"<html>";
        let equivalent = [
            html.clone(),
            header("content-type", "TEXT/HTML; charset=utf-8"),
        ];
        assert_eq!(semantic_body(&equivalent, body), body);
        let conflicting = [html.clone(), header("content-type", "text/plain")];
        assert_eq!(semantic_body(&conflicting, body), &[] as &[u8]);
        let encoded_headers = [html.clone(), header("Content-Encoding", "identity, gzip")];
        // An archived browser can retain the original coding header after
        // decoding. Representation state is explicit, never guessed.
        assert_eq!(semantic_body(&encoded_headers, body), body);
        assert!(is_textual_response(&encoded_headers, body));
        assert_eq!(BodyPrefix::Opaque(body).decoded_bytes(), &[] as &[u8]);
        assert_eq!(BodyPrefix::Decoded(body).decoded_bytes(), body);
        let identity = [html, header("Content-Encoding", "IDENTITY")];
        assert_eq!(semantic_body(&identity, body), body);
        assert!(is_textual_response(&identity, body));
        assert_eq!(semantic_body(&[], &[0xff]), [0xff]);
        assert!(!is_textual_response(&[], &[0xff]));
    }
}
