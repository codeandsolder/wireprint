//! Token-level HTML evidence, not a browser DOM or JavaScript interpreter.
//! Tokenization understands quoted/unquoted attributes, references, comments
//! and raw-text elements. Inert template and foreign-content subtrees are
//! ignored rather than attributed to the surrounding document.

use html5gum::{DefaultEmitter, StartTag, Token, Tokenizer};

pub(crate) fn document_tokens(body: &[u8]) -> impl Iterator<Item = Token> {
    let mut emitter = DefaultEmitter::default();
    emitter.naively_switch_states(true);
    let mut ignored = Vec::new();
    Tokenizer::new_with_emitter(body, emitter)
        .filter_map(Result::ok)
        .filter(move |token| {
            match token {
                Token::StartTag(tag) => {
                    let subtree = match tag.name.as_slice() {
                        b"template" => Some(b"template".as_slice()),
                        b"svg" if !tag.self_closing => Some(b"svg".as_slice()),
                        b"math" if !tag.self_closing => Some(b"math".as_slice()),
                        _ => None,
                    };
                    if let Some(subtree) = subtree {
                        ignored.push(subtree);
                    }
                }
                Token::EndTag(tag) => {
                    if ignored
                        .last()
                        .is_some_and(|name| *name == tag.name.as_slice())
                    {
                        let _ = ignored.pop();
                        return false;
                    }
                }
                _ => {}
            }
            ignored.is_empty()
        })
}

pub(crate) fn attribute<'a>(tag: &'a StartTag<()>, name: &[u8]) -> Option<&'a [u8]> {
    tag.attributes.get(name).map(|value| value.as_slice())
}

/// Consume raw text from a matching element. The caller chooses the start
/// tag predicate, e.g. only inline script elements without a src attribute.
/// A capture may end during the text, but an unfinished opening tag is never
/// emitted as a start tag by the tokenizer.
pub(crate) fn find_raw_text<T>(
    body: &[u8],
    element: &[u8],
    mut select: impl FnMut(&StartTag<()>) -> bool,
    mut inspect: impl FnMut(&[u8], bool) -> Option<T>,
) -> Option<T> {
    let mut text = Vec::new();
    let mut selected = false;
    for token in document_tokens(body) {
        match token {
            Token::StartTag(tag) if tag.name.as_slice() == element => {
                text.clear();
                selected = select(&tag);
            }
            Token::String(value) if selected => text.extend_from_slice(&value),
            Token::EndTag(tag) if tag.name.as_slice() == element => {
                if selected && let Some(result) = inspect(&text, true) {
                    return Some(result);
                }
                selected = false;
            }
            _ => {}
        }
    }
    if selected {
        inspect(&text, false)
    } else {
        None
    }
}

pub(crate) fn is_inline_script(tag: &StartTag<()>) -> bool {
    attribute(tag, b"src").is_none()
        && attribute(tag, b"type").is_none_or(|value| {
            let value = value.trim_ascii();
            value.is_empty()
                || [
                    b"module".as_slice(),
                    b"text/javascript",
                    b"application/javascript",
                    b"text/ecmascript",
                    b"application/ecmascript",
                    b"application/x-javascript",
                    b"application/x-ecmascript",
                    b"text/jscript",
                    b"text/livescript",
                    b"text/x-javascript",
                    b"text/x-ecmascript",
                    b"text/javascript1.0",
                    b"text/javascript1.1",
                    b"text/javascript1.2",
                    b"text/javascript1.3",
                    b"text/javascript1.4",
                    b"text/javascript1.5",
                ]
                .iter()
                .any(|kind| value.eq_ignore_ascii_case(kind))
        })
}
