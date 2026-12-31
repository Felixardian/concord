//! What a host asks of the MITM capture across connections: the API builds it, the MITM
//! engine answers it.

use concord_proto::types::{MitmKind as ContentKind, MitmStatus as StatusClass};

pub(super) fn status_class(status: i32, error: &str, pending: bool) -> StatusClass {
    if !error.is_empty() {
        return StatusClass::Failed;
    }
    match status / 100 {
        1 => StatusClass::Informational,
        2 => StatusClass::Success,
        3 => StatusClass::Redirect,
        4 => StatusClass::ClientError,
        5 => StatusClass::ServerError,
        _ if pending => StatusClass::Pending,
        _ => StatusClass::Failed,
    }
}

/// `mime` is the type without its parameters, in lower case.
pub(super) fn content_kind(mime: &str) -> ContentKind {
    let (top, sub) = mime.split_once('/').unwrap_or((mime, ""));
    match (top, sub) {
        (_, "json") | (_, "ld+json") => ContentKind::Json,
        (_, sub) if sub.ends_with("+json") => ContentKind::Json,
        ("text", "html") | ("application", "xhtml+xml") => ContentKind::Html,
        ("text" | "application", "javascript" | "ecmascript" | "x-javascript" | "x-ecmascript") => {
            ContentKind::Script
        }
        ("text", "css") => ContentKind::Css,
        ("image", _) => ContentKind::Image,
        ("font", _) => ContentKind::Font,
        ("application", sub) if sub.starts_with("font-") || sub.starts_with("x-font-") => {
            ContentKind::Font
        }
        ("application", "vnd.ms-fontobject") => ContentKind::Font,
        ("audio" | "video", _) => ContentKind::Media,
        ("text", _) | ("application", "xml") => ContentKind::Text,
        (_, sub) if sub.ends_with("+xml") => ContentKind::Text,
        _ => ContentKind::Other,
    }
}

/// An empty `hosts` or no `text` only leaves its own part open: with both given, an
/// exchange has to match both.
#[derive(Clone, Debug, Default)]
pub struct ExchangeFilter {
    /// Any of them, compared without case.
    pub hosts: Vec<String>,
    /// Found without case in the URL, method, content type, error or app.
    pub text: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct ExchangeQuery {
    pub filter: ExchangeFilter,
    /// Only exchanges whose id is below this one.
    pub before: Option<i64>,
    /// At most this many exchanges; none: every match.
    pub limit: Option<usize>,
    /// Only exchanges added or changed after this version of the capture.
    pub since: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_wins_over_its_status_and_no_answer_yet_is_pending() {
        assert_eq!(status_class(502, "reset", false), StatusClass::Failed);
        assert_eq!(status_class(0, "", true), StatusClass::Pending);
        assert_eq!(status_class(0, "", false), StatusClass::Failed);
        assert_eq!(status_class(204, "", false), StatusClass::Success);
        assert_eq!(status_class(404, "", false), StatusClass::ClientError);
    }

    #[test]
    fn content_types_fall_into_their_kinds() {
        for (mime, kind) in [
            ("application/json", ContentKind::Json),
            ("application/problem+json", ContentKind::Json),
            ("text/html", ContentKind::Html),
            ("text/javascript", ContentKind::Script),
            ("application/javascript", ContentKind::Script),
            ("text/css", ContentKind::Css),
            ("image/webp", ContentKind::Image),
            ("font/woff2", ContentKind::Font),
            ("application/font-woff", ContentKind::Font),
            ("video/mp4", ContentKind::Media),
            ("text/plain", ContentKind::Text),
            ("application/atom+xml", ContentKind::Text),
            ("application/octet-stream", ContentKind::Other),
            ("", ContentKind::Other),
        ] {
            assert_eq!(content_kind(mime), kind, "{mime}");
        }
    }
}
