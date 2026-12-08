use std::io::ErrorKind;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum McloudError {
    #[error("session not found: {0}")]
    SessionNotFound(String),

    #[error("invalid session: {0}")]
    InvalidSession(String),

    #[error("session expired or unauthorized (code={code}): {message}")]
    SessionExpired { code: String, message: String },

    #[error("API error (endpoint={endpoint}, code={code}): {message}")]
    Api {
        endpoint: String,
        code: String,
        message: String,
    },

    #[error("HTTP error {status} on {host}: {body}")]
    HttpStatus {
        host: String,
        status: u16,
        body: String,
    },

    #[error("path not found: {0}")]
    PathNotFound(String),

    #[error("ambiguous path '{path}': multiple entries match; use id:<fileId> instead ({candidates})")]
    AmbiguousPath { path: String, candidates: String },

    #[error("unsupported target: {0}")]
    InvalidTarget(String),

    #[error("download integrity mismatch ({algorithm}): expected {expected}, got {actual}")]
    IntegrityMismatch {
        algorithm: String,
        expected: String,
        actual: String,
    },

    #[error("unsafe local path or remote name rejected: {0}")]
    UnsafePath(String),

    #[error("interactive CAPTCHA required by server (code={code}): {message}")]
    CaptchaRequired { code: String, message: String },

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, McloudError>;

impl McloudError {
    /// Classify whether retrying the same idempotent request has a realistic chance of succeeding.
    /// Deterministic business errors (404, auth expired, CAPTCHA, bad args) are never retried.
    pub fn is_transient(&self) -> bool {
        match self {
            McloudError::Network(err) => reqwest_is_transient(err),
            McloudError::Io(io) => io_kind_is_transient(io.kind()),
            McloudError::HttpStatus { status, .. } => *status == 429 || (500..600).contains(status),
            McloudError::Api { code, .. } => is_retryable_api_code(code),
            _ => false,
        }
    }
}

fn reqwest_is_transient(err: &reqwest::Error) -> bool {
    if err.is_timeout() || err.is_connect() || err.is_request() || err.is_body() {
        return true;
    }
    if err.is_decode() {
        return std::iter::successors(std::error::Error::source(err), |c| c.source()).any(|c| {
            c.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io_kind_is_transient(io.kind()))
        });
    }
    false
}

fn io_kind_is_transient(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::BrokenPipe
            | ErrorKind::TimedOut
            | ErrorKind::UnexpectedEof
            | ErrorKind::WouldBlock
            | ErrorKind::Interrupted
    )
}

/// Known token-expiry API error codes.
pub fn is_session_expired_code(code: &str) -> bool {
    matches!(
        code,
        "1042"
            | "4006"
            | "4031"
            | "417"
            | "419"
            | "01000002"
            | "01000003"
            | "04000005"
            | "04510001"
            | "05010003"
            | "05050006"
            | "200000401"
            | "200000413"
            | "200000415"
            | "204020401"
            | "1809010032"
            | "1809010036"
            | "1809111401"
            | "1909011501"
            | "1909011531"
    )
}

/// Known transient cloud-side service error codes (`04000015` = upstream service timeout).
pub fn is_retryable_api_code(code: &str) -> bool {
    matches!(code, "04000015")
}

/// Extract only `scheme://host[:port]` (never path or presigned query params) for safe error logs.
pub fn redact_url_host(url: &str) -> String {
    let trimmed = url.trim();
    if let Ok(parsed) = reqwest::Url::parse(trimmed) {
        if let Some(host) = parsed.host_str() {
            return match parsed.port() {
                Some(port) => format!("{host}:{port}"),
                None => host.to_string(),
            };
        }
    }
    "<unknown-host>".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_url_host_strips_presigned_query() {
        let presigned = "https://cdn.example.invalid/bucket/obj?Signature=SECRET123&Expires=999";
        assert_eq!(redact_url_host(presigned), "cdn.example.invalid");
    }

    #[test]
    fn test_transient_classification() {
        assert!(McloudError::HttpStatus {
            host: "example.invalid".into(),
            status: 503,
            body: String::new(),
        }
        .is_transient());
        assert!(McloudError::Api {
            endpoint: "/hcy/file/list".into(),
            code: "04000015".into(),
            message: "timeout".into(),
        }
        .is_transient());
        assert!(!McloudError::PathNotFound("/missing".into()).is_transient());
        assert!(!McloudError::HttpStatus {
            host: "example.invalid".into(),
            status: 403,
            body: String::new(),
        }
        .is_transient());
    }
}
