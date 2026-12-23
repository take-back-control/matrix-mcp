//! Opt-in, sanitized request metadata for `/mcp` and `/channel`.
//!
//! Off unless `MATRIX_MCP_HTTP_DIAG` is `1`, `true`, `on` or `yes` (any case,
//! surrounding whitespace ignored); any other value, or none, is off. When on,
//! every request to the two MCP mounts emits one INFO event (target
//! `matrix_mcp::http_diag`) that says how the transport answered: method,
//! path class, status, latency, and fixed labels or booleans derived from the
//! few headers the MCP transport checks. It exists to tell apart rejections
//! that are not logged today: rmcp's 400 for a GET without session id, 404
//! for an unknown session, 405, 406 and 415, and matrix-mcp's own 429 from
//! the initialize limiter and 401 for a missing or MAS-inactive token (a
//! token whose audience does not name this server is already logged at WARN
//! by `auth.rs`). It does so without `tower_http=debug`. (The 401s and 429s
//! this server produces itself are also logged, always, by [`rejection`].)
//!
//! Every field is built here from an allow-list. Nothing is copied through
//! wholesale, so the event never carries:
//! - any header value (only booleans and fixed labels derived from them);
//! - the URI or query string (only `uri().path()` is read, and only to pick a
//!   fixed label);
//! - a request or response body, so no message, tool argument or result;
//! - identities: no MXID, MAS subject, token hash, session id or client IP.
//!
//! The User-Agent is reduced to a fixed client class, never echoed.
//!
//! Spans: for an event without an explicit parent, such as this one, the
//! JSON formatter attaches the current span and its parents. `TraceLayer`'s
//! request span (`main::request_span`) holds the method and the raw request
//! path, no query string, but the path is still request-controlled and this
//! event promises fixed labels only. Two guards keep span data out:
//! - Per request, [`layer`] writes no event at all while any span is current
//!   (`tracing::Span::current()` has an id). This holds under every filter,
//!   including span-name and field-value directives such as `[request]=debug`
//!   or `[{method=GET}]=info`, and for spans from any source.
//! - At startup, [`tower_http_debug_on`] refuses to install the layer, with a
//!   fixed WARN, while a static directive (`debug`, `tower_http=debug`, ...)
//!   enables the request span, so the operator sees why nothing is logged. It
//!   cannot see span-name or field-value directives; the per-request guard
//!   covers those (silently).
//!
//! The production filter `matrix_mcp=info,matrix_sdk=info,info` leaves the
//! request span off, so neither guard triggers and every request is logged.
//!
//! `latency_ms` is the time until the response headers are ready; for an SSE
//! response it is not the lifetime of the stream.
//!
//! Not changed by this module: rmcp itself already logs some request values,
//! under targets `rmcp::*`, whether or not this switch is on: the `Host`
//! value on a malformed or non-UTF-8 Host (WARN, 400) or a disallowed Host
//! (WARN, 403); the `Origin` value the same way (always 403; `Origin` is
//! always checked, against the configured or the default allow-list); the
//! client's `clientInfo` (name, version) in rmcp's INFO line
//! `Service initialized as server` on every `initialize`;
//! the `MCP-Protocol-Version` value when it contradicts an `initialize` body
//! (WARN, 400); and session ids in at least four lines (close, store-load at
//! ERROR with the client-supplied id, persist and delete failures). A failed
//! resume (`Last-Event-ID`) logs a parse or session error, which does not contain
//! the raw header but can contain a session id. Those come from the
//! dependency, not from here; the tests pin that every request value seen in
//! the log comes from an `rmcp::*` target, never from
//! `matrix_mcp::http_diag`.

use std::time::Instant;

use axum::body::Body;
use axum::extract::Request;
use axum::http::{HeaderMap, Method, header};
use axum::middleware::Next;
use axum::response::Response;

/// Environment switch. `1`, `true`, `on` or `yes` (any case) enables it.
pub const ENV_HTTP_DIAG: &str = "MATRIX_MCP_HTTP_DIAG";

/// Parse the switch. Anything but an explicit on-value is off.
pub fn parse_enabled(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "on" | "yes")
    )
}

/// Only the two MCP mounts. `/token/introspect` shares their middleware stack
/// but is deliberately out of scope, as is everything outside it.
pub fn in_scope(path: &str) -> bool {
    ["/mcp", "/channel"].iter().any(|m| {
        path == *m
            || path
                .strip_prefix(m)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// The sanitized record. Field set is the whole contract; tests pin it.
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is one independent, logged header fact"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagRecord {
    pub method: &'static str,
    pub path: &'static str,
    pub status: u16,
    pub latency_ms: u64,
    pub accept_json: bool,
    pub accept_sse: bool,
    pub content_type_json: bool,
    pub protocol_version: &'static str,
    pub session_id_present: bool,
    pub auth_present: bool,
    pub auth_is_bearer: bool,
    pub origin_present: bool,
    pub client_class: &'static str,
}

const fn method_class(m: &Method) -> &'static str {
    match *m {
        Method::GET => "GET",
        Method::POST => "POST",
        Method::DELETE => "DELETE",
        Method::OPTIONS => "OPTIONS",
        Method::HEAD => "HEAD",
        _ => "other",
    }
}

/// Map to a fixed label so the logged value is never request-controlled.
fn path_class(path: &str) -> &'static str {
    match path {
        "/mcp" => "/mcp",
        "/channel" => "/channel",
        "/token/introspect" => "/token/introspect",
        p if p.starts_with("/mcp/") => "/mcp/*",
        p if p.starts_with("/channel/") => "/channel/*",
        _ => "other",
    }
}

fn header_str(h: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn protocol_version_class(h: &HeaderMap) -> &'static str {
    let Some(raw) = h.get("mcp-protocol-version") else {
        return "absent";
    };
    let Ok(v) = raw.to_str() else {
        return "unknown";
    };
    rmcp::model::ProtocolVersion::KNOWN_VERSIONS
        .iter()
        .find(|k| k.as_str() == v)
        // Return our own static copy, not the request's bytes.
        .map_or("unknown", |k| match k.as_str() {
            "2024-11-05" => "2024-11-05",
            "2025-03-26" => "2025-03-26",
            "2025-06-18" => "2025-06-18",
            "2025-11-25" => "2025-11-25",
            "2026-07-28" => "2026-07-28",
            _ => "known-other",
        })
}

fn client_class(h: &HeaderMap) -> &'static str {
    let Some(ua) = header_str(h, header::USER_AGENT) else {
        return if h.contains_key(header::USER_AGENT) {
            "other"
        } else {
            "absent"
        };
    };
    let ua = ua.to_ascii_lowercase();
    if ua.contains("openai") || ua.contains("chatgpt") {
        "openai"
    } else if ua.contains("claude") || ua.contains("anthropic") {
        "claude"
    } else if ua.contains("codex") {
        "codex"
    } else if ua.contains("langdock") {
        "langdock"
    } else if ua.contains("aiohttp") || ua.contains("python") || ua.contains("httpx") {
        "python"
    } else if ua.contains("node") || ua.contains("undici") {
        "node"
    } else if ua.contains("mozilla") {
        "browser"
    } else {
        "other"
    }
}

/// Build the record from request metadata only. Never sees a body.
pub fn record(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    status: u16,
    latency_ms: u64,
) -> DiagRecord {
    let accept = header_str(headers, header::ACCEPT).unwrap_or("");
    let auth = header_str(headers, header::AUTHORIZATION);
    DiagRecord {
        method: method_class(method),
        path: path_class(path),
        status,
        latency_ms,
        accept_json: accept.contains("application/json"),
        accept_sse: accept.contains("text/event-stream"),
        content_type_json: header_str(headers, header::CONTENT_TYPE)
            .is_some_and(|c| c.trim_start().starts_with("application/json")),
        protocol_version: protocol_version_class(headers),
        session_id_present: headers.contains_key("mcp-session-id"),
        auth_present: headers.contains_key(header::AUTHORIZATION),
        auth_is_bearer: auth
            .is_some_and(|a| a.len() > 7 && a.as_bytes()[..7].eq_ignore_ascii_case(b"bearer ")),
        origin_present: headers.contains_key(header::ORIGIN),
        client_class: client_class(headers),
    }
}

/// One WARN line for a 401 or 429 this server produces itself, whether or
/// not the diagnostic switch is on. Fixed fields only: the status, the
/// method and path as fixed labels, and a reason code from the call site.
/// No header value, token or token hash, query string, MXID or session id.
pub fn rejection(
    status: axum::http::StatusCode,
    method: &Method,
    path: &str,
    reason: &'static str,
) {
    tracing::warn!(
        target: "matrix_mcp::rejection",
        status = status.as_u16(),
        method = method_class(method),
        path = path_class(path),
        reason,
        "request rejected"
    );
}

fn emit(r: &DiagRecord) {
    tracing::info!(
        target: "matrix_mcp::http_diag",
        event = "http_diag",
        method = r.method,
        path = r.path,
        status = r.status,
        latency_ms = r.latency_ms,
        accept_json = r.accept_json,
        accept_sse = r.accept_sse,
        content_type_json = r.content_type_json,
        protocol_version = r.protocol_version,
        session_id_present = r.session_id_present,
        auth_present = r.auth_present,
        auth_is_bearer = r.auth_is_bearer,
        origin_present = r.origin_present,
        client_class = r.client_class,
    );
}

// A probe that has the same target and level as the request span
// (`main::request_span`, DEBUG, fields method and raw path). Asked directly of
// the active subscriber instead of through `tracing::enabled!`, whose answer
// is cached per call site.
static PROBE_CALLSITE: tracing::callsite::DefaultCallsite =
    tracing::callsite::DefaultCallsite::new(&PROBE_META);
static PROBE_META: tracing::Metadata<'static> = tracing::Metadata::new(
    "tower_http_debug_probe",
    "tower_http::trace::make_span",
    tracing::Level::DEBUG,
    None,
    None,
    None,
    tracing::field::FieldSet::new(&[], tracing::callsite::Identifier(&PROBE_CALLSITE)),
    tracing::metadata::Kind::SPAN,
);

/// Whether the active subscriber would record tower-http's request span.
/// While it would, the diagnostic layer must not be installed; see the
/// module docs.
pub fn tower_http_debug_on() -> bool {
    tracing::dispatcher::get_default(|d| d.enabled(&PROBE_META))
}

/// Axum middleware. Installed only when the switch is on; outermost on the
/// MCP routes so it also sees 401s from `bearer_auth` and 429s from the
/// initialize limiter.
pub async fn layer(request: Request<Body>, next: Next) -> Response {
    if !in_scope(request.uri().path()) {
        return next.run(request).await;
    }
    let started = Instant::now();
    let method = request.method().clone();
    let path = request.uri().path().to_owned();
    // Clone only the headers, so the request (and its body) moves on untouched.
    let headers = request.headers().clone();
    let response = next.run(request).await;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    // Any current span would be attached to the event by the formatter, and
    // TraceLayer's request span holds the raw path. Write nothing then.
    if tracing::Span::current().id().is_none() {
        emit(&record(
            &method,
            &path,
            &headers,
            response.status().as_u16(),
            latency_ms,
        ));
    }
    response
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn switch_is_off_unless_explicitly_on() {
        for off in [
            None,
            Some(""),
            Some("0"),
            Some("false"),
            Some("off"),
            Some("2"),
        ] {
            assert!(!parse_enabled(off), "{off:?}");
        }
        for on in ["1", "true", "ON", " yes "] {
            assert!(parse_enabled(Some(on)), "{on}");
        }
    }

    #[test]
    fn scope_is_the_two_mcp_mounts_only() {
        for p in ["/mcp", "/mcp/", "/channel", "/channel/x"] {
            assert!(in_scope(p), "{p}");
        }
        for p in [
            "/setup/callback",
            "/setup",
            "/token/introspect",
            "/.well-known/oauth-protected-resource/mcp",
            "/health",
            "/version",
            "/metrics",
            "/mcpx",
            "/channels",
        ] {
            assert!(!in_scope(p), "{p}");
        }
    }

    #[test]
    fn record_classifies_without_echoing_values() {
        let h = headers(&[
            ("authorization", "Bearer SECRET-AUTH"),
            ("cookie", "c=SECRET-COOKIE"),
            ("mcp-session-id", "SECRET-SESSION"),
            ("origin", "https://SECRET-ORIGIN.example"),
            ("accept", "application/json, text/event-stream"),
            ("content-type", "application/json; charset=utf-8"),
            ("mcp-protocol-version", "2025-06-18"),
            ("user-agent", "openai-mcp/1.0 SECRET-UA"),
        ]);
        let r = record(&Method::POST, "/mcp", &h, 406, 3);
        assert_eq!(
            r,
            DiagRecord {
                method: "POST",
                path: "/mcp",
                status: 406,
                latency_ms: 3,
                accept_json: true,
                accept_sse: true,
                content_type_json: true,
                protocol_version: "2025-06-18",
                session_id_present: true,
                auth_present: true,
                auth_is_bearer: true,
                origin_present: true,
                client_class: "openai",
            }
        );
        assert!(!format!("{r:?}").contains("SECRET"));
    }

    #[test]
    fn unknown_or_hostile_values_collapse_to_fixed_labels() {
        let h = headers(&[
            ("mcp-protocol-version", "SECRET-9999"),
            ("user-agent", "SECRET-UA-weird"),
            ("authorization", "Basic SECRET"),
        ]);
        let r = record(&Method::PATCH, "/mcp/SECRET-PATH", &h, 405, 0);
        assert_eq!(r.method, "other");
        assert_eq!(r.path, "/mcp/*");
        assert_eq!(r.protocol_version, "unknown");
        assert_eq!(r.client_class, "other");
        assert!(r.auth_present && !r.auth_is_bearer);
        assert!(!format!("{r:?}").contains("SECRET"));

        let empty = record(&Method::GET, "/channel", &HeaderMap::new(), 400, 0);
        assert_eq!(empty.protocol_version, "absent");
        assert_eq!(empty.client_class, "absent");
        assert!(!empty.auth_present && !empty.session_id_present);
    }
}
