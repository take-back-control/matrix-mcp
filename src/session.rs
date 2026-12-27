//! Bounds and binds MCP sessions.
//!
//! * [`CappedSessionManager`] wraps `rmcp`'s `LocalSessionManager` and refuses
//!   a new session once [`MAX_SESSIONS`] are live. The refused `initialize`
//!   gets an HTTP 500. Idle sessions end after [`SESSION_KEEP_ALIVE`].
//! * [`bind_session_owner`] lets only the account that opened a session use it.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures::Stream;
use hkdf::Hkdf;
use rmcp::model::{ClientJsonRpcMessage, ServerJsonRpcMessage};
use rmcp::transport::streamable_http_server::session::{
    RestoreOutcome, ServerSseMessage, SessionId, SessionManager,
    local::{LocalSessionManager, LocalSessionManagerError, SessionTransport},
};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tracing::warn;

use crate::mas::AuthenticatedIdentity;

/// Maximum number of live MCP sessions. A client uses one or two, so this
/// covers all expected users and a reconnect storm while bounding memory.
pub const MAX_SESSIONS: usize = 2048;

/// Idle timeout of a session. Longer than rmcp's 5 minutes, because clients can
/// pause that long within a conversation and some do not recover when their
/// session is gone.
pub const SESSION_KEEP_ALIVE: Duration = Duration::from_mins(30);

const SESSION_ID_HEADER: &str = "mcp-session-id";

/// Tie a session id to the account that opened it.
///
/// rmcp accepts any live session id from any authenticated caller. The id a
/// client gets is therefore `{id}.{tag}`, where the tag is derived from the
/// pepper, the MAS subject and the id; rmcp only ever sees `{id}`. Nothing is
/// stored, so this holds for sessions restored after a restart too. Any
/// mismatch is a 404, the same as for an unknown session.
pub async fn bind_session_owner(
    State(pepper): State<Arc<str>>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let Some(identity) = request.extensions().get::<AuthenticatedIdentity>() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authenticated request missing identity extension\n",
        )
            .into_response();
    };
    let subject = identity.mas_subject.clone();
    if request.headers().contains_key(SESSION_ID_HEADER) {
        let Some(id) = owned_session_id(request.headers(), &pepper, &subject) else {
            return StatusCode::NOT_FOUND.into_response();
        };
        request.headers_mut().insert(SESSION_ID_HEADER, id);
    }
    let mut response = next.run(request).await;
    let tagged = response
        .headers()
        .get(SESSION_ID_HEADER)
        .and_then(|id| id.to_str().ok())
        .and_then(|id| {
            HeaderValue::try_from(format!("{id}.{}", owner_tag(&pepper, &subject, id))).ok()
        });
    if let Some(tagged) = tagged {
        response.headers_mut().insert(SESSION_ID_HEADER, tagged);
    }
    response
}

/// The bare session id, if its tag says it belongs to `subject`.
fn owned_session_id(headers: &HeaderMap, pepper: &str, subject: &str) -> Option<HeaderValue> {
    let (id, tag) = headers
        .get(SESSION_ID_HEADER)?
        .to_str()
        .ok()?
        .rsplit_once('.')?;
    let expected = owner_tag(pepper, subject, id);
    bool::from(expected.as_bytes().ct_eq(tag.as_bytes()))
        .then(|| HeaderValue::from_str(id).ok())
        .flatten()
}

fn owner_tag(pepper: &str, subject: &str, id: &str) -> String {
    let mut tag = [0u8; 16];
    #[allow(clippy::expect_used)]
    Hkdf::<Sha256>::new(Some(subject.as_bytes()), pepper.as_bytes())
        .expand_multi_info(&[b"matrix-mcp-session-owner v1\n", id.as_bytes()], &mut tag)
        .expect("HKDF expand 16 bytes always succeeds");
    hex::encode(tag)
}

/// A `LocalSessionManager` with [`SESSION_KEEP_ALIVE`] as its idle timeout.
fn inner_manager() -> LocalSessionManager {
    // Both `LocalSessionManager` and `SessionConfig` are `#[non_exhaustive]`,
    // so struct literals are forbidden outside the crate.  We use
    // `Default::default()` to get a value, then mutate the public fields.
    let mut mgr = LocalSessionManager::default();
    mgr.session_config.keep_alive = Some(SESSION_KEEP_ALIVE);
    // The default keeps every finished answer in memory for a minute.
    mgr.session_config.completed_cache_ttl = std::time::Duration::ZERO;
    mgr
}

/// Error returned by [`CappedSessionManager`].
#[derive(Debug)]
pub enum CappedSessionError {
    Inner(LocalSessionManagerError),
    CapReached,
}

impl std::fmt::Display for CappedSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inner(e) => write!(f, "inner session manager error: {e}"),
            Self::CapReached => write!(
                f,
                "session cap reached ({MAX_SESSIONS} sessions active); try again later"
            ),
        }
    }
}

impl std::error::Error for CappedSessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Inner(e) => Some(e),
            Self::CapReached => None,
        }
    }
}

impl From<LocalSessionManagerError> for CappedSessionError {
    fn from(e: LocalSessionManagerError) -> Self {
        Self::Inner(e)
    }
}

impl From<CappedSessionError> for std::io::Error {
    fn from(e: CappedSessionError) -> Self {
        Self::other(e.to_string())
    }
}

/// A [`LocalSessionManager`] that refuses new sessions once `limit` are live.
///
/// `create_gate` makes the check and the insert one step, so parallel
/// `initialize` requests cannot overshoot the limit.
pub struct CappedSessionManager {
    inner: LocalSessionManager,
    limit: usize,
    create_gate: tokio::sync::Mutex<()>,
}

impl CappedSessionManager {
    pub fn new() -> Self {
        Self::with_limit(MAX_SESSIONS)
    }

    fn with_limit(limit: usize) -> Self {
        Self {
            inner: inner_manager(),
            limit,
            create_gate: tokio::sync::Mutex::new(()),
        }
    }

    async fn session_count(&self) -> usize {
        self.inner.sessions.read().await.len()
    }
}

impl SessionManager for CappedSessionManager {
    type Error = CappedSessionError;
    type Transport = SessionTransport;

    async fn create_session(&self) -> Result<(SessionId, Self::Transport), Self::Error> {
        let _create_guard = self.create_gate.lock().await;
        let count = self.session_count().await;
        if count >= self.limit {
            warn!(
                count,
                limit = self.limit,
                "session cap reached; rejecting new initialize"
            );
            return Err(CappedSessionError::CapReached);
        }
        Ok(self.inner.create_session().await?)
    }

    async fn initialize_session(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<ServerJsonRpcMessage, Self::Error> {
        Ok(self.inner.initialize_session(id, message).await?)
    }

    async fn close_session(&self, id: &SessionId) -> Result<(), Self::Error> {
        Ok(self.inner.close_session(id).await?)
    }

    async fn has_session(&self, id: &SessionId) -> Result<bool, Self::Error> {
        Ok(self.inner.has_session(id).await?)
    }

    async fn create_stream(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        Ok(self.inner.create_stream(id, message).await?)
    }

    async fn accept_message(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<(), Self::Error> {
        Ok(self.inner.accept_message(id, message).await?)
    }

    async fn create_standalone_stream(
        &self,
        id: &SessionId,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        Ok(self.inner.create_standalone_stream(id).await?)
    }

    async fn resume(
        &self,
        id: &SessionId,
        last_event_id: String,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + Sync + 'static, Self::Error> {
        Ok(self.inner.resume(id, last_event_id).await?)
    }

    /// Bring a session persisted by [`crate::session_store`] back into memory.
    ///
    /// This is the path that keeps a client's `Mcp-Session-Id` valid across a
    /// restart or an idle eviction. It allocates exactly the same in-memory
    /// state `create_session` does — a worker task and a transport — so it
    /// takes the same gate and honours the same cap. rmcp only calls this for
    /// ids that were found in the persisted store, so this is a bound on
    /// memory (many surviving sessions reconnecting at once after a rollout),
    /// not a defence against forged ids.
    async fn restore_session(
        &self,
        id: SessionId,
    ) -> Result<RestoreOutcome<Self::Transport>, Self::Error> {
        let _create_guard = self.create_gate.lock().await;
        let count = self.session_count().await;
        if count >= self.limit {
            warn!(
                count,
                limit = self.limit,
                "session cap reached; refusing to restore a persisted session"
            );
            return Err(CappedSessionError::CapReached);
        }
        Ok(self.inner.restore_session(id).await?)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode, header};
    use rmcp::transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService,
    };

    use super::*;

    /// A server with no tools; the transport is what is under test.
    #[derive(Clone)]
    struct Bare;
    impl rmcp::ServerHandler for Bare {}

    fn transport(
        manager: Arc<CappedSessionManager>,
    ) -> StreamableHttpService<Bare, CappedSessionManager> {
        StreamableHttpService::new(|| Ok(Bare), manager, StreamableHttpServerConfig::default())
    }

    fn post(body: &serde_json::Value) -> Request<Body> {
        Request::builder()
            .method(Method::POST)
            .uri("/mcp")
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn initialize() -> serde_json::Value {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test-client", "version": "1.0.0"}
            }
        })
    }

    /// Each refused request would otherwise hold a slot until the cap refuses
    /// every `initialize`.
    #[tokio::test]
    async fn session_less_non_initialize_posts_do_not_burn_slots() {
        let manager = Arc::new(CappedSessionManager::with_limit(2));
        let service = transport(Arc::clone(&manager));
        let tools_list = serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
        for _ in 0..8 {
            let response = service.handle(post(&tools_list)).await;
            assert!(!response.status().is_success());
        }
        let response = service.handle(post(&initialize())).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(manager.session_count().await, 1);
    }

    #[tokio::test]
    async fn the_cap_refuses_a_session_until_one_closes() {
        let manager = CappedSessionManager::with_limit(2);
        let (first, _first_worker) = manager.create_session().await.unwrap();
        let (_second, _second_worker) = manager.create_session().await.unwrap();
        assert!(matches!(
            manager.create_session().await,
            Err(CappedSessionError::CapReached)
        ));

        manager.close_session(&first).await.unwrap();
        assert!(manager.create_session().await.is_ok());
    }
}
