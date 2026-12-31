// matrix-sdk's `Client::sync()` produces a deeply-generic Future. The
// default `Send` auto-trait recursion limit (128) overflows during
// trait resolution. Bump it; this is the documented workaround in
// matrix-sdk's own README.
#![recursion_limit = "512"]

//! `matrix-mcp` — Remote MCP server exposing Matrix to claude.ai.
//!
//! `/mcp` and `/channel` are served by
//! `rmcp::transport::streamable_http_server::StreamableHttpService` behind
//! the bearer-auth middleware.

mod answer;
mod audit;
mod audit_room;
mod auth;
mod build_info;
mod channel;
mod config;
mod content_sandbox;
mod device_identity;
mod http_diag;
mod key_backup_gate;
mod last_used;
mod mas;
mod matrix_client;
mod mcp;
mod metrics;
mod missing;
mod oauth_metadata;
mod orders;
mod polls;
mod rate_limit;
mod room_notifications;
mod session;
mod session_store;
mod setup;
mod start_page;
mod store_layout;
mod telemetry;
mod token_introspect;
mod tool_access;
mod upstream;
mod url_safety;
mod verification_read;
mod views;

/// jemalloc instead of glibc malloc; see the `tikv-jemallocator` note in
/// Cargo.toml for the measurement that motivated it.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Method, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::get;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::model::{ClientJsonRpcMessage, ClientRequest};
use rmcp::transport::streamable_http_server::session::store::SessionStore;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::net::TcpListener;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;
use tracing::info;

use crate::auth::{AccessToken, AuthState, bearer_auth};
use crate::config::Config;
#[cfg(test)]
use crate::config::IntrospectionCredentials;
use crate::mas::MasIntrospectionClient;
use crate::matrix_client::MatrixClientCache;
use crate::mcp::MatrixMcpService;
use crate::oauth_metadata::protected_resource_metadata;
use crate::rate_limit::InitializeLimiter;
use crate::rate_limit::Limiter;

/// rmcp collects a complete JSON-RPC body before decoding it, so the service
/// boundary must cap the stream first. Applies to every route. This is well
/// above normal MCP payloads.
const MAX_REQUEST_BYTES: usize = 2 * 1024 * 1024;

/// Below the 10 seconds `docker stop` waits before it kills the process.
const SHUTDOWN_DRAIN: Duration = Duration::from_secs(8);

#[tokio::main]
async fn main() -> Result<()> {
    // Operator subcommand. Checked before `Config::from_env`, which resolves
    // (and on a fresh volume writes) `.device-id`; inspection writes nothing.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("inspect-store") {
        return store_layout::inspect_cli(&args[1..]).await;
    }
    // Before any config is read, so the Dockerfile can ask a freshly built
    // binary what it was stamped with.
    if args.first().map(String::as_str) == Some("--version") {
        println!("{}", build_info::BuildInfo::current().cli_line());
        return Ok(());
    }
    match args.first().map(String::as_str) {
        None => {}
        Some("--check-config") => return check_config(),
        Some(other) => anyhow::bail!(
            "unknown option {other}; there are --check-config, --version and inspect-store"
        ),
    }
    init_tracing();
    // Purge freed pages from jemalloc's background threads rather than only
    // on the next allocation, so an idle process gives memory back too.
    if let Err(e) = tikv_jemalloc_ctl::background_thread::write(true) {
        tracing::warn!(error = %e, "could not enable jemalloc background threads");
    }
    metrics::init();
    let cfg = Config::from_env()?;
    let bind_addr = cfg.bind_addr;
    let metrics_bind_addr = cfg.metrics_bind_addr;
    let app = build_app(cfg)?;

    let listener = listen(bind_addr, "MATRIX_MCP_BIND_ADDR").await?;
    info!(%bind_addr, "matrix-mcp listening (public)");

    // Internal-only metrics listener. Distinct port so the public Service
    // can omit it; Alloy scrapes via the pod IP using the
    // `prometheus.io/scrape` annotation. Bound to the pod IP via the K8s
    // downward API (POD_IP env var) so even without NetworkPolicy the
    // listener isn't broadly reachable from sibling pods — defence in depth
    // rather than relying solely on Service/NetworkPolicy configuration.
    // Falls back to 127.0.0.1 in local dev (no K8s). No auth on this
    // listener — adding auth would require Alloy reconfiguration.
    let metrics_listener = listen(metrics_bind_addr, "MATRIX_MCP_METRICS_BIND_ADDR").await?;
    info!(%metrics_bind_addr, "matrix-mcp metrics listening (internal)");
    let served = serve(listener, app, metrics_listener).await;
    telemetry::shutdown().await;
    served
}

/// Opens the port. The error names the address and the setting it comes from.
async fn listen(address: std::net::SocketAddr, setting: &str) -> Result<TcpListener> {
    TcpListener::bind(address)
        .await
        .with_context(|| format!("cannot listen on {address} ({setting})"))
}

/// Reads all settings, prints what they lead to and exits. Contacts nobody.
#[allow(clippy::print_stdout)]
fn check_config() -> Result<()> {
    let cfg = Config::check_env()?;
    let tools = MatrixMcpService::router(&cfg.tool_access)?.list_all();
    println!("Settings are valid.");
    let names = std::env::vars_os().filter_map(|(name, _)| name.into_string().ok());
    for name in config::unknown_settings(names) {
        println!("Unknown setting, ignored: {name}");
    }
    println!(
        "Address:    {}",
        oauth_metadata::mcp_resource(&cfg.resource_url)
    );
    println!("Sign-in:    {}", cfg.authorization_server);
    println!("Homeserver: {}", cfg.homeserver_url);
    println!(
        "Voice:      {}",
        if cfg.tts.is_some() {
            "on"
        } else {
            "off (needs MATRIX_MCP_TTS_BASE_URL and MATRIX_MCP_TTS_BEARER_TOKEN)"
        }
    );
    println!("Tools ({}):", tools.len());
    for tool in tools {
        let reads = tool.annotations.as_ref().and_then(|a| a.read_only_hint) == Some(true);
        println!(
            "  {} ({})",
            tool.name,
            if reads { "reads" } else { "changes data" }
        );
    }
    Ok(())
}

/// Serves until SIGTERM or SIGINT, then lets running requests finish for up
/// to [`SHUTDOWN_DRAIN`].
async fn serve(listener: TcpListener, app: Router, metrics_listener: TcpListener) -> Result<()> {
    let metrics_app = Router::new().route("/metrics", get(metrics::metrics_handler));
    tokio::select! {
        result = axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()) => result?,
        // No graceful shutdown here: an idle metrics server would drain at
        // once and end the select while tool calls are still running.
        result = axum::serve(metrics_listener, metrics_app) => result?,
        // An open SSE stream never finishes by itself.
        () = async {
            shutdown_signal().await;
            tokio::time::sleep(SHUTDOWN_DRAIN).await;
        } => {}
    }
    Ok(())
}

fn build_app(cfg: Config) -> Result<Router> {
    let creds = cfg
        .introspection
        .clone()
        .context("introspection credentials missing from config")?;
    let mas = MasIntrospectionClient::new(
        cfg.authorization_server_base(),
        cfg.resource_url.clone(),
        creds.client_id,
        creds.client_secret,
        cfg.server_name.clone(),
    )?
    .require_audience(cfg.require_audience);
    let auth_state = AuthState {
        config: cfg.clone(),
        mas: mas.clone(),
        last_used: last_used::LastUsedTracker::new(),
    };
    let store = cfg.store.clone().context(
        "E2EE store config missing — set MATRIX_MCP_STORE_DIR and MATRIX_MCP_STORE_PEPPER",
    )?;
    let store_root = store.root.clone();
    // Shared by the channel mount (which registers sessions) and the client
    // cache (whose sync tasks push to them).
    let channel_registry = channel::ChannelRegistry::new();
    let clients = MatrixClientCache::new(cfg.homeserver_url.clone(), store)
        .with_channel(channel_registry.clone());
    // Shared across SetupState (recover flow) and MatrixMcpService
    // (request_room_keys tool + auto-pull helper) so all room-key
    // backup pulls go through the same concurrency cap + per-room
    // cooldown.
    let key_backup_gate = key_backup_gate::KeyBackupGate::new();
    let setup_state = setup::SetupState::new(
        cfg.clone(),
        // This server asked for that token itself, so it needs no audience.
        mas.clone().require_audience(false),
        clients.clone(),
        key_backup_gate.clone(),
    );
    let limiter = Arc::new(
        Limiter::new(cfg.rate_limit_reads_per_min, cfg.rate_limit_writes_per_min).context(
            "rate-limit quotas must be > 0; check MATRIX_MCP_RATE_LIMIT_{READS,WRITES}_PER_MIN",
        )?,
    );
    let download_max_bytes = cfg.download_max_bytes;
    let tts = cfg.tts.clone().map(Arc::new);
    // Durable MCP sessions live on the same PVC as the matrix-sdk stores, so
    // a rollout or an idle-eviction doesn't 404 a client's session id. A
    // failure to create the directory is a volume misconfiguration: log it and
    // run without persistence rather than refusing to boot.
    let session_store: Option<Arc<dyn SessionStore>> =
        match session_store::FileSessionStore::new(&store_root) {
            Ok(store) => Some(Arc::new(store)),
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "could not open the durable session directory; MCP sessions \
                     will not survive a restart"
                );
                None
            }
        };
    let tools = Arc::new(MatrixMcpService::router(&cfg.tool_access)?);
    Ok(build_router(
        cfg,
        auth_state,
        clients,
        mas,
        setup_state,
        limiter,
        download_max_bytes,
        key_backup_gate,
        tts,
        session_store,
        channel_registry,
        &tools,
    ))
}

/// Build the per-session service factory for one mount.
///
/// `StreamableHttpService` constructs a fresh service for every MCP session,
/// so everything the service needs is cloned into the factory once here and
/// then per-session out of it. `channel = Some(..)` produces the `/channel`
/// surface; `None` produces the full `/mcp` one.
#[allow(clippy::too_many_arguments)]
fn service_factory(
    clients: MatrixClientCache,
    mas: MasIntrospectionClient,
    limiter: Arc<Limiter>,
    download_max_bytes: u64,
    upload_max_bytes: usize,
    key_backup_gate: key_backup_gate::KeyBackupGate,
    tts: Option<Arc<crate::config::TtsConfig>>,
    deployment: crate::mcp::Deployment,
    channel: Option<channel::ChannelRegistry>,
    tools: Arc<ToolRouter<MatrixMcpService>>,
) -> impl Fn() -> Result<MatrixMcpService, std::io::Error> + Send + Sync + 'static {
    move || {
        let service = MatrixMcpService::new(
            clients.clone(),
            mas.clone(),
            Arc::clone(&limiter),
            download_max_bytes,
            upload_max_bytes,
            key_backup_gate.clone(),
            tts.clone(),
            deployment.clone(),
            Arc::clone(&tools),
        );
        Ok(match &channel {
            Some(registry) => service.into_channel_mode(registry.clone()),
            None => service,
        })
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn build_router(
    cfg: Config,
    auth_state: AuthState,
    clients: MatrixClientCache,
    mas: MasIntrospectionClient,
    setup_state: setup::SetupState,
    limiter: Arc<Limiter>,
    download_max_bytes: u64,
    key_backup_gate: key_backup_gate::KeyBackupGate,
    tts: Option<Arc<crate::config::TtsConfig>>,
    session_store: Option<Arc<dyn SessionStore>>,
    channel_registry: channel::ChannelRegistry,
    tools: &Arc<ToolRouter<MatrixMcpService>>,
) -> Router {
    // rmcp's StreamableHttpService is a tower::Service that handles all the
    // MCP transport details (initialize, tools/list, tools/call, SSE
    // upgrades). We nest it under /mcp behind our bearer-auth middleware.
    //
    // `allowed_hosts` is the rmcp DNS-rebinding defence: only Host headers
    // matching one of these strings are accepted. We seed it with localhost
    // (for dev), 127.0.0.1 / ::1, plus the host of our resource_url
    // (production public hostname).
    let resource_host = parse_host(&cfg.resource_url);
    let upload_max_bytes = cfg.upload_max_bytes;
    let mut allowed_hosts: Vec<String> = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
    if let Some(h) = resource_host {
        allowed_hosts.push(h);
    }
    // CappedSessionManager bounds the live sessions; InitializeLimiter (below)
    // keeps one identity from filling that pool.
    //
    // `session_store` makes sessions durable: an `Mcp-Session-Id` the process
    // has no in-memory record of (pod restart, rollout, idle eviction) is
    // reloaded from the PVC and its `initialize` handshake replayed, instead
    // of 404-ing the client into a re-handshake it may be rate-limited out of.
    // Both mounts get the same transport configuration. `StreamableHttpService`
    // consumes its config, so the builder runs once per mount.
    //
    // `Origin` is validated on both mounts, always: the configured list or,
    // unset, this server's public origin plus loopback. A request without
    // `Origin` (every non-browser client) passes; rmcp answers a listed-out
    // one with 403.
    let allowed_origins = cfg.effective_allowed_origins();
    info!(
        origins = allowed_origins.len(),
        "Origin validation enabled for /mcp and /channel"
    );
    let make_http_config = |store: Option<Arc<dyn SessionStore>>| {
        let mut c = StreamableHttpServerConfig::default()
            .with_allowed_hosts(allowed_hosts.clone())
            .with_allowed_origins(allowed_origins.clone());
        c.session_store = store;
        c
    };
    let http_config = make_http_config(session_store.clone());
    let channel_http_config = make_http_config(session_store);

    // `/setup` lives next to `/mcp` on the same public origin.
    let deployment = crate::mcp::Deployment {
        server_name: cfg.server_name.clone(),
        setup_url: format!("{}/setup", cfg.resource_url),
        read_only: cfg.tool_access.read_only,
    };
    let session_pepper: Arc<str> = clients.pepper().into();
    let mcp_service = StreamableHttpService::new(
        service_factory(
            clients.clone(),
            mas.clone(),
            Arc::clone(&limiter),
            download_max_bytes,
            upload_max_bytes,
            key_backup_gate.clone(),
            tts.clone(),
            deployment.clone(),
            None,
            Arc::clone(tools),
        ),
        Arc::new(session::CappedSessionManager::new()),
        http_config,
    );

    // `/channel` — same auth, same stores, same clients; a narrower tool
    // surface and the `claude/channel` capability. See `channel.rs`.
    let channel_service = StreamableHttpService::new(
        service_factory(
            clients,
            mas,
            limiter,
            download_max_bytes,
            upload_max_bytes,
            key_backup_gate,
            tts,
            deployment,
            Some(channel_registry),
            Arc::new(MatrixMcpService::channel_router(tools)),
        ),
        Arc::new(session::CappedSessionManager::new()),
        channel_http_config,
    );

    // Per-identity initialize-rate-limit. See
    // `rate_limit::INITIALIZE_REFILL_INTERVAL` for why the refill is decoupled
    // from the session idle TTL: a 429 here lands on the user's *first tool
    // call* after a reconnect, which is the worst possible place for it.
    let initialize_limiter = Arc::new(InitializeLimiter::new(
        cfg.initialize_refill_interval,
        cfg.max_initializes_per_identity,
    ));

    // `/token/introspect` shares the bearer-auth middleware with `/mcp`
    // and reads `state.last_used`, so it lives in this sub-router. The
    // explicit `.with_state(auth_state.clone())` is what makes
    // `State<AuthState>` extractable in the handler; `from_fn_with_state`
    // alone wires state into the middleware only.
    //
    // Middleware order matters: bearer_auth attaches AccessToken +
    // AuthenticatedIdentity to the request extensions; the initialize
    // limiter and the session owner check read those, so they must run AFTER
    // bearer_auth. Axum's .layer() applies bottom-up, so they go first here.
    let mcp_routes = Router::new()
        .nest_service("/mcp", mcp_service)
        .nest_service("/channel", channel_service)
        .route("/token/introspect", get(token_introspect::handler))
        .layer(middleware::from_fn_with_state(
            initialize_limiter,
            initialize_rate_limit,
        ))
        .layer(middleware::from_fn_with_state(
            session_pepper,
            session::bind_session_owner,
        ))
        .layer(middleware::from_fn_with_state(
            auth_state.clone(),
            bearer_auth,
        ))
        .with_state(auth_state);
    let mcp_routes = with_http_diag(mcp_routes, cfg.http_diag);

    // /setup is a small browser-rendered flow with its own state
    // (setup-session map). Sub-router so its state doesn't
    // bleed into the parent.
    let setup_routes = Router::new()
        .route("/setup", get(setup::index))
        .route("/setup/login", get(setup::login))
        .route("/setup/callback", get(setup::callback))
        .route("/setup/form", get(setup::form))
        .route("/setup/recover", axum::routing::post(setup::recover))
        .with_state(setup_state);

    Router::new()
        .route(
            "/",
            get(start_page::show).with_state(start_page::StartPage::new(
                &oauth_metadata::mcp_resource(&cfg.resource_url),
            )),
        )
        .route("/health", get(health))
        .route("/version", get(version))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        // RFC 9728 §3.1 path-inserted location for the `{origin}/mcp`
        // resource. Strict clients (LangDock) follow the `resource_metadata`
        // pointer here; lenient ones (claude.ai) hit the root above. Both
        // return the same document with `resource = {origin}/mcp`.
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata),
        )
        .merge(setup_routes)
        .merge(mcp_routes)
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BYTES))
        .layer(TraceLayer::new_for_http().make_span_with(request_span))
        .with_state(cfg)
}

/// The per-request span: method and path, nothing else.
///
/// tower-http's default span records the full URI, query string included,
/// which on `/setup/callback` is an OAuth authorization code, and anything a
/// client puts in a query on `/mcp`. Headers were never recorded and still
/// are not. Same target, level and name as the default
/// (`tower_http::trace::make_span`, DEBUG, `request`), so `RUST_LOG`
/// directives and [`http_diag::tower_http_debug_on`] keep describing it.
fn request_span<B>(request: &Request<B>) -> tracing::Span {
    tracing::span!(
        target: "tower_http::trace::make_span",
        tracing::Level::DEBUG,
        "request",
        method = %request.method(),
        path = %request.uri().path(),
    )
}

/// Install the sanitized request-metadata layer on the MCP routes when
/// `MATRIX_MCP_HTTP_DIAG` is on. Outermost, so it also records the 401s and
/// 429s from `bearer_auth` and the initialize limiter. Absent otherwise.
fn with_http_diag(routes: Router<Config>, enabled: bool) -> Router<Config> {
    if !enabled {
        return routes;
    }
    if http_diag::tower_http_debug_on() {
        tracing::warn!(
            "MATRIX_MCP_HTTP_DIAG ignored: tower_http debug logging is on and would attach \
             full request URIs to the diagnostic events"
        );
        return routes;
    }
    info!("sanitized HTTP diagnostics enabled on /mcp and /channel");
    routes.layer(middleware::from_fn(http_diag::layer))
}

async fn health() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
}

/// The release tag and source revision this binary was stamped with, and
/// nothing else: no config, no identity, no counters. `/health` stays `ok`
/// for the probes.
///
/// Public, and that is a trade-off rather than free: an unauthenticated
/// caller learns exactly which build is running, so which published
/// advisories still apply to it. Accepted because verifying a rollout must
/// not need somebody's Matrix bearer, and the source and every release image
/// are public, so the build is the only thing this adds. An authenticated
/// client gets the same identity in `serverInfo`.
async fn version() -> impl IntoResponse {
    axum::Json(build_info::BuildInfo::current())
}

/// Middleware that rejects fresh MCP session creation when the caller's
/// per-identity initialize bucket is exhausted. Runs only on POSTs to
/// /mcp without an `mcp-session-id` header — i.e., the initialize call
/// rmcp uses to mint a fresh session. Tool calls (which carry the
/// session id) flow through untouched, since they're already gated by
/// the tool-level [`crate::rate_limit::Limiter`]. `server/discover` is free:
/// it opens no session, and clients send it right before `initialize`.
async fn initialize_rate_limit(
    State(limiter): State<Arc<InitializeLimiter>>,
    request: Request<Body>,
    next: Next,
) -> axum::response::Response {
    if !is_fresh_mcp_session_request(&request) {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let Ok(body) = axum::body::to_bytes(body, MAX_REQUEST_BYTES).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let is_discover = is_discover_request(&body);
    let request = Request::from_parts(parts, Body::from(body));
    if is_discover {
        return next.run(request).await;
    }
    // bearer_auth ran upstream and attached these. If they're missing
    // it's a routing misconfiguration, not an attacker — fail closed.
    let Some(token) = request.extensions().get::<AccessToken>() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authenticated request missing token extension\n",
        )
            .into_response();
    };
    let Some(identity) = request
        .extensions()
        .get::<crate::mas::AuthenticatedIdentity>()
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authenticated request missing identity extension\n",
        )
            .into_response();
    };
    let bearer_hash = crate::audit::token_hash(&token.0);
    if limiter
        .check(&bearer_hash, Some(identity.mas_subject.as_str()))
        .is_err()
    {
        http_diag::rejection(
            StatusCode::TOO_MANY_REQUESTS,
            request.method(),
            request.uri().path(),
            "initialize_rate_limited",
        );
        return initialize_rate_limited(limiter.refill_interval());
    }
    next.run(request).await
}

/// The 429 for an exhausted initialize bucket.
///
/// Shaped for MCP clients rather than for `curl`: a JSON-RPC error body (with
/// the same `-32029` code the tool layer uses for rate limits) so the client
/// surfaces a real message instead of "unexpected response", and `Retry-After`
/// so it knows when the next slot frees up rather than hammering.
fn initialize_rate_limited(refill_interval: std::time::Duration) -> axum::response::Response {
    let retry_after_secs = refill_interval.as_secs();
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": serde_json::Value::Null,
        "error": {
            "code": crate::audit::RATE_LIMITED_CODE,
            "message": format!(
                "too many MCP session handshakes for this identity; retry in {retry_after_secs}s"
            ),
        }
    });
    let mut response = (StatusCode::TOO_MANY_REQUESTS, axum::Json(body)).into_response();
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from(retry_after_secs),
    );
    response
}

fn is_fresh_mcp_session_request(request: &Request<Body>) -> bool {
    request.method() == Method::POST && request.headers().get("mcp-session-id").is_none()
}

/// Decodes the body with the type rmcp uses, so both agree on the method. The
/// `Mcp-Method` header is not proof: rmcp accepts some `initialize` requests
/// whose header names another method.
fn is_discover_request(body: &[u8]) -> bool {
    matches!(
        serde_json::from_slice(body),
        Ok(ClientJsonRpcMessage::Request(request))
            if matches!(request.request, ClientRequest::DiscoverRequest(_))
    )
}

/// Best-effort `https://host:port/path` → `host[:port]` extraction.
/// Returns `None` if the URL doesn't have an authority.
fn parse_host(url: &str) -> Option<String> {
    let after_scheme = url.split("://").nth(1)?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    if authority.is_empty() {
        None
    } else {
        Some(authority.to_owned())
    }
}

fn init_tracing() {
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};

    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("matrix_mcp=info,tower_http=info,axum=info,info"));

    // Optional OTLP layer — present only when OTEL_EXPORTER_OTLP_ENDPOINT is
    // set. Returns None in local dev / CI so there is no behaviour change.
    let otel_layer = telemetry::try_build_otel_layer();

    let json_layer = std::env::var("MATRIX_MCP_LOG_FORMAT").as_deref() == Ok("json");
    let registry = tracing_subscriber::registry()
        .with(env_filter)
        .with(otel_layer);
    if json_layer {
        registry.with(fmt::layer().json()).init();
    } else {
        registry.with(fmt::layer().compact()).init();
    }
}

// Signal-handler installation at startup is fatal-or-nothing: there is no
// recoverable path if the kernel won't give us a signalfd, and `axum::serve
// .with_graceful_shutdown` requires the future to resolve to `()`, not
// `Result<()>`. Allowing `expect` here keeps the production lint strict
// elsewhere.
#[allow(clippy::expect_used)]
async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler at startup");
    let mut sigint = signal(SignalKind::interrupt()).expect("install SIGINT handler at startup");

    tokio::select! {
        _ = sigterm.recv() => info!("received SIGTERM"),
        _ = sigint.recv() => info!("received SIGINT"),
    }
}

// Tests use .unwrap()/.expect() liberally on infallible Request::builder()
// chains and on response-body extraction; allowing here keeps the production
// lints strict while not turning the tests into error-handling theatre.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::net::SocketAddr;

    use axum::body::Body;
    use axum::http::{Request, header};
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use wiremock::matchers::{method, path, query_param_is_missing};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    fn test_config(auth_server: &str, resource: &str) -> Config {
        test_config_with_homeserver(auth_server, resource, "https://matrix.example.test")
    }

    fn test_config_with_homeserver(auth_server: &str, resource: &str, homeserver: &str) -> Config {
        Config::new(
            resource,
            auth_server,
            homeserver,
            "example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap()
        .with_introspection(IntrospectionCredentials {
            client_id: "matrix-mcp-test-client".to_owned(),
            client_secret: "test-secret".to_owned(),
        })
    }

    fn test_store_root() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("matrix-mcp-test-{}", std::process::id()))
    }

    fn router(cfg: Config) -> Router {
        router_with_session_store(cfg, None)
    }

    fn router_with_session_store(
        cfg: Config,
        session_store: Option<Arc<dyn SessionStore>>,
    ) -> Router {
        let creds = cfg.introspection.clone().unwrap();
        let mas = MasIntrospectionClient::new(
            cfg.authorization_server_base(),
            cfg.resource_url.clone(),
            creds.client_id,
            creds.client_secret,
            cfg.server_name.clone(),
        )
        .unwrap();
        // One E2EE store per process: only `sdk_tools_against_a_homeserver`
        // goes through `client_for`.
        let store = crate::config::StoreConfig {
            root: test_store_root(),
            pepper: "a".repeat(64),
        };
        let clients = MatrixClientCache::new(cfg.homeserver_url.clone(), store);
        let key_backup_gate = key_backup_gate::KeyBackupGate::new();
        let setup_state = setup::SetupState::new(
            cfg.clone(),
            mas.clone(),
            clients.clone(),
            key_backup_gate.clone(),
        );
        // Wide-open limiter for tests — we don't exercise rate-limit
        // behaviour here; dedicated tests live in `rate_limit::tests`.
        let limiter = Arc::new(crate::rate_limit::Limiter::new(100_000, 100_000).unwrap());
        build_router(
            cfg.clone(),
            AuthState {
                config: cfg,
                mas: mas.clone(),
                last_used: crate::last_used::LastUsedTracker::new(),
            },
            clients,
            mas,
            setup_state,
            limiter,
            5 * 1024 * 1024, // default 5 MiB cap in tests
            key_backup_gate,
            None,
            session_store,
            channel::ChannelRegistry::new(),
            &Arc::new(
                MatrixMcpService::router(&crate::tool_access::ToolAccess::default()).unwrap(),
            ),
        )
    }

    /// `initialize` against an arbitrary mount, returning the parsed result.
    ///
    /// The channel tests need the initialize *result* itself rather than a
    /// subsequent tool call, because the capability declaration is what is
    /// under test.
    async fn initialize_on(app: &Router, uri: &str) -> Result<Value, anyhow::Error> {
        let init_body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "matrix-mcp-test", "version": "0.0.1"}
            }
        });
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("Host", "localhost")
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json, text/event-stream")
                    .header(header::AUTHORIZATION, "Bearer test-token")
                    .body(Body::from(serde_json::to_vec(&init_body)?))
                    .unwrap(),
            )
            .await?;
        let body = axum::body::to_bytes(response.into_body(), 256 * 1024).await?;
        parse_response_body(&body)
    }

    /// `tools/list` against a mount, returning the advertised tool names.
    async fn tool_names_on(app: &Router, uri: &str) -> Result<Vec<String>, anyhow::Error> {
        Ok(tools_on(app, uri)
            .await?
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_owned))
            .collect())
    }

    /// `tools/list` against a mount, returning each advertised tool object.
    async fn tools_on(app: &Router, uri: &str) -> Result<Vec<Value>, anyhow::Error> {
        let init = app
            .clone()
            .oneshot({
                let body = json!({
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                               "clientInfo": {"name": "t", "version": "1"}}
                });
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("Host", "localhost")
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json, text/event-stream")
                    .header(header::AUTHORIZATION, "Bearer test-token")
                    .body(Body::from(serde_json::to_vec(&body)?))
                    .unwrap()
            })
            .await?;
        let session_id = init
            .headers()
            .get("mcp-session-id")
            .map(|h| h.to_str().unwrap_or("").to_owned());
        let list_body = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
        let mut builder = Request::builder()
            .method("POST")
            .uri(uri)
            .header("Host", "localhost")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header(header::AUTHORIZATION, "Bearer test-token");
        if let Some(sid) = &session_id {
            builder = builder.header("mcp-session-id", sid);
        }
        let response = app
            .clone()
            .oneshot(
                builder
                    .body(Body::from(serde_json::to_vec(&list_body)?))
                    .unwrap(),
            )
            .await?;
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024).await?;
        let parsed = parse_response_body(&bytes)?;
        Ok(parsed["result"]["tools"]
            .as_array()
            .cloned()
            .unwrap_or_default())
    }

    async fn mas_backed_router() -> (MockServer, Router) {
        let mas_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(active_introspection_body()))
            .mount(&mas_mock)
            .await;
        let app = router(test_config(&mas_mock.uri(), "https://res.example"));
        (mas_mock, app)
    }

    #[tokio::test]
    async fn a_taken_port_is_named_with_its_setting() {
        let taken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = taken.local_addr().unwrap();
        let error = listen(address, "SETTING").await.unwrap_err().to_string();
        assert_eq!(error, format!("cannot listen on {address} (SETTING)"));
    }

    #[tokio::test]
    async fn both_mounts_tell_the_client_which_build_it_reached() {
        // rmcp's default `serverInfo` is rmcp's own name and version, because
        // its `env!` calls expand inside rmcp; that is what every client was
        // told before. Asserted on the initialize result a client receives,
        // so deleting the `with_server_info` on either mount reddens this.
        let (_mas, app) = mas_backed_router().await;
        let expected = build_info::BuildInfo::current();
        for mount in ["/mcp", "/channel"] {
            let init = initialize_on(&app, mount).await.unwrap();
            let info = &init["result"]["serverInfo"];
            assert_eq!(info["name"], "matrix-mcp", "{mount}: {info}");
            assert_eq!(info["version"], expected.mcp_version(), "{mount}: {info}");
        }
    }

    #[tokio::test]
    async fn the_readme_names_every_tool_the_server_advertises() {
        // `read_reactions` shipped in v0.10.x and was in neither the README
        // nor the API guide. The README's tool table is the one place that
        // claims to be the whole list, so it is the one checked here; the
        // API guide says it is a subset and is not.
        let (_mas, app) = mas_backed_router().await;
        let advertised = tool_names_on(&app, "/mcp").await.unwrap();
        assert!(advertised.len() > 50, "{advertised:?}");
        let readme = include_str!("../README.md");
        let missing: Vec<&String> = advertised
            .iter()
            .filter(|name| !readme.contains(&format!("`{name}`")))
            .collect();
        assert!(missing.is_empty(), "README.md does not name: {missing:?}");
    }

    #[tokio::test]
    async fn channel_mount_declares_the_channel_capability() {
        let (_mas, app) = mas_backed_router().await;
        let body = initialize_on(&app, "/channel").await.unwrap();
        let experimental = &body["result"]["capabilities"]["experimental"];
        assert!(
            experimental
                .get(crate::channel::CHANNEL_CAPABILITY)
                .is_some(),
            "the capability declaration is the entire registration mechanism; \
             without it a client silently never becomes a channel. body: {body}"
        );
    }

    #[tokio::test]
    async fn the_main_mount_never_declares_the_channel_capability() {
        // The reason /channel is a separate mount at all: existing clients on
        // /mcp must not be turned into channels and pushed to.
        let (_mas, app) = mas_backed_router().await;
        let body = initialize_on(&app, "/mcp").await.unwrap();
        let experimental = &body["result"]["capabilities"]["experimental"];
        assert!(
            experimental
                .get(crate::channel::CHANNEL_CAPABILITY)
                .is_none(),
            "body: {body}"
        );
    }

    #[tokio::test]
    async fn channel_mount_declares_the_permission_capability() {
        // Same argument as the channel capability above: presence of the key
        // is the entire opt-in. Without it Claude Code never forwards a
        // permission prompt and every gated call still stalls at a keyboard.
        let (_mas, app) = mas_backed_router().await;
        let body = initialize_on(&app, "/channel").await.unwrap();
        let experimental = &body["result"]["capabilities"]["experimental"];
        let declared = experimental
            .get(crate::channel::PERMISSION_CAPABILITY)
            .unwrap_or(&Value::Null);
        assert!(
            declared.is_object() && declared.as_object().is_some_and(serde_json::Map::is_empty),
            "the value is specified as `{{}}`, and clients before 2.1.234 read `false` as \
             declared, so it must never be a bool. body: {body}"
        );
    }

    #[tokio::test]
    async fn the_main_mount_never_declares_the_permission_capability() {
        // /mcp has no sender-gated inbound path at all, so a permission
        // prompt forwarded there could never be answered — and declaring it
        // would tell Claude Code otherwise.
        let (_mas, app) = mas_backed_router().await;
        let body = initialize_on(&app, "/mcp").await.unwrap();
        let experimental = &body["result"]["capabilities"]["experimental"];
        assert!(
            experimental
                .get(crate::channel::PERMISSION_CAPABILITY)
                .is_none(),
            "body: {body}"
        );
    }

    #[tokio::test]
    async fn channel_mount_offers_only_the_scoped_tools() {
        let (_mas, app) = mas_backed_router().await;
        let channel_tools = tool_names_on(&app, "/channel").await.unwrap();
        let full_tools = tool_names_on(&app, "/mcp").await.unwrap();

        assert!(
            !channel_tools.is_empty(),
            "channel mount advertised no tools"
        );
        assert!(
            channel_tools.len() < full_tools.len(),
            "channel {} vs full {}: the scoped surface is the point",
            channel_tools.len(),
            full_tools.len()
        );
        for name in &channel_tools {
            assert!(
                crate::channel::CHANNEL_TOOLS.contains(&name.as_str()),
                "{name} is advertised on /channel but is not in CHANNEL_TOOLS"
            );
        }
        // Removal from the router, not a check at call time, is what keeps
        // list and call from drifting — so an excluded tool must be absent.
        assert!(!channel_tools.iter().any(|n| n == "room_ban"));
        assert!(full_tools.iter().any(|n| n == "room_ban"));
        assert!(
            full_tools
                .iter()
                .any(|n| n == "read_room_verification_state")
        );
        assert!(
            !channel_tools
                .iter()
                .any(|n| n == "read_room_verification_state")
        );
    }

    #[tokio::test]
    async fn every_channel_tool_is_actually_advertised() {
        // The test above runs advertised ⊆ CHANNEL_TOOLS, and that direction
        // cannot see a name added to the const and never wired to the mount:
        // the advertised list is simply shorter, and every entry in it still
        // checks out. The symptom of that bug is indistinguishable from not
        // having the tool at all — the model is told it exists and every call
        // fails — so assert the other direction, over the real router.
        let (_mas, app) = mas_backed_router().await;
        let channel_tools = tool_names_on(&app, "/channel").await.unwrap();
        for name in crate::channel::CHANNEL_TOOLS {
            assert!(
                channel_tools.iter().any(|n| n == name),
                "{name} is in CHANNEL_TOOLS but /channel does not advertise it; \
                 advertised: {channel_tools:?}"
            );
        }
    }

    /// Status of an `initialize` POST to `mount`, with `origin` as the
    /// `Origin` header when given.
    async fn initialize_status_with_origin(
        app: &Router,
        mount: &str,
        origin: Option<&str>,
    ) -> StatusCode {
        let body = json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "t", "version": "1"}}
        });
        let mut builder = Request::builder()
            .method("POST")
            .uri(mount)
            .header("Host", "localhost")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header(header::AUTHORIZATION, "Bearer test-token");
        if let Some(o) = origin {
            builder = builder.header(header::ORIGIN, o);
        }
        app.clone()
            .oneshot(builder.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn origin_is_validated_by_default_on_both_mounts() {
        // MATRIX_MCP_ALLOWED_ORIGINS unset: this server's public origin and
        // loopback pass, a foreign browser origin is refused, and a request
        // with no Origin at all (every non-browser client) still passes.
        let (_mas, app) = mas_backed_router().await;
        for mount in ["/mcp", "/channel"] {
            for (origin, want) in [
                (None, StatusCode::OK),
                (Some("https://res.example"), StatusCode::OK),
                (Some("http://localhost:5173"), StatusCode::OK),
                (Some("http://127.0.0.1:8080"), StatusCode::OK),
                (Some("https://evil.example"), StatusCode::FORBIDDEN),
                (Some("http://res.example"), StatusCode::FORBIDDEN),
                (Some("null"), StatusCode::FORBIDDEN),
            ] {
                assert_eq!(
                    initialize_status_with_origin(&app, mount, origin).await,
                    want,
                    "{mount} Origin {origin:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn a_configured_origin_list_replaces_the_default() {
        let mas_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(active_introspection_body()))
            .mount(&mas_mock)
            .await;
        let mut cfg = test_config(&mas_mock.uri(), "https://res.example");
        cfg.allowed_origins = vec!["https://claude.ai".to_owned(), "null".to_owned()];
        let app = router(cfg);
        for mount in ["/mcp", "/channel"] {
            for (origin, want) in [
                (None, StatusCode::OK),
                (Some("https://claude.ai"), StatusCode::OK),
                (Some("null"), StatusCode::OK),
                (Some("https://res.example"), StatusCode::FORBIDDEN),
                (Some("https://evil.example"), StatusCode::FORBIDDEN),
            ] {
                assert_eq!(
                    initialize_status_with_origin(&app, mount, origin).await,
                    want,
                    "{mount} Origin {origin:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn setup_callback_finishes_only_in_the_browser_that_started_it() {
        let (_mas, app) = mas_backed_router().await;
        let get = async |uri: &str, cookie: &str| {
            let request = Request::builder().uri(uri).header(header::COOKIE, cookie);
            app.clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap()
        };
        let login = get("/setup/login", "").await;
        let location = login.headers()[header::LOCATION].to_str().unwrap();
        let state = location.split("&state=").nth(1).unwrap();
        let state = state.split('&').next().unwrap();
        let set_cookie = login.headers()[header::SET_COOKIE].to_str().unwrap();
        for attribute in ["HttpOnly", "Secure", "SameSite=Lax", "Path=/setup"] {
            assert!(set_cookie.contains(attribute), "{set_cookie}");
        }
        let cookie = set_cookie.split(';').next().unwrap();

        let callback = format!("/setup/callback?code=c&state={state}");
        let other_browser = get(&callback, "").await;
        assert_eq!(other_browser.status(), StatusCode::BAD_REQUEST);
        let other_state = get("/setup/callback?code=c&state=s", cookie).await;
        assert_eq!(other_state.status(), StatusCode::BAD_REQUEST);
        // The mock has no token endpoint, so the accepted login fails there.
        let accepted = get(&callback, cookie).await;
        assert_eq!(accepted.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let cleared = accepted.headers()[header::SET_COOKIE].to_str().unwrap();
        assert!(cleared.contains("Max-Age=0"), "{cleared}");
    }

    #[tokio::test]
    async fn setup_callback_refuses_an_iss_that_is_not_the_configured_issuer() {
        // RFC 9207: a callback naming another issuer is refused before the
        // state is looked up; one naming ours, or none, proceeds to the state
        // check (unknown here, so "Unknown or expired state").
        let (mas, app) = mas_backed_router().await;
        let issuer = mas.uri();
        let call = |query: String| {
            let app = app.clone();
            async move {
                let response = app
                    .oneshot(
                        Request::builder()
                            .uri(format!("/setup/callback?code=c&state=s{query}"))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = response.status();
                let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                    .await
                    .unwrap();
                (status, String::from_utf8_lossy(&body).into_owned())
            }
        };
        let encode = |v: &str| v.replace(':', "%3A").replace('/', "%2F");
        let (status, body) = call(format!("&iss={}", encode("https://evil.example"))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("unexpected authorization server"), "{body}");
        assert!(!body.contains("evil.example"), "{body}");
        let (status, body) = call(format!("&iss={}%2F", encode(&issuer))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("unexpected authorization server"), "{body}");
        for query in [format!("&iss={}", encode(&issuer)), String::new()] {
            let (status, body) = call(query.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
            assert!(body.contains("Unknown or expired state"), "{query}: {body}");
        }
    }

    /// Every tool's four MCP `ToolAnnotations` hints, as
    /// `(name, readOnly, destructive, idempotent, openWorld)`.
    ///
    /// The convention: `readOnly` only when nothing changes anywhere;
    /// `destructive` when a call may delete, overwrite, replace or clear
    /// existing data, `false` when it only adds (sending a message is
    /// additive; that it reaches other people is what `openWorld` says);
    /// `idempotent` when repeating the same call has no further effect;
    /// `openWorld` when the call reads or writes rooms, profiles or presence
    /// other people share, or fetches an arbitrary URL, and `false` for the
    /// caller's own account data, ignore list, crypto identity and keys.
    const TOOL_HINTS: &[(&str, bool, bool, bool, bool)] = &[
        ("whoami", true, false, true, false),
        ("list_joined_rooms", true, false, true, true),
        ("read_recent_messages", true, false, true, true),
        ("read_message", true, false, true, true),
        ("read_thread", true, false, true, true),
        ("read_reactions", true, false, true, true),
        ("read_poll", true, false, true, true),
        ("send_poll", false, false, false, true),
        ("vote_in_poll", false, true, true, true),
        ("end_poll", false, true, true, true),
        ("set_room_favourite", false, false, true, false),
        ("set_room_notifications", false, true, true, false),
        ("send_text_message", false, false, false, true),
        ("message_edit", false, true, false, true),
        ("message_forward", false, false, false, true),
        ("verify_status", true, false, true, false),
        ("bootstrap_cross_signing", false, false, true, false),
        ("room_info", true, false, true, true),
        ("read_room_verification_state", true, false, true, false),
        ("room_members", true, false, true, true),
        ("get_unread_summary", true, false, true, true),
        ("list_recent_activity", true, false, true, true),
        ("request_room_keys", false, false, true, false),
        ("get_user_receipts", true, false, true, true),
        ("get_event_receipts", true, false, true, true),
        ("list_threads_in_room", true, false, true, true),
        ("get_room_state", true, false, true, true),
        ("set_room_name", false, true, true, true),
        ("set_room_topic", false, true, true, true),
        ("ignore_user", false, false, true, false),
        ("unignore_user", false, false, true, false),
        ("list_ignored_users", true, false, true, false),
        ("mark_read", false, false, true, true),
        ("send_reaction", false, false, false, true),
        ("redact_message", false, true, true, true),
        ("room_kick", false, true, false, true),
        ("room_ban", false, true, true, true),
        ("room_unban", false, false, true, true),
        ("admin_get_power_levels", true, false, true, true),
        ("admin_set_power_level", false, true, true, true),
        ("room_pin_message", false, false, true, true),
        ("room_unpin_message", false, false, true, true),
        ("download_attachment", true, false, true, true),
        ("send_image_from_url", false, false, false, true),
        ("send_file", false, false, false, true),
        ("send_video", false, false, false, true),
        ("send_audio", false, false, false, true),
        ("send_voice_message", false, false, false, true),
        ("send_tts_voice_message", false, false, false, true),
        ("send_bulk", false, false, false, true),
        ("send_broadcast", false, false, false, true),
        ("me_set_displayname", false, true, true, true),
        ("me_set_avatar", false, true, true, true),
        ("users_get_profile", true, false, true, true),
        ("users_search", true, false, true, true),
        ("search_messages", true, false, true, true),
        ("join_room", false, false, true, true),
        ("leave_room", false, true, false, true),
        ("invite_user", false, false, false, true),
        ("room_create", false, false, false, true),
        ("room_create_dm", false, false, false, true),
        ("invites_list", true, false, true, true),
        ("invites_accept", false, false, true, true),
        ("invites_reject", false, false, true, true),
        ("get_account_data", true, false, true, false),
        ("set_account_data", false, true, true, false),
        ("upload_media_from_url", false, false, false, true),
        ("get_presence", true, false, true, true),
        ("set_presence", false, true, true, true),
        ("get_space_hierarchy", true, false, true, true),
        ("set_audit_room", false, true, true, false),
    ];

    /// The README's tool table is generated from `TOOL_HINTS`; this keeps it
    /// from drifting. Every row names a listed tool with the access the four
    /// hints give, and every listed tool has a row.
    #[test]
    fn readme_tool_table_matches_tool_hints() {
        fn access(ro: bool, de: bool, ow: bool) -> String {
            let base = if ro {
                "read"
            } else if de {
                "write · destructive"
            } else {
                "write · additive"
            };
            if ow {
                format!("{base} · reaches others")
            } else {
                base.to_owned()
            }
        }
        let readme = include_str!("../README.md");
        let rows: Vec<(&str, &str)> = readme
            .lines()
            .filter_map(|l| l.strip_prefix("| `"))
            .filter_map(|l| {
                let (name, rest) = l.split_once("` | ")?;
                let (acc, _) = rest.split_once(" | ")?;
                Some((name, acc))
            })
            .filter(|(_, acc)| acc.starts_with("read") || acc.starts_with("write"))
            .collect();
        for &(name, acc) in &rows {
            let row = TOOL_HINTS.iter().find(|r| r.0 == name);
            assert!(row.is_some(), "README lists {name}, which is not a tool");
            let &(_, ro, de, _, ow) = row.unwrap();
            assert_eq!(acc, access(ro, de, ow), "README access for {name}");
        }
        for row in TOOL_HINTS {
            assert!(
                rows.iter().any(|(name, _)| *name == row.0),
                "{} has no row in the README tool table",
                row.0
            );
        }
    }

    #[tokio::test]
    async fn every_tool_declares_the_four_hints_it_is_listed_with() {
        // Asserted on what `tools/list` hands a client, so a tool added
        // without an entry here, an entry for a tool that no longer exists,
        // or a hint left implicit all fail. The channel mount reuses the same
        // router, narrowed, so its subset is checked against the same table.
        let (_mas, app) = mas_backed_router().await;
        for mount in ["/mcp", "/channel"] {
            let tools = tools_on(&app, mount).await.unwrap();
            assert!(!tools.is_empty(), "{mount} advertised no tools");
            for tool in &tools {
                let name = tool["name"].as_str().unwrap();
                let row = TOOL_HINTS.iter().find(|row| row.0 == name);
                assert!(row.is_some(), "{mount}: {name} has no row in TOOL_HINTS");
                let &(_, ro, de, id, ow) = row.unwrap();
                let a = &tool["annotations"];
                for (key, want) in [
                    ("readOnlyHint", ro),
                    ("destructiveHint", de),
                    ("idempotentHint", id),
                    ("openWorldHint", ow),
                ] {
                    assert_eq!(a[key].as_bool(), Some(want), "{mount}: {name}.{key} in {a}");
                }
                assert!(a["title"].is_string(), "{mount}: {name} has no title");
            }
            if mount == "/mcp" {
                assert_eq!(
                    tools.len(),
                    TOOL_HINTS.len(),
                    "a TOOL_HINTS row names no tool"
                );
            }
        }
    }

    /// Active-token introspection body that audiences correctly for our test
    /// resource URL.
    fn active_introspection_body() -> Value {
        json!({
            "active": true,
            "sub": "01JABCDEFGHJKMNPQRSTVWXYZ0",
            "username": "alice",
            "aud": "https://res.example",
            "device_id": "matrix-mcp-test-device",
            "scope": "openid urn:matrix:org.matrix.msc2967.client:api:*",
            "exp": 9_999_999_999i64,
        })
    }

    /// A minimal initialize-and-call-whoami JSON-RPC body. The MCP protocol
    /// requires `initialize` before tool calls in stateful mode, but in
    /// stateless mode each request stands alone. The default
    /// `StreamableHttpServerConfig` is stateful, so we issue `initialize` once
    /// to capture the session id, then issue `tools/call`.
    fn initialize_request(token: &str, id: u32) -> Result<Request<Body>, anyhow::Error> {
        let init_body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "matrix-mcp-test", "version": "0.0.1"}
            }
        });
        Ok(Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("Host", "localhost")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(Body::from(serde_json::to_vec(&init_body)?))
            .unwrap())
    }

    async fn initialize_then_call_whoami(
        app: &Router,
    ) -> Result<(StatusCode, Value), anyhow::Error> {
        initialize_then_call(app, "whoami", json!({})).await
    }

    async fn initialize_then_call(
        app: &Router,
        name: &str,
        arguments: Value,
    ) -> Result<(StatusCode, Value), anyhow::Error> {
        let init_response = app
            .clone()
            .oneshot(initialize_request("test-token", 1)?)
            .await?;

        let session_id = init_response
            .headers()
            .get("mcp-session-id")
            .map(|h| h.to_str().unwrap_or("").to_owned());

        let call_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments}
        });
        let mut request_builder = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header("Host", "localhost")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header(header::AUTHORIZATION, "Bearer test-token");
        if let Some(sid) = &session_id {
            request_builder = request_builder.header("mcp-session-id", sid);
        }
        let call_response = app
            .clone()
            .oneshot(
                request_builder
                    .body(Body::from(serde_json::to_vec(&call_body)?))
                    .unwrap(),
            )
            .await?;

        let status = call_response.status();
        let body = axum::body::to_bytes(call_response.into_body(), 64 * 1024).await?;
        let parsed = parse_response_body(&body)?;
        Ok((status, parsed))
    }

    /// Streamable HTTP returns either JSON or SSE; this helper extracts the
    /// JSON-RPC body either way.
    fn parse_response_body(body: &[u8]) -> Result<Value, anyhow::Error> {
        let text = std::str::from_utf8(body)?;
        // SSE frames look like "event: message\ndata: { ... }\n\n". Strip
        // to the first JSON object we can find.
        if let Some(idx) = text.find('{') {
            let candidate = &text[idx..];
            // Trim any trailing SSE event terminator
            let end = candidate.rfind('}').map_or(candidate.len(), |i| i + 1);
            Ok(serde_json::from_str(&candidate[..end])?)
        } else {
            anyhow::bail!("no JSON payload in response: {text}")
        }
    }

    /// The matrix-sdk tools against a homeserver that answers one sync with
    /// one encrypted room and then stays idle.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn sdk_tools_against_a_homeserver() {
        const ROOM: &str = "!room:example.test";
        let (_mas, homeserver, app) = verification_router().await;
        let state = |kind: &str, key: &str, content: Value| {
            json!({
                "type": kind, "state_key": key, "content": content,
                "sender": "@alice:example.test", "event_id": format!("${kind}"),
                "origin_server_ts": 1,
            })
        };
        let first_sync = json!({"next_batch": "s1", "rooms": {"join": {ROOM: {
            "state": {"events": [
                state("m.room.create", "", json!({"room_version": "10"})),
                state("m.room.member", "@alice:example.test", json!({"membership": "join"})),
                state("m.room.encryption", "", json!({"algorithm": "m.megolm.v1.aes-sha2"})),
            ]},
            "ephemeral": {"events": [{"type": "m.receipt", "content": {
                "$old": {"m.read": {"@bob:example.test": {"ts": 2}}},
                "$new": {"m.read": {"@bob:example.test": {"ts": 5, "thread_id": "main"}}},
            }}]},
        }}}});
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/sync"))
            .and(query_param_is_missing("since"))
            .respond_with(ResponseTemplate::new(200).set_body_json(first_sync))
            .mount(&homeserver)
            .await;
        Mock::given(method("GET"))
            .and(path("/_matrix/client/v3/sync"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"next_batch": "s1"}))
                    .set_delay(std::time::Duration::from_millis(200)),
            )
            .with_priority(6)
            .mount(&homeserver)
            .await;
        let pins = format!("/_matrix/client/v3/rooms/{ROOM}/state/m.room.pinned_events/");
        for (verb, route, body) in [
            (
                "GET",
                "/_matrix/client/versions".to_owned(),
                json!({"versions": ["v1.1", "v1.11"]}),
            ),
            (
                "POST",
                "/_matrix/client/v3/keys/query".to_owned(),
                json!({"device_keys": {}}),
            ),
            (
                "POST",
                "/_matrix/client/v3/keys/upload".to_owned(),
                json!({"one_time_key_counts": {"signed_curve25519": 50}}),
            ),
            (
                "GET",
                format!("/_matrix/client/v1/rooms/{ROOM}/relations/$root/m.thread"),
                json!({"chunk": [], "next_batch": "older"}),
            ),
            (
                "GET",
                format!("/_matrix/client/v1/rooms/{ROOM}/threads"),
                json!({"chunk": [], "next_batch": "older-threads"}),
            ),
            (
                "GET",
                format!("/_matrix/client/v1/rooms/{ROOM}/hierarchy"),
                json!({"rooms": [], "next_batch": "more-rooms"}),
            ),
            ("GET", pins.clone(), json!({"pinned": ["$other"]})),
            (
                "PUT",
                "/_matrix/client/v3/presence/@alice:example.test/status".to_owned(),
                json!({}),
            ),
            ("PUT", pins, json!({"event_id": "$pins"})),
        ] {
            Mock::given(method(verb))
                .and(path(route))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&homeserver)
                .await;
        }
        let call = async |tool: &str, arguments: Value| {
            let (_, body) = initialize_then_call(&app, tool, arguments).await.unwrap();
            body["result"]["structuredContent"].clone()
        };
        // The first call builds the client. A second sync request means that
        // the first answer is stored.
        call("list_joined_rooms", json!({})).await;
        let requested = async |part: &str| {
            let requests = homeserver.received_requests().await.unwrap();
            requests.iter().any(|r| r.url.as_str().contains(part))
        };
        let wait_until_requested = async |part: &str| {
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                while !requested(part).await {
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            })
            .await
            .unwrap();
        };
        wait_until_requested("since=s1").await;

        let thread = call(
            "read_thread",
            json!({"room_id": ROOM, "root_event_id": "$root", "from": "newer"}),
        )
        .await;
        assert_eq!(thread["end_token"], "older", "{thread}");
        assert!(requested("from=newer").await);
        for (tool, token, next) in [
            ("list_threads_in_room", "prev_batch_token", "older-threads"),
            ("get_space_hierarchy", "next_batch_token", "more-rooms"),
        ] {
            let page = call(tool, json!({"room_id": ROOM, "from": tool})).await;
            assert_eq!(page[token], next, "{page}");
            assert!(requested(&format!("from={tool}")).await, "{tool}");
        }

        let receipts = call(
            "get_user_receipts",
            json!({"room_id": ROOM, "user_ids": ["@bob:example.test"]}),
        )
        .await;
        assert_eq!(receipts["receipts"][0]["event_id"], "$new", "{receipts}");
        let readers = call(
            "get_event_receipts",
            json!({"room_id": ROOM, "event_id": "$new"}),
        )
        .await;
        assert_eq!(
            readers["readers"][0]["user_id"], "@bob:example.test",
            "{readers}"
        );

        // "$other" was pinned after the last sync.
        let pinned = call(
            "room_pin_message",
            json!({"room_id": ROOM, "event_id": "$mine"}),
        )
        .await;
        assert_eq!(pinned["pinned_count"], 2, "{pinned}");

        let keys = call("request_room_keys", json!({"room_id": ROOM})).await;
        assert_eq!(keys["backup_requested"], false, "{keys}");

        assert!(requested("/sync?set_presence=offline").await);
        call("set_presence", json!({"presence": "unavailable"})).await;
        wait_until_requested("set_presence=unavailable").await;

        std::fs::remove_dir_all(test_store_root()).unwrap();
    }

    async fn verification_router() -> (MockServer, MockServer, Router) {
        let mas = MockServer::start().await;
        let homeserver = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(active_introspection_body()))
            .mount(&mas)
            .await;
        let app = router(test_config_with_homeserver(
            &mas.uri(),
            "https://res.example",
            &homeserver.uri(),
        ));
        (mas, homeserver, app)
    }

    #[tokio::test]
    async fn verification_handler_refuses_invalid_limits_before_any_homeserver_http() {
        let (_mas, homeserver, app) = verification_router().await;
        for limit in [0, 17] {
            let (_, response) = initialize_then_call(
                &app,
                "read_room_verification_state",
                json!({"room_id":"!fixture:example.test","max_members":limit}),
            )
            .await
            .unwrap();
            assert!(response.to_string().contains("max_members must be between"));
        }
        assert!(homeserver.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn verification_handler_uses_authenticated_token_without_sdk_startup() {
        let (_mas, homeserver, app) = verification_router().await;
        Mock::given(method("GET"))
            .and(path(
                "/_matrix/client/v3/rooms/!fixture:example.test/joined_members",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"joined":{"@alice:example.test":{}}})),
            )
            .expect(2)
            .mount(&homeserver)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/_matrix/client/v3/rooms/!fixture:example.test/state/m.room.encryption",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"algorithm":"m.megolm.v1.aes-sha2"})),
            )
            .expect(1)
            .mount(&homeserver)
            .await;
        let (_, response) = initialize_then_call(
            &app,
            "read_room_verification_state",
            json!({"room_id":"!fixture:example.test","max_members":1}),
        )
        .await
        .unwrap();
        assert_eq!(
            response["result"]["structuredContent"]["user_id"],
            "@alice:example.test"
        );
        let requests = homeserver.received_requests().await.unwrap();
        assert_eq!(
            requests.len(),
            3,
            "no SDK discovery, store recovery or sync requests"
        );
        assert!(
            requests
                .iter()
                .all(|r| r.headers["authorization"] == "Bearer test-token")
        );
    }

    #[tokio::test]
    async fn verification_handler_deadline_covers_all_live_reads_and_cancels_cleanly() {
        let (_mas, homeserver, app) = verification_router().await;
        // Each response is under the5s request cap; together the three exceed8s.
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(3))
                .set_body_json(json!({"joined":{"@alice:example.test":{}},"algorithm":"m.megolm.v1.aes-sha2"})))
            .mount(&homeserver).await;
        let (_, response) = tokio::time::timeout(
            std::time::Duration::from_secs(9),
            initialize_then_call(
                &app,
                "read_room_verification_state",
                json!({"room_id":"!fixture:example.test","max_members":1}),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            response
                .to_string()
                .contains("live room verification timed out")
        );
        homeserver.reset().await;
        // No lingering client acquisition task/lock: another invalid request returns immediately.
        let (_, response) = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            initialize_then_call(
                &app,
                "read_room_verification_state",
                json!({"room_id":"!fixture:example.test","max_members":0}),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(response.to_string().contains("max_members must be between"));
        assert!(homeserver.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn health_remains_public() {
        let app = router(test_config("https://auth.example", "https://res.example"));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn version_is_public_and_reports_the_stamped_build() {
        let app = router(test_config("https://auth.example", "https://res.example"));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/version")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let current = build_info::BuildInfo::current();
        assert_eq!(json["name"], "matrix-mcp");
        assert_eq!(json["version"], current.version);
        assert_eq!(json["revision"], current.revision);
        // Exactly these three fields: anything added here is public.
        assert_eq!(json.as_object().unwrap().len(), 3, "{json}");
    }

    #[tokio::test]
    async fn this_origin_never_serves_authorization_server_metadata() {
        // RFC 8414 §3.3 binds a metadata document
        // to the issuer its URL was derived from, so one served here would
        // have to name this origin, while RFC 9207 and the PRM name MAS:
        // whichever `issuer` it carried, a strict client fails, either at
        // retrieval or after the user has authenticated. The compliant path
        // is the RFC 9728 pointer, and `scripts/strict-oauth-discovery.py`
        // walks it against a live deployment.
        //
        // Asserts the decision (no document), not today's status code. These
        // paths currently answer 401 only because no route matches and the
        // merged MCP router's auth layer handles the miss; a 404 would serve
        // the decision equally well.
        let app = router(test_config("https://auth.example/", "https://res.example"));
        for uri in [
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-authorization-server/mcp",
            "/.well-known/openid-configuration",
        ] {
            let response = app
                .clone()
                .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                .await
                .unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            assert!(!status.is_success(), "{uri} answered {status}");
            assert!(
                !String::from_utf8_lossy(&body).contains("issuer"),
                "{uri} served something naming an issuer"
            );
        }
    }

    #[tokio::test]
    async fn mcp_without_token_returns_401() {
        let app = router(test_config("https://auth.example", "https://res.example"));
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let www_auth = response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(www_auth.contains("resource_metadata="));
    }

    #[tokio::test]
    async fn whoami_returns_authenticated_mxid() {
        let mas_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(active_introspection_body()))
            .mount(&mas_mock)
            .await;

        let app = router(test_config(&mas_mock.uri(), "https://res.example"));
        let (status, body) = initialize_then_call_whoami(&app).await.unwrap();
        assert_eq!(status, StatusCode::OK, "body: {body}");

        // body shape: {"jsonrpc":"2.0","id":2,"result":{"content":[...],"structuredContent":{...}}}
        // The whoami tool returned a structured result containing mxid + device_id.
        let result = &body["result"];
        let structured = &result["structuredContent"];
        // server_name in test_config_with_homeserver is "example.test"
        assert_eq!(structured["mxid"], "@alice:example.test", "body: {body}");
        assert_eq!(
            structured["device_id"], "matrix-mcp-test-device",
            "body: {body}"
        );
    }

    #[tokio::test]
    async fn repeated_initializes_are_rate_limited_per_identity() {
        let mas_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(active_introspection_body()))
            .mount(&mas_mock)
            .await;

        let mut cfg = test_config(&mas_mock.uri(), "https://res.example");
        cfg.max_initializes_per_identity = 2;
        cfg.initialize_refill_interval = std::time::Duration::from_secs(15);
        let app = router(cfg);
        // Burn the configured per-identity initialize burst.
        for id in 1..=2 {
            let response = app
                .clone()
                .oneshot(initialize_request("test-token", id).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "init {id} should succeed"
            );
        }
        // The next fresh-session initialize from the same identity is
        // denied with 429 BEFORE rmcp ever sees it.
        let response = app
            .oneshot(initialize_request("test-token", 3).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "15");
    }

    /// Clients that probe with `server/discover` need one slot per connect. The
    /// body decides, so an `initialize` cannot pass as a probe.
    #[tokio::test]
    async fn discover_does_not_use_an_initialize_slot() {
        let (mas_mock, _) = mas_backed_router().await;
        let mut cfg = test_config(&mas_mock.uri(), "https://res.example");
        cfg.max_initializes_per_identity = 1;
        let app = router(cfg);
        let discover = json!({"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
                "io.modelcontextprotocol/clientCapabilities": {}}}});
        let mut probe = initialize_request("test-token", 1).unwrap();
        *probe.body_mut() = Body::from(discover.to_string());
        for (name, value) in [
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "server/discover"),
        ] {
            probe
                .headers_mut()
                .insert(name, axum::http::HeaderValue::from_static(value));
        }
        let response = app.clone().oneshot(probe).await.unwrap();
        let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        assert_eq!(
            parse_response_body(&bytes).unwrap()["error"]["code"],
            -32601
        );

        let first = initialize_request("test-token", 2).unwrap();
        let response = app.clone().oneshot(first).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let mut second = initialize_request("test-token", 3).unwrap();
        second.headers_mut().insert(
            "mcp-method",
            axum::http::HeaderValue::from_static("server/discover"),
        );
        let response = app.oneshot(second).await.unwrap();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn a_session_id_works_for_the_account_that_opened_it_only() {
        let mas_mock = MockServer::start().await;
        for (token, sub) in [("token-a", "SUBJECTA"), ("token-b", "SUBJECTB")] {
            let mut body = active_introspection_body();
            body["sub"] = json!(sub);
            Mock::given(method("POST"))
                .and(path("/oauth2/introspect"))
                .and(wiremock::matchers::body_string_contains(token))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&mas_mock)
                .await;
        }
        let app = router(test_config(&mas_mock.uri(), "https://res.example"));
        let request = |uri: &str, token: &str, session: Option<&str>, body: Value| {
            let mut builder = Request::builder()
                .method("POST")
                .uri(uri)
                .header("Host", "localhost")
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header(header::AUTHORIZATION, format!("Bearer {token}"));
            if let Some(id) = session {
                builder = builder.header("mcp-session-id", id);
            }
            builder.body(Body::from(body.to_string())).unwrap()
        };
        for uri in ["/mcp", "/channel"] {
            let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "t", "version": "1"}}});
            let response = app
                .clone()
                .oneshot(request(uri, "token-a", None, init))
                .await
                .unwrap();
            let id = response.headers()["mcp-session-id"].to_str().unwrap();
            let bare = id.split_once('.').unwrap().0;
            for (token, session, expected) in [
                ("token-b", id, StatusCode::NOT_FOUND),
                ("token-b", bare, StatusCode::NOT_FOUND),
                ("token-a", id, StatusCode::OK),
            ] {
                let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
                let response = app
                    .clone()
                    .oneshot(request(uri, token, Some(session), list))
                    .await
                    .unwrap();
                assert_eq!(response.status(), expected, "{uri} {token} {session}");
            }
        }
    }

    /// The `_meta` keys of protocol 2026-07-28 select rmcp's session-less path
    /// whatever version they name, and a call there would run outside the
    /// session cap. `server/discover` must look unknown, so that clients fall
    /// back to `initialize`.
    #[tokio::test]
    async fn protocol_without_sessions_is_refused() {
        let (_mas, app) = mas_backed_router().await;
        let request = |uri: &str, session: Option<&str>, body: &Value| {
            let mut builder = Request::builder()
                .method("POST")
                .uri(uri)
                .header("Host", "localhost")
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header(header::AUTHORIZATION, "Bearer test-token");
            if let Some(id) = session {
                builder = builder.header("mcp-session-id", id);
            }
            if let Some(version) =
                body["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"].as_str()
            {
                builder = builder
                    .header("mcp-protocol-version", version)
                    .header("mcp-method", body["method"].as_str().unwrap())
                    .header("mcp-name", "whoami");
            }
            builder.body(Body::from(body.to_string())).unwrap()
        };
        for uri in ["/mcp", "/channel"] {
            let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": "t", "version": "1"}}});
            let response = app
                .clone()
                .oneshot(request(uri, None, &init))
                .await
                .unwrap();
            let id = response.headers()["mcp-session-id"].to_str().unwrap();
            for (method, code) in [
                ("server/discover", -32601),
                ("tools/list", -32022),
                ("tools/call", -32022),
            ] {
                for version in ["2026-07-28", "2025-11-25"] {
                    let body = json!({"jsonrpc": "2.0", "id": 2, "method": method, "params": {
                        "name": "whoami", "arguments": {}, "_meta": {
                            "io.modelcontextprotocol/protocolVersion": version,
                            "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
                            "io.modelcontextprotocol/clientCapabilities": {}}}});
                    for session in [None, Some(id)] {
                        let response = app
                            .clone()
                            .oneshot(request(uri, session, &body))
                            .await
                            .unwrap();
                        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                            .await
                            .unwrap();
                        let answer = parse_response_body(&bytes).unwrap();
                        assert_eq!(
                            answer["error"]["code"], code,
                            "{uri} {method} {version} {session:?}: {answer}"
                        );
                    }
                }
            }
            // The refusals above must not end the session.
            let list = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"});
            let response = app
                .clone()
                .oneshot(request(uri, Some(id), &list))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
        }
    }

    #[tokio::test]
    async fn oversized_request_is_rejected() {
        let mas_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(active_introspection_body()))
            .mount(&mas_mock)
            .await;
        for uri in ["/mcp", "/channel", "/setup/recover"] {
            let response = router(test_config(&mas_mock.uri(), "https://res.example"))
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(uri)
                        .header("Host", "localhost")
                        .header("Content-Type", "application/json")
                        .header("Content-Length", MAX_REQUEST_BYTES + 1)
                        .header(header::AUTHORIZATION, "Bearer test-token")
                        .body(Body::from(vec![b'x'; MAX_REQUEST_BYTES + 1]))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE, "{uri}");
        }
    }

    #[tokio::test]
    async fn sigterm_lets_a_running_request_finish() {
        let mas_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(active_introspection_body())
                    .set_delay(Duration::from_secs(1)),
            )
            .mount(&mas_mock)
            .await;
        let app = router(test_config(&mas_mock.uri(), "https://res.example"));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/token/introspect", listener.local_addr().unwrap());
        let server = tokio::spawn(serve(listener, app, metrics_listener));
        let request = tokio::spawn(
            reqwest::Client::new()
                .get(url)
                .bearer_auth("test-token")
                .send(),
        );
        while mas_mock.received_requests().await.unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert_eq!(request.await.unwrap().unwrap().status(), StatusCode::OK);
        server.await.unwrap().unwrap();
    }

    /// Durable sessions: a session id minted by one process must keep working
    /// after that process is gone.
    ///
    /// Without the store, the second router has never heard of the session id
    /// and rmcp answers `404` — which is what left claude.ai wedged after
    /// every rollout: the connector holds a session id the server has
    /// forgotten, and recovering costs a fresh `initialize` (which the
    /// per-identity limiter may refuse).
    #[tokio::test]
    async fn session_survives_a_server_restart() {
        let mas_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(active_introspection_body()))
            .mount(&mas_mock)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let cfg = || test_config(&mas_mock.uri(), "https://res.example");
        let store = || -> Option<Arc<dyn SessionStore>> {
            Some(Arc::new(
                session_store::FileSessionStore::new(dir.path()).unwrap(),
            ))
        };

        // Process 1: handshake, capture the session id.
        let first = router_with_session_store(cfg(), store());
        let init = first
            .oneshot(initialize_request("test-token", 1).unwrap())
            .await
            .unwrap();
        assert_eq!(init.status(), StatusCode::OK);
        let session_id = init
            .headers()
            .get("mcp-session-id")
            .expect("stateful mode must mint a session id")
            .to_str()
            .unwrap()
            .to_owned();

        // Process 2: same PVC, no in-memory state.
        let second = router_with_session_store(cfg(), store());
        let call_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "whoami", "arguments": {}}
        });
        let response = second
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("Host", "localhost")
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json, text/event-stream")
                    .header(header::AUTHORIZATION, "Bearer test-token")
                    .header("mcp-session-id", &session_id)
                    .body(Body::from(serde_json::to_vec(&call_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a persisted session must be restored, not 404-ed"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let parsed = parse_response_body(&bytes).unwrap();
        assert_eq!(
            parsed["result"]["structuredContent"]["mxid"], "@alice:example.test",
            "body: {parsed}"
        );
    }

    /// The same flow without a store is the behaviour we are fixing: the
    /// restored-session path is what makes the test above pass, not some
    /// incidental statelessness in the transport.
    #[tokio::test]
    async fn unknown_session_without_a_store_is_rejected() {
        let mas_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(active_introspection_body()))
            .mount(&mas_mock)
            .await;

        let app = router(test_config(&mas_mock.uri(), "https://res.example"));
        let call_body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "whoami", "arguments": {}}
        });
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("Host", "localhost")
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json, text/event-stream")
                    .header(header::AUTHORIZATION, "Bearer test-token")
                    .header("mcp-session-id", "a-session-nobody-remembers")
                    .body(Body::from(serde_json::to_vec(&call_body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// A 429 on the handshake lands on the user's first tool call, so it has
    /// to be legible to an MCP client: JSON-RPC error body + `Retry-After`.
    #[tokio::test]
    async fn initialize_rate_limit_response_is_client_readable() {
        let response = initialize_rate_limited(std::time::Duration::from_secs(15));
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "15");
        let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["error"]["code"], crate::audit::RATE_LIMITED_CODE);
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("retry in 15s")
        );
    }

    #[tokio::test]
    async fn mcp_with_inactive_token_returns_401() {
        let mas_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"active": false})))
            .mount(&mas_mock)
            .await;

        let app = router(test_config(&mas_mock.uri(), "https://res.example"));
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/mcp")
                    .header("Content-Type", "application/json")
                    .header(header::AUTHORIZATION, "Bearer abc123")
                    .body(Body::from(
                        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn token_introspect_returns_envelope_for_active_bearer() {
        let mas_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(active_introspection_body()))
            .mount(&mas_mock)
            .await;

        let app = router(test_config(&mas_mock.uri(), "https://res.example"));
        let response = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/token/introspect")
                    .header(header::AUTHORIZATION, "Bearer test-token")
                    // XFF chain shape: the leftmost entry is what the
                    // external client claimed (spoofable), 10.0.0.1 is
                    // what our trusted upstream proxy appended.
                    // With trusted_proxy_hops=1
                    // we record `10.0.0.1`, not the spoofable leftmost.
                    .header("X-Forwarded-For", "203.0.113.7, 10.0.0.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["mxid"], "@alice:example.test", "body: {body}");
        assert_eq!(body["device_id"], "matrix-mcp-test-device");
        assert_eq!(body["exp"], 9_999_999_999i64);
        // The bearer in this test is the literal string "test-token";
        // its truncated SHA-256 hex (16 chars) is deterministic.
        assert!(
            body["token_hash"]
                .as_str()
                .is_some_and(|s| s.len() == 16 && s.chars().all(|c| c.is_ascii_hexdigit())),
            "expected 16 hex-char token_hash, got: {}",
            body["token_hash"]
        );
        // The /token/introspect call itself MUST NOT update last_used —
        // otherwise the act of checking the audit signal would
        // immediately overwrite it and hide any prior (potentially
        // attacker-driven) use the owner is trying to detect. With no
        // prior tool calls recorded, last_used is null on first read.
        assert!(
            body["last_used"].is_null(),
            "last_used should be null on first /token/introspect (no prior real use); got: {body}"
        );
    }

    #[tokio::test]
    async fn token_introspect_without_bearer_returns_401() {
        let mas_mock = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"active": false})))
            .mount(&mas_mock)
            .await;

        let app = router(test_config(&mas_mock.uri(), "https://res.example"));
        let response = app
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/token/introspect")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod http_diag_tests {
    //! End-to-end checks for the opt-in `MATRIX_MCP_HTTP_DIAG` events: every
    //! request input carries a sentinel, and none may reach the log.
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};

    use axum::body::Body;
    use axum::http::{Request, header};
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::{EnvFilter, fmt, prelude::*};
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const SENTINEL: &str = "SNTL";

    /// Case-insensitive: rmcp, for one, lowercases the Host it logs.
    fn has_sentinel(s: &str) -> bool {
        s.to_ascii_lowercase()
            .contains(&SENTINEL.to_ascii_lowercase())
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    impl Capture {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    /// Serializes the tests that install a capturing subscriber.
    ///
    /// tracing caches each call site's interest, combined over every live
    /// dispatcher (tracing-core `callsite.rs` `rebuild_callsite_interest`,
    /// `Interest::and`). Several thread-local subscribers alive at once (or
    /// kept alive past their guard by spans in spawned tasks) disturb that
    /// cache, which production, with one global subscriber, cannot. Measured:
    /// span tests failed only when run in parallel, never serially or under
    /// this lock; the exact path for every failure was not pinned down. The
    /// tests whose outcome depends on a span being enabled run in a child
    /// process with one global subscriber instead, as production does (see
    /// [`span_directives_suppress_diag_events_in_an_isolated_process`]);
    /// [`span_directive_outcomes_are_always_safe`] only checks that no
    /// outcome leaks, and can pass without a span or an event.
    static CAPTURE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// Install a JSON capture for `filter` on this thread. The returned
    /// guards drop in order: the subscriber first, then the lock.
    async fn capture(
        filter: &str,
    ) -> (
        Capture,
        (
            tracing::subscriber::DefaultGuard,
            tokio::sync::MutexGuard<'static, ()>,
        ),
    ) {
        let lock = CAPTURE_LOCK.lock().await;
        let cap = Capture::default();
        let sub = tracing_subscriber::registry()
            .with(EnvFilter::new(filter))
            .with(fmt::layer().json().with_writer(cap.clone()));
        (cap, (tracing::subscriber::set_default(sub), lock))
    }

    async fn app(diag: bool) -> (MockServer, Router) {
        app_with(diag, |_| {}).await
    }

    async fn app_with(diag: bool, tweak: impl FnOnce(&mut Config)) -> (MockServer, Router) {
        app_introspecting(
            json!({
                "active": true,
                "sub": "01JABCDEFGHJKMNPQRSTVWXYZ0",
                "username": "alice",
                "aud": "https://res.example",
                "device_id": "matrix-mcp-test-device",
                "scope": "openid urn:matrix:org.matrix.msc2967.client:api:*",
                "exp": 9_999_999_999i64,
            }),
            diag,
            tweak,
        )
        .await
    }

    /// [`app_with`], with MAS answering every introspection with `answer`.
    async fn app_introspecting(
        answer: Value,
        diag: bool,
        tweak: impl FnOnce(&mut Config),
    ) -> (MockServer, Router) {
        let mas = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/oauth2/introspect"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            .mount(&mas)
            .await;
        let mut cfg = Config::new(
            "https://res.example",
            mas.uri(),
            "https://matrix.example.test",
            "example.test",
            SocketAddr::from(([0, 0, 0, 0], 3000)),
        )
        .unwrap()
        .with_introspection(crate::config::IntrospectionCredentials {
            client_id: "matrix-mcp-test-client".to_owned(),
            client_secret: "test-secret".to_owned(),
        });
        cfg.http_diag = diag;
        // `poisoned` sends this Origin; listing it keeps rmcp's (always-on)
        // Origin check from answering 403 before the paths under test run.
        // Only the count of configured origins is ever logged.
        cfg.allowed_origins = vec![format!("https://{SENTINEL}-origin.example")];
        tweak(&mut cfg);
        let creds = cfg.introspection.clone().unwrap();
        let mas_client = MasIntrospectionClient::new(
            cfg.authorization_server_base(),
            cfg.resource_url.clone(),
            creds.client_id,
            creds.client_secret,
            cfg.server_name.clone(),
        )
        .unwrap();
        let store = crate::config::StoreConfig {
            root: std::env::temp_dir().join(format!("matrix-mcp-diag-{}", std::process::id())),
            pepper: "a".repeat(64),
        };
        let clients = MatrixClientCache::new(cfg.homeserver_url.clone(), store);
        let gate = key_backup_gate::KeyBackupGate::new();
        let setup_state = setup::SetupState::new(
            cfg.clone(),
            mas_client.clone(),
            clients.clone(),
            gate.clone(),
        );
        let limiter = Arc::new(crate::rate_limit::Limiter::new(100_000, 100_000).unwrap());
        let router = build_router(
            cfg.clone(),
            AuthState {
                config: cfg,
                mas: mas_client.clone(),
                last_used: crate::last_used::LastUsedTracker::new(),
            },
            clients,
            mas_client,
            setup_state,
            limiter,
            5 * 1024 * 1024,
            gate,
            None,
            None,
            channel::ChannelRegistry::new(),
            &Arc::new(
                MatrixMcpService::router(&crate::tool_access::ToolAccess::default()).unwrap(),
            ),
        );
        (mas, router)
    }

    /// A request whose every client-controlled input carries the sentinel.
    fn poisoned(method: &str, uri: &str, session: bool, body: &Value) -> Request<Body> {
        let mut b = Request::builder()
            .method(method)
            .uri(uri)
            .header("Host", "localhost")
            .header(header::AUTHORIZATION, format!("Bearer {SENTINEL}-AUTH"))
            .header(header::COOKIE, format!("sid={SENTINEL}-COOKIE"))
            .header(
                header::USER_AGENT,
                format!("openai-mcp/1.0 ({SENTINEL}-UA uaperson@x)"),
            )
            .header(header::ORIGIN, format!("https://{SENTINEL}-origin.example"))
            .header(
                header::REFERER,
                format!("https://x.example/?t={SENTINEL}-REF"),
            )
            .header("X-Forwarded-For", format!("203.0.113.9, {SENTINEL}-XFF"))
            .header("X-Custom", format!("{SENTINEL}-CUSTOM"))
            .header("Last-Event-ID", format!("{SENTINEL}-LASTEVENT"))
            .header("X-Real-IP", format!("{SENTINEL}-REALIP"))
            .header("Forwarded", format!("for={SENTINEL}-FWD;proto=https"))
            .header("Mcp-Protocol-Version", "2025-06-18")
            .header("Content-Type", format!("application/json; x={SENTINEL}-CT"))
            .header(
                "Accept",
                format!("application/json, text/event-stream, x/{SENTINEL}-ACCEPT"),
            );
        if session {
            b = b.header("Mcp-Session-Id", format!("{SENTINEL}-SESSION"));
        }
        b.body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap()
    }

    fn init_body() -> Value {
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": format!("{SENTINEL}-CLIENTINFO"), "version": "1"}
            }
        })
    }

    fn message_body() -> Value {
        json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "send_text_message",
                       "arguments": {"room_id": format!("!{SENTINEL}-ROOM"),
                                     "body": format!("{SENTINEL}-MESSAGE")}}
        })
    }

    fn diag_events(text: &str) -> Vec<Value> {
        text.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["target"] == "matrix_mcp::http_diag")
            .collect()
    }

    const ALLOWED_FIELDS: &[&str] = &[
        "event",
        "method",
        "path",
        "status",
        "latency_ms",
        "accept_json",
        "accept_sse",
        "content_type_json",
        "protocol_version",
        "session_id_present",
        "auth_present",
        "auth_is_bearer",
        "origin_present",
        "client_class",
    ];

    #[tokio::test]
    async fn diag_events_carry_only_allowlisted_fields_and_no_sentinel() {
        let (_mas, app) = app(true).await;
        let (cap, _g) = capture("matrix_mcp::http_diag=info").await;
        let reqs = [
            poisoned(
                "POST",
                &format!("/mcp?code={SENTINEL}-Q1&state={SENTINEL}-Q2"),
                false,
                &init_body(),
            ),
            poisoned(
                "POST",
                &format!("/mcp?x={SENTINEL}-Q3"),
                true,
                &message_body(),
            ),
            poisoned("GET", &format!("/mcp?x={SENTINEL}-Q4"), false, &json!({})),
            poisoned(
                "DELETE",
                &format!("/channel?x={SENTINEL}-Q5"),
                true,
                &json!({}),
            ),
            poisoned(
                "POST",
                &format!("/mcp/{SENTINEL}-PATH"),
                false,
                &init_body(),
            ),
        ];
        for r in reqs {
            let _ = app.clone().oneshot(r).await.unwrap();
        }
        let text = cap.text();
        assert!(!has_sentinel(&text), "sentinel leaked:\n{text}");
        assert!(!text.contains("uaperson@"), "{text}");
        assert!(!text.contains("203.0.113.9"), "{text}");
        let events = diag_events(&text);
        assert_eq!(events.len(), 5, "{text}");
        for e in &events {
            let fields = e["fields"].as_object().unwrap();
            let mut keys: Vec<&str> = fields.keys().map(String::as_str).collect();
            keys.sort_unstable();
            let mut want = ALLOWED_FIELDS.to_vec();
            want.sort_unstable();
            assert_eq!(keys, want, "{e}");
            assert_eq!(fields["client_class"], "openai");
            assert!(
                e.get("span").is_none() && e.get("spans").is_none_or(|s| s == &json!([])),
                "{e}"
            );
        }
        assert_eq!(events[0]["fields"]["path"], "/mcp");
        assert_eq!(events[0]["fields"]["session_id_present"], false);
        assert_eq!(events[1]["fields"]["session_id_present"], true);
        assert_eq!(events[2]["fields"]["method"], "GET");
        assert_eq!(events[3]["fields"]["path"], "/channel");
        assert_eq!(events[4]["fields"]["path"], "/mcp/*");
    }

    #[tokio::test]
    async fn out_of_scope_paths_emit_nothing() {
        let (_mas, app) = app(true).await;
        let (cap, _g) = capture("matrix_mcp::http_diag=info").await;
        for uri in [
            format!("/setup/callback?code={SENTINEL}-CODE&state={SENTINEL}-STATE"),
            format!("/setup?device={SENTINEL}-DEV"),
            format!("/token/introspect?x={SENTINEL}"),
            "/.well-known/oauth-protected-resource/mcp".to_owned(),
            "/health".to_owned(),
            "/version".to_owned(),
        ] {
            let _ = app
                .clone()
                .oneshot(poisoned("GET", &uri, false, &json!({})))
                .await
                .unwrap();
        }
        let text = cap.text();
        assert_eq!(diag_events(&text), Vec::<Value>::new(), "{text}");
    }

    #[tokio::test]
    async fn switch_off_emits_nothing() {
        let (_mas, app) = app(false).await;
        let (cap, _g) = capture("matrix_mcp::http_diag=info").await;
        let _ = app
            .clone()
            .oneshot(poisoned("POST", "/mcp", false, &init_body()))
            .await
            .unwrap();
        assert_eq!(diag_events(&cap.text()), Vec::<Value>::new());
    }

    #[tokio::test]
    async fn production_filter_adds_no_sentinel_on_the_rejection_paths() {
        // The production RUST_LOG, with the switch on, over the rejections
        // this is meant to tell apart (401, 404, 400, 406, 415, 405). Each request
        // carries a sentinel in every input; none may appear anywhere in the
        // whole log, from this module or any other.
        let (_mas, app) = app(true).await;
        let (cap, _g) = capture("matrix_mcp=info,matrix_sdk=info,info").await;
        let mut no_auth = poisoned(
            "POST",
            &format!("/mcp?x={SENTINEL}-Q"),
            false,
            &message_body(),
        );
        no_auth.headers_mut().remove(header::AUTHORIZATION);
        let mut bad_accept = poisoned(
            "POST",
            &format!("/mcp?x={SENTINEL}-Q"),
            false,
            &message_body(),
        );
        bad_accept
            .headers_mut()
            .insert(header::ACCEPT, "application/json".parse().unwrap());
        let mut bad_ct = poisoned(
            "POST",
            &format!("/mcp?x={SENTINEL}-Q"),
            false,
            &message_body(),
        );
        bad_ct
            .headers_mut()
            .insert(header::CONTENT_TYPE, "text/plain".parse().unwrap());
        let reqs = [
            no_auth,
            poisoned(
                "POST",
                &format!("/mcp?x={SENTINEL}-Q"),
                true,
                &message_body(),
            ),
            poisoned("GET", &format!("/mcp?x={SENTINEL}-Q"), false, &json!({})),
            bad_accept,
            bad_ct,
            poisoned(
                "PUT",
                &format!("/mcp?x={SENTINEL}-Q"),
                false,
                &message_body(),
            ),
        ];
        let mut statuses = Vec::new();
        for r in reqs {
            statuses.push(app.clone().oneshot(r).await.unwrap().status().as_u16());
        }
        let text = cap.text();
        assert!(!has_sentinel(&text), "sentinel leaked:\n{text}");
        let logged: Vec<u64> = diag_events(&text)
            .iter()
            .map(|e| e["fields"]["status"].as_u64().unwrap())
            .collect();
        let want: Vec<u64> = statuses.iter().map(|s| u64::from(*s)).collect();
        assert_eq!(logged, want, "{text}");
        assert_eq!(statuses, [401, 404, 400, 406, 415, 405], "{statuses:?}");
        for e in diag_events(&text) {
            assert!(e.get("span").is_none(), "{e}");
            assert!(e.get("spans").is_none(), "{e}");
        }
    }

    #[tokio::test]
    async fn initialize_rate_limit_429_is_recorded_without_sentinel() {
        let (_mas, app) = app_with(true, |c| c.max_initializes_per_identity = 1).await;
        let (cap, _g) = capture("matrix_mcp=info,matrix_sdk=info,info").await;
        let mut statuses = Vec::new();
        for _ in 0..2 {
            let r = poisoned("POST", &format!("/mcp?x={SENTINEL}-Q"), false, &init_body());
            statuses.push(app.clone().oneshot(r).await.unwrap().status().as_u16());
        }
        assert_eq!(statuses[1], 429, "{statuses:?}");
        let text = cap.text();
        let logged: Vec<u64> = diag_events(&text)
            .iter()
            .map(|e| e["fields"]["status"].as_u64().unwrap())
            .collect();
        assert_eq!(
            logged,
            statuses.iter().map(|s| u64::from(*s)).collect::<Vec<_>>()
        );
        // The first request initializes a session, whose `Service initialized`
        // line (rmcp, pre-existing) prints the client's `clientInfo`. Every
        // sentinel in the log must come from an `rmcp::*` target.
        assert_only_rmcp_echoes(&text);
    }

    /// Every log line that contains the sentinel must come from rmcp, never
    /// from this crate; and the diagnostic events must contain none.
    fn assert_only_rmcp_echoes(text: &str) {
        for line in text.lines().filter(|l| has_sentinel(l)) {
            let v: Value = serde_json::from_str(line).unwrap();
            let target = v["target"].as_str().unwrap_or_default();
            assert!(target.starts_with("rmcp::"), "non-rmcp line leaked: {line}");
        }
        for e in diag_events(text) {
            assert!(!has_sentinel(&e.to_string()), "{e}");
        }
    }

    #[tokio::test]
    async fn rmcp_warn_echoes_stay_rmcp_only_and_diag_records_the_status() {
        // Pre-existing rmcp behaviour, not changed by the switch: a
        // disallowed Host (403) and an `initialize` whose
        // MCP-Protocol-Version header contradicts its body (400) are logged
        // by rmcp at WARN with the offending value. The diagnostic event for
        // the same request carries only the status and fixed labels.
        let (_mas, app) = app(true).await;
        let (cap, _g) = capture("matrix_mcp=info,matrix_sdk=info,info").await;
        let mut bad_host = poisoned("POST", &format!("/mcp?x={SENTINEL}-Q"), false, &init_body());
        bad_host.headers_mut().insert(
            header::HOST,
            format!("{SENTINEL}-host.example").parse().unwrap(),
        );
        let mut mismatch = poisoned("POST", &format!("/mcp?x={SENTINEL}-Q"), false, &init_body());
        mismatch
            .headers_mut()
            .insert("Mcp-Protocol-Version", "2025-03-26".parse().unwrap());
        let mut unknown_version =
            poisoned("POST", &format!("/mcp?x={SENTINEL}-Q"), false, &init_body());
        unknown_version.headers_mut().insert(
            "Mcp-Protocol-Version",
            format!("{SENTINEL}-V").parse().unwrap(),
        );
        let mut statuses = Vec::new();
        for r in [bad_host, mismatch, unknown_version] {
            statuses.push(app.clone().oneshot(r).await.unwrap().status().as_u16());
        }
        // A disallowed Origin needs an allow-list; the request's Origin
        // carries the sentinel.
        let (_mas2, strict) = app_with(true, |c| {
            c.allowed_origins = vec!["https://allowed.example".to_owned()];
        })
        .await;
        statuses.push(
            strict
                .clone()
                .oneshot(poisoned(
                    "POST",
                    &format!("/mcp?x={SENTINEL}-Q"),
                    false,
                    &init_body(),
                ))
                .await
                .unwrap()
                .status()
                .as_u16(),
        );
        assert_eq!(statuses, [403, 400, 400, 403], "{statuses:?}");
        let text = cap.text();
        assert!(
            text.lines()
                .any(|l| has_sentinel(l) && l.contains("\"target\":\"rmcp::")),
            "expected rmcp's existing WARN lines to echo the values:\n{text}"
        );
        assert_only_rmcp_echoes(&text);
        let events = diag_events(&text);
        assert_eq!(events.len(), 4, "{text}");
        assert_eq!(events[0]["fields"]["status"], 403);
        assert_eq!(events[1]["fields"]["status"], 400);
        assert_eq!(events[1]["fields"]["protocol_version"], "2025-03-26");
        assert_eq!(events[2]["fields"]["status"], 400);
        assert_eq!(events[2]["fields"]["protocol_version"], "unknown");
        assert_eq!(events[3]["fields"]["status"], 403);
        assert_eq!(events[3]["fields"]["origin_present"], true);
    }

    /// The always-on rejection lines (target `matrix_mcp::rejection`).
    fn rejection_events(text: &str) -> Vec<Value> {
        text.lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|v| v["target"] == "matrix_mcp::rejection")
            .collect()
    }

    #[tokio::test]
    async fn rejections_and_request_spans_never_carry_request_values() {
        // Diagnostic switch off: the rejection lines are always on. The
        // filter turns tower-http's request span and its events on, so every
        // line below carries the span; it may hold the method and the path,
        // never the query string, a header or the body. Every input of every
        // request carries the sentinel.
        let (cap, _g) = capture("matrix_mcp=info,tower_http=debug,info").await;
        let (_mas, app) = app_with(false, |c| c.max_initializes_per_identity = 1).await;
        let (_mas2, inactive) = app_introspecting(json!({"active": false}), false, |_| {}).await;
        let mut no_auth = poisoned(
            "POST",
            &format!("/mcp?code={SENTINEL}-Q"),
            false,
            &message_body(),
        );
        no_auth.headers_mut().remove(header::AUTHORIZATION);
        let mut statuses = Vec::new();
        statuses.push(
            app.clone()
                .oneshot(no_auth)
                .await
                .unwrap()
                .status()
                .as_u16(),
        );
        for _ in 0..2 {
            let r = poisoned(
                "POST",
                &format!("/channel?x={SENTINEL}-Q"),
                false,
                &init_body(),
            );
            statuses.push(app.clone().oneshot(r).await.unwrap().status().as_u16());
        }
        let r = poisoned(
            "POST",
            &format!("/mcp?x={SENTINEL}-Q"),
            false,
            &message_body(),
        );
        statuses.push(inactive.clone().oneshot(r).await.unwrap().status().as_u16());
        let r = poisoned(
            "GET",
            &format!("/setup/callback?code={SENTINEL}-CODE&state={SENTINEL}-STATE"),
            false,
            &json!({}),
        );
        statuses.push(app.clone().oneshot(r).await.unwrap().status().as_u16());
        assert_eq!(statuses, [401, 200, 429, 401, 400], "{statuses:?}");

        let text = cap.text();
        // The span was on: tower-http's own events ran inside it, with the
        // path and without the URI.
        let in_span: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("\"name\":\"request\""))
            .collect();
        assert!(
            in_span
                .iter()
                .any(|l| l.contains("\"path\":\"/setup/callback\"")),
            "request span not recorded:\n{text}"
        );
        assert!(!text.contains("\"uri\""), "{text}");
        // The initialize that succeeds makes rmcp print `clientInfo`
        // (pre-existing, `rmcp::*`); nothing else may carry a sentinel.
        assert_only_rmcp_echoes(&text);
        assert!(!text.contains("uaperson@"), "{text}");
        assert!(!text.contains("203.0.113.9"), "{text}");

        let rejections = rejection_events(&text);
        let got: Vec<(u64, &str, &str, &str)> = rejections
            .iter()
            .map(|e| {
                let f = &e["fields"];
                (
                    f["status"].as_u64().unwrap(),
                    f["method"].as_str().unwrap(),
                    f["path"].as_str().unwrap(),
                    f["reason"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (401, "POST", "/mcp", "missing_bearer"),
                (429, "POST", "/channel", "initialize_rate_limited"),
                (401, "POST", "/mcp", "token_inactive"),
            ],
            "{text}"
        );
        for e in &rejections {
            assert_eq!(e["level"], "WARN", "{e}");
            let mut keys: Vec<&str> = e["fields"]
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                ["message", "method", "path", "reason", "status"],
                "{e}"
            );
        }
    }

    #[tokio::test]
    async fn switch_is_refused_while_tower_http_debug_is_on() {
        // tower_http=debug attaches TraceLayer's span (method and raw path)
        // to every event in a request. With it on, the layer must
        // not be installed at all, and the refusal line carries no request
        // data (it is logged at build time, before any request).
        let (cap, _g) = capture("matrix_mcp=info,tower_http=debug").await;
        let (_mas, app) = app(true).await;
        let _ = app
            .clone()
            .oneshot(poisoned(
                "POST",
                &format!("/mcp?code={SENTINEL}-Q"),
                false,
                &message_body(),
            ))
            .await
            .unwrap();
        let text = cap.text();
        assert_eq!(diag_events(&text), Vec::<Value>::new(), "{text}");
        let refusal: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("MATRIX_MCP_HTTP_DIAG ignored"))
            .collect();
        assert_eq!(refusal.len(), 1, "{text}");
        assert!(!has_sentinel(refusal[0]), "{}", refusal[0]);
    }

    #[tokio::test]
    async fn production_filter_never_enables_tower_http_debug() {
        // The deployed RUST_LOG must leave tower_http's request span off.
        let (cap, _g) = capture("matrix_mcp=info,matrix_sdk=info,info").await;
        let (_mas, app) = app(true).await;
        let _ = app
            .clone()
            .oneshot(poisoned(
                "POST",
                &format!("/mcp?code={SENTINEL}-Q"),
                false,
                &message_body(),
            ))
            .await
            .unwrap();
        assert!(!http_diag::tower_http_debug_on());
        let text = cap.text();
        assert!(!text.contains("tower_http"), "{text}");
        assert!(!text.contains("\"uri\""), "{text}");
        assert!(!has_sentinel(&text), "{text}");
        let events = diag_events(&text);
        assert_eq!(events.len(), 1, "{text}");
        assert!(events[0].get("span").is_none(), "{}", events[0]);
        assert!(events[0].get("spans").is_none(), "{}", events[0]);
    }

    const SPAN_CHILD_ENV: &str = "MATRIX_MCP_TEST_SPAN_CHILD_FILTER";
    const SPAN_FILTERS: &[&str] = &[
        "matrix_mcp=info,[request]=debug",
        "matrix_mcp=info,tower_http[request]=debug",
        "matrix_mcp=info,[{method=POST}]=debug",
        "matrix_mcp=info,[{method=POST}]=info",
        "matrix_mcp=info,matrix_sdk=debug,[request]=info",
        "matrix_mcp=info,matrix_sdk=debug,[request]=debug",
    ];

    /// Span-name and field-value directives can enable `TraceLayer`'s
    /// request span (method and raw path) without the startup probe seeing
    /// it. The
    /// per-request guard must then write no diagnostic event at all.
    ///
    /// Whether such a span is enabled depends on tracing's per-call-site
    /// interest cache, which parallel test subscribers disturb. So each
    /// filter runs in a child copy of this test binary that installs one
    /// global subscriber before building the router, exactly as
    /// `init_tracing` does in production, and runs nothing else.
    #[test]
    fn span_directives_suppress_diag_events_in_an_isolated_process() {
        let exe = std::env::current_exe().unwrap();
        for filter in SPAN_FILTERS {
            let out = std::process::Command::new(&exe)
                .args([
                    "--ignored",
                    "--exact",
                    "http_diag_tests::span_directive_child",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .env(SPAN_CHILD_ENV, filter)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                out.status.success() && stdout.contains("1 passed"),
                "{filter}: child failed\n--- stdout\n{stdout}\n--- stderr\n{stderr}"
            );
        }
    }

    /// The child half of the test above. Ignored in normal runs; does
    /// nothing unless the parent set the filter variable.
    #[test]
    #[ignore = "run by span_directives_suppress_diag_events_in_an_isolated_process"]
    fn span_directive_child() {
        let Ok(filter) = std::env::var(SPAN_CHILD_ENV) else {
            return;
        };
        let cap = Capture::default();
        tracing_subscriber::registry()
            .with(EnvFilter::new(&filter))
            .with(fmt::layer().json().with_writer(cap.clone()))
            .init();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Built after the global subscriber, as in production.
            let (_mas, app) = app(true).await;
            for body in [message_body(), init_body()] {
                let r = poisoned("POST", &format!("/mcp?code={SENTINEL}-Q"), false, &body);
                let _ = app.clone().oneshot(r).await.unwrap();
            }
        });
        drop(rt);
        let text = cap.text();
        // The probe cannot see these directives, so the layer was installed:
        // the per-request guard is what holds.
        assert!(
            text.contains("sanitized HTTP diagnostics enabled"),
            "{filter}: layer not installed:\n{text}"
        );
        // Both requests ran with the request span on: each one's auth audit
        // line carries the span's `path`.
        let audit_in_span = text
            .lines()
            .filter(|l| {
                l.contains("\"target\":\"matrix_mcp::audit\"")
                    && l.contains("\"name\":\"request\"")
                    && l.contains("\"path\":\"/mcp\"")
            })
            .count();
        assert!(
            audit_in_span >= 2,
            "{filter}: request span not on for both:\n{text}"
        );
        assert_eq!(diag_events(&text), Vec::<Value>::new(), "{filter}:\n{text}");
        for line in text.lines().filter(|l| has_sentinel(l)) {
            let v: Value = serde_json::from_str(line).unwrap();
            assert_ne!(v["target"], "matrix_mcp::http_diag", "{filter}: {line}");
        }
    }

    /// In-process counterpart that holds under any interest-cache state: if
    /// the request span was on, no diagnostic event; if it was off, the
    /// event carries no span and no sentinel.
    #[tokio::test]
    async fn span_directive_outcomes_are_always_safe() {
        for filter in SPAN_FILTERS {
            for body in [message_body(), init_body()] {
                let (cap, _g) = capture(filter).await;
                let (_mas, app) = app(true).await;
                let r = poisoned("POST", &format!("/mcp?code={SENTINEL}-Q"), false, &body);
                let _ = app.clone().oneshot(r).await.unwrap();
                let text = cap.text();
                assert!(
                    !text.contains("MATRIX_MCP_HTTP_DIAG ignored"),
                    "{filter}:\n{text}"
                );
                let span_on = text
                    .lines()
                    .any(|l| l.contains("\"name\":\"request\"") && l.contains("\"path\":\"/mcp\""));
                let events = diag_events(&text);
                if span_on {
                    assert_eq!(events, Vec::<Value>::new(), "{filter}:\n{text}");
                }
                for e in &events {
                    assert!(e.get("span").is_none(), "{filter}: {e}");
                    assert!(e.get("spans").is_none(), "{filter}: {e}");
                    assert!(!has_sentinel(&e.to_string()), "{filter}: {e}");
                }
                for line in text.lines().filter(|l| has_sentinel(l)) {
                    let v: Value = serde_json::from_str(line).unwrap();
                    assert_ne!(v["target"], "matrix_mcp::http_diag", "{filter}: {line}");
                }
            }
        }
    }
}
