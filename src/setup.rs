//! Browser-based setup flow for importing Matrix Secret Storage
//! cross-signing keys.
//!
//! Rationale: when matrix-mcp's OAuth token isn't device-bound or
//! cross-signing isn't set up for the matrix-mcp device, the user
//! needs to provide their Matrix Secret Storage recovery key once.
//! Asking for it through claude.ai's chat would leave it in the
//! user's chat history forever. This flow takes it via a one-off
//! HTTPS form instead.
//!
//! ## Flow
//!
//! ```text
//!  GET /setup
//!      ↓
//!  GET /setup/login           — set state + PKCE verifier cookie
//!      ↓
//!  302 to MAS /authorize       — authorization_code grant with PKCE
//!      ↓
//!  (MAS auto-approves; user already signed in at the configured MAS)
//!      ↓
//!  GET /setup/callback?code=…&state=…
//!      ↓
//!  exchange code → token; introspect → stable MAS subject + mxid
//!      ↓
//!  store (MAS subject, mxid) in sessions, set session_id cookie
//!      ↓
//!  302 /setup/form             — password-type input
//!      ↓
//!  POST /setup/recover         — calls recovery().recover(&key)
//!      ↓
//!  success page
//! ```
//!
//! ## State
//!
//! - **Login cookie**: the OAuth state and the PKCE verifier. The callback
//!   accepts only the state in this cookie, so a sign-in finishes in the
//!   browser that started it.
//! - **Setup session** (`sessions`, in memory): `session_id → (MAS subject,
//!   mxid, csrf_token, created_at)`. 30-minute TTL.
//!   Held only long enough to render the form and process one POST. The
//!   `session_id` is a random 48-char value carried in a
//!   `__Secure-`-prefixed cookie scoped to `Path=/setup`.
//!
//! ## Why we don't reuse the MCP introspection cache
//!
//! The matrix-sdk `Client` expects the bearer token presented for
//! introspection to be a "Matrix-side" token. The token issued by
//! the /setup OAuth dance is the same shape (it's the same MAS), but
//! we keep the setup session and the MCP request entirely separate
//! so a logged-in /setup browser tab can't be replayed against /mcp
//! and vice-versa.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use axum::Form;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use base64::Engine;
use rand::distributions::Alphanumeric;
use rand::{Rng, thread_rng};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::RwLock;
use tokio::time::timeout;
use tracing::{Instrument as _, debug, info_span, warn};

use crate::audit::{self, SetupExtras, outcome};
use crate::config::Config;
use crate::mas::MasIntrospectionClient;
use crate::matrix_client::MatrixClientCache;

/// Name of the setup-session cookie. [`LOGIN_COOKIE`] follows the same rules.
///
/// We use `__Secure-` (not `__Host-`) so we can restrict the path to
/// `/setup`. The `__Host-` prefix would also work here but browser spec
/// requires `Path=/` on `__Host-` cookies — setting `Path=/setup` would
/// cause the browser to silently reject the cookie entirely. `__Secure-`
/// gives us Secure-only without the path restriction, and we don't set a
/// Domain attribute, so the scope remains tight.
const SESSION_COOKIE: &str = "__Secure-matrix_mcp_setup";
/// Holds `{state}.{verifier}` between `/setup/login` and `/setup/callback`.
const LOGIN_COOKIE: &str = "__Secure-matrix_mcp_setup_login";
const SESSION_TTL: Duration = Duration::from_mins(30);
/// Maximum number of setup sessions retained at once. Sessions are created on
/// the OAuth callback (after a successful MAS authentication), so this cap is
/// reachable only by authenticated users; 64 is ample for any real workload.
const SESSIONS_MAX_PENDING: usize = 64;
/// Maximum number of encrypted rooms for which key-backup downloads are
/// attempted after a successful recovery. Caps background network + store work
/// for users with a very large room list.
const KEY_BACKUP_MAX_ROOMS: usize = 200;
/// Per-room timeout for key-backup download so a single slow room cannot stall
/// the whole backfill task.
const KEY_BACKUP_ROOM_TIMEOUT: Duration = Duration::from_secs(15);

/// How long `/setup` waits for the homeserver's word on the cached token.
const BEARER_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Shared state for the /setup handlers. Cheap to clone — Arc inside.
#[derive(Clone)]
pub struct SetupState {
    pub config: Config,
    pub mas: MasIntrospectionClient,
    pub clients: MatrixClientCache,
    pub sessions: Arc<RwLock<HashMap<String, SetupSession>>>,
    /// Shared key-backup-pull gate. Threaded through here so two
    /// concurrent `/setup/recover` invocations can't double-pull the
    /// same room and a global concurrency limit applies across both
    /// /setup and the MCP `request_room_keys` tool.
    pub key_backup_gate: crate::key_backup_gate::KeyBackupGate,
}

#[derive(Clone)]
pub struct SetupSession {
    /// Stable MAS subject from the introspection. `/setup` only ever acts on
    /// a cached client built from a grant with this same subject
    /// (`cached_devices` / `get_if_cached` filter on it), so a sign-in cannot
    /// reach another MAS user's client for a reused localpart.
    pub mas_subject: String,
    pub mxid: String,
    pub created_at: Instant,
    /// 32-char random alphanumeric CSRF token, bound to this session.
    /// Generated at callback time, injected into the form as a hidden
    /// input, and verified in constant time before processing the POST.
    pub csrf_token: String,
}

impl SetupState {
    pub fn new(
        config: Config,
        mas: MasIntrospectionClient,
        clients: MatrixClientCache,
        key_backup_gate: crate::key_backup_gate::KeyBackupGate,
    ) -> Self {
        Self {
            config,
            mas,
            clients,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            key_backup_gate,
        }
    }
}

// ---------- handlers ----------

#[allow(clippy::unused_async)]
pub async fn index(State(state): State<SetupState>) -> impl IntoResponse {
    // Show the actual MAS authority so fork users see their own host
    // in the "you'll be redirected to …" copy. Falls back to a
    // placeholder if the configured URL has no parseable authority.
    let mas_host = parse_authority(&state.config.authorization_server)
        .unwrap_or_else(|| "your homeserver".to_owned());
    let safe_host = html_escape(&mas_host);
    Html(landing_html(&safe_host))
}

#[allow(clippy::unused_async)]
pub async fn login(State(state): State<SetupState>, jar: CookieJar) -> Response {
    let span = info_span!(
        "setup.step",
        step = "login",
        outcome = tracing::field::Empty
    );
    let Some(creds) = state.config.introspection.as_ref() else {
        return error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "matrix-mcp has no introspection credentials configured; /setup is unavailable.",
        );
    };

    let verifier = random_alnum(64);
    let challenge_bytes = Sha256::digest(verifier.as_bytes());
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge_bytes);
    let state_token = random_alnum(32);

    let redirect_uri = format!("{}/setup/callback", state.config.resource_url);
    // MAS quirk: every OAuth endpoint is under `/oauth2/*` EXCEPT
    // `/authorize`, which sits at the issuer root. Confirmed against
    // the live discovery document — authorization_endpoint is the
    // odd one out. TODO(setup): fetch
    // /.well-known/openid-configuration once at startup and cache
    // the endpoint URLs from `authorization_endpoint` /
    // `token_endpoint` so a future MAS path tweak doesn't 404 us
    // again.
    // MUST request the device scope alongside the Matrix C-S API scope.
    // Per MSC3861, every MAS access token is bound to exactly one Matrix
    // device, decided at /authorize time via the
    // `urn:matrix:org.matrix.msc2967.client:device:<id>` scope. Without it,
    // /setup intentionally does NOT request a device scope. claude.ai's
    // MCP connector is the device-binding session: it requests
    // `urn:matrix:org.matrix.msc2967.client:device:MATRIXMCPCONNECTOR`,
    // its tool calls register the device's ed25519 keys with Synapse, and
    // /setup re-uses claude.ai's already-built matrix-sdk client (keyed by
    // mxid in `MatrixClientCache`). The recovery key import in `recover()`
    // therefore signs the device that claude.ai's session put on file —
    // which is the device claude.ai's `verify_status` checks.
    //
    // If /setup *also* requested `device:MATRIXMCPCONNECTOR`, MAS would
    // issue a second OAuth session bound to the same Matrix device, and
    // the two sessions' /keys/upload calls would fight over Synapse's
    // device record (whoever uploads last wins; recover()'s signature
    // ends up referencing whichever ed25519 was current at signing time,
    // which may not be the one Synapse keeps).
    //
    // Pre-condition for /setup to succeed: claude.ai's connector must
    // already have completed its OAuth + first tool call (so the
    // matrix-sdk client is cached). /setup will surface a clear error
    // otherwise.
    let authorize_url = format!(
        "{auth}/authorize?response_type=code&client_id={client_id}&redirect_uri={redirect_uri}\
         &code_challenge={challenge}&code_challenge_method=S256&state={state_tok}\
         &scope=openid+urn%3Amatrix%3Aorg.matrix.msc2967.client%3Aapi%3A%2A",
        auth = state.config.authorization_server_base(),
        client_id = url_encode(&creds.client_id),
        redirect_uri = url_encode(&redirect_uri),
        challenge = url_encode(&challenge),
        state_tok = url_encode(&state_token),
    );

    span.record("outcome", "ok");
    let cookie = setup_cookie(LOGIN_COOKIE, format!("{state_token}.{verifier}"));
    (jar.add(cookie), Redirect::temporary(&authorize_url)).into_response()
}

#[derive(Deserialize)]
pub struct CallbackParams {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    /// RFC 9207 `iss`, when the authorization server sends one.
    pub iss: Option<String>,
}

/// RFC 9207 §2.4: an authorization response that names an issuer must name
/// the one we sent the user to, compared byte for byte (the configured
/// `MATRIX_MCP_AUTHORIZATION_SERVER`, the same identifier the protected
/// resource metadata publishes). A response without `iss` is accepted: MAS
/// does not advertise `authorization_response_iss_parameter_supported`, so
/// requiring it would refuse every sign-in.
fn issuer_matches(configured: &str, iss: Option<&str>) -> bool {
    iss.is_none_or(|iss| iss == configured)
}

/// The refusal for [`issuer_matches`] failing: a fixed WARN and a fixed
/// page, neither naming the issuer the response claimed.
fn issuer_mismatch_page() -> Response {
    warn!(
        status = 400,
        method = "GET",
        path = "/setup/callback",
        reason = "issuer_mismatch",
        "setup callback rejected"
    );
    error_page(
        StatusCode::BAD_REQUEST,
        "The sign-in response came from an unexpected authorization server. \
         Start over from /setup.",
    )
}

pub async fn callback(
    State(state): State<SetupState>,
    Query(params): Query<CallbackParams>,
    jar: CookieJar,
) -> Response {
    // No identity on the span: an exporter (OTLP) ships span fields, and
    // the audit event below already records who completed the step.
    let span = info_span!(
        "setup.step",
        step = "callback",
        outcome = tracing::field::Empty
    );
    // Before anything else, error responses included (RFC 9207 §2.4), and
    // before the login cookie is cleared, so a mix-up does not burn it.
    if !issuer_matches(&state.config.authorization_server, params.iss.as_deref()) {
        span.record("outcome", "error");
        return issuer_mismatch_page();
    }
    if let Some(err) = &params.error {
        let desc = params.error_description.as_deref().unwrap_or("");
        return error_page(
            StatusCode::BAD_REQUEST,
            &format!("MAS returned an OAuth error: {err} — {desc}"),
        );
    }
    let Some(code) = params.code else {
        return error_page(StatusCode::BAD_REQUEST, "Missing `code` in callback.");
    };
    let Some(state_token) = params.state else {
        return error_page(StatusCode::BAD_REQUEST, "Missing `state` in callback.");
    };

    let verifier = jar
        .get(LOGIN_COOKIE)
        .and_then(|cookie| cookie.value().split_once('.'))
        .filter(|(expected, _)| bool::from(expected.as_bytes().ct_eq(state_token.as_bytes())))
        .map(|(_, verifier)| verifier.to_owned());
    let Some(verifier) = verifier else {
        return error_page(
            StatusCode::BAD_REQUEST,
            "Unknown or expired state — start over from /setup.",
        );
    };
    let jar = jar.remove(setup_cookie(LOGIN_COOKIE, String::new()));

    match exchange_and_introspect(&state, &code, &verifier).await {
        Ok(identity) => {
            let mxid = identity.mxid.clone();
            let session_id = random_alnum(48);
            let csrf_token = random_alnum(32);
            {
                let mut guard = state.sessions.write().await;
                if !insert_pending_session(
                    &mut guard,
                    session_id.clone(),
                    SetupSession {
                        mas_subject: identity.mas_subject,
                        mxid: mxid.clone(),
                        created_at: Instant::now(),
                        csrf_token: csrf_token.clone(),
                    },
                ) {
                    warn!(
                        status = 429,
                        method = "GET",
                        path = "/setup/callback",
                        reason = "setup_session_map_full",
                        pending_sessions = guard.len(),
                        max_pending_sessions = SESSIONS_MAX_PENDING,
                        "rejecting setup callback because session map is full"
                    );
                    return error_page(
                        StatusCode::TOO_MANY_REQUESTS,
                        "Too many active setup sessions. Wait 30 minutes and try again.",
                    );
                }
            }
            let cookie = setup_cookie(SESSION_COOKIE, session_id);
            debug!("setup session created");
            span.record("outcome", "ok");
            audit::setup_event(
                "setup_callback",
                Some(&mxid),
                outcome::OK,
                SetupExtras::default(),
            );
            (jar.add(cookie), Redirect::to("/setup/form")).into_response()
        }
        Err(e) => {
            warn!(error = %e, "setup token exchange failed");
            span.record("outcome", "error");
            audit::setup_event(
                "setup_callback",
                None,
                outcome::ERROR,
                SetupExtras {
                    error_class: Some("token_exchange"),
                    ..SetupExtras::default()
                },
            );
            let page = error_page(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("Failed to complete sign-in: {e:#}"),
            );
            (jar, page).into_response()
        }
    }
}

/// Which device `/setup` should act on, as asked for in the query string.
#[derive(Deserialize, Default)]
pub struct DeviceQuery {
    #[serde(default)]
    pub device: Option<String>,
}

/// Why `/setup` could not pick a device's client.
#[derive(Debug, PartialEq, Eq)]
pub enum SetupDevice {
    /// No device of this account has a cached client.
    NoneCached,
    /// The requested device has no cached client.
    NotCached(String),
    /// Several devices do, and none was named.
    Ambiguous(Vec<String>),
}

/// Pick the device `/setup` operates on.
///
/// `/setup`'s own token is deliberately unbound, so it has no device and must
/// borrow a cached client. With one device per account that choice is
/// implicit; with several, guessing would import the keys into — and sign —
/// whichever device happened to be first, so an ambiguous choice is refused
/// and the operator is asked to name one.
pub fn choose_setup_device(
    cached: &[String],
    requested: Option<&str>,
) -> std::result::Result<String, SetupDevice> {
    match requested.map(str::trim).filter(|d| !d.is_empty()) {
        Some(device) if cached.iter().any(|c| c == device) => Ok(device.to_owned()),
        Some(device) => Err(SetupDevice::NotCached(device.to_owned())),
        None => match cached {
            [] => Err(SetupDevice::NoneCached),
            [only] => Ok(only.clone()),
            many => Err(SetupDevice::Ambiguous(many.to_vec())),
        },
    }
}

/// The page asking which device to set up, when more than one is connected.
fn choose_device_page(mxid: &str, devices: &[String]) -> Response {
    use std::fmt::Write as _;
    let items = devices.iter().fold(String::new(), |mut out, d| {
        let safe = html_escape(d);
        let _ = write!(
            out,
            r#"<li><a class="btn" href="/setup/form?device={safe}">{safe}</a></li>"#
        );
        out
    });
    let body = format!(
        r"<h1>Which device?</h1>
<p>Several devices of <code>{}</code> are connected to this server. Recovery
imports the cross-signing keys into, and signs, exactly one of them. Pick the
one you mean:</p>
<ul>{items}</ul>",
        html_escape(mxid)
    );
    (
        StatusCode::CONFLICT,
        Html(page("matrix-mcp — choose device", &body)),
    )
        .into_response()
}

pub async fn form(
    State(state): State<SetupState>,
    jar: CookieJar,
    Query(query): Query<DeviceQuery>,
) -> Response {
    let Some(session) = current_session(&state, &jar).await else {
        return Redirect::to("/setup").into_response();
    };
    let devices = state
        .clients
        .cached_devices(&session.mxid, &session.mas_subject)
        .await;
    // Refuse **before** the key form rather than after the paste. Finding out
    // that the session is dead while the key is still in the clipboard is the
    // difference between a fix and a better error message.
    let device = match choose_setup_device(&devices, query.device.as_deref()) {
        Ok(device) => device,
        Err(SetupDevice::Ambiguous(many)) => return choose_device_page(&session.mxid, &many),
        Err(SetupDevice::NotCached(_) | SetupDevice::NoneCached) => {
            return error_page(StatusCode::PRECONDITION_REQUIRED, NO_CLIENT);
        }
    };
    let key = crate::matrix_client::ClientKey {
        mxid: session.mxid.clone(),
        device_id: device,
    };
    let Some(client) = state
        .clients
        .get_if_cached(&key, &session.mas_subject)
        .await
    else {
        return error_page(StatusCode::PRECONDITION_REQUIRED, NO_CLIENT);
    };
    if let Some((status, message, _)) = bearer_refusal(probe_bearer(&client).await) {
        return error_page(status, message);
    }
    Html(form_html(
        &session.mxid,
        &session.csrf_token,
        &key.device_id,
    ))
    .into_response()
}

#[derive(Deserialize)]
pub struct RecoverForm {
    pub recovery_key: String,
    /// CSRF token injected into the form as a hidden input by `form()`.
    pub csrf_token: String,
    /// The device chosen on the form page; empty when there was only one.
    #[serde(default)]
    pub device: Option<String>,
}

// 100+ lines because the recover handler is intrinsically multi-step
// (auth → key import → audit → spawn back-fill task → cookie invalidate
// → success page). Splitting just to satisfy clippy would make the
// flow harder to follow. The handler stays inline.
#[allow(clippy::too_many_lines)]
pub async fn recover(
    State(state): State<SetupState>,
    jar: CookieJar,
    Form(form): Form<RecoverForm>,
) -> Response {
    let Some(session) = current_session(&state, &jar).await else {
        return Redirect::to("/setup").into_response();
    };

    let span = info_span!(
        "setup.step",
        step = "recover",
        outcome = tracing::field::Empty,
    );

    // CSRF check: compare the submitted token against the session-bound
    // token in constant time to avoid timing side-channels.
    let token_matches = session
        .csrf_token
        .as_bytes()
        .ct_eq(form.csrf_token.as_bytes())
        .unwrap_u8()
        == 1;
    if !token_matches {
        warn!("setup_recover: CSRF token mismatch");
        span.record("outcome", "denied");
        audit::setup_event(
            "setup_recover",
            Some(&session.mxid),
            outcome::DENIED,
            SetupExtras {
                error_class: Some("csrf"),
                ..SetupExtras::default()
            },
        );
        return error_page(
            StatusCode::FORBIDDEN,
            "Invalid or missing CSRF token. Please go back and try again.",
        );
    }

    let key = form.recovery_key.trim().to_owned();
    if key.is_empty() {
        span.record("outcome", "error");
        return error_page(
            StatusCode::BAD_REQUEST,
            "Recovery key was empty. Paste it from your password manager and try again.",
        );
    }

    // Pre-condition: claude.ai's MCP connector must have already built
    // the matrix-sdk client for this user via a real tool call (e.g.
    // list_joined_rooms). /setup itself does an OAuth flow without a
    // `device:...` scope, so its access token is unbound; if /setup
    // built the matrix-sdk client first, the SDK would attempt
    // /keys/upload with that unbound token, Synapse would reject the
    // call with 400 "must pass device_id when authenticating", and
    // recover()'s self-signature would reference ed25519 keys that
    // never landed on the homeserver — producing a cryptographically
    // valid local signature attached to a device that doesn't exist
    // server-side. The trap is invisible (the /setup UI says
    // "Unlocked", `verify_status` reports cross_signed=false, and the
    // signature appears on Synapse pointing at the wrong device pubkey).
    //
    // What guards against it:
    //   1. `/setup` only ever acts on a client the connector built from a
    //      device-bound token (`cached_devices` below, filtered to this
    //      MAS subject). If there is none, the user is sent to run a
    //      Matrix tool from claude.ai first. This also catches
    //      `/setup/recover` arriving before any tool call.
    //   2. `MatrixClientCache::for_user` checks via `/keys/query`, once
    //      per cached client, that Synapse holds the device's keys. It
    //      **does not wipe or rebuild** the store when they are missing:
    //      automatic wipes are disabled, because the store may hold
    //      history and a wipe mints a second keypair for a device id
    //      Synapse already knows. It logs a warning, counts
    //      `matrix_mcp_client_cache_self_heal_total{reason="wipe_disabled"}`,
    //      and leaves repair to an operator. So a cached client is **not**
    //      proof that its keys are on the homeserver, and `/setup` does
    //      not re-check before importing.
    let devices = state
        .clients
        .cached_devices(&session.mxid, &session.mas_subject)
        .await;
    let chosen = choose_setup_device(&devices, form.device.as_deref());
    if let Err(SetupDevice::Ambiguous(many)) = &chosen {
        span.record("outcome", "precondition");
        return choose_device_page(&session.mxid, many);
    }
    if chosen.is_err() {
        span.record("outcome", "precondition");
        return error_page(StatusCode::PRECONDITION_REQUIRED, NO_CLIENT);
    }

    // Use the cached client, which holds claude.ai's device-bound bearer; the
    // import needs a device-scoped session. `for_user` with `/setup`'s own
    // unbound token would replace that client.
    //
    // The `else` branch is reached only when the client was removed after the
    // check above.
    let client_key = crate::matrix_client::ClientKey {
        mxid: session.mxid.clone(),
        device_id: chosen.unwrap_or_default(),
    };
    let Some(client) = state
        .clients
        .get_if_cached(&client_key, &session.mas_subject)
        .await
    else {
        return error_page(StatusCode::PRECONDITION_REQUIRED, NO_CLIENT);
    };

    // The form is gated on this too, so reaching it here means the session died
    // in between.
    if let Some((status, message, reason)) = bearer_refusal(probe_bearer(&client).await) {
        span.record("outcome", reason);
        audit::setup_event(
            "setup_recover",
            Some(&session.mxid),
            outcome::ERROR,
            SetupExtras {
                error_class: Some(reason),
                ..SetupExtras::default()
            },
        );
        return error_page(status, message);
    }

    match client.encryption().recovery().recover(&key).await {
        Ok(()) => {
            span.record("outcome", "ok");
            audit::setup_event(
                "setup_recover",
                Some(&session.mxid),
                outcome::OK,
                SetupExtras::default(),
            );
            // matrix-sdk's `recovery().recover()` already signs this
            // device via `/keys/signatures/upload` as part of its
            // import flow — see the SDK log line "Successfully signed
            // our own device, the device is now verified". An earlier
            // version of this code also called
            // `bootstrap_cross_signing(None)` here, but that uploads
            // *new* cross-signing public keys via the UIAA-protected
            // `/keys/device_signing/upload` endpoint, which 401s when
            // private keys are already imported. The redundant call
            // was harmless (recover already signed) but noisy. Removed.
            //
            // Force a /keys/query so the local user-identity cache
            // reflects the freshly-uploaded signature for the next
            // verify_status call.
            if let Some(me) = client.user_id() {
                let _ = client.encryption().request_user_identity(me).await;
            }

            // Pull historical megolm sessions from server-side key
            // backup so /messages on E2EE rooms can decrypt history.
            // matrix-sdk does NOT auto-fetch from backup; we have to
            // ask per room. Done in a spawned task so the user gets
            // the success page immediately — back-fill happens in the
            // background.
            //
            // Bounded to KEY_BACKUP_MAX_ROOMS rooms with a per-room
            // timeout of KEY_BACKUP_ROOM_TIMEOUT to cap background
            // network and store work even for users with a very large
            // room list.
            let mxid_for_log = session.mxid.clone();
            // KeyBackupGate cooldown key must be the SAME identifier
            // every code path uses for the same physical user. MCP
            // (request_room_keys + auto-pull) keys by MAS subject; we
            // do the same here so a /setup/recover pull and an MCP
            // pull for the same user share cooldown state.
            let caller_sub = session.mas_subject.clone();
            let client_for_download = client.clone();
            let key_backup_gate = state.key_backup_gate.clone();
            let download_span = info_span!(
                "setup.step",
                step = "key_backup_download",
                outcome = tracing::field::Empty,
            );
            let download_span_for_record = download_span.clone();
            tokio::spawn(
                async move {
                    let all_rooms = client_for_download.joined_rooms();
                    let encrypted_rooms: Vec<_> = all_rooms
                        .iter()
                        .filter(|r| r.encryption_state().is_encrypted())
                        .collect();

                    let total_encrypted = encrypted_rooms.len();
                    if total_encrypted > KEY_BACKUP_MAX_ROOMS {
                        warn!(
                            total_encrypted_rooms = total_encrypted,
                            cap = KEY_BACKUP_MAX_ROOMS,
                            "capped key-backup download to {KEY_BACKUP_MAX_ROOMS} rooms; \
                             user has {total_encrypted} encrypted rooms"
                        );
                    }

                    let mut total = 0usize;
                    let mut succeeded = 0usize;
                    let mut failed = 0usize;
                    for room in encrypted_rooms.iter().take(KEY_BACKUP_MAX_ROOMS) {
                        total += 1;
                        let room_id = room.room_id().to_owned();
                        // Goes through the shared KeyBackupGate so a
                        // second concurrent /setup/recover invocation
                        // can't double-pull the same room and our
                        // global concurrency cap also applies to the
                        // MCP `request_room_keys` tool. Caller key
                        // matches MCP's MAS-subject so the cooldown is
                        // consistent across /setup/recover and MCP
                        // paths for the same physical user.
                        let permit = match key_backup_gate.try_acquire(&caller_sub, &room_id) {
                            Ok(Some(p)) => p,
                            Ok(None) => {
                                debug!(
                                    %room_id,
                                    "skip: per-room cooldown active"
                                );
                                continue;
                            }
                            Err(busy) => {
                                debug!(
                                    %room_id,
                                    "skip: {busy}"
                                );
                                continue;
                            }
                        };
                        let result = timeout(KEY_BACKUP_ROOM_TIMEOUT, async {
                            client_for_download
                                .encryption()
                                .backups()
                                .download_room_keys_for_room(&room_id)
                                .await
                        })
                        .await;
                        match result {
                            Ok(Ok(())) => {
                                succeeded += 1;
                                permit.record_success();
                                debug!(%room_id, "backed-up keys downloaded");
                            }
                            Ok(Err(e)) => {
                                failed += 1;
                                warn!(
                                    %room_id,
                                    error = %e,
                                    "failed to download room keys from backup"
                                );
                            }
                            Err(_elapsed) => {
                                failed += 1;
                                warn!(
                                    %room_id,
                                    timeout_secs = KEY_BACKUP_ROOM_TIMEOUT.as_secs(),
                                    "timed out downloading room keys from backup"
                                );
                            }
                        }
                        drop(permit);
                    }
                    let dl_outcome = if failed == 0 {
                        outcome::OK
                    } else {
                        outcome::ERROR
                    };
                    download_span_for_record.record("outcome", dl_outcome);
                    tracing::info!(
                        total_encrypted_rooms = total,
                        succeeded,
                        failed,
                        "key-backup history download complete"
                    );
                    audit::setup_event(
                        "setup_history_download",
                        Some(&mxid_for_log),
                        dl_outcome,
                        SetupExtras {
                            rooms_total: Some(total),
                            rooms_succeeded: Some(succeeded),
                            rooms_failed: Some(failed),
                            error_class: None,
                        },
                    );
                }
                .instrument(download_span),
            );

            // Invalidate the session cookie so reload doesn't replay.
            {
                let mut sessions = state.sessions.write().await;
                if let Some(sid) = jar.get(SESSION_COOKIE).map(|c| c.value().to_owned()) {
                    sessions.remove(&sid);
                }
            }
            // Must match the Path set in build_session_cookie so the browser
            // actually removes the cookie (a mismatch means the Set-Cookie
            // deletion is for a different path-scoped cookie).
            let mut expired = Cookie::from(SESSION_COOKIE);
            expired.set_path("/setup");
            let cleared = jar.remove(expired);
            (cleared, Html(SUCCESS_HTML)).into_response()
        }
        Err(e) => {
            warn!(error = %e, "recovery import failed");
            span.record("outcome", "error");
            audit::setup_event(
                "setup_recover",
                Some(&session.mxid),
                outcome::ERROR,
                SetupExtras {
                    error_class: Some("recovery_import"),
                    ..SetupExtras::default()
                },
            );
            let (status, message) = recover_failure_page(&e.to_string());
            error_page(status, &message)
        }
    }
}

/// How a failed recovery import should be reported.
///
/// A dead access token must not be blamed on the recovery key: the key only
/// opens Secret Storage in this process and never reaches the homeserver, so
/// `M_UNKNOWN_TOKEN` cannot be caused by one.
///
/// Only one class is claimed with confidence. Everything else says so rather
/// than guessing, which is worth more than a plausible attribution: a wrong
/// guess sends someone to fix a thing that is not broken.
fn recover_failure_page(error: &str) -> (StatusCode, String) {
    if crate::mcp::is_auth_expiry_signature(error) {
        // The dead token is **not** this browser session's. `/setup/recover`
        // deliberately reuses the cached matrix-sdk client, which holds the
        // bearer from claude.ai's tool calls; see the comment above the
        // `get_if_cached` call for why it must not route its own token in.
        // So the thing that expired is that bearer, and the browser session
        // may still be perfectly valid, which is why re-signing-in here is
        // offered as the second step rather than the first.
        return (
            StatusCode::UNAUTHORIZED,
            format!(
                "The Matrix session this deployment holds has expired, so the keys could \
                 not be imported. This is not about the recovery key you pasted: matrix-mcp \
                 used it in memory only, did not store it and did not send it to the \
                 homeserver. \
                 Make one tool call from the client that mounts this server, which \
                 refreshes the session, then try again. If that does not help, sign in \
                 again from /setup. The server said: {error}"
            ),
        );
    }
    (
        StatusCode::BAD_REQUEST,
        format!(
            "Couldn't import the cross-signing keys, and this page cannot tell you why. \
             The server said: {error}. Two things it could be, and nothing here \
             distinguishes them: the recovery key may not match the one Element X showed \
             you when you first enabled cross-signing, or the import may have failed for \
             a reason that has nothing to do with the key. Check the key first because it \
             is the cheaper of the two, and if it is right, this is a defect worth \
             reporting with the message above."
        ),
    )
}

/// Shown when there is no client the keys could be imported into: no tool call
/// yet, a restart, or an expired session whose client was removed.
const NO_CLIENT: &str = "matrix-mcp has no active Matrix session for your account. In claude.ai, \
    run any matrix-mcp tool, for example by asking Claude to use `list_joined_rooms`, then come \
    back to /setup. (/setup imports your keys into the session that tool call opens. It cannot \
    open one itself.) If the tool call fails, go to claude.ai, Settings, Connectors, remove the \
    Matrix connector and add it again, then run the tool once more.";

/// Shown when the homeserver rejects the token of the cached client.
const CONNECTOR_BEARER_DEAD: &str = concat!(
    "matrix-mcp's Matrix session is no longer accepted by the homeserver, so there is ",
    "nothing here that could import your keys. This is not about the recovery key. ",
    "In claude.ai, run any matrix-mcp tool (asking Claude for list_joined_rooms is ",
    "enough) and come back here: that renews an expired session. If the tool call ",
    "fails, the session was revoked, typically by signing the matrix-mcp device out in ",
    "Element. Then go to Settings, Connectors, remove the Matrix connector and add it ",
    "again, and run the tool once more. ",
    "This server cannot mint or refresh the session on your behalf."
);

/// Shown when the homeserver gave no answer about the token.
const HOMESERVER_UNREACHABLE: &str = "The homeserver did not answer, so your keys cannot be \
    imported right now. Your session and your recovery key are not the problem. Try again in a \
    few minutes.";

/// What the homeserver says about the cached client's token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bearer {
    Live,
    /// Expired or revoked. Presence in the cache says nothing about that.
    Dead,
    /// No answer, or an error that is not about the token.
    Unknown,
}

fn classify_whoami_error(error: &str) -> Bearer {
    if crate::mcp::is_auth_expiry_signature(error) {
        Bearer::Dead
    } else {
        Bearer::Unknown
    }
}

/// The page and the audit reason that refuse an import, `None` for a live token.
const fn bearer_refusal(bearer: Bearer) -> Option<(StatusCode, &'static str, &'static str)> {
    match bearer {
        Bearer::Live => None,
        Bearer::Dead => Some((
            StatusCode::PRECONDITION_REQUIRED,
            CONNECTOR_BEARER_DEAD,
            "bearer_dead",
        )),
        Bearer::Unknown => Some((
            StatusCode::SERVICE_UNAVAILABLE,
            HOMESERVER_UNREACHABLE,
            "homeserver_unreachable",
        )),
    }
}

/// Whether the cached client's bearer is still accepted by the homeserver.
///
/// A cached client can hold a bearer that Synapse has already revoked, and then
/// the import fails with a 401. `whoami` is the cheapest call that tells.
///
/// **The server cannot repair this itself, and that is not an omission.**
/// Rebuilding the client needs a device-bound bearer, and the only thing that
/// issues one is claude.ai's own OAuth grant; `/setup`'s token is
/// unbound. A retry here cannot succeed.
async fn probe_bearer(client: &matrix_sdk::Client) -> Bearer {
    // The SDK retries an unreachable homeserver for longer than a browser waits.
    match timeout(BEARER_PROBE_TIMEOUT, client.whoami()).await {
        Err(_elapsed) => {
            warn!("setup: the homeserver did not answer in time");
            Bearer::Unknown
        }
        Ok(Ok(_)) => Bearer::Live,
        Ok(Err(e)) => {
            let bearer = classify_whoami_error(&e.to_string());
            warn!(error = %e, ?bearer, "setup: the cached client's bearer could not be used");
            bearer
        }
    }
}

// ---------- helpers ----------

async fn current_session(state: &SetupState, jar: &CookieJar) -> Option<SetupSession> {
    let cookie = jar.get(SESSION_COOKIE)?;
    let session_id = cookie.value().to_owned();
    let mut guard = state.sessions.write().await;
    prune_expired_sessions(&mut guard);
    guard.get(&session_id).cloned()
}

/// Insert a new pending session entry, enforcing the hard cap.
///
/// Returns `true` on success. If the map is at or above `SESSIONS_MAX_PENDING`,
/// expired entries are pruned first; if it's still full after pruning,
/// the insert is rejected and `false` is returned.
fn insert_pending_session(
    map: &mut HashMap<String, SetupSession>,
    session_id: String,
    session: SetupSession,
) -> bool {
    if map.len() >= SESSIONS_MAX_PENDING {
        prune_expired_sessions(map);
    }
    if map.len() >= SESSIONS_MAX_PENDING {
        return false;
    }
    map.insert(session_id, session);
    true
}

fn prune_expired_sessions(map: &mut HashMap<String, SetupSession>) {
    let now = Instant::now();
    map.retain(|_, v| now.duration_since(v.created_at) < SESSION_TTL);
}

async fn exchange_and_introspect(
    state: &SetupState,
    code: &str,
    verifier: &str,
) -> Result<crate::mas::AuthenticatedIdentity> {
    let creds = state
        .config
        .introspection
        .as_ref()
        .ok_or_else(|| anyhow!("introspection credentials missing on Config"))?;
    let redirect_uri = format!("{}/setup/callback", state.config.resource_url);
    let token_url = format!("{}/oauth2/token", state.config.authorization_server_base());

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(concat!("matrix-mcp/", env!("CARGO_PKG_VERSION")))
        .build()
        .context("build setup http client")?;

    let params = [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri.as_str()),
        ("client_id", creds.client_id.as_str()),
        ("code_verifier", verifier),
    ];
    let resp = http
        .post(&token_url)
        .basic_auth(&creds.client_id, Some(&creds.client_secret))
        .form(&params)
        .send()
        .await
        .context("POST /oauth2/token")?;
    let status = resp.status();
    let body = resp.text().await.context("read token body")?;
    if !status.is_success() {
        return Err(anyhow!("MAS /oauth2/token {status}: {body}"));
    }
    let parsed: TokenResponse =
        serde_json::from_str(&body).with_context(|| format!("parse token body: {body}"))?;

    // Introspect the freshly-issued token to get the stable MAS subject,
    // device id, and mxid. Reuses the existing MasIntrospectionClient so we
    // go through the same auth + username-parsing path as /mcp.
    state
        .mas
        .introspect(&parsed.access_token)
        .await
        .map_err(|e| anyhow!("introspect setup token: {e}"))?
        .ok_or_else(|| anyhow!("MAS rejected the freshly-issued setup token"))
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

fn setup_cookie(name: &'static str, value: String) -> Cookie<'static> {
    // No explicit max-age: the cookie expires when the browser closes.
    //
    // Path=/setup: restricts the cookie to the /setup subtree so it
    // is never sent to /mcp or any other endpoint. `__Secure-` prefix
    // (rather than `__Host-`) is intentional — `__Host-` would require
    // Path=/ by browser spec, silently dropping a Path=/setup cookie.
    let mut c = Cookie::new(name, value);
    c.set_path("/setup");
    c.set_http_only(true);
    c.set_secure(true);
    c.set_same_site(SameSite::Lax);
    c
}

fn random_alnum(len: usize) -> String {
    let mut rng = thread_rng();
    (0..len).map(|_| rng.sample(Alphanumeric) as char).collect()
}

fn url_encode(s: &str) -> String {
    use std::fmt::Write as _;
    const UNRESERVED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\
        abcdefghijklmnopqrstuvwxyz0123456789-_.~";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if UNRESERVED.contains(&b) {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

// ---------- HTML ----------
// Kept inline; the templates are short and dark-on-dark.

fn page(title: &str, body: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>{title}</title>
<style>
  body {{ background:#111; color:#eee; font:14px/1.5 system-ui,sans-serif; max-width: 38rem; margin: 4rem auto; padding: 0 1rem; }}
  h1 {{ font-size: 1.3rem; margin: 0 0 1rem; }}
  p {{ color: #bbb; }}
  code {{ background:#222; padding: 0 0.3em; border-radius: 3px; }}
  label {{ display: block; margin: 1rem 0 0.25rem; color:#bbb; }}
  input[type=password], input[type=text] {{
    width: 100%; padding: 0.6rem; background:#1a1a1a; color:#eee;
    border: 1px solid #333; border-radius: 4px; font-family: ui-monospace,monospace;
    box-sizing: border-box;
  }}
  button, a.btn {{
    display: inline-block; margin-top: 1.5rem; padding: 0.6rem 1.2rem;
    background:#3a6df0; color:white; border:0; border-radius: 4px;
    cursor: pointer; text-decoration: none; font: inherit;
  }}
  button:hover, a.btn:hover {{ background:#2a5dd0; }}
  .err {{ color: #f88; background:#2a1010; padding: 0.6rem 0.8rem; border-radius: 4px; }}
</style>
</head>
<body>
{body}
</body>
</html>
"#
    )
}

/// Best-effort `https://host:port/path` → `host[:port]` extraction.
/// Matches the same parser shape used in `main.rs::parse_host`.
fn parse_authority(url: &str) -> Option<String> {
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

/// Render the landing-page HTML with the actual MAS authority
/// substituted in. The whole template lives here as a function rather
/// than a const so fork operators see their own MAS host name in the
/// "you'll be redirected to …" copy.
fn landing_html(mas_host_escaped: &str) -> String {
    LANDING_HTML_TEMPLATE.replace("{{MAS_HOST}}", mas_host_escaped)
}

const LANDING_HTML_TEMPLATE: &str = r#"<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>matrix-mcp setup</title>
<style>
body { background:#111; color:#eee; font:14px/1.5 system-ui,sans-serif; max-width: 38rem; margin: 4rem auto; padding: 0 1rem; }
h1 { font-size: 1.3rem; margin: 0 0 1rem; }
p { color: #bbb; }
code { background:#222; padding: 0 0.3em; border-radius: 3px; }
a.btn { display:inline-block; margin-top:1.5rem; padding:0.6rem 1.2rem; background:#3a6df0; color:#fff; border-radius:4px; text-decoration:none; }
a.btn:hover { background:#2a5dd0; }
</style></head><body>
<h1>matrix-mcp — unlock E2EE</h1>
<p>Sign in once so matrix-mcp can import your cross-signing keys from
Matrix Secret Storage. You'll be redirected to <code>{{MAS_HOST}}</code>
to authenticate, then back here to paste your recovery key.</p>
<p>The recovery key is used once and not stored on this server. The
imported cross-signing private keys are encrypted at rest with a
per-user key derived from a server-wide secret.</p>
<a class="btn" href="/setup/login">Sign in</a>
</body></html>"#;

const SUCCESS_HTML: &str = r#"<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>matrix-mcp — unlocked</title>
<style>
body { background:#111; color:#eee; font:14px/1.5 system-ui,sans-serif; max-width: 38rem; margin: 4rem auto; padding: 0 1rem; }
h1 { font-size: 1.3rem; margin: 0 0 1rem; }
p { color: #bbb; }
code { background:#222; padding:0 0.3em; border-radius:3px; }
</style></head><body>
<h1>✓ Unlocked</h1>
<p>Cross-signing private keys imported. matrix-mcp will self-sign its
device on the next sync (≤30 s). Head back to claude.ai and call
<code>verify_status</code> — it should now report
<code>cross_signed: true</code>.</p>
<p>Historical message decryption: matrix-mcp is now downloading your
megolm session backup in the background — one request per encrypted
room, up to 200 rooms. For a busy account this can take a minute or
two. Re-running <code>read_recent_messages</code> on the same room a
minute later should show previously-undecryptable history as
<code>status: decrypted</code>.</p>
<p>You can close this tab.</p>
</body></html>"#;

fn form_html(mxid: &str, csrf_token: &str, device: &str) -> String {
    let mxid_safe = html_escape(mxid);
    let device_safe = html_escape(device);
    // csrf_token is random alphanumeric — no escaping needed, but use
    // html_escape defensively in case the alphabet ever widens.
    let csrf_safe = html_escape(csrf_token);
    page(
        "matrix-mcp — recovery key",
        &format!(
            r#"<h1>Paste your recovery key</h1>
<p>Signed in as <code>{mxid_safe}</code>. Paste the Matrix Secret
Storage recovery key (the 48-character <code>Esso&nbsp;…</code> string)
or the security passphrase you set up in Element X when you first
enabled cross-signing.</p>
<form method="POST" action="/setup/recover" autocomplete="off">
<input type="hidden" name="csrf_token" value="{csrf_safe}">
<input type="hidden" name="device" value="{device_safe}">
<label for="recovery_key">Recovery key</label>
<input type="password" id="recovery_key" name="recovery_key" required autofocus
       autocomplete="off" spellcheck="false" inputmode="text">
<button type="submit">Unlock E2EE</button>
</form>
<p style="margin-top:2rem;font-size:0.85rem;color:#888">The key is sent
once to matrix-mcp over HTTPS and never logged, never stored. Only the
derived cross-signing private keys are persisted, encrypted on disk.</p>"#
        ),
    )
}

fn error_page(status: StatusCode, msg: &str) -> Response {
    let escaped = html_escape(msg);
    let body = format!(
        r#"<h1>Something went wrong</h1>
<p class="err">{escaped}</p>
<a class="btn" href="/setup">Start over</a>"#
    );
    (status, Html(page("matrix-mcp — error", &body))).into_response()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    #[test]
    fn only_a_rejected_token_is_reported_as_a_dead_session() {
        assert_eq!(bearer_refusal(Bearer::Live), None);
        for (error, page) in [
            (
                "[401 / M_UNKNOWN_TOKEN] Token is not active",
                CONNECTOR_BEARER_DEAD,
            ),
            ("operation timed out", HOMESERVER_UNREACHABLE),
            ("502 Bad Gateway", HOMESERVER_UNREACHABLE),
        ] {
            let (_, message, _) = bearer_refusal(classify_whoami_error(error)).unwrap();
            assert_eq!(message, page, "{error}");
        }
    }

    #[test]
    fn a_dead_session_asks_for_a_tool_call_before_a_new_connector() {
        for m in [NO_CLIENT, CONNECTOR_BEARER_DEAD] {
            let tool = m.find("run any matrix-mcp tool").expect("no tool call");
            let readd = m.find("add it again").expect("no new connector");
            assert!(tool < readd, "{m}");
        }
        assert!(CONNECTOR_BEARER_DEAD.contains("not about the recovery key"));
        assert!(CONNECTOR_BEARER_DEAD.contains("cannot mint or refresh"));
        assert!(!HOMESERVER_UNREACHABLE.contains("onnector"));
    }

    /// A homeserver on which a client can be built and can sync.
    async fn homeserver() -> wiremock::MockServer {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let hs = MockServer::start().await;
        for (at, answer) in [
            ("versions", serde_json::json!({ "versions": ["v1.11"] })),
            ("v3/keys/query", serde_json::json!({ "device_keys": {} })),
            (
                "v3/keys/upload",
                serde_json::json!({ "one_time_key_counts": { "signed_curve25519": 50 } }),
            ),
            ("v3/sync", serde_json::json!({ "next_batch": "s1" })),
        ] {
            Mock::given(path(format!("/_matrix/client/{at}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_json(answer)
                        .set_delay(Duration::from_millis(50)),
                )
                .mount(&hs)
                .await;
        }
        hs
    }

    #[tokio::test]
    async fn the_key_form_is_shown_only_when_the_key_could_be_used() {
        use wiremock::matchers::path;
        use wiremock::{Mock, ResponseTemplate};

        let hs = homeserver().await;
        let root = tempfile::tempdir().unwrap();
        let clients = MatrixClientCache::new(
            hs.uri(),
            crate::config::StoreConfig {
                root: root.path().to_path_buf(),
                pepper: "a".repeat(64),
            },
        );
        let state = SetupState::new(
            Config::new(
                "https://mcp.example.org",
                "https://auth.example.org/",
                hs.uri(),
                "example.org",
                ([127, 0, 0, 1], 0).into(),
            )
            .unwrap(),
            MasIntrospectionClient::new(
                "https://auth.example.org",
                "https://mcp.example.org".to_owned(),
                "id".to_owned(),
                "secret".to_owned(),
                "example.org".to_owned(),
            )
            .unwrap(),
            clients.clone(),
            crate::key_backup_gate::KeyBackupGate::new(),
        );
        state.sessions.write().await.insert(
            "sid".to_owned(),
            SetupSession {
                mas_subject: "01JSUBJECT".to_owned(),
                mxid: "@a:example.org".to_owned(),
                csrf_token: "csrf".to_owned(),
                created_at: Instant::now(),
            },
        );
        let page = async || {
            let response = form(
                State(state.clone()),
                CookieJar::new().add(Cookie::new(SESSION_COOKIE, "sid")),
                Query(DeviceQuery::default()),
            )
            .await;
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
                .await
                .unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        };

        let (status, body) = page().await;
        assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
        assert!(!body.contains("recovery_key"), "{body}");

        clients
            .for_user(
                &crate::mas::AuthenticatedIdentity {
                    mas_subject: "01JSUBJECT".to_owned(),
                    mxid: "@a:example.org".to_owned(),
                    device_id: Some("DEVICE".to_owned()),
                    raw_scope: None,
                    exp: None,
                },
                "token",
            )
            .await
            .unwrap();
        for (answer, status, text) in [
            (
                ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({ "user_id": "@a:example.org", "device_id": "DEVICE" }),
                ),
                StatusCode::OK,
                "recovery_key",
            ),
            (
                ResponseTemplate::new(401).set_body_json(serde_json::json!({
                    "errcode": "M_UNKNOWN_TOKEN", "error": "Token is not active"
                })),
                StatusCode::PRECONDITION_REQUIRED,
                "no longer accepted",
            ),
            (
                ResponseTemplate::new(404),
                StatusCode::SERVICE_UNAVAILABLE,
                "did not answer",
            ),
        ] {
            let whoami = Mock::given(path("/_matrix/client/v3/account/whoami"))
                .respond_with(answer)
                .mount_as_scoped(&hs)
                .await;
            let (got, body) = page().await;
            assert_eq!(got, status, "{body}");
            assert!(body.contains(text), "{body}");
            drop(whoami);
        }
    }

    #[test]
    fn a_dead_token_is_not_reported_as_a_bad_recovery_key() {
        // The recovery key never reaches the homeserver, so it cannot cause
        // this error.
        let (status, msg) = recover_failure_page(
            "the server returned an error: [401 / M_UNKNOWN_TOKEN] Token is not active",
        );
        assert_eq!(status, StatusCode::UNAUTHORIZED, "still a 400 client error");
        assert!(
            !msg.to_ascii_lowercase().contains("double-check"),
            "it tells the user to re-enter a correct key: {msg}"
        );
        assert!(
            msg.contains("expired"),
            "it does not say the session expired: {msg}"
        );
        assert!(
            msg.contains("did not send it to the homeserver"),
            "it does not say why the key cannot be the cause: {msg}"
        );
        // The form posts the key to this server.
        assert!(!msg.contains("browser"), "{msg}");
    }

    #[test]
    fn the_lowercase_form_is_classified_too() {
        // Synapse and matrix-sdk render this string more than one way, and a
        // classifier that matches only the shouty form sends the same person
        // back to the same wrong instruction.
        for form in [
            "[401 / M_UNKNOWN_TOKEN] Token is not active",
            "m_unknown_token",
            "http 401: token is not active",
        ] {
            let (status, _) = recover_failure_page(form);
            assert_eq!(status, StatusCode::UNAUTHORIZED, "not classified: {form}");
        }
    }

    #[test]
    fn anything_unclassified_says_so_rather_than_blaming_the_last_input() {
        // The control, and the point of the change. An unrelated failure must
        // not be attributed to the key either, because a confident wrong
        // attribution sends someone to fix a thing that is not broken.
        let (status, msg) = recover_failure_page("secret storage: MAC check failed");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            msg.contains("cannot tell you why"),
            "it claims to know which of two causes it is: {msg}"
        );
        assert!(
            msg.contains("MAC check failed"),
            "the server's own words are dropped: {msg}"
        );
        // It may still suggest checking the key, as the cheaper of two, but
        // must not assert that the key is the cause.
        assert!(
            !msg.contains("Double-check the recovery key you pasted"),
            "the old blaming sentence survived: {msg}"
        );
    }

    use super::*;
    #[test]
    fn callback_issuer_must_match_byte_for_byte_when_present() {
        let configured = "https://auth.example.test/";
        assert!(issuer_matches(configured, None));
        assert!(issuer_matches(
            configured,
            Some("https://auth.example.test/")
        ));
        for other in [
            "https://auth.example.test",
            "https://AUTH.example.test/",
            "https://evil.example/",
            "",
        ] {
            assert!(!issuer_matches(configured, Some(other)), "{other:?}");
        }
    }

    #[test]
    fn setup_acts_on_the_only_device_or_the_named_one_and_never_guesses() {
        let one = vec!["AGENTA-MCP01".to_owned()];
        let two = vec!["AGENTA-MCP01".to_owned(), "AGENTB-MCP01".to_owned()];
        assert_eq!(
            choose_setup_device(&one, None),
            Ok("AGENTA-MCP01".to_owned())
        );
        assert_eq!(
            choose_setup_device(&one, Some("")),
            Ok("AGENTA-MCP01".to_owned()),
            "the empty hidden field from a single-device form"
        );
        assert_eq!(
            choose_setup_device(&two, None),
            Err(SetupDevice::Ambiguous(two.clone())),
            "two devices and no choice must ask, not pick the first"
        );
        assert_eq!(
            choose_setup_device(&two, Some("AGENTB-MCP01")),
            Ok("AGENTB-MCP01".to_owned())
        );
        assert_eq!(
            choose_setup_device(&two, Some("MATRIXMCP-DLX8SKHK")),
            Err(SetupDevice::NotCached("MATRIXMCP-DLX8SKHK".to_owned()))
        );
        assert_eq!(choose_setup_device(&[], None), Err(SetupDevice::NoneCached));
    }

    #[test]
    fn the_recover_form_carries_the_chosen_device() {
        let html = form_html("@a:example.org", "csrf", "AGENTB-MCP01");
        assert!(html.contains(r#"name="device" value="AGENTB-MCP01""#));
    }

    #[test]
    fn html_escape_handles_common_chars() {
        assert_eq!(
            html_escape("<script>alert(1)</script>"),
            "&lt;script&gt;alert(1)&lt;/script&gt;"
        );
        assert_eq!(html_escape("a&b"), "a&amp;b");
        assert_eq!(html_escape(r#""'"#), "&quot;&#39;");
    }

    #[test]
    fn url_encode_matches_pct_encoding() {
        assert_eq!(url_encode("hello world"), "hello%20world");
        assert_eq!(url_encode("urn:matrix:..."), "urn%3Amatrix%3A...");
        assert_eq!(url_encode("a-b_c.d~e"), "a-b_c.d~e");
    }

    #[test]
    fn random_alnum_produces_correct_length() {
        let s = random_alnum(64);
        assert_eq!(s.len(), 64);
        assert!(s.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn pkce_challenge_matches_rfc7636_example() {
        // RFC 7636 Appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge_bytes = Sha256::digest(verifier.as_bytes());
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge_bytes);
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn session_insert_rejects_when_cap_is_full() {
        let mut map = HashMap::new();
        // Fill to exactly the cap with fresh sessions.
        for i in 0..SESSIONS_MAX_PENDING {
            assert!(
                insert_pending_session(
                    &mut map,
                    format!("sid-{i}"),
                    SetupSession {
                        mas_subject: format!("mas-sub-{i}"),
                        mxid: format!("@user{i}:example.com"),
                        csrf_token: "dummy".into(),
                        created_at: Instant::now(),
                    },
                ),
                "session insert #{i} should succeed"
            );
        }
        assert_eq!(map.len(), SESSIONS_MAX_PENDING);

        // One more must be rejected.
        assert!(
            !insert_pending_session(
                &mut map,
                "overflow".into(),
                SetupSession {
                    mas_subject: "mas-sub-overflow".into(),
                    mxid: "@overflow:example.com".into(),
                    csrf_token: "dummy".into(),
                    created_at: Instant::now(),
                },
            ),
            "session insert beyond cap should return false"
        );
        assert_eq!(map.len(), SESSIONS_MAX_PENDING);
        assert!(!map.contains_key("overflow"));
    }

    #[test]
    fn session_insert_prunes_expired_entries_before_enforcing_cap() {
        let expired_at = Instant::now()
            .checked_sub(SESSION_TTL + Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let mut map = HashMap::new();
        // Fill with entries that are all past the TTL.
        for i in 0..SESSIONS_MAX_PENDING {
            map.insert(
                format!("stale-{i}"),
                SetupSession {
                    mas_subject: format!("mas-sub-stale-{i}"),
                    mxid: format!("@stale{i}:example.com"),
                    csrf_token: "dummy".into(),
                    created_at: expired_at,
                },
            );
        }
        assert_eq!(map.len(), SESSIONS_MAX_PENDING);

        // A fresh insert should succeed: prune clears all stale entries first.
        assert!(
            insert_pending_session(
                &mut map,
                "fresh".into(),
                SetupSession {
                    mas_subject: "mas-sub-fresh".into(),
                    mxid: "@fresh:example.com".into(),
                    csrf_token: "dummy".into(),
                    created_at: Instant::now(),
                },
            ),
            "session insert should succeed after pruning expired entries"
        );
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("fresh"));
    }

    #[test]
    fn csrf_token_mismatch_is_detected() {
        // Constant-time comparison: different lengths always differ;
        // same length with one char changed also differs.
        let stored = b"AbCdEfGhIjKlMnOpQrStUvWxYz012345";
        let correct = b"AbCdEfGhIjKlMnOpQrStUvWxYz012345";
        let wrong = b"AbCdEfGhIjKlMnOpQrStUvWxYz012346";
        assert_eq!(stored.ct_eq(correct).unwrap_u8(), 1);
        assert_eq!(stored.ct_eq(wrong).unwrap_u8(), 0);
    }
}
