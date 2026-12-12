//! Web dashboard listener (WD-1 + WD-2): a read-mostly HTTP surface
//! served by the SAME binary as the Tauri app, so volunteers can open the
//! dashboard in a real browser (native zoom/scroll on any display) without
//! a second process and without a second run loop.
//!
//! Trust split: the Tauri window is the only way to CHANGE settings and
//! auth configuration — this surface serves status / settings-view /
//! community-stats reads, ONE operational write (run/pause, the exact
//! `web_run_pause` wire the tray menu uses), and the WD-2 auth ceremony
//! (unlock by security key or password). The web side can never register
//! without a one-time Tauri-minted token (10-minute window, single-use,
//! never persisted), and can never change auth configuration at all.
//!
//! Defense-in-depth, in request order:
//! 1. **Host allow-list** (all routes): `localhost:port`, `127.0.0.1:port`,
//!    plus `web_dashboard_host` when the operator set it — anything else is
//!    421 Misdirected Request. This is the DNS-rebinding kill: a rebinding
//!    attack (evil.com A-record → 127.0.0.1) makes the browser send an evil
//!    Host header, which never matches.
//! 2. **Token gate** (/api only): two token classes, one middleware.
//!    - The per-app-session BOOTSTRAP token (32 random bytes, 0600 file)
//!      grants the lock screen + `/api/auth/*` and — ONLY while no auth
//!      method is configured — everything else (WD-1 back-compat).
//!    - A SESSION token minted by a successful password/WebAuthn unlock
//!      grants everything for its TTL (default 8 h, env-capped, dead on
//!      app exit, revoked by Lock or by any auth-config change). Accepted
//!      via `?t=` query or `Authorization: Bearer`; 401 otherwise.
//! 3. **Origin allow-list + JSON-only bodies** (every POST route):
//!    browsers always attach Origin to POSTs; non-allowed origins get 403
//!    (CSRF kill), non-JSON bodies get 415.
//!
//! Route table: GET reads + run/pause from WD-1, plus the WD-2 ceremony
//! under `/api/auth/*` — `options` (challenge mint), `password`,
//! `webauthn/verify`, `lock`, and `register/{options,complete}` (gated by
//! the one-time Tauri token AND an unlocked context). Registration uses
//! the operator's real browser because WebKitGTK WebAuthn is deliberately
//! avoided; rpId is derived from the request Host (localhost vs ts.net are
//! distinct RPs by design) and stored per credential.
//!
//! Bind policy: hard-coded `127.0.0.1:<port>`. The port comes from
//! settings; the host half is a compile-time constant with no settings
//! knob, env seed, or API surface that could change it. Remote access is
//! the operator's `tailscale serve` (which proxies to the loopback socket
//! and carries the ts.net hostname — hence `web_dashboard_host` in the
//! Host/Origin allow-lists and the https tray URL).
//!
//! SPA serving uses Tauri's embedded-asset resolver
//! (`app.asset_resolver()`): the dashboard serves byte-for-byte the same
//! bundle the webview runs — one source of truth, no `include_dir`
//! re-embed step that could bake a stale `gui/build`. In dev builds the
//! resolver transparently falls back to reading `frontendDist` from disk.
//!
//! CSP (CUA-1): the SvelteKit shell boots from an INLINE `<script>` inside
//! `<body>` — the `__sveltekit` bootstrap that dynamic-imports
//! `start.*.js`. `script-src 'self'` refuses it in every real browser, so
//! the dashboard would never hydrate (blank page; live-confirmed — every
//! earlier gate stayed green because jsdom never loads over HTTP). Instead
//! of `unsafe-inline`, HTML responses carry `script-src` augmented with
//! one `'sha256-<b64>'` source per inline script in the served shell (see
//! `html_csp` below): the browser hashes the exact bytes between the
//! tags, so the hash must be of those raw bytes.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tauri::Manager;

use crate::contributor;
use crate::operator_bridge;
use crate::web_auth::{self, AuthStore};

/// Token file name, next to settings.json in the app data dir.
pub const TOKEN_FILE: &str = "web_dashboard_token";
/// The ONLY host this listener ever binds. Not a setting; see module docs.
const BIND_HOST: &str = "127.0.0.1";
/// tauri.conf.json's production CSP minus the `ipc:` / `http://ipc.localhost`
/// connect-src directives — daemon pages never touch the Tauri IPC bridge.
/// Hand-derived const on purpose: it changes only when the app's CSP model
/// changes, and the test below pins the no-ipc property. HTML responses
/// send this const with the served shell's inline-script sha256 sources
/// appended to `script-src` (CUA-1) — the const stays the hand-derived base.
pub const WEB_DASHBOARD_CSP: &str =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";

/// Per-app-session listener facts the tray menu renders. Managed state on
/// the AppHandle; written once by `launch` and flipped by the bind task.
pub struct DashboardRuntime {
    /// Listener accepted connections on 127.0.0.1:<port>.
    pub listening: AtomicBool,
    pub port: u16,
    /// Configured public host ("" = loopback-only).
    pub host: String,
    /// This session's bootstrap token (also on disk, 0600).
    pub token: String,
    /// settings.web_dashboard_enabled snapshot.
    pub enabled: bool,
}

/// Router state. `st` is the SAME AppState the tray and the webview use —
/// every payload is the shared builder, every run/pause lands on the one
/// wire, and no new run loop exists anywhere in this module. `auth` is the
/// WD-2 ceremony store (challenges/sessions/registration window/rate
/// limiter + the data-dir roots for the on-disk password/credential files).
pub(crate) struct DashboardState {
    st: Arc<contributor::AppState>,
    auth: Arc<AuthStore>,
    token: String,
    port: u16,
    host: String,
    /// FE-CAW-BASEPATH: the validated configured serve prefix ("" = unset,
    /// root serve). Snapshotted at listener start like port/host — a setting
    /// change applies at next launch, so the base is fixed per process and
    /// the cached CSP (keyed on the base-rewritten shell) stays coherent.
    base: String,
    assets: Arc<dyn AssetSource>,
    /// CUA-1: cached CSP for HTML responses — the served shell's
    /// inline-script hashes, computed once for the immutable embedded
    /// bundle (`DashboardState::html_csp`; directory sources recompute).
    html_csp: OnceLock<String>,
}

/// Abstraction over "where the SPA files come from": the Tauri embedded
/// resolver in production, a directory in tests (there is no AppHandle in
/// in-process tests, and the fallback behavior must be testable).
pub(crate) trait AssetSource: Send + Sync + 'static {
    /// Returns (body, mime-type) for an asset path, or None.
    fn lookup(&self, path: &str) -> Option<AssetFile>;
    /// True when the served bundle cannot change for the process lifetime
    /// (the Tauri embedded resolver) — the CSP sent on HTML responses may
    /// then be computed once and cached. Directory sources (tests) can
    /// change on disk, so they recompute per response.
    fn immutable(&self) -> bool {
        false
    }
}

pub(crate) struct AssetFile {
    body: Vec<u8>,
    mime: String,
}

/// Production source: Tauri's embedded assets (the bundled `gui/build`).
struct EmbeddedAssets {
    app: tauri::AppHandle,
}

impl AssetSource for EmbeddedAssets {
    fn lookup(&self, path: &str) -> Option<AssetFile> {
        let asset = self.app.asset_resolver().get(path.to_string())?;
        Some(AssetFile {
            body: asset.bytes().to_vec(),
            mime: asset.mime_type().to_string(),
        })
    }

    fn immutable(&self) -> bool {
        // The bundle is compiled into the binary: it cannot change until
        // the process ends, so the shell's script hashes are stable.
        true
    }
}

// ---------------------------------------------------------------------------
// Token + URL
// ---------------------------------------------------------------------------

/// 32 random bytes (256 bits), hex — per app session, never persisted in
/// settings, regenerated on every launch so a leaked old token dies with
/// the session that leaked it.
fn generate_token() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| format!("token RNG failed: {e}"))?;
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    Ok(s)
}

pub(crate) fn token_path(dir: &Path) -> std::path::PathBuf {
    dir.join(TOKEN_FILE)
}

fn write_token_file(dir: &Path, token: &str) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("could not create app data dir: {e}"))?;
    let path = token_path(dir);
    std::fs::write(&path, token).map_err(|e| format!("could not write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// The URL the tray hands to the clipboard. Once an unlock method is
/// configured the RAW URL is the bookmark: the shell serves unauthenticated,
/// the SPA renders the lock screen, and the hardware-key/password unlock is
/// the actual gate (LOCK-FIRST). The per-session bootstrap token — which
/// rotates every app start and is therefore never bookmarkable — rides the
/// query string ONLY in the no-method state, where it is what makes a fresh
/// install configurable at all (first-run association). Host configured →
/// tailscale serve fronts the listener (TLS at the boundary); loopback →
/// `127.0.0.1` (WD-F1: identical semantics on both paths).
pub(crate) fn dashboard_url(
    port: u16,
    host: &str,
    base_path: &str,
    token: &str,
    method_configured: bool,
) -> String {
    let host = host.trim();
    // FE-CAW-BASEPATH: the tray URL must land the browser INSIDE the mount —
    // `https://host/caw/` — or the shared 443 front routes the root path to
    // whatever else lives there. Empty base = the historical root URL.
    let base_path = base_path.trim();
    let base = if host.is_empty() {
        format!("http://127.0.0.1:{port}{base_path}/")
    } else {
        format!("https://{host}{base_path}/")
    };
    if method_configured || token.is_empty() {
        base
    } else {
        format!("{base}?t={token}")
    }
}

// ---------------------------------------------------------------------------
// Launch (called once from main.rs setup)
// ---------------------------------------------------------------------------

/// Provision the dashboard when enabled. Never traps the app: token/RNG or
/// token-file failures disable the dashboard for this session with a loud
/// log line, and bind failures are logged from the spawned task. The
/// listener state lands in managed `DashboardRuntime` BEFORE this returns,
/// so the first tray menu build already shows the right item.
pub fn launch(app: &tauri::AppHandle, st: Arc<contributor::AppState>) {
    let settings = st.settings_snapshot();
    let enabled = settings.web_dashboard_enabled;
    let port = settings.web_dashboard_port;
    let host = settings.web_dashboard_host.trim().to_string();

    // WD-2: the auth store backs the ceremony routes AND the Settings
    // commands. Manage it synchronously (before any invoke can fire) and
    // hand the same Arc to the listener task.
    let auth = match app.try_state::<Arc<AuthStore>>() {
        Some(existing) => existing.inner().clone(),
        None => {
            let a = Arc::new(AuthStore::new());
            app.manage(a.clone());
            a
        }
    };

    let token = if enabled {
        match generate_token() {
            Ok(t) => t,
            Err(e) => {
                eprintln!("web dashboard disabled this session: {e}");
                String::new()
            }
        }
    } else {
        String::new()
    };
    if enabled && !token.is_empty() {
        if let Err(e) = write_token_file(st.data_dir(), &token) {
            eprintln!("web dashboard disabled this session: {e}");
            // A token the operator can't read is worse than no listener.
        }
    }
    let usable = enabled && !token.is_empty() && token_path(st.data_dir()).exists();

    app.manage(DashboardRuntime {
        listening: AtomicBool::new(false),
        port,
        host: host.clone(),
        token,
        enabled,
    });
    if !usable {
        // Default state — no log noise for the stock install.
        return;
    }

    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        if let Err(e) = run_server(app, st, auth).await {
            // Loud, never fatal: the tray and the app keep working.
            eprintln!("web dashboard listener failed: {e}");
        }
    });
}

/// Bind loopback and serve until the process exits. Infallible-at-cleanup:
/// the socket dies with the process (no graceful-shutdown ceremony needed
/// for a listener that owns no child processes).
async fn run_server(
    app: tauri::AppHandle,
    st: Arc<contributor::AppState>,
    auth: Arc<AuthStore>,
) -> Result<(), String> {
    let settings = st.settings_snapshot();
    let port = settings.web_dashboard_port;
    let host = settings.web_dashboard_host.trim().to_string();
    // FE-CAW-BASEPATH: validated serve prefix ("" when unset or invalid —
    // the reader logs an invalid hand-edited value loudly once and serves
    // at the root, exactly like port/host tolerate bad hand edits).
    let base = crate::settings::serve_base_path_from(&settings).unwrap_or_default();
    let token = app
        .try_state::<DashboardRuntime>()
        .map(|r| r.token.clone())
        .unwrap_or_default();

    let listener = bind_loopback(port)
        .await
        .map_err(|e| format!("bind {BIND_HOST}:{port} failed: {e}"))?;

    if let Some(info) = app.try_state::<DashboardRuntime>() {
        info.listening.store(true, Ordering::Relaxed);
    }
    // The menu was first built while the bind was still in flight.
    contributor::refresh_tray_menu(&app);
    eprintln!("web dashboard listening on http://{BIND_HOST}:{port}");

    let assets: Arc<dyn AssetSource> = Arc::new(EmbeddedAssets { app });
    let dash = Arc::new(DashboardState {
        st,
        auth,
        token,
        port,
        host,
        base,
        assets,
        html_csp: OnceLock::new(),
    });
    // with_connect_info: the password route's rate limiter keys on the
    // peer address, so every serve surface carries ConnectInfo.
    axum::serve(
        listener,
        build_router(dash).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .map_err(|e| format!("web dashboard server error: {e}"))
}

/// The single bind surface. `port` is the only input — the host half is the
/// module constant, so no caller (current or future) can bind anywhere but
/// 127.0.0.1 without rewriting this function.
async fn bind_loopback(port: u16) -> std::io::Result<tokio::net::TcpListener> {
    tokio::net::TcpListener::bind((BIND_HOST, port)).await
}

// ---------------------------------------------------------------------------
// Router + middleware
// ---------------------------------------------------------------------------

pub(crate) fn build_router(dash: Arc<DashboardState>) -> Router {
    // /api subtree: the token gate wraps ALL of it. WD-2 splits the gate's
    // verdict by token class (bootstrap vs session) and by path (auth
    // ceremony vs data routes); the routes themselves stay flat.
    let api = Router::new()
        .route("/status", get(api_status))
        .route("/settings-view", get(api_settings_view))
        .route("/community-stats", get(api_community_stats))
        // The ONE operational write from WD-1.
        .route("/run-pause", post(api_run_pause))
        // CAW-BRIDGE-2: brokered handoff into the operator console's web
        // surface. Session-gated + Origin/JSON-gated like run-pause.
        .route("/operator-handoff", post(api_operator_handoff))
        // WD-2 auth ceremony. `register/*` additionally demands a one-time
        // Tauri-minted token plus an unlocked context (enforced in-handler;
        // see api_auth_register_*).
        .route("/auth/options", post(api_auth_options))
        .route("/auth/password", post(api_auth_password))
        .route("/auth/webauthn/verify", post(api_auth_webauthn_verify))
        .route("/auth/lock", post(api_auth_lock))
        .route("/auth/register/options", post(api_auth_register_options))
        .route("/auth/register/complete", post(api_auth_register_complete))
        // Explicit body cap (CodeQL rust/unsafe-deserialization hardening):
        // every POST body is a tiny JSON document (password, WebAuthn
        // ceremony, run action). 64 KiB bounds parse work far below axum's
        // 2 MiB default — oversized bodies fail before deserialization.
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(middleware::from_fn_with_state(dash.clone(), token_gate))
        .with_state(dash.clone());

    // FE-CAW-BASEPATH: with a mount configured the api router answers at
    // BOTH wire forms — tailscale serve may forward the mount intact
    // (`/caw/api/…`) or stripped (`/api/…`), and the tracker wire contract
    // (`base_path_prefix_serves_both_forms…`) is that both reach the same
    // handlers. Nesting the same router twice is the axum shape of the
    // tracker's one-strip dispatch: axum strips the nest prefix before the
    // token gate and handlers see paths, so every route/gate runs
    // identically under either form. Unset = the historical single nest.
    let router = if dash.base.is_empty() {
        Router::new().nest("/api", api)
    } else {
        Router::new()
            .nest("/api", api.clone())
            .nest(&format!("{}/api", dash.base), api)
    };

    router
        .fallback(spa_fallback)
        // Host allow-list wraps EVERYTHING (SPA + api): a rebinding browser
        // must not even fetch the page it would attack from.
        .layer(middleware::from_fn_with_state(dash.clone(), host_gate))
        // Security headers sit OUTSIDE the host gate (WD-F5): every
        // response — SPA, /api, and the gate's own 421 refusals — carries
        // the anti-framing / anti-sniffing / no-store / no-referrer set.
        .layer(middleware::from_fn(security_headers))
        .with_state(dash)
}

/// Headers every response carries (SPA and /api alike): framing denied,
/// MIME sniffing denied, nothing written to a cache, no Referer echo.
/// Handlers may set `Cache-Control` themselves (hashed immutable assets)
/// — the middleware only fills a MISSING value (WD-F5).
async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.entry(header::CACHE_CONTROL)
        .or_insert_with(|| HeaderValue::from_static("no-store"));
    resp
}

/// Host-header allow-list → 421. Entries: `localhost:<port>`,
/// `127.0.0.1:<port>`, and the configured `web_dashboard_host` — matched on
/// the hostname portion, so a non-default serve port rides along
/// (`host:8443` matches `host`): tailscale serve may present 443 or one of
/// the alternate HTTPS ports, and the Host header carries whichever is in
/// play. Exact, case-insensitive match; a missing Host header is a deny.
fn host_allowed(host: &str, port: u16, configured: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let configured = configured.trim().to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    let bare = match h.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => h.as_str(),
    };
    h == format!("localhost:{port}")
        || h == format!("{}:{port}", BIND_HOST)
        || (!configured.is_empty() && bare == configured)
}

async fn host_gate(State(dash): State<Arc<DashboardState>>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok());
    let ok = host
        .map(|h| host_allowed(h, dash.port, &dash.host))
        .unwrap_or(false);
    if ok {
        next.run(req).await
    } else {
        (StatusCode::MISDIRECTED_REQUEST, "host not allowed").into_response()
    }
}

/// `?t=<hex>` out of the raw query string. The token is plain hex, so no
/// percent-decoding is required.
fn query_token(query: Option<&str>) -> Option<String> {
    for pair in query?.split('&') {
        let mut kv = pair.splitn(2, '=');
        if kv.next() == Some("t") {
            return kv.next().map(|v| v.to_string());
        }
    }
    None
}

/// Constant-time-enough comparison for 64-char hex tokens: byte-wide XOR
/// fold, no early exit on content. The length check leaks only the (public,
/// fixed) token length.
fn token_matches(provided: &str, expected: &str) -> bool {
    let (a, b) = (provided.trim().as_bytes(), expected.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn token_gate(State(dash): State<Arc<DashboardState>>, req: Request, next: Next) -> Response {
    // Two token classes, one middleware: bootstrap (per app session) and
    // session (minted by a successful unlock). LOCK-FIRST adds a third,
    // Anonymous, confined to the unlock-ceremony routes.
    let path = req.uri().path();
    let unlock_route = is_unlock_ceremony_path(path);
    let kind = match provided_token(req.headers(), req.uri().query()) {
        Some(t) if token_matches(&t, &dash.token) => AuthKind::Bootstrap,
        Some(t) if dash.auth.session_valid(&t, web_auth::now_ms()) => AuthKind::Session,
        // The unlock ceremony authenticates by password/challenge, never by
        // the dashboard token — an absent, stale (bootstrap tokens rotate
        // every app start, so yesterday's bookmark carries a dead one), or
        // plain-invalid token is anonymous here and carries no authority.
        // The ceremony handlers own the real checks: Origin+JSON gate,
        // password rate limiter, single-use challenges, origin/rpId-verified
        // discoverable-only assertions. Everywhere else a missing or invalid
        // token stays a hard 401.
        _ if unlock_route => AuthKind::Anonymous,
        _ => {
            return (
                StatusCode::UNAUTHORIZED,
                "missing or invalid dashboard token",
            )
                .into_response();
        }
    };
    // The ceremony surface is reachable with either class; DATA routes
    // take sessions — or the bootstrap token ONLY while no auth method is
    // configured (WD-1 back-compat). Fail-closed: a corrupt auth artifact
    // keeps the gate active (`auth_gate_active` is exists-based).
    // NOTE on the path: `Router::nest("/api", …)` strips the prefix for
    // the layered middleware, so accept BOTH the full ("/api/auth/…") and
    // the stripped ("/auth/…") forms — the route set is disjoint either
    // way and anything else is a data route.
    let is_auth_route = path.starts_with("/api/auth/") || path.starts_with("/auth/");
    if !is_auth_route
        && kind == AuthKind::Bootstrap
        && web_auth::auth_gate_active(dash.st.data_dir())
    {
        return (StatusCode::UNAUTHORIZED, "locked — unlock required").into_response();
    }
    // Auth handlers read the class (registration demands an unlocked
    // context); data handlers never need it.
    let mut req = req;
    req.extensions_mut().insert(AuthContext { kind });
    next.run(req).await
}

/// Which token class authenticated this request. Inserted by the token
/// gate as a request extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthContext {
    pub kind: AuthKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthKind {
    Bootstrap,
    Session,
    /// No usable token — valid ONLY on the unlock-ceremony routes
    /// (`is_unlock_ceremony_path`), where the password/challenge is the
    /// credential. The gate never admits Anonymous anywhere else.
    Anonymous,
}

/// The three routes the lock screen needs before any session exists:
/// the WebAuthn options + verify pair and the password unlock. NOT on
/// this list: `auth/lock` (revokes a live session), `auth/register/*`
/// (one-time Tauri-minted token + unlocked context). Accepts both the
/// nested and prefix-stripped path forms (see the gate's NOTE).
fn is_unlock_ceremony_path(path: &str) -> bool {
    let p = path.strip_prefix("/api").unwrap_or(path);
    p == "/auth/options" || p == "/auth/password" || p == "/auth/webauthn/verify"
}

/// `Authorization: Bearer` first, then the `?t=` query form (WD-1 wire,
/// kept working for both token classes — the dashboard SPA may hold the
/// session in its URL during hand-off just like the bootstrap token).
fn provided_token(headers: &HeaderMap, query: Option<&str>) -> Option<String> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    bearer.or_else(|| query_token(query))
}

// ---------------------------------------------------------------------------
// Handlers — every payload is the SHARED builder (never a local re-shape)
// ---------------------------------------------------------------------------

async fn api_status(State(dash): State<Arc<DashboardState>>) -> Json<contributor::UiStatus> {
    // CAW-BRIDGE-1: one operator-console probe per poll cycle (in-flight
    // guard coalesces overlapping polls; dashboard-disabled = no probe).
    // The payload serves the last completed result — at most one cycle
    // stale, never blocking on a hung console beyond the probe's own 1 s
    // budget, and never exposing the readiness body.
    operator_bridge::refresh(&dash.st).await;
    Json(contributor::status_payload(&dash.st))
}

async fn api_settings_view(
    State(dash): State<Arc<DashboardState>>,
) -> Json<contributor::SettingsView> {
    Json(contributor::settings_view(&dash.st))
}

async fn api_community_stats(
    State(dash): State<Arc<DashboardState>>,
) -> Json<Option<contributor::CommunityStats>> {
    Json(contributor::community_stats_payload(&dash.st).await)
}

#[derive(Deserialize)]
struct RunPauseIn {
    action: String,
}

/// FE-CAW-BASEPATH (tracker parity — FE-BASEPATH RT B-1): fold the default
/// port into an origin so exact-compare gates stop depending on spelling —
/// `https://h` and `https://h:443` (and `http://h` / `http://h:80`) are ONE
/// origin in both directions; a non-default port stays as spelled.
/// Lowercased and path-preserving, like every header compare here.
///
/// Deliberate string surgery, not a re-serialize: the url crate drops a
/// default port AND appends a root path (`https://h` -> `https://h/`), so a
/// normalized re-serialize would diverge from the spelled forms again.
fn normalize_origin(raw: &str) -> String {
    let o = raw.trim().to_ascii_lowercase();
    let Some((scheme, rest)) = o.split_once("://") else {
        return o;
    };
    let default_port = match scheme {
        "https" => "443",
        "http" => "80",
        _ => return o,
    };
    let (authority, tail) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    // An IPv6 literal brackets the address, so only a colon AFTER the
    // bracket is the port separator.
    let (host, port) = if authority.starts_with('[') {
        match authority.find(']') {
            Some(close) if authority[close + 1..].starts_with(':') => {
                (&authority[..=close], Some(&authority[close + 2..]))
            }
            _ => (authority, None),
        }
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    match port {
        // FOLD: the scheme-default port is DROPPED so `https://h` (the
        // browser spelling — browsers never send :443) and `https://h:443`
        // (the configured spelling) normalize to the SAME string, in both
        // directions. A non-default port stays as spelled.
        Some(p) if p == default_port => format!("{scheme}://{host}{tail}"),
        Some(p) => format!("{scheme}://{host}:{p}{tail}"),
        None => o,
    }
}

/// True when `origin` is a same-host origin for POST/`clientData` checks.
/// The exact loopback origins stay port-pinned (another local app on a
/// different port must not pass) — compared through `normalize_origin` so
/// the scheme-default spellings agree: a browser on a `:80`-bound dashboard
/// sends the port-less `http://localhost`, and `https://h:443` ≡
/// `https://h` for TLS-fronted loopback proxies. For any other bind port
/// (the 8420 default) normalization is a no-op — the compare behaves
/// exactly as before.
///
/// The configured host matches on the hostname portion regardless of port —
/// tailscale serve may present 443 or an alternate HTTPS port (8443/10000)
/// and the Origin header carries whichever is in play. A foreign hostname
/// can never produce a matching Origin (the name resolves to this machine),
/// so the hostname is the CSRF line, and matching on it SUBSUMES the 443
/// fold: `https://host`, `https://host:443`, and `https://host:8443` all
/// pass while every foreign hostname dies (the tracker's exact-origin
/// compare folds the default port because it must keep :8443-shaped config
/// OUT; this gate accepts the whole configured hostname by documented
/// design, so there is nothing narrower to fold).
fn origin_allowed(origin: &str, port: u16, configured_host: &str) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    if normalize_origin(&o) == normalize_origin(&format!("http://localhost:{port}"))
        || normalize_origin(&o) == normalize_origin(&format!("http://{}:{port}", BIND_HOST))
    {
        return true;
    }
    let Some((scheme, rest)) = o.split_once("://") else {
        return false;
    };
    if scheme != "https" && scheme != "http" {
        return false;
    }
    let host_port = rest.split('/').next().unwrap_or("");
    let bare = match host_port.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host_port,
    };
    let configured = configured_host.trim().to_ascii_lowercase();
    !configured.is_empty() && bare == configured
}

/// Shared POST gate for every browser-driven POST route: Origin
/// allow-list, then JSON-only body. Returns Some(response) to reject.
/// Browsers attach Origin to every POST (same-origin included); curl-style
/// clients with no Origin are refused — they can still read, but writes
/// go through a browser or the auth ceremony. The loopback origins exist
/// because a bookmarked `http://127.0.0.1:port/?t=…` page is a first-class
/// client; the configured host is allowed over https (the tailscale-serve
/// shape) and http (operator serving plain behind the hostname) alike —
/// the Host gate, not the scheme, pins identity here.
fn browser_post_rejection(headers: &HeaderMap, port: u16, host: &str) -> Option<Response> {
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|o| o.trim().to_ascii_lowercase());
    match origin.as_deref() {
        Some(o) if origin_allowed(o, port, host) => {}
        _ => {
            return Some((StatusCode::FORBIDDEN, "origin not allowed").into_response());
        }
    }

    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if ct != "application/json" {
        return Some(
            (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "application/json body required",
            )
                .into_response(),
        );
    }
    None
}

async fn api_run_pause(
    State(dash): State<Arc<DashboardState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Some(rejection) = browser_post_rejection(&headers, dash.port, &dash.host) {
        return rejection;
    }

    let parsed: Result<RunPauseIn, _> = serde_json::from_slice(&body);
    let action = match parsed.map(|b| contributor::RunAction::parse(&b.action)) {
        Ok(Some(a)) => a,
        Ok(None) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "action must be \"start\" or \"pause\""
                })),
            )
                .into_response()
        }
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": format!("bad JSON body: {e}") })),
            )
                .into_response()
        }
    };

    match contributor::web_run_pause(&dash.st, action) {
        Ok(out) => Json(out).into_response(),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "ok": false, "error": e })),
        )
            .into_response(),
    }
}

/// CAW-BRIDGE-2: brokered handoff into the operator console's web surface.
/// The unlocked browser session IS the proof — the token gate already ran
/// (a session token, or the bootstrap token only while no auth method is
/// configured, exactly like run-pause). This route mints a single-use 60 s
/// code (the challenge-table discipline), deposits it with the local
/// operator console over loopback, and hands the browser the console URL +
/// the code. The code is the ONLY payload that crosses to the console —
/// never the bearer, a PEM, or session material — and riding back to the
/// ALREADY-UNLOCKED browser is its purpose: the console's sign-in page
/// takes the code as a paste (its CSRF gate refuses cross-origin redeem
/// fetches by design, so no automatic path exists). It is single-use, 60 s,
/// and worthless to anyone already holding a CAW session. The deposit
/// authenticates with the console's OWN local deposit secret (FE-FIX1b:
/// `Authorization: Bearer <secret>` read from the console config dir at
/// deposit time) — CAW's own secrets never cross. Operator-side failures
/// stay one uniform 502 status, with the two secret-shaped refusals
/// surfacing a NAMED message; the spent code is destroyed either way, so a
/// retry re-mints fresh and never replays.
async fn api_operator_handoff(
    State(dash): State<Arc<DashboardState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(rejection) = browser_post_rejection(&headers, dash.port, &dash.host) {
        return rejection;
    }
    let Some(code) = dash.auth.mint_handoff_code(web_auth::now_ms()) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": "could not mint a handoff code" })),
        )
            .into_response();
    };
    let deposit_url = dash.st.operator_bridge.deposit_url();
    let secret = operator_bridge::deposit_secret(&dash.st.operator_bridge);
    let outcome =
        operator_bridge::deposit_handoff_code(secret.as_deref(), &deposit_url, &code).await;
    // Spent either way: consumed when the console accepted, destroyed when
    // it did not.
    dash.auth.consume_handoff_code(&code, web_auth::now_ms());
    match outcome {
        Ok(()) => {
            // SERVE-NATIVE: prefer the console's ADVERTISED public URL (its
            // tailscale-serve origin, probed from readiness) so the browser
            // lands on a URL that resolves from the operator's machine; the
            // loopback const stays the fallback for an unconfigured console.
            // Both surfaces are accepted by the console's Host/Origin gates,
            // so either handoff redeems cleanly.
            let url = dash
                .st
                .operator_bridge
                .public_url()
                .unwrap_or_else(|| operator_bridge::CONSOLE_URL.to_string());
            Json(serde_json::json!({
                "ok": true,
                "url": url,
                "code": code
            }))
            .into_response()
        }
        Err(fail) => {
            // One uniform 502 status (the surface contract unchanged) — but
            // the two secret-shaped failures surface a NAMED message so the
            // operator can act on it ("missing" → run the console once to
            // generate the file; "mismatched" → the two sides hold different
            // secrets). The Operator detail is deliberately dropped here:
            // dial/timeouts stay the generic retryable message. No retry
            // anywhere — the code was consumed above, a retry re-mints.
            let error = match fail {
                operator_bridge::DepositFailure::SecretUnavailable => {
                    "console deposit secret missing — run the operator console once to generate it"
                }
                operator_bridge::DepositFailure::SecretRefused(_) => {
                    "console deposit secret missing or mismatched"
                }
                operator_bridge::DepositFailure::Operator(_) => {
                    "operator app did not accept the handoff"
                }
            };
            (
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({
                    "ok": false,
                    "error": error
                })),
            )
                .into_response()
        }
    }
}

// ---------------------------------------------------------------------------
// WD-2 auth ceremony
//
// Wire shapes (grep both sides when the frontend lands — WD-3):
// - Request/response BODIES we own are flat snake_case (`token`, `label`).
// - The objects mirroring `navigator.credentials` dictionaries keep the
//   browser's verbatim camelCase (`clientDataJSON`, `attestationObject`,
//   `authenticatorData`, `pubKeyCredParams`) so the frontend can forward
//   credential.response fields unchanged — an intentional second contract
//   on the same surface, exactly like Tauri invoke argument names.
// - Binary fields are b64url (RFC 4648 §5, unpadded).
//
// Every handler here: shared browser-post gate (Origin + JSON) → parse →
// verify → respond. Failures are uniform (`{"ok":false,
// "error":"invalid credentials"}`) and never echo the attempted value.
// ---------------------------------------------------------------------------

fn auth_error(status: StatusCode, message: &'static str) -> Response {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": message })),
    )
        .into_response()
}

fn auth_ok(extra: serde_json::Value) -> Response {
    let mut v = serde_json::json!({ "ok": true });
    for (k, val) in extra.as_object().expect("object literal") {
        v[k] = val.clone();
    }
    Json(v).into_response()
}

/// Registration demands an UNLOCKED context: a live session, or bootstrap
/// access while no auth method is configured (first-key bootstrap mode).
/// A bootstrap token with a method enabled is exactly the locked state the
/// auth gate exists to neutralize — it never reaches registration, and
/// neither does an anonymous (LOCK-FIRST) request.
fn registration_context_allowed(ctx: AuthContext, dash: &DashboardState) -> bool {
    match ctx.kind {
        AuthKind::Session => true,
        AuthKind::Bootstrap => !web_auth::auth_gate_active(dash.st.data_dir()),
        AuthKind::Anonymous => false,
    }
}

#[derive(Deserialize)]
struct PasswordIn {
    password: Option<String>,
}

async fn api_auth_options(State(dash): State<Arc<DashboardState>>, headers: HeaderMap) -> Response {
    if let Some(rejection) = browser_post_rejection(&headers, dash.port, &dash.host) {
        return rejection;
    }
    let dir = dash.st.data_dir();
    let pw = web_auth::password_present(dir);
    let keys = web_auth::list_credentials(dir);
    // A challenge is minted only when the key method can actually be used;
    // the flags tell the lock screen what to render either way.
    let challenge = (!keys.is_empty())
        .then(|| dash.auth.mint_challenge(web_auth::now_ms()))
        .flatten();
    Json(serde_json::json!({
        "challenge": challenge,
        "password_enabled": pw,
        "webauthn_enabled": !keys.is_empty(),
    }))
    .into_response()
}

/// Limiter identity (WD-F4). Requests that arrived through `tailscale
/// serve` (Host == the configured public host, peer == loopback) carry a
/// `Tailscale-User-Login` header set by tailscaled — use it so remote
/// clients get one bucket each instead of all sharing the proxy's
/// 127.0.0.1 address (which let one client lock the operator out).
/// Header name verified against https://tailscale.com/kb/1312/serve
/// (Identity headers: `Tailscale-User-Login`, the requester's login
/// name; tailscaled strips client-supplied copies of it). Direct
/// loopback clients (any other Host) keep the peer address: a
/// same-machine client can forge the header, but a same-machine client
/// can also read the token file, so nothing new is lost.
fn limiter_source(peer: &SocketAddr, headers: &HeaderMap, configured_host: &str) -> String {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let via_serve = !configured_host.trim().is_empty()
        && host.eq_ignore_ascii_case(configured_host.trim())
        && peer.ip().is_loopback();
    if via_serve {
        headers
            .get("tailscale-user-login")
            .and_then(|v| v.to_str().ok())
            .map(|l| format!("ts:{l}"))
            .unwrap_or_else(|| "ts:anon".to_string())
    } else {
        peer.ip().to_string()
    }
}

async fn api_auth_password(
    State(dash): State<Arc<DashboardState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Some(rejection) = browser_post_rejection(&headers, dash.port, &dash.host) {
        return rejection;
    }
    let source = limiter_source(&peer, &headers, &dash.host);
    let now = web_auth::now_ms();
    // Gate BEFORE hashing: a locked-out source never gets fresh Argon2
    // work out of us, and the gate itself does the DoS bounding.
    if let Some(wait) = dash.auth.pw_wait(&source, now) {
        let mut resp = auth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts — slow down",
        );
        if let Ok(val) = HeaderValue::from_str(&format!("{}", wait.div_ceil(1000))) {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        return resp;
    }
    let parsed: Result<PasswordIn, _> = serde_json::from_slice(&body);
    let attempt = parsed.ok().and_then(|p| p.password).unwrap_or_default();
    // Trim the attempt exactly like the stored value (WD-F3): the set path
    // hashes the TRIMMED string, so a stray trailing space on the attempt
    // must not lock an operator out of the password they actually set.
    if web_auth::verify_password(dash.st.data_dir(), attempt.trim()) {
        dash.auth.pw_record_success(&source);
        let (token, expires_at) = dash
            .auth
            .mint_session(now)
            .unwrap_or_else(|| (String::new(), 0));
        auth_ok(serde_json::json!({ "token": token, "expires_at": expires_at }))
    } else {
        dash.auth.pw_record_failure(&source, now);
        // Failure log names the class and the source — never the value.
        eprintln!("dashboard auth: password rejected (source {source})");
        auth_error(StatusCode::UNAUTHORIZED, "invalid credentials")
    }
}

/// The browser's PublicKeyCredential assertion, forwarded field-for-field
/// (camelCase dictionary names preserved — see the wire-shape note above).
#[derive(Deserialize)]
struct WebAuthnVerifyIn {
    id: String,
    response: WebAuthnRespIn,
}

#[derive(Deserialize)]
struct WebAuthnRespIn {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "authenticatorData")]
    authenticator_data: String,
    #[serde(rename = "signature")]
    signature: String,
}

async fn api_auth_webauthn_verify(
    State(dash): State<Arc<DashboardState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Some(rejection) = browser_post_rejection(&headers, dash.port, &dash.host) {
        return rejection;
    }
    let fail = || auth_error(StatusCode::UNAUTHORIZED, "invalid credentials");
    let Ok(parsed) = serde_json::from_slice::<WebAuthnVerifyIn>(&body) else {
        return fail();
    };
    let (Some(cred_id), Some(auth_data), Some(client_data), Some(sig)) = (
        web_auth::b64url_decode(&parsed.id),
        web_auth::b64url_decode(&parsed.response.authenticator_data),
        web_auth::b64url_decode(&parsed.response.client_data_json),
        web_auth::b64url_decode(&parsed.response.signature),
    ) else {
        return fail();
    };

    // Credential lookup by id — the SAME uniform failure whether the id is
    // unknown, the key is wrong, the challenge is stale, or the origin
    // lies (no oracle for credential-id enumeration).
    let dir = dash.st.data_dir();
    let stored = web_auth::list_credentials(dir);
    let Some(cred) = stored.iter().find(|c| {
        web_auth::b64url_decode(&c.credential_id)
            .map(|raw| web_auth::ct_eq(&raw, &cred_id))
            .unwrap_or(false)
    }) else {
        return fail();
    };
    let Some(pubkey) = web_auth::b64url_decode(&cred.pubkey_cose) else {
        return fail();
    };

    // rpIdHash from the authenticator must equal the rpId we stored for
    // THIS credential — a key minted through another origin can never
    // assert here (per-credential rpId is the design).
    let Some(rp_hash) = web_auth::auth_data_rp_id_hash(&auth_data) else {
        return fail();
    };
    if !web_auth::ct_eq(rp_hash, &sha256(cred.rp_id.as_bytes())) {
        return fail();
    }
    if !web_auth::auth_data_user_present(&auth_data) {
        return fail();
    }

    // clientDataJSON: ceremony type, origin, and the single-use challenge.
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&client_data) else {
        return fail();
    };
    if v["type"] != "webauthn.get" {
        return fail();
    }
    let Some(origin) = v["origin"].as_str() else {
        return fail();
    };
    if !origin_allowed(origin, dash.port, &dash.host) {
        return fail();
    }
    let Some(challenge) = v["challenge"].as_str() else {
        return fail();
    };
    // Consume BEFORE signature verification: a failed guess burns the
    // challenge, so every challenge carries at most one verification
    // attempt. The pop under the lock is the atomicity — racing replays
    // contend on remove().
    if !dash.auth.consume_challenge(challenge, web_auth::now_ms()) {
        return fail();
    }

    // ES256 over `authData ‖ SHA256(clientDataJSON)` against the stored
    // COSE key.
    let vk = web_auth::p256_verifying_key(&pubkey);
    let mut message = Vec::with_capacity(auth_data.len() + 32);
    message.extend_from_slice(&auth_data);
    message.extend_from_slice(&sha256(&client_data));
    match vk {
        Some(vk) if web_auth::es256_verify(&vk, &message, &sig) => {}
        _ => {
            eprintln!("dashboard auth: webauthn assertion rejected");
            return fail();
        }
    }

    let (token, expires_at) = dash
        .auth
        .mint_session(web_auth::now_ms())
        .unwrap_or_else(|| (String::new(), 0));
    auth_ok(serde_json::json!({ "token": token, "expires_at": expires_at }))
}

async fn api_auth_lock(
    State(dash): State<Arc<DashboardState>>,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: axum::body::Bytes,
) -> Response {
    if let Some(rejection) = browser_post_rejection(&headers, dash.port, &dash.host) {
        return rejection;
    }
    let _ = body; // empty JSON object on the wire; nothing to parse
                  // Lock is ABOUT the caller's session: only a session token can revoke
                  // itself. A bootstrap token holds no session → uniform refusal.
    let provided = provided_token(&headers, uri.query());
    match provided.filter(|t| dash.auth.revoke_session(t)) {
        Some(_) => auth_ok(serde_json::json!({})),
        None => auth_error(StatusCode::UNAUTHORIZED, "no active session"),
    }
}

/// The one-time registration token minted by the Tauri Settings window.
#[derive(Deserialize)]
struct RegisterTokenIn {
    token: String,
}

/// create() options for `navigator.credentials.create()`. The dict keys
/// are the BROWSER's camelCase contract; `rp.id` is derived from the
/// request Host and stored per credential. Registration refuses raw-IP
/// hosts: browsers reject IP RP IDs, so such options could never complete.
async fn api_auth_register_options(
    State(dash): State<Arc<DashboardState>>,
    Extension(ctx): Extension<AuthContext>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Some(rejection) = browser_post_rejection(&headers, dash.port, &dash.host) {
        return rejection;
    }
    if !registration_context_allowed(ctx, &dash) {
        return auth_error(StatusCode::UNAUTHORIZED, "unlock before registering a key");
    }
    let now = web_auth::now_ms();
    let Ok(parsed) = serde_json::from_slice::<RegisterTokenIn>(&body) else {
        return auth_error(StatusCode::BAD_REQUEST, "registration token required");
    };
    if !dash.auth.registration_valid(&parsed.token, now) {
        return auth_error(
            StatusCode::BAD_REQUEST,
            "registration window invalid or expired",
        );
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let Some(rp_id) = web_auth::rp_id_from_host(host) else {
        return auth_error(
            StatusCode::BAD_REQUEST,
            "open the dashboard via http://localhost:<port> (or the configured hostname) — browsers refuse WebAuthn on raw IP addresses",
        );
    };
    let challenge = dash.auth.mint_challenge(now);
    let Some(challenge) = challenge else {
        return auth_error(StatusCode::INTERNAL_SERVER_ERROR, "challenge mint failed");
    };
    let existing: Vec<serde_json::Value> = web_auth::list_credentials(dash.st.data_dir())
        .iter()
        .map(|c| serde_json::json!({ "type": "public-key", "id": c.credential_id }))
        .collect();
    Json(serde_json::json!({
        "rp": { "id": rp_id, "name": "Civil Awareness Warrior dashboard" },
        "user": {
            "id": web_auth::b64url_encode(b"caw-dashboard-local"),
            "name": "dashboard",
            "displayName": "Dashboard operator"
        },
        "challenge": challenge,
        "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
        "timeout": web_auth::REGISTRATION_WINDOW_MS,
        "attestation": "none",
        "authenticatorSelection": { "userVerification": "preferred" },
        "excludeCredentials": existing,
    }))
    .into_response()
}

/// The browser's PublicKeyCredential from create(), forwarded field-for-field.
#[derive(Deserialize)]
struct RegisterCompleteIn {
    token: String,
    #[serde(default)]
    label: Option<String>,
    id: String,
    response: RegisterRespIn,
}

#[derive(Deserialize)]
struct RegisterRespIn {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    #[serde(rename = "attestationObject")]
    attestation_object: String,
}

async fn api_auth_register_complete(
    State(dash): State<Arc<DashboardState>>,
    Extension(ctx): Extension<AuthContext>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if let Some(rejection) = browser_post_rejection(&headers, dash.port, &dash.host) {
        return rejection;
    }
    if !registration_context_allowed(ctx, &dash) {
        return auth_error(StatusCode::UNAUTHORIZED, "unlock before registering a key");
    }
    let now = web_auth::now_ms();
    let fail_bad = |msg: &'static str| auth_error(StatusCode::BAD_REQUEST, msg);
    let Ok(parsed) = serde_json::from_slice::<RegisterCompleteIn>(&body) else {
        return fail_bad("malformed registration payload");
    };
    // The window token is validated (not consumed) first — it is only
    // burned on a SUCCESSFUL store, so a transient parse/IO failure leaves
    // the operator's window usable.
    if !dash.auth.registration_valid(&parsed.token, now) {
        return fail_bad("registration window invalid or expired");
    }
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let Some(rp_id) = web_auth::rp_id_from_host(host) else {
        return fail_bad(
            "open the dashboard via http://localhost:<port> (or the configured hostname) — browsers refuse WebAuthn on raw IP addresses",
        );
    };
    let (Some(cred_id), Some(client_data), Some(attestation)) = (
        web_auth::b64url_decode(&parsed.id),
        web_auth::b64url_decode(&parsed.response.client_data_json),
        web_auth::b64url_decode(&parsed.response.attestation_object),
    ) else {
        return fail_bad("malformed credential fields");
    };

    // attestationObject → authData. fmt/attStmt are deliberately NOT
    // verified (attestation: "none"); the trust anchor is the Tauri token
    // plus the unlocked context.
    let Some(auth_data) = web_auth::attestation_auth_data(&attestation) else {
        return fail_bad("malformed attestation object");
    };
    let Some(rp_hash) = web_auth::auth_data_rp_id_hash(auth_data) else {
        return fail_bad("malformed authenticator data");
    };
    if !web_auth::ct_eq(rp_hash, &sha256(rp_id.as_bytes())) {
        return fail_bad("authenticator rpId does not match this origin");
    }
    if !web_auth::auth_data_user_present(auth_data) {
        return fail_bad("authenticator did not confirm user presence");
    }
    let Some((raw_cred_id, cose)) = web_auth::extract_attested(auth_data) else {
        return fail_bad("malformed attested credential data");
    };
    if web_auth::cose_p256_from_bytes(cose).is_none() {
        return fail_bad("credential public key must be ES256 (P-256)");
    }
    if !web_auth::ct_eq(raw_cred_id, &cred_id) {
        return fail_bad("credential id mismatch");
    }

    // clientDataJSON: ceremony type, origin, challenge — the challenge is
    // consumed atomically here (registration challenges share the unlock
    // table and its TTL discipline).
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(&client_data) else {
        return fail_bad("malformed client data");
    };
    if v["type"] != "webauthn.create" {
        return fail_bad("wrong ceremony type");
    }
    let Some(origin) = v["origin"].as_str() else {
        return fail_bad("client data missing origin");
    };
    if !origin_allowed(origin, dash.port, &dash.host) {
        return fail_bad("origin not allowed");
    }
    let Some(challenge) = v["challenge"].as_str() else {
        return fail_bad("client data missing challenge");
    };
    if !dash.auth.consume_challenge(challenge, now) {
        return fail_bad("challenge invalid or expired — re-request registration options");
    }

    let label = parsed
        .label
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .unwrap_or("Security key")
        .chars()
        .take(64)
        .collect::<String>();
    let cred = web_auth::StoredCredential {
        credential_id: web_auth::b64url_encode(&cred_id),
        pubkey_cose: web_auth::b64url_encode(cose),
        rp_id,
        label,
        created_at: web_auth::now_epoch_secs(),
    };
    let label = cred.label.clone();
    if let Err(e) = web_auth::store_credential(dash.st.data_dir(), cred) {
        return auth_error(StatusCode::CONFLICT, Box::leak(e.into_boxed_str()));
    }
    // Success burns the one-time window: exactly one key per mint.
    dash.auth.consume_registration(&parsed.token, now);
    auth_ok(serde_json::json!({ "label": label }))
}

/// SHA-256 for the WebAuthn digest work (rpIdHash comparison and the
/// signature message). sha2 is already a direct dep — WD-1's download
/// pinning uses it too.
fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Strip a request path to a safe relative asset path: no leading slash, no
/// `..` components, no backslashes, no NULs. None = refuse.
fn normalize_spa_path(path: &str) -> Option<String> {
    let clean = path.trim_start_matches('/');
    if clean.is_empty() {
        return None;
    }
    if clean.split('/').any(|seg| seg.is_empty() || seg == "..")
        || clean.contains('\\')
        || clean.contains('\0')
    {
        return None;
    }
    Some(clean.to_string())
}

// ---------------------------------------------------------------------------
// FE-CAW-BASEPATH: serve-base-path helpers. Ported from the tracker daemon's
// FE-BASEPATH train (web_surface.rs `base_path`/`with_base`/`script_with_base`
// /`strip_base_prefix`), adapted to this dashboard's surfaces: the client is
// a real SvelteKit build (absolute `/_app/…` emission sites in the shell +
// quote-delimited `/api/…` fetch literals in the immutable JS chunks), and
// the session rides Authorization headers — there is no cookie to scope.
//
// Every helper is an identity function when the base is empty: unset =
// byte-identical serve, enforced by wire tests.
// ---------------------------------------------------------------------------

/// Prefix one root-relative path with the configured base. Empty base = the
/// path unchanged (the unset contract). Emission paths go through here.
fn with_base(base: &str, path: &str) -> String {
    if base.is_empty() {
        path.to_owned()
    } else {
        format!("{base}{path}")
    }
}

/// The route path for matching: with a base configured, a request that
/// arrived WITH the prefix routes like its root form — tailscale serve may
/// forward the mount either stripped or intact, and one strip at the one
/// dispatch point covers both. Segment-boundary checked: `/cawx` is a
/// different path and is NOT stripped. Unset = unchanged.
fn strip_base_prefix<'a>(base: &str, path: &'a str) -> std::borrow::Cow<'a, str> {
    if base.is_empty() {
        return std::borrow::Cow::Borrowed(path);
    }
    match path.strip_prefix(base) {
        // The bare mount point itself serves the root surface.
        Some("") => std::borrow::Cow::Borrowed("/"),
        Some(rest) if rest.starts_with('/') => std::borrow::Cow::Borrowed(rest),
        _ => std::borrow::Cow::Borrowed(path),
    }
}

/// Bake the serve prefix into the SPA shell's absolute emission sites. The
/// Kit shell's client-facing URLs, all of them root-absolute and all of them
/// broken under a mount: the `/_app/…` modulepreload + stylesheet `href`s,
/// the inline bootstrap's dynamic `import("/_app/…")` calls, and the
/// SvelteKit runtime base (`__sveltekit_… = { base: "", … }`) that
/// client-side navigation resolves against. Only these three exact shapes
/// are rewritten — anything else in the document passes through untouched,
/// and the count-pinning wire test trips if a future build gains a shape
/// this misses. Empty base = the bytes UNCHANGED (the unset contract).
///
/// The rewrite changes the inline bootstrap's bytes, so the CSP hash source
/// must be computed over the REWRITTEN document (`prepare_shell`), never
/// the raw asset — a hash of stale bytes is the CUA-1 blank-page defect.
fn apply_base_to_html(html: &[u8], base: &str) -> Vec<u8> {
    if base.is_empty() {
        return html.to_vec();
    }
    // The one path-join in the module: both shell shapes join `/_app/`
    // onto the mount through `with_base`.
    let app_prefix = with_base(base, "/_app/");
    String::from_utf8_lossy(html)
        .replace("href=\"/_app/", &format!("href=\"{app_prefix}"))
        .replace("import(\"/_app/", &format!("import(\"{app_prefix}"))
        .replace("base: \"\"", &format!("base: \"{base}\""))
        .into_bytes()
}

/// Bake the serve prefix into a served JS chunk's fetch targets. The build
/// bakes root-relative `/api/…` literals (all of them quoted — the API
/// calls go through `transport.js api(path)`; today's build emits backtick
/// template literals, the single/double-quote shapes are covered for future
/// builds). The quote is part of the needle so a `/api/` inside a longer
/// string (`"docs/api/x"`) is never touched. Empty base = unchanged.
fn apply_base_to_js(js: &[u8], base: &str) -> Vec<u8> {
    if base.is_empty() {
        return js.to_vec();
    }
    let api_prefix = with_base(base, "/api/");
    let s = String::from_utf8_lossy(js);
    let out = ["'", "\"", "`"].iter().fold(s.into_owned(), |acc, q| {
        acc.replace(&format!("{q}/api/"), &format!("{q}{api_prefix}"))
    });
    out.into_bytes()
}

// ---------------------------------------------------------------------------
// CSP for HTML responses (CUA-1)
//
// `script-src 'self'` refuses the SvelteKit shell's inline `__sveltekit`
// bootstrap in every real browser (blank page — live-confirmed CUA-1; all
// earlier gates were green because jsdom never loads over HTTP). Instead
// of `unsafe-inline`, every HTML response carries `script-src` augmented
// with one `'sha256-<b64>'` source per inline script in the SERVED shell.
// The browser hashes the EXACT bytes between the tags — leading newline
// and trailing spaces included — so the extraction must be byte-exact.
// ---------------------------------------------------------------------------

/// First occurrence of `needle` in `haystack` (byte-exact; the shell is
/// ASCII/UTF-8, so byte offsets slice the original buffer directly).
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// True when a `<script …>` open tag carries a `src=` attribute: an
/// external script has no inline body for the browser to hash. Detected
/// as whitespace-preceded `src=` on the lowercased tag, so a value like
/// `data-x="src="` (preceded by a quote) does not match.
fn open_tag_has_src(lowercased_open_tag: &[u8]) -> bool {
    let mut from = 0;
    while let Some(rel) = find_bytes(&lowercased_open_tag[from..], b"src=") {
        let at = from + rel;
        let prev = if at == 0 {
            b'<'
        } else {
            lowercased_open_tag[at - 1]
        };
        if prev.is_ascii_whitespace() {
            return true;
        }
        from = at + 4;
    }
    false
}

/// Inline `<script>` bodies in an HTML document, BYTE-EXACT as they appear
/// between the open and close tags — the bytes the browser hashes. A
/// script counts as inline when its open tag carries no `src=`; each
/// element ends at its FIRST closing tag, exactly where the HTML parser
/// would end it. Sufficient for the generated Kit shell (plain generated
/// markup, never `<script>` text inside script strings); not a general
/// HTML parser.
fn inline_script_bodies(html: &[u8]) -> Vec<&[u8]> {
    let lower = html.to_ascii_lowercase();
    let mut bodies = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = find_bytes(&lower[cursor..], b"<script") {
        let tag_start = cursor + rel;
        let Some(gt_rel) = find_bytes(&lower[tag_start..], b">") else {
            break; // truncated tag — treat the rest as markup, not script
        };
        let tag_end = tag_start + gt_rel; // index of the `>`
        let inline = !open_tag_has_src(&lower[tag_start..=tag_end]);
        let body_end = match find_bytes(&lower[tag_end..], b"</script>") {
            Some(close_rel) => tag_end + close_rel,
            // Browser parity (CUA-1 review): an unterminated inline <script>
            // runs to EOF in every real HTML parser — the rest of the
            // document IS script content, so it must be hashed, not
            // silently left under a plain script-src.
            None if inline => {
                bodies.push(&html[tag_end + 1..]);
                break;
            }
            None => break, // unterminated EXTERNAL script tag: no inline body
        };
        if inline {
            bodies.push(&html[tag_end + 1..body_end]);
        }
        cursor = body_end + b"</script>".len();
    }
    bodies
}

/// sha256 → STANDARD-alphabet base64 (padded): the CSP hash-source
/// encoding browsers compute for inline content.
fn sha256_b64(data: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(sha256(data))
}

/// The HTML CSP: `WEB_DASHBOARD_CSP` with one `'sha256-<b64>'` source per
/// inline script in the SERVED shell, appended to the `script-src`
/// directive. None = no inline script in the shell (or the base const lost
/// its `script-src` directive) — the caller falls back to the unmodified
/// const and logs loudly; a CSP that silently blocks hydration is the CUA-1
/// defect class.
fn html_csp_with_inline_hashes(shell: &[u8]) -> Option<String> {
    let bodies = inline_script_bodies(shell);
    if bodies.is_empty() {
        return None;
    }
    let start = WEB_DASHBOARD_CSP.find("script-src")?;
    let end = start
        + WEB_DASHBOARD_CSP[start..]
            .find(';')
            .unwrap_or(WEB_DASHBOARD_CSP.len() - start);
    let mut csp = String::with_capacity(WEB_DASHBOARD_CSP.len() + bodies.len() * 64);
    csp.push_str(&WEB_DASHBOARD_CSP[..end]);
    for body in &bodies {
        csp.push_str(" 'sha256-");
        csp.push_str(&sha256_b64(body));
        csp.push('\'');
    }
    csp.push_str(&WEB_DASHBOARD_CSP[end..]);
    Some(csp)
}

async fn spa_fallback(State(dash): State<Arc<DashboardState>>, req: Request) -> Response {
    // FE-CAW-BASEPATH: one strip at the one dispatch point — a request that
    // arrived WITH the mount prefix routes like its root form (serve may
    // strip the prefix before proxying; direct callers may keep it).
    // `/cawx` is a different path and is NOT stripped (segment boundary).
    // Unset = unchanged (byte-identical dispatch).
    let routed = strip_base_prefix(&dash.base, req.uri().path());
    let path: &str = routed.as_ref();
    // Known asset first (script/css/img URLs from the served index).
    if let Some(clean) = normalize_spa_path(path) {
        if let Some(mut asset) = dash.assets.lookup(&clean) {
            // The served JS chunks' fetch targets are root-relative; bake
            // the mount into the bytes exactly like the shell below. HTML
            // assets get the same treatment (none exist in the Kit build
            // today — the shell is the fallback path — but an .html asset
            // served by name must carry the mount like the shell does).
            if asset.mime.contains("text/html") {
                asset.body = apply_base_to_html(&asset.body, &dash.base);
            } else if asset.mime.contains("javascript") {
                asset.body = apply_base_to_js(&asset.body, &dash.base);
            }
            return dash.serve_html_or_asset(asset, false, &clean);
        }
    }
    // SPA fallback: every unknown path gets the app shell, which routes
    // client-side. (Unknown /api/* paths land here too — they serve the
    // public shell, never data; the token gate owns the data routes.)
    // LOCK-FIRST: the shell carries the dashboard marker so the SPA can
    // tell "raw URL on the daemon" (render the lock screen) apart from
    // "npm dev/preview origin" (render the demo) with no token and no
    // probe request.
    match dash.assets.lookup("index.html") {
        Some(asset) => dash.serve_html_or_asset(dash.prepare_shell(asset), true, ""),
        None => (StatusCode::NOT_FOUND, "dashboard assets missing").into_response(),
    }
}

/// LOCK-FIRST: the serve-time marker injected into every SPA shell this
/// daemon serves. The SPA's transport detection reads it from the DOM —
/// present means "this page came from the daemon, a tokenless raw URL is
/// the web dashboard"; absent (the raw `app.html` behind `npm run
/// dev`/preview, or the Tauri webview, which never reaches this server)
/// keeps the demo transport. Injected OUTSIDE any <script>, so the CUA-1
/// inline-script CSP hashes — computed over the unmodified asset — still
/// cover exactly the bytes a browser executes.
const SHELL_MARKER: &str = "<meta name=\"caw-web-dashboard\" content=\"lock-first\" />";

fn inject_shell_marker(mut asset: AssetFile) -> AssetFile {
    if asset.mime.contains("text/html") {
        let at = find_bytes(&asset.body, b"<head>");
        if let Some(at) = at {
            let after = at + b"<head>".len();
            let mut marked = Vec::with_capacity(asset.body.len() + SHELL_MARKER.len());
            marked.extend_from_slice(&asset.body[..after]);
            marked.extend_from_slice(SHELL_MARKER.as_bytes());
            marked.extend_from_slice(&asset.body[after..]);
            asset.body = marked;
        }
        // No <head> in the shell: serve it unmarked (the SPA then behaves
        // as before this change — tokenless visits fall back to demo, and
        // the ?t= flow still works). The generated Kit shell always has
        // one; this is the fail-toward-old-behavior arm, not a silent
        // break.
    }
    asset
}

impl DashboardState {
    /// The served shell bytes: the LOCK-FIRST marker meta, then the
    /// base-aware rewrites — ALWAYS through this one path, because the CSP
    /// hash source (`html_csp`) is computed over exactly these bytes and
    /// the hashes must cover what the browser executes (CUA-1). With the
    /// base unset this is byte-identical to the historical
    /// `inject_shell_marker` output.
    fn prepare_shell(&self, mut asset: AssetFile) -> AssetFile {
        asset = inject_shell_marker(asset);
        if asset.mime.contains("text/html") {
            asset.body = apply_base_to_html(&asset.body, &self.base);
        }
        asset
    }

    /// CSP for HTML responses (CUA-1): the app CSP augmented with one
    /// 'sha256-…' source per inline script in the SERVED shell — the
    /// marker-injected, base-rewritten bytes, never the raw asset (a base
    /// rewrite changes the inline bootstrap, and a hash of stale bytes
    /// blank-pages the dashboard). The embedded bundle is immutable for the
    /// process lifetime and the base is fixed per process, so the value is
    /// computed once and cached; a directory source (tests) can change, so
    /// it recomputes per HTML response. Missing shell or no inline script →
    /// the unmodified app CSP plus a loud log (once per process) — never a
    /// silently blocking CSP.
    fn html_csp(&self) -> String {
        let compute = || match self.assets.lookup("index.html") {
            Some(shell) => html_csp_with_inline_hashes(&self.prepare_shell(shell).body)
                .unwrap_or_else(|| {
                    static LOGGED: AtomicBool = AtomicBool::new(false);
                    if !LOGGED.swap(true, Ordering::Relaxed) {
                        eprintln!(
                            "web dashboard CSP: no inline <script> found in the served \
                             index.html — serving the plain app CSP; if the SPA shell regains \
                             an inline bootstrap it will not hydrate in real browsers (CUA-1)"
                        );
                    }
                    WEB_DASHBOARD_CSP.to_string()
                }),
            None => {
                static LOGGED: AtomicBool = AtomicBool::new(false);
                if !LOGGED.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "web dashboard CSP: index.html missing from the asset source — \
                         serving the plain app CSP (CUA-1 fallback)"
                    );
                }
                WEB_DASHBOARD_CSP.to_string()
            }
        };
        if self.assets.immutable() {
            self.html_csp.get_or_init(compute).clone()
        } else {
            compute()
        }
    }

    /// Serve an asset; HTML responses (the shell and any .html) carry the
    /// conservative CSP — the app CSP minus the IPC directives a daemon
    /// page has no business having, hash-augmented for the shell's inline
    /// bootstrap (`html_csp`, CUA-1). Hashed immutable assets get a
    /// long-lived public cache header, overriding the middleware's
    /// no-store default (the handler sets the value first; the middleware
    /// only fills a missing one) (WD-F5).
    fn serve_html_or_asset(&self, asset: AssetFile, force_csp: bool, path: &str) -> Response {
        let is_html = asset.mime.contains("text/html");
        let mut resp = ([(header::CONTENT_TYPE, asset.mime.as_str())], asset.body).into_response();
        if is_html || force_csp {
            if let Ok(value) = HeaderValue::from_str(&self.html_csp()) {
                resp.headers_mut()
                    .insert(header::CONTENT_SECURITY_POLICY, value);
            }
        }
        if path.starts_with("_app/immutable/") {
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            );
        }
        resp
    }
}

// ---------------------------------------------------------------------------
// Tray integration
// ---------------------------------------------------------------------------

/// (label, enabled) for the tray's dashboard item, per listener state.
pub fn tray_item(app: &tauri::AppHandle) -> (String, bool) {
    let Some(info) = app.try_state::<DashboardRuntime>() else {
        return ("Web dashboard off".to_string(), false);
    };
    if !info.enabled {
        return ("Web dashboard off".to_string(), false);
    }
    if !info.listening.load(Ordering::Relaxed) {
        return ("Web dashboard starting…".to_string(), false);
    }
    ("Web dashboard — copy URL".to_string(), true)
}

/// Tray "Web dashboard — copy URL" click: put the dashboard URL on the
/// clipboard. No-op (with a loud log on clipboard failure) when the
/// listener isn't up.
pub fn copy_dashboard_url(app: &tauri::AppHandle) {
    let Some(info) = app.try_state::<DashboardRuntime>() else {
        return;
    };
    if !info.listening.load(Ordering::Relaxed) {
        return;
    }
    let st_state = app.try_state::<Arc<contributor::AppState>>();
    let method_configured = st_state
        .as_ref()
        .map(|st| web_auth::auth_gate_active(st.inner().data_dir()))
        .unwrap_or(false);
    // FE-CAW-BASEPATH: the copied URL must include the serve mount (the
    // listener answers both forms, but the shared 443 front routes the bare
    // root path to a different surface).
    let base_path = st_state
        .as_ref()
        .and_then(|st| crate::settings::serve_base_path_from(&st.settings_snapshot()))
        .unwrap_or_default();
    let url = dashboard_url(
        info.port,
        &info.host,
        &base_path,
        &info.token,
        method_configured,
    );
    use tauri_plugin_clipboard_manager::ClipboardExt;
    if let Err(e) = app.clipboard().write_text(url) {
        eprintln!("web dashboard URL copy failed: {e}");
    }
}

// ---------------------------------------------------------------------------
// Tauri commands — the trust-anchor surface (window-only auth configuration)
//
// Invoke-shape contract (grep both sides when the frontend lands): JS sends
// camelCase TOP-LEVEL keys — `invoke('remove_webauthn_key', { credentialId })`.
// None of these commands exist on the HTTP surface; the web side can list
// labels only (through SettingsView) and can never mutate auth config.
// ---------------------------------------------------------------------------

/// Settings ▸ "Register security key": open the ONE-TIME 10-minute
/// registration window. The returned token is shown/copied in the dialog
/// and pasted into the dashboard's registration form (the operator's real
/// browser — WebKitGTK WebAuthn is deliberately avoided). Never persisted;
/// minting again replaces the previous window; completing a registration
/// burns it. Harmless when the listener is off (nothing can complete it).
#[derive(Serialize)]
pub struct KeyRegistrationOut {
    pub token: String,
    /// Unix seconds — display only.
    pub expires_at: i64,
}

#[tauri::command]
pub fn start_key_registration(app: tauri::AppHandle) -> Result<KeyRegistrationOut, String> {
    let auth = app.state::<Arc<AuthStore>>();
    auth.open_registration_window(web_auth::now_ms())
        .map(|(token, expires_at)| KeyRegistrationOut { token, expires_at })
        .ok_or_else(|| "could not mint a registration token".to_string())
}

/// A registered key as the SETTINGS WINDOW sees it (ids included — the
/// window is the trust anchor and removal needs a stable handle). The HTTP
/// settings-view carries labels only; this type never crosses the wire.
#[derive(Serialize)]
pub struct WebAuthnKeyOut {
    pub credential_id: String,
    pub label: String,
    pub rp_id: String,
    pub created_at: i64,
}

fn keys_out(dir: &Path) -> Vec<WebAuthnKeyOut> {
    web_auth::list_credentials(dir)
        .into_iter()
        .map(|c| WebAuthnKeyOut {
            credential_id: c.credential_id,
            label: c.label,
            rp_id: c.rp_id,
            created_at: c.created_at,
        })
        .collect()
}

#[tauri::command]
pub fn list_webauthn_keys(app: tauri::AppHandle) -> Vec<WebAuthnKeyOut> {
    let st = app.state::<Arc<contributor::AppState>>();
    keys_out(st.data_dir())
}

/// Remove a key WITHOUT the key present — the lost-Yubikey escape hatch.
/// Any auth-config weakening revokes live dashboard sessions.
#[tauri::command]
pub fn remove_webauthn_key(
    app: tauri::AppHandle,
    credential_id: String,
) -> Result<Vec<WebAuthnKeyOut>, String> {
    let st = app.state::<Arc<contributor::AppState>>();
    if !web_auth::remove_credential(st.data_dir(), &credential_id)? {
        return Err("no such security key".to_string());
    }
    if let Some(auth) = app.try_state::<Arc<AuthStore>>() {
        auth.revoke_all_sessions();
    }
    Ok(keys_out(st.data_dir()))
}

/// Revoke every live dashboard session after an auth-config change made
/// through the window (password set/removed, key removed). Adding a key
/// does NOT revoke — a live unlock stays valid.
pub(crate) fn revoke_all_sessions(app: &tauri::AppHandle) {
    if let Some(auth) = app.try_state::<Arc<AuthStore>>() {
        auth.revoke_all_sessions();
    }
}

// ---------------------------------------------------------------------------
// Tests — in-process axum + reqwest against an ephemeral loopback port
// (the FixtureServer doctrine: ephemeral port, real HTTP, no mocks of the
// thing under test). The run/pause capture uses a bound-but-deaf socket as
// coordinator: connections succeed (the kernel holds them in the listen
// backlog) and requests never answer, so the loop stays in Running for the
// client lib's full 10 s timeout — plenty of determinism for a pause.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{default_web_dashboard_port, GuiSettings};
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener as StdListener;

    /// Directory-backed asset source for tests (production uses the Tauri
    /// embedded resolver, which needs an AppHandle no test has).
    struct DirAssets {
        root: std::path::PathBuf,
    }

    fn mime_for_ext(name: &str) -> &'static str {
        match name.rsplit('.').next().unwrap_or("") {
            "html" => "text/html",
            "js" => "text/javascript",
            "css" => "text/css",
            "json" => "application/json",
            "svg" => "image/svg+xml",
            "png" => "image/png",
            "ico" => "image/x-icon",
            "woff2" => "font/woff2",
            _ => "application/octet-stream",
        }
    }

    impl AssetSource for DirAssets {
        fn lookup(&self, path: &str) -> Option<AssetFile> {
            let full = self.root.join(path);
            // Defense in depth behind normalize_spa_path: never escape root.
            if !full.starts_with(&self.root) {
                return None;
            }
            let body = std::fs::read(&full).ok()?;
            Some(AssetFile {
                body,
                mime: mime_for_ext(path).to_string(),
            })
        }
    }

    struct TestServer {
        base: String,
        token: String,
        port: u16,
        auth: Arc<web_auth::AuthStore>,
        client: reqwest::Client,
    }

    fn dash_settings(coordinator: &str) -> GuiSettings {
        let mut s = GuiSettings::defaults_from_env();
        s.coordinator_url = coordinator.to_string();
        s
    }

    /// Ephemeral loopback listener + real router. `host` is the configured
    /// web_dashboard_host under test; `base_path` the configured
    /// web_dashboard_serve_base_path ("" = unset).
    async fn spawn_server(
        st: Arc<contributor::AppState>,
        files: Vec<(&str, &str)>,
        host: &str,
    ) -> TestServer {
        spawn_server_with_base(st, files, host, "").await
    }

    /// FE-CAW-BASEPATH: the same server with a serve mount configured —
    /// the wire tests for both-forms serving / emission rewriting run here.
    async fn spawn_server_with_base(
        st: Arc<contributor::AppState>,
        files: Vec<(&str, &str)>,
        host: &str,
        base_path: &str,
    ) -> TestServer {
        // {pid}-{now_ms} alone collided when parallel tests built servers in
        // the same millisecond — one test's real index.html then overwrote
        // another's fixture mid-run (observed as a flaky CSP fallback
        // assertion). The counter makes the root unique per call.
        static SERVER_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "lhc-webdash-assets-{}-{}-{}",
            std::process::id(),
            now_ms(),
            SERVER_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).expect("asset root");
        for (name, body) in &files {
            let full = root.join(name);
            std::fs::create_dir_all(full.parent().expect("parent")).expect("asset dir");
            std::fs::write(&full, body).expect("asset write");
        }

        let listener = bind_loopback(0).await.expect("ephemeral bind");
        let port = listener.local_addr().expect("addr").port();
        let token = generate_token().expect("token");
        let auth = Arc::new(web_auth::AuthStore::new());
        let dash = Arc::new(DashboardState {
            st,
            auth: auth.clone(),
            token: token.clone(),
            port,
            host: host.to_string(),
            base: base_path.to_string(),
            assets: Arc::new(DirAssets { root }),
            html_csp: OnceLock::new(),
        });
        let app = build_router(dash);
        tauri::async_runtime::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .expect("test server stopped cleanly");
        });
        TestServer {
            base: format!("http://127.0.0.1:{port}"),
            token,
            port,
            auth,
            client: reqwest::Client::builder().build().expect("client"),
        }
    }

    /// A bound-but-deaf socket: kernel accepts (backlog), nobody answers.
    /// The run loop's first coordinator call hangs on its client timeout,
    /// keeping phase == Running while the test drives pause.
    struct DeafCoordinator(StdListener);

    impl DeafCoordinator {
        fn spawn() -> Self {
            let listener = StdListener::bind("127.0.0.1:0").expect("deaf bind");
            Self(listener)
        }
        fn url(&self) -> String {
            format!(
                "http://127.0.0.1:{}",
                self.0.local_addr().expect("addr").port()
            )
        }
    }

    /// Simulated browser POST: loopback origin, JSON content type. The body
    /// carries `{"action": …}` — the only field the route parses.
    async fn browser_post(
        srv: &TestServer,
        origin: Option<&str>,
        content_type: &str,
        body: &str,
    ) -> reqwest::Response {
        let mut req = srv
            .client
            .post(format!("{}/api/run-pause", srv.base))
            .query(&[("t", srv.token.as_str())])
            .header(header::CONTENT_TYPE, content_type)
            .body(body.to_string());
        if let Some(o) = origin {
            req = req.header(header::ORIGIN, o);
        }
        req.send().await.expect("post send")
    }

    fn loopback_origin(port: u16) -> String {
        format!("http://127.0.0.1:{port}")
    }

    fn now_ms() -> u128 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    }

    #[test]
    fn token_gate_401s_and_accepts_query_and_bearer() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join("lhc-webdash-token-test");
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![("index.html", "<html>d</html>")], "").await;

            // Missing token → 401 on every /api route.
            for path in ["/api/status", "/api/settings-view", "/api/community-stats"] {
                let r = srv
                    .client
                    .get(format!("{}{path}", srv.base))
                    .send()
                    .await
                    .expect("get");
                assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{path} without token");
            }
            // Wrong token → 401.
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .query(&[("t", "00".repeat(32))])
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "wrong token");

            // Accepted shape 1: ?t= query.
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK, "?t= accepted");
            let body = r.text().await.expect("body");
            assert!(body.contains("\"phase\""), "status payload shape: {body}");

            // Accepted shape 2: Authorization: Bearer.
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .header(header::AUTHORIZATION, format!("Bearer {}", srv.token))
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK, "bearer accepted");

            // Read-only community route answers too (unroutable coordinator
            // → cache-miss fetch fails fast on loopback → JSON null, 200).
            let r = srv
                .client
                .get(format!("{}/api/community-stats", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.text().await.expect("body").trim(), "null");

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn host_allow_list_421s_evil_and_accepts_configured() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join("lhc-webdash-host-test");
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let configured = "box.example.test";
            let srv = spawn_server(st, vec![], configured).await;

            let get_with_host = |host: Option<String>| {
                let client = &srv.client;
                let base = srv.base.clone();
                let token = srv.token.clone();
                async move {
                    let mut req = client
                        .get(format!("{base}/api/status"))
                        .query(&[("t", token.as_str())]);
                    if let Some(h) = host {
                        req = req.header(header::HOST, h);
                    }
                    req.send().await.expect("get")
                }
            };

            // Evil Host (the DNS-rebinding shape) → 421.
            let r = get_with_host(Some("evil.example.test".to_string())).await;
            assert_eq!(r.status(), StatusCode::MISDIRECTED_REQUEST, "evil host");

            // The configured ts.net-style host is allowed verbatim.
            let r = get_with_host(Some(configured.to_string())).await;
            assert_eq!(r.status(), StatusCode::OK, "configured host");

            // So are the loopback forms, case-insensitively.
            let r = get_with_host(Some(format!("LOCALHOST:{}", srv.port))).await;
            assert_eq!(r.status(), StatusCode::OK, "localhost form");
            let r = get_with_host(Some(format!("127.0.0.1:{}", srv.port))).await;
            assert_eq!(r.status(), StatusCode::OK, "loopback form");
            let r = get_with_host(Some(format!("127.0.0.1:{}", srv.port + 1))).await;
            assert_eq!(r.status(), StatusCode::MISDIRECTED_REQUEST, "wrong port");

            // The 421 covers the SPA too — a rebinding browser never even
            // gets the page.
            let r = srv
                .client
                .get(format!("{}/", srv.base))
                .header(header::HOST, "evil.example.test")
                .send()
                .await
                .expect("get");
            assert_eq!(
                r.status(),
                StatusCode::MISDIRECTED_REQUEST,
                "evil host on SPA"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn origin_and_content_type_gate_run_pause() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join("lhc-webdash-origin-test");
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![], "").await;
            let origin = loopback_origin(srv.port);

            // No Origin → 403 (browsers always send it on POST).
            let r = browser_post(&srv, None, "application/json", r#"{"action":"start"}"#).await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "missing origin");

            // Evil origin → 403.
            let r = browser_post(
                &srv,
                Some("https://evil.example.test"),
                "application/json",
                r#"{"action":"start"}"#,
            )
            .await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "evil origin");

            // Non-JSON content type → 415.
            let r = browser_post(&srv, Some(origin.as_str()), "text/plain", "action=start").await;
            assert_eq!(
                r.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "non-JSON body"
            );

            // Bad JSON → 400; unknown action → 400.
            let r = browser_post(&srv, Some(origin.as_str()), "application/json", "{nope").await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "bad JSON");
            let r = browser_post(
                &srv,
                Some(origin.as_str()),
                "application/json",
                r#"{"action":"restart"}"#,
            )
            .await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "unknown action");
            let body = r.json::<serde_json::Value>().await.expect("json");
            assert_eq!(body["ok"], false);
            assert!(
                body["error"].as_str().expect("err msg").contains("start"),
                "error names the accepted actions"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The 64 KiB body cap bites: an oversized POST is refused 413 BEFORE
    /// deserialization (CodeQL rust/unsafe-deserialization hardening),
    /// while normal-sized bodies still reach the handler (400 unknown
    /// action, not 413).
    #[test]
    fn body_cap_rejects_oversized_post_bodies() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join("lhc-webdash-bodycap-test");
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![], "").await;
            let origin = loopback_origin(srv.port);

            let oversized = format!(
                "{{\"action\":\"start\",\"pad\":\"{}\"}}",
                "x".repeat(80 * 1024)
            );
            let r = browser_post(&srv, Some(origin.as_str()), "application/json", &oversized).await;
            assert_eq!(
                r.status(),
                StatusCode::PAYLOAD_TOO_LARGE,
                "body over 64 KiB must be refused before parsing"
            );

            // Control: a small body passes the cap and hits the handler.
            let r = browser_post(&srv, Some(origin.as_str()), "application/json", r#"{nope"#).await;
            assert_eq!(
                r.status(),
                StatusCode::BAD_REQUEST,
                "small bodies still parse"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The wire-capture: POST /api/run-pause drives the SAME begin_run /
    /// pause_user paths the tray menu uses. A deaf coordinator (bound,
    /// never answering) holds the loop in Running: the runner's first
    /// register call stays pending for the full `http_timeout_secs` (60 s),
    /// which is forever on test timescales. The Paused *settle* after a
    /// user stop is the lifecycle test's proven territory — this test
    /// captures the WIRE (which functions the route actually hits).
    #[test]
    fn run_pause_route_captures_the_tray_wire() {
        tauri::async_runtime::block_on(async {
            let deaf = DeafCoordinator::spawn();
            let dir = std::env::temp_dir().join("lhc-webdash-runpause-test");
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings(&deaf.url()),
                None,
            ));
            assert_eq!(st.phase(), contributor::Phase::Idle);
            let srv = spawn_server(st.clone(), vec![], "").await;
            let origin = loopback_origin(srv.port);

            // START leg: accepted, and the phase leaves Idle on the real
            // wire (Idle → Starting → Running as begin_run spawns the
            // runner against the deaf coordinator).
            let r = browser_post(
                &srv,
                Some(origin.as_str()),
                "application/json",
                r#"{"action":"start"}"#,
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK);
            let out = r.json::<serde_json::Value>().await.expect("json");
            assert_eq!(out["ok"], true);
            assert_eq!(out["action"], "start");

            let deadline = now_ms() + 10_000;
            loop {
                let p = st.phase();
                if p == contributor::Phase::Running {
                    break;
                }
                assert!(
                    now_ms() < deadline,
                    "route start never reached begin_run (phase {p:?})"
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }

            // PAUSE leg: the route lands on st.pause_user() — stop_loop
            // flips the phase and records the USER reason SYNCHRONOUSLY
            // before the 200 goes out, so both hold the moment the client
            // sees the response. Exactly the tray Pause item's wire.
            let r = browser_post(
                &srv,
                Some(origin.as_str()),
                "application/json",
                r#"{"action":"pause"}"#,
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK, "pause accepted");
            let out = r.json::<serde_json::Value>().await.expect("json");
            assert_eq!(out["ok"], true);
            assert_eq!(out["action"], "pause");
            assert_eq!(
                st.phase(),
                contributor::Phase::Stopping,
                "stop_loop flipped the phase synchronously"
            );
            assert_eq!(
                st.pause_reason_value(),
                contributor::PAUSE_USER,
                "HTTP pause must record the USER reason — the tray's wire"
            );

            // A pause while Stopping is a 409 carrying stop_loop's wording.
            let r = browser_post(
                &srv,
                Some(origin.as_str()),
                "application/json",
                r#"{"action":"pause"}"#,
            )
            .await;
            assert_eq!(r.status(), StatusCode::CONFLICT);
            let body = r.json::<serde_json::Value>().await.expect("json");
            assert_eq!(body["ok"], false);
            assert!(
                body["error"]
                    .as_str()
                    .expect("err")
                    .contains("already stopping"),
                "refusal wording comes from stop_loop"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// GET /api/settings-view serves the EXACT payload get_settings_view
    /// serves the webview — including the secret scrub: the stored LLM api
    /// key appears only as the presence flag, never as bytes.
    #[test]
    fn settings_view_via_http_keeps_the_scrub_parity() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join("lhc-webdash-scrub-test");
            let _ = std::fs::remove_dir_all(&dir);
            let mut s = dash_settings("http://127.0.0.1:1");
            s.local_model.mode = crate::settings::LlmMode::Custom;
            s.local_model.endpoint = "http://127.0.0.1:1234/v1".to_string();
            s.local_model.model_name = "test-model".to_string();
            s.capabilities.classify = true;
            let st = Arc::new(contributor::AppState::new(dir.clone(), s, None));
            // A stored key the view must never echo.
            crate::settings::write_llm_key(&dir, Some("sk-super-secret-value-0123456789"))
                .expect("write key");

            let srv = spawn_server(st.clone(), vec![], "").await;
            let http = srv
                .client
                .get(format!("{}/api/settings-view", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("get");
            assert_eq!(http.status(), StatusCode::OK);
            let body = http.text().await.expect("body");

            let direct = serde_json::to_string(&contributor::settings_view(&st)).expect("direct");
            // Parity: the HTTP payload is byte-identical to the command's.
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&body).expect("http json"),
                serde_json::from_str::<serde_json::Value>(&direct).expect("direct json"),
                "HTTP settings-view must equal the get_settings_view payload"
            );

            // Scrub: presence flag is true, key bytes are nowhere.
            let v: serde_json::Value = serde_json::from_str(&body).expect("parse");
            assert_eq!(v["llm"]["api_key_present"], true, "presence flag carried");
            assert!(
                !body.contains("sk-super-secret-value"),
                "api key bytes must never appear in the HTTP view"
            );
            // Contract key stays write-only: only the tail is displayed.
            assert!(v["public_key_tail"].is_string());
            assert!(v.get("public_key_hex").is_none(), "full key never in view");

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn spa_serves_assets_and_falls_back_to_index() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join("lhc-webdash-spa-test");
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(
                st,
                vec![
                    ("index.html", "<html><body>app shell</body></html>"),
                    ("assets/app-123.js", "console.log('bundled');"),
                ],
                "",
            )
            .await;

            // Root → index.html with the conservative CSP.
            let r = srv.client.get(srv.base.clone()).send().await.expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(
                r.headers()
                    .get(header::CONTENT_SECURITY_POLICY)
                    .and_then(|v| v.to_str().ok()),
                Some(WEB_DASHBOARD_CSP),
                "CSP on the HTML shell"
            );
            assert!(r
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .expect("ct")
                .starts_with("text/html"));

            // Known asset path → exact bytes, no CSP needed on non-HTML.
            let r = srv
                .client
                .get(format!("{}/assets/app-123.js", srv.base))
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.text().await.expect("body"), "console.log('bundled');");

            // Unknown SPA route → index.html fallback (client-side routing).
            let r = srv
                .client
                .get(format!("{}/some/deep/route", srv.base))
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            assert!(r.text().await.expect("body").contains("app shell"));

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn spa_path_normalizer_refuses_traversal() {
        assert_eq!(normalize_spa_path("/"), None);
        assert_eq!(normalize_spa_path(""), None);
        assert_eq!(normalize_spa_path("/../settings.json"), None);
        assert_eq!(normalize_spa_path("/a/../../etc/passwd"), None);
        assert_eq!(normalize_spa_path("/a\\b.js"), None);
        assert_eq!(
            normalize_spa_path("/assets/app-123.js").as_deref(),
            Some("assets/app-123.js")
        );
        // A backslash path is refused, not normalized into a separator.
        assert_eq!(normalize_spa_path("..\\settings.json"), None);
    }

    #[test]
    fn token_file_is_0600_and_token_is_64_hex() {
        let dir = std::env::temp_dir().join("lhc-webdash-tokenfile-test");
        let _ = std::fs::remove_dir_all(&dir);
        let token = generate_token().expect("rng");
        assert_eq!(token.len(), 64, "32 bytes hex");
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));
        write_token_file(&dir, &token).expect("write");
        assert_eq!(
            std::fs::read_to_string(token_path(&dir)).expect("read"),
            token
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(token_path(&dir))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "token file carries credentials-class perms");
        }
        // Two sessions never share a token.
        let other = generate_token().expect("rng");
        assert_ne!(token, other);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tray_url_shape_follows_the_host_setting_and_lock_first_state() {
        // No method yet → the token rides the query string (first-run
        // association; a fresh install has no other way in).
        assert_eq!(
            dashboard_url(8420, "", "", "ab".repeat(32).as_str(), false),
            format!("http://127.0.0.1:8420/?t={}", "ab".repeat(32))
        );
        assert_eq!(
            dashboard_url(
                8420,
                " box.example.test ",
                "",
                "cd".repeat(32).as_str(),
                false
            ),
            format!("https://box.example.test/?t={}", "cd".repeat(32))
        );
        // LOCK-FIRST: a method configured → the RAW URL is the bookmark
        // (the bootstrap token rotates every start, so the query form was
        // never bookmarkable anyway; the key/password is the gate).
        assert_eq!(
            dashboard_url(8420, "", "", "ab".repeat(32).as_str(), true),
            "http://127.0.0.1:8420/"
        );
        assert_eq!(
            dashboard_url(8420, "box.example.test", "", "cd".repeat(32).as_str(), true),
            "https://box.example.test/"
        );
        // No usable token → raw either way (nothing to append).
        assert_eq!(
            dashboard_url(8420, "", "", "", false),
            "http://127.0.0.1:8420/"
        );
        // FE-CAW-BASEPATH: the serve mount rides the tray URL — the shared
        // 443 front routes the bare root to a different surface.
        assert_eq!(
            dashboard_url(8420, "", "/caw", "ab".repeat(32).as_str(), false),
            format!("http://127.0.0.1:8420/caw/?t={}", "ab".repeat(32))
        );
        assert_eq!(
            dashboard_url(
                8420,
                "box.example.test",
                "/caw",
                "cd".repeat(32).as_str(),
                true
            ),
            "https://box.example.test/caw/"
        );
    }

    #[test]
    fn web_dashboard_defaults_and_settings_mirror() {
        let s = GuiSettings::defaults_from_env();
        assert!(!s.web_dashboard_enabled, "stock install: no listener");
        assert_eq!(s.web_dashboard_port, default_web_dashboard_port());
        assert_eq!(s.web_dashboard_host, "");
        // serde defaults on a pre-WD-1 file (unknown-key tolerance tested in
        // settings.rs; this pins the values the defaults resolve to).
        let legacy: GuiSettings = serde_json::from_str(
            r#"{"coordinator_url":"https://example.test","public_key_hex":"","concurrency":2,"dry_run":false}"#,
        )
        .expect("legacy parse");
        assert!(!legacy.web_dashboard_enabled);
        assert_eq!(legacy.web_dashboard_port, default_web_dashboard_port());
        assert_eq!(legacy.web_dashboard_host, "");
    }

    #[test]
    fn csp_is_the_app_csp_without_ipc_directives() {
        assert!(!WEB_DASHBOARD_CSP.contains("ipc"), "no ipc directives");
        assert!(
            WEB_DASHBOARD_CSP.contains("script-src 'self'"),
            "script-src is the anchor the CUA-1 hash injection appends to"
        );
        assert!(
            WEB_DASHBOARD_CSP.contains("connect-src 'self'"),
            "same-origin fetch stays allowed"
        );
        assert!(WEB_DASHBOARD_CSP.contains("default-src 'self'"));
        // WD-F5: framing denied, base hijack denied, form targets pinned,
        // plugin content denied.
        assert!(
            WEB_DASHBOARD_CSP.contains("frame-ancestors 'none'"),
            "clickjacking denied"
        );
        assert!(WEB_DASHBOARD_CSP.contains("base-uri 'self'"));
        assert!(WEB_DASHBOARD_CSP.contains("form-action 'self'"));
        assert!(WEB_DASHBOARD_CSP.contains("object-src 'none'"));
    }

    /// WD-F5: every response — /api JSON, the SPA shell, and even the host
    /// gate's own 421 refusals — carries the security-header set.
    #[test]
    fn api_spa_and_421s_carry_security_headers() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-headers-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![("index.html", "<html>shell</html>")], "").await;

            let header_is = |r: &reqwest::Response,
                             name: &'static str,
                             want: &'static str,
                             what: &'static str| {
                assert_eq!(
                    r.headers().get(name).and_then(|v| v.to_str().ok()),
                    Some(want),
                    "{what}"
                );
            };

            // GET /api/status: nothing cacheable, nothing frameable.
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            header_is(
                &r,
                "cache-control",
                "no-store",
                "API bodies never persist in a cache (WD-F5)",
            );
            header_is(
                &r,
                "x-frame-options",
                "DENY",
                "framing denied on API responses (WD-F5)",
            );
            header_is(
                &r,
                "x-content-type-options",
                "nosniff",
                "MIME sniffing denied (WD-F5)",
            );
            header_is(
                &r,
                "referrer-policy",
                "no-referrer",
                "no Referer echo (WD-F5)",
            );

            // The SPA shell carries the same set (plus its CSP).
            let r = srv.client.get(srv.base.clone()).send().await.expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            header_is(
                &r,
                "cache-control",
                "no-store",
                "HTML shell is no-store too",
            );
            header_is(
                &r,
                "x-frame-options",
                "DENY",
                "framing denied on the shell (WD-F5)",
            );
            assert_eq!(
                r.headers()
                    .get(header::CONTENT_SECURITY_POLICY)
                    .and_then(|v| v.to_str().ok()),
                Some(WEB_DASHBOARD_CSP),
                "shell keeps its CSP"
            );

            // Even the host gate's 421 refusal carries the set — the
            // middleware wraps the gate, not just the routes beneath it.
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .header(header::HOST, "evil.example.test")
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::MISDIRECTED_REQUEST);
            header_is(
                &r,
                "x-frame-options",
                "DENY",
                "421 refusals carry the headers too (WD-F5)",
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// The deaf coordinator must actually hold connections open (the
    /// run/pause test's determinism depends on it).
    #[test]
    fn deaf_coordinator_holds_connections() {
        let deaf = DeafCoordinator::spawn();
        let addr = deaf.0.local_addr().expect("addr");
        let mut conn = std::net::TcpStream::connect(addr).expect("connect");
        conn.write_all(b"GET /v1/register HTTP/1.1\r\nHost: x\r\n\r\n")
            .expect("write");
        conn.set_read_timeout(Some(std::time::Duration::from_millis(500)))
            .expect("timeout set");
        let mut buf = [0u8; 16];
        let read = conn.read(&mut buf);
        assert!(
            read.is_err() || read.expect("no err") == 0,
            "deaf coordinator must not answer within 500ms"
        );
    }

    #[test]
    fn origin_allowed_matches_the_host_config() {
        // No configured host: only the port-pinned loopback origins pass.
        assert!(origin_allowed("http://localhost:8420", 8420, ""));
        assert!(origin_allowed("http://127.0.0.1:8420", 8420, ""));
        assert!(!origin_allowed("https://box.example.test", 8420, ""));

        // Loopback stays port-pinned: another local app's origin must not pass.
        assert!(!origin_allowed("http://localhost:9999", 8420, ""));

        // Configured host passes over both schemes, port or not.
        assert!(origin_allowed(
            "https://box.example.test",
            8420,
            "box.example.test"
        ));
        assert!(origin_allowed(
            "http://box.example.test",
            8420,
            "box.example.test"
        ));
        assert!(origin_allowed(
            "https://box.example.test:8443",
            8420,
            "box.example.test"
        ));

        // A foreign hostname never passes, port or not.
        assert!(!origin_allowed(
            "https://evil.example.test:8443",
            8420,
            "box.example.test"
        ));
        assert!(!origin_allowed(
            "https://box.example.test.evil.test",
            8420,
            "box.example.test"
        ));

        // Malformed origins fail closed.
        assert!(!origin_allowed(
            "ftp://box.example.test",
            8420,
            "box.example.test"
        ));
        assert!(!origin_allowed("garbage", 8420, "box.example.test"));
        assert!(!origin_allowed("", 8420, "box.example.test"));
    }

    #[test]
    fn host_allowed_matches_the_hostname_portion() {
        // Loopback entries stay exact (host AND port).
        assert!(host_allowed("localhost:8420", 8420, ""));
        assert!(host_allowed("127.0.0.1:8420", 8420, ""));
        assert!(!host_allowed("localhost:9999", 8420, ""));

        // The configured host matches bare (443 serve) and with a port.
        assert!(host_allowed("box.example.test", 8420, "box.example.test"));
        assert!(host_allowed(
            "box.example.test:8443",
            8420,
            "box.example.test"
        ));
        assert!(host_allowed(
            "BOX.example.test:8443",
            8420,
            "box.example.test"
        ));

        // Foreign hosts and trailing-garbage ports fail.
        assert!(!host_allowed("evil.example.test", 8420, "box.example.test"));
        assert!(!host_allowed(
            "box.example.test:notaport",
            8420,
            "box.example.test"
        ));
        assert!(!host_allowed("", 8420, "box.example.test"));
    }

    // -----------------------------------------------------------------------
    // CUA-1: the daemon must send a CSP that ALLOWS the SPA shell's inline
    // bootstrap script, or real browsers refuse to hydrate (blank page,
    // live-confirmed on :20; jsdom never loads over HTTP so no harness saw
    // it). The bite: without the hash injection, `script-src 'self'` has no
    // 'sha256-…' source and spa_html_csp_hashes_the_served_bootstrap_script
    // fails.
    // -----------------------------------------------------------------------

    /// The fixture shell's inline bootstrap body, BYTE-EXACT. The expected
    /// hash is computed from this literal — independent of the extraction
    /// helper — so the served CSP is checked against exactly what the
    /// browser would hash (leading newline and tabs included).
    const FIXTURE_BOOTSTRAP: &str = "\n\t\t{\n\t\t\t__sveltekit_probe = {\n\t\t\t\tbase: \"\",\n\t\t\t\tpreload: true\n\t\t\t};\n\n\t\t\telement = document.currentScript.parentElement;\n\t\t}\n\t";

    /// A Kit-shaped shell: external module entry scripts in the head (no
    /// inline bodies) and the inline bootstrap inside `<body>`.
    fn fixture_shell() -> String {
        format!(
            "<!doctype html>\n<html lang=\"en\">\n<head>\n\t<meta charset=\"utf-8\" />\n\t<script type=\"module\" crossorigin src=\"/_app/immutable/entry/start.probe.js\"></script>\n\t<script type=\"module\" crossorigin src=\"/_app/immutable/entry/app.probe.js\"></script>\n</head>\n<body data-sveltekit-preload-data=\"hover\">\n\t<div style=\"display: contents\"></div>\n\t<script>{FIXTURE_BOOTSTRAP}</script>\n</body>\n</html>\n"
        )
    }

    #[test]
    fn spa_html_csp_hashes_the_served_bootstrap_script() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-cua1-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let shell = fixture_shell();
            let srv = spawn_server(
                st,
                vec![
                    ("index.html", shell.as_str()),
                    ("_app/immutable/entry/start.probe.js", "export const x = 1;"),
                    ("_app/immutable/assets/app.probe.css", "body{margin:0}"),
                ],
                "",
            )
            .await;

            // GET / → the shell bytes, with script-src augmented by the
            // hash of the EXACT inline body (computed here from the
            // literal, not from the extractor).
            let r = srv.client.get(srv.base.clone()).send().await.expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            let csp = r
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .expect("CSP on the HTML shell")
                .to_string();
            // LOCK-FIRST: the served shell is the asset with EXACTLY the
            // daemon marker injected after <head> — the only bytes the
            // server adds. The marker sits outside any <script>, so the
            // hash assertion below still covers precisely what the browser
            // executes.
            let served = r.text().await.expect("body");
            let marked_shell = shell.replacen("<head>", &format!("<head>{SHELL_MARKER}"), 1);
            assert_eq!(
                served, marked_shell,
                "shell served with exactly the marker injected"
            );
            let expected = format!("'sha256-{}'", sha256_b64(FIXTURE_BOOTSTRAP.as_bytes()));
            assert!(
                csp.contains(&expected),
                "script-src must carry the served bootstrap's hash ({expected}): {csp}"
            );
            // The augmentation APPENDS: every base directive stays put.
            assert!(
                csp.starts_with("default-src 'self'; script-src 'self'"),
                "base sources kept: {csp}"
            );
            for directive in [
                "style-src 'self' 'unsafe-inline'",
                "img-src 'self' data:",
                "connect-src 'self'",
                "frame-ancestors 'none'",
                "base-uri 'self'",
                "form-action 'self'",
                "object-src 'none'",
            ] {
                assert!(
                    csp.contains(directive),
                    "directive kept: {directive} in {csp}"
                );
            }

            // The unknown-route SPA fallback serves the same shell with the
            // SAME (cached) CSP — one computed value on every HTML path.
            let r = srv
                .client
                .get(format!("{}/some/deep/route", srv.base))
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            let fallback_csp = r
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .expect("CSP on the fallback shell");
            assert_eq!(
                fallback_csp, csp,
                "fallback carries the same hash-augmented CSP"
            );
            assert!(fallback_csp.contains(&expected));

            // Non-HTML routes keep today's behavior: NO CSP header at all,
            // exact bytes.
            for (path, want_body) in [
                (
                    "/_app/immutable/entry/start.probe.js",
                    "export const x = 1;",
                ),
                ("/_app/immutable/assets/app.probe.css", "body{margin:0}"),
            ] {
                let r = srv
                    .client
                    .get(format!("{}{path}", srv.base))
                    .send()
                    .await
                    .expect("get");
                assert_eq!(r.status(), StatusCode::OK, "{path}");
                assert!(
                    r.headers().get(header::CONTENT_SECURITY_POLICY).is_none(),
                    "{path} must not carry a CSP (unchanged non-HTML behavior)"
                );
                assert_eq!(r.text().await.expect("body"), want_body, "{path} bytes");
            }

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// No inline script in the shell (a future shell change, an
    /// external-scripts-only shell, or an unterminated element) → the
    /// PLAIN app CSP — never a hash of an empty/external "body", never a
    /// silently blocking value (CUA-1 fallback).
    #[test]
    fn spa_html_csp_falls_back_without_inline_scripts() {
        tauri::async_runtime::block_on(async {
            // (shell, expect_hashed): the first two shells carry no inline
            // script → plain app CSP (loud-log fallback). The third is an
            // unterminated INLINE script — browsers treat the rest of the
            // document as script content, so the served CSP must carry the
            // hash of those tail bytes instead (parity, not markup-guessing).
            for (what, shell, expect_hashed) in [
                ("no script at all", "<html><body>shell</body></html>", false),
                (
                    "external scripts only",
                    "<html><head><script src=\"/entry.js\"></script></head><body>shell</body></html>",
                    false,
                ),
                (
                    "unterminated script element",
                    "<html><body><script>\n\tlet x = 1;\n</body></html>",
                    true,
                ),
            ] {
                let dir =
                    std::env::temp_dir().join(format!("lhc-webdash-cua1fb-{}", now_ms()));
                let _ = std::fs::remove_dir_all(&dir);
                let st = Arc::new(contributor::AppState::new(
                    dir.clone(),
                    dash_settings("http://127.0.0.1:1"),
                    None,
                ));
                let srv = spawn_server(st, vec![("index.html", shell)], "").await;
                let r = srv.client.get(srv.base.clone()).send().await.expect("get");
                assert_eq!(r.status(), StatusCode::OK, "{what}");
                let want = if expect_hashed {
                    html_csp_with_inline_hashes(shell.as_bytes())
                        .unwrap_or_else(|| panic!("{what}: tail bytes hash to a CSP"))
                } else {
                    WEB_DASHBOARD_CSP.to_string()
                };
                assert_eq!(
                    r.headers()
                        .get(header::CONTENT_SECURITY_POLICY)
                        .and_then(|v| v.to_str().ok()),
                    Some(want.as_str()),
                    "{what}: CSP matches browser-visible script content"
                );
                let _ = std::fs::remove_dir_all(&dir);
            }
        });
    }

    /// The extractor itself: byte-exact bodies, external scripts skipped,
    /// unterminated inline elements hash to EOF (browser parity), tags
    /// matched case-insensitively —
    /// and the CSP builder yields one standard-alphabet hash per body.
    #[test]
    fn inline_script_extraction_is_byte_exact() {
        let doc = "<!doctype html><SCRIPT src=\"a.js\"></SCRIPT>\n<body>\n<script type=\"module\">\n\timport(\"./x.js\");\n</script>\n<script>\n{\n\t__kit = {};\n}\n</script>\t<script>\t// third\n</script></body>";
        let bodies = inline_script_bodies(doc.as_bytes());
        assert_eq!(bodies.len(), 3, "external skipped, three inline found");
        assert_eq!(bodies[0], "\n\timport(\"./x.js\");\n".as_bytes());
        assert_eq!(bodies[1], "\n{\n\t__kit = {};\n}\n".as_bytes());
        assert_eq!(bodies[2], "\t// third\n".as_bytes());

        let csp = html_csp_with_inline_hashes(doc.as_bytes())
            .expect("hash sources for three inline scripts");
        for body in &bodies {
            let expected = format!("'sha256-{}'", sha256_b64(body));
            assert!(csp.contains(&expected), "{expected} in {csp}");
        }
        assert_eq!(
            csp.matches("'sha256-").count(),
            3,
            "exactly three hash sources"
        );
    }

    // -----------------------------------------------------------------------
    // WD-2 auth ceremony (route level)
    //
    // The P-256 keypair is generated IN-TEST from fixed scalars (valid:
    // 1 and 2 are < the curve order) and the assertion/attestation COSE is
    // crafted byte-for-byte, so the wrong-key/wrong-challenge/replay/
    // wrong-rpId/wrong-origin legs exercise the real ES256 verification —
    // no mocks of the thing under test (FixtureServer doctrine).
    // -----------------------------------------------------------------------

    /// Test-only canonical CBOR encoder (mirrors web_auth::tests::enc).
    mod enc {
        fn head(major: u8, len: u64) -> Vec<u8> {
            let m = major << 5;
            match len {
                0..=23 => vec![m | len as u8],
                24..=255 => vec![m | 24, len as u8],
                256..=65535 => {
                    let mut v = vec![m | 25];
                    v.extend_from_slice(&(len as u16).to_be_bytes());
                    v
                }
                _ => {
                    let mut v = vec![m | 26];
                    v.extend_from_slice(&(len as u32).to_be_bytes());
                    v
                }
            }
        }
        pub fn uint(v: u64) -> Vec<u8> {
            head(0, v)
        }
        pub fn nint(neg: i64) -> Vec<u8> {
            head(1, (-neg - 1) as u64)
        }
        pub fn bytes(b: &[u8]) -> Vec<u8> {
            let mut v = head(2, b.len() as u64);
            v.extend_from_slice(b);
            v
        }
        pub fn text(s: &str) -> Vec<u8> {
            let mut v = head(3, s.len() as u64);
            v.extend_from_slice(s.as_bytes());
            v
        }
        pub fn map(mut pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
            let mut v = head(5, pairs.len() as u64);
            for (k, val) in pairs.drain(..) {
                v.extend(k);
                v.extend(val);
            }
            v
        }
    }

    /// The operator's real browser runs the ceremonies against localhost
    /// (raw-IP rpIds are refused at registration — see the route), so every
    /// ceremony request pins the Host header to the localhost form.
    fn localhost_origin(port: u16) -> String {
        format!("http://localhost:{port}")
    }

    /// Browser-shaped POST: JSON body, loopback origin, Host header, ?t=
    /// token. `origin` is the full origin string (matches the Host used).
    /// `token: None` sends NO query at all — the raw-URL shape (LOCK-FIRST).
    async fn post_json(
        srv: &TestServer,
        path: &str,
        host: &str,
        origin: &str,
        token: Option<&str>,
        body: String,
    ) -> reqwest::Response {
        let mut req = srv
            .client
            .post(format!("{}{path}", srv.base))
            .header(header::HOST, host)
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body);
        if let Some(t) = token {
            req = req.query(&[("t", t)]);
        }
        req.send().await.expect("post send")
    }

    fn fixed_scalar(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn sk(byte: u8) -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_bytes(p256::FieldBytes::from_slice(&fixed_scalar(byte)))
            .expect("valid scalar")
    }

    fn sign_der(key: &p256::ecdsa::SigningKey, msg: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::SignatureEncoding;
        let sig: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(key, msg);
        sig.to_der().to_vec()
    }

    fn cose_key(x: &[u8], y: &[u8]) -> Vec<u8> {
        enc::map(vec![
            (enc::uint(1), enc::uint(2)),
            (enc::uint(3), enc::nint(-7)),
            (enc::nint(-1), enc::uint(1)),
            (enc::nint(-2), enc::bytes(x)),
            (enc::nint(-3), enc::bytes(y)),
        ])
    }

    fn cose_for(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
        let point = key.verifying_key().to_encoded_point(false);
        let raw = point.as_ref();
        cose_key(&raw[1..33], &raw[33..65])
    }

    /// clientDataJSON exactly as a browser emits it.
    fn client_data(typ: &str, challenge: &str, origin: &str) -> String {
        format!(
            r#"{{"type":"{typ}","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#
        )
    }

    /// Registration authData: rpIdHash ‖ UP ‖ count ‖ aaguid ‖ len ‖ id ‖ COSE.
    fn reg_auth_data(rp: &str, cred_id: &[u8], cose: &[u8]) -> Vec<u8> {
        let mut auth = Vec::new();
        auth.extend_from_slice(&sha256(rp.as_bytes()));
        auth.push(web_auth::FLAG_UP);
        auth.extend_from_slice(&[0, 0, 0, 0]);
        auth.extend_from_slice(&[0u8; 16]); // aaguid
        auth.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth.extend_from_slice(cred_id);
        auth.extend_from_slice(cose);
        auth
    }

    /// Unlock authData: rpIdHash ‖ UP ‖ count (exactly 37 bytes).
    fn unlock_auth_data(rp: &str) -> Vec<u8> {
        let mut auth = Vec::new();
        auth.extend_from_slice(&sha256(rp.as_bytes()));
        auth.push(web_auth::FLAG_UP);
        auth.extend_from_slice(&[0, 0, 0, 0]);
        auth
    }

    fn attestation_object(auth_data: &[u8]) -> Vec<u8> {
        enc::map(vec![
            (enc::text("fmt"), enc::text("none")),
            (enc::text("attStmt"), enc::map(vec![])),
            (enc::text("authData"), enc::bytes(auth_data)),
        ])
    }

    const CRED_ID: &[u8] = &[0xA5u8; 24];

    /// Register a key through the REAL routes (options → complete) using a
    /// window token minted directly on the store. Returns the b64url id.
    async fn register_key_via_routes(
        srv: &TestServer,
        dir: &Path,
        label: &str,
        key_byte: u8,
    ) -> String {
        let host = format!("localhost:{}", srv.port);
        let origin = localhost_origin(srv.port);
        let (token, _) = srv
            .auth
            .open_registration_window(web_auth::now_ms())
            .expect("window");
        let resp = post_json(
            srv,
            "/api/auth/register/options",
            &host,
            &origin,
            Some(&srv.token),
            serde_json::json!({ "token": token }).to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "register options");
        let opts: serde_json::Value = resp.json().await.expect("options json");
        assert_eq!(opts["rp"]["id"], "localhost", "rpId derived from Host");
        let challenge = opts["challenge"].as_str().expect("challenge").to_string();

        let key = sk(key_byte);
        let cdata = client_data("webauthn.create", &challenge, &origin);
        let attestation = attestation_object(&reg_auth_data("localhost", CRED_ID, &cose_for(&key)));
        let body = serde_json::json!({
            "token": token,
            "label": label,
            "id": web_auth::b64url_encode(CRED_ID),
            "response": {
                "clientDataJSON": web_auth::b64url_encode(cdata.as_bytes()),
                "attestationObject": web_auth::b64url_encode(&attestation),
            },
            "type": "public-key",
        });
        let resp = post_json(
            srv,
            "/api/auth/register/complete",
            &host,
            &origin,
            Some(&srv.token),
            body.to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "register complete");
        let out: serde_json::Value = resp.json().await.expect("complete json");
        assert_eq!(out["ok"], true);
        assert_eq!(out["label"], label);
        // Persisted shape on disk, 0600.
        let keys = web_auth::list_credentials(dir);
        assert_eq!(keys.len(), 1, "one credential stored");
        assert_eq!(keys[0].label, label);
        assert_eq!(keys[0].rp_id, "localhost");
        web_auth::b64url_encode(CRED_ID)
    }

    /// Craft an unlock assertion and POST it. Returns the response.
    /// `origin_hdr` is the Origin HEADER (the browser's, gate-checked);
    /// `cdata_origin` goes INSIDE clientDataJSON (what the ceremony
    /// verifies) — split so the forged-client-data leg can hold the header
    /// allowed while the embedded origin lies.
    async fn attempt_unlock(
        srv: &TestServer,
        cred_id_b64: &str,
        challenge: &str,
        origin_hdr: &str,
        cdata_origin: &str,
        rp: &str,
        key_byte: u8,
    ) -> reqwest::Response {
        post_json(
            srv,
            "/api/auth/webauthn/verify",
            &format!("localhost:{}", srv.port),
            origin_hdr,
            Some(&srv.token),
            unlock_body(cred_id_b64, challenge, cdata_origin, rp, key_byte),
        )
        .await
    }

    /// Craft the unlock-assertion verify BODY (LOCK-FIRST tests POST it
    /// tokenless through `post_json(…, None, …)`). `cdata_origin` goes
    /// INSIDE clientDataJSON (what the ceremony verifies); the Origin
    /// HEADER is chosen by the caller (the browser's, gate-checked) — the
    /// split lets the forged-client-data leg hold the header allowed while
    /// the embedded origin lies.
    fn unlock_body(
        cred_id_b64: &str,
        challenge: &str,
        cdata_origin: &str,
        rp: &str,
        key_byte: u8,
    ) -> String {
        let key = sk(key_byte);
        let auth_data = unlock_auth_data(rp);
        let cdata = client_data("webauthn.get", challenge, cdata_origin);
        let mut message = auth_data.clone();
        message.extend_from_slice(&sha256(cdata.as_bytes()));
        serde_json::json!({
            "id": cred_id_b64,
            "response": {
                "clientDataJSON": web_auth::b64url_encode(cdata.as_bytes()),
                "authenticatorData": web_auth::b64url_encode(&auth_data),
                "signature": web_auth::b64url_encode(&sign_der(&key, &message)),
            },
            "type": "public-key",
        })
        .to_string()
    }

    /// Unlock challenge straight from the route.
    async fn mint_challenge_via_route(srv: &TestServer) -> String {
        mint_challenge_as(srv, Some(&srv.token)).await
    }

    /// `mint_challenge_via_route` with the caller's credential (LOCK-FIRST
    /// tests pass `None` for the raw tokenless shape).
    async fn mint_challenge_as(srv: &TestServer, token: Option<&str>) -> String {
        let host = format!("localhost:{}", srv.port);
        let resp = post_json(
            srv,
            "/api/auth/options",
            &host,
            &localhost_origin(srv.port),
            token,
            "{}".to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "options");
        let v: serde_json::Value = resp.json().await.expect("options json");
        assert_eq!(v["webauthn_enabled"], true);
        v["challenge"].as_str().expect("challenge").to_string()
    }

    #[test]
    fn webauthn_register_then_unlock_happy_path() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-wa-happy-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![], "").await;
            let cred_id = register_key_via_routes(&srv, &dir, "Yubikey A", 1).await;

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(web_auth::keys_path(&dir))
                    .expect("keys meta")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o600, "keys file carries credentials-class perms");
            }

            // Unlock: real ES256 assertion against the stored COSE key.
            let challenge = mint_challenge_via_route(&srv).await;
            let origin = localhost_origin(srv.port);
            let resp =
                attempt_unlock(&srv, &cred_id, &challenge, &origin, &origin, "localhost", 1).await;
            assert_eq!(resp.status(), StatusCode::OK, "unlock accepted");
            let out: serde_json::Value = resp.json().await.expect("unlock json");
            assert_eq!(out["ok"], true);
            let session = out["token"].as_str().expect("session token").to_string();

            // Session grants everything…
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .header(header::AUTHORIZATION, format!("Bearer {session}"))
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK, "session reads status");
            // …while the bootstrap token is now LOCKED OUT of data routes.
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "bootstrap locked out");

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn webauthn_unlock_negative_matrix() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-wa-neg-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![], "").await;
            let cred_id = register_key_via_routes(&srv, &dir, "key", 1).await;
            let origin = localhost_origin(srv.port);

            // Wrong KEY: same challenge, signed by a different keypair.
            let challenge = mint_challenge_via_route(&srv).await;
            let r =
                attempt_unlock(&srv, &cred_id, &challenge, &origin, &origin, "localhost", 2).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "wrong key fails");

            // Wrong CHALLENGE: well-formed but never minted.
            let challenge = web_auth::b64url_encode(&[0u8; 32]);
            let r =
                attempt_unlock(&srv, &cred_id, &challenge, &origin, &origin, "localhost", 1).await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "unknown challenge fails"
            );

            // Wrong rpId: authenticator hashed "evil.test", key registered for localhost.
            let challenge = mint_challenge_via_route(&srv).await;
            let r =
                attempt_unlock(&srv, &cred_id, &challenge, &origin, &origin, "evil.test", 1).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "rpId mismatch fails");

            // Wrong ORIGIN inside clientDataJSON (the Origin HEADER is a
            // different gate — a forged header is 403'd before the ceremony
            // even runs; this leg proves the embedded origin is verified
            // too). Header allowed, embedded origin evil.
            let challenge = mint_challenge_via_route(&srv).await;
            let r = attempt_unlock(
                &srv,
                &cred_id,
                &challenge,
                &origin,
                "https://evil.example.test",
                "localhost",
                1,
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "origin mismatch fails"
            );
            // A forged ORIGIN HEADER itself dies even earlier, at the
            // browser gate (403), before any ceremony parsing.
            let challenge = mint_challenge_via_route(&srv).await;
            let r = attempt_unlock(
                &srv,
                &cred_id,
                &challenge,
                "https://evil.example.test",
                &origin,
                "localhost",
                1,
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::FORBIDDEN,
                "forged origin header 403"
            );

            // Unknown credential id.
            let challenge = mint_challenge_via_route(&srv).await;
            let r = attempt_unlock(
                &srv,
                &web_auth::b64url_encode(&[0x11u8; 24]),
                &challenge,
                &origin,
                &origin,
                "localhost",
                1,
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "unknown credential fails"
            );
            // …with the SAME uniform error body (no enumeration oracle).
            let body = r.json::<serde_json::Value>().await.expect("body");
            assert_eq!(body["error"], "invalid credentials");

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn webauthn_challenge_replay_refused() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-wa-replay-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![], "").await;
            let cred_id = register_key_via_routes(&srv, &dir, "key", 1).await;

            // First verify wins…
            let challenge = mint_challenge_via_route(&srv).await;
            let origin = localhost_origin(srv.port);
            let r =
                attempt_unlock(&srv, &cred_id, &challenge, &origin, &origin, "localhost", 1).await;
            assert_eq!(r.status(), StatusCode::OK, "first verify passes");
            // …the replayed challenge is dead even for a perfect signature.
            let r =
                attempt_unlock(&srv, &cred_id, &challenge, &origin, &origin, "localhost", 1).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "replay refused");

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn password_route_unlock_and_rate_limit() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-pw-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![], "").await;
            web_auth::set_password(&dir, Some("test-dashboard-pw")).expect("set pw");

            // Wrong password → uniform 401, no echo of the attempt.
            let r = post_password(&srv, "wrong-guess").await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "wrong password");
            let body = r.json::<serde_json::Value>().await.expect("body");
            assert_eq!(body["error"], "invalid credentials");
            assert!(!body["error"].as_str().unwrap().contains("wrong-guess"));
            // The failure recorded a gate on the loopback bucket (peer
            // IP). Asserted on the store as a plain record-count: the
            // route stamps failures with its handler-start timestamp, so
            // a slow Argon2 verify can make the 1 s window look expired
            // by wall-clock even though the gate was active when the
            // route checked (observed flake under a loaded runner).
            assert_eq!(
                srv.auth.pw_failures("127.0.0.1"),
                Some(1),
                "failure recorded on the loopback bucket"
            );

            // Gate BEFORE verify: arm the bucket with a future-stamped
            // failure — `last_failure_ms` is stored as given, so the gate
            // is certainly still active when the route checks. A correct
            // password inside the window is STILL refused (429), with a
            // Retry-After.
            srv.auth
                .pw_record_failure("127.0.0.1", web_auth::now_ms() + 60_000);
            let r = post_password(&srv, "test-dashboard-pw").await;
            assert_eq!(
                r.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "gated before verify"
            );
            assert!(
                r.headers().get(header::RETRY_AFTER).is_some(),
                "Retry-After present"
            );

            // A second wrong guess is gated too (no fresh Argon2 work).
            let r = post_password(&srv, "wrong-again").await;
            assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS, "still gated");

            // Bootstrap is locked out of data routes the moment a password
            // exists — even before any unlock.
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "bootstrap locked out");

            // After the delay window elapses, the correct password mints
            // a session. Re-arm with a failure stamped 10 s in the past —
            // the wait has long since run out — deterministic instead of
            // sleeping past a real 1 s window.
            srv.auth
                .pw_record_failure("127.0.0.1", web_auth::now_ms().saturating_sub(10_000));
            let r = post_password(&srv, "test-dashboard-pw").await;
            assert_eq!(r.status(), StatusCode::OK, "correct password accepted");
            let body: serde_json::Value = r.json().await.expect("body");
            let session = body["token"].as_str().expect("token").to_string();
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .header(header::AUTHORIZATION, format!("Bearer {session}"))
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK, "session reads status");

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// Password unlock against the loopback form (127.0.0.1 Host/Origin).
    async fn post_password(srv: &TestServer, pw: &str) -> reqwest::Response {
        let host = format!("127.0.0.1:{}", srv.port);
        let origin = format!("http://127.0.0.1:{}", srv.port);
        post_json(
            srv,
            "/api/auth/password",
            &host,
            &origin,
            Some(&srv.token),
            serde_json::json!({ "password": pw }).to_string(),
        )
        .await
    }

    /// WD-F4: behind `tailscale serve` every remote client shares the
    /// 127.0.0.1 peer address, so the limiter must key on the identity
    /// tailscaled attests (`Tailscale-User-Login`, only when the Host is
    /// the configured serve host AND the peer is loopback). A loopback-Host
    /// request keeps ONE shared socket bucket no matter what headers it
    /// forges — a same-machine client can forge the header, but it can
    /// also read the token file.
    #[test]
    fn password_limiter_keys_on_tailscale_identity_via_serve() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-tslim-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![], "box.example.test").await;
            web_auth::set_password(&dir, Some("test-dashboard-pw")).expect("set pw");

            let post_as = |login: Option<String>, host: String, origin: String, pw: String| {
                let client = &srv.client;
                let base = srv.base.clone();
                let token = srv.token.clone();
                async move {
                    let mut req = client
                        .post(format!("{base}/api/auth/password"))
                        .query(&[("t", token.as_str())])
                        .header(header::HOST, host)
                        .header(header::ORIGIN, origin)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(serde_json::json!({ "password": pw }).to_string());
                    if let Some(l) = login {
                        req = req.header("tailscale-user-login", l);
                    }
                    req.send().await.expect("post send")
                }
            };
            let serve_host = "box.example.test".to_string();
            let serve_origin = "https://box.example.test".to_string();
            let loop_host = format!("127.0.0.1:{}", srv.port);
            let loop_origin = format!("http://127.0.0.1:{}", srv.port);

            // alice fails once → HER bucket records a 1 s gate.
            let r = post_as(
                Some("alice@example.com".to_string()),
                serve_host.clone(),
                serve_origin.clone(),
                "wrong-guess".to_string(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "alice wrong password");
            // Her bucket recorded the failure (plain record-count assert —
            // the route stamps failures with its handler-start timestamp,
            // so wall-clock pw_wait can look expired even though the gate
            // was active when the route checked).
            assert_eq!(
                srv.auth.pw_failures("ts:alice@example.com"),
                Some(1),
                "alice's failure recorded on her own bucket"
            );
            // Arm her bucket with a future-stamped failure so her correct
            // attempt is certainly inside her own gate…
            srv.auth
                .pw_record_failure("ts:alice@example.com", web_auth::now_ms() + 60_000);
            let r = post_as(
                Some("alice@example.com".to_string()),
                serve_host.clone(),
                serve_origin.clone(),
                "test-dashboard-pw".to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "alice gated by her own failure"
            );
            // …while bob is a DIFFERENT bucket: alice's failures never
            // locked him out (pre-WD-F4, one shared 127.0.0.1 bucket meant
            // any tailnet client could lock the operator out entirely).
            let r = post_as(
                Some("bob@example.com".to_string()),
                serve_host.clone(),
                serve_origin.clone(),
                "test-dashboard-pw".to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "bob unlocks despite alice's failures"
            );
            // A serve client with NO identity header lands in its own
            // "ts:anon" bucket and still unlocks.
            let r = post_as(
                None,
                serve_host.clone(),
                serve_origin.clone(),
                "test-dashboard-pw".to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "header-less serve client has its own bucket"
            );

            // OFF-serve (loopback Host) the header is ignored: carol's
            // failure lands on the shared 127.0.0.1 bucket…
            let r = post_as(
                Some("carol@example.com".to_string()),
                loop_host.clone(),
                loop_origin.clone(),
                "wrong-guess".to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "loopback client wrong password"
            );
            // Arm the shared loopback bucket with a future-stamped failure
            // so the gate is certainly still active…
            srv.auth
                .pw_record_failure("127.0.0.1", web_auth::now_ms() + 60_000);
            // …and dave's forged identity does NOT give him a fresh
            // bucket — the socket address still gates him.
            let r = post_as(
                Some("dave@example.com".to_string()),
                loop_host.clone(),
                loop_origin.clone(),
                "test-dashboard-pw".to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "loopback Host keeps one shared bucket despite forged identity headers"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// GET /api/status with an optional `?t=` token and/or Bearer session.
    async fn get_status_as(
        srv: &TestServer,
        token: Option<&str>,
        bearer: Option<&str>,
    ) -> reqwest::Response {
        let mut r = srv.client.get(format!("{}/api/status", srv.base));
        if let Some(t) = token {
            r = r.query(&[("t", t)]);
        }
        if let Some(b) = bearer {
            r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
        }
        r.send().await.expect("get")
    }

    #[test]
    fn middleware_bootstrap_backcompat_and_lockout() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-mw-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![], "").await;

            // Neither method enabled → WD-1 back-compat, verbatim.
            let r = get_status_as(&srv, Some(&srv.token), None).await;
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "bootstrap back-compat (no methods)"
            );

            // Password lands → bootstrap loses data routes…
            web_auth::set_password(&dir, Some("test-dashboard-pw")).expect("set pw");
            let r = get_status_as(&srv, Some(&srv.token), None).await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "bootstrap locked (method on)"
            );
            // …keeps the ceremony surface…
            let host = format!("127.0.0.1:{}", srv.port);
            let r = post_json(
                &srv,
                "/api/auth/options",
                &host,
                &format!("http://127.0.0.1:{}", srv.port),
                Some(&srv.token),
                "{}".to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "ceremony reachable while locked"
            );
            let v: serde_json::Value = r.json().await.expect("json");
            assert_eq!(v["password_enabled"], true);
            assert_eq!(v["webauthn_enabled"], false);
            assert!(v["challenge"].is_null(), "no challenge minted for keys-off");
            // …and registration requires an unlocked context, not just the
            // bootstrap token.
            let (tok, _) = srv
                .auth
                .open_registration_window(web_auth::now_ms())
                .expect("window");
            let r = post_json(
                &srv,
                "/api/auth/register/options",
                &host,
                &format!("http://127.0.0.1:{}", srv.port),
                Some(&srv.token),
                serde_json::json!({ "token": tok }).to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "locked bootstrap cannot register"
            );

            // A session (minted on the store — the unlock ceremonies prove
            // the mint path above) grants everything.
            let (session, _) = srv.auth.mint_session(web_auth::now_ms()).expect("session");
            let r = get_status_as(&srv, None, Some(&session)).await;
            assert_eq!(r.status(), StatusCode::OK, "session unlocks data routes");

            // Garbage tokens still 401 everywhere.
            let junk = "ab".repeat(32);
            let r = get_status_as(&srv, Some(&junk), None).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "junk token");

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// LOCK-FIRST happy path: with a method configured, the RAW URL serves
    /// the shell (with the daemon marker, CSP unchanged) and the unlock
    /// ceremony runs tokenless end to end — password and WebAuthn both —
    /// while every data route stays session-gated. Registration and lock
    /// stay out of anonymous reach.
    #[test]
    fn lock_first_raw_url_serves_shell_and_tokenless_ceremony() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-lockfirst-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            // A shell WITH an inline script: proves the CUA-1 CSP hashing
            // still covers exactly the browser-visible bytes after the
            // marker injection.
            let shell = "<html><head><script>\n\t__kit = {};\n</script></head><body>app shell</body></html>";
            let srv = spawn_server(st, vec![("index.html", shell)], "").await;

            // Configure BOTH methods while the bootstrap still has full
            // access (no method yet): key first, then the password.
            let cred_id = register_key_via_routes(&srv, &dir, "Yubikey A", 1).await;
            web_auth::set_password(&dir, Some("test-dashboard-pw")).expect("set pw");
            let host = format!("localhost:{}", srv.port);
            let origin = localhost_origin(srv.port);

            // 1. Raw GET / → 200, shell + marker, CSP unchanged (the
            //    hashes cover the SAME inline bytes — the marker sits
            //    outside any script).
            let r = srv.client.get(srv.base.clone()).send().await.expect("get");
            assert_eq!(r.status(), StatusCode::OK, "raw shell serves");
            let body = r.text().await.expect("body");
            let marker_at = format!("<head>{}", SHELL_MARKER);
            assert!(
                body.contains(&marker_at),
                "marker injected after <head>: {body}"
            );
            assert!(body.contains("app shell"), "shell intact");
            assert!(body.contains("__kit"), "inline script intact");
            // No data leaks in the shell: it is static markup only — none
            // of the JSON payloads' field names may ride along.
            for leaked in [
                "dry_run",
                "chunks_verified",
                "password_enabled",
                "coordinator_ok",
                "token",
            ] {
                assert!(!body.contains(leaked), "no {leaked} in the public shell");
            }
            let want_csp =
                html_csp_with_inline_hashes(shell.as_bytes()).expect("inline script CSP");

            // 2. Tokenless DATA routes stay locked (with a method on).
            let r = get_status_as(&srv, None, None).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "raw /api/status 401");
            let r = srv
                .client
                .get(format!("{}/api/settings-view", srv.base))
                .send()
                .await
                .expect("get");
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "raw settings-view 401"
            );
            let r = srv
                .client
                .get(format!("{}/api/community-stats", srv.base))
                .send()
                .await
                .expect("get");
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "raw community-stats 401"
            );

            // 3. Tokenless options → the lock screen's flags (no key mint
            //    here? BOTH methods on → a challenge IS minted).
            let r = post_json(
                &srv,
                "/api/auth/options",
                &host,
                &origin,
                None,
                "{}".to_string(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK, "tokenless options reachable");
            let v: serde_json::Value = r.json().await.expect("options json");
            assert_eq!(v["password_enabled"], true);
            assert_eq!(v["webauthn_enabled"], true);
            assert!(
                !v["challenge"].is_null(),
                "challenge minted for the key ceremony"
            );

            // 4. A stale/rotated bootstrap bearer is anonymous here, not an
            //    error — yesterday's bookmark (token rotated at restart)
            //    still lands on the lock screen.
            let stale = "ef".repeat(32);
            let r = post_json(
                &srv,
                "/api/auth/options",
                &host,
                &origin,
                Some(&stale),
                "{}".to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "stale bearer ≡ anonymous on ceremony"
            );

            // 5. Tokenless WebAuthn round-trip against the fixture key:
            //    wrong key → uniform generic 401 …
            let challenge = mint_challenge_as(&srv, None).await;
            let r = post_json(
                &srv,
                "/api/auth/webauthn/verify",
                &host,
                &origin,
                None,
                unlock_body(&cred_id, &challenge, &origin, "localhost", 2),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "wrong key fails tokenless"
            );
            let body: serde_json::Value = r.json().await.expect("body");
            assert_eq!(body["error"], "invalid credentials", "generic, no oracle");
            //    …right key → 200 + a session that reads everything.
            let challenge = mint_challenge_as(&srv, None).await;
            let r = post_json(
                &srv,
                "/api/auth/webauthn/verify",
                &host,
                &origin,
                None,
                unlock_body(&cred_id, &challenge, &origin, "localhost", 1),
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK, "right key unlocks tokenless");
            let out: serde_json::Value = r.json().await.expect("unlock json");
            assert_eq!(out["ok"], true);
            let session = out["token"].as_str().expect("session token").to_string();
            let r = get_status_as(&srv, None, Some(&session)).await;
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "ceremony-minted session reads status"
            );

            // 6. Tokenless password unlock: wrong → generic 401 …
            let r = post_json(
                &srv,
                "/api/auth/password",
                &host,
                &origin,
                None,
                serde_json::json!({ "password": "wrong-guess" }).to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "wrong password tokenless"
            );
            let body: serde_json::Value = r.json().await.expect("body");
            assert_eq!(body["error"], "invalid credentials");
            assert!(!body["error"].as_str().unwrap().contains("wrong-guess"));
            //    …limiter window elapses → right password mints a session.
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            let r = post_json(
                &srv,
                "/api/auth/password",
                &host,
                &origin,
                None,
                serde_json::json!({ "password": "test-dashboard-pw" }).to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "right password unlocks tokenless"
            );
            let body: serde_json::Value = r.json().await.expect("body");
            assert!(body["token"].as_str().is_some(), "session minted");
            let r = get_status_as(&srv, None, Some(body["token"].as_str().unwrap())).await;
            assert_eq!(r.status(), StatusCode::OK, "password session reads status");

            // 7. Anonymous still cannot register or lock (not unlock
            //    ceremony routes; registration additionally demands an
            //    unlocked context, and the password is already set).
            let (tok, _) = srv
                .auth
                .open_registration_window(web_auth::now_ms())
                .expect("window");
            let r = post_json(
                &srv,
                "/api/auth/register/options",
                &host,
                &origin,
                None,
                serde_json::json!({ "token": tok }).to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "anonymous cannot register"
            );
            let r = post_json(
                &srv,
                "/api/auth/lock",
                &host,
                &origin,
                None,
                "{}".to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "anonymous cannot lock"
            );
            // A live session still can (the unchanged lock route).
            let (session2, _) = srv.auth.mint_session(web_auth::now_ms()).expect("session");
            let r = post_json(
                &srv,
                "/api/auth/lock",
                &host,
                &origin,
                Some(&session2),
                "{}".to_string(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK, "session lock unchanged");
            assert!(
                !srv.auth.session_valid(&session2, web_auth::now_ms()),
                "lock revoked the session"
            );

            // The CSP assertion rides here so the shell re-fetch above is
            // not optimized out of the flow: GET / again and compare the
            // header to the UNMARKED shell's expected CSP.
            let r = srv.client.get(srv.base.clone()).send().await.expect("get");
            assert_eq!(
                r.headers()
                    .get(header::CONTENT_SECURITY_POLICY)
                    .and_then(|v| v.to_str().ok()),
                Some(want_csp.as_str()),
                "marker injection leaves the CUA-1 CSP hashing intact"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// LOCK-FIRST, no method configured: the raw URL serves the shell and
    /// the tokenless options probe reports the unconfigured state (the SPA
    /// renders its configure hint) — but no data route opens and no
    /// ceremony can mint anything. First-run setup still requires the
    /// `?t=` URL (bootstrap back-compat is `middleware_bootstrap_…`'s job).
    #[test]
    fn lock_first_no_method_raw_url_is_configure_hint_only() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-lockfirst-nm-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(
                st,
                vec![(
                    "index.html",
                    "<html><head></head><body>app shell</body></html>",
                )],
                "",
            )
            .await;
            let host = format!("localhost:{}", srv.port);
            let origin = localhost_origin(srv.port);

            // Raw shell serves with the marker…
            let r = srv.client.get(srv.base.clone()).send().await.expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            let body = r.text().await.expect("body");
            assert!(body.contains(SHELL_MARKER), "marker present: {body}");

            // …the tokenless options probe answers honestly (methodless
            // shape, no challenge)…
            let r = post_json(
                &srv,
                "/api/auth/options",
                &host,
                &origin,
                None,
                "{}".to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "tokenless options reachable pre-method"
            );
            let v: serde_json::Value = r.json().await.expect("options json");
            assert_eq!(v["password_enabled"], false);
            assert_eq!(v["webauthn_enabled"], false);
            assert!(v["challenge"].is_null(), "no challenge with no key store");

            // …and NOTHING else opens: status locked, both unlock routes
            // refuse (nothing configured to unlock with — uniform 401).
            let r = get_status_as(&srv, None, None).await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "no-method raw status stays locked"
            );
            let r = post_json(
                &srv,
                "/api/auth/password",
                &host,
                &origin,
                None,
                serde_json::json!({ "password": "whatever-pw" }).to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "password route refuses nothing-to-verify"
            );
            let r = post_json(
                &srv,
                "/api/auth/webauthn/verify",
                &host,
                &origin,
                None,
                serde_json::json!({ "id": "x", "response": { "clientDataJSON": "x", "authenticatorData": "x", "signature": "x" } })
                    .to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "verify refuses with no credentials"
            );

            // The first-run ?t= flow is intact: a VALID bootstrap still
            // reads data routes while no method exists (WD-1 back-compat).
            let r = get_status_as(&srv, Some(&srv.token), None).await;
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "first-run ?t= retains full access"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn registration_window_routes_refuse_used_bogus_and_ip_hosts() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-reg-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![], "").await;
            let host = format!("localhost:{}", srv.port);
            let origin = localhost_origin(srv.port);

            // No window open: a junk token refuses at options AND complete.
            let junk = web_auth::b64url_encode(&[7u8; 32]);
            let r = post_json(
                &srv,
                "/api/auth/register/options",
                &host,
                &origin,
                Some(&srv.token),
                serde_json::json!({ "token": junk }).to_string(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "junk window token");
            let r = post_json(
                &srv,
                "/api/auth/register/complete",
                &host,
                &origin,
                Some(&srv.token),
                serde_json::json!({ "token": junk, "id": "", "response": {} }).to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::BAD_REQUEST,
                "junk token at complete"
            );

            // Raw-IP Host: registration refuses with the localhost pointer
            // (browsers reject IP rpIds — minting unusable options would be
            // a confusing failure).
            let (token, _) = srv
                .auth
                .open_registration_window(web_auth::now_ms())
                .expect("window");
            let ip_host = format!("127.0.0.1:{}", srv.port);
            let r = post_json(
                &srv,
                "/api/auth/register/options",
                &ip_host,
                &format!("http://127.0.0.1:{}", srv.port),
                Some(&srv.token),
                serde_json::json!({ "token": token }).to_string(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "IP host refused");
            let body = r.json::<serde_json::Value>().await.expect("body");
            assert!(
                body["error"].as_str().unwrap().contains("localhost"),
                "error points at the localhost form"
            );

            // Valid window through the routes: complete once, then the
            // token is DEAD (used) for both further completes and options.
            let cred_id = register_key_via_routes(&srv, &dir, "one", 1).await;
            assert!(!cred_id.is_empty());
            // A key now exists → the gate is active → a second registration
            // needs an UNLOCKED session, not just the bootstrap token.
            let r = post_json(
                &srv,
                "/api/auth/register/options",
                &host,
                &origin,
                Some(&srv.token),
                serde_json::json!({ "token": web_auth::b64url_encode(&[1u8; 32]) }).to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "locked bootstrap cannot re-register"
            );
            let (session, _) = srv.auth.mint_session(web_auth::now_ms()).expect("session");

            // Re-complete with a FRESH window and the UNLOCKED session, same
            // credential id → conflict (already registered), not a silent
            // overwrite.
            let (token2, _) = srv
                .auth
                .open_registration_window(web_auth::now_ms())
                .expect("window");
            let resp = post_json(
                &srv,
                "/api/auth/register/options",
                &host,
                &origin,
                Some(&session),
                serde_json::json!({ "token": token2 }).to_string(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK, "fresh window still valid");
            let opts: serde_json::Value = resp.json().await.expect("json");
            // excludeCredentials carries the existing id.
            assert_eq!(
                opts["excludeCredentials"][0]["id"], cred_id,
                "existing key excluded"
            );
            let challenge = opts["challenge"].as_str().expect("challenge").to_string();
            let key = sk(1);
            let cdata = client_data("webauthn.create", &challenge, &origin);
            let attestation =
                attestation_object(&reg_auth_data("localhost", CRED_ID, &cose_for(&key)));
            let body = serde_json::json!({
                "token": token2,
                "label": "dupe",
                "id": cred_id,
                "response": {
                    "clientDataJSON": web_auth::b64url_encode(cdata.as_bytes()),
                    "attestationObject": web_auth::b64url_encode(&attestation),
                },
                "type": "public-key",
            });
            let r = post_json(
                &srv,
                "/api/auth/register/complete",
                &host,
                &origin,
                Some(&session),
                body.to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::CONFLICT,
                "duplicate credential refused"
            );

            // The window was NOT burned by the failed duplicate — retrying
            // with a DIFFERENT credential id succeeds (transient failure
            // recovery), and THAT success burns it.
            let other_id: &[u8] = &[0x3Cu8; 24];
            let challenge = mint_options_challenge(&srv, &host, &origin, &session, &token2).await;
            let cdata = client_data("webauthn.create", &challenge, &origin);
            let attestation =
                attestation_object(&reg_auth_data("localhost", other_id, &cose_for(&key)));
            let body = serde_json::json!({
                "token": token2,
                "label": "two",
                "id": web_auth::b64url_encode(other_id),
                "response": {
                    "clientDataJSON": web_auth::b64url_encode(cdata.as_bytes()),
                    "attestationObject": web_auth::b64url_encode(&attestation),
                },
                "type": "public-key",
            });
            let r = post_json(
                &srv,
                "/api/auth/register/complete",
                &host,
                &origin,
                Some(&session),
                body.to_string(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK, "second key registers");
            assert_eq!(web_auth::list_credentials(&dir).len(), 2, "two keys stored");
            // Used token now refuses options.
            let r = post_json(
                &srv,
                "/api/auth/register/options",
                &host,
                &origin,
                Some(&session),
                serde_json::json!({ "token": token2 }).to_string(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "used token refuses");

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// Options with a SPECIFIC window token (used by the two-key leg).
    async fn mint_options_challenge(
        srv: &TestServer,
        host: &str,
        origin: &str,
        auth_token: &str,
        window_token: &str,
    ) -> String {
        let resp = post_json(
            srv,
            "/api/auth/register/options",
            host,
            origin,
            Some(auth_token),
            serde_json::json!({ "token": window_token }).to_string(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "options for window");
        let v: serde_json::Value = resp.json().await.expect("json");
        v["challenge"].as_str().expect("challenge").to_string()
    }

    #[test]
    fn lock_route_revokes_the_calling_session() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-lock-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![], "").await;
            web_auth::set_password(&dir, Some("test-dashboard-pw")).expect("set pw");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await; // no gate record yet

            let host = format!("127.0.0.1:{}", srv.port);
            let origin = format!("http://127.0.0.1:{}", srv.port);
            let r = post_json(
                &srv,
                "/api/auth/password",
                &host,
                &origin,
                Some(&srv.token),
                serde_json::json!({ "password": "test-dashboard-pw" }).to_string(),
            )
            .await;
            assert_eq!(r.status(), StatusCode::OK, "unlock");
            let v: serde_json::Value = r.json().await.expect("json");
            let session = v["token"].as_str().expect("token").to_string();

            // Lock with the bootstrap token: no session → refused.
            let r = post_json(
                &srv,
                "/api/auth/lock",
                &host,
                &origin,
                Some(&srv.token),
                "{}".to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "bootstrap has no session to lock"
            );

            // Lock with the session itself → revoked; next read 401s.
            let r = srv
                .client
                .post(format!("{}/api/auth/lock", srv.base))
                .query(&[("t", srv.token.as_str())])
                .header(header::HOST, host.clone())
                .header(header::ORIGIN, origin.clone())
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {session}"))
                .body("{}")
                .send()
                .await
                .expect("lock");
            assert_eq!(r.status(), StatusCode::OK, "lock accepted");
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .header(header::AUTHORIZATION, format!("Bearer {session}"))
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "revoked session dead");

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn settings_view_scrubs_auth_material() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-scrub2-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(st, vec![], "").await;
            web_auth::set_password(&dir, Some("test-dashboard-pw")).expect("set pw");
            let cose = {
                let key = sk(1);
                let point = key.verifying_key().to_encoded_point(false);
                let raw = point.as_ref();
                cose_key(&raw[1..33], &raw[33..65])
            };
            web_auth::store_credential(
                &dir,
                web_auth::StoredCredential {
                    credential_id: web_auth::b64url_encode(CRED_ID),
                    pubkey_cose: web_auth::b64url_encode(&cose),
                    rp_id: "localhost".to_string(),
                    label: "Yubikey A".to_string(),
                    created_at: 1_700_000_000,
                },
            )
            .expect("store");

            // A session (bootstrap is locked out with methods enabled).
            let (session, _) = srv.auth.mint_session(web_auth::now_ms()).expect("session");
            let r = srv
                .client
                .get(format!("{}/api/settings-view", srv.base))
                .header(header::AUTHORIZATION, format!("Bearer {session}"))
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            let body = r.text().await.expect("body");
            let v: serde_json::Value = serde_json::from_str(&body).expect("parse");
            assert_eq!(
                v["web_dashboard_password_set"], true,
                "presence flag carried"
            );
            let creds = v["webauthn_credentials"].as_array().expect("array");
            assert_eq!(creds.len(), 1);
            assert_eq!(creds[0]["label"], "Yubikey A", "label visible");
            assert_eq!(creds[0]["created_at"], 1_700_000_000);
            assert!(creds[0].get("credential_id").is_none(), "id never in view");
            assert!(
                creds[0].get("pubkey_cose").is_none(),
                "pubkey never in view"
            );
            // Scrub: neither the credential id, the COSE bytes, nor any
            // password material appear anywhere in the payload.
            assert!(!body.contains(&web_auth::b64url_encode(CRED_ID)));
            assert!(!body.contains(&web_auth::b64url_encode(&cose)[..16]));
            assert!(!body.contains("test-dashboard-pw"));
            assert!(!body.contains("argon2id"));

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn status_route_probes_operator_bridge_per_poll() {
        use crate::operator_bridge::fixture::FixtureOperator;

        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-opbridge-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            let fx = FixtureOperator::spawn(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            let mut settings = dash_settings("http://127.0.0.1:1");
            settings.web_dashboard_enabled = true;
            let st = Arc::new(contributor::AppState::new(dir.clone(), settings, None));
            st.operator_bridge.set_probe_url(&fx.readiness_url);
            let srv = spawn_server(st, vec![], "").await;

            // First poll: the handler probes inline and serves the result.
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            let body = r.text().await.expect("body");
            let v: serde_json::Value = serde_json::from_str(&body).expect("parse");
            assert_eq!(
                v["operator_bridge"]["detected"], true,
                "console detected on first poll"
            );
            assert_eq!(v["operator_bridge"]["ready"], true, "configured → ready");
            // Scrub doctrine: only the two derived booleans cross — the
            // readiness body's own field names never appear on the wire.
            // (No `dry_run` assert: UiStatus legitimately carries its own
            // top-level dry_run setting, so that name is unassertable.)
            assert!(!body.contains("bearer_configured"));
            assert!(!body.contains("account_id_configured"));
            assert!(!body.contains("db_ids_configured"));

            // Console degrades to the wrong app marker: next poll flips the
            // bridge off (per-cycle refresh, not a stale one-shot).
            fx.set_readiness(
                r#"{"app":"not-the-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("get");
            let v: serde_json::Value =
                serde_json::from_str(&r.text().await.expect("body")).expect("parse");
            assert_eq!(
                v["operator_bridge"]["detected"], false,
                "wrong app → absent"
            );
            assert_eq!(v["operator_bridge"]["ready"], false);

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn status_route_serves_absent_bridge_when_dashboard_disabled() {
        use crate::operator_bridge::fixture::FixtureOperator;

        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join(format!("lhc-webdash-opbridge-off-{}", now_ms()));
            let _ = std::fs::remove_dir_all(&dir);
            // A READY console is live and the probe URL points at it, but
            // the dashboard is disabled: the gate must bite — no probe, and
            // the field still serves as false/false (never missing).
            let fx = FixtureOperator::spawn(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            let settings = dash_settings("http://127.0.0.1:1");
            let st = Arc::new(contributor::AppState::new(dir.clone(), settings, None));
            st.operator_bridge.set_probe_url(&fx.readiness_url);
            let srv = spawn_server(st, vec![], "").await;

            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("get");
            assert_eq!(r.status(), StatusCode::OK);
            let v: serde_json::Value =
                serde_json::from_str(&r.text().await.expect("body")).expect("parse");
            assert_eq!(
                v["operator_bridge"]["detected"], false,
                "dashboard disabled: no probe fires"
            );
            assert_eq!(v["operator_bridge"]["ready"], false);

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    // ---- CAW-BRIDGE-2: POST /api/operator-handoff ----

    /// Browser-shaped POST to /api/operator-handoff: JSON content type,
    /// optional Origin, optional Bearer token (a session in the real flow).
    async fn handoff_post(
        srv: &TestServer,
        origin: Option<&str>,
        token: Option<&str>,
    ) -> reqwest::Response {
        let mut req = srv
            .client
            .post(format!("{}/api/operator-handoff", srv.base))
            .header(header::CONTENT_TYPE, "application/json")
            .body("{}");
        if let Some(o) = origin {
            req = req.header(header::ORIGIN, o);
        }
        if let Some(t) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        req.send().await.expect("post send")
    }

    fn spawn_with_fixture() -> (
        std::path::PathBuf,
        crate::operator_bridge::fixture::FixtureOperator,
        TestServer,
    ) {
        use crate::operator_bridge::fixture::FixtureOperator;

        let dir = std::env::temp_dir().join(format!("lhc-webdash-handoff-{}", now_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        let fx = FixtureOperator::spawn(
            r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
        );
        let st = Arc::new(contributor::AppState::new(
            dir.clone(),
            dash_settings("http://127.0.0.1:1"),
            None,
        ));
        st.operator_bridge.set_deposit_url(&fx.handoff_url);
        // FE-FIX1b: arm the deposit secret on BOTH sides — the fixture
        // console expects `Bearer <secret>` on every deposit and the CAW
        // state override supplies it (test builds never read the real
        // config dir). Same runtime-generated token, like the real machine.
        let secret = fixture_deposit_secret();
        fx.set_deposit_secret(&secret);
        st.operator_bridge.set_deposit_secret(Some(&secret));
        // spawn_server is async; block_on at the call site keeps this helper
        // sync so tests can destructure all three values at once.
        let srv = tauri::async_runtime::block_on(spawn_server(st, vec![], ""));
        (dir, fx, srv)
    }

    #[test]
    fn operator_handoff_success_deposits_and_returns_console_url() {
        let (dir, fx, srv) = spawn_with_fixture();
        tauri::async_runtime::block_on(async move {
            // The real unlock shape: a SESSION token, minted the way the
            // WebAuthn ceremony mints one.
            let (session, _) = srv.auth.mint_session(now_ms() as u64).expect("session");

            let r = handoff_post(&srv, Some(&loopback_origin(srv.port)), Some(&session)).await;
            assert_eq!(r.status(), StatusCode::OK, "handoff succeeds");
            let body = r.text().await.expect("body");
            let v: serde_json::Value = serde_json::from_str(&body).expect("json");
            assert_eq!(v["ok"], true);
            assert_eq!(
                v["url"], "http://127.0.0.1:8421/",
                "the browser is pointed at the console's own origin"
            );

            // The console saw exactly one deposit carrying ITS loopback
            // origin (the CSRF gate's exact form) and nothing else.
            let reqs = fx.deposit_requests();
            assert_eq!(reqs.len(), 1, "one wire deposit");
            assert_eq!(reqs[0].origin.as_deref(), Some("http://127.0.0.1:8421"));
            let code = reqs[0].code().expect("deposited code");
            assert_eq!(code.len(), 64, "opaque 32-byte code, hex");
            // The code RIDES BACK to the unlocked browser on purpose — it is
            // the paste-into-sign-in credential for the console's login page
            // (cross-origin redeem fetches are refused by the console's CSRF
            // gate, so no automatic path exists). Still only ok + url + code;
            // never bearer/PEM/session material.
            assert_eq!(v["code"], code, "code surfaced for the console sign-in");
            // And it is spent on this side: a replay consume refuses.
            assert!(
                !srv.auth.consume_handoff_code(&code, web_auth::now_ms()),
                "code consumed by the route, not reusable"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn operator_handoff_prefers_the_probed_public_url_and_falls_back_to_the_const() {
        let dir = std::env::temp_dir().join(format!("lhc-webdash-handoff-pub-{}", now_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        use crate::operator_bridge::fixture::FixtureOperator;
        let fx = FixtureOperator::spawn(
            r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false,"public_url":"https://machine-your.tailnet.ts.net:8443/"}"#,
        );
        let mut settings = dash_settings("http://127.0.0.1:1");
        settings.web_dashboard_enabled = true;
        let st = Arc::new(contributor::AppState::new(dir.clone(), settings, None));
        st.operator_bridge.set_deposit_url(&fx.handoff_url);
        // The probe must aim at the FIXTURE console, not the production
        // loopback const (nothing listens there in tests).
        st.operator_bridge.set_probe_url(&fx.readiness_url);
        // FE-FIX1b: arm the deposit secret on both sides so the deposits
        // pass the console's bearer gate (this test targets the URL choice).
        let secret = fixture_deposit_secret();
        fx.set_deposit_secret(&secret);
        st.operator_bridge.set_deposit_secret(Some(&secret));
        tauri::async_runtime::block_on(async move {
            // Probe cycle stores the console's advertised public URL.
            crate::operator_bridge::refresh(&st).await;
            assert_eq!(
                st.operator_bridge.public_url().as_deref(),
                Some("https://machine-your.tailnet.ts.net:8443/")
            );

            let srv = spawn_server(st.clone(), vec![], "").await;
            let (session, _) = srv.auth.mint_session(now_ms() as u64).expect("session");

            // Branch 1: a probed public URL wins.
            let r = handoff_post(&srv, Some(&loopback_origin(srv.port)), Some(&session)).await;
            assert_eq!(r.status(), StatusCode::OK, "handoff succeeds");
            let v: serde_json::Value =
                serde_json::from_str(&r.text().await.expect("body")).expect("json");
            assert_eq!(v["ok"], true);
            assert_eq!(
                v["url"], "https://machine-your.tailnet.ts.net:8443/",
                "the browser is pointed at the console's PUBLIC origin (SERVE-NATIVE)"
            );
            assert!(v["code"].is_string(), "ok/url/code contract unchanged");

            // Branch 2: the console withdraws the field → next cycle reads
            // None → the route falls back to today's loopback const.
            fx.set_readiness(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            crate::operator_bridge::refresh(&st).await;
            let r = handoff_post(&srv, Some(&loopback_origin(srv.port)), Some(&session)).await;
            assert_eq!(r.status(), StatusCode::OK);
            let v: serde_json::Value =
                serde_json::from_str(&r.text().await.expect("body")).expect("json");
            assert_eq!(
                v["url"], "http://127.0.0.1:8421/",
                "no probed public URL → the loopback const, exactly as before"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn operator_handoff_operator_down_is_uniform_502() {
        // No fixture at all: the deposit target is a port confirmed refused.
        let (base, listener) = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let base = format!("http://{}", l.local_addr().expect("addr"));
            (base, l)
        };
        drop(listener);
        for _ in 0..50 {
            if std::net::TcpStream::connect(base.trim_start_matches("http://")).is_err() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        let dir = std::env::temp_dir().join(format!("lhc-webdash-handoff-down-{}", now_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        let st = Arc::new(contributor::AppState::new(
            dir.clone(),
            dash_settings("http://127.0.0.1:1"),
            None,
        ));
        st.operator_bridge
            .set_deposit_url(&format!("{base}/bridge/handoff"));
        // The console is DOWN, not the credential: arm a secret on the CAW
        // side so this leg exercises the dial failure (the generic operator
        // message), not the fail-closed secret refusal that would otherwise
        // preempt it.
        st.operator_bridge
            .set_deposit_secret(Some(&fixture_deposit_secret()));
        let srv = tauri::async_runtime::block_on(spawn_server(st, vec![], ""));
        tauri::async_runtime::block_on(async move {
            let (session, _) = srv.auth.mint_session(now_ms() as u64).expect("session");
            let r = handoff_post(&srv, Some(&loopback_origin(srv.port)), Some(&session)).await;
            assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "console down → 502");
            let v: serde_json::Value =
                serde_json::from_str(&r.text().await.expect("body")).expect("json");
            assert_eq!(v["ok"], false);
            assert_eq!(
                v["error"], "operator app did not accept the handoff",
                "one uniform failure message (retryable, button stays)"
            );
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn operator_handoff_is_session_gated_and_origin_gated() {
        let (dir, fx, srv) = spawn_with_fixture();
        tauri::async_runtime::block_on(async move {
            // No token → the middleware 401s before the route exists.
            let r = handoff_post(&srv, Some(&loopback_origin(srv.port)), None).await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "no session, no handoff"
            );
            // Garbage token → same wall.
            let r = handoff_post(
                &srv,
                Some(&loopback_origin(srv.port)),
                Some(&"ff".repeat(32)),
            )
            .await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "invalid token");

            // Foreign Origin with a VALID session → 403 at the browser gate.
            let (session, _) = srv.auth.mint_session(now_ms() as u64).expect("session");
            let r = handoff_post(&srv, Some("http://evil.example.test"), Some(&session)).await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "foreign origin");
            // Missing Origin (curl shape) → same refusal.
            let r = handoff_post(&srv, None, Some(&session)).await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN, "no origin");

            // Wrong content type → 415.
            let r = srv
                .client
                .post(format!("{}/api/operator-handoff", srv.base))
                .query(&[("t", srv.token.as_str())])
                .header(header::ORIGIN, loopback_origin(srv.port))
                .header(header::CONTENT_TYPE, "text/plain")
                .body("{}")
                .send()
                .await
                .expect("post send");
            assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE, "not JSON");

            // Not one of those refusals ever reached the console.
            assert!(
                fx.deposit_requests().is_empty(),
                "gated requests never deposit"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn operator_handoff_codes_are_fresh_per_request_never_replayed() {
        let (dir, fx, srv) = spawn_with_fixture();
        tauri::async_runtime::block_on(async move {
            let (session, _) = srv.auth.mint_session(now_ms() as u64).expect("session");
            let origin = loopback_origin(srv.port);

            // Call 1: session token. Call 2: bootstrap token while no auth
            // method is configured (run-pause parity — both classes pass
            // the gate here). Each call mints FRESH.
            let r1 = handoff_post(&srv, Some(&origin), Some(&session)).await;
            assert_eq!(r1.status(), StatusCode::OK);
            let body1 = r1.text().await.expect("body1");
            let r2 = handoff_post(&srv, Some(&origin), Some(&srv.token)).await;
            assert_eq!(
                r2.status(),
                StatusCode::OK,
                "bootstrap token passes while auth is unconfigured (WD-1 back-compat)"
            );
            let body2 = r2.text().await.expect("body2");

            let reqs = fx.deposit_requests();
            assert_eq!(reqs.len(), 2, "two deposits for two clicks");
            let code1 = reqs[0].code().expect("code1");
            let code2 = reqs[1].code().expect("code2");
            assert_ne!(code1, code2, "a retry re-mints — never replays");
            // Each response surfaces its OWN code for the sign-in paste —
            // and never the other call's (stale) code.
            assert!(body1.contains(&code1) && !body1.contains(&code2));
            assert!(body2.contains(&code2) && !body2.contains(&code1));
            // Success #1 spent its code; only #2's remains live on this
            // side until its own route consumed it (both consumed now).
            assert!(!srv.auth.consume_handoff_code(&code1, web_auth::now_ms()));
            assert!(!srv.auth.consume_handoff_code(&code2, web_auth::now_ms()));

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    /// Runtime-generated 64-hex deposit-secret stand-in — the same shape
    /// the console's real `handoff-deposit.secret` file holds (one line of
    /// 64 lowercase hex). NEVER a source literal, never logged; each call
    /// mints a fresh token so tests can hold genuinely different secrets.
    fn fixture_deposit_secret() -> String {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).expect("CSPRNG");
        hex::encode(b)
    }

    #[test]
    fn operator_handoff_secret_failures_name_the_deposit_secret_without_retrying() {
        let dir = std::env::temp_dir().join(format!("lhc-webdash-handoff-secret-{}", now_ms()));
        let _ = std::fs::remove_dir_all(&dir);
        use crate::operator_bridge::fixture::FixtureOperator;
        let fx = FixtureOperator::spawn(
            r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
        );
        let mut settings = dash_settings("http://127.0.0.1:1");
        settings.web_dashboard_enabled = true;
        let st = Arc::new(contributor::AppState::new(dir.clone(), settings, None));
        st.operator_bridge.set_deposit_url(&fx.handoff_url);
        // The console expects ONE secret; CAW holds a DIFFERENT one —
        // the deposit will be refused 403 exactly once.
        let console_secret = fixture_deposit_secret();
        fx.set_deposit_secret(&console_secret);
        st.operator_bridge
            .set_deposit_secret(Some(&fixture_deposit_secret()));
        // Keep a state handle: the second leg flips the override to None
        // (machine with no readable secret).
        let srv = tauri::async_runtime::block_on(spawn_server(st.clone(), vec![], ""));
        tauri::async_runtime::block_on(async move {
            let (session, _) = srv.auth.mint_session(now_ms() as u64).expect("session");
            let origin = loopback_origin(srv.port);

            // Leg A — mismatched secret: 502 with a NAMED message so the
            // operator can act ("the two sides hold different secrets"),
            // NOT the generic retryable operator text.
            let r = handoff_post(&srv, Some(&origin), Some(&session)).await;
            assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
            let v: serde_json::Value =
                serde_json::from_str(&r.text().await.expect("body")).expect("json");
            assert_eq!(
                v["error"], "console deposit secret missing or mismatched",
                "the refusal is named, not the generic operator message"
            );
            assert_eq!(
                fx.deposit_requests().len(),
                1,
                "exactly one attempt — no retry loop on a secret refusal"
            );
            // The refused attempt still consumed its code on this side.
            let code = fx.deposit_requests()[0].code().expect("deposited");
            assert!(
                !srv.auth.consume_handoff_code(&code, web_auth::now_ms()),
                "code spent even on refusal — a retry re-mints, never replays"
            );

            // Leg B — no readable secret on the CAW side: fail closed
            // BEFORE the wire, with the distinct "missing" message.
            st.operator_bridge.set_deposit_secret(None);
            let r = handoff_post(&srv, Some(&origin), Some(&session)).await;
            assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
            let v: serde_json::Value =
                serde_json::from_str(&r.text().await.expect("body")).expect("json");
            assert_eq!(
                v["error"],
                "console deposit secret missing — run the operator console once to generate it"
            );
            assert_eq!(
                fx.deposit_requests().len(),
                1,
                "no wire traffic without a readable secret"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    // -----------------------------------------------------------------------
    // FE-CAW-BASEPATH: the /caw serve mount. Tracker wire-test shape
    // (`base_path_prefix_serves_both_forms_and_scopes_the_cookie`,
    // `origin_gate_folds_default_port_for_the_443_convention_under_base_path`
    // in operator-console/tests/web_surface_wire.rs), adapted to this
    // dashboard: sessions ride Authorization headers — there is NO cookie
    // to scope (grep Set-Cookie across src/ = zero), so the tracker test's
    // cookie leg is N/A and the both-forms contract covers shell, assets,
    // and the api subtree instead.
    // -----------------------------------------------------------------------

    /// A Kit-shaped shell fixture carrying every absolute emission shape
    /// `apply_base_to_html` owns: `/_app/…` modulepreload + stylesheet
    /// hrefs, dynamic `import("/_app/…")` calls in the inline bootstrap,
    /// and the SvelteKit runtime `base: ""`.
    const BASE_SHELL: &str = "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\" />\n<link href=\"/_app/immutable/entry/start.FIX1.js\" rel=\"modulepreload\">\n<link href=\"/_app/immutable/chunks/D1.js\" rel=\"modulepreload\">\n<link href=\"/_app/immutable/assets/0.FIX.css\" rel=\"stylesheet\">\n</head>\n<body><div style=\"display: contents\">\n<script>\n{\n\t__sveltekit_fix = {\n\t\tbase: \"\",\n\t\tversion: \"1\"\n\t};\n\tconst element = document.currentScript.parentElement;\n\timport(\"/_app/immutable/entry/start.FIX1.js\").then(async (kit) => {\n\t\tkit.init(__sveltekit_fix);\n\t\tconst app = await import(\"/_app/immutable/entry/app.FIX2.js\");\n\t\tkit.start(app, element);\n\t});\n}\n</script>\n</div></body>\n</html>\n";

    /// A chunk fixture with one fetch target per quote shape (the real
    /// build emits backticks through transport.js api(path); all three are
    /// covered so a future build shape can't silently regress).
    const BASE_CHUNK: &str = "export async function load(){const a=await api(`/api/status`);const b=await api(`/api/community-stats`);await api('/api/auth/options',{method:'POST'});await api(\"/api/run-pause\",{method:'POST'});return {a,b};}\n";

    #[test]
    fn base_path_prefix_serves_both_forms_and_rewrites_emissions() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join("lhc-webdash-basepath-serve");
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server_with_base(
                st,
                vec![
                    ("index.html", BASE_SHELL),
                    ("_app/immutable/nodes/2.FIX.js", BASE_CHUNK),
                ],
                "",
                "/caw",
            )
            .await;

            // The mount point (bare and trailing-slash) serves the shell.
            let r = srv
                .client
                .get(format!("{}/caw", srv.base))
                .send()
                .await
                .expect("caw");
            assert_eq!(r.status(), StatusCode::OK, "bare mount");
            let body = r.text().await.expect("caw body");
            let r = srv
                .client
                .get(format!("{}/caw/", srv.base))
                .send()
                .await
                .expect("caw/");
            assert_eq!(r.status(), StatusCode::OK, "slashed mount");
            assert_eq!(
                body,
                r.text().await.expect("caw/ body"),
                "bare and slashed mount serve identically"
            );
            // Every shell emission carries the mount, count-pinned to the
            // fixture's sites (3 hrefs, 2 imports, 1 runtime base); no bare
            // shape survives.
            assert!(
                body.contains("href=\"/caw/_app/immutable/entry/start.FIX1.js\""),
                "modulepreload href carries the mount: {body}"
            );
            assert!(
                body.contains("href=\"/caw/_app/immutable/assets/0.FIX.css\""),
                "stylesheet href carries the mount"
            );
            assert!(
                body.contains("import(\"/caw/_app/immutable/entry/start.FIX1.js\")"),
                "dynamic import carries the mount"
            );
            assert!(
                body.contains("import(\"/caw/_app/immutable/entry/app.FIX2.js\")"),
                "second dynamic import carries the mount"
            );
            assert!(
                body.contains("base: \"/caw\""),
                "sveltekit runtime base carries the mount"
            );
            assert_eq!(
                body.matches("href=\"/caw/_app/").count(),
                3,
                "href rewrite count pinned"
            );
            assert_eq!(
                body.matches("import(\"/caw/_app/").count(),
                2,
                "import rewrite count pinned"
            );
            assert!(!body.contains("href=\"/_app/"), "no bare href leaks");
            assert!(!body.contains("import(\"/_app/"), "no bare import leaks");
            assert!(!body.contains("base: \"\""), "no empty runtime base leaks");

            // The root form (serve strips the mount before proxying) serves
            // the SAME bytes — one canonical surface, two wire forms.
            let r = srv
                .client
                .get(format!("{}/", srv.base))
                .send()
                .await
                .expect("root");
            assert_eq!(r.status(), StatusCode::OK, "root form");
            assert_eq!(
                body,
                r.text().await.expect("root body"),
                "root form serves the same rewritten shell"
            );

            // JS chunk: fetch targets carry the mount in every quote shape;
            // prefixed and bare asset forms answer byte-identically.
            let js_url = "/_app/immutable/nodes/2.FIX.js";
            let r = srv
                .client
                .get(format!("{}/caw{js_url}", srv.base))
                .send()
                .await
                .expect("prefixed chunk");
            assert_eq!(r.status(), StatusCode::OK, "prefixed chunk");
            let js = r.text().await.expect("prefixed chunk body");
            let r = srv
                .client
                .get(format!("{}{js_url}", srv.base))
                .send()
                .await
                .expect("bare chunk");
            assert_eq!(r.status(), StatusCode::OK, "bare chunk");
            assert_eq!(
                js,
                r.text().await.expect("bare chunk body"),
                "both asset forms serve identical bytes"
            );
            assert!(js.contains("`/caw/api/status`"), "backtick fetch: {js}");
            assert!(
                js.contains("`/caw/api/community-stats`"),
                "second backtick fetch: {js}"
            );
            assert!(
                js.contains("'/caw/api/auth/options'"),
                "single-quote fetch: {js}"
            );
            assert!(
                js.contains("\"/caw/api/run-pause\""),
                "double-quote fetch: {js}"
            );
            assert!(
                !js.contains("`/api/") && !js.contains("'/api/") && !js.contains("\"/api/"),
                "no bare /api/ fetch target survives: {js}"
            );

            // API GET answers both forms identically.
            let a = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("bare api");
            let b = srv
                .client
                .get(format!("{}/caw/api/status", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("prefixed api");
            assert_eq!(a.status(), StatusCode::OK, "bare api form: {}", a.status());
            assert_eq!(
                b.status(),
                StatusCode::OK,
                "prefixed api form: {}",
                b.status()
            );
            assert_eq!(
                a.text().await.expect("bare api body"),
                b.text().await.expect("prefixed api body"),
                "both api forms serve identical bytes"
            );

            // API POST (token gate + origin gate + JSON gate) dispatches
            // under the prefix — not a route miss.
            let r = post_json(
                &srv,
                "/caw/api/auth/options",
                &format!("localhost:{}", srv.port),
                &localhost_origin(srv.port),
                Some(&srv.token),
                "{}".to_string(),
            )
            .await;
            assert_eq!(
                r.status(),
                StatusCode::OK,
                "prefixed auth ceremony: {}",
                r.status()
            );

            // Segment boundary: `/cawx` is a different path — NOT stripped,
            // falls through to the shell fallback (historical unknown-path
            // behavior) and never dispatches an api route.
            let r = srv
                .client
                .get(format!("{}/cawx", srv.base))
                .send()
                .await
                .expect("cawx");
            assert_eq!(r.status(), StatusCode::OK, "cawx shell fallback");
            let bx = r.text().await.expect("cawx body");
            assert!(
                bx.contains("caw-web-dashboard"),
                "shell marker present (SPA fallback, not a stripped route)"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn base_path_unset_serves_the_historical_bytes() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join("lhc-webdash-basepath-unset");
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv = spawn_server(
                st,
                vec![
                    ("index.html", BASE_SHELL),
                    ("_app/immutable/nodes/2.FIX.js", BASE_CHUNK),
                ],
                "",
            )
            .await;

            // Byte-identity: the ONLY transformation is the pre-existing
            // LOCK-FIRST marker meta after <head> — no mount, no rewrite.
            let at = BASE_SHELL.find("<head>").expect("fixture head") + "<head>".len();
            let mut expected = String::with_capacity(BASE_SHELL.len() + SHELL_MARKER.len());
            expected.push_str(&BASE_SHELL[..at]);
            expected.push_str(SHELL_MARKER);
            expected.push_str(&BASE_SHELL[at..]);
            let r = srv
                .client
                .get(format!("{}/", srv.base))
                .send()
                .await
                .expect("root");
            assert_eq!(
                r.text().await.expect("root body"),
                expected,
                "unset serves marker + raw bytes, nothing else"
            );
            let r = srv
                .client
                .get(format!("{}/_app/immutable/nodes/2.FIX.js", srv.base))
                .send()
                .await
                .expect("chunk");
            assert_eq!(
                r.text().await.expect("chunk body"),
                BASE_CHUNK,
                "chunk bytes unchanged when unset"
            );
            let r = srv
                .client
                .get(format!("{}/api/status", srv.base))
                .query(&[("t", srv.token.as_str())])
                .send()
                .await
                .expect("api");
            assert_eq!(r.status(), StatusCode::OK, "api unchanged when unset");

            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn csp_hash_covers_the_base_rewritten_inline_script() {
        tauri::async_runtime::block_on(async {
            let dir = std::env::temp_dir().join("lhc-webdash-basepath-csp");
            let _ = std::fs::remove_dir_all(&dir);
            let st = Arc::new(contributor::AppState::new(
                dir.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv =
                spawn_server_with_base(st, vec![("index.html", BASE_SHELL)], "", "/caw").await;

            // The hash the browser must accept: inline bodies of the SERVED
            // bytes (marker injected, then base rewritten — prepare_shell's
            // exact order).
            let at = BASE_SHELL.find("<head>").expect("fixture head") + "<head>".len();
            let mut marked = String::with_capacity(BASE_SHELL.len() + SHELL_MARKER.len());
            marked.push_str(&BASE_SHELL[..at]);
            marked.push_str(SHELL_MARKER);
            marked.push_str(&BASE_SHELL[at..]);
            let served = apply_base_to_html(marked.as_bytes(), "/caw");
            let expected_hash = sha256_b64(inline_script_bodies(&served)[0]);
            // The stale hash the CUA-1 defect class would emit (raw asset).
            let stale_hash = sha256_b64(inline_script_bodies(BASE_SHELL.as_bytes())[0]);
            assert_ne!(expected_hash, stale_hash, "the rewrite changes the bytes");

            let r = srv
                .client
                .get(format!("{}/caw/", srv.base))
                .send()
                .await
                .expect("caw/");
            let csp = r
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .expect("csp header")
                .to_string();
            assert!(
                csp.contains(&format!("'sha256-{expected_hash}'")),
                "CSP covers the rewritten inline script: {csp}"
            );
            assert!(
                !csp.contains(&format!("'sha256-{stale_hash}'")),
                "no stale raw-asset hash survives: {csp}"
            );

            // Unset: the raw inline body is what the browser executes, and
            // its hash is exactly what the historical path emitted. (A
            // separate unset server — the base-set server above serves the
            // rewritten shell on BOTH wire forms by design.)
            let dir2 = std::env::temp_dir().join("lhc-webdash-basepath-csp-unset");
            let _ = std::fs::remove_dir_all(&dir2);
            let st2 = Arc::new(contributor::AppState::new(
                dir2.clone(),
                dash_settings("http://127.0.0.1:1"),
                None,
            ));
            let srv2 = spawn_server(st2, vec![("index.html", BASE_SHELL)], "").await;
            let r = srv2
                .client
                .get(format!("{}/", srv2.base))
                .send()
                .await
                .expect("root");
            let csp = r
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .expect("csp header")
                .to_string();
            assert!(
                csp.contains(&format!("'sha256-{stale_hash}'")),
                "unset serves the historical hash: {csp}"
            );

            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::remove_dir_all(&dir2);
        });
    }

    #[test]
    fn origin_gate_folds_default_ports_for_the_443_convention() {
        // The 443 convention (tracker B-1 shape): a key registered while
        // browsing the :8443 (or any alternate-port) serve front keeps
        // working at the port-LESS 443 front. This gate accepts the whole
        // configured HOSTNAME by design (serve presents 443/8443/10000), so
        // the migration shapes pass — pinned here so a future "tighten to
        // exact origin" change cannot silently break the convention.
        let host = "box.tail0964.ts.net";
        for origin in [
            "https://box.tail0964.ts.net",       // port-less browser spelling
            "https://box.tail0964.ts.net:443",   // explicit default
            "https://box.tail0964.ts.net:8443",  // alternate serve port
            "https://box.tail0964.ts.net:10000", // the other alternate
            "http://box.tail0964.ts.net",        // plain-http front (documented)
            "https://BOX.TAIL0964.TS.NET",       // case-insensitive
        ] {
            assert!(
                origin_allowed(origin, 8420, host),
                "configured-host origin must pass: {origin}"
            );
        }
        // Foreign hostnames die — the CSRF line is the hostname.
        for origin in [
            "https://evil.test",
            "https://box.tail0964.ts.net.evil.test", // suffix trick
            "https://evil.test/box.tail0964.ts.net", // path smuggle
            "https://evil@box.tail0964.ts.net",      // userinfo smuggle
            "https://box.tail0964.ts.net@evil.test", // userinfo smuggle, reversed
            "https://box.tail0964.ts.net.",          // trailing dot
            "https://box%2etail0964ts%2enet",        // percent-encoding
            "not an origin",
        ] {
            assert!(
                !origin_allowed(origin, 8420, host),
                "foreign origin must die: {origin}"
            );
        }

        // Loopback stays port-pinned for non-default ports — another local
        // app on :9999 must never pass.
        assert!(origin_allowed("http://127.0.0.1:8420", 8420, ""));
        assert!(origin_allowed("http://localhost:8420", 8420, ""));
        assert!(!origin_allowed("http://127.0.0.1:9999", 8420, ""));
        assert!(!origin_allowed("https://127.0.0.1:8420", 8420, ""));
        // FOLD (the fix): a :80-bound dashboard receives the port-less
        // spelling — browsers never send :80. Pre-fold this was a 403 on
        // every POST, the exact bug class tracker RT3b caught as B-1.
        assert!(
            origin_allowed("http://localhost", 80, ""),
            "port-less :80 origin folds"
        );
        assert!(
            origin_allowed("http://127.0.0.1", 80, ""),
            "port-less :80 origin folds"
        );
        assert!(
            origin_allowed("http://localhost:80", 80, ""),
            "explicit :80 folds to match"
        );
        assert!(
            !origin_allowed("http://localhost:9999", 80, ""),
            "non-default stays literal"
        );
    }

    #[test]
    fn normalize_origin_folds_scheme_default_ports_both_directions() {
        // Fold both directions…
        assert_eq!(normalize_origin("https://h"), "https://h");
        assert_eq!(normalize_origin("https://h:443"), "https://h");
        assert_eq!(normalize_origin("http://h:80"), "http://h");
        // …path tail preserved, case lowered, whitespace trimmed…
        assert_eq!(
            normalize_origin(" HTTPS://H:443/path?q=1 "),
            "https://h/path?q=1"
        );
        // …non-default ports stay as spelled (loopback pinning relies on it)…
        assert_eq!(normalize_origin("https://h:8443"), "https://h:8443");
        assert_eq!(normalize_origin("http://h:8420"), "http://h:8420");
        // …IPv6 literals: only a colon AFTER the bracket is a port…
        assert_eq!(normalize_origin("https://[::1]:443/x"), "https://[::1]/x");
        assert_eq!(
            normalize_origin("https://[::1]:8443/x"),
            "https://[::1]:8443/x"
        );
        assert_eq!(normalize_origin("https://[::1]/x"), "https://[::1]/x");
        // …no-scheme and unknown-scheme values pass through lowered.
        assert_eq!(normalize_origin("notanorigin"), "notanorigin");
        assert_eq!(normalize_origin("ftp://h:21"), "ftp://h:21");
    }
}
