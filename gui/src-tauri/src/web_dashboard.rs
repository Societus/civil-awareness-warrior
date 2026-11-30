//! Web dashboard listener (WD-1): a read-mostly HTTP surface served by the
//! SAME binary as the Tauri app, so volunteers can open the dashboard in a
//! real browser (native zoom/scroll on any display) without a second
//! process and without a second run loop.
//!
//! Trust split: the Tauri window is the only way to CHANGE settings — this
//! surface serves status / settings-view / community-stats reads and ONE
//! operational write (run/pause, the exact `web_run_pause` wire the tray
//! menu uses). The auth subsystem (WebAuthn + password) is WD-2; until it
//! lands, every /api route is gated by a per-app-session bootstrap token
//! and every request by a Host allow-list.
//!
//! Defense-in-depth, in request order:
//! 1. **Host allow-list** (all routes): `localhost:port`, `127.0.0.1:port`,
//!    plus `web_dashboard_host` when the operator set it — anything else is
//!    421 Misdirected Request. This is the DNS-rebinding kill: a rebinding
//!    attack (evil.com A-record → 127.0.0.1) makes the browser send an evil
//!    Host header, which never matches.
//! 2. **Bootstrap token** (/api only): 32 random bytes per app session,
//!    hex-encoded, written to `{data_dir}/web_dashboard_token` (0600).
//!    Accepted via `?t=` query or `Authorization: Bearer`; 401 otherwise.
//! 3. **Origin allow-list** (the POST route only): browsers always attach
//!    Origin to POSTs; non-allowed origins get 403 (CSRF kill).
//! 4. **JSON-only body** on the POST route (415 otherwise).
//!
//! Route table is deliberately tiny and POSTs are structurally obvious:
//! exactly one POST route exists in this card. WD-2's ceremony grows the
//! table next to it, never inside the run-pause handler.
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

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tauri::Manager;

use crate::contributor;

/// Token file name, next to settings.json in the app data dir.
pub const TOKEN_FILE: &str = "web_dashboard_token";
/// The ONLY host this listener ever binds. Not a setting; see module docs.
const BIND_HOST: &str = "127.0.0.1";
/// tauri.conf.json's production CSP minus the `ipc:` / `http://ipc.localhost`
/// connect-src directives — daemon pages never touch the Tauri IPC bridge.
/// Hand-derived const on purpose: it changes only when the app's CSP model
/// changes, and the test below pins the no-ipc property.
pub const WEB_DASHBOARD_CSP: &str =
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'";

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
/// wire, and no new run loop exists anywhere in this module.
pub(crate) struct DashboardState {
    st: Arc<contributor::AppState>,
    token: String,
    port: u16,
    host: String,
    assets: Arc<dyn AssetSource>,
}

/// Abstraction over "where the SPA files come from": the Tauri embedded
/// resolver in production, a directory in tests (there is no AppHandle in
/// in-process tests, and the fallback behavior must be testable).
pub(crate) trait AssetSource: Send + Sync + 'static {
    /// Returns (body, mime-type) for an asset path, or None.
    fn lookup(&self, path: &str) -> Option<AssetFile>;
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

/// The URL the tray hands to the clipboard. Host configured → the operator
/// fronts the listener with tailscale serve (TLS at the boundary) and the
/// URL carries NO token — tailnet identity is the gate there. Loopback →
/// the bootstrap token rides in the query string, which is what makes a
/// bookmarked localhost URL work before WD-2's real auth lands.
pub(crate) fn dashboard_url(port: u16, host: &str, token: &str) -> String {
    let host = host.trim();
    if host.is_empty() {
        format!("http://127.0.0.1:{port}/?t={token}")
    } else {
        format!("https://{host}")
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
        if let Err(e) = run_server(app, st).await {
            // Loud, never fatal: the tray and the app keep working.
            eprintln!("web dashboard listener failed: {e}");
        }
    });
}

/// Bind loopback and serve until the process exits. Infallible-at-cleanup:
/// the socket dies with the process (no graceful-shutdown ceremony needed
/// for a listener that owns no child processes).
async fn run_server(app: tauri::AppHandle, st: Arc<contributor::AppState>) -> Result<(), String> {
    let settings = st.settings_snapshot();
    let port = settings.web_dashboard_port;
    let host = settings.web_dashboard_host.trim().to_string();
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
        token,
        port,
        host,
        assets,
    });
    axum::serve(listener, build_router(dash))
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
    // /api subtree: the token gate wraps ALL of it (WD-2's ceremony will
    // slot in as an additional layer here, never per-handler).
    let api = Router::new()
        .route("/status", get(api_status))
        .route("/settings-view", get(api_settings_view))
        .route("/community-stats", get(api_community_stats))
        // The ONE write route in WD-1. Every other method/path under /api
        // is intentionally absent until WD-2 lands the auth ceremony.
        .route("/run-pause", post(api_run_pause))
        .layer(middleware::from_fn_with_state(dash.clone(), token_gate))
        .with_state(dash.clone());

    Router::new()
        .nest("/api", api)
        .fallback(spa_fallback)
        // Host allow-list wraps EVERYTHING (SPA + api): a rebinding browser
        // must not even fetch the page it would attack from.
        .layer(middleware::from_fn_with_state(dash.clone(), host_gate))
        .with_state(dash)
}

/// Host-header allow-list → 421. Entries: `localhost:<port>`,
/// `127.0.0.1:<port>`, and the configured `web_dashboard_host` verbatim
/// (tailscale serve presents the bare hostname — no port on 443). Exact,
/// case-insensitive match; a missing Host header is a deny.
fn host_allowed(host: &str, port: u16, configured: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    let configured = configured.trim().to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    h == format!("localhost:{port}")
        || h == format!("{}:{port}", BIND_HOST)
        || (!configured.is_empty() && h == configured)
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
    let bearer = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_string);
    let provided = bearer.or_else(|| query_token(req.uri().query()));
    match provided {
        Some(t) if token_matches(&t, &dash.token) => next.run(req).await,
        _ => (StatusCode::UNAUTHORIZED, "missing or invalid dashboard token").into_response(),
    }
}

// ---------------------------------------------------------------------------
// Handlers — every payload is the SHARED builder (never a local re-shape)
// ---------------------------------------------------------------------------

async fn api_status(State(dash): State<Arc<DashboardState>>) -> Json<contributor::UiStatus> {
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

/// Origins a browser page may act from when POSTing run/pause. The loopback
/// origins exist because a bookmarked `http://127.0.0.1:port/?t=…` page is
/// a first-class client; the configured host is allowed over https (the
/// tailscale-serve shape) and http (operator serving plain behind the
/// hostname) alike — the Host gate, not the scheme, pins identity here.
fn allowed_origins(port: u16, configured_host: &str) -> Vec<String> {
    let mut v = vec![
        format!("http://localhost:{port}"),
        format!("http://{BIND_HOST}:{port}"),
    ];
    let host = configured_host.trim().to_ascii_lowercase();
    if !host.is_empty() {
        v.push(format!("https://{host}"));
        v.push(format!("http://{host}"));
    }
    v
}

async fn api_run_pause(
    State(dash): State<Arc<DashboardState>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    // Browsers attach Origin to every POST (same-origin included); require
    // it and allow-list it. curl-style clients with no Origin are refused —
    // they can still read, but the write goes through a browser or WD-2.
    let origin = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(|o| o.trim().to_ascii_lowercase());
    let allowed = allowed_origins(dash.port, &dash.host);
    match origin.as_deref() {
        Some(o) if allowed.iter().any(|a| a == o) => {}
        _ => return (StatusCode::FORBIDDEN, "origin not allowed").into_response(),
    }

    // JSON-only body.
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
        return (StatusCode::UNSUPPORTED_MEDIA_TYPE, "application/json body required").into_response();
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

async fn spa_fallback(State(dash): State<Arc<DashboardState>>, req: Request) -> Response {
    let path = req.uri().path();
    // Known asset first (script/css/img URLs from the served index).
    if let Some(clean) = normalize_spa_path(path) {
        if let Some(asset) = dash.assets.lookup(&clean) {
            return serve_html_or_asset(asset, false);
        }
    }
    // SPA fallback: every unknown path gets the app shell, which routes
    // client-side. (Unknown /api/* paths land here too — they serve the
    // public shell, never data; the token gate owns the data routes.)
    match dash.assets.lookup("index.html") {
        Some(asset) => serve_html_or_asset(asset, true),
        None => (StatusCode::NOT_FOUND, "dashboard assets missing").into_response(),
    }
}

/// Serve an asset; HTML responses (the shell and any .html) carry the
/// conservative CSP — the app CSP minus the IPC directives a daemon page
/// has no business having.
fn serve_html_or_asset(asset: AssetFile, force_csp: bool) -> Response {
    let is_html = asset.mime.contains("text/html");
    let mut resp = (
        [(header::CONTENT_TYPE, asset.mime.as_str())],
        asset.body,
    )
        .into_response();
    if is_html || force_csp {
        resp.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(WEB_DASHBOARD_CSP),
        );
    }
    resp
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
    let url = dashboard_url(info.port, &info.host, &info.token);
    use tauri_plugin_clipboard_manager::ClipboardExt;
    if let Err(e) = app.clipboard().write_text(url) {
        eprintln!("web dashboard URL copy failed: {e}");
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
        client: reqwest::Client,
    }

    fn dash_settings(coordinator: &str) -> GuiSettings {
        let mut s = GuiSettings::defaults_from_env();
        s.coordinator_url = coordinator.to_string();
        s
    }

    /// Ephemeral loopback listener + real router. `host` is the configured
    /// web_dashboard_host under test.
    async fn spawn_server(
        st: Arc<contributor::AppState>,
        files: Vec<(&str, &str)>,
        host: &str,
    ) -> TestServer {
        let root = std::env::temp_dir().join(format!(
            "lhc-webdash-assets-{}-{}",
            std::process::id(),
            now_ms()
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
        let dash = Arc::new(DashboardState {
            st,
            token: token.clone(),
            port,
            host: host.to_string(),
            assets: Arc::new(DirAssets { root }),
        });
        let app = build_router(dash);
        tauri::async_runtime::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("test server stopped cleanly");
        });
        TestServer {
            base: format!("http://127.0.0.1:{port}"),
            token,
            port,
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
            format!("http://127.0.0.1:{}", self.0.local_addr().expect("addr").port())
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
                let r = srv.client.get(format!("{}{path}", srv.base)).send().await.expect("get");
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
            assert_eq!(r.status(), StatusCode::MISDIRECTED_REQUEST, "evil host on SPA");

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
            let r = browser_post(&srv, None, "application/json", r#"{"action":"start"}"#)
                .await;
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
            let r = browser_post(
                &srv,
                Some(origin.as_str()),
                "text/plain",
                "action=start",
            )
            .await;
            assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE, "non-JSON body");

            // Bad JSON → 400; unknown action → 400.
            let r = browser_post(&srv, Some(origin.as_str()), "application/json", "{nope")
                .await;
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
            assert_eq!(serde_json::from_str::<serde_json::Value>(&body).expect("http json"),
                       serde_json::from_str::<serde_json::Value>(&direct).expect("direct json"),
                       "HTTP settings-view must equal the get_settings_view payload");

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
            assert!(r.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok())
                .expect("ct").starts_with("text/html"));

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
    fn tray_url_shape_follows_the_host_setting() {
        // Loopback: token rides the query string.
        assert_eq!(
            dashboard_url(8420, "", "ab".repeat(32).as_str()),
            format!("http://127.0.0.1:8420/?t={}", "ab".repeat(32))
        );
        // Configured host: https, NO token (tailnet identity is the gate).
        assert_eq!(dashboard_url(8420, " box.example.test ", "cd".repeat(32).as_str()), "https://box.example.test");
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
        assert!(WEB_DASHBOARD_CSP.contains("connect-src 'self'"), "same-origin fetch stays allowed");
        assert!(WEB_DASHBOARD_CSP.contains("default-src 'self'"));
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
    fn allowed_origins_match_the_host_config() {
        let origins = allowed_origins(8420, "");
        assert_eq!(origins, vec!["http://localhost:8420", "http://127.0.0.1:8420"]);
        let with_host = allowed_origins(8420, "box.example.test");
        assert!(with_host.contains(&"https://box.example.test".to_string()));
        assert!(with_host.contains(&"http://box.example.test".to_string()));
    }
}

