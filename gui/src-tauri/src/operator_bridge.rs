//! Operator-bridge probe (CAW-BRIDGE-1): the daemon's read-only awareness of
//! an operator console (`lh-operator-console`) running on the SAME machine.
//!
//! Doctrine:
//! - **Read-only + loopback-only + credential-free.** The probe is a plain
//!   GET of the console's readiness endpoint at a compile-time loopback URL —
//!   no settings knob, no env seed, no auth header, no request body. The
//!   response is reduced to two booleans and nothing else crosses back: the
//!   readiness body itself is never stored, logged, or served.
//! - **Silent degradation.** Every failure — console not running, connection
//!   refused, timeout, non-2xx, malformed body, wrong app marker — reads as
//!   `detected: false, ready: false`. The dashboard and the desktop UI just
//!   see "no operator app"; nothing logs, retries aggressively, or touches
//!   the run loop. The UI that CONSUMES this state lands in a follow-up
//!   card; this module only adds the data.
//! - **Once per poll cycle.** The status poll surfaces (web `/api/status`
//!   and the webview's `get_status`) hit the daemon every ~2 s; each poll
//!   refreshes the probe at most once — the in-flight guard hands concurrent
//!   pollers the last completed result instead of a second simultaneous
//!   GET — so probe cadence equals poller cadence and served data is at
//!   most one cycle stale.
//!
//! Contract (OP-WEB-1): GET `http://127.0.0.1:8421/readiness` → JSON
//! `{ app, bearer_configured, account_id_configured, db_ids_configured,
//! dry_run }`. `app` must equal `lh-operator-console` and ALL THREE config
//! booleans must be true for `ready`; the app marker alone means `detected`
//! (console running but not yet configured — configuration happens in the
//! desktop dialog, and the web surface deliberately never says why not).
//!
//! Exposure: the result rides `contributor::status_payload` — the ONE shared
//! builder behind both GET `/api/status` (new `operator_bridge` field) and
//! the webview's `get_status` invoke — so the desktop UI can surface it
//! later without any new wiring.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::contributor::AppState;

/// OP-WEB-1 readiness endpoint. Loopback + port are part of the contract
/// (the console is a WELL-KNOWN local endpoint, not a configured one) — a
/// compile-time const on purpose, so no knob can aim the daemon's probe at
/// some other host.
const READINESS_URL: &str = "http://127.0.0.1:8421/readiness";

/// The console's loopback origin. The console's CSRF gate refuses every
/// POST that lacks a same-origin Origin header — loopback entries are
/// host+port exact — so this daemon's deposit client sends it explicitly,
/// exactly like the console's own browser surface does.
pub(crate) const CONSOLE_ORIGIN: &str = "http://127.0.0.1:8421";

/// OP-WEB-2 deposit endpoint — CONSOLE_ORIGIN + "/bridge/handoff". Same
/// doctrine as READINESS_URL: compile-time const, loopback + port are part
/// of the contract, no knob can aim the deposit anywhere else.
const DEPOSIT_URL: &str = "http://127.0.0.1:8421/bridge/handoff";

/// The URL handed back to the browser on deposit success — the console's
/// own origin root; opening it is a plain same-machine loopback navigation
/// into the operator's authenticated web surface.
pub(crate) const CONSOLE_URL: &str = "http://127.0.0.1:8421/";

/// Deposit budget: the console accepts in memory (sub-ms when healthy);
/// the same 1 s ceiling as the probe — a hung console must never hold a
/// dashboard click longer than this.
const DEPOSIT_TIMEOUT: Duration = Duration::from_secs(1);

/// Exact app marker the readiness body must carry (OP-WEB-1). Anything else
/// listening on that port is NOT the operator console.
const EXPECTED_APP: &str = "lh-operator-console";

/// Probe budget: the console answers in microseconds when healthy; a hung
/// listener must never hold a status poll longer than this (failure reads as
/// not detected, exactly like refusal).
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// The ONLY thing that survives a probe: two booleans. No raw body, no
/// error strings — failure and absence are indistinguishable by design.
/// This is the shape /api/status serves; nothing else ever crosses that
/// wire (the readiness body itself is never stored, logged, or echoed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct BridgeProbe {
    /// A loopback listener answered AND identified itself as the operator
    /// console (its configuration state is irrelevant to this flag).
    pub detected: bool,
    /// detected AND bearer + account + db ids all configured (OP-WEB-1).
    pub ready: bool,
}

impl BridgeProbe {
    fn absent() -> Self {
        Self::default()
    }
}

/// One completed probe: the booleans the status surfaces serve, PLUS the
/// console's advertised public URL (SERVE-NATIVE) — which is stored on the
/// bridge state for the operator-handoff route's URL selection and is never
/// served on /api/status (the readiness body still never crosses that wire;
/// only the booleans do).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProbeOutcome {
    pub probe: BridgeProbe,
    pub public_url: Option<String>,
}

impl ProbeOutcome {
    fn absent() -> Self {
        Self {
            probe: BridgeProbe::absent(),
            public_url: None,
        }
    }
}

/// SERVE-NATIVE: `public_url` is the one additive readiness field — the
/// console's configured public serve origin with a trailing `/` (its
/// tailscale-serve front), advertised so the handoff can point the
/// operator's browser at a URL that actually resolves from another machine.
/// Anything but a usable https URL string reads as `None` — absent, null,
/// wrong type, wrong scheme, embedded whitespace — never a parse error: the
/// field can only improve the handoff URL, and a half-written console must
/// not take the whole probe (the booleans) down with it.
fn deserialize_public_url<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value: Option<serde_json::Value> = Option::deserialize(deserializer)?;
    let Some(serde_json::Value::String(raw)) = value else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.starts_with("https://")
        && trimmed.len() > "https://".len()
        && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Ok(Some(trimmed.to_string()));
    }
    Ok(None)
}

/// The readiness contract, parsed STRICTLY: the four consumed fields are
/// required and type-checked (a missing or non-boolean field fails the probe
/// toward "not detected"), while unknown fields are ignored so the console
/// can grow the contract without breaking older daemons. `dry_run` exists in
/// the contract but is deliberately NOT consumed: readiness doesn't depend
/// on it, and the daemon never echoes it. `public_url` is the one additive
/// field we DO consume (null-tolerant — see [`deserialize_public_url`]).
#[derive(Deserialize)]
struct ReadinessBody {
    app: String,
    bearer_configured: bool,
    account_id_configured: bool,
    db_ids_configured: bool,
    #[serde(default, deserialize_with = "deserialize_public_url")]
    public_url: Option<String>,
}

impl ReadinessBody {
    fn probe(&self) -> BridgeProbe {
        let detected = self.app == EXPECTED_APP;
        let ready = detected
            && self.bearer_configured
            && self.account_id_configured
            && self.db_ids_configured;
        BridgeProbe { detected, ready }
    }

    /// The full outcome: the booleans plus the advertised public URL. The
    /// URL is only trusted from a body that identified itself as the
    /// operator console — a wrong-app listener never contributes one.
    fn outcome(&self) -> ProbeOutcome {
        let probe = self.probe();
        ProbeOutcome {
            public_url: if probe.detected {
                self.public_url.clone()
            } else {
                None
            },
            probe,
        }
    }
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Shared probe state on `AppState`. The endpoint never moves off the const
/// in production; `set_probe_url` exists for tests only (fixture console on
/// an ephemeral loopback port).
pub(crate) struct BridgeState {
    current: Mutex<BridgeProbe>,
    /// SERVE-NATIVE: the probed public console URL from the last completed
    /// probe (the console's tailscale-serve origin with a trailing `/`), or
    /// None when the console doesn't advertise one. Consumed ONLY by the
    /// operator-handoff route's URL selection — never served on /api/status,
    /// never logged (the readiness body's non-boolean fields still never
    /// cross the wire).
    public_url: Mutex<Option<String>>,
    /// In-flight guard: one probe per poll cycle; concurrent pollers serve
    /// the last completed result instead of stacking GETs.
    probing: AtomicBool,
    url: Mutex<String>,
    /// OP-WEB-2 deposit endpoint (the const in production; the fixture's
    /// ephemeral port in tests). Never user-configurable.
    deposit_url: Mutex<String>,
    /// Test-only deposit-secret override (FE-FIX1b): tests NEVER read the
    /// real console config dir, so a set override is the only secret source
    /// a test build will use; `None` simulates a machine with no readable
    /// secret (the deposit fails closed before any wire traffic). Never
    /// compiled outside `#[cfg(test)]`.
    #[cfg(test)]
    deposit_secret: Mutex<Option<String>>,
}

impl BridgeState {
    pub(crate) fn new() -> Self {
        Self {
            current: Mutex::new(BridgeProbe::absent()),
            public_url: Mutex::new(None),
            probing: AtomicBool::new(false),
            url: Mutex::new(READINESS_URL.to_string()),
            deposit_url: Mutex::new(DEPOSIT_URL.to_string()),
            #[cfg(test)]
            deposit_secret: Mutex::new(None),
        }
    }

    /// Last completed probe, ready to serve.
    pub(crate) fn snapshot(&self) -> BridgeProbe {
        *guard(&self.current)
    }

    /// The probed public console URL (SERVE-NATIVE), when the console
    /// advertises one. The operator-handoff route prefers this over the
    /// loopback const so the browser lands on a URL reachable from the
    /// operator's machine; None falls back to the const.
    pub(crate) fn public_url(&self) -> Option<String> {
        guard(&self.public_url).clone()
    }

    /// Where handoff codes are deposited. The production value is the
    /// compile-time contract const.
    pub(crate) fn deposit_url(&self) -> String {
        guard(&self.deposit_url).clone()
    }

    /// Test-only: point the probe at a fixture console (ephemeral loopback
    /// port). Never compiled outside `#[cfg(test)]`.
    #[cfg(test)]
    pub(crate) fn set_probe_url(&self, url: &str) {
        *guard(&self.url) = url.to_string();
    }

    /// Test-only: point the deposit at the fixture console.
    #[cfg(test)]
    pub(crate) fn set_deposit_url(&self, url: &str) {
        *guard(&self.deposit_url) = url.to_string();
    }

    /// Test-only: set (`Some`) or clear (`None`) the deposit secret this
    /// state will present. The value lives only in memory and is never
    /// logged; tests generate it at runtime (never a fixture literal).
    #[cfg(test)]
    pub(crate) fn set_deposit_secret(&self, secret: Option<&str>) {
        *guard(&self.deposit_secret) = secret.map(str::to_owned);
    }

    /// Test-only read-back for `deposit_secret` (FE-FIX1b): the override,
    /// when one is set. In test builds the override is the ONLY source —
    /// `None` means "no readable secret", not "read the real config dir".
    #[cfg(test)]
    fn deposit_secret_override(&self) -> Option<String> {
        guard(&self.deposit_secret).clone()
    }
}

/// Accept ONLY the contract's endpoint shape: http scheme on 127.0.0.1. The
/// const always satisfies this; the check exists so the test-only URL
/// override can never drift off-loopback, and as the explicit sanitizer for
/// scanner rules that read raw `http://` URLs as cleartext risk (nothing
/// credential-bearing ever rides this request).
fn loopback_url(raw: &str) -> Option<Url> {
    let url = Url::parse(raw).ok()?;
    if url.scheme() != "http" || url.host_str() != Some("127.0.0.1") {
        return None;
    }
    Some(url)
}

/// One readiness GET. Every failure — bad URL shape, unreachable, timeout,
/// non-2xx, body that isn't the contract — reads as `absent`; there is no
/// error surface on purpose (doctrine: silent degradation). The public URL
/// rides the same outcome and dies with it: every failure here means no
/// public URL either.
async fn probe_once(raw: &str) -> ProbeOutcome {
    let url = match loopback_url(raw) {
        Some(u) => u,
        None => return ProbeOutcome::absent(),
    };
    let client = match reqwest::Client::builder().timeout(PROBE_TIMEOUT).build() {
        Ok(c) => c,
        Err(_) => return ProbeOutcome::absent(),
    };
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(_) => return ProbeOutcome::absent(),
    };
    if !resp.status().is_success() {
        return ProbeOutcome::absent();
    }
    let body = match resp.text().await {
        Ok(t) => t,
        Err(_) => return ProbeOutcome::absent(),
    };
    match serde_json::from_str::<ReadinessBody>(&body) {
        Ok(parsed) => parsed.outcome(),
        Err(_) => ProbeOutcome::absent(),
    }
}

/// Refresh the probe once per status-poll cycle. Called from the async poll
/// surfaces (web `/api/status` + the webview's `get_status`) BEFORE the
/// payload builds, gated on the dashboard being enabled: no dashboard, no
/// probe, `false/false` forever. Never blocks concurrent pollers — the
/// in-flight guard hands them the last completed result instead.
pub(crate) async fn refresh(st: &AppState) {
    if !st.settings_snapshot().web_dashboard_enabled {
        return;
    }
    if st.operator_bridge.probing.swap(true, Ordering::Relaxed) {
        return; // this cycle already has a probe in flight
    }
    let raw = guard(&st.operator_bridge.url).clone();
    let outcome = probe_once(&raw).await;
    *guard(&st.operator_bridge.current) = outcome.probe;
    *guard(&st.operator_bridge.public_url) = outcome.public_url;
    st.operator_bridge.probing.store(false, Ordering::Relaxed);
}

/// The console's deposit ack: exactly `{"ok":true}` on acceptance (OP-WEB-2;
/// the code is never echoed back in any response).
#[derive(Deserialize)]
struct DepositAck {
    ok: bool,
}

/// FE-FIX1b — the console's deposit-secret file, inside the console config
/// dir (`handoff-deposit.secret`; `web_authn::DEPOSIT_SECRET_FILE` on the
/// console side). One line of 64 lowercase hex chars (32 CSPRNG bytes) plus
/// a trailing newline; readers TRIM. Created 0600 by the console's first
/// run and never rotated while the file exists, so a reader that trims and
/// presents the line as the Bearer credential stays in sync with the
/// console's constant-time comparison. NEVER logged, echoed, or stored
/// anywhere outside this read.
const DEPOSIT_SECRET_FILE: &str = "handoff-deposit.secret";

/// How one deposit attempt failed. The route maps the two secret-shaped
/// variants to a NAMED GUI message (the operator can act on "console
/// deposit secret missing / mismatched") and keeps `Operator` as the one
/// uniform, deliberately vague failure. No variant ever carries the secret
/// itself, and no failure retries: the route consumes the code either way,
/// so a retry re-mints fresh and never replays.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DepositFailure {
    /// The secret file is missing or unreadable on this machine — no
    /// Authorization header could be built and NOTHING reached the wire.
    /// (The console's first run generates it; run the console once.)
    SecretUnavailable,
    /// The console refused the presented credential (401/403): the deposit
    /// secret is missing or mismatched between the two sides. Exactly one
    /// attempt was made — never a retry loop. The carried status is the
    /// HTTP status the console answered, for tests only.
    SecretRefused(u16),
    /// Console unreachable / timed out / answered another non-2xx / ack
    /// wasn't `{"ok":true}` — one opaque operator-side failure. The detail
    /// string exists for tests; it never surfaces and is never logged.
    Operator(String),
}

/// The console config dir, resolved the same way the console resolves its
/// own (`directories::ProjectDirs::from("org", "societus",
/// "lh-operator-console")` — `~/.config/lh-operator-console` on the default
/// desktop). The SAME crate and major the console compiles
/// (`directories = "5.0"`) is a correctness requirement, not style: the
/// 6.x era moved Windows `config_dir` from RoamingAppData to LocalAppData,
/// and the two readers must land on ONE identical path on every OS.
/// `None` (no resolvable config dir) reads as no secret — the deposit
/// fails closed, it never guesses a path.
fn console_config_dir() -> Option<PathBuf> {
    directories::ProjectDirs::from("org", "societus", "lh-operator-console")
        .map(|dirs| dirs.config_dir().to_path_buf())
}

/// Read a deposit-secret file inside `dir`: readers TRIM (the console
/// writes one hex line + `\n`), and an empty or missing file is `None` —
/// the deposit fails closed rather than sending an empty bearer. The value
/// is never logged here or anywhere downstream.
fn read_deposit_secret_in(dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join(DEPOSIT_SECRET_FILE)).ok()?;
    let token = text.trim();
    if token.is_empty() {
        return None;
    }
    Some(token.to_owned())
}

/// The secret THIS deposit presents (test builds): the per-state override
/// is the ONLY source — tests never read the real config dir, so a `None`
/// override simulates a machine with no readable secret.
#[cfg(test)]
pub(crate) fn deposit_secret(st: &BridgeState) -> Option<String> {
    st.deposit_secret_override()
}

/// The secret THIS deposit presents (production): read AT DEPOSIT TIME from
/// the console config dir, so a console first-run that generates the file
/// between attempts is picked up on the next deposit without a restart.
#[cfg(not(test))]
pub(crate) fn deposit_secret(_st: &BridgeState) -> Option<String> {
    console_config_dir().and_then(|dir| read_deposit_secret_in(&dir))
}

/// Deposit a single-use handoff code with the console (OP-WEB-2 as amended
/// by FE-FIX1b, POST /bridge/handoff). The code is the only BODY payload —
/// no CAW bearer, no PEM, no session material ever rides this request
/// (brokered-handoff doctrine: the console knows nothing about CAW's
/// secrets). The ONE credential on the wire is the console's OWN local
/// deposit secret, resolved at deposit time and sent as
/// `Authorization: Bearer <secret>` — the console compares it
/// constant-time against `handoff-deposit.secret` and refuses every
/// deposit without it. The readiness probe stays credential-free; this
/// header rides the deposit POST ONLY.
///
/// `secret: None` fails closed BEFORE any wire traffic
/// ([`DepositFailure::SecretUnavailable`]). A 401/403 answer is
/// [`DepositFailure::SecretRefused`] — exactly one attempt, never retried
/// (the route consumes the code either way; a retry re-mints fresh). Every
/// other failure is [`DepositFailure::Operator`].
pub(crate) async fn deposit_handoff_code(
    secret: Option<&str>,
    raw_url: &str,
    code: &str,
) -> Result<(), DepositFailure> {
    // Same sanitizer the probe uses: parse into Url by value, accept only
    // http-on-127.0.0.1 — the explicit scheme check is what keeps scanner
    // cleartext rules and off-loopback drift both impossible.
    let url = loopback_url(raw_url)
        .ok_or_else(|| DepositFailure::Operator("deposit url off-contract".to_string()))?;
    // Fail closed before dialing: a deposit without the credential is a
    // guaranteed console refusal, and naming it here keeps the GUI message
    // honest (the console was never contacted — nothing to retry against).
    let secret = secret.ok_or(DepositFailure::SecretUnavailable)?;
    let client = reqwest::Client::builder()
        .timeout(DEPOSIT_TIMEOUT)
        .build()
        .map_err(|e| DepositFailure::Operator(format!("client build failed: {e}")))?;
    let resp = client
        .post(url)
        .header(reqwest::header::ORIGIN, CONSOLE_ORIGIN)
        .header(reqwest::header::AUTHORIZATION, format!("Bearer {secret}"))
        .json(&serde_json::json!({ "code": code }))
        .send()
        .await
        .map_err(|e| DepositFailure::Operator(format!("operator app unreachable: {e}")))?;
    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        // The console refused the credential: one attempt, no retry, and
        // the refusal body (which never contains the secret) is dropped.
        return Err(DepositFailure::SecretRefused(status.as_u16()));
    }
    if !status.is_success() {
        return Err(DepositFailure::Operator(format!(
            "operator app rejected the deposit (HTTP {status})"
        )));
    }
    let body = resp
        .text()
        .await
        .map_err(|e| DepositFailure::Operator(format!("unreadable deposit response: {e}")))?;
    match serde_json::from_str::<DepositAck>(&body) {
        Ok(ack) if ack.ok => Ok(()),
        _ => Err(DepositFailure::Operator(
            "operator app did not confirm the deposit".to_string(),
        )),
    }
}

#[cfg(test)]
pub(crate) mod fixture {
    //! A raw-socket stand-in for the operator console (FixtureServer
    //! doctrine: real HTTP on an ephemeral loopback port, Drop-shutdown).
    //! Lives here so CAW-BRIDGE-2's handoff route tests reuse the same
    //! pattern instead of growing a second stub.

    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU16, Ordering as AtomicOrdering};
    use std::sync::{Arc, Mutex, PoisonError};

    /// One observed POST /bridge/handoff request, accepted or not — the
    /// wire-level evidence route tests assert against (origin/content-type/
    /// authorization fidelity, deposited code, "nothing reached the
    /// console").
    #[derive(Clone, Debug)]
    pub(crate) struct DepositRecord {
        pub origin: Option<String>,
        pub content_type: Option<String>,
        /// FE-FIX1b: the raw Authorization header as presented (`Bearer
        /// <token>` when the client sent one). The fixture records it so
        /// tests can prove the deposit secret rides the wire — the value
        /// itself is a runtime-generated test token, never a real secret.
        pub authorization: Option<String>,
        pub body: String,
    }

    impl DepositRecord {
        /// The `"code"` value if the body parses to the contract shape.
        pub(crate) fn code(&self) -> Option<String> {
            serde_json::from_str::<serde_json::Value>(&self.body)
                .ok()?
                .get("code")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        }
    }

    pub(crate) struct FixtureOperator {
        /// `http://127.0.0.1:<ephemeral>` — origin for handoff-style paths.
        pub base: String,
        /// `base` + `/readiness` — the OP-WEB-1 probe target.
        pub readiness_url: String,
        /// `base` + `/bridge/handoff` — the OP-WEB-2 deposit target.
        pub handoff_url: String,
        readiness_body: Arc<Mutex<String>>,
        readiness_status: Arc<AtomicU16>,
        deposit_status: Arc<AtomicU16>,
        /// The success-ack payload (default `{"ok":true}`; tests can swap a
        /// malformed or `{"ok":false}` ack to exercise the strict parse).
        deposit_ack: Arc<Mutex<String>>,
        /// FE-FIX1b: the deposit secret this stand-in console EXPECTS
        /// (`Bearer <secret>` required on every deposit, like the real
        /// console's constant-time compare). Fail-closed: while unset, every
        /// deposit is refused 403 — tests that want an accepted deposit set
        /// both sides to the SAME runtime-generated token.
        deposit_secret: Arc<Mutex<Option<String>>>,
        deposits: Arc<Mutex<Vec<DepositRecord>>>,
        /// Dropping the struct closes the port; the accept loop sees the
        /// closed listener and exits (no orphan thread).
        _listener: TcpListener,
    }

    impl FixtureOperator {
        /// Spawn a console stand-in answering `GET /readiness` with `body`
        /// and `POST /bridge/handoff` per the OP-WEB-2 contract (Origin +
        /// JSON gates, FE-FIX1b deposit-secret bearer, `{"code": …}` body,
        /// `{"ok":true}` ack). Deposits stay REFUSED (403) until
        /// [`Self::set_deposit_secret`] arms the expected token.
        pub(crate) fn spawn(body: &str) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("fixture bind");
            let base = format!("http://{}", listener.local_addr().expect("fixture addr"));
            let readiness_url = format!("{base}/readiness");
            let handoff_url = format!("{base}/bridge/handoff");
            let readiness_body = Arc::new(Mutex::new(body.to_string()));
            let readiness_status = Arc::new(AtomicU16::new(200));
            let deposit_status = Arc::new(AtomicU16::new(200));
            let deposit_ack = Arc::new(Mutex::new(r#"{"ok":true}"#.to_string()));
            let deposit_secret = Arc::new(Mutex::new(None));
            let deposits = Arc::new(Mutex::new(Vec::new()));
            let inner_body = Arc::clone(&readiness_body);
            let inner_status = Arc::clone(&readiness_status);
            let inner_deposit_status = Arc::clone(&deposit_status);
            let inner_deposit_ack = Arc::clone(&deposit_ack);
            let inner_deposit_secret = Arc::clone(&deposit_secret);
            let inner_deposits = Arc::clone(&deposits);
            let sock = listener.try_clone().expect("fixture clone");
            std::thread::spawn(move || loop {
                let (stream, _) = match sock.accept() {
                    Ok(s) => s,
                    Err(e) => match e.kind() {
                        // Transient — keep serving.
                        std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::WouldBlock => {
                            continue
                        }
                        // Listener closed (Drop) or fatal — end the thread.
                        _ => break,
                    },
                };
                let mut writer = match stream.try_clone() {
                    Ok(w) => w,
                    Err(_) => continue,
                };
                let mut reader = BufReader::new(stream);
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() {
                    continue;
                }
                // Read the full request head into a lowercase-keyed map
                // (hyper/reqwest write header names lowercase on the wire).
                let mut headers = std::collections::HashMap::new();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) if line == "\r\n" || line == "\n" => break,
                        Ok(_) => {
                            if let Some((k, v)) = line.split_once(':') {
                                let key = k.trim().to_ascii_lowercase();
                                let val = v.trim().to_string();
                                if key == "content-length" {
                                    content_length = val.parse().unwrap_or(0);
                                }
                                headers.insert(key, val);
                            }
                        }
                    }
                }
                // Drain the body (readiness GETs carry none).
                let mut body = vec![0u8; content_length];
                if content_length > 0 && reader.read_exact(&mut body).is_err() {
                    continue;
                }
                let body_text = String::from_utf8_lossy(&body).to_string();

                let serves = request_line.starts_with("GET /readiness");
                let is_deposit = request_line.starts_with("POST /bridge/handoff");
                let (status, payload) = if serves {
                    let code = inner_status.load(AtomicOrdering::Relaxed);
                    (
                        code,
                        inner_body
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone(),
                    )
                } else if is_deposit {
                    inner_deposits
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(DepositRecord {
                            origin: headers.get("origin").cloned(),
                            content_type: headers.get("content-type").cloned(),
                            authorization: headers.get("authorization").cloned(),
                            body: body_text.clone(),
                        });
                    // Byte-level OP-WEB-2 contract as amended by FE-FIX1b,
                    // same refusals the real console serves (403/415/400) —
                    // our client must pass them the way the console's
                    // browser surface does, plus the deposit-secret bearer.
                    let origin_ok = headers
                        .get("origin")
                        .map(|o| o == "http://127.0.0.1:8421")
                        .unwrap_or(false);
                    let ct_ok = headers
                        .get("content-type")
                        .map(|c| c.split(';').next().unwrap_or("").trim() == "application/json")
                        .unwrap_or(false);
                    let expected = inner_deposit_secret
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone();
                    let bearer_ok = expected
                        .as_deref()
                        .zip(headers.get("authorization").map(String::as_str))
                        .map(|(want, got)| got == format!("Bearer {want}"))
                        .unwrap_or(false);
                    let code_ok = serde_json::from_str::<serde_json::Value>(&body_text)
                        .ok()
                        .and_then(|v| v.get("code").and_then(|c| c.as_str()).map(str::to_string))
                        .map(|c| !c.is_empty() && c.len() <= 128)
                        .unwrap_or(false);
                    let forced = inner_deposit_status.load(AtomicOrdering::Relaxed);
                    if !origin_ok {
                        (
                            403,
                            r#"{"ok":false,"error":"origin not allowed"}"#.to_string(),
                        )
                    } else if !ct_ok {
                        (
                            415,
                            r#"{"ok":false,"error":"application/json body required"}"#.to_string(),
                        )
                    } else if !bearer_ok {
                        // Console-shaped deposit-secret refusal: the token
                        // is missing or wrong (the fixture stand-in has no
                        // secret configured = the same refusal, fail-closed).
                        (
                            403,
                            r#"{"ok":false,"error":"deposit secret missing or mismatched"}"#
                                .to_string(),
                        )
                    } else if !code_ok {
                        (400, r#"{"ok":false,"error":"malformed code"}"#.to_string())
                    } else if forced != 200 {
                        (
                            forced,
                            format!(r#"{{"ok":false,"error":"deposit forced failure {forced}"}}"#),
                        )
                    } else {
                        let ack = inner_deposit_ack
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .clone();
                        (200, ack)
                    }
                } else {
                    (404, "{}".to_string())
                };
                let reason = match status {
                    200 => "OK",
                    400 => "Bad Request",
                    403 => "Forbidden",
                    404 => "Not Found",
                    415 => "Unsupported Media Type",
                    _ => "Error",
                };
                let _ = write!(
                    writer,
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = writer.flush();
            });
            Self {
                base,
                readiness_url,
                handoff_url,
                readiness_body,
                readiness_status,
                deposit_status,
                deposit_ack,
                deposit_secret,
                deposits,
                _listener: listener,
            }
        }

        /// Swap the readiness payload between probe legs.
        pub(crate) fn set_readiness(&self, body: &str) {
            *self
                .readiness_body
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = body.to_string();
        }

        /// Force a non-2xx readiness answer.
        pub(crate) fn set_status(&self, code: u16) {
            self.readiness_status.store(code, AtomicOrdering::Relaxed);
        }

        /// Force the deposit route to answer with a non-200 status (the
        /// console-rejects-the-handoff leg).
        pub(crate) fn set_deposit_status(&self, code: u16) {
            self.deposit_status.store(code, AtomicOrdering::Relaxed);
        }

        /// Swap the deposit success-ack body (strict-parse leg).
        pub(crate) fn set_deposit_ack(&self, body: &str) {
            *self
                .deposit_ack
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = body.to_string();
        }

        /// FE-FIX1b: arm the deposit secret this stand-in console expects
        /// (`Bearer <secret>` required, mirroring the real console). Until
        /// called, every deposit is refused 403. The value is a
        /// runtime-generated test token — never a real secret, never logged.
        pub(crate) fn set_deposit_secret(&self, secret: &str) {
            *self
                .deposit_secret
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(secret.to_string());
        }

        /// Every deposit request the fixture has observed (accepted or
        /// refused) — the wire evidence for route tests.
        pub(crate) fn deposit_requests(&self) -> Vec<DepositRecord> {
            self.deposits
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_url_rejects_off_contract_shapes() {
        assert!(loopback_url(READINESS_URL).is_some());
        // Wrong scheme / non-loopback host / localhost alias / garbage.
        assert!(loopback_url("https://127.0.0.1:8421/readiness").is_none());
        assert!(loopback_url("http://10.1.2.3:8421/readiness").is_none());
        assert!(loopback_url("http://localhost:8421/readiness").is_none());
        assert!(loopback_url("not a url").is_none());
    }

    #[test]
    fn readiness_body_parses_strictly() {
        let ready = serde_json::from_str::<ReadinessBody>(
            r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
        )
        .expect("contract body");
        assert_eq!(
            ready.probe(),
            BridgeProbe {
                detected: true,
                ready: true
            }
        );
        // Detected but unconfigured: app marker matches, a config flag false.
        let unconfigured = serde_json::from_str::<ReadinessBody>(
            r#"{"app":"lh-operator-console","bearer_configured":false,"account_id_configured":true,"db_ids_configured":true,"dry_run":true}"#,
        )
        .expect("partial body");
        assert_eq!(
            unconfigured.probe(),
            BridgeProbe {
                detected: true,
                ready: false
            }
        );
        // Strict: missing and mistyped fields fail the parse.
        assert!(serde_json::from_str::<ReadinessBody>(r#"{"app":"lh-operator-console"}"#).is_err());
        assert!(serde_json::from_str::<ReadinessBody>(
            r#"{"app":"lh-operator-console","bearer_configured":"yes","account_id_configured":true,"db_ids_configured":true}"#,
        )
        .is_err());
        // Unknown fields are ignored (contract can grow without breaking us).
        assert!(serde_json::from_str::<ReadinessBody>(
            r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false,"future":123}"#,
        )
        .is_ok());
    }

    #[test]
    fn readiness_public_url_roundtrips_and_is_null_tolerant() {
        // The SERVE-NATIVE value round-trips.
        let body = serde_json::from_str::<ReadinessBody>(
            r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false,"public_url":"https://machine-your.tailnet.ts.net:8443/"}"#,
        )
        .expect("body with public_url");
        let outcome = body.outcome();
        assert!(outcome.probe.ready);
        assert_eq!(
            outcome.public_url.as_deref(),
            Some("https://machine-your.tailnet.ts.net:8443/")
        );

        // MALFORMED reads as None, never a parse error — in every shape.
        for (raw, why) in [
            (
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false,"public_url":null}"#,
                "explicit null",
            ),
            (
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false,"public_url":123}"#,
                "wrong type",
            ),
            (
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false,"public_url":"http://plain-old-http/"}"#,
                "not https",
            ),
            (
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false,"public_url":"https://"}"#,
                "empty host",
            ),
            (
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false,"public_url":"https://host with space:8443/"}"#,
                "embedded whitespace",
            ),
            (
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
                "absent field",
            ),
        ] {
            let parsed = serde_json::from_str::<ReadinessBody>(raw)
                .unwrap_or_else(|e| panic!("{why} must parse, not error: {e}"));
            assert_eq!(parsed.public_url, None, "{why} must read as no public URL");
        }

        // A wrong-app body never contributes a public URL, even a valid one.
        let wrong_app = serde_json::from_str::<ReadinessBody>(
            r#"{"app":"someone-else","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false,"public_url":"https://evil.test:8443/"}"#,
        )
        .expect("wrong-app body");
        let outcome = wrong_app.outcome();
        assert!(!outcome.probe.detected);
        assert_eq!(outcome.public_url, None, "untrusted body: no URL");
    }

    #[test]
    fn refresh_stores_and_withdraws_the_public_url() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false,"public_url":"https://machine-your.tailnet.ts.net:8443/"}"#,
            );
            let dir = std::env::temp_dir().join("lhc-opbridge-public-url");
            let _ = std::fs::remove_dir_all(&dir);
            let mut settings = crate::settings::GuiSettings::defaults_from_env();
            settings.web_dashboard_enabled = true;
            let st = std::sync::Arc::new(AppState::new(dir, settings, None));
            st.operator_bridge.set_probe_url(&fx.readiness_url);

            refresh(&st).await;
            assert_eq!(
                st.operator_bridge.snapshot(),
                BridgeProbe {
                    detected: true,
                    ready: true
                }
            );
            assert_eq!(
                st.operator_bridge.public_url().as_deref(),
                Some("https://machine-your.tailnet.ts.net:8443/"),
                "the probed public URL is stored for the handoff route"
            );

            // Console withdraws the field: next cycle reads None — the
            // handoff falls back to the loopback const, never a stale URL.
            fx.set_readiness(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            refresh(&st).await;
            assert_eq!(st.operator_bridge.public_url(), None);
            assert!(st.operator_bridge.snapshot().ready);
        });
    }

    #[test]
    fn probe_ready_console() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            assert_eq!(
                probe_once(&fx.readiness_url).await.probe,
                BridgeProbe {
                    detected: true,
                    ready: true
                }
            );
        });
    }

    #[test]
    fn probe_detected_but_not_configured() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn(
                r#"{"app":"lh-operator-console","bearer_configured":false,"account_id_configured":false,"db_ids_configured":false,"dry_run":true}"#,
            );
            assert_eq!(
                probe_once(&fx.readiness_url).await.probe,
                BridgeProbe {
                    detected: true,
                    ready: false
                }
            );
        });
    }

    #[test]
    fn probe_wrong_app_marker_is_not_detected() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn(
                r#"{"app":"some-other-app","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            assert_eq!(
                probe_once(&fx.readiness_url).await.probe,
                BridgeProbe::absent()
            );
        });
    }

    #[test]
    fn probe_malformed_and_incomplete_bodies_are_absent() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn("this is not json{");
            assert_eq!(
                probe_once(&fx.readiness_url).await.probe,
                BridgeProbe::absent()
            );
            // Contract-shaped JSON missing a required boolean: strict parse.
            fx.set_readiness(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true}"#,
            );
            assert_eq!(
                probe_once(&fx.readiness_url).await.probe,
                BridgeProbe::absent()
            );
        });
    }

    #[test]
    fn probe_non_2xx_is_absent() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            fx.set_status(503);
            assert_eq!(
                probe_once(&fx.readiness_url).await.probe,
                BridgeProbe::absent()
            );
        });
    }

    #[test]
    fn probe_wrong_path_is_not_the_readiness_endpoint() {
        tauri::async_runtime::block_on(async {
            // Same origin, wrong path: the fixture serves the contract ONLY
            // at /readiness, so the root 404s — a 404 must read as absent.
            let fx = fixture::FixtureOperator::spawn(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            assert_eq!(probe_once(&fx.base).await.probe, BridgeProbe::absent());
        });
    }

    #[test]
    fn probe_connection_refused_is_absent() {
        tauri::async_runtime::block_on(async {
            // Bind an ephemeral port, drop it, and CONFIRM refusal before
            // probing — the kernel could theoretically re-hand the port to
            // a parallel test's listener, so the probe only runs once the
            // target port is verifiably closed.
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
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(
                probe_once(&base).await.probe,
                BridgeProbe::absent(),
                "refused readiness must read as not detected"
            );
        });
    }

    #[test]
    fn probe_hung_listener_times_out_within_budget() {
        tauri::async_runtime::block_on(async {
            // Bound-but-deaf socket (the wire-capture pattern): the kernel
            // holds the connection in the listen backlog, nothing ever
            // answers — the probe must give up within its budget and read
            // as not detected.
            let deaf = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            let base = format!("http://{}", deaf.local_addr().expect("addr"));
            assert_eq!(
                probe_once(&base).await.probe,
                BridgeProbe::absent(),
                "hung readiness must read as not detected"
            );
            drop(deaf);
        });
    }

    #[test]
    fn refresh_is_gated_on_web_dashboard_enabled() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            let dir = std::env::temp_dir().join("lhc-opbridge-disabled");
            let _ = std::fs::remove_dir_all(&dir);
            let mut settings = crate::settings::GuiSettings::defaults_from_env();
            settings.web_dashboard_enabled = false;
            let st = std::sync::Arc::new(AppState::new(dir, settings, None));
            st.operator_bridge.set_probe_url(&fx.readiness_url);
            refresh(&st).await;
            assert_eq!(
                st.operator_bridge.snapshot(),
                BridgeProbe::absent(),
                "dashboard disabled: no probe fires, state stays absent"
            );
        });
    }

    #[test]
    fn refresh_probes_when_dashboard_enabled() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            let dir = std::env::temp_dir().join("lhc-opbridge-enabled");
            let _ = std::fs::remove_dir_all(&dir);
            let mut settings = crate::settings::GuiSettings::defaults_from_env();
            settings.web_dashboard_enabled = true;
            let st = std::sync::Arc::new(AppState::new(dir, settings, None));
            st.operator_bridge.set_probe_url(&fx.readiness_url);
            refresh(&st).await;
            assert_eq!(
                st.operator_bridge.snapshot(),
                BridgeProbe {
                    detected: true,
                    ready: true
                }
            );
            // Console degrades (marker withdrawn): next cycle reads absent.
            fx.set_readiness(
                r#"{"app":"other","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            refresh(&st).await;
            assert_eq!(st.operator_bridge.snapshot(), BridgeProbe::absent());
        });
    }

    // ---- CAW-BRIDGE-2: the deposit half of the bridge ----

    const READY_BODY: &str = r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#;

    #[test]
    fn bridge_consts_are_coherent() {
        // The three loopback URLs are one origin, three paths — the fixture
        // and the route tests lean on that; a const drift would strand the
        // browser on an origin the console refuses.
        assert_eq!(READINESS_URL, format!("{CONSOLE_ORIGIN}/readiness"));
        assert_eq!(DEPOSIT_URL, format!("{CONSOLE_ORIGIN}/bridge/handoff"));
        assert_eq!(CONSOLE_URL, format!("{CONSOLE_ORIGIN}/"));
    }

    /// Runtime-generated 64-hex stand-in for the console's deposit secret —
    /// the same shape the real file holds (one line, 64 lowercase hex).
    /// NEVER a source literal: real secrets live only on the machine.
    fn test_deposit_secret() -> String {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).expect("CSPRNG");
        hex::encode(b)
    }

    #[test]
    fn deposit_rejects_off_contract_urls() {
        tauri::async_runtime::block_on(async {
            for (raw, why) in [
                (
                    "https://127.0.0.1:8421/bridge/handoff",
                    "https off-contract",
                ),
                (
                    "http://10.1.2.3:8421/bridge/handoff",
                    "non-loopback refused",
                ),
                (
                    "http://localhost:8421/bridge/handoff",
                    "localhost alias refused",
                ),
                ("not a url", "garbage refused"),
            ] {
                assert!(
                    matches!(
                        deposit_handoff_code(None, raw, "c").await,
                        Err(DepositFailure::Operator(_))
                    ),
                    "{why}: {raw}"
                );
            }
        });
    }

    #[test]
    fn deposit_success_carries_origin_json_and_the_code_only() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn(READY_BODY);
            let secret = test_deposit_secret();
            fx.set_deposit_secret(&secret);
            let code = "ab".repeat(32);
            deposit_handoff_code(Some(&secret), &fx.handoff_url, &code)
                .await
                .expect("deposit succeeds");
            let reqs = fx.deposit_requests();
            assert_eq!(reqs.len(), 1, "exactly one wire request");
            assert_eq!(
                reqs[0].origin.as_deref(),
                Some(CONSOLE_ORIGIN),
                "the console's CSRF gate demands this exact loopback origin"
            );
            assert_eq!(
                reqs[0].authorization.as_deref(),
                Some(format!("Bearer {secret}").as_str()),
                "FE-FIX1b: the console's own deposit secret rides as the Bearer credential"
            );
            let ct = reqs[0].content_type.as_deref().unwrap_or("");
            assert!(
                ct.split(';').next().unwrap_or("").trim() == "application/json",
                "JSON content type on the wire: {ct}"
            );
            assert_eq!(reqs[0].code().as_deref(), Some(code.as_str()));
            // The body is exactly the code — no CAW bearer, no PEM, no
            // extras; the only credential is the console's own secret in
            // the header, asserted above.
            let parsed: serde_json::Value =
                serde_json::from_str(&reqs[0].body).expect("deposit body parses");
            let keys = parsed
                .as_object()
                .expect("object")
                .keys()
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(keys, vec!["code".to_string()], "code is the ONLY payload");
        });
    }

    #[test]
    fn deposit_failure_is_one_err_in_every_leg() {
        tauri::async_runtime::block_on(async {
            // Connection refused (console down): bind, drop, confirm. The
            // secret is armed on both sides so the leg tests the DIAL, not
            // the credential.
            let secret = test_deposit_secret();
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
                std::thread::sleep(Duration::from_millis(2));
            }
            assert!(
                matches!(
                    deposit_handoff_code(Some(&secret), &format!("{base}/bridge/handoff"), "code")
                        .await,
                    Err(DepositFailure::Operator(_))
                ),
                "refused console reads as an operator-shaped failure"
            );

            // Console up but refusing (non-2xx past the credential gate):
            // same one-Err surface. The bearer must PASS here (fixture
            // secret armed, matching token) so the forced 503 is what's
            // exercised, not the 403 that would otherwise preempt it.
            let fx = fixture::FixtureOperator::spawn(READY_BODY);
            fx.set_deposit_secret(&secret);
            fx.set_deposit_status(503);
            assert!(
                matches!(
                    deposit_handoff_code(Some(&secret), &fx.handoff_url, "code").await,
                    Err(DepositFailure::Operator(_))
                ),
                "console rejection reads as an operator-shaped failure"
            );

            // HTTP 200 but the ack isn't {"ok":true}: strict parse fails.
            fx.set_deposit_status(200);
            fx.set_deposit_ack(r#"{"ok":false}"#);
            assert!(
                matches!(
                    deposit_handoff_code(Some(&secret), &fx.handoff_url, "code").await,
                    Err(DepositFailure::Operator(_))
                ),
                "ok:false ack reads as an operator-shaped failure"
            );
            fx.set_deposit_ack("not json at all");
            assert!(
                matches!(
                    deposit_handoff_code(Some(&secret), &fx.handoff_url, "code").await,
                    Err(DepositFailure::Operator(_))
                ),
                "malformed ack reads as an operator-shaped failure"
            );

            // CSRF: our client always sends the Origin — a fixture that
            // refuses POSTs without it would 403 every deposit. Recorded
            // origins prove the header rides the wire.
            fx.set_deposit_ack(r#"{"ok":true}"#);
            deposit_handoff_code(Some(&secret), &fx.handoff_url, "code")
                .await
                .expect("back to success");
            assert_eq!(
                fx.deposit_requests()
                    .last()
                    .expect("recorded")
                    .origin
                    .as_deref(),
                Some(CONSOLE_ORIGIN)
            );
        });
    }

    #[test]
    fn deposit_without_a_readable_secret_fails_closed_before_the_wire() {
        tauri::async_runtime::block_on(async {
            // The console HAS a secret (first-run generated it) — but this
            // machine has none readable (None = no secret file). The deposit
            // must refuse LOCALLY: nothing reaches the console at all.
            let fx = fixture::FixtureOperator::spawn(READY_BODY);
            fx.set_deposit_secret(&test_deposit_secret());
            assert!(
                matches!(
                    deposit_handoff_code(None, &fx.handoff_url, "code").await,
                    Err(DepositFailure::SecretUnavailable)
                ),
                "missing local secret is its own named failure"
            );
            assert!(
                fx.deposit_requests().is_empty(),
                "fail closed: no wire traffic without a credential"
            );
        });
    }

    #[test]
    fn deposit_with_a_refused_bearer_is_one_named_err_and_never_retried() {
        tauri::async_runtime::block_on(async {
            let secret = test_deposit_secret();
            // Leg A: this machine presents the WRONG secret — the console
            // refuses once, and the client reports the refusal as a NAMED
            // failure without any retry loop.
            let fx = fixture::FixtureOperator::spawn(READY_BODY);
            fx.set_deposit_secret(&secret);
            let wrong = test_deposit_secret();
            assert!(
                matches!(
                    deposit_handoff_code(Some(&wrong), &fx.handoff_url, "code").await,
                    Err(DepositFailure::SecretRefused(403))
                ),
                "mismatched credential is its own named failure"
            );
            assert_eq!(
                fx.deposit_requests().len(),
                1,
                "exactly one attempt — never a retry loop"
            );
            // And the console never even saw the right secret on that wire.
            let rec = &fx.deposit_requests()[0];
            assert_ne!(
                rec.authorization.as_deref(),
                Some(format!("Bearer {secret}").as_str())
            );

            // Leg B: the console has NO secret configured — every presented
            // token is refused, same named failure, still one attempt.
            let fx2 = fixture::FixtureOperator::spawn(READY_BODY);
            assert!(
                matches!(
                    deposit_handoff_code(Some(&secret), &fx2.handoff_url, "code").await,
                    Err(DepositFailure::SecretRefused(403))
                ),
                "unconfigured console refuses every credential"
            );
            assert_eq!(fx2.deposit_requests().len(), 1, "one attempt, no retry");
        });
    }

    #[test]
    fn read_deposit_secret_trims_one_line_and_refuses_empty_or_missing() {
        // Temp dir under the OS temp root — NEVER the real console config
        // dir (tests must not depend on, read, or mutate the operator's
        // machine state).
        let dir = std::env::temp_dir().join(format!("lhc-opbridge-secret-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let file = dir.join(DEPOSIT_SECRET_FILE);
        let secret = test_deposit_secret();
        // Missing file → None (fail closed).
        assert_eq!(read_deposit_secret_in(&dir), None);
        // Empty file → None (never an empty bearer).
        std::fs::write(&file, "").expect("write");
        assert_eq!(read_deposit_secret_in(&dir), None);
        // Whitespace-only → None.
        std::fs::write(&file, "   \n\t\n").expect("write");
        assert_eq!(read_deposit_secret_in(&dir), None);
        // The console's exact on-disk shape: one line + trailing newline.
        std::fs::write(&file, format!("{secret}\n")).expect("write");
        assert_eq!(
            read_deposit_secret_in(&dir),
            Some(secret.clone()),
            "trailing newline is trimmed"
        );
        // Reader-side tolerance: surrounding whitespace also trims.
        std::fs::write(&file, format!("  {secret}  \n")).expect("write");
        assert_eq!(read_deposit_secret_in(&dir), Some(secret));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn console_config_dir_resolves_the_console_directory() {
        // The path MUST match the console's own resolution (same dirs
        // query, same app identity) — the two readers land on one file.
        if let Some(dir) = console_config_dir() {
            assert_eq!(
                dir.file_name().and_then(|n| n.to_str()),
                Some("lh-operator-console"),
                "config dir basename mirrors the console's identity: {dir:?}"
            );
        }
        // A None (no resolvable config dir on this platform) is tolerated:
        // the deposit reads it as "no secret" and fails closed.
    }
}
