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

/// Exact app marker the readiness body must carry (OP-WEB-1). Anything else
/// listening on that port is NOT the operator console.
const EXPECTED_APP: &str = "lh-operator-console";

/// Probe budget: the console answers in microseconds when healthy; a hung
/// listener must never hold a status poll longer than this (failure reads as
/// not detected, exactly like refusal).
const PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// The ONLY thing that survives a probe: two booleans. No raw body, no
/// error strings — failure and absence are indistinguishable by design.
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

/// The readiness contract, parsed STRICTLY: the four consumed fields are
/// required and type-checked (a missing or non-boolean field fails the probe
/// toward "not detected"), while unknown fields are ignored so the console
/// can grow the contract without breaking older daemons. `dry_run` exists in
/// the contract but is deliberately NOT consumed: readiness doesn't depend
/// on it, and the daemon never echoes it.
#[derive(Deserialize)]
struct ReadinessBody {
    app: String,
    bearer_configured: bool,
    account_id_configured: bool,
    db_ids_configured: bool,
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
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Shared probe state on `AppState`. The endpoint never moves off the const
/// in production; `set_probe_url` exists for tests only (fixture console on
/// an ephemeral loopback port).
pub(crate) struct BridgeState {
    current: Mutex<BridgeProbe>,
    /// In-flight guard: one probe per poll cycle; concurrent pollers serve
    /// the last completed result instead of stacking GETs.
    probing: AtomicBool,
    url: Mutex<String>,
}

impl BridgeState {
    pub(crate) fn new() -> Self {
        Self {
            current: Mutex::new(BridgeProbe::absent()),
            probing: AtomicBool::new(false),
            url: Mutex::new(READINESS_URL.to_string()),
        }
    }

    /// Last completed probe, ready to serve.
    pub(crate) fn snapshot(&self) -> BridgeProbe {
        *guard(&self.current)
    }

    /// Test-only: point the probe at a fixture console (ephemeral loopback
    /// port). Never compiled outside `#[cfg(test)]`.
    #[cfg(test)]
    pub(crate) fn set_probe_url(&self, url: &str) {
        *guard(&self.url) = url.to_string();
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
/// error surface on purpose (doctrine: silent degradation).
async fn probe_once(raw: &str) -> BridgeProbe {
    let url = match loopback_url(raw) {
        Some(u) => u,
        None => return BridgeProbe::absent(),
    };
    let client = match reqwest::Client::builder().timeout(PROBE_TIMEOUT).build() {
        Ok(c) => c,
        Err(_) => return BridgeProbe::absent(),
    };
    let resp = match client.get(url).send().await {
        Ok(r) => r,
        Err(_) => return BridgeProbe::absent(),
    };
    if !resp.status().is_success() {
        return BridgeProbe::absent();
    }
    let body = match resp.text().await {
        Ok(t) => t,
        Err(_) => return BridgeProbe::absent(),
    };
    match serde_json::from_str::<ReadinessBody>(&body) {
        Ok(parsed) => parsed.probe(),
        Err(_) => BridgeProbe::absent(),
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
    let probe = probe_once(&raw).await;
    *guard(&st.operator_bridge.current) = probe;
    st.operator_bridge.probing.store(false, Ordering::Relaxed);
}

#[cfg(test)]
pub(crate) mod fixture {
    //! A raw-socket stand-in for the operator console (FixtureServer
    //! doctrine: real HTTP on an ephemeral loopback port, Drop-shutdown).
    //! Lives here so CAW-BRIDGE-2's handoff route tests reuse the same
    //! pattern instead of growing a second stub.

    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicU16, Ordering as AtomicOrdering};
    use std::sync::{Arc, Mutex, PoisonError};

    pub(crate) struct FixtureOperator {
        /// `http://127.0.0.1:<ephemeral>` — origin for handoff-style paths.
        pub base: String,
        /// `base` + `/readiness` — the OP-WEB-1 probe target.
        pub readiness_url: String,
        readiness_body: Arc<Mutex<String>>,
        readiness_status: Arc<AtomicU16>,
        /// Dropping the struct closes the port; the accept loop sees the
        /// closed listener and exits (no orphan thread).
        _listener: TcpListener,
    }

    impl FixtureOperator {
        /// Spawn a console stand-in answering `GET /readiness` with `body`.
        pub(crate) fn spawn(body: &str) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("fixture bind");
            let base = format!("http://{}", listener.local_addr().expect("fixture addr"));
            let readiness_url = format!("{base}/readiness");
            let readiness_body = Arc::new(Mutex::new(body.to_string()));
            let readiness_status = Arc::new(AtomicU16::new(200));
            let inner_body = Arc::clone(&readiness_body);
            let inner_status = Arc::clone(&readiness_status);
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
                // Drain the rest of the request head (Connection: close
                // bounds it; no body handling — the contract is GET-only).
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) if line == "\r\n" || line == "\n" => break,
                        Ok(_) => {}
                    }
                }
                let serves = request_line.starts_with("GET /readiness");
                let status = if serves {
                    inner_status.load(AtomicOrdering::Relaxed)
                } else {
                    404
                };
                let payload = if serves {
                    inner_body
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone()
                } else {
                    "{}".to_string()
                };
                let reason = if status == 200 { "OK" } else { "Unavailable" };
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
                readiness_body,
                readiness_status,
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
    fn probe_ready_console() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            assert_eq!(
                probe_once(&fx.readiness_url).await,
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
                probe_once(&fx.readiness_url).await,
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
            assert_eq!(probe_once(&fx.readiness_url).await, BridgeProbe::absent());
        });
    }

    #[test]
    fn probe_malformed_and_incomplete_bodies_are_absent() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn("this is not json{");
            assert_eq!(probe_once(&fx.readiness_url).await, BridgeProbe::absent());
            // Contract-shaped JSON missing a required boolean: strict parse.
            fx.set_readiness(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true}"#,
            );
            assert_eq!(probe_once(&fx.readiness_url).await, BridgeProbe::absent());
        });
    }

    #[test]
    fn probe_non_2xx_is_absent() {
        tauri::async_runtime::block_on(async {
            let fx = fixture::FixtureOperator::spawn(
                r#"{"app":"lh-operator-console","bearer_configured":true,"account_id_configured":true,"db_ids_configured":true,"dry_run":false}"#,
            );
            fx.set_status(503);
            assert_eq!(probe_once(&fx.readiness_url).await, BridgeProbe::absent());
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
            assert_eq!(probe_once(&fx.base).await, BridgeProbe::absent());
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
                probe_once(&base).await,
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
                probe_once(&base).await,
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
}
