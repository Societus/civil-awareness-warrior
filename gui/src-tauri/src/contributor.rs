//! GUI ↔ protocol wiring: settings, run-loop lifecycle, status snapshots.
//!
//! Lifecycle model (the lib has no "pause" primitive — RunOptions only has
//! the shutdown watch channel, so pause == graceful stop):
//!
//! - `begin_run` builds a `Config` + `RunOptions` from settings and spawns
//!   `Runner::run` on Tauri's tokio runtime, holding the `watch::Sender`
//!   in `ActiveRun`. `start_contributor` / `resume_contributor` are thin
//!   command wrappers over it.
//! - `pause_user` / the schedule watcher fire that watch channel. The runner
//!   bridges it to its internal shutdown signal: slots stop leasing,
//!   in-flight chunks run to completion and report, and `run()` returns.
//!   Caveat verified against the lib (src/runner.rs): an in-flight lease's
//!   heartbeat task *breaks* the moment the shutdown signal fires — the
//!   chunk keeps executing and its result still submits, but if execution
//!   outlives the lease's remaining validity the lease lapses and the chunk
//!   requeues for another volunteer (no data loss). A true soft-pause
//!   (keep heartbeating in-flight leases until they settle) needs a lib
//!   primitive and is tracked as a follow-up; this card must not modify the
//!   client lib.
//! - Resume (or the primary button after pause/error) constructs a fresh
//!   `Runner`; the client identity persists in the per-coordinator-host
//!   credentials file (`credentials-<host>.json`, RT2 F3a), so a
//!   resume reuses the registered warrior instead of re-registering
//!   (proven by the fake-coordinator lifecycle test).
//!
//! Schedule: when a run window is enabled, a 15 s watcher politely stops
//! the loop outside the window and auto-resumes it when the window opens
//! again — auto-resume only for schedule-initiated stops; a user-initiated
//! Pause stays paused.
//!
//! Generic chunk capability (slice 2): registration keeps advertising the
//! sdk's fixed six-type `ALL_CHUNK_TYPES` — the tracker vocabulary never
//! sees `generic` from us unless it already knows the type. The settings
//! `capabilities.generic` flag (default OFF, operator opt-in) only widens
//! the LEASE-POLL capability list (`capabilities_vec` →
//! `RunOptions::capabilities`), i.e. what this client accepts when a
//! generic-aware tracker offers one. Prompt templates resolve against the
//! live update-content dir (update::store pointer), passed through
//! `RunOptions::content_dir` into every `ExecContext`; `None` when no
//! content pointer exists yet.
//!
//! Lease targets: `StatsHandle` exposes `{chunk_type, chunk_id}` per slot
//! but not the contract's `target_key` (the lib cannot be modified from
//! here), so a 2 s enrichment task resolves chunk_id → target_key through
//! the public `GET /v1/chunk/:id/contract` endpoint and caches it. When a
//! lookup fails the UI degrades to the chunk id.
//!
//! Local Model lane (t_3067589d): `ensure_llm_ready` runs on every Start/
//! Resume/Register. Auto mode ensures the verified model file + a healthy
//! llama-server sidecar (spawning it if needed, with a hard health budget);
//! Custom mode probes the volunteer's endpoint. The SDK `Config.llm` is set
//! ONLY when enabled AND healthy — so the register call declares the llm
//! capability exactly when the classify lane can actually execute, and
//! `llm: None` (mode None) keeps the app byte-identical to its pre-change
//! behavior. Pause/quit stop the sidecar (SIGTERM→SIGKILL, always reaped);
//! a safety monitor relaunches a crashed sidecar while the loop runs (with
//! a respawn budget) and kills any child left behind when the loop isn't.
//!
//! `AppState` lives behind an `Arc` so the lifecycle logic can be exercised
//! in tests with `app: None` (no Tauri runtime, no tray) against a
//! fake-coordinator test harness — the exact `begin_run`/`pause_user` code
//! paths the tray menu handlers invoke.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::{Local, Timelike};
use lh_contributor_client::api::{ApiClient, Credentials, LlmCapability, LlmEndpointKind};
use lh_contributor_client::config::{
    credentials_file_for, load_credentials_for, save_credentials, Config, LlmConfig, StagingConfig,
};
use lh_contributor_client::stats::SlotActivity;
use lh_contributor_client::{
    register_request, register_request_with_llm, RunOptions, Runner, StatsHandle,
};
use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::{AppHandle, Manager};
use tokio::sync::watch;

use crate::operator_bridge::{self, BridgeProbe};
use crate::settings::{self, FieldError, GuiSettings, LlmMode};
use crate::sidecar::{self, LaneState, LaneStatus, DEFAULT_MODEL};
use crate::update::NoticeOut;
use crate::web_auth;

pub const TRAY_ID: &str = "lh-contributor-tray";

const HEALTH_POLL_SECS: u64 = 20;
const ENRICH_POLL_SECS: u64 = 2;
const RUNTIME_TICK_SECS: u64 = 1;
/// How often the schedule watcher checks the run window. Coarse on purpose
/// — a run-window pause is a politeness gesture, not a hard cutoff.
const SCHEDULE_POLL_SECS: u64 = 15;
/// Security-gate enforcement cadence — stop a live loop when a security
/// update goes pending, resume it once the notice resolves.
const SECURITY_TICK_SECS: u64 = 15;
/// Wake/login notification watcher cadence and the smallest wall-vs-
/// monotonic gap that counts as a wake.
const WAKE_TICK_SECS: u64 = 30;
const WAKE_GAP_SECS: u64 = 60;
/// Persist the cross-session runtime total every N 1 s ticks; pauses, run
/// endings and quit flush eagerly, so a crash loses at most this much.
const RUNTIME_PERSIST_TICKS: u64 = 30;
/// Runner uptime is monotonic, so a 1 s tick can only advance 0–1 s (plus
/// rounding). Anything larger means the snapshot came from a different
/// (newer) Runner than the one `prev` tracked — reject, don't retro-add.
const RUNTIME_MAX_TICK_SECS: u64 = 5;
const COMMUNITY_TTL_MS: i64 = 60_000;
const COMMUNITY_RETRY_MS: i64 = 15_000;
/// Contract lookups attempted per chunk_id before giving up (UI falls back
/// to the chunk id itself).
const LEASE_LOOKUP_MAX_ATTEMPTS: u8 = 3;
/// Ceiling on lease_attempts so a tracker that keeps supplying failing
/// chunk_ids cannot grow this map without bound (cand_9737add). When full we
/// evict the longest-retained entries first; attempt counters are only a
/// backoff hint, so dropping a stale entry loses nothing.
const LEASE_ATTEMPTS_MAX_ENTRIES: usize = 256;
/// Why the current pause exists (UiStatus.pause_reason). 0 = not paused.
pub const PAUSE_USER: u8 = 1;
pub const PAUSE_SCHEDULE: u8 = 2;
/// Stopped by the security-update gate — a pending security update (loud
/// notice or staged `security` app build) refuses the loop until the
/// update is installed. Distinct from user/schedule: the schedule
/// watcher's auto-resume must never clear it, and the security tick
/// resumes it once the notice resolves.
pub const PAUSE_SECURITY_UPDATE: u8 = 3;
/// Local-model chat/completions timeout (SDK default; the classify lane is
/// generous with CPU inference on purpose).
const LLM_TIMEOUT_SECS: u64 = 240;
/// Health budget when Start must bring the sidecar up itself (cold llama.cpp
/// model load on a weak CPU can legitimately take a while).
const SIDECAR_START_HEALTH_SECS: u64 = 120;
/// Health budget for safety-monitor respawns (tighter: the loop is already
/// running and classify leases deserve a prompt return).
const SIDECAR_MONITOR_HEALTH_SECS: u64 = 45;
/// Safety-monitor tick.
const SIDECAR_POLL_SECS: u64 = 10;
/// Max consecutive safety respawns before giving up and surfacing the error
/// (crash-looping llama-server must not burn a machine forever).
const SIDECAR_MAX_RESPAWN: u8 = 3;
/// How often the auto-restore tick checks for a dead loop (suspend/crash
/// self-heal). Tight enough that a machine coming back from suspend is
/// re-running within seconds, loose enough to be free.
const AUTO_RESTORE_POLL_SECS: u64 = 5;
/// Delay before each consecutive auto-restore attempt; the list length is the
/// attempt budget. The last failure parks the loop (~12.5 min of failures), so
/// a begin_run that cannot succeed does not retry forever.
const AUTO_RESTORE_BACKOFF_SECS: [u64; 4] = [AUTO_RESTORE_POLL_SECS, 30, 120, 600];
/// Restore ticks a run must stay Running before it counts as healthy and
/// clears the failure count (3 minutes). A run enters Running before any
/// network I/O, and against a silent coordinator the register and health
/// calls each take up to the 60 s HTTP timeout to fail.
const AUTO_RESTORE_HEALTHY_TICKS: u8 = (180 / AUTO_RESTORE_POLL_SECS) as u8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Starting,
    Running,
    Stopping,
    Paused,
    Error,
}

impl Phase {
    fn as_str(self) -> &'static str {
        match self {
            Phase::Idle => "idle",
            Phase::Starting => "starting",
            Phase::Running => "running",
            Phase::Stopping => "stopping",
            Phase::Paused => "paused",
            Phase::Error => "error",
        }
    }
}

/// Shared wall-clock ms for the tray click-gate (tray_status) and the runtime bookkeeping.
pub(crate) fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn guard<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A spawned `Runner::run` task plus its control channel. `finished` flips
/// when the future resolves; stats stay readable for the UI afterwards.
struct ActiveRun {
    stats: StatsHandle,
    stop_tx: watch::Sender<bool>,
    stop_requested: bool,
    finished: bool,
    /// Uptime frozen at run() completion. The lib's snapshot().uptime is
    /// computed from an Instant and keeps advancing on a finished Runner;
    /// without this, a paused session's "session uptime" would tick forever.
    final_uptime_secs: u64,
}

// Local Model lane bookkeeping lives in `sidecar::LaneState` (imported).
pub struct AppState {
    data_dir: PathBuf,
    settings: Mutex<GuiSettings>,
    phase: Mutex<Phase>,
    last_error: Mutex<Option<String>>,
    /// 0 = never checked, 1 = healthy, 2 = unreachable.
    coordinator_ok: AtomicU8,
    last_health_ok_ms: AtomicI64,
    active: Mutex<Option<ActiveRun>>,
    /// chunk_id → target_key, filled by the enrichment task.
    lease_targets: Mutex<HashMap<String, String>>,
    lease_attempts: Mutex<HashMap<String, u8>>,
    /// Cross-session runtime total (persisted to runtime.json).
    /// `runtime_total` holds settled tick seconds; the live tail since the
    /// last tick is added in get_status from `runtime_prev_uptime`.
    runtime_total: AtomicU64,
    runtime_prev_uptime: AtomicU64,
    runtime_persist_ticks: AtomicU64,
    /// 60 s-cached copy of the tracker's /public/stats.json (None until the
    /// first successful fetch; failures serve stale).
    community: Mutex<Option<CommunityStats>>,
    community_next_attempt_ms: AtomicI64,
    community_fetching: AtomicBool,
    /// Local Model lane bookkeeping (Settings model-status row + the `llm`
    /// field of the status poll).
    lane: Mutex<LaneState>,
    /// OUR llama-server child (Auto mode). Always stopped+reaped when the
    /// run loop stops — no orphaned processes (the point of this card).
    sidecar: Mutex<Option<Child>>,
    /// A bundled-model download is in flight (swap-guarded).
    download_active: AtomicBool,
    /// Consecutive safety-monitor respawns since the last healthy state.
    respawn_attempts: AtomicU8,
    /// Tray handle access for the Pause⇄Resume label flip. `None` in tests
    /// (no tray exists there — the lifecycle code paths run unchanged).
    app: Option<AppHandle>,
    /// PAUSE_USER / PAUSE_SCHEDULE / 0.
    pause_reason: AtomicU8,
    /// Operator-bridge probe state (CAW-BRIDGE-1). `pub(crate)`: the probe
    /// module refreshes it from the async poll surfaces; `status_payload`
    /// serves the last completed result to BOTH the webview invoke and the
    /// web dashboard.
    pub(crate) operator_bridge: operator_bridge::BridgeState,
    /// Mirrors the persisted `runtime.json` flag: the loop is SUPPOSED to
    /// run. Set true on every successful begin_run, false ONLY by an
    /// explicit user pause — never by schedule stops, errors or any other
    /// loop exit. The auto-restore tick reads it to self-heal a loop task
    /// killed by a suspend/crash.
    loop_wanted_running: AtomicBool,
    /// Consecutive failed auto-restore attempts; reset by a healthy run
    /// period or a fresh Start/Resume. Once AUTO_RESTORE_BACKOFF_SECS is
    /// used up the tick stops retrying (last_error carries the reason).
    auto_restore_attempts: AtomicU8,
    /// Restore ticks spent waiting for the next attempt's backoff delay.
    auto_restore_waited_ticks: AtomicU8,
    /// Restore ticks the current run has been seen Running.
    auto_restore_running_ticks: AtomicU8,
    /// Last security-pending state the tray tooltip was synced to (change
    /// tracking so the tooltip is only written on transitions).
    tray_security_pending: AtomicBool,
}

impl AppState {
    pub fn new(data_dir: PathBuf, settings: GuiSettings, app: Option<AppHandle>) -> AppState {
        let runtime = settings::load_runtime(&data_dir);
        AppState {
            data_dir,
            settings: Mutex::new(settings),
            phase: Mutex::new(Phase::Idle),
            last_error: Mutex::new(None),
            coordinator_ok: AtomicU8::new(0),
            last_health_ok_ms: AtomicI64::new(0),
            active: Mutex::new(None),
            lease_targets: Mutex::new(HashMap::new()),
            lease_attempts: Mutex::new(HashMap::new()),
            runtime_total: AtomicU64::new(runtime.total_runtime_secs),
            runtime_prev_uptime: AtomicU64::new(0),
            runtime_persist_ticks: AtomicU64::new(0),
            community: Mutex::new(None),
            community_next_attempt_ms: AtomicI64::new(0),
            community_fetching: AtomicBool::new(false),
            lane: Mutex::new(LaneState::default()),
            sidecar: Mutex::new(None),
            download_active: AtomicBool::new(false),
            respawn_attempts: AtomicU8::new(0),
            app,
            pause_reason: AtomicU8::new(0),
            operator_bridge: operator_bridge::BridgeState::new(),
            loop_wanted_running: AtomicBool::new(runtime.loop_wanted_running),
            auto_restore_attempts: AtomicU8::new(0),
            auto_restore_waited_ticks: AtomicU8::new(0),
            auto_restore_running_ticks: AtomicU8::new(0),
            tray_security_pending: AtomicBool::new(false),
        }
    }

    /// Persist the loop-intent flag (and the runtime total) to runtime.json
    /// — one writer shape shared with flush_runtime so the two never drift.
    fn set_loop_wanted_running(&self, v: bool) {
        self.loop_wanted_running.store(v, Ordering::Relaxed);
        self.flush_runtime();
    }

    /// Give auto-restore its full attempt budget again.
    fn reset_restore_ladder(&self) {
        self.auto_restore_attempts.store(0, Ordering::Relaxed);
        self.auto_restore_waited_ticks.store(0, Ordering::Relaxed);
    }

    /// Write runtime.json from the live atomics. Pauses, run endings and
    /// quit flush eagerly; the 1 s tick flushes periodically, so a crash
    /// loses at most the tick granularity of runtime and never the intent
    /// flag (intent changes always flush inline).
    fn flush_runtime(&self) {
        self.runtime_persist_ticks.store(0, Ordering::Relaxed);
        let state = settings::RuntimeState {
            total_runtime_secs: self.runtime_total.load(Ordering::Relaxed),
            loop_wanted_running: self.loop_wanted_running.load(Ordering::Relaxed),
        };
        if let Err(e) = settings::write_runtime(&self.data_dir, &state) {
            eprintln!("runtime.json: {e}");
        }
    }

    /// Current phase. `pub(crate)`: the web dashboard module reads it for
    /// its wire-capture test (production reads go through status_payload).
    pub(crate) fn phase(&self) -> Phase {
        *guard(&self.phase)
    }

    /// Current pause reason (0 / PAUSE_USER / PAUSE_SCHEDULE). Test-only:
    /// the web dashboard's wire-capture test asserts the HTTP pause records
    /// the USER reason — the tray's wire. Production reads go through
    /// status_payload's pause_reason mapping.
    #[cfg(test)]
    pub(crate) fn pause_reason_value(&self) -> u8 {
        self.pause_reason.load(Ordering::Relaxed)
    }

    fn set_phase(&self, p: Phase) {
        *guard(&self.phase) = p;
    }

    /// The app data dir (settings.json / token file home). Shared with the
    /// web dashboard module (WD-1) which writes `web_dashboard_token` here.
    pub(crate) fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Read-only settings copy. `pub(crate)`: the web dashboard module
    /// (WD-1) reads the dashboard config through this at launch.
    pub(crate) fn settings_snapshot(&self) -> GuiSettings {
        guard(&self.settings).clone()
    }

    /// Credentials file bound to the CURRENTLY configured coordinator
    /// (RT2 F3a): the auth token only ever lives next to the host that
    /// minted it, so a coordinator URL change lands on a fresh file and
    /// the next Start/Register re-registers instead of replaying the old
    /// tracker's token.
    fn creds_path(&self) -> PathBuf {
        let url = self.settings_snapshot().coordinator_url;
        credentials_file_for(&self.data_dir, &url)
    }

    /// Pre-per-host single credentials file (v0.1.x). Adopted read-only for
    /// the historical default URL (the SDK's load rule); Unregister is the
    /// only path that deletes it.
    fn legacy_creds_path(&self) -> PathBuf {
        self.data_dir.join("credentials.json")
    }

    fn credentials(&self) -> Option<Credentials> {
        let url = self.settings_snapshot().coordinator_url;
        load_credentials_for(&self.data_dir, &url).ok().flatten()
    }

    fn api_client(&self) -> Result<ApiClient, String> {
        let url = self.settings_snapshot().coordinator_url;
        ApiClient::new(&url, Duration::from_secs(10))
            .map_err(|e| format!("bad coordinator URL: {e}"))
    }

    /// The run-loop-facing capability set: only the enabled chunk types,
    /// in canonical order. Goes straight into `RunOptions::capabilities`
    /// and therefore into every lease poll body.
    fn capabilities_vec(&self) -> Vec<lh_contributor_client::api::ChunkType> {
        self.settings_snapshot().capabilities.enabled_list()
    }

    /// Local wall-clock membership in the run window.
    fn in_window_now(&self) -> bool {
        let s = self.settings_snapshot();
        if !s.schedule.enabled {
            return true;
        }
        let now = Local::now();
        settings::in_window_minutes(now.hour() * 60 + now.minute(), &s.schedule)
    }

    /// Live Runner slot count (None when no unfinished run exists) —
    /// `StatsHandle::new(cfg.concurrency)` means this mirrors the settings.
    /// The shipped watcher decides stop/resume via phase+pause_reason; this
    /// accessor exists for the lifecycle test that asserts the lib actually
    /// runs with the configured concurrency.
    #[allow(dead_code)]
    fn slot_count(&self) -> Option<usize> {
        let active = guard(&self.active);
        active
            .as_ref()
            .filter(|r| !r.finished)
            .map(|r| r.stats.snapshot().slots.len())
    }

    /// Revoke the warrior identity locally. The coordinator has no revoke
    /// endpoint (verified against lh-tracker's routes: register/lease/
    /// heartbeat/result/fail/contract only), so "best-effort server-side"
    /// is what stopping actually achieves: without credentials the client
    /// cannot lease, act on, or heartbeat anything; open leases lapse and
    /// requeue for other volunteers.
    fn unregister_identity(&self) -> Result<String, String> {
        if matches!(
            self.phase(),
            Phase::Running | Phase::Starting | Phase::Stopping
        ) {
            return Err("pause the contributor loop before unregistering".to_string());
        }
        // Remove the per-host file for the current coordinator AND the
        // legacy single file (RT2 F3a migration keeps legacy data until
        // this exact call; Unregister remains the only deleter).
        let mut removed = Vec::new();
        for path in [self.creds_path(), self.legacy_creds_path()] {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("could not remove {}: {e}", path.display()))?;
                removed.push(path.display().to_string());
            }
        }
        if removed.is_empty() {
            return Ok(
                "no local credentials file to remove — this client was never registered here"
                    .to_string(),
            );
        }
        Ok(format!(
            "identity removed locally (deleted {}) — the coordinator has no revoke endpoint, so this client simply stops acting: any open leases lapse and requeue for other volunteers.",
            removed.join(" and ")
        ))
    }

    /// User-initiated pause (tray Pause / dashboard button).
    pub fn pause_user(&self) -> Result<(), String> {
        // Intent first, regardless of stop outcome: the human said stop.
        // The auto-restore tick honors exactly this — a schedule pause
        // (PAUSE_SCHEDULE) or an error keeps the flag true and self-heals;
        // a user pause stays honored even across app restarts.
        self.set_loop_wanted_running(false);
        self.stop_loop(PAUSE_USER)
    }

    fn stop_loop(&self, reason: u8) -> Result<(), String> {
        match self.phase() {
            Phase::Running => {
                if let Some(run) = guard(&self.active).as_mut() {
                    run.stop_requested = true;
                    let _ = run.stop_tx.send(true);
                }
                self.set_phase(Phase::Stopping);
                self.pause_reason.store(reason, Ordering::Relaxed);
                self.set_pause_label();
                flush_runtime(self);
                Ok(())
            }
            Phase::Stopping => {
                Err("already stopping — waiting for in-flight leases to settle".to_string())
            }
            _ => Err("contributor loop is not running".to_string()),
        }
    }

    /// Rebuild the tray menu so Pause⇄Resume matches the live phase.
    /// TrayIcon has no menu getter in this tauri version (only set_menu),
    /// so the flip rebuilds the whole menu via `build_tray_menu` — the ONE
    /// builder for the tray menu (main.rs's initial build uses it too), so
    /// items can never drift between builds. A no-op when `app` is None.
    fn set_pause_label(&self) {
        let Some(app) = self.app.as_ref() else {
            return;
        };
        refresh_tray_menu(app);
    }

    // -----------------------------------------------------------------------
    // Local Model lane (t_3067589d)
    // -----------------------------------------------------------------------

    fn lane_status(&self) -> LaneStatus {
        guard(&self.lane).status
    }

    /// Set lane status + detail line. Progress is only meaningful while
    /// downloading and gets cleared otherwise.
    fn set_lane(&self, status: LaneStatus, detail: Option<String>) {
        let mut lane = guard(&self.lane);
        lane.status = status;
        lane.detail = detail;
        if status != LaneStatus::Downloading {
            lane.progress = None;
        }
    }

    /// Is OUR tracked sidecar child alive? A dead child is reaped right here.
    /// A volunteer's own llama-server is never tracked at all — the app
    /// must not kill what it didn't start.
    fn sidecar_child_alive(&self) -> bool {
        let mut slot = guard(&self.sidecar);
        match slot.as_mut() {
            Some(child) => match child.try_wait() {
                Ok(None) => true,
                _ => {
                    slot.take(); // reaped
                    false
                }
            },
            None => false,
        }
    }

    /// The ModelSpec the persisted settings steer in Auto mode. Unknown or
    /// empty ids are canonicalized to the pinned default on every load/save
    /// (settings::normalize_local_model), so the unwrap_or here is
    /// belt-and-braces; it never steers toward an unpinned model.
    fn active_model(&self) -> &'static sidecar::ModelSpec {
        sidecar::model_for_id(&self.settings_snapshot().local_model.model_id)
            .unwrap_or(&DEFAULT_MODEL)
    }

    /// Stop (SIGTERM→SIGKILL, always reaped) our sidecar child if any, then
    /// re-derive the lane: model on disk → `model_ready` (it comes back with
    /// the next loop start), otherwise honest off/missing state.
    fn stop_sidecar(&self) {
        if let Some(child) = guard(&self.sidecar).take() {
            sidecar::stop_child(child);
        }
        let auto = self.settings_snapshot().local_model.mode == LlmMode::Auto;
        let model_ready = sidecar::model_is_ready(&self.data_dir, self.active_model());
        let mut lane = guard(&self.lane);
        lane.pid = None;
        lane.spawned_by_us = false;
        lane.status = if auto {
            if model_ready {
                LaneStatus::ModelReady
            } else {
                LaneStatus::ModelMissing
            }
        } else {
            LaneStatus::Off
        };
        lane.progress = None;
    }

    /// The gate Start/Resume/Register all pass through. Returns:
    /// `Ok(None)` — mode None (the byte-identical disabled path);
    /// `Ok(Some(config))` — enabled AND healthy, safe for `Config.llm` +
    /// capability declaration; `Err` — enabled but not healthy, carrying the
    /// human-readable refusal (lane bookkeeping already shows why).
    async fn ensure_llm_ready(&self, health_budget: Duration) -> Result<Option<LlmConfig>, String> {
        let lm = self.settings_snapshot().local_model.clone();
        match lm.mode {
            LlmMode::None => {
                // Byte-identical disabled path: no probe, no spawn, no
                // declaration. Lane bookkeeping is reset and a child left by
                // a mode switch is never kept behind.
                if self.sidecar_child_alive() {
                    self.stop_sidecar();
                }
                let mut lane = guard(&self.lane);
                lane.status = LaneStatus::Off;
                lane.detail = None;
                lane.progress = None;
                lane.pid = None;
                lane.spawned_by_us = false;
                Ok(None)
            }
            LlmMode::Custom => {
                let base = sidecar::resolved_endpoint(&lm);
                let stored_key = crate::settings::read_llm_key(&self.data_dir);
                match sidecar::probe_endpoint(&base, stored_key.as_deref()).await {
                    Ok(()) => {
                        self.set_lane(LaneStatus::Ready, None);
                        Ok(self.build_llm_config())
                    }
                    Err(e) => {
                        self.set_lane(LaneStatus::Unhealthy, Some(e.clone()));
                        Err(format!("the custom endpoint {base} did not answer (GET /health, then /v1/models): {e}"))
                    }
                }
            }
            LlmMode::Auto => {
                let spec = self.active_model();
                // 1. Model on disk, verified by a finished download state?
                if !sidecar::model_is_ready(&self.data_dir, spec) {
                    if self.download_active.load(Ordering::Relaxed) {
                        let prog = {
                            let lane = guard(&self.lane);
                            lane.progress
                        };
                        let suffix = prog
                            .map(|(d, t)| {
                                if t > 0 {
                                    format!(" ({d} / {t} bytes)")
                                } else {
                                    String::new()
                                }
                            })
                            .unwrap_or_default();
                        return Err(format!(
                            "the bundled model is still downloading{suffix} — Start again once the model row under Settings ▸ Local Model shows Ready"
                        ));
                    }
                    self.set_lane(LaneStatus::ModelMissing, None);
                    return Err(format!(
                        "the bundled model is not downloaded yet — it normally starts automatically when Auto-configure is saved; press Download model under Settings ▸ Local Model, then Start (bundled choice: {})",
                        sidecar::model_caption(spec)
                    ));
                }
                // 2. Already healthy with our live child? Fast path.
                if self.lane_status() == LaneStatus::Ready && self.sidecar_child_alive() {
                    return Ok(self.build_llm_config());
                }
                // 3. An already-running local server answering the endpoint
                //    (Auto mode's endpoint override doubles as "I run my
                //    own llama-server on this port") — adopt it; the app
                //    never claims ownership of a server it didn't start.
                let base = sidecar::resolved_endpoint(&lm);
                if sidecar::probe_endpoint(&base, None).await.is_ok() {
                    let mut lane = guard(&self.lane);
                    lane.status = LaneStatus::Ready;
                    lane.detail = None;
                    lane.progress = None;
                    lane.pid = None;
                    lane.spawned_by_us = false;
                    return Ok(self.build_llm_config());
                }
                // 4. Binary resolvable? Resolution order: user override >
                // verified app download > PATH. Auto-configure never makes
                // the volunteer install llama.cpp by hand: when nothing
                // resolves, the app self-acquires the pinned llama.cpp
                // release for this box (sha256-verified before use,
                // `--version`-self-checked in staging before anything is
                // installed under bin/).
                let override_set = !lm.llama_server_bin.trim().is_empty();
                let mut bin = sidecar::resolve_binary(&lm.llama_server_bin, &self.data_dir);
                if bin.is_none() && override_set {
                    // A deliberately set override is honored strictly — a
                    // broken override is an error, never a silent fallthrough
                    // to an app-managed binary the user opted out of.
                    let msg = format!(
                        "llama-server override {:#?} is not a file — fix the path under Settings ▸ Local Model ▸ Advanced, or clear it and Auto-configure will fetch the pinned llama.cpp release for you",
                        lm.llama_server_bin.trim()
                    );
                    self.set_lane(LaneStatus::BinaryMissing, Some(msg.clone()));
                    return Err(msg);
                }
                if bin.is_none() {
                    let resolved = match sidecar::select_pin_spec(self.auto_backend()) {
                        Ok(spec) => sidecar::ResolvedBinary::from_pin(spec),
                        Err(e) => {
                            self.set_lane(LaneStatus::BinaryMissing, Some(e.clone()));
                            return Err(e);
                        }
                    };
                    self.set_lane(
                        LaneStatus::BinaryDownloading,
                        Some(format!(
                            "fetching llama.cpp {} for this machine ({} · {} MB) — verified against its pinned sha256 and self-checked before install",
                            resolved.tag, resolved.asset, resolved.bytes_hint / 1_000_000
                        )),
                    );
                    match sidecar::download_binary(&self.data_dir, &resolved, |p| {
                        let mut lane = guard(&self.lane);
                        lane.progress = Some((p.done, p.total));
                    })
                    .await
                    {
                        Ok(version) => {
                            let mut lane = guard(&self.lane);
                            lane.progress = None;
                            lane.binary_version = Some(version.clone());
                            lane.binary_backend = Some(resolved.backend);
                            lane.binary_tag = Some(resolved.tag.clone());
                            eprintln!(
                                "acquired llama-server {} ({}): {version}",
                                resolved.tag, resolved.backend
                            );
                            bin = sidecar::resolve_binary(&lm.llama_server_bin, &self.data_dir);
                        }
                        Err(e) => {
                            let mut lane = guard(&self.lane);
                            lane.progress = None;
                            lane.detail = Some(e.clone());
                            drop(lane);
                            self.set_lane(LaneStatus::BinaryMissing, Some(e.clone()));
                            return Err(e);
                        }
                    }
                    if bin.is_none() {
                        let msg = "the download verified and installed, but the binary no longer resolves — check Settings ▸ Local Model ▸ Advanced override".to_string();
                        self.set_lane(LaneStatus::BinaryMissing, Some(msg.clone()));
                        return Err(msg);
                    }
                }
                // Capture the version of whatever we will actually run
                // (override/PATH binaries included) so Settings can show it.
                if guard(&self.lane).binary_version.is_none() {
                    if let Some(v) = bin.as_ref().and_then(|p| sidecar::capture_version(p)) {
                        guard(&self.lane).binary_version = Some(v);
                    }
                }
                // 5. Spawn ours with the cap flags; health budget is hard.
                let stale = guard(&self.sidecar).take();
                if let Some(child) = stale {
                    sidecar::stop_child(child);
                }
                let child = match sidecar::spawn_sidecar(&lm, &self.data_dir, spec) {
                    Ok(c) => c,
                    Err(e) => {
                        self.set_lane(LaneStatus::Unhealthy, Some(e.clone()));
                        return Err(e);
                    }
                };
                let pid = child.id();
                *guard(&self.sidecar) = Some(child);
                {
                    let mut lane = guard(&self.lane);
                    lane.status = LaneStatus::Starting;
                    lane.detail = None;
                    lane.progress = None;
                    lane.pid = Some(pid);
                    lane.spawned_by_us = true;
                }
                match sidecar::wait_healthy(&base, health_budget).await {
                    Ok(()) => {
                        self.respawn_attempts.store(0, Ordering::Relaxed);
                        let mut lane = guard(&self.lane);
                        lane.status = LaneStatus::Ready;
                        lane.detail = None;
                        Ok(self.build_llm_config())
                    }
                    Err(e) => {
                        let child = guard(&self.sidecar).take();
                        if let Some(child) = child {
                            sidecar::stop_child(child);
                        }
                        let tail = sidecar::log_tail(&self.data_dir, 8);
                        let detail = format!(
                            "the local model sidecar did not answer {} within {} s: {}{}",
                            base,
                            health_budget.as_secs(),
                            e,
                            if tail.is_empty() {
                                String::new()
                            } else {
                                format!(" — last llama-server.log lines:\n{tail}")
                            }
                        );
                        self.set_lane(LaneStatus::Unhealthy, Some(detail.clone()));
                        Err(detail)
                    }
                }
            }
        }
    }

    /// Matrix backend pick from the hardware advisor's knowledge: the
    /// Vulkan build only for a measured dedicated GPU; CPU otherwise. An
    /// inconclusive probe never buys a confident Vulkan pick.
    fn auto_backend(&self) -> sidecar::BinBackend {
        use crate::hardware::SystemProbe;
        match crate::hardware::RealSystemProbe.probe().gpu {
            crate::hardware::GpuReading::Detected { .. } => sidecar::BinBackend::Vulkan,
            _ => sidecar::BinBackend::Cpu,
        }
    }

    /// The SDK `Config.llm` shape from persisted settings + live lane facts
    /// (`ensure_llm_ready` decides WHEN it is used; health gates it).
    fn build_llm_config(&self) -> Option<LlmConfig> {
        let lm = self.settings_snapshot().local_model.clone();
        let auto_spec = sidecar::model_for_id(&lm.model_id).unwrap_or(&DEFAULT_MODEL);
        match lm.mode {
            LlmMode::None => None,
            LlmMode::Auto => Some(LlmConfig {
                base_url: sidecar::resolved_endpoint(&lm),
                api_key: None,
                model: auto_spec.id.to_string(),
                timeout_secs: LLM_TIMEOUT_SECS,
                capability: LlmCapability {
                    model_family: auto_spec.family.to_string(),
                    quant: Some(auto_spec.quant.to_string()),
                    ctx_tokens: lm.ctx_tokens,
                    // Honest declaration: `local-sidecar` only for a sidecar
                    // WE started; a healthy server the volunteer runs
                    // themselves is declared `custom-local`.
                    endpoint_kind: if guard(&self.lane).spawned_by_us {
                        LlmEndpointKind::LocalSidecar
                    } else {
                        LlmEndpointKind::CustomLocal
                    },
                },
            }),
            LlmMode::Custom => {
                let base = sidecar::resolved_endpoint(&lm);
                let name = lm.model_name.trim().to_string();
                Some(LlmConfig {
                    base_url: base.clone(),
                    api_key: settings::read_llm_key(&self.data_dir),
                    model: if name.is_empty() {
                        "unknown".to_string()
                    } else {
                        name.clone()
                    },
                    timeout_secs: LLM_TIMEOUT_SECS,
                    capability: LlmCapability {
                        model_family: if name.is_empty() {
                            "unknown".to_string()
                        } else {
                            name
                        },
                        quant: None,
                        ctx_tokens: lm.ctx_tokens,
                        endpoint_kind: sidecar::custom_endpoint_kind(&base),
                    },
                })
            }
        }
    }

    /// Resolve LH_* staging env the same way the lib's `Config::from_env`
    /// does: presign template → direct R2 → Worker upload through the
    /// configured coordinator (the volunteer default; no env vars or
    /// storage credentials needed). Dry runs never reach this —
    /// `build_config` pins them to local staging.
    fn staging_from_env(coordinator_url: &str) -> StagingConfig {
        if let Ok(t) = std::env::var("LH_UPLOAD_PRESIGN_TEMPLATE") {
            if !t.trim().is_empty() && t.contains("{key}") {
                return StagingConfig::PresignTemplate {
                    url_template: t.trim().to_string(),
                };
            }
        }
        let bucket = std::env::var("LH_R2_BUCKET")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let ak = std::env::var("LH_R2_ACCESS_KEY_ID")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let sk = std::env::var("LH_R2_SECRET_ACCESS_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty());
        if let (Some(bucket), Some(ak), Some(sk)) = (bucket, ak, sk) {
            let endpoint = std::env::var("LH_R2_ENDPOINT")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| {
                    std::env::var("LH_R2_ACCOUNT_ID")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                        .map(|a| format!("https://{}.r2.cloudflarestorage.com", a.trim()))
                });
            if let Some(endpoint) = endpoint {
                return StagingConfig::R2 {
                    endpoint,
                    bucket,
                    access_key_id: ak,
                    secret_access_key: sk,
                };
            }
        }
        // VOLUN-STAGE default: blobs upload through the coordinator with the
        // runner's existing credentials; the Worker derives storage keys
        // server-side from the lease row.
        StagingConfig::Worker {
            coordinator_url: coordinator_url.to_string(),
        }
    }

    fn staging_mode(settings: &GuiSettings) -> &'static str {
        if settings.dry_run {
            return "staging: local (dry run)";
        }
        if std::env::var("LH_UPLOAD_PRESIGN_TEMPLATE")
            .ok()
            .is_some_and(|t| {
                !t.trim().is_empty() && t.contains("{key}")
                    || (!t.trim().is_empty() && !t.contains("{key}"))
            })
        {
            // A malformed template is a config error; say presign so the
            // user sees where the runner will choke.
            return "staging: presigned upload URLs";
        }
        let r2_ok = std::env::var("LH_R2_BUCKET").is_ok()
            && std::env::var("LH_R2_ACCESS_KEY_ID").is_ok()
            && std::env::var("LH_R2_SECRET_ACCESS_KEY").is_ok()
            && (std::env::var("LH_R2_ENDPOINT").is_ok()
                || std::env::var("LH_R2_ACCOUNT_ID").is_ok());
        if r2_ok {
            "staging: Cloudflare R2"
        } else {
            // Worker transport via the configured coordinator — the default
            // for real runs (VOLUN-STAGE), matching the lib's default.
            "staging: coordinator upload"
        }
    }

    fn build_config(&self, llm_cfg: Option<LlmConfig>) -> Result<(Config, bool), String> {
        let s = self.settings_snapshot();
        // RT2 F3: the coordinator receives the identity token and every
        // work result — plain HTTP is loopback/localhost-only. This mirrors
        // GuiSettings::validate so a hand-edited settings.json is not a
        // bypass around the Settings dialog check.
        let url = s.coordinator_url.trim();
        if url.starts_with("http://") && !crate::sidecar::is_loopback_url(url) {
            return Err(
                "coordinator URL must be https:// (plain http is only allowed for 127.0.0.1/localhost)"
                    .to_string(),
            );
        }
        let key = s.resolved_public_key();
        if key.len() != 64 || !key.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(
                "contract public key missing — set LH_PUBLIC_KEY_HEX (64-char hex ed25519) \
                 or enter it under Settings"
                    .to_string(),
            );
        }
        // RT2 F2: carry the pin ONLY when a stored override is in play —
        // that is the one configuration whose contract-verification failure
        // should point at Settings (clear the override) instead of the env
        // var. A blank stored field resolves straight to the pin (or env),
        // and the generic hint stays accurate there.
        let stored_key = s.public_key_hex.trim();
        let cfg = Config {
            coordinator_url: s.coordinator_url.clone(),
            public_key_hex: key,
            pinned_public_key_hex: if stored_key.is_empty() {
                None
            } else {
                Some(settings::PUBLIC_KEY_HEX_DEFAULT.to_string())
            },
            credentials: self.credentials(),
            concurrency: s.concurrency,
            work_dir: self.data_dir.clone(),
            rate_limit: None,
            // Dry runs always stage locally (blobs stay on disk; manifests
            // are written without submitting). Real runs resolve env
            // overrides first, then default to Worker upload through the
            // coordinator.
            staging: if s.dry_run {
                StagingConfig::Local {
                    root: self.data_dir.join("staging"),
                }
            } else {
                Self::staging_from_env(&s.coordinator_url)
            },
            brave_api_key: std::env::var("LH_BRAVE_API_KEY")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            http_timeout_secs: 60,
            // Browser-TLS impersonation for source fetches (Settings toggle,
            // default ON). Coordinator/staging/search-API traffic never
            // impersonates regardless of this flag.
            impersonate: s.impersonate,
            // Local Model lane: Some only when ensure_llm_ready found the
            // mode enabled AND the lane healthy — the capability declaration
            // and classify leases follow exactly that health. Mode None
            // keeps this None, byte-identical to the pre-change app.
            llm: llm_cfg,
        };
        Ok((cfg, s.dry_run))
    }
}

// ---------------------------------------------------------------------------
// Run-loop lifecycle
// ---------------------------------------------------------------------------

/// Spawn the lib run loop for the currently persisted settings. Shared by
/// the Start/Resume commands, the tray Resume item, and the schedule
/// auto-resume — the single code path the pause/resume tests exercise.
pub async fn begin_run(st: &Arc<AppState>) -> Result<(), String> {
    {
        let active = guard(&st.active);
        if active.as_ref().is_some_and(|r| !r.finished) {
            return Err("contributor loop already running".to_string());
        }
    }
    if st.phase() == Phase::Starting {
        return Err("startup already in progress".to_string());
    }
    // Security-update gate — the single enforcement point: Start/Resume, the
    // tray Resume arm, the web dashboard's start and the schedule/auto-restore
    // ticks all funnel through begin_run, so a pending security update refuses
    // every one of them; the security tick resumes a loop once the notice
    // resolves.
    if let Some(version) = crate::update::security_update_pending(&st.data_dir) {
        let msg = format!(
            "a security update ({version}) is pending — install it before contributing resumes"
        );
        *guard(&st.last_error) = Some(msg.clone());
        st.set_phase(Phase::Paused);
        st.pause_reason
            .store(PAUSE_SECURITY_UPDATE, Ordering::Relaxed);
        st.set_pause_label();
        sync_tray_tooltip(st, true);
        return Err(msg);
    }

    *guard(&st.last_error) = None;
    st.set_phase(Phase::Starting);
    *guard(&st.active) = None; // drop the previous session's stats view
    guard(&st.lease_targets).clear();
    guard(&st.lease_attempts).clear();
    // New Runner → its uptime starts at 0; reset the accumulation anchor.
    st.runtime_prev_uptime.store(0, Ordering::Relaxed);
    st.pause_reason.store(0, Ordering::Relaxed);
    st.respawn_attempts.store(0, Ordering::Relaxed);
    st.auto_restore_running_ticks.store(0, Ordering::Relaxed);

    let fail = |msg: String| {
        // A failed start must not leave a half-spawned sidecar behind.
        if st.sidecar_child_alive() {
            st.stop_sidecar();
        }
        *guard(&st.last_error) = Some(msg.clone());
        st.set_phase(Phase::Error);
        st.set_pause_label();
        msg
    };

    // Local Model gate: Start refuses with a human-readable reason when a
    // mode is enabled but the lane isn't healthy. Mode None returns Ok(None)
    // touching no sidecar path → Config.llm stays None → byte-identical
    // pre-change behavior.
    let llm_cfg = match st
        .ensure_llm_ready(Duration::from_secs(SIDECAR_START_HEALTH_SECS))
        .await
    {
        Ok(v) => v,
        Err(e) => return Err(fail(e)),
    };
    let (cfg, dry_run) = match st.build_config(llm_cfg) {
        Ok(v) => v,
        Err(e) => return Err(fail(e)),
    };
    let capabilities = st.capabilities_vec();
    // Live update-content dir for prompt templates (generic executor).
    // None while no pointer exists — byte-identical to the pre-content SDK.
    let content_dir = crate::update::store::pointed_content_dir(&st.data_dir);
    let (stop_tx, stop_rx) = watch::channel(false);
    let runner = match Runner::new(
        cfg,
        RunOptions {
            once: false,
            concurrency: None, // settings.concurrency is already inside Config
            capabilities,
            dry_run,
            shutdown_rx: Some(stop_rx),
            content_dir,
        },
    ) {
        Ok(r) => r,
        Err(e) => return Err(fail(format!("{e:#}"))),
    };

    let stats = runner.stats();
    *guard(&st.active) = Some(ActiveRun {
        stats,
        stop_tx,
        stop_requested: false,
        finished: false,
        final_uptime_secs: 0,
    });
    st.set_phase(Phase::Running);
    st.set_pause_label();
    // The loop is now genuinely wanted: persist the intent. The failure
    // count stays — a spawned run can still die at its first network call.
    st.set_loop_wanted_running(true);

    let st = st.clone();
    tauri::async_runtime::spawn(async move {
        let result = runner.run().await;
        // The run loop is over (paused, finished, or errored): reap our
        // sidecar — an enabled app never leaves a llama-server behind when
        // the loop isn't running. The safety monitor is the backstop if
        // this hook is ever skipped.
        st.stop_sidecar();
        let was_user_stop = guard(&st.active)
            .as_ref()
            .map(|r| r.stop_requested)
            .unwrap_or(false);
        let tail_secs = {
            let mut active = guard(&st.active);
            match active.as_mut() {
                Some(run) if !run.finished => {
                    // Freeze the session's final uptime now: later snapshots
                    // of this handle would keep ticking (Instant-based uptime).
                    let cur = run.stats.snapshot().uptime.as_secs();
                    run.finished = true;
                    run.final_uptime_secs = cur;
                    // Seconds between the last 1 s runtime tick and this
                    // completion — fold the tail into the total before flush.
                    cur.saturating_sub(st.runtime_prev_uptime.load(Ordering::Relaxed))
                        .min(RUNTIME_MAX_TICK_SECS)
                }
                Some(run) => {
                    run.finished = true;
                    0
                }
                None => 0,
            }
        };
        if tail_secs > 0 {
            st.runtime_total.fetch_add(tail_secs, Ordering::Relaxed);
        }
        st.runtime_prev_uptime.store(0, Ordering::Relaxed);
        match result {
            Ok(()) => st.set_phase(if was_user_stop {
                Phase::Paused
            } else {
                Phase::Idle
            }),
            Err(e) => {
                *guard(&st.last_error) = Some(format!("{e:#}"));
                st.set_phase(Phase::Error);
            }
        }
        flush_runtime(&st);
        st.set_pause_label();
    });
    Ok(())
}

/// The ONE pause/resume wire (WD-1): the tray Pause/Resume item and the web
/// dashboard's POST /api/run-pause both land here, so there is structurally
/// a single run loop and a single set of pause/resume code paths. `pause`
/// is `pause_user` (the wire-verified stop path); `start` is the tray
/// Resume arm — begin_run spawned, never awaited inline, because the
/// sidecar health wait can take minutes and failures surface through phase
/// + last_error which both UIs poll.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunAction {
    Start,
    Pause,
}

impl RunAction {
    pub fn parse(s: &str) -> Option<RunAction> {
        match s.trim() {
            "start" => Some(RunAction::Start),
            "pause" => Some(RunAction::Pause),
            _ => None,
        }
    }
}

#[derive(Serialize)]
pub struct RunPauseOut {
    pub ok: bool,
    pub action: &'static str,
    /// Phase string as observed right after the action landed.
    pub phase: &'static str,
}

pub fn web_run_pause(st: &Arc<AppState>, action: RunAction) -> Result<RunPauseOut, String> {
    match action {
        RunAction::Pause => match st.phase() {
            Phase::Running => {
                st.pause_user()?;
                Ok(RunPauseOut {
                    ok: true,
                    action: "pause",
                    phase: st.phase().as_str(),
                })
            }
            Phase::Stopping => {
                Err("already stopping — waiting for in-flight leases to settle".to_string())
            }
            _ => Err("contributor loop is not running".to_string()),
        },
        RunAction::Start => {
            match st.phase() {
                Phase::Idle | Phase::Paused | Phase::Error => {}
                Phase::Running => {
                    return Err("contributor loop already active — use Pause".to_string())
                }
                Phase::Starting => return Err("startup already in progress".to_string()),
                Phase::Stopping => {
                    return Err(
                        "already stopping — waiting for in-flight leases to settle".to_string()
                    )
                }
            }
            // Same spawn-shape as the tray Resume arm (failure feedback is
            // phase + last_error, never a blocking HTTP round-trip).
            st.reset_restore_ladder();
            let st2: Arc<AppState> = st.clone();
            tauri::async_runtime::spawn(async move {
                let _ = begin_run(&st2).await;
            });
            Ok(RunPauseOut {
                ok: true,
                action: "start",
                phase: Phase::Starting.as_str(),
            })
        }
    }
}

pub fn toggle_pause(app: &AppHandle) {
    let st = app.state::<Arc<AppState>>();
    // Pause when running, resume otherwise — then let web_run_pause's own
    // phase validation run (identical semantics to the old inline match).
    let action = if st.phase() == Phase::Running {
        RunAction::Pause
    } else {
        RunAction::Start
    };
    let _ = web_run_pause(st.inner(), action);
}

/// The tray menu built in ONE place — Show / Settings… / Web dashboard /
/// Pause / Quit. main.rs builds the initial menu with this, and
/// `set_pause_label` rebuilds with it on every phase flip, so items can
/// never drift between builds. The Pause label follows the live phase; the
/// dashboard item follows the listener state (`web_dashboard::tray_item`).
pub fn build_tray_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let st = app.state::<Arc<AppState>>();
    let pause_label = if matches!(st.phase(), Phase::Running | Phase::Starting) {
        "Pause"
    } else {
        "Resume"
    };
    let show = MenuItem::with_id(app, "show", "Show", true, None::<&str>)?;
    let settings_item = MenuItem::with_id(app, "settings", "Settings…", true, None::<&str>)?;
    let (dash_label, dash_enabled) = crate::web_dashboard::tray_item(app);
    let dash = MenuItem::with_id(
        app,
        "webdash",
        dash_label.as_str(),
        dash_enabled,
        None::<&str>,
    )?;
    let pause = MenuItem::with_id(app, "pause", pause_label, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    Menu::with_items(app, &[&show, &settings_item, &dash, &pause, &sep, &quit])
}

/// Re-apply the current menu to the tray (used when non-phase state the
/// menu renders changes — the dashboard listener coming up, WD-1).
pub fn refresh_tray_menu(app: &AppHandle) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    if let Ok(menu) = build_tray_menu(app) {
        let _ = tray.set_menu(Some(menu));
    }
}

/// Point the tray tooltip at the live security state, so a tray paused for a
/// security update says WHY without opening the dashboard. Only writes on
/// transitions (and when a tray exists — tests have none).
fn sync_tray_tooltip(st: &AppState, pending: bool) {
    if st.tray_security_pending.swap(pending, Ordering::Relaxed) == pending {
        return;
    }
    let Some(app) = st.app.as_ref() else {
        return;
    };
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };
    let tooltip = if pending {
        "Civil Awareness Warrior — security update pending (contributing paused)"
    } else {
        "Civil Awareness Warrior"
    };
    let _ = tray.set_tooltip(Some(tooltip));
}

pub fn graceful_shutdown_and_exit(app: &AppHandle) {
    let st = app.state::<Arc<AppState>>();
    if let Some(run) = guard(&st.active).as_mut() {
        run.stop_requested = true;
        let _ = run.stop_tx.send(true);
    }
    st.set_phase(Phase::Stopping);
    flush_runtime(&st);
    // Grace window for the runner to finish in-flight reports before exit.
    let handle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(2500));
        handle.exit(0);
    });
}

/// Last-ditch orphan protection: fires on every `RunEvent::ExitRequested`
/// route (tray Quit, `handle.exit(0)`, window shutdown) — including routes
/// that skip graceful shutdown. A sidecar child must never outlive the app.
pub fn emergency_kill_sidecar(app: &AppHandle) {
    if let Some(st) = app.try_state::<Arc<AppState>>() {
        if st.sidecar_child_alive() {
            st.stop_sidecar();
        }
    }
}

// ---------------------------------------------------------------------------
// Background tasks (coordinator health + lease target enrichment + schedule)
// ---------------------------------------------------------------------------

pub fn start_background_tasks(st: &Arc<AppState>) {
    let s = st.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(HEALTH_POLL_SECS)).await;
            poll_health(&s).await;
        }
    });
    let s = st.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(ENRICH_POLL_SECS)).await;
            enrich_leases(&s).await;
        }
    });
    let s = st.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(RUNTIME_TICK_SECS)).await;
            runtime_tick(&s).await;
        }
    });
    let s = st.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(SCHEDULE_POLL_SECS)).await;
            schedule_tick(&s).await;
        }
    });
    let s = st.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(SECURITY_TICK_SECS)).await;
            security_tick(&s).await;
        }
    });
    // Wake/login notification watcher: app start is the "login" event; a
    // wall-vs-monotonic gap later is a wake (see WakeWatcher).
    let s = st.clone();
    tauri::async_runtime::spawn(async move {
        let mut watcher = WakeWatcher::new();
        wake_notify(&s, &mut watcher).await;
        loop {
            tokio::time::sleep(Duration::from_secs(WAKE_TICK_SECS)).await;
            if watcher.poll() {
                wake_notify(&s, &mut watcher).await;
            }
        }
    });
    // Suspend/crash self-heal: a loop task that died while the user still
    // wanted it running comes back here (see the loop_wanted_running doc).
    let s = st.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(AUTO_RESTORE_POLL_SECS)).await;
            restore_tick(&s).await;
        }
    });
    // Sidecar safety net (t_3067589d): respawn a dead child while the loop
    // runs (with budget), reap a child outliving the loop.
    let s = st.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(SIDECAR_POLL_SECS)).await;
            sidecar_monitor(&s).await;
        }
    });
}

/// Run-window enforcement. Outside the window a live loop is politely
/// stopped (schedule reason); when the window opens again, only a
/// schedule-stopped loop auto-resumes — a user Pause is honored until the
/// user resumes.
async fn schedule_tick(st: &Arc<AppState>) {
    if !st.settings_snapshot().schedule.enabled {
        return;
    }
    let phase = st.phase();
    let in_window = st.in_window_now();
    if !in_window && phase == Phase::Running {
        let _ = st.stop_loop(PAUSE_SCHEDULE);
    } else if in_window
        && phase == Phase::Paused
        && st.pause_reason.load(Ordering::Relaxed) == PAUSE_SCHEDULE
    {
        st.reset_restore_ladder();
        let _ = begin_run(st).await;
    }
}

/// Security-gate enforcement: a pending security update stops a live loop
/// (it must not keep leasing chunks on a build the channel has flagged) and
/// syncs the tray tooltip; once the notice resolves, a loop the gate paused
/// comes back on its own — but only inside the run window, so the schedule
/// keeps its politeness. A user pause (PAUSE_USER) is never touched.
async fn security_tick(st: &Arc<AppState>) {
    let pending = crate::update::security_update_pending(&st.data_dir);
    sync_tray_tooltip(st, pending.is_some());
    if pending.is_some() && st.phase() == Phase::Running {
        let _ = st.stop_loop(PAUSE_SECURITY_UPDATE);
        return;
    }
    if st.phase() == Phase::Paused
        && st.pause_reason.load(Ordering::Relaxed) == PAUSE_SECURITY_UPDATE
        && st.in_window_now()
    {
        st.reset_restore_ladder();
        let _ = begin_run(st).await;
    }
}

/// Sleep-gap detection + notification dedup for the wake/login tray
/// notification. The wall clock keeps running across a suspend while the
/// monotonic clock stops, so a wall-vs-monotonic gap larger than
/// WAKE_GAP_SECS means the machine slept. `notified` is the pending-update
/// identity already told this app run (dedup — a version gets its one
/// telling; an app restart re-arms).
struct WakeWatcher {
    last_wall: SystemTime,
    last_mono: Instant,
    notified: Option<String>,
}

impl WakeWatcher {
    fn new() -> Self {
        Self {
            last_wall: SystemTime::now(),
            last_mono: Instant::now(),
            notified: None,
        }
    }

    /// Samples both clocks, rolls the baseline forward, and reports whether
    /// the wall-vs-monotonic gap since the last sample counts as a wake.
    fn poll(&mut self) -> bool {
        let wall = SystemTime::now();
        let mono = Instant::now();
        let wall_elapsed = wall.duration_since(self.last_wall).unwrap_or_default();
        let mono_elapsed = mono.saturating_duration_since(self.last_mono);
        self.last_wall = wall;
        self.last_mono = mono;
        sleep_gap_secs(wall_elapsed, mono_elapsed) > WAKE_GAP_SECS
    }
}

/// The wall-clock seconds that elapsed BEYOND the monotonic clock between
/// two samples. Both clocks advancing together yields ~0; a suspend freezes
/// the monotonic clock (CLOCK_MONOTONIC on Linux, QPC on Windows,
/// mach_absolute_time on macOS) while the wall clock runs, so the gap
/// approximates the sleep duration. Saturating — a wall-clock step backward
/// (an NTP correction) yields 0, never a false wake.
fn sleep_gap_secs(wall_elapsed: Duration, mono_elapsed: Duration) -> u64 {
    wall_elapsed.saturating_sub(mono_elapsed).as_secs()
}

/// The dedup identity of a pending update notice — the applied
/// acknowledgment and the trust-lost incident are not pending updates.
fn pending_notice_key(notice: &NoticeOut) -> Option<String> {
    match notice {
        NoticeOut::SecurityRequired {
            version,
            applied: false,
        } => Some(format!("security:{version}")),
        NoticeOut::NewVersion { version } => Some(format!("new:{version}")),
        _ => None,
    }
}

/// Urgent-but-not-terrifying wording; security first (the run loop is gated
/// on it, so the body says so).
fn notification_text(notice: &NoticeOut) -> Option<(String, String)> {
    match notice {
        NoticeOut::SecurityRequired { version, applied: false } => Some((
            "Security update available".to_string(),
            format!(
                "Contributing is paused until you update — open Civil Awareness Warrior to install the security update for {version}."
            ),
        )),
        NoticeOut::NewVersion { version } => Some((
            "Update available".to_string(),
            format!("A new version of Civil Awareness Warrior ({version}) is ready when you're ready."),
        )),
        _ => None,
    }
}

/// The dedup decision: notify for this pending update and record the key, or
/// this pending version was already told this app run (a cleared pending
/// state re-arms; the caller handles that).
fn wake_notify_decision(notified: Option<&str>, key: Option<String>) -> Option<String> {
    let key = key?;
    if notified != Some(key.as_str()) {
        Some(key)
    } else {
        None
    }
}

/// One wake/login notification pass: the pending update (security
/// preferred), deduped per version for this app run; nothing pending re-arms
/// the dedup so a later arrival notifies.
async fn wake_notify(st: &Arc<AppState>, watcher: &mut WakeWatcher) {
    let notice = crate::update::pending_update_notice(&st.data_dir);
    let key = notice.as_ref().and_then(pending_notice_key);
    let Some(key) = wake_notify_decision(watcher.notified.as_deref(), key) else {
        if notice.is_none() {
            watcher.notified = None;
        }
        return;
    };
    let Some((title, body)) = notice.as_ref().and_then(notification_text) else {
        return;
    };
    watcher.notified = Some(key);
    let Some(app) = st.app.as_ref() else {
        return; // no app handle — tests: the decision was made, nothing to post
    };
    use tauri_plugin_notification::NotificationExt;
    if let Err(e) = app.notification().builder().title(title).body(body).show() {
        eprintln!("wake notification: {e}");
    }
}

/// Stop auto-restoring and say why. The next Start/Resume re-arms it.
fn park_auto_restore(st: &AppState, attempts: u8, error: &str) {
    st.set_loop_wanted_running(false);
    *guard(&st.last_error) = Some(format!(
        "auto-restore gave up after the backoff ladder ({attempts} failed attempts): {error} — press Start to run again"
    ));
}

/// Auto-restore tick: when the persisted intent says the loop should run
/// but no run does (phase Idle after a suspend killed the task, or Error
/// after a transient failure), bring it back via the SAME begin_run path
/// the Start/Resume commands use. A user pause persisted the flag false and
/// is never overridden here; a schedule pause keeps the flag true and is
/// restored when schedule_tick's window opens again (mirroring the existing
/// schedule auto-resume that checks pause_reason == PAUSE_SCHEDULE). Failed
/// attempts back off along AUTO_RESTORE_BACKOFF_SECS; the last one parks the
/// loop with last_error set and the intent flag cleared — the user sees WHY
/// and presses Start. The counter resets after AUTO_RESTORE_HEALTHY_TICKS of
/// Running.
///
/// Reachability gate: parking only fires when the coordinator ANSWERS.
/// While it is unreachable (boot/resume before the network is up), the
/// exhausted ladder resets and keeps waiting — a laptop that resumes
/// offline must not park a loop the user wanted running. Only a failure
/// that happens while the coordinator is provably reachable counts as a
/// real give-up (bad config, auth, rejected register).
async fn restore_tick(st: &Arc<AppState>) {
    if !st.loop_wanted_running.load(Ordering::Relaxed) {
        return;
    }
    if st.pause_reason.load(Ordering::Relaxed) == PAUSE_USER {
        return;
    }
    // A pending security update refuses every begin_run — don't burn the
    // restore ladder on it; the security tick resumes the loop once the
    // update installs.
    if crate::update::security_update_pending(&st.data_dir).is_some() {
        return;
    }
    match st.phase() {
        Phase::Running => {
            let ran = st
                .auto_restore_running_ticks
                .load(Ordering::Relaxed)
                .saturating_add(1);
            st.auto_restore_running_ticks.store(ran, Ordering::Relaxed);
            if ran >= AUTO_RESTORE_HEALTHY_TICKS {
                st.reset_restore_ladder();
            }
        }
        Phase::Idle | Phase::Error => {
            let failed = st.auto_restore_attempts.load(Ordering::Relaxed);
            let Some(&delay_secs) = AUTO_RESTORE_BACKOFF_SECS.get(usize::from(failed)) else {
                // The last attempt spawned a run that then died.
                let error = guard(&st.last_error)
                    .clone()
                    .unwrap_or_else(|| "the loop stopped".to_string());
                if coordinator_reachable(st).await {
                    park_auto_restore(st, failed, &error);
                } else {
                    // Network absent: keep waiting instead of parking. The
                    // ladder restarts from the shortest backoff so the run
                    // returns as soon as the network does.
                    st.auto_restore_attempts.store(0, Ordering::Relaxed);
                    st.auto_restore_waited_ticks.store(0, Ordering::Relaxed);
                    *guard(&st.last_error) =
                        Some("coordinator unreachable — holding the auto-restore ladder until the network is back".to_string());
                }
                return;
            };
            let waited = st.auto_restore_waited_ticks.fetch_add(1, Ordering::Relaxed) + 1;
            if u64::from(waited) * AUTO_RESTORE_POLL_SECS < delay_secs {
                return;
            }
            st.auto_restore_waited_ticks.store(0, Ordering::Relaxed);
            let attempts = failed + 1;
            st.auto_restore_attempts.store(attempts, Ordering::Relaxed);
            if let Err(e) = begin_run(st).await {
                if usize::from(attempts) == AUTO_RESTORE_BACKOFF_SECS.len() {
                    if coordinator_reachable(st).await {
                        park_auto_restore(st, attempts, &e);
                    } else {
                        st.auto_restore_attempts.store(0, Ordering::Relaxed);
                        st.auto_restore_waited_ticks.store(0, Ordering::Relaxed);
                        *guard(&st.last_error) = Some(format!(
                            "coordinator unreachable — holding the auto-restore ladder until the network is back ({e})"
                        ));
                    }
                }
            }
        }
        Phase::Starting | Phase::Stopping | Phase::Paused => {}
    }
}

/// One cheap probe: does the configured coordinator answer /health right
/// now? The auto-restore park decision gates on this — "failed while
/// reachable" is a real give-up, "failed while unreachable" is just the
/// network not being up yet.
async fn coordinator_reachable(st: &AppState) -> bool {
    let Ok(api) = st.api_client() else {
        return false;
    };
    api.health().await.is_ok()
}

/// Safety-monitor tick: the sidecar lifecycle convergence loop. While the
/// run loop is Running it keeps the lane healthy — a dead child WE started
/// gets relaunched within a capped budget (a crash-looping llama-server
/// must not burn a machine). When the loop isn't Running it reaps any child
/// outliving it (missed pause hook, mode switch, settings flag change).
async fn sidecar_monitor(st: &Arc<AppState>) {
    let auto = st.settings_snapshot().local_model.mode == LlmMode::Auto;
    match st.phase() {
        Phase::Idle | Phase::Paused | Phase::Error | Phase::Stopping => {
            if st.sidecar_child_alive() {
                st.stop_sidecar();
            }
        }
        Phase::Running => {
            if !auto {
                // A leftover child from an auto→custom/none settings flip
                // mid-run must go — Custom/None never own a sidecar.
                if st.sidecar_child_alive() {
                    st.stop_sidecar();
                }
                return;
            }
            match st.lane_status() {
                // begin_run / the download task own these phases.
                LaneStatus::Off
                | LaneStatus::ModelMissing
                | LaneStatus::ModelError
                | LaneStatus::BinaryMissing
                | LaneStatus::BinaryDownloading
                | LaneStatus::Downloading
                | LaneStatus::Starting => return,
                LaneStatus::Ready | LaneStatus::ModelReady | LaneStatus::Unhealthy => {}
            }
            if st.sidecar_child_alive() {
                st.respawn_attempts.store(0, Ordering::Relaxed);
                return;
            }
            // No live child. Ready + not ours = reusing the volunteer's own
            // server — nothing to babysit (its loss surfaces as classify
            // failures and an unhealthy Start/Register later).
            if st.lane_status() == LaneStatus::Ready && !guard(&st.lane).spawned_by_us {
                return;
            }
            let attempts = st.respawn_attempts.fetch_add(1, Ordering::Relaxed) + 1;
            if attempts > SIDECAR_MAX_RESPAWN {
                st.set_lane(
                    LaneStatus::Unhealthy,
                    Some(format!(
                        "the local model sidecar kept exiting ({} restart attempts failed — llama-server.log in the app data dir has the details); check it, then Start again",
                        attempts - 1
                    )),
                );
                return;
            }
            // ensure_llm_ready writes the lane + the human-readable reason
            // itself; the monitor deliberately doesn't duplicate them.
            let _ = st
                .ensure_llm_ready(Duration::from_secs(SIDECAR_MONITOR_HEALTH_SECS))
                .await;
        }
        Phase::Starting => {} // begin_run's own health budget owns this
    }
}

/// Kick off the bundled-model download (no-op when one is in flight).
/// Progress flows into the lane so the Settings model row live-refreshes;
/// success lands the verified file and flips the lane to `model_ready`.
fn start_model_download(st: &Arc<AppState>, spec: &'static sidecar::ModelSpec) {
    if st.download_active.swap(true, Ordering::Relaxed) {
        return;
    }
    {
        let mut lane = guard(&st.lane);
        lane.status = LaneStatus::Downloading;
        lane.detail = None;
        lane.progress = Some((0, spec.bytes_hint));
    }
    let st2 = st.clone();
    tauri::async_runtime::spawn(async move {
        let result = sidecar::download_model(&st2.data_dir, spec, |p| {
            let mut lane = guard(&st2.lane);
            lane.status = LaneStatus::Downloading;
            lane.progress = Some((p.done, p.total));
        })
        .await;
        st2.download_active.store(false, Ordering::Relaxed);
        match result {
            Ok(path) => {
                let mut lane = guard(&st2.lane);
                lane.status = LaneStatus::ModelReady;
                lane.progress = None;
                lane.detail = Some(format!(
                    "bundled model verified ({} MB) → {}",
                    sidecar::on_disk_bytes(&st2.data_dir, spec) / 1_048_576,
                    path.display()
                ));
            }
            Err(e) => {
                let mut lane = guard(&st2.lane);
                lane.status = LaneStatus::ModelError;
                lane.progress = None;
                lane.detail = Some(e.clone());
                eprintln!("[local model] download failed: {e}");
            }
        }
    });
}

/// The Settings/dashboard Local Model view from current settings + lane +
/// on-disk facts (mirrored into the status poll so model/progress rows
/// live-refresh while a download or sidecar startup is in flight).
fn llm_view(st: &AppState) -> LlmView {
    let sidecar_running = st.sidecar_child_alive();
    let s = st.settings_snapshot();
    let lm = s.local_model;
    let active_spec = sidecar::model_for_id(&lm.model_id).unwrap_or(&DEFAULT_MODEL);
    let lane = guard(&st.lane);
    let progress = lane.progress.map(|(d, t)| LlmProgressOut {
        done_bytes: d,
        total_bytes: t,
        percent: if t > 0 {
            ((d as f64 / t as f64) * 100.0).round() as u32
        } else {
            0
        },
    });
    let endpoint = if lm.mode == LlmMode::None {
        None
    } else {
        Some(sidecar::resolved_endpoint(&lm))
    };
    LlmView {
        mode: lm.mode.as_str(),
        status: lane.status.as_str(),
        detail: lane.detail.clone(),
        progress,
        model_line: match lm.mode {
            LlmMode::None => None,
            LlmMode::Auto => Some(sidecar::model_caption(active_spec)),
            LlmMode::Custom => {
                let name = lm.model_name.trim();
                Some(if name.is_empty() {
                    sidecar::resolved_endpoint(&lm)
                } else {
                    name.to_string()
                })
            }
        },
        model_bytes_on_disk: if lm.mode == LlmMode::Auto {
            Some(sidecar::on_disk_bytes(&st.data_dir, active_spec))
        } else {
            None
        },
        cap: lm.cap.as_str(),
        ctx_tokens: lm.ctx_tokens,
        endpoint_is_cloud: lm.mode == LlmMode::Custom
            && sidecar::custom_endpoint_kind(&sidecar::resolved_endpoint(&lm))
                == LlmEndpointKind::Cloud,
        binary_found: lm.mode != LlmMode::Auto
            || sidecar::resolve_binary(&lm.llama_server_bin, &st.data_dir).is_some(),
        // Which llama-server the lane resolved (or will run): the version
        // line +, for an app-installed binary, its llama.cpp tag and
        // backend flavor. Across restarts the version survives in the bin
        // download state even before any spawn has happened.
        binary_version: lane.binary_version.clone().or_else(|| {
            if lm.mode == LlmMode::Auto {
                sidecar::load_bin_state(&st.data_dir)
                    .filter(|s| s.finished)
                    .and_then(|s| s.version)
            } else {
                None
            }
        }),
        binary_backend: lane.binary_backend.map(str::to_string).or_else(|| {
            if lm.mode == LlmMode::Auto {
                sidecar::load_bin_state(&st.data_dir)
                    .filter(|s| s.finished)
                    .map(|s| s.backend)
            } else {
                None
            }
        }),
        binary_tag: lane.binary_tag.clone().or_else(|| {
            if lm.mode == LlmMode::Auto {
                sidecar::load_bin_state(&st.data_dir)
                    .filter(|s| s.finished)
                    .map(|s| s.tag)
            } else {
                None
            }
        }),
        // Auto mode self-acquires the pinned llama.cpp release at Start —
        // but only for hosts on the acquisition matrix. On an off-matrix
        // box (e.g. linux aarch64) the UI must say "install it yourself",
        // not promise a fetch that will fail.
        binary_fetch_supported: lm.mode != LlmMode::Auto || sidecar::host_on_matrix(),
        api_key_present: settings::read_llm_key(&st.data_dir).is_some(),
        reused_external_server: lane.status == LaneStatus::Ready
            && !lane.spawned_by_us
            && lm.mode != LlmMode::None,
        sidecar_running,
        endpoint,
    }
}

pub async fn poll_health(st: &AppState) {
    let api = match st.api_client() {
        Ok(a) => a,
        Err(_) => {
            st.coordinator_ok.store(2, Ordering::Relaxed);
            return;
        }
    };
    match api.health().await {
        Ok(_) => {
            st.coordinator_ok.store(1, Ordering::Relaxed);
            st.last_health_ok_ms.store(now_ms(), Ordering::Relaxed);
        }
        Err(_) => st.coordinator_ok.store(2, Ordering::Relaxed),
    }
}

async fn enrich_leases(st: &AppState) {
    let snap = {
        let active = guard(&st.active);
        match active.as_ref() {
            Some(run) if !run.finished => run.stats.snapshot(),
            _ => return,
        }
    };

    let mut wanted: Vec<String> = Vec::new();
    for act in &snap.slots {
        let id = match act {
            SlotActivity::Verifying { chunk_id, .. }
            | SlotActivity::Executing { chunk_id, .. }
            | SlotActivity::Submitting { chunk_id } => chunk_id.clone(),
            _ => continue,
        };
        if guard(&st.lease_targets).contains_key(&id) {
            continue;
        }
        if guard(&st.lease_attempts).get(&id).copied().unwrap_or(0) >= LEASE_LOOKUP_MAX_ATTEMPTS {
            continue;
        }
        if !wanted.contains(&id) {
            wanted.push(id);
        }
    }
    if wanted.is_empty() {
        return;
    }

    let api = match st.api_client() {
        Ok(a) => a,
        Err(_) => return,
    };
    for id in wanted {
        match api.fetch_contract(&id).await {
            Ok(contract) => {
                guard(&st.lease_targets).insert(id.clone(), contract.core.target_key);
            }
            Err(_) => {
                *guard(&st.lease_attempts).entry(id).or_insert(0) += 1;
            }
        }
    }

    // Cap lease_attempts so tracker-supplied failing chunk_ids cannot grow
    // it without bound (cand_9737add).
    if guard(&st.lease_attempts).len() > LEASE_ATTEMPTS_MAX_ENTRIES {
        prune_lease_attempts(st);
    }

    // Keep the cache from growing without bound across a long run.
    if guard(&st.lease_targets).len() > 400 {
        let live: Vec<String> = snap
            .slots
            .iter()
            .filter_map(|a| match a {
                SlotActivity::Verifying { chunk_id, .. }
                | SlotActivity::Executing { chunk_id, .. }
                | SlotActivity::Submitting { chunk_id } => Some(chunk_id.clone()),
                _ => None,
            })
            .collect();
        let mut targets = guard(&st.lease_targets);
        targets.retain(|k, _| live.iter().any(|id| id == k));
    }
}

/// Evict `lease_attempts` entries until they are back under the cap, dropping
/// the longest-retained entries first. `lease_attempts` is a plain HashMap so
/// iteration order is the best available proxy for recency; the cap itself
/// (not the eviction order) is the security boundary.
fn prune_lease_attempts(st: &AppState) {
    let mut attempts = guard(&st.lease_attempts);
    while attempts.len() > LEASE_ATTEMPTS_MAX_ENTRIES {
        let key = attempts.keys().next().cloned();
        let Some(key) = key else { break };
        attempts.remove(&key);
    }
}

// ---------------------------------------------------------------------------
// Cross-session runtime total
// ---------------------------------------------------------------------------

/// Whole seconds to add to the cross-session total for one 1 s tick.
/// None when uptime went backwards (a new Runner) or jumped implausibly.
fn runtime_delta(prev_uptime_secs: u64, cur_uptime_secs: u64) -> Option<u64> {
    let d = cur_uptime_secs.saturating_sub(prev_uptime_secs);
    if d == 0 || d > RUNTIME_MAX_TICK_SECS {
        None
    } else {
        Some(d)
    }
}

fn flush_runtime(st: &AppState) {
    st.flush_runtime();
}

async fn runtime_tick(st: &AppState) {
    let snap = {
        let active = guard(&st.active);
        match active.as_ref() {
            Some(run) if !run.finished => Some(run.stats.snapshot()),
            _ => None,
        }
    };
    let Some(snap) = snap else {
        // No live Runner: the next session re-anchors from 0.
        st.runtime_prev_uptime.store(0, Ordering::Relaxed);
        return;
    };
    let cur = snap.uptime.as_secs();
    let prev = st.runtime_prev_uptime.swap(cur, Ordering::Relaxed);
    if let Some(d) = runtime_delta(prev, cur) {
        st.runtime_total.fetch_add(d, Ordering::Relaxed);
    }
    let ticks = st.runtime_persist_ticks.fetch_add(1, Ordering::Relaxed);
    if ticks >= RUNTIME_PERSIST_TICKS {
        st.runtime_persist_ticks.store(0, Ordering::Relaxed);
        flush_runtime(st);
    }
}

// ---------------------------------------------------------------------------
// Serialized views for the frontend
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct StatsOut {
    pub chunks_completed: u64,
    pub chunks_failed: u64,
    pub chunks_verified: u64,
    pub bytes_staged: u64,
    pub uptime_secs: u64,
}

#[derive(Serialize)]
pub struct SlotOut {
    pub slot: u32,
    pub activity: &'static str,
    pub chunk_id: Option<String>,
    pub chunk_type: Option<String>,
    pub target_key: Option<String>,
}

#[derive(Serialize, Clone)]
pub struct LlmProgressOut {
    pub done_bytes: u64,
    pub total_bytes: u64,
    pub percent: u32,
}

/// Live view of the Local Model lane: rendered by the Settings dialog's
/// "Local Model" section and mirrored into the status poll (so the model
/// status row live-refreshes while a download or sidecar startup is in
/// flight). Carries NO secrets — a stored API key is only ever reported as
/// `api_key_present`.
#[derive(Serialize, Clone)]
pub struct LlmView {
    pub mode: &'static str,
    /// off | model_missing | downloading | model_error | model_ready |
    /// binary_missing | binary_downloading | starting | ready | unhealthy
    pub status: &'static str,
    pub detail: Option<String>,
    pub progress: Option<LlmProgressOut>,
    /// Auto: the bundled model caption (family · quant · size · license);
    /// Custom: the entered model name (or the endpoint); None: null.
    pub model_line: Option<String>,
    pub model_bytes_on_disk: Option<u64>,
    pub cap: &'static str,
    pub ctx_tokens: u32,
    pub endpoint: Option<String>,
    /// Custom mode pointing at a non-local host → the UI shows its
    /// disclosure line ("search snippets transit this provider").
    pub endpoint_is_cloud: bool,
    /// Auto mode: a llama-server binary is locatable (override, app
    /// download, or PATH — Auto mode self-acquires at Start when not).
    pub binary_found: bool,
    /// `llama-server --version` first line of the binary this app runs —
    /// captured at first spawn; for an app-installed binary it also
    /// survives restarts via the download state. null when unknown.
    pub binary_version: Option<String>,
    /// App-installed flavor: "cpu" | "vulkan" | "native". null when the
    /// binary came from override/PATH.
    pub binary_backend: Option<String>,
    /// llama.cpp release tag the app installed (bin/). null for
    /// override/PATH-sourced binaries.
    pub binary_tag: Option<String>,
    /// Auto mode can self-acquire the pinned llama.cpp release on this
    /// box (host on the linux-x64 / windows-x64 / macos-arm64 matrix).
    pub binary_fetch_supported: bool,
    /// A stored key exists (its value is NEVER sent to the webview).
    pub api_key_present: bool,
    /// The healthy endpoint is a server the volunteer already runs —
    /// reused, and never killed by the app.
    pub reused_external_server: bool,
    pub sidecar_running: bool,
}

#[derive(Serialize)]
pub struct UiStatus {
    pub phase: &'static str,
    pub error: Option<String>,
    pub coordinator_ok: Option<bool>,
    pub last_health_ok_ms: Option<i64>,
    pub dry_run: bool,
    pub concurrency: u32,
    /// Why the loop is paused: "user" (explicit Pause / quit grace),
    /// "schedule" (stopped by the run window) or "security_update" (a pending
    /// security update gates the loop); null unless phase == paused.
    pub pause_reason: Option<&'static str>,
    /// A security update is pending (loud notice or staged `security` app build):
    /// the run loop is gated until the update is installed.
    pub security_update_required: bool,
    pub schedule_enabled: bool,
    /// Whether local wall-clock time is currently inside the run window
    /// (always true when no schedule is set).
    pub schedule_in_window: bool,
    /// Wall time the contributor loop has run across every session
    /// (accumulated GUI-side, seeded from runtime.json; includes the live
    /// session's tail).
    pub total_runtime_secs: u64,
    pub staging: &'static str,
    pub credentials_present: bool,
    pub client_id: Option<String>,
    pub stats: Option<StatsOut>,
    pub slots: Vec<SlotOut>,
    pub client_version: &'static str,
    pub gui_version: &'static str,
    /// Local Model lane live view (mode "none" → status "off").
    pub llm: LlmView,
    /// Operator-console bridge (CAW-BRIDGE-1): the daemon's last completed
    /// loopback readiness probe. `{detected:false,ready:false}` until a
    /// probe lands — and after every failure. Never carries the readiness
    /// body itself, only the two derived booleans.
    pub operator_bridge: BridgeProbe,
}

#[derive(Serialize)]
pub struct SettingsView {
    pub coordinator_url: String,
    pub concurrency: u32,
    pub dry_run: bool,
    pub capabilities: settings::Capabilities,
    pub schedule: settings::ScheduleCfg,
    /// Launch-at-login intent as persisted. save_settings moves the OS
    /// entry the moment this flips, and main.rs re-points it at every
    /// startup, so the checkbox reflects what the next login will do.
    pub autostart: bool,
    /// Browser-TLS impersonation flag for source fetches (default ON).
    pub impersonate: bool,
    pub staging_mode: &'static str,
    pub public_key_configured: bool,
    /// Last 6 hex chars of the configured PUBLIC key (not a secret, but we
    /// still avoid echoing the whole thing into the webview).
    pub public_key_tail: String,
    pub data_dir: String,
    pub credentials_path: String,
    pub credentials_present: bool,
    pub client_id: Option<String>,
    /// The persisted Local Model config (form initial values). The API key
    /// is deliberately absent — SettingsView exposes only `llm` (LlmView).
    pub local_model: settings::LocalModelCfg,
    /// The Auto-configure bundled model menu straight from
    /// sidecar::bundled_models (index 0 = the default). The Rust list is the
    /// ground truth the Settings select renders; settings-util.js mirrors it
    /// only so the browser demo shows the same shape.
    pub bundled_models: Vec<BundledModelOut>,
    pub llm: LlmView,
    /// WD-1: persisted web-dashboard config, mirrored read-only into the
    /// view (snake_case like every other flat field — the webview JS and
    /// the /api/settings-view HTTP payload see the identical shape).
    pub web_dashboard_enabled: bool,
    /// Applies at next launch (v1): the listener binds once at startup.
    pub web_dashboard_port: u16,
    /// Public hostname for the Host/Origin allow-list + tray URL; empty =
    /// loopback-only. Never influences the bind address.
    pub web_dashboard_host: String,
    /// FE-CAW-BASEPATH: the URL prefix the dashboard is served under when
    /// fronted on a shared 443 host (None = root serve). Read-only here —
    /// writable through save_settings' partial merge, applies at next launch.
    pub web_dashboard_serve_base_path: Option<String>,
    /// WD-2 auth facts, presence-only (same scrub discipline as
    /// api_key_present): the password hash and the credential ids/public
    /// keys NEVER appear anywhere in this view — the web side sees neither
    /// secret material.
    pub web_dashboard_password_set: bool,
    /// Registered security keys as {label, created_at} — labels only.
    pub webauthn_credentials: Vec<WebAuthnCredView>,
}

/// One registered security key as the (scrubbed) settings view shows it.
/// No credential id, no public key — those exist only in the 0600 file and
/// the Tauri window's management list.
#[derive(Serialize)]
pub struct WebAuthnCredView {
    pub label: String,
    pub created_at: i64,
}

#[derive(Serialize)]
pub struct BundledModelOut {
    pub id: &'static str,
    pub label: &'static str,
    pub quant: &'static str,
    /// Exact file bytes from the pinned ModelSpec.
    pub bytes: u64,
    pub license: &'static str,
}

#[derive(Deserialize)]
pub struct CapabilitiesIn {
    pub examination: Option<bool>,
    pub ingest: Option<bool>,
    pub alt_source: Option<bool>,
    pub state_walk: Option<bool>,
    pub search: Option<bool>,
    /// Opt-in (env LH_CAPABILITIES today; no Settings card yet by design —
    /// the type stays unadvertised until the tracker vocabulary supports it).
    pub generic: Option<bool>,
}

#[derive(Deserialize)]
pub struct ScheduleIn {
    pub enabled: Option<bool>,
    pub active_from: Option<String>,
    pub active_until: Option<String>,
}

#[derive(Deserialize)]
pub struct LocalModelIn {
    pub mode: Option<String>,
    pub cap: Option<String>,
    /// Auto mode: which bundled model id to steer — a sidecar::bundled_models
    /// id. Empty/unknown canonicalizes to the pinned default
    /// (normalize_local_model); the default 2B-class file is what an absent
    /// field keeps.
    pub model_id: Option<String>,
    pub endpoint: Option<String>,
    pub llama_server_bin: Option<String>,
    pub model_name: Option<String>,
    pub ctx_tokens: Option<u32>,
}

#[derive(Deserialize)]
pub struct SettingsInput {
    pub coordinator_url: Option<String>,
    pub public_key_hex: Option<String>,
    pub concurrency: Option<u32>,
    pub dry_run: Option<bool>,
    pub capabilities: Option<CapabilitiesIn>,
    pub schedule: Option<ScheduleIn>,
    pub local_model: Option<LocalModelIn>,
    /// Launch-at-login: Some replaces the stored intent (save_settings then
    /// writes/removes the OS entry BEFORE persisting); None keeps it.
    pub autostart: Option<bool>,
    /// Browser-TLS impersonation for source fetches: Some replaces, None
    /// keeps the stored flag (default ON).
    pub impersonate: Option<bool>,
    /// Some replaces/deletes the stored API key (empty string = delete);
    /// None leaves it untouched. The value goes straight to
    /// llm_api_key.json (0600, same protection class as credentials.json) —
    /// never settings.json, never echoed back in any view.
    pub llm_api_key: Option<String>,
    /// Dashboard unlock password (WD-2): EXACT api-key semantics —
    /// Some(non-empty) sets, Some("") removes, None leaves it untouched.
    /// The value is hashed (Argon2id) into web_dashboard_auth.json (0600) —
    /// never settings.json, never a view, never a log line. Setting or
    /// removing revokes all live dashboard sessions.
    pub web_dashboard_password: Option<String>,
    /// Web dashboard persisted config (WD-1), saved by the same partial
    /// merge as every other field: None keeps what is stored, Some
    /// replaces. `enabled` flips the listener on the NEXT launch (the bind
    /// runs once at startup); `port` must be 1..=65535 (0 would bind an
    /// ephemeral port the tray URL could never name) and is REJECTED in
    /// validate — never clamped; `host` trims like coordinator_url and an
    /// empty value means localhost-only (it doubles as the WebAuthn rpId
    /// when set).
    pub web_dashboard_enabled: Option<bool>,
    pub web_dashboard_port: Option<u16>,
    pub web_dashboard_host: Option<String>,
    /// FE-CAW-BASEPATH: the URL prefix the dashboard is served under when
    /// fronted on a shared host. Same partial-merge semantics as host: None
    /// keeps what is stored, Some replaces (Some("") = unset — serve at the
    /// origin root). The merged value must pass
    /// settings::validate_serve_base_path (leading `/`, URL-safe charset,
    /// no trailing `/`) — validate() rejects the save on the field.
    pub web_dashboard_serve_base_path: Option<String>,
}

/// Apply a partial update onto the current settings. Validation of the
/// merged result is a separate step (`GuiSettings::validate`) so a partial
/// save can never leave an invalid combination behind (e.g. zero caps).
fn merge_settings(current: &GuiSettings, input: &SettingsInput) -> GuiSettings {
    let mut s = current.clone();
    if let Some(u) = &input.coordinator_url {
        s.coordinator_url = u.trim().to_string();
    }
    if let Some(k) = &input.public_key_hex {
        s.public_key_hex = k.trim().to_string();
    }
    if let Some(c) = input.concurrency {
        s.concurrency = c;
    }
    if let Some(d) = input.dry_run {
        s.dry_run = d;
    }
    if let Some(caps) = &input.capabilities {
        if let Some(v) = caps.examination {
            s.capabilities.examination = v;
        }
        if let Some(v) = caps.ingest {
            s.capabilities.ingest = v;
        }
        if let Some(v) = caps.alt_source {
            s.capabilities.alt_source = v;
        }
        if let Some(v) = caps.state_walk {
            s.capabilities.state_walk = v;
        }
        if let Some(v) = caps.search {
            s.capabilities.search = v;
        }
        if let Some(v) = caps.generic {
            s.capabilities.generic = v;
        }
    }
    if let Some(sched) = &input.schedule {
        if let Some(v) = sched.enabled {
            s.schedule.enabled = v;
        }
        if let Some(v) = &sched.active_from {
            s.schedule.active_from = v.trim().to_string();
        }
        if let Some(v) = &sched.active_until {
            s.schedule.active_until = v.trim().to_string();
        }
    }
    // Launch-at-login: absent keeps the stored intent (a dialog that never
    // renders the control — or a partial save — must not touch it);
    // present replaces it.
    if let Some(a) = input.autostart {
        s.autostart = a;
    }
    // Impersonation: absent keeps the stored flag; present replaces.
    if let Some(v) = input.impersonate {
        s.impersonate = v;
    }
    // Web dashboard persisted config (WD-1): absent keeps whatever is
    // stored (a partial save from a dialog that never rendered the section
    // must not clobber it); present replaces. Port sanity is validate()'s
    // job — never clamped here; the host trims like coordinator_url and an
    // empty value means localhost-only.
    if let Some(v) = input.web_dashboard_enabled {
        s.web_dashboard_enabled = v;
    }
    if let Some(v) = input.web_dashboard_port {
        s.web_dashboard_port = v;
    }
    if let Some(h) = &input.web_dashboard_host {
        s.web_dashboard_host = h.trim().to_string();
    }
    // FE-CAW-BASEPATH: Some replaces (Some("") = unset — root serve); the
    // merged value still has to pass validate_serve_base_path in validate().
    if let Some(v) = &input.web_dashboard_serve_base_path {
        s.web_dashboard_serve_base_path = match v.trim() {
            "" => None,
            trimmed => Some(trimmed.to_string()),
        };
    }
    if let Some(lm) = &input.local_model {
        if let Some(m) = &lm.mode {
            if let Some(parsed) = settings::LlmMode::parse(m.trim()) {
                s.local_model.mode = parsed;
            }
        }
        if let Some(c) = &lm.cap {
            if let Some(parsed) = settings::ResourceCap::parse(c.trim()) {
                s.local_model.cap = parsed;
            }
        }
        if let Some(e) = &lm.endpoint {
            s.local_model.endpoint = e.trim().to_string();
        }
        if let Some(b) = &lm.llama_server_bin {
            s.local_model.llama_server_bin = b.trim().to_string();
        }
        if let Some(n) = &lm.model_name {
            s.local_model.model_name = n.trim().to_string();
        }
        if let Some(m) = &lm.model_id {
            s.local_model.model_id = m.trim().to_string();
        }
        if let Some(c) = lm.ctx_tokens {
            s.local_model.ctx_tokens = c;
        }
    }
    // classify follows the model mode, and endpoints normalize to /v1 —
    // before validate enforces the invariant.
    s.normalize_local_model();
    s
}

fn slot_out(i: usize, act: &SlotActivity, targets: &HashMap<String, String>) -> SlotOut {
    let (activity, chunk_id, chunk_type) = match act {
        SlotActivity::Polling => ("polling", None, None),
        SlotActivity::Verifying {
            chunk_id,
            chunk_type,
        } => (
            "verifying",
            Some(chunk_id.clone()),
            Some(chunk_type.as_str().to_string()),
        ),
        SlotActivity::Executing {
            chunk_id,
            chunk_type,
        } => (
            "executing",
            Some(chunk_id.clone()),
            Some(chunk_type.as_str().to_string()),
        ),
        SlotActivity::Submitting { chunk_id } => ("submitting", Some(chunk_id.clone()), None),
        SlotActivity::Stopped => ("stopped", None, None),
    };
    let target_key = chunk_id.as_ref().and_then(|id| targets.get(id)).cloned();
    SlotOut {
        slot: i as u32,
        activity,
        chunk_id,
        chunk_type,
        target_key,
    }
}

/// The settings dialog payload — shared verbatim by the `get_settings_view`
/// command and the web dashboard's GET /api/settings-view (WD-1), so the
/// secret scrubbing (api_key presence-only, contract-key tail) has exactly
/// one implementation.
pub(crate) fn settings_view(st: &AppState) -> SettingsView {
    let s = st.settings_snapshot();
    // The dialog's key field is an "advanced" override on top of the pinned
    // binary key: `configured`/`tail` describe the STORED override (what
    // "leave blank to keep" actually keeps), not the effective resolved key
    // — with the compile-time pin in place the resolved key is never empty,
    // and using it here would mislabel a blank field as an existing entry.
    // The run loop's build_config keeps resolving the full chain.
    let stored_key = s.public_key_hex.trim().to_string();
    // RT2 F3a: presence is what Start would actually load (per-host file,
    // or the legacy fallback when the URL is the historical default); the
    // displayed path names whichever file currently backs that identity,
    // else the per-host path a future register will write.
    let per_host = st.creds_path();
    let legacy = st.legacy_creds_path();
    let creds_present = st.credentials().is_some();
    let credentials_path = if per_host.exists() || !legacy.exists() {
        per_host
    } else {
        legacy
    };
    let staging_mode = AppState::staging_mode(&s);
    SettingsView {
        coordinator_url: s.coordinator_url,
        concurrency: s.concurrency,
        dry_run: s.dry_run,
        capabilities: s.capabilities.clone(),
        schedule: s.schedule.clone(),
        autostart: s.autostart,
        impersonate: s.impersonate,
        // WD-1 mirror of the persisted dashboard config. Same wire contract
        // as every other view field: flat snake_case keys, exactly what the
        // webview JS reads (grep both sides — settings-util.js consumes the
        // snake_case shapes). enabled/port/host are writable through
        // save_settings' partial merge (validated; applies at next launch);
        // the password stays out-of-band (web_dashboard_auth.json) and only
        // its presence flag appears here.
        web_dashboard_enabled: s.web_dashboard_enabled,
        web_dashboard_port: s.web_dashboard_port,
        web_dashboard_host: s.web_dashboard_host.clone(),
        web_dashboard_serve_base_path: s.web_dashboard_serve_base_path.clone(),
        web_dashboard_password_set: web_auth::password_present(&st.data_dir),
        webauthn_credentials: web_auth::list_credentials(&st.data_dir)
            .into_iter()
            .map(|c| WebAuthnCredView {
                label: c.label,
                created_at: c.created_at,
            })
            .collect(),
        staging_mode,
        public_key_configured: !stored_key.is_empty(),
        public_key_tail: if stored_key.len() >= 6 {
            stored_key[stored_key.len() - 6..].to_string()
        } else {
            String::new()
        },
        data_dir: st.data_dir.display().to_string(),
        credentials_path: credentials_path.display().to_string(),
        credentials_present: creds_present,
        client_id: st.credentials().map(|c| c.client_id),
        local_model: s.local_model.clone(),
        bundled_models: sidecar::bundled_models()
            .into_iter()
            .map(|m| BundledModelOut {
                id: m.id,
                label: m.label,
                quant: m.quant,
                bytes: m.bytes_hint,
                license: m.license,
            })
            .collect(),
        llm: llm_view(st),
    }
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn get_status(app: AppHandle) -> UiStatus {
    let st = app.state::<Arc<AppState>>();
    // CAW-BRIDGE-1: the webview poller is a probe trigger like the web
    // dashboard's, so the shared state stays fresh even with no browser
    // open. Gated on the dashboard flag inside refresh.
    operator_bridge::refresh(&st).await;
    status_payload(&st)
}

/// The status payload the webview polls — shared verbatim with the web
/// dashboard's GET /api/status (WD-1): one builder, one shape, so the HTTP
/// surface can never drift from the Tauri surface.
pub fn status_payload(st: &AppState) -> UiStatus {
    let phase = st.phase();
    let settings = st.settings_snapshot();
    let error = guard(&st.last_error).clone();

    let (stats, slots, live_tail_secs) = {
        let active = guard(&st.active);
        match active.as_ref() {
            Some(run) => {
                let snap = run.stats.snapshot();
                let targets = guard(&st.lease_targets);
                let slots = snap
                    .slots
                    .iter()
                    .enumerate()
                    .map(|(i, a)| slot_out(i, a, &targets))
                    .collect();
                // Finished Runner → use the uptime frozen at completion;
                // snapshot().uptime is Instant-based and would tick forever.
                let uptime_secs = if run.finished {
                    run.final_uptime_secs
                } else {
                    snap.uptime.as_secs()
                };
                let live_tail = if run.finished {
                    0
                } else {
                    uptime_secs
                        .saturating_sub(st.runtime_prev_uptime.load(Ordering::Relaxed))
                        .min(RUNTIME_MAX_TICK_SECS)
                };
                (
                    Some(StatsOut {
                        chunks_completed: snap.chunks_completed,
                        chunks_failed: snap.chunks_failed,
                        chunks_verified: snap.chunks_verified,
                        bytes_staged: snap.bytes_staged,
                        uptime_secs,
                    }),
                    slots,
                    live_tail,
                )
            }
            None => (None, Vec::new(), 0),
        }
    };

    UiStatus {
        phase: phase.as_str(),
        error,
        coordinator_ok: match st.coordinator_ok.load(Ordering::Relaxed) {
            0 => None,
            1 => Some(true),
            _ => Some(false),
        },
        last_health_ok_ms: match st.last_health_ok_ms.load(Ordering::Relaxed) {
            0 => None,
            v => Some(v),
        },
        dry_run: settings.dry_run,
        concurrency: settings.concurrency,
        pause_reason: match st.pause_reason.load(Ordering::Relaxed) {
            PAUSE_USER if phase == Phase::Paused => Some("user"),
            PAUSE_SECURITY_UPDATE if phase == Phase::Paused => Some("security_update"),
            PAUSE_SCHEDULE if phase == Phase::Paused => Some("schedule"),
            _ => None,
        },
        schedule_enabled: settings.schedule.enabled,
        security_update_required: crate::update::security_update_pending(&st.data_dir).is_some(),
        schedule_in_window: st.in_window_now(),
        total_runtime_secs: st.runtime_total.load(Ordering::Relaxed) + live_tail_secs,
        staging: AppState::staging_mode(&settings),
        // Adoption-aware (RT2 F3a): the identity the run loop would use,
        // not merely whether one particular file exists.
        credentials_present: st.credentials().is_some(),
        client_id: st.credentials().map(|c| c.client_id),
        stats,
        slots,
        client_version: lh_contributor_client::client_version(),
        gui_version: env!("CARGO_PKG_VERSION"),
        llm: llm_view(st),
        operator_bridge: st.operator_bridge.snapshot(),
    }
}

#[tauri::command]
pub async fn start_contributor(app: AppHandle) -> Result<(), String> {
    let st = app.state::<Arc<AppState>>();
    st.reset_restore_ladder();
    begin_run(st.inner()).await
}

#[tauri::command]
pub fn pause_contributor(app: AppHandle) -> Result<(), String> {
    app.state::<Arc<AppState>>().pause_user()
}

#[tauri::command]
pub async fn resume_contributor(app: AppHandle) -> Result<(), String> {
    let st = app.state::<Arc<AppState>>();
    match st.phase() {
        Phase::Running | Phase::Starting | Phase::Stopping => {
            Err("contributor loop already active — use Pause".to_string())
        }
        _ => {
            st.reset_restore_ladder();
            begin_run(st.inner()).await
        }
    }
}

#[tauri::command]
pub async fn register_client(app: AppHandle) -> Result<String, String> {
    let st = app.state::<Arc<AppState>>();
    if matches!(
        st.phase(),
        Phase::Running | Phase::Starting | Phase::Stopping
    ) {
        return Err("pause the contributor loop before re-registering".to_string());
    }
    // Local Model gate: the llm capability — and with it classify leases —
    // is declared ONLY when a mode is enabled AND the endpoint probe is
    // healthy. Mode None skips every sidecar path: byte-identical pre-change
    // behavior (plain all-capabilities register request, `llm: null`).
    let llm_cfg = match st
        .ensure_llm_ready(Duration::from_secs(SIDECAR_MONITOR_HEALTH_SECS))
        .await
    {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let api = st.api_client()?;
    let creds = if st.settings_snapshot().local_model.mode == LlmMode::None {
        api.register(&register_request())
            .await
            .map_err(|e| format!("register failed: {e}"))?
    } else {
        // The declared capability must match what `Config.llm` will carry at
        // Start — capability advertisement and execution ability can never
        // diverge (DESIGN.md: the tracker never leases classify without it).
        let cap = match &llm_cfg {
            Some(l) => l.capability.clone(),
            // Only a concurrent settings save can clear the gate mid-register;
            // fall back to the persisted shape build_llm_config defines so the
            // declaration still matches what Start would build.
            None => st.build_llm_config().map(|c| c.capability).ok_or_else(|| {
                "the Local Model mode changed mid-register — press Register again".to_string()
            })?,
        };
        api.register(&register_request_with_llm(Some(&cap)))
            .await
            .map_err(|e| format!("register failed: {e}"))?
    };
    let path = save_credentials(
        &st.data_dir,
        &st.settings_snapshot().coordinator_url,
        &creds,
    )
    .map_err(|e| format!("could not persist credentials: {e}"))?;
    *guard(&st.last_error) = None;
    if st.phase() == Phase::Error {
        st.set_phase(Phase::Idle);
    }
    Ok(format!(
        "registered as {} (credentials saved to {})",
        creds.client_id,
        path.display()
    ))
}

/// Remove the warrior identity locally (see `AppState::unregister_identity`
/// for what "best-effort server-side" means against a coordinator with no
/// revoke endpoint).
#[tauri::command]
pub fn unregister_identity(app: AppHandle) -> Result<String, String> {
    app.state::<Arc<AppState>>().unregister_identity()
}

#[tauri::command]
pub async fn check_coordinator(app: AppHandle, url: Option<String>) -> Result<String, String> {
    let st = app.state::<Arc<AppState>>();
    // Draft override: a coordinator URL typed but not yet saved is invisible
    // to the saved snapshot — validate exactly like save and probe the draft.
    let api = match url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(draft_url) => {
            if !draft_url.starts_with("http://") && !draft_url.starts_with("https://") {
                return Err("coordinator URL must start with http:// or https://".to_string());
            }
            url::Url::parse(draft_url)
                .map_err(|_| "coordinator URL is not a valid URL".to_string())?;
            // Same plain-HTTP rule as save: the probe itself sends nothing
            // but /health, yet accepting here would bless a URL the save
            // rejects (RT2 F3).
            if draft_url.starts_with("http://") && !sidecar::is_loopback_url(draft_url) {
                return Err(
                    "non-HTTPS coordinator URLs are only allowed for loopback/localhost (127.0.0.1, [::1], localhost)".to_string(),
                );
            }
            ApiClient::new(draft_url, Duration::from_secs(10))
                .map_err(|e| format!("bad coordinator URL: {e}"))?
        }
        None => st.api_client()?,
    };
    match api.health().await {
        Ok(h) => {
            st.coordinator_ok.store(1, Ordering::Relaxed);
            st.last_health_ok_ms.store(now_ms(), Ordering::Relaxed);
            Ok(format!("coordinator healthy (server time {})", h.time))
        }
        Err(e) => {
            st.coordinator_ok.store(2, Ordering::Relaxed);
            Err(format!("coordinator unreachable: {e}"))
        }
    }
}

/// Settings ▸ Local Model ▸ "Download model" — Auto-configure starts this
/// automatically on first enable; this is the explicit/retry path. Progress
/// streams into the model status row via the status poll.
#[tauri::command]
pub fn download_local_model(app: AppHandle) -> Result<String, String> {
    let st = app.state::<Arc<AppState>>();
    if st.settings_snapshot().local_model.mode != LlmMode::Auto {
        return Err(
            "the bundled model belongs to Auto-configure — Custom endpoint mode uses a server you run"
                .to_string(),
        );
    }
    let spec = st.active_model();
    if sidecar::model_is_ready(&st.data_dir, spec) {
        st.set_lane(LaneStatus::ModelReady, None);
        return Ok(format!(
            "bundled model already downloaded and verified: {}",
            sidecar::model_caption(spec)
        ));
    }
    if st.download_active.load(Ordering::Relaxed) {
        return Ok("download already in progress — the model row shows progress".to_string());
    }
    start_model_download(&st, spec);
    Ok(format!(
        "download started: {} (resumable, sha256-verified)",
        sidecar::model_caption(spec)
    ))
}

/// Settings ▸ Local Model ▸ free-the-disk: removes the verified model, any
/// `.part`, and the download state — and reaps a sidecar that might still
/// hold the file open. The model row flips to model_missing; re-download
/// any time (first enable downloads again automatically).
#[tauri::command]
pub fn delete_local_model(app: AppHandle) -> Result<String, String> {
    let st = app.state::<Arc<AppState>>();
    if st.download_active.load(Ordering::Relaxed) {
        return Err(
            "a download is in flight — it resumes safely after an app restart; delete once it finishes or stalls"
                .to_string(),
        );
    }
    if st.sidecar_child_alive() {
        st.stop_sidecar();
    }
    let freed = sidecar::delete_model(&st.data_dir, st.active_model());
    let auto = st.settings_snapshot().local_model.mode == LlmMode::Auto;
    st.set_lane(
        if auto {
            LaneStatus::ModelMissing
        } else {
            LaneStatus::Off
        },
        if freed > 0 {
            Some(format!("{} MB freed", freed / 1_048_576))
        } else {
            None
        },
    );
    st.respawn_attempts.store(0, Ordering::Relaxed);
    Ok(if freed > 0 {
        format!("bundled model removed — {} MB freed", freed / 1_048_576)
    } else {
        "no bundled model was on disk (nothing to remove)".to_string()
    })
}

/// Settings ▸ Local Model ▸ "Check now": probe the effective endpoint and
/// refresh the lane — exactly what Start/Register will see next. Auto mode
/// may bring the sidecar up to answer the probe; while the run loop is not
/// Running the safety monitor reaps it within ~10s (a sidecar lives only
/// while the loop runs). Errors are human sentences.
#[tauri::command]
pub async fn check_local_model(
    app: AppHandle,
    endpoint: Option<String>,
    model: Option<String>,
    api_key: Option<String>,
) -> Result<String, String> {
    let st = app.state::<Arc<AppState>>();
    let mode = st.settings_snapshot().local_model.mode;
    if mode == LlmMode::None {
        return Ok("the Local Model is off — nothing to check".to_string());
    }
    // Draft probe: a Custom-mode endpoint typed but not yet saved is invisible
    // to the saved-snapshot path below ("not probed since the last save").
    // Validate exactly like GuiSettings::validate() — a probe must never be a
    // looser path than a save — and probe WITHOUT touching lane state:
    // nothing here persists, stores, or logs the draft values.
    if let Some(ep) = endpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if mode != LlmMode::Custom {
            return Err("an endpoint override only applies to Custom endpoint mode".to_string());
        }
        if !ep.starts_with("http://") && !ep.starts_with("https://") {
            return Err("endpoint must start with http:// or https://".to_string());
        }
        url::Url::parse(ep).map_err(|_| "endpoint is not a valid URL".to_string())?;
        let base = crate::sidecar::ensure_v1(ep);
        let shown = model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|m| format!(" (model {m})"))
            .unwrap_or_default();
        // Draft key takes the draft path; no typed key falls back to the
        // stored one so Check-now verifies the full credential state either way.
        let key = api_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .map(str::to_owned)
            .or_else(|| crate::settings::read_llm_key(&st.data_dir));
        return match crate::sidecar::probe_endpoint(&base, key.as_deref()).await {
            Ok(()) => Ok(format!(
                "{base} is answering — press Save to keep it; Start/Register will then advertise the search-grading capability{shown}"
            )),
            Err(e) => Err(e),
        };
    }
    let budget = if mode == LlmMode::Auto {
        Duration::from_secs(SIDECAR_MONITOR_HEALTH_SECS)
    } else {
        Duration::from_secs(8)
    };
    match st.ensure_llm_ready(budget).await {
        Ok(Some(cfg)) => Ok(format!(
            "{} is healthy — Start/Register will advertise the search-grading capability ({} · ctx {} tokens){}",
            cfg.base_url,
            cfg.capability.model_family,
            cfg.capability.ctx_tokens,
            if mode == LlmMode::Auto
                && cfg.capability.endpoint_kind == LlmEndpointKind::CustomLocal
            {
                " — reusing a server you already run; the app did not start it and will not kill it"
            } else {
                ""
            }
        )),
        Ok(None) => Err("the Local Model mode changed mid-check — press Check again".to_string()),
        Err(e) => Err(e),
    }
}

/// What "Check for binary updates" reports — the comparison between the
/// installed bin/ build (or the app's pin when nothing is installed) and
/// what upstream llama.cpp's release chain resolves to today. Carries no
/// secrets; installs NOTHING by itself.
#[derive(Serialize)]
pub struct BinaryUpdateOut {
    /// True when the app has a verified llama-server under bin/.
    pub installed: bool,
    /// Tag the app would run today (installed tag, else the pin).
    pub current_tag: String,
    pub latest_tag: String,
    pub latest_asset: String,
    pub latest_bytes: u64,
    /// Strictly newer conforming build than `current_tag`.
    pub update_available: bool,
    /// Matrix backend the resolution used ("cpu" | "vulkan" | "native").
    pub backend: String,
    /// A set Advanced override wins resolution even after an update —
    /// surfaced so the UI can say "an override is set; updates won't
    /// affect what runs until you clear it".
    pub override_set: bool,
}

/// Re-resolve the upstream llama.cpp release chain (marker release →
/// nightly pointer → assets, GitHub-verified digests) and compare against
/// what the app has installed. NEVER switches anything on its own — the
/// user must press install_binary_update. The pinned default stays default.
#[tauri::command]
pub async fn check_binary_update(app: AppHandle) -> Result<BinaryUpdateOut, String> {
    let st = app.state::<Arc<AppState>>();
    let lm = st.settings_snapshot().local_model;
    let backend = st.auto_backend();
    let spec = sidecar::select_pin_spec(backend)?;
    let latest = sidecar::resolve_latest_binary(sidecar::GGML_RELEASES_API, backend).await?;
    let installed = sidecar::load_bin_state(&st.data_dir).filter(|s| s.finished);
    let current_tag = installed
        .as_ref()
        .map(|s| s.tag.clone())
        .unwrap_or_else(|| spec.tag.to_string());
    let update_available = match (
        sidecar::build_number(&latest.tag),
        sidecar::build_number(&current_tag),
    ) {
        (Some(a), Some(b)) => a > b,
        // Non-conforming tags are never auto-compared — stay honest.
        _ => false,
    };
    Ok(BinaryUpdateOut {
        installed: installed.is_some(),
        current_tag,
        latest_tag: latest.tag,
        latest_asset: latest.asset,
        latest_bytes: latest.bytes_hint,
        update_available,
        backend: spec.backend_label.to_string(),
        override_set: !lm.llama_server_bin.trim().is_empty(),
    })
}

/// EXPLICIT user action following check_binary_update: download the current
/// upstream release, verify it against GitHub's own digest, self-check it,
/// and only then promote it into bin/. The old verified install stays
/// intact-and-trusted if anything fails. The app never runs this by itself.
#[tauri::command]
pub async fn install_binary_update(app: AppHandle) -> Result<String, String> {
    let st = app.state::<Arc<AppState>>();
    let backend = st.auto_backend();
    sidecar::select_pin_spec(backend)?; // this box is on the matrix at all
    let latest = sidecar::resolve_latest_binary(sidecar::GGML_RELEASES_API, backend).await?;
    if let Some(s) = sidecar::load_bin_state(&st.data_dir).filter(|s| s.finished) {
        if s.tag == latest.tag {
            return Ok(format!("{} is already installed — nothing to do", s.tag));
        }
    }
    st.set_lane(
        LaneStatus::BinaryDownloading,
        Some(format!(
            "installing llama.cpp {} — verifying {} against GitHub's digest before use",
            latest.tag, latest.asset
        )),
    );
    let result = sidecar::download_binary(&st.data_dir, &latest, |p| {
        let mut lane = guard(&st.lane);
        lane.progress = Some((p.done, p.total));
    })
    .await;
    match result {
        Ok(version) => {
            let mut lane = guard(&st.lane);
            lane.progress = None;
            lane.binary_version = Some(version.clone());
            lane.binary_backend = Some(latest.backend);
            lane.binary_tag = Some(latest.tag.clone());
            lane.detail = None;
            Ok(format!("installed llama.cpp {} — {}", latest.tag, version))
        }
        Err(e) => {
            // download_binary already restored the prior trust record (if a
            // different build was installed and verified, it is intact).
            let mut lane = guard(&st.lane);
            lane.progress = None;
            if sidecar::trusted_binary(&st.data_dir).is_some() {
                lane.status = LaneStatus::BinaryMissing;
                lane.detail = Some(format!(
                    "the update to {} failed: {e} — the previously installed build is still in place and trusted",
                    latest.tag
                ));
                // status name says "missing" for lane plumbing; the detail
                // says plainly that a working build remains.
            } else {
                lane.status = LaneStatus::BinaryMissing;
                lane.detail = Some(e.clone());
            }
            Err(e)
        }
    }
}

/// Explicitly remove the app-installed llama-server: the whole bin/ tree
/// (binary, companion libs, download state). A model file is NEVER touched,
/// and an override/PATH-sourced binary the volunteer installed themselves
/// stays exactly where it is. The pinned build is re-fetched (verified, as
/// always) on the next Start if Auto mode needs it again.
#[tauri::command]
pub fn remove_installed_binary(app: AppHandle) -> Result<String, String> {
    let st = app.state::<Arc<AppState>>();
    if st.sidecar_child_alive() {
        return Err(
            "the local model sidecar is still running — Pause/stop it first, then remove the installed binary"
                .to_string(),
        );
    }
    let was_installed = sidecar::trusted_binary(&st.data_dir).is_some()
        || sidecar::load_bin_state(&st.data_dir).is_some();
    let freed = sidecar::delete_binary(&st.data_dir);
    {
        let mut lane = guard(&st.lane);
        lane.binary_version = None;
        lane.binary_backend = None;
        lane.binary_tag = None;
        lane.progress = None;
    }
    if was_installed {
        Ok(format!(
            "removed the app-installed llama-server ({} MB freed) — Auto mode will re-fetch the pinned build at the next Start",
            freed / 1_000_000
        ))
    } else {
        Ok("no app-installed llama-server to remove — nothing under bin/".to_string())
    }
}

/// Write/remove the OS launch-at-login entry through the autostart plugin
/// (tauri-plugin-autostart 2): an HKCU Run-key value on Windows, an XDG
/// autostart .desktop on Linux (AppImage path resolved by the plugin), a
/// `~/Library/LaunchAgents` LaunchAgent on macOS. `disable()` is a no-op
/// when the entry is already absent (the plugin maps the Windows
/// "value not found" case). Every call is Rust-side — no webview
/// permission needed, so capabilities/default.json stays untouched.
fn apply_autostart(app: &AppHandle, enable: bool) -> Result<(), String> {
    use tauri_plugin_autostart::ManagerExt;
    let manager = app.autolaunch();
    let r = if enable {
        manager.enable()
    } else {
        manager.disable()
    };
    r.map_err(|e| {
        format!(
            "could not {} launch-at-login for this user: {e}",
            if enable { "register" } else { "remove" }
        )
    })
}

#[tauri::command]
pub fn get_settings_view(app: AppHandle) -> SettingsView {
    settings_view(&app.state::<Arc<AppState>>())
}

#[tauri::command]
pub fn save_settings(app: AppHandle, input: SettingsInput) -> Result<SettingsView, FieldError> {
    let st = app.state::<Arc<AppState>>();
    let prev = st.settings_snapshot();
    let s = {
        let merged = merge_settings(&prev, &input);
        merged.validate()?;
        merged
    };
    // API key first: an IO failure must not half-apply a settings save.
    // The value lands ONLY in llm_api_key.json — never settings.json,
    // never a settings view, never the log.
    if let Some(key) = &input.llm_api_key {
        settings::write_llm_key(&st.data_dir, Some(key))
            .map_err(|e| FieldError::new("llm_api_key", e))?;
    }
    // Dashboard password (WD-2): same first-write ordering as the API key,
    // own 0600 file, Argon2id hash only. Any set/remove also revokes every
    // live dashboard session (config changed; unlocks must re-earn).
    if let Some(pw) = &input.web_dashboard_password {
        web_auth::set_password(&st.data_dir, Some(pw))
            .map_err(|e| FieldError::new("web_dashboard_password", e))?;
        crate::web_dashboard::revoke_all_sessions(&app);
    }
    // Launch-at-login intent changed: write the OS entry FIRST. If the OS
    // write fails the save aborts before settings.json is touched, so the
    // file can never advertise an autostart state the OS does not actually
    // have (intent and Run key / autostart .desktop / LaunchAgent stay in
    // lockstep by construction, not by luck).
    if s.autostart != prev.autostart {
        apply_autostart(&app, s.autostart).map_err(|e| FieldError::new("autostart", e))?;
    }
    *guard(&st.settings) = s.clone();
    settings::write(&st.data_dir, &s).map_err(|e| FieldError::new("settings_file", e))?;

    // Local Model lifecycle reaction to the edit — every lane converges
    // from here; the safety monitor relaunches with fresh flags when needed.
    let prev_lm = &prev.local_model;
    let now_lm = &s.local_model;
    let now_auto = now_lm.mode == LlmMode::Auto;
    if prev_lm != now_lm {
        st.respawn_attempts.store(0, Ordering::Relaxed);
        if st.sidecar_child_alive() {
            // Cap/ctx/binary/endpoint/mode changed under a live sidecar:
            // reap it now; the monitor relaunches it with the new flags.
            st.stop_sidecar();
        }
        if now_auto && prev_lm.mode != LlmMode::Auto {
            // First enable: the card's "first enable downloads" step —
            // start the bundled model download immediately so the Settings
            // model row can progress without waiting for Start.
            start_model_download(
                &st,
                sidecar::model_for_id(&now_lm.model_id).unwrap_or(&DEFAULT_MODEL),
            );
        } else if now_auto && prev_lm.model_id != now_lm.model_id {
            // Bundled-model SWITCH (t_10daf382 "Can I AI?" opt-in 9B choice):
            // the new model is an explicit human pick, so kicking its
            // sha256-pinned download here is honoring that choice — the old
            // model's file + record stay on disk (per-model state), and the
            // reap above guarantees the sidecar restarts against the new one.
            start_model_download(
                &st,
                sidecar::model_for_id(&now_lm.model_id).unwrap_or(&DEFAULT_MODEL),
            );
        } else if now_auto {
            let now_spec = sidecar::model_for_id(&now_lm.model_id).unwrap_or(&DEFAULT_MODEL);
            st.set_lane(
                if sidecar::model_is_ready(&st.data_dir, now_spec) {
                    LaneStatus::ModelReady
                } else if st.download_active.load(Ordering::Relaxed) {
                    LaneStatus::Downloading
                } else {
                    LaneStatus::ModelMissing
                },
                None,
            );
        } else {
            st.set_lane(LaneStatus::Off, None);
        }
    }
    // A schedule edit takes effect immediately: politely stop a loop that
    // just fell out of window / start one that just entered it. begin_run
    // is async, so the tick runs on the async runtime.
    let st2: Arc<AppState> = st.inner().clone();
    tauri::async_runtime::spawn(async move {
        schedule_tick(&st2).await;
    });
    Ok(settings_view(&st))
}

/// Subset of the tracker's `/public/stats.json` rendered on the community
/// line. Every field defaults to 0 so endpoint drift can't break the GUI.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CommunityStats {
    #[serde(default)]
    pub chunks_verified: u64,
    #[serde(default)]
    pub chunks_pending: u64,
    #[serde(default)]
    pub chunks_leased: u64,
    #[serde(default)]
    pub warriors_online: u64,
    #[serde(default)]
    pub warriors_total: u64,
    #[serde(default)]
    pub updated_at: i64,
}

async fn fetch_community(url: &str) -> Result<CommunityStats, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let body = resp.text().await.map_err(|e| e.to_string())?;
    serde_json::from_str::<CommunityStats>(&body)
        .map_err(|e| format!("bad /public/stats.json: {e}"))
}

/// Community totals for the dashboard line. The 60 s cache lives here (the
/// frontend polls this every 2 s; only one network hit per minute actually
/// leaves the box). Failures never surface: stale cache if any, else null,
/// which the UI hides.
#[tauri::command]
pub async fn community_stats(app: AppHandle) -> Option<CommunityStats> {
    community_stats_payload(&app.state::<Arc<AppState>>()).await
}

/// Community totals fetch + cache, shared verbatim with the web dashboard's
/// GET /api/community-stats (WD-1).
pub(crate) async fn community_stats_payload(st: &Arc<AppState>) -> Option<CommunityStats> {
    if now_ms() < st.community_next_attempt_ms.load(Ordering::Relaxed) {
        return guard(&st.community).clone();
    }
    if st.community_fetching.swap(true, Ordering::Relaxed) {
        // Another poll is already fetching; serve whatever we have.
        return guard(&st.community).clone();
    }
    let url = format!(
        "{}/public/stats.json",
        st.settings_snapshot().coordinator_url.trim_end_matches('/')
    );
    let result = fetch_community(&url).await;
    st.community_fetching.store(false, Ordering::Relaxed);
    let fresh = now_ms();
    match result {
        Ok(stats) => {
            st.community_next_attempt_ms
                .store(fresh + COMMUNITY_TTL_MS, Ordering::Relaxed);
            *guard(&st.community) = Some(stats.clone());
            Some(stats)
        }
        Err(_) => {
            st.community_next_attempt_ms
                .store(fresh + COMMUNITY_RETRY_MS, Ordering::Relaxed);
            guard(&st.community).clone()
        }
    }
}

#[tauri::command]
pub fn quit_app(app: AppHandle) {
    graceful_shutdown_and_exit(&app);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::{Capabilities, ScheduleCfg};
    use lh_contributor_client::api::ChunkType;
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    /// Serializes tests that mutate the process-global LH_* staging env
    /// vars. std::env is per-process state, and the parallel test threads
    /// raced each other's set/remove — the R2-override assert once ran
    /// after the defaults test had already removed the vars (observed
    /// flake). Poison-tolerant: a panicking holder must not wedge the rest.
    static STAGING_ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn runtime_delta_counts_single_second_ticks() {
        assert_eq!(runtime_delta(10, 11), Some(1));
        assert_eq!(runtime_delta(10, 12), Some(2));
        assert_eq!(runtime_delta(10, 10), None);
        // A new Runner re-anchors uptime smaller than the old session's prev.
        assert_eq!(runtime_delta(4300, 2), None);
        // Implausible jumps (different/newer Runner snapshot) never retro-add.
        assert_eq!(runtime_delta(10, 10_000), None);
    }

    #[test]
    fn lease_attempts_prune_caps_at_max_entries() {
        let dir = std::env::temp_dir().join("lhc-lease-attempts-prune");
        let _ = fs::remove_dir_all(&dir);
        let settings = crate::settings::GuiSettings::defaults_from_env();
        let st = Arc::new(AppState::new(dir.clone(), settings, None));

        // A tracker that keeps supplying failing chunk_ids must not grow the
        // map without bound (cand_9737add).
        for i in 0..(LEASE_ATTEMPTS_MAX_ENTRIES + 50) {
            st.lease_attempts
                .lock()
                .unwrap()
                .insert(format!("chunk-{i}"), 1);
        }
        assert_eq!(
            st.lease_attempts.lock().unwrap().len(),
            LEASE_ATTEMPTS_MAX_ENTRIES + 50
        );

        prune_lease_attempts(&st);

        let n = st.lease_attempts.lock().unwrap().len();
        assert!(
            n <= LEASE_ATTEMPTS_MAX_ENTRIES,
            "map must be capped, got {n}"
        );
        assert_eq!(n, LEASE_ATTEMPTS_MAX_ENTRIES);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn slot_out_resolves_target_key_through_the_cache() {
        let mut targets = HashMap::new();
        targets.insert("c1".to_string(), "Maricopa AZ/parcel-00042".to_string());
        let s = slot_out(
            0,
            &SlotActivity::Executing {
                chunk_id: "c1".to_string(),
                chunk_type: ChunkType::StateWalk,
            },
            &targets,
        );
        assert_eq!(s.activity, "executing");
        assert_eq!(s.chunk_id.as_deref(), Some("c1"));
        assert_eq!(s.chunk_type.as_deref(), Some("state_walk"));
        assert_eq!(s.target_key.as_deref(), Some("Maricopa AZ/parcel-00042"));

        let p = slot_out(1, &SlotActivity::Polling, &targets);
        assert_eq!(p.activity, "polling");
        assert_eq!(p.chunk_id, None);
        assert_eq!(p.target_key, None);

        // Unknown lease degrades to the chunk id (target_key stays None).
        let u = slot_out(
            2,
            &SlotActivity::Submitting {
                chunk_id: "zz".to_string(),
            },
            &targets,
        );
        assert_eq!(u.activity, "submitting");
        assert_eq!(u.chunk_id.as_deref(), Some("zz"));
        assert_eq!(u.target_key, None);
    }

    #[test]
    fn settings_drive_the_run_options_the_lib_consumes() {
        // Capabilities → RunOptions.capabilities mapping, and the merged
        // partial-save shape that save_settings persists.
        let current = GuiSettings {
            coordinator_url: "https://coordinator.test".to_string(),
            public_key_hex: String::new(),
            concurrency: 4,
            dry_run: true,
            capabilities: Capabilities {
                examination: true,
                ingest: true,
                alt_source: false,
                state_walk: false,
                search: false,
                classify: false,
                generic: false,
            },
            schedule: ScheduleCfg::default(),
            local_model: settings::LocalModelCfg::default(),
            autostart: false,
            web_dashboard_enabled: false,
            web_dashboard_port: crate::settings::default_web_dashboard_port(),
            web_dashboard_host: String::new(),
            web_dashboard_serve_base_path: None,
            impersonate: true,
        };
        let input = SettingsInput {
            coordinator_url: None,
            public_key_hex: None,
            concurrency: Some(6),
            dry_run: None,
            capabilities: Some(CapabilitiesIn {
                examination: Some(false),
                ingest: None, // untouched → stays enabled
                alt_source: Some(true),
                state_walk: None,
                search: Some(true),
                generic: None,
            }),
            schedule: Some(ScheduleIn {
                enabled: Some(true),
                active_from: Some("22:00".to_string()),
                active_until: Some("06:00".to_string()),
            }),
            local_model: None,
            autostart: None,
            llm_api_key: None,
            web_dashboard_password: None,
            web_dashboard_enabled: None,
            web_dashboard_port: None,
            web_dashboard_host: None,
            web_dashboard_serve_base_path: None,
            impersonate: None,
        };
        let merged = merge_settings(&current, &input);
        assert!(merged.validate().is_ok());
        assert_eq!(merged.concurrency, 6);
        assert_eq!(
            merged.capabilities.enabled_list(),
            vec![ChunkType::Ingest, ChunkType::AltSource, ChunkType::Search]
        );
        assert_eq!(merged.schedule.active_from, "22:00");

        // Turning EVERY capability off fails validation (the lib bails on an
        // empty RunOptions.capabilities — the GUI must refuse it earlier).
        let off = SettingsInput {
            capabilities: Some(CapabilitiesIn {
                examination: Some(false),
                ingest: Some(false),
                alt_source: Some(false),
                state_walk: Some(false),
                search: Some(false),
                generic: None,
            }),
            coordinator_url: None,
            public_key_hex: None,
            concurrency: None,
            dry_run: None,
            schedule: None,
            local_model: None,
            autostart: None,
            llm_api_key: None,
            web_dashboard_password: None,
            web_dashboard_enabled: None,
            web_dashboard_port: None,
            web_dashboard_host: None,
            web_dashboard_serve_base_path: None,
            impersonate: None,
        };
        let merged_off = merge_settings(&current, &off);
        assert_eq!(merged_off.validate().unwrap_err().field, "capabilities");
    }

    /// VOLUN-STAGE parity with the lib: with no presign/R2 env, a real run
    /// resolves to Worker staging through the configured coordinator. The
    /// 0.1.7 regression shipped the lib fix but left this GUI copy defaulting
    /// to Local, which `Runner::new` refuses with the "real runs stage blobs"
    /// error.
    #[test]
    fn real_run_staging_defaults_to_worker_through_the_coordinator() {
        let _env = STAGING_ENV_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        std::env::remove_var("LH_UPLOAD_PRESIGN_TEMPLATE");
        std::env::remove_var("LH_R2_BUCKET");
        std::env::remove_var("LH_R2_ACCESS_KEY_ID");
        std::env::remove_var("LH_R2_SECRET_ACCESS_KEY");
        std::env::remove_var("LH_R2_ENDPOINT");
        std::env::remove_var("LH_R2_ACCOUNT_ID");
        assert!(
            matches!(
                AppState::staging_from_env("https://coordinator.test"),
                StagingConfig::Worker { ref coordinator_url }
                    if coordinator_url == "https://coordinator.test"
            ),
            "real runs with no env must default to Worker staging"
        );
    }

    #[test]
    fn presign_and_r2_env_still_override_the_worker_default() {
        let _env = STAGING_ENV_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        std::env::set_var("LH_UPLOAD_PRESIGN_TEMPLATE", "https://p.test/up/{key}");
        assert!(matches!(
            AppState::staging_from_env("https://coordinator.test"),
            StagingConfig::PresignTemplate { .. }
        ));
        std::env::remove_var("LH_UPLOAD_PRESIGN_TEMPLATE");

        std::env::set_var("LH_R2_BUCKET", "b");
        std::env::set_var("LH_R2_ACCESS_KEY_ID", "ak");
        std::env::set_var("LH_R2_SECRET_ACCESS_KEY", "sk");
        std::env::set_var("LH_R2_ACCOUNT_ID", "acct");
        assert!(matches!(
            AppState::staging_from_env("https://coordinator.test"),
            StagingConfig::R2 { .. }
        ));
        std::env::remove_var("LH_R2_BUCKET");
        std::env::remove_var("LH_R2_ACCESS_KEY_ID");
        std::env::remove_var("LH_R2_SECRET_ACCESS_KEY");
        std::env::remove_var("LH_R2_ACCOUNT_ID");
    }

    #[test]
    fn staging_mode_reports_dry_run_local_and_worker_default() {
        let _env = STAGING_ENV_LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        std::env::remove_var("LH_UPLOAD_PRESIGN_TEMPLATE");
        std::env::remove_var("LH_R2_BUCKET");
        std::env::remove_var("LH_R2_ACCESS_KEY_ID");
        std::env::remove_var("LH_R2_SECRET_ACCESS_KEY");
        std::env::remove_var("LH_R2_ENDPOINT");
        std::env::remove_var("LH_R2_ACCOUNT_ID");
        let base = GuiSettings {
            coordinator_url: "https://coordinator.test".to_string(),
            public_key_hex: String::new(),
            concurrency: 2,
            dry_run: false,
            capabilities: Capabilities {
                examination: true,
                ingest: true,
                alt_source: false,
                state_walk: false,
                search: false,
                classify: false,
                generic: false,
            },
            schedule: ScheduleCfg::default(),
            local_model: settings::LocalModelCfg::default(),
            autostart: false,
            web_dashboard_enabled: false,
            web_dashboard_port: crate::settings::default_web_dashboard_port(),
            web_dashboard_host: String::new(),
            web_dashboard_serve_base_path: None,
            impersonate: true,
        };
        assert_eq!(
            AppState::staging_mode(&base),
            "staging: coordinator upload",
            "real runs no longer refuse to start without env"
        );
        let mut dry = base.clone();
        dry.dry_run = true;
        assert_eq!(AppState::staging_mode(&dry), "staging: local (dry run)");
    }

    #[test]
    fn merged_model_id_canonicalizes_to_the_pinned_menu() {
        let base = GuiSettings {
            coordinator_url: "https://coordinator.test".to_string(),
            public_key_hex: String::new(),
            concurrency: 2,
            dry_run: true,
            capabilities: Capabilities::default(),
            schedule: ScheduleCfg::default(),
            local_model: settings::LocalModelCfg::default(),
            autostart: false,
            web_dashboard_enabled: false,
            web_dashboard_port: crate::settings::default_web_dashboard_port(),
            web_dashboard_host: String::new(),
            web_dashboard_serve_base_path: None,
            impersonate: true,
        };
        let input_for = |model_id: &str| SettingsInput {
            coordinator_url: None,
            public_key_hex: None,
            concurrency: None,
            dry_run: None,
            capabilities: None,
            schedule: None,
            local_model: Some(LocalModelIn {
                mode: Some("auto".to_string()),
                cap: None,
                model_id: Some(model_id.to_string()),
                endpoint: None,
                llama_server_bin: None,
                model_name: None,
                ctx_tokens: None,
            }),
            llm_api_key: None,
            web_dashboard_password: None,
            web_dashboard_enabled: None,
            web_dashboard_port: None,
            web_dashboard_host: None,
            web_dashboard_serve_base_path: None,
            autostart: None,
            impersonate: None,
        };
        // The 9B opt-in id survives the merge exactly.
        let merged = merge_settings(&base, &input_for(sidecar::LARGE_MODEL.id));
        assert!(merged.validate().is_ok());
        assert_eq!(merged.local_model.model_id, sidecar::LARGE_MODEL.id);
        assert_eq!(merged.local_model.mode, LlmMode::Auto);
        assert!(
            merged.capabilities.classify,
            "auto ⇒ classify (unchanged invariant)"
        );
        // Junk and empty ids can never survive into Auto mode's sidecar path.
        let junk = merge_settings(&base, &input_for("totally-not-a-model"));
        assert_eq!(junk.local_model.model_id, sidecar::DEFAULT_MODEL.id);
        let empty = merge_settings(&base, &input_for("   "));
        assert_eq!(empty.local_model.model_id, sidecar::DEFAULT_MODEL.id);
        // Absent field keeps whatever the current settings say.
        let untouched = merge_settings(
            &GuiSettings {
                local_model: settings::LocalModelCfg {
                    model_id: sidecar::LARGE_MODEL.id.to_string(),
                    ..settings::LocalModelCfg::default()
                },
                ..base.clone()
            },
            &SettingsInput {
                local_model: Some(LocalModelIn {
                    model_id: None,
                    mode: Some("auto".to_string()),
                    cap: None,
                    endpoint: None,
                    llama_server_bin: None,
                    model_name: None,
                    ctx_tokens: None,
                }),
                coordinator_url: None,
                public_key_hex: None,
                concurrency: None,
                dry_run: None,
                capabilities: None,
                schedule: None,
                llm_api_key: None,
                web_dashboard_password: None,
                web_dashboard_enabled: None,
                web_dashboard_port: None,
                web_dashboard_host: None,
                web_dashboard_serve_base_path: None,
                autostart: None,
                impersonate: None,
            },
        );
        assert_eq!(untouched.local_model.model_id, sidecar::LARGE_MODEL.id);
    }

    #[test]
    fn merge_autostart_absent_keeps_intent_present_replaces_it() {
        // An unrelated partial save (no autostart key) must leave the
        // launch-at-login intent exactly as stored — the OS entry belongs
        // to the human's checkbox, not to every settings write.
        let base = GuiSettings {
            coordinator_url: "https://coordinator.test".to_string(),
            public_key_hex: String::new(),
            concurrency: 2,
            dry_run: true,
            capabilities: Capabilities::default(),
            schedule: ScheduleCfg::default(),
            local_model: settings::LocalModelCfg::default(),
            autostart: true,
            web_dashboard_enabled: false,
            web_dashboard_port: crate::settings::default_web_dashboard_port(),
            web_dashboard_host: String::new(),
            web_dashboard_serve_base_path: None,
            impersonate: true,
        };
        let input = |autostart: Option<bool>| SettingsInput {
            coordinator_url: None,
            public_key_hex: None,
            concurrency: None,
            dry_run: None,
            capabilities: None,
            schedule: None,
            local_model: None,
            autostart,
            llm_api_key: None,
            web_dashboard_password: None,
            web_dashboard_enabled: None,
            web_dashboard_port: None,
            web_dashboard_host: None,
            web_dashboard_serve_base_path: None,
            impersonate: None,
        };
        assert!(
            merge_settings(&base, &input(None)).autostart,
            "absent keeps true"
        );
        assert!(!merge_settings(&base, &input(Some(false))).autostart);
        let off_base = GuiSettings {
            autostart: false,
            ..base.clone()
        };
        assert!(merge_settings(&off_base, &input(Some(true))).autostart);
    }

    #[test]
    fn merge_impersonate_absent_keeps_present_replaces_it() {
        // Fetch-lane toggle follows the same merge discipline as autostart:
        // a partial save from a dialog that never rendered the toggle must
        // not silently flip the stored lane; Some replaces it.
        let base = GuiSettings {
            coordinator_url: "https://coordinator.test".to_string(),
            public_key_hex: String::new(),
            concurrency: 2,
            dry_run: true,
            capabilities: Capabilities::default(),
            schedule: ScheduleCfg::default(),
            local_model: settings::LocalModelCfg::default(),
            autostart: false,
            impersonate: true,
            web_dashboard_enabled: false,
            web_dashboard_port: crate::settings::default_web_dashboard_port(),
            web_dashboard_host: String::new(),
            web_dashboard_serve_base_path: None,
        };
        let input = |v: Option<bool>| SettingsInput {
            coordinator_url: None,
            public_key_hex: None,
            concurrency: None,
            dry_run: None,
            capabilities: None,
            schedule: None,
            local_model: None,
            autostart: None,
            impersonate: v,
            llm_api_key: None,
            web_dashboard_password: None,
            web_dashboard_enabled: None,
            web_dashboard_port: None,
            web_dashboard_host: None,
            web_dashboard_serve_base_path: None,
        };
        assert!(
            merge_settings(&base, &input(None)).impersonate,
            "absent keeps stored ON"
        );
        assert!(!merge_settings(&base, &input(Some(false))).impersonate);
        let off = GuiSettings {
            impersonate: false,
            ..base.clone()
        };
        assert!(
            !merge_settings(&off, &input(None)).impersonate,
            "absent keeps stored OFF"
        );
        let back_on = merge_settings(&off, &input(Some(true)));
        assert!(back_on.impersonate);
        assert!(back_on.validate().is_ok());
    }

    #[test]
    fn merge_web_dashboard_config_set_keep_and_reject_invalid_port() {
        // CUA-4: the dialog's WEB DASHBOARD controls ride the same
        // partial-merge contract as every other field — absent keeps the
        // persisted config, present replaces it, the host trims like
        // coordinator_url (empty stays empty = localhost-only), and an
        // insane port is a FieldError on the field, never silently clamped
        // (port 0 would bind an ephemeral port the tray URL could never
        // name).
        let base = GuiSettings {
            coordinator_url: "https://coordinator.test".to_string(),
            public_key_hex: String::new(),
            concurrency: 2,
            dry_run: true,
            capabilities: Capabilities::default(),
            schedule: ScheduleCfg::default(),
            local_model: settings::LocalModelCfg::default(),
            autostart: false,
            web_dashboard_enabled: false,
            web_dashboard_port: crate::settings::default_web_dashboard_port(),
            web_dashboard_host: String::new(),
            web_dashboard_serve_base_path: None,
            impersonate: true,
        };
        let input = |enabled: Option<bool>, port: Option<u16>, host: Option<&str>| SettingsInput {
            coordinator_url: None,
            public_key_hex: None,
            concurrency: None,
            dry_run: None,
            capabilities: None,
            schedule: None,
            local_model: None,
            autostart: None,
            llm_api_key: None,
            web_dashboard_password: None,
            web_dashboard_enabled: enabled,
            web_dashboard_port: port,
            web_dashboard_host: host.map(|h| h.to_string()),
            web_dashboard_serve_base_path: None,
            impersonate: None,
        };

        // Absent fields keep the persisted config exactly.
        let untouched = merge_settings(&base, &input(None, None, None));
        assert!(!untouched.web_dashboard_enabled);
        assert_eq!(
            untouched.web_dashboard_port,
            crate::settings::default_web_dashboard_port()
        );
        assert_eq!(untouched.web_dashboard_host, "");

        // Present fields replace; the host trims like coordinator_url.
        let set = merge_settings(
            &base,
            &input(Some(true), Some(8421), Some("  box.example.test  ")),
        );
        assert!(set.validate().is_ok());
        assert!(set.web_dashboard_enabled);
        assert_eq!(set.web_dashboard_port, 8421);
        assert_eq!(set.web_dashboard_host, "box.example.test");
        // A whitespace-only host merges to empty (localhost-only) and the
        // merged settings still validate.
        let local_only = merge_settings(&base, &input(Some(true), None, Some("   ")));
        assert_eq!(local_only.web_dashboard_host, "");
        assert!(local_only.validate().is_ok());

        // Port 0 never yields a valid save — FieldError names the field.
        let zero = merge_settings(&base, &input(None, Some(0), None));
        assert_eq!(zero.validate().unwrap_err().field, "web_dashboard_port");
        // A present port lands verbatim in the merge result (no clamp).
        let kept = merge_settings(&base, &input(Some(true), Some(8421), None));
        assert_eq!(kept.web_dashboard_port, 8421);
        assert!(kept.validate().is_ok());
    }

    /// Minimal HTTP coordinator stand-in (no external deps): /health,
    /// /v1/register, /v1/lease (always `backoff_sec:1`), counting every hit
    /// and remembering the last lease request body.
    struct FakeCoord {
        base_url: String,
        lease_hits: Arc<AtomicUsize>,
        register_hits: Arc<AtomicUsize>,
        last_lease_body: Arc<Mutex<String>>,
    }

    fn spawn_fake_coordinator() -> FakeCoord {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake coordinator");
        let port = listener.local_addr().expect("port").port();
        let lease_hits = Arc::new(AtomicUsize::new(0));
        let register_hits = Arc::new(AtomicUsize::new(0));
        let last_lease_body = Arc::new(Mutex::new(String::new()));
        let (lh, rh, lb) = (
            lease_hits.clone(),
            register_hits.clone(),
            last_lease_body.clone(),
        );
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                    continue;
                }
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let t = line.trim();
                    if t.is_empty() {
                        break;
                    }
                    if let Some(v) = t
                        .strip_prefix("Content-Length:")
                        .or_else(|| t.strip_prefix("content-length:"))
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body);
                }
                let body_text = String::from_utf8_lossy(&body).to_string();
                let (status, reason, resp_body) = if request_line.starts_with("GET /health") {
                    (
                        200u16,
                        "OK",
                        r#"{"ok":true,"time":1731700000000}"#.to_string(),
                    )
                } else if request_line.starts_with("POST /v1/register") {
                    rh.fetch_add(1, Ordering::Relaxed);
                    (
                        200,
                        "OK",
                        r#"{"client_id":"test-warrior-0001","auth_token":"test-token-0001"}"#
                            .to_string(),
                    )
                } else if request_line.starts_with("POST /v1/lease") {
                    lh.fetch_add(1, Ordering::Relaxed);
                    *lb.lock().expect("lease body lock") = body_text;
                    (200, "OK", r#"{"backoff_sec":1}"#.to_string())
                } else {
                    (404, "Not Found", r#"{"error":"not found"}"#.to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        FakeCoord {
            base_url: format!("http://127.0.0.1:{port}"),
            lease_hits,
            register_hits,
            last_lease_body,
        }
    }

    /// End-to-end lifecycle against the fake coordinator: the exact
    /// begin_run / pause_user code paths the Start/Resume commands and the
    /// tray menu call. Proves (1) persisted settings drive the lib loop —
    /// lease polls carry only the enabled capabilities and the Runner has
    /// `settings.concurrency` slots; (2) pause stops lease polling politely;
    /// (3) resume restarts polling while reusing the persisted identity
    /// (register hit stays at 1); (4) unregister revokes the local identity.
    #[test]
    fn fake_coordinator_lifecycle_settings_drive_loop_pause_resume_identity() {
        let fake = spawn_fake_coordinator();
        let dir = std::env::temp_dir().join("lhc-gui-lifecycle-test");
        let _ = fs::remove_dir_all(&dir);

        let settings = GuiSettings {
            coordinator_url: fake.base_url.clone(),
            public_key_hex: "ab".repeat(32),
            concurrency: 3,
            dry_run: true,
            capabilities: Capabilities {
                examination: false,
                ingest: true,
                alt_source: false,
                state_walk: false,
                search: true,
                classify: false,
                generic: false,
            },
            schedule: ScheduleCfg::default(),
            // Mode None → the lifecycle under test is the pre-change path:
            // no llm declaration, no sidecar, `Config.llm = None`.
            local_model: settings::LocalModelCfg::default(),
            autostart: false,
            web_dashboard_enabled: false,
            web_dashboard_port: crate::settings::default_web_dashboard_port(),
            web_dashboard_host: String::new(),
            web_dashboard_serve_base_path: None,
            impersonate: true,
        };
        let st = Arc::new(AppState::new(dir.clone(), settings, None));

        tauri::async_runtime::block_on(async {
            let lease_hits = || fake.lease_hits.load(Ordering::Relaxed);
            let register_hits = || fake.register_hits.load(Ordering::Relaxed);

            // 1. Settings → lib run loop.
            begin_run(&st).await.expect("begin_run");
            let deadline = Instant::now() + Duration::from_secs(12);
            while lease_hits() < 3 && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert!(
                lease_hits() >= 3,
                "three slots should each lease-poll, got {}",
                lease_hits()
            );
            assert_eq!(register_hits(), 1, "auto-register exactly once");
            assert!(
                st.creds_path().exists(),
                "register persists credentials (per-host file)"
            );
            let body = fake.last_lease_body.lock().expect("body").clone();
            assert!(
                body.contains(r#""capabilities":["ingest","search"]"#),
                "lease polls must offer only the enabled capabilities; got: {body}"
            );
            assert_eq!(
                st.slot_count(),
                Some(3),
                "settings.concurrency must drive the Runner slot count"
            );

            // 2. Pause politely stops lease polling.
            st.pause_user().expect("pause");
            let deadline = Instant::now() + Duration::from_secs(12);
            loop {
                let p = st.phase();
                if p == Phase::Paused {
                    break;
                }
                if Instant::now() > deadline {
                    panic!("pause did not settle the run (phase {:?})", p);
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let hits_at_pause = lease_hits();
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert_eq!(
                lease_hits(),
                hits_at_pause,
                "a paused loop must not lease-poll"
            );
            assert_eq!(st.pause_reason.load(Ordering::Relaxed), PAUSE_USER);

            // 3. Resume restarts polling and reuses the saved identity.
            begin_run(&st).await.expect("resume");
            // The loop flips Starting → Running asynchronously, and the
            // first post-resume lease hit can outlive any fixed sleep
            // under a loaded runner. Wait for BOTH with a deadline, not a
            // sleep: pausing during Starting is a silent no-op
            // (stop_loop refuses while the loop is not Running).
            let deadline = Instant::now() + Duration::from_secs(12);
            loop {
                if st.phase() == Phase::Running && lease_hits() > hits_at_pause {
                    break;
                }
                if Instant::now() > deadline {
                    panic!("resume must restart lease polling (phase {:?})", st.phase());
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert_eq!(
                register_hits(),
                1,
                "resume must reuse the persisted identity, not re-register"
            );

            // Teardown: stop, then unregister the identity locally. Pause
            // is REFUSED while the loop is Starting/Stopping — retry until
            // it is accepted (a swallowed refusal here left the loop
            // running and unregister panicked 12 s later; observed flake).
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match st.pause_user() {
                    Ok(()) => break,
                    Err(e) if Instant::now() > deadline => {
                        panic!("teardown pause never settled: {e} (phase {:?})", st.phase())
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
                }
            }
            // Wait for the stop to SETTLE (loop thread flips Stopping →
            // Paused after its in-flight lease) — unregister refuses while
            // Stopping. Deadline expiry must panic HERE with the phase, not
            // fall through to a confusing unregister refusal (observed
            // flake: a >12 s settle under a loaded runner).
            loop {
                let p = st.phase();
                if matches!(p, Phase::Paused | Phase::Idle) {
                    break;
                }
                if Instant::now() > deadline {
                    panic!("pause never settled the loop (phase {p:?})");
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let msg = st.unregister_identity().expect("unregister");
            assert!(msg.contains("identity removed locally"));
            assert!(
                !st.creds_path().exists(),
                "unregister must delete the local credentials file (per-host)"
            );
        });
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unregister_refuses_while_the_loop_is_active() {
        let dir = std::env::temp_dir().join("lhc-gui-unregister-test");
        let _ = fs::remove_dir_all(&dir);
        let st = Arc::new(AppState::new(
            dir.clone(),
            GuiSettings::defaults_from_env(),
            None,
        ));
        st.set_phase(Phase::Running);
        assert_eq!(
            st.unregister_identity().unwrap_err(),
            "pause the contributor loop before unregistering"
        );
        st.set_phase(Phase::Idle);
        assert!(st
            .unregister_identity()
            .expect("nothing registered yet")
            .contains("never registered"));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(st.creds_path(), r#"{"client_id":"c","auth_token":"t"}"#)
            .expect("seed creds");
        let msg = st.unregister_identity().expect("unregister");
        assert!(msg.contains("identity removed locally"));
        assert!(!st.creds_path().exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_clears_the_stored_key_override_on_empty_string_only() {
        // RT2 F2: the only wire value that clears the stored override is
        // Some("") (the Remove-stored-key button); None keeps it and a
        // non-empty value replaces it.
        let base = GuiSettings {
            coordinator_url: "https://coordinator.test".to_string(),
            public_key_hex: "ab".repeat(32),
            concurrency: 2,
            dry_run: true,
            capabilities: Capabilities::default(),
            schedule: ScheduleCfg::default(),
            local_model: settings::LocalModelCfg::default(),
            autostart: false,
            web_dashboard_enabled: false,
            web_dashboard_port: crate::settings::default_web_dashboard_port(),
            web_dashboard_host: String::new(),
            web_dashboard_serve_base_path: None,
            impersonate: true,
        };
        let input = |key: Option<&str>| SettingsInput {
            coordinator_url: None,
            public_key_hex: key.map(|s| s.to_string()),
            concurrency: None,
            dry_run: None,
            capabilities: None,
            schedule: None,
            local_model: None,
            autostart: None,
            llm_api_key: None,
            web_dashboard_password: None,
            web_dashboard_enabled: None,
            web_dashboard_port: None,
            web_dashboard_host: None,
            web_dashboard_serve_base_path: None,
            impersonate: None,
        };

        // None (untouched field): the stored override survives.
        assert_eq!(
            merge_settings(&base, &input(None)).public_key_hex,
            "ab".repeat(32),
            "absent keeps the stored override"
        );
        // Some(""): cleared — the merged settings still validate, and the
        // stored field is empty so the effective key falls through the
        // chain (env → pin; that resolution is covered under its env lock
        // by settings.rs's resolved_public_key test).
        let cleared = merge_settings(&base, &input(Some("")));
        assert_eq!(
            cleared.public_key_hex, "",
            "empty string clears the override"
        );
        assert!(cleared.validate().is_ok());
        // Some(<64 hex>): replaces.
        assert_eq!(
            merge_settings(&base, &input(Some("cd".repeat(32).as_str()))).public_key_hex,
            "cd".repeat(32)
        );
    }

    #[test]
    fn credentials_are_bound_to_the_configured_coordinator_host() {
        // RT2 F3a GUI wiring: identity lives per host; the legacy single
        // file is adopted only for the historical default URL and never
        // travels anywhere else; Unregister removes whatever is on disk.
        let dir = std::env::temp_dir().join("lhc-gui-per-host-creds-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("credentials.json"),
            r#"{"client_id":"legacy-c","auth_token":"legacy-t"}"#,
        )
        .expect("seed legacy creds");

        // Default URL: the legacy identity is adopted (Start would reuse it).
        let default_st = Arc::new(AppState::new(
            dir.clone(),
            GuiSettings::defaults_from_env(),
            None,
        ));
        assert!(
            default_st.settings_snapshot().coordinator_url == crate::settings::DEFAULT_COORDINATOR
        );
        assert_eq!(
            default_st
                .credentials()
                .as_ref()
                .map(|c| c.client_id.as_str()),
            Some("legacy-c"),
            "legacy file adopted for the default coordinator"
        );
        assert!(
            default_st.legacy_creds_path().exists(),
            "adoption must not delete legacy data"
        );

        // A different coordinator: NOTHING loads for it — no replay of the
        // old tracker's token, and the legacy file stays untouched.
        let mut other_settings = GuiSettings::defaults_from_env();
        other_settings.coordinator_url = "https://other-tracker.test".to_string();
        let other_st = Arc::new(AppState::new(dir.clone(), other_settings, None));
        assert!(
            other_st.credentials().is_none(),
            "foreign host must not adopt the legacy identity"
        );
        assert!(dir.join("credentials.json").exists());

        // Registering on the new host would write ITS per-host file; both
        // files then vanish together on unregister.
        fs::write(
            other_st.creds_path(),
            r#"{"client_id":"new-c","auth_token":"new-t"}"#,
        )
        .expect("seed per-host creds");
        let msg = other_st.unregister_identity().expect("unregister");
        assert!(msg.contains("identity removed locally"));
        assert!(!other_st.creds_path().exists());
        assert!(
            !other_st.legacy_creds_path().exists(),
            "unregister remains the legacy deleter"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn schedule_gate_and_manual_pause_semantics() {
        let dir = std::env::temp_dir().join("lhc-gui-schedule-test");
        let _ = fs::remove_dir_all(&dir);
        let mut base = GuiSettings::defaults_from_env();
        base.coordinator_url = "http://127.0.0.1:1".to_string(); // unroutable on purpose; begin_run pre-flight only
        base.schedule = ScheduleCfg {
            enabled: true,
            active_from: "09:00".to_string(),
            active_until: "17:00".to_string(),
        };
        let st = Arc::new(AppState::new(dir.clone(), base.clone(), None));

        // in_window_now agrees with the stored schedule + local clock.
        let now_min = {
            let n = Local::now();
            n.hour() * 60 + n.minute()
        };
        assert_eq!(
            st.in_window_now(),
            settings::in_window_minutes(now_min, &base.schedule)
        );

        // pause_reason semantics: user pause records USER; begin_run resets
        // it. (The schedule tick's own stop/resume branch reads the lib's
        // phase — proven above against the fake coordinator.)
        st.set_phase(Phase::Running);
        st.pause_reason.store(PAUSE_SCHEDULE, Ordering::Relaxed);
        let _ = st.stop_loop(PAUSE_SCHEDULE);
        assert_eq!(st.pause_reason.load(Ordering::Relaxed), PAUSE_SCHEDULE);
        st.set_phase(Phase::Idle);
        st.pause_reason.store(0, Ordering::Relaxed);
        assert!(
            st.pause_user().is_err(),
            "pause only acts on a running loop"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sleep_gap_detects_suspend_not_normal_ticks() {
        // Matching clocks — a normal 1 s tick advances both, no wake.
        assert_eq!(
            sleep_gap_secs(Duration::from_secs(30), Duration::from_secs(30)),
            0
        );
        // A suspend freezes the monotonic clock while the wall clock runs,
        // so the gap approximates the sleep duration.
        assert_eq!(
            sleep_gap_secs(Duration::from_secs(3600), Duration::from_secs(5)),
            3595
        );
        // Saturating: a wall step backward is never a wake.
        assert_eq!(
            sleep_gap_secs(Duration::from_secs(0), Duration::from_secs(60)),
            0
        );
        // Past the threshold: a wake.
        assert_eq!(
            sleep_gap_secs(Duration::from_secs(61), Duration::from_secs(0)),
            61
        );
        assert!(sleep_gap_secs(Duration::from_secs(61), Duration::from_secs(0)) > WAKE_GAP_SECS);
        // At the threshold: not > WAKE_GAP_SECS — the boundary is exclusive.
        assert_eq!(
            sleep_gap_secs(Duration::from_secs(60), Duration::from_secs(0)),
            60
        );
        assert!(sleep_gap_secs(Duration::from_secs(60), Duration::from_secs(0)) <= WAKE_GAP_SECS);
    }

    #[test]
    fn wake_notification_dedups_per_pending_version() {
        // Only pending updates get a dedup identity.
        assert_eq!(
            pending_notice_key(&NoticeOut::SecurityRequired {
                version: "0.2.0".to_string(),
                applied: false,
            }),
            Some("security:0.2.0".to_string())
        );
        assert_eq!(
            pending_notice_key(&NoticeOut::NewVersion {
                version: "0.2.1".to_string(),
            }),
            Some("new:0.2.1".to_string())
        );
        // The applied acknowledgment and the trust-lost / content-applied
        // notices are not pending updates.
        assert_eq!(
            pending_notice_key(&NoticeOut::SecurityRequired {
                version: "0.2.0".to_string(),
                applied: true,
            }),
            None
        );
        assert_eq!(pending_notice_key(&NoticeOut::TrustLost), None);
        assert_eq!(
            pending_notice_key(&NoticeOut::ContentApplied {
                version: "0.2.0".to_string()
            }),
            None
        );

        // Dedup decision: first sighting notifies, a repeat of the same
        // version stays silent, a different version notifies again.
        assert_eq!(
            wake_notify_decision(None, Some("k".to_string())),
            Some("k".to_string())
        );
        assert_eq!(wake_notify_decision(Some("k"), Some("k".to_string())), None);
        assert_eq!(
            wake_notify_decision(Some("k1"), Some("k2".to_string())),
            Some("k2".to_string())
        );

        // Wording: security first — the run loop is gated on it, so the
        // body says contributing is paused.
        let (title, body) = notification_text(&NoticeOut::SecurityRequired {
            version: "0.2.0".to_string(),
            applied: false,
        })
        .expect("security notices have text");
        assert_eq!(title, "Security update available");
        assert!(
            body.contains("paused"),
            "security body should say contributing is paused: {body}"
        );
        // An ordinary update is gentler.
        let (title, _) = notification_text(&NoticeOut::NewVersion {
            version: "0.2.1".to_string(),
        })
        .expect("new-version notices have text");
        assert_eq!(title, "Update available");
        // Non-pending notices are never announced.
        assert_eq!(notification_text(&NoticeOut::TrustLost), None);
    }

    #[test]
    fn begin_run_refuses_while_a_security_update_is_pending() {
        let dir = std::env::temp_dir().join("lhc-gui-security-gate");
        let _ = fs::remove_dir_all(&dir);
        let st = Arc::new(AppState::new(
            dir.clone(),
            GuiSettings::defaults_from_env(),
            None,
        ));
        // Stage a pending SECURITY update in the app-update store.
        crate::update::store::save_app_update(
            &dir,
            &crate::update::store::PendingAppUpdate {
                version: "99.0.0".into(),
                target: "linux-x86_64".into(),
                path: "app-update.bin".into(),
                sha256: "00".repeat(64),
                size: 1,
                security: true,
                attempts: 0,
                at_ms: 0,
            },
        )
        .unwrap();
        let err = tauri::async_runtime::block_on(begin_run(&st)).unwrap_err();
        assert!(err.contains("security update"), "gate message: {err}");
        assert_eq!(st.phase(), Phase::Paused);
        assert_eq!(
            st.pause_reason.load(Ordering::Relaxed),
            PAUSE_SECURITY_UPDATE
        );
        let last = guard(&st.last_error).clone().unwrap_or_default();
        assert!(last.contains("security update"), "last_error: {last}");
        assert!(
            !st.loop_wanted_running.load(Ordering::Relaxed),
            "a security-gated start must not set the run intent"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_pause_reason_round_trips_through_status() {
        let dir = std::env::temp_dir().join("lhc-gui-security-gate-status");
        let _ = fs::remove_dir_all(&dir);
        let st = Arc::new(AppState::new(
            dir.clone(),
            GuiSettings::defaults_from_env(),
            None,
        ));
        assert!(!status_payload(&st).security_update_required);
        crate::update::store::save_app_update(
            &dir,
            &crate::update::store::PendingAppUpdate {
                version: "99.0.0".into(),
                target: "linux-x86_64".into(),
                path: "app-update.bin".into(),
                sha256: "00".repeat(64),
                size: 1,
                security: true,
                attempts: 0,
                at_ms: 0,
            },
        )
        .unwrap();
        assert!(status_payload(&st).security_update_required);
        st.set_phase(Phase::Paused);
        st.pause_reason
            .store(PAUSE_SECURITY_UPDATE, Ordering::Relaxed);
        assert_eq!(status_payload(&st).pause_reason, Some("security_update"));
        st.pause_reason.store(PAUSE_USER, Ordering::Relaxed);
        assert_eq!(status_payload(&st).pause_reason, Some("user"));
        st.pause_reason.store(PAUSE_SCHEDULE, Ordering::Relaxed);
        assert_eq!(status_payload(&st).pause_reason, Some("schedule"));
        st.set_phase(Phase::Running);
        assert_eq!(status_payload(&st).pause_reason, None);
        crate::update::store::clear_app_update(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn schedule_watcher_does_not_override_the_security_pause() {
        let dir = std::env::temp_dir().join("lhc-gui-schedule-security");
        let _ = fs::remove_dir_all(&dir);
        let mut base = GuiSettings::defaults_from_env();
        // from == to is always inside the window.
        base.schedule = ScheduleCfg {
            enabled: true,
            active_from: "00:00".to_string(),
            active_until: "00:00".to_string(),
        };
        let st = Arc::new(AppState::new(dir.clone(), base.clone(), None));
        assert!(st.in_window_now());

        // Paused for security with no marker on disk: the schedule resume
        // branch only answers to PAUSE_SCHEDULE, so the security pause is
        // left exactly as it is.
        st.set_phase(Phase::Paused);
        st.pause_reason
            .store(PAUSE_SECURITY_UPDATE, Ordering::Relaxed);
        tauri::async_runtime::block_on(schedule_tick(&st));
        assert_eq!(st.phase(), Phase::Paused);
        assert_eq!(
            st.pause_reason.load(Ordering::Relaxed),
            PAUSE_SECURITY_UPDATE
        );

        // Stage the marker, then let the schedule tick try to resume a
        // PAUSE_SCHEDULE loop: its resume branch calls begin_run, which the
        // security gate refuses — phase stays Paused and the reason is
        // rewritten to PAUSE_SECURITY_UPDATE.
        crate::update::store::save_app_update(
            &dir,
            &crate::update::store::PendingAppUpdate {
                version: "99.0.0".into(),
                target: "linux-x86_64".into(),
                path: "app-update.bin".into(),
                sha256: "00".repeat(64),
                size: 1,
                security: true,
                attempts: 0,
                at_ms: 0,
            },
        )
        .unwrap();
        st.pause_reason.store(PAUSE_SCHEDULE, Ordering::Relaxed);
        tauri::async_runtime::block_on(schedule_tick(&st));
        assert_eq!(st.phase(), Phase::Paused);
        assert_eq!(
            st.pause_reason.load(Ordering::Relaxed),
            PAUSE_SECURITY_UPDATE
        );

        crate::update::store::clear_app_update(&dir).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn security_tick_stops_live_loop_and_resumes_when_resolved() {
        let dir = std::env::temp_dir().join("lhc-gui-security-tick");
        let _ = fs::remove_dir_all(&dir);
        let mut s = GuiSettings::defaults_from_env();
        s.coordinator_url = "http://127.0.0.1:1".to_string(); // unroutable on purpose
        let st = Arc::new(AppState::new(dir.clone(), s, None));
        crate::update::store::save_app_update(
            &dir,
            &crate::update::store::PendingAppUpdate {
                version: "99.0.0".into(),
                target: "linux-x86_64".into(),
                path: "app-update.bin".into(),
                sha256: "00".repeat(64),
                size: 1,
                security: true,
                attempts: 0,
                at_ms: 0,
            },
        )
        .unwrap();

        // A live loop must not keep leasing on a flagged build: the tick
        // politely stops it with the security reason (stop_loop ran).
        st.set_phase(Phase::Running);
        tauri::async_runtime::block_on(security_tick(&st));
        assert_eq!(st.phase(), Phase::Stopping);
        assert_eq!(
            st.pause_reason.load(Ordering::Relaxed),
            PAUSE_SECURITY_UPDATE
        );

        // Notice resolved: the tick resumes the loop through begin_run —
        // past the gate now, so the pause reason resets and the phase moves
        // on. The resumed run targets an unroutable coordinator and dies
        // harmlessly in its spawned task; the assertions only need the loop
        // past the gate.
        crate::update::store::clear_app_update(&dir).unwrap();
        st.set_phase(Phase::Paused);
        st.pause_reason
            .store(PAUSE_SECURITY_UPDATE, Ordering::Relaxed);
        tauri::async_runtime::block_on(security_tick(&st));
        assert_ne!(st.phase(), Phase::Paused);
        assert_eq!(st.pause_reason.load(Ordering::Relaxed), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_restore_tick_self_heals_suspend_death_but_user_pause_stays() {
        let fake = spawn_fake_coordinator();
        let dir = std::env::temp_dir().join("lhc-gui-auto-restore-test");
        let _ = fs::remove_dir_all(&dir);
        let gui_settings = GuiSettings {
            coordinator_url: fake.base_url.clone(),
            public_key_hex: "ab".repeat(32),
            concurrency: 2,
            dry_run: true,
            capabilities: Capabilities {
                examination: false,
                ingest: true,
                alt_source: false,
                state_walk: false,
                search: false,
                classify: false,
                generic: false,
            },
            schedule: ScheduleCfg::default(),
            local_model: settings::LocalModelCfg::default(),
            autostart: false,
            web_dashboard_enabled: false,
            web_dashboard_port: crate::settings::default_web_dashboard_port(),
            web_dashboard_host: String::new(),
            web_dashboard_serve_base_path: None,
            impersonate: true,
        };
        let st = Arc::new(AppState::new(dir.clone(), gui_settings, None));

        tauri::async_runtime::block_on(async {
            let lease_hits = || fake.lease_hits.load(Ordering::Relaxed);
            let register_hits = || fake.register_hits.load(Ordering::Relaxed);

            begin_run(&st).await.expect("begin_run");
            let deadline = Instant::now() + Duration::from_secs(12);
            while (st.phase() != Phase::Running || lease_hits() < 1) && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert!(lease_hits() >= 1, "loop must lease-poll");
            assert_eq!(register_hits(), 1);
            // begin_run persisted the intent.
            assert!(settings::load_runtime(&dir).loop_wanted_running);

            // Simulate suspend death: the run task is gone, phase residue is
            // Idle (a schedule stop settled the task, as the completion hook
            // would after a kill), and the pause reason is NOT user.
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match st.stop_loop(PAUSE_SCHEDULE) {
                    Ok(()) => break,
                    Err(_) if Instant::now() > deadline => {
                        panic!("stop never accepted (phase {:?})", st.phase())
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
                }
            }
            loop {
                if matches!(st.phase(), Phase::Paused | Phase::Idle) {
                    break;
                }
                if Instant::now() > deadline {
                    panic!("stop never settled (phase {:?})", st.phase());
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            st.set_phase(Phase::Idle);
            assert_eq!(
                st.pause_reason.load(Ordering::Relaxed),
                PAUSE_SCHEDULE,
                "not a user pause"
            );
            // The intent flag survives the crash — that is the whole point.
            assert!(st.loop_wanted_running.load(Ordering::Relaxed));

            // One restore tick brings the loop back, identity reused. Start
            // deep in the backoff ladder: only a healthy run period resets it.
            let hits_before = lease_hits();
            st.auto_restore_attempts.store(3, Ordering::Relaxed);
            let last_wait_ticks = AUTO_RESTORE_BACKOFF_SECS[3] / AUTO_RESTORE_POLL_SECS;
            for _ in 1..last_wait_ticks {
                restore_tick(&st).await;
            }
            assert_eq!(st.phase(), Phase::Idle, "no attempt before the delay");
            restore_tick(&st).await;
            assert_eq!(
                st.auto_restore_attempts.load(Ordering::Relaxed),
                4,
                "begin_run Ok alone must not reset the counter"
            );
            let deadline = Instant::now() + Duration::from_secs(12);
            while (st.phase() != Phase::Running || lease_hits() <= hits_before)
                && Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert!(
                lease_hits() > hits_before,
                "auto-restore must restart lease polling (phase {:?})",
                st.phase()
            );
            assert_eq!(register_hits(), 1, "identity reused, not re-registered");

            // A healthy run period clears the count.
            for _ in 0..AUTO_RESTORE_HEALTHY_TICKS {
                restore_tick(&st).await;
            }
            assert_eq!(st.auto_restore_attempts.load(Ordering::Relaxed), 0);

            // A user pause clears the intent; the tick must then never
            // restore — even with phase Idle and a stale non-user reason
            // overwritten by the pause.
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                match st.pause_user() {
                    Ok(()) => break,
                    Err(_) if Instant::now() > deadline => {
                        panic!("user pause never accepted (phase {:?})", st.phase())
                    }
                    Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
                }
            }
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if matches!(st.phase(), Phase::Paused | Phase::Idle) {
                    break;
                }
                if Instant::now() > deadline {
                    panic!("user pause never settled (phase {:?})", st.phase());
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            assert!(
                !settings::load_runtime(&dir).loop_wanted_running,
                "user pause persists the intent OFF"
            );
            st.set_phase(Phase::Idle);
            restore_tick(&st).await;
            tokio::time::sleep(Duration::from_millis(1000)).await;
            assert_eq!(
                st.phase(),
                Phase::Idle,
                "a user-paused loop stays paused across ticks"
            );
        });
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_restore_backs_off_then_parks_after_four_failures() {
        assert_eq!(AUTO_RESTORE_BACKOFF_SECS, [5, 30, 120, 600]);
        // The park branch now gates on coordinator reachability: point the
        // settings at the fake coordinator so the probe answers and the
        // park fires exactly as before the gate existed.
        let fake = spawn_fake_coordinator();
        let dir = std::env::temp_dir().join("lhc-gui-auto-restore-exhaust-test");
        let _ = fs::remove_dir_all(&dir);
        // Every capability off → Runner::new refuses (empty capability set),
        // so begin_run fails SYNCHRONOUSLY — a deterministic failure for the
        // budget test, no network involved.
        let mut s = GuiSettings::defaults_from_env();
        s.coordinator_url = fake.base_url.clone();
        s.capabilities = Capabilities {
            examination: false,
            ingest: false,
            alt_source: false,
            state_walk: false,
            search: false,
            classify: false,
            generic: false,
        };
        let st = Arc::new(AppState::new(dir.clone(), s, None));

        tauri::async_runtime::block_on(async {
            // Intent on, loop dead (Idle): the tick's failure shape.
            st.set_loop_wanted_running(true);
            st.set_phase(Phase::Idle);

            // Each attempt fires only once its delay has passed in ticks.
            for (i, delay_secs) in AUTO_RESTORE_BACKOFF_SECS.iter().enumerate() {
                assert!(
                    st.loop_wanted_running.load(Ordering::Relaxed),
                    "budget not spent after {i} failures"
                );
                for _ in 1..delay_secs / AUTO_RESTORE_POLL_SECS {
                    restore_tick(&st).await;
                }
                assert_eq!(
                    usize::from(st.auto_restore_attempts.load(Ordering::Relaxed)),
                    i,
                    "no attempt before the {delay_secs}s delay"
                );
                restore_tick(&st).await;
                assert_eq!(
                    usize::from(st.auto_restore_attempts.load(Ordering::Relaxed)),
                    i + 1
                );
                assert_eq!(st.phase(), Phase::Error);
            }
            assert!(
                !st.loop_wanted_running.load(Ordering::Relaxed),
                "attempt 4 parks the loop"
            );
            let err = guard(&st.last_error).clone().unwrap_or_default();
            assert!(
                err.contains("gave up after the backoff ladder (4 failed attempts)"),
                "the surfaced error must say WHY: {err}"
            );

            // Parked: further ticks do nothing (no infinite retry loop).
            st.auto_restore_attempts.store(0, Ordering::Relaxed);
            st.set_phase(Phase::Idle);
            restore_tick(&st).await;
            assert_eq!(st.phase(), Phase::Idle, "no restore after parking");
            assert_eq!(
                st.auto_restore_attempts.load(Ordering::Relaxed),
                0,
                "parked loop never re-enters the attempt path"
            );
        });
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_restore_unreachable_coordinator_holds_ladder_instead_of_parking() {
        // The reachability gate: the same four synchronous failures, but the
        // coordinator is UNREACHABLE (unroutable loopback port) — the ladder
        // must reset and keep waiting instead of parking the loop. A laptop
        // that resumes before its network is up keeps its wanted-running
        // loop until the coordinator answers.
        let dir = std::env::temp_dir().join("lhc-gui-auto-restore-offline-test");
        let _ = fs::remove_dir_all(&dir);
        let mut s = GuiSettings::defaults_from_env();
        s.coordinator_url = "http://127.0.0.1:1".to_string(); // unroutable on purpose
        s.capabilities = Capabilities {
            examination: false,
            ingest: false,
            alt_source: false,
            state_walk: false,
            search: false,
            classify: false,
            generic: false,
        };
        let st = Arc::new(AppState::new(dir.clone(), s, None));

        tauri::async_runtime::block_on(async {
            st.set_loop_wanted_running(true);
            st.set_phase(Phase::Idle);

            // Burn the whole ladder offline: every rung fails, and the last
            // rung's probe finds the coordinator unreachable — no park.
            for (i, delay_secs) in AUTO_RESTORE_BACKOFF_SECS.iter().enumerate() {
                for _ in 1..delay_secs / AUTO_RESTORE_POLL_SECS {
                    restore_tick(&st).await;
                }
                restore_tick(&st).await;
                assert_eq!(
                    usize::from(st.auto_restore_attempts.load(Ordering::Relaxed)),
                    (i + 1) % AUTO_RESTORE_BACKOFF_SECS.len(),
                    "offline exhaustion must reset the ladder, not climb past the end"
                );
            }
            assert!(
                st.loop_wanted_running.load(Ordering::Relaxed),
                "an unreachable coordinator must never clear the run intent"
            );
            let err = guard(&st.last_error).clone().unwrap_or_default();
            assert!(
                err.contains("coordinator unreachable"),
                "the surfaced error must say the loop is being held for the network: {err}"
            );

            // Still trying: a further tick re-enters the attempt path (the
            // ladder restarted from the shortest backoff).
            for _ in 1..AUTO_RESTORE_BACKOFF_SECS[0] / AUTO_RESTORE_POLL_SECS {
                restore_tick(&st).await;
            }
            restore_tick(&st).await;
            assert_eq!(
                st.auto_restore_attempts.load(Ordering::Relaxed),
                1,
                "the held ladder keeps attempting"
            );
        });
        let _ = fs::remove_dir_all(&dir);
    }

    fn outage_settings(coordinator_url: String) -> GuiSettings {
        let mut s = GuiSettings::defaults_from_env();
        s.coordinator_url = coordinator_url;
        s.public_key_hex = "ab".repeat(32);
        s.dry_run = true;
        s.schedule = ScheduleCfg::default();
        s.local_model = settings::LocalModelCfg::default();
        s
    }

    async fn settle_to_error(st: &AppState) {
        let deadline = Instant::now() + Duration::from_secs(12);
        while st.phase() != Phase::Error {
            assert!(
                Instant::now() < deadline,
                "run never failed: {:?}",
                st.phase()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn coordinator_outage_walks_the_backoff_ladder_then_holds() {
        let dir = std::env::temp_dir().join("lhc-gui-outage-ladder-test");
        let _ = fs::remove_dir_all(&dir);
        // Nothing listens on port 1: begin_run is Ok, the run then fails.
        let settings = outage_settings("http://127.0.0.1:1".to_string());
        let st = Arc::new(AppState::new(dir.clone(), settings, None));

        tauri::async_runtime::block_on(async {
            begin_run(&st).await.expect("begin_run does no network I/O");
            settle_to_error(&st).await;

            for (i, delay_secs) in AUTO_RESTORE_BACKOFF_SECS.iter().enumerate() {
                for _ in 1..delay_secs / AUTO_RESTORE_POLL_SECS {
                    restore_tick(&st).await;
                }
                assert_eq!(st.phase(), Phase::Error, "early attempt {i}");
                assert_eq!(
                    usize::from(st.auto_restore_attempts.load(Ordering::Relaxed)),
                    i
                );
                restore_tick(&st).await;
                assert_eq!(
                    usize::from(st.auto_restore_attempts.load(Ordering::Relaxed)),
                    i + 1
                );
                settle_to_error(&st).await;
            }

            restore_tick(&st).await;
            // Reachability gate: an outage must NOT park a wanted loop —
            // the ladder resets and keeps waiting for the network instead.
            assert!(
                st.loop_wanted_running.load(Ordering::Relaxed),
                "an outage holds the loop; only a reachable-coordinator failure parks it"
            );
            let err = guard(&st.last_error).clone().unwrap_or_default();
            assert!(
                err.contains("coordinator unreachable"),
                "must say why: {err}"
            );
            assert_eq!(
                st.auto_restore_attempts.load(Ordering::Relaxed),
                0,
                "the ladder restarted from the shortest backoff"
            );
        });
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn silent_coordinator_does_not_count_as_a_healthy_run_too_early() {
        let dir = std::env::temp_dir().join("lhc-gui-silent-coordinator-test");
        let _ = fs::remove_dir_all(&dir);
        // Bound but never answering: the run stays Running until the HTTP
        // timeout, far longer than this test.
        let deaf = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let url = format!("http://{}", deaf.local_addr().expect("addr"));
        let st = Arc::new(AppState::new(dir.clone(), outage_settings(url), None));

        tauri::async_runtime::block_on(async {
            begin_run(&st).await.expect("begin_run");
            st.auto_restore_attempts.store(3, Ordering::Relaxed);
            for _ in 1..AUTO_RESTORE_HEALTHY_TICKS {
                restore_tick(&st).await;
            }
            assert_eq!(st.auto_restore_attempts.load(Ordering::Relaxed), 3);
            restore_tick(&st).await;
            assert_eq!(st.auto_restore_attempts.load(Ordering::Relaxed), 0);
        });
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_start_and_schedule_resume_get_a_fresh_ladder() {
        let dir = std::env::temp_dir().join("lhc-gui-fresh-ladder-test");
        let _ = fs::remove_dir_all(&dir);
        let mut settings = outage_settings("http://127.0.0.1:1".to_string());
        // Equal bounds: the window is always open.
        settings.schedule = ScheduleCfg {
            enabled: true,
            active_from: "00:00".to_string(),
            active_until: "00:00".to_string(),
        };
        let st = Arc::new(AppState::new(dir.clone(), settings, None));
        let spend = || {
            st.auto_restore_attempts.store(3, Ordering::Relaxed);
            st.auto_restore_waited_ticks.store(7, Ordering::Relaxed);
        };
        let ladder = || {
            (
                st.auto_restore_attempts.load(Ordering::Relaxed),
                st.auto_restore_waited_ticks.load(Ordering::Relaxed),
            )
        };

        tauri::async_runtime::block_on(async {
            spend();
            web_run_pause(&st, RunAction::Start).expect("start");
            assert_eq!(ladder(), (0, 0));
            settle_to_error(&st).await;

            spend();
            st.set_phase(Phase::Paused);
            st.pause_reason.store(PAUSE_SCHEDULE, Ordering::Relaxed);
            schedule_tick(&st).await;
            assert_eq!(ladder(), (0, 0));
        });
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generic_capability_flag_gates_the_lease_poll_vec() {
        // Default OFF: the lease-poll capability list is exactly the
        // advertised six minus generic; the flag adds generic at the tail
        // (canonical order).
        let off = Capabilities::default();
        assert!(!off.enabled_list().contains(&ChunkType::Generic));
        let on = Capabilities {
            generic: true,
            ..Capabilities::default()
        };
        let list = on.enabled_list();
        assert_eq!(list.last(), Some(&ChunkType::Generic));
        assert!(on.any_enabled());
    }

    #[test]
    fn serve_base_path_merge_validates_and_flows_to_the_view() {
        let current = GuiSettings::defaults_from_env();
        // Some replaces (trim; Some("") = unset); validate passes on the
        // well-formed value.
        let input = SettingsInput {
            web_dashboard_serve_base_path: Some("  /caw  ".to_string()),
            ..SettingsInput {
                web_dashboard_serve_base_path: None,
                ..dashboard_defaults_input()
            }
        };
        let merged = merge_settings(&current, &input);
        assert!(merged.validate().is_ok(), "well-formed mount saves");
        assert_eq!(
            merged.web_dashboard_serve_base_path.as_deref(),
            Some("/caw"),
            "merged value is trimmed"
        );
        // The view mirrors it read-only (the /api/settings-view payload sees
        // the identical shape).
        let view = settings_view_fields(&merged);
        assert_eq!(view, Some("/caw".to_string()));

        // Unset round-trip: Some("") clears.
        let input = SettingsInput {
            web_dashboard_serve_base_path: Some(String::new()),
            ..dashboard_defaults_input()
        };
        let merged = merge_settings(&current, &input);
        assert!(merged.validate().is_ok());
        assert_eq!(merged.web_dashboard_serve_base_path, None, "empty = unset");

        // Absent keeps the stored value (partial-save contract).
        let input = SettingsInput {
            web_dashboard_serve_base_path: None,
            ..dashboard_defaults_input()
        };
        let merged = merge_settings(&current, &input);
        assert_eq!(
            merged.web_dashboard_serve_base_path, current.web_dashboard_serve_base_path,
            "None keeps what is stored"
        );

        // Malformed values are rejected on the FIELD at save time — never
        // clamped, never silently ignored on the save path.
        for bad in ["caw", "/caw/", "/ca w", "/ca'w"] {
            let input = SettingsInput {
                web_dashboard_serve_base_path: Some(bad.to_string()),
                ..dashboard_defaults_input()
            };
            let merged = merge_settings(&current, &input);
            let err = merged
                .validate()
                .expect_err(&format!("must reject: {bad:?}"));
            assert_eq!(
                err.field, "web_dashboard_serve_base_path",
                "rejection names the field: {bad:?}"
            );
        }
    }

    /// A SettingsInput with every field absent — the partial-save "keep
    /// everything" shape the new field's merge/validate tests build on.
    fn dashboard_defaults_input() -> SettingsInput {
        SettingsInput {
            coordinator_url: None,
            public_key_hex: None,
            concurrency: None,
            dry_run: None,
            capabilities: None,
            schedule: None,
            local_model: None,
            autostart: None,
            impersonate: None,
            llm_api_key: None,
            web_dashboard_password: None,
            web_dashboard_enabled: None,
            web_dashboard_port: None,
            web_dashboard_host: None,
            web_dashboard_serve_base_path: None,
        }
    }

    /// The SettingsView field under test, extracted from the same
    /// construction the /api/settings-view handler uses (kept in sync by the
    /// compiler — both consume the GuiSettings field directly).
    fn settings_view_fields(s: &GuiSettings) -> Option<String> {
        s.web_dashboard_serve_base_path.clone()
    }
}
