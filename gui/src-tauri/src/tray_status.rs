// TRAY-STATUS: the tray left-click behaviour — the mini status popup
// window, the click-event wiring that drives it, and the pure status
// mapping the popup renders.
//
// Interaction contract:
// - left click (Up)    → toggles the mini status popup near the tray icon.
//                        Debounced by TRAY_CLICK_DEBOUNCE_MS so the first
//                        click of a double click cannot flash the popup
//                        before the DoubleClick arm cancels it.
// - left double click  → shows the main window and hides the popup.
// - right click        → the tray menu (unchanged; the OS owns it).
// - popup blur         → hides (it is a transient panel).
//
// Platform caveats (tray-icon 0.25.1 — the backend tauri 2.12 drives):
// - Windows emits Click(Down/Up) AND DoubleClick; a double click arrives
//   as two Click pairs then the DoubleClick. The gate arms on the first
//   Up, ignores the second, and the DoubleClick cancels the armed toggle
//   and opens the main window.
// - macOS emits Click(Down/Up) but NO DoubleClick event at all: a double
//   click is two clicks, the second is swallowed by the armed-dedupe, so
//   the popup simply shows once.
// - Linux runs the libappindicator backend (the only one tauri enables),
//   which emits no click events at all — left click does nothing there;
//   the right-click menu is handled natively by the indicator library.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::Serialize;
use tauri::tray::{MouseButton, MouseButtonState, TrayIconEvent};
use tauri::{
    AppHandle, Manager, PhysicalPosition, Rect, WebviewUrl, WebviewWindowBuilder, WindowEvent,
};

use crate::contributor;

/// Label of the hidden mini status popup window (created in setup).
pub const TRAY_POPUP_LABEL: &str = "tray-status";

/// Popup size in logical pixels — small, non-resizable.
const TRAY_POPUP_WIDTH: f64 = 300.0;
const TRAY_POPUP_HEIGHT: f64 = 180.0;

/// How long a left click waits before the popup toggles. Longer than the
/// typical gap between the two clicks of a double click, so the
/// DoubleClick arm can cancel the pending toggle instead of the popup
/// flashing for an instant.
const TRAY_CLICK_DEBOUNCE_MS: u64 = 300;

/// A tray click arriving within this many ms of the popup's blur-hide
/// counts as the "hide" half of a click-while-visible gesture (the blur
/// already hid it), not as a fresh show. Without this, click-while-visible
/// would blur→hide→re-show and the popup could never be hidden by clicking
/// the tray again.
const BLUR_HIDE_GRACE_MS: i64 = 450;

// ---------------------------------------------------------------------------
// Mini status summary (the pure mapping the popup renders)
// ---------------------------------------------------------------------------

/// The headline words. The mapping from live state is total and honest —
/// every Phase (plus the security gate and the run-window pause) lands on
/// exactly one word:
///
/// - `LIVE` — Phase::Running with no in-flight lease; polling for work.
/// - `ACTIVE` — Phase::Running with ≥1 leased chunk; working right now.
/// - `PENDING` — Phase::Starting, a pending security update (gated until
///   installed), or Phase::Paused by the run window (resumes automatically;
///   "waiting; nothing to click").
/// - `PAUSED` — Phase::Paused for any other reason (an explicit Pause).
/// - `IDLE` — Phase::Idle; no run in progress.
/// - `STOPPING` — Phase::Stopping; in-flight leases settling.
/// - `ERROR` — Phase::Error; the detail line carries the failure.
pub const WORD_LIVE: &str = "LIVE";
pub const WORD_ACTIVE: &str = "ACTIVE";
pub const WORD_PENDING: &str = "PENDING";
pub const WORD_PAUSED: &str = "PAUSED";
pub const WORD_IDLE: &str = "IDLE";
pub const WORD_STOPPING: &str = "STOPPING";
pub const WORD_ERROR: &str = "ERROR";

/// The serialized view the mini status popup renders. `verified` is the
/// session's verified-chunk count, comma-grouped ("—" until a session has
/// run); the action is the Start/Pause button.
#[derive(Serialize)]
pub struct TraySummary {
    pub word: &'static str,
    pub detail: String,
    pub verified: String,
    pub action_label: &'static str,
    pub action_enabled: bool,
}

/// Everything the mapping needs from the live status — decomposed so the
/// mapping stays a pure function (unit-tested without an AppHandle or a
/// running loop). The command assembles it from `status_payload`, the same
/// builder the main window and the web dashboard poll.
pub struct TrayInputs<'a> {
    pub phase: &'a str,
    pub pause_reason: Option<&'static str>,
    pub security_update_required: bool,
    /// Slots currently holding a lease (chunk_id != null).
    pub leased_slots: usize,
    pub stats: Option<&'a contributor::StatsOut>,
    pub error: Option<&'a str>,
}

pub fn summarize(inputs: &TrayInputs) -> TraySummary {
    let (word, detail) = match inputs.phase {
        "starting" => (WORD_PENDING, "starting the run loop…".to_string()),
        "stopping" => (WORD_STOPPING, "in-flight leases settling".to_string()),
        // The security gate outranks the phase words: while an update is
        // pending, "install it" is the fact that matters (a still-Running
        // loop is paused by the security tick within seconds).
        _ if inputs.security_update_required => (
            WORD_PENDING,
            "a security update is pending — install it before contributing resumes".to_string(),
        ),
        "running" if inputs.leased_slots > 0 => (
            WORD_ACTIVE,
            format!(
                "working — {} chunk{} in flight",
                inputs.leased_slots,
                if inputs.leased_slots == 1 { "" } else { "s" }
            ),
        ),
        "running" => (
            WORD_LIVE,
            "running — polling the coordinator for work".to_string(),
        ),
        "paused" if inputs.pause_reason == Some("schedule") => (
            WORD_PENDING,
            "outside your run window — resumes automatically".to_string(),
        ),
        "paused" => (WORD_PAUSED, "paused — nothing being worked".to_string()),
        "idle" => (WORD_IDLE, "no run in progress".to_string()),
        "error" => (
            WORD_ERROR,
            inputs
                .error
                .unwrap_or("the run loop hit an error")
                .to_string(),
        ),
        // Phase strings are a closed set (Phase::as_str); anything else is
        // treated as no run in progress rather than guessed at.
        _ => (WORD_IDLE, "no run in progress".to_string()),
    };
    let verified = inputs
        .stats
        .map(|s| format_count(s.chunks_verified))
        .unwrap_or_else(|| "—".to_string());
    let (action_label, action_enabled) = match inputs.phase {
        "running" => ("Pause", true),
        "starting" => ("Starting…", false),
        "stopping" => ("Stopping…", false),
        // web_run_pause accepts Start from Idle/Paused/Error.
        _ => ("Start", true),
    };
    TraySummary {
        word,
        detail,
        verified,
        action_label,
        action_enabled,
    }
}

/// Comma-grouped thousands ("1,234,567") — the popup's verified counter.
pub fn format_count(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

// ---------------------------------------------------------------------------
// Click-gesture bookkeeping
// ---------------------------------------------------------------------------

/// Tray click-gesture bookkeeping, shared between the event handler and
/// the debounced toggle task. All decision logic lives here (pure and
/// unit-tested); the task only sleeps and asks it questions.
#[derive(Default)]
pub struct TrayClickGate {
    inner: Mutex<ClickGate>,
}

#[derive(Default)]
struct ClickGate {
    /// A left-click toggle is armed (waiting out the debounce).
    armed: bool,
    /// Wall-clock ms of the popup's last blur-hide (0 = never).
    last_blur_hidden_ms: i64,
}

impl TrayClickGate {
    /// A left-click (Up) arrived. Returns true when the caller should arm
    /// the debounced toggle:
    /// - already armed → false (the second click of a double click; the
    ///   pending toggle covers it, and a DoubleClick cancels it);
    /// - the popup blur-hid within the grace window → false (this click is
    ///   the "hide" half of a click-while-visible gesture; the blur already
    ///   hid it);
    /// - otherwise → true, and arms.
    pub fn on_click(&self, now_ms: i64) -> bool {
        let mut gate = self.lock();
        if gate.armed {
            return false;
        }
        if gate.last_blur_hidden_ms != 0
            && now_ms.saturating_sub(gate.last_blur_hidden_ms) < BLUR_HIDE_GRACE_MS
        {
            return false;
        }
        gate.armed = true;
        true
    }

    /// The debounce elapsed: true (and disarms) when the toggle should
    /// fire.
    pub fn discharge(&self) -> bool {
        let mut gate = self.lock();
        let armed = gate.armed;
        gate.armed = false;
        armed
    }

    /// A DoubleClick arrived: cancel any armed toggle.
    pub fn cancel(&self) {
        self.lock().armed = false;
    }

    /// Record a blur-hide so a tray click inside the grace window reads as
    /// the hide half of the gesture, not a fresh show.
    pub fn note_blur_hidden(&self, now_ms: i64) {
        self.lock().last_blur_hidden_ms = now_ms;
    }

    /// True when the popup blur-hid within the grace window. The debounce
    /// task consults this at fire time: focus dispatch can lag the
    /// button event, so a blur-hide that lands AFTER the click still has
    /// to cancel the pending show (the click was the "dismiss" half of a
    /// click-while-visible gesture).
    pub fn hidden_recently(&self, now_ms: i64) -> bool {
        let gate = self.lock();
        gate.last_blur_hidden_ms != 0
            && now_ms.saturating_sub(gate.last_blur_hidden_ms) < BLUR_HIDE_GRACE_MS
    }

    fn lock(&self) -> MutexGuard<'_, ClickGate> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

// ---------------------------------------------------------------------------
// Commands + tray wiring
// ---------------------------------------------------------------------------

/// The mini status the popup polls (2 s tick). Assembled from the same
/// `status_payload` the main window and the web dashboard use, so the
/// popup can never drift from either.
#[tauri::command]
pub fn tray_summary(app: AppHandle) -> TraySummary {
    let st = app.state::<Arc<contributor::AppState>>();
    let status = contributor::status_payload(st.inner());
    summarize(&TrayInputs {
        phase: status.phase,
        pause_reason: status.pause_reason,
        security_update_required: status.security_update_required,
        leased_slots: status
            .slots
            .iter()
            .filter(|slot| slot.chunk_id.is_some())
            .count(),
        stats: status.stats.as_ref(),
        error: status.error.as_deref(),
    })
}

/// The popup's Start/Pause button — the same toggle the tray menu and the
/// web dashboard drive (`web_run_pause`: Pause only while Running, Start
/// from Idle/Paused/Error).
#[tauri::command]
pub fn tray_toggle_run(app: AppHandle) -> Result<contributor::RunPauseOut, String> {
    let st = app.state::<Arc<contributor::AppState>>();
    let action = if st.phase() == contributor::Phase::Running {
        contributor::RunAction::Pause
    } else {
        contributor::RunAction::Start
    };
    contributor::web_run_pause(st.inner(), action)
}

/// Wire a tray event into the popup contract. Registered on the tray
/// builder in main.rs — the AppHandle is captured there, because the
/// handler signature only hands us the TrayIcon.
pub fn handle_tray_event(app: &AppHandle, event: &TrayIconEvent) {
    match event {
        TrayIconEvent::Click {
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
            rect,
            position,
            ..
        } => {
            let gate = app.state::<Arc<TrayClickGate>>().inner().clone();
            if !gate.on_click(contributor::now_ms()) {
                return;
            }
            let anchor = popup_anchor(rect, position);
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(TRAY_CLICK_DEBOUNCE_MS)).await;
                let now = contributor::now_ms();
                if gate.discharge() && !gate.hidden_recently(now) {
                    toggle_popup(&app, anchor);
                }
            });
        }
        TrayIconEvent::DoubleClick {
            button: MouseButton::Left,
            ..
        } => {
            // Double click: the main window is what the user is reaching
            // for — cancel any armed single-click toggle, show the window,
            // hide the popup. Idempotent: hiding an already-hidden popup
            // and showing an already-shown window are both no-ops.
            app.state::<Arc<TrayClickGate>>().cancel();
            show_main_window(app);
            hide_popup(app);
        }
        // Right click opens the tray menu (the OS owns it); hover events
        // are irrelevant to the popup.
        _ => {}
    }
}

/// Where the popup appears, in physical pixels: below the tray icon when
/// the platform reports a real icon rect, else just below the cursor (the
/// KSNI backend reports a zero rect).
fn popup_anchor(rect: &Rect, cursor: &PhysicalPosition<f64>) -> (i32, i32) {
    let (x, y, w, h) = match (&rect.position, &rect.size) {
        (tauri::Position::Physical(p), tauri::Size::Physical(s)) => {
            (p.x as f64, p.y as f64, s.width as f64, s.height as f64)
        }
        (tauri::Position::Logical(p), tauri::Size::Logical(s)) => (p.x, p.y, s.width, s.height),
        // Mixed units — no platform emits this; don't guess.
        _ => return (cursor.x.round() as i32, (cursor.y + 8.0).round() as i32),
    };
    if w <= 0.0 || h <= 0.0 {
        return (cursor.x.round() as i32, (cursor.y + 8.0).round() as i32);
    }
    (x.round() as i32, (y + h).round() as i32)
}

/// Show or hide the popup at the given physical anchor (below the tray
/// icon). Show positions + focuses; hide is a no-op when already hidden.
fn toggle_popup(app: &AppHandle, anchor: (i32, i32)) {
    let Some(win) = app.get_webview_window(TRAY_POPUP_LABEL) else {
        return;
    };
    if win.is_visible().unwrap_or(false) {
        let _ = win.hide();
        return;
    }
    let (x, y) = clamp_to_work_area(&win, anchor);
    let _ = win.set_position(PhysicalPosition::new(x, y));
    let _ = win.show();
    let _ = win.set_focus();
}

/// Double click: show the main window — restore, show, focus.
fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn hide_popup(app: &AppHandle) {
    if let Some(win) = app.get_webview_window(TRAY_POPUP_LABEL) {
        let _ = win.hide();
    }
}

/// Keep the popup inside the work area of the monitor under the anchor —
/// a bottom-taskbar tray must not drop the popup below the screen edge.
fn clamp_to_work_area(win: &tauri::WebviewWindow, (ax, ay): (i32, i32)) -> (i32, i32) {
    let Ok(Some(monitor)) = win.monitor_from_point(ax as f64, ay as f64) else {
        return (ax, ay);
    };
    let wa = monitor.work_area();
    let min_x = wa.position.x;
    let min_y = wa.position.y;
    let max_x = (wa.position.x + wa.size.width as i32 - TRAY_POPUP_WIDTH as i32).max(min_x);
    let max_y = (wa.position.y + wa.size.height as i32 - TRAY_POPUP_HEIGHT as i32).max(min_y);
    (ax.clamp(min_x, max_x), ay.clamp(min_y, max_y))
}

/// Create the hidden mini status popup (the left-click target). Called
/// from setup; a failure is logged and never traps the app — without the
/// popup, left click simply does nothing (the tray menu keeps working).
pub fn create_popup_window(app: &AppHandle) {
    if let Err(e) = build_popup_window(app) {
        eprintln!("tray status popup window failed to build: {e}");
    }
}

fn build_popup_window(app: &AppHandle) -> tauri::Result<()> {
    let win =
        WebviewWindowBuilder::new(app, TRAY_POPUP_LABEL, WebviewUrl::App("index.html".into()))
            .title("Civil Awareness Warrior")
            .inner_size(TRAY_POPUP_WIDTH, TRAY_POPUP_HEIGHT)
            .decorations(false)
            .always_on_top(true)
            .skip_taskbar(true)
            .resizable(false)
            .visible(false)
            .shadow(true)
            .build()?;

    // Blur hides the popup: it is a transient panel — clicking away (or
    // clicking the tray again) dismisses it. The grace stamp lets the next
    // tray click read as the hide half of the toggle, not a re-show.
    let app = app.clone();
    win.on_window_event(move |event| {
        if let WindowEvent::Focused(false) = event {
            let Some(win) = app.get_webview_window(TRAY_POPUP_LABEL) else {
                return;
            };
            if win.is_visible().unwrap_or(false) {
                let _ = win.hide();
                app.state::<Arc<TrayClickGate>>()
                    .note_blur_hidden(contributor::now_ms());
            }
        }
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contributor::{AppState, StatsOut};
    use crate::settings::GuiSettings;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

    fn inputs(phase: &'static str) -> TrayInputs<'static> {
        TrayInputs {
            phase,
            pause_reason: None,
            security_update_required: false,
            leased_slots: 0,
            stats: None,
            error: None,
        }
    }

    #[test]
    fn summarize_maps_every_phase_to_one_word() {
        assert_eq!(summarize(&inputs("running")).word, WORD_LIVE);
        // A running loop with a lease in flight is the "working" refinement.
        let mut i = inputs("running");
        i.leased_slots = 2;
        let s = summarize(&i);
        assert_eq!(s.word, WORD_ACTIVE);
        assert!(s.detail.contains("2 chunks in flight"));
        i.leased_slots = 1;
        assert!(summarize(&i).detail.contains("1 chunk in flight"));

        assert_eq!(summarize(&inputs("starting")).word, WORD_PENDING);
        assert_eq!(summarize(&inputs("stopping")).word, WORD_STOPPING);
        assert_eq!(summarize(&inputs("idle")).word, WORD_IDLE);
        assert_eq!(summarize(&inputs("error")).word, WORD_ERROR);

        // User pause is PAUSED; schedule pause is PENDING (auto-resumes).
        let mut i = inputs("paused");
        i.pause_reason = Some("user");
        assert_eq!(summarize(&i).word, WORD_PAUSED);
        i.pause_reason = Some("schedule");
        assert_eq!(summarize(&i).word, WORD_PENDING);
        i.pause_reason = None;
        assert_eq!(summarize(&i).word, WORD_PAUSED);
    }

    #[test]
    fn summarize_security_gate_outranks_running_and_paused() {
        // The security gate is the fact that matters while it is pending:
        // even a still-Running loop (the security tick pauses it within
        // seconds) reports PENDING.
        let mut i = inputs("running");
        i.security_update_required = true;
        assert_eq!(summarize(&i).word, WORD_PENDING);
        let mut i = inputs("paused");
        i.pause_reason = Some("security_update");
        i.security_update_required = true;
        assert_eq!(summarize(&i).word, WORD_PENDING);
        // But the transient Starting/Stopping words keep their own state.
        let mut i = inputs("stopping");
        i.security_update_required = true;
        assert_eq!(summarize(&i).word, WORD_STOPPING);
    }

    #[test]
    fn summarize_error_detail_carries_the_failure() {
        let mut i = inputs("error");
        i.error = Some("llama-server failed to start");
        assert_eq!(summarize(&i).detail, "llama-server failed to start");
        i.error = None;
        assert!(!summarize(&i).detail.is_empty());
    }

    #[test]
    fn summarize_action_follows_the_phase() {
        // Pause is offered only while Running; Start from every resumable
        // phase; Starting/Stopping are inert (the loop is mid-transition).
        let cases = [
            ("running", "Pause", true),
            ("starting", "Starting…", false),
            ("stopping", "Stopping…", false),
            ("paused", "Start", true),
            ("idle", "Start", true),
            ("error", "Start", true),
        ];
        for (phase, label, enabled) in cases {
            let s = summarize(&inputs(phase));
            assert_eq!(s.action_label, label, "phase {phase}");
            assert_eq!(s.action_enabled, enabled, "phase {phase}");
        }
    }

    #[test]
    fn summarize_verified_count_is_grouped_or_dash() {
        let mut i = inputs("running");
        assert_eq!(summarize(&i).verified, "—"); // no session has run yet
        i.stats = Some(&StatsOut {
            chunks_completed: 9,
            chunks_failed: 1,
            chunks_verified: 1234,
            bytes_staged: 0,
            uptime_secs: 0,
        });
        assert_eq!(summarize(&i).verified, "1,234");
    }

    #[test]
    fn format_count_groups_thousands() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(7), "7");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1_000), "1,000");
        assert_eq!(format_count(12_345), "12,345");
        assert_eq!(format_count(1_234_567_890), "1,234,567,890");
    }

    #[test]
    fn click_gate_arms_once_and_discharges() {
        let gate = TrayClickGate::default();
        assert!(gate.on_click(1_000)); // first click arms
        assert!(!gate.on_click(1_050)); // second click of a double: ignored
        assert!(gate.discharge()); // debounce elapsed → fire
        assert!(!gate.discharge()); // one-shot
    }

    #[test]
    fn click_gate_double_click_cancels_the_armed_toggle() {
        let gate = TrayClickGate::default();
        assert!(gate.on_click(1_000));
        gate.cancel(); // DoubleClick arrives
        assert!(!gate.discharge()); // nothing fires
        assert!(gate.on_click(2_000)); // a later click arms again
    }

    #[test]
    fn click_gate_blur_grace_swallows_the_click_that_hides() {
        let gate = TrayClickGate::default();
        gate.note_blur_hidden(1_000);
        assert!(!gate.on_click(1_200)); // within grace: the click IS the hide
        assert!(gate.on_click(1_600)); // past grace (450 ms): a fresh show
    }

    #[test]
    fn click_gate_grace_applies_after_a_fired_toggle_too() {
        let gate = TrayClickGate::default();
        assert!(gate.on_click(1_000));
        assert!(gate.discharge()); // popup shown
        gate.note_blur_hidden(1_100); // user clicks away → blur-hidden
        assert!(!gate.on_click(1_200)); // grace swallows the re-show
    }

    #[test]
    fn click_gate_hidden_recently_tracks_blur_hides() {
        let gate = TrayClickGate::default();
        assert!(!gate.hidden_recently(1_000)); // never hidden
        gate.note_blur_hidden(1_000);
        assert!(gate.hidden_recently(1_200)); // within grace
        assert!(!gate.hidden_recently(1_600)); // past grace (450 ms)
    }

    #[test]
    fn tray_summary_wiring_from_a_fresh_status_payload() {
        // The command's glue (status_payload → TrayInputs → summarize)
        // against a real AppState: a fresh install is Idle, no session has
        // run, Start is offered.
        let dir = std::env::temp_dir().join(format!(
            "lhc-tray-status-{}",
            DIR_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let st = Arc::new(AppState::new(
            dir.clone(),
            GuiSettings::defaults_from_env(),
            None,
        ));
        let status = contributor::status_payload(&st);
        let summary = summarize(&TrayInputs {
            phase: status.phase,
            pause_reason: status.pause_reason,
            security_update_required: status.security_update_required,
            leased_slots: status.slots.iter().filter(|s| s.chunk_id.is_some()).count(),
            stats: status.stats.as_ref(),
            error: status.error.as_deref(),
        });
        assert_eq!(summary.word, WORD_IDLE);
        assert_eq!(summary.verified, "—");
        assert_eq!(summary.action_label, "Start");
        assert!(summary.action_enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
