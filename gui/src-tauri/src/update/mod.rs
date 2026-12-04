//! Content update system — wrapper side (plan
//! `~/.hermes/plans/2026-12-04-caw-update-system.md`; wire contract
//! `tools/update-pack/MANIFEST.md`).
//!
//! The wrapper is the small signed loader that never changes after install;
//! content arrives as data in versioned directories under the user data dir
//! and is applied without user action (plan §1, §4). This module is the
//! whole client side of that channel:
//!
//! | file        | role                                                              |
//! |-------------|-------------------------------------------------------------------|
//! | [`verify`]  | the trust core: manifest + roster verification, quorum, rotation  |
//! | [`store`]   | persistent trust state (adopted key, held roster, notices), the content pointer, the update log |
//! | [`loader`]  | fetch + per-file sha256 gate + staging + atomic pointer switch   |
//!
//! and this file wires them into the app: the pinned release key, the
//! known-category set, the notice states the UI layer consumes, the
//! startup/daily check, and the Tauri commands.
//!
//! One update check, in order — every failure keeps the current version,
//! logs, and stops (plan §3):
//!
//! 1. fetch the manifest (`…/manifest.json?from=<installed>`) and the roster;
//! 2. verify both against the key the client holds and the roster it holds
//!    — or, when it holds no roster yet, the one roster this build pins
//!    ([`verify::RosterAnchor`]) — ([`verify::verify_manifest`] — structure,
//!    release signature, roster, approver quorum, rotation sanity, version
//!    ordering, categories);
//! 3. download every file into staging and gate it on `size` + `sha256`;
//! 4. rename staging into place, then repoint the loader atomically;
//! 5. commit trust (adopted key, roster, notices) and emit the notice.
//!
//! Steps 3–5 only run for a trusted manifest that is newer than installed.
//! A client that has baselined and then lost its trust store is refused
//! before step 1 ([`store::TrustLost`]): the binary pin is not a fallback
//! for it, because the pin is the *first* key and the first roster, and the
//! client may have rotated past both.

pub mod loader;
pub mod store;
pub mod verify;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};

pub use loader::{Fetcher, HttpFetcher, UpdateUrls};
pub use store::{Notice, NoticeOut, TrustStore};
pub use verify::{Action, Decision, Manifest, RosterAnchor, Version};

/// The FIRST release public key (64 lowercase hex), pinned in the binary.
///
/// **Empty until the key ceremony** (MANIFEST.md §9 — a human step; never
/// through chat, never through `keygen`). While it is empty the update
/// channel is disabled: every check reports [`Outcome::NotConfigured`]
/// rather than trusting anything. Later keys are never pinned here — they
/// arrive as verified `key_rotation` manifests and live in the trust store
/// (plan §6: "binary pins the first key only").
pub const PINNED_RELEASE_KEY_HEX: &str = "";

/// The core digest (64 lowercase hex, `core_digest(signed_string(roster))`)
/// of the FIRST approver roster, pinned beside the key.
///
/// With nothing held, a client accepts ONLY the roster with this digest at
/// [`PINNED_ROSTER_SEQ`] ([`verify::verify_roster`]). Before this pin the
/// first roster was whatever the release key had signed — so a stolen
/// release key alone chose the approvers on every fresh install and on
/// every client that lost its trust store, then satisfied both signatures
/// by itself (UPD-RT U1). The key is pinned so the *content* cannot be
/// forged without an approver; this is pinned so the *approvers* cannot.
///
/// Same empty-until-ceremony semantics as the key: [`pinned_roster_anchor`]
/// is `None` and the channel reports [`Outcome::NotConfigured`]. Later
/// rosters chain from it by co-signature; a build cut after a rotation or
/// roster change re-pins the newest (key, digest, seq) — release checklist,
/// MANIFEST.md §8.2 / §9.
pub const PINNED_ROSTER_DIGEST_HEX: &str = "";

/// The `seq` of the pinned roster (`1` at the key ceremony; re-pinned
/// together with [`PINNED_ROSTER_DIGEST_HEX`] when a build moves the anchor).
pub const PINNED_ROSTER_SEQ: u64 = 1;

/// The roster anchor this build pins, or `None` while the digest is empty
/// or malformed (no ceremony yet — the channel is disabled).
pub fn pinned_roster_anchor() -> Option<RosterAnchor> {
    RosterAnchor::new(PINNED_ROSTER_DIGEST_HEX, PINNED_ROSTER_SEQ)
}

/// Default update host: the tracker's `/updates` routes (UPD-F serves
/// `manifest.json` there). `LH_UPDATE_BASE_URL` overrides it — a mirror
/// serves the same signed documents, so this is a network choice, never a
/// trust choice.
pub const DEFAULT_UPDATE_BASE_URL: &str = "https://caw.landhunter.app/updates";

/// Categories this wrapper knows how to load (plan §3.5: built-in set; a
/// category outside it is new function = a new wrapper version → badge, not
/// content). `resolver` is never one of them (plan §8) and is refused
/// structurally before this set is even consulted.
pub const KNOWN_CATEGORIES: &[&str] = &["rules", "data"];

/// Tauri event the UI layer listens to; payload is a [`NoticeOut`].
pub const NOTICE_EVENT: &str = "lh-update-notice";

/// The first check waits until the app is up and the tray exists; then
/// daily. Volunteers stay offline for weeks at a time — ordering is by
/// `version`, never by time, so a missed check costs nothing.
const STARTUP_CHECK_DELAY_SECS: u64 = 15;
const RECHECK_EVERY_SECS: u64 = 24 * 60 * 60;

/// The update base URL in effect: `LH_UPDATE_BASE_URL`, else the default.
pub fn update_base_url() -> String {
    std::env::var("LH_UPDATE_BASE_URL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_UPDATE_BASE_URL.to_string())
}

/// The release key the client holds now: the adopted one, else the binary
/// pin. `None` while the pin is empty (no key ceremony yet) — the channel
/// is disabled rather than trusting an unconfigured verifier. An adopted
/// key is used as stored; a corrupt one simply fails every signature check.
pub fn release_key_now(trust: &TrustStore, pin: &str) -> Option<String> {
    if let Some(adopted) = trust
        .release_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        return Some(adopted.to_string());
    }
    Some(pin.trim().to_string()).filter(|k| is_pinned_key(k))
}

fn is_pinned_key(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

/// What one check concluded. Serialized to the UI layer as
/// `{ "state": "...", ... }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    /// Nothing newer: the installed version is current.
    UpToDate { version: String },
    /// Content applied and switched to. Silent unless `security`.
    Applied {
        version: String,
        security: bool,
        /// The manifest also rotated the release key (always `security`).
        rotated: bool,
        files: usize,
        bytes: u64,
    },
    /// A rotation at the already-installed version: key adopted, nothing loaded.
    KeyAdopted { version: String },
    /// Trusted, but carries a category this wrapper does not know: needs a
    /// new wrapper version. Nothing loaded.
    NewVersion {
        version: String,
        unknown: Vec<String>,
    },
    /// A document was refused. Nothing changed; `detail` says why.
    Refused { detail: String },
    /// Fetch, disk or switch failure. Nothing changed; `detail` says why.
    Failed { detail: String },
    /// The release key is not pinned in this build: the channel is disabled.
    NotConfigured,
    /// Another check is already running.
    Busy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    pub at_ms: u64,
    pub installed: String,
    pub outcome: Outcome,
    /// The notice this check emitted, if any.
    pub notice: Option<NoticeOut>,
}

fn report(installed: &Version, outcome: Outcome, notice: Option<NoticeOut>) -> CheckReport {
    CheckReport {
        at_ms: store::now_ms(),
        installed: installed.to_string(),
        outcome,
        notice,
    }
}

// ---------------------------------------------------------------------------
// One check — Tauri-free so the whole procedure is unit-tested
// ---------------------------------------------------------------------------

/// Run one full check against `base_url`. The client trusts the adopted
/// release key in its store, else `pin` (the binary's); with no roster held
/// it can adopt only `anchor` (the binary's). `on_notice` receives every
/// notice the check produces; the caller decides how to surface it (the
/// app emits a Tauri event).
///
/// Either pin missing → [`Outcome::NotConfigured`], nothing fetched. A
/// baselined client whose trust store is gone → [`Outcome::Refused`] with
/// [`store::TrustLost`]'s reason, nothing fetched, nothing written.
pub async fn run_check(
    data_dir: &Path,
    base_url: &str,
    pin: &str,
    anchor: Option<&RosterAnchor>,
    fetcher: &dyn Fetcher,
    on_notice: &mut (dyn FnMut(&NoticeOut) + Send),
) -> CheckReport {
    let installed = store::installed_version(data_dir);
    let mut trust = match store::load_trust(data_dir) {
        Ok(trust) => trust,
        Err(lost) => {
            store::log_line(data_dir, &format!("REFUSED {lost}; keeping {installed}"));
            return report(
                &installed,
                Outcome::Refused {
                    detail: lost.to_string(),
                },
                None,
            );
        }
    };
    let current_key = match (release_key_now(&trust, pin), anchor) {
        (Some(key), Some(_)) => key,
        (key, _) => {
            // Nothing is trusted and nothing is fetched. Say it once.
            // (Here with a key means the anchor is missing.)
            let why = if key.is_none() {
                "release key not pinned in this build"
            } else {
                "roster anchor not pinned in this build"
            };
            if trust.last_check_ms.is_none() {
                store::log_line(
                    data_dir,
                    &format!("{why} — update channel disabled until the key ceremony"),
                );
                trust.last_check_ms = Some(store::now_ms());
                let _ = store::save_trust(data_dir, &trust);
            }
            return report(&installed, Outcome::NotConfigured, None);
        }
    };
    trust.last_check_ms = Some(store::now_ms());
    let urls = match UpdateUrls::new(base_url) {
        Ok(u) => u,
        Err(e) => {
            store::log_line(data_dir, &format!("update URL rejected: {e}"));
            return report(&installed, Outcome::Failed { detail: e }, None);
        }
    };

    // 1. Fetch both documents.
    let fetched = async {
        let manifest = fetcher
            .fetch(&urls.manifest_url(&installed), loader::MAX_DOCUMENT_BYTES)
            .await?;
        let roster = fetcher
            .fetch(&urls.roster_url(), loader::MAX_DOCUMENT_BYTES)
            .await?;
        Ok::<_, String>((manifest, roster))
    }
    .await;
    let (manifest_bytes, roster_bytes) = match fetched {
        Ok(pair) => pair,
        Err(e) => {
            store::log_line(
                data_dir,
                &format!("fetch failed ({e}); keeping {installed}"),
            );
            return unchanged(
                data_dir,
                &mut trust,
                &installed,
                Outcome::Failed { detail: e },
                None,
                on_notice,
            );
        }
    };

    // 2. Verify.
    let decision = match verify_documents(
        &manifest_bytes,
        &roster_bytes,
        &current_key,
        data_dir,
        &trust,
        anchor,
        installed,
    ) {
        Ok(d) => d,
        Err(refusal) => {
            store::log_line(data_dir, &format!("REFUSED {refusal}; keeping {installed}"));
            return unchanged(
                data_dir,
                &mut trust,
                &installed,
                Outcome::Refused {
                    detail: refusal.to_string(),
                },
                Some(refusal.to_string()),
                on_notice,
            );
        }
    };

    let manifest = &decision.manifest;
    match decision.action {
        Action::UpToDate => {
            if trust
                .notice
                .as_ref()
                .is_some_and(|n| n.resolved_at(installed))
            {
                trust.notice = None;
            }
            trust.last_refusal = None;
            save(data_dir, &trust);
            report(
                &installed,
                Outcome::UpToDate {
                    version: installed.to_string(),
                },
                None,
            )
        }
        Action::NewVersion => {
            let unknown: Vec<String> = manifest
                .categories
                .iter()
                .filter(|c| !KNOWN_CATEGORIES.contains(&c.as_str()))
                .cloned()
                .collect();
            let notice = NoticeOut::NewVersion {
                version: manifest.version.to_string(),
            };
            trust.notice = Some(Notice::NewVersion {
                version: manifest.version.to_string(),
            });
            trust.last_refusal = None;
            save(data_dir, &trust);
            on_notice(&notice);
            report(
                &installed,
                Outcome::NewVersion {
                    version: manifest.version.to_string(),
                    unknown,
                },
                Some(notice),
            )
        }
        Action::AdoptKey => {
            // Verified under the old key + quorum: adopt now. Nothing is
            // loaded (same version), so the trust store is the only write.
            commit_trust(&mut trust, manifest);
            trust.last_refusal = None;
            if let Err(e) = store::save_trust(data_dir, &trust) {
                store::log_line(
                    data_dir,
                    &format!("could not persist the adopted release key: {e}"),
                );
                return report(&installed, Outcome::Failed { detail: e }, None);
            }
            store::log_line(
                data_dir,
                &format!(
                    "ADOPTED release key {} (rotation {}); core {}",
                    manifest.new_release_key.as_deref().unwrap_or_default(),
                    manifest.version,
                    manifest.core_digest
                ),
            );
            let notice = NoticeOut::SecurityRequired {
                version: manifest.version.to_string(),
                applied: true,
            };
            on_notice(&notice);
            report(
                &installed,
                Outcome::KeyAdopted {
                    version: manifest.version.to_string(),
                },
                Some(notice),
            )
        }
        Action::Apply => {
            // 3. Stage + gate every file. A failure here leaves the pointer,
            // the key and the roster exactly as they were.
            let staged = match loader::stage_files(fetcher, &urls, manifest, data_dir).await {
                Ok(s) => s,
                Err(e) => {
                    store::log_line(
                        data_dir,
                        &format!("download refused: {e}; keeping {installed}"),
                    );
                    if manifest.security {
                        // Loud from now on, at every start, until it installs.
                        trust.notice = Some(Notice::SecurityRequired {
                            version: manifest.version.to_string(),
                        });
                    }
                    return unchanged(
                        data_dir,
                        &mut trust,
                        &installed,
                        Outcome::Failed { detail: e },
                        None,
                        on_notice,
                    );
                }
            };
            // 4. Publish the directory, then repoint. Then 5. commit trust.
            let previous = store::load_pointer(data_dir);
            let pointer =
                match loader::switch(data_dir, &manifest.version, &staged.dir, previous.as_ref()) {
                    Ok(p) => p,
                    Err(e) => {
                        store::log_line(
                            data_dir,
                            &format!("switch failed: {e}; keeping {installed}"),
                        );
                        return unchanged(
                            data_dir,
                            &mut trust,
                            &installed,
                            Outcome::Failed { detail: e },
                            None,
                            on_notice,
                        );
                    }
                };
            let rotated = manifest.new_release_key.is_some();
            commit_trust(&mut trust, manifest);
            trust.notice = None;
            trust.last_refusal = None;
            if let Err(e) = store::save_trust(data_dir, &trust) {
                // Content is live but trust did not advance: the next check
                // re-verifies the same documents and heals.
                store::log_line(
                    data_dir,
                    &format!(
                        "content switched to {} but the trust store did not save: {e}",
                        pointer.version
                    ),
                );
                return report(
                    &installed,
                    Outcome::Failed {
                        detail: format!("trust store: {e}"),
                    },
                    None,
                );
            }
            store::log_line(
                data_dir,
                &format!(
                    "APPLIED {} ({} file(s), {} bytes; issued {}; approvers {} ({} required); core {}; roster seq {} (core {}); previous {} kept until a clean run)",
                    pointer.version,
                    staged.files,
                    staged.bytes,
                    chrono::DateTime::from_timestamp_millis(manifest.issued_at as i64)
                        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                        .unwrap_or_else(|| manifest.issued_at.to_string()),
                    manifest.valid_approvers.join(","),
                    manifest.required_approvers,
                    manifest.core_digest,
                    manifest.roster.seq,
                    manifest.roster.core_digest,
                    pointer.previous_dir.as_deref().unwrap_or("none")
                ),
            );
            if let Some(new_key) = &manifest.new_release_key {
                store::log_line(
                    data_dir,
                    &format!(
                        "ADOPTED release key {new_key} (rotation {}); roster seq {} verified under {}",
                        pointer.version, manifest.roster.seq, manifest.roster.signed_by
                    ),
                );
            }
            let notice = if manifest.security {
                NoticeOut::SecurityRequired {
                    version: pointer.version.clone(),
                    applied: true,
                }
            } else {
                NoticeOut::ContentApplied {
                    version: pointer.version.clone(),
                }
            };
            on_notice(&notice);
            report(
                &installed,
                Outcome::Applied {
                    version: pointer.version.clone(),
                    security: manifest.security,
                    rotated,
                    files: staged.files,
                    bytes: staged.bytes,
                },
                Some(notice),
            )
        }
    }
}

/// Steps 1–2 of MANIFEST.md §6 on raw bytes: strict parse of both
/// documents, then the algorithm against the key and roster the client
/// holds (the pinned anchor standing in for a roster it has yet to adopt).
fn verify_documents(
    manifest_bytes: &[u8],
    roster_bytes: &[u8],
    current_key: &str,
    data_dir: &Path,
    trust: &TrustStore,
    anchor: Option<&RosterAnchor>,
    installed: Version,
) -> Result<Decision, verify::Refusal> {
    let manifest = verify::parse_document(manifest_bytes, verify::MANIFEST_SCHEMA)?;
    let roster = verify::parse_document(roster_bytes, verify::ROSTER_SCHEMA)?;
    let held = store::held_roster(data_dir, trust);
    verify::verify_manifest(
        &manifest,
        &roster,
        current_key,
        held.as_ref(),
        anchor,
        installed,
        KNOWN_CATEGORIES,
    )
}

/// Trust after a verified manifest: the adopted key when it rotated, and
/// the roster the approver signatures were counted against.
fn commit_trust(trust: &mut TrustStore, manifest: &Manifest) {
    if let Some(new_key) = &manifest.new_release_key {
        trust.release_key = Some(new_key.clone());
    }
    trust.roster = Some(manifest.roster.document.clone());
}

fn save(data_dir: &Path, trust: &TrustStore) {
    if let Err(e) = store::save_trust(data_dir, trust) {
        store::log_line(data_dir, &format!("could not write the trust store: {e}"));
    }
}

/// Nothing changed: record the attempt (and `refusal`, when there is one),
/// re-emit a notice that is still pending (plan §5 — shown until resolved),
/// and hand back the report.
fn unchanged(
    data_dir: &Path,
    trust: &mut TrustStore,
    installed: &Version,
    outcome: Outcome,
    refusal: Option<String>,
    on_notice: &mut (dyn FnMut(&NoticeOut) + Send),
) -> CheckReport {
    trust.last_check_ms = Some(store::now_ms());
    if refusal.is_some() {
        trust.last_refusal = refusal;
    }
    save(data_dir, trust);
    let pending = pending_notice(trust, installed, on_notice);
    report(installed, outcome, pending)
}

/// Re-emit a still-pending notice. One the installed version has overtaken
/// is dropped (resolved), emitting nothing.
fn pending_notice(
    trust: &TrustStore,
    installed: &Version,
    on_notice: &mut (dyn FnMut(&NoticeOut) + Send),
) -> Option<NoticeOut> {
    let notice = trust.notice.clone()?;
    if notice.resolved_at(*installed) {
        return None;
    }
    let out = to_notice_out(&notice);
    on_notice(&out);
    Some(out)
}

/// A pending notice as the UI layer receives it (not yet applied).
fn to_notice_out(notice: &Notice) -> NoticeOut {
    match notice {
        Notice::NewVersion { version } => NoticeOut::NewVersion {
            version: version.clone(),
        },
        Notice::SecurityRequired { version } => NoticeOut::SecurityRequired {
            version: version.clone(),
            applied: false,
        },
    }
}

// ---------------------------------------------------------------------------
// App wiring
// ---------------------------------------------------------------------------

/// Single-flight + last report, managed Tauri state.
#[derive(Default)]
pub struct UpdateManager {
    in_progress: AtomicBool,
    last: Mutex<Option<CheckReport>>,
}

impl UpdateManager {
    fn begin(&self) -> bool {
        !self.in_progress.swap(true, Ordering::SeqCst)
    }

    fn finish(&self, report: CheckReport) -> CheckReport {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(report.clone());
        self.in_progress.store(false, Ordering::SeqCst);
        report
    }

    pub fn last(&self) -> Option<CheckReport> {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

fn data_dir_of(app: &AppHandle) -> Result<PathBuf, String> {
    let st = app.state::<Arc<crate::contributor::AppState>>();
    Ok(st.data_dir().to_path_buf())
}

/// Startup: reap the previous content after a clean run, re-emit any pending
/// notice so the UI shows it from the first frame, and schedule the checks.
pub fn init(app: &AppHandle) {
    app.manage(UpdateManager::default());
    let data_dir = match data_dir_of(app) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("update: {e}");
            return;
        }
    };
    match loader::reap_previous(&data_dir) {
        Ok(Some(removed)) => store::log_line(
            &data_dir,
            &format!("removed previous content {}", removed.display()),
        ),
        Ok(None) => {}
        Err(e) => store::log_line(&data_dir, &format!("could not reap previous content: {e}")),
    }
    // One line per start naming what is running, so "which content is live"
    // is answerable from the log alone.
    match store::current_content_dir(&data_dir) {
        Some(dir) => store::log_line(
            &data_dir,
            &format!(
                "running content {} at {}",
                store::installed_version(&data_dir),
                dir.display()
            ),
        ),
        None => store::log_line(
            &data_dir,
            &format!(
                "no downloaded content; running the built-in {}",
                store::built_in_version()
            ),
        ),
    }
    let installed = store::installed_version(&data_dir);
    // A lost store is logged here too (once per start) so the fact is in
    // the log before the first check runs; the check itself refuses on it.
    let mut trust = match store::load_trust(&data_dir) {
        Ok(trust) => trust,
        Err(lost) => {
            store::log_line(&data_dir, &lost.to_string());
            TrustStore::default()
        }
    };
    if let Some(notice) = trust.notice.clone() {
        if notice.resolved_at(installed) {
            trust.notice = None;
            let _ = store::save_trust(&data_dir, &trust);
        } else {
            let _ = app.emit(NOTICE_EVENT, to_notice_out(&notice));
        }
    }

    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(STARTUP_CHECK_DELAY_SECS)).await;
        loop {
            if let Err(e) = check_for_updates(handle.clone()).await {
                // Outcomes carry their own failures; this is only the
                // "could not even start" path.
                if let Ok(dir) = data_dir_of(&handle) {
                    store::log_line(&dir, &format!("update check could not run: {e}"));
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(RECHECK_EVERY_SECS)).await;
        }
    });
}

/// Exit path: a run on the current content finished cleanly. Called from
/// the app's exit events (idempotent).
pub fn mark_clean_run(app: &AppHandle) {
    if let Ok(dir) = data_dir_of(app) {
        if let Err(e) = loader::mark_clean_run(&dir) {
            store::log_line(&dir, &format!("could not record the clean run: {e}"));
        }
    }
}

/// Run one check now (the UI's "check for updates" action; also what the
/// scheduled task calls). Single-flight: a second call while one runs
/// reports `Busy`.
#[tauri::command]
pub async fn check_for_updates(app: AppHandle) -> Result<CheckReport, String> {
    let data_dir = data_dir_of(&app)?;
    let mgr = app.state::<UpdateManager>();
    if !mgr.begin() {
        return Ok(report(
            &store::installed_version(&data_dir),
            Outcome::Busy,
            None,
        ));
    }
    let fetcher = HttpFetcher::new(&format!(
        "lh-contributor-gui/{} caw-update-check",
        env!("CARGO_PKG_VERSION")
    ))?;
    let handle = app.clone();
    let report = run_check(
        &data_dir,
        &update_base_url(),
        PINNED_RELEASE_KEY_HEX,
        pinned_roster_anchor().as_ref(),
        &fetcher,
        &mut |notice: &NoticeOut| {
            let _ = handle.emit(NOTICE_EVENT, notice);
        },
    )
    .await;
    Ok(mgr.finish(report))
}

/// The notice currently pending (what the event will carry), for the UI's
/// first render.
#[tauri::command]
pub fn get_update_notice(app: AppHandle) -> Option<NoticeOut> {
    let data_dir = data_dir_of(&app).ok()?;
    let trust = store::load_trust(&data_dir).unwrap_or_default();
    pending_notice(&trust, &store::installed_version(&data_dir), &mut |_| {})
}

/// The last check's report.
#[tauri::command]
pub fn get_update_status(app: AppHandle) -> Option<CheckReport> {
    app.state::<UpdateManager>().last()
}

#[cfg(test)]
mod tests;
