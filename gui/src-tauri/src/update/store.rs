//! Persistent state of the update system — everything under the app data
//! dir, user-profile paths only (plan §2: no system paths, no elevation
//! anywhere).
//!
//! ```text
//! <data_dir>/update/trust.json        adopted release key, held roster, pending notices, high-water mark
//! <data_dir>/update/trust.json.bak    the last-known-good copy of the above
//! <data_dir>/update/baselined.json    "this client has baselined" — see `Baseline`
//! <data_dir>/update/update.log        append-only refusals / applies (size-capped)
//! <data_dir>/content/current.json     the pointer: which versioned dir is live
//! <data_dir>/content/v<X.Y.Z>/        one directory per applied content version
//! <data_dir>/content/.staging-*/      an in-progress download (removed on failure)
//! ```
//!
//! Every write lands through [`atomic_write`]: a temp file in the target
//! directory, fsynced, then rename, then the directory fsynced. A crash
//! mid-write leaves the previous file intact, never a half-written one —
//! the pointer especially must either name the old content or the new,
//! never a mix (plan §3.7) — and a crash after the write cannot bring the
//! old name back.
//!
//! The trust store is the one file whose *absence* is a security state, not
//! a fresh start: a client that has baselined and then loses `trust.json`
//! is refused ([`TrustLost`]) until a human restores it. Rebuilding it from
//! the binary pin would resurrect a rotated-away release key with no
//! roster — the exact state a stolen key needs (UPD-RT U1).

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::verify::{is_path_segment, Roster, Version};

pub const TRUST_FILE: &str = "trust.json";
pub const TRUST_BAK_FILE: &str = "trust.json.bak";
pub const BASELINE_FILE: &str = "baselined.json";
pub const LOG_FILE: &str = "update.log";
pub const POINTER_FILE: &str = "current.json";
/// The pending app update (self-update, MANIFEST.md §4.7): the marker that
/// names a verified wrapper build waiting in `app-update.bin` for the next
/// start to install. Written only after the artifact passed the same
/// `size` + `sha256` gate as content files; consumed (and the artifact
/// removed) when the next start applies it or drops it.
pub const APP_UPDATE_FILE: &str = "app-update.json";
/// The staged app artifact itself, beside the marker.
pub const APP_ARTIFACT_FILE: &str = "app-update.bin";
/// The update log is a diagnostic tail, not an archive: past this size it
/// is cut back to its newest [`LOG_KEEP_BYTES`].
const LOG_CAP_BYTES: u64 = 128 * 1024;
const LOG_KEEP_BYTES: u64 = 32 * 1024;

// ---------------------------------------------------------------------------
// Trust store
// ---------------------------------------------------------------------------

/// What the client trusts between runs. Written only after a document
/// verified. Missing or corrupt is NOT a reset: for a client that has
/// baselined, [`load_trust`] answers [`TrustLost`] and every check refuses
/// until the store is restored. Only a client that never baselined starts
/// from defaults — and even it can adopt only the roster the binary pins
/// ([`super::verify::RosterAnchor`]), never whatever the host serves.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TrustStore {
    /// The adopted release public key (64 hex). `None` → the binary pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_key: Option<String>,
    /// The adopted release ML-DSA-65 public key (3904 hex), adopted from
    /// `key_rotation.new_release_pqc_key` alongside `release_key` (§12.6 —
    /// the release PQ key is anchored like the Ed25519 one). `None` → the
    /// binary pin. A store written before v2 anchoring loads without it and
    /// keeps using the pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_pqc_key: Option<String>,
    /// The roster document the client holds. It was fully verified under the
    /// then-held key when it was stored; it is the baseline every later
    /// roster is checked against (seq, co-signatures).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roster: Option<Value>,
    /// Pending notice, re-shown at every start until resolved (plan §5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<Notice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_check_ms: Option<u64>,
    /// The most recent refusal, for the status surface (the log has them all).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_refusal: Option<String>,
    /// The newest version any verified manifest has named (`X.Y.Z`). Part of
    /// the no-downgrade floor (UPD-RT U6, [`TrustStore::raise_high_water`]):
    /// raised by every verified manifest, never lowered. `None` until the
    /// first one verifies, and in stores written before it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high_water: Option<String>,
}

impl TrustStore {
    /// The high-water mark as a version. A stored value that no longer parses
    /// counts as none: the floor then falls back to the installed version,
    /// which is what a client had before the mark existed.
    pub fn high_water(&self) -> Option<Version> {
        self.high_water.as_deref().and_then(Version::parse)
    }

    /// Record that a manifest at `version` verified. Only ever raises the
    /// mark: a later check that sees an older document cannot take it back.
    pub fn raise_high_water(&mut self, version: &Version) {
        if self.high_water().is_none_or(|held| *version > held) {
            self.high_water = Some(version.to_string());
        }
    }
}

/// "This client has baselined": a roster has been persisted here at least
/// once. Kept in its own file beside `trust.json` — inside it the marker
/// would be lost together with the store it is meant to vouch for. Its
/// presence turns a missing or unreadable `trust.json` (with no usable
/// `.bak`) into [`TrustLost`] instead of a fresh start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    /// `seq` of the roster that was held when the marker was written.
    pub roster_seq: u64,
    /// Its core digest (diagnostics: tells a human which roster the
    /// client was on when the store was lost).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roster_core_digest: Option<String>,
    #[serde(default)]
    pub at_ms: u64,
}

/// A baselined client whose trust store is gone. The check refuses with
/// this: nothing is fetched, nothing is written, the binary pin is not
/// consulted. Recovery is a human action — reinstall, or put `trust.json`
/// (or `trust.json.bak`) back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustLost {
    /// What was found on disk, for the log and the status surface.
    pub detail: String,
}

impl fmt::Display for TrustLost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "trust store lost — reinstall or restore ({})",
            self.detail
        )
    }
}

/// A notice the UI must keep showing. `ContentApplied` is deliberately not
/// here: it is silent and emitted once, never persisted (plan §5). The two
/// [`Notice::SecurityApplied`] / [`Notice::TrustLost`] states are the U8
/// complements: event-only emissions die with an unmounted listener, so an
/// applied security update (or a rotation adopted under one) and a lost
/// trust store persist here until the user acknowledges them — a late-
/// mounted UI still shows what happened while nothing was listening.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Notice {
    /// A newer wrapper version exists (unknown category): badge + text,
    /// until that version is installed.
    NewVersion { version: String },
    /// A security update is pending: loud modal + sound + banner, at every
    /// start until it is installed.
    SecurityRequired { version: String },
    /// A security update (content, or a rotation adopted) was applied.
    /// A one-time calm acknowledgment — but one that survives the window
    /// being closed when it happened: shown by the next mount until the
    /// user acknowledges it (`ack_update_notice`), never nagged after.
    SecurityApplied { version: String, rotated: bool },
    /// The trust store of a baselined client is gone: every check refuses
    /// until a human restores it (plan §2, U1). Persisted where the store
    /// would be — a roster-less placeholder is still [`TrustLost`] on load,
    /// never a fresh start — so the incident is loud in the UI, not only
    /// in the log.
    TrustLost,
}

/// What the UI layer receives — the event payload and the command result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum NoticeOut {
    /// A content update was applied. Silent.
    ContentApplied { version: String },
    /// Badge + text.
    NewVersion { version: String },
    /// Loud. `applied` distinguishes "pending — install now" from "was just
    /// installed" (persisted until acknowledged, UPD-RT U8).
    SecurityRequired { version: String, applied: bool },
    /// Loud: the trust store of a baselined client is gone and every check
    /// refuses until a human restores it (UPD-RT U8, scope add — the
    /// incident is UI-loud, not log-only).
    TrustLost,
}

impl Notice {
    /// Does this pending notice still apply at `installed`? A notice for a
    /// version the client already has is resolved. The ack-class notices
    /// never resolve this way — [`Notice::SecurityApplied`] names a version
    /// that is installed by construction, and [`Notice::TrustLost`] has no
    /// version at all: only an explicit acknowledgment clears either.
    pub fn resolved_at(&self, installed: Version) -> bool {
        let version = match self {
            Notice::NewVersion { version } | Notice::SecurityRequired { version } => version,
            Notice::SecurityApplied { .. } | Notice::TrustLost => return false,
        };
        Version::parse(version).is_some_and(|v| v <= installed)
    }
}

pub fn update_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("update")
}

pub fn trust_path(data_dir: &Path) -> PathBuf {
    update_dir(data_dir).join(TRUST_FILE)
}

pub fn trust_bak_path(data_dir: &Path) -> PathBuf {
    update_dir(data_dir).join(TRUST_BAK_FILE)
}

pub fn baseline_path(data_dir: &Path) -> PathBuf {
    update_dir(data_dir).join(BASELINE_FILE)
}

pub fn log_path(data_dir: &Path) -> PathBuf {
    update_dir(data_dir).join(LOG_FILE)
}

/// The pending app update's marker file.
pub fn app_update_path(data_dir: &Path) -> PathBuf {
    update_dir(data_dir).join(APP_UPDATE_FILE)
}

/// The pending app update's staged artifact.
pub fn app_artifact_path(data_dir: &Path) -> PathBuf {
    update_dir(data_dir).join(APP_ARTIFACT_FILE)
}

/// A verified wrapper build waiting to install at the next start. The
/// artifact's bytes are gated like content files (`size` + `sha256`) before
/// the marker is written, so the marker only ever names bytes the client
/// fetched and hashed in one piece.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAppUpdate {
    /// The advertised wrapper build (X.Y.Z).
    pub version: String,
    /// The platform target this artifact was built for (one of
    /// [`super::verify::APP_TARGETS`]).
    pub target: String,
    /// The artifact's path relative to the update dir — always
    /// [`APP_ARTIFACT_FILE`]; kept as a field so a future layout can move it.
    pub path: String,
    /// 64 lowercase hex — re-checked before the next start executes the bytes.
    pub sha256: String,
    pub size: u64,
    /// The manifest's `security` flag when the artifact was staged: a
    /// security build keeps its notice loud until installed (plan §5).
    pub security: bool,
    /// Apply attempts so far — the startup path stops retrying a pending
    /// update that keeps failing after a small cap, so a broken apply never
    /// loops across starts.
    #[serde(default)]
    pub attempts: u64,
    #[serde(default)]
    pub at_ms: u64,
}

/// The pending app update, when one is staged and its marker parses. A
/// corrupt marker is "no pending update": the next check re-stages (the
/// staging pass overwrites the marker), so this never needs healing here.
pub fn load_app_update(data_dir: &Path) -> Option<PendingAppUpdate> {
    let bytes = fs::read(app_update_path(data_dir)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn save_app_update(data_dir: &Path, marker: &PendingAppUpdate) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(marker).map_err(|e| format!("app-update marker: {e}"))?;
    atomic_write(&app_update_path(data_dir), &bytes)
}

/// Remove the pending app update: the marker and the staged artifact.
pub fn clear_app_update(data_dir: &Path) -> Result<(), String> {
    for path in [app_update_path(data_dir), app_artifact_path(data_dir)] {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("could not remove {}: {e}", path.display())),
        }
    }
    Ok(())
}

/// Load the trust store, putting the last-known-good copy back in place
/// when the primary is missing or unreadable.
///
/// * Primary readable and (for a baselined client) holding a roster → it.
///   A readable file *without* a roster is not "the store" on a baselined
///   client, it is a placeholder — the marker says a roster used to be here.
/// * Otherwise `trust.json.bak`, under the same rule → copied back over
///   the primary, logged, returned.
/// * Otherwise a client that never baselined starts from defaults (an
///   unreadable file is logged); a client that has baselined gets
///   [`TrustLost`] — never defaults, never the binary pin. The caller
///   decides how loud that is; the check refuses on it.
pub fn load_trust(data_dir: &Path) -> Result<TrustStore, TrustLost> {
    let baseline = read_baseline(data_dir);
    let must_hold = baseline_path(data_dir).exists();
    let primary = read_store(&trust_path(data_dir));
    if let Ok(store) = &primary {
        if acceptable(store, must_hold) {
            return Ok(store.clone());
        }
    }
    let backup = read_store(&trust_bak_path(data_dir));
    if let Ok(bak) = &backup {
        if acceptable(bak, must_hold) {
            let bytes = fs::read(trust_bak_path(data_dir)).unwrap_or_default();
            if let Err(e) = atomic_write(&trust_path(data_dir), &bytes) {
                log_line(
                    data_dir,
                    &format!("could not put the last-known-good trust store back in place: {e}"),
                );
            }
            log_line(
                data_dir,
                &format!(
                    "{TRUST_FILE} {}; restored the last-known-good copy {TRUST_BAK_FILE}",
                    unreadable(&primary)
                ),
            );
            return Ok(bak.clone());
        }
    }
    // Neither copy holds a roster (or exists). What that means depends on
    // the marker's *presence*, never on whether its content parses.
    if must_hold {
        let baseline = baseline
            .map(|b| {
                format!(
                    "seq {}{}",
                    b.roster_seq,
                    b.roster_core_digest
                        .as_deref()
                        .map(|d| format!(" (core {d})"))
                        .unwrap_or_default()
                )
            })
            .unwrap_or_else(|| "unknown (marker unreadable)".to_string());
        return Err(TrustLost {
            detail: format!(
                "{TRUST_FILE} {}; {TRUST_BAK_FILE} {}; baseline roster {baseline}",
                unreadable(&primary),
                unreadable(&backup)
            ),
        });
    }
    if let Err(e) = &primary {
        log_line(
            data_dir,
            &format!("{TRUST_FILE} {e}; never baselined — starting from the pinned roster anchor"),
        );
    }
    Ok(TrustStore::default())
}

/// The marker, if present. An unreadable marker still counts as present
/// (`baseline_path().exists()` is the signal; the content is diagnostics).
fn read_baseline(data_dir: &Path) -> Option<Baseline> {
    let text = fs::read_to_string(baseline_path(data_dir)).ok()?;
    serde_json::from_str::<Baseline>(&text).ok()
}

/// `Err` says why in one clause: "is missing" / "is unreadable (…)".
fn read_store(path: &Path) -> Result<TrustStore, String> {
    let text = fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            "is missing".to_string()
        } else {
            format!("cannot be read ({e})")
        }
    })?;
    serde_json::from_str::<TrustStore>(&text).map_err(|e| format!("is unreadable ({e})"))
}

fn unreadable(result: &Result<TrustStore, String>) -> String {
    match result {
        Ok(_) => "is readable but holds no roster".to_string(),
        Err(e) => e.clone(),
    }
}

/// A store that may be trusted as "the" store: readable, and holding a
/// roster that still parses whenever the client has baselined.
fn acceptable(store: &TrustStore, must_hold: bool) -> bool {
    !must_hold || holds_roster(store)
}

fn holds_roster(store: &TrustStore) -> bool {
    roster_from_store(store).is_some()
}

/// The roster a store holds, rebuilt from its stored document — `None`
/// when it holds none or the document no longer parses.
fn roster_from_store(store: &TrustStore) -> Option<Roster> {
    Roster::from_stored(store.roster.as_ref()?).ok()
}

/// The roster the client holds, rebuilt from the stored document. `None`
/// when nothing is held or the stored document no longer parses — the
/// latter is logged and leaves the client re-establishing its baseline
/// from the pinned anchor (which is all it can do: a baselined client
/// never gets this far with a store that holds no roster, see
/// [`load_trust`]).
pub fn held_roster(data_dir: &Path, store: &TrustStore) -> Option<Roster> {
    let roster = roster_from_store(store);
    if roster.is_none() && store.roster.is_some() {
        log_line(
            data_dir,
            "held roster document no longer parses; treating none as held",
        );
    }
    roster
}

/// The raw stored trust document when the store itself is refused — a
/// baselined client whose primary and backup both hold no roster. The
/// check persists the trust-lost notice into a roster-less placeholder
/// (which [`load_trust`] still answers [`TrustLost`] on); this reads it
/// back for the status surface and the ack. `None` when nothing readable
/// remains: an ack then has nothing to edit and stays a no-op — trust is
/// never rebuilt from the pin here (UPD-RT U1).
pub fn lost_store(data_dir: &Path) -> Option<TrustStore> {
    read_store(&trust_path(data_dir)).ok()
}

/// The notice persisted on a lost store, if any.
pub fn lost_notice(data_dir: &Path) -> Option<Notice> {
    lost_store(data_dir).and_then(|s| s.notice)
}

pub fn save_trust(data_dir: &Path, store: &TrustStore) -> Result<(), String> {
    let json =
        serde_json::to_string_pretty(store).map_err(|e| format!("trust store serialize: {e}"))?;
    let path = trust_path(data_dir);
    // Whatever is a good store right now becomes the last-known-good copy
    // before it is replaced. Best-effort: a failure here is logged and the
    // save goes on — the primary write is what the caller is waiting for.
    let must_hold = baseline_path(data_dir).exists();
    if let Ok(current) = fs::read(&path) {
        if let Ok(store) = serde_json::from_slice::<TrustStore>(&current) {
            if acceptable(&store, must_hold) {
                if let Err(e) = atomic_write(&trust_bak_path(data_dir), &current) {
                    log_line(
                        data_dir,
                        &format!("could not refresh {TRUST_BAK_FILE}: {e}"),
                    );
                }
            }
        }
    }
    atomic_write(&path, json.as_bytes())?;
    mark_baselined(data_dir, store);
    Ok(())
}

/// Write the baseline marker once a roster is held, and again whenever the
/// held roster changes (first baseline, replacement). Written *after*
/// `trust.json`: a crash between the two leaves a client that holds a
/// roster without the marker — the next save writes it. The reverse order
/// would turn the same crash into a client that refuses every check.
fn mark_baselined(data_dir: &Path, store: &TrustStore) {
    let Some(roster) = roster_from_store(store) else {
        return;
    };
    let path = baseline_path(data_dir);
    if read_baseline(data_dir).is_some_and(|b| {
        b.roster_seq == roster.seq && b.roster_core_digest.as_deref() == Some(&roster.core_digest)
    }) {
        return;
    }
    let first = !path.exists();
    let marker = Baseline {
        roster_seq: roster.seq,
        roster_core_digest: Some(roster.core_digest.clone()),
        at_ms: now_ms(),
    };
    let write = serde_json::to_string_pretty(&marker)
        .map_err(|e| format!("serialize: {e}"))
        .and_then(|json| atomic_write(&path, json.as_bytes()));
    match write {
        Ok(()) if first => log_line(
            data_dir,
            &format!(
                "BASELINED roster seq {} (core {}): from now on a lost trust store is refused, never re-baselined",
                roster.seq, roster.core_digest
            ),
        ),
        Ok(()) => log_line(
            data_dir,
            &format!(
                "baseline now roster seq {} (core {})",
                roster.seq, roster.core_digest
            ),
        ),
        Err(e) => log_line(
            data_dir,
            &format!("could not write {BASELINE_FILE}: {e} — a lost trust store would go unnoticed"),
        ),
    }
}

// ---------------------------------------------------------------------------
// Content pointer
// ---------------------------------------------------------------------------

/// Which versioned content directory is live. `dir` is a name this module
/// generated (`v<version>`), never anything read from a manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentPointer {
    pub version: String,
    pub dir: String,
    /// The directory the previous version lives in — kept until one clean
    /// run, then removed (plan §3.7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_dir: Option<String>,
    /// A clean run finished on `dir`: the previous dir may go at next start.
    #[serde(default)]
    pub clean: bool,
}

pub fn content_root(data_dir: &Path) -> PathBuf {
    data_dir.join("content")
}

pub fn pointer_path(data_dir: &Path) -> PathBuf {
    content_root(data_dir).join(POINTER_FILE)
}

pub fn load_pointer(data_dir: &Path) -> Option<ContentPointer> {
    let text = fs::read_to_string(pointer_path(data_dir)).ok()?;
    match serde_json::from_str::<ContentPointer>(&text) {
        Ok(p) => Some(p),
        Err(e) => {
            log_line(
                data_dir,
                &format!("content pointer unreadable ({e}); falling back to the built-in version"),
            );
            None
        }
    }
}

pub fn save_pointer(data_dir: &Path, pointer: &ContentPointer) -> Result<(), String> {
    let json = serde_json::to_string_pretty(pointer)
        .map_err(|e| format!("content pointer serialize: {e}"))?;
    atomic_write(&pointer_path(data_dir), json.as_bytes())
}

/// The version installed: the pointer's, else the version this wrapper was
/// built as (the content it shipped with) — and never below the built-in
/// one (UPD-RT U6): a pointer left behind by an older wrapper does not make
/// the newer content this wrapper ships look "older". Such a pointer is
/// dropped at startup ([`super::loader::drop_pointer_older_than_built_in`]).
/// The verifier's floor is this plus the high-water mark:
/// [`super::verify::Baseline::new`] with [`TrustStore::high_water`].
pub fn installed_version(data_dir: &Path) -> Version {
    load_pointer(data_dir)
        .and_then(|p| Version::parse(&p.version))
        .map_or_else(built_in_version, |v| v.max(built_in_version()))
}

/// The content version this wrapper ships as. The floor for no-downgrade:
/// never below it ([`installed_version`], [`downgrade_floor`]).
pub fn built_in_version() -> Version {
    #[cfg(test)]
    if let Some(v) = BUILT_IN_FLOOR_FOR_TESTS.get() {
        return *v;
    }
    Version::parse(env!("CARGO_PKG_VERSION")).expect("Cargo.toml version is strict X.Y.Z")
}

/// Test-only floor override (see [`pin_built_in_floor_for_tests`]).
#[cfg(test)]
static BUILT_IN_FLOOR_FOR_TESTS: OnceLock<Version> = OnceLock::new();

/// Test-only: pin the built-in floor to a fixed version. The update e2e
/// suite's fixture stories are keyed to the content versions they were
/// written against ("previous kept" dirs, refusal messages, chain steps),
/// while the real built-in version moves with every release bump — without
/// this pin a release train re-keys every chain-walk test. Production
/// builds never compile this; [`built_in_version`] reads the Cargo version.
#[cfg(test)]
pub fn pin_built_in_floor_for_tests(v: Version) {
    let _ = BUILT_IN_FLOOR_FOR_TESTS.set(v);
}

/// The content directory the update pointer names, present or not. A pointer
/// whose `dir` is not a single safe path segment counts as no pointer.
pub(crate) fn pointed_content_dir(data_dir: &Path) -> Option<PathBuf> {
    let pointer = load_pointer(data_dir)?;
    if !is_path_segment(&pointer.dir) {
        log_line(
            data_dir,
            &format!(
                "content pointer names an unsafe directory {:?}; ignoring it",
                pointer.dir
            ),
        );
        return None;
    }
    Some(content_root(data_dir).join(pointer.dir))
}

/// The live content directory, when one has been applied. `None` on a stock
/// install (nothing has been downloaded yet; the app runs on what it
/// shipped with).
pub fn current_content_dir(data_dir: &Path) -> Option<PathBuf> {
    pointed_content_dir(data_dir).filter(|dir| dir.is_dir())
}

// ---------------------------------------------------------------------------
// Update log
// ---------------------------------------------------------------------------

/// Append one timestamped line to the update log, capping its size. "Log"
/// here means a file the tray app can actually leave behind — stderr goes
/// nowhere when launched from the desktop.
pub fn log_line(data_dir: &Path, line: &str) {
    let path = log_path(data_dir);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let stamp = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
    let entry = format!("[{stamp}] {}\n", line.replace('\n', " "));
    if fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, entry.as_bytes()))
        .is_err()
    {
        eprintln!("update: {line}");
        return;
    }
    eprintln!("update: {line}");
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > LOG_CAP_BYTES {
            if let Err(e) = trim_log_tail(&path) {
                eprintln!("update: could not trim {}: {e}", path.display());
            }
        }
    }
}

/// Keep only the newest [`LOG_KEEP_BYTES`] of the log, cut at a line start.
fn trim_log_tail(path: &Path) -> Result<(), String> {
    let bytes = fs::read(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let cut = bytes.len().saturating_sub(LOG_KEEP_BYTES as usize);
    let start = bytes[cut..]
        .iter()
        .position(|b| *b == b'\n')
        .map_or(bytes.len(), |i| cut + i + 1);
    let tail = &bytes[start..];
    atomic_write(path, tail)
}

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Write `bytes` to `path` through a temp file in the same directory
/// followed by rename: readers see the old content or the new, never a mix.
/// The file is fsynced before the rename (no empty file under a valid name
/// after a power loss) and the directory after it (the rename itself is
/// metadata the power loss would otherwise take back). Mode 0600 on unix,
/// matching every other state file in the data dir.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("could not create {}: {e}", parent.display()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} has no file name", path.display()))?;
    let tmp = parent.join(format!(".{name}.tmp-{}", std::process::id()));
    let write = (|| -> Result<(), String> {
        let mut file = fs::File::create(&tmp)
            .map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
        std::io::Write::write_all(&mut file, bytes)
            .map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        // Bytes and mode must be on the medium before anything can point
        // at them.
        file.sync_all()
            .map_err(|e| format!("could not flush {}: {e}", tmp.display()))?;
        drop(file);
        fs::rename(&tmp, path)
            .map_err(|e| format!("could not move {} into place: {e}", tmp.display()))?;
        #[cfg(unix)]
        sync_dir(parent);
        Ok(())
    })();
    if write.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write
}

/// Best-effort on purpose: a filesystem that refuses directory fsync must
/// not turn every state write into a failure — the file itself was flushed
/// before the rename. (Windows offers no directory fsync through std; the
/// file sync above is what holds there.)
#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Err(e) = fs::File::open(dir).and_then(|d| d.sync_all()) {
        eprintln!("update: could not flush {}: {e}", dir.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lhc-update-store-{label}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    const ROSTER_V1: &str = include_str!("fixtures/roster_v1_k1.json");

    /// A fixture roster as the fixtures issue it, and its core digest —
    /// what a build that pinned it would carry.
    fn roster_doc(text: &str) -> Value {
        serde_json::from_str(text).unwrap()
    }

    fn roster_digest(text: &str) -> String {
        Roster::from_stored(&roster_doc(text)).unwrap().core_digest
    }

    #[test]
    fn trust_store_roundtrip_is_atomic_and_0600() {
        let dir = temp_dir("trust");
        assert_eq!(
            load_trust(&dir),
            Ok(TrustStore::default()),
            "missing → defaults"
        );
        assert!(!baseline_path(&dir).exists(), "nothing baselined yet");

        let store = TrustStore {
            release_key: Some("ab".repeat(32)),
            release_pqc_key: Some("ab".repeat(1952)),
            roster: Some(roster_doc(ROSTER_V1)),
            notice: Some(Notice::SecurityRequired {
                version: "0.1.10".to_string(),
            }),
            last_check_ms: Some(42),
            last_refusal: None,
            // UPD-RT U6: a verified 0.1.10 security update whose download
            // failed — pending, and the lowest version this client accepts.
            high_water: Some("0.1.10".to_string()),
        };
        save_trust(&dir, &store).unwrap();
        assert_eq!(load_trust(&dir), Ok(store.clone()));
        assert_eq!(store.high_water(), Some(Version::new(0, 1, 10)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(trust_path(&dir)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Persisting a roster is what baselines the client: the marker says
        // so, naming the roster. The first save had nothing to back up.
        let marker: Baseline =
            serde_json::from_str(&fs::read_to_string(baseline_path(&dir)).unwrap()).unwrap();
        assert_eq!(marker.roster_seq, 1);
        assert_eq!(
            marker.roster_core_digest.as_deref(),
            Some(roster_digest(ROSTER_V1).as_str()),
            "the digest of the roster the client adopted"
        );
        assert!(!trust_bak_path(&dir).exists());
        assert!(fs::read_to_string(log_path(&dir))
            .unwrap()
            .contains("BASELINED roster seq 1 (core "));

        // No temp file is left behind.
        let leftovers: Vec<String> = fs::read_dir(update_dir(&dir))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// UPD-RT U1 fix 2: once a client has baselined, a trust store that is
    /// gone is a loss to refuse on — never a fresh start that falls back to
    /// the binary pin and re-baselines from whatever the host serves.
    #[test]
    fn a_baselined_client_whose_store_is_lost_is_refused_not_reset() {
        let dir = temp_dir("lost");
        let roster: Value =
            serde_json::from_str(include_str!("fixtures/roster_v1_k2.json")).unwrap();
        let store = TrustStore {
            release_key: Some("cd".repeat(32)),
            roster: Some(roster),
            ..TrustStore::default()
        };
        // Two saves, so a backup exists and "lost" below means BOTH copies.
        save_trust(&dir, &store).unwrap();
        save_trust(&dir, &store).unwrap();
        assert!(trust_bak_path(&dir).exists());
        let wipe = |dir: &Path| {
            let _ = fs::remove_file(trust_path(dir));
            let _ = fs::remove_file(trust_bak_path(dir));
        };

        // Both deleted: lost, and a loss writes nothing.
        wipe(&dir);
        let lost = load_trust(&dir).expect_err("baselined + no store = lost");
        assert!(
            lost.to_string()
                .starts_with("trust store lost — reinstall or restore ("),
            "{lost}"
        );
        assert!(
            lost.detail.contains("trust.json is missing"),
            "{}",
            lost.detail
        );
        assert!(
            lost.detail.contains("trust.json.bak is missing"),
            "{}",
            lost.detail
        );
        assert!(
            lost.detail.contains("baseline roster seq 1 (core "),
            "{}",
            lost.detail
        );
        assert!(!trust_path(&dir).exists(), "a loss writes nothing");

        // Truncated / garbage, no backup: lost.
        save_trust(&dir, &store).unwrap();
        fs::write(trust_path(&dir), "{not json").unwrap();
        let lost = load_trust(&dir).expect_err("garbage + baselined = lost");
        assert!(
            lost.detail.contains("trust.json is unreadable"),
            "{}",
            lost.detail
        );

        // A readable placeholder is not "the store": the marker says a
        // roster used to be here, and `{}` has none.
        fs::write(trust_path(&dir), "{}").unwrap();
        let lost = load_trust(&dir).expect_err("roster-less store + baselined = lost");
        assert!(
            lost.detail
                .contains("trust.json is readable but holds no roster"),
            "{}",
            lost.detail
        );

        // A roster that no longer parses counts the same.
        save_trust(&dir, &store).unwrap();
        let mut bad = store.clone();
        bad.roster = Some(serde_json::json!({"schema": "caw-approver-roster/v1", "seq": "one"}));
        fs::write(trust_path(&dir), serde_json::to_string(&bad).unwrap()).unwrap();
        assert!(load_trust(&dir).is_err(), "unparseable roster = lost");

        // An unreadable marker still counts as "baselined": the file is the
        // signal, its content only diagnostics.
        save_trust(&dir, &store).unwrap();
        wipe(&dir);
        fs::write(baseline_path(&dir), "not json").unwrap();
        let lost = load_trust(&dir).expect_err("unreadable marker still vouches");
        assert!(
            lost.to_string()
                .starts_with("trust store lost — reinstall or restore ("),
            "{lost}"
        );
        assert!(
            lost.detail
                .contains("baseline roster unknown (marker unreadable)"),
            "{}",
            lost.detail
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// UPD-RT U1 fix 2: `trust.json.bak` is the last-known-good copy — the
    /// store that was good immediately before the last save — and it is put
    /// back in place before anything refuses.
    #[test]
    fn a_lost_store_is_restored_from_the_last_known_good_copy() {
        let dir = temp_dir("restore");
        let roster: Value =
            serde_json::from_str(include_str!("fixtures/roster_v1_k1.json")).unwrap();
        let a = TrustStore {
            roster: Some(roster.clone()),
            ..TrustStore::default()
        };
        let b = TrustStore {
            release_key: Some("cd".repeat(32)),
            roster: Some(roster),
            ..TrustStore::default()
        };
        save_trust(&dir, &a).unwrap();
        save_trust(&dir, &b).unwrap();
        // One save behind by construction: whatever was good right before.
        assert_eq!(
            fs::read_to_string(trust_bak_path(&dir)).unwrap(),
            serde_json::to_string_pretty(&a).unwrap()
        );

        // Corrupt primary → the backup is put back, on disk and in hand.
        fs::write(trust_path(&dir), "{not json").unwrap();
        assert_eq!(load_trust(&dir), Ok(a.clone()));
        assert_eq!(
            fs::read_to_string(trust_path(&dir)).unwrap(),
            serde_json::to_string_pretty(&a).unwrap(),
            "the backup was copied back over the garbage"
        );
        assert!(fs::read_to_string(log_path(&dir))
            .unwrap()
            .contains("trust.json is unreadable ("));
        assert!(fs::read_to_string(log_path(&dir))
            .unwrap()
            .contains("; restored the last-known-good copy trust.json.bak"));

        // Deleted primary → the same way.
        wipe_file(&dir);
        assert_eq!(load_trust(&dir), Ok(a.clone()));
        assert!(trust_path(&dir).exists());
        assert!(fs::read_to_string(log_path(&dir))
            .unwrap()
            .contains("trust.json is missing; restored the last-known-good copy"));

        // Both gone → lost, not defaults.
        wipe_file(&dir);
        let _ = fs::remove_file(trust_bak_path(&dir));
        assert!(load_trust(&dir).is_err());

        // Once baselined, a roster-less placeholder never becomes the
        // backup: it would be worth nothing to restore from.
        save_trust(&dir, &b).unwrap();
        save_trust(&dir, &b).unwrap();
        let good_bak = fs::read(trust_bak_path(&dir)).unwrap();
        fs::write(trust_path(&dir), "{}").unwrap();
        save_trust(&dir, &b).unwrap();
        assert_eq!(
            fs::read(trust_bak_path(&dir)).unwrap(),
            good_bak,
            "placeholder never became the backup"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn wipe_file(dir: &Path) {
        let _ = fs::remove_file(trust_path(dir));
    }

    /// Before the first baseline there is nothing to lose: a corrupt store
    /// on a fresh client is logged and starts over — and "over" can only
    /// mean the pinned anchor.
    #[test]
    fn a_never_baselined_client_with_a_corrupt_store_starts_fresh() {
        let dir = temp_dir("fresh");
        fs::create_dir_all(update_dir(&dir)).unwrap();
        fs::write(trust_path(&dir), "{not json").unwrap();
        assert_eq!(load_trust(&dir), Ok(TrustStore::default()));
        let log = fs::read_to_string(log_path(&dir)).unwrap();
        assert!(
            log.contains("trust.json is unreadable (")
                && log.contains("never baselined — starting from the pinned roster anchor"),
            "{log}"
        );
        // A pre-baseline store (no roster yet) round-trips as-is.
        let pre = TrustStore {
            last_check_ms: Some(7),
            ..TrustStore::default()
        };
        save_trust(&dir, &pre).unwrap();
        assert_eq!(load_trust(&dir), Ok(pre));
        assert!(!baseline_path(&dir).exists(), "no roster → not baselined");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn held_roster_rebuilds_from_the_stored_document() {
        let dir = temp_dir("held");
        let roster: Value =
            serde_json::from_str(include_str!("fixtures/roster_v1_k1.json")).unwrap();
        let store = TrustStore {
            roster: Some(roster.clone()),
            ..TrustStore::default()
        };
        let held = held_roster(&dir, &store).expect("roster");
        assert_eq!(held.seq, 1);
        assert_eq!(held.approvers.len(), 2);
        assert!(held_roster(&dir, &TrustStore::default()).is_none());
        let mut bad = store.clone();
        bad.roster = Some(serde_json::json!({"schema": "caw-approver-roster/v1", "seq": "one"}));
        assert!(held_roster(&dir, &bad).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsafe_pointer_dir_counts_as_no_pointer_and_is_logged() {
        let dir = temp_dir("pointer-dir");
        let mut pointer = ContentPointer {
            version: "0.1.10".to_string(),
            dir: "v0.1.10".to_string(),
            previous_dir: None,
            clean: false,
        };
        save_pointer(&dir, &pointer).unwrap();
        assert_eq!(
            pointed_content_dir(&dir),
            Some(content_root(&dir).join("v0.1.10"))
        );

        // The escape target exists, so only the segment check can refuse it.
        fs::create_dir_all(dir.join("evil")).unwrap();
        for bad in ["../evil", "/etc", "a/b", "", "v0.1.10.", "nul"] {
            pointer.dir = bad.to_string();
            save_pointer(&dir, &pointer).unwrap();
            assert_eq!(pointed_content_dir(&dir), None, "{bad:?}");
            assert_eq!(current_content_dir(&dir), None, "{bad:?}");
        }
        assert!(fs::read_to_string(log_path(&dir))
            .unwrap()
            .contains("unsafe directory \"../evil\""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn content_pointer_roundtrip_and_installed_version_fallback() {
        // The pointer under test is 0.1.10: keep the compiled crate version
        // out of the floor so release bumps cannot re-key this test.
        pin_built_in_floor_for_tests(Version::new(0, 1, 9));
        let dir = temp_dir("pointer");
        assert_eq!(
            installed_version(&dir),
            built_in_version(),
            "stock install → built-in version"
        );
        assert!(current_content_dir(&dir).is_none());

        fs::create_dir_all(content_root(&dir).join("v0.1.10")).unwrap();
        let pointer = ContentPointer {
            version: "0.1.10".to_string(),
            dir: "v0.1.10".to_string(),
            previous_dir: Some("v0.1.9".to_string()),
            clean: false,
        };
        save_pointer(&dir, &pointer).unwrap();
        assert_eq!(load_pointer(&dir), Some(pointer.clone()));
        assert_eq!(installed_version(&dir), Version::new(0, 1, 10));
        assert_eq!(
            current_content_dir(&dir),
            Some(content_root(&dir).join("v0.1.10"))
        );

        // A pointer naming a directory that is gone resolves to no content
        // dir but still pins the installed version (no downgrade through a
        // deleted directory).
        let _ = fs::remove_dir_all(content_root(&dir).join("v0.1.10"));
        assert!(current_content_dir(&dir).is_none());
        assert_eq!(installed_version(&dir), Version::new(0, 1, 10));

        // Corrupt pointer → built-in version + log line.
        fs::write(pointer_path(&dir), "garbage").unwrap();
        assert_eq!(installed_version(&dir), built_in_version());
        assert!(fs::read_to_string(log_path(&dir))
            .unwrap()
            .contains("content pointer unreadable"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// UPD-RT U6 (b): the built-in version is a floor, not merely the
    /// fallback for a missing pointer.
    #[test]
    fn installed_version_never_falls_below_the_built_in_version() {
        let dir = temp_dir("floor");
        let built_in = built_in_version();
        let older = Version::new(
            built_in.major,
            built_in.minor,
            built_in.patch.saturating_sub(1),
        );
        assert!(
            older < built_in,
            "fixture needs a version below the built-in"
        );
        save_pointer(
            &dir,
            &ContentPointer {
                version: older.to_string(),
                dir: format!("v{older}"),
                previous_dir: None,
                clean: false,
            },
        )
        .unwrap();
        assert_eq!(
            installed_version(&dir),
            built_in,
            "a pointer an older wrapper left does not make this wrapper's content older"
        );
        let newer = Version::new(built_in.major, built_in.minor, built_in.patch + 1);
        save_pointer(
            &dir,
            &ContentPointer {
                version: newer.to_string(),
                dir: format!("v{newer}"),
                previous_dir: None,
                clean: false,
            },
        )
        .unwrap();
        assert_eq!(
            installed_version(&dir),
            newer,
            "a newer pointer is the installed version"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// UPD-RT U6: the high-water mark persists with the store, is absent
    /// from stores written before it existed, and only ever rises.
    #[test]
    fn high_water_persists_only_upward_and_old_stores_load_without_it() {
        let mut store = TrustStore::default();
        assert_eq!(store.high_water(), None);
        store.raise_high_water(&Version::new(0, 1, 13));
        store.raise_high_water(&Version::new(0, 1, 10));
        assert_eq!(
            store.high_water(),
            Some(Version::new(0, 1, 13)),
            "never lowered"
        );
        // A store written before the mark existed still loads, with none.
        let old: TrustStore =
            serde_json::from_value(serde_json::json!({"last_check_ms": 7})).unwrap();
        assert_eq!(old.high_water(), None);
        assert_eq!(old.last_check_ms, Some(7));
        // Unset, nothing is written — the file shape is unchanged for a fresh client.
        assert_eq!(
            serde_json::to_value(TrustStore::default()).unwrap(),
            serde_json::json!({})
        );
        // A mark that no longer parses counts as none, never a panic.
        let corrupt: TrustStore =
            serde_json::from_value(serde_json::json!({"high_water": "soon"})).unwrap();
        assert_eq!(corrupt.high_water(), None);
    }

    #[test]
    fn log_is_appended_timestamped_single_line_and_capped() {
        let dir = temp_dir("log");
        for i in 0..3000 {
            log_line(&dir, &format!("line {i:05} {}", "x".repeat(60)));
        }
        let text = fs::read_to_string(log_path(&dir)).unwrap();
        let size = fs::metadata(log_path(&dir)).unwrap().len();
        assert!(size <= LOG_CAP_BYTES, "log trimmed to the cap: {size}");
        assert!(
            size >= LOG_KEEP_BYTES.saturating_sub(200),
            "kept the tail: {size}"
        );
        let first = text.lines().next().unwrap();
        assert!(
            first.starts_with('[') && first.contains("Z] line "),
            "cut at a line boundary: {first:?}"
        );
        assert!(
            text.lines().last().unwrap().contains("line 02999"),
            "newest line survives"
        );
        assert!(text.lines().all(|l| l.starts_with('[')), "no partial lines");

        log_line(&dir, "two\nlines become one");
        assert!(fs::read_to_string(log_path(&dir))
            .unwrap()
            .ends_with("two lines become one\n"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_replaces_whole_content_only() {
        let dir = temp_dir("atomic");
        let path = dir.join("nested").join("file.json");
        atomic_write(&path, b"one").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"one");
        atomic_write(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        assert_eq!(
            fs::read_dir(dir.join("nested")).unwrap().count(),
            1,
            "temp file renamed away"
        );
        // A path whose parent is a regular file fails without leaving anything behind.
        let bad = path.join("under");
        assert!(atomic_write(&bad, b"x").is_err());
        assert_eq!(
            fs::read_dir(dir.join("nested")).unwrap().count(),
            1,
            "no temp file left behind"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn notices_serialize_tagged_and_resolve_at_the_installed_version() {
        let n = Notice::SecurityRequired {
            version: "0.1.10".to_string(),
        };
        assert_eq!(
            serde_json::to_value(&n).unwrap(),
            serde_json::json!({"state": "security_required", "version": "0.1.10"})
        );
        assert!(!n.resolved_at(Version::new(0, 1, 9)));
        assert!(n.resolved_at(Version::new(0, 1, 10)));
        let n = Notice::NewVersion {
            version: "1.0.0".to_string(),
        };
        assert_eq!(
            serde_json::to_value(&n).unwrap(),
            serde_json::json!({"state": "new_version", "version": "1.0.0"})
        );
        assert!(!n.resolved_at(Version::new(0, 1, 99)));
        let out = NoticeOut::ContentApplied {
            version: "0.1.10".to_string(),
        };
        assert_eq!(
            serde_json::to_value(&out).unwrap(),
            serde_json::json!({"state": "content_applied", "version": "0.1.10"})
        );
        let out = NoticeOut::SecurityRequired {
            version: "0.1.10".to_string(),
            applied: true,
        };
        assert_eq!(
            serde_json::to_value(&out).unwrap(),
            serde_json::json!({"state": "security_required", "version": "0.1.10", "applied": true})
        );
        // UPD-RT U8: the ack-class notices. Persisted, never auto-resolved,
        // tagged like the rest so old and new stores load the same way.
        let n = Notice::SecurityApplied {
            version: "0.1.10".to_string(),
            rotated: true,
        };
        assert_eq!(
            serde_json::to_value(&n).unwrap(),
            serde_json::json!({"state": "security_applied", "version": "0.1.10", "rotated": true})
        );
        assert!(
            !n.resolved_at(Version::new(0, 1, 10)),
            "installed by construction — only an ack clears it"
        );
        let n = Notice::SecurityApplied {
            version: "0.1.10".to_string(),
            rotated: false,
        };
        assert_eq!(
            serde_json::to_value(&n).unwrap(),
            serde_json::json!({"state": "security_applied", "version": "0.1.10", "rotated": false})
        );
        let n = Notice::TrustLost;
        assert_eq!(
            serde_json::to_value(&n).unwrap(),
            serde_json::json!({"state": "trust_lost"})
        );
        assert!(
            !n.resolved_at(Version::new(99, 0, 0)),
            "no version resolves a lost store"
        );
    }

    /// UPD-RT U8 (scope add): the trust-lost notice lives on a roster-less
    /// placeholder store — readable by `lost_store`/`lost_notice` while
    /// `load_trust` still refuses, and never mistaken for a trust rebuild.
    #[test]
    fn a_trust_lost_notice_is_read_back_from_the_placeholder_store() {
        let dir = temp_dir("lost-notice");
        let placeholder = TrustStore {
            notice: Some(Notice::TrustLost),
            ..TrustStore::default()
        };
        save_trust(&dir, &placeholder).unwrap();
        assert_eq!(
            lost_notice(&dir),
            Some(Notice::TrustLost),
            "the late-mounted UI reads the persisted incident"
        );
        assert_eq!(
            lost_store(&dir).unwrap().roster,
            None,
            "the placeholder holds no roster — never a trust rebuild"
        );
        // Nothing persisted → none (an ack with no file is a no-op).
        let empty = temp_dir("lost-notice-none");
        assert_eq!(lost_notice(&empty), None);
    }
}
