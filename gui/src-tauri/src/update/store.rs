//! Persistent state of the update system — everything under the app data
//! dir, user-profile paths only (plan §2: no system paths, no elevation
//! anywhere).
//!
//! ```text
//! <data_dir>/update/trust.json      adopted release key, held roster, pending notices
//! <data_dir>/update/update.log      append-only refusals / applies (size-capped)
//! <data_dir>/content/current.json   the pointer: which versioned dir is live
//! <data_dir>/content/v<X.Y.Z>/      one directory per applied content version
//! <data_dir>/content/.staging-*/    an in-progress download (removed on failure)
//! ```
//!
//! Every write lands through [`atomic_write`]: a temp file in the target
//! directory, then rename. A crash mid-write leaves the previous file
//! intact, never a half-written one — the pointer especially must either
//! name the old content or the new, never a mix (plan §3.7).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::verify::{Roster, Version};

pub const TRUST_FILE: &str = "trust.json";
pub const LOG_FILE: &str = "update.log";
pub const POINTER_FILE: &str = "current.json";
/// The update log is a diagnostic tail, not an archive: past this size it
/// is cut back to its newest [`LOG_KEEP_BYTES`].
const LOG_CAP_BYTES: u64 = 128 * 1024;
const LOG_KEEP_BYTES: u64 = 32 * 1024;

// ---------------------------------------------------------------------------
// Trust store
// ---------------------------------------------------------------------------

/// What the client trusts between runs. Written only after a document
/// verified; a corrupt or missing store fails closed to "binary pin, no
/// roster" — the client then refuses everything until it re-establishes
/// trust through the release key.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TrustStore {
    /// The adopted release public key (64 hex). `None` → the binary pin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_key: Option<String>,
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
}

/// A notice the UI must keep showing. `ContentApplied` is deliberately not
/// here: it is silent and emitted once, never persisted (plan §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Notice {
    /// A newer wrapper version exists (unknown category): badge + text,
    /// until that version is installed.
    NewVersion { version: String },
    /// A security update is pending: loud modal + sound + banner, at every
    /// start until it is installed.
    SecurityRequired { version: String },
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
    /// installed" (shown once, then cleared).
    SecurityRequired { version: String, applied: bool },
}

impl Notice {
    /// Does this pending notice still apply at `installed`? A notice for a
    /// version the client already has is resolved.
    pub fn resolved_at(&self, installed: Version) -> bool {
        let version = match self {
            Notice::NewVersion { version } | Notice::SecurityRequired { version } => version,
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

pub fn log_path(data_dir: &Path) -> PathBuf {
    update_dir(data_dir).join(LOG_FILE)
}

/// Load the trust store. Missing → defaults. Corrupt → defaults plus a log
/// line: a store we cannot parse is not a store we can trust, and the
/// release-key path re-establishes everything legitimately.
pub fn load_trust(data_dir: &Path) -> TrustStore {
    let path = trust_path(data_dir);
    let Some(text) = fs::read_to_string(&path).ok() else {
        return TrustStore::default();
    };
    match serde_json::from_str::<TrustStore>(&text) {
        Ok(store) => store,
        Err(e) => {
            log_line(
                data_dir,
                &format!("trust store unreadable ({e}); starting from the binary pin"),
            );
            TrustStore::default()
        }
    }
}

/// The roster the client holds, rebuilt from the stored document. `None`
/// when nothing is held or the stored document no longer parses — the
/// latter is logged and leaves the client re-establishing its baseline.
pub fn held_roster(data_dir: &Path, store: &TrustStore) -> Option<Roster> {
    let document = store.roster.as_ref()?;
    match Roster::from_stored(document) {
        Ok(roster) => Some(roster),
        Err(e) => {
            log_line(
                data_dir,
                &format!("held roster unreadable ({e}); treating none as held"),
            );
            None
        }
    }
}

pub fn save_trust(data_dir: &Path, store: &TrustStore) -> Result<(), String> {
    let json =
        serde_json::to_string_pretty(store).map_err(|e| format!("trust store serialize: {e}"))?;
    atomic_write(&trust_path(data_dir), json.as_bytes())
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
/// built as (the content it shipped with).
pub fn installed_version(data_dir: &Path) -> Version {
    load_pointer(data_dir)
        .and_then(|p| Version::parse(&p.version))
        .unwrap_or_else(built_in_version)
}

/// The content version this wrapper ships as. The floor for no-downgrade.
pub fn built_in_version() -> Version {
    Version::parse(env!("CARGO_PKG_VERSION")).expect("Cargo.toml version is strict X.Y.Z")
}

/// The live content directory, when one has been applied. `None` on a stock
/// install (nothing has been downloaded yet; the app runs on what it
/// shipped with).
pub fn current_content_dir(data_dir: &Path) -> Option<PathBuf> {
    let pointer = load_pointer(data_dir)?;
    let dir = content_root(data_dir).join(&pointer.dir);
    dir.is_dir().then_some(dir)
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
/// Mode 0600 on unix, matching every other state file in the data dir.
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
        fs::write(&tmp, bytes).map_err(|e| format!("could not write {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path)
            .map_err(|e| format!("could not move {} into place: {e}", tmp.display()))
    })();
    if write.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write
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

    #[test]
    fn trust_store_roundtrip_is_atomic_and_0600() {
        let dir = temp_dir("trust");
        assert_eq!(
            load_trust(&dir),
            TrustStore::default(),
            "missing → defaults"
        );

        let store = TrustStore {
            release_key: Some("ab".repeat(32)),
            roster: Some(serde_json::json!({"schema": "caw-approver-roster/v1"})),
            notice: Some(Notice::SecurityRequired {
                version: "0.1.10".to_string(),
            }),
            last_check_ms: Some(42),
            last_refusal: None,
        };
        save_trust(&dir, &store).unwrap();
        assert_eq!(load_trust(&dir), store);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(trust_path(&dir)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // No temp file is left behind.
        let leftovers: Vec<String> = fs::read_dir(update_dir(&dir))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // Corrupt store: defaults, and the fact is logged.
        fs::write(trust_path(&dir), "{not json").unwrap();
        assert_eq!(load_trust(&dir), TrustStore::default());
        let log = fs::read_to_string(log_path(&dir)).unwrap();
        assert!(log.contains("trust store unreadable"), "{log}");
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
    fn content_pointer_roundtrip_and_installed_version_fallback() {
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
    }
}
