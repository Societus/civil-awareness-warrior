//! Unit tests for the self-update decision layer (MANIFEST.md §4.7): the
//! app-section staging gate, the pending-marker lifecycle, the apply plan,
//! and the AppImage file replacement. The actor layer — spawning the NSIS
//! installer, launching the AppImage — is deliberately not exercised here:
//! those branches are thin, `cfg`-gated, and documented in the module docs
//! (the Windows and macOS legs cannot run on this Linux host at all).

use super::*;
use crate::update::loader::MapFetcher;
use crate::update::verify::{self, AppArtifact, AppRelease, Manifest, Roster, Version};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("lhc-app-update-{label}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn urls() -> UpdateUrls {
    UpdateUrls::new("https://updates.example.test/updates").unwrap()
}

fn app_section(sha256: &str, size: u64) -> AppRelease {
    AppRelease {
        version: Version::new(0, 2, 0),
        artifacts: vec![AppArtifact {
            target: "linux-x86_64".to_string(),
            path: "artifact.bin".to_string(),
            sha256: sha256.to_string(),
            size,
        }],
    }
}

/// A trusted manifest carrying (or not) the app section. The content side
/// is empty — these tests are about the app leg only.
fn manifest_with_app(app: Option<AppRelease>, security: bool) -> Manifest {
    Manifest {
        version: Version::new(0, 2, 0),
        issued_at: 0,
        security,
        categories: Vec::new(),
        files: Vec::new(),
        app,
        new_release_key: None,
        new_release_pqc_key: None,
        core_digest: String::new(),
        roster: Roster {
            seq: 1,
            approvers: Vec::new(),
            signed_by: String::new(),
            document: Value::Null,
            core_digest: String::new(),
        },
        valid_approvers: Vec::new(),
        required_approvers: 0,
    }
}

fn marker(version: &str, target: &str, security: bool, attempts: u64) -> PendingAppUpdate {
    PendingAppUpdate {
        version: version.to_string(),
        target: target.to_string(),
        path: store::APP_ARTIFACT_FILE.to_string(),
        sha256: String::new(),
        size: 0,
        security,
        attempts,
        at_ms: 12345,
    }
}

/// Persist a pending update whose artifact bytes are `bytes` (the marker
/// carries the matching digest and size).
fn seed_pending(
    dir: &Path,
    version: &str,
    target: &str,
    security: bool,
    attempts: u64,
    bytes: &[u8],
) -> PendingAppUpdate {
    fs::create_dir_all(store::update_dir(dir)).unwrap();
    fs::write(store::app_artifact_path(dir), bytes).unwrap();
    let m = PendingAppUpdate {
        version: version.to_string(),
        target: target.to_string(),
        path: store::APP_ARTIFACT_FILE.to_string(),
        sha256: hex::encode(Sha256::digest(bytes)),
        size: bytes.len() as u64,
        security,
        attempts,
        at_ms: 0,
    };
    store::save_app_update(dir, &m).unwrap();
    m
}

fn log_contains(dir: &Path, needle: &str) -> bool {
    fs::read_to_string(store::log_path(dir))
        .unwrap_or_default()
        .contains(needle)
}

// ---------------------------------------------------------------------------
// Platform target
// ---------------------------------------------------------------------------

#[test]
fn current_target_is_a_known_target_or_none() {
    if let Some(target) = current_target() {
        assert!(verify::APP_TARGETS.contains(&target), "{target}");
    }
}

// ---------------------------------------------------------------------------
// The apply plan (pure decision layer)
// ---------------------------------------------------------------------------

#[test]
fn apply_plan_windows_runs_the_installer() {
    let dir = temp_dir("plan-win");
    let m = marker("0.2.0", "windows-x86_64", false, 0);
    let plan = apply_plan(&dir, &m, Version::new(0, 1, 9), None);
    assert_eq!(
        plan,
        ApplyPlan::RunNsisInstaller {
            installer: store::update_dir(&dir).join(store::APP_ARTIFACT_FILE)
        }
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_plan_appimage_replaces_the_file() {
    let dir = temp_dir("plan-appimage");
    let m = marker("0.2.0", "linux-x86_64", false, 0);
    let current = Path::new("/opt/caw/Civil Awareness Warrior.AppImage");
    let mut backup = current.as_os_str().to_os_string();
    backup.push(".old");
    let plan = apply_plan(&dir, &m, Version::new(0, 1, 9), Some(current));
    assert_eq!(
        plan,
        ApplyPlan::ReplaceAppImage {
            current: current.to_path_buf(),
            replacement: store::update_dir(&dir).join(store::APP_ARTIFACT_FILE),
            backup: PathBuf::from(backup),
        }
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_plan_package_installs_fall_back_to_notice() {
    let dir = temp_dir("plan-notify");
    // A .deb install: no AppImage runtime to replace.
    let m = marker("0.2.0", "linux-x86_64", false, 0);
    assert!(matches!(
        apply_plan(&dir, &m, Version::new(0, 1, 9), None),
        ApplyPlan::NotifyOnly { .. }
    ));
    // The macOS disk image must be opened by hand.
    let m = marker("0.2.0", "macos-universal", false, 0);
    assert!(matches!(
        apply_plan(&dir, &m, Version::new(0, 1, 9), None),
        ApplyPlan::NotifyOnly { .. }
    ));
    // An unknown target has no action.
    let m = marker("0.2.0", "plan9-x86", false, 0);
    assert!(matches!(
        apply_plan(&dir, &m, Version::new(0, 1, 9), None),
        ApplyPlan::NotifyOnly { .. }
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_plan_stale_or_unparseable_is_cleared() {
    let dir = temp_dir("plan-stale");
    let m = marker("0.2.0", "windows-x86_64", false, 0);
    // The running build is already at (or above) the pending version.
    assert_eq!(
        apply_plan(&dir, &m, Version::new(0, 2, 0), None),
        ApplyPlan::ClearStale
    );
    assert_eq!(
        apply_plan(&dir, &m, Version::new(0, 3, 0), None),
        ApplyPlan::ClearStale
    );
    // A marker whose version no longer parses can never be "newer".
    let bad = marker("not-a-version", "windows-x86_64", false, 0);
    assert_eq!(
        apply_plan(&dir, &bad, Version::new(0, 1, 9), None),
        ApplyPlan::ClearStale
    );
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// The pending marker lifecycle
// ---------------------------------------------------------------------------

#[test]
fn marker_roundtrips_and_clears() {
    let dir = temp_dir("marker");
    assert!(store::load_app_update(&dir).is_none());
    let m = marker("0.2.0", "linux-x86_64", true, 0);
    store::save_app_update(&dir, &m).unwrap();
    assert_eq!(store::load_app_update(&dir).unwrap(), m);
    // A corrupt marker reads as "no pending update" — the next check
    // re-stages, so this never needs healing.
    fs::write(store::app_update_path(&dir), b"{not json").unwrap();
    assert!(store::load_app_update(&dir).is_none());
    // Clear removes both files, and is idempotent.
    store::clear_app_update(&dir).unwrap();
    assert!(store::load_app_update(&dir).is_none());
    assert!(!store::app_artifact_path(&dir).exists());
    store::clear_app_update(&dir).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn artifact_passes_gates_on_size_and_digest() {
    let dir = temp_dir("artifact-gate");
    fs::create_dir_all(store::update_dir(&dir)).unwrap();
    let bytes = b"hello\n";
    fs::write(store::app_artifact_path(&dir), bytes).unwrap();
    let m = PendingAppUpdate {
        version: "0.2.0".to_string(),
        target: "linux-x86_64".to_string(),
        path: store::APP_ARTIFACT_FILE.to_string(),
        sha256: hex::encode(Sha256::digest(bytes)),
        size: bytes.len() as u64,
        security: false,
        attempts: 0,
        at_ms: 0,
    };
    assert!(artifact_passes(&dir, &m));
    // Wrong size.
    let mut bad = m.clone();
    bad.size += 1;
    assert!(!artifact_passes(&dir, &bad));
    // Flipped byte: same length, wrong digest.
    let mut bad = m.clone();
    bad.sha256 = hex::encode(Sha256::digest(b"hellp\n"));
    assert!(!artifact_passes(&dir, &bad));
    // A marker path that is not a single safe segment never passes.
    let mut bad = m.clone();
    bad.path = "../evil.bin".to_string();
    assert!(!artifact_passes(&dir, &bad));
    // Missing artifact.
    fs::remove_file(store::app_artifact_path(&dir)).unwrap();
    assert!(!artifact_passes(&dir, &m));
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Staging — download + gate + pending marker
// ---------------------------------------------------------------------------

#[tokio::test]
async fn stage_gates_size_and_sha_and_persists_the_marker() {
    let dir = temp_dir("stage-ok");
    let bytes = b"artifact-bytes\n".to_vec();
    let sha = hex::encode(Sha256::digest(&bytes));
    let urls = urls();
    let url = urls.app_url(&Version::new(0, 2, 0), "artifact.bin");
    let host = MapFetcher::new(&[(url.as_str(), bytes.as_slice())]);
    let manifest = manifest_with_app(Some(app_section(&sha, bytes.len() as u64)), false);
    let outcome = stage_from_manifest(
        &host,
        &urls,
        &dir,
        &manifest,
        Some("linux-x86_64"),
        Version::new(0, 1, 9),
    )
    .await
    .unwrap();
    let StageOutcome::Staged(m) = outcome else {
        panic!("must stage");
    };
    assert_eq!(m.version, "0.2.0");
    assert_eq!(m.target, "linux-x86_64");
    assert_eq!(m.size, bytes.len() as u64);
    assert_eq!(m.sha256, sha);
    assert!(!m.security);
    assert_eq!(store::load_app_update(&dir).unwrap(), m);
    assert_eq!(fs::read(store::app_artifact_path(&dir)).unwrap(), bytes);
    // Idempotent: a second stage does not re-fetch the gated artifact.
    let before = host.requested.lock().unwrap().len();
    let outcome = stage_from_manifest(
        &host,
        &urls,
        &dir,
        &manifest,
        Some("linux-x86_64"),
        Version::new(0, 1, 9),
    )
    .await
    .unwrap();
    assert!(matches!(outcome, StageOutcome::Staged(_)));
    assert_eq!(
        host.requested.lock().unwrap().len(),
        before,
        "the artifact was re-fetched"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stage_refuses_size_and_sha_mismatches() {
    let dir = temp_dir("stage-mismatch");
    let bytes = b"artifact-bytes\n".to_vec();
    let sha = hex::encode(Sha256::digest(&bytes));
    let urls = urls();
    let url = urls.app_url(&Version::new(0, 2, 0), "artifact.bin");
    let host = MapFetcher::new(&[(url.as_str(), bytes.as_slice())]);
    // Declared size wrong: refused before the marker exists.
    let manifest = manifest_with_app(Some(app_section(&sha, bytes.len() as u64 + 1)), false);
    let err = stage_from_manifest(
        &host,
        &urls,
        &dir,
        &manifest,
        Some("linux-x86_64"),
        Version::new(0, 1, 9),
    )
    .await
    .unwrap_err();
    assert!(err.contains("size"), "{err}");
    assert!(store::load_app_update(&dir).is_none());
    assert!(!store::app_artifact_path(&dir).exists());
    // Declared sha wrong: same refusal.
    let manifest = manifest_with_app(
        Some(app_section(&"0".repeat(64), bytes.len() as u64)),
        false,
    );
    let err = stage_from_manifest(
        &host,
        &urls,
        &dir,
        &manifest,
        Some("linux-x86_64"),
        Version::new(0, 1, 9),
    )
    .await
    .unwrap_err();
    assert!(err.contains("sha256"), "{err}");
    assert!(store::load_app_update(&dir).is_none());
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stage_skips_when_there_is_nothing_to_do() {
    let dir = temp_dir("stage-skip");
    let urls = urls();
    let sha = "0".repeat(64);
    let empty = MapFetcher::new(&[]);
    // No app section at all.
    let manifest = manifest_with_app(None, false);
    assert!(matches!(
        stage_from_manifest(
            &empty,
            &urls,
            &dir,
            &manifest,
            Some("linux-x86_64"),
            Version::new(0, 1, 9)
        )
        .await
        .unwrap(),
        StageOutcome::Nothing
    ));
    // The running build is at or above the advertised one.
    let manifest = manifest_with_app(Some(app_section(&sha, 10)), false);
    assert!(matches!(
        stage_from_manifest(
            &empty,
            &urls,
            &dir,
            &manifest,
            Some("linux-x86_64"),
            Version::new(0, 2, 0)
        )
        .await
        .unwrap(),
        StageOutcome::Nothing
    ));
    // No artifact for this platform.
    assert!(matches!(
        stage_from_manifest(
            &empty,
            &urls,
            &dir,
            &manifest,
            Some("windows-x86_64"),
            Version::new(0, 1, 9)
        )
        .await
        .unwrap(),
        StageOutcome::Nothing
    ));
    // No target on this platform.
    assert!(matches!(
        stage_from_manifest(&empty, &urls, &dir, &manifest, None, Version::new(0, 1, 9))
            .await
            .unwrap(),
        StageOutcome::Nothing
    ));
    assert!(store::load_app_update(&dir).is_none());
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Apply at the next start
// ---------------------------------------------------------------------------

#[test]
fn apply_or_notice_without_a_pending_update_is_none() {
    let dir = temp_dir("notice-none");
    let mut notices = Vec::new();
    let outcome = apply_or_notice(&dir, None, Version::new(0, 1, 9), &mut |n| {
        notices.push(n.clone())
    });
    assert_eq!(outcome, ApplyOutcome::None);
    assert!(notices.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apply_or_notice_notifies_and_keeps_the_marker_for_package_installs() {
    let dir = temp_dir("notice-quiet");
    let dir = dir.as_path();
    seed_pending(dir, "0.2.0", "linux-x86_64", false, 0, b"bytes\n");
    let mut notices = Vec::new();
    let outcome = apply_or_notice(dir, None, Version::new(0, 1, 9), &mut |n| {
        notices.push(n.clone())
    });
    assert_eq!(outcome, ApplyOutcome::Notified);
    assert_eq!(
        notices,
        vec![NoticeOut::NewVersion {
            version: "0.2.0".to_string()
        }]
    );
    let m = store::load_app_update(dir).unwrap();
    assert_eq!(m.attempts, 1, "the attempt was recorded");
    assert!(
        store::app_artifact_path(dir).is_file(),
        "the artifact stays"
    );
}

#[test]
fn apply_or_notice_security_never_caps() {
    let dir = temp_dir("notice-security");
    let dir = dir.as_path();
    // A security build stays loud at every start until installed (plan §5):
    // even far past the quiet cap, it notifies and keeps the marker.
    seed_pending(dir, "0.2.0", "linux-x86_64", true, 99, b"bytes\n");
    let mut notices = Vec::new();
    let outcome = apply_or_notice(dir, None, Version::new(0, 1, 9), &mut |n| {
        notices.push(n.clone())
    });
    assert_eq!(outcome, ApplyOutcome::Notified);
    assert_eq!(
        notices,
        vec![NoticeOut::SecurityRequired {
            version: "0.2.0".to_string(),
            applied: false
        }]
    );
    assert_eq!(
        store::load_app_update(dir).unwrap().attempts,
        99,
        "security markers are not attempt-counted"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn apply_or_notice_quiet_notices_stop_after_the_cap() {
    let dir = temp_dir("notice-cap");
    let dir = dir.as_path();
    seed_pending(
        dir,
        "0.2.0",
        "linux-x86_64",
        false,
        MAX_APPLY_ATTEMPTS - 1,
        b"bytes\n",
    );
    // One more quiet start is allowed…
    let mut notices = Vec::new();
    let outcome = apply_or_notice(dir, None, Version::new(0, 1, 9), &mut |n| {
        notices.push(n.clone())
    });
    assert_eq!(outcome, ApplyOutcome::Notified);
    assert_eq!(
        store::load_app_update(dir).unwrap().attempts,
        MAX_APPLY_ATTEMPTS
    );
    // …and the next one gives up: one last telling, then the marker goes.
    let mut notices = Vec::new();
    let outcome = apply_or_notice(dir, None, Version::new(0, 1, 9), &mut |n| {
        notices.push(n.clone())
    });
    assert_eq!(outcome, ApplyOutcome::Cleared);
    assert_eq!(notices.len(), 1);
    assert!(store::load_app_update(dir).is_none());
    assert!(!store::app_artifact_path(dir).exists());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn apply_or_notice_drops_stale_and_corrupt_pending_updates() {
    let dir = temp_dir("notice-stale");
    let dir = dir.as_path();
    seed_pending(dir, "0.2.0", "linux-x86_64", false, 0, b"bytes\n");
    // The running build is already at the pending version.
    let mut notices = Vec::new();
    let outcome = apply_or_notice(dir, None, Version::new(0, 2, 0), &mut |n| {
        notices.push(n.clone())
    });
    assert_eq!(outcome, ApplyOutcome::Cleared);
    assert!(notices.is_empty());
    assert!(store::load_app_update(dir).is_none());
    assert!(!store::app_artifact_path(dir).exists());

    // A staged artifact that no longer re-verifies is dropped, loudly.
    seed_pending(dir, "0.2.0", "linux-x86_64", false, 0, b"bytes\n");
    fs::write(store::app_artifact_path(dir), b"tampered\n").unwrap();
    let mut notices = Vec::new();
    let outcome = apply_or_notice(dir, None, Version::new(0, 1, 9), &mut |n| {
        notices.push(n.clone())
    });
    assert_eq!(outcome, ApplyOutcome::Cleared);
    assert!(notices.is_empty());
    assert!(store::load_app_update(dir).is_none());
    assert!(log_contains(dir, "failed re-verification"));
    let _ = fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// AppImage file replacement (file operations only — never a launch)
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[test]
fn replace_appimage_swaps_the_file_and_keeps_the_old() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("appimage-replace");
    let current = dir.join("caw.AppImage");
    fs::write(&current, b"old\n").unwrap();
    let replacement = dir.join("staged.bin");
    fs::write(&replacement, b"new\n").unwrap();
    let backup = replace_appimage_file(&current, &replacement).unwrap();
    assert_eq!(fs::read(&current).unwrap(), b"new\n");
    assert_eq!(fs::read(&backup).unwrap(), b"old\n");
    assert!(!replacement.exists(), "the staged artifact is spent");
    assert_eq!(
        fs::metadata(&current).unwrap().permissions().mode() & 0o755,
        0o755,
        "the replacement is executable"
    );
    // A second replacement overwrites the old `.old` backup.
    let newer = dir.join("staged2.bin");
    fs::write(&newer, b"newer\n").unwrap();
    replace_appimage_file(&current, &newer).unwrap();
    assert_eq!(fs::read(&current).unwrap(), b"newer\n");
    assert_eq!(fs::read(&backup).unwrap(), b"new\n");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn replace_appimage_missing_artifact_is_an_error() {
    let dir = temp_dir("appimage-missing");
    let current = dir.join("caw.AppImage");
    fs::write(&current, b"old\n").unwrap();
    let missing = dir.join("nope.bin");
    let err = replace_appimage_file(&current, &missing).unwrap_err();
    assert!(err.contains("missing"), "{err}");
    assert_eq!(
        fs::read(&current).unwrap(),
        b"old\n",
        "the running install survives"
    );
    let _ = fs::remove_dir_all(&dir);
}
