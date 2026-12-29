//! App self-update — the wrapper's OWN binary over the signed update channel
//! (MANIFEST.md §4.7).
//!
//! The content channel delivers data (`rules`/`data`); this module delivers
//! code. A signed manifest may carry an `app` section inside its signed
//! canonical core — `app: { version, artifacts: [{target, path, sha256,
//! size}] }` — advertising a newer build of this wrapper. Because it is
//! inside the signed core, the release key and the approver quorum cover
//! it exactly like content files: nothing here trusts a byte the verifier
//! did not accept.
//!
//! One check's app handling, in order — every failure keeps the running
//! build, logs, and stops:
//!
//! 1. [`stage_from_manifest`]: if the section advertises a build newer than
//!    the running one and ships an artifact for this platform, download it
//!    from `{base}/app/<version>/<path>` and gate it on `size` + `sha256` —
//!    the same rigor as content files — then persist the pending marker
//!    (`update/app-update.json` + `update/app-update.bin`). Idempotent: a
//!    marker that already names this version and digest is not re-fetched.
//! 2. [`apply_or_notice`], at the NEXT start, before the run loop: re-verify
//!    the staged bytes, then act per platform:
//!
//!    | platform                | action                                             |
//!    |-------------------------|----------------------------------------------------|
//!    | Windows (NSIS)         | run the installer silently (`/S`, currentUser — no elevation); exit after spawning |
//!    | Linux AppImage        | atomically replace the AppImage file (old kept as `.old` for rollback), launch the new file, exit |
//!    | Linux .deb            | cannot apply silently → notice, marker kept (capped for quiet builds) |
//!    | macOS .dmg            | cannot apply silently → notice, marker kept (capped for quiet builds) |
//!
//! A security build (`security: true` on the staging manifest) keeps its
//! notice loud at every start until the build is installed (plan §5); quiet
//! builds stop nagging after [`MAX_APPLY_ATTEMPTS`] starts. Any apply
//! failure keeps the old build, logs, and retries at the next start — the
//! attempt cap is what keeps a broken apply from looping forever.
//!
//! The decision layer ([`apply_plan`], [`stage_from_manifest`]'s gating) is
//! pure and unit-tested; the actor layer (spawning installers, launching
//! AppImages) is thin, `cfg`-gated, and documented — the tests never spawn
//! anything. The Windows and macOS legs cannot be executed on this Linux
//! host: see the module-level platform notes in [`apply_plan`].

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::loader::{Fetcher, UpdateUrls};
use super::store::{self, NoticeOut, PendingAppUpdate};
use super::verify::{self, Manifest, Version};

/// Apply attempts before the wrapper stops retrying a pending update that
/// keeps failing to apply — a broken apply (an installer that cannot write,
/// an AppImage directory that refuses the replacement) must not loop across
/// starts. Security builds are the exception: their notice stays loud until
/// installed (plan §5), so they are never capped away.
pub const MAX_APPLY_ATTEMPTS: u64 = 3;

/// The platform target this build is, when the update channel ships app
/// artifacts for it. `None` on a platform with no app-release target (the
/// app section is then logged and skipped — the content channel is
/// unaffected).
pub fn current_target() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => Some("windows-x86_64"),
        ("linux", "x86_64") => Some("linux-x86_64"),
        ("linux", "aarch64") => Some("linux-aarch64"),
        // The macOS bundle is one universal dmg for both architectures.
        ("macos", "x86_64") | ("macos", "aarch64") => Some("macos-universal"),
        _ => None,
    }
}

/// The running AppImage's path, when this process is an AppImage (the
/// AppImage runtime exports `$APPIMAGE`). `None` everywhere else — a `.deb`
/// or source install on Linux, and every non-AppImage platform.
pub fn running_appimage() -> Option<PathBuf> {
    std::env::var_os("APPIMAGE").map(PathBuf::from)
}

// ---------------------------------------------------------------------------
// Staging — download + gate + pending marker
// ---------------------------------------------------------------------------

/// What one check's app section did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageOutcome {
    /// Nothing to do: no `app` section, the running build is at or above
    /// the advertised one, no artifact for this platform, or one is already
    /// pending at this version and digest.
    Nothing,
    /// A verified artifact is staged (`update/app-update.bin`) and the
    /// pending marker (`update/app-update.json`) is persisted.
    Staged(PendingAppUpdate),
}

/// The notice the UI shows for a pending app update: the loud security
/// shape when the staging manifest was `security`, the badge otherwise
/// (plan §5; MANIFEST.md §4.7).
pub fn notice_for(marker: &PendingAppUpdate) -> NoticeOut {
    if marker.security {
        NoticeOut::SecurityRequired {
            version: marker.version.clone(),
            applied: false,
        }
    } else {
        NoticeOut::NewVersion {
            version: marker.version.clone(),
        }
    }
}

/// Stage the manifest's app-release section, if it advertises a newer build
/// for `target`. Independent of the content action: the same verified
/// [`Manifest`], the same download gate, a separate destination. Returns
/// `Err` only for staging failures (fetch, size/sha mismatch, disk) — the
/// caller logs and keeps the content update on every path; `Ok(Nothing)`
/// for every "nothing to do" case.
pub async fn stage_from_manifest(
    fetcher: &dyn Fetcher,
    urls: &UpdateUrls,
    data_dir: &Path,
    manifest: &Manifest,
    target: Option<&str>,
    running: Version,
) -> Result<StageOutcome, String> {
    let Some(app) = &manifest.app else {
        return Ok(StageOutcome::Nothing);
    };
    let app_version = app.version.to_string();
    let Some(target) = target else {
        store::log_line(
            data_dir,
            &format!(
                "APP: section advertises {app_version} but this platform has no app-release target; skipping"
            ),
        );
        return Ok(StageOutcome::Nothing);
    };
    if app.version <= running {
        // The running build is at or above what is advertised (a manual
        // install, or a stale section). Nothing to stage; a marker left over
        // from an older advertisement is handled at the next start
        // (ClearStale) or by the next staging pass.
        return Ok(StageOutcome::Nothing);
    }
    let Some(artifact) = app.artifact_for(target) else {
        store::log_line(
            data_dir,
            &format!("APP: release {app_version} ships no artifact for {target}; skipping"),
        );
        return Ok(StageOutcome::Nothing);
    };
    if artifact.size > verify::MAX_APP_ARTIFACT_BYTES {
        return Err(format!(
            "app artifact for {app_version} declares {} bytes, above the {}-byte cap",
            artifact.size,
            verify::MAX_APP_ARTIFACT_BYTES
        ));
    }

    // Already pending at this version + digest? The gate only trusts bytes
    // it fetched and hashed in one piece — an existing marker whose artifact
    // still passes re-verification is not re-fetched (idempotent, resumable).
    if let Some(existing) = store::load_app_update(data_dir) {
        if existing.version == app_version
            && existing.sha256 == artifact.sha256
            && artifact_passes(data_dir, &existing)
        {
            return Ok(StageOutcome::Staged(existing));
        }
    }

    let url = urls.app_url(&app.version, &artifact.path);
    let update = store::update_dir(data_dir);
    fs::create_dir_all(&update)
        .map_err(|e| format!("could not create {}: {e}", update.display()))?;
    // Stage in a scratch directory first: the artifact only lands at its
    // final path once it passed the gate, and the marker is written last —
    // a crash anywhere leaves no pending update (the next check re-stages).
    let staging = update.join(".app-staging");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)
        .map_err(|e| format!("could not create {}: {e}", staging.display()))?;
    let outcome = async {
        let bytes = fetcher.fetch(&url, verify::MAX_APP_ARTIFACT_BYTES).await?;
        if bytes.len() as u64 != artifact.size {
            return Err(format!(
                "{url}: size {} does not match the manifest's {}",
                bytes.len(),
                artifact.size
            ));
        }
        let digest = hex::encode(Sha256::digest(&bytes));
        if digest != artifact.sha256 {
            return Err(format!(
                "{url}: sha256 {digest} does not match the manifest's {}",
                artifact.sha256
            ));
        }
        let staged_file = staging.join("artifact");
        fs::write(&staged_file, &bytes)
            .map_err(|e| format!("could not write {}: {e}", staged_file.display()))?;
        // A rename onto an existing path is not portable (Windows refuses
        // it); the old artifact is removed first.
        let final_file = store::app_artifact_path(data_dir);
        let _ = fs::remove_file(&final_file);
        fs::rename(&staged_file, &final_file)
            .map_err(|e| format!("could not stage {}: {e}", final_file.display()))?;
        Ok(())
    }
    .await;
    let _ = fs::remove_dir_all(&staging);
    outcome?;

    let marker = PendingAppUpdate {
        version: app_version,
        target: target.to_string(),
        path: store::APP_ARTIFACT_FILE.to_string(),
        sha256: artifact.sha256.clone(),
        size: artifact.size,
        security: manifest.security,
        attempts: 0,
        at_ms: store::now_ms(),
    };
    store::save_app_update(data_dir, &marker)?;
    store::log_line(
        data_dir,
        &format!(
            "APP: staged {} for {target} ({} bytes; sha256 {}…); installs at the next start",
            marker.version,
            marker.size,
            &marker.sha256[..12]
        ),
    );
    Ok(StageOutcome::Staged(marker))
}

/// The staged artifact is present at the marker's path, its length matches,
/// and its SHA-256 matches. Re-checked before the next start executes the
/// bytes — the marker alone is not proof. The marker's `path` is one safe
/// segment by construction; a marker that names anything else fails here.
pub fn artifact_passes(data_dir: &Path, marker: &PendingAppUpdate) -> bool {
    if marker.path.is_empty() || marker.path.contains('/') || marker.path.contains('\\') {
        return false;
    }
    let path = store::update_dir(data_dir).join(&marker.path);
    let Ok(bytes) = fs::read(&path) else {
        return false;
    };
    bytes.len() as u64 == marker.size && hex::encode(Sha256::digest(&bytes)) == marker.sha256
}

// ---------------------------------------------------------------------------
// Apply at the next start — the decision layer (pure, unit-tested)
// ---------------------------------------------------------------------------

/// What the next start should do with a pending app update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyPlan {
    /// The running build is already at or above the pending version (or the
    /// marker's version no longer parses): drop the marker and the artifact.
    ClearStale,
    /// Windows: run the NSIS installer silently (`/S` — the bundle installs
    /// for the current user, no elevation). It replaces the app files and
    /// typically relaunches; the app exits after spawning it. A running
    /// binary is never replaced in place on Windows — the installer owns
    /// that. Cannot be executed on this Linux host; thin and documented.
    RunNsisInstaller { installer: PathBuf },
    /// Linux AppImage: atomically replace the running AppImage file (the old
    /// one is kept beside it as `<name>.old` for manual rollback), then
    /// launch the new file and exit. File operations only in
    /// [`replace_appimage_file`]; the launch is the thin actor layer.
    ReplaceAppImage {
        current: PathBuf,
        replacement: PathBuf,
        backup: PathBuf,
    },
    /// Cannot apply without privileges or interaction (a Linux `.deb` needs
    /// a package manager, a macOS `.dmg` must be opened by hand, and an
    /// unknown target has no action): tell the user, keep the marker.
    NotifyOnly { reason: String },
}

/// The pure decision — no side effects, fully unit-testable. `appimage` is
/// the running AppImage's path (from [`running_appimage`]) when there is
/// one. The platform notes live on the [`ApplyPlan`] variants.
pub fn apply_plan(
    data_dir: &Path,
    marker: &PendingAppUpdate,
    running: Version,
    appimage: Option<&Path>,
) -> ApplyPlan {
    let Some(version) = Version::parse(&marker.version) else {
        // A marker whose version no longer parses can never be "newer"; drop
        // it rather than carry an uninterpretable pending update.
        return ApplyPlan::ClearStale;
    };
    if version <= running {
        return ApplyPlan::ClearStale;
    }
    let artifact = store::update_dir(data_dir).join(&marker.path);
    match marker.target.as_str() {
        "windows-x86_64" => ApplyPlan::RunNsisInstaller { installer: artifact },
        "linux-x86_64" | "linux-aarch64" => match appimage {
            Some(current) => ApplyPlan::ReplaceAppImage {
                current: current.to_path_buf(),
                replacement: artifact,
                backup: appimage_backup_path(current),
            },
            // A .deb (or any non-AppImage) Linux install: the package
            // manager owns the files.
            None => ApplyPlan::NotifyOnly {
                reason: "this Linux install is a package install — download and install the new .deb/.AppImage from the update notice".to_string(),
            },
        },
        "macos-universal" => ApplyPlan::NotifyOnly {
            reason: "the macOS disk image must be opened by hand — download the new .dmg from the update notice".to_string(),
        },
        other => ApplyPlan::NotifyOnly {
            reason: format!("unknown app-update target {other:?}"),
        },
    }
}

/// The rollback copy of an AppImage file: `<name>.old` beside it.
fn appimage_backup_path(current: &Path) -> PathBuf {
    let mut backup = current.as_os_str().to_os_string();
    backup.push(".old");
    PathBuf::from(backup)
}

/// Replace an AppImage file in place: the new bytes take the old file's
/// path, the old file survives beside it as `<name>.old` (manual rollback).
/// The new file is first copied next to the target so the final move is a
/// same-directory rename — atomic on POSIX even when the staged artifact
/// lives on another filesystem (the app data dir vs. wherever the user keeps
/// the AppImage). File operations only: the caller launches the new file
/// and exits; the tests exercise this function directly.
///
/// Returns the backup path. On any failure after the old file was moved
/// aside, the old file is moved back — the running install survives.
#[cfg(unix)]
pub fn replace_appimage_file(current: &Path, replacement: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::PermissionsExt;

    if !replacement.is_file() {
        return Err(format!(
            "the staged app update is missing: {}",
            replacement.display()
        ));
    }
    let dir = current
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file_name = current
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "appimage".to_string());
    // Stage the new file beside the target (same filesystem), executable.
    let staged = dir.join(format!(".{file_name}.new"));
    let _ = fs::remove_file(&staged);
    fs::copy(replacement, &staged)
        .map_err(|e| format!("could not stage the AppImage replacement: {e}"))?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("could not make the AppImage replacement executable: {e}"))?;

    let backup = appimage_backup_path(current);
    // A leftover `.old` from an earlier replacement is replaced too.
    let _ = fs::remove_file(&backup);
    let had_current = current.is_file();
    if had_current {
        fs::rename(current, &backup).map_err(|e| {
            let _ = fs::remove_file(&staged);
            format!("could not move the old AppImage aside: {e}")
        })?;
    }
    if let Err(e) = fs::rename(&staged, current) {
        // Roll back so the install survives a failed replacement.
        if had_current {
            let _ = fs::rename(&backup, current);
        }
        let _ = fs::remove_file(&staged);
        return Err(format!("could not replace the AppImage: {e}"));
    }
    // The staged artifact in the update dir is spent.
    let _ = fs::remove_file(replacement);
    Ok(backup)
}

/// Non-Unix hosts have no AppImage runtime; the plan never selects this
/// branch there, but the function must still exist for the actor layer.
#[cfg(not(unix))]
pub fn replace_appimage_file(_current: &Path, _replacement: &Path) -> Result<PathBuf, String> {
    Err("AppImage replacement is only defined on Unix-like systems".to_string())
}

// ---------------------------------------------------------------------------
// Apply at the next start — the actor layer (thin; tests never spawn)
// ---------------------------------------------------------------------------

/// What the startup apply step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// No pending app update.
    None,
    /// A platform action ran — the caller exits (or relaunches) right after.
    Applied,
    /// The user must act: the notice went out, the marker stays (or was
    /// capped and cleared after the last telling).
    Notified,
    /// The pending update was dropped: stale, corrupt, or the attempt cap.
    Cleared,
}

/// Startup entry point: apply a verified pending app update, or — where
/// silent application is impossible — re-emit its notice. Called before the
/// run loop and the first check, from [`super::init`].
///
/// Never blocks startup on failure: the old build keeps running, the marker
/// (if any) stays for the next start, the attempt cap bounds the retries,
/// and the update log says why. `appimage` is the running AppImage's path
/// (from [`running_appimage`]); `running` is the wrapper build in place.
pub fn apply_or_notice(
    data_dir: &Path,
    appimage: Option<&Path>,
    running: Version,
    on_notice: &mut (dyn FnMut(&NoticeOut) + Send),
) -> ApplyOutcome {
    let Some(mut marker) = store::load_app_update(data_dir) else {
        return ApplyOutcome::None;
    };
    // Re-verify the staged bytes before acting on them: the marker names
    // what was fetched and hashed, and this is the one moment those bytes
    // are about to run as code.
    if !artifact_passes(data_dir, &marker) {
        store::log_line(
            data_dir,
            &format!(
                "APP: the staged artifact for {} failed re-verification; dropping it — the next check re-stages",
                marker.version
            ),
        );
        let _ = store::clear_app_update(data_dir);
        return ApplyOutcome::Cleared;
    }
    match apply_plan(data_dir, &marker, running, appimage) {
        ApplyPlan::ClearStale => {
            store::log_line(
                data_dir,
                &format!(
                    "APP: the pending {} is not newer than the running {}; dropping it",
                    marker.version, running
                ),
            );
            let _ = store::clear_app_update(data_dir);
            ApplyOutcome::Cleared
        }
        ApplyPlan::NotifyOnly { reason } => {
            // A security build stays loud at every start until installed
            // (plan §5) — never capped. A quiet build stops nagging after
            // MAX_APPLY_ATTEMPTS starts: one last telling, then the marker
            // goes (the next check re-stages if the host still advertises
            // the build).
            if !marker.security && marker.attempts >= MAX_APPLY_ATTEMPTS {
                return capped(data_dir, &marker, on_notice);
            }
            if !marker.security {
                marker.attempts += 1;
                if let Err(e) = store::save_app_update(data_dir, &marker) {
                    store::log_line(
                        data_dir,
                        &format!("APP: could not update the attempt count: {e}"),
                    );
                }
            }
            store::log_line(
                data_dir,
                &format!("APP: {} pending — {reason}", marker.version),
            );
            let notice = notice_for(&marker);
            on_notice(&notice);
            ApplyOutcome::Notified
        }
        ApplyPlan::RunNsisInstaller { installer } => {
            if marker.attempts >= MAX_APPLY_ATTEMPTS {
                return capped(data_dir, &marker, on_notice);
            }
            marker.attempts += 1;
            let _ = store::save_app_update(data_dir, &marker);
            match spawn_nsis_installer(&installer) {
                Ok(()) => {
                    store::log_line(
                        data_dir,
                        &format!(
                            "APP: started the installer {} (/S); exiting so it can replace the app files",
                            installer.display()
                        ),
                    );
                    ApplyOutcome::Applied
                }
                Err(e) => {
                    store::log_line(
                        data_dir,
                        &format!(
                            "APP: could not start the installer: {e}; keeping the running build"
                        ),
                    );
                    let notice = notice_for(&marker);
                    on_notice(&notice);
                    ApplyOutcome::Notified
                }
            }
        }
        ApplyPlan::ReplaceAppImage {
            current,
            replacement,
            backup,
        } => {
            if marker.attempts >= MAX_APPLY_ATTEMPTS {
                return capped(data_dir, &marker, on_notice);
            }
            marker.attempts += 1;
            let _ = store::save_app_update(data_dir, &marker);
            match replace_appimage_file(&current, &replacement) {
                Ok(_) => {
                    // The files are replaced: the pending state is over —
                    // clear the marker before launching, so a launch failure
                    // cannot re-enter the apply path. The old build survives
                    // as the `.old` backup for manual rollback.
                    let _ = store::clear_app_update(data_dir);
                    match launch_appimage(&current) {
                        Ok(()) => {
                            store::log_line(
                                data_dir,
                                &format!(
                                    "APP: replaced {} with {}; the old file is kept at {} — launching the new build and exiting",
                                    current.display(),
                                    marker.version,
                                    backup.display()
                                ),
                            );
                            ApplyOutcome::Applied
                        }
                        Err(e) => {
                            // The new file is in place but could not be
                            // started: say so loudly and exit — launch-at-
                            // login or the user starts the new build.
                            store::log_line(
                                data_dir,
                                &format!(
                                    "APP: replaced the AppImage but could not launch it: {e} — the new build is in place at {}",
                                    current.display()
                                ),
                            );
                            let notice = notice_for(&marker);
                            on_notice(&notice);
                            ApplyOutcome::Applied
                        }
                    }
                }
                Err(e) => {
                    store::log_line(
                        data_dir,
                        &format!(
                            "APP: could not replace the AppImage: {e}; keeping the running build — the next start retries (capped)"
                        ),
                    );
                    let notice = notice_for(&marker);
                    on_notice(&notice);
                    ApplyOutcome::Notified
                }
            }
        }
    }
}

/// The attempt cap ran out: one last telling, then the marker goes.
fn capped(
    data_dir: &Path,
    marker: &PendingAppUpdate,
    on_notice: &mut (dyn FnMut(&NoticeOut) + Send),
) -> ApplyOutcome {
    store::log_line(
        data_dir,
        &format!(
            "APP: {} still pending after {} start(s) — giving up on the automatic path; reinstall manually if the update matters",
            marker.version,
            marker.attempts + 1
        ),
    );
    let notice = notice_for(marker);
    on_notice(&notice);
    let _ = store::clear_app_update(data_dir);
    ApplyOutcome::Cleared
}

/// Windows: start the NSIS installer silently. `/S` is the NSIS silent flag;
/// the bundle's `installMode: currentUser` needs no elevation. The installer
/// replaces the app files and typically relaunches — the app exits right
/// after this returns. Never executed on this Linux host (thin + documented).
#[cfg(windows)]
fn spawn_nsis_installer(installer: &Path) -> Result<(), String> {
    std::process::Command::new(installer)
        .arg("/S")
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("could not spawn {}: {e}", installer.display()))
}

#[cfg(not(windows))]
fn spawn_nsis_installer(_installer: &Path) -> Result<(), String> {
    Err("the NSIS installer only runs on Windows".to_string())
}

/// Launch the replaced AppImage detached from this process, so the old
/// instance can exit without taking the new one down. The AppImage runtime
/// re-mounts the new file itself.
#[cfg(unix)]
fn launch_appimage(path: &Path) -> Result<(), String> {
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new(path);
    // A new process group: the child survives this process's exit and any
    // session-level signal the old instance receives on its way out.
    cmd.process_group(0);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("could not launch {}: {e}", path.display()))
}

#[cfg(not(unix))]
fn launch_appimage(_path: &Path) -> Result<(), String> {
    Err("the AppImage launch only runs on Unix-like systems".to_string())
}

#[cfg(test)]
mod tests;
