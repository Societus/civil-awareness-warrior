//! End-to-end checks of the whole procedure against an in-memory host:
//! fetch → verify → stage + gate → switch → commit trust → notice. Every
//! document is an issuer-signed fixture (`fixtures/`); the test keys are
//! never committed.

use super::*;
use crate::update::loader::MapFetcher;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;

const BASE: &str = "https://updates.example.test/updates";
const V_0_1_9: Version = Version::new(0, 1, 9);

fn fixture(name: &str) -> &'static str {
    match name {
        "roster_v1_k1.json" => include_str!("fixtures/roster_v1_k1.json"),
        "roster_v1_k2.json" => include_str!("fixtures/roster_v1_k2.json"),
        "roster_v2_five.json" => include_str!("fixtures/roster_v2_five.json"),
        "roster_v1_mallory.json" => include_str!("fixtures/roster_v1_mallory.json"),
        // The release-key-only attacker package (UPD-RT U1).
        "roster_v1_swapped.json" => include_str!("fixtures/roster_v1_swapped.json"),
        "manifest_0.1.13_outsider.json" => include_str!("fixtures/manifest_0.1.13_outsider.json"),
        "manifest_0.1.10.json" => include_str!("fixtures/manifest_0.1.10.json"),
        "manifest_0.1.10_security.json" => include_str!("fixtures/manifest_0.1.10_security.json"),
        "manifest_0.1.11_rotation.json" => include_str!("fixtures/manifest_0.1.11_rotation.json"),
        "manifest_0.1.12_k2.json" => include_str!("fixtures/manifest_0.1.12_k2.json"),
        // The rotation chain (UPD-RT U3, MANIFEST.md §8.2 step bundles).
        "roster_v1_k3.json" => include_str!("fixtures/roster_v1_k3.json"),
        "roster_v2_five_k2.json" => include_str!("fixtures/roster_v2_five_k2.json"),
        "manifest_0.1.13_rotation_k3.json" => {
            include_str!("fixtures/manifest_0.1.13_rotation_k3.json")
        }
        "manifest_0.1.14_k3.json" => include_str!("fixtures/manifest_0.1.14_k3.json"),
        "manifest_0.1.12_k2_v2.json" => include_str!("fixtures/manifest_0.1.12_k2_v2.json"),
        "manifest_0.1.11_rotation_content.json" => {
            include_str!("fixtures/manifest_0.1.11_rotation_content.json")
        }
        "steps_index_one_rotation.json" => include_str!("fixtures/steps_index_one_rotation.json"),
        "steps_index_two_rotations.json" => include_str!("fixtures/steps_index_two_rotations.json"),
        "steps_index_rotation_then_replacement.json" => {
            include_str!("fixtures/steps_index_rotation_then_replacement.json")
        }
        "steps_index_rotation_content_two.json" => {
            include_str!("fixtures/steps_index_rotation_content_two.json")
        }
        "manifest_0.1.13_one_sig.json" => include_str!("fixtures/manifest_0.1.13_one_sig.json"),
        "manifest_0.1.13_two_sigs.json" => include_str!("fixtures/manifest_0.1.13_two_sigs.json"),
        "manifest_0.1.13_unknown_category.json" => {
            include_str!("fixtures/manifest_0.1.13_unknown_category.json")
        }
        // UPD-RT U4: the loud-notice cases; U5: the weak-key attack; U6: an
        // older signed manifest.
        "manifest_0.1.13_unknown_category_security.json" => {
            include_str!("fixtures/manifest_0.1.13_unknown_category_security.json")
        }
        "manifest_0.1.11_rotation_unknown_category.json" => {
            include_str!("fixtures/manifest_0.1.11_rotation_unknown_category.json")
        }
        "steps_index_rotation_unknown_category.json" => {
            include_str!("fixtures/steps_index_rotation_unknown_category.json")
        }
        "roster_v1_weak.json" => include_str!("fixtures/roster_v1_weak.json"),
        "manifest_0.1.13_weak_approver_sig.json" => {
            include_str!("fixtures/manifest_0.1.13_weak_approver_sig.json")
        }
        "manifest_0.1.9.json" => include_str!("fixtures/manifest_0.1.9.json"),
        "manifest_0.1.8_downgrade.json" => include_str!("fixtures/manifest_0.1.8_downgrade.json"),
        "manifest_0.1.13_tampered.json" => include_str!("fixtures/manifest_0.1.13_tampered.json"),
        // Self-update app-release section (§4.7).
        "manifest_0.2.0_v2.json" => include_str!("fixtures/manifest_0.2.0_v2.json"),
        "manifest_0.2.0_v2_app.json" => include_str!("fixtures/manifest_0.2.0_v2_app.json"),
        "manifest_0.2.0_v2_app_tampered.json" => {
            include_str!("fixtures/manifest_0.2.0_v2_app_tampered.json")
        }
        "manifest_0.2.0_v2_app_security.json" => {
            include_str!("fixtures/manifest_0.2.0_v2_app_security.json")
        }
        // The v2 (hybrid) roster the app fixtures' clients hold.
        "roster_v2hyb_k1.json" => include_str!("fixtures/roster_v2hyb_k1.json"),
        "roster_v2hyb_k2.json" => include_str!("fixtures/roster_v2hyb_k2.json"),
        other => panic!("no fixture {other}"),
    }
}

fn keys() -> Value {
    serde_json::from_str(include_str!("fixtures/keys.json")).unwrap()
}

fn k1() -> String {
    keys()["release"].as_str().unwrap().to_string()
}

fn k2() -> String {
    keys()["release2"].as_str().unwrap().to_string()
}

fn k3() -> String {
    keys()["release3"].as_str().unwrap().to_string()
}

/// The content files the manifests reference, as bytes.
fn content_bytes(rel: &str) -> Vec<u8> {
    let content: Value = serde_json::from_str(include_str!("fixtures/content.json")).unwrap();
    content[rel]["content_utf8"]
        .as_str()
        .unwrap()
        .as_bytes()
        .to_vec()
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("lhc-update-check-{label}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Pretend the wrapper was installed at `version` with a content dir.
fn seed_installed(dir: &Path, version: &str) {
    let v = Version::parse(version).unwrap();
    let name = format!("v{v}");
    fs::create_dir_all(store::content_root(dir).join(&name)).unwrap();
    store::save_pointer(
        dir,
        &store::ContentPointer {
            version: version.to_string(),
            dir: name,
            previous_dir: None,
            clean: false,
        },
    )
    .unwrap();
}

/// An in-memory update host.
struct Host {
    urls: UpdateUrls,
    files: Vec<(String, Vec<u8>)>,
    /// The installed content version the most recent `.manifest()` served
    /// for; `.roster()` registers the roster at the same `?from=` the
    /// client will request for it, so manifest and roster URLs line up.
    installed: Version,
}

impl Host {
    fn new() -> Host {
        Host {
            urls: UpdateUrls::new(BASE).unwrap(),
            files: Vec::new(),
            // A placeholder — `.manifest()` always runs before `.roster()`
            // in these tests and overwrites it.
            installed: Version::new(0, 1, 9),
        }
    }

    /// Serve fixture `name` as the manifest for a client at `installed`.
    fn manifest(mut self, installed: &Version, name: &str) -> Host {
        self.installed = *installed;
        self.files.push((
            self.urls.manifest_url(installed),
            fixture(name).as_bytes().to_vec(),
        ));
        self
    }

    fn roster(mut self, name: &str) -> Host {
        self.files.push((
            self.urls.roster_url(&self.installed),
            fixture(name).as_bytes().to_vec(),
        ));
        self
    }

    /// Serve every content file that manifest fixture `name` references, at
    /// its `version` URL, verbatim.
    fn content_of(mut self, version: &str, name: &str) -> Host {
        let doc: Value = serde_json::from_str(fixture(name)).unwrap();
        let v = Version::parse(version).unwrap();
        for entry in doc["files"].as_array().unwrap() {
            let path = entry["path"].as_str().unwrap();
            self.files
                .push((self.urls.file_url(&v, path), content_bytes(path)));
        }
        self
    }

    /// Corrupt one served file in place, keeping its length so the failure
    /// is the sha256 gate and not the size cap.
    fn corrupt(mut self, version: &str, path: &str) -> Host {
        let url = self.urls.file_url(&Version::parse(version).unwrap(), path);
        let body = &mut self
            .files
            .iter_mut()
            .find(|(u, _)| *u == url)
            .expect("file was served")
            .1;
        let last = body.last_mut().expect("non-empty fixture");
        *last = if *last == b'x' { b'y' } else { b'x' };
        self
    }

    /// Serve raw bytes at `url` (replacing what was there): the unsigned
    /// chain index, or a damaged document.
    fn at(mut self, url: String, body: impl Into<Vec<u8>>) -> Host {
        self.files.retain(|(u, _)| *u != url);
        self.files.push((url, body.into()));
        self
    }

    /// Serve fixture `name` as the rotation-chain index.
    fn steps_index(self, name: &str) -> Host {
        let url = self.urls.steps_index_url();
        self.at(url, fixture(name).as_bytes().to_vec())
    }

    /// Serve step `n`'s bundle: the manifest that carried the transition
    /// and the roster it establishes.
    fn step(self, n: u64, manifest: &str, roster: &str) -> Host {
        let (manifest_url, roster_url) =
            (self.urls.step_manifest_url(n), self.urls.step_roster_url(n));
        self.at(manifest_url, fixture(manifest).as_bytes().to_vec())
            .at(roster_url, fixture(roster).as_bytes().to_vec())
    }

    /// Replace what step `n`'s `which` document (`manifest` / `roster`)
    /// serves with raw bytes.
    fn damage_step(self, n: u64, which: &str, body: impl Into<Vec<u8>>) -> Host {
        let url = match which {
            "manifest" => self.urls.step_manifest_url(n),
            "roster" => self.urls.step_roster_url(n),
            other => panic!("no step document {other}"),
        };
        self.at(url, body)
    }

    fn build(self) -> MapFetcher {
        let refs: Vec<(&str, &[u8])> = self
            .files
            .iter()
            .map(|(u, b)| (u.as_str(), b.as_slice()))
            .collect();
        MapFetcher::new(&refs)
    }
}

async fn run(dir: &Path, host: Host, pin: &str) -> (CheckReport, Vec<NoticeOut>) {
    run_with(dir, host.build(), pin).await
}

/// A check by a build that pins the v1 roster (as every test here does
/// unless it says otherwise).
async fn run_with(dir: &Path, fetcher: MapFetcher, pin: &str) -> (CheckReport, Vec<NoticeOut>) {
    run_anchored(dir, fetcher, pin, "", Some(&anchor())).await
}

/// A check by a build that pins no roster at all.
async fn run_unanchored(
    dir: &Path,
    fetcher: MapFetcher,
    pin: &str,
) -> (CheckReport, Vec<NoticeOut>) {
    run_anchored(dir, fetcher, pin, "", None).await
}

async fn run_anchored(
    dir: &Path,
    fetcher: MapFetcher,
    pin: &str,
    pqc_pin: &str,
    anchor: Option<&verify::RosterAnchor>,
) -> (CheckReport, Vec<NoticeOut>) {
    let mut notices = Vec::new();
    let report = run_check_pinned(dir, BASE, pin, pqc_pin, anchor, &fetcher, &mut |n| {
        notices.push(n.clone())
    })
    .await;
    (report, notices)
}

/// The release ML-DSA-65 key of the hybrid fixture generation (§12.6) —
/// what a v2-capable test build pins beside the release key.
fn hybrid_pqc_pin() -> String {
    let doc: Value = serde_json::from_str(fixture("roster_v2hyb_k1.json")).unwrap();
    doc["signatures"]["release"]["pqc_key"]
        .as_str()
        .unwrap()
        .to_string()
}

/// A check by a build that pins the hybrid generation's release ML-DSA key:
/// what a v2-capable build carries once the release PQ key ceremony has run
/// (§12.7).
async fn run_hybrid(dir: &Path, host: Host, pin: &str) -> (CheckReport, Vec<NoticeOut>) {
    run_anchored(
        dir,
        host.build(),
        pin,
        hybrid_pqc_pin().as_str(),
        Some(&anchor()),
    )
    .await
}

/// Every e2e check runs with the built-in floor pinned to `V_0_1_9`: the
/// fixture stories (content versions, "previous kept" dirs, refusal
/// messages) are written against that era, and the real built-in version
/// moves with every release bump. Production keeps the compiled floor —
/// the override is cfg(test)-only (store::pin_built_in_floor_for_tests).
async fn run_check_pinned(
    data_dir: &Path,
    base_url: &str,
    pin: &str,
    pqc_pin: &str,
    anchor: Option<&verify::RosterAnchor>,
    fetcher: &dyn Fetcher,
    on_notice: &mut (dyn FnMut(&NoticeOut) + Send),
) -> CheckReport {
    store::pin_built_in_floor_for_tests(V_0_1_9);
    run_check(data_dir, base_url, pin, pqc_pin, anchor, fetcher, on_notice).await
}

/// The roster anchor the build under test pins: roster v1 as issued.
fn anchor() -> verify::RosterAnchor {
    let r = verify::Roster::from_stored(
        &serde_json::from_str::<Value>(fixture("roster_v1_k1.json")).unwrap(),
    )
    .unwrap();
    verify::RosterAnchor {
        seq: r.seq,
        core_digest: r.core_digest,
    }
}

fn log(dir: &Path) -> String {
    fs::read_to_string(store::log_path(dir)).unwrap_or_default()
}

fn applied(report: &CheckReport) -> (&str, bool, bool, usize, u64) {
    match &report.outcome {
        Outcome::Applied {
            version,
            security,
            rotated,
            files,
            bytes,
        } => (version.as_str(), *security, *rotated, *files, *bytes),
        other => panic!("expected Applied, got {other:?}"),
    }
}

#[test]
fn no_key_pinned_means_the_channel_is_off_and_nothing_is_fetched() {
    let dir = temp_dir("unconfigured");
    let fetcher = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10.json")
        .build();
    let rt = tauri::async_runtime::block_on(run_with(&dir, fetcher, ""));
    assert_eq!(rt.0.outcome, Outcome::NotConfigured);
    assert!(rt.1.is_empty());
    assert!(log(&dir).contains("release key not pinned"));
    assert!(!store::content_root(&dir).exists());
    let _ = fs::remove_dir_all(&dir);
}

/// The roster anchor has the same empty-until-ceremony semantics as the
/// key: a build with a key but no pinned roster trusts nothing rather than
/// letting the key pick the approvers.
#[tokio::test]
async fn no_roster_anchor_pinned_means_the_channel_is_off_and_nothing_is_fetched() {
    let dir = temp_dir("unanchored");
    seed_installed(&dir, "0.1.9");
    let fetcher = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10.json")
        .roster("roster_v1_k1.json")
        .build();
    let (report, notices) = run_unanchored(&dir, fetcher, &k1()).await;
    assert_eq!(report.outcome, Outcome::NotConfigured);
    assert!(notices.is_empty());
    assert!(log(&dir).contains("roster anchor not pinned in this build"));
    assert!(!store::content_root(&dir).join("v0.1.10").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_verified_content_update_applies_silently_and_the_next_check_is_current() {
    let dir = temp_dir("apply");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10.json")
        .roster("roster_v1_k1.json")
        .content_of("0.1.10", "manifest_0.1.10.json");
    let (report, notices) = run(&dir, host, &k1()).await;

    assert_eq!(applied(&report), ("0.1.10", false, false, 2, 13));
    assert_eq!(report.installed, "0.1.9");
    assert_eq!(
        notices,
        vec![NoticeOut::ContentApplied {
            version: "0.1.10".to_string()
        }],
        "silent: no badge, no modal"
    );

    // On disk: the new dir is live, the old one is kept until a clean run,
    // the pointer names both, the trust store holds the roster.
    let root = store::content_root(&dir);
    assert_eq!(store::current_content_dir(&dir), Some(root.join("v0.1.10")));
    assert_eq!(
        fs::read(root.join("v0.1.10/data/notes.txt")).unwrap(),
        b"hello\n"
    );
    assert!(root.join("v0.1.9").is_dir(), "previous kept");
    let pointer = store::load_pointer(&dir).unwrap();
    assert_eq!(pointer.previous_dir.as_deref(), Some("v0.1.9"));
    assert!(!pointer.clean);
    let trust = store::load_trust(&dir).unwrap();
    assert!(
        trust.release_key.is_none(),
        "no rotation: the binary pin stays the key"
    );
    assert!(trust.roster.is_some() && trust.notice.is_none() && trust.last_refusal.is_none());
    assert!(trust.last_check_ms.is_some());
    // Adopting the roster is what baselines this client from now on.
    assert!(store::baseline_path(&dir).exists(), "baselined");
    let log = log(&dir);
    assert!(
        log.contains("APPLIED 0.1.10 (2 file(s), 13 bytes;")
            && log.contains(&format!("roster seq 1 (core {}", anchor().core_digest))
            && log.contains("previous v0.1.9 kept")
            && log.contains(&format!(
                "BASELINED roster seq 1 (core {}",
                anchor().core_digest
            )),
        "{log}"
    );

    // Same host again (now serving from=0.1.10): nothing to do, no notice.
    let host = Host::new()
        .manifest(&Version::new(0, 1, 10), "manifest_0.1.10.json")
        .roster("roster_v1_k1.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::UpToDate {
            version: "0.1.10".to_string()
        }
    );
    assert!(notices.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_security_update_is_loud_once_and_then_clear() {
    let dir = temp_dir("security");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10_security.json")
        .roster("roster_v1_k1.json")
        .content_of("0.1.10", "manifest_0.1.10_security.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report), ("0.1.10", true, false, 2, 13));
    assert_eq!(
        notices,
        vec![NoticeOut::SecurityRequired {
            version: "0.1.10".to_string(),
            applied: true
        }]
    );
    assert_eq!(report.notice, notices.first().cloned());
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        // UPD-RT U8: applied is no longer event-only — it persists (until
        // acknowledged) instead of vanishing with the window that saw it.
        Some(Notice::SecurityApplied {
            version: "0.1.10".to_string(),
            rotated: false
        }),
        "no longer pending — but persisted until acknowledged"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_pending_security_update_stays_loud_until_it_installs() {
    let dir = temp_dir("security-pending");
    seed_installed(&dir, "0.1.9");
    let pending = NoticeOut::SecurityRequired {
        version: "0.1.10".to_string(),
        applied: false,
    };

    // Verified, but a file fails the gate: nothing changes, the notice is
    // persisted as pending.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10_security.json")
        .roster("roster_v1_k1.json")
        .content_of("0.1.10", "manifest_0.1.10_security.json")
        .corrupt("0.1.10", "data/notes.txt");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert!(
        matches!(report.outcome, Outcome::Failed { ref detail } if detail.contains("sha256 mismatch")),
        "{:?}",
        report.outcome
    );
    assert_eq!(notices, vec![pending.clone()]);
    assert_eq!(report.notice, Some(pending.clone()));
    assert_eq!(
        store::installed_version(&dir),
        V_0_1_9,
        "still on the old version"
    );
    assert_eq!(
        store::current_content_dir(&dir),
        Some(store::content_root(&dir).join("v0.1.9"))
    );
    assert!(
        !store::content_root(&dir).join(".staging-0.1.10").exists(),
        "staging discarded"
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        Some(Notice::SecurityRequired {
            version: "0.1.10".to_string()
        })
    );
    assert!(log(&dir).contains("download refused: data/notes.txt: sha256 mismatch"));

    // Host unreachable: still pending, re-emitted, nothing changes.
    let (report, notices) = run(&dir, Host::new(), &k1()).await;
    assert!(matches!(report.outcome, Outcome::Failed { .. }));
    assert_eq!(
        notices,
        vec![pending.clone()],
        "shown again until installed"
    );

    // Fixed host: applied, loud once with applied=true — and the applied
    // state persists until acknowledged (UPD-RT U8).
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10_security.json")
        .roster("roster_v1_k1.json")
        .content_of("0.1.10", "manifest_0.1.10_security.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert!(applied(&report).1);
    assert_eq!(
        notices,
        vec![NoticeOut::SecurityRequired {
            version: "0.1.10".to_string(),
            applied: true
        }]
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        Some(Notice::SecurityApplied {
            version: "0.1.10".to_string(),
            rotated: false
        })
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn refused_documents_change_nothing_and_are_logged() {
    let dir = temp_dir("refused");
    seed_installed(&dir, "0.1.9");

    // Tampered manifest: signatures invalid.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_tampered.json")
        .roster("roster_v1_k1.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail } if detail.contains("release-signature: release signature INVALID")),
        "{:?}",
        report.outcome
    );
    assert!(notices.is_empty());

    // Roster signed by an outsider.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10.json")
        .roster("roster_v1_mallory.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail } if detail.contains("roster: roster was signed by")),
        "{:?}",
        report.outcome
    );

    // Downgrade, fully signed.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.8_downgrade.json")
        .roster("roster_v1_k1.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail } if detail.contains("version: downgrade refused")),
        "{:?}",
        report.outcome
    );

    // Nothing on disk moved; the refusals are in the log and the store.
    assert_eq!(store::installed_version(&dir), V_0_1_9);
    assert_eq!(
        fs::read_dir(store::content_root(&dir)).unwrap().count(),
        2,
        "v0.1.9 + pointer only"
    );
    let trust = store::load_trust(&dir).unwrap();
    assert!(
        trust.roster.is_none(),
        "a refused manifest never advances trust"
    );
    assert!(trust
        .last_refusal
        .as_deref()
        .is_some_and(|r| r.contains("downgrade refused")));
    let log = log(&dir);
    assert!(
        log.contains("REFUSED release-signature")
            && log.contains("REFUSED roster")
            && log.contains("REFUSED version"),
        "{log}"
    );
    assert_eq!(log.lines().filter(|l| l.contains("REFUSED")).count(), 3);
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U1: the complete release-key-only package — a roster the release
/// key signed with an attacker approver (`roster_v1_swapped`), plus a
/// manifest signed by the release key AND that attacker
/// (`manifest_0.1.13_outsider`: alice + mallory, both genuine signatures).
/// Before the anchor, a fresh client adopted the roster and applied the
/// manifest: two signatures, one key. Now the pin refuses it at the roster
/// step, nothing is trusted or loaded, and the genuine update still applies.
#[tokio::test]
async fn a_release_key_only_attacker_package_cannot_baseline_a_fresh_client() {
    let dir = temp_dir("attacker");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_outsider.json")
        .roster("roster_v1_swapped.json")
        .content_of("0.1.13", "manifest_0.1.13_outsider.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail }
            if detail.contains("roster: first roster core digest")
                && detail.contains("is not the one pinned in this build")),
        "{:?}",
        report.outcome
    );
    assert!(notices.is_empty());
    assert_eq!(store::installed_version(&dir), V_0_1_9);
    assert!(
        !store::content_root(&dir).join("v0.1.13").exists(),
        "nothing staged or switched"
    );
    let trust = store::load_trust(&dir).unwrap();
    assert!(
        trust.roster.is_none(),
        "the attacker's approvers were not adopted"
    );
    assert!(!store::baseline_path(&dir).exists(), "not baselined");
    let log = log(&dir);
    assert!(
        log.contains("REFUSED roster: first roster core digest"),
        "{log}"
    );
    assert!(!log.contains("BASELINED"), "{log}");

    // The genuine package applies: the anchor is the real roster, and it
    // is what an honest host serves.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10.json")
        .roster("roster_v1_k1.json")
        .content_of("0.1.10", "manifest_0.1.10.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report), ("0.1.10", false, false, 2, 13));
    assert!(store::baseline_path(&dir).exists());
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U1 fix 2: a baselined client that loses its trust store is
/// refused — it does not fall back to the binary pin, which is the FIRST
/// key, and so does not re-baseline from whatever the host serves. Here
/// the client rotated K1→K2; the lost store would have resurrected the
/// retired K1, on which the attacker package is built.
#[tokio::test]
async fn a_lost_trust_store_is_refused_never_rebaselined_and_never_falls_back_to_the_pin() {
    let dir = temp_dir("trust-lost");
    seed_installed(&dir, "0.1.9");
    // First contact IS the rotation: the roster is the anchor re-signed
    // under K2 (same core), so a fresh client takes it and adopts K2.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.11_rotation.json")
        .roster("roster_v1_k2.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report), ("0.1.11", true, true, 0, 0));
    let good = fs::read(store::trust_path(&dir)).unwrap();
    assert_eq!(
        store::load_trust(&dir).unwrap().release_key.as_deref(),
        Some(k2().as_str())
    );
    assert!(store::baseline_path(&dir).exists(), "baselined");
    assert!(log(&dir).contains("BASELINED roster seq 1"));

    // Both copies lost. The host serves the K1 package: before the fix the
    // pin came back as the held key and the roster was taken on trust.
    fs::remove_file(store::trust_path(&dir)).unwrap();
    let _ = fs::remove_file(store::trust_bak_path(&dir));
    let fetcher = Host::new()
        .manifest(&Version::new(0, 1, 11), "manifest_0.1.13_outsider.json")
        .roster("roster_v1_swapped.json")
        .content_of("0.1.13", "manifest_0.1.13_outsider.json")
        .build();
    let mut notices = Vec::new();
    let report = run_check_pinned(&dir, BASE, &k1(), "", Some(&anchor()), &fetcher, &mut |n| {
        notices.push(n.clone())
    })
    .await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail }
            if detail.starts_with("trust store lost — reinstall or restore (")),
        "{:?}",
        report.outcome
    );
    assert_eq!(
        notices,
        vec![NoticeOut::TrustLost],
        "U8 (scope add): the incident is loud, not log-only"
    );
    assert!(
        fetcher.requested.lock().unwrap().is_empty(),
        "nothing fetched: the pin is never consulted for a lost store"
    );
    // UPD-RT U8 (scope add): the ONE write a loss makes is the notice
    // placeholder — no key, no roster, and `load_trust` refuses it exactly
    // like the absence did, so it is never a fresh store to mistake for a
    // reset and the pin cannot come back through it.
    assert!(
        store::load_trust(&dir).is_err(),
        "the placeholder is still TrustLost"
    );
    assert_eq!(
        serde_json::to_value(store::lost_store(&dir).unwrap()).unwrap(),
        serde_json::json!({"notice": {"state": "trust_lost"}})
    );
    assert_eq!(store::installed_version(&dir), Version::new(0, 1, 11));
    assert!(!store::content_root(&dir).join("v0.1.13").exists());
    assert!(log(&dir).contains("REFUSED trust store lost — reinstall or restore"));

    // Recovery is a human action. With the store back, the channel
    // continues under the ADOPTED key — the retired K1 stays retired.
    fs::write(store::trust_path(&dir), &good).unwrap();
    let host = Host::new()
        .manifest(&Version::new(0, 1, 11), "manifest_0.1.13_outsider.json")
        .roster("roster_v1_swapped.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail } if detail.contains("not the held key")),
        "{:?}",
        report.outcome
    );
    let host = Host::new()
        .manifest(&Version::new(0, 1, 11), "manifest_0.1.12_k2.json")
        .roster("roster_v1_k2.json")
        .content_of("0.1.12", "manifest_0.1.12_k2.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report), ("0.1.12", false, false, 2, 13));
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U1 fix 2: a torn or truncated `trust.json` is repaired from the
/// last-known-good copy before anything refuses — the check proceeds on
/// the restored store as if nothing had happened.
#[tokio::test]
async fn a_corrupt_trust_store_is_restored_from_the_last_known_good_copy() {
    let dir = temp_dir("trust-restored");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10.json")
        .roster("roster_v1_k1.json")
        .content_of("0.1.10", "manifest_0.1.10.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report).0, "0.1.10");
    // One more save (an unreachable host still records the attempt) leaves
    // the first store as the backup.
    let (report, _) = run(&dir, Host::new(), &k1()).await;
    assert!(matches!(report.outcome, Outcome::Failed { .. }));
    assert!(store::trust_bak_path(&dir).exists());

    // Crash mid-write / disk-full truncation.
    fs::write(store::trust_path(&dir), "{not json").unwrap();
    let host = Host::new()
        .manifest(&Version::new(0, 1, 10), "manifest_0.1.10.json")
        .roster("roster_v1_k1.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::UpToDate {
            version: "0.1.10".to_string()
        },
        "restored, not lost: the check proceeds"
    );
    assert!(notices.is_empty());
    let trust = store::load_trust(&dir).unwrap();
    assert!(
        trust.roster.is_some() && trust.release_key.is_none(),
        "the restored store is the one the check ran on"
    );
    assert!(
        trust.last_check_ms.is_some_and(|ms| ms > 0),
        "and the check then rewrote it as usual"
    );
    assert!(
        log(&dir).contains("trust.json is unreadable (")
            && log(&dir).contains("; restored the last-known-good copy trust.json.bak")
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Before the first baseline there is nothing to lose: garbage from a run
/// that never trusted anything is logged and starts over — and "over" still
/// means the pinned anchor, never the host's choice.
#[tokio::test]
async fn a_corrupt_store_on_a_never_baselined_client_starts_over_from_the_anchor() {
    let dir = temp_dir("fresh-corrupt");
    seed_installed(&dir, "0.1.9");
    fs::create_dir_all(store::update_dir(&dir)).unwrap();
    fs::write(store::trust_path(&dir), "{not json").unwrap();

    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_outsider.json")
        .roster("roster_v1_swapped.json")
        .content_of("0.1.13", "manifest_0.1.13_outsider.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail } if detail.contains("is not the one pinned in this build")),
        "fresh, but still only the anchor: {:?}",
        report.outcome
    );
    assert!(log(&dir).contains("never baselined — starting from the pinned roster anchor"));

    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10.json")
        .roster("roster_v1_k1.json")
        .content_of("0.1.10", "manifest_0.1.10.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report), ("0.1.10", false, false, 2, 13));
    assert!(store::baseline_path(&dir).exists());
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn an_unknown_category_shows_the_badge_and_persists_until_that_version_is_installed() {
    let dir = temp_dir("badge");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_unknown_category.json")
        .roster("roster_v1_k1.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::NewVersion {
            version: "0.1.13".to_string(),
            unknown: vec!["plugins".to_string()]
        }
    );
    assert_eq!(
        notices,
        vec![NoticeOut::NewVersion {
            version: "0.1.13".to_string()
        }]
    );
    assert_eq!(store::installed_version(&dir), V_0_1_9, "nothing loaded");
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        Some(Notice::NewVersion {
            version: "0.1.13".to_string()
        })
    );

    // Re-shown on the next check while still on the old wrapper.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_unknown_category.json")
        .roster("roster_v1_k1.json");
    let (_, notices) = run(&dir, host, &k1()).await;
    assert_eq!(notices.len(), 1);

    // The volunteer installs the new wrapper version: the badge resolves.
    seed_installed(&dir, "0.1.13");
    let host = Host::new()
        .manifest(
            &Version::new(0, 1, 13),
            "manifest_0.1.13_unknown_category.json",
        )
        .roster("roster_v1_k1.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::UpToDate {
            version: "0.1.13".to_string()
        }
    );
    assert!(notices.is_empty());
    assert!(store::load_trust(&dir).unwrap().notice.is_none());
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U4: a security update that needs a new wrapper is the one update
/// this wrapper cannot apply — so it is the loud notice, persisted until
/// installed, never the badge.
#[tokio::test]
async fn a_security_update_that_needs_a_new_wrapper_is_loud_not_a_badge() {
    let dir = temp_dir("loud-new-wrapper");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_unknown_category_security.json")
        .roster("roster_v1_k1.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::NewVersion {
            version: "0.1.13".to_string(),
            unknown: vec!["plugins".to_string()]
        }
    );
    let pending = NoticeOut::SecurityRequired {
        version: "0.1.13".to_string(),
        applied: false,
    };
    assert_eq!(notices, vec![pending.clone()], "loud, not the badge");
    assert_eq!(report.notice, Some(pending.clone()));
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        Some(Notice::SecurityRequired {
            version: "0.1.13".to_string()
        })
    );
    assert_eq!(store::installed_version(&dir), V_0_1_9, "nothing loaded");
    let log = log(&dir);
    assert!(
        log.contains(
            "SECURITY update 0.1.13 needs a newer wrapper (category plugins is not built into this one); NOT loaded — install the new wrapper"
        ),
        "{log}"
    );

    // Still on the old wrapper: shown again at the next check.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_unknown_category_security.json")
        .roster("roster_v1_k1.json");
    let (_, notices) = run(&dir, host, &k1()).await;
    assert_eq!(notices, vec![pending]);

    // The volunteer installs wrapper 0.1.13: resolved, nothing pending.
    seed_installed(&dir, "0.1.13");
    let host = Host::new()
        .manifest(
            &Version::new(0, 1, 13),
            "manifest_0.1.13_unknown_category_security.json",
        )
        .roster("roster_v1_k1.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::UpToDate {
            version: "0.1.13".to_string()
        }
    );
    assert!(notices.is_empty());
    assert!(store::load_trust(&dir).unwrap().notice.is_none());
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U4: a pending loud notice is never downgraded. The host serves
/// only the latest manifest, so the next quiet one in the train must not
/// replace a security update that is still outstanding with a badge.
#[tokio::test]
async fn a_pending_security_notice_is_never_downgraded_by_a_quiet_new_version() {
    let dir = temp_dir("loud-kept");
    seed_installed(&dir, "0.1.9");
    // A security update verifies but its download fails: loud, pending.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10_security.json")
        .roster("roster_v1_k1.json")
        .content_of("0.1.10", "manifest_0.1.10_security.json")
        .corrupt("0.1.10", "data/notes.txt");
    let (_, notices) = run(&dir, host, &k1()).await;
    let pending = NoticeOut::SecurityRequired {
        version: "0.1.10".to_string(),
        applied: false,
    };
    assert_eq!(notices, vec![pending.clone()]);

    // The train moves on to a quiet manifest that needs a new wrapper.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_unknown_category.json")
        .roster("roster_v1_k1.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::NewVersion {
            version: "0.1.13".to_string(),
            unknown: vec!["plugins".to_string()]
        },
        "the fact is still reported"
    );
    assert_eq!(
        notices,
        vec![pending.clone()],
        "still the loud one — no badge replaced it"
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        Some(Notice::SecurityRequired {
            version: "0.1.10".to_string()
        })
    );
    assert!(log(&dir).contains(
        "NEW VERSION 0.1.13 needs a newer wrapper (category plugins); badge not shown — a security update is still pending and stays loud"
    ));

    // Once the security update is no longer outstanding, a badge shows again.
    seed_installed(&dir, "0.1.10");
    let host = Host::new()
        .manifest(
            &Version::new(0, 1, 10),
            "manifest_0.1.13_unknown_category.json",
        )
        .roster("roster_v1_k1.json");
    let (_, notices) = run(&dir, host, &k1()).await;
    assert_eq!(
        notices,
        vec![NoticeOut::NewVersion {
            version: "0.1.13".to_string()
        }]
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        Some(Notice::NewVersion {
            version: "0.1.13".to_string()
        })
    );
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U4: a rotation riding a manifest that needs a new wrapper is not
/// adopted on that path (nothing is loaded) — and that is said in the log,
/// not dropped. The published chain adopts it on the next check.
#[tokio::test]
async fn a_rotation_riding_a_manifest_that_needs_a_new_wrapper_is_logged_then_adopted_by_the_chain()
{
    let dir = temp_dir("rotation-badge");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.11_rotation_unknown_category.json")
        .roster("roster_v1_k2.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::NewVersion {
            version: "0.1.11".to_string(),
            unknown: vec!["plugins".to_string()]
        }
    );
    assert_eq!(
        notices,
        vec![NoticeOut::SecurityRequired {
            version: "0.1.11".to_string(),
            applied: false
        }],
        "a rotation is a security update: loud"
    );
    let trust = store::load_trust(&dir).unwrap();
    assert!(
        trust.release_key.is_none(),
        "nothing adopted on this path: the pin is still the key"
    );
    assert_eq!(trust.high_water(), Some(Version::new(0, 1, 11)));
    let log = log(&dir);
    assert!(
        log.contains(&format!(
            "ROTATION 0.1.11 to key {} rides a manifest that needs a newer wrapper (category plugins): NOT adopted here",
            k2()
        )),
        "{log}"
    );

    // The host publishes the rotation as a step and moves on under K2: the
    // walk adopts the key, the content under it applies, nothing stays loud.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.12_k2.json")
        .roster("roster_v1_k2.json")
        .steps_index("steps_index_rotation_unknown_category.json")
        .step(
            1,
            "manifest_0.1.11_rotation_unknown_category.json",
            "roster_v1_k2.json",
        )
        .content_of("0.1.12", "manifest_0.1.12_k2.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report), ("0.1.12", false, false, 2, 13));
    assert_eq!(
        notices,
        vec![
            NoticeOut::SecurityRequired {
                version: "0.1.11".to_string(),
                applied: true
            },
            NoticeOut::ContentApplied {
                version: "0.1.12".to_string()
            },
        ],
        "the rotation the walk adopted is announced, then the content"
    );
    let trust = store::load_trust(&dir).unwrap();
    assert_eq!(trust.release_key.as_deref(), Some(k2().as_str()));
    assert!(trust.notice.is_none());
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U5, on the wire: a host serving a roster with a small-order
/// approver key and the forged "signature" that verifies under it is
/// refused — the key, structurally — and nothing is trusted.
#[tokio::test]
async fn a_weak_roster_entry_cannot_forge_quorum_on_the_wire() {
    let dir = temp_dir("weak-key");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_weak_approver_sig.json")
        .roster("roster_v1_weak.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail }
            if detail.contains("structure: roster.approvers[1].key is not a usable ed25519 public key")),
        "{:?}",
        report.outcome
    );
    assert!(notices.is_empty());
    let trust = store::load_trust(&dir).unwrap();
    assert!(
        trust.roster.is_none() && !store::baseline_path(&dir).exists(),
        "nothing trusted"
    );
    assert_eq!(store::installed_version(&dir), V_0_1_9);
    assert!(log(&dir).contains("small-order"));
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U6: the no-downgrade floor is the newest version the client has
/// verified, not the content pointer alone. A corrupt pointer cannot take
/// it back.
#[tokio::test]
async fn a_corrupt_pointer_cannot_lower_the_floor_below_what_was_verified() {
    let dir = temp_dir("floor-corrupt");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10.json")
        .roster("roster_v1_k1.json")
        .content_of("0.1.10", "manifest_0.1.10.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report).0, "0.1.10");
    assert_eq!(
        store::load_trust(&dir).unwrap().high_water(),
        Some(Version::new(0, 1, 10)),
        "persisted with the store"
    );

    // The pointer is lost (a crash during the write, disk-full truncation,
    // a cleanup tool): the fallback is the built-in version…
    fs::write(store::pointer_path(&dir), "{not json").unwrap();
    assert_eq!(store::installed_version(&dir), V_0_1_9);
    // …and the host serves an OLDER signed manifest, one the client had
    // moved past. Before the high-water mark this was "UpToDate 0.1.9".
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.9.json")
        .roster("roster_v1_k1.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail }
            if detail.contains("downgrade refused: manifest 0.1.9 is older than the newest version this client has verified (0.1.10)")),
        "{:?}",
        report.outcome
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().high_water(),
        Some(Version::new(0, 1, 10)),
        "a refusal moves nothing"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U6 (b): a wrapper newer than its pointer does not re-open
/// pointer-era manifests. The built-in content is the floor, and the stale
/// pointer is dropped at startup.
#[tokio::test]
async fn a_wrapper_newer_than_the_pointer_refuses_pointer_era_manifests() {
    let dir = temp_dir("floor-wrapper");
    // The floor this suite is written against (see run_check_pinned) —
    // pinned here too: this test asserts the floor BEFORE any check runs.
    store::pin_built_in_floor_for_tests(V_0_1_9);
    // The pointer an older wrapper left: 0.1.8, below this wrapper's
    // built-in 0.1.9.
    seed_installed(&dir, "0.1.8");
    assert_eq!(
        store::installed_version(&dir),
        V_0_1_9,
        "built-in is a floor, not just a fallback"
    );
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.8_downgrade.json")
        .roster("roster_v1_k1.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail }
            if detail.contains("downgrade refused: manifest 0.1.8 is older than the installed 0.1.9")),
        "{:?}",
        report.outcome
    );
    assert!(!store::baseline_path(&dir).exists(), "nothing trusted");

    // Startup drops the stale pointer; the built-in content is what runs.
    assert_eq!(loader::reap_previous(&dir).unwrap(), None);
    assert!(store::load_pointer(&dir).is_none());
    assert!(!store::content_root(&dir).join("v0.1.8").exists());
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U6: every verified manifest raises the high-water mark, even when
/// nothing is applied — a security update whose download failed, a badge.
/// An older manifest the host serves afterwards is a downgrade.
#[tokio::test]
async fn every_verified_manifest_raises_the_high_water_mark() {
    let dir = temp_dir("high-water");
    seed_installed(&dir, "0.1.9");
    // Verified, download refused (no content on the host): nothing loaded,
    // but 0.1.10 was verified.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10_security.json")
        .roster("roster_v1_k1.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(matches!(report.outcome, Outcome::Failed { .. }));
    assert_eq!(
        store::load_trust(&dir).unwrap().high_water(),
        Some(Version::new(0, 1, 10))
    );
    // A badge: verified, nothing loaded.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_unknown_category.json")
        .roster("roster_v1_k1.json");
    run(&dir, host, &k1()).await;
    assert_eq!(
        store::load_trust(&dir).unwrap().high_water(),
        Some(Version::new(0, 1, 13))
    );
    // Now a perfectly signed 0.1.11 — newer than what is installed, older
    // than what was verified — is a downgrade, rotation and all.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.11_rotation.json")
        .roster("roster_v1_k2.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail }
            if detail.contains("downgrade refused: manifest 0.1.11 is older than the newest version this client has verified (0.1.13)")),
        "{:?}",
        report.outcome
    );
    assert!(
        store::load_trust(&dir).unwrap().release_key.is_none(),
        "a refused rotation adopts nothing"
    );
    // An UpToDate check keeps the mark; nothing lowers it.
    seed_installed(&dir, "0.1.13");
    let host = Host::new()
        .manifest(
            &Version::new(0, 1, 13),
            "manifest_0.1.13_unknown_category.json",
        )
        .roster("roster_v1_k1.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::UpToDate {
            version: "0.1.13".to_string()
        }
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().high_water(),
        Some(Version::new(0, 1, 13))
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn rotation_chain_adopts_the_new_key_and_retires_the_old_one() {
    let dir = temp_dir("rotation");
    seed_installed(&dir, "0.1.9");

    // R1 (K1→K2) with the roster the issuer re-signed under K2 as the
    // rotation is published. The client holds K1 (the pin).
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.11_rotation.json")
        .roster("roster_v1_k2.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(
        applied(&report),
        ("0.1.11", true, true, 0, 0),
        "rotation-only: no files, loud"
    );
    assert_eq!(
        notices,
        vec![NoticeOut::SecurityRequired {
            version: "0.1.11".to_string(),
            applied: true
        }]
    );
    let trust = store::load_trust(&dir).unwrap();
    assert_eq!(
        trust.release_key.as_deref(),
        Some(k2().as_str()),
        "new key adopted into the store"
    );
    assert_eq!(
        trust.roster,
        Some(serde_json::from_str::<Value>(fixture("roster_v1_k2.json")).unwrap())
    );
    assert_eq!(store::installed_version(&dir), Version::new(0, 1, 11));
    assert!(
        log(&dir).contains(&format!("ADOPTED release key {}", k2())),
        "adoption is on the record"
    );

    // From now on manifests verify under the ADOPTED key — the pin is
    // still K1 and is not consulted.
    let host = Host::new()
        .manifest(&Version::new(0, 1, 11), "manifest_0.1.12_k2.json")
        .roster("roster_v1_k2.json")
        .content_of("0.1.12", "manifest_0.1.12_k2.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report), ("0.1.12", false, false, 2, 13));

    // The retired key is refused from here on. The host publishes the
    // one-step chain, in which this client already stands at the newest
    // step: a manifest signed by K1 is a document from outside the chain.
    let host = Host::new()
        .manifest(&Version::new(0, 1, 12), "manifest_0.1.13_one_sig.json")
        .roster("roster_v1_k2.json")
        .steps_index("steps_index_one_rotation.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail }
            if detail.contains("chain: the held key ") && detail.contains("is already the newest step's key")
                && detail.contains("outside the chain")
                && detail.contains(&format!("signed by {}, not the held key", k1()))),
        "{:?}",
        report.outcome
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().release_key.as_deref(),
        Some(k2().as_str()),
        "a document from outside the chain moves nothing"
    );
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// UPD-RT U3 — rotation step bundles: the chain walk (MANIFEST.md §8.2)
// ---------------------------------------------------------------------------

/// A check that keeps the fetcher, so a test can read the request order.
async fn run_observed(
    dir: &Path,
    host: Host,
    pin: &str,
) -> (CheckReport, Vec<NoticeOut>, Vec<String>) {
    let fetcher = host.build();
    let mut notices = Vec::new();
    let report = run_check_pinned(dir, BASE, pin, "", Some(&anchor()), &fetcher, &mut |n| {
        notices.push(n.clone())
    })
    .await;
    let requested = fetcher.requested.lock().unwrap().clone();
    (report, notices, requested)
}

/// The host two rotations ahead of a K1 build: R1 and R2 published as step
/// bundles — each with the roster re-signed under the new key, §8.1 step 5
/// — and the latest content update signed by K3.
fn host_at_k3(installed: &Version) -> Host {
    Host::new()
        .manifest(installed, "manifest_0.1.14_k3.json")
        .roster("roster_v1_k3.json")
        .steps_index("steps_index_two_rotations.json")
        .step(1, "manifest_0.1.11_rotation.json", "roster_v1_k2.json")
        .step(2, "manifest_0.1.13_rotation_k3.json", "roster_v1_k3.json")
        .content_of("0.1.14", "manifest_0.1.14_k3.json")
}

fn urls() -> UpdateUrls {
    UpdateUrls::new(BASE).unwrap()
}

/// The URLs a check fetched under `…/steps/`, in order.
fn chain_requests(requested: &[String]) -> Vec<String> {
    requested
        .iter()
        .filter(|u| u.contains("/steps/"))
        .cloned()
        .collect()
}

fn refused_detail(report: &CheckReport) -> &str {
    match &report.outcome {
        Outcome::Refused { detail } => detail,
        other => panic!("expected Refused, got {other:?}"),
    }
}

fn v(version: &str) -> Version {
    Version::parse(version).unwrap()
}

/// UPD-RT U3, the gate case: a client holding K1 — here a FRESH install,
/// which pins K1 and the roster anchor and holds nothing else — against a
/// host two rotations ahead. It walks the published chain: R1 under K1,
/// then R2 under K2, each with the roster re-signed under the new key
/// (§8.1 step 5), every hop verified and persisted the moment it verifies;
/// then it applies the latest manifest under K3. Before step bundles this
/// client was refused ("signed by K3, not the held key K1") and stranded.
#[tokio::test]
async fn a_client_two_rotations_behind_walks_the_published_chain_and_applies_the_latest() {
    let dir = temp_dir("chain-two");
    // No pointer, no store: installed is the built-in version, nothing held.
    let (report, notices, requested) = run_observed(&dir, host_at_k3(&V_0_1_9), &k1()).await;
    assert_eq!(applied(&report), ("0.1.14", false, false, 2, 13));
    assert_eq!(report.installed, "0.1.9");
    // Loud once for the rotation the walk adopted; then the silent content update.
    assert_eq!(
        notices,
        vec![
            NoticeOut::SecurityRequired {
                version: "0.1.13".to_string(),
                applied: true
            },
            NoticeOut::ContentApplied {
                version: "0.1.14".to_string()
            },
        ]
    );
    assert_eq!(report.notice, notices.last().cloned());
    let trust = store::load_trust(&dir).unwrap();
    assert_eq!(
        trust.release_key.as_deref(),
        Some(k3().as_str()),
        "two hops, two adoptions"
    );
    assert_eq!(
        trust.roster,
        Some(serde_json::from_str::<Value>(fixture("roster_v1_k3.json")).unwrap()),
        "the roster of the last step is held"
    );
    assert_eq!(
        trust.notice,
        Some(Notice::SecurityApplied {
            version: "0.1.13".to_string(),
            rotated: true
        }),
        "the walk's applied rotation notice persists with the store (U8)"
    );
    assert!(trust.last_refusal.is_none());
    assert!(
        store::baseline_path(&dir).exists(),
        "baselined by the first hop"
    );
    assert_eq!(store::installed_version(&dir), v("0.1.14"));

    // In order: the latest documents, the index, then each bundle in step
    // order — nothing fetched twice, nothing skipped.
    let u = urls();
    assert_eq!(requested[0], u.manifest_url(&V_0_1_9));
    assert_eq!(requested[1], u.roster_url(&V_0_1_9));
    assert_eq!(
        chain_requests(&requested),
        vec![
            u.steps_index_url(),
            u.step_manifest_url(1),
            u.step_roster_url(1),
            u.step_manifest_url(2),
            u.step_roster_url(2),
        ]
    );

    // Every hop is on the record: verified under the key held at that step,
    // roster under the new one.
    let (d, log) = (anchor().core_digest, log(&dir));
    assert!(
        log.contains(&format!(
            "CHAIN: latest manifest is signed by {}, not the held key {} — walking the rotation chain from (key {}, roster {d})",
            k3(),
            k1(),
            k1()
        )) && log.contains("] CHAIN: 2 step(s) published\n"),
        "{log}"
    );
    assert!(
        log.contains(&format!(
            "HOP 1/2: rotation 0.1.11 verified under {} (approvers alice (1 required); core ",
            k1()
        )) && log.contains(&format!(
            "; ADOPTED release key {}; roster seq 1 (core {d}) verified under {}",
            k2(),
            k2()
        )),
        "{log}"
    );
    assert!(
        log.contains(&format!("HOP 2/2: rotation 0.1.13 verified under {}", k2()))
            && log.contains(&format!(
                "; ADOPTED release key {}; roster seq 1 (core {d}) verified under {}",
                k3(),
                k3()
            )),
        "{log}"
    );
    assert!(
        log.contains(&format!(
            "CHAIN: walked 2 hop(s) (2 rotation(s)); now at key {} (roster seq 1, core {d}); proceeding to the latest manifest",
            k3()
        )) && log.contains("APPLIED 0.1.14 (2 file(s), 13 bytes;"),
        "{log}"
    );
    assert!(!log.contains("REFUSED"), "{log}");

    // Caught up: the next check never looks at the chain.
    let (report, notices, requested) = run_observed(&dir, host_at_k3(&v("0.1.14")), &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::UpToDate {
            version: "0.1.14".to_string()
        }
    );
    assert!(notices.is_empty());
    assert!(chain_requests(&requested).is_empty(), "{requested:?}");
    // The persisted rotation notice is ack-class: an unacknowledged one
    // survives later quiet checks (U8) — only the OK button clears it.
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        Some(Notice::SecurityApplied {
            version: "0.1.13".to_string(),
            rotated: true
        })
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A client that is only ONE rotation behind starts at its own position:
/// step 1 is already behind it and is never fetched.
#[tokio::test]
async fn a_client_one_rotation_behind_walks_only_the_steps_it_is_missing() {
    let dir = temp_dir("chain-one");
    seed_installed(&dir, "0.1.9");
    // First contact while R1 is the newest publication: the ordinary path.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.11_rotation.json")
        .roster("roster_v1_k2.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report), ("0.1.11", true, true, 0, 0));

    // The host rotates again while the client is away.
    let (report, notices, requested) = run_observed(&dir, host_at_k3(&v("0.1.11")), &k1()).await;
    assert_eq!(applied(&report), ("0.1.14", false, false, 2, 13));
    assert_eq!(
        notices,
        vec![
            NoticeOut::SecurityRequired {
                version: "0.1.13".to_string(),
                applied: true
            },
            NoticeOut::ContentApplied {
                version: "0.1.14".to_string()
            },
        ]
    );
    let u = urls();
    assert_eq!(
        chain_requests(&requested),
        vec![
            u.steps_index_url(),
            u.step_manifest_url(2),
            u.step_roster_url(2),
        ]
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().release_key.as_deref(),
        Some(k3().as_str())
    );
    let log = log(&dir);
    assert!(
        log.contains("HOP 2/2: rotation 0.1.13 verified under")
            && log.contains("CHAIN: walked 1 hop(s) (1 rotation(s))")
            && !log.contains("HOP 1/2:"),
        "{log}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// When the newest thing the host published is the last step itself
/// (§8.1 step 7: the next manifest follows under the new key), the walk
/// ends on it and it is acted on like any trusted manifest — content and
/// notice included — against the installed version, not the chain floor.
#[tokio::test]
async fn when_the_latest_manifest_is_the_last_step_itself_the_walk_acts_on_it() {
    let dir = temp_dir("chain-latest-is-step");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_rotation_k3.json")
        .roster("roster_v1_k3.json")
        .steps_index("steps_index_two_rotations.json")
        .step(1, "manifest_0.1.11_rotation.json", "roster_v1_k2.json")
        .step(2, "manifest_0.1.13_rotation_k3.json", "roster_v1_k3.json");
    let (report, notices, requested) = run_observed(&dir, host, &k1()).await;
    assert_eq!(
        applied(&report),
        ("0.1.13", true, true, 0, 0),
        "rotation-only, loud"
    );
    // Each rotation is announced exactly once: the walk's for R1, the
    // action's for R2.
    assert_eq!(
        notices,
        vec![
            NoticeOut::SecurityRequired {
                version: "0.1.11".to_string(),
                applied: true
            },
            NoticeOut::SecurityRequired {
                version: "0.1.13".to_string(),
                applied: true
            },
        ]
    );
    assert_eq!(report.notice, notices.last().cloned());
    assert_eq!(
        store::load_trust(&dir).unwrap().release_key.as_deref(),
        Some(k3().as_str())
    );
    assert_eq!(store::installed_version(&dir), v("0.1.13"));
    assert!(
        log(&dir).contains(
            "CHAIN: walked 2 hop(s); the latest manifest IS step 2 (0.1.13); acting on it"
        ),
        "{}",
        log(&dir)
    );
    assert!(
        requested.iter().all(|u| !u.contains("/content/")),
        "a rotation-only manifest fetches no content: {requested:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// An index that is garbage, out of order, or does not describe a chain
/// this client can stand on is refused as a document — before any step
/// bundle is fetched, with nothing adopted.
#[tokio::test]
async fn a_garbage_or_out_of_order_index_is_refused_and_nothing_is_adopted() {
    let good: Value = serde_json::from_str(fixture("steps_index_two_rotations.json")).unwrap();
    let mut swapped = good.clone();
    swapped["steps"].as_array_mut().unwrap().swap(0, 1);
    let (d, u) = (anchor().core_digest, urls());
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        (
            "not JSON",
            b"<html>404 Not Found</html>".to_vec(),
            "parse: invalid JSON",
        ),
        (
            "a signed manifest at the index URL",
            fixture("manifest_0.1.11_rotation.json").as_bytes().to_vec(),
            "parse: schema must be caw-update-steps/v1, found caw-update-manifest/v1",
        ),
        (
            "steps out of order",
            serde_json::to_vec(&swapped).unwrap(),
            "steps index.steps[1] starts from a state the previous step does not end at (chain broken between steps 1 and 2)",
        ),
        (
            "no steps published",
            br#"{"schema":"caw-update-steps/v1","steps":[]}"#.to_vec(),
            "chain: the host publishes no steps, yet the latest manifest is signed by",
        ),
        (
            "a chain that does not pass through this client",
            serde_json::to_vec(&json!({"schema": "caw-update-steps/v1", "steps": [
                {"n": 1, "from_release_key": k3(), "from_roster_digest": d, "to_release_key": k2(), "to_roster_digest": d}
            ]}))
            .unwrap(),
            "chain: no step starts from the held key",
        ),
    ];
    for (label, index, needle) in cases {
        let dir = temp_dir(&format!("chain-bad-{}", label.replace(' ', "-")));
        seed_installed(&dir, "0.1.9");
        let host = host_at_k3(&V_0_1_9).at(u.steps_index_url(), index);
        let (report, notices, requested) = run_observed(&dir, host, &k1()).await;
        let detail = refused_detail(&report);
        assert!(detail.contains(needle), "{label}: {detail}");
        assert!(
            detail.ends_with(&format!(
                "; the latest manifest is signed by {}, not the held key {}",
                k3(),
                k1()
            )),
            "{label}: the refusal says what was signed by whom: {detail}"
        );
        assert!(notices.is_empty(), "{label}");
        assert_eq!(report.notice, None, "{label}");
        let trust = store::load_trust(&dir).unwrap();
        assert!(
            trust.release_key.is_none() && trust.roster.is_none(),
            "{label}: nothing adopted"
        );
        assert_eq!(
            trust.last_refusal.as_deref(),
            Some(detail),
            "{label}: the refusal is on record"
        );
        assert!(!store::baseline_path(&dir).exists(), "{label}");
        assert_eq!(store::installed_version(&dir), V_0_1_9, "{label}");
        assert_eq!(
            chain_requests(&requested),
            vec![u.steps_index_url()],
            "{label}: refused at the index — no step bundle is fetched"
        );
        let log = log(&dir);
        assert!(
            log.contains("CHAIN: latest manifest is signed by")
                && log.contains(&format!("REFUSED {detail}; keeping")),
            "{label}: {log}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

/// The index is unsigned navigation data: it can route a walk, never
/// verify one. A lying index, a swapped bundle, a truncated chain — each
/// is stopped by a signature or by the client's own position, and nothing
/// false is ever adopted.
#[tokio::test]
async fn a_lying_index_or_a_swapped_bundle_never_gets_a_signature_verified() {
    let dir = temp_dir("chain-lying");
    seed_installed(&dir, "0.1.9");
    let (d, u) = (anchor().core_digest, urls());
    let adopted = store::load_trust(&dir).map(|t| (t.release_key, t.roster));

    // (a) The index claims step 1 leads straight to K3. The bundle is the
    //     real R1: it verifies under K1 and leads to K2 — not what the index
    //     says. Refused before the hop is adopted.
    let lying = json!({"schema": "caw-update-steps/v1", "steps": [
        {"n": 1, "from_release_key": k1(), "from_roster_digest": d, "to_release_key": k3(), "to_roster_digest": d}
    ]});
    let host = host_at_k3(&V_0_1_9).at(u.steps_index_url(), serde_json::to_vec(&lying).unwrap());
    let (report, notices, _) = run_observed(&dir, host, &k1()).await;
    let detail = refused_detail(&report);
    assert!(
        detail.contains(&format!(
            "chain: step 1/1: the index says this step adopts key {} and roster {d}, but its signed documents lead to key {} and roster {d}",
            k3(),
            k2()
        )),
        "{detail}"
    );
    assert!(notices.is_empty() && report.notice.is_none());
    assert_eq!(
        store::load_trust(&dir).map(|t| (t.release_key, t.roster)),
        adopted,
        "(a)"
    );

    // (b) Bundle swapped: step 1's URL serves R2's documents, signed by K2.
    //     Refused by the signature under the key the client holds.
    let host =
        host_at_k3(&V_0_1_9).step(1, "manifest_0.1.13_rotation_k3.json", "roster_v1_k3.json");
    let (report, notices, _) = run_observed(&dir, host, &k1()).await;
    let detail = refused_detail(&report);
    assert!(
        detail.contains(&format!(
            "chain: step 1/2: release-signature: release signature was made by {}, not the held key {}",
            k2(),
            k1()
        )),
        "{detail}"
    );
    assert!(notices.is_empty() && report.notice.is_none());
    assert_eq!(
        store::load_trust(&dir).map(|t| (t.release_key, t.roster)),
        adopted,
        "(b)"
    );

    // (c) A truncated index: the chain stops at K2 while the latest manifest
    //     is signed by K3. The one published step is genuine — verified,
    //     adopted, announced — and the latest manifest is refused.
    let mut truncated: Value =
        serde_json::from_str(fixture("steps_index_two_rotations.json")).unwrap();
    truncated["steps"].as_array_mut().unwrap().truncate(1);
    let host =
        host_at_k3(&V_0_1_9).at(u.steps_index_url(), serde_json::to_vec(&truncated).unwrap());
    let (report, notices, _) = run_observed(&dir, host, &k1()).await;
    let detail = refused_detail(&report);
    assert!(
        detail.contains(&format!(
            "chain: walked 1 hop(s) to key {}, but the latest manifest is signed by {} — neither the key now held nor the last step's document",
            k2(),
            k3()
        )),
        "{detail}"
    );
    assert_eq!(
        notices,
        vec![NoticeOut::SecurityRequired {
            version: "0.1.11".to_string(),
            applied: true
        }],
        "the rotation that WAS adopted is announced"
    );
    let trust = store::load_trust(&dir).unwrap();
    assert_eq!(
        trust.release_key.as_deref(),
        Some(k2().as_str()),
        "(c) the genuine hop stands"
    );
    assert_eq!(
        trust.roster,
        Some(serde_json::from_str::<Value>(fixture("roster_v1_k2.json")).unwrap())
    );
    assert_eq!(
        store::installed_version(&dir),
        V_0_1_9,
        "(c) nothing applied"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Every hop is persisted as it verifies. A walk that is stopped by a
/// refused step keeps the trust of the last verified hop, says so, and the
/// next check resumes from there — the verified hops are never re-fetched.
#[tokio::test]
async fn a_refused_hop_keeps_the_last_verified_hop_and_the_next_check_resumes_from_it() {
    let dir = temp_dir("chain-resume");
    seed_installed(&dir, "0.1.9");
    let u = urls();

    let host = host_at_k3(&V_0_1_9).damage_step(2, "roster", b"{not json");
    let (report, notices, _) = run_observed(&dir, host, &k1()).await;
    let detail = refused_detail(&report);
    assert!(
        detail.starts_with("chain: step 2/2: parse: invalid JSON")
            && detail.contains("not the held key"),
        "{detail}"
    );
    assert_eq!(
        notices,
        vec![NoticeOut::SecurityRequired {
            version: "0.1.11".to_string(),
            applied: true
        }]
    );
    let trust = store::load_trust(&dir).unwrap();
    assert_eq!(
        trust.release_key.as_deref(),
        Some(k2().as_str()),
        "hop 1 was adopted and saved"
    );
    assert_eq!(
        trust.roster,
        Some(serde_json::from_str::<Value>(fixture("roster_v1_k2.json")).unwrap())
    );
    assert!(store::baseline_path(&dir).exists());
    assert_eq!(store::installed_version(&dir), V_0_1_9);
    let log = log(&dir);
    assert!(
        log.contains("HOP 1/2: rotation 0.1.11 verified under")
            && log.contains(&format!(
                "CHAIN: stopped after 1 verified hop(s); now at key {}",
                k2()
            ))
            && !log.contains("HOP 2/2"),
        "{log}"
    );

    // The host repairs step 2. The client is at (K2, roster v1): it fetches
    // only the step it is missing and reaches the latest manifest.
    let (report, notices, requested) = run_observed(&dir, host_at_k3(&V_0_1_9), &k1()).await;
    assert_eq!(applied(&report), ("0.1.14", false, false, 2, 13));
    assert_eq!(
        notices,
        vec![
            NoticeOut::SecurityRequired {
                version: "0.1.13".to_string(),
                applied: true
            },
            NoticeOut::ContentApplied {
                version: "0.1.14".to_string()
            },
        ]
    );
    assert_eq!(
        chain_requests(&requested),
        vec![
            u.steps_index_url(),
            u.step_manifest_url(2),
            u.step_roster_url(2)
        ]
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().release_key.as_deref(),
        Some(k3().as_str())
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A hop loads nothing. A security hop whose files the walk verified but
/// never reached — the next step is refused — is outstanding, and stays
/// loud at every start until content lands, like any pending security
/// update.
#[tokio::test]
async fn a_security_hop_whose_content_the_walk_never_reaches_stays_loud() {
    let dir = temp_dir("chain-security-pending");
    seed_installed(&dir, "0.1.9");
    let pending = NoticeOut::SecurityRequired {
        version: "0.1.11".to_string(),
        applied: false,
    };
    // Step 1 = R1 carrying a content update; step 2's roster is damaged.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.14_k3.json")
        .roster("roster_v1_k3.json")
        .steps_index("steps_index_rotation_content_two.json")
        .step(
            1,
            "manifest_0.1.11_rotation_content.json",
            "roster_v1_k2.json",
        )
        .step(2, "manifest_0.1.13_rotation_k3.json", "roster_v1_k3.json")
        .content_of("0.1.14", "manifest_0.1.14_k3.json")
        .damage_step(2, "roster", b"{}");
    let (report, notices, requested) = run_observed(&dir, host, &k1()).await;
    assert!(
        refused_detail(&report)
            .starts_with("chain: step 2/2: parse: missing or non-string schema member"),
        "{:?}",
        report.outcome
    );
    // The adopted rotation is announced (applied); its content is pending.
    assert_eq!(
        notices,
        vec![
            NoticeOut::SecurityRequired {
                version: "0.1.11".to_string(),
                applied: true
            },
            pending.clone(),
        ]
    );
    assert_eq!(report.notice, Some(pending.clone()));
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        Some(Notice::SecurityRequired {
            version: "0.1.11".to_string()
        })
    );
    assert_eq!(
        store::installed_version(&dir),
        V_0_1_9,
        "no hop content is loaded by the walk"
    );
    assert!(
        requested.iter().all(|u| !u.contains("/content/")),
        "{requested:?}"
    );

    // Still loud on the next start while the chain is broken: the client is
    // at (K2, v1), so step 1 is behind it and nothing new is adopted — only
    // the pending notice is re-emitted, until content lands.
    let host = host_at_k3(&V_0_1_9).damage_step(2, "roster", b"{}");
    let (report, notices, requested) = run_observed(&dir, host, &k1()).await;
    assert!(
        refused_detail(&report)
            .starts_with("chain: step 2/2: parse: missing or non-string schema member"),
        "{:?}",
        report.outcome
    );
    assert_eq!(notices, vec![pending.clone()]);
    assert_eq!(
        chain_requests(&requested),
        vec![
            urls().steps_index_url(),
            urls().step_manifest_url(2),
            urls().step_roster_url(2)
        ],
        "the index, then only the step it is still missing"
    );

    // …and resolved when the latest content lands.
    let (report, notices, _) = run_observed(&dir, host_at_k3(&V_0_1_9), &k1()).await;
    assert_eq!(applied(&report).0, "0.1.14");
    assert_eq!(
        notices,
        vec![
            NoticeOut::SecurityRequired {
                version: "0.1.13".to_string(),
                applied: true
            },
            NoticeOut::ContentApplied {
                version: "0.1.14".to_string()
            },
        ]
    );
    assert!(store::load_trust(&dir).unwrap().notice.is_none());
    let _ = fs::remove_dir_all(&dir);
}

/// A roster replacement is published as a step too (the key stays, the
/// roster moves): the walk takes it like any hop, and the quorum is the
/// new roster's from then on.
#[tokio::test]
async fn a_roster_replacement_step_raises_the_quorum_along_the_chain() {
    let dir = temp_dir("chain-replacement");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.12_k2_v2.json")
        .roster("roster_v2_five_k2.json")
        .steps_index("steps_index_rotation_then_replacement.json")
        .step(1, "manifest_0.1.11_rotation.json", "roster_v1_k2.json")
        .step(2, "manifest_0.1.12_k2_v2.json", "roster_v2_five_k2.json")
        .content_of("0.1.12", "manifest_0.1.12_k2_v2.json");
    let (report, notices, _) = run_observed(&dir, host, &k1()).await;
    assert_eq!(applied(&report), ("0.1.12", false, false, 2, 13));
    assert_eq!(
        notices,
        vec![
            NoticeOut::SecurityRequired {
                version: "0.1.11".to_string(),
                applied: true
            },
            NoticeOut::ContentApplied {
                version: "0.1.12".to_string()
            },
        ]
    );
    let trust = store::load_trust(&dir).unwrap();
    assert_eq!(
        trust.release_key.as_deref(),
        Some(k2().as_str()),
        "R1 adopted; the replacement keeps the key"
    );
    assert_eq!(
        trust.roster.as_ref().and_then(|r| r["seq"].as_u64()),
        Some(2),
        "v2 is held"
    );
    let (v2, log) = (
        verify::Roster::from_stored(
            &serde_json::from_str::<Value>(fixture("roster_v2_five_k2.json")).unwrap(),
        )
        .unwrap()
        .core_digest,
        log(&dir),
    );
    assert!(
        log.contains(&format!(
            "HOP 2/2: roster seq 1 -> 2 (core {v2}) verified under {} (co-signed by alice) riding manifest 0.1.12 (approvers alice,bob (2 required); core ",
            k2()
        )) && log.contains("; release key unchanged") && log.contains(&format!("baseline now roster seq 2 (core {v2})")),
        "{log}"
    );

    // From now on one signature is not enough, under either path.
    let host = Host::new()
        .manifest(&v("0.1.12"), "manifest_0.1.12_k2.json")
        .roster("roster_v2_five_k2.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail } if detail.contains("quorum: quorum NOT met: 1 valid approver signature(s), 2 required")),
        "{:?}",
        report.outcome
    );
    let _ = fs::remove_dir_all(&dir);
}

/// The host must publish every roster change as a step. A client whose
/// (key, roster) stands nowhere on the published chain cannot be walked —
/// it is told so, keeps what it holds, and accepts nothing from the
/// latest manifest.
#[tokio::test]
async fn a_client_whose_roster_is_not_on_the_chain_is_refused_not_rebaselined() {
    let dir = temp_dir("chain-off-chain");
    seed_installed(&dir, "0.1.9");
    // The client takes R1 and the replacement (above), so it holds (K2, v2)…
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.12_k2_v2.json")
        .roster("roster_v2_five_k2.json")
        .steps_index("steps_index_rotation_then_replacement.json")
        .step(1, "manifest_0.1.11_rotation.json", "roster_v1_k2.json")
        .step(2, "manifest_0.1.12_k2_v2.json", "roster_v2_five_k2.json")
        .content_of("0.1.12", "manifest_0.1.12_k2_v2.json");
    let (report, _, _) = run_observed(&dir, host, &k1()).await;
    assert_eq!(applied(&report).0, "0.1.12");
    let before = store::load_trust(&dir).unwrap();

    // …and the host then publishes a rotation whose steps still speak of
    // roster v1 — a chain that does not pass through this client's state.
    let host = host_at_k3(&v("0.1.12"));
    let (report, notices, requested) = run_observed(&dir, host, &k1()).await;
    let detail = refused_detail(&report);
    let v2 = verify::Roster::from_stored(before.roster.as_ref().unwrap())
        .unwrap()
        .core_digest;
    assert!(
        detail.contains(&format!(
            "chain: no step starts from the held key {} (roster {v2}): the published chain (2 step(s)) does not pass through this client's state",
            k2()
        )),
        "{detail}"
    );
    // The walk is refused before anything is adopted — but the rotation the
    // previous check adopted (and persisted, U8) is still unacknowledged,
    // so it re-emits; the refusal itself adds no notice.
    assert_eq!(
        notices,
        vec![NoticeOut::SecurityRequired {
            version: "0.1.11".to_string(),
            applied: true
        }]
    );
    assert_eq!(
        chain_requests(&requested),
        vec![urls().steps_index_url()],
        "no bundle can help: none is fetched"
    );
    let after = store::load_trust(&dir).unwrap();
    assert_eq!(
        (after.release_key, after.roster),
        (before.release_key, before.roster),
        "trust unchanged"
    );
    assert_eq!(store::installed_version(&dir), v("0.1.12"));
    let _ = fs::remove_dir_all(&dir);
}

/// With no index on the host at all, a manifest signed by a key the client
/// does not hold is still a refusal of that manifest — in the words of the
/// signature — with the reason recovery could not even start beside it.
#[tokio::test]
async fn without_a_published_chain_a_manifest_from_another_key_is_refused_with_the_chain_reason() {
    let dir = temp_dir("chain-no-index");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.14_k3.json")
        .roster("roster_v1_k3.json");
    let (report, notices, _) = run_observed(&dir, host, &k1()).await;
    let detail = refused_detail(&report);
    assert!(
        detail.contains(&format!(
            "release-signature: release signature was made by {}, not the held key {}; the published rotation chain could not be walked ({}: ",
            k3(),
            k1(),
            urls().steps_index_url()
        )),
        "{detail}"
    );
    assert!(detail.contains("404"), "{detail}");
    assert!(notices.is_empty());
    assert!(
        store::load_trust(&dir).unwrap().roster.is_none(),
        "nothing adopted"
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().last_refusal.as_deref(),
        Some(detail),
        "on record like any refusal"
    );
    let log = log(&dir);
    assert!(
        log.contains("CHAIN: could not fetch the rotation chain index (")
            && log.contains("REFUSED release-signature"),
        "{log}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_rotation_at_the_installed_version_adopts_the_key_only() {
    let dir = temp_dir("rotation-same");
    seed_installed(&dir, "0.1.11");
    fs::write(
        store::content_root(&dir).join("v0.1.11").join("marker"),
        b"untouched",
    )
    .unwrap();
    let host = Host::new()
        .manifest(&Version::new(0, 1, 11), "manifest_0.1.11_rotation.json")
        .roster("roster_v1_k1.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::KeyAdopted {
            version: "0.1.11".to_string()
        }
    );
    assert_eq!(
        notices,
        vec![NoticeOut::SecurityRequired {
            version: "0.1.11".to_string(),
            applied: true
        }]
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().release_key.as_deref(),
        Some(k2().as_str())
    );
    assert_eq!(
        fs::read(store::content_root(&dir).join("v0.1.11").join("marker")).unwrap(),
        b"untouched",
        "content untouched"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U8: the applied-security notice is persisted, not event-only. A
/// check that applies while nothing is listening (window closed, tray-only)
/// still surfaces the notice to a UI that mounts afterwards — that is the
/// bootstrap `get_update_notice` answers with — and stays surfaced at every
/// later check until the user acknowledges it.
#[tokio::test]
async fn an_applied_security_notice_survives_no_listener_until_acked() {
    let dir = temp_dir("applied-no-listener");
    seed_installed(&dir, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10_security.json")
        .roster("roster_v1_k1.json")
        .content_of("0.1.10", "manifest_0.1.10_security.json");
    // The check runs with NO listener: every emission dies in the void.
    let fetcher = host.build();
    let report = run_check_pinned(
        &dir,
        BASE,
        &k1(),
        "",
        Some(&anchor()),
        &fetcher,
        &mut |_| {},
    )
    .await;
    assert_eq!(applied(&report), ("0.1.10", true, false, 2, 13));
    assert_eq!(
        report.notice,
        Some(NoticeOut::SecurityRequired {
            version: "0.1.10".to_string(),
            applied: true
        }),
        "the report still names what happened"
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        Some(Notice::SecurityApplied {
            version: "0.1.10".to_string(),
            rotated: false
        }),
        "persisted despite the dropped event"
    );

    // The UI mounts late. `get_update_notice` answers from the store:
    let trust = store::load_trust(&dir).unwrap();
    let installed = store::installed_version(&dir);
    let mounted = pending_notice(&trust, &installed, &mut |_| {});
    assert_eq!(
        mounted,
        Some(NoticeOut::SecurityRequired {
            version: "0.1.10".to_string(),
            applied: true
        }),
        "the late mount still shows the applied notice"
    );

    // Later checks do not take it back, acknowledged or not — it is not a
    // pending notice and `resolved_at` never clears it.
    let host = Host::new()
        .manifest(&Version::new(0, 1, 10), "manifest_0.1.10_security.json")
        .roster("roster_v1_k1.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::UpToDate {
            version: "0.1.10".to_string()
        }
    );
    assert!(
        store::load_trust(&dir).unwrap().notice.is_some(),
        "still unacked"
    );

    // The OK button: ack clears the persisted notice, and the next mount
    // answers nothing.
    ack_notice(&dir).unwrap();
    assert_eq!(store::load_trust(&dir).unwrap().notice, None, "acked");
    let trust = store::load_trust(&dir).unwrap();
    assert_eq!(pending_notice(&trust, &installed, &mut |_| {}), None);
    // A second ack is a no-op, not an error.
    ack_notice(&dir).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U8: a rotation adopted while nothing was listening — the exact
/// plan §6 case for a tray-resident app — persists `SecurityApplied` with
/// `rotated` and shows on the next mount until acknowledged.
#[tokio::test]
async fn a_rotation_adopted_with_no_listener_is_shown_by_a_late_mount() {
    let dir = temp_dir("rotation-no-listener");
    seed_installed(&dir, "0.1.11");
    fs::write(
        store::content_root(&dir).join("v0.1.11").join("marker"),
        b"untouched",
    )
    .unwrap();
    let host = Host::new()
        .manifest(&Version::new(0, 1, 11), "manifest_0.1.11_rotation.json")
        .roster("roster_v1_k1.json");
    let fetcher = host.build();
    let report = run_check_pinned(
        &dir,
        BASE,
        &k1(),
        "",
        Some(&anchor()),
        &fetcher,
        &mut |_| {},
    )
    .await;
    assert_eq!(
        report.outcome,
        Outcome::KeyAdopted {
            version: "0.1.11".to_string()
        }
    );
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        Some(Notice::SecurityApplied {
            version: "0.1.11".to_string(),
            rotated: true
        }),
        "the rotation notice survives the closed window"
    );
    let trust = store::load_trust(&dir).unwrap();
    let installed = store::installed_version(&dir);
    assert_eq!(
        pending_notice(&trust, &installed, &mut |_| {}),
        Some(NoticeOut::SecurityRequired {
            version: "0.1.11".to_string(),
            applied: true
        })
    );
    // Only the OK button clears it.
    ack_notice(&dir).unwrap();
    assert_eq!(store::load_trust(&dir).unwrap().notice, None);
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U8, chain-walk leg (the E2E c4b case): a rotation adopted by the
/// walk with nothing listening persists `SecurityApplied` for the last
/// adopted hop — the quiet content apply that follows the walk does not
/// take it back — a late-mounted UI still reads it from the store, and
/// only the ack clears it.
#[tokio::test]
async fn a_chain_walk_rotation_notice_survives_no_listener_and_the_quiet_apply_until_acked() {
    let dir = temp_dir("chain-walk-no-listener");
    // Fresh K1 client — no pointer, no store — against a host two rotations
    // ahead with quiet 0.1.14 content on top. The check runs with NO
    // listener: every emission dies in the void.
    let fetcher = host_at_k3(&V_0_1_9).build();
    let report = run_check_pinned(
        &dir,
        BASE,
        &k1(),
        "",
        Some(&anchor()),
        &fetcher,
        &mut |_| {},
    )
    .await;
    assert_eq!(applied(&report), ("0.1.14", false, false, 2, 13));
    assert_eq!(
        store::load_trust(&dir).unwrap().notice,
        Some(Notice::SecurityApplied {
            version: "0.1.13".to_string(),
            rotated: true
        }),
        "the walk's applied rotation notice persists despite the dropped event"
    );

    // The UI mounts late. `get_update_notice` answers from the store:
    let trust = store::load_trust(&dir).unwrap();
    let installed = store::installed_version(&dir);
    assert_eq!(
        pending_notice(&trust, &installed, &mut |_| {}),
        Some(NoticeOut::SecurityRequired {
            version: "0.1.13".to_string(),
            applied: true
        }),
        "the late mount still shows the applied rotation"
    );

    // A later quiet check does not take it back — it is ack-class, not a
    // pending notice; `resolved_at` never clears it.
    let (report, notices) = run(&dir, host_at_k3(&v("0.1.14")), &k1()).await;
    assert_eq!(
        report.outcome,
        Outcome::UpToDate {
            version: "0.1.14".to_string()
        }
    );
    assert!(notices.is_empty(), "{notices:?}");
    assert!(
        store::load_trust(&dir).unwrap().notice.is_some(),
        "still unacked"
    );

    // The OK button clears the persisted notice, and the next mount
    // answers nothing. A second ack is a no-op, not an error.
    ack_notice(&dir).unwrap();
    assert_eq!(store::load_trust(&dir).unwrap().notice, None, "acked");
    let trust = store::load_trust(&dir).unwrap();
    assert_eq!(pending_notice(&trust, &installed, &mut |_| {}), None);
    ack_notice(&dir).unwrap();
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U8 (scope add): a baselined client that loses its trust store is
/// refused — and the incident is loud in the UI, not only in the log. The
/// notice persists on a roster-less placeholder that `load_trust` still
/// answers TrustLost on, a late mount reads it, and the ack clears the
/// NOTICE without ever turning the placeholder back into a store.
#[tokio::test]
async fn a_trust_lost_client_refuses_loud_until_the_store_is_restored() {
    let dir = temp_dir("trust-lost-notice");
    // Baselined: a roster was held here once.
    let roster: Value = serde_json::from_str(fixture("roster_v1_k1.json")).unwrap();
    let held = store::TrustStore {
        roster: Some(roster),
        ..TrustStore::default()
    };
    store::save_trust(&dir, &held).unwrap();
    store::save_trust(&dir, &held).unwrap();
    let _ = fs::remove_file(store::trust_path(&dir));
    let _ = fs::remove_file(store::trust_bak_path(&dir));

    // A check with no listener refuses — and the notice persists.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10.json")
        .roster("roster_v1_k1.json");
    let fetcher = host.build();
    let report = run_check_pinned(
        &dir,
        BASE,
        &k1(),
        "",
        Some(&anchor()),
        &fetcher,
        &mut |_| {},
    )
    .await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail }
            if detail.contains("trust store lost — reinstall or restore")),
        "{:?}",
        report.outcome
    );
    assert_eq!(
        report.notice,
        Some(NoticeOut::TrustLost),
        "the refusal carries the loud state"
    );
    assert_eq!(store::lost_notice(&dir), Some(store::Notice::TrustLost));

    // The UI mounts late: the incident is what `get_update_notice` answers.
    assert_eq!(
        store::lost_store(&dir).unwrap().roster,
        None,
        "the placeholder holds no roster"
    );

    // The OK button acknowledges — and the client is STILL trust-lost: the
    // ack clears the notice, never rebuilds the store from the pin (U1).
    ack_notice(&dir).unwrap();
    assert_eq!(store::lost_notice(&dir), None, "acked");
    assert!(store::load_trust(&dir).is_err(), "still lost after the ack");
    assert!(
        !trust_bak_file_holds_roster(&dir),
        "the placeholder never became a backup"
    );

    // The next check refuses again and re-persists the notice: loud at
    // every start until a human restores the store.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10.json")
        .roster("roster_v1_k1.json");
    let fetcher = host.build();
    let (report, notices) = run_anchored(&dir, fetcher, &k1(), "", Some(&anchor())).await;
    assert!(matches!(report.outcome, Outcome::Refused { .. }));
    assert_eq!(notices, vec![NoticeOut::TrustLost]);
    assert_eq!(store::lost_notice(&dir), Some(store::Notice::TrustLost));
    let _ = fs::remove_dir_all(&dir);
}

/// The `.bak` of a trust-lost client must never hold the roster-less
/// placeholder: restoring from it would be worth nothing.
fn trust_bak_file_holds_roster(dir: &Path) -> bool {
    store::trust_bak_path(dir)
        .exists()
        .then(|| fs::read_to_string(store::trust_bak_path(dir)).unwrap())
        .and_then(|text| serde_json::from_str::<store::TrustStore>(&text).ok())
        .and_then(|s| s.roster)
        .is_some()
}

#[tokio::test]
async fn a_legitimate_roster_replacement_chains_from_the_anchor_and_raises_the_quorum() {
    let dir = temp_dir("roster-v2");
    seed_installed(&dir, "0.1.9");
    // A replacement can only chain from a roster the client HOLDS, so the
    // fresh client first baselines on the anchor (v1) with an ordinary
    // update…
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.10.json")
        .roster("roster_v1_k1.json")
        .content_of("0.1.10", "manifest_0.1.10.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report).0, "0.1.10");
    // …then v2 (5 approvers, co-signed by a v1 member) arrives with a
    // manifest signed to v2's quorum.
    let host = Host::new()
        .manifest(&Version::new(0, 1, 10), "manifest_0.1.13_two_sigs.json")
        .roster("roster_v2_five.json")
        .content_of("0.1.13", "manifest_0.1.13_two_sigs.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report), ("0.1.13", false, false, 2, 13));
    let trust = store::load_trust(&dir).unwrap();
    assert_eq!(
        trust.roster.as_ref().and_then(|r| r["seq"].as_u64()),
        Some(2),
        "v2 is now the held roster"
    );
    assert!(log(&dir).contains("baseline now roster seq 2 (core "));

    // A later manifest with one signature no longer meets quorum — and is
    // refused even though its release signature is fine.
    let host = Host::new()
        .manifest(&Version::new(0, 1, 13), "manifest_0.1.13_one_sig.json")
        .roster("roster_v2_five.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail } if detail.contains("quorum: quorum NOT met: 1 valid approver signature(s), 2 required")),
        "{:?}",
        report.outcome
    );

    // A FRESH client cannot start from v2, however legitimate: the first
    // roster is the anchor, never a replacement (the host must serve the
    // anchor to fresh installs — step bundles, U3).
    let fresh = temp_dir("roster-v2-fresh");
    seed_installed(&fresh, "0.1.9");
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_two_sigs.json")
        .roster("roster_v2_five.json");
    let (report, _) = run(&fresh, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail } if detail.contains("roster: first roster has seq 2, but this build pins seq 1")),
        "{:?}",
        report.outcome
    );
    assert!(store::load_trust(&fresh).unwrap().roster.is_none());
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&fresh);
}

#[tokio::test]
async fn a_bad_update_url_fails_without_touching_anything() {
    let dir = temp_dir("bad-url");
    seed_installed(&dir, "0.1.9");
    let fetcher = Host::new().build();
    let report = run_check_pinned(
        &dir,
        "http://mirror.example.org/updates",
        &k1(),
        "",
        Some(&anchor()),
        &fetcher,
        &mut |_| {},
    )
    .await;
    assert!(
        matches!(report.outcome, Outcome::Failed { ref detail } if detail.contains("loopback")),
        "{:?}",
        report.outcome
    );
    assert!(report.notice.is_none());
    assert!(log(&dir).contains("update URL rejected"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn release_key_precedence_and_wire_shapes_for_the_ui() {
    let pin = "ab".repeat(32);
    assert_eq!(
        release_key_now(&TrustStore::default(), &pin).as_deref(),
        Some(pin.as_str())
    );
    assert_eq!(
        release_key_now(&TrustStore::default(), ""),
        None,
        "no ceremony → disabled"
    );
    assert_eq!(
        release_key_now(&TrustStore::default(), "AB".repeat(32).as_str()),
        None,
        "pins are lowercase hex"
    );
    let adopted = TrustStore {
        release_key: Some("cd".repeat(32)),
        ..TrustStore::default()
    };
    assert_eq!(
        release_key_now(&adopted, &pin).as_deref(),
        Some("cd".repeat(32).as_str()),
        "adopted beats the pin"
    );
    assert_eq!(
        release_key_now(&TrustStore::default(), &format!("  {pin}  ")).as_deref(),
        Some(pin.as_str()),
        "trimmed"
    );
    // The release ML-DSA key mirrors the precedence exactly (§12.6): the
    // adopted key first, the pin only for a client that never rotated, and
    // no pin at all while the PQ ceremony has not run.
    let pqc_pin = "ab".repeat(1952);
    assert_eq!(
        release_pqc_key_now(&TrustStore::default(), &pqc_pin).as_deref(),
        Some(pqc_pin.as_str())
    );
    assert_eq!(
        release_pqc_key_now(&TrustStore::default(), ""),
        None,
        "no PQ ceremony → v2 documents refuse, v1 keeps working"
    );
    let adopted_pqc = TrustStore {
        release_pqc_key: Some("cd".repeat(1952)),
        ..TrustStore::default()
    };
    assert_eq!(
        release_pqc_key_now(&adopted_pqc, &pqc_pin).as_deref(),
        Some("cd".repeat(1952).as_str()),
        "adopted beats the pin"
    );
    assert_eq!(
        release_pqc_key_now(&TrustStore::default(), &"AB".repeat(1952)),
        None,
        "pins are lowercase hex"
    );
    // Post re-pin build (roster v2 replacement landed): the anchor is baked in —
    // seq 2 with the replacement roster digest, exactly the re-pin values. The
    // channel is ON.
    let anchor = pinned_roster_anchor().expect("re-pin landed → anchor pinned");
    assert_eq!(anchor.seq, PINNED_ROSTER_SEQ);
    assert_eq!(anchor.core_digest, PINNED_ROSTER_DIGEST_HEX);
    assert_eq!(PINNED_ROSTER_SEQ, 2, "roster v2 replacement at the re-pin");
    assert_eq!(
        DEFAULT_UPDATE_BASE_URL,
        format!("{}/updates", crate::settings::DEFAULT_COORDINATOR)
    );
    assert!(!KNOWN_CATEGORIES.contains(&"resolver"));

    // The UI consumes tagged JSON: {state, ...}.
    let out = Outcome::Applied {
        version: "0.1.10".to_string(),
        security: true,
        rotated: false,
        files: 2,
        bytes: 13,
    };
    assert_eq!(
        serde_json::to_value(&out).unwrap(),
        serde_json::json!({"state": "applied", "version": "0.1.10", "security": true, "rotated": false, "files": 2, "bytes": 13})
    );
    assert_eq!(
        serde_json::to_value(Outcome::NotConfigured).unwrap(),
        serde_json::json!({"state": "not_configured"})
    );
    assert_eq!(
        serde_json::to_value(Outcome::Busy).unwrap(),
        serde_json::json!({"state": "busy"})
    );
    assert_eq!(
        serde_json::to_value(NoticeOut::NewVersion {
            version: "0.1.13".to_string()
        })
        .unwrap(),
        serde_json::json!({"state": "new_version", "version": "0.1.13"})
    );
    let report = CheckReport {
        at_ms: 1,
        installed: "0.1.9".to_string(),
        outcome: Outcome::Refused {
            detail: "x".to_string(),
        },
        notice: None,
    };
    let v = serde_json::to_value(&report).unwrap();
    assert_eq!(v["outcome"]["state"], "refused");
    assert_eq!(v["installed"], "0.1.9");
    assert_eq!(NOTICE_EVENT, "lh-update-notice");
    assert_eq!(UpdateManager::default().last(), None);
}

// ---------------------------------------------------------------------------
// Self-update app-release section (MANIFEST.md §4.7)
// ---------------------------------------------------------------------------

/// A client already holding the v2 roster — the app fixtures are v2
/// (hybrid), and a v1-anchored client could not adopt them without a chain
/// walk. The store only needs the roster; the binary pin stays the release
/// key the fixtures were signed under.
fn seed_v2_trust(dir: &Path) {
    let roster: Value = serde_json::from_str(fixture("roster_v2hyb_k1.json")).unwrap();
    store::save_trust(
        dir,
        &store::TrustStore {
            roster: Some(roster),
            ..Default::default()
        },
    )
    .unwrap();
}

/// `commit_trust` adopts the rotation's two halves together (§12.6): a v2
/// rotation names both (§12.4), and the store never ends up with one half
/// of a generation.
#[test]
fn commit_trust_adopts_both_rotation_halves() {
    let roster = verify::Roster::from_stored(
        &serde_json::from_str::<Value>(fixture("roster_v2hyb_k1.json")).unwrap(),
    )
    .unwrap();
    let manifest = |new_release_key, new_release_pqc_key| verify::Manifest {
        version: Version::parse("0.2.1").unwrap(),
        issued_at: 0,
        security: true,
        categories: vec![],
        files: vec![],
        app: None,
        new_release_key,
        new_release_pqc_key,
        core_digest: "0".repeat(64),
        roster: roster.clone(),
        valid_approvers: vec![],
        required_approvers: 1,
    };
    let mut trust = TrustStore::default();
    commit_trust(&mut trust, &manifest(Some(k2()), Some("ab".repeat(1952))));
    assert_eq!(trust.release_key.as_deref(), Some(k2().as_str()));
    assert_eq!(
        trust.release_pqc_key.as_deref(),
        Some("ab".repeat(1952).as_str()),
        "the PQ half is adopted with its Ed25519 pair"
    );

    // A manifest without a rotation adopts nothing.
    let mut trust = TrustStore::default();
    commit_trust(&mut trust, &manifest(None, None));
    assert_eq!(trust.release_key, None);
    assert_eq!(trust.release_pqc_key, None);
}

/// §12.5/§12.6 e2e: a v2 update presented to a build that pins no release
/// ML-DSA key (the empty `PINNED_RELEASE_PQC_KEY_HEX`, pre-ceremony) is
/// refused — the hybrid check never degrades to self-consistency.
#[tokio::test]
async fn a_v2_update_refuses_while_no_release_pqc_key_is_pinned() {
    let dir = temp_dir("v2-unpinned");
    seed_installed(&dir, "0.1.9");
    seed_v2_trust(&dir);
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.2.0_v2.json")
        .roster("roster_v2hyb_k1.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail }
            if detail.contains("no release ML-DSA key is pinned in this build")),
        "{:?}",
        report.outcome
    );
    // Nothing changed: the roster it held is still the only trust.
    let trust = store::load_trust(&dir).unwrap();
    assert_eq!(trust.release_pqc_key, None);
    assert_eq!(trust.release_key, None);
    assert_eq!(store::installed_version(&dir), V_0_1_9);
    let _ = fs::remove_dir_all(&dir);
}

/// The artifact the app fixture ships for `target`, with its bytes (the
/// `app-update/artifact.bin` content entry — every target serves the same
/// test artifact).
fn app_artifact_for(manifest: &str, target: &str) -> (String, Vec<u8>) {
    let doc: Value = serde_json::from_str(fixture(manifest)).unwrap();
    let artifact = doc["app"]["artifacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["target"].as_str() == Some(target))
        .unwrap_or_else(|| panic!("fixture {manifest} ships no artifact for {target}"));
    (
        artifact["path"].as_str().unwrap().to_string(),
        content_bytes("app-update/artifact.bin"),
    )
}

/// Self-update: a manifest advertising a newer wrapper build stages this
/// platform's artifact with the same `size` + `sha256` rigor as content
/// files and persists the pending marker — and does NOT apply it: the
/// content update proceeds as usual, the app update waits for the next
/// start. A second check does not re-fetch the staged artifact.
#[tokio::test]
async fn a_newer_app_update_is_staged_pending_and_never_applied_now() {
    let Some(target) = app_update::current_target() else {
        // No app-release target on this platform: the section is skipped.
        return;
    };
    let dir = temp_dir("app-update-stage");
    seed_installed(&dir, "0.1.9");
    seed_v2_trust(&dir);
    let (path, bytes) = app_artifact_for("manifest_0.2.0_v2_app.json", target);
    let app_version = Version::parse("0.2.0").unwrap();
    let app_url = UpdateUrls::new(BASE).unwrap().app_url(&app_version, &path);
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.2.0_v2_app.json")
        .roster("roster_v2hyb_k1.json")
        .content_of("0.2.0", "manifest_0.2.0_v2_app.json")
        .at(app_url.clone(), bytes.clone());
    let (report, notices) = run_hybrid(&dir, host, &k1()).await;

    // The content update applied as usual…
    assert_eq!(applied(&report).0, "0.2.0");
    // …and the app update is staged, not applied.
    let marker = store::load_app_update(&dir).expect("pending app update");
    assert_eq!(marker.version, "0.2.0");
    assert_eq!(marker.target, target);
    assert_eq!(marker.size, bytes.len() as u64);
    assert_eq!(marker.sha256, hex::encode(Sha256::digest(&bytes)));
    assert!(!marker.security);
    assert_eq!(marker.attempts, 0);
    assert!(store::app_artifact_path(&dir).is_file());
    // The quiet badge goes out; the pending marker — not trust.notice —
    // carries it across restarts.
    assert!(
        notices.contains(&NoticeOut::NewVersion {
            version: "0.2.0".to_string()
        }),
        "{notices:?}"
    );
    assert!(store::load_trust(&dir).unwrap().notice.is_none());
    assert!(log(&dir).contains("APP: staged 0.2.0"));

    // Idempotent: the next check re-verifies the same documents and does
    // NOT re-fetch the artifact that already passed the gate.
    let host = Host::new()
        .manifest(&v("0.2.0"), "manifest_0.2.0_v2_app.json")
        .roster("roster_v2hyb_k1.json")
        .content_of("0.2.0", "manifest_0.2.0_v2_app.json")
        .at(app_url.clone(), bytes);
    let fetcher = host.build();
    let mut notices2 = Vec::new();
    let report = run_check_pinned(
        &dir,
        BASE,
        &k1(),
        hybrid_pqc_pin().as_str(),
        Some(&anchor()),
        &fetcher,
        &mut |n| notices2.push(n.clone()),
    )
    .await;
    assert!(
        matches!(report.outcome, Outcome::UpToDate { .. }),
        "{:?}",
        report.outcome
    );
    assert!(
        notices2.contains(&NoticeOut::NewVersion {
            version: "0.2.0".to_string()
        }),
        "{notices2:?}"
    );
    assert!(
        !fetcher.requested.lock().unwrap().contains(&app_url),
        "the staged artifact was re-fetched"
    );
    let after = store::load_app_update(&dir).unwrap();
    assert_eq!(after.attempts, 0);
    assert_eq!(after.at_ms, marker.at_ms, "the marker was rewritten");
    let _ = fs::remove_dir_all(&dir);
}

/// Self-update, failure leg: a security manifest whose artifact the host
/// does not serve stages nothing — and the loud pending notice is emitted
/// AND persisted (plan §5: loud at every start until the build installs).
/// The ack-class confirmation the content action wrote upgrades to the
/// pending loud incident: an uninstalled update outranks a confirmation.
#[tokio::test]
async fn a_security_app_update_that_cannot_stage_stays_loud() {
    if app_update::current_target().is_none() {
        // No app-release target on this platform: the section is skipped.
        return;
    }
    let dir = temp_dir("app-update-loud");
    seed_installed(&dir, "0.1.9");
    seed_v2_trust(&dir);
    // The host serves the security manifest + content, but not the artifact.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.2.0_v2_app_security.json")
        .roster("roster_v2hyb_k1.json")
        .content_of("0.2.0", "manifest_0.2.0_v2_app_security.json");
    let (report, notices) = run_hybrid(&dir, host, &k1()).await;

    // The content security update applied as usual…
    assert_eq!(applied(&report).0, "0.2.0");
    // …but nothing is staged for the app leg, and the loud notice went out…
    assert!(store::load_app_update(&dir).is_none());
    assert!(
        notices.contains(&NoticeOut::SecurityRequired {
            version: "0.2.0".to_string(),
            applied: false,
        }),
        "{notices:?}"
    );
    // …and is persisted over the applied confirmation.
    let trust = store::load_trust(&dir).unwrap();
    assert!(
        matches!(&trust.notice, Some(Notice::SecurityRequired { version }) if version == "0.2.0"),
        "{:?}",
        trust.notice
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A tampered app section cannot ride a valid signature: the artifact list
/// lives inside the signed core, so the whole manifest is refused and
/// nothing is staged or loaded.
#[tokio::test]
async fn a_tampered_app_section_is_refused() {
    let dir = temp_dir("app-update-tampered");
    seed_installed(&dir, "0.1.9");
    seed_v2_trust(&dir);
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.2.0_v2_app_tampered.json")
        .roster("roster_v2hyb_k1.json");
    let (report, notices) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail } if detail.contains("release signature INVALID")),
        "{:?}",
        report.outcome
    );
    assert!(store::load_app_update(&dir).is_none());
    assert!(notices.is_empty(), "{notices:?}");
    assert_eq!(store::installed_version(&dir), V_0_1_9);
    let _ = fs::remove_dir_all(&dir);
}

/// The startup gate and what the UI shows beside it: `security_update_pending`
/// is Some only while a loud notice names a version this client does not run
/// yet — or an uninstalled security app-update marker does. An applied
/// notice is ack-class history, a badge is not the loud gate, and a quiet or
/// superseded marker never gates. `pending_update_notice` is the notice to
/// show for that state.
#[test]
fn security_update_pending_predicate() {
    let dir = temp_dir("pending-predicate");
    // Nothing installed, no store: nothing pending, nothing to show.
    assert!(security_update_pending(&dir).is_none());
    assert_eq!(pending_update_notice(&dir), None);

    // A persisted loud notice for a wrapper above the installed one.
    seed_installed(&dir, "9.0.0");
    store::save_trust(
        &dir,
        &store::TrustStore {
            notice: Some(Notice::SecurityRequired {
                version: "9.0.1".to_string(),
            }),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(security_update_pending(&dir).as_deref(), Some("9.0.1"));
    assert_eq!(
        pending_update_notice(&dir),
        Some(NoticeOut::SecurityRequired {
            version: "9.0.1".to_string(),
            applied: false,
        })
    );

    // The volunteer installs that wrapper: the notice resolves at once.
    seed_installed(&dir, "9.0.1");
    assert!(security_update_pending(&dir).is_none());
    assert_eq!(pending_update_notice(&dir), None);

    // Applied is ack-class history, not a pending update: no gate.
    store::save_trust(
        &dir,
        &store::TrustStore {
            notice: Some(Notice::SecurityApplied {
                version: "9.0.1".to_string(),
                rotated: false,
            }),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(security_update_pending(&dir).is_none());

    // A badge still shows — but it is not the loud gate.
    store::save_trust(
        &dir,
        &store::TrustStore {
            notice: Some(Notice::NewVersion {
                version: "9.0.2".to_string(),
            }),
            ..Default::default()
        },
    )
    .unwrap();
    assert!(security_update_pending(&dir).is_none());
    assert_eq!(
        pending_update_notice(&dir),
        Some(NoticeOut::NewVersion {
            version: "9.0.2".to_string()
        })
    );

    // No trust store at all: an uninstalled SECURITY marker gates by itself.
    let _ = fs::remove_file(store::trust_path(&dir));
    store::save_app_update(
        &dir,
        &store::PendingAppUpdate {
            version: "9.0.3".to_string(),
            target: "linux-x86_64".to_string(),
            path: "app-update.bin".to_string(),
            sha256: "00".repeat(64),
            size: 1,
            security: true,
            attempts: 0,
            at_ms: 0,
        },
    )
    .unwrap();
    assert_eq!(security_update_pending(&dir).as_deref(), Some("9.0.3"));

    // A quiet marker never gates…
    store::save_app_update(
        &dir,
        &store::PendingAppUpdate {
            version: "9.0.3".to_string(),
            target: "linux-x86_64".to_string(),
            path: "app-update.bin".to_string(),
            sha256: "00".repeat(64),
            size: 1,
            security: false,
            attempts: 0,
            at_ms: 0,
        },
    )
    .unwrap();
    assert!(security_update_pending(&dir).is_none());

    // …and neither does a security marker the installed version covers.
    store::save_app_update(
        &dir,
        &store::PendingAppUpdate {
            version: "9.0.0".to_string(),
            target: "linux-x86_64".to_string(),
            path: "app-update.bin".to_string(),
            sha256: "00".repeat(64),
            size: 1,
            security: true,
            attempts: 0,
            at_ms: 0,
        },
    )
    .unwrap();
    assert!(security_update_pending(&dir).is_none());
    let _ = fs::remove_dir_all(&dir);
}

/// UPD-RT U8, the gate leg: a lost trust store is an incident, not an
/// update — `security_update_pending` ignores it (`load_trust` refuses the
/// placeholder) while `pending_update_notice` still surfaces TrustLost —
/// and a real uninstalled security marker on disk gates through the noise.
#[test]
fn security_update_pending_ignores_a_lost_store_without_a_marker() {
    let dir = temp_dir("pending-trust-lost");
    fs::create_dir_all(store::update_dir(&dir)).unwrap();
    fs::write(store::baseline_path(&dir), "{}").unwrap();
    // The placeholder a loss writes: a store that is notice-only.
    fs::write(
        store::trust_path(&dir),
        serde_json::to_vec(&store::TrustStore {
            notice: Some(Notice::TrustLost),
            ..Default::default()
        })
        .unwrap(),
    )
    .unwrap();
    assert!(store::load_trust(&dir).is_err(), "the placeholder refuses");
    assert!(security_update_pending(&dir).is_none());
    assert_eq!(pending_update_notice(&dir), Some(NoticeOut::TrustLost));

    store::save_app_update(
        &dir,
        &store::PendingAppUpdate {
            version: "9.0.3".to_string(),
            target: "linux-x86_64".to_string(),
            path: "app-update.bin".to_string(),
            sha256: "00".repeat(64),
            size: 1,
            security: true,
            attempts: 0,
            at_ms: 0,
        },
    )
    .unwrap();
    assert_eq!(security_update_pending(&dir).as_deref(), Some("9.0.3"));
    let _ = fs::remove_dir_all(&dir);
}
