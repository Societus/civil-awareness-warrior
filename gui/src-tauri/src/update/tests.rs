//! End-to-end checks of the whole procedure against an in-memory host:
//! fetch → verify → stage + gate → switch → commit trust → notice. Every
//! document is an issuer-signed fixture (`fixtures/`); the test keys are
//! never committed.

use super::*;
use crate::update::loader::MapFetcher;
use serde_json::Value;
use std::fs;

const BASE: &str = "https://updates.example.test/updates";
const V_0_1_9: Version = Version::new(0, 1, 9);

fn fixture(name: &str) -> &'static str {
    match name {
        "roster_v1_k1.json" => include_str!("fixtures/roster_v1_k1.json"),
        "roster_v1_k2.json" => include_str!("fixtures/roster_v1_k2.json"),
        "roster_v2_five.json" => include_str!("fixtures/roster_v2_five.json"),
        "roster_v1_mallory.json" => include_str!("fixtures/roster_v1_mallory.json"),
        "manifest_0.1.10.json" => include_str!("fixtures/manifest_0.1.10.json"),
        "manifest_0.1.10_security.json" => include_str!("fixtures/manifest_0.1.10_security.json"),
        "manifest_0.1.11_rotation.json" => include_str!("fixtures/manifest_0.1.11_rotation.json"),
        "manifest_0.1.12_k2.json" => include_str!("fixtures/manifest_0.1.12_k2.json"),
        "manifest_0.1.13_one_sig.json" => include_str!("fixtures/manifest_0.1.13_one_sig.json"),
        "manifest_0.1.13_two_sigs.json" => include_str!("fixtures/manifest_0.1.13_two_sigs.json"),
        "manifest_0.1.13_unknown_category.json" => {
            include_str!("fixtures/manifest_0.1.13_unknown_category.json")
        }
        "manifest_0.1.8_downgrade.json" => include_str!("fixtures/manifest_0.1.8_downgrade.json"),
        "manifest_0.1.13_tampered.json" => include_str!("fixtures/manifest_0.1.13_tampered.json"),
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
}

impl Host {
    fn new() -> Host {
        Host {
            urls: UpdateUrls::new(BASE).unwrap(),
            files: Vec::new(),
        }
    }

    /// Serve fixture `name` as the manifest for a client at `installed`.
    fn manifest(mut self, installed: &Version, name: &str) -> Host {
        self.files.push((
            self.urls.manifest_url(installed),
            fixture(name).as_bytes().to_vec(),
        ));
        self
    }

    fn roster(mut self, name: &str) -> Host {
        self.files
            .push((self.urls.roster_url(), fixture(name).as_bytes().to_vec()));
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

async fn run_with(dir: &Path, fetcher: MapFetcher, pin: &str) -> (CheckReport, Vec<NoticeOut>) {
    let mut notices = Vec::new();
    let report = run_check(dir, BASE, pin, &fetcher, &mut |n| notices.push(n.clone())).await;
    (report, notices)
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
    let trust = store::load_trust(&dir);
    assert!(
        trust.release_key.is_none(),
        "no rotation: the binary pin stays the key"
    );
    assert!(trust.roster.is_some() && trust.notice.is_none() && trust.last_refusal.is_none());
    assert!(trust.last_check_ms.is_some());
    let log = log(&dir);
    assert!(
        log.contains("APPLIED 0.1.10 (2 file(s), 13 bytes;")
            && log.contains("roster seq 1 (core ")
            && log.contains("previous v0.1.9 kept"),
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
    assert!(
        store::load_trust(&dir).notice.is_none(),
        "installed → no longer pending"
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
        store::load_trust(&dir).notice,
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

    // Fixed host: applied, loud once with applied=true, then clear.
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
    assert!(store::load_trust(&dir).notice.is_none());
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
    let trust = store::load_trust(&dir);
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
        store::load_trust(&dir).notice,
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
    assert!(store::load_trust(&dir).notice.is_none());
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
    let trust = store::load_trust(&dir);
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

    // The retired key is refused from here on.
    let host = Host::new()
        .manifest(&Version::new(0, 1, 12), "manifest_0.1.13_one_sig.json")
        .roster("roster_v1_k2.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert!(
        matches!(&report.outcome, Outcome::Refused { detail } if detail.contains("not the held key")),
        "{:?}",
        report.outcome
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
        store::load_trust(&dir).release_key.as_deref(),
        Some(k2().as_str())
    );
    assert_eq!(
        fs::read(store::content_root(&dir).join("v0.1.11").join("marker")).unwrap(),
        b"untouched",
        "content untouched"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_legitimate_roster_replacement_persists_and_raises_the_quorum() {
    let dir = temp_dir("roster-v2");
    seed_installed(&dir, "0.1.9");
    // v1 held; v2 (5 approvers, co-signed by a v1 member) arrives with a
    // manifest signed to v2's quorum.
    let host = Host::new()
        .manifest(&V_0_1_9, "manifest_0.1.13_two_sigs.json")
        .roster("roster_v2_five.json")
        .content_of("0.1.13", "manifest_0.1.13_two_sigs.json");
    let (report, _) = run(&dir, host, &k1()).await;
    assert_eq!(applied(&report), ("0.1.13", false, false, 2, 13));
    assert_eq!(
        store::load_trust(&dir)
            .roster
            .as_ref()
            .and_then(|r| r["seq"].as_u64()),
        Some(2),
        "v2 is now the held roster"
    );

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
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_bad_update_url_fails_without_touching_anything() {
    let dir = temp_dir("bad-url");
    seed_installed(&dir, "0.1.9");
    let fetcher = Host::new().build();
    let report = run_check(
        &dir,
        "http://mirror.example.org/updates",
        &k1(),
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
