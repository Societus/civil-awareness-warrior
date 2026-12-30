//! Verifier tests against documents signed by the issuer
//! (`tools/update-pack`, openssl ed25519). Fixtures live in
//! `update/fixtures/` — public signed documents produced by
//! `fixtures/gen_fixtures.py` with TEST keys that are never committed.
//! `fixtures/reference_report.py` prints the issuer-side verdict for every
//! case; the Rust expectations below mirror it, plus the wrapper-only policy
//! (version ordering, known categories, roster replacement, mid-rotation
//! roster re-sign).

use super::*;
use ed25519_dalek::{Verifier, VerifyingKey};
use serde_json::json;

const KNOWN: &[&str] = &["rules", "data"];
/// A client at 0.1.9 with no high-water mark: the floor is the installed
/// version, as it was before UPD-RT U6 split the two.
const INSTALLED: Baseline = Baseline {
    installed: Version::new(0, 1, 9),
    floor: Version::new(0, 1, 9),
};

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../fixtures/", $name))
    };
}

fn keys() -> Value {
    serde_json::from_str(fixture!("keys.json")).expect("keys.json")
}

fn key(name: &str) -> String {
    keys()[name].as_str().expect("key").to_string()
}

fn doc(name: &str) -> Value {
    serde_json::from_str(match name {
        "roster_v1_k1.json" => fixture!("roster_v1_k1.json"),
        "roster_v1_k2.json" => fixture!("roster_v1_k2.json"),
        "roster_v2_five.json" => fixture!("roster_v2_five.json"),
        "roster_v2_five_nocosig.json" => fixture!("roster_v2_five_nocosig.json"),
        "roster_v2_five_newcomer.json" => fixture!("roster_v2_five_newcomer.json"),
        "roster_v1_swapped.json" => fixture!("roster_v1_swapped.json"),
        "roster_v1_poison.json" => fixture!("roster_v1_poison.json"),
        "roster_v1_release_as_approver.json" => fixture!("roster_v1_release_as_approver.json"),
        "roster_v1_mallory.json" => fixture!("roster_v1_mallory.json"),
        "manifest_0.1.10.json" => fixture!("manifest_0.1.10.json"),
        "manifest_0.1.10_security.json" => fixture!("manifest_0.1.10_security.json"),
        "manifest_0.1.11_rotation.json" => fixture!("manifest_0.1.11_rotation.json"),
        "manifest_0.1.12_k2.json" => fixture!("manifest_0.1.12_k2.json"),
        "manifest_0.1.13_one_sig.json" => fixture!("manifest_0.1.13_one_sig.json"),
        "manifest_0.1.13_two_sigs.json" => fixture!("manifest_0.1.13_two_sigs.json"),
        "manifest_0.1.13_outsider.json" => fixture!("manifest_0.1.13_outsider.json"),
        "manifest_0.1.13_forged_record.json" => fixture!("manifest_0.1.13_forged_record.json"),
        "manifest_0.1.13_wrong_approver_key.json" => {
            fixture!("manifest_0.1.13_wrong_approver_key.json")
        }
        "manifest_0.1.13_unknown_category.json" => {
            fixture!("manifest_0.1.13_unknown_category.json")
        }
        "manifest_0.1.13_resolver.json" => fixture!("manifest_0.1.13_resolver.json"),
        "manifest_0.1.8_downgrade.json" => fixture!("manifest_0.1.8_downgrade.json"),
        "manifest_0.1.13_unsigned.json" => fixture!("manifest_0.1.13_unsigned.json"),
        "manifest_0.1.13_tampered.json" => fixture!("manifest_0.1.13_tampered.json"),
        "manifest_0.1.13_unknown_member.json" => fixture!("manifest_0.1.13_unknown_member.json"),
        "manifest_0.1.13_uppercase_sig.json" => fixture!("manifest_0.1.13_uppercase_sig.json"),
        "manifest_0.1.13_noop_rotation.json" => fixture!("manifest_0.1.13_noop_rotation.json"),
        "manifest_0.1.13_rotation_unloud.json" => fixture!("manifest_0.1.13_rotation_unloud.json"),
        "manifest_0.1.13_rotation_to_approver.json" => {
            fixture!("manifest_0.1.13_rotation_to_approver.json")
        }
        "manifest_0.1.13_categories_mismatch.json" => {
            fixture!("manifest_0.1.13_categories_mismatch.json")
        }
        "manifest_0.1.13_traversal.json" => fixture!("manifest_0.1.13_traversal.json"),
        // Rotation chain (§8.2 step bundles): R2, the content update after
        // it under K3, a roster replacement riding a K2 manifest, R1 with content.
        "manifest_0.1.13_rotation_k3.json" => fixture!("manifest_0.1.13_rotation_k3.json"),
        "manifest_0.1.14_k3.json" => fixture!("manifest_0.1.14_k3.json"),
        "manifest_0.1.12_k2_v2.json" => fixture!("manifest_0.1.12_k2_v2.json"),
        "manifest_0.1.11_rotation_content.json" => {
            fixture!("manifest_0.1.11_rotation_content.json")
        }
        "roster_v1_k3.json" => fixture!("roster_v1_k3.json"),
        "roster_v2_five_k2.json" => fixture!("roster_v2_five_k2.json"),
        // Small-order keys (UPD-RT U5), the loud-notice cases (U4), an older
        // signed manifest (U6).
        "roster_v1_weak.json" => fixture!("roster_v1_weak.json"),
        "manifest_0.1.13_weak_approver_sig.json" => {
            fixture!("manifest_0.1.13_weak_approver_sig.json")
        }
        "manifest_0.1.13_rotation_weak.json" => {
            fixture!("manifest_0.1.13_rotation_weak.json")
        }
        "manifest_0.1.13_unknown_category_security.json" => {
            fixture!("manifest_0.1.13_unknown_category_security.json")
        }
        "manifest_0.1.11_rotation_unknown_category.json" => {
            fixture!("manifest_0.1.11_rotation_unknown_category.json")
        }
        "manifest_0.1.9.json" => fixture!("manifest_0.1.9.json"),
        // v2 hybrid-generation documents.
        "roster_v2hyb_k1.json" => fixture!("roster_v2hyb_k1.json"),
        "roster_v2hyb_replacement.json" => fixture!("roster_v2hyb_replacement.json"),
        "roster_v2hyb_k2.json" => fixture!("roster_v2hyb_k2.json"),
        "manifest_0.2.0_v2.json" => fixture!("manifest_0.2.0_v2.json"),
        "manifest_0.2.0_v2_edsig_only.json" => fixture!("manifest_0.2.0_v2_edsig_only.json"),
        "manifest_0.2.0_v2_badpqcsig.json" => fixture!("manifest_0.2.0_v2_badpqcsig.json"),
        "manifest_0.2.0_v2_tampered.json" => fixture!("manifest_0.2.0_v2_tampered.json"),
        "manifest_0.2.0_v2_approver_badpqcsig.json" => {
            fixture!("manifest_0.2.0_v2_approver_badpqcsig.json")
        }
        "manifest_0.2.1_v2_rotation.json" => fixture!("manifest_0.2.1_v2_rotation.json"),
        // Self-update app-release section (§4.7).
        "manifest_0.2.0_v2_app.json" => fixture!("manifest_0.2.0_v2_app.json"),
        "manifest_0.2.0_v2_app_tampered.json" => fixture!("manifest_0.2.0_v2_app_tampered.json"),
        "manifest_0.2.0_v2_app_security.json" => fixture!("manifest_0.2.0_v2_app_security.json"),
        other => panic!("no fixture {other}"),
    })
    .expect("fixture parses as JSON")
}

/// Raw bytes of a fixture — for documents the verifier must parse itself.
fn raw(name: &str) -> &'static [u8] {
    match name {
        "manifest_0.1.11_rotation.json" => fixture!("manifest_0.1.11_rotation.json"),
        "manifest_0.1.13_rotation_k3.json" => fixture!("manifest_0.1.13_rotation_k3.json"),
        "manifest_0.1.11_rotation_content.json" => {
            fixture!("manifest_0.1.11_rotation_content.json")
        }
        "manifest_0.1.12_k2.json" => fixture!("manifest_0.1.12_k2.json"),
        "manifest_0.1.12_k2_v2.json" => fixture!("manifest_0.1.12_k2_v2.json"),
        "manifest_0.1.13_two_sigs.json" => fixture!("manifest_0.1.13_two_sigs.json"),
        "manifest_0.1.10.json" => fixture!("manifest_0.1.10.json"),
        "roster_v1_k1.json" => fixture!("roster_v1_k1.json"),
        "roster_v1_k2.json" => fixture!("roster_v1_k2.json"),
        "roster_v1_k3.json" => fixture!("roster_v1_k3.json"),
        "roster_v2_five.json" => fixture!("roster_v2_five.json"),
        "roster_v2_five_k2.json" => fixture!("roster_v2_five_k2.json"),
        "roster_v2_five_nocosig.json" => fixture!("roster_v2_five_nocosig.json"),
        "manifest_0.2.0_v2.json" => fixture!("manifest_0.2.0_v2.json"),
        "manifest_0.2.1_v2_rotation.json" => fixture!("manifest_0.2.1_v2_rotation.json"),
        "roster_v2hyb_k1.json" => fixture!("roster_v2hyb_k1.json"),
        "roster_v2hyb_replacement.json" => fixture!("roster_v2hyb_replacement.json"),
        "roster_v2hyb_k2.json" => fixture!("roster_v2hyb_k2.json"),
        other => panic!("no fixture {other}"),
    }
    .as_bytes()
}

fn held(name: &str) -> Roster {
    Roster::from_stored(&doc(name)).expect("held roster")
}

/// The anchor a build pins in these tests: roster v1 as issued.
fn anchor() -> RosterAnchor {
    anchor_for("roster_v1_k1.json")
}

/// The anchor a build would carry if it had pinned roster fixture `name`.
fn anchor_for(name: &str) -> RosterAnchor {
    let r = held(name);
    RosterAnchor {
        seq: r.seq,
        core_digest: r.core_digest,
    }
}

/// A client at `installed` with no high-water mark (the pre-U6 shape).
fn at(installed: Version) -> Baseline {
    Baseline::new(installed, None)
}

/// The release ML-DSA-65 key of the hybrid fixture generation — what a
/// v2-capable test build pins (§12.6).
fn hybrid_pqc_key() -> String {
    doc("roster_v2hyb_k1.json")["signatures"]["release"]["pqc_key"]
        .as_str()
        .unwrap()
        .to_string()
}

/// The next generation's release ML-DSA-65 key, as the K2 re-sign fixture
/// carries it in its envelope (§12.4: a rotation names this key in the
/// signed core; §12.6: the client accepts it only in that window).
fn rot_pqc_key() -> String {
    doc("roster_v2hyb_k2.json")["signatures"]["release"]["pqc_key"]
        .as_str()
        .unwrap()
        .to_string()
}

fn verify(
    manifest: &str,
    roster: &str,
    current_key: &str,
    held: Option<&Roster>,
    baseline: Baseline,
) -> Result<Decision, Refusal> {
    verify_manifest(
        &doc(manifest),
        &doc(roster),
        current_key,
        Some(&hybrid_pqc_key()),
        held,
        Some(&anchor()),
        baseline,
        KNOWN,
    )
}

fn refused(r: Result<Decision, Refusal>, step: Step, needle: &str) {
    let e = r.expect_err("must be refused");
    assert_eq!(e.step, step, "wrong step: {e}");
    assert!(
        e.reason.contains(needle),
        "reason should mention {needle:?}: {e}"
    );
}

// ---------------------------------------------------------------------------
// Known-answer vectors straight from the spec (MANIFEST.md §3, §5.4)
// ---------------------------------------------------------------------------

/// The reused `canonical_json` must reproduce the issuer's signed string
/// byte-for-byte and dalek must accept the issuer's openssl signature.
#[test]
fn spec_manifest_vector_reproduces_bytes_and_signature() {
    let core: Value = serde_json::from_str(
        r#"{"categories":["rules"],"files":[{"category":"rules","path":"rules/us-az/rules.json","sha256":"9d80fd5b8b1e66e0eb1a8f15644749bbdcb6304691b9d3de20aa4010cdac2bc1","size":7}],"issued_at":1764900000000,"schema":"caw-update-manifest/v1","security":false,"version":"0.1.10"}"#,
    )
    .unwrap();
    let expected = concat!(
        "caw-update-manifest/v1:{\"categories\":[\"rules\"],\"files\":[{\"category\":\"rules\",",
        "\"path\":\"rules/us-az/rules.json\",",
        "\"sha256\":\"9d80fd5b8b1e66e0eb1a8f15644749bbdcb6304691b9d3de20aa4010cdac2bc1\",\"size\":7}],",
        "\"issued_at\":1764900000000,\"schema\":\"caw-update-manifest/v1\",\"security\":false,\"version\":\"0.1.10\"}"
    );
    let signed = format!("{MANIFEST_SCHEMA}:{}", canonical_json(&core));
    assert_eq!(signed, expected, "canonical bytes drifted from the issuer");

    let pub_hex = "baf56e2890eaf440132e3e087cefdc71c89799ec1aae1608d920688a0a7f0418";
    let sig_hex = "4f79e41da19d1e84136a355bbd607eaf8b4941b9d2325ed8ce336844fac0ae6b0bf20bbf6e9b08a2ebe36cac1fa55425336261c8ecb0b8ba2aa5f7dc0ec69408";
    assert_eq!(
        core_digest(&signed),
        "6131fac9e9ea25dcdeaaedac71732ebb1841b5aec9de35fc592458ac03a05db6"
    );
    assert!(verify_signature(pub_hex, signed.as_bytes(), sig_hex));
    assert!(!verify_signature(pub_hex, b"other", sig_hex));
}

#[test]
fn spec_roster_vector_reproduces_bytes_and_signature() {
    let core: Value = serde_json::from_str(
        r#"{"approvers":[{"key":"98fe8bd180e6cb61d855d48665e32b46deecd4869d0e0390efc596518a9fb932","key_id":"alice"},{"key":"6dac4730e9a73bdf1dcba97ac8d604e2889fd45ee434f40a15f49b0db7085d24","key_id":"bob"}],"issued_at":1764900000000,"schema":"caw-approver-roster/v1","seq":1}"#,
    )
    .unwrap();
    let signed = format!("{ROSTER_SCHEMA}:{}", canonical_json(&core));
    assert_eq!(
        signed,
        concat!(
            "caw-approver-roster/v1:{\"approvers\":[{\"key\":\"98fe8bd180e6cb61d855d48665e32b46deecd4869d0e0390efc596518a9fb932\",\"key_id\":\"alice\"},",
            "{\"key\":\"6dac4730e9a73bdf1dcba97ac8d604e2889fd45ee434f40a15f49b0db7085d24\",\"key_id\":\"bob\"}],",
            "\"issued_at\":1764900000000,\"schema\":\"caw-approver-roster/v1\",\"seq\":1}"
        )
    );
    let pub_hex = "97364cbc50f2ee0eda63a6e8d0a1b04a3c42ba53ebd6e3960558dc5bb07ec01a";
    let sig_hex = "1643cbcdd36511662e01815e162a986bc57d2b90b6f8fdfbfe469137d93ee59330477ea73cb4b693933d1706791f79a6a51971eca84757f098887c1d78999b00";
    assert_eq!(
        core_digest(&signed),
        "6108dbfbffa0d3e89a7005ce8f69cc8908dd3abb9d5ab0f87e154400ef19b4c3"
    );
    assert!(verify_signature(pub_hex, signed.as_bytes(), sig_hex));
}

// ---------------------------------------------------------------------------
// §2.5 — the float-folding hazard
// ---------------------------------------------------------------------------

/// The exact case MANIFEST.md §2.5 asks for: a signed `"size": 7` rewritten
/// as `7.0` canonicalises to the SAME bytes in the wrapper (the reused
/// canonicaliser folds integral floats) and the release signature therefore
/// still verifies — so the signature cannot be what rejects it. The number
/// type-check must, before anything acts on the document.
#[test]
fn float_rewrite_rides_the_signature_but_is_refused_by_the_type_check() {
    let original = doc("manifest_0.1.10.json");
    let mut tampered = original.clone();
    let rules_file = original["files"]
        .as_array()
        .unwrap()
        .iter()
        .position(|f| f["path"] == "rules/us-az/rules.json")
        .unwrap();
    assert_eq!(
        original["files"][rules_file]["size"],
        json!(7),
        "the signed size is the integer 7"
    );
    tampered["files"][rules_file]["size"] = json!(7.0);
    assert_eq!(
        tampered["files"][rules_file]["size"].to_string(),
        "7.0",
        "the tampered document really carries a float"
    );

    // Hazard is real: identical canonical bytes, signature still valid.
    let original_signed = signed_string(&original).unwrap();
    let tampered_signed = signed_string(&tampered).unwrap();
    assert_eq!(
        original_signed, tampered_signed,
        "canonical_json folds 7.0 to 7"
    );
    let (release_key, release_sig) = {
        let rel = &original["signatures"]["release"];
        (
            rel["key"].as_str().unwrap().to_string(),
            rel["signature"].as_str().unwrap().to_string(),
        )
    };
    assert!(verify_signature(
        &release_key,
        tampered_signed.as_bytes(),
        &release_sig
    ));

    // The type-check refuses it.
    let r = verify_manifest(
        &tampered,
        &doc("roster_v1_k1.json"),
        &key("release"),
        None,
        None,
        Some(&anchor()),
        INSTALLED,
        KNOWN,
    );
    let e = r.expect_err("a float anywhere in the document refuses it");
    assert_eq!(e.step, Step::Structure);
    assert!(e.reason.contains("numbers must be JSON integers"), "{e}");
    assert!(
        e.reason.contains(&format!("files[{rules_file}].size")),
        "{e}"
    );
}

#[test]
fn number_type_check_table() {
    let cases: [(&str, bool); 7] = [
        (r#"{"a": 7}"#, true),
        (r#"{"a": 9007199254740991}"#, true), // 2^53-1: the ceiling
        (r#"{"a": 7.0}"#, false),
        (r#"{"a": 1e2}"#, false),
        (r#"{"a": -1}"#, false),
        (r#"{"a": 9007199254740992}"#, false),     // 2^53
        (r#"{"a": 18446744073709551616}"#, false), // 2^64: parses as f64
    ];
    for (text, ok) in cases {
        let v: Value = serde_json::from_str(text).unwrap();
        let mut probs = Vec::new();
        cross_serializer_problems(&v, "document", &mut probs);
        assert_eq!(probs.is_empty(), ok, "{text}: {probs:?}");
    }
    // Nested + inside the envelope, not only in the core.
    let v = json!({"core": {"x": [1, 2.5]}, "signatures": {"release": {"key": 1.0}}});
    let mut probs = Vec::new();
    cross_serializer_problems(&v, "document", &mut probs);
    assert_eq!(probs.len(), 2, "{probs:?}");
}

#[test]
fn control_characters_and_non_ascii_keys_are_refused() {
    let v = json!({"path": "a\u{0001}b", "ré": 1});
    let mut probs = Vec::new();
    cross_serializer_problems(&v, "document", &mut probs);
    assert_eq!(probs.len(), 2, "{probs:?}");
    assert!(probs[0].contains("U+0001"));
    assert!(probs[1].contains("non-ASCII object key"));
}

// ---------------------------------------------------------------------------
// §6 — the algorithm on issuer-signed documents
// ---------------------------------------------------------------------------

#[test]
fn valid_content_update_applies() {
    let d = verify(
        "manifest_0.1.10.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        INSTALLED,
    )
    .expect("valid update");
    assert_eq!(d.action, Action::Apply);
    let m = &d.manifest;
    assert_eq!(m.version, Version::new(0, 1, 10));
    assert!(!m.security);
    assert_eq!(m.categories, vec!["data", "rules"]);
    assert_eq!(m.files.len(), 2);
    assert_eq!(m.files[0].path, "data/notes.txt", "sorted by path");
    assert_eq!(m.files[1].size, 7);
    assert!(m.new_release_key.is_none());
    assert_eq!(m.valid_approvers, vec!["alice"]);
    assert_eq!(m.required_approvers, 1);
    assert_eq!(m.roster.seq, 1);
    assert_eq!(m.roster.signed_by, key("release"));
    assert_eq!(m.core_digest.len(), 64);
}

#[test]
fn security_flag_comes_from_the_trusted_core() {
    let d = verify(
        "manifest_0.1.10_security.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        INSTALLED,
    )
    .expect("valid security update");
    assert_eq!(d.action, Action::Apply);
    assert!(d.manifest.security);
}

#[test]
fn same_version_is_up_to_date_not_an_update() {
    let d = verify(
        "manifest_0.1.10.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        at(Version::new(0, 1, 10)),
    )
    .expect("verified");
    assert_eq!(d.action, Action::UpToDate);
}

#[test]
fn downgrade_is_refused_even_when_fully_signed() {
    let r = verify(
        "manifest_0.1.8_downgrade.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        INSTALLED,
    );
    refused(r, Step::Version, "downgrade refused");
}

/// UPD-RT U6: the floor and the installed version come apart. A corrupt
/// pointer (or a wrapper upgrade) must not re-open what the client has
/// already verified — and a verified-but-unapplied manifest must still
/// apply when the host serves it again.
#[test]
fn the_no_downgrade_floor_is_the_newest_version_the_client_has_verified() {
    let v = Version::new;
    // Floor = max(installed, high-water), never below either.
    assert_eq!(
        Baseline::new(v(0, 1, 9), None),
        Baseline {
            installed: v(0, 1, 9),
            floor: v(0, 1, 9)
        }
    );
    assert_eq!(
        Baseline::new(v(0, 1, 9), Some(v(0, 1, 13))),
        Baseline {
            installed: v(0, 1, 9),
            floor: v(0, 1, 13)
        }
    );
    assert_eq!(
        Baseline::new(v(0, 1, 14), Some(v(0, 1, 13))),
        Baseline {
            installed: v(0, 1, 14),
            floor: v(0, 1, 14)
        },
        "a stale mark never lowers the installed version"
    );
    let mut chain = Baseline::new(v(0, 1, 9), Some(v(0, 1, 10)));
    chain.raising_floor_to(v(0, 1, 12));
    chain.raising_floor_to(v(0, 1, 11));
    assert_eq!(
        chain,
        Baseline {
            installed: v(0, 1, 9),
            floor: v(0, 1, 12)
        },
        "a hop can only raise the floor, and never moves `installed`"
    );

    // A client running 0.1.9 that has verified 0.1.13 (nothing loaded).
    let seen = Baseline::new(v(0, 1, 9), Some(v(0, 1, 13)));
    let manifest = |name: &str, installed: Version| {
        verify(
            name,
            "roster_v1_k1.json",
            &key("release"),
            None,
            at(installed),
        )
        .expect("verified at its own version")
        .manifest
    };
    // Older than the mark is a downgrade — even the version it runs, even a
    // fully signed 0.1.10 it would have applied yesterday.
    for (name, version) in [
        ("manifest_0.1.8_downgrade.json", "0.1.8"),
        ("manifest_0.1.9.json", "0.1.9"),
        ("manifest_0.1.10.json", "0.1.10"),
    ] {
        let e = action_for(&manifest(name, v(0, 1, 8)), seen, KNOWN)
            .expect_err("older than the mark is a downgrade");
        assert_eq!(e.step, Step::Version, "{e}");
        let needle = format!(
            "downgrade refused: manifest {version} is older than the newest version this client has verified (0.1.13)"
        );
        assert!(e.reason.contains(&needle), "{e}");
    }
    // At the mark but above installed: still an update to apply.
    let apply = action_for(
        &manifest("manifest_0.1.13_two_sigs.json", v(0, 1, 8)),
        seen,
        KNOWN,
    )
    .expect("not a downgrade");
    assert_eq!(apply, Action::Apply);
    // When the two coincide the refusal names the installed version.
    let e = action_for(
        &manifest("manifest_0.1.8_downgrade.json", v(0, 1, 8)),
        Baseline::new(v(0, 1, 13), None),
        KNOWN,
    )
    .expect_err("downgrade");
    assert!(
        e.reason
            .contains("downgrade refused: manifest 0.1.8 is older than the installed 0.1.13"),
        "{e}"
    );
}

#[test]
fn unknown_category_is_a_new_version_notice_never_content() {
    let d = verify(
        "manifest_0.1.13_unknown_category.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        INSTALLED,
    )
    .expect("verified");
    assert_eq!(d.action, Action::NewVersion);
    assert_eq!(d.manifest.categories, vec!["data", "plugins"]);
}

#[test]
fn resolver_category_is_refused_structurally() {
    let r = verify(
        "manifest_0.1.13_resolver.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        INSTALLED,
    );
    refused(r, Step::Structure, "resolver");
}

#[test]
fn release_signature_rules() {
    // Signed by a key the client does not hold (a non-rotation manifest).
    let r = verify(
        "manifest_0.1.12_k2.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        INSTALLED,
    );
    refused(r, Step::ReleaseSignature, "not the held key");
    // No release signature.
    let r = verify(
        "manifest_0.1.13_unsigned.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        INSTALLED,
    );
    refused(r, Step::ReleaseSignature, "no release signature");
    // Core edited after signing.
    let r = verify(
        "manifest_0.1.13_tampered.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        INSTALLED,
    );
    refused(r, Step::ReleaseSignature, "INVALID");
}

#[test]
fn structure_refuses_the_unexpected() {
    let k = key("release");
    let cases: [(&str, &str); 5] = [
        ("manifest_0.1.13_unknown_member.json", "unknown key(s)"),
        ("manifest_0.1.13_uppercase_sig.json", "128 lowercase hex"),
        (
            "manifest_0.1.13_categories_mismatch.json",
            "sorted set of file categories",
        ),
        (
            "manifest_0.1.13_rotation_unloud.json",
            "requires security=true",
        ),
        ("manifest_0.1.13_traversal.json", "segment \"..\""),
    ];
    for (name, needle) in cases {
        let r = verify(name, "roster_v1_k1.json", &k, None, INSTALLED);
        refused(r, Step::Structure, needle);
    }
}

#[test]
fn rotation_sanity_rules() {
    let k = key("release");
    let r = verify(
        "manifest_0.1.13_noop_rotation.json",
        "roster_v1_k1.json",
        &k,
        None,
        INSTALLED,
    );
    refused(r, Step::Rotation, "no-op rotation");
    let r = verify(
        "manifest_0.1.13_rotation_to_approver.json",
        "roster_v1_k1.json",
        &k,
        None,
        INSTALLED,
    );
    refused(r, Step::Rotation, "names an approver key");
}

#[test]
fn parse_rejects_non_utf8_non_json_and_wrong_domain() {
    let e = parse_document(&[0xff, 0xfe], MANIFEST_SCHEMA).expect_err("not utf-8");
    assert_eq!(e.step, Step::Parse);
    let e = parse_document(b"{not json", MANIFEST_SCHEMA).expect_err("not json");
    assert_eq!(e.step, Step::Parse);
    let e = parse_document(b"[1,2]", MANIFEST_SCHEMA).expect_err("not an object");
    assert_eq!(e.step, Step::Parse);
    // A roster can never be replayed as a manifest: the domain tag differs.
    let e = parse_document(fixture!("roster_v1_k1.json").as_bytes(), MANIFEST_SCHEMA)
        .expect_err("wrong domain");
    assert!(
        e.reason.contains("schema must be caw-update-manifest/v1"),
        "{e}"
    );
    assert!(parse_document(fixture!("roster_v1_k1.json").as_bytes(), ROSTER_SCHEMA).is_ok());
}

// ---------------------------------------------------------------------------
// §7 — quorum and approver records
// ---------------------------------------------------------------------------

#[test]
fn quorum_table_is_fixed_logic() {
    let table: Vec<usize> = (0..=8).map(required_approver_signatures).collect();
    assert_eq!(table, vec![1, 1, 1, 1, 1, 2, 2, 2, 2]);
}

#[test]
fn quorum_follows_the_verified_roster_size() {
    let k = key("release");
    let held = held("roster_v1_k1.json");
    // One signature: enough for a 2-approver roster…
    let d = verify(
        "manifest_0.1.13_one_sig.json",
        "roster_v1_k1.json",
        &k,
        Some(&held),
        INSTALLED,
    )
    .expect("quorum 1");
    assert_eq!(d.manifest.required_approvers, 1);
    // …and for the SAME manifest checked against a legitimately replaced
    // 5-approver roster it is one short.
    let r = verify(
        "manifest_0.1.13_one_sig.json",
        "roster_v2_five.json",
        &k,
        Some(&held),
        INSTALLED,
    );
    refused(r, Step::Quorum, "1 valid approver signature(s), 2 required");
    // Two signatures meet it; extras beyond the requirement are fine.
    let d = verify(
        "manifest_0.1.13_two_sigs.json",
        "roster_v2_five.json",
        &k,
        Some(&held),
        INSTALLED,
    )
    .expect("quorum 2");
    assert_eq!(d.action, Action::Apply);
    assert_eq!(d.manifest.valid_approvers, vec!["alice", "bob"]);
    assert_eq!(
        d.manifest.roster.seq, 2,
        "the replacement roster is what the manifest is trusted against"
    );
}

#[test]
fn an_invalid_approver_record_is_a_refusal_not_a_skip() {
    let k = key("release");
    let held = held("roster_v1_k1.json");
    // alice alone would satisfy quorum — the bad record still refuses.
    let r = verify(
        "manifest_0.1.13_outsider.json",
        "roster_v1_k1.json",
        &k,
        Some(&held),
        INSTALLED,
    );
    refused(r, Step::Approver, "'mallory' is not in the roster");
    let r = verify(
        "manifest_0.1.13_forged_record.json",
        "roster_v1_k1.json",
        &k,
        Some(&held),
        INSTALLED,
    );
    refused(r, Step::Approver, "'bob' signature INVALID");
    let r = verify(
        "manifest_0.1.13_wrong_approver_key.json",
        "roster_v1_k1.json",
        &k,
        Some(&held),
        INSTALLED,
    );
    refused(r, Step::Approver, "'bob' signed with");
}

// ---------------------------------------------------------------------------
// UPD-RT U5 — a small-order key is not a key
// ---------------------------------------------------------------------------

/// The red team's vector (Appendix A): the identity point, and `(R =
/// basepoint, S = 1)` — the signature that verifies under it for ANY message.
const IDENTITY_KEY: &str = "0100000000000000000000000000000000000000000000000000000000000000";
const UNIVERSAL_SIG: &str = "58666666666666666666666666666666666666666666666666666666666666660100000000000000000000000000000000000000000000000000000000000000";
/// The eight torsion points (canonical encodings; derived as `[L]P` against
/// ed25519-dalek 2.2.0, the wrapper's lock) and the `y + p` spellings of two
/// of them, which dalek's decompression accepts without reducing.
const WEAK_KEYS: [&str; 12] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
];

fn weak_point(hex_key: &str) -> VerifyingKey {
    VerifyingKey::from_bytes(&hex::decode(hex_key).unwrap().try_into().unwrap()).unwrap()
}

#[test]
fn small_order_keys_are_refused_as_keys_and_the_universal_signature_never_verifies() {
    // The hazard, pinned with the lenient verifier this module no longer
    // calls, so the refusals below stay honest about what they refuse.
    let weak = weak_point(IDENTITY_KEY);
    assert!(weak.is_weak());
    let sig = Signature::from_bytes(&hex::decode(UNIVERSAL_SIG).unwrap().try_into().unwrap());
    assert!(weak
        .verify(b"caw-update-manifest/v1:{anything}", &sig)
        .is_ok());
    assert!(weak.verify(b"a totally different message", &sig).is_ok());
    assert!(weak
        .verify_strict(b"caw-update-manifest/v1:{anything}", &sig)
        .is_err());

    // The wrapper's one signature gate is closed to every weak encoding…
    for k in WEAK_KEYS {
        assert!(key_problem(k).is_some(), "{k} must not be a key");
        assert!(
            !verify_signature(k, b"caw-update-manifest/v1:{anything}", UNIVERSAL_SIG),
            "{k}: universal signature verified"
        );
    }
    // …and open to a real one (the spec §3 vector is an openssl signature:
    // strict verification does not refuse honest signatures).
    assert!(key_problem(&key("release")).is_none());
    assert!(verify_signature(
        "baf56e2890eaf440132e3e087cefdc71c89799ec1aae1608d920688a0a7f0418",
        b"caw-update-manifest/v1:{\"categories\":[\"rules\"],\"files\":[{\"category\":\"rules\",\"path\":\"rules/us-az/rules.json\",\"sha256\":\"9d80fd5b8b1e66e0eb1a8f15644749bbdcb6304691b9d3de20aa4010cdac2bc1\",\"size\":7}],\"issued_at\":1764900000000,\"schema\":\"caw-update-manifest/v1\",\"security\":false,\"version\":\"0.1.10\"}",
        "4f79e41da19d1e84136a355bbd607eaf8b4941b9d2325ed8ce336844fac0ae6b0bf20bbf6e9b08a2ebe36cac1fa55425336261c8ecb0b8ba2aa5f7dc0ec69408"
    ));
    // The shape rule keeps its own words.
    assert_eq!(key_problem("zz"), Some("must be 64 lowercase hex"));
}

/// Structural refusal, before any signature is looked at, wherever a
/// document names a key *as a key*: a roster approver, a rotation target,
/// a release-signature key.
#[test]
fn a_weak_key_is_refused_structurally_wherever_a_document_names_one() {
    // Roster approver key.
    let mut roster = doc("roster_v1_k1.json");
    roster["approvers"][1]["key"] = json!(IDENTITY_KEY);
    let e = validate_roster(&roster).expect_err("weak approver key");
    assert_eq!(e.step, Step::Structure, "{e}");
    assert!(
        e.reason
            .contains("roster.approvers[1].key is not a usable ed25519 public key"),
        "{e}"
    );
    // Rotation target: structure refuses it ahead of the rotation step.
    let mut manifest = doc("manifest_0.1.11_rotation.json");
    manifest["key_rotation"]["new_release_key"] = json!(IDENTITY_KEY);
    let r = verify_manifest(
        &manifest,
        &doc("roster_v1_k2.json"),
        &key("release"),
        None,
        None,
        Some(&anchor()),
        INSTALLED,
        KNOWN,
    );
    refused(
        r,
        Step::Structure,
        "manifest.key_rotation.new_release_key is not a usable ed25519 public key",
    );
    // Release-signature key, in a roster envelope and in a manifest envelope.
    let mut roster = doc("roster_v1_k1.json");
    roster["signatures"]["release"]["key"] = json!(IDENTITY_KEY);
    let e = validate_roster(&roster).expect_err("weak release key");
    assert!(
        e.reason
            .contains("roster.signatures.release.key is not a usable ed25519 public key"),
        "{e}"
    );
    let mut manifest = doc("manifest_0.1.10.json");
    manifest["signatures"]["release"]["key"] = json!(IDENTITY_KEY);
    let e = validate_manifest(&manifest).expect_err("weak release key");
    assert!(
        e.reason
            .contains("manifest.signatures.release.key is not a usable ed25519 public key"),
        "{e}"
    );
}

/// The attack the finding describes, with issuer-signed documents: a roster
/// listing the identity point as an approver, and a manifest whose "trent"
/// record is the universal forgery. The forgery is real — it verifies under
/// the key it names — and it is refused because the KEY is refused: with a
/// weak entry a quorum-1 roster collapses to the release key alone.
#[test]
fn a_weak_roster_entry_cannot_forge_an_approver_signature() {
    let roster = doc("roster_v1_weak.json");
    let manifest = doc("manifest_0.1.13_weak_approver_sig.json");
    // Honest about the hazard: dalek's lenient path accepts the record.
    let payload = signed_string(&manifest).unwrap();
    let trent = manifest["signatures"]["approvers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["key_id"] == "trent")
        .expect("trent's record");
    let forged = Signature::from_bytes(
        &hex::decode(trent["signature"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert!(weak_point(IDENTITY_KEY)
        .verify(payload.as_bytes(), &forged)
        .is_ok());

    // Refused at structure — the roster's weak key, before any signature.
    let r = verify_manifest(
        &manifest,
        &roster,
        &key("release"),
        None,
        None,
        Some(&anchor()),
        INSTALLED,
        KNOWN,
    );
    refused(
        r,
        Step::Structure,
        "roster.approvers[1].key is not a usable ed25519 public key",
    );
    // Against the honest roster the same record is an outsider.
    let r = verify(
        "manifest_0.1.13_weak_approver_sig.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        INSTALLED,
    );
    refused(r, Step::Approver, "'trent' is not in the roster");
    // A rotation naming the identity point never adopts it: after adoption
    // every later "release signature" would be public property.
    let r = verify(
        "manifest_0.1.13_rotation_weak.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        INSTALLED,
    );
    refused(
        r,
        Step::Structure,
        "new_release_key is not a usable ed25519 public key",
    );
}

// ---------------------------------------------------------------------------
// §8 — key rotation and the chain
// ---------------------------------------------------------------------------

#[test]
fn rotation_chain_in_order() {
    let (k1, k2) = (key("release"), key("release2"));
    let installed = at(Version::new(0, 1, 10));

    // R1 (K1→K2) verified under K1 with the K1-signed roster: a normal
    // update that additionally adopts the key.
    let current = held("roster_v1_k1.json");
    let d = verify(
        "manifest_0.1.11_rotation.json",
        "roster_v1_k1.json",
        &k1,
        Some(&current),
        installed,
    )
    .expect("R1 under K1");
    assert_eq!(d.action, Action::Apply);
    assert_eq!(d.manifest.new_release_key.as_deref(), Some(k2.as_str()));
    assert!(d.manifest.security, "rotation forces the loud notice");
    assert!(d.manifest.files.is_empty(), "rotation-only manifest");
    assert_eq!(d.manifest.roster.signed_by, k1);

    // The issuer re-signs the roster under K2 as the rotation is published
    // (§8.1 step 5): the client must accept it in the same update.
    let d = verify(
        "manifest_0.1.11_rotation.json",
        "roster_v1_k2.json",
        &k1,
        Some(&current),
        installed,
    )
    .expect("R1 with the K2 re-signed roster");
    assert_eq!(d.action, Action::Apply);
    assert_eq!(d.manifest.roster.signed_by, k2);

    // After adoption everything verifies under K2.
    let adopted = held("roster_v1_k2.json");
    let d = verify(
        "manifest_0.1.12_k2.json",
        "roster_v1_k2.json",
        &k2,
        Some(&adopted),
        at(Version::new(0, 1, 11)),
    )
    .expect("post-rotation update under K2");
    assert_eq!(d.action, Action::Apply);
    assert_eq!(d.manifest.version, Version::new(0, 1, 12));

    // A client that missed R1 cannot accept R2 (§8.2): still at K1, the
    // K2-signed manifest is refused — the host must serve rotations in order.
    let r = verify(
        "manifest_0.1.12_k2.json",
        "roster_v1_k2.json",
        &k1,
        Some(&current),
        at(Version::new(0, 1, 11)),
    );
    refused(r, Step::ReleaseSignature, "not the held key");

    // Outside a rotation, a roster signed by any other key is refused.
    let r = verify_roster(
        &doc("roster_v1_k2.json"),
        &k1,
        None,
        None,
        None,
        Some(&current),
        Some(&anchor()),
    );
    refused(
        Err(r.expect_err("K2 roster under K1 without a rotation")),
        Step::Roster,
        "not the held release key",
    );
}

#[test]
fn rotation_at_the_installed_version_adopts_the_key_only() {
    let k = key("release");
    let d = verify(
        "manifest_0.1.11_rotation.json",
        "roster_v1_k1.json",
        &k,
        Some(&held("roster_v1_k1.json")),
        at(Version::new(0, 1, 11)),
    )
    .expect("verified");
    assert_eq!(d.action, Action::AdoptKey);
}

#[test]
fn an_old_rotation_is_a_downgrade_and_adopts_nothing() {
    let k = key("release");
    let r = verify(
        "manifest_0.1.11_rotation.json",
        "roster_v1_k1.json",
        &k,
        Some(&held("roster_v1_k1.json")),
        at(Version::new(0, 1, 12)),
    );
    refused(r, Step::Version, "downgrade refused");
}

// ---------------------------------------------------------------------------
// §8.2 / §8.3 — roster replacement policy
// ---------------------------------------------------------------------------

#[test]
fn roster_replacement_needs_current_approver_co_signatures_at_current_quorum() {
    let k = key("release");
    let held = held("roster_v1_k1.json");
    // Legitimate: seq 1 → 2, co-signed by alice (a CURRENT member; v1's
    // quorum is 1).
    let r = verify_roster(
        &doc("roster_v2_five.json"),
        &k,
        None,
        None,
        None,
        Some(&held),
        None,
    )
    .expect("legitimate replacement");
    assert_eq!(r.seq, 2);
    assert_eq!(
        r.required_signatures(),
        2,
        "quorum follows the NEW roster from now on"
    );

    // The §8.3 finding: release-signed-only replacement.
    let r = verify_roster(
        &doc("roster_v2_five_nocosig.json"),
        &k,
        None,
        None,
        None,
        Some(&held),
        None,
    );
    refused(
        Err(r.expect_err("release-only replacement")),
        Step::Roster,
        "lacks approver co-signatures",
    );

    // A new approver cannot co-sign the roster that adds them.
    let r = verify_roster(
        &doc("roster_v2_five_newcomer.json"),
        &k,
        None,
        None,
        None,
        Some(&held),
        None,
    );
    refused(
        Err(r.expect_err("newcomer co-signature")),
        Step::Roster,
        "'carol' is not in the roster",
    );

    // Same manifest, legitimately replaced roster: accepted through the
    // manifest path too.
    let d = verify(
        "manifest_0.1.13_two_sigs.json",
        "roster_v2_five.json",
        &k,
        Some(&held),
        INSTALLED,
    )
    .expect("replacement roster rides a manifest");
    assert_eq!(d.action, Action::Apply);
    assert_eq!(d.manifest.roster.seq, 2);
}

#[test]
fn roster_rollback_and_same_seq_swap_are_refused() {
    let k = key("release");
    let v1 = held("roster_v1_k1.json");
    let v2 = held("roster_v2_five.json");

    // Lower seq than held.
    let r = verify_roster(
        &doc("roster_v1_k1.json"),
        &k,
        None,
        None,
        None,
        Some(&v2),
        None,
    );
    refused(
        Err(r.expect_err("rollback")),
        Step::Roster,
        "lower than the held roster's seq 2",
    );

    // Same seq, different approvers (release-only swap under the same label).
    let r = verify_roster(
        &doc("roster_v1_swapped.json"),
        &k,
        None,
        None,
        None,
        Some(&v1),
        None,
    );
    refused(
        Err(r.expect_err("same-seq swap")),
        Step::Roster,
        "keeps seq 1 but changes the approver set",
    );

    // Same seq, same approvers: only allowed as the new-key re-sign during a
    // rotation (verify_roster alone, without the rotation, refuses the K2
    // signature — covered in rotation_chain_in_order).
    let r = verify_roster(
        &doc("roster_v1_k2.json"),
        &k,
        Some(&key("release2")),
        None,
        None,
        Some(&v1),
        None,
    )
    .expect("re-sign");
    assert_eq!(r.seq, 1);
    assert_eq!(r.approvers, v1.approvers);
}

#[test]
fn roster_release_key_rules() {
    let k = key("release");
    let r = verify_roster(
        &doc("roster_v1_release_as_approver.json"),
        &k,
        None,
        None,
        None,
        None,
        Some(&anchor()),
    );
    refused(
        Err(r.expect_err("release key as approver")),
        Step::Roster,
        "lists a release key as an approver",
    );
    let r = verify_roster(
        &doc("roster_v1_mallory.json"),
        &k,
        None,
        None,
        None,
        None,
        Some(&anchor()),
    );
    refused(
        Err(r.expect_err("signed by an outsider")),
        Step::Roster,
        "not the held release key",
    );
}

// ---------------------------------------------------------------------------
// The pinned anchor (UPD-RT U1) — what a client that holds nothing may trust
// ---------------------------------------------------------------------------

/// With nothing held, the release key alone establishes nothing: the
/// baseline must be the roster the build pins, by `seq` AND core digest.
/// The `roster_v1_swapped` fixture is the attack — signed by the genuine
/// release key (as a stolen key would be), listing an attacker approver in
/// place of bob, at the anchor's own `seq`. Before the pin, it was adopted
/// as the baseline; `manifest_0.1.13_outsider` is then a complete
/// two-signature package under it (release + alice, both genuine).
#[test]
fn first_roster_is_the_pinned_anchor_only() {
    let k = key("release");
    let anchor = anchor();

    // The anchor itself: the baseline.
    let r = verify_roster(
        &doc("roster_v1_k1.json"),
        &k,
        None,
        None,
        None,
        None,
        Some(&anchor),
    )
    .expect("the pinned roster baselines");
    assert_eq!(r.seq, 1);
    assert_eq!(r.required_signatures(), 1);

    // The attack: same seq, release-signed, different approvers.
    let r = verify_roster(
        &doc("roster_v1_swapped.json"),
        &k,
        None,
        None,
        None,
        None,
        Some(&anchor),
    );
    refused(
        Err(r.expect_err("release-key-only attacker roster")),
        Step::Roster,
        "is not the one pinned in this build",
    );
    // …and it is otherwise a perfectly valid roster: with ITS digest pinned,
    // nothing else refuses it. The pin is the whole defence, which is why
    // the release gate must refuse a build with the wrong pin (U7).
    verify_roster(
        &doc("roster_v1_swapped.json"),
        &k,
        None,
        None,
        None,
        None,
        Some(&anchor_for("roster_v1_swapped.json")),
    )
    .expect("valid under its own digest — only the pin refuses it");

    // Any other seq is not the anchor, however legitimate: a co-signed
    // replacement cannot be a client's FIRST roster (it must chain from one).
    for name in [
        "roster_v2_five.json",
        "roster_v2_five_nocosig.json",
        "roster_v1_poison.json",
    ] {
        let r = verify_roster(&doc(name), &k, None, None, None, None, Some(&anchor));
        refused(
            Err(r.expect_err(name)),
            Step::Roster,
            "but this build pins seq 1",
        );
    }

    // The pin must be exact on the digest too: same seq, same approvers,
    // a different `issued_at` is a different document.
    let mut reissued = doc("roster_v1_k1.json");
    reissued["issued_at"] = json!(1764900000001_u64);
    let reissued = {
        // Re-sign the edited core with the release key is impossible here
        // (no private keys); a stale signature would be refused earlier, so
        // build the digest check the other way: a pin of the reissued core
        // must not accept the genuine roster.
        let stale = reissued.clone();
        let digest = core_digest(&signed_string(&stale).unwrap());
        assert_ne!(digest, anchor.core_digest, "issued_at is covered");
        RosterAnchor::new(&digest, 1).unwrap()
    };
    let r = verify_roster(
        &doc("roster_v1_k1.json"),
        &k,
        None,
        None,
        None,
        None,
        Some(&reissued),
    );
    refused(
        Err(r.expect_err("digest mismatch")),
        Step::Roster,
        "is not the one pinned in this build",
    );

    // No anchor pinned: no baseline at all — never "the release key decides".
    let r = verify_roster(&doc("roster_v1_k1.json"), &k, None, None, None, None, None);
    refused(
        Err(r.expect_err("unpinned build")),
        Step::Roster,
        "no roster anchor is pinned in this build",
    );

    // A build that moved its anchor to a co-signed successor accepts that
    // one at first contact — the re-pin rule (release checklist), not a
    // chain walk.
    let v2 = anchor_for("roster_v2_five.json");
    assert_eq!(v2.seq, 2);
    let r = verify_roster(
        &doc("roster_v2_five.json"),
        &k,
        None,
        None,
        None,
        None,
        Some(&v2),
    )
    .expect("re-pinned build baselines on its own anchor");
    assert_eq!(r.seq, 2);

    // Mid-rotation at first contact: the issuer's K2 re-sign of the anchor
    // (same core) is the anchor.
    let r = verify_roster(
        &doc("roster_v1_k2.json"),
        &k,
        Some(&key("release2")),
        None,
        None,
        None,
        Some(&anchor),
    )
    .expect("re-sign of the anchor under the rotation's new key");
    assert_eq!(r.core_digest, anchor.core_digest);

    // An invalid co-signature record on the anchored roster is still a
    // refusal, not a skip.
    let mut bad = doc("roster_v1_k1.json");
    bad["signatures"]["approvers"] =
        json!([{"key_id": "bob", "key": key("bob"), "signature": "00".repeat(64)}]);
    let r = verify_roster(&bad, &k, None, None, None, None, Some(&anchor));
    refused(
        Err(r.expect_err("bad co-sig")),
        Step::Roster,
        "'bob' signature INVALID",
    );
}

/// Through the manifest path: the complete attacker package — release key
/// plus an approver the attacker controls — is refused at the roster step,
/// and the control shows it verifies under the attacker's own digest.
#[test]
fn attacker_package_is_refused_by_the_anchor_not_by_its_signatures() {
    let k = key("release");
    let attacker = anchor_for("roster_v1_swapped.json");
    // Control: with the attacker's roster pinned, both signatures count and
    // the package applies — this is exactly what a fresh client did before
    // the anchor existed.
    let d = verify_manifest(
        &doc("manifest_0.1.13_outsider.json"),
        &doc("roster_v1_swapped.json"),
        &k,
        None,
        None,
        Some(&attacker),
        INSTALLED,
        KNOWN,
    )
    .expect("the package is complete: release + alice, both genuine");
    assert_eq!(d.action, Action::Apply);
    assert_eq!(d.manifest.valid_approvers, vec!["alice", "mallory"]);

    // With the real anchor pinned: refused, nothing trusted.
    let r = verify_manifest(
        &doc("manifest_0.1.13_outsider.json"),
        &doc("roster_v1_swapped.json"),
        &k,
        None,
        None,
        Some(&anchor()),
        INSTALLED,
        KNOWN,
    );
    refused(
        Err(r.expect_err("attacker package")),
        Step::Roster,
        "is not the one pinned in this build",
    );
}

#[test]
fn anchor_shape_is_checked() {
    assert_eq!(
        RosterAnchor::new(
            "6108dbfbffa0d3e89a7005ce8f69cc8908dd3abb9d5ab0f87e154400ef19b4c3",
            1
        )
        .map(|a| a.core_digest),
        Some("6108dbfbffa0d3e89a7005ce8f69cc8908dd3abb9d5ab0f87e154400ef19b4c3".to_string())
    );
    // Trimmed, not repaired.
    assert!(RosterAnchor::new(
        "  6108dbfbffa0d3e89a7005ce8f69cc8908dd3abb9d5ab0f87e154400ef19b4c3 ",
        1
    )
    .is_some());
    assert!(RosterAnchor::new("", 1).is_none(), "unconfigured");
    assert!(
        RosterAnchor::new(&"AB".repeat(32), 1).is_none(),
        "pins are lowercase hex"
    );
    assert!(RosterAnchor::new(&"ab".repeat(31), 1).is_none(), "63 hex");
    assert!(
        RosterAnchor::new(&"ab".repeat(32), 0).is_none(),
        "seq starts at 1"
    );
}

// ---------------------------------------------------------------------------
// Scalars
// ---------------------------------------------------------------------------

#[test]
fn version_parse_is_strict_and_orders_as_a_triple() {
    assert_eq!(Version::parse("0.1.10"), Some(Version::new(0, 1, 10)));
    assert_eq!(Version::parse("0.0.0"), Some(Version::new(0, 0, 0)));
    for bad in [
        "1.0",
        "01.0.0",
        "1.0.0-rc1",
        "1.0.0.0",
        "1.0.",
        "",
        "v1.0.0",
        "1.0.0 ",
    ] {
        assert!(Version::parse(bad).is_none(), "{bad:?} must not parse");
    }
    let mut v = [
        Version::new(1, 0, 0),
        Version::new(0, 2, 0),
        Version::new(0, 1, 10),
        Version::new(0, 1, 9),
    ];
    v.sort();
    assert_eq!(
        v.iter().map(ToString::to_string).collect::<Vec<_>>(),
        vec!["0.1.9", "0.1.10", "0.2.0", "1.0.0"]
    );
    assert_eq!(Version::new(0, 1, 10).to_string(), "0.1.10");
    assert_eq!("0.1.10".parse::<Version>().unwrap(), Version::new(0, 1, 10));
}

#[test]
fn path_rules() {
    assert!(path_problems("rules/us-az/rules.json").is_empty());
    assert!(path_problems("data/notes.txt").is_empty());
    let bad: [(&str, &str); 12] = [
        ("", "non-empty"),
        ("/abs/x.txt", "relative"),
        ("dir/", "relative"),
        ("a//b", "relative"),
        ("a\\b", "backslash"),
        ("plain", "first segment is the category"),
        (".hidden/x", "no dotfiles"),
        ("a/../b", "segment \"..\""),
        ("a/CON.txt", "reserved Windows device name"),
        ("a/lpt9", "reserved Windows device name"),
        ("a/trailing./x", "ends with '.'"),
        ("a/sp ace", "segment"),
    ];
    for (path, needle) in bad {
        let probs = path_problems(path);
        assert!(
            probs.iter().any(|p| p.contains(needle)),
            "{path:?} should be refused for {needle:?}: {probs:?}"
        );
    }
    let long = format!("a/{}.txt", "x".repeat(600));
    assert!(path_problems(&long)
        .iter()
        .any(|p| p.contains("longer than")));
}

#[test]
fn identifiers_and_hex_are_exact() {
    for good in [
        "a",
        "rules",
        "us-az",
        "k9_x",
        "a0123456789012345678901234567890",
    ] {
        assert!(is_ident(good), "{good}");
    }
    for bad in [
        "",
        "Rules",
        "-x",
        "_x",
        "a b",
        "a/b",
        "é",
        "a01234567890123456789012345678901", // 33 chars: one over the limit
    ] {
        assert!(!is_ident(bad), "{bad}");
    }
    assert!(is_hex64(&"ab".repeat(32)));
    assert!(!is_hex64(&"AB".repeat(32)));
    assert!(!is_hex64(&"ab".repeat(31)));
    assert!(is_hex128(&"0f".repeat(64)));
    assert!(!is_hex128(&"0f".repeat(63)));
}

#[test]
fn refusal_display_names_the_step() {
    let r = Refusal::new(Step::Quorum, "quorum NOT met");
    assert_eq!(r.to_string(), "quorum: quorum NOT met");
    assert_eq!(Step::ReleaseSignature.as_str(), "release-signature");
    assert_eq!(Step::Chain.as_str(), "chain");
}

// ---------------------------------------------------------------------------
// §8.2 — step bundles: the rotation chain's index, and one hop of the walk
// (UPD-RT U3). Indexes are emitted by the issuer's own chain verifier
// (`fixtures/gen_fixtures.py`), never written by hand.
// ---------------------------------------------------------------------------

const R1: &str = "manifest_0.1.11_rotation.json";
const R2: &str = "manifest_0.1.13_rotation_k3.json";

fn k3() -> String {
    key("release3")
}

/// One hop: step bundle `manifest` + `roster` (raw bytes, as fetched) under
/// `current_key` with `held`, no step older than `floor`; the build pins
/// roster v1.
fn hop(
    manifest: &str,
    roster: &str,
    current_key: &str,
    held: Option<&Roster>,
    floor: Version,
) -> Result<Decision, Refusal> {
    verify_chain_hop(
        raw(manifest),
        raw(roster),
        current_key,
        None,
        held,
        Some(&anchor()),
        Baseline::new(floor, None),
        KNOWN,
    )
}

#[test]
fn steps_index_names_each_transition_and_locates_a_client() {
    let (k1, k2) = (key("release"), key("release2"));
    // The anchor roster's core digest: re-signed at each rotation, never
    // replaced, so it is the roster state of every hop in this chain.
    let d = anchor().core_digest;

    let index = parse_steps_index(fixture!("steps_index_two_rotations.json").as_bytes())
        .expect("the issuer's two-rotation index");
    assert_eq!(
        index.steps,
        vec![
            StepEntry {
                n: 1,
                from_release_key: k1.clone(),
                from_roster_digest: d.clone(),
                to_release_key: k2.clone(),
                to_roster_digest: d.clone(),
            },
            StepEntry {
                n: 2,
                from_release_key: k2.clone(),
                from_roster_digest: d.clone(),
                to_release_key: k3(),
                to_roster_digest: d.clone(),
            },
        ]
    );
    // A client's position is (key, roster digest). A fresh install holds
    // nothing and stands on the anchor: that is step 1's from-state.
    assert_eq!(index.position(&k1, &d), Some(0));
    assert_eq!(index.position(&k2, &d), Some(1), "a client that took R1");
    assert_eq!(
        index.position(&k3(), &d),
        None,
        "the newest key has no next step"
    );
    assert!(index.is_final_state(&k3(), &d));
    assert!(!index.is_final_state(&k2, &d));
    // A roster that is not on the chain is no position at all — the host
    // must publish every roster change as a step (§8.2).
    assert_eq!(
        index.position(&k2, &held("roster_v2_five_k2.json").core_digest),
        None
    );
    assert_eq!(index.position(&k1, &"ab".repeat(32)), None);

    // A roster replacement is a step too: the key stays, the digest moves.
    let index =
        parse_steps_index(fixture!("steps_index_rotation_then_replacement.json").as_bytes())
            .expect("the issuer's rotation-then-replacement index");
    let v2 = held("roster_v2_five_k2.json").core_digest;
    assert_eq!(index.steps.len(), 2);
    assert_eq!(index.steps[1].from_release_key, k2);
    assert_eq!(index.steps[1].to_release_key, k2, "the key does not change");
    assert_eq!(index.steps[1].from_roster_digest, d);
    assert_eq!(index.steps[1].to_roster_digest, v2);
    assert!(index.is_final_state(&k2, &v2));

    // Nothing published yet is a valid index: no steps, no positions.
    let empty = parse_steps_index(br#"{"schema":"caw-update-steps/v1","steps":[]}"#).unwrap();
    assert!(empty.steps.is_empty());
    assert_eq!(empty.position(&k1, &d), None);
    assert!(!empty.is_final_state(&k1, &d));
}

#[test]
fn steps_index_refuses_garbage_out_of_order_and_loops() {
    let (k1, k2) = (key("release"), key("release2"));
    let d = anchor().core_digest;
    let good: Value = serde_json::from_str(fixture!("steps_index_two_rotations.json")).unwrap();
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut v = good.clone();
        f(&mut v);
        serde_json::to_vec(&v).unwrap()
    };
    let swapped = edit(&|v| v["steps"].as_array_mut().unwrap().swap(0, 1));
    let renumbered = edit(&|v| {
        v["steps"][0]["n"] = json!(2);
        v["steps"][1]["n"] = json!(3);
    });
    let float_n = edit(&|v| v["steps"][0]["n"] = json!(1.0));
    // Round a loop and back: step 4 leaves the very state step 1 left, so a
    // client that already went round would be found at the first match and
    // walked again — re-adopting keys it had rotated past.
    let looped = edit(&|v| {
        let steps = v["steps"].as_array_mut().unwrap();
        steps.push(
            json!({"n": 3, "from_release_key": k3(), "from_roster_digest": d,
                          "to_release_key": k1, "to_roster_digest": d}),
        );
        steps.push(
            json!({"n": 4, "from_release_key": k1, "from_roster_digest": d,
                          "to_release_key": k3(), "to_roster_digest": d}),
        );
    });
    let noop = edit(&|v| {
        let s = v["steps"].as_array_mut().unwrap();
        let to = s[0]["to_release_key"].clone();
        s[0]["from_release_key"] = to;
    });
    let upper = edit(&|v| {
        v["steps"][0]["to_release_key"] = json!(k2.to_uppercase());
    });
    let not_a_list = edit(&|v| v["steps"] = json!({}));
    let unknown = edit(&|v| v["note"] = json!("x"));
    let missing = edit(&|v| {
        v["steps"].as_array_mut().unwrap()[0]
            .as_object_mut()
            .unwrap()
            .remove("to_roster_digest");
    });
    let cases: Vec<(&str, Step, &str, Vec<u8>)> = vec![
        (
            "not JSON",
            Step::Parse,
            "invalid JSON",
            b"<html>404 Not Found</html>".to_vec(),
        ),
        (
            "a signed manifest served at the index URL",
            Step::Parse,
            "schema must be caw-update-steps/v1, found caw-update-manifest/v1",
            raw(R1).to_vec(),
        ),
        (
            "steps out of order",
            Step::Structure,
            "steps index.steps[1] starts from a state the previous step does not end at (chain broken between steps 1 and 2)",
            swapped,
        ),
        (
            "step numbers not starting at 1",
            Step::Structure,
            "steps index.steps[0].n must be the step number 1",
            renumbered,
        ),
        (
            "float step number",
            Step::Structure,
            "steps index.steps[0].n must be the step number 1",
            float_n,
        ),
        (
            "a chain that revisits a state",
            Step::Structure,
            "steps index.steps[3] starts from a state an earlier step already left",
            looped,
        ),
        (
            "an entry that changes nothing",
            Step::Structure,
            "changes neither the release key nor the roster",
            noop,
        ),
        (
            "uppercase hex key",
            Step::Structure,
            "to_release_key must be 64 lowercase hex",
            upper,
        ),
        ("steps not a list", Step::Structure, "steps must be a list", not_a_list),
        ("unknown member", Step::Structure, "unknown key(s)", unknown),
        ("an entry missing a member", Step::Structure, "missing key(s)", missing),
    ];
    for (label, step, needle, bytes) in cases {
        let refusal = parse_steps_index(&bytes).expect_err(label);
        assert_eq!(refusal.step, step, "{label}: {refusal}");
        assert!(
            refusal.reason.contains(needle),
            "{label}: reason should mention {needle:?}: {refusal}"
        );
    }
    // Refused as a document, like every other malformed publication — and
    // nothing about the refusal depends on what the client holds.
    assert_eq!(
        parse_steps_index(&k1.clone().into_bytes())
            .unwrap_err()
            .step,
        Step::Parse
    );
}

/// The walk verifies each hop under the key and roster the client holds at
/// that step. Step 1 starts from the anchor (nothing held); its roster is
/// the anchor re-signed under the NEW key — the mid-rotation roster of
/// MANIFEST.md §8.1 step 5 — accepted in exactly the step that adopts it.
#[test]
fn chain_hops_verify_under_the_key_and_roster_held_at_that_step() {
    let (k1, k2) = (key("release"), key("release2"));
    let floor = Version::new(0, 1, 10);

    // Step 1 from the anchor.
    let first = hop(R1, "roster_v1_k2.json", &k1, None, floor).expect("R1 under K1");
    assert_eq!(first.action, Action::Apply);
    assert_eq!(first.manifest.version, Version::new(0, 1, 11));
    assert_eq!(first.manifest.new_release_key.as_deref(), Some(k2.as_str()));
    assert_eq!(
        first.manifest.roster.signed_by, k2,
        "re-signed under the new key"
    );
    assert_eq!(first.manifest.roster.seq, 1);
    assert_eq!(
        first.manifest.roster.core_digest,
        anchor().core_digest,
        "same core: only the release signature changed"
    );

    // Step 2 under K2, with the roster step 1 established, floor raised.
    let taken = first.manifest.roster.clone();
    let second = hop(
        R2,
        "roster_v1_k3.json",
        &k2,
        Some(&taken),
        first.manifest.version,
    )
    .expect("R2 under K2");
    assert_eq!(
        second.manifest.new_release_key.as_deref(),
        Some(k3().as_str())
    );
    assert_eq!(second.manifest.roster.signed_by, k3());
    assert_eq!(second.manifest.version, Version::new(0, 1, 13));

    // The same step for a client that holds the roster already (it took R1
    // on the ordinary path, or the walk was interrupted after step 1).
    let current = held("roster_v1_k2.json");
    assert!(hop(R2, "roster_v1_k3.json", &k2, Some(&current), floor).is_ok());

    // Out of order is refused by the signature, never by the index: R2
    // offered to a client still at K1.
    let r = hop(R2, "roster_v1_k3.json", &k1, None, floor);
    refused(r, Step::ReleaseSignature, "not the held key");
    let r = hop(
        R2,
        "roster_v1_k3.json",
        &k1,
        Some(&held("roster_v1_k1.json")),
        floor,
    );
    refused(r, Step::ReleaseSignature, "not the held key");
    // R1 re-offered under K2 is refused before its signature is even looked
    // at: its rotation target is the key the client already holds.
    let r = hop(
        R1,
        "roster_v1_k2.json",
        &k2,
        Some(&current),
        Version::new(0, 1, 11),
    );
    refused(r, Step::Rotation, "no-op rotation");

    // Quorum counts as a hop too: R2 with its approver signature stripped
    // (release signature intact) is refused — a stolen key cannot rotate
    // through the chain any more than it can on the ordinary path.
    let mut stripped: Value = serde_json::from_slice(raw(R2)).unwrap();
    stripped["signatures"]["approvers"] = json!([]);
    let r = verify_chain_hop(
        &serde_json::to_vec(&stripped).unwrap(),
        raw("roster_v1_k3.json"),
        &k2,
        None,
        Some(&current),
        Some(&anchor()),
        Baseline::new(Version::new(0, 1, 11), None),
        KNOWN,
    );
    refused(
        r,
        Step::Quorum,
        "quorum NOT met: 0 valid approver signature(s), 1 required",
    );
}

/// A rotation hop must leave the client with a roster its NEW key verifies.
/// The ordinary path accepts the retiring key's roster alongside a rotation
/// (it is the key the client holds); a step bundle may not carry one: the
/// client leaves the hop holding that roster and the new key, and every
/// later document would be refused — stranded, by the issuer's own bundle.
#[test]
fn a_rotation_hop_must_leave_a_roster_its_new_key_verifies() {
    let (k1, k2) = (key("release"), key("release2"));
    let floor = Version::new(0, 1, 10);

    // Positive control: the ordinary path takes the K1-signed roster with R1.
    assert!(verify(
        R1,
        "roster_v1_k1.json",
        &k1,
        Some(&held("roster_v1_k1.json")),
        at(floor)
    )
    .is_ok());

    // As a hop: refused, nothing adopted.
    let r = hop(R1, "roster_v1_k1.json", &k1, None, floor);
    refused(r, Step::Chain, "but its roster is signed by");
    let r = hop(
        R1,
        "roster_v1_k1.json",
        &k1,
        Some(&held("roster_v1_k1.json")),
        floor,
    );
    refused(
        r,
        Step::Chain,
        &format!("rotation 0.1.11 names key {k2}, but its roster is signed by {k1}"),
    );
    let r = hop(
        R2,
        "roster_v1_k2.json",
        &k2,
        Some(&held("roster_v1_k2.json")),
        Version::new(0, 1, 11),
    );
    refused(r, Step::Chain, "but its roster is signed by");

    // Signed by neither the held key nor the new one: the roster step.
    let r = hop(R1, "roster_v1_k3.json", &k1, None, floor);
    refused(r, Step::Roster, "not the held release key");
}

/// A hop must be a trust transition and must not go backwards.
#[test]
fn a_hop_must_advance_trust_and_never_go_backwards() {
    let k1 = key("release");
    let current = held("roster_v1_k1.json");

    // A plain content update with the roster already held: not a step,
    // however valid — the index would be lying about it.
    let r = hop(
        "manifest_0.1.10.json",
        "roster_v1_k1.json",
        &k1,
        Some(&current),
        INSTALLED.installed,
    );
    refused(
        r,
        Step::Chain,
        "changes neither the release key nor the roster",
    );

    // Older than an earlier step: a downgrade along the chain.
    let r = hop(
        R1,
        "roster_v1_k2.json",
        &k1,
        Some(&current),
        Version::new(0, 1, 12),
    );
    refused(r, Step::Version, "downgrade refused");

    // The first step cannot replace the roster: a client holding nothing
    // may baseline only on the anchor, whatever co-signatures it carries.
    let r = hop(
        "manifest_0.1.13_two_sigs.json",
        "roster_v2_five.json",
        &k1,
        None,
        INSTALLED.installed,
    );
    refused(
        r,
        Step::Roster,
        "first roster has seq 2, but this build pins seq 1",
    );
}

/// A roster replacement is a hop too: it rides a manifest signed to the
/// NEW roster's quorum, needs co-signatures from the current one, keeps the
/// key, and from then on the quorum is the new roster's.
#[test]
fn a_roster_replacement_is_a_hop_that_keeps_the_key_and_raises_the_quorum() {
    let k2 = key("release2");
    let current = held("roster_v1_k2.json");
    let floor = Version::new(0, 1, 11);

    let step = hop(
        "manifest_0.1.12_k2_v2.json",
        "roster_v2_five_k2.json",
        &k2,
        Some(&current),
        floor,
    )
    .expect("replacement hop under K2");
    assert!(
        step.manifest.new_release_key.is_none(),
        "the key does not change"
    );
    assert_eq!(step.manifest.roster.seq, 2);
    assert_eq!(step.manifest.roster.required_signatures(), 2);
    assert_eq!(
        step.action,
        Action::Apply,
        "its content is the latest → applied"
    );

    // Signed to the OLD quorum: the signatures count against the roster the
    // step establishes, so one is no longer enough.
    let r = hop(
        "manifest_0.1.12_k2.json",
        "roster_v2_five_k2.json",
        &k2,
        Some(&current),
        floor,
    );
    refused(
        r,
        Step::Quorum,
        "quorum NOT met: 1 valid approver signature(s), 2 required",
    );

    // The same manifest with the roster unchanged is not a step at all.
    let r = hop(
        "manifest_0.1.12_k2.json",
        "roster_v1_k2.json",
        &k2,
        Some(&current),
        floor,
    );
    refused(
        r,
        Step::Chain,
        "changes neither the release key nor the roster",
    );

    // A replacement the current approvers did not co-sign: refused at the
    // roster step, as everywhere else — the release key alone cannot
    // choose the approvers through the chain either.
    let r = hop(
        "manifest_0.1.13_two_sigs.json",
        "roster_v2_five_nocosig.json",
        &key("release"),
        Some(&held("roster_v1_k1.json")),
        floor,
    );
    refused(
        r,
        Step::Roster,
        "lacks approver co-signatures from the current roster",
    );
}

// ---------------------------------------------------------------------------
// v2 — hybrid Ed25519 + ML-DSA-65
// ---------------------------------------------------------------------------

#[test]
fn valid_v2_hybrid_update_applies() {
    let d = verify(
        "manifest_0.2.0_v2.json",
        "roster_v2hyb_k1.json",
        &key("release"),
        Some(&held("roster_v2hyb_k1.json")),
        INSTALLED,
    )
    .expect("valid v2 hybrid update");
    assert_eq!(d.action, Action::Apply);
    assert_eq!(d.manifest.version, Version::new(0, 2, 0));
    assert_eq!(d.manifest.valid_approvers, vec!["alice"]);
    assert_eq!(d.manifest.required_approvers, 1);
    for a in &d.manifest.roster.approvers {
        assert!(
            a.pqc_key.is_some(),
            "every v2 approver carries an ML-DSA key"
        );
    }
    assert_eq!(d.manifest.roster.signed_by, key("release"));
}

#[test]
fn v2_release_requires_both_signatures() {
    let r = verify(
        "manifest_0.2.0_v2_badpqcsig.json",
        "roster_v2hyb_k1.json",
        &key("release"),
        Some(&held("roster_v2hyb_k1.json")),
        INSTALLED,
    );
    refused(r, Step::ReleaseSignature, "ML-DSA signature INVALID");
}

#[test]
fn v2_half_signed_release_is_refused() {
    let r = verify(
        "manifest_0.2.0_v2_edsig_only.json",
        "roster_v2hyb_k1.json",
        &key("release"),
        Some(&held("roster_v2hyb_k1.json")),
        INSTALLED,
    );
    refused(r, Step::Structure, "pqc_key");
}

#[test]
fn v2_tampered_core_is_refused() {
    let r = verify(
        "manifest_0.2.0_v2_tampered.json",
        "roster_v2hyb_k1.json",
        &key("release"),
        Some(&held("roster_v2hyb_k1.json")),
        INSTALLED,
    );
    refused(r, Step::ReleaseSignature, "INVALID");
}

#[test]
fn v2_approver_bad_mldsa_signature_refuses() {
    let r = verify(
        "manifest_0.2.0_v2_approver_badpqcsig.json",
        "roster_v2hyb_k1.json",
        &key("release"),
        Some(&held("roster_v2hyb_k1.json")),
        INSTALLED,
    );
    refused(r, Step::Approver, "ML-DSA signature INVALID");
}

#[test]
fn v2_manifest_with_v1_roster_is_refused() {
    let r = verify(
        "manifest_0.2.0_v2.json",
        "roster_v1_k1.json",
        &key("release"),
        None,
        INSTALLED,
    );
    refused(r, Step::Structure, "generation");
}

#[test]
fn v1_manifest_with_v2_roster_is_refused() {
    let r = verify(
        "manifest_0.1.10.json",
        "roster_v2hyb_k1.json",
        &key("release"),
        None,
        INSTALLED,
    );
    refused(r, Step::Structure, "generation");
}

/// The migration rule: a v2 roster replacement may chain from a held v1
/// roster. Its ed25519 half binds to that held roster as any replacement
/// does; the ML-DSA half verifies self-consistently, because a v1 roster
/// lists no pqc_key for the new approvers to bind against.
#[test]
fn v2_roster_replacement_from_a_v1_held_roster_is_accepted() {
    let v1 = held("roster_v1_k1.json");
    let r = verify_roster(
        &doc("roster_v2hyb_replacement.json"),
        &key("release"),
        None,
        Some(&hybrid_pqc_key()),
        None,
        Some(&v1),
        None,
    )
    .expect("v2 replacement chained from a held v1 roster");
    assert_eq!(r.seq, 2);
    assert_eq!(r.approvers.len(), 3);
    for a in &r.approvers {
        assert!(a.pqc_key.is_some());
    }
}

#[test]
fn v2_rotation_names_both_key_halves_and_verifies() {
    let d = verify(
        "manifest_0.2.1_v2_rotation.json",
        "roster_v2hyb_k1.json",
        &key("release"),
        Some(&held("roster_v2hyb_k1.json")),
        INSTALLED,
    )
    .expect("v2 rotation verified");
    assert_eq!(d.manifest.new_release_key, Some(key("release2")));
    assert_eq!(
        d.manifest.new_release_pqc_key.as_deref(),
        Some(rot_next_named_by_rotation().as_str()),
        "a v2 rotation names the next generation's release ML-DSA key (§12.4)"
    );
}

/// `new_release_pqc_key` as the rotation fixture names it in its signed
/// core (a different key from the envelope of any roster the K1 generation
/// signed).
fn rot_next_named_by_rotation() -> String {
    doc("manifest_0.2.1_v2_rotation.json")["key_rotation"]["new_release_pqc_key"]
        .as_str()
        .unwrap()
        .to_string()
}

/// §12.5/§12.6: the release ML-DSA half is anchored, not self-asserted. The
/// envelope's `pqc_key` is unsigned (`document_core` strips `signatures`),
/// so an attacker who can forge the Ed25519 half could otherwise supply a
/// self-chosen ML-DSA key pair and satisfy the "hybrid" check alone.
#[test]
fn v2_release_mldsa_key_is_anchored_to_the_pinned_key() {
    let k = key("release");
    // Attack shape: a well-formed envelope key this build does not pin.
    let r = verify_manifest(
        &doc("manifest_0.2.0_v2.json"),
        &doc("roster_v2hyb_k1.json"),
        &k,
        Some(&rot_pqc_key()),
        Some(&held("roster_v2hyb_k1.json")),
        None,
        INSTALLED,
        KNOWN,
    );
    refused(
        r,
        Step::ReleaseSignature,
        "is not the anchored release ML-DSA key",
    );

    // The same rule on the roster path.
    let r = verify_roster(
        &doc("roster_v2hyb_k1.json"),
        &k,
        None,
        Some(&rot_pqc_key()),
        None,
        Some(&held("roster_v2hyb_k1.json")),
        None,
    );
    refused(
        Err(r.expect_err("unanchored roster")),
        Step::Roster,
        "is not the anchored release ML-DSA key",
    );

    // Control: the pinned key verifies on both paths.
    verify_manifest(
        &doc("manifest_0.2.0_v2.json"),
        &doc("roster_v2hyb_k1.json"),
        &k,
        Some(&hybrid_pqc_key()),
        Some(&held("roster_v2hyb_k1.json")),
        None,
        INSTALLED,
        KNOWN,
    )
    .expect("the anchored manifest ML-DSA half verifies");
    verify_roster(
        &doc("roster_v2hyb_k1.json"),
        &k,
        None,
        Some(&hybrid_pqc_key()),
        None,
        Some(&held("roster_v2hyb_k1.json")),
        None,
    )
    .expect("the anchored roster ML-DSA half verifies");
}

/// A build that pins no release ML-DSA key refuses every v2 document and
/// still verifies v1 — fail closed per generation, never per channel.
#[test]
fn v2_documents_refuse_while_no_release_pqc_key_is_pinned() {
    let k = key("release");
    let r = verify_manifest(
        &doc("manifest_0.2.0_v2.json"),
        &doc("roster_v2hyb_k1.json"),
        &k,
        None,
        Some(&held("roster_v2hyb_k1.json")),
        None,
        INSTALLED,
        KNOWN,
    );
    refused(
        r,
        Step::ReleaseSignature,
        "no release ML-DSA key is pinned in this build",
    );
    // v1 is unaffected by the missing PQ anchor.
    verify_manifest(
        &doc("manifest_0.1.10.json"),
        &doc("roster_v1_k1.json"),
        &k,
        None,
        None,
        Some(&anchor()),
        INSTALLED,
        KNOWN,
    )
    .expect("v1 needs no PQ anchor");
}

/// §8.1 step 5 + §12.6: in the rotation window the roster re-signed under
/// the NEW key may carry the NEW release ML-DSA key in its envelope — the
/// one place the next generation's PQ key is accepted, because the
/// rotation's signed core (release + quorum verified) names it. A window is
/// not a bypass: any other envelope key refuses.
#[test]
fn v2_rotation_window_accepts_only_the_named_pqc_key() {
    let held = held("roster_v2hyb_k1.json");
    let k1 = key("release");
    let k2 = key("release2");

    // Wire-faithful pairing (what the issuer publishes mid-rotation): the
    // K2 re-sign's envelope carries exactly the key the rotation names.
    assert_eq!(
        rot_pqc_key(),
        rot_next_named_by_rotation(),
        "the k2 re-sign envelope and the rotation's named key are one key"
    );

    // The full pairing through the manifest: the rotation names the key,
    // its roster re-sign carries it, and the hop verifies end to end.
    let d = verify_chain_hop(
        raw("manifest_0.2.1_v2_rotation.json"),
        raw("roster_v2hyb_k2.json"),
        &k1,
        Some(&hybrid_pqc_key()),
        Some(&held),
        None,
        Baseline::new(Version::new(0, 1, 9), None),
        KNOWN,
    )
    .expect("the v2 rotation window verifies through the real pairing");
    assert_eq!(
        d.manifest.new_release_pqc_key.as_deref(),
        Some(rot_next_named_by_rotation().as_str())
    );
    assert_eq!(d.manifest.roster.signed_by, k2);

    // The roster alone, mid-rotation: equal-seq re-sign under K2 with the
    // rotation-named PQ key in the envelope.
    verify_roster(
        &doc("roster_v2hyb_k2.json"),
        &k1,
        Some(&k2),
        Some(&hybrid_pqc_key()),
        Some(&rot_next_named_by_rotation()),
        Some(&held),
        None,
    )
    .expect("the rotation window accepts the named next-generation PQ key");

    // Outside the window (no rotation) the K2 re-sign refuses at the
    // signing-key step — a future generation is never acceptable without
    // the rotation that names it, whatever its envelope carries.
    let r = verify_roster(
        &doc("roster_v2hyb_k2.json"),
        &k1,
        None,
        Some(&hybrid_pqc_key()),
        None,
        Some(&held),
        None,
    );
    refused(
        Err(r.expect_err("K2 roster without a rotation")),
        Step::Roster,
        "not the held release key",
    );

    // In the window but naming a different PQ key refuses too.
    let r = verify_roster(
        &doc("roster_v2hyb_k2.json"),
        &k1,
        Some(&k2),
        Some(&hybrid_pqc_key()),
        Some(&hybrid_pqc_key()),
        Some(&held),
        None,
    );
    refused(
        Err(r.expect_err("unanchored roster")),
        Step::Roster,
        "is not the anchored release ML-DSA key",
    );
}

#[test]
fn malformed_v2_shapes_are_refused() {
    // A v2 release record must carry a real ML-DSA key and signature.
    let mut d = doc("manifest_0.2.0_v2.json");
    d["signatures"]["release"]["pqc_key"] = json!("00");
    assert!(validate_manifest(&d).is_err());
    let mut d = doc("manifest_0.2.0_v2.json");
    d["signatures"]["release"]["pqc_signature"] = json!("00");
    assert!(validate_manifest(&d).is_err());
    // The same shape rule for a roster approver's ML-DSA key.
    let mut r = doc("roster_v2hyb_k1.json");
    r["approvers"][0]["pqc_key"] = json!("00");
    assert!(validate_roster(&r).is_err());
}

#[test]
fn verify_pqc_signature_rejects_malformed_and_wrong_bytes() {
    let d = doc("manifest_0.2.0_v2.json");
    let rel = &d["signatures"]["release"];
    let pqc_key = rel["pqc_key"].as_str().unwrap().to_string();
    let pqc_sig = rel["pqc_signature"].as_str().unwrap().to_string();
    // Malformed inputs refuse rather than panic.
    assert!(!verify_pqc_signature("", b"payload", ""));
    assert!(!verify_pqc_signature(&pqc_key, b"payload", ""));
    assert!(!verify_pqc_signature("", b"payload", &pqc_sig));

    let payload = signed_string(&d).unwrap();
    assert!(verify_pqc_signature(&pqc_key, payload.as_bytes(), &pqc_sig));
    // One flipped character anywhere in the signature breaks it…
    let mut chars: Vec<char> = pqc_sig.chars().collect();
    let mid = chars.len() / 2;
    chars[mid] = if chars[mid] == 'A' { 'B' } else { 'A' };
    let flipped: String = chars.into_iter().collect();
    assert_ne!(flipped, pqc_sig);
    assert!(!verify_pqc_signature(
        &pqc_key,
        payload.as_bytes(),
        &flipped
    ));
    // …and so does any other payload.
    assert!(!verify_pqc_signature(&pqc_key, b"other", &pqc_sig));
}

#[test]
fn parse_manifest_and_roster_accept_either_generation() {
    assert!(parse_manifest_document(raw("manifest_0.1.10.json")).is_ok());
    assert!(parse_manifest_document(raw("manifest_0.2.0_v2.json")).is_ok());
    assert!(parse_roster_document(raw("roster_v1_k1.json")).is_ok());
    assert!(parse_roster_document(raw("roster_v2hyb_k1.json")).is_ok());
    // The domain tags keep the two document kinds apart.
    assert!(parse_roster_document(raw("manifest_0.2.0_v2.json")).is_err());
    assert!(parse_manifest_document(raw("roster_v2hyb_k1.json")).is_err());
}

// ---------------------------------------------------------------------------
// Self-update app-release section (§4.7)
// ---------------------------------------------------------------------------

#[test]
fn app_section_parses_into_the_trusted_manifest() {
    let d = verify(
        "manifest_0.2.0_v2_app.json",
        "roster_v2hyb_k1.json",
        &key("release"),
        Some(&held("roster_v2hyb_k1.json")),
        INSTALLED,
    )
    .expect("valid v2 update with an app section");
    assert_eq!(d.action, Action::Apply);
    let app = d.manifest.app.as_ref().expect("app section");
    assert_eq!(app.version, Version::new(0, 2, 0));
    assert_eq!(app.artifacts.len(), 4);
    // Every platform target the spec names ships an artifact.
    for target in APP_TARGETS {
        let a = app
            .artifact_for(target)
            .unwrap_or_else(|| panic!("no artifact for {target}"));
        assert_eq!(a.target, *target);
        assert!(a.size >= 1);
        assert!(a.sha256.len() == 64 && a.sha256.chars().all(|c| c.is_ascii_hexdigit()));
    }
    assert!(app.artifact_for("plan9-x86").is_none());
    // The content side is untouched by the section.
    assert_eq!(d.manifest.version, Version::new(0, 2, 0));
    assert_eq!(d.manifest.files.len(), 2);
    // A manifest without the section stays valid: `app` is optional.
    let plain = verify(
        "manifest_0.2.0_v2.json",
        "roster_v2hyb_k1.json",
        &key("release"),
        Some(&held("roster_v2hyb_k1.json")),
        INSTALLED,
    )
    .expect("valid v2 update");
    assert!(plain.manifest.app.is_none());
}

#[test]
fn app_section_tampering_breaks_the_signatures() {
    // The artifact sha256 was flipped after signing: the section lives
    // inside the signed core, so the whole manifest refuses — a tampered
    // artifact list can never ride a valid signature.
    let r = verify(
        "manifest_0.2.0_v2_app_tampered.json",
        "roster_v2hyb_k1.json",
        &key("release"),
        Some(&held("roster_v2hyb_k1.json")),
        INSTALLED,
    );
    refused(r, Step::ReleaseSignature, "INVALID");
}

#[test]
fn security_app_section_verifies() {
    let d = verify(
        "manifest_0.2.0_v2_app_security.json",
        "roster_v2hyb_k1.json",
        &key("release"),
        Some(&held("roster_v2hyb_k1.json")),
        INSTALLED,
    )
    .expect("valid security update with an app section");
    assert!(d.manifest.security);
    assert!(d.manifest.app.is_some());
    assert_eq!(d.manifest.version, Version::new(0, 2, 0));
}

#[test]
fn malformed_app_shapes_are_refused() {
    let base = || doc("manifest_0.2.0_v2_app.json");

    let mut d = base();
    d["app"]["unknown"] = json!(1);
    assert!(validate_manifest(&d).is_err(), "unknown app member");

    let mut d = base();
    d["app"] = json!({"version": "0.2.0"});
    assert!(validate_manifest(&d).is_err(), "missing artifacts");

    let mut d = base();
    d["app"]["version"] = json!("0.2");
    assert!(validate_manifest(&d).is_err(), "bad app version");

    let mut d = base();
    d["app"]["artifacts"] = json!([]);
    assert!(validate_manifest(&d).is_err(), "empty artifacts");

    let mut d = base();
    d["app"]["artifacts"][0]["target"] = json!("plan9-x86");
    assert!(validate_manifest(&d).is_err(), "unknown target");

    let mut d = base();
    {
        let arts = d["app"]["artifacts"].as_array_mut().unwrap();
        arts.swap(0, 1);
    }
    assert!(validate_manifest(&d).is_err(), "unsorted targets");

    let mut d = base();
    d["app"]["artifacts"][1]["sha256"] = json!("0".repeat(63));
    assert!(validate_manifest(&d).is_err(), "short sha256");

    let mut d = base();
    d["app"]["artifacts"][0]["size"] = json!(0);
    assert!(validate_manifest(&d).is_err(), "zero-size artifact");

    let mut d = base();
    d["app"]["artifacts"][0]["size"] = json!(MAX_APP_ARTIFACT_BYTES + 1);
    assert!(validate_manifest(&d).is_err(), "oversize artifact");

    let mut d = base();
    d["app"]["artifacts"][0]["path"] = json!("../evil.bin");
    assert!(validate_manifest(&d).is_err(), "traversal path");

    let mut d = base();
    d["app"]["artifacts"][0]["path"] = json!("/absolute.bin");
    assert!(validate_manifest(&d).is_err(), "absolute path");
}

#[test]
fn app_only_manifest_is_structurally_valid() {
    // An app-only manifest (no content files, no rotation) is a legitimate
    // wrapper update: the empty-files rule accepts `app` beside `key_rotation`.
    let mut d = doc("manifest_0.2.0_v2_app.json");
    d["files"] = json!([]);
    d["categories"] = json!([]);
    assert!(
        validate_manifest(&d).is_ok(),
        "an app-only manifest is a legitimate wrapper update"
    );
    // And without the section it is still refused.
    let mut d = doc("manifest_0.2.0_v2_app.json");
    d["files"] = json!([]);
    d["categories"] = json!([]);
    d.as_object_mut().unwrap().remove("app");
    assert!(
        validate_manifest(&d).is_err(),
        "no files, no key_rotation, no app"
    );
}
