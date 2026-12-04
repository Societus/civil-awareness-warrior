//! Verifier tests against documents signed by the issuer
//! (`tools/update-pack`, openssl ed25519). Fixtures live in
//! `update/fixtures/` — public signed documents produced by
//! `fixtures/gen_fixtures.py` with TEST keys that are never committed.
//! `fixtures/reference_report.py` prints the issuer-side verdict for every
//! case; the Rust expectations below mirror it, plus the wrapper-only policy
//! (version ordering, known categories, roster replacement, mid-rotation
//! roster re-sign).

use super::*;
use serde_json::json;

const KNOWN: &[&str] = &["rules", "data"];
const INSTALLED: Version = Version::new(0, 1, 9);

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
        other => panic!("no fixture {other}"),
    })
    .expect("fixture parses as JSON")
}

fn held(name: &str) -> Roster {
    Roster::from_stored(&doc(name)).expect("held roster")
}

fn verify(
    manifest: &str,
    roster: &str,
    current_key: &str,
    held: Option<&Roster>,
    installed: Version,
) -> Result<Decision, Refusal> {
    verify_manifest(
        &doc(manifest),
        &doc(roster),
        current_key,
        held,
        installed,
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
        Version::new(0, 1, 10),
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
// §8 — key rotation and the chain
// ---------------------------------------------------------------------------

#[test]
fn rotation_chain_in_order() {
    let (k1, k2) = (key("release"), key("release2"));
    let installed = Version::new(0, 1, 10);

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
        Version::new(0, 1, 11),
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
        Version::new(0, 1, 11),
    );
    refused(r, Step::ReleaseSignature, "not the held key");

    // Outside a rotation, a roster signed by any other key is refused.
    let r = verify_roster(&doc("roster_v1_k2.json"), &k1, None, Some(&current));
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
        Version::new(0, 1, 11),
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
        Version::new(0, 1, 12),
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
    let r = verify_roster(&doc("roster_v2_five.json"), &k, None, Some(&held))
        .expect("legitimate replacement");
    assert_eq!(r.seq, 2);
    assert_eq!(
        r.required_signatures(),
        2,
        "quorum follows the NEW roster from now on"
    );

    // The §8.3 finding: release-signed-only replacement.
    let r = verify_roster(&doc("roster_v2_five_nocosig.json"), &k, None, Some(&held));
    refused(
        Err(r.expect_err("release-only replacement")),
        Step::Roster,
        "lacks approver co-signatures",
    );

    // A new approver cannot co-sign the roster that adds them.
    let r = verify_roster(&doc("roster_v2_five_newcomer.json"), &k, None, Some(&held));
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
    let r = verify_roster(&doc("roster_v1_k1.json"), &k, None, Some(&v2));
    refused(
        Err(r.expect_err("rollback")),
        Step::Roster,
        "lower than the held roster's seq 2",
    );

    // Same seq, different approvers (release-only swap under the same label).
    let r = verify_roster(&doc("roster_v1_swapped.json"), &k, None, Some(&v1));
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
        Some(&v1),
    )
    .expect("re-sign");
    assert_eq!(r.seq, 1);
    assert_eq!(r.approvers, v1.approvers);
}

#[test]
fn roster_release_key_rules() {
    let k = key("release");
    let r = verify_roster(&doc("roster_v1_release_as_approver.json"), &k, None, None);
    refused(
        Err(r.expect_err("release key as approver")),
        Step::Roster,
        "lists a release key as an approver",
    );
    let r = verify_roster(&doc("roster_v1_mallory.json"), &k, None, None);
    refused(
        Err(r.expect_err("signed by an outsider")),
        Step::Roster,
        "not the held release key",
    );
}

#[test]
fn first_roster_is_established_by_the_release_key_alone() {
    let k = key("release");
    // Nothing held yet: the first roster a client adopts is the baseline
    // (plan §6). Co-signatures, when present, are still validated.
    let r = verify_roster(&doc("roster_v1_k1.json"), &k, None, None).expect("initial roster");
    assert_eq!(r.seq, 1);
    assert_eq!(r.required_signatures(), 1);
    let r = verify_roster(&doc("roster_v2_five_nocosig.json"), &k, None, None)
        .expect("first contact at seq 2");
    assert_eq!(r.seq, 2);
    // But an invalid co-signature record is still a refusal.
    let mut bad = doc("roster_v1_k1.json");
    bad["signatures"]["approvers"] =
        json!([{"key_id": "bob", "key": key("bob"), "signature": "00".repeat(64)}]);
    let r = verify_roster(&bad, &k, None, None);
    refused(
        Err(r.expect_err("bad co-sig")),
        Step::Roster,
        "'bob' signature INVALID",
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
}
