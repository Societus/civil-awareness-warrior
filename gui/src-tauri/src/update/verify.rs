//! Update-channel document verification — the trust core of the wrapper
//! (plan §3, §6; wire contract: `tools/update-pack/MANIFEST.md`).
//!
//! Two documents travel the update channel, each a `core` plus a
//! `signatures` envelope:
//!
//! | document | signed string                                      | signed by                                   |
//! |----------|----------------------------------------------------|---------------------------------------------|
//! | manifest | `caw-update-manifest/v1:` + canonical JSON of core | release key **and** approver quorum (§7)    |
//! | roster   | `caw-approver-roster/v1:` + canonical JSON of core | release key (+ approver co-signatures, §8.3) |
//!
//! Every check is a conjunction and fails closed: one problem refuses the
//! document — do not act on it, log, keep the current version. Nothing here
//! does I/O; the module is pure so every rule is pinned by a unit test against
//! documents signed by the issuer (`tools/update-pack`).
//!
//! Canonical JSON is REUSED from the chunk-contract verifier
//! (`lh_contributor_client::crypto::canonical_json`): one scheme across
//! contracts, manifests and rosters. Its one divergence from the issuer —
//! integer-valued floats fold to integers — is designed around here rather
//! than patched there: before anything acts on a document, every number in it
//! must be a JSON integer (`Number::is_u64()`, `≤ 2^53−1`). A signed
//! `"size": 7` rewritten as `7.0` canonicalises to the same bytes and would
//! otherwise pass the signature check (MANIFEST.md §2.5).
//!
//! Wrapper policy that lives here (not in the format): the quorum rule (§7),
//! roster `seq` monotonicity + the co-signature requirement for replacements
//! (§8.2–8.3), the pinned roster anchor a client with nothing held may
//! baseline on (§8.2, §9), `version` ordering + no-downgrade (§10), and the
//! built-in known-category set (plan §3.5). One hop of the rotation chain
//! (§8.2 step bundles) is verified here too ([`verify_chain_hop`]): the same
//! algorithm, under the key and roster the client holds *at that step*.

use std::fmt;
use std::str::FromStr;

use ed25519_dalek::Signature;
use lh_contributor_client::crypto::{canonical_json, parse_public_key_hex};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const MANIFEST_SCHEMA: &str = "caw-update-manifest/v1";
pub const ROSTER_SCHEMA: &str = "caw-approver-roster/v1";
/// v2 is the hybrid generation: every signature is Ed25519 **and** ML-DSA-65
/// over the SAME signed string, and both must verify. v1 stays accepted for
/// the transitional window while keys roll over.
pub const MANIFEST_SCHEMA_V2: &str = "caw-update-manifest/v2";
pub const ROSTER_SCHEMA_V2: &str = "caw-approver-roster/v2";
/// Hex length of an ML-DSA-65 public key (1952 bytes).
pub const PQC_KEY_HEX_LEN: usize = 3904;
/// Hex length of an ML-DSA-65 signature (3309 bytes).
pub const PQC_SIG_HEX_LEN: usize = 6618;

/// The document's `schema` member sets the algorithm axis for the whole
/// document: v2 demands the dual Ed25519 + ML-DSA-65 signatures on every
/// signature envelope; v1 is the Ed25519-only transitional form.
pub fn is_v2_schema(schema: &str) -> bool {
    schema == MANIFEST_SCHEMA_V2 || schema == ROSTER_SCHEMA_V2
}
/// Never a content category (plan §8): resolution logic stays out of the
/// update channel. A signed manifest carrying it is refused like any other
/// structural violation.
pub const RESOLVER_CATEGORY: &str = "resolver";
/// Largest integer any JSON stack round-trips exactly (JS safe integer).
pub const MAX_JSON_INT: u64 = (1_u64 << 53) - 1;
pub const MAX_PATH_LEN: usize = 512;

const MANIFEST_CORE_KEYS: &[&str] = &[
    "schema",
    "version",
    "issued_at",
    "security",
    "categories",
    "files",
    "key_rotation",
    // "app" — the self-update app-release section (MANIFEST.md §4.7),
    // permitted in either schema generation but emitted only on v2.
    "app",
];
const MANIFEST_REQUIRED_KEYS: &[&str] = &[
    "schema",
    "version",
    "issued_at",
    "security",
    "categories",
    "files",
];
const FILE_ENTRY_KEYS: &[&str] = &["path", "category", "sha256", "size"];
const ROSTER_CORE_KEYS: &[&str] = &["schema", "seq", "issued_at", "approvers"];
const APPROVER_ENTRY_KEYS: &[&str] = &["key_id", "key"];
const ENVELOPE_KEYS: &[&str] = &["approvers", "release"];
const RELEASE_SIG_KEYS: &[&str] = &["key", "signature"];
const APPROVER_SIG_KEYS: &[&str] = &["key_id", "key", "signature"];
// v2 (hybrid) key sets: every signature carries the classical pair plus its
// ML-DSA-65 counterpart, and approver entries carry both public keys.
const APPROVER_ENTRY_KEYS_V2: &[&str] = &["key_id", "key", "pqc_key"];
const RELEASE_SIG_KEYS_V2: &[&str] = &["key", "signature", "pqc_key", "pqc_signature"];
const APPROVER_SIG_KEYS_V2: &[&str] = &["key_id", "key", "signature", "pqc_key", "pqc_signature"];
const KEY_ROTATION_KEYS_V2: &[&str] = &["new_release_key", "new_release_pqc_key"];

/// The app-release section (§4.7): exactly these two members, both required.
const APP_SECTION_KEYS: &[&str] = &["version", "artifacts"];
/// One app-release artifact entry: exactly these four members.
const APP_ARTIFACT_KEYS: &[&str] = &["target", "path", "sha256", "size"];
/// The platform-target naming of the app-release section (§4.7). macOS is
/// one universal bundle for both architectures; Windows ships x86_64 only.
pub const APP_TARGETS: &[&str] = &[
    "windows-x86_64",
    "linux-x86_64",
    "linux-aarch64",
    "macos-universal",
];
/// Largest app artifact the client will buffer or accept: an AppImage or
/// dmg can exceed the 64 MiB content-file cap. The structural rule refuses
/// anything above it, so a hostile host cannot make the client buffer
/// unbounded before a byte is fetched.
pub const MAX_APP_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

const WINDOWS_RESERVED_STEMS: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

/// Which step of the verification algorithm (MANIFEST.md §6) refused the
/// document. Logged with the reason so a refusal can be diagnosed from the
/// update log alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Parse,
    Structure,
    Rotation,
    ReleaseSignature,
    Roster,
    Approver,
    Quorum,
    Version,
    /// The rotation chain (§8.2 step bundles): the index, or a hop's
    /// relation to the key/roster the client holds at that step. The
    /// reason names the step (`step 2/3: …`) and the refusal that stopped
    /// it.
    Chain,
}

impl Step {
    pub fn as_str(self) -> &'static str {
        match self {
            Step::Parse => "parse",
            Step::Structure => "structure",
            Step::Rotation => "rotation",
            Step::ReleaseSignature => "release-signature",
            Step::Roster => "roster",
            Step::Approver => "approver-signature",
            Step::Quorum => "quorum",
            Step::Version => "version",
            Step::Chain => "chain",
        }
    }
}

/// The document was refused. Never panics on malformed input: every failure
/// mode is a `Refusal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub step: Step,
    pub reason: String,
}

impl Refusal {
    pub(crate) fn new(step: Step, reason: impl Into<String>) -> Refusal {
        Refusal {
            step,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.step.as_str(), self.reason)
    }
}

// ---------------------------------------------------------------------------
// Version (strict X.Y.Z, integer-triple ordering)
// ---------------------------------------------------------------------------

/// `MAJOR.MINOR.PATCH`: three decimal integers, no leading zeros (except
/// `0`), nothing else. Ordered as the integer triple (§10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl Version {
    pub const fn new(major: u64, minor: u64, patch: u64) -> Version {
        Version {
            major,
            minor,
            patch,
        }
    }

    /// Strict parse; `None` on anything but `X.Y.Z` (a pre-release or build
    /// suffix is a new wrapper version, never a content update).
    pub fn parse(s: &str) -> Option<Version> {
        let (major, rest) = s.split_once('.')?;
        let (minor, patch) = rest.split_once('.')?;
        if patch.contains('.') {
            return None;
        }
        Some(Version::new(
            parse_component(major)?,
            parse_component(minor)?,
            parse_component(patch)?,
        ))
    }
}

/// `0 | [1-9][0-9]*` → u64.
fn parse_component(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok()
}

impl FromStr for Version {
    type Err = ();

    fn from_str(s: &str) -> Result<Version, ()> {
        Version::parse(s).ok_or(())
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

// ---------------------------------------------------------------------------
// Step 1 — strict parse
// ---------------------------------------------------------------------------

/// §6 step 1: UTF-8 JSON object whose `schema` member is one of the allowed
/// domains for this call site (checked before anything else, §2.1). Numbers
/// and strings are type-checked by the structure step, which also covers
/// callers handing in an in-memory `Value`.
pub fn parse_document(bytes: &[u8], expected_schema: &str) -> Result<Value, Refusal> {
    parse_document_allowed(bytes, &[expected_schema])
}

/// Accepts a manifest document of either schema generation (v1 or v2).
/// Which generation's rules apply is decided by the document's own `schema`
/// member; the structure step applies that generation's rules (§4).
pub fn parse_manifest_document(bytes: &[u8]) -> Result<Value, Refusal> {
    parse_document_allowed(bytes, &[MANIFEST_SCHEMA, MANIFEST_SCHEMA_V2])
}

/// Accepts an approver-roster document of either schema generation (v1 or
/// v2). Which generation's rules apply is decided by the document's own
/// `schema` member; the structure step applies that generation's rules (§5).
pub fn parse_roster_document(bytes: &[u8]) -> Result<Value, Refusal> {
    parse_document_allowed(bytes, &[ROSTER_SCHEMA, ROSTER_SCHEMA_V2])
}

/// Shared step-1 body: UTF-8, JSON, object shape, then `schema` membership in
/// `allowed`. Fails closed: anything outside the list is refused here, before
/// the structure step can read a document from the wrong domain.
fn parse_document_allowed(bytes: &[u8], allowed: &[&str]) -> Result<Value, Refusal> {
    let text = std::str::from_utf8(bytes)
        .map_err(|e| Refusal::new(Step::Parse, format!("document is not UTF-8: {e}")))?;
    let doc: Value = serde_json::from_str(text)
        .map_err(|e| Refusal::new(Step::Parse, format!("invalid JSON: {e}")))?;
    let schema = doc
        .as_object()
        .ok_or_else(|| Refusal::new(Step::Parse, "top-level JSON value must be an object"))?
        .get("schema")
        .and_then(Value::as_str)
        .ok_or_else(|| Refusal::new(Step::Parse, "missing or non-string schema member"))?;
    if !allowed.contains(&schema) {
        return Err(Refusal::new(
            Step::Parse,
            if allowed.len() == 1 {
                format!("schema must be {}, found {schema}", allowed[0])
            } else {
                format!("schema must be one of {allowed:?}, found {schema}")
            },
        ));
    }
    Ok(doc)
}

// ---------------------------------------------------------------------------
// Step 2 — structure (§4, §5, §2.4)
// ---------------------------------------------------------------------------

/// Structural rules for a manifest document. Any problem → refuse.
pub fn validate_manifest(doc: &Value) -> Result<(), Refusal> {
    let probs = manifest_problems(doc);
    if probs.is_empty() {
        Ok(())
    } else {
        Err(Refusal::new(Step::Structure, probs.join("; ")))
    }
}

/// Structural rules for a roster document. Any problem → refuse.
pub fn validate_roster(doc: &Value) -> Result<(), Refusal> {
    let probs = roster_problems(doc);
    if probs.is_empty() {
        Ok(())
    } else {
        Err(Refusal::new(Step::Structure, probs.join("; ")))
    }
}

fn manifest_problems(doc: &Value) -> Vec<String> {
    let mut probs = Vec::new();
    let Some(core) = document_core(doc) else {
        probs.push("manifest document must be a JSON object".to_string());
        return probs;
    };
    let core = Value::Object(core);
    let Some(obj) = exact_keys(
        &core,
        MANIFEST_CORE_KEYS,
        MANIFEST_REQUIRED_KEYS,
        "manifest",
        &mut probs,
    ) else {
        envelope_problems(doc, "manifest", &mut probs);
        return probs;
    };

    let schema = obj
        .get("schema")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let v2 = is_v2_schema(schema);
    if schema != MANIFEST_SCHEMA && !v2 {
        probs.push(format!(
            "manifest.schema must be {MANIFEST_SCHEMA} or {MANIFEST_SCHEMA_V2}"
        ));
    }
    let version_ok = obj
        .get("version")
        .and_then(Value::as_str)
        .is_some_and(|v| Version::parse(v).is_some());
    if !version_ok {
        probs.push(format!(
            "manifest.version {:?} must be X.Y.Z (decimal components, no leading zeros)",
            obj.get("version")
        ));
    }
    if !is_json_int(obj.get("issued_at")) {
        probs.push("manifest.issued_at must be a JSON integer (unix milliseconds)".to_string());
    }
    if !obj.get("security").is_some_and(Value::is_boolean) {
        probs.push("manifest.security must be a JSON boolean".to_string());
    }

    // categories: sorted, unique identifiers; `resolver` never permitted.
    let mut cats: Option<Vec<&str>> = None;
    match obj.get("categories") {
        Some(Value::Array(items)) if items.iter().all(|c| c.as_str().is_some_and(is_ident)) => {
            let list: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
            if !is_sorted_unique(&list) {
                probs.push("manifest.categories must be sorted and unique".to_string());
            } else if list.contains(&RESOLVER_CATEGORY) {
                probs.push(format!(
                    "manifest.categories contains '{RESOLVER_CATEGORY}' — never permitted"
                ));
            } else {
                cats = Some(list);
            }
        }
        _ => probs.push(format!(
            "manifest.categories must be a list of identifiers ({IDENT_RULE})"
        )),
    }

    // files[]
    let mut file_cats: Vec<&str> = Vec::new();
    let mut paths: Vec<&str> = Vec::new();
    match obj.get("files") {
        Some(Value::Array(files)) => {
            for (i, entry) in files.iter().enumerate() {
                let where_ = format!("manifest.files[{i}]");
                let Some(e) =
                    exact_keys(entry, FILE_ENTRY_KEYS, FILE_ENTRY_KEYS, &where_, &mut probs)
                else {
                    continue;
                };
                let path = e.get("path").and_then(Value::as_str).unwrap_or_default();
                let pp = path_problems(path);
                if pp.is_empty() {
                    let first_segment = path.split('/').next().unwrap_or_default();
                    let category = e
                        .get("category")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if category != first_segment {
                        probs.push(format!(
                            "{where_}.category {category:?} != first path segment"
                        ));
                    }
                    if !is_ident(category) {
                        probs.push(format!("{where_}.category must be an identifier"));
                    }
                    file_cats.push(first_segment);
                    paths.push(path);
                } else {
                    probs.extend(pp.into_iter().map(|p| format!("{where_}.path: {p}")));
                }
                if !e
                    .get("sha256")
                    .and_then(Value::as_str)
                    .is_some_and(is_hex64)
                {
                    probs.push(format!("{where_}.sha256 must be 64 lowercase hex"));
                }
                if !is_json_int(e.get("size")) {
                    probs.push(format!("{where_}.size must be a JSON integer (bytes)"));
                }
            }
            if !is_sorted_unique(&paths) {
                probs.push("manifest.files must be sorted by path".to_string());
            }
            let mut lowered: Vec<String> = paths.iter().map(|p| p.to_ascii_lowercase()).collect();
            lowered.sort_unstable();
            lowered.dedup();
            if lowered.len() != paths.len() {
                probs.push(
                    "manifest.files paths collide case-insensitively (Windows/macOS filesystems)"
                        .to_string(),
                );
            }
            file_cats.sort_unstable();
            file_cats.dedup();
            match &cats {
                Some(cats) if cats != &file_cats => {
                    probs.push(
                        "manifest.categories must equal the sorted set of file categories"
                            .to_string(),
                    );
                }
                _ => {}
            }
            if files.is_empty() && !obj.contains_key("key_rotation") && !obj.contains_key("app") {
                probs.push("manifest with no files must carry key_rotation or app".to_string());
            }
        }
        _ => probs.push("manifest.files must be a list".to_string()),
    }

    // key_rotation
    if let Some(rot) = obj.get("key_rotation") {
        let rotation_keys: &[&str] = if v2 {
            KEY_ROTATION_KEYS_V2
        } else {
            &["new_release_key"]
        };
        if let Some(r) = exact_keys(
            rot,
            rotation_keys,
            rotation_keys,
            "manifest.key_rotation",
            &mut probs,
        ) {
            if let Some(problem) = key_problem(
                r.get("new_release_key")
                    .and_then(Value::as_str)
                    .unwrap_or_default(),
            ) {
                probs.push(format!("manifest.key_rotation.new_release_key {problem}"));
            }
            if v2
                && !r
                    .get("new_release_pqc_key")
                    .and_then(Value::as_str)
                    .is_some_and(is_pqc_key)
            {
                probs.push(format!(
                    "manifest.key_rotation.new_release_pqc_key must be {PQC_KEY_HEX_LEN} lowercase hex"
                ));
            }
        }
        if obj.get("security") != Some(&Value::Bool(true)) {
            probs.push(
                "key_rotation requires security=true (rotation shows the loud notice)".to_string(),
            );
        }
    }

    // app — the self-update app-release section (§4.7). Optional, inside the
    // signed core: release tooling emits it on v2 only, but the verifier
    // accepts it in either generation — the signatures cover it either way.
    if let Some(app) = obj.get("app") {
        if let Some(a) = exact_keys(
            app,
            APP_SECTION_KEYS,
            APP_SECTION_KEYS,
            "manifest.app",
            &mut probs,
        ) {
            let app_version_ok = a
                .get("version")
                .and_then(Value::as_str)
                .is_some_and(|v| Version::parse(v).is_some());
            if !app_version_ok {
                probs.push(format!(
                    "manifest.app.version {:?} must be X.Y.Z (the advertised wrapper build)",
                    a.get("version")
                ));
            }
            match a.get("artifacts") {
                Some(Value::Array(items)) if !items.is_empty() => {
                    let mut targets: Vec<&str> = Vec::new();
                    for (i, entry) in items.iter().enumerate() {
                        let where_ = format!("manifest.app.artifacts[{i}]");
                        let Some(e) = exact_keys(
                            entry,
                            APP_ARTIFACT_KEYS,
                            APP_ARTIFACT_KEYS,
                            &where_,
                            &mut probs,
                        ) else {
                            continue;
                        };
                        let target = e.get("target").and_then(Value::as_str).unwrap_or_default();
                        if APP_TARGETS.contains(&target) {
                            targets.push(target);
                        } else {
                            probs.push(format!(
                                "{where_}.target {target:?} must be one of {APP_TARGETS:?}"
                            ));
                        }
                        let path = e.get("path").and_then(Value::as_str).unwrap_or_default();
                        let pp = app_artifact_path_problems(path);
                        if !pp.is_empty() {
                            probs.extend(pp.into_iter().map(|p| format!("{where_}.path: {p}")));
                        }
                        if !e
                            .get("sha256")
                            .and_then(Value::as_str)
                            .is_some_and(is_hex64)
                        {
                            probs.push(format!("{where_}.sha256 must be 64 lowercase hex"));
                        }
                        // `as_u64` is `None` for every float — the JSON-integer
                        // rule of §2.4 — and the range is the artifact bound.
                        match e.get("size").and_then(Value::as_u64) {
                            Some(n) if (1..=MAX_APP_ARTIFACT_BYTES).contains(&n) => {}
                            _ => probs.push(format!(
                                "{where_}.size must be a JSON integer (bytes) in 1..={MAX_APP_ARTIFACT_BYTES}"
                            )),
                        }
                    }
                    if !is_sorted_unique(&targets) {
                        probs.push(
                            "manifest.app.artifacts must be sorted by target and unique"
                                .to_string(),
                        );
                    }
                }
                _ => probs.push("manifest.app.artifacts must be a non-empty list".to_string()),
            }
        }
    }

    envelope_problems(doc, "manifest", &mut probs);
    cross_serializer_problems(doc, "manifest", &mut probs);
    probs
}

fn roster_problems(doc: &Value) -> Vec<String> {
    let mut probs = Vec::new();
    let Some(core) = document_core(doc) else {
        probs.push("roster document must be a JSON object".to_string());
        return probs;
    };
    let core = Value::Object(core);
    let Some(obj) = exact_keys(
        &core,
        ROSTER_CORE_KEYS,
        ROSTER_CORE_KEYS,
        "roster",
        &mut probs,
    ) else {
        envelope_problems(doc, "roster", &mut probs);
        return probs;
    };
    let schema = obj
        .get("schema")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let v2 = is_v2_schema(schema);
    if schema != ROSTER_SCHEMA && !v2 {
        probs.push(format!(
            "roster.schema must be {ROSTER_SCHEMA} or {ROSTER_SCHEMA_V2}"
        ));
    }
    match obj.get("seq") {
        Some(v) if is_json_int(Some(v)) && v.as_u64().is_some_and(|n| n >= 1) => {}
        _ => probs.push("roster.seq must be a JSON integer >= 1".to_string()),
    }
    if !is_json_int(obj.get("issued_at")) {
        probs.push("roster.issued_at must be a JSON integer (unix milliseconds)".to_string());
    }
    match obj.get("approvers") {
        Some(Value::Array(list)) if !list.is_empty() => {
            let mut ids: Vec<&str> = Vec::new();
            let mut keys: Vec<&str> = Vec::new();
            let entry_keys: &[&str] = if v2 {
                APPROVER_ENTRY_KEYS_V2
            } else {
                APPROVER_ENTRY_KEYS
            };
            for (i, a) in list.iter().enumerate() {
                let where_ = format!("roster.approvers[{i}]");
                let Some(e) = exact_keys(a, entry_keys, entry_keys, &where_, &mut probs) else {
                    continue;
                };
                let id = e.get("key_id").and_then(Value::as_str).unwrap_or_default();
                if !is_ident(id) {
                    probs.push(format!(
                        "{where_}.key_id must be an identifier ({IDENT_RULE})"
                    ));
                }
                let key = e.get("key").and_then(Value::as_str).unwrap_or_default();
                if let Some(problem) = key_problem(key) {
                    probs.push(format!("{where_}.key {problem}"));
                }
                if v2
                    && !e
                        .get("pqc_key")
                        .and_then(Value::as_str)
                        .is_some_and(is_pqc_key)
                {
                    probs.push(format!(
                        "{where_}.pqc_key must be {PQC_KEY_HEX_LEN} lowercase hex"
                    ));
                }
                ids.push(id);
                keys.push(key);
            }
            if !is_sorted_unique(&ids) {
                probs.push(
                    "roster.approvers must be sorted by key_id with unique key_ids".to_string(),
                );
            }
            if keys
                .iter()
                .any(|k| keys.iter().filter(|q| *q == k).count() > 1)
            {
                probs.push(
                    "roster.approvers lists one public key twice (would inflate the quorum count)"
                        .to_string(),
                );
            }
        }
        _ => probs.push("roster.approvers must be a non-empty list".to_string()),
    }
    envelope_problems(doc, "roster", &mut probs);
    cross_serializer_problems(doc, "roster", &mut probs);
    probs
}

/// §4.4 / §5.2 envelope: exactly `release` + `approvers`.
fn envelope_problems(doc: &Value, label: &str, probs: &mut Vec<String>) {
    let Some(sigs) = doc.get("signatures") else {
        probs.push(format!("{label}.signatures is missing"));
        return;
    };
    let Some(sigs) = exact_keys(
        sigs,
        ENVELOPE_KEYS,
        ENVELOPE_KEYS,
        &format!("{label}.signatures"),
        probs,
    ) else {
        return;
    };
    let v2 = is_v2_schema(
        doc.get("schema")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    );
    match sigs.get("release") {
        None | Some(Value::Null) => {}
        Some(rel) => {
            let rel_keys: &[&str] = if v2 {
                RELEASE_SIG_KEYS_V2
            } else {
                RELEASE_SIG_KEYS
            };
            if let Some(r) = exact_keys(
                rel,
                rel_keys,
                rel_keys,
                &format!("{label}.signatures.release"),
                probs,
            ) {
                if let Some(problem) =
                    key_problem(r.get("key").and_then(Value::as_str).unwrap_or_default())
                {
                    probs.push(format!("{label}.signatures.release.key {problem}"));
                }
                if !r
                    .get("signature")
                    .and_then(Value::as_str)
                    .is_some_and(is_hex128)
                {
                    probs.push(format!(
                        "{label}.signatures.release.signature must be 128 lowercase hex"
                    ));
                }
                if v2 {
                    if !r
                        .get("pqc_key")
                        .and_then(Value::as_str)
                        .is_some_and(is_pqc_key)
                    {
                        probs.push(format!(
                            "{label}.signatures.release.pqc_key must be {PQC_KEY_HEX_LEN} lowercase hex"
                        ));
                    }
                    if !r
                        .get("pqc_signature")
                        .and_then(Value::as_str)
                        .is_some_and(is_pqc_sig)
                    {
                        probs.push(format!(
                            "{label}.signatures.release.pqc_signature must be {PQC_SIG_HEX_LEN} lowercase hex"
                        ));
                    }
                }
            }
        }
    }
    match sigs.get("approvers") {
        Some(Value::Array(list)) => {
            let mut ids: Vec<&str> = Vec::new();
            let sig_keys: &[&str] = if v2 {
                APPROVER_SIG_KEYS_V2
            } else {
                APPROVER_SIG_KEYS
            };
            for (i, s) in list.iter().enumerate() {
                let where_ = format!("{label}.signatures.approvers[{i}]");
                let Some(e) = exact_keys(s, sig_keys, sig_keys, &where_, probs) else {
                    continue;
                };
                let id = e.get("key_id").and_then(Value::as_str).unwrap_or_default();
                if !is_ident(id) {
                    probs.push(format!("{where_}.key_id must be an identifier"));
                }
                if !e.get("key").and_then(Value::as_str).is_some_and(is_hex64) {
                    probs.push(format!("{where_}.key must be 64 lowercase hex"));
                }
                if !e
                    .get("signature")
                    .and_then(Value::as_str)
                    .is_some_and(is_hex128)
                {
                    probs.push(format!("{where_}.signature must be 128 lowercase hex"));
                }
                if v2 {
                    if !e
                        .get("pqc_key")
                        .and_then(Value::as_str)
                        .is_some_and(is_pqc_key)
                    {
                        probs.push(format!(
                            "{where_}.pqc_key must be {PQC_KEY_HEX_LEN} lowercase hex"
                        ));
                    }
                    if !e
                        .get("pqc_signature")
                        .and_then(Value::as_str)
                        .is_some_and(is_pqc_sig)
                    {
                        probs.push(format!(
                            "{where_}.pqc_signature must be {PQC_SIG_HEX_LEN} lowercase hex"
                        ));
                    }
                }
                ids.push(id);
            }
            if !is_sorted_unique(&ids) {
                probs.push(format!(
                    "{label}.signatures.approvers must be sorted by key_id and unique"
                ));
            }
        }
        _ => probs.push(format!("{label}.signatures.approvers must be a list")),
    }
}

/// The signed core: the document minus its `signatures` member.
fn document_core(doc: &Value) -> Option<Map<String, Value>> {
    let mut core = doc.as_object()?.clone();
    core.remove("signatures");
    Some(core)
}

/// Exact key set: `allowed` is every key the object may carry, `required`
/// the ones it must. Unknown keys are a problem, never ignored — a verifier
/// that silently drops a signed key reads a different document than the one
/// that was approved.
fn exact_keys<'a>(
    v: &'a Value,
    allowed: &[&str],
    required: &[&str],
    where_: &str,
    probs: &mut Vec<String>,
) -> Option<&'a Map<String, Value>> {
    let Some(obj) = v.as_object() else {
        probs.push(format!("{where_} must be an object"));
        return None;
    };
    let mut unknown: Vec<&str> = obj
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    unknown.sort_unstable();
    if !unknown.is_empty() {
        probs.push(format!("{where_}: unknown key(s) {unknown:?}"));
    }
    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|k| !obj.contains_key(*k))
        .collect();
    if !missing.is_empty() {
        probs.push(format!("{where_}: missing key(s) {missing:?}"));
    }
    Some(obj)
}

/// §2.4 cross-serializer constraints + hygiene on everything signed:
/// numbers are JSON integers in `0..=2^53−1` (§2.5 — this is the check that
/// stops an integral-float rewrite from riding a valid signature), no
/// control characters in strings (display-spoofing hygiene), ASCII object
/// keys (byte order == UTF-16 order).
fn cross_serializer_problems(v: &Value, where_: &str, probs: &mut Vec<String>) {
    match v {
        Value::Number(n) => {
            if !n.is_u64() || n.as_u64().is_some_and(|x| x > MAX_JSON_INT) {
                probs.push(format!(
                    "{where_}: numbers must be JSON integers in 0..=2^53-1, found {n} — a float or negative here is a tampered document"
                ));
            }
        }
        Value::String(s) => {
            if let Some(c) = s.chars().find(|c| c.is_control()) {
                probs.push(format!(
                    "{where_}: control character U+{:04X} in string",
                    c as u32
                ));
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                cross_serializer_problems(item, &format!("{where_}[{i}]"), probs);
            }
        }
        Value::Object(map) => {
            for (k, item) in map {
                if !k.is_ascii() {
                    probs.push(format!("{where_}: non-ASCII object key {k:?}"));
                }
                cross_serializer_problems(item, &format!("{where_}.{k}"), probs);
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

// ---------------------------------------------------------------------------
// Scalars
// ---------------------------------------------------------------------------

const IDENT_RULE: &str = "^[a-z0-9][a-z0-9_-]{0,31}$";

/// `^[a-z0-9][a-z0-9_-]{0,31}$` — category names and approver key IDs.
fn is_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && rest.len() <= 31
        && rest
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// The one segment rule, shared by manifest paths and lone directory names:
/// `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, no trailing dot, no Windows device
/// stem. Returns why `s` breaks it, or `None` when it passes.
fn segment_problem(s: &str) -> Option<&'static str> {
    let bytes = s.as_bytes();
    let charset_ok = bytes.split_first().is_some_and(|(first, rest)| {
        first.is_ascii_alphanumeric()
            && rest.len() <= 63
            && rest
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'.' || *b == b'_' || *b == b'-')
    });
    if !charset_ok {
        return Some(
            "must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ (no dotfiles, no '..', no spaces/non-ASCII)",
        );
    }
    if s.ends_with('.') {
        return Some("ends with '.' (Windows strips it)");
    }
    let stem = s.split('.').next().unwrap_or_default();
    if WINDOWS_RESERVED_STEMS
        .iter()
        .any(|w| w.eq_ignore_ascii_case(stem))
    {
        return Some("is a reserved Windows device name");
    }
    None
}

/// One portable path segment (see [`segment_problem`]).
pub(crate) fn is_path_segment(s: &str) -> bool {
    segment_problem(s).is_none()
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_hex64(s: &str) -> bool {
    is_hex(s, 64)
}

fn is_hex128(s: &str) -> bool {
    is_hex(s, 128)
}

/// ML-DSA-65 (FIPS 204) key/signature shapes for v2.
pub(crate) fn is_pqc_key(s: &str) -> bool {
    is_hex(s, PQC_KEY_HEX_LEN)
}

fn is_pqc_sig(s: &str) -> bool {
    is_hex(s, PQC_SIG_HEX_LEN)
}

/// Why a 64-hex string is not a public key this wrapper will trust *as a
/// key* — a roster entry, a rotation target, a release-signature key — or
/// `None` when it is one (UPD-RT U5).
///
/// Stricter than dalek's decompression, which also accepts small-order
/// points and non-canonical `y` encodings: under a small-order key a forged
/// signature verifies for any message, so the structural step refuses the
/// key itself before a single signature is looked at — nobody reviewing
/// approver hex can spot a torsion point. The format-level rule is
/// MANIFEST.md §2.3; the issuer refuses the same keys (`weak_key_problem`).
fn key_problem(hex: &str) -> Option<&'static str> {
    if !is_hex64(hex) {
        return Some("must be 64 lowercase hex");
    }
    if parse_public_key_hex(hex).is_err() {
        return Some(
            "is not a usable ed25519 public key: small-order points (a forged signature verifies under them for any message) and non-canonical encodings are refused",
        );
    }
    None
}

/// JSON integer in `0..=2^53−1`. `as_u64` is `None` for every float —
/// including `7.0`, which `canonical_json` folds to `7`.
fn is_json_int(v: Option<&Value>) -> bool {
    v.and_then(Value::as_u64).is_some_and(|n| n <= MAX_JSON_INT)
}

/// Strictly ascending (hence unique). Byte order == UTF-16 order for ASCII.
fn is_sorted_unique(items: &[&str]) -> bool {
    items.windows(2).all(|w| w[0] < w[1])
}

/// Path rules (§4.2): relative, `/`-separated, ≥ 2 segments, portable across
/// Windows/macOS/Linux, traversal-free. Returns the problems found.
pub fn path_problems(path: &str) -> Vec<String> {
    let mut probs = Vec::new();
    if path.is_empty() {
        probs.push("path must be a non-empty string".to_string());
        return probs;
    }
    if path.len() > MAX_PATH_LEN {
        probs.push(format!("path longer than {MAX_PATH_LEN} chars"));
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains("//") {
        probs.push(
            "path must be relative, with no leading, trailing or empty component".to_string(),
        );
    }
    if path.contains('\\') {
        probs.push("backslash is not a path separator".to_string());
    }
    if !path.contains('/') {
        probs.push(
            "path must be <category>/<file...>: the first segment is the category".to_string(),
        );
    }
    if path.chars().any(char::is_control) {
        probs.push("control characters in path".to_string());
    }
    for seg in path.split('/') {
        if let Some(problem) = segment_problem(seg) {
            probs.push(format!("segment {seg:?} {problem}"));
        }
    }
    probs
}

/// Path rules for an app-release artifact (§4.7): the same portable,
/// traversal-free rules as the content paths — but a SINGLE segment is
/// allowed. An artifact is one file, and the host serves it under
/// `{base}/app/<version>/<path>`; the content rule requires `<category>/<file>`
/// because its first segment names the category.
pub fn app_artifact_path_problems(path: &str) -> Vec<String> {
    let mut probs = Vec::new();
    if path.is_empty() {
        probs.push("path must be a non-empty string".to_string());
        return probs;
    }
    if path.len() > MAX_PATH_LEN {
        probs.push(format!("path longer than {MAX_PATH_LEN} chars"));
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains("//") {
        probs.push(
            "path must be relative, with no leading, trailing or empty component".to_string(),
        );
    }
    if path.contains('\\') {
        probs.push("backslash is not a path separator".to_string());
    }
    if path.chars().any(char::is_control) {
        probs.push("control characters in path".to_string());
    }
    for seg in path.split('/') {
        if let Some(problem) = segment_problem(seg) {
            probs.push(format!("segment {seg:?} {problem}"));
        }
    }
    probs
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

/// ed25519 over the payload bytes. `false` (never an error) for a malformed
/// key or signature: this runs on untrusted input.
///
/// Strict on both ends (UPD-RT U5). The key: a small-order point verifies a
/// forged signature for *any* message — `(R = basepoint, S = 1)` passes under
/// the identity point with the lenient `verify`, and with openssl's — so one
/// weak roster entry would make its "approver signature" public property.
/// `parse_public_key_hex` refuses such keys and `ed25519_dalek::VerifyingKey::is_weak`
/// is checked again here, because every signature in a document goes through
/// this function. The signature: `verify_strict` additionally refuses
/// small-order `R` and non-canonical `S`; honest signatures are canonical.
pub fn verify_signature(public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool {
    let Ok(key) = parse_public_key_hex(public_key_hex) else {
        return false;
    };
    if key.is_weak() {
        return false;
    }
    let Ok(bytes) = hex::decode(signature_hex) else {
        return false;
    };
    let Ok(arr) = <[u8; 64]>::try_from(bytes.as_slice()) else {
        return false;
    };
    key.verify_strict(payload, &Signature::from_bytes(&arr))
        .is_ok()
}

/// ML-DSA-65 (FIPS 204) over the payload bytes for v2 hybrid signatures;
/// `false` (never an error) for a malformed key or signature: this runs on
/// untrusted input.
///
/// Unlike the ed25519 path there is no small-order/weak-key analogue to
/// reject — an ML-DSA public key is just (rho, t1) data and forging a
/// signature requires solving module-LWE — so any correctly-sized key is
/// accepted and the signature check is the gate. The crate's decode already
/// rejects non-canonical signatures (z out of range), so a tampered
/// signature fails here instead of panicking.
pub fn verify_pqc_signature(public_key_hex: &str, payload: &[u8], signature_hex: &str) -> bool {
    use ml_dsa::{EncodedVerifyingKey, Signature as MlDsaSignature, Verifier as _, VerifyingKey};

    let Ok(key_bytes) = hex::decode(public_key_hex) else {
        return false;
    };
    let Ok(enc) = EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(key_bytes.as_slice()) else {
        return false;
    };
    let vk = VerifyingKey::<ml_dsa::MlDsa65>::decode(&enc);
    let Ok(sig_bytes) = hex::decode(signature_hex) else {
        return false;
    };
    let Ok(sig) = MlDsaSignature::<ml_dsa::MlDsa65>::try_from(sig_bytes.as_slice()) else {
        return false;
    };
    vk.verify(payload, &sig).is_ok()
}

/// §2.1: `<schema>:<canonical core>`. The document must have passed
/// structure validation (its `schema` is the domain tag).
pub fn signed_string(doc: &Value) -> Result<String, Refusal> {
    let Some(obj) = doc.as_object() else {
        return Err(Refusal::new(
            Step::Structure,
            "document must be a JSON object",
        ));
    };
    let Some(schema) = obj.get("schema").and_then(Value::as_str) else {
        return Err(Refusal::new(Step::Structure, "missing schema member"));
    };
    let core = document_core(doc).unwrap_or_default();
    Ok(format!("{schema}:{}", canonical_json(&Value::Object(core))))
}

/// sha256 of the signed string's UTF-8 bytes — the core digest a reviewer
/// confirms before co-signing. Logged with every accepted document.
pub fn core_digest(signed: &str) -> String {
    hex::encode(Sha256::digest(signed.as_bytes()))
}

/// Plan §6 quorum — fixed wrapper logic, never manifest data. The release
/// key cannot lower it.
pub fn required_approver_signatures(n_approvers: usize) -> usize {
    if n_approvers <= 4 {
        1
    } else {
        2
    }
}

// ---------------------------------------------------------------------------
// Roster
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Approver {
    pub key_id: String,
    pub key: String,
    /// The ML-DSA-65 public key (3904 lowercase hex) for v2 roster entries;
    /// `None` for v1 entries, which carry no PQc key.
    pub pqc_key: Option<String>,
}

/// A roster document that verified under a release key the client holds.
#[derive(Debug, Clone)]
pub struct Roster {
    pub seq: u64,
    /// Sorted by `key_id`, unique.
    pub approvers: Vec<Approver>,
    /// The release key whose signature verified: the held key, or — mid
    /// rotation — the key the verified rotation manifest names.
    pub signed_by: String,
    /// The verified document, persisted as the held roster.
    pub document: Value,
    pub core_digest: String,
}

impl Roster {
    /// Rebuild the held roster from its stored document. It was fully
    /// verified when it was stored; this only re-reads it and refuses a
    /// document that no longer even parses structurally (corrupt store).
    pub fn from_stored(document: &Value) -> Result<Roster, Refusal> {
        validate_roster(document)?;
        let (seq, approvers) = roster_members(document);
        let signed = signed_string(document)?;
        let signed_by = document["signatures"]["release"]["key"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        Ok(Roster {
            seq,
            approvers,
            signed_by,
            document: document.clone(),
            core_digest: core_digest(&signed),
        })
    }

    pub fn required_signatures(&self) -> usize {
        required_approver_signatures(self.approvers.len())
    }
}

/// The roster anchor a build pins: the ONE roster a client that holds
/// nothing may adopt as its baseline, by `seq` and core digest.
///
/// A client with no held roster cannot tell the issuer's roster from one a
/// stolen release key minted — both carry a valid release signature — so it
/// does not try: the answer is in the binary (`PINNED_ROSTER_DIGEST_HEX`,
/// `PINNED_ROSTER_SEQ` in `mod.rs`), not on the host. Later rosters still
/// chain from it by co-signature (plan §6: approvers join without a wrapper
/// change); only the anchor is pinned. A build cut after a rotation or
/// roster change re-pins the newest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RosterAnchor {
    /// `seq` of the pinned roster (1 for roster v1).
    pub seq: u64,
    /// `core_digest(signed_string(roster))` of the pinned roster: 64
    /// lowercase hex. The digest covers `seq` (a core member); `seq` is
    /// carried separately so a refusal can say which of the two drifted.
    pub core_digest: String,
}

impl RosterAnchor {
    /// Shape-checked: 64 lowercase hex digest (trimmed), `seq >= 1`. `None`
    /// means this build pins no roster — no baseline can be established.
    pub fn new(core_digest: &str, seq: u64) -> Option<RosterAnchor> {
        let core_digest = core_digest.trim();
        (seq >= 1 && is_hex64(core_digest)).then(|| RosterAnchor {
            seq,
            core_digest: core_digest.to_string(),
        })
    }
}

fn roster_members(document: &Value) -> (u64, Vec<Approver>) {
    let seq = document["seq"].as_u64().unwrap_or_default();
    let approvers = document["approvers"]
        .as_array()
        .map(|list| {
            list.iter()
                .map(|a| Approver {
                    key_id: a["key_id"].as_str().unwrap_or_default().to_string(),
                    key: a["key"].as_str().unwrap_or_default().to_string(),
                    pqc_key: a["pqc_key"].as_str().map(str::to_string),
                })
                .collect()
        })
        .unwrap_or_default();
    (seq, approvers)
}

/// §5.3 + §8.2/§8.3 — verify a roster document against the key(s) the client
/// holds and the roster it already trusts.
///
/// * The release signature must be made by `current_key` — or, when a
///   verified rotation named `new_key`, by that key: the issuer re-signs the
///   roster under the new key as the rotation is published (§8.1 step 5), so
///   the client must accept it in the same update that adopts the key.
///   Likewise the release ML-DSA half (v2): its envelope `pqc_key` must be
///   `expected_pqc_key` — or `new_pqc_key`, the key the same rotation names
///   (§12.5/§12.6: the release PQ key is anchored like the Ed25519 one, and
///   the rotation window is the one place the next generation's key may
///   appear). `expected_pqc_key` of `None` refuses every v2 roster: an
///   unanchored ML-DSA half is attacker-chosen, not verified.
/// * The held release key must not appear among the approvers. (A rotation
///   that names an approver key is refused by the manifest step, so the
///   two roles can never merge from either direction.)
/// * `seq` policy against the held roster (`held`):
///     - **none held** — only the pinned anchor (`anchor`) may become the
///       baseline: `seq` and core digest must equal the pin, and no anchor
///       pinned means no baseline. The release signature alone establishes
///       nothing — a stolen release key must not get to pick the approvers
///       on a fresh or reset client (U1).
///     - **lower** — refused (rollback).
///     - **equal** — the approver set must be identical (only the release
///       signature / `issued_at` may differ: a re-sign under a new key).
///     - **higher** — a replacement: it needs co-signatures from distinct
///       members of the *current* roster at the *current* roster's quorum.
///       A release-signed-only replacement is what lets a stolen release key
///       swap in attacker keys and then satisfy both manifest signatures by
///       itself (§8.3).
/// * Any co-signature record present must itself be valid — an invalid
///   record is a refusal, not a skip.
pub fn verify_roster(
    document: &Value,
    current_key: &str,
    new_key: Option<&str>,
    expected_pqc_key: Option<&str>,
    new_pqc_key: Option<&str>,
    held: Option<&Roster>,
    anchor: Option<&RosterAnchor>,
) -> Result<Roster, Refusal> {
    validate_roster(document)?;
    let payload = signed_string(document)?;

    let release = document["signatures"]["release"]
        .as_object()
        .ok_or_else(|| Refusal::new(Step::Roster, "roster has no release signature"))?;
    let key = release["key"].as_str().unwrap_or_default();
    let signature = release["signature"].as_str().unwrap_or_default();
    let signed_by = if key == current_key {
        current_key
    } else if new_key == Some(key) {
        key
    } else {
        return Err(Refusal::new(
            Step::Roster,
            format!("roster was signed by {key}, not the held release key {current_key} (re-sign the roster under the current key)"),
        ));
    };
    if !verify_signature(key, payload.as_bytes(), signature) {
        return Err(Refusal::new(
            Step::Roster,
            "roster release signature INVALID",
        ));
    }
    if is_v2_schema(document["schema"].as_str().unwrap_or_default()) {
        let pqc_key = release["pqc_key"].as_str().unwrap_or_default();
        // §12.5/§12.6: the release ML-DSA key is anchored, not self-asserted.
        // The `pqc_key` lives in the unsigned envelope, so nothing signed
        // vouches for it — the client's pin (or the rotation it verified)
        // must. Without an anchor there is no verification of this half at
        // all, so a v2 roster refuses.
        let anchored = match expected_pqc_key {
            Some(expected) => pqc_key == expected || new_pqc_key == Some(pqc_key),
            None => false,
        };
        if !anchored {
            return Err(Refusal::new(
                Step::Roster,
                match expected_pqc_key {
                    Some(_) => format!(
                        "roster release ML-DSA key {}… is not the anchored release ML-DSA key",
                        pqc_key.get(..16).unwrap_or_default()
                    ),
                    None => "no release ML-DSA key is pinned in this build — a v2 roster cannot verify unanchored".to_string(),
                },
            ));
        }
        if !verify_pqc_signature(
            pqc_key,
            payload.as_bytes(),
            release["pqc_signature"].as_str().unwrap_or_default(),
        ) {
            return Err(Refusal::new(
                Step::Roster,
                "roster ML-DSA release signature INVALID",
            ));
        }
    }

    let (seq, approvers) = roster_members(document);
    if approvers.iter().any(|a| a.key == current_key) {
        return Err(Refusal::new(
            Step::Roster,
            "roster lists a release key as an approver — one key must never satisfy both signatures",
        ));
    }
    let roster = Roster {
        seq,
        approvers,
        signed_by: signed_by.to_string(),
        document: document.clone(),
        core_digest: core_digest(&payload),
    };

    let co_signatures = document["signatures"]["approvers"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let step = Step::Roster;
    let hybrid = is_v2_schema(document["schema"].as_str().unwrap_or_default());
    match held {
        None => {
            // Nothing held: the pinned anchor is the only roster that may
            // become the baseline. Checked before any co-signature record
            // is even looked at — the question "is this the roster the
            // build pins" does not depend on what the document says about
            // itself.
            let anchor = anchor.ok_or_else(|| {
                Refusal::new(
                    step,
                    "no roster anchor is pinned in this build — a baseline cannot be established",
                )
            })?;
            if roster.seq != anchor.seq {
                return Err(Refusal::new(
                    step,
                    format!(
                        "first roster has seq {}, but this build pins seq {} — only the pinned roster may establish trust",
                        roster.seq, anchor.seq
                    ),
                ));
            }
            if roster.core_digest != anchor.core_digest {
                return Err(Refusal::new(
                    step,
                    format!(
                        "first roster core digest {} is not the one pinned in this build ({}) — a roster the release key alone chose cannot establish trust",
                        roster.core_digest, anchor.core_digest
                    ),
                ));
            }
            // The anchor's core is pinned; any co-signature record present
            // is still validated against the roster itself.
            check_approver_signatures(payload.as_bytes(), &co_signatures, &roster, step, hybrid)?;
            Ok(roster)
        }
        Some(held) => {
            if roster.seq < held.seq {
                return Err(Refusal::new(
                    Step::Roster,
                    format!(
                        "roster seq {} is lower than the held roster's seq {} (rollback refused)",
                        roster.seq, held.seq
                    ),
                ));
            }
            if roster.seq == held.seq {
                if roster.approvers != held.approvers {
                    return Err(Refusal::new(
                        Step::Roster,
                        format!(
                            "roster keeps seq {} but changes the approver set — a replacement must raise seq and carry current-approver co-signatures",
                            roster.seq
                        ),
                    ));
                }
                check_approver_signatures(
                    payload.as_bytes(),
                    &co_signatures,
                    &roster,
                    step,
                    hybrid,
                )?;
                return Ok(roster);
            }
            let valid =
                check_approver_signatures(payload.as_bytes(), &co_signatures, held, step, hybrid)?;
            let required = held.required_signatures();
            if valid.len() < required {
                return Err(Refusal::new(
                    Step::Roster,
                    format!(
                        "roster replacement lacks approver co-signatures from the current roster: {} valid, {required} required",
                        valid.len()
                    ),
                ));
            }
            Ok(roster)
        }
    }
}

/// Distinct roster members whose signature over `payload` verifies under
/// exactly the key the roster lists for them. Any record that fails — not a
/// member, a different key, a bad signature, listed twice — refuses the
/// whole document (§6 step 7). `step` names the context in the refusal:
/// manifest approvers, or roster co-signatures. `hybrid` (a v2 document)
/// additionally demands the record's ML-DSA-65 signature verify under the
/// record's `pqc_key`, which must match the key pair the roster lists.
fn check_approver_signatures(
    payload: &[u8],
    records: &[Value],
    roster: &Roster,
    step: Step,
    hybrid: bool,
) -> Result<Vec<String>, Refusal> {
    let refuse = |reason: String| Refusal::new(step, reason);
    let mut valid: Vec<String> = Vec::new();
    for record in records {
        let key_id = record["key_id"].as_str().unwrap_or_default();
        if valid.iter().any(|v| v == key_id) {
            return Err(refuse(format!("'{key_id}' appears more than once")));
        }
        let Some(entry) = roster.approvers.iter().find(|a| a.key_id == key_id) else {
            return Err(refuse(format!("'{key_id}' is not in the roster")));
        };
        let key = record["key"].as_str().unwrap_or_default();
        if key != entry.key {
            return Err(refuse(format!(
                "'{key_id}' signed with {key}; the roster lists {}",
                entry.key
            )));
        }
        let signature = record["signature"].as_str().unwrap_or_default();
        if !verify_signature(key, payload, signature) {
            return Err(refuse(format!("'{key_id}' signature INVALID")));
        }
        if hybrid {
            let pqc_key = record["pqc_key"].as_str().unwrap_or_default();
            if let Some(expected) = &entry.pqc_key {
                if pqc_key != expected {
                    return Err(refuse(format!(
                        "'{key_id}' signed with pqc_key {pqc_key}; the roster lists {expected}"
                    )));
                }
            }
            if !is_pqc_key(pqc_key) {
                return Err(refuse(format!(
                    "'{key_id}' pqc_key must be {PQC_KEY_HEX_LEN} lowercase hex"
                )));
            }
            let pqc_signature = record["pqc_signature"].as_str().unwrap_or_default();
            if !verify_pqc_signature(pqc_key, payload, pqc_signature) {
                return Err(refuse(format!("'{key_id}' ML-DSA signature INVALID")));
            }
        }
        valid.push(key_id.to_string());
    }
    Ok(valid)
}

// ---------------------------------------------------------------------------
// Manifest — the §6 algorithm
// ---------------------------------------------------------------------------

/// One platform artifact of an app release (§4.7): the wrapper build's bytes
/// on the update host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppArtifact {
    /// One of [`APP_TARGETS`].
    pub target: String,
    /// The artifact's path under the host's app route,
    /// `{base}/app/<version>/<path>`.
    pub path: String,
    /// 64 lowercase hex — SHA-256 of the artifact's bytes.
    pub sha256: String,
    /// Artifact length in bytes, `1..=MAX_APP_ARTIFACT_BYTES`.
    pub size: u64,
}

/// The signed app-release section of a manifest (§4.7): a newer build of
/// this wrapper and its per-platform artifacts. It lives inside the signed
/// canonical core, so the release and approver signatures cover it — a
/// tampered artifact list fails verification like any other core edit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRelease {
    /// The advertised wrapper build version (X.Y.Z), independent of the
    /// manifest's content `version`.
    pub version: Version,
    /// Sorted ascending by `target`, unique.
    pub artifacts: Vec<AppArtifact>,
}

impl AppRelease {
    /// The artifact built for `target`, when the release ships one.
    pub fn artifact_for(&self, target: &str) -> Option<&AppArtifact> {
        self.artifacts.iter().find(|a| a.target == target)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    pub path: String,
    pub category: String,
    /// 64 lowercase hex.
    pub sha256: String,
    pub size: u64,
}

/// A manifest document whose core is trusted: release-signed by the held
/// key, approver quorum met against a verified roster.
#[derive(Debug, Clone)]
pub struct Manifest {
    pub version: Version,
    pub issued_at: u64,
    pub security: bool,
    pub categories: Vec<String>,
    pub files: Vec<FileEntry>,
    /// The signed app-release section when the manifest advertises a newer
    /// build of this wrapper (§4.7); `None` for every manifest without it.
    pub app: Option<AppRelease>,
    /// `key_rotation.new_release_key` when present (rotation ⇒ `security`).
    pub new_release_key: Option<String>,
    /// `key_rotation.new_release_pqc_key` when present (v2 rotations name
    /// both halves, §12.4): the next generation's release ML-DSA-65 key,
    /// adopted into the trust store with `new_release_key` (§12.6).
    pub new_release_pqc_key: Option<String>,
    pub core_digest: String,
    /// The roster the approver signatures were counted against.
    pub roster: Roster,
    pub valid_approvers: Vec<String>,
    pub required_approvers: usize,
}

/// What the wrapper does with a trusted manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Newer than installed: download, verify every file, switch.
    Apply,
    /// A rotation at the already-installed version: adopt the key, load nothing.
    AdoptKey,
    /// Same version, no rotation: nothing to do.
    UpToDate,
    /// Carries a category this wrapper does not know: new function = a new
    /// wrapper version. Load nothing, show the badge (plan §3.5). A
    /// `security` manifest lands here too: which notice it becomes — badge or
    /// loud — is the caller's precedence rule (UPD-RT U4); the verifier only
    /// decides what can be loaded.
    NewVersion,
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub action: Action,
    pub manifest: Manifest,
}

/// What a trusted manifest is compared against (UPD-RT U6).
///
/// Two numbers, because they come apart. `installed` is the content in
/// place — equal is not an update, newer is. `floor` is the no-downgrade
/// line, never below `installed`: the newest version any verified manifest
/// has named, so that a corrupt pointer or a wrapper upgrade cannot re-open
/// what the client has already moved past. A manifest at `installed` but
/// under `floor` is refused; one at `floor` but above `installed` is still
/// an update to apply (a security update whose download failed, served again).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Baseline {
    pub installed: Version,
    pub floor: Version,
}

impl Baseline {
    /// A client running `installed` whose trust store has verified up to
    /// `high_water` (nothing yet → `None`).
    pub fn new(installed: Version, high_water: Option<Version>) -> Baseline {
        Baseline {
            installed,
            floor: high_water.map_or(installed, |h| installed.max(h)),
        }
    }

    /// Nothing older than `version` may verify from here on (a chain hop
    /// raises the floor step by step); what the client runs does not move.
    pub fn raising_floor_to(&mut self, version: Version) {
        self.floor = self.floor.max(version);
    }
}

/// MANIFEST.md §6 — the normative algorithm, with the wrapper's policy steps
/// (`version` ordering, known categories) in their places.
///
/// `current_key` is the release key the client holds now; `expected_pqc_key`
/// the release ML-DSA-65 key it anchors (the adopted one, else the binary
/// pin; `None` refuses every v2 document — §12.5/§12.6); `held` the roster
/// it trusts (if any); `anchor` the roster this build pins, consulted only
/// when nothing is held; `baseline` what `version` is compared against.
#[allow(clippy::too_many_arguments)] // the anchored PQ key rides beside the Ed25519 one
pub fn verify_manifest(
    document: &Value,
    roster_document: &Value,
    current_key: &str,
    expected_pqc_key: Option<&str>,
    held: Option<&Roster>,
    anchor: Option<&RosterAnchor>,
    baseline: Baseline,
    known_categories: &[&str],
) -> Result<Decision, Refusal> {
    // 1–2. Structure (§4.1–4.4, §2.4), including the number type-check.
    validate_manifest(document)?;

    // 3. Signed string.
    let payload = signed_string(document)?;

    let new_release_key = document["key_rotation"]["new_release_key"]
        .as_str()
        .map(str::to_string);
    // v2 rotations name both halves (§12.4 — structure enforces the pair);
    // the new PQ key rides the signed core, so the quorum vouches for it
    // before it is ever adopted (§12.6).
    let new_release_pqc_key = document["key_rotation"]["new_release_pqc_key"]
        .as_str()
        .map(str::to_string);

    // 4. Rotation sanity.
    if let Some(new_key) = &new_release_key {
        if new_key == current_key {
            return Err(Refusal::new(
                Step::Rotation,
                "key_rotation names the CURRENT release key (no-op rotation)",
            ));
        }
        if key_problem(new_key).is_some() {
            return Err(Refusal::new(
                Step::Rotation,
                "key_rotation.new_release_key is not a usable ed25519 public key (small-order points and non-canonical encodings are refused)",
            ));
        }
    }

    // 5. Release signature: present, made by the held key, verifies.
    let release = document["signatures"]["release"]
        .as_object()
        .ok_or_else(|| Refusal::new(Step::ReleaseSignature, "no release signature"))?;
    let release_key = release["key"].as_str().unwrap_or_default();
    if release_key != current_key {
        return Err(Refusal::new(
            Step::ReleaseSignature,
            format!("release signature was made by {release_key}, not the held key {current_key}"),
        ));
    }
    if !verify_signature(
        release_key,
        payload.as_bytes(),
        release["signature"].as_str().unwrap_or_default(),
    ) {
        return Err(Refusal::new(
            Step::ReleaseSignature,
            "release signature INVALID",
        ));
    }
    if is_v2_schema(document["schema"].as_str().unwrap_or_default()) {
        let pqc_key = release["pqc_key"].as_str().unwrap_or_default();
        // §12.5/§12.6: the release ML-DSA key is anchored. The manifest's
        // envelope `pqc_key` is unsigned (the core excludes `signatures`),
        // so it must be the key the client pins — the rotation's new key
        // appears in the roster's envelope, never in the retiring
        // generation's own manifest envelope.
        if expected_pqc_key != Some(pqc_key) {
            return Err(Refusal::new(
                Step::ReleaseSignature,
                match expected_pqc_key {
                    Some(_) => format!(
                        "release ML-DSA key {}… is not the anchored release ML-DSA key",
                        pqc_key.get(..16).unwrap_or_default()
                    ),
                    None => "no release ML-DSA key is pinned in this build — a v2 manifest cannot verify unanchored".to_string(),
                },
            ));
        }
        if !verify_pqc_signature(
            pqc_key,
            payload.as_bytes(),
            release["pqc_signature"].as_str().unwrap_or_default(),
        ) {
            return Err(Refusal::new(
                Step::ReleaseSignature,
                "release ML-DSA signature INVALID",
            ));
        }
    }

    // Schema-generation consistency (§4: a v2 manifest must pair with a v2
    // roster, a v1 manifest with a v1 roster).
    let manifest_v2 = is_v2_schema(document["schema"].as_str().unwrap_or_default());
    let roster_v2 = is_v2_schema(roster_document["schema"].as_str().unwrap_or_default());
    if manifest_v2 != roster_v2 {
        return Err(Refusal::new(
            Step::Structure,
            format!(
                "manifest schema generation {} does not match roster schema generation {} — a v2 manifest must pair with a v2 roster, a v1 manifest with a v1 roster",
                if manifest_v2 { "v2" } else { "v1" },
                if roster_v2 { "v2" } else { "v1" }
            ),
        ));
    }

    // 6. Roster under the same key (or the key this verified rotation names);
    //    with nothing held, the pinned anchor only. The release PQ half
    //    anchors the same way: the held key — or, in the rotation window,
    //    the new key the verified manifest's signed core names (§12.6).
    let roster = verify_roster(
        roster_document,
        current_key,
        new_release_key.as_deref(),
        expected_pqc_key,
        new_release_pqc_key.as_deref(),
        held,
        anchor,
    )?;
    if let Some(new_key) = &new_release_key {
        if roster.approvers.iter().any(|a| &a.key == new_key) {
            return Err(Refusal::new(
                Step::Rotation,
                "key_rotation names an approver key — one key must never satisfy both signatures",
            ));
        }
    }

    // 7. Approver signatures over the same signed string.
    let approver_records = document["signatures"]["approvers"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let hybrid = is_v2_schema(document["schema"].as_str().unwrap_or_default());
    let valid_approvers = check_approver_signatures(
        payload.as_bytes(),
        &approver_records,
        &roster,
        Step::Approver,
        hybrid,
    )?;

    // 8. Quorum (§7): fixed logic over the verified roster's size.
    let required_approvers = roster.required_signatures();
    if valid_approvers.len() < required_approvers {
        return Err(Refusal::new(
            Step::Quorum,
            format!(
                "quorum NOT met: {} valid approver signature(s), {required_approvers} required",
                valid_approvers.len()
            ),
        ));
    }

    // Typed core (structure validation guarantees every member's shape).
    let version = Version::parse(document["version"].as_str().unwrap_or_default())
        .ok_or_else(|| Refusal::new(Step::Structure, "manifest.version is not X.Y.Z"))?;
    let manifest = Manifest {
        version,
        issued_at: document["issued_at"].as_u64().unwrap_or_default(),
        security: document["security"].as_bool().unwrap_or(false),
        categories: string_list(&document["categories"]),
        files: document["files"]
            .as_array()
            .map(|list| {
                list.iter()
                    .map(|e| FileEntry {
                        path: e["path"].as_str().unwrap_or_default().to_string(),
                        category: e["category"].as_str().unwrap_or_default().to_string(),
                        sha256: e["sha256"].as_str().unwrap_or_default().to_string(),
                        size: e["size"].as_u64().unwrap_or_default(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        app: match document.get("app") {
            Some(a) => Some(AppRelease {
                version: Version::parse(a["version"].as_str().unwrap_or_default()).ok_or_else(
                    || Refusal::new(Step::Structure, "manifest.app.version is not X.Y.Z"),
                )?,
                artifacts: a["artifacts"]
                    .as_array()
                    .map(|list| {
                        list.iter()
                            .map(|e| AppArtifact {
                                target: e["target"].as_str().unwrap_or_default().to_string(),
                                path: e["path"].as_str().unwrap_or_default().to_string(),
                                sha256: e["sha256"].as_str().unwrap_or_default().to_string(),
                                size: e["size"].as_u64().unwrap_or_default(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
            }),
            None => None,
        },
        new_release_key,
        new_release_pqc_key,
        core_digest: core_digest(&payload),
        roster,
        valid_approvers,
        required_approvers,
    };

    // Version ordering + no-downgrade (§10; plan §3.5), then the action.
    let action = action_for(&manifest, baseline, known_categories)?;

    // 10. All passed: the core is trusted.
    Ok(Decision { action, manifest })
}

/// What the wrapper does with a trusted manifest, given the [`Baseline`] it
/// was verified against: no-downgrade (§10; plan §3.5), version ordering and
/// the known-category rule (plan §3.5). Below the floor is refused outright
/// — a rotation included (§8.2). Equal to the installed version is not an
/// update: the only thing it may still carry is a rotation, which adopts the
/// key without touching content (a version label never maps to two content
/// sets). Shared by the ordinary path and the last hop of a chain walk,
/// which may have verified the manifest against a floor the walk raised.
pub fn action_for(
    manifest: &Manifest,
    baseline: Baseline,
    known_categories: &[&str],
) -> Result<Action, Refusal> {
    if manifest.version < baseline.floor {
        let reason = if baseline.floor > baseline.installed {
            format!(
                "downgrade refused: manifest {} is older than the newest version this client has verified ({})",
                manifest.version, baseline.floor
            )
        } else {
            format!(
                "downgrade refused: manifest {} is older than the installed {}",
                manifest.version, baseline.installed
            )
        };
        return Err(Refusal::new(Step::Version, reason));
    }
    Ok(if manifest.version == baseline.installed {
        if manifest.new_release_key.is_some() {
            Action::AdoptKey
        } else {
            Action::UpToDate
        }
    } else {
        // 9. Categories must be within the wrapper's built-in set.
        let unknown = manifest
            .categories
            .iter()
            .any(|c| !known_categories.contains(&c.as_str()));
        if unknown {
            Action::NewVersion
        } else {
            Action::Apply
        }
    })
}

/// One hop of the rotation chain (MANIFEST.md §8.2, step bundles): a step
/// bundle's `manifest.json` + `roster.json` verified under the key and
/// roster the client holds *at that step*, exactly as [`verify_manifest`]
/// does — with the chain floor (the client's own floor, raised to each
/// hop's version) in place of the installed version, so a step can never be
/// older than one before it. `held` is what the previous hop established,
/// or `None` at the anchor (then only [`RosterAnchor`] may become the
/// baseline, which is why the first step must carry the anchor's roster).
///
/// The rules a hop adds on top of [`verify_manifest`]:
///
/// * it must advance trust — a step that rotates nothing and leaves the
///   roster's core digest as it was is not a step, whatever the index says;
/// * a rotation's roster must be signed by the **new** key. The ordinary
///   path accepts the retiring key's roster with a rotation (it is the key
///   the client holds); a step bundle may not carry one, because the client
///   leaves the hop holding that roster *and* the new key — a roster that
///   no longer verifies under the key it holds would refuse every later
///   document and strand the client (§8.1 step 5: re-sign at rotation).
#[allow(clippy::too_many_arguments)] // the anchored PQ key rides beside the Ed25519 one
pub fn verify_chain_hop(
    manifest_bytes: &[u8],
    roster_bytes: &[u8],
    current_key: &str,
    expected_pqc_key: Option<&str>,
    held: Option<&Roster>,
    anchor: Option<&RosterAnchor>,
    baseline: Baseline,
    known_categories: &[&str],
) -> Result<Decision, Refusal> {
    let manifest = parse_manifest_document(manifest_bytes)?;
    let roster = parse_roster_document(roster_bytes)?;
    let decision = verify_manifest(
        &manifest,
        &roster,
        current_key,
        expected_pqc_key,
        held,
        anchor,
        baseline,
        known_categories,
    )?;
    let held_digest = held
        .map(|r| r.core_digest.as_str())
        .or_else(|| anchor.map(|a| a.core_digest.as_str()));
    if decision.manifest.new_release_key.is_none()
        && held_digest == Some(decision.manifest.roster.core_digest.as_str())
    {
        return Err(Refusal::new(
            Step::Chain,
            "the step changes neither the release key nor the roster — not a step",
        ));
    }
    if let Some(new_key) = &decision.manifest.new_release_key {
        if decision.manifest.roster.signed_by != *new_key {
            return Err(Refusal::new(
                Step::Chain,
                format!(
                    "rotation {} names key {new_key}, but its roster is signed by {current_key} — re-sign the roster under the new key (§8.1 step 5), or the client leaves this step with a roster its new key cannot verify",
                    decision.manifest.version
                ),
            ));
        }
    }
    Ok(decision)
}

/// `schema` of `steps/index.json` — the rotation chain's navigation data
/// (§8.2 step bundles). Unsigned by design: the index is never trusted for
/// anything a signature can decide, because the walk verifies every hop
/// under the client's own held key and roster.
pub const STEPS_SCHEMA: &str = "caw-update-steps/v1";
const STEPS_DOCUMENT_KEYS: &[&str] = &["schema", "steps"];
const STEP_ENTRY_KEYS: &[&str] = &[
    "n",
    "from_release_key",
    "from_roster_digest",
    "to_release_key",
    "to_roster_digest",
];

/// One published trust transition: the key and roster a client must hold
/// to verify step `n`, and what it holds afterwards. Step 0 is the anchor
/// (the binary's pins) and is never listed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepEntry {
    pub n: u64,
    pub from_release_key: String,
    pub from_roster_digest: String,
    pub to_release_key: String,
    pub to_roster_digest: String,
}

/// A parsed `steps/index.json`: a contiguous chain from step 1.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StepsIndex {
    pub steps: Vec<StepEntry>,
}

impl StepsIndex {
    /// The step a client at `(key, roster digest)` takes next — the one
    /// whose from-state is that — as an index into [`StepsIndex::steps`].
    pub fn position(&self, key: &str, roster_digest: &str) -> Option<usize> {
        self.steps
            .iter()
            .position(|s| s.from_release_key == key && s.from_roster_digest == roster_digest)
    }

    /// Is `(key, roster digest)` the newest step's to-state?
    pub fn is_final_state(&self, key: &str, roster_digest: &str) -> bool {
        self.steps
            .last()
            .is_some_and(|s| s.to_release_key == key && s.to_roster_digest == roster_digest)
    }
}

/// `steps/index.json`, strictly: exact keys, JSON-int step numbers
/// contiguous from 1, lowercase-hex keys and digests, every entry a real
/// transition, each entry starting where the previous one ended, and no
/// state left twice. Nothing here establishes trust — a lying index costs
/// a client a refusal, never a false acceptance — but an index that
/// violates its own shape describes a chain the issuer did not publish
/// (`update_pack.py validate_steps_index` is the same rule on the issuing
/// side), so it is refused like any other malformed document.
pub fn parse_steps_index(bytes: &[u8]) -> Result<StepsIndex, Refusal> {
    let doc = parse_document(bytes, STEPS_SCHEMA)?;
    let probs = steps_index_problems(&doc);
    if !probs.is_empty() {
        return Err(Refusal::new(Step::Structure, probs.join("; ")));
    }
    let steps = doc["steps"]
        .as_array()
        .map(|list| {
            list.iter()
                .map(|e| StepEntry {
                    n: e["n"].as_u64().unwrap_or_default(),
                    from_release_key: text(e, "from_release_key"),
                    from_roster_digest: text(e, "from_roster_digest"),
                    to_release_key: text(e, "to_release_key"),
                    to_roster_digest: text(e, "to_roster_digest"),
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(StepsIndex { steps })
}

fn text(entry: &Value, key: &str) -> String {
    entry[key].as_str().unwrap_or_default().to_string()
}

fn steps_index_problems(doc: &Value) -> Vec<String> {
    let mut probs = Vec::new();
    let Some(obj) = exact_keys(
        doc,
        STEPS_DOCUMENT_KEYS,
        STEPS_DOCUMENT_KEYS,
        "steps index",
        &mut probs,
    ) else {
        return probs;
    };
    if obj.get("schema").and_then(Value::as_str) != Some(STEPS_SCHEMA) {
        probs.push(format!("steps index.schema must be {STEPS_SCHEMA}"));
    }
    let Some(steps) = obj.get("steps").and_then(Value::as_array) else {
        probs.push("steps index.steps must be a list".to_string());
        cross_serializer_problems(doc, "steps index", &mut probs);
        return probs;
    };
    let mut previous_to: Option<(&str, &str)> = None;
    let mut from_states: Vec<(&str, &str)> = Vec::new();
    for (i, entry) in steps.iter().enumerate() {
        let where_ = format!("steps index.steps[{i}]");
        let Some(e) = exact_keys(entry, STEP_ENTRY_KEYS, STEP_ENTRY_KEYS, &where_, &mut probs)
        else {
            continue;
        };
        let n_ok =
            is_json_int(e.get("n")) && e.get("n").and_then(Value::as_u64) == Some(i as u64 + 1);
        if !n_ok {
            probs.push(format!(
                "{where_}.n must be the step number {} (steps are contiguous from 1; step 0 is the anchor)",
                i + 1
            ));
        }
        let hex = |k: &str| e.get(k).and_then(Value::as_str).is_some_and(is_hex64);
        for key in STEP_ENTRY_KEYS.iter().skip(1) {
            if !hex(key) {
                probs.push(format!("{where_}.{key} must be 64 lowercase hex"));
            }
        }
        // `Value` indexing panics on a missing key and this runs *during*
        // validation, on untrusted shape: every member is read defensively.
        let member = |k: &str| e.get(k).and_then(Value::as_str).unwrap_or_default();
        let from_key = member("from_release_key");
        let from_digest = member("from_roster_digest");
        let to_key = member("to_release_key");
        let to_digest = member("to_roster_digest");
        if from_key == to_key && from_digest == to_digest {
            probs.push(format!(
                "{where_} changes neither the release key nor the roster — not a step"
            ));
        }
        if let Some((prev_key, prev_digest)) = previous_to {
            if (from_key, from_digest) != (prev_key, prev_digest) {
                probs.push(format!(
                    "{where_} starts from a state the previous step does not end at (chain broken between steps {i} and {})",
                    i + 1
                ));
            }
        }
        // A client's position in the chain is its (key, roster digest):
        // that lookup must have exactly one answer, or a hostile index
        // could send a client that has already been round a loop back
        // along it — re-adopting keys it had legitimately rotated past.
        let seen = (from_key, from_digest);
        if from_states.contains(&seen) {
            probs.push(format!(
                "{where_} starts from a state an earlier step already left — a chain never revisits a state"
            ));
        }
        from_states.push(seen);
        previous_to = Some((to_key, to_digest));
    }
    cross_serializer_problems(doc, "steps index", &mut probs);
    probs
}

fn string_list(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
