//! Web dashboard auth subsystem (WD-2): the two independently-enabled
//! unlock methods for the local web dashboard — an Argon2id password and
//! WebAuthn ES256 security-key credentials — plus the in-memory ceremony
//! state they mint (single-use challenges, session tokens, the one-time
//! registration window, per-source password rate limiting).
//!
//! Trust split (the operator-approved design): the Tauri window is the
//! ONLY writer of auth configuration — the Settings dialog sets/removes
//! the password and lists/removes registered keys. The web side can only
//! UNLOCK with what is configured, and can only ADD a key while holding a
//! one-time registration token minted by the Tauri window (10-minute,
//! single-use, never persisted). Neither method enabled → the WD-1
//! bootstrap-token behavior is preserved exactly (back-compat).
//!
//! On-disk state (both 0600, both in the app data dir):
//! - `web_dashboard_auth.json` — `{version, salt, hash, m_cost, t_cost,
//!   p_cost}` for the Argon2id password. The hash NEVER appears in
//!   settings.json, a view, a log line, or an error string.
//! - `web_dashboard_keys.json` — a bare JSON array of
//!   `{credential_id, pubkey_cose, rp_id, label, created_at}`. Nothing
//!   brute-able: only public keys and opaque ids.
//!
//! In-memory state (AuthStore) dies with the app session: challenges are
//! single-use with a 60 s expiry, sessions carry a TTL that defaults to
//! 8 h (env-overridable within a hard cap) and evaporate on exit, and the
//! registration window is a single slot replaced on every mint.
//!
//! WebAuthn specifics this implementation pins down:
//! - ES256 (COSE alg -7, P-256) only — universal authenticator support.
//! - `userVerification: 'preferred'` — a touch suffices, no PIN forced.
//! - rpId is DERIVED from the request Host (host gate already ran) and
//!   stored PER credential: localhost vs the tailscale host are distinct
//!   RPs by design, so a key minted through one origin is dead on the
//!   other. Raw-IP hosts (127.0.0.1) are refused for REGISTRATION with a
//!   pointer to localhost — browsers reject IP RP IDs, so minting options
//!   that could never complete would just be a confusing failure.
//! - The COSE/CBOR reader below is a minimal, canonical-encoding-only
//!   parser: indefinite lengths, floats and non-minimal ints are refused
//!   fail-closed (authenticators emit canonical CTAP2 CBOR). It only
//!   ever extracts byte spans; every security decision (rpIdHash match,
//!   UP flag, ES256 signature over `authData ‖ SHA256(clientDataJSON)`)
//!   is made over RAW bytes with `p256`, independent of parser internals.
//!
//! Auth failures never echo the attempted value: logs name the failure
//! class and the source address, bodies carry a uniform
//! `{"ok":false,"error":"invalid credentials"}`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// Argon2id password file, next to settings.json in the app data dir.
pub const AUTH_FILE: &str = "web_dashboard_auth.json";
/// WebAuthn credential store (bare JSON array), same protection class.
pub const KEYS_FILE: &str = "web_dashboard_keys.json";

pub fn auth_path(dir: &Path) -> PathBuf {
    dir.join(AUTH_FILE)
}

pub fn keys_path(dir: &Path) -> PathBuf {
    dir.join(KEYS_FILE)
}

/// b64url engine + helpers — unpadded RFC 4648 §5 on ENCODE. Decode
/// padding mode is Indifferent because blobs crossing the ceremony wire
/// (clientDataJSON, signatures, ids) come from JS-side encoders whose
/// output length is not always a multiple of 4.
fn b64_engine() -> base64::engine::GeneralPurpose {
    use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
    GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_encode_padding(false)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    )
}

pub(crate) fn b64url_encode(data: &[u8]) -> String {
    b64_engine().encode(data)
}

pub(crate) fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    b64_engine().decode(s.trim()).ok()
}

/// Constant-time-enough byte comparison (byte-wide XOR fold, no early
/// exit). Lengths leak; the compared values are fixed-length by
/// construction (hash outputs, rpIdHashes, token bytes).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn random_32_hex() -> Option<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(b64url_encode(&bytes))
}

fn write_0600_json(path: &Path, json: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("could not create app data dir: {e}"))?;
    }
    std::fs::write(path, json).map_err(|e| format!("could not write {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Password (Argon2id)
// ---------------------------------------------------------------------------

const PW_VERSION: u32 = 1;
const PW_SALT_LEN: usize = 16;
const PW_HASH_LEN: usize = 32;
/// Upper bound on a stored m_cost so a corrupted (or hand-tampered) auth
/// file can never push the next verify into minutes of RAM grinding. The
/// file is 0600 user-owned — this bounds accidents, not attackers.
const PW_MAX_M_COST: u32 = 1 << 20;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPassword {
    version: u32,
    /// b64url salt (16 random bytes).
    salt: String,
    /// b64url Argon2id output (32 bytes).
    hash: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
}

/// Is a usable password configured? (View + unlock path. The MIDDLEWARE's
/// lock decision uses `auth_gate_active`, which fails CLOSED on a corrupt
/// file instead of silently degrading to bootstrap-token-only.)
pub fn password_present(dir: &Path) -> bool {
    match std::fs::read_to_string(auth_path(dir)) {
        Ok(text) => serde_json::from_str::<StoredPassword>(&text)
            .map(|s| s.version == PW_VERSION)
            .unwrap_or(false),
        Err(_) => false,
    }
}

/// Fail-closed lock-state for the middleware: true while ANY auth
/// artifact exists on disk. Exists-based (not parse-based) so a corrupt
/// file can never silently reopen bootstrap-token access to the data
/// routes; the operator recovers through the Tauri window (set a fresh
/// password / remove the broken key list), the designed escape hatch.
pub fn auth_gate_active(dir: &Path) -> bool {
    auth_path(dir).exists() || keys_path(dir).exists()
}

/// EXACT api-key semantics (`write_llm_key`), by card requirement:
/// `Some(non-empty)` = set (trimmed), `Some("")` = remove (whitespace-only
/// trims to "" and removes too), `None` = untouched no-op.
pub fn set_password(dir: &Path, password: Option<&str>) -> Result<(), String> {
    let path = auth_path(dir);
    match password.map(str::trim) {
        None => Ok(()),
        Some("") => {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("could not remove auth file: {e}"))?;
            }
            Ok(())
        }
        Some(pw) => {
            if pw.chars().count() < PW_MIN_LEN {
                return Err(format!(
                    "dashboard password must be at least {PW_MIN_LEN} characters"
                ));
            }
            use argon2::{Algorithm, Argon2, Params, Version};
            let mut salt = [0u8; PW_SALT_LEN];
            getrandom::fill(&mut salt).map_err(|e| format!("salt RNG failed: {e}"))?;
            let params = Params::default();
            let (m_cost, t_cost, p_cost) = (params.m_cost(), params.t_cost(), params.p_cost());
            let mut out = [0u8; PW_HASH_LEN];
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(pw.as_bytes(), &salt, &mut out)
                .map_err(|_| "password hashing failed".to_string())?;
            let stored = StoredPassword {
                version: PW_VERSION,
                salt: b64url_encode(&salt),
                hash: b64url_encode(&out),
                m_cost,
                t_cost,
                p_cost,
            };
            let json = serde_json::to_string(&stored).map_err(|e| e.to_string())?;
            write_0600_json(&path, &json)
        }
    }
}

/// Verify an attempted password. Returns false on any mismatch, absent
/// file, or corrupt file — never on a panic, never with a message. The
/// comparison is constant-time over fixed-length hash outputs.
pub fn verify_password(dir: &Path, attempt: &str) -> bool {
    let stored: StoredPassword = match std::fs::read_to_string(auth_path(dir))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
    {
        Some(s) => s,
        None => return false,
    };
    if stored.version != PW_VERSION
        || stored.m_cost == 0
        || stored.m_cost > PW_MAX_M_COST
        || stored.t_cost == 0
        || stored.t_cost > 64
        || stored.p_cost == 0
        || stored.p_cost > 8
    {
        return false;
    }
    let (Some(salt), Some(expected)) = (b64url_decode(&stored.salt), b64url_decode(&stored.hash))
    else {
        return false;
    };
    if salt.len() < 8 || expected.len() != PW_HASH_LEN {
        return false;
    }
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = match Params::new(
        stored.m_cost,
        stored.t_cost,
        stored.p_cost,
        Some(PW_HASH_LEN),
    ) {
        Ok(p) => p,
        Err(_) => return false,
    };
    let mut out = [0u8; PW_HASH_LEN];
    if Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(attempt.as_bytes(), &salt, &mut out)
        .is_err()
    {
        return false;
    }
    ct_eq(&out, &expected)
}

// ---------------------------------------------------------------------------
// WebAuthn credentials (ES256 / P-256)
// ---------------------------------------------------------------------------

/// One registered security key. `credential_id` and `pubkey_cose` are
/// b64url (the COSE bytes are the raw CBOR map as the authenticator
/// emitted it). `rp_id` is per-credential BY DESIGN: localhost and the
/// tailscale host are distinct relying parties, so a credential is bound
/// to the origin it was minted through.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredCredential {
    pub credential_id: String,
    pub pubkey_cose: String,
    pub rp_id: String,
    pub label: String,
    pub created_at: i64,
}

pub fn list_credentials(dir: &Path) -> Vec<StoredCredential> {
    match std::fs::read_to_string(keys_path(dir)) {
        Ok(text) => serde_json::from_str::<Vec<StoredCredential>>(&text).unwrap_or_else(|e| {
            eprintln!("web dashboard key file is corrupt and will be ignored: {e}");
            Vec::new()
        }),
        Err(_) => Vec::new(),
    }
}

pub fn store_credential(dir: &Path, cred: StoredCredential) -> Result<(), String> {
    let mut keys = list_credentials(dir);
    if keys.iter().any(|k| k.credential_id == cred.credential_id) {
        return Err("credential is already registered".to_string());
    }
    keys.push(cred);
    let json = serde_json::to_string(&keys).map_err(|e| e.to_string())?;
    write_0600_json(&keys_path(dir), &json)
}

/// Remove by credential id. Returns false when the id is unknown. This is
/// the trust-anchor escape hatch: the Tauri window can remove a key
/// WITHOUT the key being present (lost-Yubikey recovery). Removing the
/// LAST key deletes the file, so the exists-based middleware gate
/// (`auth_gate_active`) stays coherent: file exists ⇒ at least one
/// credential is live.
pub fn remove_credential(dir: &Path, credential_id: &str) -> Result<bool, String> {
    let mut keys = list_credentials(dir);
    let before = keys.len();
    keys.retain(|k| k.credential_id != credential_id);
    if keys.len() == before {
        return Ok(false);
    }
    if keys.is_empty() {
        if keys_path(dir).exists() {
            std::fs::remove_file(keys_path(dir))
                .map_err(|e| format!("could not remove key file: {e}"))?;
        }
        return Ok(true);
    }
    let json = serde_json::to_string(&keys).map_err(|e| e.to_string())?;
    write_0600_json(&keys_path(dir), &json)?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Minimal canonical CBOR reader (WebAuthn shapes only)
// ---------------------------------------------------------------------------

/// A parsed CBOR item. Byte/text slices borrow the input. Only what
/// WebAuthn structures contain is representable; everything else
/// (floats, tags, indefinite lengths, 28–30 length forms) is REFUSED
/// fail-closed — authenticators emit canonical CTAP2 CBOR, and anything
/// outside that vocabulary is not worth guessing at.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Cbor<'a> {
    UInt(u64),
    /// Negative int −1−n (COSE alg/crv labels).
    NInt(u64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Cbor<'a>>),
    Map(Vec<(Cbor<'a>, Cbor<'a>)>),
    Simple(u8),
}

/// Max nesting depth for containers — real WebAuthn structures sit at
/// depth ≤ 3; this bounds recursive-descent on hostile input.
const CBOR_MAX_DEPTH: usize = 8;
/// Max input the reader will look at (attestation objects are ≤ a few KiB).
const CBOR_MAX_INPUT: usize = 64 * 1024;

/// Parse one CBOR item at `off`. Returns the item and the total number of
/// bytes consumed (so callers can slice the authData tail after the
/// embedded COSE key). Enforces canonical/minimal int encodings.
pub(crate) fn cbor_parse(input: &[u8]) -> Option<(Cbor<'_>, usize)> {
    if input.len() > CBOR_MAX_INPUT {
        return None;
    }
    cbor_at(input, 0, 0)
}

fn cbor_at(input: &[u8], off: usize, depth: usize) -> Option<(Cbor<'_>, usize)> {
    if depth > CBOR_MAX_DEPTH || off >= input.len() {
        return None;
    }
    let initial = input[off];
    let major = initial >> 5;
    let ai = (initial & 0x1f) as u64;
    // Decode the argument per the additional-info form, enforcing
    // canonical minimality (ai 24/25/26/27 must carry a value too large
    // for the shorter form).
    let arg: u64 = match ai {
        0..=23 => ai,
        24 => {
            let v = *input.get(off + 1)? as u64;
            if v < 24 {
                return None;
            }
            v
        }
        25 => {
            if off + 3 > input.len() {
                return None;
            }
            let v = u64::from_be_bytes([0, 0, 0, 0, 0, 0, input[off + 1], input[off + 2]]);
            if v < 0x100 {
                return None;
            }
            v
        }
        26 => {
            if off + 5 > input.len() {
                return None;
            }
            let mut b = [0u8; 8];
            b[4..].copy_from_slice(&input[off + 1..off + 5]);
            let v = u64::from_be_bytes(b);
            if v < 0x1_0000 {
                return None;
            }
            v
        }
        27 => {
            if off + 9 > input.len() {
                return None;
            }
            let mut b = [0u8; 8];
            b.copy_from_slice(&input[off + 1..off + 9]);
            v_if_canonical_u64(b)?
        }
        // 28–30 are unassigned; 31 is indefinite length / break — refused.
        _ => return None,
    };
    let head = off
        + 1
        + match ai {
            0..=23 => 0,
            24 => 1,
            25 => 2,
            26 => 4,
            _ => 8,
        };
    match major {
        0 => Some((Cbor::UInt(arg), head)),
        1 => Some((Cbor::NInt(arg), head)),
        2 => {
            let end = head.checked_add(arg as usize)?;
            if end > input.len() {
                return None;
            }
            Some((Cbor::Bytes(&input[head..end]), end))
        }
        3 => {
            let end = head.checked_add(arg as usize)?;
            if end > input.len() {
                return None;
            }
            let text = std::str::from_utf8(&input[head..end]).ok()?;
            Some((Cbor::Text(text), end))
        }
        4 => {
            let mut pos = head;
            let mut items = Vec::new();
            for _ in 0..arg {
                let (item, used) = cbor_at(input, pos, depth + 1)?;
                items.push(item);
                pos = used;
            }
            Some((Cbor::Array(items), pos))
        }
        5 => {
            let mut pos = head;
            let mut pairs = Vec::new();
            for _ in 0..arg {
                let (key, used_k) = cbor_at(input, pos, depth + 1)?;
                let (val, used_v) = cbor_at(input, used_k, depth + 1)?;
                pairs.push((key, val));
                pos = used_v;
            }
            Some((Cbor::Map(pairs), pos))
        }
        7 => match ai {
            20 => Some((Cbor::Simple(20), head)),
            21 => Some((Cbor::Simple(21), head)),
            22 | 23 => Some((Cbor::Simple(ai as u8), head)),
            // Floats and the two-byte simple forms: not in the vocabulary.
            _ => None,
        },
        _ => None,
    }
}

/// u64 from BE bytes, refusing a non-minimal encoding of values that fit
/// the shorter forms (a canonical encoder never emits those).
fn v_if_canonical_u64(b: [u8; 8]) -> Option<u64> {
    let v = u64::from_be_bytes(b);
    if v <= u64::from(u32::MAX) {
        return None;
    }
    Some(v)
}

/// The COSE_Key EC2 P-256 public key: `{1: 2 (kty EC2), 3: -7 (alg ES256),
/// -1: 1 (crv P-256), -2: x[32], -3: y[32]}`. Anything else — RSA, OKP,
/// other curves, other algs, missing coordinates — is refused: the card
/// pins ES256 for universal authenticator support.
pub(crate) struct CoseP256 {
    pub x: [u8; 32],
    pub y: [u8; 32],
}

/// Parse a COSE EC2 P-256 key from raw CBOR bytes.
pub(crate) fn cose_p256_from_bytes(cose: &[u8]) -> Option<CoseP256> {
    let (item, _) = cbor_parse(cose)?;
    let Cbor::Map(pairs) = item else { return None };
    let mut x: Option<&[u8]> = None;
    let mut y: Option<&[u8]> = None;
    let mut saw_kty_ec2 = false;
    let mut saw_alg_es256 = false;
    let mut saw_crv_p256 = false;
    for (k, v) in pairs {
        match (k, v) {
            (Cbor::UInt(1), Cbor::UInt(2)) => saw_kty_ec2 = true,
            (Cbor::UInt(3), Cbor::NInt(6)) => saw_alg_es256 = true, // -7
            (Cbor::NInt(0), Cbor::UInt(1)) => saw_crv_p256 = true,  // -1
            (Cbor::NInt(1), Cbor::Bytes(bs)) => x = Some(bs),       // -2
            (Cbor::NInt(2), Cbor::Bytes(bs)) => y = Some(bs),       // -3
            _ => {}
        }
    }
    if !saw_kty_ec2 || !saw_alg_es256 || !saw_crv_p256 {
        return None;
    }
    let (Some(xb), Some(yb)) = (x, y) else {
        return None;
    };
    if xb.len() != 32 || yb.len() != 32 {
        return None;
    }
    let mut xr = [0u8; 32];
    let mut yr = [0u8; 32];
    xr.copy_from_slice(xb);
    yr.copy_from_slice(yb);
    Some(CoseP256 { x: xr, y: yr })
}

/// authData layout constants (CTAP2): rpIdHash(32) ‖ flags(1) ‖
/// signCount(4) ‖ [attestedCredentialData: aaguid(16) ‖ credIdLen(2) ‖
/// credId ‖ COSE key] ‖ [extensions].
pub(crate) const AUTH_DATA_MIN: usize = 37;
pub(crate) const FLAG_UP: u8 = 0x01;

pub(crate) fn auth_data_rp_id_hash(auth_data: &[u8]) -> Option<&[u8]> {
    auth_data.get(0..32)
}

pub(crate) fn auth_data_user_present(auth_data: &[u8]) -> bool {
    auth_data.get(32).map(|f| f & FLAG_UP != 0).unwrap_or(false)
}

/// Extract (credential_id, COSE key bytes) from attestedCredentialData.
/// The COSE map's consumed length is authoritative: an extensions section
/// (flags bit 7) may follow it and is ignored.
pub(crate) fn extract_attested(auth_data: &[u8]) -> Option<(&[u8], &[u8])> {
    if auth_data.len() < AUTH_DATA_MIN {
        return None;
    }
    let cred_len_off = 37 + 16;
    let len_bytes = auth_data.get(cred_len_off..cred_len_off + 2)?;
    let cred_len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    let cred_off = cred_len_off + 2;
    let cred_end = cred_off.checked_add(cred_len)?;
    let cred_id = auth_data.get(cred_off..cred_end)?;
    let cose = auth_data.get(cred_end..)?;
    let (_, consumed) = cbor_parse(cose)?;
    Some((cred_id, &cose[..consumed]))
}

/// Pull `authData` (raw bytes) out of a CBOR attestation object
/// (`{fmt: …, authData: bstr, attStmt: …}`). The format string and
/// attestation statement are deliberately NOT verified — the card requests
/// `attestation: "none"`, and the trust anchor for registration is the
/// Tauri-minted one-time token plus an unlocked session, not an attestation
/// certificate chain.
pub(crate) fn attestation_auth_data(attestation_object: &[u8]) -> Option<&[u8]> {
    let (item, _) = cbor_parse(attestation_object)?;
    let Cbor::Map(pairs) = item else { return None };
    for (k, v) in pairs {
        if k == Cbor::Text("authData") {
            if let Cbor::Bytes(bs) = v {
                return Some(bs);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// rpId derivation
// ---------------------------------------------------------------------------

/// rpId from the request's Host header (the host gate has already allowed
/// it): lowercase, port stripped. `None` for raw IP hosts — browsers
/// refuse IP RP IDs, so a registration minted for one could never
/// complete; callers refuse with a pointer to `localhost` instead.
pub(crate) fn rp_id_from_host(host: &str) -> Option<String> {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() {
        return None;
    }
    let bare = match h.rsplit_once(':') {
        Some((left, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => left,
        _ => h.as_str(),
    };
    if bare.is_empty() || bare.contains(':') || bare.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    Some(bare.to_string())
}

// ---------------------------------------------------------------------------
// AuthStore — the in-memory ceremony state
// ---------------------------------------------------------------------------

/// Registration window length (the card's "one-time 10-minute window").
pub const REGISTRATION_WINDOW_MS: u64 = 10 * 60 * 1000;
/// Unlock-challenge lifetime.
pub const CHALLENGE_TTL_MS: u64 = 60 * 1000;
pub const DEFAULT_SESSION_TTL_MS: u64 = 8 * 60 * 60 * 1000;
pub const MIN_SESSION_TTL_MS: u64 = 60 * 1000;
pub const MAX_SESSION_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Env override for the session TTL, clamped into
/// [MIN_SESSION_TTL_MS, MAX_SESSION_TTL_MS] (default 8 h).
pub const SESSION_TTL_ENV: &str = "LH_WEB_SESSION_TTL_SECS";
/// Minimum accepted dashboard password length on the SET path (WD-F3).
/// The unlock limiter is the only defence against an online brute-force,
/// so a 1-char or 4-digit secret would make even a steep limiter moot.
/// Removal stays exempt: `Some("")` (and whitespace-only, which trims to
/// it) must keep deleting whatever is stored.
pub const PW_MIN_LEN: usize = 8;
/// Password rate limiter: growing delay per source, 1 s → 2 s → 4 s …
/// capped at 5 min (≈288 guesses/day against a static secret). The gate
/// runs BEFORE the Argon2 verify so a locked-out source never gets fresh
/// hashing work out of us.
pub const PW_GATE_BASE_MS: u64 = 1000;
pub const PW_GATE_FACTOR: u32 = 2;
pub const PW_GATE_MAX_MS: u64 = 300_000; // was 30_000: WD-F3 raised the ceiling
/// Challenge-table and rate-table bounds (both are pruned; the caps only
/// matter under hostile churn that never expires entries).
const CHALLENGE_CAP: usize = 64;
const PW_SOURCE_CAP: usize = 1024;
/// Operator-handoff code lifetime (CAW-BRIDGE-2). The same 60 s the console
/// enforces at redemption — it validates against ITS deposit-time clock, so
/// this TTL is bookkeeping: the code is consumed (or destroyed) within the
/// request that minted it, and anything that somehow lingers expires here.
pub const HANDOFF_TTL_MS: u64 = 60 * 1000;
/// Handoff-table bound (same hostile-churn rationale as CHALLENGE_CAP; the
/// route mints at most one code per click, so this rarely fills).
const HANDOFF_CAP: usize = 16;

#[derive(Debug)]
struct RegWindow {
    token: String,
    expires_ms: u64,
}

#[derive(Debug, Clone)]
struct SourceRecord {
    consecutive_failures: u32,
    last_failure_ms: u64,
}

/// Ceremony state shared by the axum routes and the Tauri Settings
/// commands. Everything lives in memory: challenges, sessions and the
/// registration window are dead the moment the app exits, while the
/// password hash and the credential list are re-read from their 0600
/// files on every use (so Tauri-side edits apply to the running listener
/// immediately, with no cache to invalidate).
pub struct AuthStore {
    session_ttl_ms: u64,
    /// challenge (hex) → expiry (ms). Keys are single-use: consuming pops.
    challenges: Mutex<HashMap<String, u64>>,
    /// operator handoff code (hex) → expiry (ms). Single-use like the
    /// challenges: minted per handoff request, popped once the deposit
    /// lands — or destroyed when it fails, so a code never rides twice.
    handoff_codes: Mutex<HashMap<String, u64>>,
    /// session token (hex) → expiry (ms).
    sessions: Mutex<HashMap<String, u64>>,
    registration: Mutex<Option<RegWindow>>,
    /// source → password-failure record.
    pw_gate: Mutex<HashMap<String, SourceRecord>>,
}

impl AuthStore {
    /// Production constructor: session TTL from the env (clamped), or the
    /// 8 h default.
    pub fn new() -> AuthStore {
        AuthStore {
            session_ttl_ms: session_ttl_from_env(),
            challenges: Mutex::new(HashMap::new()),
            handoff_codes: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
            registration: Mutex::new(None),
            pw_gate: Mutex::new(HashMap::new()),
        }
    }

    // ---- challenges (unlock ceremony, 60 s, single-use) ----

    /// Mint an unlock challenge. Returns b64url(32 random bytes); the
    /// caller puts the same bytes into the ceremony and the browser echoes
    /// them back inside clientDataJSON.
    pub(crate) fn mint_challenge(&self, now: u64) -> Option<String> {
        let mut table = self.challenges.lock().ok()?;
        table.retain(|_, exp| *exp > now);
        if table.len() >= CHALLENGE_CAP {
            // Hostile churn (a flood of validly-gated option requests):
            // evict the soonest-expiring entry to keep the table bounded.
            if let Some(oldest) = table
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                table.remove(&oldest);
            }
        }
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).ok()?;
        let mut hex = String::with_capacity(64);
        for b in &raw {
            hex.push_str(&format!("{b:02x}"));
        }
        table.insert(hex, now + CHALLENGE_TTL_MS);
        Some(b64url_encode(&raw))
    }

    /// Consume a challenge presented inside clientDataJSON (b64url there).
    /// The pop IS the atomicity: two racing verifies contend on the
    /// remove, one wins, the loser refuses. A failed signature never
    /// revives the challenge.
    pub(crate) fn consume_challenge(&self, challenge_b64url: &str, now: u64) -> bool {
        let Some(raw) = b64url_decode(challenge_b64url) else {
            return false;
        };
        if raw.len() != 32 {
            return false;
        }
        let mut hex = String::with_capacity(64);
        for b in &raw {
            hex.push_str(&format!("{b:02x}"));
        }
        let Ok(mut table) = self.challenges.lock() else {
            return false;
        };
        matches!(table.remove(&hex), Some(exp) if exp > now)
    }

    // ---- operator handoff codes (CAW-BRIDGE-2, 60 s, single-use) ----

    /// Mint a single-use handoff code for the brokered operator-console
    /// handoff: opaque 32 random bytes, hex — well inside the console's
    /// 1..=128-byte opaque-code contract, and the ONLY thing the console
    /// ever receives (no bearer, no PEM, no session material). Table
    /// discipline mirrors the unlock challenges exactly: expire-on-mint
    /// prune, bounded cap with soonest-expiring eviction.
    pub(crate) fn mint_handoff_code(&self, now: u64) -> Option<String> {
        let mut table = self.handoff_codes.lock().ok()?;
        table.retain(|_, exp| *exp > now);
        if table.len() >= HANDOFF_CAP {
            if let Some(oldest) = table
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                table.remove(&oldest);
            }
        }
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).ok()?;
        let mut hex = String::with_capacity(64);
        for b in &raw {
            hex.push_str(&format!("{b:02x}"));
        }
        table.insert(hex.clone(), now + HANDOFF_TTL_MS);
        Some(hex)
    }

    /// Pop a handoff code. Called exactly once per mint — after the deposit
    /// landed (the console now holds the code) or after the deposit failed
    /// (destroyed: a retry re-mints, it never replays). The pop IS the
    /// single-use guarantee on this side of the bridge, and expiry checks
    /// at pop time exactly like the challenges: an expired code consumes
    /// the entry too — it is dead either way.
    pub(crate) fn consume_handoff_code(&self, code: &str, now: u64) -> bool {
        match self.handoff_codes.lock() {
            Ok(mut table) => matches!(table.remove(code), Some(exp) if exp > now),
            Err(_) => false,
        }
    }

    // ---- registration window (Tauri-minted, 10 min, single-use) ----

    /// Open (or replace) the one-time registration window. Returns the
    /// token for the Settings dialog to display and its expiry as unix
    /// seconds. Never persisted anywhere.
    pub(crate) fn open_registration_window(&self, now: u64) -> Option<(String, i64)> {
        let token = random_32_hex()?;
        let mut slot = self.registration.lock().ok()?;
        *slot = Some(RegWindow {
            token: token.clone(),
            expires_ms: now + REGISTRATION_WINDOW_MS,
        });
        Some((token, ((now + REGISTRATION_WINDOW_MS) / 1000) as i64))
    }

    /// Token check WITHOUT consuming (register/options). Constant-time.
    pub(crate) fn registration_valid(&self, token: &str, now: u64) -> bool {
        let slot = self.registration.lock().ok();
        let Some(slot) = slot else { return false };
        match slot.as_ref() {
            Some(w) => {
                let bytes_ok = w
                    .token
                    .bytes()
                    .zip(token.trim().bytes())
                    .map(|(a, b)| a ^ b)
                    .fold(0u8, |acc, d| acc | d)
                    == 0
                    && w.token.len() == token.trim().len();
                bytes_ok && w.expires_ms > now
            }
            None => false,
        }
    }

    /// Consume the window token on a SUCCESSFUL registration. Constant-time.
    pub(crate) fn consume_registration(&self, token: &str, now: u64) -> bool {
        if !self.registration_valid(token, now) {
            return false;
        }
        let Ok(mut slot) = self.registration.lock() else {
            return false;
        };
        // Re-check expiry under the write lock (a mint may have replaced
        // the window between the read above and now).
        match slot.as_ref() {
            Some(w) if w.token == token.trim() && w.expires_ms > now => {
                *slot = None;
                true
            }
            _ => false,
        }
    }

    // ---- sessions ----

    /// Mint a session token. Returns (token, expiry as unix seconds).
    pub(crate) fn mint_session(&self, now: u64) -> Option<(String, i64)> {
        let mut table = self.sessions.lock().ok()?;
        table.retain(|_, exp| *exp > now);
        let token = random_32_hex()?;
        let exp = now + self.session_ttl_ms;
        table.insert(token.clone(), exp);
        Some((token, (exp / 1000) as i64))
    }

    pub(crate) fn session_valid(&self, token: &str, now: u64) -> bool {
        let Ok(mut table) = self.sessions.lock() else {
            return false;
        };
        match table.get(token.trim()) {
            Some(exp) if *exp > now => true,
            Some(_) => {
                table.remove(token.trim());
                false
            }
            None => false,
        }
    }

    /// Revoke one session (the Lock button). Returns false when the token
    /// is not a live session.
    pub(crate) fn revoke_session(&self, token: &str) -> bool {
        let Ok(mut table) = self.sessions.lock() else {
            return false;
        };
        table.remove(token.trim()).is_some()
    }

    /// Auth-config changed (password set/removed, key removed): drop every
    /// live session. Adding a key does NOT revoke — unlocking stays valid.
    pub(crate) fn revoke_all_sessions(&self) {
        if let Ok(mut table) = self.sessions.lock() {
            table.clear();
        }
    }

    // ---- password rate limiter (growing delay, per source) ----

    /// `Some(wait_ms)` when this source is still locked out. Pure gate —
    /// no hashing happens for a refused source.
    pub(crate) fn pw_wait(&self, source: &str, now: u64) -> Option<u64> {
        let table = self.pw_gate.lock().ok()?;
        let rec = table.get(source)?;
        let required = wait_ms(rec.consecutive_failures);
        let elapsed = now.saturating_sub(rec.last_failure_ms);
        (elapsed < required).then(|| required - elapsed)
    }

    pub(crate) fn pw_record_failure(&self, source: &str, now: u64) {
        let Ok(mut table) = self.pw_gate.lock() else {
            return;
        };
        if table.len() >= PW_SOURCE_CAP && !table.contains_key(source) {
            // Drop stale sources first; if the table is still saturated,
            // skip recording for the newcomer — the gate then simply
            // doesn't track that source (documented bound, not a bypass:
            // verify still runs and still refuses).
            table.retain(|_, r| now.saturating_sub(r.last_failure_ms) < 10 * 60 * 1000);
            if table.len() >= PW_SOURCE_CAP {
                return;
            }
        }
        let rec = table.entry(source.to_string()).or_insert(SourceRecord {
            consecutive_failures: 0,
            last_failure_ms: 0,
        });
        rec.consecutive_failures = rec.consecutive_failures.saturating_add(1);
        rec.last_failure_ms = now;
    }

    pub(crate) fn pw_record_success(&self, source: &str) {
        if let Ok(mut table) = self.pw_gate.lock() {
            table.remove(source);
        }
    }

    #[cfg(test)]
    pub(crate) fn pw_sources_len(&self) -> usize {
        self.pw_gate.lock().map(|t| t.len()).unwrap_or(0)
    }

    /// Test-only: the recorded consecutive-failure count for `source`
    /// (None when the source has no record). Route tests use this instead
    /// of pw_wait: the password route records failures with the timestamp
    /// captured at handler start, so a slow Argon2 verify can make the 1 s
    /// window LOOK expired by wall-clock even though the gate was active
    /// when the route checked (observed flake under a loaded runner).
    #[cfg(test)]
    pub(crate) fn pw_failures(&self, source: &str) -> Option<u32> {
        self.pw_gate
            .lock()
            .ok()?
            .get(source)
            .map(|r| r.consecutive_failures)
    }
}

/// Growing delay: 1 s after the first failure, then doubling, capped.
/// 0 failures → no wait. Pure function so the growth curve is testable
/// without sleeping through real delays.
pub(crate) fn wait_ms(consecutive_failures: u32) -> u64 {
    if consecutive_failures == 0 {
        return 0;
    }
    let mut w = PW_GATE_BASE_MS;
    for _ in 1..consecutive_failures {
        w = w.saturating_mul(PW_GATE_FACTOR as u64).min(PW_GATE_MAX_MS);
    }
    w.min(PW_GATE_MAX_MS)
}

fn session_ttl_from_env() -> u64 {
    std::env::var(SESSION_TTL_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|s| (s * 1000).clamp(MIN_SESSION_TTL_MS, MAX_SESSION_TTL_MS))
        .unwrap_or(DEFAULT_SESSION_TTL_MS)
}

// ---------------------------------------------------------------------------
// ES256 assertion verification (p256)
// ---------------------------------------------------------------------------

/// Build a P-256 verifying key from stored COSE coordinates.
pub(crate) fn p256_verifying_key(cose: &[u8]) -> Option<p256::ecdsa::VerifyingKey> {
    use p256::ecdsa::VerifyingKey;
    use p256::EncodedPoint;
    let key = cose_p256_from_bytes(cose)?;
    let x = p256::FieldBytes::from_slice(&key.x);
    let y = p256::FieldBytes::from_slice(&key.y);
    let point = EncodedPoint::from_affine_coordinates(x, y, false);
    VerifyingKey::from_encoded_point(&point).ok()
}

/// Verify a DER ECDSA signature over `message` with the key. p256's
/// `Verifier` hashes with SHA-256 internally, so the WebAuthn construction
/// (`authData ‖ SHA256(clientDataJSON)`) is verified in one call.
pub(crate) fn es256_verify(
    vk: &p256::ecdsa::VerifyingKey,
    message: &[u8],
    signature_der: &[u8],
) -> bool {
    use p256::ecdsa::signature::Verifier;
    let Ok(sig) = p256::ecdsa::Signature::from_der(signature_der) else {
        return false;
    };
    vk.verify(message, &sig).is_ok()
}

// ---------------------------------------------------------------------------
// Tests — pure unit coverage for the pieces the HTTP tests treat as black
// boxes: CBOR vectors (byte-exact, hand-assembled), password file
// semantics, rate-limiter growth curve, challenge/session/window expiry
// against an injected clock, and the rpId derivation rules.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lhc-webauth-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    // ---- b64url ----

    #[test]
    fn b64url_roundtrip_and_rejects() {
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0],
            vec![0xfb, 0xff, 0xbf, 0x03],
            (0u8..=255).collect(),
            b"any-arbitrary-octet-string".to_vec(),
        ];
        for c in cases {
            let enc = b64url_encode(&c);
            assert!(!enc.contains('+') && !enc.contains('/') && !enc.contains('='));
            assert_eq!(b64url_decode(&enc).as_deref(), Some(c.as_slice()));
        }
        assert!(b64url_decode("not base64!!").is_none());
        // Partial blocks decode when CANONICAL (zero trailing bits) — a
        // 1-byte blob encodes to a 2-char string; hand-typed garbage with
        // non-zero trailing bits is rejected.
        let one_byte = b64url_encode(&[0xAB]);
        assert_eq!(one_byte.len(), 2, "1 byte → 2 chars");
        assert_eq!(b64url_decode(&one_byte).as_deref(), Some(&[0xAB][..]));
        assert!(
            b64url_decode("ab").is_none(),
            "non-canonical trailing bits refused"
        );
    }

    // ---- minimal CBOR reader ----

    /// Test-only canonical CBOR encoder for fixtures (the production side
    /// only ever DECODES).
    mod enc {
        pub fn head(major: u8, len: u64) -> Vec<u8> {
            let m = major << 5;
            match len {
                0..=23 => vec![m | len as u8],
                24..=255 => vec![m | 24, len as u8],
                256..=65535 => {
                    let mut v = vec![m | 25];
                    v.extend_from_slice(&(len as u16).to_be_bytes());
                    v
                }
                _ => {
                    let mut v = vec![m | 26];
                    v.extend_from_slice(&(len as u32).to_be_bytes());
                    v
                }
            }
        }
        pub fn uint(v: u64) -> Vec<u8> {
            head(0, v)
        }
        pub fn nint(neg: i64) -> Vec<u8> {
            head(1, (-neg - 1) as u64)
        }
        pub fn bytes(b: &[u8]) -> Vec<u8> {
            let mut v = head(2, b.len() as u64);
            v.extend_from_slice(b);
            v
        }
        pub fn text(s: &str) -> Vec<u8> {
            let mut v = head(3, s.len() as u64);
            v.extend_from_slice(s.as_bytes());
            v
        }
        pub fn map(mut pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
            let mut v = head(5, pairs.len() as u64);
            v.append(&mut vec![]);
            for (k, val) in pairs.drain(..) {
                v.extend(k);
                v.extend(val);
            }
            v
        }
        pub fn map_empty() -> Vec<u8> {
            head(5, 0)
        }
    }

    #[test]
    fn cbor_reader_parses_scalars_and_enforces_canonical_form() {
        // Scalars with exact consumed counts.
        for (bytes, expect) in [
            (vec![0x05], Cbor::UInt(5)),
            (vec![0x18, 0x18], Cbor::UInt(24)),
            (vec![0x19, 0x01, 0x00], Cbor::UInt(256)),
            (vec![0x26], Cbor::NInt(6)), // -7
            (vec![0x43, b'a', b'b', b'c'], Cbor::Bytes(b"abc".as_slice())),
            (vec![0x62, b'h', b'i'], Cbor::Text("hi")),
            (vec![0xF4], Cbor::Simple(20)),
        ] {
            let (item, used) = cbor_parse(&bytes).expect("parses");
            assert_eq!(item, expect, "{bytes:?}");
            assert_eq!(used, bytes.len(), "full consumption for {bytes:?}");
        }
        // Canonical minimality is enforced (a shorter encoding exists).
        assert!(cbor_parse(&[0x18, 0x00]).is_none(), "0 in one-byte form");
        assert!(
            cbor_parse(&[0x19, 0x00, 0xff]).is_none(),
            "255 in two-byte form"
        );
        // Unassigned / indefinite / float / truncated forms are refused.
        assert!(
            cbor_parse(&[0x5f, 0x43, b'a', b'b', b'c', 0xff]).is_none(),
            "indefinite bytes"
        );
        assert!(cbor_parse(&[0x1c]).is_none(), "ai 28");
        assert!(cbor_parse(&[0xf9, 0x3c, 0x00]).is_none(), "half float");
        assert!(cbor_parse(&[0x19, 0x01]).is_none(), "truncated argument");
        assert!(cbor_parse(&[0x43, b'a']).is_none(), "truncated bytes");
        assert!(cbor_parse(&[0x82, 0x01]).is_none(), "truncated array");
        // Trailing bytes are REPORTED via consumed, not an error.
        let mut with_tail = vec![0x01, 0x02, 0x03];
        let (item, used) = cbor_parse(&with_tail).expect("parses");
        assert_eq!(item, Cbor::UInt(1));
        assert_eq!(used, 1);
        with_tail.clear();
    }

    #[test]
    fn cbor_reader_handles_nested_maps_and_byte_spans() {
        let inner = enc::map(vec![
            (enc::uint(1), enc::uint(2)),  // kty: EC2
            (enc::uint(3), enc::nint(-7)), // alg: ES256
            (enc::nint(-1), enc::uint(1)), // crv: P-256
            (enc::nint(-2), enc::bytes(&[0xaa; 32])),
            (enc::nint(-3), enc::bytes(&[0xbb; 32])),
        ]);
        let outer = enc::map(vec![
            (enc::text("fmt"), enc::text("none")),
            (enc::text("authData"), enc::bytes(&[1, 2, 3, 4])),
            (enc::text("attStmt"), enc::map_empty()),
        ]);
        let (item, used) = cbor_parse(&outer).expect("outer parses");
        assert_eq!(used, outer.len());
        let Cbor::Map(pairs) = item else {
            panic!("map")
        };
        assert_eq!(pairs.len(), 3);
        let fmt = pairs
            .iter()
            .find(|(k, _)| k == &Cbor::Text("fmt"))
            .expect("fmt");
        assert_eq!(fmt.1, Cbor::Text("none"));
        let ad = pairs
            .iter()
            .find(|(k, _)| k == &Cbor::Text("authData"))
            .expect("authData");
        assert_eq!(ad.1, Cbor::Bytes(&[1, 2, 3, 4]));
        // The COSE map parses standalone with an exact consumed count.
        let (cose, cused) = cbor_parse(&inner).expect("cose parses");
        assert_eq!(cused, inner.len());
        assert!(matches!(cose, Cbor::Map(_)));
    }

    fn fixed_scalar(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn cose_p256_fixture(x_byte: u8, y_byte: u8) -> Vec<u8> {
        enc::map(vec![
            (enc::uint(1), enc::uint(2)),
            (enc::uint(3), enc::nint(-7)),
            (enc::nint(-1), enc::uint(1)),
            (enc::nint(-2), enc::bytes(&[x_byte; 32])),
            (enc::nint(-3), enc::bytes(&[y_byte; 32])),
        ])
    }

    #[test]
    fn cose_p256_extraction_enforces_es256() {
        let ok = cose_p256_fixture(0x11, 0x22);
        let key = cose_p256_from_bytes(&ok).expect("valid ES256 key");
        assert_eq!(key.x, [0x11; 32]);
        assert_eq!(key.y, [0x22; 32]);

        // Wrong alg (ES384 is -35 → NInt(34)): refused.
        let bad_alg = enc::map(vec![
            (enc::uint(1), enc::uint(2)),
            (enc::uint(3), enc::nint(-35)),
            (enc::nint(-1), enc::uint(1)),
            (enc::nint(-2), enc::bytes(&[0x11; 32])),
            (enc::nint(-3), enc::bytes(&[0x22; 32])),
        ]);
        assert!(
            cose_p256_from_bytes(&bad_alg).is_none(),
            "non-ES256 refused"
        );
        // Wrong curve (P-384 crv 2): refused.
        let bad_crv = enc::map(vec![
            (enc::uint(1), enc::uint(2)),
            (enc::uint(3), enc::nint(-7)),
            (enc::nint(-1), enc::uint(2)),
            (enc::nint(-2), enc::bytes(&[0x11; 32])),
            (enc::nint(-3), enc::bytes(&[0x22; 32])),
        ]);
        assert!(cose_p256_from_bytes(&bad_crv).is_none(), "non-P256 refused");
        // Wrong key type (OKP kty 1): refused.
        let bad_kty = enc::map(vec![
            (enc::uint(1), enc::uint(1)),
            (enc::uint(3), enc::nint(-7)),
            (enc::nint(-1), enc::uint(1)),
        ]);
        assert!(cose_p256_from_bytes(&bad_kty).is_none());
        // Short coordinates: refused.
        let short = enc::map(vec![
            (enc::uint(1), enc::uint(2)),
            (enc::uint(3), enc::nint(-7)),
            (enc::nint(-1), enc::uint(1)),
            (enc::nint(-2), enc::bytes(&[0x11; 16])),
            (enc::nint(-3), enc::bytes(&[0x22; 32])),
        ]);
        assert!(cose_p256_from_bytes(&short).is_none());
        // Empty input: refused.
        assert!(cose_p256_from_bytes(&[]).is_none());
    }

    #[test]
    fn attested_credential_extraction_and_rp_hash_slice() {
        let rp = "localhost";
        let rp_hash = sha256_hex_free(rp.as_bytes());
        let cose = cose_p256_fixture(0x11, 0x22);
        let cred_id = [0x5au8; 24];
        let mut auth = Vec::new();
        auth.extend_from_slice(&rp_hash); // 32
        auth.push(FLAG_UP); // 33
        auth.extend_from_slice(&[0, 0, 0, 0]); // 37
        auth.extend_from_slice(&[0u8; 16]); // aaguid → 53
        auth.extend_from_slice(&(cred_id.len() as u16).to_be_bytes()); // 55
        auth.extend_from_slice(&cred_id);
        auth.extend_from_slice(&cose);
        auth.extend_from_slice(&[0xde, 0xad]); // trailing extensions garbage — ignored

        assert_eq!(
            auth_data_rp_id_hash(&auth).map(|h| h.to_vec()).as_deref(),
            Some(rp_hash.as_slice())
        );
        assert!(auth_data_user_present(&auth));
        let (extracted_id, extracted_cose) = extract_attested(&auth).expect("extracts");
        assert_eq!(extracted_id, cred_id);
        assert_eq!(
            extracted_cose,
            cose.as_slice(),
            "extensions excluded via consumed length"
        );
        assert!(cose_p256_from_bytes(extracted_cose).is_some());

        // No UP flag → detected.
        let mut no_up = auth.clone();
        no_up[32] = 0x00;
        assert!(!auth_data_user_present(&no_up));
        // Truncated authData → refused.
        assert!(extract_attested(&auth[..36]).is_none());
        assert!(extract_attested(&auth[..53]).is_none());
        // Cred len pointing past the end → refused.
        let mut bad_len = auth.clone();
        let li = 37 + 16;
        bad_len[li] = 0xff;
        bad_len[li + 1] = 0xff;
        assert!(extract_attested(&bad_len).is_none());
    }

    /// Tiny SHA-256 for test vectors only (production verification uses
    /// sha2 via the same crate the tree already compiles).
    fn sha256_hex_free(data: &[u8]) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(data);
        h.finalize().to_vec()
    }

    // ---- password semantics ----

    #[test]
    fn password_set_remove_merge_semantics_and_0600() {
        let dir = tmp_dir("pw");
        assert!(!password_present(&dir), "absent file → no password");
        assert!(
            !verify_password(&dir, "anything"),
            "no password configured refuses all"
        );

        set_password(&dir, Some("  test-dashboard-pw  ")).expect("set");
        assert!(password_present(&dir));
        assert!(
            verify_password(&dir, "test-dashboard-pw"),
            "trimmed on store"
        );
        assert!(
            !verify_password(&dir, "test-dashboard-pw "),
            "attempt is NOT trimmed"
        );
        assert!(!verify_password(&dir, "wrong"));
        let meta = std::fs::metadata(auth_path(&dir)).expect("meta");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                meta.permissions().mode() & 0o777,
                0o600,
                "auth file is 0600"
            );
        }
        // Replacing the password works and invalidates the old one.
        set_password(&dir, Some("second-pw")).expect("replace");
        assert!(!verify_password(&dir, "test-dashboard-pw"));
        assert!(verify_password(&dir, "second-pw"));
        // None is a no-op.
        set_password(&dir, None).expect("noop");
        assert!(verify_password(&dir, "second-pw"));
        // Some("") removes.
        set_password(&dir, Some("")).expect("clear");
        assert!(!auth_path(&dir).exists());
        assert!(!password_present(&dir));
        assert!(!verify_password(&dir, "second-pw"));
        // Whitespace-only trims to a removal, mirroring write_llm_key.
        set_password(&dir, Some("third-pw-08")).expect("set");
        set_password(&dir, Some("   ")).expect("trim-to-clear");
        assert!(!auth_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// WD-F3: the set path refuses secrets below PW_MIN_LEN — with the
    /// unlock limiter as the only online-brute-force defence, a 1-char or
    /// PIN-grade password must never be configurable.
    #[test]
    fn set_password_rejects_short() {
        let dir = tmp_dir("pw-short");
        assert!(set_password(&dir, Some("a")).is_err(), "1 char refused");
        assert!(
            set_password(&dir, Some("1234567")).is_err(),
            "7 chars refused"
        );
        assert!(!auth_path(&dir).exists(), "no auth file written");
        assert!(!password_present(&dir));
        // The boundary passes: exactly PW_MIN_LEN characters.
        set_password(&dir, Some("12345678")).expect("exactly PW_MIN_LEN accepted");
        assert!(password_present(&dir));
        assert!(verify_password(&dir, "12345678"));
        // Chars count per CHARACTER, not per byte: four 2-byte chars are
        // 8 bytes but 4 chars → refused; eight of them pass.
        assert!(
            set_password(&dir, Some("ääää")).is_err(),
            "4 chars (8 bytes) refused — the count is per char, not per byte"
        );
        set_password(&dir, Some("ääääääää")).expect("8 multi-byte chars accepted");
        // Whitespace does not sneak a short secret past the check (the
        // value is trimmed before the length test), while a whitespace-only
        // input stays a REMOVAL — never a set, never a rejection.
        assert!(
            set_password(&dir, Some("  short  ")).is_err(),
            "trimmed-below-min refused"
        );
        set_password(&dir, Some("12345678")).expect("previous password still in place");
        set_password(&dir, Some("   ")).expect("whitespace-only remains a removal");
        assert!(!auth_path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn password_hash_never_in_settings_json() {
        let dir = tmp_dir("pw-settings");
        set_password(&dir, Some("test-dashboard-pw")).expect("set");
        let raw = std::fs::read_to_string(auth_path(&dir)).expect("read auth file");
        let stored: serde_json::Value = serde_json::from_str(&raw).expect("parses");
        // File shape per card: version, salt, hash (+ params for verify).
        assert_eq!(stored["version"], 1);
        assert!(!stored["salt"].as_str().expect("salt").is_empty());
        assert!(!stored["hash"].as_str().expect("hash").is_empty());
        // And the password itself is recoverable from neither file.
        assert!(!raw.contains("test-dashboard-pw"));
        // settings.json (written by the normal path) carries nothing.
        let s = crate::settings::GuiSettings::defaults_from_env();
        crate::settings::write(&dir, &s).expect("write settings");
        let settings_raw =
            std::fs::read_to_string(crate::settings::settings_path(&dir)).expect("read");
        assert!(!settings_raw.contains("test-dashboard-pw"));
        assert!(!settings_raw.contains("argon2id"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_password_file_fails_closed() {
        let dir = tmp_dir("pw-corrupt");
        set_password(&dir, Some("test-dashboard-pw")).expect("set");
        std::fs::write(auth_path(&dir), "{not json").expect("corrupt");
        assert!(
            !password_present(&dir),
            "corrupt file reports no usable password"
        );
        assert!(
            !verify_password(&dir, "test-dashboard-pw"),
            "corrupt file refuses verify"
        );
        // But the middleware's gate stays ACTIVE (fail-closed) so bootstrap
        // access is not silently restored by the corruption.
        assert!(auth_gate_active(&dir));
        // Recovering is a plain overwrite through the normal path.
        set_password(&dir, Some("recovered-pw")).expect("overwrite");
        assert!(verify_password(&dir, "recovered-pw"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auth_gate_active_tracks_both_files() {
        let dir = tmp_dir("gate");
        assert!(!auth_gate_active(&dir));
        set_password(&dir, Some("gate-pw-01")).expect("set");
        assert!(
            auth_gate_active(&dir),
            "password file alone activates the gate"
        );
        set_password(&dir, Some("")).expect("clear");
        assert!(!auth_gate_active(&dir));
        let cose = cose_p256_fixture(1, 2);
        store_credential(
            &dir,
            StoredCredential {
                credential_id: b64url_encode(&[1, 2, 3]),
                pubkey_cose: b64url_encode(&cose),
                rp_id: "localhost".to_string(),
                label: "test".to_string(),
                created_at: 0,
            },
        )
        .expect("store");
        assert!(auth_gate_active(&dir), "keys file alone activates the gate");
        assert!(remove_credential(&dir, "AQID").expect("remove"));
        assert!(!auth_gate_active(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- credential store ----

    #[test]
    fn credential_store_roundtrip_and_remove_by_id() {
        let dir = tmp_dir("keys");
        assert!(list_credentials(&dir).is_empty());
        let cose = cose_p256_fixture(1, 2);
        let cred = StoredCredential {
            credential_id: b64url_encode(&[9, 9, 9]),
            pubkey_cose: b64url_encode(&cose),
            rp_id: "box.example.test".to_string(),
            label: "Yubikey A".to_string(),
            created_at: 1_700_000_000,
        };
        store_credential(&dir, cred.clone()).expect("store");
        let keys = list_credentials(&dir);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].credential_id, cred.credential_id);
        assert_eq!(keys[0].rp_id, "box.example.test");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(keys_path(&dir))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "keys file is 0600");
        }
        // Duplicate id refused.
        assert!(store_credential(&dir, cred).is_err());
        // Remove by id; unknown id is a false, not an error.
        assert!(remove_credential(&dir, &b64url_encode(&[9, 9, 9])).expect("remove"));
        assert!(!remove_credential(&dir, &b64url_encode(&[1, 1, 1])).expect("unknown"));
        assert!(list_credentials(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- rate limiter ----

    #[test]
    fn rate_limiter_grows_and_caps_before_resetting() {
        // Growth curve, pure: 1 s → 2 s → 4 s → … capped at 5 min (WD-F3).
        assert_eq!(wait_ms(0), 0);
        assert_eq!(wait_ms(1), 1000);
        assert_eq!(wait_ms(2), 2000);
        assert_eq!(wait_ms(3), 4000);
        assert_eq!(wait_ms(4), 8000);
        assert_eq!(wait_ms(5), 16000);
        assert_eq!(wait_ms(6), 32000);
        assert_eq!(wait_ms(9), 256000);
        assert_eq!(
            wait_ms(10),
            PW_GATE_MAX_MS,
            "512 s caps at the 5 min ceiling"
        );
        assert_eq!(wait_ms(99), PW_GATE_MAX_MS);

        let store = AuthStore::new();
        let t0 = 10_000_000u64;
        assert_eq!(store.pw_wait("10.0.0.1", t0), None, "clean source");
        store.pw_record_failure("10.0.0.1", t0);
        assert_eq!(
            store.pw_wait("10.0.0.1", t0),
            Some(1000),
            "1 s after first failure"
        );
        assert_eq!(store.pw_wait("10.0.0.1", t0 + 999), Some(1));
        assert_eq!(store.pw_wait("10.0.0.1", t0 + 1000), None, "wait elapsed");
        store.pw_record_failure("10.0.0.1", t0 + 1000);
        assert_eq!(
            store.pw_wait("10.0.0.1", t0 + 1000),
            Some(2000),
            "growth after 2nd"
        );
        // Sources are isolated.
        assert_eq!(
            store.pw_wait("10.0.0.2", t0),
            None,
            "other source unaffected"
        );
        // Success clears the record entirely.
        store.pw_record_success("10.0.0.1");
        assert_eq!(store.pw_wait("10.0.0.1", t0 + 1000), None);
        store.pw_record_failure("10.0.0.1", t0 + 1000);
        assert_eq!(
            store.pw_wait("10.0.0.1", t0 + 1000),
            Some(1000),
            "fresh 1-failure record"
        );
    }

    #[test]
    fn rate_limiter_table_is_bounded_under_source_churn() {
        let store = AuthStore::new();
        let now = 50_000_000u64;
        for i in 0..(PW_SOURCE_CAP + 200) {
            store.pw_record_failure(&format!("10.9.{i}.1"), now);
        }
        assert!(
            store.pw_sources_len() <= PW_SOURCE_CAP,
            "source table stays bounded under churn"
        );
    }

    // ---- challenges / sessions / registration window ----

    #[test]
    fn handoff_codes_are_single_use_60s_and_fresh_per_mint() {
        let store = AuthStore::new();
        let now = 3_000_000u64;
        let a = store.mint_handoff_code(now).expect("mint");
        let b = store.mint_handoff_code(now).expect("mint2");
        assert_ne!(a, b, "each mint is a fresh opaque code");
        assert_eq!(a.len(), 64, "32 random bytes, hex");
        assert!(
            a.bytes().all(|c| c.is_ascii_hexdigit()),
            "opaque hex shape: {a}"
        );
        // The pop is the single-use: consuming once succeeds, a replay
        // refuses, and an unknown code never consumes.
        assert!(store.consume_handoff_code(&a, now), "live code consumes");
        assert!(!store.consume_handoff_code(&a, now), "REPLAY refused");
        assert!(
            !store.consume_handoff_code("deadbeef", now),
            "unknown refused"
        );
        // 60 s TTL: one ms early passes, at the boundary it is dead (the
        // expired attempt consumes the entry anyway — dead is dead).
        let c = store.mint_handoff_code(now).expect("mint3");
        assert!(
            store.consume_handoff_code(&c, now + HANDOFF_TTL_MS - 1),
            "one ms early passes"
        );
        let d = store.mint_handoff_code(now).expect("mint4");
        assert!(
            !store.consume_handoff_code(&d, now + HANDOFF_TTL_MS),
            "expired refuses"
        );
        assert!(
            !store.consume_handoff_code(&d, now + HANDOFF_TTL_MS + 1),
            "expired entry is consumed either way"
        );
    }

    #[test]
    fn challenges_are_single_use_and_time_bounded() {
        let store = AuthStore::new();
        let now = 1_000_000u64;
        let c = store.mint_challenge(now).expect("mint");
        assert_eq!(
            b64url_decode(&c).expect("b64url").len(),
            32,
            "32 random bytes"
        );
        assert!(
            !store.consume_challenge("garbage", now),
            "malformed refused"
        );
        assert!(
            !store.consume_challenge(&b64url_encode(&[0u8; 32]), now),
            "unknown refused"
        );
        assert!(store.consume_challenge(&c, now + 1000), "valid within TTL");
        assert!(
            !store.consume_challenge(&c, now + 1000),
            "REPLAY refused — consumed"
        );
        // Expiry: a fresh challenge refuses at the TTL boundary. (An
        // expired attempt consumes the entry too — it is dead either way.)
        let c2 = store.mint_challenge(now).expect("mint2");
        assert!(
            store.consume_challenge(&c2, now + CHALLENGE_TTL_MS - 1),
            "one ms early passes"
        );
        let c3 = store.mint_challenge(now).expect("mint3");
        assert!(
            !store.consume_challenge(&c3, now + CHALLENGE_TTL_MS),
            "expired refuses"
        );
        // The table is pruned: minting past expiry drops stale entries.
        for _ in 0..(CHALLENGE_CAP + 5) {
            let _ = store.mint_challenge(now + CHALLENGE_TTL_MS + 10_000);
        }
    }

    #[test]
    fn sessions_expire_on_ttl_and_revoke_works() {
        let store = AuthStore::new();
        let now = 2_000_000u64;
        let (tok, exp) = store.mint_session(now).expect("mint");
        assert!(store.session_valid(&tok, now), "fresh session");
        assert!(
            store.session_valid(&tok, now + store.session_ttl_ms - 1),
            "valid through the TTL (expiry is exclusive)"
        );
        assert!(
            !store.session_valid(&tok, now + store.session_ttl_ms + 1),
            "dead one ms past TTL"
        );
        assert!(
            exp > (now / 1000) as i64,
            "expiry is a sane unix-second value"
        );
        // Revoke kills a live session.
        let (tok2, _) = store.mint_session(now).expect("mint2");
        assert!(
            store.revoke_session(&tok2),
            "revoke returns true for live session"
        );
        assert!(!store.session_valid(&tok2, now), "revoked refuses");
        assert!(!store.revoke_session(&tok2), "double revoke is false");
        assert!(
            !store.revoke_session("not-a-session"),
            "unknown revoke is false"
        );
        // revoke_all drops everything.
        let (a, _) = store.mint_session(now).expect("a");
        let (b, _) = store.mint_session(now).expect("b");
        store.revoke_all_sessions();
        assert!(!store.session_valid(&a, now) && !store.session_valid(&b, now));
    }

    #[test]
    fn session_ttl_default_and_env_clamp() {
        // The env reader is consulted once per AuthStore; hold the lock so
        // parallel tests don't race the process-global env.
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                std::env::remove_var(SESSION_TTL_ENV);
            }
        }
        let _restore = Restore;
        let dir = tmp_dir("ttl");

        std::env::remove_var(SESSION_TTL_ENV);
        let s = AuthStore::new();
        assert_eq!(s.session_ttl_ms, DEFAULT_SESSION_TTL_MS, "default 8 h");

        std::env::set_var(SESSION_TTL_ENV, "900");
        let s = AuthStore::new();
        assert_eq!(s.session_ttl_ms, 900_000, "env override applied");

        std::env::set_var(SESSION_TTL_ENV, "1");
        let s = AuthStore::new();
        assert_eq!(
            s.session_ttl_ms, MIN_SESSION_TTL_MS,
            "clamped up to the 1 min floor"
        );

        std::env::set_var(SESSION_TTL_ENV, "99999999");
        let s = AuthStore::new();
        assert_eq!(
            s.session_ttl_ms, MAX_SESSION_TTL_MS,
            "clamped down to the 24 h cap"
        );

        std::env::set_var(SESSION_TTL_ENV, "junk");
        let s = AuthStore::new();
        assert_eq!(
            s.session_ttl_ms, DEFAULT_SESSION_TTL_MS,
            "junk env falls back"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registration_window_single_slot_replace_and_consume() {
        let store = AuthStore::new();
        let now = 3_000_000u64;
        assert!(!store.registration_valid("anything", now), "no window open");

        let (tok1, exp1) = store.open_registration_window(now).expect("open");
        assert!(exp1 > (now / 1000) as i64);
        assert!(store.registration_valid(&tok1, now), "valid within window");
        assert!(store.registration_valid(&tok1, now + REGISTRATION_WINDOW_MS - 1));
        assert!(
            !store.registration_valid(&tok1, now + REGISTRATION_WINDOW_MS),
            "expired"
        );
        assert!(
            !store.registration_valid(&format!("{tok1}x"), now),
            "wrong token"
        );

        // Minting again REPLACES the window — the old token is dead.
        let (tok2, _) = store.open_registration_window(now + 1000).expect("reopen");
        assert_ne!(tok1, tok2);
        assert!(
            !store.registration_valid(&tok1, now + 1000),
            "old token dead"
        );
        assert!(store.registration_valid(&tok2, now + 1000));

        // Consume is single-use and expiry-checked.
        assert!(
            store.consume_registration(&tok2, now + 1000),
            "consume succeeds"
        );
        assert!(
            !store.registration_valid(&tok2, now + 1000),
            "consumed = gone"
        );
        assert!(
            !store.consume_registration(&tok2, now + 1000),
            "double consume refused"
        );

        // A token that expires BETWEEN the validity check and the consume
        // is refused at the consume (expiry re-checked under the lock).
        let (tok3, _) = store.open_registration_window(now).expect("open3");
        assert!(!store.consume_registration(&tok3, now + REGISTRATION_WINDOW_MS));
    }

    // ---- rpId derivation ----

    #[test]
    fn rp_id_derivation_rules() {
        assert_eq!(
            rp_id_from_host("localhost:8420").as_deref(),
            Some("localhost")
        );
        assert_eq!(
            rp_id_from_host("127.0.0.1:8420"),
            None,
            "raw IP host refused"
        );
        assert_eq!(
            rp_id_from_host("BOX.example.test").as_deref(),
            Some("box.example.test")
        );
        assert_eq!(
            rp_id_from_host("box.example.test").as_deref(),
            Some("box.example.test"),
            "bare hostname (tailscale serve shape)"
        );
        assert_eq!(
            rp_id_from_host("[::1]:8420"),
            None,
            "bracketed IPv6 refused"
        );
        assert_eq!(rp_id_from_host(""), None);
        assert_eq!(rp_id_from_host("   "), None);
    }

    // ---- ES256 verification against a real P-256 keypair ----

    #[test]
    fn es256_verify_accepts_own_signature_rejects_others() {
        // Fixed scalars (valid: 1 and 2 are < the curve order) keep the
        // test deterministic — no RNG anywhere in the fixture chain.
        let sk =
            p256::ecdsa::SigningKey::from_bytes(p256::FieldBytes::from_slice(&fixed_scalar(1)))
                .expect("valid scalar");
        let other =
            p256::ecdsa::SigningKey::from_bytes(p256::FieldBytes::from_slice(&fixed_scalar(2)))
                .expect("valid scalar");
        // Build the COSE from the REAL key coordinates (uncompressed SEC1
        // point: 0x04 ‖ X[32] ‖ Y[32]).
        let point = sk.verifying_key().to_encoded_point(false);
        let raw = point.as_ref();
        let real_cose = enc::map(vec![
            (enc::uint(1), enc::uint(2)),
            (enc::uint(3), enc::nint(-7)),
            (enc::nint(-1), enc::uint(1)),
            (enc::nint(-2), enc::bytes(&raw[1..33])),
            (enc::nint(-3), enc::bytes(&raw[33..65])),
        ]);
        let vk = p256_verifying_key(&real_cose).expect("key from real COSE");

        let message: &[u8] = b"authData || sha256(clientDataJSON)";
        let good: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&sk, message);
        let bad: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&other, message);
        assert!(es256_verify(&vk, message, good.to_der().as_bytes()));
        assert!(
            !es256_verify(&vk, message, bad.to_der().as_bytes()),
            "wrong key fails"
        );
        assert!(
            !es256_verify(&vk, b"other message", good.to_der().as_bytes()),
            "wrong message fails"
        );
        assert!(
            !es256_verify(&vk, message, b"not der"),
            "garbage signature fails"
        );
    }
}
