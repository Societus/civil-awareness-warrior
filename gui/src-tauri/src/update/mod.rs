//! Content update system — wrapper side (plan
//! `~/.hermes/plans/2026-12-04-caw-update-system.md`; wire contract
//! `tools/update-pack/MANIFEST.md`).
//!
//! The wrapper is the small signed loader that never changes after install;
//! content arrives as data in versioned directories under the user data dir
//! and is applied without user action (plan §1, §4). This module is the
//! whole client side of that channel:
//!
//! | file        | role                                                              |
//! |-------------|-------------------------------------------------------------------|
//! | [`verify`]  | the trust core: manifest + roster verification, quorum, rotation  |
//! | [`store`]   | persistent trust state (adopted key, held roster, notices), the content pointer, the update log |
//! | [`loader`]  | fetch + per-file sha256 gate + staging + atomic pointer switch   |
//! | [`app_update`] | the wrapper's own binary over the same channel: signed app-release section → staged artifact → apply at the next start (MANIFEST.md §4.7) |
//!
//! and this file wires them into the app: the pinned release key, the
//! known-category set, the notice states the UI layer consumes, the
//! startup/daily check, and the Tauri commands.
//!
//! One update check, in order — every failure keeps the current version,
//! logs, and stops (plan §3):
//!
//! 1. fetch the manifest (`…/manifest.json?from=<installed>`) and the roster.
//!    Signed by a key the client does **not** hold? It was offline across a
//!    rotation (or several): fetch `steps/index.json` and walk the published
//!    chain from the client's own position, verifying and adopting each hop
//!    under the key and roster it holds at that step
//!    ([`catch_up_rotations`], MANIFEST.md §8.2 step bundles) — then go on
//!    under the key now held;
//! 2. verify both against the key the client holds and the roster it holds
//!    — or, when it holds no roster yet, the one roster this build pins
//!    ([`verify::RosterAnchor`]) — ([`verify::verify_manifest`] — structure,
//!    release signature, roster, approver quorum, rotation sanity, version
//!    ordering, categories);
//! 3. download every file into staging and gate it on `size` + `sha256`;
//! 4. rename staging into place, then repoint the loader atomically;
//! 5. commit trust (adopted key, roster, notices) and emit the notice.
//!
//! Steps 3–5 only run for a trusted manifest that is newer than installed
//! ([`act_on`]); a chain hop advances trust only, never content.
//! A client that has baselined and then lost its trust store is refused
//! before step 1 ([`store::TrustLost`]): the binary pin is not a fallback
//! for it, because the pin is the *first* key and the first roster, and the
//! client may have rotated past both.

pub mod app_update;
pub mod loader;
pub mod store;
pub mod verify;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};

pub use loader::{Fetcher, HttpFetcher, UpdateUrls};
pub use store::{Notice, NoticeOut, TrustStore};
pub use verify::{Action, Decision, Manifest, RosterAnchor, Version};

/// The FIRST release public key (64 lowercase hex), pinned in the binary.
///
/// **Empty until the key ceremony** (MANIFEST.md §9 — a human step; never
/// through chat, never through `keygen`). While it is empty the update
/// channel is disabled: every check reports [`Outcome::NotConfigured`]
/// rather than trusting anything. Later keys are never pinned here — they
/// arrive as verified `key_rotation` manifests and live in the trust store
/// (plan §6: "binary pins the first key only").
pub const PINNED_RELEASE_KEY_HEX: &str =
    "82576d4c5c541e767a426023255f3ba5f9096a2f51bd295eeb07aeb713de0d1f";

/// The release ML-DSA-65 public key (3904 lowercase hex) this build anchors
/// the v2 release signature's PQ half against (MANIFEST.md §12.5/§12.6).
///
/// **Empty until the release PQ key ceremony** (§12.7: the v2 flip is
/// coordinated with the re-pin ceremony — a human step, §9; never through
/// chat). While it is empty every v2 document is refused — an ML-DSA half
/// verified under the envelope's own key is attacker-chosen, not verified —
/// and v1 documents still verify, so the channel keeps serving v1 clients.
/// Later generations arrive as verified `key_rotation` manifests that name
/// **both** halves (`new_release_key` + `new_release_pqc_key`, §12.4) and
/// live in the trust store beside the adopted Ed25519 key.
pub const PINNED_RELEASE_PQC_KEY_HEX: &str = "e4f21ac5e99672f02dbf2321e88aa6009ecbe3c18fb12be107287bbff2a67e09d5d8572beaffd2ad212def222a07108626754e28820ffd19722e3d35e649907dfbad49149a66ccd7dd53b5a783b0e34a4861ad64676239bbb24a7d0e769b68b3f35abcaf2d89a1c7fb1c39b519f7a48fc36d95a34c885557eb3903c507ce2c34ab2acb50cae8024c8e951e79c8269a13f357b2f953c7b519519426039a34995ff682a543dcb6b09979fa41c5b26be1e566eb12d10a17338d6805fbb06f3446fd0fe9974da17806841deeda7d439abb7a775e9937888e159ee2cf95354cfc0c10a838dbd71724f3702c4f15e66a157cc962dd7dbc241f913527073cf45b8a0d89d3fb348c0ca25d8e3d853265ff4edbbd3aa10965deabae89b457429ad0b91e35b74f954e6989560021c61618927339c1c91d3091efecde6950d0995df417ddd15b6eba0451873855526215561ef6594586b3a7301808666b8a168d78fa5a7d908bd4b6f6e30e5fd7658f16d3e077a67f0574a6be4000bf01be264dc52df087a1ad8629daaebded8639d3d74282ea5847fb46caa8f04d00eeb1ac71c262eaada97ae73fc837a2ffa57340eb6e039e51de2ea6ddca642212b5529b38c182d74664bcedd317d6cc5ee0f2699557e5839757c0b0ce8c7c17b7c6ed61033deed7ecf979f1e7866048081dc69ac049cd4ad54e9411d54448b9c4731b860b1d6da46f6d7db4ee947403aa2da3d67597b115cb0fd5fe914c5fc30c7a08a2bdb9a9575a4f20eb1dbb76e98d2e836b9b0a246b4616d2c4ecad52fa3a98ed9b547ab3f58b6e01a2c8e9219eb8fbba1b27ca9caef987980b93ca1a71c9a1027f802c02014138a5706e891039d751f1c6f3f8392a21b455b531ee6ed86e97da5626cf33f7a9a39824ace35e101e3db72f06e16cd9d5d5eb44526a9c43e6f061e60c1c98696aa6d16b0586b1719ed2e169cdcef94005f5cc9d1fe29ee02d196635aaa42f32fcce5e125b8e9c57428075964856c17cc1e180922f9882fa2ece274d64d6e5ebc1f5aba406854ffb5eaeecc8ed25257c0aff24893d9679f6ccc3a8dbfddf0a6ad812b528b8ea18121d9e551a965263cb3321359453aa2013a8eb0a758de6229bacbca0da31144cd014335ef65e15260c9cfd54f15a32b994376b081a2f8fd1c7d000caead8d714ae65520abde6eacbc8959b6277774ed29bc1847517a61f3c755f5aac60ac385d907b0541e70e8eb1941e6159216a6c0343c4641f79bc280e22cdb5c93750abcbcd93bb295d32ad9076e22a649c07609aa93d33c68bd55bd158d2d8c1c77da7ecee05f1f304a57d5f3bd5bb63a23ff57ca7567232644177c4bcf1fb08146a4dd718eb65785b4393a3aad5ae40b9b34c480ff7ac9c38c760823f32209c110a85fd3848b02028e028aeb79c9bbe40930291cfd58d106f02963bd2c7d2c61889352ce6491ddb83e39d3e258dd999092540d445f0d08ea2cfdf0e184741ca7ee79ab082cebb0a3d2abe7f86e62fea2bdd770824d319d06e479b85384ecc86c146c2d305c062e50f7c221d779f8db976783e6c3e59207e3b5aecc14f638b4e4020a5b00b9f8730af05e28bd2ca3f2d010be79e420b1e211ae8432588c62f525c277463479016dd887d87cbdc57220ef4f7fa9ef2f220c56f5fee41dc1e851e182b21149c62d936d0e9cf8924f163665134d222d06b0f092e93c99f1fd239dc52c35462e3c29efe8acc107b73d2935aebe0db3ab8a38404171897fcb215f235ecf630baf4aca6dc2c908b5a5722f5d856fe60ea35c64a6921df117b40fdd376e728950eb802e3b7c1ef75b4c8534dc257647c39783fffe4efc784983a036a9f7a033b31eca310dd2ea6741d1dbfe49f260927c1ac32a20c4e658459c415aacde77f1859dc31e4f1bb56889ed81a68ed3791399e4599e9b800cb66f6f224fc38a2ed2e16a331aa690892aa41ed78944150195edace22d038a2885177474ae3b85d635fbc099ecb561683d96b625c2ae99a0ee7de5b40713377486273768c04a49a765b8aa8777e1bb768eeef425929494f8f88a434b07043298fe2398d7330d0f74ad78ccbeb8954e686960b2f66148cf0aeda25d7af190fb267b18b9b17cb0ad91183deec9a1bedbf98d66f2d610f432507376f31a26d15cf3a75ae0c50855aa4dae882b6a7f5f7e73185588250629ee457989d7e36aae489cb6c4e8207cf336bd9474beb14ec3951b11350489b8835eb1454b4a83dd6d97297ee18e9f7313dbf56022090a0c2e4a5b90adbb8d6db62cb8c2c6ed6180c3d9ad526df05759310d9738e8ffa5cffc177d1e9b5fccce6da19046a8765af2608c56c007041f59cd0bbbcb4530dc15c404d8568f7c2742f69c9d16ad454254456677821af5ab2ad5ac936baa1089839baafc50dc28ba0aaee6822a0f1170de10bc9600e63a3ffb2a8e3a0a6f84aad2aec59c3276ca1611d5cb45c291e710223310764165aa847e2de751d808eb1aadeef8f85b58a66bb5dd82fc72b88bfe28f297ca9627dc8661fe90b5cb10c78567dc9bf878b3900138d3a21bd5eb6a666d929502dc561dc44367e31192b0dc410a20aca2115e34310913b0e482af01372c658d027706439c64612bf27fdd61c69474d18b14be7bf0f0258b3e67545d029e70f2e8928339ebd8799d66c61f83f4bbb9329b5f3f29a6e4b9c14d7b20b873b189916ac20127a7cbe112316ff023cf2732afb58fa68630e328cdce6a220eec25315037e73b42774e5";

/// The core digest (64 lowercase hex, `core_digest(signed_string(roster))`)
/// of the FIRST approver roster, pinned beside the key.
///
/// With nothing held, a client accepts ONLY the roster with this digest at
/// [`PINNED_ROSTER_SEQ`] ([`verify::verify_roster`]). Before this pin the
/// first roster was whatever the release key had signed — so a stolen
/// release key alone chose the approvers on every fresh install and on
/// every client that lost its trust store, then satisfied both signatures
/// by itself (UPD-RT U1). The key is pinned so the *content* cannot be
/// forged without an approver; this is pinned so the *approvers* cannot.
///
/// Same empty-until-ceremony semantics as the key: [`pinned_roster_anchor`]
/// is `None` and the channel reports [`Outcome::NotConfigured`]. Later
/// rosters chain from it by co-signature; a build cut after a rotation or
/// roster change re-pins the newest (key, digest, seq) — release checklist,
/// MANIFEST.md §8.2 / §9.
pub const PINNED_ROSTER_DIGEST_HEX: &str =
    "ebd2bc1f8f239b07dd66c38e6c36dc5ae68170ba769037850ad164eec1bc9977";

/// The `seq` of the pinned roster (`1` at the key ceremony; re-pinned
/// together with [`PINNED_ROSTER_DIGEST_HEX`] when a build moves the anchor).
pub const PINNED_ROSTER_SEQ: u64 = 2;

/// The roster anchor this build pins, or `None` while the digest is empty
/// or malformed (no ceremony yet — the channel is disabled).
pub fn pinned_roster_anchor() -> Option<RosterAnchor> {
    RosterAnchor::new(PINNED_ROSTER_DIGEST_HEX, PINNED_ROSTER_SEQ)
}

/// Default update host: the tracker's `/updates` routes (UPD-F serves
/// `manifest.json` there). `LH_UPDATE_BASE_URL` overrides it — a mirror
/// serves the same signed documents, so this is a network choice, never a
/// trust choice.
pub const DEFAULT_UPDATE_BASE_URL: &str = "https://caw.landhunter.app/updates";

/// Categories this wrapper knows how to load (plan §3.5: built-in set; a
/// category outside it is new function = a new wrapper version → badge, not
/// content). `resolver` is never one of them (plan §8) and is refused
/// structurally before this set is even consulted.
pub const KNOWN_CATEGORIES: &[&str] = &["rules", "data"];

/// Tauri event the UI layer listens to; payload is a [`NoticeOut`].
pub const NOTICE_EVENT: &str = "lh-update-notice";

/// The first check waits until the app is up and the tray exists; then
/// daily. Volunteers stay offline for weeks at a time — ordering is by
/// `version`, never by time, so a missed check costs nothing.
const STARTUP_CHECK_DELAY_SECS: u64 = 15;
const RECHECK_EVERY_SECS: u64 = 24 * 60 * 60;

/// The update base URL in effect: `LH_UPDATE_BASE_URL`, else the default.
pub fn update_base_url() -> String {
    std::env::var("LH_UPDATE_BASE_URL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_UPDATE_BASE_URL.to_string())
}

/// The release key the client holds now: the adopted one, else the binary
/// pin. `None` while the pin is empty (no key ceremony yet) — the channel
/// is disabled rather than trusting an unconfigured verifier. An adopted
/// key is used as stored; a corrupt one simply fails every signature check.
pub fn release_key_now(trust: &TrustStore, pin: &str) -> Option<String> {
    if let Some(adopted) = trust
        .release_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        return Some(adopted.to_string());
    }
    Some(pin.trim().to_string()).filter(|k| is_pinned_key(k))
}

fn is_pinned_key(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The release ML-DSA-65 key the client anchors v2 release signatures
/// against: the adopted one, else the binary pin (§12.6 — mirrored from
/// [`release_key_now`]). `None` while the pin is empty (no release PQ key
/// ceremony yet): v2 documents then refuse, and v1 documents verify as
/// before.
pub fn release_pqc_key_now(trust: &TrustStore, pin: &str) -> Option<String> {
    if let Some(adopted) = trust
        .release_pqc_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        return Some(adopted.to_string());
    }
    Some(pin.trim().to_string()).filter(|k| verify::is_pqc_key(k))
}

// ---------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------

/// What one check concluded. Serialized to the UI layer as
/// `{ "state": "...", ... }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Outcome {
    /// Nothing newer: the installed version is current.
    UpToDate { version: String },
    /// Content applied and switched to. Silent unless `security`.
    Applied {
        version: String,
        security: bool,
        /// The manifest also rotated the release key (always `security`).
        rotated: bool,
        files: usize,
        bytes: u64,
    },
    /// A rotation at the already-installed version: key adopted, nothing loaded.
    KeyAdopted { version: String },
    /// Trusted, but carries a category this wrapper does not know: needs a
    /// new wrapper version. Nothing loaded.
    NewVersion {
        version: String,
        unknown: Vec<String>,
    },
    /// A document was refused. Nothing changed; `detail` says why.
    Refused { detail: String },
    /// Fetch, disk or switch failure. Nothing changed; `detail` says why.
    Failed { detail: String },
    /// The release key is not pinned in this build: the channel is disabled.
    NotConfigured,
    /// Another check is already running.
    Busy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    pub at_ms: u64,
    pub installed: String,
    pub outcome: Outcome,
    /// The notice this check emitted, if any.
    pub notice: Option<NoticeOut>,
}

fn report(installed: &Version, outcome: Outcome, notice: Option<NoticeOut>) -> CheckReport {
    CheckReport {
        at_ms: store::now_ms(),
        installed: installed.to_string(),
        outcome,
        notice,
    }
}

// ---------------------------------------------------------------------------
// One check — Tauri-free so the whole procedure is unit-tested
// ---------------------------------------------------------------------------

/// Run one full check against `base_url`. The client trusts the adopted
/// release key in its store, else `pin` (the binary's); the release
/// ML-DSA-65 key it anchors v2 documents against is the adopted PQ key, else
/// `pqc_pin` (empty = no release PQ key ceremony yet: v2 documents refuse);
/// with no roster held it can adopt only `anchor` (the binary's).
/// `on_notice` receives every notice the check produces; the caller decides
/// how to surface it (the app emits a Tauri event).
///
/// Either key pin missing → [`Outcome::NotConfigured`], nothing fetched. A
/// baselined client whose trust store is gone → [`Outcome::Refused`] with
/// [`store::TrustLost`]'s reason, nothing fetched; the ONE write such a
/// loss makes is the trust-lost notice placeholder (U8) — a roster-less
/// document [`store::load_trust`] still refuses, never a rebuilt store.
pub async fn run_check(
    data_dir: &Path,
    base_url: &str,
    pin: &str,
    pqc_pin: &str,
    anchor: Option<&RosterAnchor>,
    fetcher: &dyn Fetcher,
    on_notice: &mut (dyn FnMut(&NoticeOut) + Send),
) -> CheckReport {
    let installed = store::installed_version(data_dir);
    let mut trust = match store::load_trust(data_dir) {
        Ok(trust) => trust,
        Err(lost) => {
            store::log_line(data_dir, &format!("REFUSED {lost}; keeping {installed}"));
            // UPD-RT U8 (scope add): trust-lost is loud in the UI, not only
            // in the log. The notice persists into a roster-less placeholder
            // — one `load_trust` still answers TrustLost on, so this is
            // never a trust rebuild — and re-shows at every start until the
            // store is restored or the user acknowledges it.
            let placeholder = TrustStore {
                notice: Some(Notice::TrustLost),
                ..TrustStore::default()
            };
            let _ = store::save_trust(data_dir, &placeholder);
            let notice = NoticeOut::TrustLost;
            on_notice(&notice);
            return report(
                &installed,
                Outcome::Refused {
                    detail: lost.to_string(),
                },
                Some(notice),
            );
        }
    };
    let current_key = match (release_key_now(&trust, pin), anchor) {
        (Some(key), Some(_)) => key,
        (key, _) => {
            // Nothing is trusted and nothing is fetched. Say it once.
            // (Here with a key means the anchor is missing.)
            let why = if key.is_none() {
                "release key not pinned in this build"
            } else {
                "roster anchor not pinned in this build"
            };
            if trust.last_check_ms.is_none() {
                store::log_line(
                    data_dir,
                    &format!("{why} — update channel disabled until the key ceremony"),
                );
                trust.last_check_ms = Some(store::now_ms());
                let _ = store::save_trust(data_dir, &trust);
            }
            return report(&installed, Outcome::NotConfigured, None);
        }
    };
    // The release ML-DSA key v2 documents are anchored against (§12.6): the
    // adopted one, else the binary pin — `None` (empty pin, no ceremony
    // yet) refuses v2 documents inside the verifier and leaves v1 working.
    let mut current_pqc_key = release_pqc_key_now(&trust, pqc_pin);
    trust.last_check_ms = Some(store::now_ms());
    // UPD-RT U6: nothing older than the floor verifies — the newest of the
    // content in place, this wrapper's built-in version, and the high-water
    // mark (the newest version any verified manifest has named, kept in
    // trust.json). What the client runs does not change with it: a manifest
    // above the installed version is still an update to apply.
    let baseline = verify::Baseline::new(installed, trust.high_water());
    let urls = match UpdateUrls::new(base_url) {
        Ok(u) => u,
        Err(e) => {
            store::log_line(data_dir, &format!("update URL rejected: {e}"));
            return report(&installed, Outcome::Failed { detail: e }, None);
        }
    };

    // 1. Fetch both documents.
    let fetched = async {
        let manifest = fetcher
            .fetch(&urls.manifest_url(&installed), loader::MAX_DOCUMENT_BYTES)
            .await?;
        let roster = fetcher
            .fetch(&urls.roster_url(&installed), loader::MAX_DOCUMENT_BYTES)
            .await?;
        Ok::<_, String>((manifest, roster))
    }
    .await;
    let (manifest_bytes, roster_bytes) = match fetched {
        Ok(pair) => pair,
        Err(e) => {
            store::log_line(
                data_dir,
                &format!("fetch failed ({e}); keeping {installed}"),
            );
            return unchanged(
                data_dir,
                &mut trust,
                &installed,
                Outcome::Failed { detail: e },
                None,
                on_notice,
            );
        }
    };

    // 1b. Signed by the key we hold? A latest manifest signed by another
    //     key means one or more rotations happened while this client was
    //     away (UPD-RT U3). Walk the published chain to the newest key
    //     first; everything below then runs under it. A structurally
    //     broken manifest is left for step 2 to refuse in its own words.
    let behind = peek_manifest(&manifest_bytes)
        .ok()
        .filter(|p| !p.key.is_empty() && p.key != current_key);
    // Why the walk did not reach the latest manifest's key, when it could
    // not: said alongside the ordinary path's own refusal of that manifest.
    let mut chain_note: Option<String> = None;
    if let (Some(latest), Some(anchor)) = (behind.as_ref(), anchor) {
        let walk = loader::ChainWalk::new(
            current_key.clone(),
            current_pqc_key.clone(),
            store::held_roster(data_dir, &trust),
            Some(anchor.clone()),
            baseline,
        );
        match catch_up_rotations(data_dir, &mut trust, &urls, fetcher, latest, walk).await {
            // The walk's own notices go out first, in order.
            CatchUp::Act { decision, notices } => {
                for notice in &notices {
                    on_notice(notice);
                }
                return act_on(
                    data_dir, &mut trust, &installed, &urls, fetcher, *decision, on_notice,
                )
                .await;
            }
            CatchUp::Proceed { notices } => {
                for notice in &notices {
                    on_notice(notice);
                }
            }
            CatchUp::Refused { refusal, notices } => {
                for notice in &notices {
                    on_notice(notice);
                }
                let detail = format!(
                    "{refusal}; the latest manifest is signed by {}, not the held key {current_key}",
                    latest.key
                );
                store::log_line(data_dir, &format!("REFUSED {detail}; keeping {installed}"));
                return unchanged(
                    data_dir,
                    &mut trust,
                    &installed,
                    Outcome::Refused {
                        detail: detail.clone(),
                    },
                    Some(detail),
                    on_notice,
                );
            }
            CatchUp::Unreached { why, notices } => {
                for notice in &notices {
                    on_notice(notice);
                }
                chain_note = Some(why);
            }
            CatchUp::Failed(e) => {
                store::log_line(
                    data_dir,
                    &format!("fetch failed ({e}); keeping {installed}"),
                );
                return unchanged(
                    data_dir,
                    &mut trust,
                    &installed,
                    Outcome::Failed { detail: e },
                    None,
                    on_notice,
                );
            }
        }
    }
    // The key in hand may have advanced along the chain.
    let current_key = match release_key_now(&trust, pin) {
        Some(key) => key,
        None => {
            let refusal = "no release key is held after the chain walk".to_string();
            store::log_line(data_dir, &format!("REFUSED {refusal}; keeping {installed}"));
            return unchanged(
                data_dir,
                &mut trust,
                &installed,
                Outcome::Refused {
                    detail: refusal.clone(),
                },
                Some(refusal),
                on_notice,
            );
        }
    };
    // …and so may the release PQ key the walk adopted hop by hop.
    current_pqc_key = release_pqc_key_now(&trust, pqc_pin);

    // 2. Verify, then 3–5 on the result.
    match verify_documents(
        &manifest_bytes,
        &roster_bytes,
        &current_key,
        current_pqc_key.as_deref(),
        data_dir,
        &trust,
        anchor,
        baseline,
    ) {
        Ok(decision) => {
            act_on(
                data_dir, &mut trust, &installed, &urls, fetcher, decision, on_notice,
            )
            .await
        }
        Err(mut refusal) => {
            if let Some(why) = chain_note {
                refusal.reason.push_str(&format!(
                    "; the published rotation chain could not be walked ({why})"
                ));
            }
            store::log_line(data_dir, &format!("REFUSED {refusal}; keeping {installed}"));
            unchanged(
                data_dir,
                &mut trust,
                &installed,
                Outcome::Refused {
                    detail: refusal.to_string(),
                },
                Some(refusal.to_string()),
                on_notice,
            )
        }
    }
}

/// The signer and the core digest of a structurally valid manifest —
/// enough to tell whether the latest document is signed by the key the
/// client holds, and whether two manifests are the same document, before
/// any signature is checked. `Err` on any structural problem; the
/// ordinary path refuses it with the same words, so a caller that cannot
/// act on the peek simply proceeds.
struct PeekedManifest {
    /// `signatures.release.key`; empty when the manifest is unsigned.
    key: String,
    /// `core_digest(signed_string(core))`.
    digest: String,
}

fn peek_manifest(bytes: &[u8]) -> Result<PeekedManifest, verify::Refusal> {
    let doc = verify::parse_manifest_document(bytes)?;
    verify::validate_manifest(&doc)?;
    Ok(PeekedManifest {
        key: doc["signatures"]["release"]["key"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        digest: verify::core_digest(&verify::signed_string(&doc)?),
    })
}

/// How a chain walk ended for this check.
enum CatchUp {
    /// Trust advanced to the newest key and the latest manifest is signed
    /// by it: the ordinary path continues against the key now held.
    Proceed { notices: Vec<NoticeOut> },
    /// The latest publication was the last step itself: act on it like any
    /// trusted manifest. `notices` are the walk's own and go out first.
    Act {
        /// Boxed: the only large variant of an enum that is otherwise small.
        decision: Box<Decision>,
        notices: Vec<NoticeOut>,
    },
    /// A document was refused — the index, or a hop under the key and
    /// roster the client held at that step. Trust stays at the last
    /// adopted hop.
    Refused {
        refusal: verify::Refusal,
        notices: Vec<NoticeOut>,
    },
    /// The index or a step bundle could not be fetched, so the walk never
    /// reached the latest manifest's key. Not a failure of its own: the
    /// latest manifest is still a document signed by a key this client
    /// does not hold, and the ordinary path refuses it in those words —
    /// this is the reason recovery did not succeed, appended to them.
    Unreached {
        why: String,
        notices: Vec<NoticeOut>,
    },
    /// A verified hop could not be persisted (disk).
    Failed(String),
}

/// UPD-RT U3: the latest manifest is signed by a key the client does not
/// hold. Fetch the published rotation chain (`steps/index.json`), find the
/// client's position in it, and walk the remaining steps in order
/// ([`loader::walk_chain`]), adopting each verified hop as it goes — so a
/// client that was offline across several rotations reaches the newest key
/// with every hop verified under the key and roster it held at that step.
/// Afterwards the latest manifest either verifies under the key now held
/// ([`CatchUp::Proceed`]) or *was* the last step, in which case it is acted
/// on directly ([`CatchUp::Act`]).
///
/// Every hop is persisted the moment it verifies, so an interruption —
/// network, crash, a refused step — leaves the client on a fully verified
/// state further along the chain, and the next check resumes from there.
/// A hop never loads content (manifests are full snapshots; the latest one
/// suffices), but a rotation adopted on the way is a security event and
/// gets the loud notice, once for the walk; a walk that stops short still
/// announces what it adopted, and leaves a security hop's unreached content
/// pending ([`walk_stopped`]). Notices come back to the caller to emit.
///
/// When the walk cannot reach the latest manifest's key the outcome is
/// still a refusal of that manifest, never a bare fetch failure: it is
/// signed by a key this client does not hold, and that is what the client
/// reports — with the chain's reason beside it.
async fn catch_up_rotations(
    data_dir: &Path,
    trust: &mut TrustStore,
    urls: &UpdateUrls,
    fetcher: &dyn Fetcher,
    latest: &PeekedManifest,
    mut walk: loader::ChainWalk,
) -> CatchUp {
    // What the client runs and its floor at the start of the walk. The walk
    // raises `walk.baseline.floor` hop by hop; the last step's own manifest
    // is acted on against this one, so "installed" still means installed.
    let baseline = walk.baseline;
    // `run_check` refuses an unanchored build before fetching anything, so a
    // walk always has a digest to start from — and fails closed regardless.
    let Some(digest) = walk.roster_digest() else {
        return CatchUp::Refused {
            refusal: verify::Refusal::new(
                verify::Step::Chain,
                "no roster is held and this build pins no roster anchor — a chain walk has no position to start from",
            ),
            notices: Vec::new(),
        };
    };
    let held_key = walk.key.as_str();
    // The decision to walk is worth a line on its own: whatever happens
    // next — no index, a garbage index, a refused hop — the log says why
    // the chain was consulted and from where.
    store::log_line(
        data_dir,
        &format!(
            "CHAIN: latest manifest is signed by {}, not the held key {held_key} — walking the rotation chain from (key {held_key}, roster {digest})",
            latest.key
        ),
    );
    let index_bytes = match fetcher
        .fetch(&urls.steps_index_url(), loader::MAX_DOCUMENT_BYTES)
        .await
    {
        Ok(bytes) => bytes,
        Err(e) => {
            store::log_line(
                data_dir,
                &format!("CHAIN: could not fetch the rotation chain index ({e})"),
            );
            return CatchUp::Unreached {
                why: format!("{}: {e}", urls.steps_index_url()),
                notices: Vec::new(),
            };
        }
    };
    let index = match verify::parse_steps_index(&index_bytes) {
        Ok(index) => index,
        Err(refusal) => {
            return CatchUp::Refused {
                refusal,
                notices: Vec::new(),
            }
        }
    };
    store::log_line(
        data_dir,
        &format!("CHAIN: {} step(s) published", index.steps.len()),
    );
    if index.is_final_state(held_key, digest) {
        return CatchUp::Refused {
            refusal: verify::Refusal::new(
                verify::Step::Chain,
                format!(
                    "the held key {held_key} is already the newest step's key, but the latest manifest is signed by {} — the host serves a document from outside the chain",
                    latest.key
                ),
            ),
            notices: Vec::new(),
        };
    }
    let Some(start) = index.position(held_key, digest) else {
        let reason = if index.steps.is_empty() {
            format!(
                "the host publishes no steps, yet the latest manifest is signed by {}, not the held key {held_key}",
                latest.key
            )
        } else {
            format!(
                "no step starts from the held key {held_key} (roster {digest}): the published chain ({} step(s)) does not pass through this client's state",
                index.steps.len()
            )
        };
        return CatchUp::Refused {
            refusal: verify::Refusal::new(verify::Step::Chain, reason),
            notices: Vec::new(),
        };
    };
    let walked = loader::walk_chain(
        fetcher,
        urls,
        &index,
        start,
        &mut walk,
        KNOWN_CATEGORIES,
        &mut |hop| {
            // Verified under the key held a moment ago: adopt now. A hop
            // loads nothing, so the trust store is the only write.
            commit_trust(trust, &hop.decision.manifest);
            store::save_trust(data_dir, trust)?;
            store::log_line(data_dir, &hop_line(hop));
            Ok(())
        },
    )
    .await;
    let last = match walked {
        Ok(last) => last,
        Err(loader::ChainStop::Refused(refusal)) => {
            store::log_line(
                data_dir,
                &format!(
                    "CHAIN: stopped after {} verified hop(s); now at key {}",
                    walk.hops, walk.key
                ),
            );
            let mut notices = Vec::new();
            walk_stopped(&walk, trust, &mut notices);
            return CatchUp::Refused { refusal, notices };
        }
        Err(loader::ChainStop::Fetch(e)) => {
            store::log_line(
                data_dir,
                &format!(
                    "CHAIN: stopped after {} verified hop(s); now at key {}; {e}",
                    walk.hops, walk.key
                ),
            );
            let mut notices = Vec::new();
            walk_stopped(&walk, trust, &mut notices);
            return CatchUp::Unreached { why: e, notices };
        }
        Err(loader::ChainStop::Adopt(e)) => {
            store::log_line(
                data_dir,
                &format!("could not persist the trust a chain hop established: {e}"),
            );
            return CatchUp::Failed(e);
        }
    };
    let manifest = &last.decision.manifest;
    let latest_is_last = manifest.core_digest == latest.digest;
    let last_rotates = manifest.new_release_key.is_some();
    let (roster_seq, roster_core, last_version) = (
        manifest.roster.seq,
        manifest.roster.core_digest.clone(),
        manifest.version,
    );
    // The last rotation the walk adopted that nothing else will announce.
    let loud_for = |rotations: usize| {
        rotations
            .checked_sub(1)
            .and_then(|i| walk.rotations.get(i))
            .map(|v| NoticeOut::SecurityRequired {
                version: v.to_string(),
                applied: true,
            })
    };
    if walk.key == latest.key {
        let notices = loud_for(walk.rotations.len()).into_iter().collect();
        store::log_line(
            data_dir,
            &format!(
                "CHAIN: walked {} hop(s) ({} rotation(s)); now at key {} (roster seq {roster_seq}, core {roster_core}); proceeding to the latest manifest",
                walk.hops,
                walk.rotations.len(),
                walk.key
            ),
        );
        // UPD-RT U8: the rotation the walk adopted is announced from the
        // persisted store, like every applied rotation `act_on` announces —
        // the hop notice above dies with the check unless it lands in
        // trust.json, and a tray-resident app whose window was closed
        // would never see the rotation at all. It is persisted for the
        // last adopted hop; the per-hop saves carried the adoption, this
        // is the notice's own write. A pending loud notice stays (U4): it
        // is the louder incident, and stays loud until it is installed.
        if let Some(rotation) = walk.rotations.last() {
            let loud_pending = trust.notice.as_ref().is_some_and(|n| {
                matches!(n, Notice::SecurityRequired { .. }) && !n.resolved_at(baseline.installed)
            });
            if !loud_pending {
                trust.notice = Some(Notice::SecurityApplied {
                    version: rotation.to_string(),
                    rotated: true,
                });
                save(data_dir, trust);
            }
        }
        return CatchUp::Proceed { notices };
    }
    if latest_is_last {
        // The newest thing the host published is this rotation (§8.1 step
        // 7: the next manifest follows under the new key). It was adopted
        // above like every hop; act on it for its content and its notice,
        // against the floor the client started from rather than the chain's
        // raised one. Its own rotation is the action's to announce, not the
        // walk's.
        let notices = loud_for(walk.rotations.len() - usize::from(last_rotates))
            .into_iter()
            .collect();
        store::log_line(
            data_dir,
            &format!(
                "CHAIN: walked {} hop(s); the latest manifest IS step {} ({last_version}); acting on it",
                walk.hops, last.n
            ),
        );
        let mut decision = last.decision;
        decision.action = match verify::action_for(&decision.manifest, baseline, KNOWN_CATEGORIES) {
            Ok(action) => action,
            Err(refusal) => return CatchUp::Refused { refusal, notices },
        };
        return CatchUp::Act {
            decision: Box::new(decision),
            notices,
        };
    }
    let mut notices = Vec::new();
    walk_stopped(&walk, trust, &mut notices);
    CatchUp::Refused {
        refusal: verify::Refusal::new(
            verify::Step::Chain,
            format!(
                "walked {} hop(s) to key {}, but the latest manifest is signed by {} — neither the key now held nor the last step's document",
                walk.hops, walk.key, latest.key
            ),
        ),
        notices,
    }
}

/// A walk that stopped short of acting on the latest manifest. What it
/// adopted is adopted — a rotation is a security event like any other, and
/// gets its applied notice even though the walk did not finish. What it
/// verified but did not load is outstanding: a security hop's files were
/// never fetched (a hop loads nothing), so they are persisted as pending
/// and stay loud at every start until content lands — exactly like a
/// security update whose download failed (plan §5).
fn walk_stopped(walk: &loader::ChainWalk, trust: &mut TrustStore, notices: &mut Vec<NoticeOut>) {
    if let Some(rotation) = walk.rotations.last() {
        notices.push(NoticeOut::SecurityRequired {
            version: rotation.to_string(),
            applied: true,
        });
    }
    if let Some(version) = walk.security_content {
        trust.notice = Some(Notice::SecurityRequired {
            version: version.to_string(),
        });
    }
}

/// One log line per hop, so a walk can be read back step by step: what was
/// verified, under which key, and what it adopted.
fn hop_line(hop: &loader::Hop) -> String {
    let m = &hop.decision.manifest;
    let approvers = format!(
        "approvers {} ({} required)",
        m.valid_approvers.join(","),
        m.required_approvers
    );
    match &m.new_release_key {
        Some(new_key) => format!(
            "HOP {}/{}: rotation {} verified under {} ({approvers}; core {}); ADOPTED release key {new_key}; roster seq {} (core {}) verified under {}",
            hop.n,
            hop.of,
            m.version,
            hop.from_key,
            m.core_digest,
            m.roster.seq,
            m.roster.core_digest,
            m.roster.signed_by
        ),
        None => {
            let cosigners: Vec<&str> = m.roster.document["signatures"]["approvers"]
                .as_array()
                .map(|list| {
                    list.iter()
                        .filter_map(|s| s["key_id"].as_str())
                        .collect()
                })
                .unwrap_or_default();
            let from_seq = hop
                .from_roster_seq
                .map(|s| s.to_string())
                .unwrap_or_else(|| "none held".to_string());
            format!(
                "HOP {}/{}: roster seq {from_seq} -> {} (core {}) verified under {} (co-signed by {}) riding manifest {} ({approvers}; core {}); release key unchanged",
                hop.n,
                hop.of,
                m.roster.seq,
                m.roster.core_digest,
                m.roster.signed_by,
                cosigners.join(","),
                m.version,
                m.core_digest
            )
        }
    }
}

/// Steps 3–5 on a trusted manifest: stage + gate every file, switch, commit
/// trust, emit the notice, report. A manifest's app-release section (§4.7)
/// is staged here too, independently of the content action — see
/// [`app_update`]. Shared by the ordinary path and the
/// last hop of a chain walk (whose manifest is the latest publication).
async fn act_on(
    data_dir: &Path,
    trust: &mut TrustStore,
    installed: &Version,
    urls: &UpdateUrls,
    fetcher: &dyn Fetcher,
    decision: Decision,
    on_notice: &mut (dyn FnMut(&NoticeOut) + Send),
) -> CheckReport {
    let manifest = &decision.manifest;
    // UPD-RT U6: the core verified, so its version is now the lowest this
    // client will ever accept again. Recorded before anything else happens,
    // so a refused download or a failed switch cannot take it back — the next
    // check persists it with the rest of the store.
    trust.raise_high_water(&manifest.version);
    // App self-update (MANIFEST.md §4.7): the manifest may also advertise a
    // newer build of THIS wrapper inside its signed core. Staged
    // independently of the content action — same verification, same
    // download gate — and installed at the next start (`app_update`). A
    // staging failure never blocks the content update.
    let app_version = manifest.app.as_ref().map(|a| a.version.to_string());
    let app_security = manifest.security;
    let app_stage = app_update::stage_from_manifest(
        fetcher,
        urls,
        data_dir,
        manifest,
        app_update::current_target(),
        store::built_in_version(),
    )
    .await;
    let report = act_on_content(
        data_dir, trust, installed, urls, fetcher, decision, on_notice,
    )
    .await;
    // The app notice goes out after the content action has written its
    // own notice, so neither clobbers the other: the pending marker (on
    // success) or trust.notice (on a security staging failure) carries
    // it across restarts.
    match app_stage {
        Ok(app_update::StageOutcome::Staged(marker)) => {
            let notice = app_update::notice_for(&marker);
            on_notice(&notice);
        }
        Ok(app_update::StageOutcome::Nothing) => {}
        Err(e) => {
            store::log_line(
                data_dir,
                &format!("app update staging failed: {e}; keeping {installed}"),
            );
            if app_security {
                if let Some(version) = app_version {
                    let notice = NoticeOut::SecurityRequired {
                        version: version.clone(),
                        applied: false,
                    };
                    on_notice(&notice);
                    // Persist the loud pending when nothing louder or
                    // unrelated is pending (plan §5: loud at every start
                    // until the build installs). No marker exists —
                    // nothing was staged — so trust.notice is what
                    // carries it. An ack-class SecurityApplied (the
                    // content action's own) upgrades to the pending
                    // loud incident: an uninstalled update outranks a
                    // confirmation; an unresolved pending notice stays.
                    let free = match &trust.notice {
                        None => true,
                        Some(Notice::SecurityApplied { .. }) => true,
                        Some(n) => n.resolved_at(*installed),
                    };
                    if free {
                        trust.notice = Some(Notice::SecurityRequired { version });
                        trust.last_refusal = Some(format!("app update staging failed: {e}"));
                        let _ = store::save_trust(data_dir, trust);
                    }
                }
            }
        }
    }
    report
}

/// The content action itself — steps 3–5 per [`Action`], unchanged.
async fn act_on_content(
    data_dir: &Path,
    trust: &mut TrustStore,
    installed: &Version,
    urls: &UpdateUrls,
    fetcher: &dyn Fetcher,
    decision: Decision,
    on_notice: &mut (dyn FnMut(&NoticeOut) + Send),
) -> CheckReport {
    let manifest = &decision.manifest;
    match decision.action {
        Action::UpToDate => {
            if trust
                .notice
                .as_ref()
                .is_some_and(|n| n.resolved_at(*installed))
            {
                trust.notice = None;
            }
            trust.last_refusal = None;
            save(data_dir, trust);
            report(
                installed,
                Outcome::UpToDate {
                    version: installed.to_string(),
                },
                None,
            )
        }
        Action::NewVersion => {
            let unknown: Vec<String> = manifest
                .categories
                .iter()
                .filter(|c| !KNOWN_CATEGORIES.contains(&c.as_str()))
                .cloned()
                .collect();
            let version = manifest.version.to_string();
            let categories = unknown.join(",");
            // UPD-RT U4. This is the one update the wrapper cannot apply: the
            // user has to install a new wrapper. When it is a SECURITY update
            // that is exactly when plan §5 must fire — the loud notice, at
            // every start until installed — not the badge. Nothing is loaded.
            if manifest.security {
                if let Some(new_key) = &manifest.new_release_key {
                    store::log_line(
                        data_dir,
                        &format!(
                            "ROTATION {version} to key {new_key} rides a manifest that needs a newer wrapper (category {categories}): NOT adopted here — the next check walks the published chain and adopts it there"
                        ),
                    );
                }
                store::log_line(
                    data_dir,
                    &format!(
                        "SECURITY update {version} needs a newer wrapper (category {categories} is not built into this one); NOT loaded — install the new wrapper"
                    ),
                );
                trust.notice = Some(Notice::SecurityRequired {
                    version: version.clone(),
                });
                trust.last_refusal = None;
                save(data_dir, trust);
                let notice = NoticeOut::SecurityRequired {
                    version: version.clone(),
                    applied: false,
                };
                on_notice(&notice);
                return report(
                    installed,
                    Outcome::NewVersion { version, unknown },
                    Some(notice),
                );
            }
            // A quiet badge never replaces a pending loud notice: the host
            // serves only the latest manifest, so the next one in the train
            // must not silence a security update that is still outstanding.
            let loud_pending = trust.notice.as_ref().is_some_and(|n| {
                matches!(n, Notice::SecurityRequired { .. }) && !n.resolved_at(*installed)
            });
            if loud_pending {
                store::log_line(
                    data_dir,
                    &format!(
                        "NEW VERSION {version} needs a newer wrapper (category {categories}); badge not shown — a security update is still pending and stays loud"
                    ),
                );
                trust.last_refusal = None;
                save(data_dir, trust);
                let notice = pending_notice(trust, installed, on_notice);
                return report(installed, Outcome::NewVersion { version, unknown }, notice);
            }
            let notice = NoticeOut::NewVersion {
                version: manifest.version.to_string(),
            };
            trust.notice = Some(Notice::NewVersion {
                version: manifest.version.to_string(),
            });
            trust.last_refusal = None;
            save(data_dir, trust);
            on_notice(&notice);
            report(
                installed,
                Outcome::NewVersion {
                    version: manifest.version.to_string(),
                    unknown,
                },
                Some(notice),
            )
        }
        Action::AdoptKey => {
            // Verified under the old key + quorum: adopt now. Nothing is
            // loaded (same version), so the trust store is the only write.
            commit_trust(trust, manifest);
            trust.last_refusal = None;
            // UPD-RT U8: the rotation notice persists with the store — a
            // tray-resident app whose window was closed at check time still
            // shows it on the next mount, until acknowledged.
            trust.notice = Some(Notice::SecurityApplied {
                version: manifest.version.to_string(),
                rotated: true,
            });
            if let Err(e) = store::save_trust(data_dir, trust) {
                store::log_line(
                    data_dir,
                    &format!("could not persist the adopted release key: {e}"),
                );
                return report(installed, Outcome::Failed { detail: e }, None);
            }
            store::log_line(
                data_dir,
                &format!(
                    "ADOPTED release key {} (rotation {}); core {}",
                    manifest.new_release_key.as_deref().unwrap_or_default(),
                    manifest.version,
                    manifest.core_digest
                ),
            );
            let notice = NoticeOut::SecurityRequired {
                version: manifest.version.to_string(),
                applied: true,
            };
            on_notice(&notice);
            report(
                installed,
                Outcome::KeyAdopted {
                    version: manifest.version.to_string(),
                },
                Some(notice),
            )
        }
        Action::Apply => {
            // 3. Stage + gate every file. A failure here leaves the pointer,
            // the key and the roster exactly as they were.
            let staged = match loader::stage_files(fetcher, urls, manifest, data_dir).await {
                Ok(s) => s,
                Err(e) => {
                    store::log_line(
                        data_dir,
                        &format!("download refused: {e}; keeping {installed}"),
                    );
                    if manifest.security {
                        // Loud from now on, at every start, until it installs.
                        trust.notice = Some(Notice::SecurityRequired {
                            version: manifest.version.to_string(),
                        });
                    }
                    return unchanged(
                        data_dir,
                        trust,
                        installed,
                        Outcome::Failed { detail: e },
                        None,
                        on_notice,
                    );
                }
            };
            // 4. Publish the directory, then repoint. Then 5. commit trust.
            let previous = store::load_pointer(data_dir);
            let pointer =
                match loader::switch(data_dir, &manifest.version, &staged.dir, previous.as_ref()) {
                    Ok(p) => p,
                    Err(e) => {
                        store::log_line(
                            data_dir,
                            &format!("switch failed: {e}; keeping {installed}"),
                        );
                        return unchanged(
                            data_dir,
                            trust,
                            installed,
                            Outcome::Failed { detail: e },
                            None,
                            on_notice,
                        );
                    }
                };
            let rotated = manifest.new_release_key.is_some();
            commit_trust(trust, manifest);
            // UPD-RT U8: a security apply is announced from the persisted
            // store — shown by a late-mounted UI until acknowledged. A quiet
            // apply stays silent and clears whatever notice was pending
            // (its version is installed by construction) — but an ack-class
            // notice it did not create is not its to resolve: an applied
            // rotation the chain walk persisted, or a trust loss, only ever
            // leaves through the user's ack.
            trust.notice = match &trust.notice {
                Some(notice @ (Notice::SecurityApplied { .. } | Notice::TrustLost))
                    if !manifest.security =>
                {
                    Some(notice.clone())
                }
                _ => manifest.security.then(|| Notice::SecurityApplied {
                    version: pointer.version.clone(),
                    rotated,
                }),
            };
            trust.last_refusal = None;
            if let Err(e) = store::save_trust(data_dir, trust) {
                // Content is live but trust did not advance: the next check
                // re-verifies the same documents and heals.
                store::log_line(
                    data_dir,
                    &format!(
                        "content switched to {} but the trust store did not save: {e}",
                        pointer.version
                    ),
                );
                return report(
                    installed,
                    Outcome::Failed {
                        detail: format!("trust store: {e}"),
                    },
                    None,
                );
            }
            store::log_line(
                data_dir,
                &format!(
                    "APPLIED {} ({} file(s), {} bytes; issued {}; approvers {} ({} required); core {}; roster seq {} (core {}); previous {} kept until a clean run)",
                    pointer.version,
                    staged.files,
                    staged.bytes,
                    chrono::DateTime::from_timestamp_millis(manifest.issued_at as i64)
                        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
                        .unwrap_or_else(|| manifest.issued_at.to_string()),
                    manifest.valid_approvers.join(","),
                    manifest.required_approvers,
                    manifest.core_digest,
                    manifest.roster.seq,
                    manifest.roster.core_digest,
                    pointer.previous_dir.as_deref().unwrap_or("none")
                ),
            );
            if let Some(new_key) = &manifest.new_release_key {
                store::log_line(
                    data_dir,
                    &format!(
                        "ADOPTED release key {new_key} (rotation {}); roster seq {} verified under {}",
                        pointer.version, manifest.roster.seq, manifest.roster.signed_by
                    ),
                );
            }
            let notice = if manifest.security {
                NoticeOut::SecurityRequired {
                    version: pointer.version.clone(),
                    applied: true,
                }
            } else {
                NoticeOut::ContentApplied {
                    version: pointer.version.clone(),
                }
            };
            on_notice(&notice);
            report(
                installed,
                Outcome::Applied {
                    version: pointer.version.clone(),
                    security: manifest.security,
                    rotated,
                    files: staged.files,
                    bytes: staged.bytes,
                },
                Some(notice),
            )
        }
    }
}

/// Steps 1–2 of MANIFEST.md §6 on raw bytes: strict parse of both
/// documents, then the algorithm against the key and roster the client
/// holds (the pinned anchor standing in for a roster it has yet to adopt).
/// `baseline` carries the installed version and the no-downgrade floor
/// (UPD-RT U6).
#[allow(clippy::too_many_arguments)] // the anchored PQ key rides beside the Ed25519 one
fn verify_documents(
    manifest_bytes: &[u8],
    roster_bytes: &[u8],
    current_key: &str,
    expected_pqc_key: Option<&str>,
    data_dir: &Path,
    trust: &TrustStore,
    anchor: Option<&RosterAnchor>,
    baseline: verify::Baseline,
) -> Result<Decision, verify::Refusal> {
    let manifest = verify::parse_manifest_document(manifest_bytes)?;
    let roster = verify::parse_roster_document(roster_bytes)?;
    let held = store::held_roster(data_dir, trust);
    verify::verify_manifest(
        &manifest,
        &roster,
        current_key,
        expected_pqc_key,
        held.as_ref(),
        anchor,
        baseline,
        KNOWN_CATEGORIES,
    )
}

/// Trust after a verified manifest: the adopted key when it rotated, the
/// roster the approver signatures were counted against, and — for every
/// verified manifest, hop or latest — the high-water mark (UPD-RT U6).
fn commit_trust(trust: &mut TrustStore, manifest: &Manifest) {
    trust.raise_high_water(&manifest.version);
    if let Some(new_key) = &manifest.new_release_key {
        trust.release_key = Some(new_key.clone());
    }
    // The PQ half is adopted with its Ed25519 pair (§12.6): a v2 rotation
    // names both (§12.4), so a generation never lands without its PQ key.
    if let Some(new_pqc_key) = &manifest.new_release_pqc_key {
        trust.release_pqc_key = Some(new_pqc_key.clone());
    }
    trust.roster = Some(manifest.roster.document.clone());
}

fn save(data_dir: &Path, trust: &TrustStore) {
    if let Err(e) = store::save_trust(data_dir, trust) {
        store::log_line(data_dir, &format!("could not write the trust store: {e}"));
    }
}

/// Nothing changed: record the attempt (and `refusal`, when there is one),
/// re-emit a notice that is still pending (plan §5 — shown until resolved),
/// and hand back the report.
fn unchanged(
    data_dir: &Path,
    trust: &mut TrustStore,
    installed: &Version,
    outcome: Outcome,
    refusal: Option<String>,
    on_notice: &mut (dyn FnMut(&NoticeOut) + Send),
) -> CheckReport {
    trust.last_check_ms = Some(store::now_ms());
    if refusal.is_some() {
        trust.last_refusal = refusal;
    }
    save(data_dir, trust);
    let pending = pending_notice(trust, installed, on_notice);
    report(installed, outcome, pending)
}

/// Re-emit a still-pending notice. One the installed version has overtaken
/// is dropped (resolved), emitting nothing.
fn pending_notice(
    trust: &TrustStore,
    installed: &Version,
    on_notice: &mut (dyn FnMut(&NoticeOut) + Send),
) -> Option<NoticeOut> {
    let notice = trust.notice.clone()?;
    if notice.resolved_at(*installed) {
        return None;
    }
    let out = to_notice_out(&notice);
    on_notice(&out);
    Some(out)
}

/// A pending notice as the UI layer receives it (not yet applied). The
/// ack-class notices surface through the same `security_required` shape the
/// component already renders for applied events — and `trust_lost` as its
/// own state the UI renders loud.
fn to_notice_out(notice: &Notice) -> NoticeOut {
    match notice {
        Notice::NewVersion { version } => NoticeOut::NewVersion {
            version: version.clone(),
        },
        Notice::SecurityRequired { version } => NoticeOut::SecurityRequired {
            version: version.clone(),
            applied: false,
        },
        Notice::SecurityApplied { version, .. } => NoticeOut::SecurityRequired {
            version: version.clone(),
            applied: true,
        },
        Notice::TrustLost => NoticeOut::TrustLost,
    }
}

/// The user acknowledged the persisted applied / trust-lost notice (the
/// notice dialog's OK button). Pending loud notices are deliberately not
/// ackable this way — plan §5 keeps them loud at every start until the
/// security update is installed. On a lost store the ack edits the
/// roster-less placeholder in place; trust is never rebuilt from the pin.
fn ack_notice(data_dir: &Path) -> Result<(), String> {
    let mut trust = match store::load_trust(data_dir) {
        Ok(trust) => trust,
        Err(_) => store::lost_store(data_dir)
            .ok_or_else(|| "no readable trust store — nothing to acknowledge".to_string())?,
    };
    if matches!(
        trust.notice,
        Some(Notice::SecurityApplied { .. }) | Some(Notice::TrustLost)
    ) {
        trust.notice = None;
        store::save_trust(data_dir, &trust)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// App wiring
// ---------------------------------------------------------------------------

/// Single-flight + last report, managed Tauri state.
#[derive(Default)]
pub struct UpdateManager {
    in_progress: AtomicBool,
    last: Mutex<Option<CheckReport>>,
}

impl UpdateManager {
    fn begin(&self) -> bool {
        !self.in_progress.swap(true, Ordering::SeqCst)
    }

    fn finish(&self, report: CheckReport) -> CheckReport {
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(report.clone());
        self.in_progress.store(false, Ordering::SeqCst);
        report
    }

    pub fn last(&self) -> Option<CheckReport> {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

fn data_dir_of(app: &AppHandle) -> Result<PathBuf, String> {
    let st = app.state::<Arc<crate::contributor::AppState>>();
    Ok(st.data_dir().to_path_buf())
}

/// Startup: reap the previous content after a clean run, re-emit any pending
/// notice so the UI shows it from the first frame, and schedule the checks.
pub fn init(app: &AppHandle) {
    app.manage(UpdateManager::default());
    let data_dir = match data_dir_of(app) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("update: {e}");
            return;
        }
    };
    // App self-update (MANIFEST.md §4.7): a verified pending build
    // installs HERE, before anything else — on the platforms that can
    // apply silently (Windows NSIS, Linux AppImage) the platform action
    // has already run by the time this returns `Applied`, and the
    // process exits so it can take over; where silent application is
    // impossible (`.deb`, `.dmg`) the notice re-emits and the marker
    // stays. Failures keep the running build and fall through to the
    // content machinery below.
    {
        let appimage = app_update::running_appimage();
        let outcome = app_update::apply_or_notice(
            &data_dir,
            appimage.as_deref(),
            store::built_in_version(),
            &mut |notice: &NoticeOut| {
                let _ = app.emit(NOTICE_EVENT, notice);
            },
        );
        if outcome == app_update::ApplyOutcome::Applied {
            // The installer / the new AppImage was spawned: exit before
            // the tray and the first check exist. `process::exit` on
            // purpose — deterministic mid-setup, and the update log is
            // written synchronously, so nothing is lost.
            std::process::exit(0);
        }
    }
    match loader::reap_previous(&data_dir) {
        Ok(Some(removed)) => store::log_line(
            &data_dir,
            &format!("removed previous content {}", removed.display()),
        ),
        Ok(None) => {}
        Err(e) => store::log_line(&data_dir, &format!("could not reap previous content: {e}")),
    }
    // One line per start naming what is running, so "which content is live"
    // is answerable from the log alone.
    match store::current_content_dir(&data_dir) {
        Some(dir) => store::log_line(
            &data_dir,
            &format!(
                "running content {} at {}",
                store::installed_version(&data_dir),
                dir.display()
            ),
        ),
        None => store::log_line(
            &data_dir,
            &format!(
                "no downloaded content; running the built-in {}",
                store::built_in_version()
            ),
        ),
    }
    let installed = store::installed_version(&data_dir);
    // A lost store is logged here too (once per start) so the fact is in
    // the log before the first check runs; the check itself refuses on it.
    let mut trust = match store::load_trust(&data_dir) {
        Ok(trust) => trust,
        Err(lost) => {
            store::log_line(&data_dir, &lost.to_string());
            // The check at +15s re-emits this; here it goes out early so the
            // first frame already carries the incident (U8, scope add).
            if let Some(notice) = store::lost_notice(&data_dir) {
                let _ = app.emit(NOTICE_EVENT, to_notice_out(&notice));
            }
            TrustStore::default()
        }
    };
    if let Some(notice) = trust.notice.clone() {
        if notice.resolved_at(installed) {
            trust.notice = None;
            let _ = store::save_trust(&data_dir, &trust);
        } else {
            let _ = app.emit(NOTICE_EVENT, to_notice_out(&notice));
        }
    }

    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(STARTUP_CHECK_DELAY_SECS)).await;
        loop {
            if let Err(e) = check_for_updates(handle.clone()).await {
                // Outcomes carry their own failures; this is only the
                // "could not even start" path.
                if let Ok(dir) = data_dir_of(&handle) {
                    store::log_line(&dir, &format!("update check could not run: {e}"));
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(RECHECK_EVERY_SECS)).await;
        }
    });
}

/// Exit path: a run on the current content finished cleanly. Called from
/// the app's exit events (idempotent).
pub fn mark_clean_run(app: &AppHandle) {
    if let Ok(dir) = data_dir_of(app) {
        if let Err(e) = loader::mark_clean_run(&dir) {
            store::log_line(&dir, &format!("could not record the clean run: {e}"));
        }
    }
}

/// Run one check now (the UI's "check for updates" action; also what the
/// scheduled task calls). Single-flight: a second call while one runs
/// reports `Busy`.
#[tauri::command]
pub async fn check_for_updates(app: AppHandle) -> Result<CheckReport, String> {
    let data_dir = data_dir_of(&app)?;
    let mgr = app.state::<UpdateManager>();
    if !mgr.begin() {
        return Ok(report(
            &store::installed_version(&data_dir),
            Outcome::Busy,
            None,
        ));
    }
    let fetcher = HttpFetcher::new(&format!(
        "lh-contributor-gui/{} caw-update-check",
        env!("CARGO_PKG_VERSION")
    ))?;
    let handle = app.clone();
    let report = run_check(
        &data_dir,
        &update_base_url(),
        PINNED_RELEASE_KEY_HEX,
        PINNED_RELEASE_PQC_KEY_HEX,
        pinned_roster_anchor().as_ref(),
        &fetcher,
        &mut |notice: &NoticeOut| {
            let _ = handle.emit(NOTICE_EVENT, notice);
        },
    )
    .await;
    Ok(mgr.finish(report))
}

/// The notice currently pending in the persisted trust store — what the
/// notice event carries and what a late-mounted UI renders first, exposed
/// for callers outside the Tauri command layer. A lost store answers with
/// the trust-lost notice the check persisted — the incident must reach a
/// late-mounted UI too.
pub fn pending_update_notice(data_dir: &Path) -> Option<NoticeOut> {
    let installed = store::installed_version(data_dir);
    let trust = match store::load_trust(data_dir) {
        Ok(trust) => trust,
        Err(_) => return store::lost_notice(data_dir).map(|n| to_notice_out(&n)),
    };
    pending_notice(&trust, &installed, &mut |_| {}).or_else(|| {
        // No persisted notice, but an app update is staged: the UI's
        // first render still carries it (the marker is the source of
        // truth for the pending self-update).
        store::load_app_update(data_dir).map(|m| app_update::notice_for(&m))
    })
}

/// The security update still outstanding, if any, and which version: the
/// trust store's unresolved `SecurityRequired` notice, else a
/// `security: true` app marker whose staged version parses newer than the
/// installed one. Plan §5 keeps a pending security update loud at every
/// start until it installs — this is what the UI consults so a closed
/// window cannot silence it.
pub fn security_update_pending(data_dir: &Path) -> Option<String> {
    let installed = store::installed_version(data_dir);
    if let Some(n) = store::load_trust(data_dir).ok().and_then(|t| t.notice) {
        if matches!(n, Notice::SecurityRequired { .. }) && !n.resolved_at(installed) {
            if let Notice::SecurityRequired { version } = n {
                return Some(version);
            }
        }
    }
    let marker = store::load_app_update(data_dir)?;
    if !marker.security {
        return None;
    }
    let staged = Version::parse(&marker.version)?;
    (staged > installed).then_some(marker.version)
}

/// The notice currently pending (what the event will carry), for the UI's
/// first render. A lost store answers with the trust-lost notice the check
/// persisted — the incident must reach a late-mounted UI too.
#[tauri::command]
pub fn get_update_notice(app: AppHandle) -> Option<NoticeOut> {
    pending_update_notice(&data_dir_of(&app).ok()?)
}

/// The notice dialog's OK button: acknowledge the persisted applied /
/// trust-lost notice. No-op for pending loud notices (plan §5) and when
/// there is nothing persisted to acknowledge.
#[tauri::command]
pub fn ack_update_notice(app: AppHandle) -> Result<(), String> {
    let data_dir = data_dir_of(&app)?;
    ack_notice(&data_dir)
}

/// The last check's report.
#[tauri::command]
pub fn get_update_status(app: AppHandle) -> Option<CheckReport> {
    app.state::<UpdateManager>().last()
}

#[cfg(test)]
mod tests;
