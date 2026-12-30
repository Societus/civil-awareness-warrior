//! Fetch + per-file sha256 gate + staging + atomic pointer switch
//! (plan §3.6–3.7; MANIFEST.md §10 "wrapper" rows).
//!
//! Nothing here decides trust: the loader only acts on a [`Manifest`] that
//! [`super::verify`] already accepted. Its own job is integrity of the bytes
//! on the wire and of the switch:
//!
//! * every file is fetched with a hard cap of its manifest `size`, then
//!   checked for `size` and `sha256` — any failure removes the staging
//!   directory and leaves the current version untouched (keep, log, stop);
//! * all files land in `<content>/.staging-<version>/` first; only a fully
//!   verified set is renamed into place as `v<version>`, and only then is
//!   the pointer rewritten atomically. A crash anywhere in between leaves
//!   the pointer naming the old content.
//! * the previous directory survives until one clean run, then is reaped
//!   at the next start;
//! * when the latest manifest is signed by a key the client does not hold
//!   (UPD-RT U3: it was offline across a rotation), the published step
//!   bundles are fetched and walked in order ([`walk_chain`]) — every hop
//!   verified by [`super::verify`] under the key and roster the client
//!   holds *at that step*, so the host's index can only route the walk to
//!   a refusal. The loader fetches in order and carries the state along;
//!   what each hop means is still not its decision.
//!
//! Network access is behind the [`Fetcher`] trait so every rule above is
//! tested with an in-memory map — no network in tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use futures_util::future::BoxFuture;
use futures_util::TryStreamExt;
use sha2::{Digest, Sha256};

use super::store::{self, ContentPointer};
use super::verify::{
    Baseline, Decision, Manifest, Refusal, Roster, RosterAnchor, Step, StepsIndex, Version,
};

/// Largest file the loader will buffer. Content categories for this app are
/// small data files; anything that declares more is refused before a byte
/// is fetched.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Manifest + roster documents are small JSON; the host caps them at 1 MiB.
pub const MAX_DOCUMENT_BYTES: u64 = 1024 * 1024;
const STAGING_PREFIX: &str = ".staging-";
const REPLACED_PREFIX: &str = ".replaced-";

// ---------------------------------------------------------------------------
// URLs
// ---------------------------------------------------------------------------

/// Where the update host serves the channel. One base URL:
///
/// | document     | URL                                            |
/// |--------------|------------------------------------------------|
/// | manifest     | `{base}/manifest.json?from=<installed>`         |
/// | roster       | `{base}/roster.json?from=<installed>`           |
/// | files        | `{base}/content/<version>/<manifest path>`     |
/// | app artifact | `{base}/app/<app version>/<artifact path>` (self-update, §4.7) |
/// | step index   | `{base}/steps/index.json`                      |
/// | step bundle  | `{base}/steps/<n>/manifest.json`, `…/roster.json` |
///
/// `from` tells the host which version the client runs so it can serve the
/// right next step — rotations must arrive in order (MANIFEST.md §8.2). A
/// static host ignores it; the step bundles below are how a client that
/// missed rotations catches up regardless (UPD-RT U3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateUrls {
    base: String,
}

impl UpdateUrls {
    /// `base` must be an http(s) URL without query or fragment; plain http
    /// only on loopback (the same rule as the coordinator URL). A trailing
    /// `/` is dropped.
    pub fn new(base: &str) -> Result<UpdateUrls, String> {
        let trimmed = base.trim().trim_end_matches('/');
        let url = reqwest::Url::parse(trimmed)
            .map_err(|e| format!("update URL is not a valid URL: {e}"))?;
        let loopback = crate::sidecar::is_loopback_url(trimmed);
        match url.scheme() {
            "https" => {}
            "http" if loopback => {}
            "http" => {
                return Err(
                    "non-HTTPS update URLs are only allowed for loopback/localhost — a plain-HTTP update host could be impersonated"
                        .to_string(),
                )
            }
            other => return Err(format!("update URL scheme must be http or https, not {other}")),
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err("update URL must not carry a query string or fragment".to_string());
        }
        Ok(UpdateUrls {
            base: trimmed.to_string(),
        })
    }

    pub fn manifest_url(&self, installed: &Version) -> String {
        format!("{}/manifest.json?from={installed}", self.base)
    }

    /// The roster carries the same `?from=<installed>` as the manifest so the
    /// host routes BOTH documents to the schema generation (v1 or v2 hybrid)
    /// this client can verify — a v2-capable client must not be handed a v1
    /// roster it cannot pair with its v2 manifest, nor a v1 client a v2 roster.
    pub fn roster_url(&self, installed: &Version) -> String {
        format!("{}/roster.json?from={installed}", self.base)
    }

    /// The rotation-chain index (MANIFEST.md §8.2 step bundles).
    pub fn steps_index_url(&self) -> String {
        format!("{}/steps/index.json", self.base)
    }

    /// Step `n`'s bundle: the manifest that carried the transition and the
    /// roster it establishes. `n` is a validated step number from the
    /// index (`>= 1`, built by this module, never from a document string).
    pub fn step_manifest_url(&self, n: u64) -> String {
        format!("{}/steps/{n}/manifest.json", self.base)
    }

    pub fn step_roster_url(&self, n: u64) -> String {
        format!("{}/steps/{n}/roster.json", self.base)
    }

    pub fn file_url(&self, version: &Version, path: &str) -> String {
        // `path` passed the manifest's segment rules at verification
        // (ASCII `[A-Za-z0-9._-]`, no `..`, no empty segment): nothing in it
        // can be reinterpreted as a URL component, so it joins verbatim.
        format!("{}/content/{version}/{path}", self.base)
    }

    /// The app-release artifact route (self-update, MANIFEST.md §4.7):
    /// `{base}/app/<app version>/<path>`. The `<app version>` is the wrapper
    /// build the manifest's `app` section advertises — not the manifest's
    /// content `version` — and `path` passed the artifact's segment rules at
    /// verification, so it joins verbatim like the content route above.
    pub fn app_url(&self, version: &Version, path: &str) -> String {
        format!("{}/app/{version}/{path}", self.base)
    }
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Rotation chain — walking the step bundles (MANIFEST.md §8.2, UPD-RT U3)
// ---------------------------------------------------------------------------

/// What the client holds as it walks the chain, step by step.
pub struct ChainWalk {
    /// The release key held at the current step.
    pub key: String,
    /// The release ML-DSA-65 key held at the current step (§12.6), advanced
    /// by the same rotations as `key`; `None` while this build pins no
    /// release PQ key (v2 steps then refuse, v1 steps are unaffected).
    pub pqc_key: Option<String>,
    /// The roster held at the current step; `None` until the first hop on
    /// a client that holds nothing yet (then the anchor is all it may
    /// baseline on — which is why step 1 must carry the anchor's roster).
    pub roster: Option<Roster>,
    /// The roster this build pins, consulted while nothing is held.
    pub anchor: Option<RosterAnchor>,
    /// What every hop's version is compared against: the client's own
    /// baseline (installed version + no-downgrade floor, UPD-RT U6), its
    /// floor raised to each hop's. The chain moves forward in `version` as
    /// in trust.
    pub baseline: Baseline,
    /// Hops verified and adopted so far.
    pub hops: usize,
    /// Versions of the hops that rotated the key, in order (for the notice).
    pub rotations: Vec<Version>,
    /// The newest verified hop that was a security update carrying files.
    /// A hop loads nothing, so if the walk stops before the latest manifest
    /// is applied that content is still outstanding — and it must stay
    /// loud until it installs, like any other pending security update.
    pub security_content: Option<Version>,
}

impl ChainWalk {
    pub fn new(
        key: String,
        pqc_key: Option<String>,
        roster: Option<Roster>,
        anchor: Option<RosterAnchor>,
        baseline: Baseline,
    ) -> ChainWalk {
        ChainWalk {
            key,
            pqc_key,
            roster,
            anchor,
            baseline,
            hops: 0,
            rotations: Vec::new(),
            security_content: None,
        }
    }

    /// The digest that names this position in the index: the held roster's
    /// core digest, else the anchor's.
    pub fn roster_digest(&self) -> Option<&str> {
        self.roster
            .as_ref()
            .map(|r| r.core_digest.as_str())
            .or_else(|| self.anchor.as_ref().map(|a| a.core_digest.as_str()))
    }
}

/// One verified hop.
pub struct Hop {
    pub n: u64,
    /// Steps in the published chain.
    pub of: u64,
    /// The key the step was verified under (held before the hop).
    pub from_key: String,
    /// `seq` of the roster held before the hop, if any.
    pub from_roster_seq: Option<u64>,
    /// The step bundle's manifest, trusted under `from_key`.
    pub decision: Decision,
}

/// Why a walk stopped before the end. Trust then stays at the last hop
/// that was adopted (each one is persisted as it verifies).
pub enum ChainStop {
    /// A document was refused; the reason names the step.
    Refused(Refusal),
    /// A step bundle could not be fetched.
    Fetch(String),
    /// A verified hop could not be persisted.
    Adopt(String),
}

/// Walk steps `start..` of the chain in order, fetching each step bundle
/// and verifying it under the key and roster the client holds at that
/// step ([`verify::verify_chain_hop`]) — so the host's index can only
/// route the walk to a refusal, never past a signature. `on_hop` runs after
/// each verified hop with the trust it establishes, before the walk
/// advances: the caller adopts and persists it there, so an interruption
/// costs at most the hops not yet taken. Returns the last hop.
pub async fn walk_chain(
    fetcher: &dyn Fetcher,
    urls: &UpdateUrls,
    index: &StepsIndex,
    start: usize,
    walk: &mut ChainWalk,
    known_categories: &[&str],
    on_hop: &mut (dyn FnMut(&Hop) -> Result<(), String> + Send),
) -> Result<Hop, ChainStop> {
    let of = index.steps.len() as u64;
    let mut last: Option<Hop> = None;
    for entry in index.steps.iter().skip(start) {
        let n = entry.n;
        let manifest_url = urls.step_manifest_url(n);
        let roster_url = urls.step_roster_url(n);
        let manifest_bytes = fetcher
            .fetch(&manifest_url, MAX_DOCUMENT_BYTES)
            .await
            .map_err(|e| ChainStop::Fetch(format!("step {n}/{of}: {e}")))?;
        let roster_bytes = fetcher
            .fetch(&roster_url, MAX_DOCUMENT_BYTES)
            .await
            .map_err(|e| ChainStop::Fetch(format!("step {n}/{of}: {e}")))?;
        let decision = super::verify::verify_chain_hop(
            &manifest_bytes,
            &roster_bytes,
            &walk.key,
            walk.pqc_key.as_deref(),
            walk.roster.as_ref(),
            walk.anchor.as_ref(),
            walk.baseline,
            known_categories,
        )
        .map_err(|inner| {
            ChainStop::Refused(Refusal::new(Step::Chain, format!("step {n}/{of}: {inner}")))
        })?;
        // The index must describe what verified, or it is not the issuer's.
        let manifest = &decision.manifest;
        let to_key = manifest
            .new_release_key
            .as_deref()
            .unwrap_or(walk.key.as_str());
        if to_key != entry.to_release_key || manifest.roster.core_digest != entry.to_roster_digest {
            return Err(ChainStop::Refused(Refusal::new(
                Step::Chain,
                format!(
                    "step {n}/{of}: the index says this step adopts key {} and roster {}, but its signed documents lead to key {to_key} and roster {}",
                    entry.to_release_key, entry.to_roster_digest, manifest.roster.core_digest
                ),
            )));
        }
        let hop = Hop {
            n,
            of,
            from_key: walk.key.clone(),
            from_roster_seq: walk.roster.as_ref().map(|r| r.seq),
            decision,
        };
        on_hop(&hop).map_err(ChainStop::Adopt)?;
        if let Some(new_key) = &hop.decision.manifest.new_release_key {
            walk.key = new_key.clone();
            walk.rotations.push(hop.decision.manifest.version);
        }
        // The PQ half advances with its Ed25519 pair (§12.6), so the next
        // hop's v2 documents anchor against the generation just adopted.
        if let Some(new_pqc_key) = &hop.decision.manifest.new_release_pqc_key {
            walk.pqc_key = Some(new_pqc_key.clone());
        }
        walk.roster = Some(hop.decision.manifest.roster.clone());
        walk.baseline
            .raising_floor_to(hop.decision.manifest.version);
        if hop.decision.manifest.security && !hop.decision.manifest.files.is_empty() {
            walk.security_content = Some(hop.decision.manifest.version);
        }
        walk.hops += 1;
        last = Some(hop);
    }
    last.ok_or_else(|| {
        ChainStop::Refused(Refusal::new(
            Step::Chain,
            "no step to walk from this position",
        ))
    })
}

// Fetching
// ---------------------------------------------------------------------------

/// GET `url`, at most `max_bytes`. A body over the cap is an error, never a
/// truncated success — a truncated file would fail the sha256 gate anyway,
/// but the cap is also what keeps a hostile host from streaming forever.
pub trait Fetcher: Send + Sync {
    fn fetch<'a>(&'a self, url: &'a str, max_bytes: u64) -> BoxFuture<'a, Result<Vec<u8>, String>>;
}

/// The real transport: reqwest over rustls, bounded connect + total time.
pub struct HttpFetcher {
    client: reqwest::Client,
    user_agent: String,
}

impl HttpFetcher {
    pub fn new(user_agent: &str) -> Result<HttpFetcher, String> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(120))
            // Never follow a redirect (UPD-RT U11; the SDK's own rule for
            // chunk uploads). reqwest's default follows up to 10 hops to any
            // origin and scheme, so a hostile route could send this machine
            // to a third party or to plain HTTP on loopback — disclosing the
            // IP and wrapper version and issuing blind GETs from the
            // volunteer's machine. Integrity would survive (every byte is
            // signature- and hash-gated), but the host must serve the
            // document itself; a 3xx is an error.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("update HTTP client: {e}"))?;
        Ok(HttpFetcher {
            client,
            user_agent: user_agent.to_string(),
        })
    }
}

impl Fetcher for HttpFetcher {
    fn fetch<'a>(&'a self, url: &'a str, max_bytes: u64) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let resp = self
                .client
                .get(url)
                .header(reqwest::header::USER_AGENT, &self.user_agent)
                .send()
                .await
                .map_err(|e| format!("could not reach {url}: {e}"))?;
            let status = resp.status();
            if status.is_redirection() {
                return Err(format!(
                    "HTTP {status} from {url} — redirects are not followed; the update host must serve the document itself"
                ));
            }
            if !status.is_success() {
                return Err(format!("HTTP {status} from {url}"));
            }
            let cap = || format!("{url}: body exceeds the {max_bytes}-byte cap");
            if resp.content_length().is_some_and(|n| n > max_bytes) {
                return Err(cap());
            }
            let mut body: Vec<u8> = Vec::new();
            let mut stream = resp.bytes_stream();
            while let Some(chunk) = stream
                .try_next()
                .await
                .map_err(|e| format!("download stream error from {url}: {e}"))?
            {
                if body.len() as u64 + chunk.len() as u64 > max_bytes {
                    return Err(cap());
                }
                body.extend_from_slice(&chunk);
            }
            Ok(body)
        })
    }
}

/// An in-memory host for tests: URL → bytes; an unknown URL is a 404.
#[cfg(test)]
pub(crate) struct MapFetcher {
    files: std::collections::BTreeMap<String, Vec<u8>>,
    pub requested: std::sync::Mutex<Vec<String>>,
}

#[cfg(test)]
impl MapFetcher {
    pub fn new(files: &[(&str, &[u8])]) -> MapFetcher {
        MapFetcher {
            files: files
                .iter()
                .map(|(u, b)| (u.to_string(), b.to_vec()))
                .collect(),
            requested: std::sync::Mutex::new(Vec::new()),
        }
    }
}

#[cfg(test)]
impl Fetcher for MapFetcher {
    fn fetch<'a>(&'a self, url: &'a str, max_bytes: u64) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        self.requested.lock().unwrap().push(url.to_string());
        Box::pin(async move {
            let body = self
                .files
                .get(url)
                .ok_or_else(|| format!("HTTP 404 Not Found from {url}"))?;
            if body.len() as u64 > max_bytes {
                return Err(format!("{url}: body exceeds the {max_bytes}-byte cap"));
            }
            Ok(body.clone())
        })
    }
}

// ---------------------------------------------------------------------------
// Staging — download + per-file gate
// ---------------------------------------------------------------------------

/// A fully verified file set waiting in its staging directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staged {
    pub dir: PathBuf,
    pub files: usize,
    pub bytes: u64,
}

/// Download every manifest file into `<content>/.staging-<version>/`,
/// checking `size` and `sha256` on each. The manifest's `path` rules
/// (relative, no `..`, ASCII segments) were enforced at verification; the
/// destination is assembled from the same segments under the staging root.
///
/// Any failure removes the staging directory and returns the error: the
/// current version is untouched (plan §3.6).
pub async fn stage_files(
    fetcher: &dyn Fetcher,
    urls: &UpdateUrls,
    manifest: &Manifest,
    data_dir: &Path,
) -> Result<Staged, String> {
    let staging = staging_dir(data_dir, &manifest.version);
    // A leftover from an interrupted earlier attempt is not a resume: the
    // gate only trusts bytes it fetched and hashed in one piece.
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(|e| format!("staging dir {}: {e}", staging.display()))?;

    let outcome = stage_into(fetcher, urls, manifest, &staging).await;
    match outcome {
        Ok(staged) => Ok(staged),
        Err(e) => {
            let _ = fs::remove_dir_all(&staging);
            Err(e)
        }
    }
}

async fn stage_into(
    fetcher: &dyn Fetcher,
    urls: &UpdateUrls,
    manifest: &Manifest,
    staging: &Path,
) -> Result<Staged, String> {
    // Refuse an absurd declared size before touching the network.
    if let Some(huge) = manifest.files.iter().find(|f| f.size > MAX_FILE_BYTES) {
        return Err(format!(
            "{}: declared size {} exceeds the {}-byte limit — refusing the manifest",
            huge.path, huge.size, MAX_FILE_BYTES
        ));
    }
    let mut bytes = 0u64;
    for entry in &manifest.files {
        // Belt and braces: a path that did not come through verification
        // never reaches the filesystem or a URL.
        if !super::verify::path_problems(&entry.path).is_empty() {
            return Err(format!(
                "{}: path failed validation — refusing the manifest",
                entry.path
            ));
        }
        let url = urls.file_url(&manifest.version, &entry.path);
        let body = fetcher.fetch(&url, entry.size).await?;
        if body.len() as u64 != entry.size {
            return Err(format!(
                "{}: size mismatch (manifest {}, got {}) — update discarded",
                entry.path,
                entry.size,
                body.len()
            ));
        }
        let digest = hex::encode(Sha256::digest(&body));
        if digest != entry.sha256 {
            return Err(format!(
                "{}: sha256 mismatch (manifest {}, got {digest}) — update discarded",
                entry.path, entry.sha256
            ));
        }
        let dest = staging.join(relative_path(&entry.path));
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("staging {}: {e}", parent.display()))?;
        }
        fs::write(&dest, &body).map_err(|e| format!("writing {}: {e}", dest.display()))?;
        bytes += body.len() as u64;
    }
    Ok(Staged {
        dir: staging.to_path_buf(),
        files: manifest.files.len(),
        bytes,
    })
}

fn staging_dir(data_dir: &Path, version: &Version) -> PathBuf {
    store::content_root(data_dir).join(format!("{STAGING_PREFIX}{version}"))
}

/// `a/b/c` → `<root>/a/b/c` from the manifest's already-validated segments.
fn relative_path(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for seg in path.split('/') {
        // Belt and braces: verification refused `..`, empty and non-ASCII
        // segments; a path that slipped through must still not escape.
        if !seg.is_empty() && seg != ".." && seg != "." {
            out.push(seg);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The switch
// ---------------------------------------------------------------------------

/// Publish a staged, fully verified set as `v<version>` and repoint the
/// loader at it. Order matters for crash safety: the directory is renamed
/// into place first (the pointer still names the old content), then the
/// pointer is rewritten atomically. The previous directory is recorded and
/// kept until one clean run.
pub fn switch(
    data_dir: &Path,
    version: &Version,
    staging: &Path,
    previous: Option<&ContentPointer>,
) -> Result<ContentPointer, String> {
    let root = store::content_root(data_dir);
    let dir = format!("v{version}");
    let final_dir = root.join(&dir);
    if final_dir.exists() {
        // Only reachable for a re-applied version after a crash between the
        // rename and the pointer write: the pointer does not name it.
        let aside = root.join(format!("{REPLACED_PREFIX}{version}-{}", std::process::id()));
        fs::rename(&final_dir, &aside).map_err(|e| format!("moving the stale {dir} aside: {e}"))?;
        let _ = fs::remove_dir_all(&aside);
    }
    fs::rename(staging, &final_dir).map_err(|e| format!("moving {dir} into place: {e}"))?;

    let previous_dir = match previous {
        Some(p) if p.dir != dir && is_generated_dir_name(&p.dir) => Some(p.dir.clone()),
        _ => None,
    };
    let pointer = ContentPointer {
        version: version.to_string(),
        dir,
        previous_dir,
        clean: false,
    };
    store::save_pointer(data_dir, &pointer)?;
    Ok(pointer)
}

/// Names this module generates (`v<version>`): the only directories the
/// reaper will ever remove.
fn is_generated_dir_name(name: &str) -> bool {
    name.starts_with('v')
        && name.len() > 1
        && name[1..].bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

// ---------------------------------------------------------------------------
// Previous-version lifecycle
// ---------------------------------------------------------------------------

/// Record that a run on the current content finished cleanly (the app is
/// exiting through its normal path). The previous directory goes at the
/// next start; a crash never marks a run clean, so a bad update always
/// leaves its predecessor recoverable on disk.
pub fn mark_clean_run(data_dir: &Path) -> Result<(), String> {
    let Some(mut pointer) = store::load_pointer(data_dir) else {
        return Ok(());
    };
    if pointer.clean || pointer.previous_dir.is_none() {
        return Ok(());
    }
    pointer.clean = true;
    store::save_pointer(data_dir, &pointer)
}

/// Startup housekeeping (UPD-RT U6): a content pointer older than this
/// wrapper's built-in version is dropped — the built-in content is what the
/// app ships with and is newer, so the pointer names a directory nothing
/// reads, and keeping it would only invite the floor to be read from it.
/// The directories it named go with it when their names are this module's
/// own. Returns the version the pointer named, when one was dropped.
pub fn drop_pointer_older_than_built_in(data_dir: &Path) -> Result<Option<Version>, String> {
    let built_in = store::built_in_version();
    let Some(pointer) = store::load_pointer(data_dir) else {
        return Ok(None);
    };
    let Some(version) = Version::parse(&pointer.version) else {
        return Ok(None);
    };
    if version >= built_in {
        return Ok(None);
    }
    fs::remove_file(store::pointer_path(data_dir))
        .map_err(|e| format!("could not drop the stale content pointer: {e}"))?;
    let root = store::content_root(data_dir);
    for name in std::iter::once(pointer.dir.as_str()).chain(pointer.previous_dir.as_deref()) {
        if is_generated_dir_name(name) {
            // Best-effort: a directory that will not go leaks disk, never
            // blocks the start.
            let _ = fs::remove_dir_all(root.join(name));
        }
    }
    store::log_line(
        data_dir,
        &format!(
            "dropped content pointer {version}: older than this wrapper's built-in {built_in} — running the built-in content"
        ),
    );
    Ok(Some(version))
}

/// Startup housekeeping: remove the previous directory once the current
/// content has had its clean run, and clear anything an interrupted attempt
/// left behind (staging dirs, moved-aside directories). Returns the path
/// removed, if any.
pub fn reap_previous(data_dir: &Path) -> Result<Option<PathBuf>, String> {
    drop_pointer_older_than_built_in(data_dir)?;
    let root = store::content_root(data_dir);
    let mut removed = None;
    if let Some(mut pointer) = store::load_pointer(data_dir) {
        if pointer.clean {
            if let Some(prev) = pointer.previous_dir.take() {
                if is_generated_dir_name(&prev) {
                    let dir = root.join(&prev);
                    if dir.is_dir() {
                        fs::remove_dir_all(&dir).map_err(|e| {
                            format!("removing previous content {}: {e}", dir.display())
                        })?;
                        removed = Some(dir);
                    }
                } else {
                    store::log_line(data_dir, &format!("content pointer names a previous dir {prev:?} this module did not generate — not removing it"));
                }
            }
            store::save_pointer(data_dir, &pointer)?;
        }
    }
    if let Ok(entries) = fs::read_dir(&root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with(STAGING_PREFIX) || name.starts_with(REPLACED_PREFIX) {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::update::verify::{verify_manifest, Baseline, Roster};
    use serde_json::Value;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    const CONTENT: [(&str, &[u8]); 2] = [
        ("rules/us-az/rules.json", b"{\"z\":1}"),
        ("data/notes.txt", b"hello\n"),
    ];

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lhc-update-loader-{label}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn urls() -> UpdateUrls {
        UpdateUrls::new("https://updates.example.test/updates/").unwrap()
    }

    fn manifest() -> Manifest {
        let doc: Value =
            serde_json::from_str(include_str!("fixtures/manifest_0.1.10.json")).unwrap();
        let roster: Value =
            serde_json::from_str(include_str!("fixtures/roster_v1_k1.json")).unwrap();
        let keys: Value = serde_json::from_str(include_str!("fixtures/keys.json")).unwrap();
        let release = keys["release"].as_str().unwrap();
        let held = Roster::from_stored(&roster).unwrap();
        verify_manifest(
            &doc,
            &roster,
            release,
            None,
            Some(&held),
            None,
            Baseline::new(Version::new(0, 1, 9), None),
            &["rules", "data"],
        )
        .unwrap()
        .manifest
    }

    fn file_url(path: &str) -> String {
        urls().file_url(&Version::new(0, 1, 10), path)
    }

    #[test]
    fn urls_normalize_and_lay_out_the_channel() {
        let u = urls();
        assert_eq!(
            u.manifest_url(&Version::new(0, 1, 9)),
            "https://updates.example.test/updates/manifest.json?from=0.1.9"
        );
        assert_eq!(
            u.roster_url(&Version::new(0, 1, 9)),
            "https://updates.example.test/updates/roster.json?from=0.1.9"
        );
        assert_eq!(
            u.file_url(&Version::new(0, 1, 10), "rules/us-az/rules.json"),
            "https://updates.example.test/updates/content/0.1.10/rules/us-az/rules.json"
        );

        assert!(
            UpdateUrls::new("http://127.0.0.1:8787/updates").is_ok(),
            "loopback http (dev host)"
        );
        assert!(UpdateUrls::new("http://localhost:8787").is_ok());
        let err = UpdateUrls::new("http://mirror.example.org/updates").unwrap_err();
        assert!(err.contains("loopback"), "{err}");
        assert!(UpdateUrls::new("ftp://x/updates").is_err());
        assert!(
            UpdateUrls::new("https://x/updates?x=1").is_err(),
            "no query"
        );
        assert!(
            UpdateUrls::new("https://x/updates#frag").is_err(),
            "no fragment"
        );
        assert!(UpdateUrls::new("not a url").is_err());
    }

    #[tokio::test]
    async fn stage_downloads_every_file_and_verifies_size_and_sha256() {
        let dir = temp_dir("stage-ok");
        let host = MapFetcher::new(&[
            (&file_url("rules/us-az/rules.json"), CONTENT[0].1),
            (&file_url("data/notes.txt"), CONTENT[1].1),
        ]);
        let staged = stage_files(&host, &urls(), &manifest(), &dir)
            .await
            .expect("staged");
        assert_eq!(staged.files, 2);
        assert_eq!(staged.bytes, 13);
        assert_eq!(
            staged.dir,
            store::content_root(&dir).join(".staging-0.1.10")
        );
        assert_eq!(
            fs::read(staged.dir.join("rules/us-az/rules.json")).unwrap(),
            CONTENT[0].1
        );
        assert_eq!(
            fs::read(staged.dir.join("data/notes.txt")).unwrap(),
            CONTENT[1].1
        );
        assert_eq!(
            *host.requested.lock().unwrap(),
            vec![
                file_url("data/notes.txt"),
                file_url("rules/us-az/rules.json")
            ],
            "manifest order"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn any_file_failure_discards_the_whole_staging_dir() {
        let dir = temp_dir("stage-bad");
        let good = manifest();
        // sha256 mismatch on the second file (first already written).
        let host = MapFetcher::new(&[
            (&file_url("rules/us-az/rules.json"), CONTENT[0].1),
            (&file_url("data/notes.txt"), b"hello "),
        ]);
        let e = stage_files(&host, &urls(), &good, &dir).await.unwrap_err();
        assert!(e.contains("data/notes.txt: sha256 mismatch"), "{e}");
        assert!(
            !store::content_root(&dir).join(".staging-0.1.10").exists(),
            "staging removed"
        );

        // size mismatch (short body) and truncated-by-cap (the cap equals the
        // declared size, so a long body fails inside the fetcher). The
        // manifest order is data/notes.txt first, so serve it correctly.
        let host = MapFetcher::new(&[
            (&file_url("data/notes.txt"), CONTENT[1].1),
            (&file_url("rules/us-az/rules.json"), b"{\"z\"}"),
        ]);
        let e = stage_files(&host, &urls(), &good, &dir).await.unwrap_err();
        assert!(
            e.contains("rules/us-az/rules.json: size mismatch (manifest 7, got 5)"),
            "{e}"
        );
        let host = MapFetcher::new(&[
            (&file_url("data/notes.txt"), CONTENT[1].1),
            (&file_url("rules/us-az/rules.json"), b"{\"z\":1}!!"),
        ]);
        let e = stage_files(&host, &urls(), &good, &dir).await.unwrap_err();
        assert!(
            e.contains("rules/us-az/rules.json: body exceeds the 7-byte cap"),
            "{e}"
        );

        // 404.
        let host = MapFetcher::new(&[]);
        let e = stage_files(&host, &urls(), &good, &dir).await.unwrap_err();
        assert!(e.contains("HTTP 404"), "{e}");
        assert!(
            !store::content_root(&dir).exists()
                || fs::read_dir(store::content_root(&dir))
                    .unwrap()
                    .next()
                    .is_none(),
            "nothing left behind"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn absurd_declared_size_is_refused_before_any_fetch() {
        let dir = temp_dir("stage-huge");
        let mut m = manifest();
        m.files[0].size = MAX_FILE_BYTES + 1;
        let host = MapFetcher::new(&[]);
        let e = stage_files(&host, &urls(), &m, &dir).await.unwrap_err();
        assert!(e.contains("exceeds the"), "{e}");
        assert!(host.requested.lock().unwrap().is_empty(), "no network");
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn switch_publishes_the_dir_then_repoints_and_keeps_the_previous() {
        // The fixtures are 0.1.10 content: keep the compiled crate version
        // out of the floor so release bumps cannot re-key this test.
        store::pin_built_in_floor_for_tests(Version::new(0, 1, 9));
        let dir = temp_dir("switch");
        let root = store::content_root(&dir);
        fs::create_dir_all(root.join("v0.1.9")).unwrap();
        fs::write(root.join("v0.1.9").join("old.txt"), b"old").unwrap();
        let old = ContentPointer {
            version: "0.1.9".to_string(),
            dir: "v0.1.9".to_string(),
            previous_dir: None,
            clean: false,
        };
        store::save_pointer(&dir, &old).unwrap();

        let host = MapFetcher::new(&[
            (&file_url("rules/us-az/rules.json"), CONTENT[0].1),
            (&file_url("data/notes.txt"), CONTENT[1].1),
        ]);
        let staged = stage_files(&host, &urls(), &manifest(), &dir)
            .await
            .unwrap();
        let pointer = switch(&dir, &Version::new(0, 1, 10), &staged.dir, Some(&old)).unwrap();

        assert_eq!(pointer.version, "0.1.10");
        assert_eq!(pointer.dir, "v0.1.10");
        assert_eq!(pointer.previous_dir.as_deref(), Some("v0.1.9"));
        assert!(!pointer.clean);
        assert_eq!(
            store::load_pointer(&dir),
            Some(pointer.clone()),
            "pointer on disk"
        );
        assert_eq!(store::installed_version(&dir), Version::new(0, 1, 10));
        assert_eq!(store::current_content_dir(&dir), Some(root.join("v0.1.10")));
        assert!(
            root.join("v0.1.10/rules/us-az/rules.json").is_file(),
            "content in place"
        );
        assert!(!staged.dir.exists(), "staging was renamed, not copied");
        assert_eq!(
            fs::read(root.join("v0.1.9").join("old.txt")).unwrap(),
            b"old",
            "previous kept until a clean run"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn previous_dir_is_reaped_only_after_a_clean_run() {
        // The fixtures are 0.1.10 content: keep the compiled crate version
        // out of the floor so release bumps cannot re-key this test.
        store::pin_built_in_floor_for_tests(Version::new(0, 1, 9));
        let dir = temp_dir("reap");
        let root = store::content_root(&dir);
        fs::create_dir_all(root.join("v0.1.9")).unwrap();
        fs::create_dir_all(root.join("v0.1.10")).unwrap();
        fs::create_dir_all(root.join(".staging-0.1.11")).unwrap();
        fs::create_dir_all(root.join(".replaced-0.1.10-123")).unwrap();
        let pointer = ContentPointer {
            version: "0.1.10".to_string(),
            dir: "v0.1.10".to_string(),
            previous_dir: Some("v0.1.9".to_string()),
            clean: false,
        };
        store::save_pointer(&dir, &pointer).unwrap();

        // Not clean yet: previous stays; interrupted leftovers go.
        assert_eq!(reap_previous(&dir).unwrap(), None);
        assert!(
            root.join("v0.1.9").is_dir(),
            "previous survives before the clean run"
        );
        assert!(!root.join(".staging-0.1.11").exists());
        assert!(!root.join(".replaced-0.1.10-123").exists());
        // mark_clean_run before a crash would be a lie — nothing is marked until asked.
        assert!(!store::load_pointer(&dir).unwrap().clean);

        mark_clean_run(&dir).unwrap();
        mark_clean_run(&dir).unwrap();
        assert!(
            store::load_pointer(&dir).unwrap().clean,
            "marking is idempotent"
        );
        assert_eq!(reap_previous(&dir).unwrap(), Some(root.join("v0.1.9")));
        assert!(!root.join("v0.1.9").exists());
        let p = store::load_pointer(&dir).unwrap();
        assert!(
            p.previous_dir.is_none() && p.clean,
            "pointer reflects the reap: {p:?}"
        );

        // A pointer naming a directory this module did not generate is never
        // removed, even when marked clean.
        let evil = ContentPointer {
            version: "0.1.10".to_string(),
            dir: "v0.1.10".to_string(),
            previous_dir: Some("../elsewhere".to_string()),
            clean: true,
        };
        store::save_pointer(&dir, &evil).unwrap();
        assert_eq!(reap_previous(&dir).unwrap(), None);
        assert!(fs::read_to_string(store::log_path(&dir))
            .unwrap()
            .contains("did not generate"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// UPD-RT U6: startup drops a content pointer older than this wrapper's
    /// built-in content — the built-in is what runs — together with the
    /// directories it named, and leaves a current one alone.
    #[test]
    fn a_pointer_older_than_the_built_in_content_is_dropped_at_startup() {
        let dir = temp_dir("stale-pointer");
        let root = store::content_root(&dir);
        let built_in = store::built_in_version();
        let older = if built_in.patch > 0 {
            Version::new(built_in.major, built_in.minor, built_in.patch - 1)
        } else if built_in.minor > 0 {
            Version::new(built_in.major, built_in.minor - 1, 0)
        } else {
            Version::new(built_in.major.saturating_sub(1), 0, 0)
        };
        assert!(
            older < built_in,
            "fixture needs a version below the built-in"
        );
        fs::create_dir_all(root.join(format!("v{older}"))).unwrap();
        fs::create_dir_all(root.join("v0.0.1")).unwrap();
        store::save_pointer(
            &dir,
            &store::ContentPointer {
                version: older.to_string(),
                dir: format!("v{older}"),
                previous_dir: Some("v0.0.1".to_string()),
                clean: false,
            },
        )
        .unwrap();
        assert_eq!(
            store::installed_version(&dir),
            built_in,
            "the floor holds even before the housekeeping runs"
        );

        assert_eq!(drop_pointer_older_than_built_in(&dir).unwrap(), Some(older));
        assert!(store::load_pointer(&dir).is_none(), "pointer dropped");
        assert!(
            !root.join(format!("v{older}")).exists(),
            "stale content went with it"
        );
        assert!(!root.join("v0.0.1").exists(), "its predecessor too");
        assert!(fs::read_to_string(store::log_path(&dir)).unwrap().contains(&format!(
            "dropped content pointer {older}: older than this wrapper's built-in {built_in} — running the built-in content"
        )));
        // Idempotent.
        assert_eq!(drop_pointer_older_than_built_in(&dir).unwrap(), None);

        // A pointer at or above the built-in version is untouched by the
        // startup path as a whole.
        let newer = Version::new(built_in.major, built_in.minor, built_in.patch + 1);
        fs::create_dir_all(root.join(format!("v{newer}"))).unwrap();
        store::save_pointer(
            &dir,
            &store::ContentPointer {
                version: newer.to_string(),
                dir: format!("v{newer}"),
                previous_dir: None,
                clean: false,
            },
        )
        .unwrap();
        assert_eq!(reap_previous(&dir).unwrap(), None);
        assert_eq!(
            store::load_pointer(&dir).unwrap().version,
            newer.to_string()
        );
        assert!(root.join(format!("v{newer}")).is_dir());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn switch_over_a_stale_same_version_dir() {
        let dir = temp_dir("switch-stale");
        let root = store::content_root(&dir);
        fs::create_dir_all(root.join("v0.1.10")).unwrap();
        fs::write(root.join("v0.1.10").join("partial.bin"), b"partial").unwrap();
        let staging = root.join(".staging-0.1.10");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("full.bin"), b"full").unwrap();
        let pointer = switch(&dir, &Version::new(0, 1, 10), &staging, None).unwrap();
        assert_eq!(
            pointer.previous_dir, None,
            "no previous pointer → nothing to keep"
        );
        assert_eq!(
            fs::read(root.join("v0.1.10").join("full.bin")).unwrap(),
            b"full"
        );
        assert!(
            !root.join("v0.1.10").join("partial.bin").exists(),
            "stale dir replaced whole"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // --- HttpFetcher against a one-shot loopback server ---------------------

    /// Serve one raw HTTP/1.1 response to the next connection.
    fn serve_once(response: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        });
        base
    }

    #[tokio::test]
    async fn http_fetcher_enforces_status_and_cap_on_the_wire() {
        let f = HttpFetcher::new("lhc-test").unwrap();

        let base = serve_once(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".to_string(),
        );
        assert_eq!(f.fetch(&format!("{base}ok"), 100).await.unwrap(), b"hello");

        let base = serve_once(
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
        );
        let e = f.fetch(&format!("{base}missing"), 100).await.unwrap_err();
        assert!(e.starts_with("HTTP 404"), "{e}");

        // Declared length over the cap: refused before reading the body.
        let big = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n{}",
            "x".repeat(1000)
        );
        let base = serve_once(big);
        let e = f.fetch(&format!("{base}big"), 10).await.unwrap_err();
        assert!(e.contains("exceeds the 10-byte cap"), "{e}");

        // No Content-Length (chunked): the running byte count enforces the cap.
        let body = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let base = serve_once(body.to_string());
        let e = f.fetch(&format!("{base}chunked"), 8).await.unwrap_err();
        assert!(e.contains("exceeds the 8-byte cap"), "{e}");
    }

    /// UPD-RT U11: the redirect the red team reproduced — a hostile route
    /// answering `302 → http://127.0.0.1:<other>/internal?leak=1` — must be
    /// an error, and the second origin must never see the request.
    #[tokio::test]
    async fn http_fetcher_does_not_follow_redirects() {
        let f = HttpFetcher::new("lhc-test").unwrap();
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = serve_once(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{}/internal?leak=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            target.local_addr().unwrap()
        ));
        let e = f
            .fetch(&format!("{base}manifest.json"), 100)
            .await
            .unwrap_err();
        assert!(
            e.starts_with("HTTP 302 Found from ") && e.contains("redirects are not followed"),
            "{e}"
        );
        // Give a followed redirect every chance to arrive before concluding
        // it never did.
        std::thread::sleep(Duration::from_millis(300));
        target.set_nonblocking(true).unwrap();
        assert!(
            matches!(target.accept(), Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock),
            "the redirect target was contacted"
        );
    }

    #[test]
    fn relative_path_cannot_escape_even_if_validation_were_bypassed() {
        assert_eq!(
            relative_path("a/b/c"),
            PathBuf::from("a").join("b").join("c")
        );
        assert_eq!(
            relative_path("../etc/passwd"),
            PathBuf::from("etc").join("passwd")
        );
        assert_eq!(relative_path("/abs/x"), PathBuf::from("abs").join("x"));
        assert!(is_generated_dir_name("v0.1.10"));
        assert!(!is_generated_dir_name("v"));
        assert!(!is_generated_dir_name("../v0.1.10"));
        assert!(!is_generated_dir_name("v0.1.10/../x"));
        assert!(!is_generated_dir_name("content"));
    }
}
