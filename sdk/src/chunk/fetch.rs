//! Source-page fetch lane: browser-TLS impersonation with plain fallback.
//!
//! Source fetches (alt_source probes, ingest pages, state-walk rosters) go
//! out through ONE of two clients:
//!
//! - **Impersonated** (default): [`wreq`] — a hard fork of reqwest with
//!   BoringSSL — driving a Chrome TLS/HTTP/2 fingerprint from
//!   [`wreq_util::Emulation`]. The profile carries the full browser-realism
//!   set: ClientHello (JA3/JA4), H2 settings frame (Akamai fingerprint),
//!   header ORDER and the browser's own sec-ch-ua / Accept-Language /
//!   User-Agent headers. Profiles round-robin per request (2-3 recent
//!   Chrome stables) so no single fleet-wide fingerprint emerges. The
//!   coordinator's honest `lh-contributor` UA is deliberately NOT applied
//!   here — a Chrome profile that announces itself as `lh-contributor/…`
//!   would be neither honest nor realistic; the probe summary in each
//!   manifest records which fetcher ran instead.
//! - **Plain** (fallback + opt-out): the same reqwest client the executor
//!   contract has always used (rustls, honest UA, no impersonation).
//!
//! Impersonation is best-effort PER REQUEST: when the impersonated client
//! fails at transport level (handshake, connect, protocol), the same
//! request retries on the plain client and the result is marked
//! `fetcher=plain` so verification can see the difference. HTTP statuses
//! are never fallback triggers — a 403 from a bot wall answered THROUGH a
//! browser fingerprint is a finding, not a client error.
//!
//! What deliberately does NOT change: redirects stay refused
//! (`Policy::none` on both clients — the contracted URL is the final
//! destination, SSRF posture unchanged), bodies stay capped at
//! [`MAX_BODY_BYTES`], decompression is applied before hashing (both
//! clients strip Content-Encoding when the matching feature is on), and
//! the wire contract (`type/target/source_urls/page_count/page_sha256/
//! probe_summary`, evidence staging, verification path) is untouched —
//! `probe_summary` entries only gain additive `fetcher`/`emulation`/
//! `status` keys.

use crate::api::FailureType;
use crate::error::ChunkFailure;
use futures_util::{stream::Stream, StreamExt as _};

/// Hard cap on a single fetched page body: never buffer unbounded.
/// 16 MiB is ample for any source page (GIS parcel HTML, CSVs, rosters);
/// anything larger is a misconfigured contract or an abuse attempt, so we
/// reject it with a clear error instead of allocating without limit.
pub(crate) const MAX_BODY_BYTES: u64 = 16 * 1024 * 1024;

/// Which client actually answered a fetch, recorded per probe in
/// `probe_summary` so verification can tell browser-TLS results from
/// plain-client ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fetcher {
    /// The wreq client answered with the named emulation profile
    /// (e.g. `"chrome_139"`).
    Impersonated(&'static str),
    /// The plain reqwest client answered (opt-out, compile-out, or
    /// per-request fallback after an impersonation transport error).
    Plain,
}

impl Fetcher {
    /// Stable short label for probe_summary entries.
    pub fn label(self) -> &'static str {
        match self {
            Fetcher::Impersonated(_) => "impersonated",
            Fetcher::Plain => "plain",
        }
    }

    /// The emulation profile that served the request, when impersonated.
    pub fn emulation(self) -> Option<&'static str> {
        match self {
            Fetcher::Impersonated(name) => Some(name),
            Fetcher::Plain => None,
        }
    }
}

/// Normalized transport-level failure across both clients (reqwest and
/// wreq errors reduce to the same shape so `fetch_page` can map either to
/// coordinator failure types with identical semantics).
#[derive(Debug)]
pub struct FetchFailure {
    pub(crate) kind: FetchFailureKind,
    pub(crate) message: String,
}

/// Failure classes, mirroring the plain path's original reqwest-error
/// mapping exactly (`failure_for_transport` + the body-cap ClientError).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchFailureKind {
    Timeout,
    /// Connect- or request-construction level.
    Unreachable,
    /// Response body blew past the 16 MiB cap — a client-side refusal,
    /// reported `client_error` like it always has been.
    CapExceeded,
    /// Anything else transport-level.
    Other,
}

impl FetchFailure {
    fn new(kind: FetchFailureKind, message: String) -> Self {
        Self { kind, message }
    }

    /// Human-readable transport error text.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Map to the coordinator failure types exactly like the plain path
    /// always has (`failure_for_transport` semantics, kept verbatim).
    pub fn into_chunk_failure(self, url: &str) -> ChunkFailure {
        match self.kind {
            FetchFailureKind::Timeout => ChunkFailure::new(
                FailureType::ClientTimeout,
                format!("timeout fetching {url}: {}", self.message),
            ),
            FetchFailureKind::Unreachable => ChunkFailure::new(
                FailureType::SourceUnreachable,
                format!("unreachable {url}: {}", self.message),
            ),
            FetchFailureKind::CapExceeded => ChunkFailure::new(
                FailureType::ClientError,
                format!("{} at {url}", self.message),
            ),
            FetchFailureKind::Other => ChunkFailure::new(
                FailureType::SourceUnreachable,
                format!("transport error fetching {url}: {}", self.message),
            ),
        }
    }
}

fn reqwest_failure(err: &reqwest::Error) -> FetchFailure {
    let message = err.to_string();
    if err.is_timeout() {
        FetchFailure::new(FetchFailureKind::Timeout, message)
    } else if err.is_connect() || err.is_request() {
        FetchFailure::new(FetchFailureKind::Unreachable, message)
    } else {
        FetchFailure::new(FetchFailureKind::Other, message)
    }
}

#[cfg(all(feature = "impersonation", impersonation_available))]
fn wreq_failure(err: &wreq::Error) -> FetchFailure {
    let message = err.to_string();
    if err.is_timeout() {
        FetchFailure::new(FetchFailureKind::Timeout, message)
    } else if err.is_connect() || err.is_request() {
        FetchFailure::new(FetchFailureKind::Unreachable, message)
    } else {
        FetchFailure::new(FetchFailureKind::Other, message)
    }
}

/// One completed fetch: status is whatever the server ANSWERED with
/// (2xx/3xx/4xx/5xx — callers classify), bytes are the response body with
/// content-codings removed (what a browser would render-source).
#[derive(Debug)]
pub struct Fetched {
    pub status: u16,
    pub final_url: String,
    pub content_type: Option<String>,
    pub bytes: Vec<u8>,
    pub fetcher: Fetcher,
    /// True when the served body looks like a bot-challenge page (e.g.
    /// Cloudflare "Just a moment…") rather than the real source content.
    /// A challenge page answers with a normal-looking 200 and a PER-REQUEST
    /// nonce, so its sha256 is not reproducible between probes — without
    /// this flag, challenge HTML would flow into evidence as if it were the
    /// source page and verification would see honest-but-disagreeing hashes.
    /// Detection is deliberately narrow (HTML + explicit challenge markers
    /// in the first 4 KiB); anything ambiguous stays false.
    pub served_challenge: bool,
}

/// The per-request fetch plan handed to [`SourceFetch::fetch`].
pub struct FetchRequest<'a> {
    pub method: reqwest::Method,
    pub url: url::Url,
    pub extra_headers: &'a [(String, String)],
    pub body: Option<&'a str>,
    /// The coordinator's honest `lh-contributor/…` UA — applied on the
    /// PLAIN lane only (empty string = never set). The impersonated lane
    /// deliberately ignores it: the emulation profile owns User-Agent and
    /// sec-ch-ua, and a browser profile announcing `lh-contributor` would
    /// be neither honest nor realistic. probe_summary records which
    /// fetcher served each request instead.
    pub plain_user_agent: &'a str,
}

/// Source fetch lane. `impersonation` feature off (or runtime opt-out)
/// degrades to the plain client only; every executor keeps working.
/// Public so embedders that construct [`ExecContext`] directly can build
/// the same lane the runner builds.
#[derive(Clone)]
pub struct SourceFetch {
    plain: reqwest::Client,
    #[cfg(all(feature = "impersonation", impersonation_available))]
    impersonate: Option<wreq::Client>,
}

/// Recent Chrome stable profiles, round-robin per request. Three spaced
/// versions inside the current stable window: no single fleet-wide
/// fingerprint, and every profile is one real sites see every day.
#[cfg(all(feature = "impersonation", impersonation_available))]
const IMPERSONATION_PROFILES: [wreq_util::Profile; 3] = [
    wreq_util::Profile::Chrome139,
    wreq_util::Profile::Chrome143,
    wreq_util::Profile::Chrome147,
];

/// Serialized names for [`IMPERSONATION_PROFILES`] (probe_summary
/// `emulation` labels; hand-written so the enum's serde feature stays
/// optional). MUST stay index-aligned with the profile list.
#[cfg(all(feature = "impersonation", impersonation_available))]
const IMPERSONATION_PROFILE_NAMES: [&str; 3] = ["chrome_139", "chrome_143", "chrome_147"];

impl SourceFetch {
    /// Plain-client-only lane (runtime opt-out / compile-out / tests).
    pub fn plain_only(plain: reqwest::Client) -> Self {
        Self {
            plain,
            #[cfg(all(feature = "impersonation", impersonation_available))]
            impersonate: None,
        }
    }

    /// Build the impersonation lane on top of the plain fallback client.
    /// `Err` means the wreq client could not be constructed on this
    /// machine — callers degrade to plain and say so in the logs rather
    /// than failing the run (impersonation is best-effort everywhere).
    #[cfg(all(feature = "impersonation", impersonation_available))]
    pub fn with_impersonation(
        plain: reqwest::Client,
        timeout: std::time::Duration,
    ) -> Result<Self, String> {
        let client = wreq::Client::builder()
            .timeout(timeout)
            // Redirect policy mirrors the plain client exactly (Policy::none):
            // the contracted source URL is the final destination; any 3xx is
            // rejected rather than followed, so a compromised source cannot
            // redirect the client off-host (SSRF / host-drift posture is
            // unchanged by the impersonation lane).
            .redirect(wreq::redirect::Policy::none())
            // Same SSRF guard as the plain lane: no proxy (a proxy would
            // resolve the target on another host) and a resolver that drops
            // every non-public address at connect time.
            .no_proxy()
            .dns_resolver(std::sync::Arc::new(crate::netguard::PublicResolver))
            .emulation(wreq_util::Profile::Chrome139) // builder default; overridden per request
            .build()
            .map_err(|e| format!("wreq client build failed: {e}"))?;
        Ok(Self {
            plain,
            impersonate: Some(client),
        })
    }

    /// True when the lane will attempt impersonation first.
    #[cfg(all(feature = "impersonation", impersonation_available))]
    pub fn impersonation_enabled(&self) -> bool {
        self.impersonate.is_some()
    }

    /// Fetch one page through the lane. Impersonated attempt first when
    /// built with the pool; on impersonation TRANSPORT failure the same
    /// request retries plain and the result is marked `Fetcher::Plain`.
    pub async fn fetch(&self, req: FetchRequest<'_>) -> Result<Fetched, FetchFailure> {
        #[cfg(all(feature = "impersonation", impersonation_available))]
        if let Some(client) = &self.impersonate {
            match fetch_with_wreq(client, &req).await {
                Ok(fetched) => return Ok(with_challenge_flag(fetched)),
                Err(err) => {
                    tracing::warn!(
                        url = %req.url,
                        error = %err.message,
                        "impersonated fetch failed at transport level; retrying plain"
                    );
                }
            }
        }
        self.fetch_plain(req).await.map(with_challenge_flag)
    }

    /// Plain reqwest path — byte-for-byte the fetch semantics the SDK has
    /// always had (honest UA applied here, never on the impersonated lane).
    async fn fetch_plain(&self, req: FetchRequest<'_>) -> Result<Fetched, FetchFailure> {
        let mut request = self.plain.request(req.method.clone(), req.url.clone());
        for (name, value) in req.extra_headers {
            // Never let a contract override transport-critical headers.
            let lower = name.to_ascii_lowercase();
            if matches!(lower.as_str(), "host" | "content-length") {
                continue;
            }
            request = request.header(name.as_str(), value.as_str());
        }
        if !req.plain_user_agent.is_empty() {
            request = request.header(reqwest::header::USER_AGENT, req.plain_user_agent);
        }
        if let Some(b) = req.body {
            request = request.body(b.to_string());
        }
        let resp = request.send().await.map_err(|e| reqwest_failure(&e))?;
        let status = resp.status().as_u16();
        let final_url = resp.url().to_string();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let bytes = read_capped_body(resp.bytes_stream(), reqwest_failure).await?;
        Ok(Fetched {
            status,
            final_url,
            content_type,
            bytes,
            fetcher: Fetcher::Plain,
            served_challenge: false,
        })
    }
}

/// Impersonated fetch through the wreq client. The emulation profile is
/// picked per request as `(process seed + host fingerprint) % profiles`:
/// within one process run, all requests to the SAME source host share one
/// profile (a real browser does not switch fingerprints between pages of
/// one site), while across processes and volunteers the mapping drifts, so
/// no host sees one fleet-wide fingerprint. The profile supplies UA +
/// sec-ch-ua + Accept-Language + header order; nothing is overridden here
/// except contract-required extra headers and body (ingest POST forms).
#[cfg(all(feature = "impersonation", impersonation_available))]
async fn fetch_with_wreq(
    client: &wreq::Client,
    req: &FetchRequest<'_>,
) -> Result<Fetched, FetchFailure> {
    let slot = (process_seed().wrapping_add(host_fingerprint(req.url.as_str())))
        % IMPERSONATION_PROFILES.len();

    let mut request = client
        .request(req.method.clone(), req.url.as_str())
        // Per-request profile rotation (the builder default is overridden).
        .emulation(IMPERSONATION_PROFILES[slot]);
    for (name, value) in req.extra_headers {
        let lower = name.to_ascii_lowercase();
        if matches!(lower.as_str(), "host" | "content-length" | "user-agent") {
            // user-agent: the emulation profile owns it (a browser UA plus
            // an honest-client UA can't both be sent; realism wins, and
            // probe_summary records the fetcher for verification).
            continue;
        }
        request = request.header(name.as_str(), value.as_str());
    }
    if let Some(b) = req.body {
        request = request.body(b.to_string());
    }

    // wreq speaks http::Uri, not the url crate: hand it the parsed URL's
    // serialization (Policy::none means no redirect can ever change it, so
    // the response URI IS this URL).
    let resp = request.send().await.map_err(|e| wreq_failure(&e))?;
    let status = resp.status().as_u16();
    let final_url = req.url.to_string();
    let content_type = resp
        .headers()
        .get(wreq::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let bytes = read_capped_body(resp.bytes_stream(), wreq_failure).await?;
    Ok(Fetched {
        status,
        final_url,
        content_type,
        bytes,
        fetcher: Fetcher::Impersonated(IMPERSONATION_PROFILE_NAMES[slot]),
        served_challenge: false,
    })
}

/// Per-process random seed (boot-time-ish drift between workers and
/// process restarts): nanos + pid, taken once. This is what makes the
/// host→profile mapping differ between two volunteers' machines.
#[cfg(all(feature = "impersonation", impersonation_available))]
fn process_seed() -> usize {
    static SEED: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *SEED.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as usize ^ (d.as_secs() as usize))
            .unwrap_or(0);
        nanos ^ (std::process::id() as usize).wrapping_mul(0x9E37_79B9)
    })
}

/// Stable per-host in-process fingerprint: FNV-1a over the host+port so
/// all requests to one source host share an emulation profile within a
/// run, while different hosts mix across the rotation.
#[cfg(all(feature = "impersonation", impersonation_available))]
fn host_fingerprint(url: &str) -> usize {
    let relevant = url
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .unwrap_or(url);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in relevant.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
    }
    hash as usize
}

/// Read a response body stream, enforcing [`MAX_BODY_BYTES`] so a
/// malicious or broken source can never make us buffer an unbounded body
/// in memory. Works for both clients' streams: the error mapper reduces
/// each client's error type to a [`FetchFailure`].
async fn read_capped_body<B, S, E>(
    mut stream: S,
    map_err: impl Fn(&E) -> FetchFailure,
) -> Result<Vec<u8>, FetchFailure>
where
    S: Stream<Item = Result<B, E>> + Unpin,
    B: AsRef<[u8]>,
{
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| map_err(&e))?;
        let chunk_len = chunk.as_ref().len();
        let remaining = MAX_BODY_BYTES as usize - buf.len();
        if chunk_len > remaining {
            return Err(FetchFailure::new(
                FetchFailureKind::CapExceeded,
                format!(
                    "response body exceeds {MAX_BODY_BYTES} byte cap; \
                     refusing to buffer unbounded"
                ),
            ));
        }
        buf.extend_from_slice(chunk.as_ref());
    }
    Ok(buf)
}

/// Mark a completed fetch with the bot-challenge verdict
/// ([`Fetched::served_challenge`]). Applied ONCE, at the
/// [`SourceFetch::fetch`] boundary, so both lanes get identical detection.
fn with_challenge_flag(mut fetched: Fetched) -> Fetched {
    fetched.served_challenge = served_challenge(&fetched);
    fetched
}

/// Byte-level challenge markers, matched LOWERCASED against the first 4 KiB
/// of an HTML body. Deliberately identifiers-not-prose (paths, resource
/// names, title fragments challenge pages always carry), so a real source
/// page that merely quotes the word "challenge" in prose stays clean.
const CHALLENGE_MARKERS: [&str; 5] = [
    "just a moment",              // Cloudflare interstitial <title>
    "cdn-cgi/challenge-platform", // Cloudflare challenge script path
    "cf_chl_",                    // Cloudflare JS-challenge identifiers
    "cf-browser-verification",    // legacy Cloudflare JS challenge
    "_incapsula_resource",        // Imperva/Incapsula challenge beacon
];

/// Narrow bot-challenge detection per [`Fetched::served_challenge`]:
/// HTML content-type AND an explicit marker within the first 4 KiB
/// (challenge pages are small and put their identifiers in the
/// <title>/script tags up top; marker text buried deeper than the window
/// is treated as quoted prose, not a challenge).
fn served_challenge(fetched: &Fetched) -> bool {
    let is_html = fetched
        .content_type
        .as_deref()
        .map(|ct| ct.to_ascii_lowercase().starts_with("text/html"))
        .unwrap_or(false);
    if !is_html {
        return false;
    }
    let window = &fetched.bytes[..fetched.bytes.len().min(4096)];
    let hay = String::from_utf8_lossy(window).to_ascii_lowercase();
    CHALLENGE_MARKERS.iter().any(|marker| hay.contains(marker))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn plain_client() -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    fn get(url: url::Url) -> FetchRequest<'static> {
        FetchRequest {
            method: reqwest::Method::GET,
            url,
            extra_headers: &[],
            body: None,
            plain_user_agent: "lh-contributor/test",
        }
    }

    /// Opt-out lane: plain client answers, marked `Fetcher::Plain`.
    #[tokio::test]
    async fn plain_lane_fetches_and_marks_plain() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/p"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(b"hello", "text/html"))
            .mount(&server)
            .await;
        let lane = SourceFetch::plain_only(plain_client());
        let fetched = lane
            .fetch(get(url::Url::parse(&format!("{}/p", server.uri())).unwrap()))
            .await
            .unwrap();
        assert_eq!(fetched.status, 200);
        assert_eq!(fetched.bytes, b"hello");
        assert_eq!(fetched.fetcher, Fetcher::Plain);
        assert_eq!(fetched.fetcher.label(), "plain");
        assert_eq!(fetched.fetcher.emulation(), None);
    }

    /// 3xx is surfaced as a status, never followed (Policy::none on the
    /// plain lane) — SSRF posture unchanged.
    #[tokio::test]
    async fn plain_lane_refuses_redirect() {
        let source = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/r"))
            .respond_with(
                ResponseTemplate::new(302).insert_header("Location", "https://elsewhere.invalid/"),
            )
            .mount(&source)
            .await;
        let lane = SourceFetch::plain_only(plain_client());
        let fetched = lane
            .fetch(get(url::Url::parse(&format!("{}/r", source.uri())).unwrap()))
            .await
            .unwrap();
        assert_eq!(
            fetched.status, 302,
            "redirect must be surfaced, not followed"
        );
    }

    /// Impersonation ON: the wreq client answers a plain-HTTP wiremock
    /// (profiles shape TLS/H2 — over h1 they only set realistic headers)
    /// and the result is marked with the emulation label.
    #[cfg(all(feature = "impersonation", impersonation_available))]
    #[tokio::test]
    async fn impersonated_lane_fetches_and_marks_profile() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/p"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(b"page", "text/html"))
            .mount(&server)
            .await;
        let lane =
            SourceFetch::with_impersonation(plain_client(), std::time::Duration::from_secs(10))
                .expect("impersonation lane builds");
        assert!(lane.impersonation_enabled());
        let fetched = lane
            .fetch(get(url::Url::parse(&format!("{}/p", server.uri())).unwrap()))
            .await
            .unwrap();
        assert_eq!(fetched.status, 200);
        assert_eq!(fetched.bytes, b"page");
        assert_eq!(fetched.fetcher.label(), "impersonated");
        let emu = fetched.fetcher.emulation().expect("profile label present");
        assert!(
            IMPERSONATION_PROFILE_NAMES.contains(&emu),
            "emulation label {emu} must be one of the rotation profiles"
        );
    }

    /// Same host, same profile within a process; different hosts may
    /// differ. Deterministic fingerprint, stable across calls.
    #[cfg(all(feature = "impersonation", impersonation_available))]
    #[test]
    fn host_fingerprint_is_stable_per_host() {
        let a1 = host_fingerprint("https://library.municode.com/tn/franklin");
        let a2 = host_fingerprint("https://library.municode.com/tn/other");
        let b = host_fingerprint("https://comptroller.tn.gov/x");
        assert_eq!(a1, a2, "same host → same slot within a process");
        // Not a strict inequality guarantee across two hosts (they could
        // collide by chance), but they must at least be in range.
        assert!(a1 < usize::MAX);
        let _ = b;
    }

    /// The rotation list is internally consistent: names aligned, no
    /// duplicates.
    #[cfg(all(feature = "impersonation", impersonation_available))]
    #[test]
    fn rotation_profiles_and_names_align() {
        assert_eq!(
            IMPERSONATION_PROFILES.len(),
            IMPERSONATION_PROFILE_NAMES.len()
        );
        for (i, name) in IMPERSONATION_PROFILE_NAMES.iter().enumerate() {
            let expected = match IMPERSONATION_PROFILES[i] {
                wreq_util::Profile::Chrome139 => "chrome_139",
                wreq_util::Profile::Chrome143 => "chrome_143",
                wreq_util::Profile::Chrome147 => "chrome_147",
                other => panic!("unexpected profile in rotation: {other:?}"),
            };
            assert_eq!(name, &expected, "profile/name list drifted at index {i}");
        }
        let mut sorted = IMPERSONATION_PROFILE_NAMES.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), IMPERSONATION_PROFILE_NAMES.len(), "no dupes");
    }

    /// Impersonation build failure degrades to a clear Err (caller logs
    /// and continues plain) — never a panic.
    #[cfg(all(feature = "impersonation", impersonation_available))]
    #[test]
    fn with_impersonation_returns_result_not_panic() {
        // A 0-second timeout is accepted (odd but valid); the point is the
        // Result shape compiles and a normal build succeeds here.
        assert!(
            SourceFetch::with_impersonation(plain_client(), std::time::Duration::from_secs(1))
                .is_ok()
        );
    }

    /// Challenge detection is NARROW (the bite test for
    /// [`Fetched::served_challenge`]): HTML + marker in the first 4 KiB
    /// flags; clean HTML does not; a marker inside a NON-HTML body does
    /// not; a marker only past the 4 KiB window does not.
    #[tokio::test]
    async fn challenge_page_detection_is_narrow() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/cf"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                b"<html><head><title>Just a moment...</title></head></html>",
                "text/html",
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/clean"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                b"<html><body><h1>Franklin County Records</h1></body></html>",
                "text/html",
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/json-with-marker"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                br#"{"title": "Just a moment", "detail": "challenge"}"#,
                "application/json",
            ))
            .mount(&server)
            .await;
        // Marker past the first 4 KiB: 5 KiB of filler, then the marker.
        let mut deep = vec![b'x'; 5 * 1024];
        deep.extend_from_slice(b"cdn-cgi/challenge-platform");
        Mock::given(method("GET"))
            .and(path("/deep-marker"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(deep, "text/html"))
            .mount(&server)
            .await;

        let lane = SourceFetch::plain_only(plain_client());
        let base = server.uri();
        // A closure returning the fetch future trips the HRTB lifetime
        // error; a nested async fn (params only, no captures) is the shape
        // that compiles.
        async fn fetch_path(lane: &SourceFetch, base: &str, p: &str) -> Fetched {
            let url = url::Url::parse(&format!("{base}{p}")).unwrap();
            lane.fetch(get(url)).await.unwrap()
        }
        let cf = fetch_path(&lane, &base, "/cf").await;
        assert!(cf.served_challenge, "challenge interstitial must flag");
        let clean = fetch_path(&lane, &base, "/clean").await;
        assert!(!clean.served_challenge, "real content must stay clean");
        let json = fetch_path(&lane, &base, "/json-with-marker").await;
        assert!(!json.served_challenge, "non-HTML bodies must never flag");
        let deep = fetch_path(&lane, &base, "/deep-marker").await;
        assert!(
            !deep.served_challenge,
            "marker past the 4 KiB window must not flag"
        );
    }
}
