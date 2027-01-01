//! Chunk type-specific executors + shared execution plumbing.
//!
//! Chunks are DECLARATIVE contracts (fetch plans, probe plans, rosters) —
//! no server-sent code is ever executed. Each executor consumes its payload
//! shape, fetches politely (shared [`RateLimiter`]), stages blobs, and
//! returns a [`WorkerManifest`] for `/v1/result` — or a [`ChunkFailure`]
//! carrying the coordinator failure_type for `/v1/fail`.

pub mod alt_source;
pub mod classify;
pub mod examination;
pub mod fetch;
pub mod generic;
pub mod ingest;
pub mod search;
pub mod state_walk;

use crate::api::{
    ChunkType, FailureType, LeaseResponse, SearchProxy, SignedChunkContract, WorkerManifest,
};
use crate::error::ChunkFailure;
use crate::llm::LlmLane;
use crate::netguard::HostAllowlist;
use crate::rate::RateLimiter;
use crate::staging::BlobStager;
use std::sync::Arc;
use tokio::sync::watch;

/// One in-flight lease handed to executors.
#[derive(Debug, Clone)]
pub struct LeaseContext {
    pub lease_id: String,
    pub chunk_id: String,
    pub target_key: String,
    pub staging_upload_prefix: String,
}

impl LeaseContext {
    pub fn from_lease(lease: &LeaseResponse) -> LeaseContext {
        LeaseContext {
            lease_id: lease.lease_id.clone(),
            chunk_id: lease.chunk_id.clone(),
            target_key: lease.contract.core.target_key.clone(),
            staging_upload_prefix: lease.staging_upload_prefix.clone(),
        }
    }
}

/// Everything an executor needs besides the contract payload.
pub struct ExecContext {
    pub http: reqwest::Client,
    /// Source-page fetch lane (browser-TLS impersonation with per-request
    /// plain fallback). `fetch_page` runs on this; `http` stays for
    /// first-party calls that must NOT impersonate (search backends).
    pub source_fetch: crate::chunk::fetch::SourceFetch,
    /// Politeness limiter for SOURCE hosts (contract budget ∩ client cap).
    pub limiter: Arc<RateLimiter>,
    pub stager: Arc<dyn BlobStager>,
    pub lease: LeaseContext,
    pub user_agent: String,
    /// Brave Search API key for search chunks (backend=brave).
    pub brave_api_key: Option<String>,
    /// Local-LLM grading lane; required for classify chunks. `None` on a
    /// classify lease is a client wiring bug → typed client_error failure
    /// (the tracker only leases classify to llm-declared clients anyway).
    pub llm: Option<LlmLane>,
    /// Coordinator search proxy for classify input fetches (operator-key
    /// search without the client ever holding a search key).
    pub search_proxy: Option<SearchProxy>,
    /// Set true when the heartbeat loop reports the lease as lost/expired —
    /// executors check between units of work and bail out.
    pub lease_lost: watch::Receiver<bool>,
    /// Dry runs stage locally and never submit.
    pub dry_run: bool,
    /// Update-content root passed through from the GUI (slice 2). Template
    /// ids not in the built-in registry resolve here
    /// (`<content_dir>/rules/<id>/template.json`). `None` (CLI default)
    /// keeps behavior byte-identical to the pre-content SDK.
    pub content_dir: Option<std::path::PathBuf>,
    /// Per-chunk host allowlist: every source fetch URL must be on it. The
    /// runner fills it from the signed contract's own URLs; an empty list
    /// allows nothing.
    pub host_allowlist: HostAllowlist,
    /// Refuse non-public source destinations (private, loopback, link-local,
    /// CGNAT, multicast, reserved). Production always sets this true;
    /// loopback-wiremock tests set it false because their mock server lives
    /// on 127.0.0.1.
    pub deny_private_targets: bool,
}

impl ExecContext {
    /// Non-blocking lease-liveness check for use between work units.
    pub fn lease_is_lost(&self) -> bool {
        *self.lease_lost.borrow()
    }

    /// Outbound guard for every source fetch URL: the host must be on the
    /// chunk's allowlist and the destination must pass the public-target
    /// check. Returns a terminal `client_error` chunk failure on refusal.
    pub(crate) fn check_source_url(&self, url: &url::Url) -> Result<(), ChunkFailure> {
        self.check_source_url_with(url, true)
    }

    /// Like [`Self::check_source_url`], but `enforce_allowlist = false`
    /// skips the host check for a code-fixed backend URL (the search
    /// executor's Brave endpoint, which is not contract-supplied). The
    /// destination guard still applies.
    pub(crate) fn check_source_url_with(
        &self,
        url: &url::Url,
        enforce_allowlist: bool,
    ) -> Result<(), ChunkFailure> {
        if enforce_allowlist && !self.host_allowlist.allows_url(url) {
            return Err(ChunkFailure::new(
                FailureType::ClientError,
                format!(
                    "refusing outbound fetch to host {:?}: not on the chunk contract's allowlist ({})",
                    url.host_str().unwrap_or(""),
                    self.host_allowlist
                ),
            ));
        }
        crate::netguard::check_url_destination(url, self.deny_private_targets).map_err(|reason| {
            ChunkFailure::new(
                FailureType::ClientError,
                format!("refusing outbound fetch to {url}: {reason}"),
            )
        })
    }
}

/// Successful execution: the manifest to submit + blob keys as evidence.
#[derive(Debug)]
pub struct Outcome {
    pub manifest: WorkerManifest,
    pub evidence_blobs: Vec<String>,
}

/// Dispatch to the type-specific executor.
pub async fn execute(
    ctx: &ExecContext,
    contract: &SignedChunkContract,
) -> Result<Outcome, ChunkFailure> {
    match &contract.core.chunk_type {
        ChunkType::Ingest => ingest::execute(ctx, contract).await,
        ChunkType::AltSource => alt_source::execute(ctx, contract).await,
        ChunkType::StateWalk => state_walk::execute(ctx, contract).await,
        ChunkType::Search => search::execute(ctx, contract).await,
        ChunkType::Examination => examination::execute(ctx, contract).await,
        ChunkType::Classify => classify::execute(ctx, contract).await,
        ChunkType::Generic => generic::execute(ctx, contract).await,
        ChunkType::Unknown(name) => {
            let name = name.clone();
            // Graceful decline: a typed, retryable failure the tracker
            // understands — the lease settles through the normal /v1/fail
            // path (requeued for a capable client version), never a panic
            // or a hang.
            Err(ChunkFailure::new(
                FailureType::ContractUnknownParser,
                format!(
                    "unsupported chunk type {name:?} (client sdk v{} lacks an executor); lease released unworked",
                    crate::client_version()
                ),
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Parse a type-specific payload out of the contract, mapping shape errors
/// to schema_drift (the operator's contract doesn't match the client's
/// understanding of the schema).
pub(crate) fn parse_payload<T: serde::de::DeserializeOwned>(
    contract: &SignedChunkContract,
) -> Result<T, ChunkFailure> {
    serde_json::from_value(contract.core.payload.clone()).map_err(|e| {
        ChunkFailure::new(
            FailureType::SchemaDrift,
            format!(
                "contract payload does not match {} schema: {e}",
                contract.core.chunk_type
            ),
        )
    })
}

/// Map a source-side HTTP status to a coordinator failure type.
/// 403/429 read as bot walls (retryable); other 4xx are terminal (the
/// planned source path/schema is wrong); 5xx are server-side trouble.
pub(crate) fn failure_for_status(status: u16, url: &str) -> ChunkFailure {
    match status {
        403 | 429 => ChunkFailure::new(
            FailureType::BotWalled,
            format!("status {status} (bot wall suspected) at {url}"),
        ),
        s if (500..600).contains(&s) => {
            ChunkFailure::new(FailureType::Http5xx, format!("status {s} at {url}"))
        }
        s => ChunkFailure::new(FailureType::Http4xx, format!("status {s} at {url}")),
    }
}

/// Map a transport-level reqwest error to a coordinator failure type.
pub(crate) fn failure_for_transport(err: &reqwest::Error, url: &str) -> ChunkFailure {
    if err.is_timeout() {
        ChunkFailure::new(
            FailureType::ClientTimeout,
            format!("timeout fetching {url}: {err}"),
        )
    } else if err.is_connect() || err.is_request() {
        ChunkFailure::new(
            FailureType::SourceUnreachable,
            format!("unreachable {url}: {err}"),
        )
    } else {
        ChunkFailure::new(
            FailureType::SourceUnreachable,
            format!("transport error fetching {url}: {err}"),
        )
    }
}

/// One fetched page, post status/content-type validation.
#[derive(Debug)]
pub(crate) struct FetchedPage {
    pub requested_url: String,
    pub final_url: String,
    pub content_type: Option<String>,
    pub bytes: Vec<u8>,
    /// HTTP status the source answered with (always 2xx here — fetch_page
    /// errors on anything else). alt_source surfaces it verbatim in
    /// probe_summary instead of assuming 200.
    pub(crate) status: u16,
    /// True when the 2xx body is a bot-challenge page (narrow detection in
    /// [`crate::chunk::fetch`]) — its hash must stay out of evidence sets.
    pub(crate) served_challenge: bool,
    /// Which fetch lane actually answered (impersonated profile or plain).
    /// alt_source surfaces this in probe_summary; other executors ignore it.
    pub(crate) fetcher: crate::chunk::fetch::Fetcher,
}

/// Polite fetch with rate limiting, status mapping and content-type checks.
/// The transport runs on [`ExecContext::source_fetch`] (browser-TLS
/// impersonation, per-request plain fallback); everything above the
/// transport — politeness budget, lease-liveness, status classification,
/// content-type validation, the 16 MiB body cap — is identical for both
/// lanes, so the executor contract is unchanged.
pub(crate) async fn fetch_page(
    ctx: &ExecContext,
    method: reqwest::Method,
    url: &str,
    extra_headers: &[(String, String)],
    body: Option<&str>,
    expect_content_type: Option<&str>,
) -> Result<FetchedPage, ChunkFailure> {
    ctx.limiter.acquire().await;
    if ctx.lease_is_lost() {
        return Err(ChunkFailure::new(
            FailureType::ClientError,
            "lease lost (heartbeat failed) mid-execution; aborting without result",
        ));
    }

    let parsed_url = url::Url::parse(url).map_err(|e| {
        ChunkFailure::new(FailureType::SchemaDrift, format!("bad url {url:?}: {e}"))
    })?;
    ctx.check_source_url(&parsed_url)?;

    let fetched = ctx
        .source_fetch
        .fetch(crate::chunk::fetch::FetchRequest {
            method,
            url: parsed_url,
            extra_headers,
            body,
            plain_user_agent: &ctx.user_agent,
        })
        .await
        .map_err(|e| e.into_chunk_failure(url))?;

    let status = fetched.status;
    if !(200..300).contains(&status) {
        // An answered non-2xx: the status class maps exactly as before
        // (403/429 bot wall → retryable; other 4xx terminal; 5xx server).
        // The lane that got the answer rides along for probe metadata.
        let mut failure = failure_for_status(status, url);
        failure.http_status = Some(status);
        failure.fetcher = Some(fetched.fetcher.label());
        return Err(failure);
    }
    if let (Some(expect), Some(actual)) = (expect_content_type, fetched.content_type.as_deref()) {
        if !actual.starts_with(expect) {
            return Err(ChunkFailure::new(
                FailureType::SchemaDrift,
                format!("content-type mismatch at {url}: expected {expect:?}, got {actual:?}"),
            ));
        }
    }
    // Redirect policy is Policy::none on BOTH lanes (pinned at client
    // construction), so the client-resolved URL is the contracted URL;
    // recorded as `final_url` exactly as before.
    let final_url = fetched.final_url;
    ctx.limiter.record_bytes(fetched.bytes.len() as u64).await;
    Ok(FetchedPage {
        requested_url: url.to_string(),
        final_url,
        content_type: fetched.content_type,
        bytes: fetched.bytes,
        status: fetched.status,
        served_challenge: fetched.served_challenge,
        fetcher: fetched.fetcher,
    })
}

/// Common manifest scaffold.
pub(crate) fn manifest_scaffold(
    contract: &SignedChunkContract,
    source_urls: Vec<String>,
    page_sha256: Vec<String>,
) -> WorkerManifest {
    WorkerManifest {
        chunk_type: contract.core.chunk_type.clone(),
        target: contract.core.target_key.clone(),
        source_urls,
        page_count: page_sha256.len() as i64,
        page_sha256,
        reconciliation: None,
        staged_features_blob: None,
        raw_pages_blob_prefix: None,
        extra: serde_json::Map::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_mapping_matches_fail_endpoint_policy() {
        assert_eq!(
            failure_for_status(403, "u").failure_type,
            FailureType::BotWalled
        );
        assert_eq!(
            failure_for_status(429, "u").failure_type,
            FailureType::BotWalled
        );
        assert_eq!(
            failure_for_status(503, "u").failure_type,
            FailureType::Http5xx
        );
        assert_eq!(
            failure_for_status(404, "u").failure_type,
            FailureType::Http4xx
        );
        // http_4xx is the only terminal type server-side; check it stays so.
        assert!(!failure_for_status(404, "u").failure_type.is_retryable());
        assert!(failure_for_status(503, "u").failure_type.is_retryable());
        assert!(failure_for_status(403, "u").failure_type.is_retryable());
    }

    use crate::chunk::fetch::MAX_BODY_BYTES;
    use crate::staging::LocalStager;
    use reqwest::redirect::Policy;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_ctx() -> ExecContext {
        let (lost_tx, lost_rx) = watch::channel(false);
        std::mem::forget(lost_tx); // never lost in these tests
        let plain = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(Policy::none()) // contracted URL is the final destination
            .build()
            .unwrap();
        ExecContext {
            http: plain.clone(),
            source_fetch: crate::chunk::fetch::SourceFetch::plain_only(plain),
            limiter: Arc::new(RateLimiter::new(10_000, 1_000_000_000)),
            stager: Arc::new(LocalStager::new(
                std::env::temp_dir().join("lhc-chunk-fetch-test"),
            )) as Arc<dyn BlobStager>,
            lease: LeaseContext {
                lease_id: "lease-1".to_string(),
                chunk_id: "chunk-1".to_string(),
                target_key: "WI/55011".to_string(),
                staging_upload_prefix: "stage/raw/test/wi/55011/lease-1/".to_string(),
            },
            user_agent: "lh-contributor/test".to_string(),
            brave_api_key: None,
            llm: None,
            search_proxy: None,
            lease_lost: lost_rx,
            dry_run: true,
            content_dir: None,
            // Wiremock binds 127.0.0.1; the allowlist carries its host and
            // the private-address check is opt-out here only.
            host_allowlist: crate::netguard::HostAllowlist::from_hosts(["127.0.0.1"]),
            deny_private_targets: false,
        }
    }

    /// 16 MiB cap: an oversized body is refused with a clear error and never
    /// buffered without bound.
    #[tokio::test]
    async fn fetch_page_rejects_body_over_cap() {
        let server = MockServer::start().await;
        let over = vec![0u8; MAX_BODY_BYTES as usize + 1];
        Mock::given(method("GET"))
            .and(path("/oversized"))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw(over.clone(), "application/octet-stream"),
            )
            .mount(&server)
            .await;
        let ctx = test_ctx();
        let err = fetch_page(
            &ctx,
            reqwest::Method::GET,
            &format!("{}/oversized", server.uri()),
            &[],
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            err.details.contains(&MAX_BODY_BYTES.to_string()),
            "cap message must name the limit, got: {err}"
        );
        assert!(
            err.details.contains("unbounded"),
            "cap message must refuse unbounded buffering, got: {err}"
        );
    }

    /// A body under the cap still fetches fine.
    #[tokio::test]
    async fn fetch_page_accepts_body_under_cap() {
        let server = MockServer::start().await;
        let body = b"small page";
        Mock::given(method("GET"))
            .and(path("/small"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body.to_vec(), "text/plain"))
            .mount(&server)
            .await;
        let ctx = test_ctx();
        let page = fetch_page(
            &ctx,
            reqwest::Method::GET,
            &format!("{}/small", server.uri()),
            &[],
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(page.bytes, body);
    }

    /// Redirect policy: Policy::none() means a 3xx is rejected rather than
    /// followed, so the client is never steered off the contracted host.
    #[tokio::test]
    async fn fetch_page_refuses_redirect() {
        let source = MockServer::start().await;
        let target = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/redirect"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Location", format!("{}/final", target.uri())),
            )
            .mount(&source)
            .await;
        // The target must never be observed — if the redirect were followed
        // it would return 200 with this body.
        Mock::given(method("GET"))
            .and(path("/final"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(b"target".to_vec(), "text/plain"))
            .mount(&target)
            .await;
        let ctx = test_ctx();
        let err = fetch_page(
            &ctx,
            reqwest::Method::GET,
            &format!("{}/redirect", source.uri()),
            &[],
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            !err.details.is_empty(),
            "redirect must be refused, not followed"
        );
    }

    /// Host allowlist: a URL outside the chunk's signed host set is refused
    /// before any request goes out.
    #[tokio::test]
    async fn fetch_page_refuses_host_outside_allowlist() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/page"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(b"ok".to_vec(), "text/plain"))
            .mount(&server)
            .await;
        let mut ctx = test_ctx();
        ctx.host_allowlist = HostAllowlist::from_hosts(["allowed.example.gov"]);
        let err = fetch_page(
            &ctx,
            reqwest::Method::GET,
            &format!("{}/page", server.uri()),
            &[],
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.failure_type, FailureType::ClientError);
        assert!(
            err.details
                .contains("not on the chunk contract's allowlist"),
            "got: {}",
            err.details
        );
    }

    /// SSRF guard: an allowlisted host that is a private IP literal is still
    /// refused — before the request reaches the socket.
    #[tokio::test]
    async fn fetch_page_refuses_private_ip_literal() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/page"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(b"ok".to_vec(), "text/plain"))
            .mount(&server)
            .await;
        let mut ctx = test_ctx();
        ctx.deny_private_targets = true;
        let err = fetch_page(
            &ctx,
            reqwest::Method::GET,
            &format!("{}/page", server.uri()),
            &[],
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.failure_type, FailureType::ClientError);
        assert!(
            err.details.contains("not a public destination"),
            "got: {}",
            err.details
        );
    }
}
