//! `alt_source` executor: availability-probe candidate URLs for a county.
//!
//! A candidate that answers (any status, even 404) is a FINDING, not a chunk
//! failure — the probe verdict is the product. Only total transport failure
//! of every candidate fails the chunk. Extended probe-plan capabilities
//! (enum_services, count_groupby, null_count, pagination_test,
//! return_centroid_test) are family-specific API behaviors not implemented
//! in v0: they fail the chunk with `contract_unknown_parser` BEFORE any
//! politeness budget is spent, so the operator can re-issue to a capable
//! client version.

use super::{fetch_page, manifest_scaffold, parse_payload, ExecContext, Outcome};
use crate::api::{AltSourcePayload, FailureType};
use crate::error::ChunkFailure;
use crate::staging::put_zstd;
use sha2::{Digest, Sha256};

pub(crate) async fn execute(
    ctx: &ExecContext,
    contract: &crate::api::SignedChunkContract,
) -> Result<Outcome, ChunkFailure> {
    let payload: AltSourcePayload = parse_payload(contract)?;

    // Fail fast on unimplemented probe capabilities (no budget spent).
    if let Some(plan) = &payload.probe_plan {
        let mut unsupported = Vec::new();
        if plan.enum_services {
            unsupported.push("enum_services");
        }
        if plan.count_groupby {
            unsupported.push("count_groupby");
        }
        if plan.null_count {
            unsupported.push("null_count");
        }
        if plan.pagination_test {
            unsupported.push("pagination_test");
        }
        if plan.return_centroid_test {
            unsupported.push("return_centroid_test");
        }
        if !unsupported.is_empty() {
            return Err(ChunkFailure::new(
                FailureType::ContractUnknownParser,
                format!(
                    "probe plan requires capabilities not implemented in client v{}: {}",
                    crate::client_version(),
                    unsupported.join(", ")
                ),
            ));
        }
    }

    if payload.candidate_urls.is_empty() {
        return Err(ChunkFailure::new(
            FailureType::SchemaDrift,
            "alt_source contract has no candidate_urls",
        ));
    }

    let prefix = &ctx.lease.staging_upload_prefix;
    let mut probes: Vec<serde_json::Value> = Vec::with_capacity(payload.candidate_urls.len());
    let mut source_urls = Vec::new();
    let mut hashes = Vec::new();
    let mut reachable = 0usize;
    // Fetcher mix for the probe_summary rollup (verification can see at a
    // glance whether this chunk's findings came through browser-TLS or the
    // plain client).
    let mut impersonated_count = 0usize;
    let mut plain_count = 0usize;
    // 200-answered bodies that are bot-CHALLENGE pages (per-request nonce
    // HTML): kept out of page_sha256, counted here for the rollup.
    let mut challenge_count = 0usize;
    // Operator-declared real-page markers (additive key, t_d9e62629): for
    // each REAL (non-challenge) 2xx body, `markers_present` reports which
    // declared markers the body contained — exact, case-sensitive byte
    // substring, the same discipline the tracker applies when it re-filters
    // reports down to the declared list. Workers never invent names. The
    // key is absent entirely when the contract declares no markers, so
    // pre-marker contract entries stay byte-identical.
    let declared_markers: &[String] = payload.real_page_markers.as_deref().unwrap_or(&[]);
    let report_markers = !declared_markers.is_empty();

    for (i, url) in payload.candidate_urls.iter().enumerate() {
        match fetch_page(ctx, reqwest::Method::GET, url, &[], None, None).await {
            Ok(page) => {
                reachable += 1;
                let challenge = page.served_challenge;
                let hash = hex::encode(Sha256::digest(&page.bytes));
                if challenge {
                    challenge_count += 1;
                } else {
                    // Only reproducible bodies enter the manifest's
                    // page_sha256 evidence set; a challenge page's
                    // per-request nonce hash would make two honest probes
                    // of the same URL disagree forever.
                    hashes.push(hash.clone());
                }
                source_urls.push(page.final_url.clone());
                let mut probe = serde_json::json!({
                    "candidate": i,
                    "url": url,
                    "final_url": page.final_url,
                    "reachable": true,
                    "status": page.status,
                    "content_type": page.content_type,
                    "bytes": page.bytes.len(),
                    "sha256_raw": hash,
                    // Which fetch lane answered (additive key): the browser-
                    // TLS lane, or the plain client after an impersonation
                    // transport error / opt-out.
                    "fetcher": page.fetcher.label(),
                });
                if let Some(emulation) = page.fetcher.emulation() {
                    probe["emulation"] = serde_json::json!(emulation);
                    impersonated_count += 1;
                } else {
                    plain_count += 1;
                }
                if challenge {
                    // 200 with a bot-challenge page (per-request nonce):
                    // explicitly recorded so verification reads the probe
                    // as "reachable but challenged", not as source content.
                    probe["served_challenge"] = serde_json::json!(true);
                } else if report_markers {
                    // Real page with declared markers: report which ones
                    // the body contained (each judged independently, in
                    // declared order). Challenge pages need no marker read
                    // — they are excluded from the evidence set regardless.
                    let present: Vec<&str> = declared_markers
                        .iter()
                        .map(String::as_str)
                        .filter(|m| bytes_contain(&page.bytes, m))
                        .collect();
                    probe["markers_present"] = serde_json::json!(present);
                }
                probes.push(probe);
            }
            Err(failure) => {
                // A candidate that ANSWERS with any status (4xx/5xx/bot wall)
                // is transport-reachable and the status is a finding; only
                // TRANSPORT-level failures (unreachable/timeout) count as
                // unreachable.
                let transport_level = matches!(
                    failure.failure_type,
                    FailureType::SourceUnreachable | FailureType::ClientTimeout
                );
                if !transport_level {
                    reachable += 1;
                }
                // Fetcher honesty: status-derived failures carry the lane
                // that got the answer (set by fetch_page); transport-level
                // failures are the plain fallback client's error — the
                // impersonated attempt already failed and was retried.
                let mut probe = serde_json::json!({
                    "candidate": i,
                    "url": url,
                    "reachable": !transport_level,
                    "failure_type": failure.failure_type.to_string(),
                    "note": failure.details,
                    "fetcher": failure.fetcher.unwrap_or("plain"),
                });
                if let Some(status) = failure.http_status {
                    probe["status"] = serde_json::json!(status);
                }
                match failure.fetcher {
                    Some("impersonated") => impersonated_count += 1,
                    Some(_) => plain_count += 1,
                    // Transport-level: the plain fallback client's error is
                    // what this entry reports (the impersonated attempt
                    // already failed and was retried).
                    None if transport_level => plain_count += 1,
                    None => {}
                }
                probes.push(probe);
            }
        }
    }

    if reachable == 0 {
        return Err(ChunkFailure::new(
            FailureType::SourceUnreachable,
            format!(
                "all {} candidate URLs transport-unreachable (deterministic re-probe will agree)",
                payload.candidate_urls.len()
            ),
        ));
    }

    // Evidence blob: the full probe report.
    let report = serde_json::json!({
        "target": contract.core.target_key,
        "probe_plan_executed": "base_availability",
        "probes": probes,
    });
    let report_blob = put_zstd(
        &*ctx.stager,
        prefix,
        "probe_report",
        report.to_string().as_bytes(),
    )
    .await
    .map_err(|e| {
        ChunkFailure::new(
            FailureType::ClientError,
            format!("staging probe report failed: {e}"),
        )
    })?;

    let mut manifest = manifest_scaffold(contract, source_urls, hashes);
    // Basenames only: the composed key is a client-side fiction (the storage
    // key is derived server-side from the lease binding).
    manifest.staged_features_blob = Some(report_blob.blob_name().to_string());
    manifest
        .extra
        .insert("blob_encoding".into(), serde_json::json!("zstd"));
    manifest.extra.insert(
        "probe_summary".into(),
        serde_json::json!({
            "candidates": payload.candidate_urls.len(),
            "reachable": reachable,
            // 200-answered bodies that were bot-challenge pages (kept out
            // of page_sha256; see the per-probe `served_challenge` keys).
            "challenge_pages": challenge_count,
            // Fetch-lane rollup: how many probes were answered through the
            // browser-TLS impersonation lane vs the plain client (per-entry
            // `fetcher` keys below carry the same facts).
            "fetchers": {
                "impersonated": impersonated_count,
                "plain": plain_count,
            },
            "probe_results": probes,
        }),
    );

    Ok(Outcome {
        manifest,
        evidence_blobs: vec![report_blob.blob_name().to_string()],
    })
}

/// Exact, case-sensitive substring test for a declared marker against the
/// fetched body bytes. UTF-8 bodies go through `str::contains` (memchr-
/// accelerated); non-UTF-8 bodies fall back to a byte-window scan — for a
/// `&str` needle the semantics are identical either way. An empty needle
/// matches nothing: an empty declared marker would otherwise count as
/// present in every body.
fn bytes_contain(haystack: &[u8], needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    match std::str::from_utf8(haystack) {
        Ok(text) => text.contains(needle),
        Err(_) => haystack
            .windows(needle.len())
            .any(|w| w == needle.as_bytes()),
    }
}
