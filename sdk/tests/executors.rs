//! Executor tests: chunk handlers running against a mock SOURCE host with
//! local (dry-run) staging — the real fetch/hash/compress/stage path, minus
//! the coordinator.

use ed25519_dalek::{Signer, SigningKey};
use lh_contributor_client::api::{ChunkType, FailureType};
use lh_contributor_client::chunk::{execute, ExecContext, LeaseContext};
use lh_contributor_client::rate::RateLimiter;
use lh_contributor_client::staging::LocalStager;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::sync::watch;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn operator_key() -> SigningKey {
    use sha2::Sha256 as H;
    let digest = H::digest(b"lh-executor-test-operator-key");
    SigningKey::from_bytes(&digest.into())
}

fn contract_value(chunk_type: &str, payload: Value) -> Value {
    json!({
        "type": chunk_type,
        "target_key": "WI/55011",
        "schema_version": 1,
        "expires_at": lh_contributor_client::api::unix_ms() + 3600 * 1000,
        "payload": payload,
        "operator_signature_hex": &hex::encode(operator_key().sign(b"unused").to_bytes()),
    })
}

fn exec_ctx(_server: &MockServer, staging_root: &std::path::Path) -> ExecContext {
    exec_ctx_with_prefix(_server, staging_root, "stage/raw/test/wi/55011/lease-1/")
}

fn exec_ctx_with_prefix(
    _server: &MockServer,
    staging_root: &std::path::Path,
    staging_upload_prefix: &str,
) -> ExecContext {
    let (lost_tx, lost_rx) = watch::channel(false);
    std::mem::forget(lost_tx); // never lost in these tests
    let plain = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    ExecContext {
        http: plain.clone(),
        source_fetch: lh_contributor_client::chunk::fetch::SourceFetch::plain_only(plain),
        limiter: Arc::new(RateLimiter::new(10_000, 1_000_000_000)),
        stager: Arc::new(LocalStager::new(staging_root)),
        lease: LeaseContext {
            lease_id: "lease-1".to_string(),
            chunk_id: "chunk-1".to_string(),
            target_key: "WI/55011".to_string(),
            staging_upload_prefix: staging_upload_prefix.to_string(),
        },
        user_agent: "lh-contributor/test".to_string(),
        brave_api_key: None,
        llm: None,
        search_proxy: None,
        lease_lost: lost_rx,
        dry_run: true,
        content_dir: None,
        // Wiremock binds 127.0.0.1; allow its host and opt out of the
        // private-address refusal for these loopback fixtures only.
        host_allowlist: lh_contributor_client::netguard::HostAllowlist::from_urls([_server.uri()]),
        deny_private_targets: false,
    }
}

fn parse_contract(v: Value) -> lh_contributor_client::api::SignedChunkContract {
    serde_json::from_value(v).expect("test contract deserializes")
}

// ---------------------------------------------------------------------------
// ingest: real fetch-plan execution
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ingest_fetches_pages_hashes_and_stages() {
    let source = MockServer::start().await;
    let page1_body = "parcel_id,setback_interior\n1,25\n2,30\n";
    let page2_body = "parcel_id,setback_interior\n3,30\n4,35\n";
    // NOTE: set_body_string FIRST, insert_header AFTER — set_body_string
    // stamps its own text/plain content-type that would otherwise override.
    Mock::given(method("GET"))
        .and(path("/v2/parcels"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_string(page1_body))
        .mount(&source)
        .await;
    Mock::given(method("GET"))
        .and(path("/v2/parcels"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_string(page2_body))
        .mount(&source)
        .await;

    let staging_root = std::env::temp_dir().join(format!("lh-exec-ingest-{}", std::process::id()));
    let source_uri = source.uri();
    let contract = contract_value(
        "ingest",
        json!({
            "fetch_plan": {
                "base_url": format!("{source_uri}/v2"),
                "method": "GET",
                "pages": [
                    {"path": "/parcels", "params": {"page": "1"}, "expect_content_type": "text/plain"},
                    {"path": "/parcels", "params": {"page": "2"}, "expect_content_type": "text/plain"},
                ],
                "rate_limit": {"requests_per_min": 1000, "bytes_per_min": 100_000_000},
            },
            "reconciliation_rules": [
                {"field": "pages", "expected": "non_empty"},
                {"field": "pages", "expected": "exact_count", "params": {"count": 2}},
            ],
        }),
    );

    let ctx = exec_ctx(&source, &staging_root);
    let outcome = execute(&ctx, &parse_contract(contract))
        .await
        .expect("ingest succeeds");

    let m = &outcome.manifest;
    assert_eq!(m.chunk_type, ChunkType::Ingest);
    assert_eq!(m.target, "WI/55011");
    assert_eq!(m.page_count, 2);
    assert_eq!(
        m.page_sha256[0],
        hex::encode(Sha256::digest(page1_body.as_bytes()))
    );
    assert_eq!(
        m.page_sha256[1],
        hex::encode(Sha256::digest(page2_body.as_bytes()))
    );
    assert_eq!(
        m.source_urls,
        vec![
            format!("{source_uri}/v2/parcels?page=1"),
            format!("{source_uri}/v2/parcels?page=2"),
        ]
    );
    assert_eq!(m.raw_pages_blob_prefix.as_deref(), Some("page-"));
    assert_eq!(m.extra["blob_encoding"], json!("zstd"));
    // Reconciliation evaluated + passed.
    assert_eq!(
        m.reconciliation.as_ref().unwrap()["rules"][0]["passed"],
        json!(true)
    );
    assert_eq!(
        m.reconciliation.as_ref().unwrap()["rules"][1]["passed"],
        json!(true)
    );

    // Manifest evidence declares flat BASENAMES; the LocalStager (which
    // mirrors the composed key as a path) holds the zstd bytes at
    // {prefix}{name}.zst — the same name a WorkerStager would send.
    for (i, name) in outcome.evidence_blobs.iter().enumerate() {
        let expected_name = format!("page-{i:04}.zst");
        assert_eq!(name, &expected_name);
        let raw = match i {
            0 => page1_body.as_bytes(),
            _ => page2_body.as_bytes(),
        };
        let stored = std::fs::read(
            staging_root
                .join("stage/raw/test/wi/55011/lease-1")
                .join(&expected_name),
        )
        .expect("blob staged");
        let decompressed = zstd::bulk::decompress(&stored, raw.len() * 4).unwrap();
        assert_eq!(decompressed, raw);
    }

    let _ = std::fs::remove_dir_all(staging_root);
}

#[tokio::test]
async fn ingest_content_type_mismatch_is_schema_drift() {
    let source = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/parcels"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{}")
                .insert_header("Content-Type", "application/json"),
        )
        .mount(&source)
        .await;

    let staging_root = std::env::temp_dir().join(format!("lh-exec-ct-{}", std::process::id()));
    let contract = contract_value(
        "ingest",
        json!({
            "fetch_plan": {
                "base_url": format!("{}/v2", source.uri()),
                "method": "GET",
                "pages": [{"path": "/parcels", "expect_content_type": "text/csv"}],
            },
        }),
    );
    let ctx = exec_ctx(&source, &staging_root);
    let err = execute(&ctx, &parse_contract(contract))
        .await
        .expect_err("must fail");
    assert_eq!(err.failure_type, FailureType::SchemaDrift);
    let _ = std::fs::remove_dir_all(staging_root);
}

#[tokio::test]
async fn ingest_http_500_maps_to_http_5xx() {
    let source = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/parcels"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&source)
        .await;

    let staging_root = std::env::temp_dir().join(format!("lh-exec-5xx-{}", std::process::id()));
    let contract = contract_value(
        "ingest",
        json!({
            "fetch_plan": {
                "base_url": format!("{}/v2", source.uri()),
                "method": "GET",
                "pages": [{"path": "/parcels"}],
            },
        }),
    );
    let ctx = exec_ctx(&source, &staging_root);
    let err = execute(&ctx, &parse_contract(contract))
        .await
        .expect_err("must fail");
    assert_eq!(err.failure_type, FailureType::Http5xx);
    let _ = std::fs::remove_dir_all(staging_root);
}

// ---------------------------------------------------------------------------
// alt_source: availability probing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn alt_source_probes_candidates_and_records_findings() {
    let source = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/gis/parcels"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "application/json")
                .set_body_string(r#"{"features": []}"#),
        )
        .mount(&source)
        .await;
    // A 404 candidate is a FINDING, not a chunk failure.
    Mock::given(method("GET"))
        .and(path("/legacy.zip"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&source)
        .await;

    let staging_root = std::env::temp_dir().join(format!("lh-exec-alt-{}", std::process::id()));
    let uri = source.uri();
    let contract = contract_value(
        "alt_source",
        json!({
            "candidate_urls": [
                format!("{uri}/gis/parcels"),
                format!("{uri}/legacy.zip"),
            ],
            "probe_plan": {"enum_services": false, "count_groupby": false, "null_count": false, "pagination_test": false, "return_centroid_test": false},
        }),
    );

    let ctx = exec_ctx(&source, &staging_root);
    let outcome = execute(&ctx, &parse_contract(contract))
        .await
        .expect("probe succeeds");
    let summary = &outcome.manifest.extra["probe_summary"];
    assert_eq!(summary["candidates"], json!(2));
    // Both candidates transport-answered (200 and 404) → both reachable.
    assert_eq!(summary["reachable"], json!(2));
    assert_eq!(summary["probe_results"][0]["reachable"], json!(true));
    assert_eq!(summary["probe_results"][0]["status"], json!(200));
    // The 404 candidate: reachable but recorded as an http_4xx finding.
    assert_eq!(summary["probe_results"][1]["reachable"], json!(true));
    assert_eq!(
        summary["probe_results"][1]["failure_type"],
        json!("http_4xx")
    );
    // Manifest blob fields declare the uploaded BASENAME — the storage key
    // is derived server-side from the lease binding (decision A1), so any
    // path the client composes is fiction that can never match the promoted
    // tree (the live 2026-12-08 prod failure).
    assert_eq!(
        outcome.manifest.staged_features_blob.as_deref(),
        Some("probe_report.zst")
    );
    assert_eq!(outcome.evidence_blobs, vec!["probe_report.zst"]);
    let _ = std::fs::remove_dir_all(staging_root);
}

/// A 200-answered bot-CHALLENGE page is a finding, not evidence: its
/// per-request nonce hash must stay OUT of page_sha256 (two probes of the
/// same URL would honestly disagree forever) while the probe entry records
/// it explicitly (`served_challenge: true`). The clean candidate still
/// contributes normally.
#[tokio::test]
async fn alt_source_challenge_page_hash_stays_out_of_evidence() {
    let source = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/walled"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            br#"<html><head><title>Just a moment...</title><script src="/cdn-cgi/challenge-platform/h/b/orchestrate"></script></head><body></body></html>"#,
            "text/html",
        ))
        .mount(&source)
        .await;
    Mock::given(method("GET"))
        .and(path("/gis/parcels"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "application/json")
                .set_body_string(r#"{"features": []}"#),
        )
        .mount(&source)
        .await;

    let staging_root =
        std::env::temp_dir().join(format!("lh-exec-alt-chal-{}", std::process::id()));
    let uri = source.uri();
    let contract = contract_value(
        "alt_source",
        json!({
            "candidate_urls": [
                format!("{uri}/walled"),
                format!("{uri}/gis/parcels"),
            ],
            "probe_plan": {"enum_services": false, "count_groupby": false, "null_count": false, "pagination_test": false, "return_centroid_test": false},
        }),
    );

    let ctx = exec_ctx(&source, &staging_root);
    let outcome = execute(&ctx, &parse_contract(contract))
        .await
        .expect("challenge pages are findings, not chunk failures");
    let summary = &outcome.manifest.extra["probe_summary"];
    assert_eq!(summary["reachable"], json!(2));
    assert_eq!(summary["challenge_pages"], json!(1));
    assert_eq!(summary["probe_results"][0]["served_challenge"], json!(true));
    assert_eq!(summary["probe_results"][0]["status"], json!(200));
    assert_eq!(summary["probe_results"][1]["served_challenge"], json!(null));
    // The bite: WITHOUT the exclusion both 200 bodies would land in
    // page_sha256 and the nonce page would poison the evidence set.
    assert_eq!(outcome.manifest.page_count, 1);
    assert_eq!(outcome.manifest.page_sha256.len(), 1);
    let _ = std::fs::remove_dir_all(staging_root);
}

/// Declared-marker presence (t_d9e62629): each REAL 2xx body reports which
/// operator-declared `real_page_markers` it contained (`markers_present`,
/// additive key) with every marker judged independently; a challenge page
/// needs no marker read (excluded from the evidence set regardless) so its
/// entry carries no key even when markers are declared. The tracker
/// re-filters reports to the declared list — workers never invent names.
#[tokio::test]
async fn alt_source_reports_declared_marker_presence_per_real_page() {
    let source = MockServer::start().await;
    // Real page carrying the FIRST declared marker only.
    Mock::given(method("GET"))
        .and(path("/gis/parcels"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "application/json")
                .set_body_string(r#"{"features": [], "title": "Shelby County GIS"}"#),
        )
        .mount(&source)
        .await;
    // Challenge page whose nonce HTML carries BOTH markers: still no
    // marker read.
    Mock::given(method("GET"))
        .and(path("/walled"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(
            br#"<html><head><title>Just a moment...Shelby County GIS Register of Deeds</title><script src="/cdn-cgi/challenge-platform/h/b/orchestrate"></script></head><body></body></html>"#,
            "text/html",
        ))
        .mount(&source)
        .await;

    let staging_root =
        std::env::temp_dir().join(format!("lh-exec-alt-markers-{}", std::process::id()));
    let uri = source.uri();
    let contract = contract_value(
        "alt_source",
        json!({
            "candidate_urls": [
                format!("{uri}/gis/parcels"),
                format!("{uri}/walled"),
            ],
            "probe_plan": {"enum_services": false, "count_groupby": false, "null_count": false, "pagination_test": false, "return_centroid_test": false},
            "real_page_markers": ["Shelby County GIS", "Register of Deeds", ""],
        }),
    );

    let ctx = exec_ctx(&source, &staging_root);
    let outcome = execute(&ctx, &parse_contract(contract))
        .await
        .expect("probe succeeds");
    let summary = &outcome.manifest.extra["probe_summary"];
    // Real page: first marker present, second absent — judged
    // independently, in declared order. The empty declared marker matches
    // nothing (an empty needle is present in every body by definition).
    assert_eq!(
        summary["probe_results"][0]["markers_present"],
        json!(["Shelby County GIS"])
    );
    // Challenge page: reachable + recorded, but NO marker read — key
    // absent even though the nonce HTML carries both real markers.
    assert_eq!(summary["probe_results"][1]["served_challenge"], json!(true));
    assert_eq!(summary["probe_results"][1]["markers_present"], json!(null));
    let _ = std::fs::remove_dir_all(staging_root);
}

/// Contracts without `real_page_markers` (serde default — every pre-marker
/// contract) and contracts declaring an explicitly EMPTY list both produce
/// entries WITHOUT the key: the probe entry carries exactly the pre-marker
/// key set, byte-identical behavior.
#[tokio::test]
async fn alt_source_without_declared_markers_omits_markers_present_key() {
    for declared in [None, Some(json!([]))] {
        let source = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/gis/parcels"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "application/json")
                    .set_body_string(r#"{"features": []}"#),
            )
            .mount(&source)
            .await;

        let staging_root = std::env::temp_dir().join(format!(
            "lh-exec-alt-nomarkers-{}-{}",
            declared.is_some(),
            std::process::id()
        ));
        let uri = source.uri();
        let mut payload = json!({
            "candidate_urls": [format!("{uri}/gis/parcels")],
            "probe_plan": {"enum_services": false, "count_groupby": false, "null_count": false, "pagination_test": false, "return_centroid_test": false},
        });
        if let Some(markers) = declared {
            payload["real_page_markers"] = markers;
        }
        let contract = contract_value("alt_source", payload);

        let ctx = exec_ctx(&source, &staging_root);
        let outcome = execute(&ctx, &parse_contract(contract))
            .await
            .expect("probe succeeds");
        let entry = &outcome.manifest.extra["probe_summary"]["probe_results"][0];
        assert_eq!(entry["markers_present"], json!(null));
        // Exactly the pre-marker key set: the additive key must not leak
        // into entries for marker-less contracts.
        let mut keys: Vec<String> = entry
            .as_object()
            .expect("probe entry is an object")
            .keys()
            .cloned()
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            vec![
                "bytes",
                "candidate",
                "content_type",
                "fetcher",
                "final_url",
                "reachable",
                "sha256_raw",
                "status",
                "url",
            ]
        );
        let _ = std::fs::remove_dir_all(staging_root);
    }
}

#[tokio::test]
async fn alt_source_extended_probe_flags_fail_fast_without_requests() {
    let source = MockServer::start().await;
    // NO mocks mounted: any request would panic the mock server in debug.
    let staging_root = std::env::temp_dir().join(format!("lh-exec-alt2-{}", std::process::id()));
    let contract = contract_value(
        "alt_source",
        json!({
            "candidate_urls": ["https://unreachable.invalid/x"],
            "probe_plan": {"enum_services": true, "count_groupby": false, "null_count": false, "pagination_test": false, "return_centroid_test": false},
        }),
    );
    let ctx = exec_ctx(&source, &staging_root);
    let err = execute(&ctx, &parse_contract(contract))
        .await
        .expect_err("must fail fast");
    assert_eq!(err.failure_type, FailureType::ContractUnknownParser);
    assert!(err.details.contains("enum_services"));
    let _ = std::fs::remove_dir_all(staging_root);
}

// The exact zor failure (prod D1, 2026-12-08): the operator-signed contract
// prefix "stage/raw/altsource/tn/47001" — wrong type-dir spelling, lowercase
// target, NO lease segment, NO trailing slash — was folded straight onto the
// blob name ("...47001probe_report.zst"). The manifest must still declare the
// BASENAME the client actually uploaded ("probe_report.zst", what the
// WorkerStager sends and what the server stores under its own lease prefix),
// never the composed path.
#[tokio::test]
async fn alt_source_manifest_declares_uploaded_basename_not_composed_path() {
    let source = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/gis/parcels"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("Content-Type", "application/json")
                .set_body_string(r#"{"features": []}"#),
        )
        .mount(&source)
        .await;

    let staging_root = std::env::temp_dir().join(format!("lh-exec-alt-zor-{}", std::process::id()));
    let uri = source.uri();
    let contract = contract_value(
        "alt_source",
        json!({
            "candidate_urls": [format!("{uri}/gis/parcels")],
            "probe_plan": {"enum_services": false, "count_groupby": false, "null_count": false, "pagination_test": false, "return_centroid_test": false},
        }),
    );

    // zor's contract prefix, verbatim.
    let ctx = exec_ctx_with_prefix(&source, &staging_root, "stage/raw/altsource/tn/47001");
    let outcome = execute(&ctx, &parse_contract(contract))
        .await
        .expect("probe succeeds");

    // Manifest composition returns the uploaded basename, never a
    // client-composed path — even when the composed key is a mangled
    // no-separator concat.
    assert_eq!(
        outcome.manifest.staged_features_blob.as_deref(),
        Some("probe_report.zst")
    );
    assert_eq!(outcome.evidence_blobs, vec!["probe_report.zst"]);

    // The LocalStager mirrors the composed key (the mangling is real client
    // behavior); the basename of that stored key is what the manifest names.
    let composed = staging_root.join("stage/raw/altsource/tn/47001probe_report.zst");
    assert!(composed.exists(), "blob staged at the composed path");
    let stored = std::fs::read(&composed).unwrap();
    let decompressed = zstd::bulk::decompress(&stored, 1 << 20).unwrap();
    assert!(serde_json::from_slice::<serde_json::Value>(&decompressed)
        .unwrap()
        .get("probes")
        .is_some());

    let _ = std::fs::remove_dir_all(staging_root);
}

// ---------------------------------------------------------------------------
// examination / search: typed-failure stubs
// ---------------------------------------------------------------------------

#[tokio::test]
async fn examination_unknown_parser_fails_with_contract_unknown_parser() {
    let source = MockServer::start().await;
    let staging_root = std::env::temp_dir().join(format!("lh-exec-exam-{}", std::process::id()));
    let contract = contract_value(
        "examination",
        json!({
            "parser_id": "demo_parser",
            "staged_blob_key": "stage/test/exam/blob.zst",
            "expected_measurements": [{"name": "row_count", "expected_type": "number"}],
        }),
    );
    let ctx = exec_ctx(&source, &staging_root);
    let err = execute(&ctx, &parse_contract(contract))
        .await
        .expect_err("registry is empty");
    assert_eq!(err.failure_type, FailureType::ContractUnknownParser);
    assert!(err.details.contains("demo_parser"));
    let _ = std::fs::remove_dir_all(staging_root);
}

#[tokio::test]
async fn search_unimplemented_backend_fails_typed() {
    let source = MockServer::start().await;
    let staging_root = std::env::temp_dir().join(format!("lh-exec-search-{}", std::process::id()));
    let contract = contract_value(
        "search",
        json!({
            "query_plan": {
                "queries": [{"query": "demo query", "max_results": 5}],
                "backend": "duckduckgo",
            },
            "source_class_priority": ["class_a", "class_b"],
        }),
    );
    let ctx = exec_ctx(&source, &staging_root);
    let err = execute(&ctx, &parse_contract(contract))
        .await
        .expect_err("must fail typed");
    assert_eq!(err.failure_type, FailureType::ContractUnknownParser);
    assert!(err.details.contains("duckduckgo"));
    let _ = std::fs::remove_dir_all(staging_root);
}

// ---------------------------------------------------------------------------
// state_walk: roster fetch + mint validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn state_walk_fetches_roster_and_stages_features() {
    let source = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/junctures/aa/001"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(
                    "<html><head><title>Demo — City of Example WI</title></head>\n <body><h1>Zoning Code</h1><p>setbacks</p></body></html>",
                )
                .insert_header("Content-Type", "text/html"),
        )
        .mount(&source)
        .await;

    let staging_root = std::env::temp_dir().join(format!("lh-exec-walk-{}", std::process::id()));
    let uri = source.uri();
    let contract = contract_value(
        "state_walk",
        json!({
            "roster_slice": [
                {"slug": "aa/001", "display_name": "City of Example", "url": format!("{uri}/junctures/aa/001")},
            ],
            "walk_recipe": {
                "title_line_pattern": "^Demo",
                "mint_relation": "^[a-z]{2}/[0-9]{3}$",
                "heading_capture": true,
            },
        }),
    );

    let ctx = exec_ctx(&source, &staging_root);
    let outcome = execute(&ctx, &parse_contract(contract))
        .await
        .expect("walk succeeds");
    assert_eq!(outcome.manifest.page_count, 1);
    // Manifest blob fields declare the uploaded BASENAME — never a
    // client-composed path (server-derived storage keys, decision A1).
    assert_eq!(
        outcome.manifest.staged_features_blob.as_deref(),
        Some("features.zst")
    );
    assert_eq!(outcome.evidence_blobs, vec!["features.zst"]);
    let blob_path = staging_root.join("stage/raw/test/wi/55011/lease-1/features.zst");
    assert!(blob_path.exists(), "features blob must be staged");
    let _ = std::fs::remove_dir_all(staging_root);
}

#[tokio::test]
async fn state_walk_mint_violation_is_schema_drift() {
    let source = MockServer::start().await;
    let staging_root = std::env::temp_dir().join(format!("lh-exec-walk2-{}", std::process::id()));
    let contract = contract_value(
        "state_walk",
        json!({
            "roster_slice": [
                {"slug": "NOT A MINT", "display_name": "Bad", "url": "https://unreachable.invalid/x"},
            ],
            "walk_recipe": {
                "title_line_pattern": "",
                "mint_relation": "^[a-z]{2}/[0-9]{3}$",
                "heading_capture": false,
            },
        }),
    );
    let ctx = exec_ctx(&source, &staging_root);
    let err = execute(&ctx, &parse_contract(contract))
        .await
        .expect_err("mint must fail");
    assert_eq!(err.failure_type, FailureType::SchemaDrift);
    assert!(err.details.contains("mint_relation"));
    let _ = std::fs::remove_dir_all(staging_root);
}
