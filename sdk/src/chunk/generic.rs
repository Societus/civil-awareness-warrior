//! `generic` executor: the data-driven chunk type. New corpus tasks ship as
//! contract payloads + prompt templates instead of new executor code.
//!
//! Payload (`crate::api::GenericPayload`):
//! ```json
//! {
//!   "instruction_template_id": "some_task_v1",
//!   "input": {"urls": ["https://…"], "data": <any JSON>},
//!   "output_schema": {"type":"object","required":["x"],"properties":{"x":{"type":"string"}}},
//!   "max_output_chars": 8000
//! }
//! ```
//!
//! Flow: resolve the prompt template (`crate::llm::template_for_in` —
//! built-in registry first, then the update-content dir) → fetch each
//! input URL through the shared polite fetch lane → render the template
//! (plain `{slot}` replacement: `{input}` = serialized input JSON including
//! fetched page texts, `{urls}` = bullet list) → one local-LLM completion →
//! parse the output as a single JSON object → validate against
//! `output_schema` → manifest (mirrors classify: proposal-grade, no blobs).
//!
//! ENFORCED SCHEMA SUBSET (documented contract; full JSON-Schema is out of
//! scope): the schema must be an object with `"type": "object"`, an
//! optional `"required": [name…]` list (every name must be present in the
//! output), and an optional `"properties": {name: {"type": t}}` map whose
//! type checks are SHALLOW — `string`, `number`, `boolean`, `array`,
//! `object`, `null`, and case-insensitive alias `integer` (integral
//! number). Extra output fields are allowed; nested schemas are not
//! recursed; `properties` entries without a `type` are unchecked. Anything
//! else in the schema object is ignored. A schema-violating model output is
//! a typed `schema_drift` failure (visible to the operator), never
//! submitted as a valid-looking result — the fail-safe direction is "no
//! answer", not a guess. Output longer than `max_output_chars` is rejected
//! the same way (truncation would silently corrupt JSON).

use super::{fetch_page, manifest_scaffold, parse_payload, ExecContext, Outcome};
use crate::api::{FailureType, GenericPayload};
use crate::error::ChunkFailure;
use crate::llm::{parse_json_object, render_template, template_for_in, LlmLane};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub(crate) async fn execute(
    ctx: &ExecContext,
    contract: &crate::api::SignedChunkContract,
) -> Result<Outcome, ChunkFailure> {
    let payload: GenericPayload = parse_payload(contract)?;

    // --- Template resolution (typed failure on unknown/invalid) ---
    let template = template_for_in(&payload.instruction_template_id, ctx.content_dir.as_deref())
        .map_err(|e| {
            ChunkFailure::new(
                FailureType::ContractUnknownParser,
                format!(
                    "instruction template {:?} unresolvable in client v{}: {e}",
                    payload.instruction_template_id,
                    crate::client_version()
                ),
            )
        })?;

    // --- Input fetch (shared polite lane) ---
    let mut pages: Vec<Value> = Vec::with_capacity(payload.input.urls.len());
    let mut source_urls: Vec<String> = Vec::with_capacity(payload.input.urls.len());
    let mut page_hashes: Vec<String> = Vec::new();
    for url in &payload.input.urls {
        let page = fetch_page(ctx, reqwest::Method::GET, url, &[], None, None).await?;
        let text = String::from_utf8_lossy(&page.bytes).to_string();
        page_hashes.push(hex::encode(Sha256::digest(page.bytes.as_slice())));
        source_urls.push(url.clone());
        pages.push(json!({"url": url, "status": page.status, "text": text}));
    }

    // Serialize + truncate the input to the template budget (recorded).
    let input_json =
        json!({"urls": payload.input.urls, "data": payload.input.data, "pages": pages});
    let mut input_str = serde_json::to_string(&input_json).unwrap_or_else(|_| "{}".to_string());
    let mut truncated = false;
    if input_str.len() > template.max_input_chars {
        let mut cut = template.max_input_chars;
        while cut > 0 && !input_str.is_char_boundary(cut) {
            cut -= 1;
        }
        input_str.truncate(cut);
        truncated = true;
    }

    // --- Render + local-LLM completion (mirrors classify.rs) ---
    let lane: &LlmLane = ctx.llm.as_ref().ok_or_else(|| {
        ChunkFailure::new(
            FailureType::ClientError,
            "generic chunk leased but the LLM lane is not configured",
        )
    })?;
    let urls = payload
        .input
        .urls
        .iter()
        .map(|u| format!("- {u}"))
        .collect::<Vec<_>>()
        .join("\n");
    let user = render_template(
        &template.user_template,
        &[("input", &input_str), ("urls", &urls)],
    );

    let content = lane
        .endpoint
        .complete(&template.system, &user)
        .await
        .map_err(|e| {
            // LLM-side trouble: timeout stays a timeout; everything else is
            // a client-side error. Both settle the lease via /v1/fail.
            if matches!(e, crate::error::LlmError::Timeout) {
                ChunkFailure::new(
                    FailureType::ClientTimeout,
                    format!("LLM completion timed out: {e}"),
                )
            } else {
                ChunkFailure::new(
                    FailureType::ClientError,
                    format!("LLM completion failed: {e}"),
                )
            }
        })?;
    if content.chars().count() as u64 > payload.max_output_chars {
        return Err(ChunkFailure::new(
            FailureType::SchemaDrift,
            format!(
                "model output {} chars exceeds max_output_chars {}",
                content.chars().count(),
                payload.max_output_chars
            ),
        ));
    }
    let output = parse_json_object(&content).map_err(|e| {
        ChunkFailure::new(
            FailureType::SchemaDrift,
            format!("model output is not a JSON object: {e}"),
        )
    })?;
    validate_schema(&output, &payload.output_schema).map_err(|e| {
        ChunkFailure::new(
            FailureType::SchemaDrift,
            format!("model output violates output_schema: {e}"),
        )
    })?;

    // --- Manifest (classify-shaped: hash over OUR submission, no blobs) ---
    let mut manifest = manifest_scaffold(contract, source_urls, Vec::new());
    let canonical = serde_json::to_string(&output).unwrap_or_default();
    manifest.page_sha256 = vec![hex::encode(Sha256::digest(canonical.as_bytes()))];
    manifest.page_count = 1;
    manifest.extra.insert("generic_output".into(), output);
    manifest.extra.insert(
        "instruction_template_id".into(),
        json!(payload.instruction_template_id),
    );
    manifest
        .extra
        .insert("input_page_sha256".into(), json!(page_hashes));
    manifest.extra.insert(
        "input_sha256".into(),
        json!(hex::encode(Sha256::digest(input_str.as_bytes()))),
    );
    if truncated {
        manifest.extra.insert("input_truncated".into(), json!(true));
    }
    manifest.extra.insert(
        "llm".into(),
        serde_json::to_value(&lane.capability).unwrap_or(Value::Null),
    );

    // No evidence blobs: the generic output rides in the manifest exactly
    // like a classify verdict (proposal-grade, never enters the R2 tree).
    Ok(Outcome {
        manifest,
        evidence_blobs: Vec::new(),
    })
}

/// Enforce the documented JSON-Schema subset. See the module docs for the
/// exact semantics (shallow type checks, no recursion, extras allowed).
pub(crate) fn validate_schema(value: &Value, schema: &Value) -> Result<(), String> {
    let Some(schema) = schema.as_object() else {
        return Err("output_schema must be a JSON object".to_string());
    };
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err(
            "output_schema.type must be \"object\" (only object outputs are supported)".to_string(),
        );
    }
    if !value.is_object() {
        return Err("model output is not a JSON object".to_string());
    }
    let obj = value.as_object().unwrap();
    if let Some(required) = schema.get("required") {
        let Some(required) = required.as_array() else {
            return Err("output_schema.required must be an array of field names".to_string());
        };
        for name in required {
            let Some(name) = name.as_str() else {
                return Err("output_schema.required entries must be strings".to_string());
            };
            if !obj.contains_key(name) {
                return Err(format!("required field {name:?} missing from output"));
            }
        }
    }
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (name, spec) in props {
            let Some(want) = spec.get("type").and_then(Value::as_str) else {
                continue; // unchecked property (documented subset)
            };
            let Some(got) = obj.get(name) else {
                continue; // absence is `required`'s job
            };
            check_type(name, got, want)?;
        }
    }
    Ok(())
}

/// Shallow type check for one property. `integer` is accepted as an alias
/// for an integral `number` (the JSON-Schema spelling); everything else is
/// the serde_json type name, byte for byte.
fn check_type(name: &str, got: &Value, want: &str) -> Result<(), String> {
    let ok = match want {
        "string" => got.is_string(),
        "number" => got.is_number(),
        "integer" => got.is_number() && got.as_f64().map(|f| f.fract() == 0.0).unwrap_or(false),
        "boolean" => got.is_boolean(),
        "array" => got.is_array(),
        "object" => got.is_object(),
        "null" => got.is_null(),
        other => return Err(format!("output_schema property {name:?} declares unsupported type {other:?} (supported: string, number, integer, boolean, array, object, null)")),
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "field {name:?} is {}, schema requires {want:?}",
            json_type_name(got)
        ))
    }
}

fn json_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ChunkContract, ChunkType, SignedChunkContract};
    use crate::chunk::fetch::SourceFetch;
    use crate::chunk::LeaseContext;
    use crate::rate::RateLimiter;
    use crate::staging::LocalStager;
    use std::sync::Arc;
    use tokio::sync::watch;

    fn contract(chunk_type: ChunkType, payload: Value) -> SignedChunkContract {
        SignedChunkContract {
            core: ChunkContract {
                chunk_type,
                target_key: "WI/55011".to_string(),
                payload,
                schema_version: 1,
            },
            expires_at: 4_102_444_800_000,
            operator_signature_hex: String::new(),
            staging_upload_prefix: "stage/raw/test/wi/55011/lease-1/".to_string(),
        }
    }

    fn generic_payload() -> Value {
        serde_json::json!({
            "instruction_template_id": "content_dir_only_v1",
            "input": {"urls": [], "data": {"county": "55011"}},
            "output_schema": {"type": "object", "required": ["verdict"], "properties": {"verdict": {"type": "string"}}},
            "max_output_chars": 8000
        })
    }

    // --- payload parse happy/sad ---

    #[test]
    fn payload_parses_happy() {
        let p: GenericPayload = serde_json::from_value(generic_payload()).unwrap();
        assert_eq!(p.instruction_template_id, "content_dir_only_v1");
        assert_eq!(p.input.data["county"], "55011");
        assert_eq!(p.max_output_chars, 8000);
    }

    #[test]
    fn payload_defaults_max_output_chars() {
        let mut v = generic_payload();
        v.as_object_mut().unwrap().remove("max_output_chars");
        let p: GenericPayload = serde_json::from_value(v).unwrap();
        assert_eq!(p.max_output_chars, 8_000);
    }

    #[test]
    fn payload_rejects_missing_template_id() {
        let mut v = generic_payload();
        v.as_object_mut().unwrap().remove("instruction_template_id");
        assert!(serde_json::from_value::<GenericPayload>(v).is_err());
    }

    // --- schema validation happy/violation ---

    #[test]
    fn schema_validation_happy() {
        let schema = serde_json::json!({
            "type": "object",
            "required": ["name", "count"],
            "properties": {"name": {"type": "string"}, "count": {"type": "integer"}, "tags": {"type": "array"}}
        });
        let out = serde_json::json!({"name": "ok", "count": 3, "tags": ["a"], "extra": true});
        assert!(validate_schema(&out, &schema).is_ok());
    }

    #[test]
    fn schema_validation_missing_required() {
        let schema = serde_json::json!({"type": "object", "required": ["name"], "properties": {}});
        let out = serde_json::json!({"other": 1});
        let err = validate_schema(&out, &schema).unwrap_err();
        assert!(err.contains("required field"), "got: {err}");
    }

    #[test]
    fn schema_validation_wrong_type() {
        let schema =
            serde_json::json!({"type": "object", "properties": {"count": {"type": "integer"}}});
        let err = validate_schema(&serde_json::json!({"count": "three"}), &schema).unwrap_err();
        assert!(err.contains("requires"), "got: {err}");
        let err = validate_schema(&serde_json::json!({"count": 1.5}), &schema).unwrap_err();
        assert!(err.contains("requires"), "got: {err}");
    }

    #[test]
    fn schema_validation_rejects_non_object_schema() {
        let err = validate_schema(&serde_json::json!({}), &serde_json::json!("nope")).unwrap_err();
        assert!(err.contains("must be a JSON object"), "got: {err}");
    }

    // --- template resolution: built-in + content dir ---

    #[test]
    fn builtin_template_resolves_without_content_dir() {
        let t = template_for_in("search_result_relevance_v1", None).unwrap();
        assert_eq!(t.verdict_schema.as_deref(), Some("classify_verdict_v1"));
        assert!(!t.user_template.is_empty());
        assert!(template_for_in("nope_v1", None).is_err());
    }

    #[test]
    fn content_dir_template_resolves() {
        let dir = std::env::temp_dir().join(format!("lhc-generic-tmpl-{}", std::process::id()));
        let tdir = dir.join("rules").join("content_dir_only_v1");
        std::fs::create_dir_all(&tdir).unwrap();
        std::fs::write(
            tdir.join("template.json"),
            serde_json::json!({
                "id": "content_dir_only_v1",
                "verdict_schema": null,
                "max_input_chars": 12_000,
                "system": "Test system prompt.",
                "user_template": "Data: {input}\nURLs:\n{urls}\nAnswer with JSON."
            })
            .to_string(),
        )
        .unwrap();
        let t = template_for_in("content_dir_only_v1", Some(&dir)).unwrap();
        assert_eq!(t.max_input_chars, 12_000);
        assert_eq!(t.system, "Test system prompt.");
        assert!(t.user_template.contains("{input}"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn content_dir_template_rejects_id_mismatch_and_bad_bounds() {
        let dir = std::env::temp_dir().join(format!("lhc-generic-tmpl-bad-{}", std::process::id()));
        let tdir = dir.join("rules").join("mismatch_v1");
        std::fs::create_dir_all(&tdir).unwrap();
        std::fs::write(
            tdir.join("template.json"),
            serde_json::json!({
                "id": "other_v1",
                "max_input_chars": 100,
                "user_template": "x"
            })
            .to_string(),
        )
        .unwrap();
        let err = template_for_in("mismatch_v1", Some(&dir)).unwrap_err();
        assert!(err.contains("declares id"), "got: {err}");

        let tdir = dir.join("rules").join("bound_v1");
        std::fs::create_dir_all(&tdir).unwrap();
        std::fs::write(
            tdir.join("template.json"),
            serde_json::json!({
                "id": "bound_v1",
                "max_input_chars": 2_000_000,
                "user_template": "x"
            })
            .to_string(),
        )
        .unwrap();
        let err = template_for_in("bound_v1", Some(&dir)).unwrap_err();
        assert!(err.contains("max_input_chars"), "got: {err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    // --- end-to-end through `execute` ---

    fn test_ctx(content_dir: Option<std::path::PathBuf>) -> ExecContext {
        let (lost_tx, lost_rx) = watch::channel(false);
        std::mem::forget(lost_tx);
        let plain = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap();
        ExecContext {
            http: plain.clone(),
            source_fetch: SourceFetch::plain_only(plain),
            limiter: Arc::new(RateLimiter::new(10_000, 1_000_000_000)),
            stager: Arc::new(LocalStager::new(
                std::env::temp_dir().join("lhc-generic-exec-test"),
            )) as Arc<dyn crate::staging::BlobStager>,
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
            content_dir,
            host_allowlist: crate::netguard::HostAllowlist::from_hosts(["127.0.0.1"]),
            deny_private_targets: false,
        }
    }

    /// Unknown chunk types decline as a typed, retryable failure through
    /// the same /v1/fail path as every other executor — the lease settles,
    /// nothing panics or hangs.
    #[tokio::test]
    async fn unknown_chunk_type_declines_gracefully() {
        let ctx = test_ctx(None);
        let c = contract(
            ChunkType::Unknown("acme_gis_audit_v9".to_string()),
            serde_json::json!({}),
        );
        let err = super::super::execute(&ctx, &c).await.unwrap_err();
        assert_eq!(err.failure_type, FailureType::ContractUnknownParser);
        assert!(err.failure_type.is_retryable());
        assert!(
            err.details.contains("unsupported chunk type")
                && err.details.contains("acme_gis_audit_v9")
                && err.details.contains("lease released unworked"),
            "got: {}",
            err.details
        );
    }

    /// Missing LLM lane is a client wiring error, not a crash.
    #[tokio::test]
    async fn generic_without_llm_lane_is_client_error() {
        // Built-in template so resolution succeeds before the lane check.
        let ctx = test_ctx(None);
        let mut payload = generic_payload();
        payload["instruction_template_id"] = json!("search_result_relevance_v1");
        let c = contract(ChunkType::Generic, payload);
        let err = execute(&ctx, &c).await.unwrap_err();
        assert_eq!(err.failure_type, FailureType::ClientError);
    }

    /// Full happy path with a mocked source page + local-LLM endpoint:
    /// template from the content dir, output validated, manifest shaped
    /// like classify's (hash over the submission, no blobs).
    #[tokio::test]
    async fn generic_execute_happy_path_end_to_end() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let content_dir =
            std::env::temp_dir().join(format!("lhc-generic-e2e-{}", std::process::id()));
        let tdir = content_dir.join("rules").join("e2e_task_v1");
        std::fs::create_dir_all(&tdir).unwrap();
        std::fs::write(
            tdir.join("template.json"),
            serde_json::json!({
                "id": "e2e_task_v1",
                "max_input_chars": 60_000,
                "system": "You output JSON only.",
                "user_template": "Pages: {input}\nAnswer with {\"verdict\":\"ok\"}."
            })
            .to_string(),
        )
        .unwrap();

        let llm = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"message": {"content": "{\"verdict\": \"ok\", \"notes\": \"page alive\"}"}}]
            })))
            .mount(&llm)
            .await;

        let source = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(b"county page", "text/html"))
            .mount(&source)
            .await;

        let mut ctx = test_ctx(Some(content_dir.clone()));
        let endpoint = crate::llm::LlmEndpoint::new(
            &llm.uri(),
            None,
            "test-model",
            std::time::Duration::from_secs(10),
        )
        .unwrap();
        ctx.llm = Some(crate::llm::LlmLane {
            endpoint,
            capability: crate::api::LlmCapability {
                model_family: "test-family".into(),
                quant: None,
                ctx_tokens: 8192,
                endpoint_kind: crate::api::LlmEndpointKind::LocalSidecar,
            },
        });

        let payload = serde_json::json!({
            "instruction_template_id": "e2e_task_v1",
            "input": {"urls": [format!("{}/page", source.uri())], "data": {"county": "55011"}},
            "output_schema": {"type": "object", "required": ["verdict"], "properties": {"verdict": {"type": "string"}}},
            "max_output_chars": 8000
        });
        let c = contract(ChunkType::Generic, payload);
        let outcome = execute(&ctx, &c).await.unwrap();
        assert!(outcome.evidence_blobs.is_empty());
        assert_eq!(outcome.manifest.page_count, 1);
        assert_eq!(outcome.manifest.page_sha256.len(), 1);
        assert_eq!(outcome.manifest.extra["generic_output"]["verdict"], "ok");
        assert_eq!(
            outcome.manifest.extra["instruction_template_id"],
            "e2e_task_v1"
        );
        assert_eq!(
            outcome.manifest.extra["input_page_sha256"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        std::fs::remove_dir_all(&content_dir).ok();
    }

    /// A schema-violating model output is a typed schema_drift failure —
    /// never submitted as a valid-looking result.
    #[tokio::test]
    async fn generic_schema_violation_is_typed_failure() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let content_dir =
            std::env::temp_dir().join(format!("lhc-generic-bad-{}", std::process::id()));
        let tdir = content_dir.join("rules").join("e2e_task_v1");
        std::fs::create_dir_all(&tdir).unwrap();
        std::fs::write(
            tdir.join("template.json"),
            serde_json::json!({
                "id": "e2e_task_v1",
                "max_input_chars": 60_000,
                "user_template": "Pages: {input}"
            })
            .to_string(),
        )
        .unwrap();

        let llm = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "choices": [{"message": {"content": "{\"wrong\": true}"}}]
            })))
            .mount(&llm)
            .await;

        let mut ctx = test_ctx(Some(content_dir.clone()));
        let endpoint = crate::llm::LlmEndpoint::new(
            &llm.uri(),
            None,
            "test-model",
            std::time::Duration::from_secs(10),
        )
        .unwrap();
        ctx.llm = Some(crate::llm::LlmLane {
            endpoint,
            capability: crate::api::LlmCapability {
                model_family: "test-family".into(),
                quant: None,
                ctx_tokens: 8192,
                endpoint_kind: crate::api::LlmEndpointKind::LocalSidecar,
            },
        });

        let mut payload = generic_payload();
        payload["instruction_template_id"] = json!("e2e_task_v1");
        let c = contract(ChunkType::Generic, payload);
        let err = execute(&ctx, &c).await.unwrap_err();
        assert_eq!(err.failure_type, FailureType::SchemaDrift);
        assert!(
            err.details.contains("output_schema"),
            "got: {}",
            err.details
        );
        std::fs::remove_dir_all(&content_dir).ok();
    }
}
