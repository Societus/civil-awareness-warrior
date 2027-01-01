//! Live rehearsal harness: probe URLs through BOTH fetch lanes and print
//! one JSON line per (url, lane). Not shipped — examples/ never reach the
//! release binaries. This is the honest before/after comparison tool for
//! bot-walled sources (e.g. library.municode.com) versus clean sources:
//!
//! ```text
//! cargo run --release --example probe_rehearsal -- \
//!   https://library.municode.com/tn/franklin \
//!   https://comptroller.tn.gov/...
//! ```
//!
//! The plain lane mirrors the pre-impersonation worker exactly (honest
//! `lh-contributor` UA, rustls); the impersonated lane is the new default
//! (rotating Chrome fingerprints). No retries, no politeness delay — this
//! is a measurement tool, not a worker.

#[cfg(all(feature = "impersonation", impersonation_available))]
use lh_contributor_client::chunk::fetch::{FetchRequest, SourceFetch};
#[cfg(all(feature = "impersonation", impersonation_available))]
use sha2::{Digest, Sha256};
#[cfg(all(feature = "impersonation", impersonation_available))]
use std::time::Duration;

#[cfg(all(feature = "impersonation", impersonation_available))]
fn json_escape(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

#[cfg(all(feature = "impersonation", impersonation_available))]
async fn probe(lane: &SourceFetch, url: &str, plain_ua: &str) -> String {
    let parsed = match url::Url::parse(url) {
        Ok(u) => u,
        Err(e) => {
            return format!(
                "{{\"url\":{},\"lane\":\"{}\",\"error\":\"bad url: {e}\"}}",
                json_escape(url),
                if plain_ua.is_empty() {
                    "impersonated"
                } else {
                    "plain"
                }
            )
        }
    };
    let req = FetchRequest {
        method: reqwest::Method::GET,
        url: parsed,
        extra_headers: &[],
        body: None,
        plain_user_agent: plain_ua,
    };
    let lane_name = if plain_ua.is_empty() {
        "impersonated"
    } else {
        "plain"
    };
    match lane.fetch(req).await {
        Ok(f) => {
            let sha = hex::encode(Sha256::digest(&f.bytes));
            // First ~100 bytes of the body: tells a challenge interstitial
            // from real content at a glance in the rehearsal log.
            let preview: String = String::from_utf8_lossy(&f.bytes[..f.bytes.len().min(100)])
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            format!(
                "{{\"url\":{},\"lane\":\"{lane_name}\",\"status\":{},\"bytes\":{},\"sha256\":\"{sha}\",\"final_url\":{},\"fetcher\":{},\"emulation\":{},\"served_challenge\":{},\"preview\":{}}}",
                json_escape(url),
                f.status,
                f.bytes.len(),
                json_escape(&f.final_url),
                json_escape(f.fetcher.label()),
                match f.fetcher.emulation() {
                    Some(e) => json_escape(e),
                    None => "null".to_string(),
                },
                f.served_challenge,
                json_escape(preview.trim())
            )
        }
        Err(e) => format!(
            "{{\"url\":{},\"lane\":\"{lane_name}\",\"error\":{}}}",
            json_escape(url),
            json_escape(e.message())
        ),
    }
}

#[cfg(all(feature = "impersonation", impersonation_available))]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let urls: Vec<String> = std::env::args().skip(1).collect();
    if urls.is_empty() {
        anyhow::bail!("usage: probe_rehearsal <url> [<url>...]");
    }
    let ua = format!(
        "lh-contributor/{} (+lh-tracker)",
        lh_contributor_client::client_version()
    );
    let plain_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let impersonated =
        SourceFetch::with_impersonation(plain_client.clone(), Duration::from_secs(30))
            .map_err(|e| anyhow::anyhow!(e))?;
    let plain = SourceFetch::plain_only(plain_client);

    for url in &urls {
        println!("{}", probe(&impersonated, url, "").await);
        println!("{}", probe(&plain, url, &ua).await);
    }
    Ok(())
}

/// A `--no-default-features` (or aarch64-linux) build has no impersonation
/// lane, so the two-lane rehearsal is impossible; fail with the reason
/// instead of a compile error.
#[cfg(not(all(feature = "impersonation", impersonation_available)))]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    anyhow::bail!(
        "probe_rehearsal needs the impersonation lane: build with default features on a target where it is available"
    );
}
