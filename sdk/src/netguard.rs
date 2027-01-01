//! Outbound destination guard for contract-driven source fetches.
//!
//! A chunk contract is signed, but the worker still must not become a proxy
//! for its operator's (or anyone's) network. Every source fetch passes two
//! independent checks:
//!
//! 1. **Host allowlist** ([`HostAllowlist`]) — the URL's host must be named
//!    by an absolute http(s) URL in the chunk's own signed payload. The
//!    worker cannot drift to another host, even if a URL field or path is
//!    malformed.
//! 2. **Public destination only** ([`check_url_destination`] and
//!    [`PublicResolver`]) — only http(s), no credentials in the URL, and no
//!    private, loopback, link-local, CGNAT, multicast or reserved address.
//!    The check runs on literal IP hosts before the request and inside the
//!    client's DNS resolver at connection time, so a hostname that resolves
//!    (or re-resolves) to a non-public address is refused rather than
//!    dialed.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::api::SignedChunkContract;

/// DNS resolver result shared by the reqwest and wreq client lanes.
type ResolveResult = Result<Vec<SocketAddr>, Box<dyn std::error::Error + Send + Sync>>;

/// Hostnames (lowercase, no trailing dot) a single chunk may fetch.
///
/// Built from the signed contract payload by [`HostAllowlist::from_contract`]:
/// every absolute http(s) URL string in the payload contributes its host.
/// An empty allowlist allows nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostAllowlist {
    hosts: HashSet<String>,
}

impl HostAllowlist {
    /// No host is allowed.
    pub fn empty() -> Self {
        Self {
            hosts: HashSet::new(),
        }
    }

    /// The per-chunk allowlist: every host named by an absolute http(s) URL
    /// anywhere in the signed payload.
    pub fn from_contract(contract: &SignedChunkContract) -> Self {
        let mut hosts = HashSet::new();
        collect_url_hosts(&contract.core.payload, &mut hosts);
        Self { hosts }
    }

    /// Build a list from hostnames (no scheme, no path).
    pub fn from_hosts<I, S>(hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self {
            hosts: hosts
                .into_iter()
                .map(|h| normalize_host(h.as_ref()))
                .collect(),
        }
    }

    /// Build a list from complete URLs; entries that do not parse as an
    /// absolute URL are ignored.
    pub fn from_urls<I, S>(urls: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut hosts = HashSet::new();
        for raw in urls {
            if let Ok(url) = url::Url::parse(raw.as_ref()) {
                if let Some(host) = url_host_key(&url) {
                    hosts.insert(host);
                }
            }
        }
        Self { hosts }
    }

    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    /// True when `host` (a hostname or IP literal, any case, optional
    /// trailing dot) is on the list.
    pub fn allows(&self, host: &str) -> bool {
        self.hosts.contains(&normalize_host(host))
    }

    /// True when the URL's host is on the list.
    pub fn allows_url(&self, url: &url::Url) -> bool {
        url_host_key(url).is_some_and(|host| self.hosts.contains(&host))
    }

    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        self.hosts.iter().map(String::as_str)
    }
}

impl std::fmt::Display for HostAllowlist {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut hosts: Vec<&str> = self.hosts().collect();
        hosts.sort_unstable();
        if hosts.is_empty() {
            write!(f, "(empty)")
        } else {
            write!(f, "{}", hosts.join(", "))
        }
    }
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Canonical allowlist key for a URL's host: lowercased domain without a
/// trailing dot, or the IP literal's display form.
fn url_host_key(url: &url::Url) -> Option<String> {
    match url.host()? {
        url::Host::Domain(domain) => Some(normalize_host(domain)),
        url::Host::Ipv4(ip) => Some(ip.to_string()),
        url::Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

fn collect_url_hosts(value: &serde_json::Value, out: &mut HashSet<String>) {
    match value {
        serde_json::Value::String(text) => {
            if let Ok(url) = url::Url::parse(text) {
                if matches!(url.scheme(), "http" | "https") {
                    if let Some(host) = url_host_key(&url) {
                        out.insert(host);
                    }
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_url_hosts(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values() {
                collect_url_hosts(item, out);
            }
        }
        _ => {}
    }
}

/// Check a source URL before the request: http(s) only, no credentials in
/// the URL, and — when `deny_private` is set — an IP-literal host must be
/// public. Hostnames are checked at DNS resolution time by
/// [`PublicResolver`].
pub fn check_url_destination(url: &url::Url, deny_private: bool) -> Result<(), String> {
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("unsupported URL scheme {:?}", url.scheme()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("URL must not carry credentials".to_string());
    }
    let Some(host) = url.host() else {
        return Err("URL has no host".to_string());
    };
    if deny_private {
        let literal: Option<IpAddr> = match host {
            url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
            url::Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
            url::Host::Domain(_) => None,
        };
        if let Some(ip) = literal {
            if !is_public_ip(ip) {
                return Err(format!("address {ip} is not a public destination"));
            }
        }
    }
    Ok(())
}

/// True when `ip` is a public unicast address (not private, loopback,
/// link-local, CGNAT, multicast, reserved, documentation or an embedded-IPv4
/// special form).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0                               // "this network" / unspecified
        || o[0] == 10                         // RFC 1918
        || o[0] == 127                        // loopback
        || (o[0] == 100 && (64..=127).contains(&o[1])) // 100.64.0.0/10 CGNAT
        || (o[0] == 169 && o[1] == 254)       // link-local
        || (o[0] == 172 && (16..=31).contains(&o[1])) // RFC 1918
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF special
        || (o[0] == 192 && o[1] == 0 && o[2] == 2) // TEST-NET-1
        || (o[0] == 192 && o[1] == 168)       // RFC 1918
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // benchmarking
        || (o[0] == 198 && o[1] == 51 && o[2] == 100) // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113) // TEST-NET-3
        || o[0] >= 224) // multicast + reserved + broadcast
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    if let Some(v4) = ip.to_ipv4() {
        // IPv4-compatible (::a.b.c.d) addresses are not routable public
        // unicast; judge the embedded IPv4 the same way.
        return is_public_ipv4(v4);
    }
    let s = ip.segments();
    // Global unicast only (2000::/3). This excludes loopback/unspecified
    // (::/128), unique local (fc00::/7), link-local (fe80::/10), site-local
    // (fec0::/10), multicast (ff00::/8), discard (100::/64) and NAT64
    // (64:ff9b::/96) by construction.
    if (s[0] & 0xe000) != 0x2000 {
        return false;
    }
    // Special-purpose space inside 2000::/3: documentation (2001:db8::/32),
    // Teredo (2001::/32), benchmarking (2001:2::/48), ORCHID (2001:10::/28,
    // 2001:20::/28), 6to4 (2002::/16), documentation (3fff::/20).
    if s[0] == 0x2001 && matches!(s[1], 0 | 0x2 | 0x0db8) {
        return false;
    }
    if s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020) {
        return false;
    }
    if s[0] == 0x2002 {
        return false;
    }
    if s[0] == 0x3fff && (s[1] & 0xf000) == 0 {
        return false;
    }
    true
}

async fn resolve_public_addrs(host: &str) -> ResolveResult {
    let addrs = tokio::net::lookup_host((host, 0)).await.map_err(
        |e| -> Box<dyn std::error::Error + Send + Sync> {
            format!("DNS lookup for {host:?} failed: {e}").into()
        },
    )?;
    let public: Vec<SocketAddr> = addrs.filter(|a| is_public_ip(a.ip())).collect();
    if public.is_empty() {
        return Err(format!("{host:?} resolves only to non-public addresses").into());
    }
    Ok(public)
}

/// DNS resolver that keeps only public addresses. Installed on both source
/// clients (plain reqwest and impersonated wreq), so the address the socket
/// actually connects to is always the checked one — a hostname that
/// re-resolves to a private address before connect is refused instead of
/// reaching the LAN.
#[derive(Debug, Clone, Copy, Default)]
pub struct PublicResolver;

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = resolve_public_addrs(&host).await?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(all(feature = "impersonation", impersonation_available))]
impl wreq::dns::Resolve for PublicResolver {
    fn resolve(&self, name: wreq::dns::Name) -> wreq::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs = resolve_public_addrs(&host).await?;
            Ok(Box::new(addrs.into_iter()) as wreq::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contract_with_payload(payload: serde_json::Value) -> SignedChunkContract {
        serde_json::from_value(serde_json::json!({
            "type": "ingest",
            "target_key": "WI/55011",
            "schema_version": 1,
            "expires_at": 0,
            "payload": payload,
            "operator_signature_hex": "00",
        }))
        .expect("test contract deserializes")
    }

    #[test]
    fn public_ip_table() {
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "192.169.0.1",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip} must be public");
        }
    }

    #[test]
    fn non_public_ip_table() {
        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            "2002::1",
            "2001::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::7f00:1",
        ] {
            assert!(
                !is_public_ip(ip.parse().unwrap()),
                "{ip} must not be public"
            );
        }
    }

    #[test]
    fn destination_check_refuses_non_http_credentials_and_private_literals() {
        let ok = url::Url::parse("https://library.municode.com/tn/franklin").unwrap();
        assert!(check_url_destination(&ok, true).is_ok());

        let file = url::Url::parse("file:///etc/passwd").unwrap();
        assert!(check_url_destination(&file, true).is_err());

        let creds = url::Url::parse("https://user:pass@example.com/").unwrap();
        assert!(check_url_destination(&creds, true).is_err());

        for raw in [
            "http://127.0.0.1:8420/",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.1/",
            "http://[::1]/",
            "http://[fe80::1]/",
        ] {
            let url = url::Url::parse(raw).unwrap();
            assert!(
                check_url_destination(&url, true).is_err(),
                "{raw} must be refused"
            );
        }
        // Local loopback is legal only for the test guard opt-out.
        let loopback = url::Url::parse("http://127.0.0.1:8420/").unwrap();
        assert!(check_url_destination(&loopback, false).is_ok());
    }

    #[test]
    fn contract_allowlist_collects_every_payload_url_host() {
        let contract = contract_with_payload(serde_json::json!({
            "fetch_plan": {
                "base_url": "https://gis.example.gov/arcgis",
                "method": "GET",
                "pages": [{"path": "/parcels"}],
            },
            "candidate_urls": [
                "https://alt.example.com/probe",
                "http://second.example.org/x",
            ],
            "not_a_url": "just text",
        }));
        let allow = HostAllowlist::from_contract(&contract);
        assert!(allow.allows("gis.example.gov"));
        assert!(allow.allows("GIS.EXAMPLE.GOV."));
        assert!(allow.allows("alt.example.com"));
        assert!(allow.allows("second.example.org"));
        assert!(!allow.allows("evil.example.net"));
        assert!(!allow.allows(""));
    }

    #[tokio::test]
    async fn public_resolver_refuses_a_loopback_hostname() {
        // `localhost` resolves to 127.0.0.1 / ::1; the resolver must not
        // return them to the connector.
        let err = resolve_public_addrs("localhost").await.unwrap_err();
        assert!(
            err.to_string().contains("non-public"),
            "unexpected error: {err}"
        );
    }

    /// The plain reqwest lane really calls the resolver at connect time:
    /// a loopback hostname is refused before a socket can reach the LAN.
    #[tokio::test]
    async fn reqwest_client_uses_the_public_resolver() {
        let client = reqwest::Client::builder()
            .dns_resolver(std::sync::Arc::new(PublicResolver))
            .no_proxy()
            .build()
            .unwrap();
        let err = client
            .get("http://localhost:9/")
            .send()
            .await
            .expect_err("loopback hostname must not connect");
        assert!(
            err.is_connect() || err.is_request(),
            "expected a transport-level refusal, got: {err}"
        );
    }

    /// Same resolver wiring on the impersonated wreq lane.
    #[cfg(all(feature = "impersonation", impersonation_available))]
    #[tokio::test]
    async fn wreq_client_uses_the_public_resolver() {
        let client = wreq::Client::builder()
            .no_proxy()
            .dns_resolver(std::sync::Arc::new(PublicResolver))
            .build()
            .unwrap();
        let err = client
            .get("http://localhost:9/")
            .send()
            .await
            .expect_err("loopback hostname must not connect");
        assert!(
            err.is_connect() || err.is_request(),
            "expected a transport-level refusal, got: {err}"
        );
    }

    #[test]
    fn contract_allowlist_accepts_a_query_placeholder_endpoint() {
        // The search executor's `custom_endpoint` may contain a `{query}`
        // placeholder; the payload URL must still contribute its host.
        let contract = contract_with_payload(serde_json::json!({
            "query_plan": {
                "backend": "custom",
                "custom_endpoint": "https://search.example.com/api?q={query}&k=1",
                "queries": [{"query": "x", "max_results": 1}],
            }
        }));
        let allow = HostAllowlist::from_contract(&contract);
        assert!(allow.allows("search.example.com"), "{allow}");
    }

    #[test]
    fn allowlist_url_check_uses_canonical_host_key() {
        let allow = HostAllowlist::from_hosts(["Library.Municode.com."]);
        assert!(allow.allows_url(&url::Url::parse("https://library.municode.com/x").unwrap()));
        assert!(!allow.allows_url(&url::Url::parse("https://library.municode.com.evil/x").unwrap()));
        assert!(HostAllowlist::empty().is_empty());
    }
}
