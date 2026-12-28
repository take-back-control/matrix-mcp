//! Public-only URL fetch validation (SSRF defence).
//!
//! [`MatrixMcpService::fetch_media`] (and its callers
//! `send_image_from_url`, `send_file`/`_audio`/`_video`,
//! `me_set_avatar`, `upload_media_from_url`) fetch caller-supplied URLs
//! from the matrix-mcp pod's network position. Without validation, an
//! authenticated MCP caller could ask matrix-mcp to issue GETs against
//! anything the pod can reach — RFC1918 / loopback / link-local / cloud
//! metadata endpoints — and either exfiltrate the body (when the
//! response matches the expected Content-Type prefix) or trigger
//! side-effects on internal GET endpoints.
//!
//! Defence: before issuing the request,
//!
//! 1. Resolve the URL's host via standard `tokio::net::lookup_host`.
//! 2. Reject if **any** resolved IP is non-publicly-routable.
//! 3. Disable reqwest's automatic redirect handling and re-run the
//!    same check on each `Location` target before following.
//!
//! Steps (1) + (3) close the gap where an attacker controls an HTTPS
//! server that 30x-redirects to `http://10.0.0.1/...` or even
//! `http://169.254.169.254/latest/meta-data/`.
//!
//! reqwest resolves the host again when it connects, so its client uses
//! [`PublicResolver`], which applies the check to the addresses it connects
//! to. It skips the resolver for IP-literal URLs; step (2) covers those.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use anyhow::Result;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::net::lookup_host;

/// True iff `ip` falls in any address range we refuse to fetch from.
///
/// This is the canonical IETF "non-globally-reachable" set, expanded a
/// little (CGNAT, ULA, link-local, etc.). It deliberately does NOT
/// distinguish IPv4 vs IPv6 — both families have analogous private
/// ranges, both must be denied for the cloud-metadata / internal-API
/// classes of SSRF.
#[must_use]
pub fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                // CGNAT (100.64.0.0/10) — used by Tailscale and similar.
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 0b0100_0000)
                // 0.0.0.0/8 (current network), 198.18.0.0/15 (benchmarking),
                // and 240.0.0.0/4 (reserved) are not globally reachable.
                || v4.octets()[0] == 0
                || (v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
                || v4.octets()[0] >= 240
                // Deprecated 6to4 relay anycast range.
                || (v4.octets()[0..3] == [192, 88, 99])
                // 192.0.0.0/24 (IETF protocol assignments).
                || (v4.octets()[0..3] == [192, 0, 0])
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Stable APIs only — `is_unique_local`, `is_unicast_link_local`,
                // and `is_documentation` are still nightly in current MSRV.
                // The segment checks below cover those ranges manually.
                || {
                    let [s, s1, .., hi, lo] = v6.segments();
                    // fc00::/7 (ULA) — segment starts 1111 110x
                    (s & 0xfe00) == 0xfc00
                        // fe80::/10 (link-local) and fec0::/10 (site-local)
                        || (s & 0xff80) == 0xfe80
                        // 2002::/16 (6to4, embeds an IPv4 address)
                        || s == 0x2002
                        // 2001:db8::/32 (documentation)
                        || s == 0x2001 && s1 == 0x0db8
                        // 64:ff9b:1::/48 (NAT64 with a prefix of the network's own)
                        || v6.segments()[..3] == [0x64, 0xff9b, 1]
                        // 64:ff9b::/96 (NAT64): check the embedded IPv4, which
                        // is public for ordinary hosts on a DNS64 network.
                        || v6.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
                            && is_private_or_local_ip(IpAddr::V4(Ipv4Addr::from(
                                (u32::from(hi) << 16) | u32::from(lo),
                            )))
                }
                // IPv4-mapped (::ffff:0:0/96): pull out the v4 and recurse.
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_private_or_local_ip(IpAddr::V4(v4)))
        }
    }
}

/// Resolve `host:port` and return its addresses iff every one of them
/// is globally routable. Returns `Err(reason)` when any resolved IP is
/// private/loopback/link-local/etc., or when the lookup fails / yields
/// zero addresses.
///
/// We reject the whole URL when *any* resolved IP is private, not just
/// one, because the connection may use any of them.
async fn resolve_public_host(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let addrs: Vec<_> = lookup_host((host, port))
        .await
        .map_err(|e| anyhow::anyhow!("DNS lookup for {host}:{port} failed: {e}"))?
        .collect();
    if addrs.is_empty() {
        anyhow::bail!("DNS lookup for {host}:{port} returned no addresses");
    }
    for sa in &addrs {
        if is_private_or_local_ip(sa.ip()) {
            // Only the log says which: the caller may be nobody of this network.
            tracing::debug!(ip = %sa.ip(), "address to fetch from is not public");
            anyhow::bail!("refusing to fetch from {host} (its address is not public)");
        }
    }
    Ok(addrs)
}

/// reqwest resolver that refuses hosts with a non-public address.
pub struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            // Port 0: reqwest fills in the port of the URL.
            let addrs = resolve_public_host(name.as_str(), 0).await?;
            Ok(Box::new(addrs.into_iter()) as Addrs)
        })
    }
}

/// Parse an absolute HTTPS URL and assert its host resolves to a public
/// IP. Used as the pre-fetch and post-redirect check in
/// [`MatrixMcpService::fetch_media`].
pub async fn validate_https_url(url: &str) -> Result<()> {
    if !url.starts_with("https://") {
        anyhow::bail!(
            "url must be HTTPS (http:// is rejected to prevent credential exposure over cleartext)"
        );
    }
    // reqwest::Url is the only correct way to extract host+port across
    // all RFC 3986 cases (userinfo, IPv6 literal, default port, etc.).
    // It's already in the dep tree via reqwest.
    let parsed =
        reqwest::Url::parse(url).map_err(|e| anyhow::anyhow!("failed to parse URL {url}: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("URL {url} has no host"))?;
    let port = parsed.port_or_known_default().unwrap_or(443);
    resolve_public_host(host, port).await.map(drop)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn ipv4_loopback_is_private() {
        assert!(is_private_or_local_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn ipv4_rfc1918_is_private() {
        assert!(is_private_or_local_ip(IpAddr::V4(Ipv4Addr::new(
            10, 0, 0, 1
        ))));
        assert!(is_private_or_local_ip(IpAddr::V4(Ipv4Addr::new(
            172, 16, 0, 1
        ))));
        assert!(is_private_or_local_ip(IpAddr::V4(Ipv4Addr::new(
            192, 168, 1, 1
        ))));
    }

    #[test]
    fn ipv4_link_local_is_private() {
        // 169.254.0.0/16 — includes AWS/GCP cloud metadata endpoints.
        assert!(is_private_or_local_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
    }

    #[test]
    fn ipv4_cgnat_is_private() {
        // 100.64.0.0/10 — Tailscale and similar.
        assert!(is_private_or_local_ip(IpAddr::V4(Ipv4Addr::new(
            100, 100, 1, 1
        ))));
        // Edge: 100.63.x.x is NOT CGNAT (still public-ish range).
        assert!(!is_private_or_local_ip(IpAddr::V4(Ipv4Addr::new(
            100, 63, 0, 1
        ))));
    }

    #[test]
    fn ipv4_public_addresses_pass() {
        // 1.1.1.1, 8.8.8.8, GitHub, etc.
        assert!(!is_private_or_local_ip(IpAddr::V4(Ipv4Addr::new(
            1, 1, 1, 1
        ))));
        assert!(!is_private_or_local_ip(IpAddr::V4(Ipv4Addr::new(
            140, 82, 114, 4
        ))));
    }

    #[test]
    fn ipv4_benchmark_and_reserved_ranges_are_blocked() {
        for ip in [
            Ipv4Addr::new(0, 1, 2, 3),
            Ipv4Addr::new(192, 0, 0, 1),
            Ipv4Addr::new(198, 18, 0, 1),
            Ipv4Addr::new(198, 19, 255, 254),
            Ipv4Addr::new(240, 0, 0, 1),
        ] {
            assert!(is_private_or_local_ip(IpAddr::V4(ip)), "{ip}");
        }
    }

    #[test]
    fn ipv6_forms_that_embed_a_private_ipv4_are_blocked() {
        for (ip, blocked) in [
            ("64:ff9b::a9fe:a9fe", true),
            ("64:ff9b::10.0.0.1", true),
            ("64:ff9b::1.1.1.1", false),
            ("2002:a00:1::1", true),
            ("fec0::1", true),
        ] {
            assert_eq!(is_private_or_local_ip(ip.parse().unwrap()), blocked, "{ip}");
        }
    }

    #[test]
    fn ipv6_loopback_and_ula_blocked() {
        assert!(is_private_or_local_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        // fc00::/7 (ULA)
        assert!(is_private_or_local_ip(IpAddr::V6(
            "fc00::1".parse().unwrap()
        )));
        assert!(is_private_or_local_ip(IpAddr::V6(
            "fd12:3456::1".parse().unwrap()
        )));
        // fe80::/10 (link-local)
        assert!(is_private_or_local_ip(IpAddr::V6(
            "fe80::1".parse().unwrap()
        )));
    }

    #[test]
    fn ipv6_ipv4_mapped_falls_through() {
        // ::ffff:10.0.0.1 should be blocked because 10.0.0.1 is private.
        let mapped: Ipv6Addr = "::ffff:10.0.0.1".parse().unwrap();
        assert!(is_private_or_local_ip(IpAddr::V6(mapped)));
    }

    #[test]
    fn ipv6_public_passes() {
        // Cloudflare 1.1.1.1 v6 equivalent.
        assert!(!is_private_or_local_ip(IpAddr::V6(
            "2606:4700:4700::1111".parse().unwrap()
        )));
    }

    #[tokio::test]
    async fn the_connection_itself_refuses_a_private_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let http = reqwest::Client::builder()
            .dns_resolver(std::sync::Arc::new(PublicResolver))
            .build()
            .unwrap();
        let err = http
            .get(format!("http://localhost:{port}/"))
            .send()
            .await
            .unwrap_err();
        assert!(
            format!("{err:?}").contains("address is not public"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn validate_rejects_non_https() {
        let err = validate_https_url("http://example.com/foo")
            .await
            .unwrap_err();
        assert!(err.to_string().to_lowercase().contains("https"));
    }

    #[tokio::test]
    async fn validate_rejects_loopback_literal() {
        let err = validate_https_url("https://127.0.0.1/x").await.unwrap_err();
        assert!(err.to_string().contains("127.0.0.1"));
    }

    #[tokio::test]
    async fn validate_rejects_cloud_metadata() {
        let err = validate_https_url("https://169.254.169.254/latest/meta-data/")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("169.254.169.254"));
    }

    #[tokio::test]
    async fn validate_rejects_rfc1918_literal() {
        let err = validate_https_url("https://10.0.0.1/x").await.unwrap_err();
        assert!(err.to_string().contains("10.0.0.1"));
    }
}
