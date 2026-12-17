//! Core domain types representing discovered public FQDNs, fallback Public IPs, and TLS results.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Whether the discovered exposure resolved to an FQDN or fell back to a raw Public IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    Fqdn,
    PublicIpFallback,
}

impl EndpointKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fqdn => "fqdn",
            Self::PublicIpFallback => "No FQDN (IP Only)",
        }
    }
}

/// High-level category of internet-facing exposure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExposureCategory {
    /// Azure Front Door (Standard/Premium or Classic) public FQDN.
    FrontDoor,
    /// Public Application Gateway FQDN/IP not fronted by Azure Front Door.
    PublicApplicationGateway,
    /// PaaS service exposing a direct public hostname/IP (Web App, Function App, Storage, etc.).
    PaasPublicEndpoint,
    /// Directly assigned public IP (VM NIC, Load Balancer, Firewall, Bastion, etc.).
    DirectPublicIp,
}

impl ExposureCategory {
    /// Human-readable label for reports (Excel, CSV, Table).
    pub fn label(self) -> &'static str {
        match self {
            Self::FrontDoor => "Azure Front Door",
            Self::PublicApplicationGateway => "Public App Gateway",
            Self::PaasPublicEndpoint => "Other PaaS Public Endpoint",
            Self::DirectPublicIp => "Direct Public IP",
        }
    }
}

/// Result of probing port 443 with TLS and inspecting the returned X.509 certificate chain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsProbeResult {
    /// Human-readable TLS & certificate verification summary (e.g. `Valid`, `Cert Expired`,
    /// `Cert Hostname Mismatch`, `Cert Untrusted Issuer`, `DNS Not Found`, `Timed Out`,
    /// `Connection Refused`, `TLS Handshake Failed`).
    pub status: String,
    pub tls_version: Option<String>,
    /// Additional technical detail when `status` is not `Valid`.
    pub details: Option<String>,
    pub cert_subject: Option<String>,
    /// Emitting entity (issuer DN) of the leaf certificate.
    pub cert_issuer: Option<String>,
    /// Leaf certificate expiration timestamp (UTC ISO-8601).
    pub cert_not_after: Option<String>,
    /// Signed days remaining until leaf certificate expiration (negative if expired).
    pub cert_days_to_expiry: Option<i64>,
    pub cert_chain_length: Option<usize>,
    /// Emitting entities (issuers) for every certificate in the returned chain, joined by ` | `.
    pub cert_chain_issuers: Option<String>,
    /// Expiration timestamps for every certificate in the returned chain, joined by ` | `.
    pub cert_chain_expirations: Option<String>,
    /// Earliest expiration timestamp across the entire returned certificate chain.
    pub cert_chain_min_not_after: Option<String>,
    /// Internal list of DNS-resolved IP addresses observed during probing (used to correlate
    /// custom domains routed through third-party NVA firewall Public IPs).
    #[serde(skip)]
    pub resolved_ips: Vec<String>,
    /// Internal list of DNS hostnames extracted from the leaf certificate's SAN / Subject CN
    /// (used to promote `No FQDN (IP Only)` endpoints to real FQDNs).
    #[serde(skip)]
    pub cert_dns_names: Vec<String>,
}

/// A single internet-facing FQDN (or fallback Public IP) discovered in the Azure tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExposureRecord {
    /// Primary exposure target: FQDN whenever resolvable, otherwise Public IP as fallback.
    pub endpoint: String,
    pub endpoint_kind: EndpointKind,
    pub fqdn: Option<String>,
    /// Where the FQDN came from (e.g. `front_door_custom_domain`, `appgw_listener`, `azure_dns_a`, `pip_dns_settings`).
    pub fqdn_source: Option<String>,
    pub public_ip: Option<String>,
    /// Exposed port(s) on the endpoint (e.g. `443`, `6380`, `5432`, `Tcp:4000-4100`).
    pub port: Option<String>,
    pub category: ExposureCategory,
    pub tenant_id: Option<String>,
    pub subscription_id: String,
    pub subscription_name: Option<String>,
    pub resource_group: String,
    pub resource_type: String,
    /// Human-readable resource kind (e.g. `Microsoft.Web/sites (functionapp)` or `Microsoft.Cdn/profiles (Premium_AzureFrontDoor)`).
    pub resource_kind: String,
    pub resource_name: String,
    pub resource_id: String,
    pub location: Option<String>,
    /// Optional details such as listener name, Front Door endpoint, or attached VM/LB ports.
    pub details: Option<String>,
    /// Result of probing port 443 over TLS (populated unless `--skip-tls` is set).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsProbeResult>,
    /// Internal flag indicating this Public IP forwards to a third-party NVA firewall appliance
    /// (VM or Load Balancer backend pool). Filtered out post-probe if port 443 does not reply.
    #[serde(skip)]
    pub backed_by_nva_firewall: bool,
}

/// A single Azure Front Door FQDN → Route/RuleSet → Origin mapping row (Standard/Premium or
/// non-migrated Classic), including unrouted/orphan FQDNs and origin DNS resolution results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontDoorRouteRecord {
    pub subscription_id: String,
    pub subscription_name: Option<String>,
    pub resource_group: String,
    pub front_door_name: String,
    /// Front Door SKU/tier (`Premium_AzureFrontDoor`, `Standard_AzureFrontDoor`, or `Classic`).
    pub sku: String,
    /// Endpoint name (`afdEndpoint` on Standard/Premium, `frontendEndpoint` on Classic, or `None` when unassigned).
    pub endpoint_name: Option<String>,
    /// Public frontend FQDN (`*.azurefd.net`, custom domain, or Azure DNS CNAME alias).
    pub fqdn: String,
    /// `Custom Domain`, `Default (*.azurefd.net)`, or `DNS CNAME Alias`.
    pub fqdn_type: String,
    /// Pure route `patternsToMatch` (as shown in Azure Portal `Patterns to match`, or `-` if unrouted).
    pub patterns: String,
    /// Accepted protocols on the route (`HTTPS`, `HTTP`, `HTTP, HTTPS`, `HTTP, HTTPS (HTTPS Redirect)`, or `-`).
    pub accepted_protocols: String,
    /// Exact Front Door Route / Routing Rule name selected when FQDN + Patterns + Accepted Protocols match (`-` if unrouted).
    pub route: String,
    /// How the origin group is selected on this route (`Default (Route)`, `Changed by RuleSet '<rs>' (rule: <name>)` /
    /// `(rules: <n1>, <n2>)`, `Redirected by RuleSet '<rs>' (rule: <name>)`, `Redirect Only (Route)`, `Default Domain Unlinked`, `No Route`).
    pub origin_routing: String,
    /// Match conditions (and optional URL rewrite) when `origin_routing` comes from a RuleSet override.
    pub rule_condition: Option<String>,
    /// Origin group name (Standard/Premium) or backend pool name (Classic).
    pub origin_group: Option<String>,
    /// Configured `originPath` (Standard/Premium) or `customForwardingPath` (Classic), if set.
    pub origin_path: Option<String>,
    /// Origin hostname when configured as an FQDN (`None` when IP literal or no origin).
    pub origin_fqdn: Option<String>,
    /// Configured `originHostHeader` / `backendHostHeader`, if present.
    pub origin_host_header: Option<String>,
    /// DNS-resolved IP address(es) (comma-separated) or literal IP address.
    pub origin_ip: Option<String>,
    /// `Resolved`, `Direct IP`, `Unresolved (...)`, `No Origin (...)`, or `Skipped` (+ Private Link note if configured).
    pub origin_resolution_status: String,
    /// UTC ISO-8601 timestamp when origin DNS resolution completed.
    pub resolved_at_utc: Option<String>,
    /// Effective state across endpoint, route, and origin (`Active` or `Disabled (<layer>)`).
    pub state: String,
    /// Raw configured origin target (`hostName` / `address`) prior to DNS lookup.
    #[serde(skip)]
    pub raw_origin_target: Option<String>,
    /// Optional Private Link metadata (`Private Link (...)`) appended to `origin_resolution_status`.
    #[serde(skip)]
    pub private_link_note: Option<String>,
}

/// Formats `resource_type` with an optional Azure `kind` or SKU qualifier.
pub fn format_resource_kind(resource_type: &str, qualifier: Option<&str>) -> String {
    match qualifier.map(str::trim).filter(|q| !q.is_empty()) {
        Some(q) => format!("{resource_type} ({q})"),
        None => resource_type.to_owned(),
    }
}

/// Formats a protocol + port/range consistently as uppercase `PROTO:PORT` (e.g. `TCP:443`, `UDP:500`, `ANY:*`).
pub fn format_proto_port(protocol: &str, port: &str) -> String {
    let proto = match protocol.trim().to_ascii_uppercase().as_str() {
        "" | "*" | "ALL" | "ANY" => "ANY",
        "TCP" => "TCP",
        "UDP" => "UDP",
        "ICMP" => "ICMP",
        other => return format!("{other}:{}", port.trim()),
    };
    let p = match port.trim() {
        "" | "0" | "all" | "ALL" => "*",
        other => other,
    };
    format!("{proto}:{p}")
}

/// Normalizes an FQDN for comparison and deduplication (lowercase, trimmed, no trailing dot).
pub fn normalize_fqdn(raw: &str) -> Option<String> {
    let normalized = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// Normalizes an ARM resource ID for case-insensitive map lookups.
pub fn normalize_resource_id(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

/// Returns `true` if `host` parses as an IP address in a non-public / private range
/// (RFC 1918, loopback, link-local, CGNAT `100.64.0.0/10`, unspecified, IPv6 ULA).
pub fn is_non_public_ip(host: &str) -> bool {
    let Ok(ip) = host.trim().parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_private_and_non_routable_ips() {
        assert!(is_non_public_ip("10.0.0.1"));
        assert!(is_non_public_ip("172.16.0.5"));
        assert!(is_non_public_ip("192.168.1.1"));
        assert!(is_non_public_ip("100.64.1.2"));
        assert!(is_non_public_ip("127.0.0.1"));
        assert!(is_non_public_ip("fd00::1"));

        assert!(!is_non_public_ip("198.51.100.10"));
        assert!(!is_non_public_ip("app.contoso.com"));
    }
}
