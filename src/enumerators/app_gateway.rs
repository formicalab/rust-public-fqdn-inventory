//! Public Application Gateway enumerator (excluding gateways behind Front Door or blocked by NSG).
//!
//! Resolves FQDNs in strict priority order:
//! 1. Public `httpListeners` `hostName`/`hostNames` (+ Azure DNS `CNAME` aliases)
//! 2. Azure Public DNS `A`/`AAAA`/Alias records pointing to the gateway's Public IP
//! 3. Azure Traffic Manager endpoints targeting the gateway's Public IP
//! 4. Public IP `dnsSettings.fqdn` / `reverseFqdn`
//! 5. Raw Public IP fallback **only** if zero FQDNs exist and listeners were not all Front-Door-backed.
//!
//! All Public IP IDs owned by Application Gateways (including excluded ones) are returned in
//! `claimed_pip_ids` so [`crate::enumerators::public_ip`] never duplicates or leaks them.
//!
//! # Why only some gateways are reported
//!
//! A gateway is a *direct* internet exposure only if all of the following hold, otherwise it is
//! skipped (but its Public IPs are still claimed so no bare-IP record is emitted for them):
//! - it has a **public frontend** (a `frontendIPConfiguration` with a Public IP) *and* at least
//!   one listener bound to that frontend. v2 gateways need a Public IP for management even when
//!   every listener is private, so a public frontend alone proves nothing;
//! - its subnet NSG (if any) does not restrict inbound traffic to non-Internet sources;
//! - it is not already covered by Front Door, either at gateway level (a Front Door origin
//!   targets it) or per listener host (the host is a Front Door frontend/origin). Those
//!   exposures are reported by the Front Door enumerator instead.
//!
//! Only the fields needed here are fetched (`APP_GATEWAY_KQL`); the full definition used for
//! Front Door chain correlation is read on demand by [`crate::enumerators::appgw_chain`].

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

use serde::Deserialize;
use serde_json::Value;

use crate::azure::resource_graph;
use crate::enumerators::EnumerationContext;
use crate::enumerators::dns::DnsIndex;
use crate::enumerators::firewall::NsgIndex;
use crate::enumerators::front_door::FrontDoorOriginIndex;
use crate::enumerators::paas::TrafficManagerIndex;
use crate::enumerators::public_ip::{PublicIpData, PublicIpInfo};
use crate::error::Result;
use crate::model::{
    EndpointKind, ExposureCategory, ExposureRecord, format_resource_kind, normalize_fqdn,
    normalize_resource_id,
};

/// Resource Graph query returning every Application Gateway with just the sub-objects the
/// exposure logic and the Front Door frontend index need (the `pack` keeps ARG payloads small
/// compared with `properties` as a whole, which includes rules, pools and probes).
const APP_GATEWAY_KQL: &str = r#"
resources
| where type =~ 'microsoft.network/applicationgateways'
| project
    id,
    name,
    type,
    subscriptionId,
    tenantId,
    resourceGroup,
    location,
    properties = pack(
        'operationalState', properties.operationalState,
        'sku', properties.sku,
        'gatewayIPConfigurations', properties.gatewayIPConfigurations,
        'frontendIPConfigurations', properties.frontendIPConfigurations,
        'frontendPorts', properties.frontendPorts,
        'httpListeners', properties.httpListeners
    )
"#;

/// One row of [`APP_GATEWAY_KQL`] deserialized for exposure analysis.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AppGatewayRow {
    id: String,
    name: String,
    #[serde(rename = "type")]
    resource_type: String,
    subscription_id: String,
    tenant_id: Option<String>,
    resource_group: String,
    location: Option<String>,
    /// Raw ARM sub-objects selected by the query (`frontendIPConfigurations`, `httpListeners`, ...).
    #[serde(default)]
    properties: Value,
}

/// Result of [`process_app_gateways`].
#[derive(Debug)]
pub struct AppGatewayDiscovery {
    /// Exposure records for public gateways that are neither behind Front Door nor NSG-blocked.
    pub records: Vec<ExposureRecord>,
    /// Public IP resource IDs (lowercased) owned by any Application Gateway (public OR behind Front Door),
    /// so the Direct Public IP enumerator does not duplicate or leak them.
    pub claimed_pip_ids: HashSet<String>,
}

/// Public frontends of one gateway in ARM order: (lowercased frontend configuration ID, Public IP).
/// A gateway has very few frontends, so a vector beats a map and keeps iteration deterministic.
type PublicFrontends<'a> = Vec<(String, &'a PublicIpInfo)>;

/// A FQDN discovered for a gateway together with where it came from.
struct ResolvedAppGwFqdn {
    /// Discovery source reported in the `fqdn_source` column (e.g. `appgw_listener`).
    source: &'static str,
    /// Human-readable provenance (`listener=...`, `pip=...`) for the `details` column.
    detail: String,
    /// Public IP address the FQDN maps to.
    public_ip: String,
    /// Listener ports serving this FQDN; empty means "use all public listener ports".
    ports: BTreeSet<u64>,
}

/// Registers `fqdn` (first source wins) as discovered through the Public IP `pip`, inheriting all
/// public listener `ports`. `detail` is only evaluated when the FQDN is new.
fn add_pip_fqdn(
    resolved: &mut HashMap<String, ResolvedAppGwFqdn>,
    fqdn: String,
    source: &'static str,
    pip: &PublicIpInfo,
    ports: &BTreeSet<u64>,
    detail: impl FnOnce() -> String,
) {
    resolved.entry(fqdn).or_insert_with(|| ResolvedAppGwFqdn {
        source,
        detail: detail(),
        public_ip: pip.ip_address.clone(),
        ports: ports.clone(),
    });
}

/// Fetches Application Gateway rows via Resource Graph.
pub async fn fetch_app_gateways(ctx: &EnumerationContext) -> Result<Vec<Value>> {
    resource_graph::query_all(
        &ctx.client,
        &ctx.subscription_ids,
        "app_gateways",
        APP_GATEWAY_KQL,
    )
    .await
}

/// Collects the normalized NSG IDs attached to subnets of Application Gateways with public frontends.
///
/// Used before [`process_app_gateways`] so only the NSGs that can matter are downloaded.
pub fn collect_needed_nsg_ids(
    rows: &[Value],
    subnet_to_nsg: &HashMap<String, String>,
    out: &mut HashSet<String>,
) {
    for val in rows {
        let Some(props) = val.get("properties") else {
            continue;
        };
        let has_public_fe = props
            .get("frontendIPConfigurations")
            .and_then(Value::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|fe| {
                    fe.pointer("/properties/publicIPAddress/id")
                        .and_then(Value::as_str)
                        .is_some_and(|s| !s.is_empty())
                })
            });
        if !has_public_fe {
            continue;
        }
        if let Some(gw_ips) = props
            .get("gatewayIPConfigurations")
            .and_then(Value::as_array)
        {
            for gip in gw_ips {
                if let Some(subnet_id) =
                    gip.pointer("/properties/subnet/id").and_then(Value::as_str)
                    && let Some(nsg_id) = subnet_to_nsg.get(&normalize_resource_id(subnet_id))
                {
                    out.insert(nsg_id.clone());
                }
            }
        }
    }
}

/// Correlates Application Gateways with Public IPs, Subnet NSGs, Azure DNS, Traffic Manager,
/// and Front Door origins to emit only public Application Gateways that are NOT behind Front Door
/// and NOT blocked from real internet access by a subnet NSG.
///
/// FQDNs are collected per gateway in priority order (first source wins per FQDN):
/// listener host names (+ Azure DNS CNAME aliases to them), then DNS/Traffic Manager records for
/// the gateway's Public IP(s), then the Public IP `dnsSettings`. Only when nothing was found is
/// the raw Public IP emitted as a fallback record.
pub fn process_app_gateways(
    ctx: &EnumerationContext,
    rows: Vec<Value>,
    pip_data: &PublicIpData,
    dns: &DnsIndex,
    tm_index: &TrafficManagerIndex,
    front_door_origins: &FrontDoorOriginIndex,
    nsg_index: &NsgIndex,
) -> AppGatewayDiscovery {
    let started = Instant::now();
    let verbose = ctx.client.is_verbose();
    let mut records = Vec::new();
    let mut claimed_pip_ids = HashSet::new();
    let mut skipped_private = 0usize;
    let mut skipped_behind_fd = 0usize;
    let mut skipped_nsg_blocked = 0usize;

    for val in rows {
        let Ok(row) = serde_json::from_value::<AppGatewayRow>(val) else {
            continue;
        };

        // Map public frontendIPConfiguration IDs -> PublicIpInfo. Every referenced Public IP is
        // claimed even if the gateway ends up excluded below.
        let mut public_frontends: PublicFrontends<'_> = Vec::new();
        if let Some(frontends) = row
            .properties
            .get("frontendIPConfigurations")
            .and_then(Value::as_array)
        {
            for fe in frontends {
                let fe_id = fe
                    .get("id")
                    .and_then(Value::as_str)
                    .map(normalize_resource_id);
                let pip_id = fe
                    .pointer("/properties/publicIPAddress/id")
                    .and_then(Value::as_str)
                    .map(normalize_resource_id);

                if let Some(pid) = pip_id {
                    if let (Some(fid), Some(pip_info)) = (fe_id, pip_data.by_id.get(&pid)) {
                        match public_frontends.iter_mut().find(|(id, _)| *id == fid) {
                            Some(existing) => existing.1 = pip_info,
                            None => public_frontends.push((fid, pip_info)),
                        }
                    }
                    claimed_pip_ids.insert(pid);
                }
            }
        }

        if public_frontends.is_empty() {
            skipped_private += 1;
            continue;
        }

        // Keep Stopped gateways as potential exposures (if not blocked by NSG/Front Door),
        // but annotate their operational state in `details`.
        let op_state_note = row
            .properties
            .get("operationalState")
            .and_then(Value::as_str)
            .filter(|s| s.eq_ignore_ascii_case("Stopped") || s.eq_ignore_ascii_case("Stopping"))
            .map(|s| format!("state={s}"));

        // Check subnet NSG: if an NSG is attached to the App Gateway subnet and restricts inbound
        // traffic to specific IPs / AzureFrontDoor.Backend / VNet (no Internet/* allow rule), skip.
        if is_gateway_blocked_by_subnet_nsg(&row.properties, nsg_index) {
            skipped_nsg_blocked += 1;
            if verbose {
                eprintln!(
                    "[app_gateway] Excluding '{}' ({}) — subnet NSG precludes direct internet access",
                    row.name, row.resource_group
                );
            }
            continue;
        }

        // Check gateway-level Front Door fronting (Private Link, Public IP, PIP FQDN, or DNS A/Alias FQDN).
        if is_gateway_behind_front_door(&row.id, &public_frontends, dns, front_door_origins) {
            skipped_behind_fd += 1;
            if verbose {
                eprintln!(
                    "[app_gateway] Excluding '{}' ({}) — fronted by Azure Front Door",
                    row.name, row.resource_group
                );
            }
            continue;
        }

        // Map frontendPort ID -> port number (e.g. 443, 80, 8443).
        let mut frontend_ports: HashMap<String, u64> = HashMap::new();
        if let Some(ports) = row
            .properties
            .get("frontendPorts")
            .and_then(Value::as_array)
        {
            for fp in ports {
                if let (Some(fp_id), Some(port)) = (
                    fp.get("id").and_then(Value::as_str),
                    fp.pointer("/properties/port").and_then(Value::as_u64),
                ) {
                    frontend_ports.insert(normalize_resource_id(fp_id), port);
                }
            }
        }

        // Extract listener hostnames bound to public frontend IP configurations.
        let mut resolved_fqdns: HashMap<String, ResolvedAppGwFqdn> = HashMap::new();
        let mut all_public_listener_ports: BTreeSet<u64> = BTreeSet::new();
        let mut public_listener_count = 0usize;
        let mut excluded_listener_hosts = 0usize;
        let mut kept_listener_hosts = 0usize;

        if let Some(listeners) = row
            .properties
            .get("httpListeners")
            .and_then(Value::as_array)
        {
            for listener in listeners {
                let props = listener.get("properties").unwrap_or(listener);
                let fe_id = props
                    .get("frontendIPConfiguration")
                    .and_then(|f| f.get("id"))
                    .and_then(Value::as_str)
                    .map(normalize_resource_id);

                let Some(fe_id) = fe_id else {
                    continue;
                };
                let Some((_, pip_info)) = public_frontends.iter().find(|(id, _)| *id == fe_id)
                else {
                    // Listener is bound to a private frontend IP configuration.
                    continue;
                };

                public_listener_count += 1;

                let listener_port = props
                    .pointer("/frontendPort/id")
                    .and_then(Value::as_str)
                    .and_then(|id| frontend_ports.get(&normalize_resource_id(id)).copied());
                if let Some(p) = listener_port {
                    all_public_listener_ports.insert(p);
                }

                let listener_name = listener
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("listener");

                // Single-site listeners use `hostName`, multi-site ones `hostNames`; a listener
                // with neither is a "basic" listener that accepts any host (covered by DNS/PIP
                // enrichment below).
                let mut listener_hosts = Vec::new();
                if let Some(single) = props.get("hostName").and_then(Value::as_str)
                    && let Some(norm) = normalize_fqdn(single)
                {
                    listener_hosts.push(norm);
                }
                if let Some(multi) = props.get("hostNames").and_then(Value::as_array) {
                    listener_hosts.extend(
                        multi
                            .iter()
                            .filter_map(Value::as_str)
                            .filter_map(normalize_fqdn),
                    );
                }

                for host in listener_hosts {
                    // Hosts Front Door already exposes are reported by the Front Door enumerator.
                    if front_door_origins.targets_host(&host)
                        || front_door_origins.exposes_fqdn(&host)
                    {
                        excluded_listener_hosts += 1;
                        if verbose {
                            eprintln!(
                                "[app_gateway] Excluding listener host '{host}' on '{}' — fronted by Azure Front Door",
                                row.name
                            );
                        }
                        continue;
                    }

                    kept_listener_hosts += 1;
                    let entry =
                        resolved_fqdns
                            .entry(host.clone())
                            .or_insert_with(|| ResolvedAppGwFqdn {
                                source: "appgw_listener",
                                detail: format!("listener={listener_name}"),
                                public_ip: pip_info.ip_address.clone(),
                                ports: BTreeSet::new(),
                            });
                    if let Some(p) = listener_port {
                        entry.ports.insert(p);
                    }

                    // Azure DNS CNAMEs pointing at the listener host are public names of the
                    // same endpoint.
                    for alias in dns.cname_aliases_for(&host) {
                        if !front_door_origins.exposes_fqdn(&alias) {
                            let alias_entry =
                                resolved_fqdns
                                    .entry(alias)
                                    .or_insert_with(|| ResolvedAppGwFqdn {
                                        source: "azure_dns_cname",
                                        detail: format!(
                                            "listener={listener_name}, cname_to={host}"
                                        ),
                                        public_ip: pip_info.ip_address.clone(),
                                        ports: BTreeSet::new(),
                                    });
                            if let Some(p) = listener_port {
                                alias_entry.ports.insert(p);
                            }
                        }
                    }
                }
            }
        }

        // Application Gateway v2 requires a Public IP for Azure management even when every
        // HTTP listener is bound strictly to a private frontend IP. If zero listeners bind to
        // a public frontend, the gateway is effectively private-only (skip it, keep PIP claimed).
        if public_listener_count == 0 {
            skipped_private += 1;
            continue;
        }

        // If every public listener hostname on this gateway is already fronted by Front Door,
        // treat the gateway itself as behind Front Door and do NOT fall back to emitting its raw Public IP.
        if excluded_listener_hosts > 0 && kept_listener_hosts == 0 {
            skipped_behind_fd += 1;
            if verbose {
                eprintln!(
                    "[app_gateway] Excluding '{}' ({}) — all {excluded_listener_hosts} public listener host(s) are fronted by Azure Front Door",
                    row.name, row.resource_group
                );
            }
            continue;
        }

        // Enrich from Azure Public DNS (A/AAAA/Alias), Traffic Manager, and Public IP dnsSettings
        // — especially important for basic (no-hostname) listeners or wildcard listeners!
        // `or_insert` semantics: names already found through a listener keep that (more
        // specific) provenance.
        for (_, pip_info) in &public_frontends {
            let pip_info = *pip_info;
            let pip_detail = || format!("pip={}", pip_info.name);
            for (fqdn, src) in dns.fqdns_for_ip(&pip_info.ip_address) {
                if !front_door_origins.targets_host(&fqdn)
                    && !front_door_origins.exposes_fqdn(&fqdn)
                {
                    add_pip_fqdn(
                        &mut resolved_fqdns,
                        fqdn,
                        src,
                        pip_info,
                        &all_public_listener_ports,
                        pip_detail,
                    );
                }
            }
            for (fqdn, src) in dns.fqdns_for_resource_id(&pip_info.id) {
                if !front_door_origins.targets_host(&fqdn)
                    && !front_door_origins.exposes_fqdn(&fqdn)
                {
                    add_pip_fqdn(
                        &mut resolved_fqdns,
                        fqdn,
                        src,
                        pip_info,
                        &all_public_listener_ports,
                        pip_detail,
                    );
                }
            }
            for tm_fqdn in tm_index
                .fqdns_for_resource_id(&pip_info.id)
                .into_iter()
                .chain(tm_index.fqdns_for_host(&pip_info.ip_address))
            {
                if !front_door_origins.exposes_fqdn(&tm_fqdn) {
                    add_pip_fqdn(
                        &mut resolved_fqdns,
                        tm_fqdn,
                        "traffic_manager_endpoint",
                        pip_info,
                        &all_public_listener_ports,
                        pip_detail,
                    );
                }
            }

            // If explicit listener or Azure DNS FQDNs were found, we already have real custom FQDNs;
            // still check PIP dnsSettings.fqdn / reverseFqdn if no FQDN has been resolved yet (or CNAMEs to it).
            if let Some(pip_fqdn) = pip_info.normalized_dns_fqdn() {
                for alias in dns.cname_aliases_for(&pip_fqdn) {
                    if !front_door_origins.exposes_fqdn(&alias) {
                        add_pip_fqdn(
                            &mut resolved_fqdns,
                            alias,
                            "azure_dns_cname",
                            pip_info,
                            &all_public_listener_ports,
                            || format!("pip={}, cname_to={pip_fqdn}", pip_info.name),
                        );
                    }
                }
                if resolved_fqdns.is_empty() {
                    add_pip_fqdn(
                        &mut resolved_fqdns,
                        pip_fqdn,
                        "pip_dns_settings",
                        pip_info,
                        &all_public_listener_ports,
                        pip_detail,
                    );
                }
            }
            if resolved_fqdns.is_empty()
                && let Some(rev_fqdn) = pip_info.normalized_reverse_fqdn()
            {
                add_pip_fqdn(
                    &mut resolved_fqdns,
                    rev_fqdn,
                    "pip_reverse_fqdn",
                    pip_info,
                    &all_public_listener_ports,
                    pip_detail,
                );
            }
        }

        let sub_name = ctx.subscription_name(&row.subscription_id);
        let sku_qualifier = row
            .properties
            .pointer("/sku/name")
            .or_else(|| row.properties.pointer("/sku/tier"))
            .and_then(Value::as_str);
        let resource_kind = format_resource_kind(&row.resource_type, sku_qualifier);
        let default_ports_str = format_u64_ports(&all_public_listener_ports);

        // All records of a gateway share the same resource identity; only the endpoint columns vary.
        let new_record = |endpoint: String,
                          endpoint_kind: EndpointKind,
                          fqdn: Option<String>,
                          fqdn_source: Option<String>,
                          public_ip: String,
                          port: Option<String>,
                          details: Option<String>| ExposureRecord {
            endpoint,
            endpoint_kind,
            fqdn,
            fqdn_source,
            public_ip: Some(public_ip),
            port,
            category: ExposureCategory::PublicApplicationGateway,
            tenant_id: row.tenant_id.clone(),
            subscription_id: row.subscription_id.clone(),
            subscription_name: sub_name.clone(),
            resource_group: row.resource_group.clone(),
            resource_type: row.resource_type.clone(),
            resource_kind: resource_kind.clone(),
            resource_name: row.name.clone(),
            resource_id: row.id.clone(),
            location: row.location.clone(),
            details,
            tls: None,
            backed_by_nva_firewall: false,
        };

        if !resolved_fqdns.is_empty() {
            for (fqdn, info) in resolved_fqdns {
                let combined_detail = match op_state_note.as_deref() {
                    Some(st) => format!("{}, {st}", info.detail),
                    None => info.detail,
                };
                let port_str = format_u64_ports(&info.ports).or_else(|| default_ports_str.clone());
                records.push(new_record(
                    fqdn.clone(),
                    EndpointKind::Fqdn,
                    Some(fqdn),
                    Some(info.source.to_owned()),
                    info.public_ip,
                    port_str,
                    Some(combined_detail),
                ));
            }
        } else {
            // Fallback to Public IP(s) ONLY when zero FQDNs could be resolved from any source.
            let mut emitted_ips = HashSet::new();
            for (_, pip_info) in &public_frontends {
                if emitted_ips.insert(pip_info.ip_address.as_str()) {
                    let detail = match op_state_note.as_deref() {
                        Some(st) => format!("pip={}, no_fqdn_found, {st}", pip_info.name),
                        None => format!("pip={}, no_fqdn_found", pip_info.name),
                    };
                    records.push(new_record(
                        pip_info.ip_address.clone(),
                        EndpointKind::PublicIpFallback,
                        None,
                        None,
                        pip_info.ip_address.clone(),
                        default_ports_str.clone(),
                        Some(detail),
                    ));
                }
            }
        }
    }

    if verbose {
        eprintln!(
            "[app_gateway] {} record(s) (excluded: {skipped_private} private-only/no-public-listener, {skipped_behind_fd} behind Front Door, {skipped_nsg_blocked} blocked by subnet NSG) in {:.2}s",
            records.len(),
            started.elapsed().as_secs_f64()
        );
    }

    AppGatewayDiscovery {
        records,
        claimed_pip_ids,
    }
}

/// Formats ports as `TCP:443, TCP:80` (ascending); `None` when there are none.
fn format_u64_ports(ports: &BTreeSet<u64>) -> Option<String> {
    if ports.is_empty() {
        None
    } else {
        Some(
            ports
                .iter()
                .map(|p| format!("TCP:{p}"))
                .collect::<Vec<_>>()
                .join(", "),
        )
    }
}

/// `true` when the subnet NSG of any gateway IP configuration does not allow Internet traffic,
/// i.e. the gateway cannot be reached directly from the Internet (typically it only accepts
/// Front Door / VNet / specific source ranges).
fn is_gateway_blocked_by_subnet_nsg(props: &Value, nsg_index: &NsgIndex) -> bool {
    let Some(gw_ips) = props
        .get("gatewayIPConfigurations")
        .and_then(Value::as_array)
    else {
        return false;
    };
    for gip in gw_ips {
        if let Some(subnet_id) = gip.pointer("/properties/subnet/id").and_then(Value::as_str)
            && let Some(nsg_id) = nsg_index.nsg_id_for_subnet(subnet_id)
            && !nsg_index.nsg_allows_internet(nsg_id, true, None)
        {
            return true;
        }
    }
    false
}

/// `true` when Front Door targets the gateway directly (by resource ID for Private Link) or via
/// any of its public frontends: the Public IP address, the Public IP `dnsSettings` FQDN /
/// reverse FQDN, or a name Azure DNS maps to the Public IP.
fn is_gateway_behind_front_door(
    gateway_id: &str,
    public_frontends: &PublicFrontends<'_>,
    dns: &DnsIndex,
    front_door_origins: &FrontDoorOriginIndex,
) -> bool {
    if front_door_origins.targets_resource_id(gateway_id) {
        return true;
    }

    for (_, pip) in public_frontends {
        if front_door_origins.targets_host(&pip.ip_address) {
            return true;
        }
        if let Some(fqdn) = pip.normalized_dns_fqdn()
            && front_door_origins.targets_host(&fqdn)
        {
            return true;
        }
        if let Some(rev) = pip.normalized_reverse_fqdn()
            && front_door_origins.targets_host(&rev)
        {
            return true;
        }
        for (dns_fqdn, _) in dns
            .fqdns_for_ip(&pip.ip_address)
            .into_iter()
            .chain(dns.fqdns_for_resource_id(&pip.id))
        {
            if front_door_origins.targets_host(&dns_fqdn) {
                return true;
            }
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::auth::TokenProvider;
    use crate::azure::ArmClient;

    fn test_ctx() -> EnumerationContext {
        let cred = azure_identity::DeveloperToolsCredential::new(None).unwrap();
        let tp = Arc::new(TokenProvider::from_credential(cred, crate::auth::ARM_SCOPE));
        let client = Arc::new(ArmClient::new(tp, 4, false).unwrap());
        EnumerationContext::new(client, vec![])
    }

    fn sample_pip(id: &str, ip: &str, dns_fqdn: &str) -> PublicIpInfo {
        PublicIpInfo {
            id: id.to_owned(),
            name: "pip-agw".to_owned(),
            resource_type: "Microsoft.Network/publicIPAddresses".to_owned(),
            subscription_id: "sub1".to_owned(),
            tenant_id: None,
            resource_group: "rg1".to_owned(),
            location: Some("westeurope".to_owned()),
            sku_name: "Standard".to_owned(),
            ip_address: ip.to_owned(),
            dns_fqdn: dns_fqdn.to_owned(),
            reverse_fqdn: String::new(),
            ip_config_id: String::new(),
            nat_gateway_id: String::new(),
        }
    }

    #[test]
    fn excludes_app_gateway_behind_front_door_and_claims_its_pip() {
        let ctx = test_ctx();
        let pip_id = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/publicIPAddresses/pip-fd";
        let mut pip_data = PublicIpData::default();
        pip_data.by_id.insert(
            normalize_resource_id(pip_id),
            sample_pip(
                pip_id,
                "192.0.2.10",
                "agw-behind-fd.westeurope.cloudapp.azure.com",
            ),
        );

        let mut fd_origins = FrontDoorOriginIndex::default();
        fd_origins.insert_origin_host("agw-behind-fd.westeurope.cloudapp.azure.com");

        let agw = json!({
            "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/applicationGateways/agw1",
            "name": "agw1",
            "type": "Microsoft.Network/applicationGateways",
            "subscriptionId": "sub1",
            "resourceGroup": "rg1",
            "properties": {
                "frontendIPConfigurations": [{
                    "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/applicationGateways/agw1/frontendIPConfigurations/fe-pub",
                    "properties": { "publicIPAddress": { "id": pip_id } }
                }],
                "httpListeners": [{
                    "name": "https-public",
                    "properties": {
                        "frontendIPConfiguration": { "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/applicationGateways/agw1/frontendIPConfigurations/fe-pub" },
                        "hostName": "app.contoso.com"
                    }
                }]
            }
        });

        let res = process_app_gateways(
            &ctx,
            vec![agw],
            &pip_data,
            &DnsIndex::default(),
            &TrafficManagerIndex::default(),
            &fd_origins,
            &NsgIndex::default(),
        );

        assert!(res.records.is_empty());
        assert!(res.claimed_pip_ids.contains(&normalize_resource_id(pip_id)));
    }

    #[test]
    fn emits_listener_fqdns_and_falls_back_to_ip_only_when_no_fqdn_exists() {
        let ctx = test_ctx();
        let pip1_id = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/publicIPAddresses/pip1";
        let pip2_id = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/publicIPAddresses/pip2";
        let mut pip_data = PublicIpData::default();
        pip_data.by_id.insert(
            normalize_resource_id(pip1_id),
            sample_pip(pip1_id, "198.51.100.1", ""),
        );
        pip_data.by_id.insert(
            normalize_resource_id(pip2_id),
            sample_pip(pip2_id, "198.51.100.2", ""),
        );

        let agw_with_listeners = json!({
            "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/applicationGateways/agw-fqdn",
            "name": "agw-fqdn",
            "type": "Microsoft.Network/applicationGateways",
            "subscriptionId": "sub1",
            "resourceGroup": "rg1",
            "properties": {
                "frontendIPConfigurations": [{
                    "id": "/agw-fqdn/fe-pub",
                    "properties": { "publicIPAddress": { "id": pip1_id } }
                }],
                "httpListeners": [{
                    "name": "multi-site",
                    "properties": {
                        "frontendIPConfiguration": { "id": "/agw-fqdn/fe-pub" },
                        "hostNames": ["api.contoso.com", "portal.contoso.com"]
                    }
                }]
            }
        });

        let agw_basic_no_fqdn = json!({
            "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/applicationGateways/agw-basic",
            "name": "agw-basic",
            "type": "Microsoft.Network/applicationGateways",
            "subscriptionId": "sub1",
            "resourceGroup": "rg1",
            "properties": {
                "frontendIPConfigurations": [{
                    "id": "/agw-basic/fe-pub",
                    "properties": { "publicIPAddress": { "id": pip2_id } }
                }],
                "httpListeners": [{
                    "name": "basic",
                    "properties": {
                        "frontendIPConfiguration": { "id": "/agw-basic/fe-pub" }
                    }
                }]
            }
        });

        let res = process_app_gateways(
            &ctx,
            vec![agw_with_listeners, agw_basic_no_fqdn],
            &pip_data,
            &DnsIndex::default(),
            &TrafficManagerIndex::default(),
            &FrontDoorOriginIndex::default(),
            &NsgIndex::default(),
        );

        let fqdns: Vec<_> = res
            .records
            .iter()
            .filter(|r| r.endpoint_kind == EndpointKind::Fqdn)
            .map(|r| r.endpoint.as_str())
            .collect();
        let fallbacks: Vec<_> = res
            .records
            .iter()
            .filter(|r| r.endpoint_kind == EndpointKind::PublicIpFallback)
            .map(|r| r.endpoint.as_str())
            .collect();

        assert_eq!(fqdns.len(), 2);
        assert!(fqdns.contains(&"api.contoso.com"));
        assert!(fqdns.contains(&"portal.contoso.com"));
        assert_eq!(fallbacks, vec!["198.51.100.2"]);
    }

    #[test]
    fn does_not_fall_back_to_ip_when_all_public_listeners_are_fronted_by_front_door() {
        let ctx = test_ctx();
        let pip_id = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/publicIPAddresses/pip3";
        let mut pip_data = PublicIpData::default();
        pip_data.by_id.insert(
            normalize_resource_id(pip_id),
            sample_pip(pip_id, "203.0.113.3", ""),
        );

        let mut fd_origins = FrontDoorOriginIndex::default();
        fd_origins.insert_front_door_fqdn("www.contoso.com");

        let agw = json!({
            "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/applicationGateways/agw-all-fd",
            "name": "agw-all-fd",
            "type": "Microsoft.Network/applicationGateways",
            "subscriptionId": "sub1",
            "resourceGroup": "rg1",
            "properties": {
                "frontendIPConfigurations": [{
                    "id": "/agw-all-fd/fe-pub",
                    "properties": { "publicIPAddress": { "id": pip_id } }
                }],
                "httpListeners": [{
                    "name": "https-www",
                    "properties": {
                        "frontendIPConfiguration": { "id": "/agw-all-fd/fe-pub" },
                        "hostName": "www.contoso.com"
                    }
                }]
            }
        });

        let res = process_app_gateways(
            &ctx,
            vec![agw],
            &pip_data,
            &DnsIndex::default(),
            &TrafficManagerIndex::default(),
            &fd_origins,
            &NsgIndex::default(),
        );

        assert!(res.records.is_empty());
        assert!(res.claimed_pip_ids.contains(&normalize_resource_id(pip_id)));
    }

    #[test]
    fn skips_private_listener_only_but_keeps_stopped_public_app_gateways_annotated() {
        let ctx = test_ctx();
        let pip_priv = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/publicIPAddresses/pip-mgmt";
        let pip_stop = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/publicIPAddresses/pip-stop";
        let mut pip_data = PublicIpData::default();
        pip_data.by_id.insert(
            normalize_resource_id(pip_priv),
            sample_pip(pip_priv, "203.0.113.10", ""),
        );
        pip_data.by_id.insert(
            normalize_resource_id(pip_stop),
            sample_pip(pip_stop, "203.0.113.11", ""),
        );

        let agw_priv_listeners_only = json!({
            "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/applicationGateways/agw-priv",
            "name": "agw-priv",
            "type": "Microsoft.Network/applicationGateways",
            "subscriptionId": "sub1",
            "resourceGroup": "rg1",
            "properties": {
                "operationalState": "Running",
                "frontendIPConfigurations": [
                    { "id": "/agw-priv/fe-pub", "properties": { "publicIPAddress": { "id": pip_priv } } },
                    { "id": "/agw-priv/fe-priv", "properties": { "privateIPAddress": "10.0.0.4" } }
                ],
                "httpListeners": [{
                    "name": "internal-only",
                    "properties": {
                        "frontendIPConfiguration": { "id": "/agw-priv/fe-priv" },
                        "hostName": "internal.corp.local"
                    }
                }]
            }
        });

        let agw_stopped = json!({
            "id": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/applicationGateways/agw-stopped",
            "name": "agw-stopped",
            "type": "Microsoft.Network/applicationGateways",
            "subscriptionId": "sub1",
            "resourceGroup": "rg1",
            "properties": {
                "operationalState": "Stopped",
                "frontendIPConfigurations": [
                    { "id": "/agw-stopped/fe-pub", "properties": { "publicIPAddress": { "id": pip_stop } } }
                ],
                "httpListeners": [{
                    "name": "public-443",
                    "properties": {
                        "frontendIPConfiguration": { "id": "/agw-stopped/fe-pub" },
                        "hostName": "stopped.contoso.com"
                    }
                }]
            }
        });

        let res = process_app_gateways(
            &ctx,
            vec![agw_priv_listeners_only, agw_stopped],
            &pip_data,
            &DnsIndex::default(),
            &TrafficManagerIndex::default(),
            &FrontDoorOriginIndex::default(),
            &NsgIndex::default(),
        );

        assert_eq!(res.records.len(), 1);
        assert_eq!(res.records[0].endpoint, "stopped.contoso.com");
        assert!(
            res.records[0]
                .details
                .as_deref()
                .unwrap_or("")
                .contains("state=Stopped")
        );
        assert!(
            res.claimed_pip_ids
                .contains(&normalize_resource_id(pip_priv))
        );
        assert!(
            res.claimed_pip_ids
                .contains(&normalize_resource_id(pip_stop))
        );
    }
}
