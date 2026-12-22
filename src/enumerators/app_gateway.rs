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
use crate::enumerators::appgw_chain::{
    frontend_ports, listener_hosts, public_frontend_ids, ref_id,
};
use crate::enumerators::dns::DnsIndex;
use crate::enumerators::firewall::NsgIndex;
use crate::enumerators::front_door::FrontDoorOriginIndex;
use crate::enumerators::paas::TrafficManagerIndex;
use crate::enumerators::public_ip::{PublicIpData, PublicIpInfo};
use crate::enumerators::{EnumerationContext, json_items as array, properties_of as props};
use crate::error::Result;
use crate::model::{
    EndpointKind, ExposureCategory, ExposureRecord, format_resource_kind, normalize_resource_id,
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
    resourceGroup,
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
    /// Gateway ARM resource ID.
    id: String,
    /// Gateway name.
    name: String,
    /// ARM resource type, as reported by Resource Graph.
    #[serde(rename = "type")]
    resource_type: String,
    /// Owning subscription ID.
    subscription_id: String,
    /// Owning resource group.
    resource_group: String,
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
    ports: BTreeSet<u16>,
}

/// Registers `fqdn` (first source wins) as served on the Public IP `pip` with the initial
/// `ports`, and returns its entry. `detail` is only evaluated when the FQDN is new.
fn add_fqdn<'r>(
    resolved: &'r mut HashMap<String, ResolvedAppGwFqdn>,
    fqdn: String,
    source: &'static str,
    pip: &PublicIpInfo,
    ports: &BTreeSet<u16>,
    detail: impl FnOnce() -> String,
) -> &'r mut ResolvedAppGwFqdn {
    resolved.entry(fqdn).or_insert_with(|| ResolvedAppGwFqdn {
        source,
        detail: detail(),
        public_ip: pip.ip_address.clone(),
        ports: ports.clone(),
    })
}

/// Azure DNS names (with their source tag) that lead to `pip`: `A`/`AAAA` records for its
/// address, then Alias records for the resource, each followed by their CNAME aliases.
fn dns_names_for_pip(
    dns: &DnsIndex,
    pip: &PublicIpInfo,
) -> impl Iterator<Item = (String, &'static str)> {
    dns.fqdns_for_ip(&pip.ip_address)
        .into_iter()
        .chain(dns.fqdns_for_resource_id(&pip.id))
}

/// Subnet IDs of the gateway's IP configurations (where its instances live).
fn subnet_ids(gateway_props: &Value) -> impl Iterator<Item = &str> {
    array(gateway_props, "gatewayIPConfigurations")
        .iter()
        .filter_map(|gip| gip.pointer("/properties/subnet/id").and_then(Value::as_str))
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
        if public_frontend_ids(props).all(|(_, pip_id)| pip_id.is_empty()) {
            continue;
        }
        for subnet_id in subnet_ids(props) {
            if let Some(nsg_id) = subnet_to_nsg.get(&normalize_resource_id(subnet_id)) {
                out.insert(nsg_id.clone());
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
        for (frontend_id, pip_id) in public_frontend_ids(&row.properties) {
            let pip_id = normalize_resource_id(pip_id);
            if let (Some(frontend_id), Some(pip_info)) = (frontend_id, pip_data.by_id.get(&pip_id))
            {
                public_frontends.push((normalize_resource_id(frontend_id), pip_info));
            }
            claimed_pip_ids.insert(pip_id);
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

        // Gateway-level fronting: Front Door targets the gateway or one of its public addresses.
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

        let ports_by_id = frontend_ports(&row.properties);

        // Extract listener hostnames bound to public frontend IP configurations.
        let mut resolved_fqdns: HashMap<String, ResolvedAppGwFqdn> = HashMap::new();
        let mut all_public_listener_ports: BTreeSet<u16> = BTreeSet::new();
        let mut public_listener_count = 0usize;
        let mut excluded_listener_hosts = 0usize;
        let mut kept_listener_hosts = 0usize;

        for listener in array(&row.properties, "httpListeners") {
            let listener_props = props(listener);
            // Listeners bound to a private frontend IP configuration are skipped.
            let Some(fe_id) = ref_id(listener_props, "frontendIPConfiguration") else {
                continue;
            };
            let Some(&(_, pip_info)) = public_frontends.iter().find(|(id, _)| *id == fe_id) else {
                continue;
            };

            public_listener_count += 1;

            let listener_port =
                ref_id(listener_props, "frontendPort").and_then(|id| ports_by_id.get(&id).copied());
            all_public_listener_ports.extend(listener_port);

            let listener_name = listener
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("listener");

            // A "basic" listener has no host names; DNS/PIP enrichment below covers it.
            for host in listener_hosts(listener_props) {
                // Hosts Front Door already exposes are reported by the Front Door enumerator.
                if front_door_origins.targets_host(&host) || front_door_origins.exposes_fqdn(&host)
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
                // Listener names start with no ports and collect those of every listener
                // serving them.
                add_fqdn(
                    &mut resolved_fqdns,
                    host.clone(),
                    "appgw_listener",
                    pip_info,
                    &BTreeSet::new(),
                    || format!("listener={listener_name}"),
                )
                .ports
                .extend(listener_port);

                // Azure DNS CNAMEs pointing at the listener host are public names of the same
                // endpoint.
                for alias in dns.cname_aliases_for(&host) {
                    if !front_door_origins.exposes_fqdn(&alias) {
                        add_fqdn(
                            &mut resolved_fqdns,
                            alias,
                            "azure_dns_cname",
                            pip_info,
                            &BTreeSet::new(),
                            || format!("listener={listener_name}, cname_to={host}"),
                        )
                        .ports
                        .extend(listener_port);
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

        // Add the names that lead to the gateway's Public IP(s) (Azure DNS, Traffic Manager, PIP
        // dnsSettings), which is all that basic or wildcard listeners have. Names already found
        // through a listener keep that more specific provenance.
        for &(_, pip_info) in &public_frontends {
            let pip_detail = || format!("pip={}", pip_info.name);
            // Names Front Door targets as origins already excluded the whole gateway above, so
            // only names Front Door serves itself are filtered from here on.
            for (fqdn, source) in dns_names_for_pip(dns, pip_info) {
                if !front_door_origins.exposes_fqdn(&fqdn) {
                    add_fqdn(
                        &mut resolved_fqdns,
                        fqdn,
                        source,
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
                    add_fqdn(
                        &mut resolved_fqdns,
                        tm_fqdn,
                        "traffic_manager_endpoint",
                        pip_info,
                        &all_public_listener_ports,
                        pip_detail,
                    );
                }
            }

            // CNAMEs of the PIP's own FQDN always count; that FQDN and the reverse FQDN are only
            // reported while nothing else has been found.
            if let Some(pip_fqdn) = pip_info.normalized_dns_fqdn() {
                for alias in dns.cname_aliases_for(&pip_fqdn) {
                    if !front_door_origins.exposes_fqdn(&alias) {
                        add_fqdn(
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
                    add_fqdn(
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
                add_fqdn(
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
        let default_ports_str = format_ports(&all_public_listener_ports);

        // All records of a gateway share the same resource identity; only the endpoint columns vary.
        let new_record = |endpoint: String,
                          endpoint_kind: EndpointKind,
                          fqdn: Option<String>,
                          fqdn_source: Option<String>,
                          public_ip: String,
                          port: Option<String>,
                          detail: String| ExposureRecord {
            endpoint,
            endpoint_kind,
            fqdn,
            fqdn_source,
            public_ip: Some(public_ip),
            port,
            category: ExposureCategory::PublicApplicationGateway,
            subscription_id: row.subscription_id.clone(),
            subscription_name: sub_name.clone(),
            resource_group: row.resource_group.clone(),
            resource_type: row.resource_type.clone(),
            resource_kind: resource_kind.clone(),
            resource_name: row.name.clone(),
            resource_id: row.id.clone(),
            details: Some(match &op_state_note {
                Some(state) => format!("{detail}, {state}"),
                None => detail,
            }),
            tls: None,
            backed_by_nva_firewall: false,
        };

        if !resolved_fqdns.is_empty() {
            for (fqdn, info) in resolved_fqdns {
                let port_str = format_ports(&info.ports).or_else(|| default_ports_str.clone());
                records.push(new_record(
                    fqdn.clone(),
                    EndpointKind::Fqdn,
                    Some(fqdn),
                    Some(info.source.to_owned()),
                    info.public_ip,
                    port_str,
                    info.detail,
                ));
            }
        } else {
            // Fallback to Public IP(s) ONLY when zero FQDNs could be resolved from any source.
            let mut emitted_ips = HashSet::new();
            for &(_, pip_info) in &public_frontends {
                if emitted_ips.insert(pip_info.ip_address.as_str()) {
                    records.push(new_record(
                        pip_info.ip_address.clone(),
                        EndpointKind::PublicIpFallback,
                        None,
                        None,
                        pip_info.ip_address.clone(),
                        default_ports_str.clone(),
                        format!("pip={}, no_fqdn_found", pip_info.name),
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

/// Formats ports as `TCP:443, TCP:80` (in set order, i.e. ascending); `None` when there are none.
fn format_ports(ports: &BTreeSet<u16>) -> Option<String> {
    (!ports.is_empty()).then(|| {
        ports
            .iter()
            .map(|p| format!("TCP:{p}"))
            .collect::<Vec<_>>()
            .join(", ")
    })
}

/// `true` when the subnet NSG of any gateway IP configuration does not allow Internet traffic,
/// i.e. the gateway cannot be reached directly from the Internet (typically it only accepts
/// Front Door / VNet / specific source ranges).
fn is_gateway_blocked_by_subnet_nsg(gateway_props: &Value, nsg_index: &NsgIndex) -> bool {
    subnet_ids(gateway_props).any(|subnet_id| {
        nsg_index
            .nsg_id_for_subnet(subnet_id)
            .is_some_and(|nsg_id| !nsg_index.nsg_allows_internet(nsg_id, true, None))
    })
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
    front_door_origins.targets_resource_id(gateway_id)
        || public_frontends.iter().any(|&(_, pip)| {
            [&pip.ip_address, &pip.dns_fqdn, &pip.reverse_fqdn]
                .into_iter()
                .any(|host| front_door_origins.targets_host(host))
                || dns_names_for_pip(dns, pip)
                    .any(|(fqdn, _)| front_door_origins.targets_host(&fqdn))
        })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;

    use super::*;
    use crate::auth::TokenProvider;
    use crate::azure::ArmClient;

    /// Context with a throwaway client; `process_app_gateways` makes no network calls.
    fn test_ctx() -> EnumerationContext {
        let cred = azure_identity::DeveloperToolsCredential::new(None).unwrap();
        let tp = Arc::new(TokenProvider::from_credential(cred));
        let client = Arc::new(ArmClient::new(tp, 4, false).unwrap());
        EnumerationContext::new(client, vec![])
    }

    /// An unattached Public IP with the given address and `dnsSettings.fqdn`.
    fn sample_pip(id: &str, ip: &str, dns_fqdn: &str) -> PublicIpInfo {
        PublicIpInfo {
            id: id.to_owned(),
            name: "pip-agw".to_owned(),
            resource_type: "Microsoft.Network/publicIPAddresses".to_owned(),
            subscription_id: "sub1".to_owned(),
            resource_group: "rg1".to_owned(),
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
