//! Azure Front Door enumerator (Standard/Premium and active Classic profiles).
//!
//! Standard/Premium profiles and `afdEndpoints` are fetched via Azure Resource Graph, while
//! `customDomains` and `originGroups`/`origins` are fetched concurrently via ARM REST.
//! Migrated, disabled, or deleting Classic Front Door profiles (`resourceState == "Migrated"`
//! or `extendedProperties.MigratedTo` set) are ignored completely.
//!
//! In addition to emitting Front Door FQDNs, this module builds [`FrontDoorOriginIndex`] so
//! [`crate::enumerators::app_gateway`] can accurately exclude Application Gateways fronted by
//! Front Door (by origin hostname, Public IP, Private Link resource ID, or shared FQDN).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;
use serde_json::Value;
use tokio::task::JoinSet;

use crate::azure::resource_graph;
use crate::enumerators::EnumerationContext;
use crate::enumerators::dns::DnsIndex;
use crate::error::Result;
use crate::model::{
    EndpointKind, ExposureCategory, ExposureRecord, format_resource_kind, normalize_fqdn,
    normalize_resource_id,
};

const FRONT_DOOR_KQL: &str = r#"
resources
| where (type =~ 'microsoft.cdn/profiles' and tostring(sku.name) has 'AzureFrontDoor')
     or type =~ 'microsoft.cdn/profiles/afdendpoints'
     or (
         type =~ 'microsoft.network/frontdoors'
         and tostring(properties.resourceState) !~ 'Migrated'
         and tostring(properties.resourceState) !~ 'Disabled'
         and tostring(properties.resourceState) !~ 'Deleting'
         and tostring(properties.enabledState) !~ 'Disabled'
         and isempty(properties.extendedProperties.MigratedTo)
     )
| project
    id,
    name,
    type,
    subscriptionId,
    tenantId,
    resourceGroup,
    location,
    skuName = tostring(sku.name),
    properties = iff(
        type =~ 'microsoft.network/frontdoors',
        pack(
            'enabledState', properties.enabledState,
            'resourceState', properties.resourceState,
            'extendedProperties', properties.extendedProperties,
            'frontendEndpoints', properties.frontendEndpoints,
            'backendPools', properties.backendPools
        ),
        pack(
            'hostName', properties.hostName,
            'enabledState', properties.enabledState
        )
    )
"#;

const AFD_API_VERSION: &str = "2024-02-01";

/// Index of all backend/origin targets sitting behind any Azure Front Door in the tenant.
///
/// Used by the Application Gateway enumerator to exclude gateways fronted by Front Door.
#[derive(Debug, Default)]
pub struct FrontDoorOriginIndex {
    /// Origin hostnames or IP addresses (lowercased, trailing dot stripped).
    pub origin_hosts: HashSet<String>,
    /// Private Link target ARM resource IDs (lowercased) referenced by Front Door origins.
    pub private_link_resource_ids: HashSet<String>,
    /// Public FQDNs exposed directly by Front Door (custom domains + default `*.azurefd.net` endpoints).
    pub front_door_fqdns: HashSet<String>,
}

impl FrontDoorOriginIndex {
    pub fn insert_origin_host(&mut self, host: &str) {
        if let Some(norm) = normalize_fqdn(host) {
            self.origin_hosts.insert(norm);
        }
    }

    pub fn insert_private_link_target(&mut self, resource_id: &str) {
        let norm = normalize_resource_id(resource_id);
        if !norm.is_empty() {
            self.private_link_resource_ids.insert(norm);
        }
    }

    pub fn insert_front_door_fqdn(&mut self, fqdn: &str) {
        if let Some(norm) = normalize_fqdn(fqdn) {
            self.front_door_fqdns.insert(norm);
        }
    }

    pub fn targets_host(&self, host_or_ip: &str) -> bool {
        normalize_fqdn(host_or_ip).is_some_and(|h| self.origin_hosts.contains(&h))
    }

    pub fn targets_resource_id(&self, resource_id: &str) -> bool {
        let norm = normalize_resource_id(resource_id);
        if self.private_link_resource_ids.contains(&norm) {
            return true;
        }
        // Private Link targets on App Gateway may reference a subresource ID under the gateway.
        let prefix = format!("{norm}/");
        self.private_link_resource_ids
            .iter()
            .any(|id| id.starts_with(&prefix))
    }

    pub fn exposes_fqdn(&self, fqdn: &str) -> bool {
        normalize_fqdn(fqdn).is_some_and(|f| self.front_door_fqdns.contains(&f))
    }
}

#[derive(Debug)]
pub struct FrontDoorDiscovery {
    pub records: Vec<ExposureRecord>,
    pub origin_index: FrontDoorOriginIndex,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FrontDoorRow {
    id: String,
    name: String,
    #[serde(rename = "type")]
    resource_type: String,
    subscription_id: String,
    tenant_id: Option<String>,
    resource_group: String,
    location: Option<String>,
    #[serde(default)]
    sku_name: String,
    #[serde(default)]
    properties: Value,
}

#[derive(Debug, Deserialize)]
struct AfdEndpoint {
    name: String,
    #[serde(default)]
    properties: AfdEndpointProperties,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdEndpointProperties {
    host_name: Option<String>,
    enabled_state: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AfdCustomDomain {
    name: String,
    #[serde(default)]
    properties: AfdCustomDomainProperties,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdCustomDomainProperties {
    host_name: Option<String>,
    domain_validation_state: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AfdOriginGroup {
    id: String,
}

#[derive(Debug, Deserialize)]
struct AfdOrigin {
    #[serde(default)]
    properties: AfdOriginProperties,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdOriginProperties {
    host_name: Option<String>,
    origin_host_header: Option<String>,
    enabled_state: Option<String>,
    shared_private_link_resource: Option<SharedPrivateLinkResource>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SharedPrivateLinkResource {
    private_link: Option<ResourceRef>,
}

#[derive(Debug, Deserialize)]
struct ResourceRef {
    id: Option<String>,
}

struct AfdProfileDetails {
    row: FrontDoorRow,
    endpoints: Vec<AfdEndpoint>,
    custom_domains: Vec<AfdCustomDomain>,
    origins: Vec<AfdOrigin>,
}

pub struct FrontDoorArgData {
    classic: Vec<FrontDoorRow>,
    afd_rows: Vec<FrontDoorRow>,
    endpoints_by_profile: HashMap<String, Vec<AfdEndpoint>>,
}

pub struct FrontDoorRawData {
    classic: Vec<FrontDoorRow>,
    afd_profiles: Vec<AfdProfileDetails>,
}

/// Phase 1a: Fetches Front Door Classic, Standard/Premium profiles, and `afdEndpoints` via a single ARG query.
pub async fn fetch_front_door_arg_data(ctx: &EnumerationContext) -> Result<FrontDoorArgData> {
    let rows =
        resource_graph::query_all(&ctx.client, &ctx.subscription_ids, "front_doors", FRONT_DOOR_KQL)
            .await?;

    let mut afd_rows = Vec::new();
    let mut endpoints_by_profile: HashMap<String, Vec<AfdEndpoint>> = HashMap::new();
    let mut classic = Vec::new();

    for value in rows {
        let Ok(row) = serde_json::from_value::<FrontDoorRow>(value) else {
            continue;
        };
        let rtype = row.resource_type.to_ascii_lowercase();
        match rtype.as_str() {
            "microsoft.network/frontdoors" => classic.push(row),
            "microsoft.cdn/profiles/afdendpoints" => {
                if let Some((profile_id, _)) = row
                    .id
                    .rsplit_once("/afdEndpoints/")
                    .or_else(|| row.id.rsplit_once("/afdendpoints/"))
                {
                    let ep = AfdEndpoint {
                        name: row.name,
                        properties: AfdEndpointProperties {
                            host_name: row
                                .properties
                                .get("hostName")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                            enabled_state: row
                                .properties
                                .get("enabledState")
                                .and_then(Value::as_str)
                                .map(str::to_owned),
                        },
                    };
                    endpoints_by_profile
                        .entry(normalize_resource_id(profile_id))
                        .or_default()
                        .push(ep);
                }
            }
            _ => afd_rows.push(row),
        }
    }

    Ok(FrontDoorArgData {
        classic,
        afd_rows,
        endpoints_by_profile,
    })
}

/// Phase 1b: Concurrently fetches `customDomains` and `originGroups`/`origins` for Standard/Premium profiles.
pub async fn fetch_front_door_arm_details(
    ctx: &EnumerationContext,
    mut arg_data: FrontDoorArgData,
) -> FrontDoorRawData {
    let started = Instant::now();
    let mut tasks = JoinSet::new();
    for row in arg_data.afd_rows {
        let client = Arc::clone(&ctx.client);
        let endpoints = arg_data
            .endpoints_by_profile
            .remove(&normalize_resource_id(&row.id))
            .unwrap_or_default();
        tasks.spawn(async move { fetch_afd_profile_details(client, row, endpoints).await });
    }

    let mut afd_profiles = Vec::new();
    let mut failed_profiles = 0usize;
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Ok(details)) => afd_profiles.push(details),
            Ok(Err((profile_name, err))) => {
                failed_profiles += 1;
                if ctx.client.is_verbose() || failed_profiles <= 3 {
                    eprintln!(
                        "[warn] Failed to enumerate Front Door profile '{profile_name}': {err}"
                    );
                }
            }
            Err(join_err) => {
                failed_profiles += 1;
                eprintln!("[warn] Front Door worker panicked: {join_err}");
            }
        }
    }

    if ctx.client.is_verbose() {
        eprintln!(
            "[front_door] Fetched {} Standard/Premium + {} Classic profile(s) ({failed_profiles} failed) in {:.2}s",
            afd_profiles.len(),
            arg_data.classic.len(),
            started.elapsed().as_secs_f64()
        );
    }

    FrontDoorRawData {
        classic: arg_data.classic,
        afd_profiles,
    }
}

/// Processes fetched Front Door profiles into FQDN `ExposureRecord`s and builds the
/// `FrontDoorOriginIndex` used to exclude Application Gateways sitting behind Front Door.
pub fn process_front_doors(
    ctx: &EnumerationContext,
    raw: FrontDoorRawData,
    dns: &DnsIndex,
) -> FrontDoorDiscovery {
    let mut records = Vec::new();
    let mut origin_index = FrontDoorOriginIndex::default();

    for row in raw.classic {
        process_classic_front_door(ctx, dns, row, &mut records, &mut origin_index);
    }
    for details in raw.afd_profiles {
        process_afd_profile(ctx, dns, details, &mut records, &mut origin_index);
    }

    if ctx.client.is_verbose() {
        eprintln!(
            "[front_door] Collected {} FQDN record(s), {} origin host(s), {} Private Link target(s)",
            records.len(),
            origin_index.origin_hosts.len(),
            origin_index.private_link_resource_ids.len(),
        );
    }

    FrontDoorDiscovery {
        records,
        origin_index,
    }
}

async fn fetch_afd_profile_details(
    client: Arc<crate::azure::ArmClient>,
    row: FrontDoorRow,
    endpoints: Vec<AfdEndpoint>,
) -> std::result::Result<AfdProfileDetails, (String, crate::error::AppError)> {
    let profile_id = row.id.clone();
    let domains_path = format!("{profile_id}/customDomains?api-version={AFD_API_VERSION}");
    let origin_groups_path = format!("{profile_id}/originGroups?api-version={AFD_API_VERSION}");

    let (custom_domains, origin_groups) = tokio::try_join!(
        client.get_all_pages::<AfdCustomDomain>(&domains_path),
        client.get_all_pages::<AfdOriginGroup>(&origin_groups_path),
    )
    .map_err(|err| (row.name.clone(), err))?;

    let mut origin_tasks = JoinSet::new();
    for og in origin_groups {
        let client = Arc::clone(&client);
        origin_tasks.spawn(async move {
            let origins_path = format!("{}/origins?api-version={AFD_API_VERSION}", og.id);
            client.get_all_pages::<AfdOrigin>(&origins_path).await
        });
    }

    let mut origins = Vec::new();
    while let Some(joined) = origin_tasks.join_next().await {
        match joined {
            Ok(Ok(batch)) => origins.extend(batch),
            Ok(Err(err)) => {
                if client.is_verbose() {
                    eprintln!(
                        "[warn] Failed to list origins for Front Door profile '{}': {err}",
                        row.name
                    );
                }
            }
            Err(_) => {}
        }
    }

    Ok(AfdProfileDetails {
        row,
        endpoints,
        custom_domains,
        origins,
    })
}

fn process_afd_profile(
    ctx: &EnumerationContext,
    dns: &DnsIndex,
    details: AfdProfileDetails,
    records: &mut Vec<ExposureRecord>,
    origin_index: &mut FrontDoorOriginIndex,
) {
    let sku_name = if details.row.sku_name.is_empty() {
        "AzureFrontDoor"
    } else {
        details.row.sku_name.as_str()
    };

    // Collect origins for App Gateway correlation.
    for origin in &details.origins {
        if origin
            .properties
            .enabled_state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
        {
            continue;
        }
        if let Some(host) = origin.properties.host_name.as_deref() {
            origin_index.insert_origin_host(host);
        }
        if let Some(host_hdr) = origin.properties.origin_host_header.as_deref() {
            origin_index.insert_origin_host(host_hdr);
        }
        if let Some(pl_id) = origin
            .properties
            .shared_private_link_resource
            .as_ref()
            .and_then(|spl| spl.private_link.as_ref())
            .and_then(|pl| pl.id.as_deref())
        {
            origin_index.insert_private_link_target(pl_id);
        }
    }

    let mut emitted_fqdns: HashMap<String, (&'static str, String)> = HashMap::new();

    // Custom domains (highest value FQDNs)
    for cd in &details.custom_domains {
        if let Some(host) = cd.properties.host_name.as_deref().and_then(normalize_fqdn) {
            let validation = cd
                .properties
                .domain_validation_state
                .as_deref()
                .unwrap_or("unknown");
            origin_index.insert_front_door_fqdn(&host);
            emitted_fqdns.entry(host.clone()).or_insert((
                "front_door_custom_domain",
                format!("sku={sku_name}, customDomain={}, validation={validation}", cd.name),
            ));
            for alias in dns.cname_aliases_for(&host) {
                origin_index.insert_front_door_fqdn(&alias);
                emitted_fqdns.entry(alias).or_insert((
                    "azure_dns_cname",
                    format!("sku={sku_name}, cname_to={host}"),
                ));
            }
        }
    }

    // Default Front Door endpoints (*.azurefd.net)
    for ep in &details.endpoints {
        if ep
            .properties
            .enabled_state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
        {
            continue;
        }
        if let Some(host) = ep.properties.host_name.as_deref().and_then(normalize_fqdn) {
            origin_index.insert_front_door_fqdn(&host);
            emitted_fqdns.entry(host.clone()).or_insert((
                "front_door_endpoint",
                format!("sku={sku_name}, endpoint={}", ep.name),
            ));
            for alias in dns.cname_aliases_for(&host) {
                origin_index.insert_front_door_fqdn(&alias);
                emitted_fqdns.entry(alias).or_insert((
                    "azure_dns_cname",
                    format!("sku={sku_name}, cname_to={host}"),
                ));
            }
        }
    }

    let sub_name = ctx.subscription_name(&details.row.subscription_id);
    let resource_kind = format_resource_kind(&details.row.resource_type, Some(sku_name));
    for (fqdn, (source, detail)) in emitted_fqdns {
        records.push(ExposureRecord {
            endpoint: fqdn.clone(),
            endpoint_kind: EndpointKind::Fqdn,
            fqdn: Some(fqdn),
            fqdn_source: Some(source.to_owned()),
            public_ip: None,
            port: Some("TCP:443".to_owned()),
            category: ExposureCategory::FrontDoor,
            tenant_id: details.row.tenant_id.clone(),
            subscription_id: details.row.subscription_id.clone(),
            subscription_name: sub_name.clone(),
            resource_group: details.row.resource_group.clone(),
            resource_type: details.row.resource_type.clone(),
            resource_kind: resource_kind.clone(),
            resource_name: details.row.name.clone(),
            resource_id: details.row.id.clone(),
            location: details.row.location.clone(),
            details: Some(detail),
            tls: None,
            backed_by_nva_firewall: false,
        });
    }
}

fn is_classic_front_door_inactive_or_migrated(props: &Value) -> bool {
    if props
        .get("enabledState")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
    {
        return true;
    }
    if props
        .get("resourceState")
        .and_then(Value::as_str)
        .is_some_and(|s| {
            s.eq_ignore_ascii_case("Migrated")
                || s.eq_ignore_ascii_case("Disabled")
                || s.eq_ignore_ascii_case("Deleting")
        })
    {
        return true;
    }
    if props
        .pointer("/extendedProperties/MigratedTo")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return true;
    }
    false
}

fn process_classic_front_door(
    ctx: &EnumerationContext,
    dns: &DnsIndex,
    row: FrontDoorRow,
    records: &mut Vec<ExposureRecord>,
    origin_index: &mut FrontDoorOriginIndex,
) {
    if is_classic_front_door_inactive_or_migrated(&row.properties) {
        return;
    }

    if let Some(pools) = row
        .properties
        .get("backendPools")
        .and_then(Value::as_array)
    {
        for pool in pools {
            if let Some(backends) = pool
                .get("properties")
                .and_then(|p| p.get("backends"))
                .and_then(Value::as_array)
            {
                for backend in backends {
                    let props = backend.get("properties").unwrap_or(backend);
                    if props
                        .get("enabledState")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
                    {
                        continue;
                    }
                    if let Some(addr) = props.get("address").and_then(Value::as_str) {
                        origin_index.insert_origin_host(addr);
                    }
                    if let Some(hdr) = props.get("backendHostHeader").and_then(Value::as_str) {
                        origin_index.insert_origin_host(hdr);
                    }
                    if let Some(pl_id) = props.get("privateLinkResourceId").and_then(Value::as_str) {
                        origin_index.insert_private_link_target(pl_id);
                    }
                }
            }
        }
    }

    let mut emitted_fqdns: HashMap<String, (&'static str, String)> = HashMap::new();
    if let Some(frontends) = row
        .properties
        .get("frontendEndpoints")
        .and_then(Value::as_array)
    {
        for fe in frontends {
            let fe_name = fe.get("name").and_then(Value::as_str).unwrap_or("frontend");
            let host = fe
                .get("properties")
                .and_then(|p| p.get("hostName"))
                .and_then(Value::as_str)
                .and_then(normalize_fqdn);
            if let Some(fqdn) = host {
                let source = if fqdn.ends_with(".azurefd.net") {
                    "front_door_classic_endpoint"
                } else {
                    "front_door_classic_custom_domain"
                };
                origin_index.insert_front_door_fqdn(&fqdn);
                emitted_fqdns
                    .entry(fqdn.clone())
                    .or_insert((source, format!("classic, frontend={fe_name}")));
                for alias in dns.cname_aliases_for(&fqdn) {
                    origin_index.insert_front_door_fqdn(&alias);
                    emitted_fqdns
                        .entry(alias)
                        .or_insert(("azure_dns_cname", format!("classic, cname_to={fqdn}")));
                }
            }
        }
    }

    let sub_name = ctx.subscription_name(&row.subscription_id);
    let resource_kind = format_resource_kind(&row.resource_type, Some("Classic"));
    for (fqdn, (source, detail)) in emitted_fqdns {
        records.push(ExposureRecord {
            endpoint: fqdn.clone(),
            endpoint_kind: EndpointKind::Fqdn,
            fqdn: Some(fqdn),
            fqdn_source: Some(source.to_owned()),
            public_ip: None,
            port: Some("TCP:443".to_owned()),
            category: ExposureCategory::FrontDoor,
            tenant_id: row.tenant_id.clone(),
            subscription_id: row.subscription_id.clone(),
            subscription_name: sub_name.clone(),
            resource_group: row.resource_group.clone(),
            resource_type: row.resource_type.clone(),
            resource_kind: resource_kind.clone(),
            resource_name: row.name.clone(),
            resource_id: row.id.clone(),
            location: row.location.clone(),
            details: Some(detail),
            tls: None,
            backed_by_nva_firewall: false,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_origin_hosts_and_private_link_subresource_ids() {
        let mut idx = FrontDoorOriginIndex::default();
        idx.insert_origin_host("AppGW-Origin.WestEurope.CloudApp.Azure.com.");
        idx.insert_origin_host("198.51.100.70");
        idx.insert_private_link_target(
            "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/applicationGateways/agw1/privateLinkConfigurations/pl1",
        );

        assert!(idx.targets_host("appgw-origin.westeurope.cloudapp.azure.com"));
        assert!(idx.targets_host("198.51.100.70"));
        assert!(idx.targets_resource_id(
            "/subscriptions/SUB1/resourcegroups/RG1/providers/microsoft.network/applicationgateways/agw1"
        ));
        assert!(!idx.targets_resource_id(
            "/subscriptions/sub1/resourcegroups/rg1/providers/microsoft.network/applicationgateways/agw2"
        ));
    }

    #[test]
    fn ignores_migrated_or_disabled_classic_front_doors() {
        let migrated_by_state = serde_json::json!({
            "enabledState": "Enabled",
            "resourceState": "Migrated"
        });
        assert!(is_classic_front_door_inactive_or_migrated(&migrated_by_state));

        let migrated_by_ext = serde_json::json!({
            "enabledState": "Enabled",
            "resourceState": "Enabled",
            "extendedProperties": {
                "MigratedTo": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Cdn/profiles/afd1"
            }
        });
        assert!(is_classic_front_door_inactive_or_migrated(&migrated_by_ext));

        let active = serde_json::json!({
            "enabledState": "Enabled",
            "resourceState": "Enabled",
            "extendedProperties": {}
        });
        assert!(!is_classic_front_door_inactive_or_migrated(&active));
    }
}
