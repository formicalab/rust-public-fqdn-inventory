//! Azure Front Door enumerator (Standard/Premium and non-migrated Classic profiles).
//!
//! Standard/Premium profiles and `afdEndpoints` are fetched via Azure Resource Graph, while
//! `customDomains`, `originGroups`/`origins`, `routes` and the referenced `ruleSets`/`rules` are
//! fetched concurrently via ARM REST. Classic profiles carry their routing rules and rules engines
//! inline (ARG), with a REST fallback for rules engines.
//!
//! The module produces three outputs:
//! 1. `Public Exposure` records for enabled Front Door FQDNs.
//! 2. [`FrontDoorOriginIndex`], so [`crate::enumerators::app_gateway`] can exclude Application
//!    Gateways fronted by Front Door (by origin hostname, Public IP, Private Link resource ID, or
//!    shared FQDN).
//! 3. `FrontDoorRouteRecord` rows (FQDN -> route -> origin) that mirror the Portal's request
//!    matching: domain + patterns + protocols select a route, whose default origin group may be
//!    replaced by Rule Set overrides. Unlike (1) and (2), this dataset keeps disabled items
//!    (with a composite `State`) and unrouted/dangling FQDNs.
//!
//! Classic profiles already migrated to Standard/Premium (`resourceState == "Migrated"` or
//! `extendedProperties.MigratedTo` set) or being deleted are ignored completely.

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
    EndpointKind, ExposureCategory, ExposureRecord, FrontDoorRouteRecord, format_resource_kind,
    normalize_fqdn, normalize_resource_id,
};

const FRONT_DOOR_KQL: &str = r#"
resources
| where (type =~ 'microsoft.cdn/profiles' and tostring(sku.name) has 'AzureFrontDoor')
     or type =~ 'microsoft.cdn/profiles/afdendpoints'
     or (
         type =~ 'microsoft.network/frontdoors'
         and tostring(properties.resourceState) !~ 'Migrated'
         and tostring(properties.resourceState) !~ 'Deleting'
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
            'backendPools', properties.backendPools,
            'routingRules', properties.routingRules,
            'rulesEngines', properties.rulesEngines
        ),
        pack(
            'hostName', properties.hostName,
            'enabledState', properties.enabledState
        )
    )
"#;

const AFD_API_VERSION: &str = "2024-02-01";
const CLASSIC_FD_API_VERSION: &str = "2021-06-01";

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
    pub fd_routes: Vec<FrontDoorRouteRecord>,
    pub origin_index: FrontDoorOriginIndex,
}

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Deserialize)]
struct AfdEndpoint {
    id: String,
    name: String,
    #[serde(default)]
    properties: AfdEndpointProperties,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdEndpointProperties {
    host_name: Option<String>,
    enabled_state: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AfdCustomDomain {
    id: String,
    name: String,
    #[serde(default)]
    properties: AfdCustomDomainProperties,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdCustomDomainProperties {
    host_name: Option<String>,
    domain_validation_state: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AfdOriginGroup {
    id: String,
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct AfdOrigin {
    #[serde(default)]
    properties: AfdOriginProperties,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdOriginProperties {
    host_name: Option<String>,
    origin_host_header: Option<String>,
    enabled_state: Option<String>,
    shared_private_link_resource: Option<SharedPrivateLinkResource>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SharedPrivateLinkResource {
    private_link: Option<ResourceRef>,
    private_link_location: Option<String>,
    status: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ResourceRef {
    id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AfdRoute {
    name: String,
    #[serde(default)]
    properties: AfdRouteProperties,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdRouteProperties {
    #[serde(default)]
    custom_domains: Vec<ResourceRef>,
    link_to_default_domain: Option<String>,
    #[serde(default)]
    patterns_to_match: Vec<String>,
    #[serde(default)]
    supported_protocols: Vec<String>,
    https_redirect: Option<String>,
    origin_path: Option<String>,
    origin_group: Option<ResourceRef>,
    #[serde(default)]
    rule_sets: Vec<ResourceRef>,
    enabled_state: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AfdRule {
    name: String,
    #[serde(default)]
    properties: AfdRuleProperties,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdRuleProperties {
    #[serde(default)]
    order: i32,
    #[serde(default)]
    conditions: Vec<AfdRuleCondition>,
    #[serde(default)]
    actions: Vec<AfdRuleAction>,
    match_processing_behavior: Option<String>,
    enabled_state: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AfdRuleCondition {
    name: String,
    #[serde(default)]
    parameters: Value,
}

#[derive(Debug, Clone, Deserialize)]
struct AfdRuleAction {
    name: String,
    #[serde(default)]
    parameters: Value,
}

#[derive(Debug, Clone)]
struct AfdRuleSetDetails {
    name: String,
    rules: Vec<AfdRule>,
}

struct AfdProfileDetails {
    row: FrontDoorRow,
    endpoints: Vec<AfdEndpoint>,
    custom_domains: Vec<AfdCustomDomain>,
    /// Keyed by normalized `originGroup.id` -> `(originGroupName, origins)`.
    origin_groups: HashMap<String, (String, Vec<AfdOrigin>)>,
    /// Keyed by normalized `afdEndpoint.id` -> `routes`.
    routes_by_endpoint: HashMap<String, Vec<AfdRoute>>,
    /// Keyed by normalized `ruleSet.id` -> rule set details.
    rule_sets: HashMap<String, AfdRuleSetDetails>,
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
                    let profile_key = normalize_resource_id(profile_id);
                    let ep = AfdEndpoint {
                        id: row.id,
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
                        .entry(profile_key)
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

    let mut classic_tasks = JoinSet::new();
    let mut classic = Vec::with_capacity(arg_data.classic.len());
    for row in arg_data.classic {
        if classic_needs_rules_engines_fetch(&row.properties) {
            let client = Arc::clone(&ctx.client);
            classic_tasks.spawn(async move {
                let path = format!("{}/rulesEngines?api-version={CLASSIC_FD_API_VERSION}", row.id);
                let mut updated = row;
                if let Ok(engines) = client.get_all_pages::<Value>(&path).await
                    && let Some(obj) = updated.properties.as_object_mut()
                {
                    obj.insert("rulesEngines".to_owned(), Value::Array(engines));
                }
                updated
            });
        } else {
            classic.push(row);
        }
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
    while let Some(joined) = classic_tasks.join_next().await {
        if let Ok(row) = joined {
            classic.push(row);
        }
    }

    if ctx.client.is_verbose() {
        eprintln!(
            "[front_door] Fetched {} Standard/Premium + {} Classic profile(s) ({failed_profiles} failed) in {:.2}s",
            afd_profiles.len(),
            classic.len(),
            started.elapsed().as_secs_f64()
        );
    }

    FrontDoorRawData {
        classic,
        afd_profiles,
    }
}

/// Processes fetched Front Door profiles into FQDN `ExposureRecord`s, detailed
/// `FrontDoorRouteRecord` mappings, and the `FrontDoorOriginIndex` used to exclude
/// Application Gateways sitting behind Front Door.
pub fn process_front_doors(
    ctx: &EnumerationContext,
    raw: FrontDoorRawData,
    dns: &DnsIndex,
) -> FrontDoorDiscovery {
    let mut records = Vec::new();
    let mut fd_routes = Vec::new();
    let mut origin_index = FrontDoorOriginIndex::default();

    for row in raw.classic {
        process_classic_front_door(ctx, dns, row, &mut records, &mut fd_routes, &mut origin_index);
    }
    for details in raw.afd_profiles {
        process_afd_profile(
            ctx,
            dns,
            details,
            &mut records,
            &mut fd_routes,
            &mut origin_index,
        );
    }

    deduplicate_and_sort_fd_routes(&mut fd_routes);

    if ctx.client.is_verbose() {
        eprintln!(
            "[front_door] Collected {} FQDN exposure record(s), {} route/origin mapping row(s), {} origin host(s), {} Private Link target(s)",
            records.len(),
            fd_routes.len(),
            origin_index.origin_hosts.len(),
            origin_index.private_link_resource_ids.len(),
        );
    }

    FrontDoorDiscovery {
        records,
        fd_routes,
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

    let mut route_tasks = JoinSet::new();
    for ep in &endpoints {
        let client = Arc::clone(&client);
        let ep_id = ep.id.clone();
        route_tasks.spawn(async move {
            let routes_path = format!("{ep_id}/routes?api-version={AFD_API_VERSION}");
            let res = client.get_all_pages::<AfdRoute>(&routes_path).await;
            (normalize_resource_id(&ep_id), res)
        });
    }

    let fetch_origins = async {
        let origin_groups = client
            .get_all_pages::<AfdOriginGroup>(&origin_groups_path)
            .await?;
        let mut origin_tasks = JoinSet::new();
        for og in origin_groups {
            let client = Arc::clone(&client);
            origin_tasks.spawn(async move {
                let origins_path = format!("{}/origins?api-version={AFD_API_VERSION}", og.id);
                let res = client.get_all_pages::<AfdOrigin>(&origins_path).await;
                (normalize_resource_id(&og.id), og.name, res)
            });
        }
        crate::error::Result::Ok(origin_tasks)
    };
    let (custom_domains, mut origin_tasks) = tokio::try_join!(
        client.get_all_pages::<AfdCustomDomain>(&domains_path),
        fetch_origins,
    )
    .map_err(|err| (row.name.clone(), err))?;

    let mut routes_by_endpoint: HashMap<String, Vec<AfdRoute>> = HashMap::new();
    while let Some(joined) = route_tasks.join_next().await {
        match joined {
            Ok((ep_id_norm, Ok(routes))) => {
                routes_by_endpoint.insert(ep_id_norm, routes);
            }
            Ok((_, Err(err))) => {
                if client.is_verbose() {
                    eprintln!(
                        "[warn] Failed to list routes for Front Door profile '{}': {err}",
                        row.name
                    );
                }
            }
            Err(_) => {}
        }
    }

    // Collect distinct Rule Sets actually referenced by routes so unattached rule sets cost zero calls.
    let mut referenced_rule_sets: HashMap<String, String> = HashMap::new();
    for routes in routes_by_endpoint.values() {
        for route in routes {
            for rs_ref in &route.properties.rule_sets {
                if let Some(rs_id) = rs_ref.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    referenced_rule_sets
                        .entry(normalize_resource_id(rs_id))
                        .or_insert_with(|| rs_id.to_owned());
                }
            }
        }
    }

    let mut ruleset_tasks = JoinSet::new();
    for (rs_id_norm, rs_id_raw) in referenced_rule_sets {
        let client = Arc::clone(&client);
        ruleset_tasks.spawn(async move {
            let rs_name = rs_id_raw
                .rsplit('/')
                .next()
                .unwrap_or("ruleset")
                .to_owned();
            let rules_path = format!("{rs_id_raw}/rules?api-version={AFD_API_VERSION}");
            let res = client.get_all_pages::<AfdRule>(&rules_path).await;
            (rs_id_norm, rs_name, res)
        });
    }

    let mut origin_groups_map: HashMap<String, (String, Vec<AfdOrigin>)> = HashMap::new();
    while let Some(joined) = origin_tasks.join_next().await {
        match joined {
            Ok((og_id_norm, og_name, Ok(batch))) => {
                origin_groups_map.insert(og_id_norm, (og_name, batch));
            }
            Ok((og_id_norm, og_name, Err(err))) => {
                if client.is_verbose() {
                    eprintln!(
                        "[warn] Failed to list origins for Front Door profile '{}' group '{og_name}': {err}",
                        row.name
                    );
                }
                origin_groups_map.insert(og_id_norm, (og_name, Vec::new()));
            }
            Err(_) => {}
        }
    }

    let mut rule_sets: HashMap<String, AfdRuleSetDetails> = HashMap::new();
    while let Some(joined) = ruleset_tasks.join_next().await {
        match joined {
            Ok((rs_id_norm, rs_name, Ok(mut rules))) => {
                rules.sort_by_key(|r| r.properties.order);
                rule_sets.insert(
                    rs_id_norm,
                    AfdRuleSetDetails {
                        name: rs_name,
                        rules,
                    },
                );
            }
            Ok((_, rs_name, Err(err))) => {
                if client.is_verbose() {
                    eprintln!(
                        "[warn] Failed to list rules for Front Door profile '{}' ruleSet '{rs_name}': {err}",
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
        origin_groups: origin_groups_map,
        routes_by_endpoint,
        rule_sets,
    })
}

fn process_afd_profile(
    ctx: &EnumerationContext,
    dns: &DnsIndex,
    details: AfdProfileDetails,
    records: &mut Vec<ExposureRecord>,
    fd_routes: &mut Vec<FrontDoorRouteRecord>,
    origin_index: &mut FrontDoorOriginIndex,
) {
    let sku_name = if details.row.sku_name.is_empty() {
        "AzureFrontDoor"
    } else {
        details.row.sku_name.as_str()
    };

    // Collect enabled origins for App Gateway correlation (unchanged behavior).
    for (_, origins) in details.origin_groups.values() {
        for origin in origins {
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

    // Default Front Door endpoints (*.azurefd.net) — enabled only for Public Exposure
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

    // Build supplementary FQDN -> Route / RuleSet -> Origin mappings (including Disabled items & orphan FQDNs).
    build_afd_route_records(&details, sku_name, sub_name.as_deref(), dns, fd_routes);
}

/// Builds the FQDN -> Route -> Origin rows for one Standard/Premium profile.
///
/// For every route and every FQDN it serves (custom domains + the default `*.azurefd.net` name
/// unless `linkToDefaultDomain` is disabled) this emits:
/// 1. a `Default (Route)` row per origin of the route's origin group, unless an enabled, exhaustive
///    Rule Set rule overrides or redirects 100% of the traffic (ARM requires a placeholder
///    `originGroup` on every route, so the placeholder must be suppressed in that case);
/// 2. one `Changed by RuleSet` row set per Rule Set / origin group override that can match;
/// 3. a `Redirect Only` row when a matching rule redirects instead of forwarding.
///
/// FQDNs that no route serves are emitted afterwards as unrouted / unlinked / dangling rows.
#[allow(clippy::too_many_lines)]
fn build_afd_route_records(
    details: &AfdProfileDetails,
    sku_name: &str,
    sub_name: Option<&str>,
    dns: &DnsIndex,
    out: &mut Vec<FrontDoorRouteRecord>,
) {
    // Map normalized customDomain ID -> (fqdn, optional domain-validation disabled state)
    let mut custom_domains_by_id: HashMap<String, (String, Option<String>)> = HashMap::new();
    let mut known_profile_fqdns: HashSet<String> = HashSet::new();
    let mut all_profile_hosts_for_cname: Vec<String> = Vec::new();

    for cd in &details.custom_domains {
        if let Some(fqdn) = cd.properties.host_name.as_deref().and_then(normalize_fqdn) {
            let validation_disabled = cd
                .properties
                .domain_validation_state
                .as_deref()
                .map(str::trim)
                .filter(|v| {
                    v.eq_ignore_ascii_case("Pending")
                        || v.eq_ignore_ascii_case("TimedOut")
                        || v.eq_ignore_ascii_case("Rejected")
                        || v.eq_ignore_ascii_case("Expired")
                })
                .map(|v| format!("Disabled (Domain Validation: {v})"));
            known_profile_fqdns.insert(fqdn.clone());
            all_profile_hosts_for_cname.push(fqdn.clone());
            custom_domains_by_id.insert(normalize_resource_id(&cd.id), (fqdn, validation_disabled));
        }
    }

    for ep in &details.endpoints {
        if let Some(fqdn) = ep.properties.host_name.as_deref().and_then(normalize_fqdn) {
            known_profile_fqdns.insert(fqdn.clone());
            all_profile_hosts_for_cname.push(fqdn);
        }
    }

    let mut routed_custom_domain_ids: HashSet<String> = HashSet::new();

    for ep in &details.endpoints {
        let ep_id_norm = normalize_resource_id(&ep.id);
        let ep_enabled = !ep
            .properties
            .enabled_state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"));
        let ep_default_fqdn = ep.properties.host_name.as_deref().and_then(normalize_fqdn);
        let ep_routes = details
            .routes_by_endpoint
            .get(&ep_id_norm)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let mut default_domain_routed = false;

        for route in ep_routes {
            let route_enabled = !route
                .properties
                .enabled_state
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"));

            // Collect all frontend FQDNs served by this route.
            let mut route_fqdns: Vec<(String, &'static str, Option<String>)> = Vec::new();
            for cd_ref in &route.properties.custom_domains {
                if let Some(cd_id) = cd_ref.id.as_deref() {
                    let cd_id_norm = normalize_resource_id(cd_id);
                    if let Some((fqdn, dom_disabled)) = custom_domains_by_id.get(&cd_id_norm) {
                        routed_custom_domain_ids.insert(cd_id_norm);
                        route_fqdns.push((fqdn.clone(), "Custom Domain", dom_disabled.clone()));
                    }
                }
            }

            let link_default = !route
                .properties
                .link_to_default_domain
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"));
            if link_default && let Some(ref def_fqdn) = ep_default_fqdn {
                default_domain_routed = true;
                route_fqdns.push((def_fqdn.clone(), "Default (*.azurefd.net)", None));
            }

            if route_fqdns.is_empty() {
                continue;
            }

            let route_patterns = format_route_patterns(&route.properties.patterns_to_match);
            let route_origin_path = normalize_origin_path(route.properties.origin_path.as_deref());
            let route_protocols = format_route_protocols(
                &route.properties.supported_protocols,
                route.properties.https_redirect.as_deref(),
            );

            let primary_og_norm = route
                .properties
                .origin_group
                .as_ref()
                .and_then(|og| og.id.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(normalize_resource_id);

            for (fqdn, fqdn_type, dom_disabled) in &route_fqdns {
                // Rules are evaluated per FQDN because shared Rule Sets often filter on the Host
                // header; rules that cannot match this FQDN/route are pruned by
                // `afd_rule_matches_fqdn_and_route`. Rules run in `order`; an exhaustive rule with
                // `matchProcessingBehavior=Stop` ends evaluation.
                let mut suppress_primary_og = false;
                let mut unconditional_redirect: Option<(String, String, String, Option<String>)> =
                    None;
                let mut grouped_overrides: Vec<GroupedRuleOverride> = Vec::new();
                let mut conditional_redirects: Vec<String> = Vec::new();

                'rulesets: for rs_ref in &route.properties.rule_sets {
                    let Some(rs_id) = rs_ref.id.as_deref() else {
                        continue;
                    };
                    let Some(rs) = details.rule_sets.get(&normalize_resource_id(rs_id)) else {
                        continue;
                    };
                    for rule in &rs.rules {
                        if !afd_rule_matches_fqdn_and_route(
                            &rule.properties.conditions,
                            fqdn,
                            &route.properties.patterns_to_match,
                        ) {
                            continue;
                        }

                        let rule_enabled = !rule
                            .properties
                            .enabled_state
                            .as_deref()
                            .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"));
                        let stop_processing = rule
                            .properties
                            .match_processing_behavior
                            .as_deref()
                            .is_some_and(|s| s.eq_ignore_ascii_case("Stop"));
                        let is_exhaustive = rule_enabled
                            && afd_rule_is_exhaustive_for_fqdn(&rule.properties.conditions, fqdn);

                        let cond_summary = summarize_afd_conditions(&rule.properties.conditions);
                        let mut rewrite_dest: Option<&str> = None;
                        let mut rule_og_ids: Vec<String> = Vec::new();
                        let mut rule_redirects: Vec<String> = Vec::new();

                        for action in &rule.properties.actions {
                            if action.name.eq_ignore_ascii_case("RouteConfigurationOverride") {
                                if let Some(og_id) = action
                                    .parameters
                                    .pointer("/originGroupOverride/originGroup/id")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    rule_og_ids.push(normalize_resource_id(og_id));
                                }
                            } else if action.name.eq_ignore_ascii_case("OriginGroupOverride") {
                                if let Some(og_id) = action
                                    .parameters
                                    .pointer("/originGroup/id")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    rule_og_ids.push(normalize_resource_id(og_id));
                                }
                            } else if action.name.eq_ignore_ascii_case("UrlRewrite") {
                                rewrite_dest = action
                                    .parameters
                                    .get("destination")
                                    .and_then(Value::as_str)
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty());
                            } else if action.name.eq_ignore_ascii_case("UrlRedirect") {
                                rule_redirects.push(format_afd_redirect_target(&action.parameters));
                            }
                        }

                        let full_cond = match (&cond_summary, rewrite_dest) {
                            (Some(c), Some(dest)) => Some(format!("{c} [rewrite -> {dest}]")),
                            (Some(c), None) => Some(c.clone()),
                            (None, Some(dest)) => Some(format!("rewrite -> {dest}")),
                            (None, None) => None,
                        };

                        if !rule_og_ids.is_empty() {
                            for og_id_norm in rule_og_ids {
                                push_grouped_rule_override(
                                    &mut grouped_overrides,
                                    &rs.name,
                                    &og_id_norm,
                                    rule_enabled,
                                    &rule.name,
                                    full_cond.clone(),
                                );
                            }
                            if is_exhaustive {
                                suppress_primary_og = true;
                                if stop_processing {
                                    break 'rulesets;
                                }
                            }
                        } else if !rule_redirects.is_empty() {
                            if is_exhaustive {
                                suppress_primary_og = true;
                                unconditional_redirect = Some((
                                    rs.name.clone(),
                                    rule.name.clone(),
                                    rule_redirects.join(", "),
                                    full_cond,
                                ));
                                break 'rulesets;
                            }
                            conditional_redirects.extend(rule_redirects);
                        }
                    }
                }

                // 1. Default origin group configured on the route (unless 100% overridden/redirected by a rule)
                if !suppress_primary_og {
                    if let Some(ref og_id_norm) = primary_og_norm {
                        emit_afd_origin_group_rows(
                            details,
                            sku_name,
                            sub_name,
                            &ep.name,
                            fqdn,
                            fqdn_type,
                            &route_patterns,
                            &route_protocols,
                            &route.name,
                            "Default (Route)",
                            None,
                            og_id_norm,
                            route_origin_path.as_deref(),
                            ep_enabled,
                            route_enabled,
                            true,
                            dom_disabled.as_deref(),
                            out,
                        );
                    } else if grouped_overrides.is_empty() {
                        let status = if !conditional_redirects.is_empty() {
                            format!(
                                "No Origin (Redirect Only -> {})",
                                conditional_redirects.join(", ")
                            )
                        } else {
                            "No Origin (Unassigned Origin Group)".to_owned()
                        };
                        let state = compute_composite_state(
                            dom_disabled.as_deref(),
                            ep_enabled,
                            "Endpoint",
                            route_enabled,
                            true,
                            true,
                        );
                        out.push(FrontDoorRouteRecord {
                            subscription_id: details.row.subscription_id.clone(),
                            subscription_name: sub_name.map(str::to_owned),
                            resource_group: details.row.resource_group.clone(),
                            front_door_name: details.row.name.clone(),
                            sku: sku_name.to_owned(),
                            endpoint_name: Some(ep.name.clone()),
                            fqdn: fqdn.clone(),
                            fqdn_type: (*fqdn_type).to_owned(),
                            patterns: route_patterns.clone(),
                            accepted_protocols: route_protocols.clone(),
                            route: route.name.clone(),
                            origin_routing: if !conditional_redirects.is_empty() {
                                "Redirect Only (Route)".to_owned()
                            } else {
                                "Default (Route)".to_owned()
                            },
                            rule_condition: None,
                            origin_group: None,
                            origin_path: None,
                            origin_fqdn: None,
                            origin_host_header: None,
                            origin_ip: None,
                            origin_resolution_status: status,
                            resolved_at_utc: None,
                            state,
                            raw_origin_target: None,
                            private_link_note: None,
                        });
                    }
                }

                // 2. Origin groups reached via matching Rule Set overrides (collapsed when same RuleSet targets same OriginGroup)
                for grp in &grouped_overrides {
                    let origin_routing = grp.origin_routing_label();
                    let rule_cond = grp.combined_condition();
                    emit_afd_origin_group_rows(
                        details,
                        sku_name,
                        sub_name,
                        &ep.name,
                        fqdn,
                        fqdn_type,
                        &route_patterns,
                        &route_protocols,
                        &route.name,
                        &origin_routing,
                        rule_cond.as_deref(),
                        &grp.og_id_norm,
                        route_origin_path.as_deref(),
                        ep_enabled,
                        route_enabled,
                        grp.rule_enabled,
                        dom_disabled.as_deref(),
                        out,
                    );
                }

                // 3. Unconditional redirect rule terminating this route before reaching the placeholder originGroup
                if let Some((rs_name, rule_name, target_desc, redir_cond)) = unconditional_redirect
                    && grouped_overrides.is_empty()
                {
                    let state = compute_composite_state(
                        dom_disabled.as_deref(),
                        ep_enabled,
                        "Endpoint",
                        route_enabled,
                        true,
                        true,
                    );
                    out.push(FrontDoorRouteRecord {
                        subscription_id: details.row.subscription_id.clone(),
                        subscription_name: sub_name.map(str::to_owned),
                        resource_group: details.row.resource_group.clone(),
                        front_door_name: details.row.name.clone(),
                        sku: sku_name.to_owned(),
                        endpoint_name: Some(ep.name.clone()),
                        fqdn: fqdn.clone(),
                        fqdn_type: (*fqdn_type).to_owned(),
                        patterns: route_patterns.clone(),
                        accepted_protocols: route_protocols.clone(),
                        route: route.name.clone(),
                        origin_routing: format!(
                            "Redirected by RuleSet '{rs_name}' (rule: {rule_name})"
                        ),
                        rule_condition: redir_cond,
                        origin_group: None,
                        origin_path: None,
                        origin_fqdn: None,
                        origin_host_header: None,
                        origin_ip: None,
                        origin_resolution_status: format!(
                            "No Origin (Redirect Only -> {target_desc})"
                        ),
                        resolved_at_utc: None,
                        state,
                        raw_origin_target: None,
                        private_link_note: None,
                    });
                }
            }
        }

        // Default *.azurefd.net domain with zero linked routes
        if !default_domain_routed && let Some(def_fqdn) = ep_default_fqdn {
            let (origin_routing_lbl, no_origin_reason) = if ep_routes.is_empty() {
                ("No Route", "No Origin (No Routes on Endpoint)")
            } else {
                (
                    "Default Domain Unlinked",
                    "No Origin (linkToDefaultDomain=Disabled)",
                )
            };
            let state = if !ep_enabled {
                "Disabled (Endpoint)"
            } else {
                "Disabled (No Route)"
            };
            out.push(FrontDoorRouteRecord {
                subscription_id: details.row.subscription_id.clone(),
                subscription_name: sub_name.map(str::to_owned),
                resource_group: details.row.resource_group.clone(),
                front_door_name: details.row.name.clone(),
                sku: sku_name.to_owned(),
                endpoint_name: Some(ep.name.clone()),
                fqdn: def_fqdn,
                fqdn_type: "Default (*.azurefd.net)".to_owned(),
                patterns: "-".to_owned(),
                accepted_protocols: "-".to_owned(),
                route: "-".to_owned(),
                origin_routing: origin_routing_lbl.to_owned(),
                rule_condition: None,
                origin_group: None,
                origin_path: None,
                origin_fqdn: None,
                origin_host_header: None,
                origin_ip: None,
                origin_resolution_status: no_origin_reason.to_owned(),
                resolved_at_utc: None,
                state: state.to_owned(),
                raw_origin_target: None,
                private_link_note: None,
            });
        }
    }

    // Custom domains defined on the profile but not associated with any route
    for (cd_id_norm, (fqdn, dom_disabled)) in &custom_domains_by_id {
        if routed_custom_domain_ids.contains(cd_id_norm) {
            continue;
        }
        let state = dom_disabled
            .clone()
            .unwrap_or_else(|| "Disabled (No Route)".to_owned());
        out.push(FrontDoorRouteRecord {
            subscription_id: details.row.subscription_id.clone(),
            subscription_name: sub_name.map(str::to_owned),
            resource_group: details.row.resource_group.clone(),
            front_door_name: details.row.name.clone(),
            sku: sku_name.to_owned(),
            endpoint_name: None,
            fqdn: fqdn.clone(),
            fqdn_type: "Custom Domain".to_owned(),
            patterns: "-".to_owned(),
            accepted_protocols: "-".to_owned(),
            route: "-".to_owned(),
            origin_routing: "No Route".to_owned(),
            rule_condition: None,
            origin_group: None,
            origin_path: None,
            origin_fqdn: None,
            origin_host_header: None,
            origin_ip: None,
            origin_resolution_status: "No Origin (Unassociated Custom Domain)".to_owned(),
            resolved_at_utc: None,
            state,
            raw_origin_target: None,
            private_link_note: None,
        });
    }

    // Azure Public DNS CNAME aliases pointing to this Front Door profile without customDomain onboarding
    let mut seen_unonboarded = HashSet::new();
    for target_host in &all_profile_hosts_for_cname {
        for alias in dns.cname_aliases_for(target_host) {
            if !known_profile_fqdns.contains(&alias) && seen_unonboarded.insert(alias.clone()) {
                out.push(FrontDoorRouteRecord {
                    subscription_id: details.row.subscription_id.clone(),
                    subscription_name: sub_name.map(str::to_owned),
                    resource_group: details.row.resource_group.clone(),
                    front_door_name: details.row.name.clone(),
                    sku: sku_name.to_owned(),
                    endpoint_name: None,
                    fqdn: alias,
                    fqdn_type: "DNS CNAME Alias".to_owned(),
                    patterns: "-".to_owned(),
                    accepted_protocols: "-".to_owned(),
                    route: "-".to_owned(),
                    origin_routing: format!("No Route (CNAME -> {target_host})"),
                    rule_condition: None,
                    origin_group: None,
                    origin_path: None,
                    origin_fqdn: None,
                    origin_host_header: None,
                    origin_ip: None,
                    origin_resolution_status: "No Origin (Dangling/Unonboarded CNAME)".to_owned(),
                    resolved_at_utc: None,
                    state: "Disabled (Unonboarded Domain)".to_owned(),
                    raw_origin_target: None,
                    private_link_note: None,
                });
            }
        }
    }
}

/// Emits one row per origin of the origin group `og_id_norm` (or a single `No Origin (Empty Origin
/// Group)` row), resolving the per-origin `State` from the endpoint/route/rule/origin/domain flags.
#[allow(clippy::too_many_arguments)]
fn emit_afd_origin_group_rows(
    details: &AfdProfileDetails,
    sku_name: &str,
    sub_name: Option<&str>,
    ep_name: &str,
    fqdn: &str,
    fqdn_type: &str,
    patterns: &str,
    accepted_protocols: &str,
    route_name: &str,
    origin_routing: &str,
    rule_condition: Option<&str>,
    og_id_norm: &str,
    origin_path: Option<&str>,
    ep_enabled: bool,
    route_enabled: bool,
    rule_enabled: bool,
    dom_disabled: Option<&str>,
    out: &mut Vec<FrontDoorRouteRecord>,
) {
    let Some((og_name, origins)) = details.origin_groups.get(og_id_norm) else {
        let state = compute_composite_state(
            dom_disabled,
            ep_enabled,
            "Endpoint",
            route_enabled,
            rule_enabled,
            true,
        );
        out.push(FrontDoorRouteRecord {
            subscription_id: details.row.subscription_id.clone(),
            subscription_name: sub_name.map(str::to_owned),
            resource_group: details.row.resource_group.clone(),
            front_door_name: details.row.name.clone(),
            sku: sku_name.to_owned(),
            endpoint_name: Some(ep_name.to_owned()),
            fqdn: fqdn.to_owned(),
            fqdn_type: fqdn_type.to_owned(),
            patterns: patterns.to_owned(),
            accepted_protocols: accepted_protocols.to_owned(),
            route: route_name.to_owned(),
            origin_routing: origin_routing.to_owned(),
            rule_condition: rule_condition.map(str::to_owned),
            origin_group: og_id_norm.rsplit('/').next().map(str::to_owned),
            origin_path: origin_path.map(str::to_owned),
            origin_fqdn: None,
            origin_host_header: None,
            origin_ip: None,
            origin_resolution_status: "No Origin (Missing Origin Group)".to_owned(),
            resolved_at_utc: None,
            state,
            raw_origin_target: None,
            private_link_note: None,
        });
        return;
    };

    if origins.is_empty() {
        let state = compute_composite_state(
            dom_disabled,
            ep_enabled,
            "Endpoint",
            route_enabled,
            rule_enabled,
            true,
        );
        out.push(FrontDoorRouteRecord {
            subscription_id: details.row.subscription_id.clone(),
            subscription_name: sub_name.map(str::to_owned),
            resource_group: details.row.resource_group.clone(),
            front_door_name: details.row.name.clone(),
            sku: sku_name.to_owned(),
            endpoint_name: Some(ep_name.to_owned()),
            fqdn: fqdn.to_owned(),
            fqdn_type: fqdn_type.to_owned(),
            patterns: patterns.to_owned(),
            accepted_protocols: accepted_protocols.to_owned(),
            route: route_name.to_owned(),
            origin_routing: origin_routing.to_owned(),
            rule_condition: rule_condition.map(str::to_owned),
            origin_group: Some(og_name.clone()),
            origin_path: origin_path.map(str::to_owned),
            origin_fqdn: None,
            origin_host_header: None,
            origin_ip: None,
            origin_resolution_status: "No Origin (Empty Origin Group)".to_owned(),
            resolved_at_utc: None,
            state,
            raw_origin_target: None,
            private_link_note: None,
        });
        return;
    }

    for origin in origins {
        let origin_enabled = !origin
            .properties
            .enabled_state
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"));
        let state = compute_composite_state(
            dom_disabled,
            ep_enabled,
            "Endpoint",
            route_enabled,
            rule_enabled,
            origin_enabled,
        );
        let raw_target = origin
            .properties
            .host_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let host_header = origin
            .properties
            .origin_host_header
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let pl_note = format_afd_private_link_note(
            origin.properties.shared_private_link_resource.as_ref(),
        );
        let initial_status = if raw_target.is_some() {
            "Pending DNS".to_owned()
        } else {
            "No Origin (Blank Origin Hostname)".to_owned()
        };

        out.push(FrontDoorRouteRecord {
            subscription_id: details.row.subscription_id.clone(),
            subscription_name: sub_name.map(str::to_owned),
            resource_group: details.row.resource_group.clone(),
            front_door_name: details.row.name.clone(),
            sku: sku_name.to_owned(),
            endpoint_name: Some(ep_name.to_owned()),
            fqdn: fqdn.to_owned(),
            fqdn_type: fqdn_type.to_owned(),
            patterns: patterns.to_owned(),
            accepted_protocols: accepted_protocols.to_owned(),
            route: route_name.to_owned(),
            origin_routing: origin_routing.to_owned(),
            rule_condition: rule_condition.map(str::to_owned),
            origin_group: Some(og_name.clone()),
            origin_path: origin_path.map(str::to_owned),
            origin_fqdn: None,
            origin_host_header: host_header,
            origin_ip: None,
            origin_resolution_status: initial_status,
            resolved_at_utc: None,
            state,
            raw_origin_target: raw_target,
            private_link_note: pl_note,
        });
    }
}

/// Classic profiles already migrated to Standard/Premium (or being deleted) are never reported.
fn is_classic_front_door_migrated_or_deleting(props: &Value) -> bool {
    if props
        .get("resourceState")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("Migrated") || s.eq_ignore_ascii_case("Deleting"))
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

fn is_classic_front_door_disabled(props: &Value) -> bool {
    props
        .get("enabledState")
        .and_then(Value::as_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
        || props
            .get("resourceState")
            .and_then(Value::as_str)
            .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
}

#[cfg(test)]
fn is_classic_front_door_inactive_or_migrated(props: &Value) -> bool {
    is_classic_front_door_migrated_or_deleting(props) || is_classic_front_door_disabled(props)
}

/// ARG may omit the `rulesEngines` collection; a REST fetch is needed only when a routing rule
/// references a rules engine and none was projected.
fn classic_needs_rules_engines_fetch(props: &Value) -> bool {
    if is_classic_front_door_migrated_or_deleting(props) {
        return false;
    }
    if props
        .get("rulesEngines")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        return false;
    }
    props
        .get("routingRules")
        .and_then(Value::as_array)
        .is_some_and(|rules| {
            rules.iter().any(|r| {
                r.pointer("/properties/rulesEngine/id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| !id.trim().is_empty())
            })
        })
}

fn process_classic_front_door(
    ctx: &EnumerationContext,
    dns: &DnsIndex,
    row: FrontDoorRow,
    records: &mut Vec<ExposureRecord>,
    fd_routes: &mut Vec<FrontDoorRouteRecord>,
    origin_index: &mut FrontDoorOriginIndex,
) {
    // Strictly ignore Classic Front Doors that have already been migrated to Standard/Premium (or are deleting).
    if is_classic_front_door_migrated_or_deleting(&row.properties) {
        return;
    }

    let profile_disabled = is_classic_front_door_disabled(&row.properties);
    let sub_name = ctx.subscription_name(&row.subscription_id);

    // Populate Public Exposure and AppGW exclusion index ONLY for active (non-disabled) Classic Front Doors.
    if !profile_disabled {
        if let Some(pools) = row.properties.get("backendPools").and_then(Value::as_array) {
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
                        if let Some(pl_id) =
                            props.get("privateLinkResourceId").and_then(Value::as_str)
                        {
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

    build_classic_route_records(
        &row,
        !profile_disabled,
        sub_name.as_deref(),
        dns,
        fd_routes,
    );
}

#[derive(Debug, Clone)]
struct ClassicBackendInfo {
    address: Option<String>,
    host_header: Option<String>,
    enabled: bool,
    private_link_note: Option<String>,
}

#[derive(Debug, Clone)]
struct ClassicEngineOverride {
    rule_name: String,
    pool_id_norm: String,
    condition: Option<String>,
    raw_conditions: Vec<Value>,
}

#[derive(Debug, Clone)]
struct ClassicEngineDetails {
    name: String,
    overrides: Vec<ClassicEngineOverride>,
}

/// Classic counterpart of [`build_afd_route_records`]: routing rules play the role of routes
/// (frontend endpoints + patterns + accepted protocols), backend pools the role of origin groups,
/// and rules engines the role of Rule Sets (they can override the backend pool or redirect).
#[allow(clippy::too_many_lines)]
fn build_classic_route_records(
    row: &FrontDoorRow,
    profile_enabled: bool,
    sub_name: Option<&str>,
    dns: &DnsIndex,
    out: &mut Vec<FrontDoorRouteRecord>,
) {
    // 1. Index frontendEndpoints: normalized ID -> (fe_name, fqdn, fqdn_type)
    let mut frontends_by_id: HashMap<String, (String, String, &'static str)> = HashMap::new();
    let mut known_fqdns: HashSet<String> = HashSet::new();
    let mut all_hosts_for_cname: Vec<String> = Vec::new();

    if let Some(frontends) = row
        .properties
        .get("frontendEndpoints")
        .and_then(Value::as_array)
    {
        for fe in frontends {
            let fe_name = fe
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("frontend")
                .to_owned();
            let fe_id = fe
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{}/frontendEndpoints/{fe_name}", row.id));
            let host = fe
                .pointer("/properties/hostName")
                .or_else(|| fe.get("hostName"))
                .and_then(Value::as_str)
                .and_then(normalize_fqdn);
            if let Some(fqdn) = host {
                let fqdn_type = if fqdn.ends_with(".azurefd.net") {
                    "Default (*.azurefd.net)"
                } else {
                    "Custom Domain"
                };
                known_fqdns.insert(fqdn.clone());
                all_hosts_for_cname.push(fqdn.clone());
                frontends_by_id.insert(normalize_resource_id(&fe_id), (fe_name, fqdn, fqdn_type));
            }
        }
    }

    // 2. Index backendPools: normalized ID -> (pool_name, Vec<ClassicBackendInfo>)
    let mut pools_by_id: HashMap<String, (String, Vec<ClassicBackendInfo>)> = HashMap::new();
    if let Some(pools) = row.properties.get("backendPools").and_then(Value::as_array) {
        for pool in pools {
            let pool_name = pool
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("backendPool")
                .to_owned();
            let pool_id = pool
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{}/backendPools/{pool_name}", row.id));

            let mut backends_info = Vec::new();
            if let Some(backends) = pool
                .pointer("/properties/backends")
                .or_else(|| pool.get("backends"))
                .and_then(Value::as_array)
            {
                for b in backends {
                    let props = b.get("properties").unwrap_or(b);
                    let enabled = !props
                        .get("enabledState")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"));
                    let address = props
                        .get("address")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let host_header = props
                        .get("backendHostHeader")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    let pl_note = props
                        .get("privateLinkResourceId")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|_| {
                            match props
                                .get("privateLinkLocation")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                Some(loc) => format!("Private Link ({loc})"),
                                None => "Private Link".to_owned(),
                            }
                        });
                    backends_info.push(ClassicBackendInfo {
                        address,
                        host_header,
                        enabled,
                        private_link_note: pl_note,
                    });
                }
            }
            pools_by_id.insert(normalize_resource_id(&pool_id), (pool_name, backends_info));
        }
    }

    // 3. Index Classic rulesEngines: normalized ID -> ClassicEngineDetails
    let mut engines_by_id: HashMap<String, ClassicEngineDetails> = HashMap::new();
    if let Some(engines) = row.properties.get("rulesEngines").and_then(Value::as_array) {
        for eng in engines {
            let eng_name = eng
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("rulesEngine")
                .to_owned();
            let eng_id = eng
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{}/rulesEngines/{eng_name}", row.id));

            let mut overrides = Vec::new();
            if let Some(erules) = eng
                .pointer("/properties/rules")
                .or_else(|| eng.get("rules"))
                .and_then(Value::as_array)
            {
                for erule in erules {
                    let erule_name = erule
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("rule")
                        .to_owned();
                    if let Some(pool_id) = erule
                        .pointer("/action/routeConfigurationOverride/backendPool/id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let raw_conds = erule
                            .get("matchConditions")
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        let cond = summarize_classic_conditions(Some(&raw_conds));
                        overrides.push(ClassicEngineOverride {
                            rule_name: erule_name,
                            pool_id_norm: normalize_resource_id(pool_id),
                            condition: cond,
                            raw_conditions: raw_conds,
                        });
                    }
                }
            }
            engines_by_id.insert(
                normalize_resource_id(&eng_id),
                ClassicEngineDetails {
                    name: eng_name,
                    overrides,
                },
            );
        }
    }

    // 4. Walk routingRules
    let mut routed_fe_ids: HashSet<String> = HashSet::new();
    if let Some(routing_rules) = row.properties.get("routingRules").and_then(Value::as_array) {
        for rrule in routing_rules {
            let rrule_name = rrule
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("routingRule");
            let rprops = rrule.get("properties").unwrap_or(rrule);
            let rrule_enabled = !rprops
                .get("enabledState")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"));

            let mut rule_frontends: Vec<(String, String, &'static str)> = Vec::new();
            if let Some(fe_refs) = rprops.get("frontendEndpoints").and_then(Value::as_array) {
                for fe_ref in fe_refs {
                    if let Some(fe_id) = fe_ref.get("id").and_then(Value::as_str) {
                        let fe_id_norm = normalize_resource_id(fe_id);
                        if let Some((fe_name, fqdn, fqdn_type)) = frontends_by_id.get(&fe_id_norm) {
                            routed_fe_ids.insert(fe_id_norm);
                            rule_frontends.push((fe_name.clone(), fqdn.clone(), *fqdn_type));
                        }
                    }
                }
            }
            if rule_frontends.is_empty() {
                continue;
            }

            let accepted_protocols: Vec<String> = rprops
                .get("acceptedProtocols")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let route_protocols = format_route_protocols(&accepted_protocols, None);

            let patterns: Vec<String> = rprops
                .get("patternsToMatch")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let route_patterns = format_route_patterns(&patterns);
            let custom_fwd_path = normalize_origin_path(
                rprops
                    .pointer("/routeConfiguration/customForwardingPath")
                    .and_then(Value::as_str),
            );

            let primary_pool_norm = rprops
                .pointer("/routeConfiguration/backendPool/id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(normalize_resource_id);
            let is_redirect = rprops
                .pointer("/routeConfiguration/@odata.type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.to_ascii_lowercase().contains("redirectconfiguration"));
            let redirect_target = if is_redirect {
                let h = rprops
                    .pointer("/routeConfiguration/customHost")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let p = rprops
                    .pointer("/routeConfiguration/customPath")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let rproto = rprops
                    .pointer("/routeConfiguration/redirectProtocol")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !h.is_empty() || !p.is_empty() {
                    Some(format!("{h}{p}"))
                } else if rproto.eq_ignore_ascii_case("HttpsOnly") {
                    Some("HTTPS".to_owned())
                } else {
                    Some(String::new())
                }
            } else {
                None
            };

            let engine_overrides = rprops
                .pointer("/rulesEngine/id")
                .and_then(Value::as_str)
                .and_then(|id| engines_by_id.get(&normalize_resource_id(id)));

            for (fe_name, fqdn, fqdn_type) in &rule_frontends {
                let mut grouped_classic_overrides: Vec<GroupedRuleOverride> = Vec::new();
                if let Some(eng) = engine_overrides {
                    for ov in &eng.overrides {
                        if classic_rule_matches_fqdn_and_route(&ov.raw_conditions, fqdn, &patterns)
                        {
                            push_grouped_rule_override(
                                &mut grouped_classic_overrides,
                                &eng.name,
                                &ov.pool_id_norm,
                                true,
                                &ov.rule_name,
                                ov.condition.clone(),
                            );
                        }
                    }
                }

                if let Some(ref pool_id_norm) = primary_pool_norm {
                    emit_classic_pool_rows(
                        row,
                        sub_name,
                        fe_name,
                        fqdn,
                        fqdn_type,
                        &route_patterns,
                        &route_protocols,
                        rrule_name,
                        "Default (Route)",
                        None,
                        pool_id_norm,
                        custom_fwd_path.as_deref(),
                        &pools_by_id,
                        profile_enabled,
                        rrule_enabled,
                        out,
                    );
                } else if grouped_classic_overrides.is_empty() {
                    let status = match redirect_target.as_deref() {
                        Some(t) if !t.is_empty() => format!("No Origin (Redirect Only -> {t})"),
                        Some(_) => "No Origin (Redirect Only)".to_owned(),
                        None => "No Origin (Unassigned Backend Pool)".to_owned(),
                    };
                    let state = compute_composite_state(
                        None,
                        profile_enabled,
                        "Profile",
                        rrule_enabled,
                        true,
                        true,
                    );
                    out.push(FrontDoorRouteRecord {
                        subscription_id: row.subscription_id.clone(),
                        subscription_name: sub_name.map(str::to_owned),
                        resource_group: row.resource_group.clone(),
                        front_door_name: row.name.clone(),
                        sku: "Classic".to_owned(),
                        endpoint_name: Some(fe_name.clone()),
                        fqdn: fqdn.clone(),
                        fqdn_type: (*fqdn_type).to_owned(),
                        patterns: route_patterns.clone(),
                        accepted_protocols: route_protocols.clone(),
                        route: rrule_name.to_owned(),
                        origin_routing: if is_redirect {
                            "Redirect Only (Route)".to_owned()
                        } else {
                            "Default (Route)".to_owned()
                        },
                        rule_condition: None,
                        origin_group: None,
                        origin_path: None,
                        origin_fqdn: None,
                        origin_host_header: None,
                        origin_ip: None,
                        origin_resolution_status: status,
                        resolved_at_utc: None,
                        state,
                        raw_origin_target: None,
                        private_link_note: None,
                    });
                }

                for grp in &grouped_classic_overrides {
                    let origin_routing = grp.origin_routing_label();
                    let rule_cond = grp.combined_condition();
                    emit_classic_pool_rows(
                        row,
                        sub_name,
                        fe_name,
                        fqdn,
                        fqdn_type,
                        &route_patterns,
                        &route_protocols,
                        rrule_name,
                        &origin_routing,
                        rule_cond.as_deref(),
                        &grp.og_id_norm,
                        custom_fwd_path.as_deref(),
                        &pools_by_id,
                        profile_enabled,
                        rrule_enabled,
                        out,
                    );
                }
            }
        }
    }

    // 5. Unrouted Classic frontendEndpoints (including default *.azurefd.net)
    for (fe_id_norm, (fe_name, fqdn, fqdn_type)) in &frontends_by_id {
        if routed_fe_ids.contains(fe_id_norm) {
            continue;
        }
        let state = if !profile_enabled {
            "Disabled (Profile)"
        } else {
            "Disabled (No Route)"
        };
        out.push(FrontDoorRouteRecord {
            subscription_id: row.subscription_id.clone(),
            subscription_name: sub_name.map(str::to_owned),
            resource_group: row.resource_group.clone(),
            front_door_name: row.name.clone(),
            sku: "Classic".to_owned(),
            endpoint_name: Some(fe_name.clone()),
            fqdn: fqdn.clone(),
            fqdn_type: (*fqdn_type).to_owned(),
            patterns: "-".to_owned(),
            accepted_protocols: "-".to_owned(),
            route: "-".to_owned(),
            origin_routing: "No Route".to_owned(),
            rule_condition: None,
            origin_group: None,
            origin_path: None,
            origin_fqdn: None,
            origin_host_header: None,
            origin_ip: None,
            origin_resolution_status: "No Origin (Unrouted Frontend)".to_owned(),
            resolved_at_utc: None,
            state: state.to_owned(),
            raw_origin_target: None,
            private_link_note: None,
        });
    }

    // 6. Dangling / unonboarded Azure DNS CNAMEs targeting Classic Front Door
    let mut seen_unonboarded = HashSet::new();
    for target_host in &all_hosts_for_cname {
        for alias in dns.cname_aliases_for(target_host) {
            if !known_fqdns.contains(&alias) && seen_unonboarded.insert(alias.clone()) {
                out.push(FrontDoorRouteRecord {
                    subscription_id: row.subscription_id.clone(),
                    subscription_name: sub_name.map(str::to_owned),
                    resource_group: row.resource_group.clone(),
                    front_door_name: row.name.clone(),
                    sku: "Classic".to_owned(),
                    endpoint_name: None,
                    fqdn: alias,
                    fqdn_type: "DNS CNAME Alias".to_owned(),
                    patterns: "-".to_owned(),
                    accepted_protocols: "-".to_owned(),
                    route: "-".to_owned(),
                    origin_routing: format!("No Route (CNAME -> {target_host})"),
                    rule_condition: None,
                    origin_group: None,
                    origin_path: None,
                    origin_fqdn: None,
                    origin_host_header: None,
                    origin_ip: None,
                    origin_resolution_status: "No Origin (Dangling/Unonboarded CNAME)".to_owned(),
                    resolved_at_utc: None,
                    state: "Disabled (Unonboarded Domain)".to_owned(),
                    raw_origin_target: None,
                    private_link_note: None,
                });
            }
        }
    }
}

/// Emits one row per backend of a Classic backend pool (see [`emit_afd_origin_group_rows`]).
#[allow(clippy::too_many_arguments)]
fn emit_classic_pool_rows(
    row: &FrontDoorRow,
    sub_name: Option<&str>,
    fe_name: &str,
    fqdn: &str,
    fqdn_type: &str,
    patterns: &str,
    accepted_protocols: &str,
    route_name: &str,
    origin_routing: &str,
    rule_condition: Option<&str>,
    pool_id_norm: &str,
    origin_path: Option<&str>,
    pools_by_id: &HashMap<String, (String, Vec<ClassicBackendInfo>)>,
    profile_enabled: bool,
    route_enabled: bool,
    out: &mut Vec<FrontDoorRouteRecord>,
) {
    let Some((pool_name, backends)) = pools_by_id.get(pool_id_norm) else {
        let state = compute_composite_state(
            None,
            profile_enabled,
            "Profile",
            route_enabled,
            true,
            true,
        );
        out.push(FrontDoorRouteRecord {
            subscription_id: row.subscription_id.clone(),
            subscription_name: sub_name.map(str::to_owned),
            resource_group: row.resource_group.clone(),
            front_door_name: row.name.clone(),
            sku: "Classic".to_owned(),
            endpoint_name: Some(fe_name.to_owned()),
            fqdn: fqdn.to_owned(),
            fqdn_type: fqdn_type.to_owned(),
            patterns: patterns.to_owned(),
            accepted_protocols: accepted_protocols.to_owned(),
            route: route_name.to_owned(),
            origin_routing: origin_routing.to_owned(),
            rule_condition: rule_condition.map(str::to_owned),
            origin_group: pool_id_norm.rsplit('/').next().map(str::to_owned),
            origin_path: origin_path.map(str::to_owned),
            origin_fqdn: None,
            origin_host_header: None,
            origin_ip: None,
            origin_resolution_status: "No Origin (Missing Backend Pool)".to_owned(),
            resolved_at_utc: None,
            state,
            raw_origin_target: None,
            private_link_note: None,
        });
        return;
    };

    if backends.is_empty() {
        let state = compute_composite_state(
            None,
            profile_enabled,
            "Profile",
            route_enabled,
            true,
            true,
        );
        out.push(FrontDoorRouteRecord {
            subscription_id: row.subscription_id.clone(),
            subscription_name: sub_name.map(str::to_owned),
            resource_group: row.resource_group.clone(),
            front_door_name: row.name.clone(),
            sku: "Classic".to_owned(),
            endpoint_name: Some(fe_name.to_owned()),
            fqdn: fqdn.to_owned(),
            fqdn_type: fqdn_type.to_owned(),
            patterns: patterns.to_owned(),
            accepted_protocols: accepted_protocols.to_owned(),
            route: route_name.to_owned(),
            origin_routing: origin_routing.to_owned(),
            rule_condition: rule_condition.map(str::to_owned),
            origin_group: Some(pool_name.clone()),
            origin_path: origin_path.map(str::to_owned),
            origin_fqdn: None,
            origin_host_header: None,
            origin_ip: None,
            origin_resolution_status: "No Origin (Empty Backend Pool)".to_owned(),
            resolved_at_utc: None,
            state,
            raw_origin_target: None,
            private_link_note: None,
        });
        return;
    }

    for backend in backends {
        let state = compute_composite_state(
            None,
            profile_enabled,
            "Profile",
            route_enabled,
            true,
            backend.enabled,
        );
        let initial_status = if backend.address.is_some() {
            "Pending DNS".to_owned()
        } else {
            "No Origin (Blank Backend Address)".to_owned()
        };
        out.push(FrontDoorRouteRecord {
            subscription_id: row.subscription_id.clone(),
            subscription_name: sub_name.map(str::to_owned),
            resource_group: row.resource_group.clone(),
            front_door_name: row.name.clone(),
            sku: "Classic".to_owned(),
            endpoint_name: Some(fe_name.to_owned()),
            fqdn: fqdn.to_owned(),
            fqdn_type: fqdn_type.to_owned(),
            patterns: patterns.to_owned(),
            accepted_protocols: accepted_protocols.to_owned(),
            route: route_name.to_owned(),
            origin_routing: origin_routing.to_owned(),
            rule_condition: rule_condition.map(str::to_owned),
            origin_group: Some(pool_name.clone()),
            origin_path: origin_path.map(str::to_owned),
            origin_fqdn: None,
            origin_host_header: backend.host_header.clone(),
            origin_ip: None,
            origin_resolution_status: initial_status,
            resolved_at_utc: None,
            state,
            raw_origin_target: backend.address.clone(),
            private_link_note: backend.private_link_note.clone(),
        });
    }
}

/// Rules of one Rule Set that redirect traffic to the same origin group, collapsed into a single
/// set of output rows (`rule_names` / `rule_conditions` keep the individual rules).
#[derive(Debug, Clone)]
struct GroupedRuleOverride {
    rs_name: String,
    og_id_norm: String,
    rule_enabled: bool,
    rule_names: Vec<String>,
    rule_conditions: Vec<(String, Option<String>)>,
}

impl GroupedRuleOverride {
    fn origin_routing_label(&self) -> String {
        let prefix = if self.rule_names.len() == 1 {
            "rule"
        } else {
            "rules"
        };
        format!(
            "Changed by RuleSet '{}' ({prefix}: {})",
            self.rs_name,
            self.rule_names.join(", ")
        )
    }

    fn combined_condition(&self) -> Option<String> {
        if self.rule_conditions.len() <= 1 {
            return self.rule_conditions.first().and_then(|(_, c)| c.clone());
        }
        let parts: Vec<String> = self
            .rule_conditions
            .iter()
            .filter_map(|(rname, c_opt)| c_opt.as_ref().map(|c| format!("[{rname}] {c}")))
            .collect();
        (!parts.is_empty()).then(|| parts.join(" | "))
    }
}

fn push_grouped_rule_override(
    groups: &mut Vec<GroupedRuleOverride>,
    rs_name: &str,
    og_id_norm: &str,
    rule_enabled: bool,
    rule_name: &str,
    condition: Option<String>,
) {
    if let Some(existing) = groups.iter_mut().find(|g| {
        g.rs_name.eq_ignore_ascii_case(rs_name)
            && g.og_id_norm == og_id_norm
            && g.rule_enabled == rule_enabled
    }) {
        if !existing.rule_names.iter().any(|n| n == rule_name) {
            existing.rule_names.push(rule_name.to_owned());
        }
        existing.rule_conditions.push((rule_name.to_owned(), condition));
    } else {
        groups.push(GroupedRuleOverride {
            rs_name: rs_name.to_owned(),
            og_id_norm: og_id_norm.to_owned(),
            rule_enabled,
            rule_names: vec![rule_name.to_owned()],
            rule_conditions: vec![(rule_name.to_owned(), condition)],
        });
    }
}

/// Portal-style "Accepted protocols"; an empty list defaults to both, like ARM does.
fn format_route_protocols(protocols: &[String], https_redirect: Option<&str>) -> String {
    let has_http = protocols.iter().any(|p| p.eq_ignore_ascii_case("Http"));
    let has_https = protocols.iter().any(|p| p.eq_ignore_ascii_case("Https"));
    let redir_https = https_redirect.is_some_and(|s| s.eq_ignore_ascii_case("Enabled"));

    match (has_http, has_https) {
        (true, true) if redir_https => "HTTP, HTTPS (HTTPS Redirect)".to_owned(),
        (true, true) => "HTTP, HTTPS".to_owned(),
        (false, true) => "HTTPS".to_owned(),
        (true, false) => "HTTP".to_owned(),
        (false, false) => "HTTP, HTTPS".to_owned(),
    }
}

/// Portal-style "Patterns to match"; an empty list means every path.
fn format_route_patterns(patterns: &[String]) -> String {
    if patterns.is_empty() {
        "/*".to_owned()
    } else {
        patterns.join(", ")
    }
}

fn normalize_origin_path(origin_path: Option<&str>) -> Option<String> {
    origin_path
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "/")
        .map(str::to_owned)
}

/// Collapses every enable/validation flag along the path into the single `State` column; the
/// outermost failing layer wins (profile/endpoint > domain validation > route > rule > origin).
fn compute_composite_state(
    domain_disabled: Option<&str>,
    parent_enabled: bool,
    parent_label: &str,
    route_enabled: bool,
    rule_enabled: bool,
    origin_enabled: bool,
) -> String {
    if !parent_enabled {
        format!("Disabled ({parent_label})")
    } else if let Some(dom_msg) = domain_disabled {
        dom_msg.to_owned()
    } else if !route_enabled {
        "Disabled (Route)".to_owned()
    } else if !rule_enabled {
        "Disabled (Rule)".to_owned()
    } else if !origin_enabled {
        "Disabled (Origin)".to_owned()
    } else {
        "Active".to_owned()
    }
}

fn format_afd_private_link_note(spl: Option<&SharedPrivateLinkResource>) -> Option<String> {
    let spl = spl?;
    let pl_id = spl.private_link.as_ref()?.id.as_deref()?.trim();
    if pl_id.is_empty() {
        return None;
    }
    let status = spl.status.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let loc = spl
        .private_link_location
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    Some(match (status, loc) {
        (Some(st), Some(l)) => format!("Private Link ({st}, {l})"),
        (Some(st), None) => format!("Private Link ({st})"),
        (None, Some(l)) => format!("Private Link ({l})"),
        (None, None) => "Private Link".to_owned(),
    })
}

fn format_afd_redirect_target(params: &Value) -> String {
    let proto = params
        .get("destinationProtocol")
        .and_then(Value::as_str)
        .unwrap_or("");
    let host = params
        .get("customHostname")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let path = params
        .get("customPath")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");

    if !host.is_empty() {
        let scheme = if proto.eq_ignore_ascii_case("Https") {
            "https://"
        } else if proto.eq_ignore_ascii_case("Http") {
            "http://"
        } else {
            ""
        };
        format!("{scheme}{host}{path}")
    } else if !path.is_empty() {
        path.to_owned()
    } else if proto.eq_ignore_ascii_case("Https") {
        "HTTPS".to_owned()
    } else if proto.eq_ignore_ascii_case("Http") {
        "HTTP".to_owned()
    } else {
        "Redirect".to_owned()
    }
}

/// Returns `false` when a rule's static `HostName` / `RequestHeader[Host]`, `UrlPath`, or
/// full-URL `RequestUri` condition is provably impossible for `(fqdn, route_patterns)`.
fn afd_rule_matches_fqdn_and_route(
    conditions: &[AfdRuleCondition],
    fqdn: &str,
    route_patterns: &[String],
) -> bool {
    let fqdn_norm = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();

    for cond in conditions {
        let op = cond
            .parameters
            .get("operator")
            .and_then(Value::as_str)
            .unwrap_or("");
        let negate = cond
            .parameters
            .get("negateCondition")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let selector = cond
            .parameters
            .get("selector")
            .and_then(Value::as_str)
            .map(str::trim);
        let values: Vec<&str> = cond
            .parameters
            .get("matchValues")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        let is_host_cond = cond.name.eq_ignore_ascii_case("HostName")
            || (cond.name.eq_ignore_ascii_case("RequestHeader")
                && selector.is_some_and(|s| s.eq_ignore_ascii_case("Host")));
        if is_host_cond {
            if eval_host_condition(&fqdn_norm, op, negate, &values) == Some(false) {
                return false;
            }
            continue;
        }

        if !negate && !values.is_empty() {
            if cond.name.eq_ignore_ascii_case("UrlPath") {
                if op.eq_ignore_ascii_case("BeginsWith")
                    && !values
                        .iter()
                        .any(|v| path_prefix_compatible_with_route(v, route_patterns))
                {
                    return false;
                }
                if op.eq_ignore_ascii_case("Equal")
                    && !values
                        .iter()
                        .any(|v| exact_path_compatible_with_route(v, route_patterns))
                {
                    return false;
                }
            } else if cond.name.eq_ignore_ascii_case("RequestUri")
                && (op.eq_ignore_ascii_case("BeginsWith") || op.eq_ignore_ascii_case("Equal"))
            {
                let parsed: Vec<Option<(String, Option<String>)>> = values
                    .iter()
                    .map(|v| parse_http_url_host_and_path(v))
                    .collect();
                if parsed.iter().all(Option::is_some) {
                    let any_match = parsed.into_iter().flatten().any(|(url_host, url_path_opt)| {
                        match url_path_opt {
                            Some(url_path) => {
                                if url_host != fqdn_norm {
                                    return false;
                                }
                                if op.eq_ignore_ascii_case("BeginsWith") {
                                    path_prefix_compatible_with_route(&url_path, route_patterns)
                                } else {
                                    exact_path_compatible_with_route(&url_path, route_patterns)
                                }
                            }
                            None => {
                                if op.eq_ignore_ascii_case("BeginsWith") {
                                    fqdn_norm.starts_with(&url_host)
                                } else {
                                    fqdn_norm == url_host
                                }
                            }
                        }
                    });
                    if !any_match {
                        return false;
                    }
                }
            }
        }
    }

    true
}

/// Returns `true` when every condition on an already-matched rule is guaranteed to hold for
/// 100% of runtime requests to `fqdn` (e.g. `conditions == []` or `Host == fqdn` only).
fn afd_rule_is_exhaustive_for_fqdn(conditions: &[AfdRuleCondition], fqdn: &str) -> bool {
    let fqdn_norm = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    for cond in conditions {
        let op = cond
            .parameters
            .get("operator")
            .and_then(Value::as_str)
            .unwrap_or("");
        let negate = cond
            .parameters
            .get("negateCondition")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let selector = cond
            .parameters
            .get("selector")
            .and_then(Value::as_str)
            .map(str::trim);
        let values: Vec<&str> = cond
            .parameters
            .get("matchValues")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        let is_host_cond = cond.name.eq_ignore_ascii_case("HostName")
            || (cond.name.eq_ignore_ascii_case("RequestHeader")
                && selector.is_some_and(|s| s.eq_ignore_ascii_case("Host")));
        if is_host_cond {
            if eval_host_condition(&fqdn_norm, op, negate, &values) != Some(true) {
                return false;
            }
            continue;
        }

        if (cond.name.eq_ignore_ascii_case("UrlPath")
            || cond.name.eq_ignore_ascii_case("RequestUri"))
            && op.eq_ignore_ascii_case("Any")
            && !negate
        {
            continue;
        }

        return false;
    }
    true
}

/// Classic rules-engine variant of [`afd_rule_matches_fqdn_and_route`]; unknown match variables
/// or operators are kept (never pruned) so no potential override is hidden.
fn classic_rule_matches_fqdn_and_route(
    conditions: &[Value],
    fqdn: &str,
    route_patterns: &[String],
) -> bool {
    let fqdn_norm = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    for cond in conditions {
        let var = cond
            .get("rulesEngineMatchVariable")
            .and_then(Value::as_str)
            .unwrap_or("");
        let op = cond
            .get("rulesEngineOperator")
            .and_then(Value::as_str)
            .unwrap_or("");
        let negate = cond
            .get("negateCondition")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let selector = cond
            .get("selector")
            .and_then(Value::as_str)
            .map(str::trim);
        let values: Vec<&str> = cond
            .get("rulesEngineMatchValue")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();

        if var.eq_ignore_ascii_case("RequestHeader")
            && selector.is_some_and(|s| s.eq_ignore_ascii_case("Host"))
            && eval_host_condition(&fqdn_norm, op, negate, &values) == Some(false)
        {
            return false;
        }

        if !negate && !values.is_empty() && var.eq_ignore_ascii_case("RequestPath") {
            if op.eq_ignore_ascii_case("BeginsWith")
                && !values
                    .iter()
                    .any(|v| path_prefix_compatible_with_route(v, route_patterns))
            {
                return false;
            }
            if op.eq_ignore_ascii_case("Equal")
                && !values
                    .iter()
                    .any(|v| exact_path_compatible_with_route(v, route_patterns))
            {
                return false;
            }
        }
    }
    true
}

/// Evaluates a Host-header condition against `fqdn_norm`. Returns `None` for unsupported operators
/// so the caller can conservatively keep the rule.
fn eval_host_condition(
    fqdn_norm: &str,
    op: &str,
    negate: bool,
    values: &[&str],
) -> Option<bool> {
    let norm_vals: Vec<String> = values
        .iter()
        .map(|v| {
            let trimmed = v.trim().trim_end_matches('.');
            let host_only = match trimmed.rsplit_once(':') {
                Some((h, port)) if !h.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
                _ => trimmed,
            };
            host_only.to_ascii_lowercase()
        })
        .collect();

    let raw = if op.eq_ignore_ascii_case("Any") {
        true
    } else if op.eq_ignore_ascii_case("Equal") {
        norm_vals.iter().any(|v| v == fqdn_norm)
    } else if op.eq_ignore_ascii_case("Contains") {
        norm_vals.iter().any(|v| fqdn_norm.contains(v.as_str()))
    } else if op.eq_ignore_ascii_case("BeginsWith") {
        norm_vals.iter().any(|v| fqdn_norm.starts_with(v.as_str()))
    } else if op.eq_ignore_ascii_case("EndsWith") {
        norm_vals.iter().any(|v| fqdn_norm.ends_with(v.as_str()))
    } else {
        return None;
    };

    Some(if negate { !raw } else { raw })
}

fn ensure_leading_slash_lower(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.starts_with('/') {
        trimmed
    } else {
        format!("/{trimmed}")
    }
}

/// `true` when a rule's path prefix can overlap at least one route pattern (patterns may end in `*`).
fn path_prefix_compatible_with_route(rule_prefix: &str, route_patterns: &[String]) -> bool {
    if route_patterns.is_empty() {
        return true;
    }
    let v_norm = ensure_leading_slash_lower(rule_prefix);
    route_patterns.iter().any(|pat| {
        let p_norm = ensure_leading_slash_lower(pat);
        if p_norm == "/*" || p_norm == "*" {
            return true;
        }
        if let Some(prefix) = p_norm.strip_suffix('*') {
            let bare_exact = prefix.trim_end_matches('/');
            bare_exact.starts_with(&v_norm)
                || prefix.starts_with(&v_norm)
                || v_norm.starts_with(prefix)
        } else {
            p_norm.starts_with(&v_norm)
        }
    })
}

/// `true` when an exact rule path can be served by at least one route pattern.
fn exact_path_compatible_with_route(rule_exact: &str, route_patterns: &[String]) -> bool {
    if route_patterns.is_empty() {
        return true;
    }
    let v_norm = ensure_leading_slash_lower(rule_exact);
    route_patterns.iter().any(|pat| {
        let p_norm = ensure_leading_slash_lower(pat);
        if p_norm == "/*" || p_norm == "*" {
            return true;
        }
        if let Some(prefix) = p_norm.strip_suffix('*') {
            let bare_exact = prefix.trim_end_matches('/');
            v_norm == bare_exact || v_norm.starts_with(prefix)
        } else {
            p_norm == v_norm
        }
    })
}

fn parse_http_url_host_and_path(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))?;
    let (authority, path_opt) = match rest.find('/') {
        Some(idx) => {
            let path_part = &rest[idx..];
            let path_no_query = path_part.split('?').next().unwrap_or(path_part);
            (
                &rest[..idx],
                Some(path_no_query.to_ascii_lowercase()),
            )
        }
        None => (rest, None),
    };
    let host_only = match authority.rsplit_once(':') {
        Some((h, port)) if !h.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => authority,
    };
    let host_norm = host_only.trim().trim_end_matches('.').to_ascii_lowercase();
    (!host_norm.is_empty()).then_some((host_norm, path_opt))
}

fn summarize_afd_conditions(conditions: &[AfdRuleCondition]) -> Option<String> {
    let mut parts = Vec::new();
    for cond in conditions {
        let op = cond
            .parameters
            .get("operator")
            .and_then(Value::as_str)
            .unwrap_or("");
        let negate = cond
            .parameters
            .get("negateCondition")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if op.eq_ignore_ascii_case("Any") && !negate {
            continue;
        }
        let values: Vec<&str> = cond
            .parameters
            .get("matchValues")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let selector = cond
            .parameters
            .get("selector")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let lhs = match selector {
            Some(sel) => format!("{}[{sel}]", cond.name),
            None => cond.name.clone(),
        };
        let neg_prefix = if negate { "!" } else { "" };
        if values.is_empty() {
            parts.push(format!("{lhs} {neg_prefix}{op}"));
        } else {
            parts.push(format!("{lhs} {neg_prefix}{op} '{}'", values.join("|")));
        }
    }
    (!parts.is_empty()).then(|| parts.join(" && "))
}

fn summarize_classic_conditions(conditions: Option<&Vec<Value>>) -> Option<String> {
    let conds = conditions?;
    let mut parts = Vec::new();
    for cond in conds {
        let var = cond
            .get("rulesEngineMatchVariable")
            .and_then(Value::as_str)
            .unwrap_or("Match");
        let op = cond
            .get("rulesEngineOperator")
            .and_then(Value::as_str)
            .unwrap_or("");
        let negate = cond
            .get("negateCondition")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if op.eq_ignore_ascii_case("Any") && !negate {
            continue;
        }
        let values: Vec<&str> = cond
            .get("rulesEngineMatchValue")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let neg_prefix = if negate { "!" } else { "" };
        if values.is_empty() {
            parts.push(format!("{var} {neg_prefix}{op}"));
        } else {
            parts.push(format!("{var} {neg_prefix}{op} '{}'", values.join("|")));
        }
    }
    (!parts.is_empty()).then(|| parts.join(" && "))
}

/// Sort rank within a route: default origin first, then overrides, then redirects.
fn origin_routing_sort_rank(origin_routing: &str) -> u8 {
    if origin_routing == "Default (Route)" {
        0
    } else if origin_routing.starts_with("Changed by RuleSet") {
        1
    } else if origin_routing.starts_with("Redirect") {
        2
    } else {
        3
    }
}

/// Sorts rows by subscription / Front Door / endpoint / FQDN / route (unrouted last) and drops
/// duplicates. The dedup key is a fixed array because tuples above 12 elements lack `Hash`/`Eq`.
fn deduplicate_and_sort_fd_routes(routes: &mut Vec<FrontDoorRouteRecord>) {
    routes.sort_by_cached_key(|r| {
        let sub_label = r
            .subscription_name
            .as_deref()
            .unwrap_or(&r.subscription_id)
            .to_ascii_lowercase();
        let unrouted_rank = u8::from(r.route == "-");
        (
            sub_label,
            r.subscription_id.to_ascii_lowercase(),
            r.resource_group.to_ascii_lowercase(),
            r.front_door_name.to_ascii_lowercase(),
            r.endpoint_name
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase(),
            r.fqdn.to_ascii_lowercase(),
            unrouted_rank,
            r.route.to_ascii_lowercase(),
            origin_routing_sort_rank(&r.origin_routing),
            r.origin_routing.to_ascii_lowercase(),
            r.origin_group
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase(),
            r.raw_origin_target
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase(),
        )
    });

    let mut seen: HashSet<[String; 13]> = HashSet::new();
    routes.retain(|r| {
        seen.insert([
            r.subscription_id.to_ascii_lowercase(),
            r.resource_group.to_ascii_lowercase(),
            r.front_door_name.to_ascii_lowercase(),
            r.sku.to_ascii_lowercase(),
            r.endpoint_name
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase(),
            r.fqdn.to_ascii_lowercase(),
            r.patterns.to_ascii_lowercase(),
            r.accepted_protocols.to_ascii_lowercase(),
            r.route.to_ascii_lowercase(),
            r.origin_routing.to_ascii_lowercase(),
            r.origin_group
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase(),
            r.origin_path
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase(),
            r.raw_origin_target
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase(),
        ])
    });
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

    #[test]
    fn maps_afd_routes_rule_sets_unlinked_default_domain_and_orphan_custom_domains() {
        let profile_id = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cdn/profiles/afd-main";
        let ep_id = format!("{profile_id}/afdEndpoints/ep-web");
        let cd_app_id = format!("{profile_id}/customDomains/cd-app");
        let cd_orphan_id = format!("{profile_id}/customDomains/cd-orphan");
        let og_web_id = format!("{profile_id}/originGroups/og-web");
        let og_api_id = format!("{profile_id}/originGroups/og-api");
        let og_legacy_id = format!("{profile_id}/originGroups/og-legacy");
        let rs_id = format!("{profile_id}/ruleSets/rsRouting");

        let mut origin_groups = HashMap::new();
        origin_groups.insert(
            normalize_resource_id(&og_web_id),
            (
                "og-web".to_owned(),
                vec![AfdOrigin {
                    properties: AfdOriginProperties {
                        host_name: Some("web-app.azurewebsites.net".to_owned()),
                        origin_host_header: Some("web-app.azurewebsites.net".to_owned()),
                        enabled_state: Some("Enabled".to_owned()),
                        shared_private_link_resource: Some(SharedPrivateLinkResource {
                            private_link: Some(ResourceRef {
                                id: Some("/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Web/sites/web-app".to_owned()),
                            }),
                            private_link_location: Some("westeurope".to_owned()),
                            status: Some("Approved".to_owned()),
                        }),
                    },
                }],
            ),
        );
        origin_groups.insert(
            normalize_resource_id(&og_api_id),
            (
                "og-api".to_owned(),
                vec![AfdOrigin {
                    properties: AfdOriginProperties {
                        host_name: Some("api-backend.contoso.internal".to_owned()),
                        origin_host_header: None,
                        enabled_state: Some("Enabled".to_owned()),
                        shared_private_link_resource: None,
                    },
                }],
            ),
        );
        origin_groups.insert(
            normalize_resource_id(&og_legacy_id),
            (
                "og-legacy".to_owned(),
                vec![AfdOrigin {
                    properties: AfdOriginProperties {
                        host_name: Some("203.0.113.25".to_owned()),
                        origin_host_header: Some("legacy.contoso.com".to_owned()),
                        enabled_state: Some("Disabled".to_owned()),
                        shared_private_link_resource: None,
                    },
                }],
            ),
        );

        let mut routes_by_endpoint = HashMap::new();
        routes_by_endpoint.insert(
            normalize_resource_id(&ep_id),
            vec![AfdRoute {
                name: "route-main".to_owned(),
                properties: AfdRouteProperties {
                    custom_domains: vec![ResourceRef {
                        id: Some(cd_app_id.clone()),
                    }],
                    link_to_default_domain: Some("Disabled".to_owned()),
                    patterns_to_match: vec!["/*".to_owned()],
                    supported_protocols: vec!["Http".to_owned(), "Https".to_owned()],
                    https_redirect: Some("Enabled".to_owned()),
                    origin_path: Some("/backend".to_owned()),
                    origin_group: Some(ResourceRef {
                        id: Some(og_web_id),
                    }),
                    rule_sets: vec![ResourceRef {
                        id: Some(rs_id.clone()),
                    }],
                    enabled_state: Some("Enabled".to_owned()),
                },
            }],
        );

        let mut rule_sets = HashMap::new();
        rule_sets.insert(
            normalize_resource_id(&rs_id),
            AfdRuleSetDetails {
                name: "rsRouting".to_owned(),
                rules: vec![
                    AfdRule {
                        name: "toApi".to_owned(),
                        properties: AfdRuleProperties {
                            order: 1,
                            conditions: vec![AfdRuleCondition {
                                name: "UrlPath".to_owned(),
                                parameters: serde_json::json!({
                                    "operator": "BeginsWith",
                                    "negateCondition": false,
                                    "matchValues": ["/api"]
                                }),
                            }],
                            actions: vec![AfdRuleAction {
                                name: "RouteConfigurationOverride".to_owned(),
                                parameters: serde_json::json!({
                                    "originGroupOverride": {
                                        "originGroup": { "id": og_api_id }
                                    }
                                }),
                            }],
                            enabled_state: Some("Enabled".to_owned()),
                            match_processing_behavior: None,
                        },
                    },
                    AfdRule {
                        name: "toLegacy".to_owned(),
                        properties: AfdRuleProperties {
                            order: 2,
                            conditions: vec![AfdRuleCondition {
                                name: "UrlPath".to_owned(),
                                parameters: serde_json::json!({
                                    "operator": "BeginsWith",
                                    "negateCondition": false,
                                    "matchValues": ["/legacy"]
                                }),
                            }],
                            actions: vec![AfdRuleAction {
                                name: "OriginGroupOverride".to_owned(),
                                parameters: serde_json::json!({
                                    "originGroup": { "id": og_legacy_id }
                                }),
                            }],
                            match_processing_behavior: None,
                            enabled_state: Some("Enabled".to_owned()),
                        },
                    },
                ],
            },
        );

        let details = AfdProfileDetails {
            row: FrontDoorRow {
                id: profile_id.to_owned(),
                name: "afd-main".to_owned(),
                resource_type: "Microsoft.Cdn/profiles".to_owned(),
                subscription_id: "sub1".to_owned(),
                tenant_id: None,
                resource_group: "rg1".to_owned(),
                location: Some("Global".to_owned()),
                sku_name: "Premium_AzureFrontDoor".to_owned(),
                properties: Value::Null,
            },
            endpoints: vec![AfdEndpoint {
                id: ep_id,
                name: "ep-web".to_owned(),
                properties: AfdEndpointProperties {
                    host_name: Some("ep-web-abc123.z01.azurefd.net".to_owned()),
                    enabled_state: Some("Enabled".to_owned()),
                },
            }],
            custom_domains: vec![
                AfdCustomDomain {
                    id: cd_app_id,
                    name: "cd-app".to_owned(),
                    properties: AfdCustomDomainProperties {
                        host_name: Some("app.contoso.com".to_owned()),
                        domain_validation_state: Some("Approved".to_owned()),
                    },
                },
                AfdCustomDomain {
                    id: cd_orphan_id,
                    name: "cd-orphan".to_owned(),
                    properties: AfdCustomDomainProperties {
                        host_name: Some("orphan.contoso.com".to_owned()),
                        domain_validation_state: Some("Approved".to_owned()),
                    },
                },
            ],
            origin_groups,
            routes_by_endpoint,
            rule_sets,
        };

        let mut out = Vec::new();
        build_afd_route_records(
            &details,
            "Premium_AzureFrontDoor",
            Some("Prod Sub"),
            &DnsIndex::default(),
            &mut out,
        );

        // Expect 5 rows:
        // 1) app.contoso.com -> primary route (og-web, Active, Private Link)
        // 2) app.contoso.com -> RuleSet rsRouting/toApi (og-api, Active, path includes UrlPath condition)
        // 3) app.contoso.com -> RuleSet rsRouting/toLegacy (og-legacy, Disabled (Origin))
        // 4) ep-web-abc123.z01.azurefd.net -> No Origin (linkToDefaultDomain=Disabled)
        // 5) orphan.contoso.com -> No Origin (Unassociated Custom Domain)
        assert_eq!(out.len(), 5);

        let primary = out
            .iter()
            .find(|r| r.fqdn == "app.contoso.com" && r.origin_routing == "Default (Route)")
            .unwrap();
        assert_eq!(primary.sku, "Premium_AzureFrontDoor");
        assert_eq!(primary.endpoint_name.as_deref(), Some("ep-web"));
        assert_eq!(primary.patterns, "/*");
        assert_eq!(primary.accepted_protocols, "HTTP, HTTPS (HTTPS Redirect)");
        assert_eq!(primary.route, "route-main");
        assert_eq!(primary.origin_path.as_deref(), Some("/backend"));
        assert!(primary.rule_condition.is_none());
        assert_eq!(
            primary.raw_origin_target.as_deref(),
            Some("web-app.azurewebsites.net")
        );
        assert_eq!(primary.state, "Active");
        assert_eq!(
            primary.private_link_note.as_deref(),
            Some("Private Link (Approved, westeurope)")
        );

        let via_api_rs = out
            .iter()
            .find(|r| {
                r.fqdn == "app.contoso.com"
                    && r.origin_routing == "Changed by RuleSet 'rsRouting' (rule: toApi)"
            })
            .unwrap();
        assert_eq!(via_api_rs.route, "route-main");
        assert_eq!(via_api_rs.patterns, "/*");
        assert_eq!(via_api_rs.origin_path.as_deref(), Some("/backend"));
        assert_eq!(
            via_api_rs.raw_origin_target.as_deref(),
            Some("api-backend.contoso.internal")
        );
        assert_eq!(
            via_api_rs.rule_condition.as_deref(),
            Some("UrlPath BeginsWith '/api'")
        );
        assert_eq!(via_api_rs.state, "Active");

        let via_legacy_rs = out
            .iter()
            .find(|r| {
                r.fqdn == "app.contoso.com"
                    && r.origin_routing == "Changed by RuleSet 'rsRouting' (rule: toLegacy)"
            })
            .unwrap();
        assert_eq!(via_legacy_rs.raw_origin_target.as_deref(), Some("203.0.113.25"));
        assert_eq!(via_legacy_rs.state, "Disabled (Origin)");

        let unlinked_default = out
            .iter()
            .find(|r| r.fqdn == "ep-web-abc123.z01.azurefd.net")
            .unwrap();
        assert_eq!(unlinked_default.fqdn_type, "Default (*.azurefd.net)");
        assert_eq!(
            unlinked_default.origin_resolution_status,
            "No Origin (linkToDefaultDomain=Disabled)"
        );

        let orphan = out
            .iter()
            .find(|r| r.fqdn == "orphan.contoso.com")
            .unwrap();
        assert_eq!(orphan.endpoint_name, None);
        assert_eq!(
            orphan.origin_resolution_status,
            "No Origin (Unassociated Custom Domain)"
        );
    }

    #[test]
    fn classic_skips_migrated_everywhere_but_keeps_disabled_non_migrated_in_fd_routes() {
        let fd_id = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/frontDoors/fd-classic";
        let migrated_props = serde_json::json!({
            "enabledState": "Enabled",
            "resourceState": "Enabled",
            "extendedProperties": {
                "MigratedTo": "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cdn/profiles/afd-new"
            },
            "frontendEndpoints": [
                { "id": format!("{fd_id}/frontendEndpoints/fe1"), "name": "fe1", "properties": { "hostName": "fd-classic.azurefd.net" } }
            ]
        });
        assert!(is_classic_front_door_migrated_or_deleting(&migrated_props));

        let disabled_classic_row = FrontDoorRow {
            id: fd_id.to_owned(),
            name: "fd-classic".to_owned(),
            resource_type: "Microsoft.Network/frontDoors".to_owned(),
            subscription_id: "sub1".to_owned(),
            tenant_id: None,
            resource_group: "rg1".to_owned(),
            location: Some("global".to_owned()),
            sku_name: String::new(),
            properties: serde_json::json!({
                "enabledState": "Disabled",
                "resourceState": "Disabled",
                "frontendEndpoints": [
                    { "id": format!("{fd_id}/frontendEndpoints/fe1"), "name": "fe1", "properties": { "hostName": "fd-classic.azurefd.net" } },
                    { "id": format!("{fd_id}/frontendEndpoints/fe2"), "name": "fe2", "properties": { "hostName": "unrouted-classic.contoso.com" } }
                ],
                "backendPools": [
                    {
                        "id": format!("{fd_id}/backendPools/bp1"),
                        "name": "bp1",
                        "properties": {
                            "backends": [
                                { "address": "backend1.contoso.com", "enabledState": "Enabled" }
                            ]
                        }
                    },
                    {
                        "id": format!("{fd_id}/backendPools/bp2"),
                        "name": "bp2",
                        "properties": {
                            "backends": [
                                { "address": "backend2.contoso.com", "enabledState": "Enabled" }
                            ]
                        }
                    }
                ],
                "rulesEngines": [
                    {
                        "id": format!("{fd_id}/rulesEngines/re1"),
                        "name": "re1",
                        "properties": {
                            "rules": [
                                {
                                    "name": "v2Override",
                                    "matchConditions": [
                                        {
                                            "rulesEngineMatchVariable": "RequestPath",
                                            "rulesEngineOperator": "BeginsWith",
                                            "rulesEngineMatchValue": ["/v2"]
                                        }
                                    ],
                                    "action": {
                                        "routeConfigurationOverride": {
                                            "@odata.type": "#Microsoft.Azure.FrontDoor.Models.FrontdoorForwardingConfiguration",
                                            "backendPool": { "id": format!("{fd_id}/backendPools/bp2") }
                                        }
                                    }
                                }
                            ]
                        }
                    }
                ],
                "routingRules": [
                    {
                        "name": "rr1",
                        "properties": {
                            "enabledState": "Enabled",
                            "frontendEndpoints": [{ "id": format!("{fd_id}/frontendEndpoints/fe1") }],
                            "patternsToMatch": ["/*"],
                            "routeConfiguration": {
                                "@odata.type": "#Microsoft.Azure.FrontDoor.Models.FrontdoorForwardingConfiguration",
                                "backendPool": { "id": format!("{fd_id}/backendPools/bp1") }
                            },
                            "rulesEngine": { "id": format!("{fd_id}/rulesEngines/re1") }
                        }
                    }
                ]
            }),
        };

        assert!(!is_classic_front_door_migrated_or_deleting(
            &disabled_classic_row.properties
        ));
        assert!(is_classic_front_door_disabled(&disabled_classic_row.properties));

        let mut out = Vec::new();
        build_classic_route_records(
            &disabled_classic_row,
            false,
            Some("Sub 1"),
            &DnsIndex::default(),
            &mut out,
        );

        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|r| r.state == "Disabled (Profile)" && r.sku == "Classic"));
        assert!(out.iter().any(|r| {
            r.fqdn == "fd-classic.azurefd.net"
                && r.endpoint_name.as_deref() == Some("fe1")
                && r.route == "rr1"
                && r.raw_origin_target.as_deref() == Some("backend2.contoso.com")
                && r.origin_routing == "Changed by RuleSet 're1' (rule: v2Override)"
        }));
        assert!(out.iter().any(|r| {
            r.fqdn == "unrouted-classic.contoso.com"
                && r.origin_resolution_status == "No Origin (Unrouted Frontend)"
        }));
    }

    #[test]
    fn prunes_mismatched_host_path_and_uri_rules_and_suppresses_placeholder_origins_on_unconditional_redirect() {
        let profile_id = "/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Cdn/profiles/afd-complex";
        let ep_id = format!("{profile_id}/afdEndpoints/ep1");
        let cd_app = format!("{profile_id}/customDomains/cd-app");
        let cd_other = format!("{profile_id}/customDomains/cd-other");

        let og_app_rm = format!("{profile_id}/originGroups/og-app-rm");
        let og_app_to = format!("{profile_id}/originGroups/og-app-to");
        let og_other_to = format!("{profile_id}/originGroups/og-other-to");
        let og_nac = format!("{profile_id}/originGroups/og-nac");
        let og_fake = format!("{profile_id}/originGroups/og-placeholder");

        let rs_balance = format!("{profile_id}/ruleSets/Bilanciamento");
        let rs_cors = format!("{profile_id}/ruleSets/CORS");
        let rs_redir = format!("{profile_id}/ruleSets/UrlRedirectMigrated1");

        let mut origin_groups = HashMap::new();
        for (id, name, host) in [
            (&og_app_rm, "og-app-rm", "rm.app.contoso.com"),
            (&og_app_to, "og-app-to", "to.app.contoso.com"),
            (&og_other_to, "og-other-to", "to.other.contoso.com"),
            (&og_nac, "og-nac", "nac.contoso.com"),
            (&og_fake, "og-placeholder", "fake.contoso.com"),
        ] {
            origin_groups.insert(
                normalize_resource_id(id),
                (
                    name.to_owned(),
                    vec![AfdOrigin {
                        properties: AfdOriginProperties {
                            host_name: Some(host.to_owned()),
                            origin_host_header: None,
                            enabled_state: Some("Enabled".to_owned()),
                            shared_private_link_resource: None,
                        },
                    }],
                ),
            );
        }

        let mut routes_by_endpoint = HashMap::new();
        routes_by_endpoint.insert(
            normalize_resource_id(&ep_id),
            vec![
                // Route 1: app.contoso.com on `/.well-known/*` with shared Bilanciamento + CORS ruleSets
                AfdRoute {
                    name: "route-well-known".to_owned(),
                    properties: AfdRouteProperties {
                        custom_domains: vec![ResourceRef {
                            id: Some(cd_app.clone()),
                        }],
                        link_to_default_domain: Some("Disabled".to_owned()),
                        patterns_to_match: vec!["/.well-known/*".to_owned()],
                        supported_protocols: vec!["Https".to_owned()],
                        https_redirect: Some("Disabled".to_owned()),
                        origin_path: None,
                        origin_group: Some(ResourceRef {
                            id: Some(og_app_rm.clone()),
                        }),
                        rule_sets: vec![
                            ResourceRef {
                                id: Some(rs_balance.clone()),
                            },
                            ResourceRef {
                                id: Some(rs_cors.clone()),
                            },
                        ],
                        enabled_state: Some("Enabled".to_owned()),
                    },
                },
                // Route 2: redirect-https on both domains with ARM placeholder originGroup + unconditional UrlRedirect
                AfdRoute {
                    name: "redirect-https".to_owned(),
                    properties: AfdRouteProperties {
                        custom_domains: vec![
                            ResourceRef {
                                id: Some(cd_app.clone()),
                            },
                            ResourceRef {
                                id: Some(cd_other.clone()),
                            },
                        ],
                        link_to_default_domain: Some("Disabled".to_owned()),
                        patterns_to_match: vec!["/*".to_owned()],
                        supported_protocols: vec!["Http".to_owned()],
                        https_redirect: Some("Disabled".to_owned()),
                        origin_path: None,
                        origin_group: Some(ResourceRef {
                            id: Some(og_fake.clone()),
                        }),
                        rule_sets: vec![ResourceRef {
                            id: Some(rs_redir.clone()),
                        }],
                        enabled_state: Some("Enabled".to_owned()),
                    },
                },
            ],
        );

        let mut rule_sets = HashMap::new();
        rule_sets.insert(
            normalize_resource_id(&rs_balance),
            AfdRuleSetDetails {
                name: "Bilanciamento".to_owned(),
                rules: vec![
                    AfdRule {
                        name: "appTo".to_owned(),
                        properties: AfdRuleProperties {
                            order: 1,
                            conditions: vec![
                                AfdRuleCondition {
                                    name: "RemoteAddress".to_owned(),
                                    parameters: serde_json::json!({
                                        "operator": "IPMatch",
                                        "negateCondition": false,
                                        "matchValues": ["32.0.0.0/4"]
                                    }),
                                },
                                AfdRuleCondition {
                                    name: "RequestHeader".to_owned(),
                                    parameters: serde_json::json!({
                                        "selector": "Host",
                                        "operator": "Equal",
                                        "negateCondition": false,
                                        "matchValues": ["app.contoso.com"]
                                    }),
                                },
                            ],
                            actions: vec![AfdRuleAction {
                                name: "RouteConfigurationOverride".to_owned(),
                                parameters: serde_json::json!({
                                    "originGroupOverride": { "originGroup": { "id": og_app_to } }
                                }),
                            }],
                            match_processing_behavior: Some("Continue".to_owned()),
                            enabled_state: Some("Enabled".to_owned()),
                        },
                    },
                    AfdRule {
                        name: "otherTo".to_owned(),
                        properties: AfdRuleProperties {
                            order: 2,
                            conditions: vec![AfdRuleCondition {
                                name: "RequestHeader".to_owned(),
                                parameters: serde_json::json!({
                                    "selector": "Host",
                                    "operator": "Equal",
                                    "negateCondition": false,
                                    "matchValues": ["other.contoso.com"]
                                }),
                            }],
                            actions: vec![AfdRuleAction {
                                name: "RouteConfigurationOverride".to_owned(),
                                parameters: serde_json::json!({
                                    "originGroupOverride": { "originGroup": { "id": og_other_to } }
                                }),
                            }],
                            match_processing_behavior: Some("Continue".to_owned()),
                            enabled_state: Some("Enabled".to_owned()),
                        },
                    },
                ],
            },
        );

        rule_sets.insert(
            normalize_resource_id(&rs_cors),
            AfdRuleSetDetails {
                name: "CORS".to_owned(),
                rules: vec![
                    // Disjoint UrlPath (`/nac-conf` on `/.well-known/*`) -> must be pruned!
                    AfdRule {
                        name: "preflightNac".to_owned(),
                        properties: AfdRuleProperties {
                            order: 1,
                            conditions: vec![AfdRuleCondition {
                                name: "UrlPath".to_owned(),
                                parameters: serde_json::json!({
                                    "operator": "BeginsWith",
                                    "negateCondition": false,
                                    "matchValues": ["/nac-conf"]
                                }),
                            }],
                            actions: vec![AfdRuleAction {
                                name: "RouteConfigurationOverride".to_owned(),
                                parameters: serde_json::json!({
                                    "originGroupOverride": { "originGroup": { "id": og_nac } }
                                }),
                            }],
                            match_processing_behavior: None,
                            enabled_state: Some("Enabled".to_owned()),
                        },
                    },
                    // Disjoint RequestUri host (`https://other.contoso.com/.well-known/`) -> must be pruned!
                    AfdRule {
                        name: "preflightOtherUri".to_owned(),
                        properties: AfdRuleProperties {
                            order: 2,
                            conditions: vec![AfdRuleCondition {
                                name: "RequestUri".to_owned(),
                                parameters: serde_json::json!({
                                    "operator": "BeginsWith",
                                    "negateCondition": false,
                                    "matchValues": ["https://other.contoso.com/.well-known/"]
                                }),
                            }],
                            actions: vec![AfdRuleAction {
                                name: "RouteConfigurationOverride".to_owned(),
                                parameters: serde_json::json!({
                                    "originGroupOverride": { "originGroup": { "id": og_other_to } }
                                }),
                            }],
                            match_processing_behavior: None,
                            enabled_state: Some("Enabled".to_owned()),
                        },
                    },
                ],
            },
        );

        rule_sets.insert(
            normalize_resource_id(&rs_redir),
            AfdRuleSetDetails {
                name: "UrlRedirectMigrated1".to_owned(),
                rules: vec![AfdRule {
                    name: "toHttps".to_owned(),
                    properties: AfdRuleProperties {
                        order: 1,
                        conditions: Vec::new(),
                        actions: vec![AfdRuleAction {
                            name: "UrlRedirect".to_owned(),
                            parameters: serde_json::json!({
                                "destinationProtocol": "Https",
                                "customHostname": "",
                                "customPath": ""
                            }),
                        }],
                        match_processing_behavior: Some("Continue".to_owned()),
                        enabled_state: Some("Enabled".to_owned()),
                    },
                }],
            },
        );

        let details = AfdProfileDetails {
            row: FrontDoorRow {
                id: profile_id.to_owned(),
                name: "afd-complex".to_owned(),
                resource_type: "Microsoft.Cdn/profiles".to_owned(),
                subscription_id: "s1".to_owned(),
                tenant_id: None,
                resource_group: "rg1".to_owned(),
                location: Some("global".to_owned()),
                sku_name: "Premium_AzureFrontDoor".to_owned(),
                properties: Value::Null,
            },
            endpoints: vec![AfdEndpoint {
                id: ep_id,
                name: "ep1".to_owned(),
                properties: AfdEndpointProperties {
                    host_name: Some("ep1.z01.azurefd.net".to_owned()),
                    enabled_state: Some("Enabled".to_owned()),
                },
            }],
            custom_domains: vec![
                AfdCustomDomain {
                    id: cd_app,
                    name: "cd-app".to_owned(),
                    properties: AfdCustomDomainProperties {
                        host_name: Some("app.contoso.com".to_owned()),
                        domain_validation_state: Some("Approved".to_owned()),
                    },
                },
                AfdCustomDomain {
                    id: cd_other,
                    name: "cd-other".to_owned(),
                    properties: AfdCustomDomainProperties {
                        host_name: Some("other.contoso.com".to_owned()),
                        domain_validation_state: Some("Approved".to_owned()),
                    },
                },
            ],
            origin_groups,
            routes_by_endpoint,
            rule_sets,
        };

        let mut out = Vec::new();
        build_afd_route_records(
            &details,
            "Premium_AzureFrontDoor",
            None,
            &DnsIndex::default(),
            &mut out,
        );
        deduplicate_and_sort_fd_routes(&mut out);

        // Zero rows should reference `og-placeholder`, `og-other-to`, or `og-nac`!
        assert!(out.iter().all(|r| {
            r.origin_group.as_deref() != Some("og-placeholder")
                && r.origin_group.as_deref() != Some("og-other-to")
                && r.origin_group.as_deref() != Some("og-nac")
        }));

        // `app.contoso.com` gets: primary `og-app-rm` (sorted before `Changed by RuleSet` on `route-well-known`),
        // `Bilanciamento/appTo` -> `og-app-to`, and `redirect-https` -> `No Origin (Redirect Only -> HTTPS)`.
        let app_rows: Vec<&FrontDoorRouteRecord> =
            out.iter().filter(|r| r.fqdn == "app.contoso.com").collect();
        assert_eq!(app_rows.len(), 3);
        let wk_rows: Vec<&&FrontDoorRouteRecord> = app_rows
            .iter()
            .filter(|r| r.route == "route-well-known")
            .collect();
        assert_eq!(wk_rows.len(), 2);
        assert_eq!(wk_rows[0].origin_routing, "Default (Route)");
        assert_eq!(wk_rows[0].origin_group.as_deref(), Some("og-app-rm"));
        assert_eq!(wk_rows[0].accepted_protocols, "HTTPS");
        assert_eq!(
            wk_rows[1].origin_routing,
            "Changed by RuleSet 'Bilanciamento' (rule: appTo)"
        );
        assert_eq!(wk_rows[1].origin_group.as_deref(), Some("og-app-to"));

        assert!(app_rows.iter().any(|r| {
            r.route == "redirect-https"
                && r.accepted_protocols == "HTTP"
                && r.origin_group.is_none()
                && r.origin_resolution_status == "No Origin (Redirect Only -> HTTPS)"
                && r.origin_routing
                    == "Redirected by RuleSet 'UrlRedirectMigrated1' (rule: toHttps)"
        }));
    }
}
