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
//!
//! # Code layout
//!
//! * **Fetch phase** (`fetch_front_door_arg_data` / `fetch_front_door_arm_details`): async, I/O
//!   only. Task fan-out is unbounded on purpose because every ARM call goes through the
//!   `ArmClient` concurrency semaphore, so extra tasks simply queue.
//! * **Process phase** (`process_front_doors`): synchronous and CPU-only. It turns the raw
//!   payloads into the three outputs above.
//! * **Row building**: both profile flavors share the same row plumbing (`ProfileRows`,
//!   `RouteTarget`, `emit_origin_rows`, `GroupedRuleOverride`); only the indexing of the source
//!   payload (typed DTOs for Standard/Premium, raw JSON for Classic) differs.
//! * **Rule evaluation**: rule conditions are compiled once per rule (`CompiledCondition`) so the
//!   per-FQDN/per-route evaluation never re-parses JSON or re-normalizes strings.

use std::borrow::{Borrow, Cow};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;
use serde_json::Value;
use tokio::task::JoinSet;

use crate::azure::{ArmClient, resource_graph};
use crate::enumerators::EnumerationContext;
use crate::enumerators::dns::DnsIndex;
use crate::error::{AppError, Result};
use crate::model::{
    AppGwChain, EndpointKind, ExposureCategory, ExposureRecord, FrontDoorRouteRecord,
    format_resource_kind, normalize_fqdn, normalize_resource_id,
};

/// ARG query returning, in one round trip, every object the ARM phase needs as a starting point:
/// Standard/Premium profiles, their `afdEndpoints`, and non-migrated/non-deleting Classic
/// profiles. Classic profiles project their routing-relevant sub-collections inline (so no
/// per-profile REST call is usually needed); Standard/Premium rows only keep the few properties
/// needed to build `afdEndpoints` and the profile itself.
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

/// ARM API version used for all Standard/Premium (`Microsoft.Cdn/profiles`) REST calls.
const AFD_API_VERSION: &str = "2024-02-01";
/// ARM API version used for the Classic (`Microsoft.Network/frontDoors`) `rulesEngines` fallback call.
const CLASSIC_FD_API_VERSION: &str = "2021-06-01";

// ---------------------------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------------------------

/// `true` when an ARM `enabledState`-style value is explicitly `Disabled` (case-insensitive).
///
/// Anything else, including a missing value, counts as enabled: ARM omits the property for
/// resources that never set it, and those are active.
fn is_disabled(state: Option<&str>) -> bool {
    state.is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
}

/// Trims `value` and drops it when nothing is left (ARM sometimes returns blank strings).
fn non_empty_trimmed(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

/// Reads `props[key]` as a string slice.
fn json_str<'a>(props: &'a Value, key: &str) -> Option<&'a str> {
    props.get(key).and_then(Value::as_str)
}

/// Reads the JSON-pointer location `pointer` of `props` as a string slice.
fn pointer_str<'a>(props: &'a Value, pointer: &str) -> Option<&'a str> {
    props.pointer(pointer).and_then(Value::as_str)
}

/// Collects the string elements of a JSON array (non-string elements and non-arrays yield nothing).
fn string_values(value: Option<&Value>) -> Vec<&str> {
    value
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// Allocation-free variant of [`normalize_fqdn`] for lookups: borrows the input when it is
/// already lowercase and only allocates when a lowercase copy is required.
fn normalize_fqdn_cow(raw: &str) -> Option<Cow<'_, str>> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        None
    } else if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(Cow::Owned(trimmed.to_ascii_lowercase()))
    } else {
        Some(Cow::Borrowed(trimmed))
    }
}

// ---------------------------------------------------------------------------------------------
// Public output types
// ---------------------------------------------------------------------------------------------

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
    /// Records an origin hostname / IP literal; blank values are ignored.
    pub fn insert_origin_host(&mut self, host: &str) {
        if let Some(norm) = normalize_fqdn(host) {
            self.origin_hosts.insert(norm);
        }
    }

    /// Records the ARM resource ID of a Private Link target referenced by an origin.
    pub fn insert_private_link_target(&mut self, resource_id: &str) {
        let norm = normalize_resource_id(resource_id);
        if !norm.is_empty() {
            self.private_link_resource_ids.insert(norm);
        }
    }

    /// Records a public FQDN served by Front Door itself.
    pub fn insert_front_door_fqdn(&mut self, fqdn: &str) {
        if let Some(norm) = normalize_fqdn(fqdn) {
            self.front_door_fqdns.insert(norm);
        }
    }

    /// `true` when `host_or_ip` (case/trailing-dot insensitive) is an enabled Front Door origin.
    pub fn targets_host(&self, host_or_ip: &str) -> bool {
        normalize_fqdn_cow(host_or_ip).is_some_and(|h| self.origin_hosts.contains(h.as_ref()))
    }

    /// `true` when `resource_id` is, or is the parent of, a Private Link target of any origin.
    pub fn targets_resource_id(&self, resource_id: &str) -> bool {
        let norm = normalize_resource_id(resource_id);
        if self.private_link_resource_ids.contains(&norm) {
            return true;
        }
        // Private Link targets on App Gateway may reference a subresource ID under the gateway
        // (`<gateway id>/privateLinkConfigurations/<name>`), so also match on `<id>/` prefixes.
        self.private_link_resource_ids.iter().any(|id| {
            id.strip_prefix(norm.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// `true` when `fqdn` (case/trailing-dot insensitive) is served directly by Front Door.
    pub fn exposes_fqdn(&self, fqdn: &str) -> bool {
        normalize_fqdn_cow(fqdn).is_some_and(|f| self.front_door_fqdns.contains(f.as_ref()))
    }
}

/// Everything [`process_front_doors`] produces for the rest of the pipeline.
#[derive(Debug)]
pub struct FrontDoorDiscovery {
    /// `Public Exposure` records: one per enabled Front Door FQDN (plus its Azure DNS CNAME aliases).
    pub records: Vec<ExposureRecord>,
    /// FQDN -> route -> origin mapping rows, already deduplicated and sorted.
    pub fd_routes: Vec<FrontDoorRouteRecord>,
    /// Origin / FQDN lookups used to exclude Application Gateways sitting behind Front Door.
    pub origin_index: FrontDoorOriginIndex,
}

// ---------------------------------------------------------------------------------------------
// Source payload types (ARG rows and ARM REST DTOs)
// ---------------------------------------------------------------------------------------------

/// One row of the ARG Front Door query (a Classic or Standard/Premium profile, or an `afdEndpoint`).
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
    /// `Standard_AzureFrontDoor` / `Premium_AzureFrontDoor`; empty for Classic.
    #[serde(default)]
    sku_name: String,
    /// Projected sub-set of ARM `properties` (see [`FRONT_DOOR_KQL`]).
    #[serde(default)]
    properties: Value,
}

/// A Standard/Premium `afdEndpoint` (parsed from an ARG row).
#[derive(Debug)]
struct AfdEndpoint {
    id: String,
    name: String,
    properties: AfdEndpointProperties,
}

/// Subset of `afdEndpoint.properties`.
#[derive(Debug, Default)]
struct AfdEndpointProperties {
    /// Default `*.azurefd.net` hostname of the endpoint.
    host_name: Option<String>,
    enabled_state: Option<String>,
}

/// A Standard/Premium custom domain (ARM `customDomains` list item).
#[derive(Debug, Deserialize)]
struct AfdCustomDomain {
    id: String,
    name: String,
    #[serde(default)]
    properties: AfdCustomDomainProperties,
}

/// Subset of `customDomain.properties`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdCustomDomainProperties {
    host_name: Option<String>,
    /// e.g. `Approved`, `Pending`, `TimedOut`, `Rejected`, `Expired`.
    domain_validation_state: Option<String>,
}

/// A Standard/Premium origin group (ARM `originGroups` list item); its origins are fetched separately.
#[derive(Debug, Deserialize)]
struct AfdOriginGroup {
    id: String,
    name: String,
}

/// A Standard/Premium origin (ARM `originGroups/{og}/origins` list item).
#[derive(Debug, Deserialize)]
struct AfdOrigin {
    #[serde(default)]
    properties: AfdOriginProperties,
}

/// Subset of `origin.properties`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdOriginProperties {
    host_name: Option<String>,
    origin_host_header: Option<String>,
    http_port: Option<u16>,
    https_port: Option<u16>,
    enabled_state: Option<String>,
    shared_private_link_resource: Option<SharedPrivateLinkResource>,
}

/// `origin.properties.sharedPrivateLinkResource`: the Private Link connection used to reach the origin.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SharedPrivateLinkResource {
    private_link: Option<ResourceRef>,
    private_link_location: Option<String>,
    /// Connection approval status (e.g. `Approved`, `Pending`).
    status: Option<String>,
}

/// ARM `{ "id": ... }` cross-reference object.
#[derive(Debug, Deserialize)]
struct ResourceRef {
    id: Option<String>,
}

/// A Standard/Premium route (ARM `afdEndpoints/{ep}/routes` list item).
#[derive(Debug, Deserialize)]
struct AfdRoute {
    name: String,
    #[serde(default)]
    properties: AfdRouteProperties,
}

/// Subset of `route.properties`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdRouteProperties {
    /// Custom domains the route is attached to.
    #[serde(default)]
    custom_domains: Vec<ResourceRef>,
    /// `Enabled`/`Disabled`: whether the endpoint's default `*.azurefd.net` name also reaches this route.
    link_to_default_domain: Option<String>,
    #[serde(default)]
    patterns_to_match: Vec<String>,
    #[serde(default)]
    supported_protocols: Vec<String>,
    https_redirect: Option<String>,
    origin_path: Option<String>,
    /// Default origin group (ARM requires one even when rules always override or redirect).
    origin_group: Option<ResourceRef>,
    #[serde(default)]
    rule_sets: Vec<ResourceRef>,
    enabled_state: Option<String>,
}

/// A rule of a Rule Set (ARM `ruleSets/{rs}/rules` list item).
#[derive(Debug, Deserialize)]
struct AfdRule {
    name: String,
    #[serde(default)]
    properties: AfdRuleProperties,
}

/// Subset of `rule.properties`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdRuleProperties {
    /// Evaluation order inside the rule set (ascending).
    #[serde(default)]
    order: i32,
    #[serde(default)]
    conditions: Vec<AfdRuleCondition>,
    #[serde(default)]
    actions: Vec<AfdRuleAction>,
    /// `Continue` or `Stop`: whether later rules still run after this one matched.
    match_processing_behavior: Option<String>,
    enabled_state: Option<String>,
}

/// A rule condition; the shape of `parameters` depends on `name` (`UrlPath`, `HostName`, ...).
#[derive(Debug, Deserialize)]
struct AfdRuleCondition {
    name: String,
    #[serde(default)]
    parameters: Value,
}

/// A rule action; the shape of `parameters` depends on `name` (`UrlRedirect`, `UrlRewrite`, ...).
#[derive(Debug, Deserialize)]
struct AfdRuleAction {
    name: String,
    #[serde(default)]
    parameters: Value,
}

/// A Rule Set with its rules already sorted by `order`.
#[derive(Debug)]
struct AfdRuleSetDetails {
    name: String,
    rules: Vec<AfdRule>,
}

/// Everything fetched for one Standard/Premium profile.
struct AfdProfileDetails {
    row: FrontDoorRow,
    endpoints: Vec<AfdEndpoint>,
    custom_domains: Vec<AfdCustomDomain>,
    /// Keyed by normalized `originGroup.id` -> `(originGroupName, origins)`.
    origin_groups: HashMap<String, (String, Vec<AfdOrigin>)>,
    /// Keyed by normalized `afdEndpoint.id` -> `routes`.
    routes_by_endpoint: HashMap<String, Vec<AfdRoute>>,
    /// Keyed by normalized `ruleSet.id` -> rule set details (only rule sets referenced by a route).
    rule_sets: HashMap<String, AfdRuleSetDetails>,
}

/// Opaque result of the ARG phase (see [`fetch_front_door_arg_data`]).
pub struct FrontDoorArgData {
    /// Non-migrated Classic profiles (properties projected inline by the ARG query).
    classic: Vec<FrontDoorRow>,
    /// Standard/Premium profiles.
    afd_rows: Vec<FrontDoorRow>,
    /// `afdEndpoints` keyed by normalized owning profile ID.
    endpoints_by_profile: HashMap<String, Vec<AfdEndpoint>>,
}

/// Opaque result of the ARM phase (see [`fetch_front_door_arm_details`]).
pub struct FrontDoorRawData {
    classic: Vec<FrontDoorRow>,
    afd_profiles: Vec<AfdProfileDetails>,
}

// ---------------------------------------------------------------------------------------------
// Fetch phase
// ---------------------------------------------------------------------------------------------

/// Phase 1a: Fetches Front Door Classic, Standard/Premium profiles, and `afdEndpoints` via a single ARG query.
pub async fn fetch_front_door_arg_data(ctx: &EnumerationContext) -> Result<FrontDoorArgData> {
    let rows = resource_graph::query_all(
        &ctx.client,
        &ctx.subscription_ids,
        "front_doors",
        FRONT_DOOR_KQL,
    )
    .await?;

    let mut afd_rows = Vec::new();
    let mut endpoints_by_profile: HashMap<String, Vec<AfdEndpoint>> = HashMap::new();
    let mut classic = Vec::new();

    for value in rows {
        let Ok(row) = serde_json::from_value::<FrontDoorRow>(value) else {
            continue;
        };
        if row
            .resource_type
            .eq_ignore_ascii_case("microsoft.network/frontdoors")
        {
            classic.push(row);
        } else if row
            .resource_type
            .eq_ignore_ascii_case("microsoft.cdn/profiles/afdendpoints")
        {
            // The owning profile ID is the endpoint ID minus its `/afdEndpoints/<name>` suffix.
            let profile_key = row
                .id
                .rsplit_once("/afdEndpoints/")
                .or_else(|| row.id.rsplit_once("/afdendpoints/"))
                .map(|(profile_id, _)| normalize_resource_id(profile_id));
            if let Some(profile_key) = profile_key {
                let endpoint = AfdEndpoint {
                    properties: AfdEndpointProperties {
                        host_name: json_str(&row.properties, "hostName").map(str::to_owned),
                        enabled_state: json_str(&row.properties, "enabledState").map(str::to_owned),
                    },
                    id: row.id,
                    name: row.name,
                };
                endpoints_by_profile
                    .entry(profile_key)
                    .or_default()
                    .push(endpoint);
            }
        } else {
            afd_rows.push(row);
        }
    }

    Ok(FrontDoorArgData {
        classic,
        afd_rows,
        endpoints_by_profile,
    })
}

/// Phase 1b: Concurrently fetches `customDomains` and `originGroups`/`origins` for Standard/Premium profiles.
///
/// Classic profiles are passed through; only those that reference a rules engine without ARG
/// having projected it get an extra `rulesEngines` REST call.
pub async fn fetch_front_door_arm_details(
    ctx: &EnumerationContext,
    mut arg_data: FrontDoorArgData,
) -> FrontDoorRawData {
    let started = Instant::now();

    // One task per Standard/Premium profile; each of them fans out further (routes, origins, rules).
    let mut tasks = JoinSet::new();
    for row in arg_data.afd_rows {
        let client = Arc::clone(&ctx.client);
        let endpoints = arg_data
            .endpoints_by_profile
            .remove(&normalize_resource_id(&row.id))
            .unwrap_or_default();
        tasks.spawn(fetch_afd_profile_details(client, row, endpoints));
    }

    let mut classic_tasks = JoinSet::new();
    let mut classic = Vec::with_capacity(arg_data.classic.len());
    for row in arg_data.classic {
        if classic_needs_rules_engines_fetch(&row.properties) {
            let client = Arc::clone(&ctx.client);
            classic_tasks.spawn(async move {
                let path = format!(
                    "{}/rulesEngines?api-version={CLASSIC_FD_API_VERSION}",
                    row.id
                );
                let mut updated = row;
                // A failed fallback fetch simply leaves the profile without rules engines.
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
                // Only the first few failures are printed unless `--verbose` is set, to avoid
                // flooding the console when a permission problem hits every profile.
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

/// Fetches everything needed to map one Standard/Premium profile: custom domains, origin groups
/// with their origins, the routes of every endpoint and the rules of every Rule Set referenced by
/// a route.
///
/// Custom domains, origin groups and per-endpoint routes are requested concurrently. Rule Sets
/// can only be requested once the routes are known (only referenced Rule Sets are fetched, so
/// unattached ones cost zero calls). A failure to list custom domains or origin groups fails the
/// whole profile (`Err((profile name, cause))`); failures on routes, origins or rules degrade
/// gracefully to "nothing found" for that part.
async fn fetch_afd_profile_details(
    client: Arc<ArmClient>,
    row: FrontDoorRow,
    endpoints: Vec<AfdEndpoint>,
) -> std::result::Result<AfdProfileDetails, (String, AppError)> {
    let domains_path = format!("{}/customDomains?api-version={AFD_API_VERSION}", row.id);
    let origin_groups_path = format!("{}/originGroups?api-version={AFD_API_VERSION}", row.id);

    // Routes are listed per endpoint; start them right away so they overlap with the other calls.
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

    // Origins are listed per origin group, so the group list must come first; the per-group
    // requests are spawned and collected below.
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
        Result::Ok(origin_tasks)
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
    let mut referenced_rule_sets: HashMap<String, &str> = HashMap::new();
    for route in routes_by_endpoint.values().flatten() {
        for rs_ref in &route.properties.rule_sets {
            if let Some(rs_id) = non_empty_trimmed(rs_ref.id.as_deref()) {
                referenced_rule_sets
                    .entry(normalize_resource_id(rs_id))
                    .or_insert(rs_id);
            }
        }
    }

    let mut ruleset_tasks = JoinSet::new();
    for (rs_id_norm, rs_id_raw) in referenced_rule_sets {
        let client = Arc::clone(&client);
        let rs_id_raw = rs_id_raw.to_owned();
        ruleset_tasks.spawn(async move {
            let rs_name = rs_id_raw.rsplit('/').next().unwrap_or("ruleset").to_owned();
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
                // Keep the group (with no origins) so routes pointing at it show `Empty Origin Group`
                // instead of `Missing Origin Group`.
                origin_groups_map.insert(og_id_norm, (og_name, Vec::new()));
            }
            Err(_) => {}
        }
    }

    let mut rule_sets: HashMap<String, AfdRuleSetDetails> = HashMap::new();
    while let Some(joined) = ruleset_tasks.join_next().await {
        match joined {
            Ok((rs_id_norm, rs_name, Ok(mut rules))) => {
                // Rules run in ascending `order`; the stable sort keeps the ARM order for ties.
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

// ---------------------------------------------------------------------------------------------
// Process phase: orchestration
// ---------------------------------------------------------------------------------------------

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
        process_classic_front_door(
            ctx,
            dns,
            row,
            &mut records,
            &mut fd_routes,
            &mut origin_index,
        );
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

// ---------------------------------------------------------------------------------------------
// Public Exposure records + origin index (shared by Standard/Premium and Classic)
// ---------------------------------------------------------------------------------------------

/// Public FQDNs of one profile awaiting conversion to `ExposureRecord`s:
/// `fqdn -> (fqdn_source, details)`. The first registration of an FQDN wins.
type EmittedFqdns = HashMap<String, (&'static str, String)>;

/// Registers a Front Door-served FQDN and, transitively, every Azure DNS `CNAME` alias pointing at it.
///
/// * `host` must already be normalized (it comes from [`normalize_fqdn`]).
/// * Both the FQDN and its aliases are added to `origin_index.front_door_fqdns`, so the App Gateway
///   enumerator does not report them a second time.
/// * `alias_detail_prefix` starts the `details` text of alias records (`sku=<sku>` or `classic`).
fn register_frontend_fqdn(
    emitted: &mut EmittedFqdns,
    origin_index: &mut FrontDoorOriginIndex,
    dns: &DnsIndex,
    host: String,
    source: &'static str,
    detail: String,
    alias_detail_prefix: &str,
) {
    origin_index.insert_front_door_fqdn(&host);
    for alias in dns.cname_aliases_for(&host) {
        origin_index.insert_front_door_fqdn(&alias);
        emitted.entry(alias).or_insert_with(|| {
            (
                "azure_dns_cname",
                format!("{alias_detail_prefix}, cname_to={host}"),
            )
        });
    }
    emitted.entry(host).or_insert((source, detail));
}

/// Converts the collected FQDNs of one profile into `Public Exposure` records.
///
/// Front Door FQDNs are always reported on `TCP:443` and never carry TLS results at this stage
/// (the TLS probe runs later in the pipeline).
fn push_exposure_records(
    records: &mut Vec<ExposureRecord>,
    emitted: EmittedFqdns,
    row: &FrontDoorRow,
    subscription_name: Option<&str>,
    resource_kind: &str,
) {
    records.reserve(emitted.len());
    for (fqdn, (source, detail)) in emitted {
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
            subscription_name: subscription_name.map(str::to_owned),
            resource_group: row.resource_group.clone(),
            resource_type: row.resource_type.clone(),
            resource_kind: resource_kind.to_owned(),
            resource_name: row.name.clone(),
            resource_id: row.id.clone(),
            location: row.location.clone(),
            details: Some(detail),
            tls: None,
            backed_by_nva_firewall: false,
        });
    }
}

/// Adds the enabled origins of a Standard/Premium profile to the App Gateway exclusion index
/// (origin hostnames, origin host headers and Private Link targets). Disabled origins are skipped
/// because they do not receive traffic.
fn index_afd_origins(details: &AfdProfileDetails, origin_index: &mut FrontDoorOriginIndex) {
    for (_, origins) in details.origin_groups.values() {
        for origin in origins {
            let props = &origin.properties;
            if is_disabled(props.enabled_state.as_deref()) {
                continue;
            }
            if let Some(host) = props.host_name.as_deref() {
                origin_index.insert_origin_host(host);
            }
            if let Some(host_hdr) = props.origin_host_header.as_deref() {
                origin_index.insert_origin_host(host_hdr);
            }
            if let Some(pl_id) = props
                .shared_private_link_resource
                .as_ref()
                .and_then(|spl| spl.private_link.as_ref())
                .and_then(|pl| pl.id.as_deref())
            {
                origin_index.insert_private_link_target(pl_id);
            }
        }
    }
}

/// Produces the exposure records, origin-index entries and route rows of one Standard/Premium profile.
fn process_afd_profile(
    ctx: &EnumerationContext,
    dns: &DnsIndex,
    details: AfdProfileDetails,
    records: &mut Vec<ExposureRecord>,
    fd_routes: &mut Vec<FrontDoorRouteRecord>,
    origin_index: &mut FrontDoorOriginIndex,
) {
    // ARG normally always returns the SKU; fall back to a generic label so the output is never blank.
    let sku_name = if details.row.sku_name.is_empty() {
        "AzureFrontDoor"
    } else {
        details.row.sku_name.as_str()
    };
    let sku_prefix = format!("sku={sku_name}");

    index_afd_origins(&details, origin_index);

    let mut emitted_fqdns = EmittedFqdns::new();

    // Custom domains (highest value FQDNs). They are reported regardless of validation state:
    // the FQDN is a public name of the profile either way.
    for cd in &details.custom_domains {
        if let Some(host) = cd.properties.host_name.as_deref().and_then(normalize_fqdn) {
            let validation = cd
                .properties
                .domain_validation_state
                .as_deref()
                .unwrap_or("unknown");
            let detail = format!(
                "{sku_prefix}, customDomain={}, validation={validation}",
                cd.name
            );
            register_frontend_fqdn(
                &mut emitted_fqdns,
                origin_index,
                dns,
                host,
                "front_door_custom_domain",
                detail,
                &sku_prefix,
            );
        }
    }

    // Default Front Door endpoints (*.azurefd.net) — enabled only for Public Exposure
    for ep in &details.endpoints {
        if is_disabled(ep.properties.enabled_state.as_deref()) {
            continue;
        }
        if let Some(host) = ep.properties.host_name.as_deref().and_then(normalize_fqdn) {
            let detail = format!("{sku_prefix}, endpoint={}", ep.name);
            register_frontend_fqdn(
                &mut emitted_fqdns,
                origin_index,
                dns,
                host,
                "front_door_endpoint",
                detail,
                &sku_prefix,
            );
        }
    }

    let sub_name = ctx.subscription_name(&details.row.subscription_id);
    let resource_kind = format_resource_kind(&details.row.resource_type, Some(sku_name));
    push_exposure_records(
        records,
        emitted_fqdns,
        &details.row,
        sub_name.as_deref(),
        &resource_kind,
    );

    // Build supplementary FQDN -> Route / RuleSet -> Origin mappings (including Disabled items & orphan FQDNs).
    build_afd_route_records(&details, sku_name, sub_name.as_deref(), dns, fd_routes);
}

// ---------------------------------------------------------------------------------------------
// Classic profile state helpers and exposure
// ---------------------------------------------------------------------------------------------

/// Classic profiles already migrated to Standard/Premium (or being deleted) are never reported.
fn is_classic_front_door_migrated_or_deleting(props: &Value) -> bool {
    if json_str(props, "resourceState")
        .is_some_and(|s| s.eq_ignore_ascii_case("Migrated") || s.eq_ignore_ascii_case("Deleting"))
    {
        return true;
    }
    pointer_str(props, "/extendedProperties/MigratedTo").is_some_and(|s| !s.trim().is_empty())
}

/// A Classic profile is disabled when either its `enabledState` or its `resourceState` says so.
/// Disabled profiles are kept in the route dataset (as `Disabled (Profile)`) but excluded from
/// Public Exposure and from the App Gateway exclusion index.
fn is_classic_front_door_disabled(props: &Value) -> bool {
    is_disabled(json_str(props, "enabledState")) || is_disabled(json_str(props, "resourceState"))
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
                pointer_str(r, "/properties/rulesEngine/id").is_some_and(|id| !id.trim().is_empty())
            })
        })
}

/// Adds the enabled backends of an active Classic profile to the App Gateway exclusion index.
fn index_classic_origins(props: &Value, origin_index: &mut FrontDoorOriginIndex) {
    let Some(pools) = props.get("backendPools").and_then(Value::as_array) else {
        return;
    };
    for pool in pools {
        let Some(backends) = pool
            .get("properties")
            .and_then(|p| p.get("backends"))
            .and_then(Value::as_array)
        else {
            continue;
        };
        for backend in backends {
            // Backends normally nest their settings under `properties`; tolerate the flat shape.
            let backend_props = backend.get("properties").unwrap_or(backend);
            if is_disabled(json_str(backend_props, "enabledState")) {
                continue;
            }
            if let Some(addr) = json_str(backend_props, "address") {
                origin_index.insert_origin_host(addr);
            }
            if let Some(hdr) = json_str(backend_props, "backendHostHeader") {
                origin_index.insert_origin_host(hdr);
            }
            if let Some(pl_id) = json_str(backend_props, "privateLinkResourceId") {
                origin_index.insert_private_link_target(pl_id);
            }
        }
    }
}

/// Collects the public FQDNs of an active Classic profile (every frontend endpoint, plus Azure
/// DNS `CNAME` aliases) and registers them in `origin_index`.
fn collect_classic_fqdns(
    props: &Value,
    dns: &DnsIndex,
    origin_index: &mut FrontDoorOriginIndex,
) -> EmittedFqdns {
    let mut emitted = EmittedFqdns::new();
    let Some(frontends) = props.get("frontendEndpoints").and_then(Value::as_array) else {
        return emitted;
    };
    for fe in frontends {
        let fe_name = json_str(fe, "name").unwrap_or("frontend");
        let host = fe
            .get("properties")
            .and_then(|p| json_str(p, "hostName"))
            .and_then(normalize_fqdn);
        if let Some(fqdn) = host {
            let source = if fqdn.ends_with(".azurefd.net") {
                "front_door_classic_endpoint"
            } else {
                "front_door_classic_custom_domain"
            };
            register_frontend_fqdn(
                &mut emitted,
                origin_index,
                dns,
                fqdn,
                source,
                format!("classic, frontend={fe_name}"),
                "classic",
            );
        }
    }
    emitted
}

/// Produces the exposure records, origin-index entries and route rows of one Classic profile.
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
        index_classic_origins(&row.properties, origin_index);
        let emitted = collect_classic_fqdns(&row.properties, dns, origin_index);
        let resource_kind = format_resource_kind(&row.resource_type, Some("Classic"));
        push_exposure_records(records, emitted, &row, sub_name.as_deref(), &resource_kind);
    }

    build_classic_route_records(&row, !profile_disabled, sub_name.as_deref(), dns, fd_routes);
}

// ---------------------------------------------------------------------------------------------
// Route row plumbing shared by Standard/Premium and Classic
// ---------------------------------------------------------------------------------------------

/// Identity columns that are identical for every row of one profile.
///
/// Row factories on this type replace what used to be a dozen hand-written
/// `FrontDoorRouteRecord { .. }` literals: every factory fills the profile identity, and callers
/// only provide what differs.
struct ProfileRows<'a> {
    subscription_id: &'a str,
    subscription_name: Option<&'a str>,
    resource_group: &'a str,
    front_door_name: &'a str,
    /// SKU label (`Premium_AzureFrontDoor`, `Standard_AzureFrontDoor`, or `Classic`).
    sku: &'a str,
}

/// One frontend FQDN as served by one route, with the state of every layer that can disable it.
///
/// Built once per `(route, FQDN)` pair and shared (it is `Copy`) by all rows that pair produces.
#[derive(Clone, Copy)]
struct RouteTarget<'a> {
    /// Endpoint name (`afdEndpoint` on Standard/Premium, `frontendEndpoint` on Classic).
    endpoint_name: &'a str,
    fqdn: &'a str,
    /// `Custom Domain` or `Default (*.azurefd.net)`.
    fqdn_type: &'a str,
    /// Portal-style patterns column of the route.
    patterns: &'a str,
    /// Portal-style accepted-protocols column of the route.
    accepted_protocols: &'a str,
    route_name: &'a str,
    /// Configured origin path (`None` when unset or `/`).
    origin_path: Option<&'a str>,
    /// Pre-formatted `Disabled (Domain Validation: ..)` text when the custom domain is not validated.
    domain_disabled: Option<&'a str>,
    /// `false` when the endpoint (Standard/Premium) or profile (Classic) is disabled.
    parent_enabled: bool,
    /// `Endpoint` or `Profile`: names the disabled parent layer in the composite state.
    parent_label: &'static str,
    route_enabled: bool,
}

impl RouteTarget<'_> {
    /// Composite `State` for a row of this target, given the rule and origin flags.
    fn state(&self, rule_enabled: bool, origin_enabled: bool) -> String {
        compute_composite_state(
            self.domain_disabled,
            self.parent_enabled,
            self.parent_label,
            self.route_enabled,
            rule_enabled,
            origin_enabled,
        )
    }

    /// Same target without an origin path (rows that never reach an origin do not show one).
    fn without_origin_path(self) -> Self {
        Self {
            origin_path: None,
            ..self
        }
    }
}

impl ProfileRows<'_> {
    /// Row for an FQDN that no route serves: patterns, protocols and route are `-` and no origin
    /// columns are filled.
    fn unrouted(
        &self,
        endpoint_name: Option<&str>,
        fqdn: &str,
        fqdn_type: &str,
        origin_routing: impl Into<String>,
        status: impl Into<String>,
        state: impl Into<String>,
    ) -> FrontDoorRouteRecord {
        FrontDoorRouteRecord {
            subscription_id: self.subscription_id.to_owned(),
            subscription_name: self.subscription_name.map(str::to_owned),
            resource_group: self.resource_group.to_owned(),
            front_door_name: self.front_door_name.to_owned(),
            sku: self.sku.to_owned(),
            endpoint_name: endpoint_name.map(str::to_owned),
            fqdn: fqdn.to_owned(),
            fqdn_type: fqdn_type.to_owned(),
            patterns: "-".to_owned(),
            accepted_protocols: "-".to_owned(),
            route: "-".to_owned(),
            origin_routing: origin_routing.into(),
            rule_condition: None,
            origin_group: None,
            origin_path: None,
            origin_fqdn: None,
            origin_host_header: None,
            origin_ip: None,
            origin_resolution_status: status.into(),
            resolved_at_utc: None,
            state: state.into(),
            raw_origin_target: None,
            private_link_note: None,
            appgw: AppGwChain::default(),
        }
    }

    /// Row for an FQDN served by a route. Origin-specific columns (`origin_host_header`,
    /// `raw_origin_target`, `private_link_note`, `appgw` ports) are left empty; callers that have
    /// a real origin fill them with struct-update syntax.
    fn routed(
        &self,
        target: &RouteTarget<'_>,
        origin_routing: &str,
        rule_condition: Option<&str>,
        origin_group: Option<String>,
        status: impl Into<String>,
        state: String,
    ) -> FrontDoorRouteRecord {
        FrontDoorRouteRecord {
            subscription_id: self.subscription_id.to_owned(),
            subscription_name: self.subscription_name.map(str::to_owned),
            resource_group: self.resource_group.to_owned(),
            front_door_name: self.front_door_name.to_owned(),
            sku: self.sku.to_owned(),
            endpoint_name: Some(target.endpoint_name.to_owned()),
            fqdn: target.fqdn.to_owned(),
            fqdn_type: target.fqdn_type.to_owned(),
            patterns: target.patterns.to_owned(),
            accepted_protocols: target.accepted_protocols.to_owned(),
            route: target.route_name.to_owned(),
            origin_routing: origin_routing.to_owned(),
            rule_condition: rule_condition.map(str::to_owned),
            origin_group,
            origin_path: target.origin_path.map(str::to_owned),
            origin_fqdn: None,
            origin_host_header: None,
            origin_ip: None,
            origin_resolution_status: status.into(),
            resolved_at_utc: None,
            state,
            raw_origin_target: None,
            private_link_note: None,
            appgw: AppGwChain::default(),
        }
    }

    /// Emits `DNS CNAME Alias` rows for Azure Public DNS aliases that point at one of `hosts`
    /// (the profile's own FQDNs) but are not themselves onboarded on the profile (`known_fqdns`).
    /// Each alias is reported once even when several of the profile's hosts lead to it.
    fn emit_unonboarded_cname_rows(
        &self,
        hosts: &[String],
        known_fqdns: &HashSet<String>,
        dns: &DnsIndex,
        out: &mut Vec<FrontDoorRouteRecord>,
    ) {
        let mut seen = HashSet::new();
        for target_host in hosts {
            for alias in dns.cname_aliases_for(target_host) {
                if known_fqdns.contains(&alias) || !seen.insert(alias.clone()) {
                    continue;
                }
                out.push(self.unrouted(
                    None,
                    &alias,
                    "DNS CNAME Alias",
                    format!("No Route (CNAME -> {target_host})"),
                    "No Origin (Dangling/Unonboarded CNAME)",
                    "Disabled (Unonboarded Domain)",
                ));
            }
        }
    }
}

/// Which origin group / backend pool a group of rows draws from and why.
struct OriginSelection<'a> {
    /// `Default (Route)` or `Changed by RuleSet '<rs>' (rule: <name>)`.
    origin_routing: &'a str,
    /// Rule conditions that lead here (`None` for the route's default origin group).
    rule_condition: Option<&'a str>,
    /// `false` when the rule that selects this group is disabled.
    rule_enabled: bool,
    /// Normalized ID of the origin group (Standard/Premium) or backend pool (Classic).
    group_id_norm: &'a str,
}

/// Wording differences between Standard/Premium and Classic in the `No Origin (...)` statuses.
struct OriginLabels {
    /// The referenced group/pool is not part of the profile.
    missing: &'static str,
    /// The group/pool exists but has no origins/backends.
    empty: &'static str,
    /// An origin/backend has no hostname/address configured.
    blank: &'static str,
}

const AFD_ORIGIN_LABELS: OriginLabels = OriginLabels {
    missing: "No Origin (Missing Origin Group)",
    empty: "No Origin (Empty Origin Group)",
    blank: "No Origin (Blank Origin Hostname)",
};

const CLASSIC_ORIGIN_LABELS: OriginLabels = OriginLabels {
    missing: "No Origin (Missing Backend Pool)",
    empty: "No Origin (Empty Backend Pool)",
    blank: "No Origin (Blank Backend Address)",
};

/// Lookup of origin groups / backend pools by normalized ID: `id -> (name, origins)`.
struct OriginCatalog<'a, O> {
    groups: &'a HashMap<String, (String, Vec<O>)>,
    labels: &'static OriginLabels,
}

/// Flavor-independent view of one origin (Standard/Premium) or backend (Classic).
struct OriginView<'a> {
    /// Configured hostname/address, trimmed (`None` when blank).
    host: Option<&'a str>,
    /// `originHostHeader` / `backendHostHeader`, trimmed (`None` when blank).
    host_header: Option<&'a str>,
    http_port: Option<u16>,
    https_port: Option<u16>,
    enabled: bool,
    /// Pre-formatted `Private Link (...)` note.
    private_link_note: Option<String>,
}

/// Implemented by the origin types of both profile flavors so one routine can emit their rows.
trait OriginSource {
    fn view(&self) -> OriginView<'_>;
}

impl OriginSource for AfdOrigin {
    fn view(&self) -> OriginView<'_> {
        let props = &self.properties;
        OriginView {
            host: non_empty_trimmed(props.host_name.as_deref()),
            host_header: non_empty_trimmed(props.origin_host_header.as_deref()),
            http_port: props.http_port,
            https_port: props.https_port,
            enabled: !is_disabled(props.enabled_state.as_deref()),
            private_link_note: format_afd_private_link_note(
                props.shared_private_link_resource.as_ref(),
            ),
        }
    }
}

/// Emits one row per origin of the group selected by `selection` (or a single
/// `No Origin (Missing/Empty ...)` row), resolving the per-origin `State` from the
/// endpoint/route/rule/origin/domain flags.
///
/// A new row starts as `Pending DNS` (or a `Blank` status when no hostname is configured); the
/// DNS resolution stage later replaces the status and fills the IP columns.
fn emit_origin_rows<O: OriginSource>(
    base: &ProfileRows<'_>,
    target: &RouteTarget<'_>,
    selection: &OriginSelection<'_>,
    catalog: &OriginCatalog<'_, O>,
    out: &mut Vec<FrontDoorRouteRecord>,
) {
    let labels = catalog.labels;
    let Some((group_name, origins)) = catalog.groups.get(selection.group_id_norm) else {
        // Dangling reference: only the last segment of the ID is available as a name.
        out.push(
            base.routed(
                target,
                selection.origin_routing,
                selection.rule_condition,
                selection
                    .group_id_norm
                    .rsplit('/')
                    .next()
                    .map(str::to_owned),
                labels.missing,
                target.state(selection.rule_enabled, true),
            ),
        );
        return;
    };

    if origins.is_empty() {
        out.push(base.routed(
            target,
            selection.origin_routing,
            selection.rule_condition,
            Some(group_name.clone()),
            labels.empty,
            target.state(selection.rule_enabled, true),
        ));
        return;
    }

    out.reserve(origins.len());
    for origin in origins {
        let view = origin.view();
        let status = if view.host.is_some() {
            "Pending DNS"
        } else {
            labels.blank
        };
        out.push(FrontDoorRouteRecord {
            origin_host_header: view.host_header.map(str::to_owned),
            raw_origin_target: view.host.map(str::to_owned),
            private_link_note: view.private_link_note,
            appgw: AppGwChain {
                origin_http_port: view.http_port,
                origin_https_port: view.https_port,
                ..AppGwChain::default()
            },
            ..base.routed(
                target,
                selection.origin_routing,
                selection.rule_condition,
                Some(group_name.clone()),
                status,
                target.state(selection.rule_enabled, view.enabled),
            )
        });
    }
}

/// Rules of one Rule Set that redirect traffic to the same origin group, collapsed into a single
/// set of output rows (`rule_names` / `rule_conditions` keep the individual rules).
///
/// Everything is borrowed from the compiled rule sets / rules engines of the profile.
#[derive(Debug)]
struct GroupedRuleOverride<'a> {
    rs_name: &'a str,
    /// Normalized ID of the overriding origin group / backend pool.
    og_id_norm: &'a str,
    rule_enabled: bool,
    /// Distinct rule names, in evaluation order.
    rule_names: Vec<&'a str>,
    /// `(rule name, condition text)` for every contributing rule (kept even when the text is empty).
    rule_conditions: Vec<(&'a str, Option<&'a str>)>,
}

impl GroupedRuleOverride<'_> {
    /// `Changed by RuleSet '<rs>' (rule: <name>)`, or `(rules: <n1>, <n2>)` when several rules agree.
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

    /// Single rule: its condition as-is. Several rules: `[rule] condition | [rule] condition`
    /// (rules without a condition text are left out).
    fn combined_condition(&self) -> Option<String> {
        if self.rule_conditions.len() <= 1 {
            return self
                .rule_conditions
                .first()
                .and_then(|(_, c)| c.map(str::to_owned));
        }
        let parts: Vec<String> = self
            .rule_conditions
            .iter()
            .filter_map(|(rname, c_opt)| c_opt.map(|c| format!("[{rname}] {c}")))
            .collect();
        (!parts.is_empty()).then(|| parts.join(" | "))
    }
}

/// Adds a `(rule set, origin group, enabled flag)` override, merging it into an existing group
/// when the same Rule Set already targets the same origin group with the same enabled flag.
fn push_grouped_rule_override<'a>(
    groups: &mut Vec<GroupedRuleOverride<'a>>,
    rs_name: &'a str,
    og_id_norm: &'a str,
    rule_enabled: bool,
    rule_name: &'a str,
    condition: Option<&'a str>,
) {
    if let Some(existing) = groups.iter_mut().find(|g| {
        g.rs_name.eq_ignore_ascii_case(rs_name)
            && g.og_id_norm == og_id_norm
            && g.rule_enabled == rule_enabled
    }) {
        if !existing.rule_names.contains(&rule_name) {
            existing.rule_names.push(rule_name);
        }
        existing.rule_conditions.push((rule_name, condition));
    } else {
        groups.push(GroupedRuleOverride {
            rs_name,
            og_id_norm,
            rule_enabled,
            rule_names: vec![rule_name],
            rule_conditions: vec![(rule_name, condition)],
        });
    }
}

/// Portal-style "Accepted protocols"; an empty list defaults to both, like ARM does.
fn format_route_protocols<S: Borrow<str>>(protocols: &[S], https_redirect: Option<&str>) -> String {
    let has_protocol = |name: &str| {
        protocols
            .iter()
            .any(|p| p.borrow().eq_ignore_ascii_case(name))
    };
    let has_http = has_protocol("Http");
    let has_https = has_protocol("Https");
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
fn format_route_patterns<S: Borrow<str>>(patterns: &[S]) -> String {
    if patterns.is_empty() {
        "/*".to_owned()
    } else {
        patterns.join(", ")
    }
}

/// Origin path as shown in the output: blank and `/` (the default) are reported as unset.
fn normalize_origin_path(origin_path: Option<&str>) -> Option<String> {
    non_empty_trimmed(origin_path)
        .filter(|p| *p != "/")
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

/// `Private Link (<status>, <location>)` note for an origin that uses a shared Private Link
/// resource; `None` when the origin has no (or an empty) Private Link target.
fn format_afd_private_link_note(spl: Option<&SharedPrivateLinkResource>) -> Option<String> {
    let spl = spl?;
    non_empty_trimmed(spl.private_link.as_ref()?.id.as_deref())?;
    let status = non_empty_trimmed(spl.status.as_deref());
    let loc = non_empty_trimmed(spl.private_link_location.as_deref());
    Some(match (status, loc) {
        (Some(st), Some(l)) => format!("Private Link ({st}, {l})"),
        (Some(st), None) => format!("Private Link ({st})"),
        (None, Some(l)) => format!("Private Link ({l})"),
        (None, None) => "Private Link".to_owned(),
    })
}

/// Human-readable target of a `UrlRedirect` action, e.g. `https://host/path`, `/path`, or `HTTPS`
/// for a protocol-only redirect; `Redirect` when nothing more specific is configured.
fn format_afd_redirect_target(params: &Value) -> String {
    let proto = json_str(params, "destinationProtocol").unwrap_or("");
    let host = json_str(params, "customHostname").map_or("", str::trim);
    let path = json_str(params, "customPath").map_or("", str::trim);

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

// ---------------------------------------------------------------------------------------------
// Rule conditions: compiled once, evaluated per (route, FQDN)
// ---------------------------------------------------------------------------------------------
//
// Rule Sets (Standard/Premium) and rules engines (Classic) are shared by many routes and, through
// custom domains, evaluated once per FQDN of every route. The raw conditions are JSON, so they are
// compiled a single time into `CompiledCondition`s whose operands are already normalized; the
// evaluation functions below then only compare strings.
//
// Pruning is deliberately conservative: a rule is dropped for an FQDN/route only when one of its
// *static* conditions provably cannot match. Anything unknown (other match variables, other
// operators, negated conditions, regex, ...) keeps the rule so no potential override is hidden.

/// Operator of a rule condition (the subset that can be evaluated statically).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConditionOp {
    Any,
    Equal,
    Contains,
    BeginsWith,
    EndsWith,
    /// Any operator that cannot be evaluated statically (`RegEx`, `GreaterThan`, `IPMatch`, ...).
    Other,
}

impl ConditionOp {
    /// Parses an ARM operator name (case-insensitive).
    fn parse(raw: &str) -> Self {
        const NAMES: [(&str, ConditionOp); 5] = [
            ("Any", ConditionOp::Any),
            ("Equal", ConditionOp::Equal),
            ("Contains", ConditionOp::Contains),
            ("BeginsWith", ConditionOp::BeginsWith),
            ("EndsWith", ConditionOp::EndsWith),
        ];
        NAMES
            .iter()
            .find(|(name, _)| raw.eq_ignore_ascii_case(name))
            .map_or(Self::Other, |&(_, op)| op)
    }
}

/// Which request attribute a condition inspects, with its pre-normalized operands.
#[derive(Debug)]
enum ConditionTarget {
    /// `Host` header (`HostName` condition or `RequestHeader[Host]`): lowercase hosts without port
    /// or trailing dot.
    Host(Vec<String>),
    /// Request path (`UrlPath` / Classic `RequestPath`): lowercase paths with a leading `/`.
    Path(Vec<String>),
    /// Full request URL (`RequestUri`): `(host, optional path)` per value. `None` when there are
    /// no values or any value is not an `http(s)://` URL, in which case nothing can be pruned.
    Uri(Option<Vec<(String, Option<String>)>>),
    /// Any other attribute (never prunes; blocks the "exhaustive" classification).
    Other,
}

/// A rule condition with normalized operands (see the section comment above).
#[derive(Debug)]
struct CompiledCondition {
    target: ConditionTarget,
    op: ConditionOp,
    negate: bool,
}

/// Request attribute kinds recognised when compiling a condition.
#[derive(Clone, Copy)]
enum ConditionKind {
    Host,
    Path,
    Uri,
    Other,
}

/// Compiles one condition from its already extracted JSON parts.
fn compile_condition(
    kind: ConditionKind,
    op: &str,
    negate: bool,
    values: &[&str],
) -> CompiledCondition {
    let target = match kind {
        ConditionKind::Host => {
            ConditionTarget::Host(values.iter().map(|v| normalize_host_value(v)).collect())
        }
        ConditionKind::Path => ConditionTarget::Path(
            values
                .iter()
                .map(|v| ensure_leading_slash_lower(v))
                .collect(),
        ),
        ConditionKind::Uri => {
            let parsed: Option<Vec<(String, Option<String>)>> = values
                .iter()
                .map(|v| {
                    parse_http_url_host_and_path(v)
                        .map(|(host, path)| (host, path.map(|p| ensure_leading_slash_lower(&p))))
                })
                .collect();
            ConditionTarget::Uri(parsed.filter(|p| !p.is_empty()))
        }
        ConditionKind::Other => ConditionTarget::Other,
    };
    CompiledCondition {
        target,
        op: ConditionOp::parse(op),
        negate,
    }
}

/// Compiles a Standard/Premium rule condition (`name` selects the attribute, `parameters` the operands).
fn compile_afd_condition(cond: &AfdRuleCondition) -> CompiledCondition {
    let params = &cond.parameters;
    let selector = json_str(params, "selector").map(str::trim);
    let kind = if cond.name.eq_ignore_ascii_case("HostName")
        || (cond.name.eq_ignore_ascii_case("RequestHeader")
            && selector.is_some_and(|s| s.eq_ignore_ascii_case("Host")))
    {
        ConditionKind::Host
    } else if cond.name.eq_ignore_ascii_case("UrlPath") {
        ConditionKind::Path
    } else if cond.name.eq_ignore_ascii_case("RequestUri") {
        ConditionKind::Uri
    } else {
        ConditionKind::Other
    };
    compile_condition(
        kind,
        json_str(params, "operator").unwrap_or(""),
        params
            .get("negateCondition")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        &string_values(params.get("matchValues")),
    )
}

/// Compiles a Classic rules-engine `matchConditions` entry.
///
/// Classic only exposes the `Host` header (as `RequestHeader` + `selector: Host`) and the request
/// path (`RequestPath`) for static pruning.
fn compile_classic_condition(cond: &Value) -> CompiledCondition {
    let var = json_str(cond, "rulesEngineMatchVariable").unwrap_or("");
    let selector = json_str(cond, "selector").map(str::trim);
    let kind = if var.eq_ignore_ascii_case("RequestHeader")
        && selector.is_some_and(|s| s.eq_ignore_ascii_case("Host"))
    {
        ConditionKind::Host
    } else if var.eq_ignore_ascii_case("RequestPath") {
        ConditionKind::Path
    } else {
        ConditionKind::Other
    };
    compile_condition(
        kind,
        json_str(cond, "rulesEngineOperator").unwrap_or(""),
        cond.get("negateCondition")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        &string_values(cond.get("rulesEngineMatchValue")),
    )
}

/// Returns `false` when a rule's static `HostName` / `RequestHeader[Host]`, `UrlPath` /
/// `RequestPath`, or full-URL `RequestUri` condition is provably impossible for
/// `(fqdn, route_patterns)`.
///
/// * `fqdn` must be normalized (lowercase, no trailing dot); all callers pass [`normalize_fqdn`] output.
/// * `route_patterns` are the route's `patternsToMatch`, normalized with [`ensure_leading_slash_lower`]
///   (an empty list means "every path").
fn conditions_may_match(
    conditions: &[CompiledCondition],
    fqdn: &str,
    route_patterns: &[String],
) -> bool {
    conditions
        .iter()
        .all(|cond| condition_may_match(cond, fqdn, route_patterns))
}

/// Single-condition variant of [`conditions_may_match`].
fn condition_may_match(cond: &CompiledCondition, fqdn: &str, route_patterns: &[String]) -> bool {
    match &cond.target {
        ConditionTarget::Host(values) => {
            eval_host_condition(fqdn, cond.op, cond.negate, values) != Some(false)
        }
        // Only a positive BeginsWith/Equal over at least one value can be proven impossible.
        ConditionTarget::Path(values) if !cond.negate && !values.is_empty() => match cond.op {
            ConditionOp::BeginsWith => values
                .iter()
                .any(|v| path_prefix_compatible_with_route(v, route_patterns)),
            ConditionOp::Equal => values
                .iter()
                .any(|v| exact_path_compatible_with_route(v, route_patterns)),
            _ => true,
        },
        ConditionTarget::Uri(Some(urls))
            if !cond.negate && matches!(cond.op, ConditionOp::BeginsWith | ConditionOp::Equal) =>
        {
            let begins_with = cond.op == ConditionOp::BeginsWith;
            urls.iter().any(|(url_host, url_path)| match url_path {
                Some(url_path) => {
                    url_host == fqdn
                        && if begins_with {
                            path_prefix_compatible_with_route(url_path, route_patterns)
                        } else {
                            exact_path_compatible_with_route(url_path, route_patterns)
                        }
                }
                // A URL without a path only constrains the host.
                None => {
                    if begins_with {
                        fqdn.starts_with(url_host.as_str())
                    } else {
                        fqdn == url_host
                    }
                }
            })
        }
        _ => true,
    }
}

/// Returns `true` when every condition on an already-matched rule is guaranteed to hold for
/// 100% of runtime requests to `fqdn` (e.g. `conditions == []` or `Host == fqdn` only).
///
/// Such a rule applies to all traffic of the FQDN, so a route's placeholder `originGroup` can no
/// longer be reached when the rule overrides the origin group or redirects.
fn conditions_cover_fqdn(conditions: &[CompiledCondition], fqdn: &str) -> bool {
    conditions.iter().all(|cond| match &cond.target {
        ConditionTarget::Host(values) => {
            eval_host_condition(fqdn, cond.op, cond.negate, values) == Some(true)
        }
        // "Any" path/URI matches every request; every other operator can filter some of them.
        ConditionTarget::Path(_) | ConditionTarget::Uri(_) => {
            cond.op == ConditionOp::Any && !cond.negate
        }
        ConditionTarget::Other => false,
    })
}

/// Normalizes a Host-condition operand the way `fqdn` is normalized: no surrounding blanks,
/// trailing dot or `:port`, lowercase.
fn normalize_host_value(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.');
    let host_only = match trimmed.rsplit_once(':') {
        Some((h, port)) if !h.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => trimmed,
    };
    host_only.to_ascii_lowercase()
}

/// Evaluates a Host-header condition against `fqdn`. Returns `None` for unsupported operators
/// so the caller can conservatively keep the rule.
fn eval_host_condition(
    fqdn: &str,
    op: ConditionOp,
    negate: bool,
    values: &[String],
) -> Option<bool> {
    let raw = match op {
        ConditionOp::Any => true,
        ConditionOp::Equal => values.iter().any(|v| v == fqdn),
        ConditionOp::Contains => values.iter().any(|v| fqdn.contains(v.as_str())),
        ConditionOp::BeginsWith => values.iter().any(|v| fqdn.starts_with(v.as_str())),
        ConditionOp::EndsWith => values.iter().any(|v| fqdn.ends_with(v.as_str())),
        ConditionOp::Other => return None,
    };
    Some(raw != negate)
}

/// Lowercases a path/pattern and makes sure it starts with `/` (blank becomes `/`).
fn ensure_leading_slash_lower(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.starts_with('/') {
        trimmed
    } else {
        format!("/{trimmed}")
    }
}

/// Normalizes route `patternsToMatch` once per route for [`conditions_may_match`].
fn normalize_route_patterns<S: Borrow<str>>(patterns: &[S]) -> Vec<String> {
    patterns
        .iter()
        .map(|p| ensure_leading_slash_lower(p.borrow()))
        .collect()
}

/// `true` when a rule's path prefix can overlap at least one route pattern (patterns may end in `*`).
///
/// `rule_prefix` and `route_patterns` are normalized by [`ensure_leading_slash_lower`], which
/// guarantees a leading `/`, so the catch-all `/*` pattern always overlaps.
fn path_prefix_compatible_with_route(rule_prefix: &str, route_patterns: &[String]) -> bool {
    if route_patterns.is_empty() {
        return true;
    }
    route_patterns.iter().any(|pat| {
        if let Some(prefix) = pat.strip_suffix('*') {
            prefix.starts_with(rule_prefix) || rule_prefix.starts_with(prefix)
        } else {
            pat.starts_with(rule_prefix)
        }
    })
}

/// `true` when an exact rule path can be served by at least one route pattern.
///
/// Inputs are normalized like in [`path_prefix_compatible_with_route`].
fn exact_path_compatible_with_route(rule_exact: &str, route_patterns: &[String]) -> bool {
    if route_patterns.is_empty() {
        return true;
    }
    route_patterns.iter().any(|pat| {
        if let Some(prefix) = pat.strip_suffix('*') {
            rule_exact == prefix.trim_end_matches('/') || rule_exact.starts_with(prefix)
        } else {
            pat == rule_exact
        }
    })
}

/// Splits an `http(s)://host[:port][/path][?query]` URL into a lowercase host (no port/trailing
/// dot) and an optional lowercase path (query removed). Returns `None` for other schemes or an
/// empty host.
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
            (&rest[..idx], Some(path_no_query.to_ascii_lowercase()))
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

/// Joins `lhs op 'v1|v2'` style parts used by the condition summaries.
fn format_condition_part(lhs: &str, negate: bool, op: &str, values: &[&str]) -> String {
    let neg_prefix = if negate { "!" } else { "" };
    if values.is_empty() {
        format!("{lhs} {neg_prefix}{op}")
    } else {
        format!("{lhs} {neg_prefix}{op} '{}'", values.join("|"))
    }
}

/// Human-readable summary of a Standard/Premium rule's conditions for the `Rule Condition`
/// column; `Any` conditions (always true) are omitted. `None` when nothing is left.
fn summarize_afd_conditions(conditions: &[AfdRuleCondition]) -> Option<String> {
    let mut parts = Vec::new();
    for cond in conditions {
        let params = &cond.parameters;
        let op = json_str(params, "operator").unwrap_or("");
        let negate = params
            .get("negateCondition")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if op.eq_ignore_ascii_case("Any") && !negate {
            continue;
        }
        let values = string_values(params.get("matchValues"));
        let lhs = match non_empty_trimmed(json_str(params, "selector")) {
            Some(sel) => format!("{}[{sel}]", cond.name),
            None => cond.name.clone(),
        };
        parts.push(format_condition_part(&lhs, negate, op, &values));
    }
    (!parts.is_empty()).then(|| parts.join(" && "))
}

/// Classic counterpart of [`summarize_afd_conditions`] for rules-engine `matchConditions`.
fn summarize_classic_conditions(conditions: &[Value]) -> Option<String> {
    let mut parts = Vec::new();
    for cond in conditions {
        let var = json_str(cond, "rulesEngineMatchVariable").unwrap_or("Match");
        let op = json_str(cond, "rulesEngineOperator").unwrap_or("");
        let negate = cond
            .get("negateCondition")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if op.eq_ignore_ascii_case("Any") && !negate {
            continue;
        }
        let values = string_values(cond.get("rulesEngineMatchValue"));
        parts.push(format_condition_part(var, negate, op, &values));
    }
    (!parts.is_empty()).then(|| parts.join(" && "))
}

// ---------------------------------------------------------------------------------------------
// Standard/Premium: FQDN -> Route -> Origin rows
// ---------------------------------------------------------------------------------------------

/// What a Rule Set rule does with the traffic it matches.
#[derive(Debug)]
enum RuleEffect {
    /// `RouteConfigurationOverride` / `OriginGroupOverride` actions: normalized IDs of the origin
    /// groups the rule can send traffic to (one per action, in action order).
    OverrideOriginGroups(Vec<String>),
    /// `UrlRedirect` actions (only relevant when the rule has no origin group override).
    Redirect {
        /// Formatted redirect target of every `UrlRedirect` action.
        targets: Vec<String>,
        /// `targets` joined with `, ` (what an unconditional redirect reports).
        joined: String,
    },
}

/// A Rule Set rule reduced to what matters for the FQDN -> origin mapping.
///
/// Rules without an origin group override or redirect (header modifications, cache settings, ...)
/// cannot change where traffic goes and are dropped at compile time.
#[derive(Debug)]
struct CompiledAfdRule<'a> {
    name: &'a str,
    enabled: bool,
    /// `matchProcessingBehavior == Stop`: later rules are not evaluated once this one matched.
    stop_processing: bool,
    conditions: Vec<CompiledCondition>,
    /// `Rule Condition` column text: condition summary plus `[rewrite -> dest]` when the rule also rewrites the URL.
    description: Option<String>,
    effect: RuleEffect,
}

/// A Rule Set with its routing-relevant rules, in evaluation (`order`) order.
#[derive(Debug)]
struct CompiledRuleSet<'a> {
    name: &'a str,
    rules: Vec<CompiledAfdRule<'a>>,
}

/// Compiles a rule; returns `None` when the rule can neither override the origin group nor redirect.
fn compile_afd_rule(rule: &AfdRule) -> Option<CompiledAfdRule<'_>> {
    let props = &rule.properties;
    let mut og_ids: Vec<String> = Vec::new();
    let mut redirects: Vec<String> = Vec::new();
    let mut rewrite_dest: Option<&str> = None;

    // The origin group is referenced at a different JSON location depending on the action flavor.
    for action in &props.actions {
        let params = &action.parameters;
        if action
            .name
            .eq_ignore_ascii_case("RouteConfigurationOverride")
        {
            if let Some(og_id) =
                non_empty_trimmed(pointer_str(params, "/originGroupOverride/originGroup/id"))
            {
                og_ids.push(normalize_resource_id(og_id));
            }
        } else if action.name.eq_ignore_ascii_case("OriginGroupOverride") {
            if let Some(og_id) = non_empty_trimmed(pointer_str(params, "/originGroup/id")) {
                og_ids.push(normalize_resource_id(og_id));
            }
        } else if action.name.eq_ignore_ascii_case("UrlRewrite") {
            // The last rewrite action wins, even when it carries no destination.
            rewrite_dest = non_empty_trimmed(json_str(params, "destination"));
        } else if action.name.eq_ignore_ascii_case("UrlRedirect") {
            redirects.push(format_afd_redirect_target(params));
        }
    }

    // An origin group override takes precedence over a redirect in the same rule.
    let effect = if !og_ids.is_empty() {
        RuleEffect::OverrideOriginGroups(og_ids)
    } else if !redirects.is_empty() {
        RuleEffect::Redirect {
            joined: redirects.join(", "),
            targets: redirects,
        }
    } else {
        return None;
    };

    let description = match (summarize_afd_conditions(&props.conditions), rewrite_dest) {
        (Some(c), Some(dest)) => Some(format!("{c} [rewrite -> {dest}]")),
        (Some(c), None) => Some(c),
        (None, Some(dest)) => Some(format!("rewrite -> {dest}")),
        (None, None) => None,
    };

    Some(CompiledAfdRule {
        name: &rule.name,
        enabled: !is_disabled(props.enabled_state.as_deref()),
        stop_processing: props
            .match_processing_behavior
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("Stop")),
        conditions: props.conditions.iter().map(compile_afd_condition).collect(),
        description,
        effect,
    })
}

/// A redirect rule that applies to 100% of an FQDN's traffic on a route.
struct UnconditionalRedirect<'a> {
    rule_set: &'a str,
    rule: &'a str,
    /// Formatted redirect target(s).
    target: &'a str,
    condition: Option<&'a str>,
}

/// Result of evaluating a route's Rule Sets for one FQDN.
#[derive(Default)]
struct RuleSetOutcome<'a> {
    /// An enabled, exhaustive rule overrides or redirects all traffic, so the route's placeholder
    /// `originGroup` is unreachable.
    suppress_primary_og: bool,
    unconditional_redirect: Option<UnconditionalRedirect<'a>>,
    /// Origin group overrides that can match, collapsed per `(rule set, origin group, enabled)`.
    grouped_overrides: Vec<GroupedRuleOverride<'a>>,
    /// Redirect targets of rules that only match part of the traffic.
    conditional_redirects: Vec<&'a str>,
}

/// Evaluates the Rule Sets attached to a route for one FQDN, in Rule Set attachment order and rule
/// `order` order.
///
/// Rules are evaluated per FQDN because shared Rule Sets often filter on the Host header; rules
/// that cannot match this FQDN/route are pruned by [`conditions_may_match`]. An exhaustive rule
/// (see [`conditions_cover_fqdn`]) that overrides the origin group makes the route's own origin
/// group unreachable; with `matchProcessingBehavior=Stop` it also ends the evaluation. An
/// exhaustive redirect always ends it, because the request never reaches an origin.
fn evaluate_rule_sets<'a>(
    rule_sets: &[&'a CompiledRuleSet<'a>],
    fqdn: &str,
    route_patterns: &[String],
) -> RuleSetOutcome<'a> {
    let mut outcome = RuleSetOutcome::default();

    'rulesets: for rs in rule_sets {
        for rule in &rs.rules {
            if !conditions_may_match(&rule.conditions, fqdn, route_patterns) {
                continue;
            }
            match &rule.effect {
                RuleEffect::OverrideOriginGroups(og_ids) => {
                    for og_id_norm in og_ids {
                        push_grouped_rule_override(
                            &mut outcome.grouped_overrides,
                            rs.name,
                            og_id_norm,
                            rule.enabled,
                            rule.name,
                            rule.description.as_deref(),
                        );
                    }
                    if rule.enabled && conditions_cover_fqdn(&rule.conditions, fqdn) {
                        outcome.suppress_primary_og = true;
                        if rule.stop_processing {
                            break 'rulesets;
                        }
                    }
                }
                RuleEffect::Redirect { targets, joined } => {
                    if rule.enabled && conditions_cover_fqdn(&rule.conditions, fqdn) {
                        outcome.suppress_primary_og = true;
                        outcome.unconditional_redirect = Some(UnconditionalRedirect {
                            rule_set: rs.name,
                            rule: rule.name,
                            target: joined,
                            condition: rule.description.as_deref(),
                        });
                        break 'rulesets;
                    }
                    outcome
                        .conditional_redirects
                        .extend(targets.iter().map(String::as_str));
                }
            }
        }
    }

    outcome
}

/// A custom domain of the profile whose hostname is known.
struct AfdCustomDomainInfo {
    /// Normalized hostname.
    fqdn: String,
    /// `Disabled (Domain Validation: <state>)` when the domain is not (or no longer) validated.
    validation_disabled: Option<String>,
}

/// One `afdEndpoint` with its derived flags.
struct AfdEndpointView<'a> {
    name: &'a str,
    enabled: bool,
    /// Normalized default `*.azurefd.net` hostname.
    default_fqdn: Option<String>,
}

/// A frontend FQDN served by a route.
struct RouteFqdn<'a> {
    fqdn: &'a str,
    /// `Custom Domain` or `Default (*.azurefd.net)`.
    fqdn_type: &'static str,
    domain_disabled: Option<&'a str>,
}

/// Per-profile state shared by all routes while building Standard/Premium rows.
struct AfdRouteBuilder<'a> {
    details: &'a AfdProfileDetails,
    base: ProfileRows<'a>,
    /// Rule Sets compiled once per profile, keyed by normalized Rule Set ID.
    rule_sets: HashMap<&'a str, CompiledRuleSet<'a>>,
    /// Custom domains that have a hostname, in ARM order.
    custom_domains: Vec<AfdCustomDomainInfo>,
    /// Normalized custom domain ID -> index into `custom_domains`.
    custom_domain_index: HashMap<String, usize>,
    /// Every FQDN (custom domains + default endpoint names) onboarded on the profile.
    known_fqdns: HashSet<String>,
    /// Same FQDNs as `known_fqdns`, in a stable order, used to discover DNS CNAME aliases.
    hosts_for_cname: Vec<String>,
}

impl<'a> AfdRouteBuilder<'a> {
    fn new(
        details: &'a AfdProfileDetails,
        sku_name: &'a str,
        subscription_name: Option<&'a str>,
    ) -> Self {
        let mut custom_domains = Vec::new();
        let mut custom_domain_index = HashMap::new();
        let mut known_fqdns = HashSet::new();
        let mut hosts_for_cname = Vec::new();

        for cd in &details.custom_domains {
            let Some(fqdn) = cd.properties.host_name.as_deref().and_then(normalize_fqdn) else {
                continue;
            };
            // Only these validation states mean the domain does not serve traffic (yet / any more).
            let validation_disabled =
                non_empty_trimmed(cd.properties.domain_validation_state.as_deref())
                    .filter(|v| {
                        v.eq_ignore_ascii_case("Pending")
                            || v.eq_ignore_ascii_case("TimedOut")
                            || v.eq_ignore_ascii_case("Rejected")
                            || v.eq_ignore_ascii_case("Expired")
                    })
                    .map(|v| format!("Disabled (Domain Validation: {v})"));
            known_fqdns.insert(fqdn.clone());
            hosts_for_cname.push(fqdn.clone());
            let info = AfdCustomDomainInfo {
                fqdn,
                validation_disabled,
            };
            match custom_domain_index.entry(normalize_resource_id(&cd.id)) {
                Entry::Occupied(slot) => custom_domains[*slot.get()] = info,
                Entry::Vacant(slot) => {
                    slot.insert(custom_domains.len());
                    custom_domains.push(info);
                }
            }
        }

        for ep in &details.endpoints {
            if let Some(fqdn) = ep.properties.host_name.as_deref().and_then(normalize_fqdn) {
                known_fqdns.insert(fqdn.clone());
                hosts_for_cname.push(fqdn);
            }
        }

        let rule_sets = details
            .rule_sets
            .iter()
            .map(|(id, rs)| {
                (
                    id.as_str(),
                    CompiledRuleSet {
                        name: &rs.name,
                        rules: rs.rules.iter().filter_map(compile_afd_rule).collect(),
                    },
                )
            })
            .collect();

        Self {
            details,
            base: ProfileRows {
                subscription_id: &details.row.subscription_id,
                subscription_name,
                resource_group: &details.row.resource_group,
                front_door_name: &details.row.name,
                sku: sku_name,
            },
            rule_sets,
            custom_domains,
            custom_domain_index,
            known_fqdns,
            hosts_for_cname,
        }
    }

    /// Emits the rows of one route: for every FQDN it serves, the default origin group (unless a
    /// rule makes it unreachable), the Rule Set overrides that can match, and an unconditional
    /// redirect when one applies. Marks the custom domains the route is attached to in
    /// `routed_custom_domains`; returns whether the route serves the endpoint's default domain.
    fn emit_route(
        &self,
        ep: &AfdEndpointView<'_>,
        route: &AfdRoute,
        routed_custom_domains: &mut [bool],
        out: &mut Vec<FrontDoorRouteRecord>,
    ) -> bool {
        let props = &route.properties;
        let route_enabled = !is_disabled(props.enabled_state.as_deref());

        // Collect all frontend FQDNs served by this route.
        let mut route_fqdns: Vec<RouteFqdn<'_>> = Vec::new();
        for cd_ref in &props.custom_domains {
            let Some(cd_id) = cd_ref.id.as_deref() else {
                continue;
            };
            if let Some(&idx) = self.custom_domain_index.get(&normalize_resource_id(cd_id)) {
                routed_custom_domains[idx] = true;
                let cd = &self.custom_domains[idx];
                route_fqdns.push(RouteFqdn {
                    fqdn: &cd.fqdn,
                    fqdn_type: "Custom Domain",
                    domain_disabled: cd.validation_disabled.as_deref(),
                });
            }
        }

        // The default `*.azurefd.net` name is served by the route unless explicitly unlinked.
        let mut default_domain_routed = false;
        if !is_disabled(props.link_to_default_domain.as_deref())
            && let Some(def_fqdn) = ep.default_fqdn.as_deref()
        {
            default_domain_routed = true;
            route_fqdns.push(RouteFqdn {
                fqdn: def_fqdn,
                fqdn_type: "Default (*.azurefd.net)",
                domain_disabled: None,
            });
        }

        if route_fqdns.is_empty() {
            return default_domain_routed;
        }

        // Everything below depends on the route only, so it is computed once for all its FQDNs.
        let route_patterns = format_route_patterns(&props.patterns_to_match);
        let route_patterns_norm = normalize_route_patterns(&props.patterns_to_match);
        let route_origin_path = normalize_origin_path(props.origin_path.as_deref());
        let route_protocols =
            format_route_protocols(&props.supported_protocols, props.https_redirect.as_deref());
        let primary_og_norm =
            non_empty_trimmed(props.origin_group.as_ref().and_then(|og| og.id.as_deref()))
                .map(normalize_resource_id);
        let route_rule_sets: Vec<&CompiledRuleSet<'_>> = props
            .rule_sets
            .iter()
            .filter_map(|rs_ref| rs_ref.id.as_deref())
            .filter_map(|rs_id| self.rule_sets.get(normalize_resource_id(rs_id).as_str()))
            .collect();
        let catalog = OriginCatalog {
            groups: &self.details.origin_groups,
            labels: &AFD_ORIGIN_LABELS,
        };

        for route_fqdn in &route_fqdns {
            let target = RouteTarget {
                endpoint_name: ep.name,
                fqdn: route_fqdn.fqdn,
                fqdn_type: route_fqdn.fqdn_type,
                patterns: &route_patterns,
                accepted_protocols: &route_protocols,
                route_name: &route.name,
                origin_path: route_origin_path.as_deref(),
                domain_disabled: route_fqdn.domain_disabled,
                parent_enabled: ep.enabled,
                parent_label: "Endpoint",
                route_enabled,
            };
            let outcome =
                evaluate_rule_sets(&route_rule_sets, route_fqdn.fqdn, &route_patterns_norm);

            // 1. Default origin group configured on the route (unless 100% overridden/redirected by a rule)
            if !outcome.suppress_primary_og {
                if let Some(og_id_norm) = primary_og_norm.as_deref() {
                    emit_origin_rows(
                        &self.base,
                        &target,
                        &OriginSelection {
                            origin_routing: "Default (Route)",
                            rule_condition: None,
                            rule_enabled: true,
                            group_id_norm: og_id_norm,
                        },
                        &catalog,
                        out,
                    );
                } else if outcome.grouped_overrides.is_empty() {
                    let (origin_routing, status) = if outcome.conditional_redirects.is_empty() {
                        (
                            "Default (Route)",
                            "No Origin (Unassigned Origin Group)".to_owned(),
                        )
                    } else {
                        (
                            "Redirect Only (Route)",
                            format!(
                                "No Origin (Redirect Only -> {})",
                                outcome.conditional_redirects.join(", ")
                            ),
                        )
                    };
                    out.push(self.base.routed(
                        &target.without_origin_path(),
                        origin_routing,
                        None,
                        None,
                        status,
                        target.state(true, true),
                    ));
                }
            }

            // 2. Origin groups reached via matching Rule Set overrides (collapsed when same RuleSet targets same OriginGroup)
            for grp in &outcome.grouped_overrides {
                let origin_routing = grp.origin_routing_label();
                let rule_condition = grp.combined_condition();
                emit_origin_rows(
                    &self.base,
                    &target,
                    &OriginSelection {
                        origin_routing: &origin_routing,
                        rule_condition: rule_condition.as_deref(),
                        rule_enabled: grp.rule_enabled,
                        group_id_norm: grp.og_id_norm,
                    },
                    &catalog,
                    out,
                );
            }

            // 3. Unconditional redirect rule terminating this route before reaching the placeholder originGroup
            if let Some(redirect) = &outcome.unconditional_redirect
                && outcome.grouped_overrides.is_empty()
            {
                out.push(self.base.routed(
                    &target.without_origin_path(),
                    &format!(
                        "Redirected by RuleSet '{}' (rule: {})",
                        redirect.rule_set, redirect.rule
                    ),
                    redirect.condition,
                    None,
                    format!("No Origin (Redirect Only -> {})", redirect.target),
                    target.state(true, true),
                ));
            }
        }

        default_domain_routed
    }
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
fn build_afd_route_records(
    details: &AfdProfileDetails,
    sku_name: &str,
    sub_name: Option<&str>,
    dns: &DnsIndex,
    out: &mut Vec<FrontDoorRouteRecord>,
) {
    let builder = AfdRouteBuilder::new(details, sku_name, sub_name);
    let mut routed_custom_domains = vec![false; builder.custom_domains.len()];

    for ep in &details.endpoints {
        let view = AfdEndpointView {
            name: &ep.name,
            enabled: !is_disabled(ep.properties.enabled_state.as_deref()),
            default_fqdn: ep.properties.host_name.as_deref().and_then(normalize_fqdn),
        };
        let routes = details
            .routes_by_endpoint
            .get(&normalize_resource_id(&ep.id))
            .map_or(&[][..], Vec::as_slice);

        let mut default_domain_routed = false;
        for route in routes {
            default_domain_routed |=
                builder.emit_route(&view, route, &mut routed_custom_domains, out);
        }

        // Default *.azurefd.net domain with zero linked routes
        if !default_domain_routed && let Some(def_fqdn) = view.default_fqdn.as_deref() {
            let (origin_routing, status) = if routes.is_empty() {
                ("No Route", "No Origin (No Routes on Endpoint)")
            } else {
                (
                    "Default Domain Unlinked",
                    "No Origin (linkToDefaultDomain=Disabled)",
                )
            };
            let state = if view.enabled {
                "Disabled (No Route)"
            } else {
                "Disabled (Endpoint)"
            };
            out.push(builder.base.unrouted(
                Some(view.name),
                def_fqdn,
                "Default (*.azurefd.net)",
                origin_routing,
                status,
                state,
            ));
        }
    }

    // Custom domains defined on the profile but not associated with any route
    for (cd, _) in builder
        .custom_domains
        .iter()
        .zip(&routed_custom_domains)
        .filter(|(_, routed)| !**routed)
    {
        let state = cd
            .validation_disabled
            .as_deref()
            .unwrap_or("Disabled (No Route)");
        out.push(builder.base.unrouted(
            None,
            &cd.fqdn,
            "Custom Domain",
            "No Route",
            "No Origin (Unassociated Custom Domain)",
            state,
        ));
    }

    // Azure Public DNS CNAME aliases pointing to this Front Door profile without customDomain onboarding
    builder.base.emit_unonboarded_cname_rows(
        &builder.hosts_for_cname,
        &builder.known_fqdns,
        dns,
        out,
    );
}

// ---------------------------------------------------------------------------------------------
// Classic: FQDN -> Routing rule -> Backend pool rows
// ---------------------------------------------------------------------------------------------

/// One backend of a Classic backend pool.
#[derive(Debug)]
struct ClassicBackendInfo {
    /// Backend `address`, trimmed (`None` when blank).
    address: Option<String>,
    /// `backendHostHeader`, trimmed (`None` when blank).
    host_header: Option<String>,
    http_port: Option<u16>,
    https_port: Option<u16>,
    enabled: bool,
    /// `Private Link` / `Private Link (<location>)` when the backend has a `privateLinkResourceId`.
    private_link_note: Option<String>,
}

impl OriginSource for ClassicBackendInfo {
    fn view(&self) -> OriginView<'_> {
        OriginView {
            host: self.address.as_deref(),
            host_header: self.host_header.as_deref(),
            http_port: self.http_port,
            https_port: self.https_port,
            enabled: self.enabled,
            private_link_note: self.private_link_note.clone(),
        }
    }
}

/// A rules-engine rule that overrides the backend pool.
#[derive(Debug)]
struct ClassicEngineOverride {
    rule_name: String,
    /// Normalized ID of the pool the rule forwards to.
    pool_id_norm: String,
    /// `Rule Condition` column text.
    condition: Option<String>,
    conditions: Vec<CompiledCondition>,
}

/// A Classic rules engine: the counterpart of a Rule Set.
#[derive(Debug)]
struct ClassicEngineDetails {
    name: String,
    overrides: Vec<ClassicEngineOverride>,
}

/// A Classic frontend endpoint that has a hostname.
struct ClassicFrontend {
    name: String,
    /// Normalized hostname.
    fqdn: String,
    /// `Default (*.azurefd.net)` or `Custom Domain`.
    fqdn_type: &'static str,
}

/// Parses one entry of a Classic backend pool.
fn parse_classic_backend(backend: &Value) -> ClassicBackendInfo {
    // Settings normally sit under `properties`; tolerate the flat shape.
    let props = backend.get("properties").unwrap_or(backend);
    let port_of = |key: &str| {
        props
            .get(key)
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
    };
    ClassicBackendInfo {
        address: non_empty_trimmed(json_str(props, "address")).map(str::to_owned),
        host_header: non_empty_trimmed(json_str(props, "backendHostHeader")).map(str::to_owned),
        http_port: port_of("httpPort"),
        https_port: port_of("httpsPort"),
        enabled: !is_disabled(json_str(props, "enabledState")),
        private_link_note: non_empty_trimmed(json_str(props, "privateLinkResourceId")).map(|_| {
            match non_empty_trimmed(json_str(props, "privateLinkLocation")) {
                Some(loc) => format!("Private Link ({loc})"),
                None => "Private Link".to_owned(),
            }
        }),
    }
}

/// Parses one rules engine, keeping only the rules that override the backend pool.
fn parse_classic_engine(engine: &Value, profile_id: &str) -> (String, ClassicEngineDetails) {
    let name = json_str(engine, "name").unwrap_or("rulesEngine").to_owned();
    let id = json_str(engine, "id").map_or_else(
        || format!("{profile_id}/rulesEngines/{name}"),
        str::to_owned,
    );

    let overrides = engine
        .pointer("/properties/rules")
        .or_else(|| engine.get("rules"))
        .and_then(Value::as_array)
        .map(|rules| {
            rules
                .iter()
                .filter_map(|rule| {
                    let pool_id = non_empty_trimmed(pointer_str(
                        rule,
                        "/action/routeConfigurationOverride/backendPool/id",
                    ))?;
                    let raw_conditions: &[Value] = rule
                        .get("matchConditions")
                        .and_then(Value::as_array)
                        .map_or(&[], Vec::as_slice);
                    Some(ClassicEngineOverride {
                        rule_name: json_str(rule, "name").unwrap_or("rule").to_owned(),
                        pool_id_norm: normalize_resource_id(pool_id),
                        condition: summarize_classic_conditions(raw_conditions),
                        conditions: raw_conditions
                            .iter()
                            .map(compile_classic_condition)
                            .collect(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    (
        normalize_resource_id(&id),
        ClassicEngineDetails { name, overrides },
    )
}

/// Describes where a Classic redirect routing rule sends traffic: `host+path`, `HTTPS` for a
/// protocol-only redirect, or an empty string when nothing is configured. `None` when the routing
/// rule is a forwarding rule (its `routeConfiguration` is not a redirect configuration).
fn classic_redirect_target(rule_props: &Value) -> Option<String> {
    let is_redirect = pointer_str(rule_props, "/routeConfiguration/@odata.type")
        .is_some_and(|t| t.to_ascii_lowercase().contains("redirectconfiguration"));
    if !is_redirect {
        return None;
    }
    let host = pointer_str(rule_props, "/routeConfiguration/customHost").map_or("", str::trim);
    let path = pointer_str(rule_props, "/routeConfiguration/customPath").map_or("", str::trim);
    let protocol = pointer_str(rule_props, "/routeConfiguration/redirectProtocol").unwrap_or("");
    Some(if !host.is_empty() || !path.is_empty() {
        format!("{host}{path}")
    } else if protocol.eq_ignore_ascii_case("HttpsOnly") {
        "HTTPS".to_owned()
    } else {
        String::new()
    })
}

/// Per-profile state shared by all routing rules while building Classic rows. The Classic payload
/// is indexed once up front: frontends, backend pools and rules engines are looked up by
/// normalized ID by every routing rule.
struct ClassicRouteBuilder<'a> {
    base: ProfileRows<'a>,
    /// `false` when the whole profile is disabled.
    profile_enabled: bool,
    /// Frontend endpoints that have a hostname, in ARM order.
    frontends: Vec<ClassicFrontend>,
    /// Normalized frontend endpoint ID -> index into `frontends`.
    frontend_index: HashMap<String, usize>,
    /// Normalized pool ID -> `(pool name, backends)`.
    pools: HashMap<String, (String, Vec<ClassicBackendInfo>)>,
    /// Normalized rules engine ID -> engine.
    engines: HashMap<String, ClassicEngineDetails>,
    known_fqdns: HashSet<String>,
    hosts_for_cname: Vec<String>,
}

impl<'a> ClassicRouteBuilder<'a> {
    fn new(
        row: &'a FrontDoorRow,
        profile_enabled: bool,
        subscription_name: Option<&'a str>,
    ) -> Self {
        let props = &row.properties;

        // 1. Index frontendEndpoints.
        let mut frontends = Vec::new();
        let mut frontend_index = HashMap::new();
        let mut known_fqdns = HashSet::new();
        let mut hosts_for_cname = Vec::new();
        for fe in props
            .get("frontendEndpoints")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let fe_name = json_str(fe, "name").unwrap_or("frontend");
            let host = fe
                .pointer("/properties/hostName")
                .or_else(|| fe.get("hostName"))
                .and_then(Value::as_str)
                .and_then(normalize_fqdn);
            let Some(fqdn) = host else {
                continue;
            };
            let fe_id = json_str(fe, "id").map_or_else(
                || format!("{}/frontendEndpoints/{fe_name}", row.id),
                str::to_owned,
            );
            let fqdn_type = if fqdn.ends_with(".azurefd.net") {
                "Default (*.azurefd.net)"
            } else {
                "Custom Domain"
            };
            known_fqdns.insert(fqdn.clone());
            hosts_for_cname.push(fqdn.clone());
            let frontend = ClassicFrontend {
                name: fe_name.to_owned(),
                fqdn,
                fqdn_type,
            };
            match frontend_index.entry(normalize_resource_id(&fe_id)) {
                Entry::Occupied(slot) => frontends[*slot.get()] = frontend,
                Entry::Vacant(slot) => {
                    slot.insert(frontends.len());
                    frontends.push(frontend);
                }
            }
        }

        // 2. Index backendPools.
        let mut pools = HashMap::new();
        for pool in props
            .get("backendPools")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let pool_name = json_str(pool, "name").unwrap_or("backendPool").to_owned();
            let pool_id = json_str(pool, "id").map_or_else(
                || format!("{}/backendPools/{pool_name}", row.id),
                str::to_owned,
            );
            let backends = pool
                .pointer("/properties/backends")
                .or_else(|| pool.get("backends"))
                .and_then(Value::as_array)
                .map(|backends| backends.iter().map(parse_classic_backend).collect())
                .unwrap_or_default();
            pools.insert(normalize_resource_id(&pool_id), (pool_name, backends));
        }

        // 3. Index Classic rulesEngines.
        let engines = props
            .get("rulesEngines")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|engine| parse_classic_engine(engine, &row.id))
            .collect();

        Self {
            base: ProfileRows {
                subscription_id: &row.subscription_id,
                subscription_name,
                resource_group: &row.resource_group,
                front_door_name: &row.name,
                sku: "Classic",
            },
            profile_enabled,
            frontends,
            frontend_index,
            pools,
            engines,
            known_fqdns,
            hosts_for_cname,
        }
    }

    /// Emits the rows of one routing rule: for every frontend it serves, the default backend pool
    /// (when the rule forwards), the rules-engine overrides that can match, or a `Redirect Only`
    /// row. Marks the served frontends in `routed_frontends`.
    fn emit_routing_rule(
        &self,
        rule: &Value,
        routed_frontends: &mut [bool],
        out: &mut Vec<FrontDoorRouteRecord>,
    ) {
        let rule_name = json_str(rule, "name").unwrap_or("routingRule");
        let rule_props = rule.get("properties").unwrap_or(rule);
        let rule_enabled = !is_disabled(json_str(rule_props, "enabledState"));

        let mut rule_frontends: Vec<&ClassicFrontend> = Vec::new();
        for fe_ref in rule_props
            .get("frontendEndpoints")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(fe_id) = json_str(fe_ref, "id")
                && let Some(&idx) = self.frontend_index.get(&normalize_resource_id(fe_id))
            {
                routed_frontends[idx] = true;
                rule_frontends.push(&self.frontends[idx]);
            }
        }
        if rule_frontends.is_empty() {
            return;
        }

        // Everything below depends on the routing rule only, so it is computed once for all its frontends.
        let accepted_protocols = string_values(rule_props.get("acceptedProtocols"));
        let route_protocols = format_route_protocols(&accepted_protocols, None);
        let patterns = string_values(rule_props.get("patternsToMatch"));
        let route_patterns = format_route_patterns(&patterns);
        let route_patterns_norm = normalize_route_patterns(&patterns);
        let custom_fwd_path = normalize_origin_path(pointer_str(
            rule_props,
            "/routeConfiguration/customForwardingPath",
        ));
        let primary_pool_norm = non_empty_trimmed(pointer_str(
            rule_props,
            "/routeConfiguration/backendPool/id",
        ))
        .map(normalize_resource_id);
        let redirect_target = classic_redirect_target(rule_props);
        let engine = pointer_str(rule_props, "/rulesEngine/id")
            .and_then(|id| self.engines.get(&normalize_resource_id(id)));
        let catalog = OriginCatalog {
            groups: &self.pools,
            labels: &CLASSIC_ORIGIN_LABELS,
        };

        for frontend in rule_frontends {
            let target = RouteTarget {
                endpoint_name: &frontend.name,
                fqdn: &frontend.fqdn,
                fqdn_type: frontend.fqdn_type,
                patterns: &route_patterns,
                accepted_protocols: &route_protocols,
                route_name: rule_name,
                origin_path: custom_fwd_path.as_deref(),
                domain_disabled: None,
                parent_enabled: self.profile_enabled,
                parent_label: "Profile",
                route_enabled: rule_enabled,
            };

            // Rules-engine rules that can override the backend pool for this FQDN / route.
            let mut grouped_overrides: Vec<GroupedRuleOverride<'_>> = Vec::new();
            if let Some(engine) = engine {
                for ov in &engine.overrides {
                    if conditions_may_match(&ov.conditions, &frontend.fqdn, &route_patterns_norm) {
                        push_grouped_rule_override(
                            &mut grouped_overrides,
                            &engine.name,
                            &ov.pool_id_norm,
                            true,
                            &ov.rule_name,
                            ov.condition.as_deref(),
                        );
                    }
                }
            }

            if let Some(pool_id_norm) = primary_pool_norm.as_deref() {
                emit_origin_rows(
                    &self.base,
                    &target,
                    &OriginSelection {
                        origin_routing: "Default (Route)",
                        rule_condition: None,
                        rule_enabled: true,
                        group_id_norm: pool_id_norm,
                    },
                    &catalog,
                    out,
                );
            } else if grouped_overrides.is_empty() {
                let status = match redirect_target.as_deref() {
                    Some(t) if !t.is_empty() => format!("No Origin (Redirect Only -> {t})"),
                    Some(_) => "No Origin (Redirect Only)".to_owned(),
                    None => "No Origin (Unassigned Backend Pool)".to_owned(),
                };
                let origin_routing = if redirect_target.is_some() {
                    "Redirect Only (Route)"
                } else {
                    "Default (Route)"
                };
                out.push(self.base.routed(
                    &target.without_origin_path(),
                    origin_routing,
                    None,
                    None,
                    status,
                    target.state(true, true),
                ));
            }

            for grp in &grouped_overrides {
                let origin_routing = grp.origin_routing_label();
                let rule_condition = grp.combined_condition();
                emit_origin_rows(
                    &self.base,
                    &target,
                    &OriginSelection {
                        origin_routing: &origin_routing,
                        rule_condition: rule_condition.as_deref(),
                        rule_enabled: grp.rule_enabled,
                        group_id_norm: grp.og_id_norm,
                    },
                    &catalog,
                    out,
                );
            }
        }
    }
}

/// Classic counterpart of [`build_afd_route_records`]: routing rules play the role of routes
/// (frontend endpoints + patterns + accepted protocols), backend pools the role of origin groups,
/// and rules engines the role of Rule Sets (they can override the backend pool or redirect).
///
/// `profile_enabled` is `false` for disabled profiles, whose rows are kept with a
/// `Disabled (Profile)` state.
fn build_classic_route_records(
    row: &FrontDoorRow,
    profile_enabled: bool,
    sub_name: Option<&str>,
    dns: &DnsIndex,
    out: &mut Vec<FrontDoorRouteRecord>,
) {
    let builder = ClassicRouteBuilder::new(row, profile_enabled, sub_name);

    // Walk routingRules
    let mut routed_frontends = vec![false; builder.frontends.len()];
    for rule in row
        .properties
        .get("routingRules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        builder.emit_routing_rule(rule, &mut routed_frontends, out);
    }

    // Unrouted Classic frontendEndpoints (including default *.azurefd.net)
    let state = if profile_enabled {
        "Disabled (No Route)"
    } else {
        "Disabled (Profile)"
    };
    for (frontend, _) in builder
        .frontends
        .iter()
        .zip(&routed_frontends)
        .filter(|(_, routed)| !**routed)
    {
        out.push(builder.base.unrouted(
            Some(&frontend.name),
            &frontend.fqdn,
            frontend.fqdn_type,
            "No Route",
            "No Origin (Unrouted Frontend)",
            state,
        ));
    }

    // Dangling / unonboarded Azure DNS CNAMEs targeting Classic Front Door
    builder.base.emit_unonboarded_cname_rows(
        &builder.hosts_for_cname,
        &builder.known_fqdns,
        dns,
        out,
    );
}

// ---------------------------------------------------------------------------------------------
// Final ordering and deduplication
// ---------------------------------------------------------------------------------------------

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

/// Borrowed identity of a route row for deduplication.
///
/// Rows are duplicates when all of these fields are equal ignoring ASCII case. Hashing and
/// comparing the borrowed fields directly avoids allocating a lowercase copy of every field of
/// every row (there can be hundreds of thousands of rows).
struct DedupKey<'a>(&'a FrontDoorRouteRecord);

impl DedupKey<'_> {
    fn fields(&self) -> [&str; 13] {
        let r = self.0;
        [
            &r.subscription_id,
            &r.resource_group,
            &r.front_door_name,
            &r.sku,
            r.endpoint_name.as_deref().unwrap_or(""),
            &r.fqdn,
            &r.patterns,
            &r.accepted_protocols,
            &r.route,
            &r.origin_routing,
            r.origin_group.as_deref().unwrap_or(""),
            r.origin_path.as_deref().unwrap_or(""),
            r.raw_origin_target.as_deref().unwrap_or(""),
        ]
    }
}

impl PartialEq for DedupKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.fields()
            .iter()
            .zip(other.fields())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }
}

impl Eq for DedupKey<'_> {}

impl Hash for DedupKey<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        for field in self.fields() {
            for byte in field.bytes() {
                state.write_u8(byte.to_ascii_lowercase());
            }
            // Separator so that `["ab", "c"]` and `["a", "bc"]` hash differently.
            state.write_u8(0xff);
        }
    }
}

/// Sorts rows by subscription / Front Door / endpoint / FQDN / route (unrouted last) and drops
/// duplicates; all comparisons ignore ASCII case.
///
/// The sort is stable and runs before the deduplication, so the first row in sort order wins
/// among duplicates. Sort keys are computed once per row (`sort_by_cached_key`): lowercasing them
/// per comparison would be far slower on large datasets.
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
            r.origin_group.as_deref().unwrap_or("").to_ascii_lowercase(),
            r.raw_origin_target
                .as_deref()
                .unwrap_or("")
                .to_ascii_lowercase(),
        )
    });

    // Decide per row first (the set borrows `routes`), then drop the rejected rows.
    let mut seen: HashSet<DedupKey<'_>> = HashSet::with_capacity(routes.len());
    let keep: Vec<bool> = routes.iter().map(|r| seen.insert(DedupKey(r))).collect();
    drop(seen);
    let mut keep = keep.into_iter();
    routes.retain(|_| keep.next().unwrap_or(true));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test-only shortcut: a Classic profile that must not produce any exposure.
    fn is_classic_front_door_inactive_or_migrated(props: &Value) -> bool {
        is_classic_front_door_migrated_or_deleting(props) || is_classic_front_door_disabled(props)
    }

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
        assert!(is_classic_front_door_inactive_or_migrated(
            &migrated_by_state
        ));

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
        let profile_id =
            "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Cdn/profiles/afd-main";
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
                        ..Default::default()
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
                        ..Default::default()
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
                        ..Default::default()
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
        assert_eq!(
            via_legacy_rs.raw_origin_target.as_deref(),
            Some("203.0.113.25")
        );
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

        let orphan = out.iter().find(|r| r.fqdn == "orphan.contoso.com").unwrap();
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
        assert!(is_classic_front_door_disabled(
            &disabled_classic_row.properties
        ));

        let mut out = Vec::new();
        build_classic_route_records(
            &disabled_classic_row,
            false,
            Some("Sub 1"),
            &DnsIndex::default(),
            &mut out,
        );

        assert_eq!(out.len(), 3);
        assert!(
            out.iter()
                .all(|r| r.state == "Disabled (Profile)" && r.sku == "Classic")
        );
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
    fn prunes_mismatched_host_path_and_uri_rules_and_suppresses_placeholder_origins_on_unconditional_redirect()
     {
        let profile_id =
            "/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Cdn/profiles/afd-complex";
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
                            ..Default::default()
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
