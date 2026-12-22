//! Azure Front Door enumerator (Standard/Premium and non-migrated Classic profiles).
//!
//! Azure Resource Graph returns the Standard/Premium profiles, their `afdEndpoints` and the Classic
//! profiles (routing configuration inline). The remaining Standard/Premium objects
//! (`customDomains`, `originGroups`/`origins`, `routes`, referenced `ruleSets`/`rules`) and, when
//! ARG omits them, Classic `rulesEngines` come from ARM REST.
//!
//! The module produces three outputs:
//! 1. `Public Exposure` records for Front Door FQDNs.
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
//! * **Shared by both flavors**: origin indexing and row building (`OriginSource`, `ProfileRows`,
//!   `RouteTarget`, `emit_origin_rows`, `GroupedRuleOverride`); only the parsing of the source
//!   payload (typed DTOs for Standard/Premium, raw JSON for Classic) differs.
//! * **Rule evaluation**: rule conditions are compiled once per rule (`CompiledCondition`) so the
//!   per-FQDN/per-route evaluation never re-parses JSON or re-normalizes strings.

use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;
use serde_json::Value;
use tokio::task::JoinSet;

use crate::azure::{ArmClient, resource_graph};
use crate::enumerators::dns::DnsIndex;
use crate::enumerators::{EnumerationContext, json_items, properties_of};
use crate::error::Result;
use crate::model::{
    AppGwChain, EndpointKind, ExposureCategory, ExposureRecord, FrontDoorRouteRecord,
    format_resource_kind, normalize_fqdn, normalize_resource_id,
};

/// ARG query returning, in one round trip, the starting points of both flavors: Standard/Premium
/// profiles, their `afdEndpoints`, and Classic profiles that are neither migrated nor being
/// deleted. Classic rows project their routing sub-collections inline, so they usually need no
/// REST call.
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
    resourceGroup,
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
/// Failed listings printed without `--verbose` before only the total is reported.
const MAX_LISTING_WARNINGS: usize = 10;
/// Status of a row whose origins ARM would not list.
const STATUS_ORIGINS_UNLISTED: &str = "No Origin (Origin Listing Failed)";
/// `Origin Routing` of an FQDN whose route may be among unlisted ones.
const ROUTING_ROUTES_UNLISTED: &str = "Routes Not Listed";
/// Origin status of such a row.
const STATUS_ROUTES_UNLISTED: &str = "No Origin (Route Listing Failed)";
/// State of such a row, unless a layer above the route already disables it.
const STATE_ROUTES_UNLISTED: &str = "Unknown (Routes Not Listed)";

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
        normalize_fqdn(host_or_ip).is_some_and(|h| self.origin_hosts.contains(&h))
    }

    /// `true` when `resource_id` is, or is the parent of, a Private Link target of any origin.
    pub fn targets_resource_id(&self, resource_id: &str) -> bool {
        let norm = normalize_resource_id(resource_id);
        // Private Link targets on App Gateway may reference a subresource ID under the gateway
        // (`<gateway id>/privateLinkConfigurations/<name>`), so also match on `<id>/` prefixes.
        self.private_link_resource_ids.iter().any(|id| {
            id.strip_prefix(norm.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    }

    /// `true` when `fqdn` (case/trailing-dot insensitive) is served directly by Front Door.
    pub fn exposes_fqdn(&self, fqdn: &str) -> bool {
        normalize_fqdn(fqdn).is_some_and(|f| self.front_door_fqdns.contains(&f))
    }
}

/// Everything [`process_front_doors`] produces for the rest of the pipeline.
#[derive(Debug, Default)]
pub struct FrontDoorDiscovery {
    /// `Public Exposure` records: one per Front Door FQDN (custom domains, enabled default
    /// endpoints / frontends, and their Azure DNS CNAME aliases).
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
    /// ARM resource ID.
    id: String,
    /// Resource name.
    name: String,
    /// ARM resource type; tells the three row kinds apart.
    #[serde(rename = "type")]
    resource_type: String,
    /// Owning subscription ID.
    subscription_id: String,
    /// Owning resource group.
    resource_group: String,
    /// `Standard_AzureFrontDoor` / `Premium_AzureFrontDoor`; empty for Classic.
    #[serde(default)]
    sku_name: String,
    /// Projected sub-set of ARM `properties` (see [`FRONT_DOOR_KQL`]).
    #[serde(default)]
    properties: Value,
    /// Set for a Classic profile whose rules engines could not be listed.
    #[serde(skip)]
    rules_engines_unlisted: bool,
}

/// A Standard/Premium `afdEndpoint` (parsed from an ARG row).
#[derive(Debug)]
struct AfdEndpoint {
    /// ARM resource ID.
    id: String,
    /// Endpoint name.
    name: String,
    /// Default `*.azurefd.net` hostname of the endpoint.
    host_name: Option<String>,
    /// `Enabled` / `Disabled`.
    enabled_state: Option<String>,
}

/// A Standard/Premium custom domain (ARM `customDomains` list item).
#[derive(Debug, Deserialize)]
struct AfdCustomDomain {
    /// ARM resource ID, referenced by routes.
    id: String,
    /// Resource name (not the hostname).
    name: String,
    /// Domain settings.
    #[serde(default)]
    properties: AfdCustomDomainProperties,
}

/// Subset of `customDomain.properties`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdCustomDomainProperties {
    /// Public hostname of the domain.
    host_name: Option<String>,
    /// e.g. `Approved`, `Pending`, `TimedOut`, `Rejected`, `Expired`.
    domain_validation_state: Option<String>,
}

/// A Standard/Premium origin group (ARM `originGroups` list item); its origins are fetched separately.
#[derive(Debug, Deserialize)]
struct AfdOriginGroup {
    /// ARM resource ID, referenced by routes and rules.
    id: String,
    /// Origin group name.
    name: String,
}

/// A Standard/Premium origin (ARM `originGroups/{og}/origins` list item).
#[derive(Debug, Deserialize)]
struct AfdOrigin {
    /// Origin settings.
    #[serde(default)]
    properties: AfdOriginProperties,
}

/// Subset of `origin.properties`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AfdOriginProperties {
    /// Backend hostname or IP address.
    host_name: Option<String>,
    /// Host header sent to the origin; unset means the request host is forwarded.
    origin_host_header: Option<String>,
    /// Port used for HTTP to the origin.
    http_port: Option<u16>,
    /// Port used for HTTPS to the origin.
    https_port: Option<u16>,
    /// `Enabled` / `Disabled`.
    enabled_state: Option<String>,
    /// Private Link connection, when the origin is reached privately.
    shared_private_link_resource: Option<SharedPrivateLinkResource>,
}

/// `origin.properties.sharedPrivateLinkResource`: the Private Link connection used to reach the origin.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SharedPrivateLinkResource {
    /// Target resource of the connection.
    private_link: Option<ResourceRef>,
    /// Azure region of the Private Link connection.
    private_link_location: Option<String>,
    /// Connection approval status (e.g. `Approved`, `Pending`).
    status: Option<String>,
}

/// ARM `{ "id": ... }` cross-reference object.
#[derive(Debug, Deserialize)]
struct ResourceRef {
    /// ARM resource ID of the referenced object.
    id: Option<String>,
}

/// A Standard/Premium route (ARM `afdEndpoints/{ep}/routes` list item).
#[derive(Debug, Deserialize)]
struct AfdRoute {
    /// Route name.
    name: String,
    /// Route settings.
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
    /// Request path patterns served by the route.
    #[serde(default)]
    patterns_to_match: Vec<String>,
    /// Accepted client protocols (`Http`, `Https`).
    #[serde(default)]
    supported_protocols: Vec<String>,
    /// `Enabled` when HTTP requests are redirected to HTTPS.
    https_redirect: Option<String>,
    /// Path prefix added to requests forwarded to the origin.
    origin_path: Option<String>,
    /// Default origin group (ARM requires one even when rules always override or redirect).
    origin_group: Option<ResourceRef>,
    /// Attached Rule Sets, in evaluation order.
    #[serde(default)]
    rule_sets: Vec<ResourceRef>,
    /// `Enabled` / `Disabled`.
    enabled_state: Option<String>,
}

/// A rule of a Rule Set (ARM `ruleSets/{rs}/rules` list item).
#[derive(Debug, Deserialize)]
struct AfdRule {
    /// Rule name.
    name: String,
    /// Rule definition.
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
    /// Match conditions; all of them must hold.
    #[serde(default)]
    conditions: Vec<AfdRuleCondition>,
    /// Actions applied to matching requests.
    #[serde(default)]
    actions: Vec<AfdRuleAction>,
    /// `Continue` or `Stop`: whether later rules still run after this one matched.
    match_processing_behavior: Option<String>,
    /// `Enabled` / `Disabled`.
    enabled_state: Option<String>,
}

/// A rule condition; the shape of `parameters` depends on `name` (`UrlPath`, `HostName`, ...).
#[derive(Debug, Deserialize)]
struct AfdRuleCondition {
    /// Request attribute inspected.
    name: String,
    /// Operator and operands.
    #[serde(default)]
    parameters: Value,
}

/// A rule action; the shape of `parameters` depends on `name` (`UrlRedirect`, `UrlRewrite`, ...).
#[derive(Debug, Deserialize)]
struct AfdRuleAction {
    /// Action type.
    name: String,
    /// Settings of the action.
    #[serde(default)]
    parameters: Value,
}

/// A Rule Set with its rules already sorted by `order`.
#[derive(Debug)]
struct AfdRuleSetDetails {
    /// Rule Set name.
    name: String,
    /// Rules in evaluation order.
    rules: Vec<AfdRule>,
}

/// Origin groups / backend pools keyed by normalized ID: `id -> (name, origins)`.
type OriginGroups<O> = HashMap<String, (String, Vec<O>)>;

/// Child collections of one profile that ARM would not list. Rows that depend on them are marked,
/// so a failed call is not mistaken for missing or empty configuration.
#[derive(Debug, Default)]
struct ListingFailures {
    /// The custom domains could not be listed, so their FQDNs are absent from the report.
    custom_domains: bool,
    /// Normalized IDs of endpoints whose routes could not be listed.
    endpoint_routes: HashSet<String>,
    /// Normalized IDs of origin groups whose origins could not be listed.
    origin_groups: HashSet<String>,
    /// Normalized ID -> name of Rule Sets whose rules could not be listed.
    rule_sets: HashMap<String, String>,
    /// One warning per failed call.
    messages: Vec<String>,
}

/// Everything fetched for one Standard/Premium profile.
struct AfdProfileDetails {
    /// What could not be listed.
    failures: ListingFailures,
    /// The profile's ARG row.
    row: FrontDoorRow,
    /// The profile's endpoints, in ARG order.
    endpoints: Vec<AfdEndpoint>,
    /// Custom domains, in ARM order.
    custom_domains: Vec<AfdCustomDomain>,
    /// Origin groups with their origins.
    origin_groups: OriginGroups<AfdOrigin>,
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
    /// Classic profiles, with rules engines filled in.
    classic: Vec<FrontDoorRow>,
    /// Standard/Premium profiles.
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
                    host_name: json_str(&row.properties, "hostName").map(str::to_owned),
                    enabled_state: json_str(&row.properties, "enabledState").map(str::to_owned),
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

/// Phase 1b: Concurrently fetches the ARM details of every Standard/Premium profile (see
/// [`fetch_afd_profile_details`]).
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
                let failure = match client.get_all_pages::<Value>(&path).await {
                    Ok(engines) => {
                        if let Some(obj) = updated.properties.as_object_mut() {
                            obj.insert("rulesEngines".to_owned(), Value::Array(engines));
                        }
                        None
                    }
                    Err(err) => {
                        updated.rules_engines_unlisted = true;
                        Some(format!(
                            "Failed to list rules engines for Front Door profile '{}': {err}",
                            updated.name
                        ))
                    }
                };
                (updated, failure)
            });
        } else {
            classic.push(row);
        }
    }

    let mut afd_profiles = Vec::new();
    let mut failures = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(mut details) => {
                failures.append(&mut details.failures.messages);
                afd_profiles.push(details);
            }
            Err(join_err) => failures.push(format!("Front Door worker panicked: {join_err}")),
        }
    }
    while let Some(joined) = classic_tasks.join_next().await {
        if let Ok((row, failure)) = joined {
            failures.extend(failure);
            classic.push(row);
        }
    }

    // Always reported: the affected rows are marked, but the report is incomplete. Only the first
    // few are printed without `--verbose`, as a permission problem can hit every profile.
    let shown = if ctx.client.is_verbose() {
        failures.len()
    } else {
        MAX_LISTING_WARNINGS
    };
    for failure in failures.iter().take(shown) {
        eprintln!("[warn] {failure}");
    }
    if !failures.is_empty() {
        eprintln!(
            "[warn] {} Front Door listing(s) failed: the Front Door data is incomplete (affected rows say what was not listed).",
            failures.len()
        );
    }

    if ctx.client.is_verbose() {
        eprintln!(
            "[front_door] Fetched {} Standard/Premium + {} Classic profile(s) in {:.2}s",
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
/// unattached ones cost zero calls). A failed listing never drops the profile: it is recorded in
/// [`ListingFailures`] and the rest is still mapped.
async fn fetch_afd_profile_details(
    client: Arc<ArmClient>,
    row: FrontDoorRow,
    endpoints: Vec<AfdEndpoint>,
) -> AfdProfileDetails {
    let domains_path = format!("{}/customDomains?api-version={AFD_API_VERSION}", row.id);
    let origin_groups_path = format!("{}/originGroups?api-version={AFD_API_VERSION}", row.id);
    let mut failures = ListingFailures::default();
    let warning = |what: &str, err: &dyn std::fmt::Display| {
        format!(
            "Failed to list {what} for Front Door profile '{}': {err}",
            row.name
        )
    };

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
    let (custom_domains, origin_tasks) = tokio::join!(
        client.get_all_pages::<AfdCustomDomain>(&domains_path),
        fetch_origins,
    );
    let custom_domains = custom_domains.unwrap_or_else(|err| {
        failures.custom_domains = true;
        failures.messages.push(warning("custom domains", &err));
        Vec::new()
    });

    let mut routes_by_endpoint: HashMap<String, Vec<AfdRoute>> = HashMap::new();
    while let Some(joined) = route_tasks.join_next().await {
        match joined {
            Ok((ep_id_norm, Ok(routes))) => {
                routes_by_endpoint.insert(ep_id_norm, routes);
            }
            Ok((ep_id_norm, Err(err))) => {
                failures.messages.push(warning("routes", &err));
                failures.endpoint_routes.insert(ep_id_norm);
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

    let mut origin_groups_map = OriginGroups::new();
    let group_list_error = match origin_tasks {
        Ok(mut origin_tasks) => {
            while let Some(joined) = origin_tasks.join_next().await {
                match joined {
                    Ok((og_id_norm, og_name, Ok(batch))) => {
                        origin_groups_map.insert(og_id_norm, (og_name, batch));
                    }
                    Ok((og_id_norm, og_name, Err(err))) => {
                        let what = format!("origins of group '{og_name}'");
                        failures.messages.push(warning(&what, &err));
                        failures.origin_groups.insert(og_id_norm.clone());
                        origin_groups_map.insert(og_id_norm, (og_name, Vec::new()));
                    }
                    Err(_) => {}
                }
            }
            None
        }
        Err(err) => Some(err),
    };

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
            Ok((rs_id_norm, rs_name, Err(err))) => {
                let what = format!("rules of Rule Set '{rs_name}'");
                failures.messages.push(warning(&what, &err));
                failures.rule_sets.insert(rs_id_norm, rs_name);
            }
            Err(_) => {}
        }
    }

    // Without the group list, every group a route or rule points at is unlisted, not missing.
    if let Some(err) = group_list_error {
        failures.messages.push(warning("origin groups", &err));
        let route_groups = routes_by_endpoint
            .values()
            .flatten()
            .filter_map(|r| r.properties.origin_group.as_ref()?.id.as_deref())
            .map(normalize_resource_id);
        let rule_groups = rule_sets
            .values()
            .flat_map(|rs| rs.rules.iter().filter_map(compile_afd_rule))
            .filter_map(|rule| match rule.effect {
                RuleEffect::OverrideOriginGroups(ids) => Some(ids),
                RuleEffect::Redirect(_) => None,
            })
            .flatten();
        failures
            .origin_groups
            .extend(route_groups.chain(rule_groups));
    }

    AfdProfileDetails {
        failures,
        row,
        endpoints,
        custom_domains,
        origin_groups: origin_groups_map,
        routes_by_endpoint,
        rule_sets,
    }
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
    let mut found = FrontDoorDiscovery::default();

    for row in raw.classic {
        process_classic_front_door(ctx, dns, row, &mut found);
    }
    for details in raw.afd_profiles {
        process_afd_profile(ctx, dns, details, &mut found);
    }

    deduplicate_and_sort_fd_routes(&mut found.fd_routes);

    if ctx.client.is_verbose() {
        eprintln!(
            "[front_door] Collected {} FQDN exposure record(s), {} route/origin mapping row(s), {} origin host(s), {} Private Link target(s)",
            found.records.len(),
            found.fd_routes.len(),
            found.origin_index.origin_hosts.len(),
            found.origin_index.private_link_resource_ids.len(),
        );
    }

    found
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
            subscription_id: row.subscription_id.clone(),
            subscription_name: subscription_name.map(str::to_owned),
            resource_group: row.resource_group.clone(),
            resource_type: row.resource_type.clone(),
            resource_kind: resource_kind.to_owned(),
            resource_name: row.name.clone(),
            resource_id: row.id.clone(),
            details: Some(detail),
            tls: None,
            backed_by_nva_firewall: false,
        });
    }
}

/// Adds the enabled origins of one profile to the App Gateway exclusion index (hostnames, host
/// headers and Private Link targets). Disabled origins are skipped: they receive no traffic.
fn index_origins<O: OriginSource>(
    groups: &OriginGroups<O>,
    origin_index: &mut FrontDoorOriginIndex,
) {
    for view in groups
        .values()
        .flat_map(|(_, origins)| origins)
        .map(O::view)
    {
        if !view.enabled {
            continue;
        }
        for host in [view.host, view.host_header].into_iter().flatten() {
            origin_index.insert_origin_host(host);
        }
        if let Some(id) = view.private_link_id {
            origin_index.insert_private_link_target(id);
        }
    }
}

/// Produces the exposure records, origin-index entries and route rows of one Standard/Premium profile.
fn process_afd_profile(
    ctx: &EnumerationContext,
    dns: &DnsIndex,
    details: AfdProfileDetails,
    found: &mut FrontDoorDiscovery,
) {
    // ARG normally always returns the SKU; fall back to a generic label so the output is never blank.
    let sku_name = if details.row.sku_name.is_empty() {
        "AzureFrontDoor"
    } else {
        details.row.sku_name.as_str()
    };
    let sku_prefix = format!("sku={sku_name}");

    index_origins(&details.origin_groups, &mut found.origin_index);

    let mut emitted_fqdns = EmittedFqdns::new();

    // Custom domains go first so they win over CNAME aliases of the same name. They are reported
    // regardless of validation state: the FQDN is a public name of the profile either way.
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
                &mut found.origin_index,
                dns,
                host,
                "front_door_custom_domain",
                detail,
                &sku_prefix,
            );
        }
    }

    // Default endpoint names (*.azurefd.net); disabled endpoints are not publicly served.
    for ep in &details.endpoints {
        if is_disabled(ep.enabled_state.as_deref()) {
            continue;
        }
        if let Some(host) = ep.host_name.as_deref().and_then(normalize_fqdn) {
            let detail = format!("{sku_prefix}, endpoint={}", ep.name);
            register_frontend_fqdn(
                &mut emitted_fqdns,
                &mut found.origin_index,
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
        &mut found.records,
        emitted_fqdns,
        &details.row,
        sub_name.as_deref(),
        &resource_kind,
    );

    // The route mapping also covers disabled items and unrouted FQDNs.
    build_afd_route_records(
        &details,
        sku_name,
        sub_name.as_deref(),
        dns,
        &mut found.fd_routes,
    );
}

// ---------------------------------------------------------------------------------------------
// Classic profile state helpers and exposure
// ---------------------------------------------------------------------------------------------

/// Classic profiles already migrated to Standard/Premium (or being deleted) are never reported.
/// [`FRONT_DOOR_KQL`] already filters them out; this guards against that filter drifting.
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
    !is_classic_front_door_migrated_or_deleting(props)
        && json_items(props, "rulesEngines").is_empty()
        && json_items(props, "routingRules").iter().any(|r| {
            pointer_str(r, "/properties/rulesEngine/id").is_some_and(|id| !id.trim().is_empty())
        })
}

/// Produces the exposure records, origin-index entries and route rows of one Classic profile.
fn process_classic_front_door(
    ctx: &EnumerationContext,
    dns: &DnsIndex,
    row: FrontDoorRow,
    found: &mut FrontDoorDiscovery,
) {
    if is_classic_front_door_migrated_or_deleting(&row.properties) {
        return;
    }

    let enabled = !is_classic_front_door_disabled(&row.properties);
    let sub_name = ctx.subscription_name(&row.subscription_id);
    let builder = ClassicRouteBuilder::new(&row, enabled, sub_name.as_deref());

    // A disabled profile serves nothing: no exposure and no App Gateway exclusion, only route rows.
    if enabled {
        index_origins(&builder.pools, &mut found.origin_index);

        let mut emitted = EmittedFqdns::new();
        for frontend in &builder.frontends {
            let source = if frontend.fqdn.ends_with(".azurefd.net") {
                "front_door_classic_endpoint"
            } else {
                "front_door_classic_custom_domain"
            };
            register_frontend_fqdn(
                &mut emitted,
                &mut found.origin_index,
                dns,
                frontend.fqdn.clone(),
                source,
                format!("classic, frontend={}", frontend.name),
                "classic",
            );
        }
        let resource_kind = format_resource_kind(&row.resource_type, Some("Classic"));
        push_exposure_records(
            &mut found.records,
            emitted,
            &row,
            sub_name.as_deref(),
            &resource_kind,
        );
    }

    let first_row = found.fd_routes.len();
    builder.build_route_records(dns, &mut found.fd_routes);
    if row.rules_engines_unlisted {
        flag_rows(
            &mut found.fd_routes[first_row..],
            "rules engines not listed",
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Route row plumbing shared by Standard/Premium and Classic
// ---------------------------------------------------------------------------------------------

/// Identity columns that are identical for every row of one profile; its methods are the row
/// factories, so callers only provide what differs.
struct ProfileRows<'a> {
    /// Owning subscription ID.
    subscription_id: &'a str,
    /// Owning subscription display name, when known.
    subscription_name: Option<&'a str>,
    /// Owning resource group.
    resource_group: &'a str,
    /// Profile name.
    front_door_name: &'a str,
    /// SKU label (`Premium_AzureFrontDoor`, `Standard_AzureFrontDoor`, or `Classic`).
    sku: &'a str,
}

/// One frontend FQDN as served by one route, with the state of every layer that can disable it.
///
/// Built once per `(route, FQDN)` pair and shared by all rows that pair produces.
struct RouteTarget<'a> {
    /// Endpoint name (`afdEndpoint` on Standard/Premium, `frontendEndpoint` on Classic).
    endpoint_name: &'a str,
    /// Normalized frontend hostname.
    fqdn: &'a str,
    /// `Custom Domain` or `Default (*.azurefd.net)`.
    fqdn_type: &'a str,
    /// Portal-style patterns column of the route.
    patterns: &'a str,
    /// Portal-style accepted-protocols column of the route.
    accepted_protocols: &'a str,
    /// Route (Classic: routing rule) name.
    route_name: &'a str,
    /// Configured origin path (`None` when unset or `/`).
    origin_path: Option<&'a str>,
    /// Pre-formatted `Disabled (Domain Validation: ..)` text when the custom domain is not validated.
    domain_disabled: Option<&'a str>,
    /// `false` when the endpoint (Standard/Premium) or profile (Classic) is disabled.
    parent_enabled: bool,
    /// `Endpoint` or `Profile`: names the disabled parent layer in the composite state.
    parent_label: &'static str,
    /// `false` when the route itself is disabled.
    route_enabled: bool,
}

impl RouteTarget<'_> {
    /// Collapses every enable/validation flag along the path into the single `State` column; the
    /// outermost failing layer wins (profile/endpoint > domain validation > route > rule > origin).
    fn state(&self, rule_enabled: bool, origin_enabled: bool) -> String {
        if !self.parent_enabled {
            format!("Disabled ({})", self.parent_label)
        } else if let Some(domain_state) = self.domain_disabled {
            domain_state.to_owned()
        } else if !self.route_enabled {
            "Disabled (Route)".to_owned()
        } else if !rule_enabled {
            "Disabled (Rule)".to_owned()
        } else if !origin_enabled {
            "Disabled (Origin)".to_owned()
        } else {
            "Active".to_owned()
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
            patterns: target.patterns.to_owned(),
            accepted_protocols: target.accepted_protocols.to_owned(),
            route: target.route_name.to_owned(),
            rule_condition: rule_condition.map(str::to_owned),
            origin_group,
            origin_path: target.origin_path.map(str::to_owned),
            ..self.unrouted(
                Some(target.endpoint_name),
                target.fqdn,
                target.fqdn_type,
                origin_routing,
                status,
                state,
            )
        }
    }

    /// Row for a served FQDN that reaches no origin group (redirect or unassigned), hence
    /// without an origin path.
    fn without_origin(
        &self,
        target: &RouteTarget<'_>,
        origin_routing: &str,
        rule_condition: Option<&str>,
        status: String,
    ) -> FrontDoorRouteRecord {
        FrontDoorRouteRecord {
            origin_path: None,
            ..self.routed(
                target,
                origin_routing,
                rule_condition,
                None,
                status,
                target.state(true, true),
            )
        }
    }

    /// Emits `DNS CNAME Alias` rows for Azure Public DNS aliases that point at one of `hosts`
    /// (the profile's own FQDNs) but are not themselves onboarded on the profile.
    /// Each alias is reported once, under the first of `hosts` that leads to it.
    fn emit_unonboarded_cname_rows(
        &self,
        hosts: &[&str],
        dns: &DnsIndex,
        out: &mut Vec<FrontDoorRouteRecord>,
    ) {
        // Seeded with the onboarded names, so those are skipped just like repeats.
        let mut seen: HashSet<String> = hosts.iter().map(|&h| h.to_owned()).collect();
        for target_host in hosts {
            for alias in dns.cname_aliases_for(target_host) {
                if !seen.insert(alias.clone()) {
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

impl<'a> OriginSelection<'a> {
    /// The group configured on the route itself.
    fn default_route(group_id_norm: &'a str) -> Self {
        Self {
            origin_routing: "Default (Route)",
            rule_condition: None,
            rule_enabled: true,
            group_id_norm,
        }
    }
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

/// Flavor-independent view of one origin (Standard/Premium) or backend (Classic).
struct OriginView<'a> {
    /// Configured hostname/address, trimmed (`None` when blank).
    host: Option<&'a str>,
    /// `originHostHeader` / `backendHostHeader`, trimmed (`None` when blank).
    host_header: Option<&'a str>,
    /// Port used for HTTP to the origin.
    http_port: Option<u16>,
    /// Port used for HTTPS to the origin.
    https_port: Option<u16>,
    /// `false` when the origin is disabled.
    enabled: bool,
    /// ARM ID of the Private Link target, trimmed (`None` when the origin is reached publicly).
    private_link_id: Option<&'a str>,
    /// Pre-formatted `Private Link (...)` note, present with `private_link_id`.
    private_link_note: Option<String>,
}

/// Implemented by the origin types of both profile flavors so indexing and row building are shared.
trait OriginSource {
    /// `No Origin (...)` wording of this flavor.
    const LABELS: OriginLabels;

    /// The flavor-independent view of this origin.
    fn view(&self) -> OriginView<'_>;
}

impl OriginSource for AfdOrigin {
    const LABELS: OriginLabels = OriginLabels {
        missing: "No Origin (Missing Origin Group)",
        empty: "No Origin (Empty Origin Group)",
        blank: "No Origin (Blank Origin Hostname)",
    };

    fn view(&self) -> OriginView<'_> {
        let props = &self.properties;
        let private_link = props.shared_private_link_resource.as_ref();
        let private_link_id = non_empty_trimmed(
            private_link
                .and_then(|spl| spl.private_link.as_ref())
                .and_then(|pl| pl.id.as_deref()),
        );
        OriginView {
            host: non_empty_trimmed(props.host_name.as_deref()),
            host_header: non_empty_trimmed(props.origin_host_header.as_deref()),
            http_port: props.http_port,
            https_port: props.https_port,
            enabled: !is_disabled(props.enabled_state.as_deref()),
            private_link_id,
            private_link_note: private_link
                .filter(|_| private_link_id.is_some())
                .map(|spl| {
                    format_private_link_note(
                        non_empty_trimmed(spl.status.as_deref()),
                        non_empty_trimmed(spl.private_link_location.as_deref()),
                    )
                }),
        }
    }
}

/// Emits one row per origin of the group selected by `selection` (or a single `No Origin (...)`
/// row when the group is missing, empty or, per `unlisted`, its origins could not be listed),
/// resolving the per-origin `State` from the endpoint/route/rule/origin/domain flags.
///
/// A new row starts as `Pending DNS` (or a `Blank` status when no hostname is configured); the
/// DNS resolution stage later replaces the status and fills the IP columns.
fn emit_origin_rows<O: OriginSource>(
    base: &ProfileRows<'_>,
    target: &RouteTarget<'_>,
    selection: &OriginSelection<'_>,
    groups: &OriginGroups<O>,
    unlisted: &HashSet<String>,
    out: &mut Vec<FrontDoorRouteRecord>,
) {
    let (group_name, origins, mut no_origin_status) = match groups.get(selection.group_id_norm) {
        Some((name, origins)) => (Some(name.clone()), origins.as_slice(), O::LABELS.empty),
        // Dangling reference: only the last segment of the ID is available as a name.
        None => (
            selection
                .group_id_norm
                .rsplit('/')
                .next()
                .map(str::to_owned),
            &[][..],
            O::LABELS.missing,
        ),
    };
    if unlisted.contains(selection.group_id_norm) {
        no_origin_status = STATUS_ORIGINS_UNLISTED;
    }

    if origins.is_empty() {
        out.push(base.routed(
            target,
            selection.origin_routing,
            selection.rule_condition,
            group_name,
            no_origin_status,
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
            O::LABELS.blank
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
                group_name.clone(),
                status,
                target.state(selection.rule_enabled, view.enabled),
            )
        });
    }
}

/// Emits the origin rows of every Rule Set / rules engine override of one `(route, FQDN)` pair.
fn emit_override_rows<O: OriginSource>(
    base: &ProfileRows<'_>,
    target: &RouteTarget<'_>,
    overrides: &[GroupedRuleOverride<'_>],
    groups: &OriginGroups<O>,
    unlisted: &HashSet<String>,
    out: &mut Vec<FrontDoorRouteRecord>,
) {
    for grp in overrides {
        let origin_routing = grp.origin_routing_label();
        let rule_condition = grp.combined_condition();
        let selection = OriginSelection {
            origin_routing: &origin_routing,
            rule_condition: rule_condition.as_deref(),
            rule_enabled: grp.rule_enabled,
            group_id_norm: grp.og_id_norm,
        };
        emit_origin_rows(base, target, &selection, groups, unlisted, out);
    }
}

/// Rules of one Rule Set that redirect traffic to the same origin group, collapsed into a single
/// set of output rows.
///
/// Everything is borrowed from the compiled rule sets / rules engines of the profile.
#[derive(Debug)]
struct GroupedRuleOverride<'a> {
    /// Rule Set (Classic: rules engine) name.
    rs_name: &'a str,
    /// Normalized ID of the overriding origin group / backend pool.
    og_id_norm: &'a str,
    /// `false` when the contributing rules are disabled.
    rule_enabled: bool,
    /// `(rule name, condition text)` of every contributing override action, in evaluation order.
    rules: Vec<(&'a str, Option<&'a str>)>,
}

impl GroupedRuleOverride<'_> {
    /// `Changed by RuleSet '<rs>' (rule: <name>)`, or `(rules: <n1>, <n2>)` when several rules agree.
    fn origin_routing_label(&self) -> String {
        let mut names: Vec<&str> = self.rules.iter().map(|&(name, _)| name).collect();
        // A rule with several override actions for this group appears once per action, in a row.
        names.dedup();
        let prefix = if names.len() == 1 { "rule" } else { "rules" };
        format!(
            "Changed by RuleSet '{}' ({prefix}: {})",
            self.rs_name,
            names.join(", ")
        )
    }

    /// Single entry: its condition as-is. Several: `[rule] condition | [rule] condition`
    /// (rules without a condition text are left out).
    fn combined_condition(&self) -> Option<String> {
        if let [(_, condition)] = self.rules[..] {
            return condition.map(str::to_owned);
        }
        let parts: Vec<String> = self
            .rules
            .iter()
            .filter_map(|&(name, condition)| condition.map(|c| format!("[{name}] {c}")))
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
    let rule = (rule_name, condition);
    match groups.iter_mut().find(|g| {
        g.rs_name.eq_ignore_ascii_case(rs_name)
            && g.og_id_norm == og_id_norm
            && g.rule_enabled == rule_enabled
    }) {
        Some(existing) => existing.rules.push(rule),
        None => groups.push(GroupedRuleOverride {
            rs_name,
            og_id_norm,
            rule_enabled,
            rules: vec![rule],
        }),
    }
}

/// Portal-style "Accepted protocols"; an empty list defaults to both, like ARM does.
fn format_route_protocols<S: Borrow<str>>(protocols: &[S], https_redirect: Option<&str>) -> String {
    let has_protocol = |name: &str| {
        protocols
            .iter()
            .any(|p| p.borrow().eq_ignore_ascii_case(name))
    };
    let redirects = https_redirect.is_some_and(|s| s.eq_ignore_ascii_case("Enabled"));

    match (has_protocol("Http"), has_protocol("Https")) {
        (true, true) if redirects => "HTTP, HTTPS (HTTPS Redirect)",
        (false, true) => "HTTPS",
        (true, false) => "HTTP",
        _ => "HTTP, HTTPS",
    }
    .to_owned()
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
fn normalize_origin_path(origin_path: Option<&str>) -> Option<&str> {
    non_empty_trimmed(origin_path).filter(|p| *p != "/")
}

/// `Private Link (<status>, <location>)` note, leaving out whichever part is unknown.
fn format_private_link_note(status: Option<&str>, location: Option<&str>) -> String {
    let parts: Vec<&str> = [status, location].into_iter().flatten().collect();
    if parts.is_empty() {
        "Private Link".to_owned()
    } else {
        format!("Private Link ({})", parts.join(", "))
    }
}

/// Human-readable target of a `UrlRedirect` action, e.g. `https://host/path`, `/path`, or `HTTPS`
/// for a protocol-only redirect; `Redirect` when nothing more specific is configured.
fn format_afd_redirect_target(params: &Value) -> String {
    let proto = json_str(params, "destinationProtocol").unwrap_or("");
    let host = json_str(params, "customHostname").map_or("", str::trim);
    let path = json_str(params, "customPath").map_or("", str::trim);
    let (scheme, protocol_only) = if proto.eq_ignore_ascii_case("Https") {
        ("https://", "HTTPS")
    } else if proto.eq_ignore_ascii_case("Http") {
        ("http://", "HTTP")
    } else {
        ("", "Redirect")
    };

    if !host.is_empty() {
        format!("{scheme}{host}{path}")
    } else if !path.is_empty() {
        path.to_owned()
    } else {
        protocol_only.to_owned()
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
    /// Matches every request.
    Any,
    /// The attribute equals one of the operands.
    Equal,
    /// The attribute contains one of the operands.
    Contains,
    /// The attribute starts with one of the operands.
    BeginsWith,
    /// The attribute ends with one of the operands.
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

impl ConditionTarget {
    /// [`Self::Host`] with operands normalized like an FQDN.
    fn host(values: &[&str]) -> Self {
        Self::Host(values.iter().map(|v| normalize_host_value(v)).collect())
    }

    /// [`Self::Path`] with operands normalized like route patterns.
    fn path(values: &[&str]) -> Self {
        Self::Path(
            values
                .iter()
                .map(|v| ensure_leading_slash_lower(v))
                .collect(),
        )
    }

    /// [`Self::Uri`] with operands split into host and path.
    fn uri(values: &[&str]) -> Self {
        let parsed: Option<Vec<_>> = values
            .iter()
            .copied()
            .map(parse_http_url_host_and_path)
            .collect();
        Self::Uri(parsed.filter(|p| !p.is_empty()))
    }
}

/// A rule condition with normalized operands (see the section comment above).
#[derive(Debug)]
struct CompiledCondition {
    /// Inspected attribute and operands.
    target: ConditionTarget,
    /// Comparison applied to the attribute.
    op: ConditionOp,
    /// Whether the result of the comparison is inverted.
    negate: bool,
}

/// The `negateCondition` flag of a condition.
fn is_negated(params: &Value) -> bool {
    params
        .get("negateCondition")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// Whether a header condition's `selector` picks the `Host` header.
fn selects_host_header(params: &Value) -> bool {
    json_str(params, "selector").is_some_and(|s| s.trim().eq_ignore_ascii_case("Host"))
}

/// Compiles a Standard/Premium rule condition (`name` selects the attribute, `parameters` the operands).
fn compile_afd_condition(cond: &AfdRuleCondition) -> CompiledCondition {
    let params = &cond.parameters;
    let values = string_values(params.get("matchValues"));
    let target = if cond.name.eq_ignore_ascii_case("HostName")
        || (cond.name.eq_ignore_ascii_case("RequestHeader") && selects_host_header(params))
    {
        ConditionTarget::host(&values)
    } else if cond.name.eq_ignore_ascii_case("UrlPath") {
        ConditionTarget::path(&values)
    } else if cond.name.eq_ignore_ascii_case("RequestUri") {
        ConditionTarget::uri(&values)
    } else {
        ConditionTarget::Other
    };
    CompiledCondition {
        target,
        op: ConditionOp::parse(json_str(params, "operator").unwrap_or("")),
        negate: is_negated(params),
    }
}

/// Compiles a Classic rules-engine `matchConditions` entry.
///
/// Classic only exposes the `Host` header (as `RequestHeader` + `selector: Host`) and the request
/// path (`RequestPath`) for static pruning.
fn compile_classic_condition(cond: &Value) -> CompiledCondition {
    let var = json_str(cond, "rulesEngineMatchVariable").unwrap_or("");
    let values = string_values(cond.get("rulesEngineMatchValue"));
    let target = if var.eq_ignore_ascii_case("RequestHeader") && selects_host_header(cond) {
        ConditionTarget::host(&values)
    } else if var.eq_ignore_ascii_case("RequestPath") {
        ConditionTarget::path(&values)
    } else {
        ConditionTarget::Other
    };
    CompiledCondition {
        target,
        op: ConditionOp::parse(json_str(cond, "rulesEngineOperator").unwrap_or("")),
        negate: is_negated(cond),
    }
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
    let begins_with = cond.op == ConditionOp::BeginsWith;
    // Beyond Host, only a positive BeginsWith/Equal can be proven impossible.
    let prunable = !cond.negate && (begins_with || cond.op == ConditionOp::Equal);
    match &cond.target {
        ConditionTarget::Host(values) => {
            eval_host_condition(fqdn, cond.op, cond.negate, values) != Some(false)
        }
        ConditionTarget::Path(values) if prunable && !values.is_empty() => values
            .iter()
            .any(|v| path_compatible_with_route(v, begins_with, route_patterns)),
        ConditionTarget::Uri(Some(urls)) if prunable => {
            let suffix = wildcard_suffix(fqdn);
            let host_matches = |host: &str| match suffix {
                Some(suffix) => is_under_wildcard(host, suffix),
                None => host == fqdn,
            };
            urls.iter().any(|(url_host, url_path)| match url_path {
                Some(url_path) => {
                    host_matches(url_host)
                        && path_compatible_with_route(url_path, begins_with, route_patterns)
                }
                // A URL without a path only constrains the host.
                None if begins_with => suffix.is_some() || fqdn.starts_with(url_host.as_str()),
                None => host_matches(url_host),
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

/// `authority` without its `:port` suffix, if it has one.
fn strip_port(authority: &str) -> &str {
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => host,
        _ => authority,
    }
}

/// Normalizes a Host-condition operand the way `fqdn` is normalized: no surrounding blanks,
/// trailing dot or `:port`, lowercase.
fn normalize_host_value(raw: &str) -> String {
    strip_port(raw.trim().trim_end_matches('.')).to_ascii_lowercase()
}

/// Evaluates a Host-header condition against `fqdn`: `Some(true)` when it holds for every request
/// to it, `Some(false)` when it can hold for none, and `None` when that depends on the request
/// (some hosts of a wildcard FQDN) or the operator is unsupported, so the caller keeps the rule.
fn eval_host_condition(
    fqdn: &str,
    op: ConditionOp,
    negate: bool,
    values: &[String],
) -> Option<bool> {
    let raw = match (wildcard_suffix(fqdn), op) {
        (_, ConditionOp::Any) => true,
        (_, ConditionOp::Other) => return None,
        (None, ConditionOp::Equal) => values.iter().any(|v| v == fqdn),
        (None, ConditionOp::Contains) => values.iter().any(|v| fqdn.contains(v.as_str())),
        (None, ConditionOp::BeginsWith) => values.iter().any(|v| fqdn.starts_with(v.as_str())),
        (None, ConditionOp::EndsWith) => values.iter().any(|v| fqdn.ends_with(v.as_str())),
        // A wildcard stands for every `<labels><suffix>` host.
        (Some(suffix), ConditionOp::Equal) => {
            if values.iter().any(|v| is_under_wildcard(v, suffix)) {
                return None;
            }
            false
        }
        (Some(suffix), ConditionOp::EndsWith) => {
            if values.iter().any(|v| suffix.ends_with(v.as_str())) {
                true
            } else if values.iter().any(|v| v.ends_with(suffix)) {
                return None;
            } else {
                false
            }
        }
        (Some(suffix), ConditionOp::Contains) => {
            if !values.iter().any(|v| suffix.contains(v.as_str())) {
                return None;
            }
            true
        }
        (Some(_), ConditionOp::BeginsWith) => return None,
    };
    Some(raw != negate)
}

/// `.contoso.com` for the wildcard FQDN `*.contoso.com`; `None` for any other name.
fn wildcard_suffix(fqdn: &str) -> Option<&str> {
    fqdn.strip_prefix('*').filter(|s| s.starts_with('.'))
}

/// Whether `host` is one of the names a wildcard with this `suffix` stands for.
fn is_under_wildcard(host: &str, suffix: &str) -> bool {
    host.len() > suffix.len() && host.ends_with(suffix)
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

/// `true` when a request path matched by a rule condition (`rule_path`, a prefix when
/// `prefix_match`, otherwise exact) can also match at least one route pattern (patterns may end
/// in `*`).
///
/// `rule_path` and `route_patterns` are lowercase with a leading `/`, so the catch-all `/*`
/// pattern always overlaps.
fn path_compatible_with_route(
    rule_path: &str,
    prefix_match: bool,
    route_patterns: &[String],
) -> bool {
    route_patterns.is_empty()
        || route_patterns
            .iter()
            .any(|pat| match (pat.strip_suffix('*'), prefix_match) {
                (Some(prefix), true) => {
                    prefix.starts_with(rule_path) || rule_path.starts_with(prefix)
                }
                (Some(prefix), false) => {
                    rule_path == prefix.trim_end_matches('/') || rule_path.starts_with(prefix)
                }
                (None, true) => pat.starts_with(rule_path),
                (None, false) => pat == rule_path,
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
            (
                &rest[..idx],
                Some(path_no_query.trim_end().to_ascii_lowercase()),
            )
        }
        None => (rest, None),
    };
    let host_norm = strip_port(authority)
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!host_norm.is_empty()).then_some((host_norm, path_opt))
}

/// One `lhs op 'v1|v2'` part of a condition summary; `None` for a non-negated `Any`, which is
/// always true and therefore left out.
fn format_condition_part(lhs: &str, negate: bool, op: &str, values: &[&str]) -> Option<String> {
    if op.eq_ignore_ascii_case("Any") && !negate {
        return None;
    }
    let neg_prefix = if negate { "!" } else { "" };
    Some(if values.is_empty() {
        format!("{lhs} {neg_prefix}{op}")
    } else {
        format!("{lhs} {neg_prefix}{op} '{}'", values.join("|"))
    })
}

/// Joins condition summary parts with `&&`; `None` when there are none.
fn join_condition_parts(parts: impl Iterator<Item = String>) -> Option<String> {
    let parts: Vec<String> = parts.collect();
    (!parts.is_empty()).then(|| parts.join(" && "))
}

/// Human-readable summary of a Standard/Premium rule's conditions for the `Rule Condition` column.
fn summarize_afd_conditions(conditions: &[AfdRuleCondition]) -> Option<String> {
    join_condition_parts(conditions.iter().filter_map(|cond| {
        let params = &cond.parameters;
        let lhs = match non_empty_trimmed(json_str(params, "selector")) {
            Some(sel) => format!("{}[{sel}]", cond.name),
            None => cond.name.clone(),
        };
        format_condition_part(
            &lhs,
            is_negated(params),
            json_str(params, "operator").unwrap_or(""),
            &string_values(params.get("matchValues")),
        )
    }))
}

/// Classic counterpart of [`summarize_afd_conditions`] for rules-engine `matchConditions`.
fn summarize_classic_conditions(conditions: &[Value]) -> Option<String> {
    join_condition_parts(conditions.iter().filter_map(|cond| {
        format_condition_part(
            json_str(cond, "rulesEngineMatchVariable").unwrap_or("Match"),
            is_negated(cond),
            json_str(cond, "rulesEngineOperator").unwrap_or(""),
            &string_values(cond.get("rulesEngineMatchValue")),
        )
    }))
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
    /// `UrlRedirect` actions of a rule without an origin group override: their formatted targets,
    /// joined with `, `.
    Redirect(String),
}

/// A Rule Set rule reduced to what matters for the FQDN -> origin mapping.
///
/// Rules without an origin group override or redirect (header modifications, cache settings, ...)
/// cannot change where traffic goes and are dropped at compile time.
#[derive(Debug)]
struct CompiledAfdRule<'a> {
    /// Rule name.
    name: &'a str,
    /// `false` when the rule is disabled.
    enabled: bool,
    /// `matchProcessingBehavior == Stop`: later rules are not evaluated once this one matched.
    stop_processing: bool,
    /// Compiled match conditions.
    conditions: Vec<CompiledCondition>,
    /// `Rule Condition` column text: condition summary plus `[rewrite -> dest]` when the rule also rewrites the URL.
    description: Option<String>,
    /// Where the rule sends matching traffic.
    effect: RuleEffect,
}

/// A Rule Set with its routing-relevant rules, in evaluation (`order`) order.
#[derive(Debug)]
struct CompiledRuleSet<'a> {
    /// Rule Set name.
    name: &'a str,
    /// Rules that can override the origin group or redirect.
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
        RuleEffect::Redirect(redirects.join(", "))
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
    /// Name of the Rule Set holding the rule.
    rule_set: &'a str,
    /// Rule name.
    rule: &'a str,
    /// Formatted redirect target(s).
    target: &'a str,
    /// `Rule Condition` column text.
    condition: Option<&'a str>,
}

/// Result of evaluating a route's Rule Sets for one FQDN.
#[derive(Default)]
struct RuleSetOutcome<'a> {
    /// An enabled, exhaustive rule overrides or redirects all traffic, so the route's placeholder
    /// `originGroup` is unreachable.
    suppress_primary_og: bool,
    /// The redirect that ended the evaluation, if any.
    unconditional_redirect: Option<UnconditionalRedirect<'a>>,
    /// Origin group overrides that can match, collapsed per `(rule set, origin group, enabled)`.
    grouped_overrides: Vec<GroupedRuleOverride<'a>>,
    /// Redirect targets of rules that only match part of the traffic (or are disabled).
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
                RuleEffect::Redirect(target) => {
                    if rule.enabled && conditions_cover_fqdn(&rule.conditions, fqdn) {
                        outcome.suppress_primary_og = true;
                        outcome.unconditional_redirect = Some(UnconditionalRedirect {
                            rule_set: rs.name,
                            rule: rule.name,
                            target,
                            condition: rule.description.as_deref(),
                        });
                        break 'rulesets;
                    }
                    outcome.conditional_redirects.push(target);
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
    /// Endpoint name.
    name: &'a str,
    /// `false` when the endpoint is disabled.
    enabled: bool,
    /// Normalized default `*.azurefd.net` hostname.
    default_fqdn: Option<String>,
}

/// A frontend FQDN served by a route.
struct RouteFqdn<'a> {
    /// Normalized hostname.
    fqdn: &'a str,
    /// `Custom Domain` or `Default (*.azurefd.net)`.
    fqdn_type: &'static str,
    /// Domain validation state text when the custom domain is not validated.
    domain_disabled: Option<&'a str>,
}

/// Per-profile state shared by all routes while building Standard/Premium rows.
struct AfdRouteBuilder<'a> {
    /// The fetched profile.
    details: &'a AfdProfileDetails,
    /// Row factory carrying the profile identity.
    base: ProfileRows<'a>,
    /// Rule Sets compiled once per profile, keyed by normalized Rule Set ID.
    rule_sets: HashMap<&'a str, CompiledRuleSet<'a>>,
    /// Custom domains that have a hostname, keyed by normalized ID.
    custom_domains: BTreeMap<String, AfdCustomDomainInfo>,
    /// Every onboarded FQDN (custom domains, then default endpoint names), in ARM order; used to
    /// discover DNS CNAME aliases.
    hosts: Vec<String>,
}

impl<'a> AfdRouteBuilder<'a> {
    /// Indexes the custom domains and compiles the Rule Sets of one profile.
    fn new(
        details: &'a AfdProfileDetails,
        sku_name: &'a str,
        subscription_name: Option<&'a str>,
    ) -> Self {
        let mut custom_domains = BTreeMap::new();
        let mut hosts = Vec::new();

        for cd in &details.custom_domains {
            let Some(fqdn) = cd.properties.host_name.as_deref().and_then(normalize_fqdn) else {
                continue;
            };
            // Only these validation states mean the domain does not serve traffic (yet / any more).
            let validation_disabled =
                non_empty_trimmed(cd.properties.domain_validation_state.as_deref())
                    .filter(|v| {
                        ["Pending", "TimedOut", "Rejected", "Expired"]
                            .iter()
                            .any(|s| v.eq_ignore_ascii_case(s))
                    })
                    .map(|v| format!("Disabled (Domain Validation: {v})"));
            hosts.push(fqdn.clone());
            custom_domains.insert(
                normalize_resource_id(&cd.id),
                AfdCustomDomainInfo {
                    fqdn,
                    validation_disabled,
                },
            );
        }

        hosts.extend(
            details
                .endpoints
                .iter()
                .filter_map(|ep| ep.host_name.as_deref().and_then(normalize_fqdn)),
        );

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
            hosts,
        }
    }

    /// Emits the rows of one route: for every FQDN it serves, the default origin group (unless a
    /// rule makes it unreachable), the Rule Set overrides that can match, and an unconditional
    /// redirect when one applies. Adds the IDs of the custom domains the route is attached to to
    /// `routed_custom_domains`; returns whether the route serves the endpoint's default domain.
    fn emit_route<'s>(
        &'s self,
        ep: &AfdEndpointView<'_>,
        route: &AfdRoute,
        routed_custom_domains: &mut HashSet<&'s str>,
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
            if let Some((id, cd)) = self
                .custom_domains
                .get_key_value(&normalize_resource_id(cd_id))
            {
                routed_custom_domains.insert(id);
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
        let first_row = out.len();
        for route_fqdn in &route_fqdns {
            let target = RouteTarget {
                endpoint_name: ep.name,
                fqdn: route_fqdn.fqdn,
                fqdn_type: route_fqdn.fqdn_type,
                patterns: &route_patterns,
                accepted_protocols: &route_protocols,
                route_name: &route.name,
                origin_path: route_origin_path,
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
                        &OriginSelection::default_route(og_id_norm),
                        &self.details.origin_groups,
                        &self.details.failures.origin_groups,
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
                    out.push(
                        self.base
                            .without_origin(&target, origin_routing, None, status),
                    );
                }
            }

            // 2. Origin groups reached via matching Rule Set overrides.
            emit_override_rows(
                &self.base,
                &target,
                &outcome.grouped_overrides,
                &self.details.origin_groups,
                &self.details.failures.origin_groups,
                out,
            );

            // 3. Unconditional redirect, reported only when no override row was emitted.
            if let Some(redirect) = &outcome.unconditional_redirect
                && outcome.grouped_overrides.is_empty()
            {
                out.push(self.base.without_origin(
                    &target,
                    &format!(
                        "Redirected by RuleSet '{}' (rule: {})",
                        redirect.rule_set, redirect.rule
                    ),
                    redirect.condition,
                    format!("No Origin (Redirect Only -> {})", redirect.target),
                ));
            }
        }

        // Overrides of an unlisted Rule Set are unknown, so every row of the route says so.
        for rs_id in props.rule_sets.iter().filter_map(|rs| rs.id.as_deref()) {
            if let Some(name) = self
                .details
                .failures
                .rule_sets
                .get(&normalize_resource_id(rs_id))
            {
                flag_rows(
                    &mut out[first_row..],
                    &format!("RuleSet '{name}' not listed"),
                );
            }
        }

        default_domain_routed
    }
}

/// Appends ` [<note>]` to the `Origin Routing` of `rows`, flagging that they rest on incomplete data.
fn flag_rows(rows: &mut [FrontDoorRouteRecord], note: &str) {
    for row in rows {
        row.origin_routing = format!("{} [{note}]", row.origin_routing);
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
/// 3. a `Redirected by RuleSet` row when an unconditional redirect applies and (2) is empty.
///
/// FQDNs that no route serves are emitted afterwards as unrouted / unlinked / dangling rows; when
/// routes could not be listed they read `Routes Not Listed` instead of claiming there are none.
fn build_afd_route_records(
    details: &AfdProfileDetails,
    sku_name: &str,
    sub_name: Option<&str>,
    dns: &DnsIndex,
    out: &mut Vec<FrontDoorRouteRecord>,
) {
    let builder = AfdRouteBuilder::new(details, sku_name, sub_name);
    let mut routed_custom_domains = HashSet::new();
    let first_row = out.len();
    let unlisted_routes = &details.failures.endpoint_routes;

    for ep in &details.endpoints {
        let view = AfdEndpointView {
            name: &ep.name,
            enabled: !is_disabled(ep.enabled_state.as_deref()),
            default_fqdn: ep.host_name.as_deref().and_then(normalize_fqdn),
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
            let unlisted = unlisted_routes.contains(&normalize_resource_id(&ep.id));
            let (origin_routing, status) = if unlisted {
                (ROUTING_ROUTES_UNLISTED, STATUS_ROUTES_UNLISTED)
            } else if routes.is_empty() {
                ("No Route", "No Origin (No Routes on Endpoint)")
            } else {
                (
                    "Default Domain Unlinked",
                    "No Origin (linkToDefaultDomain=Disabled)",
                )
            };
            let state = if !view.enabled {
                "Disabled (Endpoint)"
            } else if unlisted {
                STATE_ROUTES_UNLISTED
            } else {
                "Disabled (No Route)"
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

    // Custom domains defined on the profile but not associated with any (listed) route
    let (origin_routing, status, unrouted_state) = if unlisted_routes.is_empty() {
        (
            "No Route",
            "No Origin (Unassociated Custom Domain)",
            "Disabled (No Route)",
        )
    } else {
        (
            ROUTING_ROUTES_UNLISTED,
            STATUS_ROUTES_UNLISTED,
            STATE_ROUTES_UNLISTED,
        )
    };
    for (id, cd) in &builder.custom_domains {
        if routed_custom_domains.contains(id.as_str()) {
            continue;
        }
        out.push(builder.base.unrouted(
            None,
            &cd.fqdn,
            "Custom Domain",
            origin_routing,
            status,
            cd.validation_disabled.as_deref().unwrap_or(unrouted_state),
        ));
    }

    // Azure Public DNS CNAME aliases pointing to this Front Door profile without customDomain onboarding
    let hosts: Vec<&str> = builder.hosts.iter().map(String::as_str).collect();
    builder.base.emit_unonboarded_cname_rows(&hosts, dns, out);

    if details.failures.custom_domains {
        flag_rows(&mut out[first_row..], "custom domains not listed");
    }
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
    /// Port used for HTTP to the backend.
    http_port: Option<u16>,
    /// Port used for HTTPS to the backend.
    https_port: Option<u16>,
    /// `false` when the backend is disabled.
    enabled: bool,
    /// `privateLinkResourceId`, trimmed (`None` when blank).
    private_link_id: Option<String>,
    /// `Private Link` / `Private Link (<location>)`, present with `private_link_id`.
    private_link_note: Option<String>,
}

impl OriginSource for ClassicBackendInfo {
    const LABELS: OriginLabels = OriginLabels {
        missing: "No Origin (Missing Backend Pool)",
        empty: "No Origin (Empty Backend Pool)",
        blank: "No Origin (Blank Backend Address)",
    };

    fn view(&self) -> OriginView<'_> {
        OriginView {
            host: self.address.as_deref(),
            host_header: self.host_header.as_deref(),
            http_port: self.http_port,
            https_port: self.https_port,
            enabled: self.enabled,
            private_link_id: self.private_link_id.as_deref(),
            private_link_note: self.private_link_note.clone(),
        }
    }
}

/// A rules-engine rule that overrides the backend pool.
#[derive(Debug)]
struct ClassicEngineOverride {
    /// Rule name.
    rule_name: String,
    /// Normalized ID of the pool the rule forwards to.
    pool_id_norm: String,
    /// `Rule Condition` column text.
    condition: Option<String>,
    /// Compiled match conditions.
    conditions: Vec<CompiledCondition>,
}

/// A Classic rules engine: the counterpart of a Rule Set.
#[derive(Debug)]
struct ClassicEngineDetails {
    /// Rules engine name.
    name: String,
    /// Backend pool overrides, in ARM order.
    overrides: Vec<ClassicEngineOverride>,
}

/// A Classic frontend endpoint that has a hostname.
struct ClassicFrontend {
    /// Frontend endpoint name.
    name: String,
    /// Normalized hostname.
    fqdn: String,
    /// `Default (*.azurefd.net)` or `Custom Domain`.
    fqdn_type: &'static str,
}

/// Parses one entry of a Classic backend pool.
fn parse_classic_backend(backend: &Value) -> ClassicBackendInfo {
    let props = properties_of(backend);
    let port_of = |key: &str| {
        props
            .get(key)
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
    };
    let private_link_id = non_empty_trimmed(json_str(props, "privateLinkResourceId"));
    let location = non_empty_trimmed(json_str(props, "privateLinkLocation"));
    ClassicBackendInfo {
        address: non_empty_trimmed(json_str(props, "address")).map(str::to_owned),
        host_header: non_empty_trimmed(json_str(props, "backendHostHeader")).map(str::to_owned),
        http_port: port_of("httpPort"),
        https_port: port_of("httpsPort"),
        enabled: !is_disabled(json_str(props, "enabledState")),
        private_link_id: private_link_id.map(str::to_owned),
        private_link_note: private_link_id.map(|_| format_private_link_note(None, location)),
    }
}

/// Parses one rules engine into `(normalized ID, engine)`, keeping only the rules that override
/// the backend pool.
fn parse_classic_engine(engine: &Value, profile_id: &str) -> (String, ClassicEngineDetails) {
    let name = json_str(engine, "name").unwrap_or("rulesEngine").to_owned();
    let id = json_str(engine, "id").map_or_else(
        || format!("{profile_id}/rulesEngines/{name}"),
        str::to_owned,
    );

    let overrides = json_items(properties_of(engine), "rules")
        .iter()
        .filter_map(|rule| {
            let pool_id = non_empty_trimmed(pointer_str(
                rule,
                "/action/routeConfigurationOverride/backendPool/id",
            ))?;
            let conditions = json_items(rule, "matchConditions");
            Some(ClassicEngineOverride {
                rule_name: json_str(rule, "name").unwrap_or("rule").to_owned(),
                pool_id_norm: normalize_resource_id(pool_id),
                condition: summarize_classic_conditions(conditions),
                conditions: conditions.iter().map(compile_classic_condition).collect(),
            })
        })
        .collect();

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
/// is parsed once up front; origin indexing, exposure and route rows all read this model.
struct ClassicRouteBuilder<'a> {
    /// The profile's ARG row.
    row: &'a FrontDoorRow,
    /// Row factory carrying the profile identity.
    base: ProfileRows<'a>,
    /// `false` when the whole profile is disabled.
    profile_enabled: bool,
    /// Frontend endpoints that have a hostname, in ARM order.
    frontends: Vec<ClassicFrontend>,
    /// Normalized frontend endpoint ID -> index into `frontends`.
    frontend_index: HashMap<String, usize>,
    /// Backend pools with their backends.
    pools: OriginGroups<ClassicBackendInfo>,
    /// Normalized rules engine ID -> engine.
    engines: HashMap<String, ClassicEngineDetails>,
}

impl<'a> ClassicRouteBuilder<'a> {
    /// Parses and indexes the frontends, backend pools and rules engines of one profile.
    fn new(
        row: &'a FrontDoorRow,
        profile_enabled: bool,
        subscription_name: Option<&'a str>,
    ) -> Self {
        let props = &row.properties;

        let mut frontends = Vec::new();
        let mut frontend_index = HashMap::new();
        for fe in json_items(props, "frontendEndpoints") {
            let name = json_str(fe, "name").unwrap_or("frontend");
            let Some(fqdn) = json_str(properties_of(fe), "hostName").and_then(normalize_fqdn)
            else {
                continue;
            };
            let fe_id = json_str(fe, "id").map_or_else(
                || format!("{}/frontendEndpoints/{name}", row.id),
                str::to_owned,
            );
            let fqdn_type = if fqdn.ends_with(".azurefd.net") {
                "Default (*.azurefd.net)"
            } else {
                "Custom Domain"
            };
            frontend_index.insert(normalize_resource_id(&fe_id), frontends.len());
            frontends.push(ClassicFrontend {
                name: name.to_owned(),
                fqdn,
                fqdn_type,
            });
        }

        let pools = json_items(props, "backendPools")
            .iter()
            .map(|pool| {
                let name = json_str(pool, "name").unwrap_or("backendPool").to_owned();
                let id = json_str(pool, "id")
                    .map_or_else(|| format!("{}/backendPools/{name}", row.id), str::to_owned);
                let backends = json_items(properties_of(pool), "backends")
                    .iter()
                    .map(parse_classic_backend)
                    .collect();
                (normalize_resource_id(&id), (name, backends))
            })
            .collect();

        let engines = json_items(props, "rulesEngines")
            .iter()
            .map(|engine| parse_classic_engine(engine, &row.id))
            .collect();

        Self {
            row,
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
        let rule_props = properties_of(rule);
        let rule_enabled = !is_disabled(json_str(rule_props, "enabledState"));

        let mut rule_frontends: Vec<&ClassicFrontend> = Vec::new();
        for fe_ref in json_items(rule_props, "frontendEndpoints") {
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

        for frontend in rule_frontends {
            let target = RouteTarget {
                endpoint_name: &frontend.name,
                fqdn: &frontend.fqdn,
                fqdn_type: frontend.fqdn_type,
                patterns: &route_patterns,
                accepted_protocols: &route_protocols,
                route_name: rule_name,
                origin_path: custom_fwd_path,
                domain_disabled: None,
                parent_enabled: self.profile_enabled,
                parent_label: "Profile",
                route_enabled: rule_enabled,
            };

            // Rules-engine rules that can override the backend pool for this FQDN / route.
            let mut grouped_overrides = Vec::new();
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
                    &OriginSelection::default_route(pool_id_norm),
                    &self.pools,
                    &HashSet::new(),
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
                out.push(
                    self.base
                        .without_origin(&target, origin_routing, None, status),
                );
            }

            let no_failures = HashSet::new();
            emit_override_rows(
                &self.base,
                &target,
                &grouped_overrides,
                &self.pools,
                &no_failures,
                out,
            );
        }
    }

    /// Classic counterpart of [`build_afd_route_records`]: routing rules play the role of routes
    /// (frontend endpoints + patterns + accepted protocols), backend pools the role of origin
    /// groups, and rules engines the role of Rule Sets (only their backend pool overrides are
    /// reported). Rows of disabled profiles are kept with a `Disabled (Profile)` state.
    fn build_route_records(&self, dns: &DnsIndex, out: &mut Vec<FrontDoorRouteRecord>) {
        let mut routed_frontends = vec![false; self.frontends.len()];
        for rule in json_items(&self.row.properties, "routingRules") {
            self.emit_routing_rule(rule, &mut routed_frontends, out);
        }

        // Unrouted Classic frontendEndpoints (including default *.azurefd.net)
        let state = if self.profile_enabled {
            "Disabled (No Route)"
        } else {
            "Disabled (Profile)"
        };
        for (frontend, _) in self
            .frontends
            .iter()
            .zip(&routed_frontends)
            .filter(|(_, routed)| !**routed)
        {
            out.push(self.base.unrouted(
                Some(&frontend.name),
                &frontend.fqdn,
                frontend.fqdn_type,
                "No Route",
                "No Origin (Unrouted Frontend)",
                state,
            ));
        }

        // Dangling / unonboarded Azure DNS CNAMEs targeting Classic Front Door
        let hosts: Vec<&str> = self.frontends.iter().map(|f| f.fqdn.as_str()).collect();
        self.base.emit_unonboarded_cname_rows(&hosts, dns, out);
    }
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

    let mut seen = HashSet::with_capacity(routes.len());
    routes.retain(|r| seen.insert(dedup_key(r)));
}

/// Identity of a route row: rows with equal keys (the listed columns, ignoring ASCII case) are
/// duplicates.
fn dedup_key(r: &FrontDoorRouteRecord) -> String {
    let mut key = [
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
    .join("\0");
    key.make_ascii_lowercase();
    key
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
        assert!(is_classic_front_door_migrated_or_deleting(
            &migrated_by_state
        ));

        let migrated_by_ext = serde_json::json!({
            "enabledState": "Enabled",
            "resourceState": "Enabled",
            "extendedProperties": {
                "MigratedTo": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Cdn/profiles/afd1"
            }
        });
        assert!(is_classic_front_door_migrated_or_deleting(&migrated_by_ext));

        let active = serde_json::json!({
            "enabledState": "Enabled",
            "resourceState": "Enabled",
            "extendedProperties": {}
        });
        assert!(!is_classic_front_door_migrated_or_deleting(&active));
        assert!(!is_classic_front_door_disabled(&active));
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
            failures: ListingFailures::default(),
            row: FrontDoorRow {
                id: profile_id.to_owned(),
                name: "afd-main".to_owned(),
                resource_type: "Microsoft.Cdn/profiles".to_owned(),
                subscription_id: "sub1".to_owned(),
                resource_group: "rg1".to_owned(),
                sku_name: "Premium_AzureFrontDoor".to_owned(),
                properties: Value::Null,
                rules_engines_unlisted: false,
            },
            endpoints: vec![AfdEndpoint {
                id: ep_id,
                name: "ep-web".to_owned(),
                host_name: Some("ep-web-abc123.z01.azurefd.net".to_owned()),
                enabled_state: Some("Enabled".to_owned()),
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
    fn failed_listings_are_marked_instead_of_reading_as_missing_configuration() {
        let route = AfdRoute {
            name: "r1".to_owned(),
            properties: AfdRouteProperties {
                origin_group: Some(ResourceRef {
                    id: Some("/p/originGroups/og".to_owned()),
                }),
                rule_sets: vec![ResourceRef {
                    id: Some("/p/ruleSets/rsX".to_owned()),
                }],
                ..Default::default()
            },
        };
        let endpoint = |name: &str| AfdEndpoint {
            id: format!("/p/afdEndpoints/{name}"),
            name: name.to_owned(),
            host_name: Some(format!("{name}.z01.azurefd.net")),
            enabled_state: None,
        };
        let details = AfdProfileDetails {
            failures: ListingFailures {
                custom_domains: false,
                endpoint_routes: HashSet::from(["/p/afdendpoints/ep1".to_owned()]),
                origin_groups: HashSet::from(["/p/origingroups/og".to_owned()]),
                rule_sets: HashMap::from([("/p/rulesets/rsx".to_owned(), "rsX".to_owned())]),
                messages: Vec::new(),
            },
            row: FrontDoorRow {
                id: "/p".to_owned(),
                name: "afd".to_owned(),
                resource_type: "Microsoft.Cdn/profiles".to_owned(),
                subscription_id: "s".to_owned(),
                resource_group: "rg".to_owned(),
                sku_name: String::new(),
                properties: Value::Null,
                rules_engines_unlisted: false,
            },
            endpoints: vec![endpoint("ep1"), endpoint("ep2")],
            custom_domains: Vec::new(),
            origin_groups: HashMap::new(),
            routes_by_endpoint: HashMap::from([("/p/afdendpoints/ep2".to_owned(), vec![route])]),
            rule_sets: HashMap::new(),
        };
        let mut out = Vec::new();
        build_afd_route_records(&details, "Standard", None, &DnsIndex::default(), &mut out);

        let row = |fqdn: &str| out.iter().find(|r| r.fqdn.starts_with(fqdn)).unwrap();
        assert_eq!(row("ep1.").origin_routing, "Routes Not Listed");
        assert_eq!(row("ep1.").state, "Unknown (Routes Not Listed)");
        assert_eq!(
            row("ep2.").origin_routing,
            "Default (Route) [RuleSet 'rsX' not listed]"
        );
        assert_eq!(
            row("ep2.").origin_resolution_status,
            "No Origin (Origin Listing Failed)"
        );
    }

    #[test]
    fn wildcard_fqdn_keeps_rules_for_subdomains_without_treating_them_as_exhaustive() {
        let eval = |op, negate, value: &str| {
            eval_host_condition("*.contoso.com", op, negate, &[value.to_owned()])
        };
        // Only some hosts of the wildcard satisfy these, so the rule is kept but not exhaustive.
        assert_eq!(eval(ConditionOp::Equal, false, "api.contoso.com"), None);
        assert_eq!(eval(ConditionOp::Equal, true, "api.contoso.com"), None);
        assert_eq!(eval(ConditionOp::BeginsWith, false, "api."), None);
        // Holds for every host, or for none.
        assert_eq!(
            eval(ConditionOp::EndsWith, false, "contoso.com"),
            Some(true)
        );
        assert_eq!(
            eval(ConditionOp::Equal, false, "www.fabrikam.com"),
            Some(false)
        );
        assert_eq!(
            eval(ConditionOp::EndsWith, false, ".fabrikam.com"),
            Some(false)
        );

        let uri = CompiledCondition {
            target: ConditionTarget::uri(&["https://api.contoso.com/v1"]),
            op: ConditionOp::BeginsWith,
            negate: false,
        };
        assert!(condition_may_match(&uri, "*.contoso.com", &[]));
        assert!(!condition_may_match(&uri, "*.fabrikam.com", &[]));
    }

    #[test]
    fn classic_keeps_disabled_profile_rows_and_indexes_parsed_backends() {
        let fd_id = "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/frontDoors/fd-classic";
        let disabled_classic_row = FrontDoorRow {
            id: fd_id.to_owned(),
            name: "fd-classic".to_owned(),
            resource_type: "Microsoft.Network/frontDoors".to_owned(),
            subscription_id: "sub1".to_owned(),
            resource_group: "rg1".to_owned(),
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
            rules_engines_unlisted: false,
        };

        assert!(is_classic_front_door_disabled(
            &disabled_classic_row.properties
        ));

        let builder = ClassicRouteBuilder::new(&disabled_classic_row, false, Some("Sub 1"));
        let mut origin_index = FrontDoorOriginIndex::default();
        index_origins(&builder.pools, &mut origin_index);
        assert!(origin_index.targets_host("backend1.contoso.com"));
        assert!(origin_index.targets_host("backend2.contoso.com"));

        let mut out = Vec::new();
        builder.build_route_records(&DnsIndex::default(), &mut out);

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

        let og_app_primary = format!("{profile_id}/originGroups/og-app-primary");
        let og_app_secondary = format!("{profile_id}/originGroups/og-app-secondary");
        let og_other_secondary = format!("{profile_id}/originGroups/og-other-secondary");
        let og_config = format!("{profile_id}/originGroups/og-config");
        let og_fake = format!("{profile_id}/originGroups/og-placeholder");

        let rs_balance = format!("{profile_id}/ruleSets/LoadBalancing");
        let rs_cors = format!("{profile_id}/ruleSets/CORS");
        let rs_redir = format!("{profile_id}/ruleSets/HttpsRedirect");

        let mut origin_groups = HashMap::new();
        for (id, name, host) in [
            (&og_app_primary, "og-app-primary", "primary.app.contoso.com"),
            (
                &og_app_secondary,
                "og-app-secondary",
                "secondary.app.contoso.com",
            ),
            (
                &og_other_secondary,
                "og-other-secondary",
                "secondary.other.contoso.com",
            ),
            (&og_config, "og-config", "config.contoso.com"),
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
                // Route 1: app.contoso.com on `/.well-known/*` with shared LoadBalancing + CORS ruleSets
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
                            id: Some(og_app_primary.clone()),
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
                name: "LoadBalancing".to_owned(),
                rules: vec![
                    AfdRule {
                        name: "appSecondary".to_owned(),
                        properties: AfdRuleProperties {
                            order: 1,
                            conditions: vec![
                                AfdRuleCondition {
                                    name: "RemoteAddress".to_owned(),
                                    parameters: serde_json::json!({
                                        "operator": "IPMatch",
                                        "negateCondition": false,
                                        "matchValues": ["203.0.113.0/24"]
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
                                    "originGroupOverride": { "originGroup": { "id": og_app_secondary } }
                                }),
                            }],
                            match_processing_behavior: Some("Continue".to_owned()),
                            enabled_state: Some("Enabled".to_owned()),
                        },
                    },
                    AfdRule {
                        name: "otherSecondary".to_owned(),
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
                                    "originGroupOverride": { "originGroup": { "id": og_other_secondary } }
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
                    // Disjoint UrlPath (`/app-config` on `/.well-known/*`) -> must be pruned!
                    AfdRule {
                        name: "preflightConfig".to_owned(),
                        properties: AfdRuleProperties {
                            order: 1,
                            conditions: vec![AfdRuleCondition {
                                name: "UrlPath".to_owned(),
                                parameters: serde_json::json!({
                                    "operator": "BeginsWith",
                                    "negateCondition": false,
                                    "matchValues": ["/app-config"]
                                }),
                            }],
                            actions: vec![AfdRuleAction {
                                name: "RouteConfigurationOverride".to_owned(),
                                parameters: serde_json::json!({
                                    "originGroupOverride": { "originGroup": { "id": og_config } }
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
                                    "originGroupOverride": { "originGroup": { "id": og_other_secondary } }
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
                name: "HttpsRedirect".to_owned(),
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
            failures: ListingFailures::default(),
            row: FrontDoorRow {
                id: profile_id.to_owned(),
                name: "afd-complex".to_owned(),
                resource_type: "Microsoft.Cdn/profiles".to_owned(),
                subscription_id: "s1".to_owned(),
                resource_group: "rg1".to_owned(),
                sku_name: "Premium_AzureFrontDoor".to_owned(),
                properties: Value::Null,
                rules_engines_unlisted: false,
            },
            endpoints: vec![AfdEndpoint {
                id: ep_id,
                name: "ep1".to_owned(),
                host_name: Some("ep1.z01.azurefd.net".to_owned()),
                enabled_state: Some("Enabled".to_owned()),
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

        // Zero rows should reference `og-placeholder`, `og-other-secondary`, or `og-config`!
        assert!(out.iter().all(|r| {
            r.origin_group.as_deref() != Some("og-placeholder")
                && r.origin_group.as_deref() != Some("og-other-secondary")
                && r.origin_group.as_deref() != Some("og-config")
        }));

        // `app.contoso.com` gets: primary `og-app-primary` (sorted before `Changed by RuleSet` on `route-well-known`),
        // `LoadBalancing/appSecondary` -> `og-app-secondary`, and `redirect-https` -> `No Origin (Redirect Only -> HTTPS)`.
        let app_rows: Vec<&FrontDoorRouteRecord> =
            out.iter().filter(|r| r.fqdn == "app.contoso.com").collect();
        assert_eq!(app_rows.len(), 3);
        let wk_rows: Vec<&&FrontDoorRouteRecord> = app_rows
            .iter()
            .filter(|r| r.route == "route-well-known")
            .collect();
        assert_eq!(wk_rows.len(), 2);
        assert_eq!(wk_rows[0].origin_routing, "Default (Route)");
        assert_eq!(wk_rows[0].origin_group.as_deref(), Some("og-app-primary"));
        assert_eq!(wk_rows[0].accepted_protocols, "HTTPS");
        assert_eq!(
            wk_rows[1].origin_routing,
            "Changed by RuleSet 'LoadBalancing' (rule: appSecondary)"
        );
        assert_eq!(wk_rows[1].origin_group.as_deref(), Some("og-app-secondary"));

        assert!(app_rows.iter().any(|r| {
            r.route == "redirect-https"
                && r.accepted_protocols == "HTTP"
                && r.origin_group.is_none()
                && r.origin_resolution_status == "No Origin (Redirect Only -> HTTPS)"
                && r.origin_routing == "Redirected by RuleSet 'HttpsRedirect' (rule: toHttps)"
        }));
    }
}
