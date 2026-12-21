//! Firewall, Private Endpoint, IP-restriction, and Network Security Group (NSG) evaluation.
//!
//! Azure exposes network restrictions in two places:
//! 1. **Inline in Azure Resource Graph (ARG)**: `publicNetworkAccess`, `networkAcls`, Cosmos `ipRules`,
//!    AKS `authorizedIPRanges`, Container Apps `ipSecurityRestrictions`, Kusto `allowedIpRangeList`,
//!    IoT Hub `ipFilterRules`, Event Grid `inboundIpRules`, and VNet Subnet / NIC NSGs.
//! 2. **ARM child subresources** (not indexed by ARG): App Service / Slot `config/web`, SQL/Synapse/
//!    PostgreSQL/MySQL/Redis `firewallRules`, and Service Bus/Event Hubs/Relay `networkRuleSets/default`.
//!
//! This module evaluates both layers concurrently so any resource whose network policy restricts
//! access to Private Endpoints, VNets, Service Tags (e.g. `AzureFrontDoor.Backend`), or narrow IP
//! allow-lists is excluded from the public internet exposure inventory.
//!
//! # Layout
//!
//! - **NSG evaluation** ([`NsgIndex`], [`NsgRule`], [`nsg_rules_allow_internet_inbound`]): decides
//!   whether a Network Security Group lets *arbitrary internet sources* reach a resource. NSG
//!   rules are loaded once (inbound only, pre-sorted by priority) so each evaluation is a cheap
//!   linear walk with no allocation.
//! - **ARM firewall checks** ([`check_arm_firewalls`]): one bounded-concurrency ARM `GET` per PaaS
//!   resource whose firewall lives in a child resource that ARG does not index.
//! - **Inline ARG predicates** (`*_allows_internet`): pure functions over the `properties` JSON that
//!   ARG already returned, so they cost no extra network calls.
//!
//! All three layers are deliberately *conservative*: whenever the policy cannot be read or
//! understood, the resource is treated as reachable so that it is never silently dropped from
//! the inventory.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;
use serde_json::Value;
use tokio::task::JoinSet;

use crate::azure::{ArmClient, resource_graph};
use crate::enumerators::EnumerationContext;
use crate::error::Result;
use crate::model::{format_proto_port, normalize_resource_id};

/// ARG query extracting every VNet subnet that has an NSG attached.
///
/// `mv-expand` flattens each VNet's `properties.subnets` array into one row per subnet, and the
/// `isnotempty` filter drops subnets with no NSG so the resulting map stays small.
const VNET_SUBNETS_KQL: &str = r#"
resources
| where type =~ 'microsoft.network/virtualnetworks'
| mv-expand subnet = properties.subnets
| where isnotempty(subnet.properties.networkSecurityGroup.id)
| project
    subnetId = tostring(subnet.id),
    nsgId = tostring(subnet.properties.networkSecurityGroup.id)
"#;

/// Maximum number of resource IDs placed in one ARG `id in~ (...)` filter. Keeps the KQL text
/// well below ARG's query-length limit.
const ARG_ID_FILTER_CHUNK_SIZE: usize = 150;

/// Maximum number of ID-filter ARG queries in flight at once. ARG throttles per tenant, so this
/// is intentionally small; the shared [`ArmClient`] additionally enforces its global limit and
/// retries `429` responses.
const ARG_ID_FILTER_CONCURRENCY: usize = 4;

/// Upper bound on spawned-but-unfinished ARM firewall check tasks. The [`ArmClient`] semaphore
/// already bounds in-flight HTTP requests; this only prevents creating one task per PaaS
/// resource up front on very large tenants.
const MAX_PENDING_ARM_FIREWALL_TASKS: usize = 1024;

// ARM API versions for the child firewall / network-rule resources queried below.
const WEB_CONFIG_API_VERSION: &str = "2023-12-01";
const SQL_FIREWALL_API_VERSION: &str = "2021-11-01";
const SYNAPSE_FIREWALL_API_VERSION: &str = "2021-06-01";
const PG_FLEX_FIREWALL_API_VERSION: &str = "2022-12-01";
const PG_SINGLE_FIREWALL_API_VERSION: &str = "2017-12-01";
const MYSQL_FLEX_FIREWALL_API_VERSION: &str = "2023-06-30";
const MYSQL_SINGLE_FIREWALL_API_VERSION: &str = "2017-12-01";
const REDIS_FIREWALL_API_VERSION: &str = "2023-08-01";
const EVENTHUB_NETRULES_API_VERSION: &str = "2024-01-01";
const SERVICEBUS_NETRULES_API_VERSION: &str = "2022-10-01-preview";
const RELAY_NETRULES_API_VERSION: &str = "2021-11-01";

/// Outcome of checking whether a resource's firewall allows unrestricted internet access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallDecision {
    /// Open to arbitrary internet clients.
    Allowed,
    /// Restricted to private endpoints, VNets, Service Tags (e.g. Front Door), or specific IP allow-lists.
    Blocked,
    /// Could not read firewall config (e.g. 403 RBAC); resource is kept conservatively.
    Unverified,
}

/// One row of [`VNET_SUBNETS_KQL`]: a subnet and the NSG attached to it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubnetNsgRow {
    /// ARM ID of the subnet (`.../virtualNetworks/{vnet}/subnets/{subnet}`).
    subnet_id: String,
    /// ARM ID of the NSG attached to that subnet.
    nsg_id: String,
}

/// A single NSG security rule (`properties` object of an entry in `securityRules`).
///
/// Every field defaults when absent because ARM omits unused members, e.g. a rule uses either
/// the singular `sourceAddressPrefix` or the plural `sourceAddressPrefixes`, never both.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NsgRule {
    /// Evaluation order; the lowest number is evaluated first (Azure range 100-4096).
    #[serde(default)]
    pub priority: u32,
    /// `Inbound` or `Outbound` (compared case-insensitively).
    #[serde(default)]
    pub direction: String,
    /// `Allow` or `Deny` (compared case-insensitively).
    #[serde(default)]
    pub access: String,
    /// `Tcp`, `Udp`, `Icmp`, `Esp`, `Ah` or `*`.
    #[serde(default)]
    pub protocol: String,
    /// Single source prefix: CIDR, IP, `*`, or a service tag such as `Internet`.
    #[serde(default)]
    pub source_address_prefix: Option<String>,
    /// Multiple source prefixes (same value forms as [`Self::source_address_prefix`]).
    #[serde(default)]
    pub source_address_prefixes: Vec<String>,
    /// Single destination prefix: CIDR, IP, `*`, `VirtualNetwork`, ...
    #[serde(default)]
    pub destination_address_prefix: Option<String>,
    /// Multiple destination prefixes.
    #[serde(default)]
    pub destination_address_prefixes: Vec<String>,
    /// Destination Application Security Groups (objects holding an `id`). When a rule has these
    /// and no destination prefix it only applies to NICs that are members of one of the ASGs.
    #[serde(default)]
    pub destination_application_security_groups: Vec<Value>,
    /// Single destination port or range (`443`, `1000-2000`, `*`).
    #[serde(default)]
    pub destination_port_range: Option<String>,
    /// Multiple destination ports / ranges.
    #[serde(default)]
    pub destination_port_ranges: Vec<String>,
}

/// Index mapping subnet IDs -> NSG IDs and NSG IDs -> custom inbound security rules.
///
/// All keys are normalized with [`normalize_resource_id`] (lowercased + trimmed) because ARM IDs
/// are case-insensitive but ARG returns them with inconsistent casing.
#[derive(Debug, Default)]
pub struct NsgIndex {
    /// Normalized subnet ID -> normalized ID of the NSG attached to the subnet.
    pub subnet_to_nsg: HashMap<String, String>,
    /// Normalized NSG ID -> its custom **inbound** rules, stably sorted by ascending priority.
    ///
    /// [`fetch_nsg_index`] establishes this invariant once at load time so the evaluation helpers
    /// ([`NsgIndex::nsg_allows_internet`], [`NsgIndex::internet_allowed_ports`]) can walk the
    /// rules directly without re-filtering or re-sorting on every call. NSGs that could not be
    /// loaded are absent (and evaluated conservatively as open).
    pub nsg_rules: HashMap<String, Vec<NsgRule>>,
}

impl NsgIndex {
    /// Returns the (normalized) ID of the NSG attached to `subnet_id`, if any.
    pub fn nsg_id_for_subnet(&self, subnet_id: &str) -> Option<&str> {
        self.subnet_to_nsg
            .get(&normalize_resource_id(subnet_id))
            .map(String::as_str)
    }

    /// Evaluates whether the specified NSG allows inbound traffic from arbitrary internet sources.
    ///
    /// - `ignore_appgw_mgmt_ports`: skips Azure Application Gateway's mandatory `65200-65535` management rule
    ///   and ignores ASG-only destination rules (since App Gateways cannot join an ASG).
    /// - `nic_asg_ids`: normalized ASG IDs the target NIC belongs to (if any); an NSG rule targeting
    ///   only `destinationApplicationSecurityGroups` matches only when one of those ASGs is present.
    pub fn nsg_allows_internet(
        &self,
        nsg_id: &str,
        ignore_appgw_mgmt_ports: bool,
        nic_asg_ids: Option<&HashSet<String>>,
    ) -> bool {
        let Some(rules) = self.nsg_rules.get(&normalize_resource_id(nsg_id)) else {
            // NSG could not be loaded (e.g. cross-tenant / missing read permission) — fail open conservatively.
            return true;
        };
        nsg_rules_allow_internet_inbound(rules, ignore_appgw_mgmt_ports, nic_asg_ids)
    }

    /// Collects the destination port ranges allowed from arbitrary internet sources by this NSG,
    /// formatted as `PROTO:PORT` (e.g. `TCP:443`). Returns an empty list for unknown NSGs.
    ///
    /// Mirrors the first-match-wins walk of [`nsg_rules_allow_internet_inbound`]: rules are visited
    /// by ascending priority, internet-sourced `Allow` rules contribute their ports, and a
    /// catch-all internet-sourced `Deny` stops the walk (later, lower-priority allows are shadowed).
    /// Unlike the boolean evaluation this is purely informational and ignores ASG membership.
    pub fn internet_allowed_ports(&self, nsg_id: &str) -> Vec<String> {
        let Some(rules) = self.nsg_rules.get(&normalize_resource_id(nsg_id)) else {
            return Vec::new();
        };

        let mut ports = Vec::new();
        for rule in rules {
            if !rule_matches_internet_source(rule) {
                continue;
            }
            if rule.access.eq_ignore_ascii_case("Deny") && is_catch_all_destination(rule) {
                break;
            }
            if rule.access.eq_ignore_ascii_case("Allow") {
                if let Some(p) = rule.destination_port_range.as_deref()
                    && !p.trim().is_empty()
                {
                    ports.push(format_proto_port(&rule.protocol, p));
                }
                for p in &rule.destination_port_ranges {
                    if !p.trim().is_empty() {
                        ports.push(format_proto_port(&rule.protocol, p));
                    }
                }
            }
        }
        ports
    }
}

/// Runs an ARG query selecting `projection` from `resource_type` resources whose `id` is in `ids`,
/// splitting the IDs into [`ARG_ID_FILTER_CHUNK_SIZE`] chunks that run concurrently (at most
/// [`ARG_ID_FILTER_CONCURRENCY`] at a time) and returning all rows.
///
/// Row order across chunks is unspecified; callers index the rows by resource ID. The first failed
/// chunk aborts the remaining ones and its error is returned. `label` only tags verbose logging.
pub async fn query_resources_by_ids(
    ctx: &EnumerationContext,
    label: &'static str,
    resource_type: &str,
    projection: &str,
    ids: &[String],
) -> Result<Vec<Value>> {
    let mut rows = Vec::new();
    let mut chunks = ids.chunks(ARG_ID_FILTER_CHUNK_SIZE);
    let mut tasks: JoinSet<Result<Vec<Value>>> = JoinSet::new();

    loop {
        // Keep the pipeline full, but never more than the concurrency bound.
        while tasks.len() < ARG_ID_FILTER_CONCURRENCY
            && let Some(chunk) = chunks.next()
        {
            // KQL string literals escape a single quote by doubling it.
            let mut quoted = String::with_capacity(chunk.iter().map(|id| id.len() + 4).sum());
            for (i, id) in chunk.iter().enumerate() {
                if i > 0 {
                    quoted.push_str(", ");
                }
                quoted.push('\'');
                quoted.push_str(&id.replace('\'', "''"));
                quoted.push('\'');
            }
            let kql = format!(
                "resources | where type =~ '{resource_type}' and id in~ ({quoted}) | project {projection}"
            );
            let client = Arc::clone(&ctx.client);
            let subscription_ids = Arc::clone(&ctx.subscription_ids);
            tasks.spawn(async move {
                resource_graph::query_all(&client, &subscription_ids, label, &kql).await
            });
        }

        let Some(joined) = tasks.join_next().await else {
            break;
        };
        match joined {
            Ok(Ok(chunk_rows)) => rows.extend(chunk_rows),
            // Returning drops the JoinSet, which aborts the chunks still running.
            Ok(Err(err)) => return Err(err),
            Err(join_err) => {
                return Err(std::io::Error::other(format!(
                    "ARG ID-filter query task failed: {join_err}"
                ))
                .into());
            }
        }
    }

    Ok(rows)
}

/// Fetches the tenant-wide mapping of VNet Subnet ID -> attached NSG ID via a single ARG query.
pub async fn fetch_subnet_nsg_map(ctx: &EnumerationContext) -> Result<HashMap<String, String>> {
    let rows = resource_graph::query_all(
        &ctx.client,
        &ctx.subscription_ids,
        "vnet_subnet_nsgs",
        VNET_SUBNETS_KQL,
    )
    .await?;

    let mut map = HashMap::with_capacity(rows.len());
    for val in rows {
        if let Ok(row) = serde_json::from_value::<SubnetNsgRow>(val)
            && !row.subnet_id.is_empty()
            && !row.nsg_id.is_empty()
        {
            map.insert(
                normalize_resource_id(&row.subnet_id),
                normalize_resource_id(&row.nsg_id),
            );
        }
    }
    Ok(map)
}

/// Fetches ONLY the specific NSGs attached to public VM NICs and public App Gateway subnets.
///
/// `subnet_to_nsg` is moved into the returned [`NsgIndex`]; `needed_nsg_ids` lists the NSGs whose
/// rules must be loaded (loading every NSG in a large tenant would be wasteful). Each loaded
/// NSG keeps only its inbound rules, stably sorted by priority (see [`NsgIndex::nsg_rules`]).
/// Rules that fail to deserialize are skipped.
pub async fn fetch_nsg_index(
    ctx: &EnumerationContext,
    subnet_to_nsg: HashMap<String, String>,
    needed_nsg_ids: &HashSet<String>,
) -> Result<NsgIndex> {
    let mut index = NsgIndex {
        subnet_to_nsg,
        nsg_rules: HashMap::new(),
    };

    if needed_nsg_ids.is_empty() {
        return Ok(index);
    }

    let mut ids: Vec<String> = needed_nsg_ids.iter().cloned().collect();
    ids.sort_unstable();
    let rows = query_resources_by_ids(
        ctx,
        "nsg_rules",
        "microsoft.network/networksecuritygroups",
        "id, securityRules = properties.securityRules",
        &ids,
    )
    .await?;

    index.nsg_rules.reserve(rows.len());
    for val in rows {
        let Some(id) = val.get("id").and_then(Value::as_str) else {
            continue;
        };
        let mut rules = Vec::new();
        if let Some(arr) = val.get("securityRules").and_then(Value::as_array) {
            for item in arr {
                // ARG nests rule settings under `properties`; tolerate a flattened shape too.
                let props = item.get("properties").unwrap_or(item);
                if let Ok(rule) = NsgRule::deserialize(props)
                    && rule.direction.eq_ignore_ascii_case("Inbound")
                {
                    rules.push(rule);
                }
            }
        }
        // Stable sort: rules sharing a priority keep their ARM order, exactly as a per-call sort would.
        rules.sort_by_key(|r| r.priority);
        index.nsg_rules.insert(normalize_resource_id(id), rules);
    }

    Ok(index)
}

/// Evaluates Azure NSG custom inbound rules and reports whether arbitrary internet sources can
/// reach the protected resource.
///
/// **Precondition:** `rules` contains only `Inbound` rules ordered by ascending priority, which is
/// how [`NsgIndex`] stores them.
///
/// Azure evaluates rules lowest priority number first and stops at the first rule that matches
/// the traffic. Azure's built-in `DenyAllInBound` (priority 65500) denies all Internet traffic
/// unless an explicit custom `Allow` rule permits arbitrary internet (`*`, `Internet`,
/// `0.0.0.0/0`, `::/0`), so falling off the end of the custom rules means "blocked".
///
/// The walk is deliberately simplified (it asks "could *some* internet client reach it?"):
/// - an internet-sourced `Allow` rule -> reachable, regardless of its ports/protocol;
/// - an internet-sourced `Deny` rule only ends the walk when it is a catch-all (all ports and all
///   destination addresses); narrower denies are ignored so a later allow still counts;
/// - service tags other than `Internet` (e.g. `AzureFrontDoor.Backend`, `GatewayManager`) never
///   count as arbitrary internet sources.
///
/// When `nic_asg_ids` is provided, an ASG-only destination rule matches only if the NIC belongs
/// to at least one of the rule's `destinationApplicationSecurityGroups`; when it is `None` such
/// rules are assumed to match (conservative). With `ignore_appgw_mgmt_ports` (Application
/// Gateway subnets) rules for the mandatory `65200-65535` management range, and ASG-only rules,
/// are skipped.
pub fn nsg_rules_allow_internet_inbound(
    rules: &[NsgRule],
    ignore_appgw_mgmt_ports: bool,
    nic_asg_ids: Option<&HashSet<String>>,
) -> bool {
    for rule in rules {
        if ignore_appgw_mgmt_ports && is_only_appgw_management_port(rule) {
            continue;
        }
        // If a rule's destination is exclusively Application Security Group(s), it cannot match
        // an Application Gateway and matches a NIC only if that NIC is a member of one of those ASGs.
        if is_asg_only_destination(rule) {
            if ignore_appgw_mgmt_ports {
                continue;
            }
            if let Some(member_asgs) = nic_asg_ids
                && !rule_destination_matches_asg(rule, member_asgs)
            {
                continue;
            }
        }
        if !rule_matches_internet_source(rule) {
            continue;
        }
        if rule.access.eq_ignore_ascii_case("Allow") {
            return true;
        }
        if rule.access.eq_ignore_ascii_case("Deny") && is_catch_all_destination(rule) {
            return false;
        }
    }

    false
}

/// `true` when any of the rule's destination ASGs is in `member_asgs` (normalized ASG IDs).
fn rule_destination_matches_asg(rule: &NsgRule, member_asgs: &HashSet<String>) -> bool {
    rule.destination_application_security_groups
        .iter()
        .filter_map(|v| v.get("id").and_then(Value::as_str))
        .any(|id| member_asgs.contains(&normalize_resource_id(id)))
}

/// `true` when the rule targets Application Security Groups only (no destination address prefix).
fn is_asg_only_destination(rule: &NsgRule) -> bool {
    let has_prefix = rule
        .destination_address_prefix
        .as_deref()
        .is_some_and(|p| !p.trim().is_empty())
        || rule
            .destination_address_prefixes
            .iter()
            .any(|p| !p.trim().is_empty());
    !has_prefix && !rule.destination_application_security_groups.is_empty()
}

/// `true` when any source prefix of the rule represents "any internet client".
fn rule_matches_internet_source(rule: &NsgRule) -> bool {
    if let Some(prefix) = rule.source_address_prefix.as_deref()
        && is_any_internet_source(prefix)
    {
        return true;
    }
    rule.source_address_prefixes
        .iter()
        .any(|p| is_any_internet_source(p))
}

/// `true` for `*`, the `Internet` service tag, `0.0.0.0/0` and `::/0`.
fn is_any_internet_source(prefix: &str) -> bool {
    let p = prefix.trim();
    p == "*" || p.eq_ignore_ascii_case("Internet") || p == "0.0.0.0/0" || p == "::/0"
}

/// `true` when the rule's destination ports are exclusively Application Gateway v2's mandatory
/// infrastructure range `65200-65535` (and it names at least one port).
fn is_only_appgw_management_port(rule: &NsgRule) -> bool {
    let ports = rule
        .destination_port_range
        .iter()
        .chain(&rule.destination_port_ranges)
        .map(|p| p.trim())
        .filter(|p| !p.is_empty());
    let mut any = false;
    for p in ports {
        if p != "65200-65535" {
            return false;
        }
        any = true;
    }
    any
}

/// `true` when the rule covers *every* destination: all ports (`*` / `0-65535`) and all addresses
/// (`*` / `0.0.0.0/0`). Only such a rule can shadow every later (lower-priority) `Allow`.
fn is_catch_all_destination(rule: &NsgRule) -> bool {
    let all_ports = rule
        .destination_port_range
        .as_deref()
        .is_some_and(|p| p.trim() == "*" || p.trim() == "0-65535")
        || rule
            .destination_port_ranges
            .iter()
            .any(|p| p.trim() == "*" || p.trim() == "0-65535");
    let all_addrs = rule
        .destination_address_prefix
        .as_deref()
        .is_some_and(|a| a.trim() == "*" || a.trim() == "0.0.0.0/0")
        || rule
            .destination_address_prefixes
            .iter()
            .any(|a| a.trim() == "*" || a.trim() == "0.0.0.0/0");
    all_ports && all_addrs
}

// ---------------------------------------------------------------------------
// App Service / Function App (`config/web`) access restriction evaluation
// ---------------------------------------------------------------------------

/// Response envelope of `GET {site}/config/web`; only the access-restriction fields are read.
#[derive(Debug, Deserialize)]
struct WebConfigResponse {
    #[serde(default)]
    properties: WebConfigProperties,
}

/// Access-restriction related members of the App Service `config/web` properties.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebConfigProperties {
    /// `Disabled` means the app is reachable only through Private Endpoints.
    #[serde(default)]
    public_network_access: Option<String>,
    /// `Allow` / `Deny`: what happens to traffic that matches no restriction rule.
    #[serde(default)]
    ip_security_restrictions_default_action: Option<String>,
    /// Main-site access restriction rules (`None` when the member is absent).
    #[serde(default)]
    ip_security_restrictions: Option<Vec<IpSecurityRestriction>>,
}

/// One App Service main-site access restriction rule.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IpSecurityRestriction {
    /// CIDR / IP, `Any`, or (for service-tag rules) the tag name.
    #[serde(default)]
    ip_address: Option<String>,
    /// Source subnet for VNet (service endpoint) rules.
    #[serde(default)]
    vnet_subnet_resource_id: Option<String>,
    /// `Allow` or `Deny`; absent is treated as `Allow`.
    #[serde(default)]
    action: Option<String>,
    /// Rule qualifier; any non-empty value other than `Default` (e.g. `ServiceTag`) is treated as
    /// a service-tag rule, which narrows the rule so it is not an "any" rule.
    #[serde(default)]
    tag: Option<String>,
    /// Evaluation order (lowest first); a missing priority sorts last.
    #[serde(default = "default_priority")]
    priority: i64,
    /// HTTP header filters (e.g. `x-azure-fdid`); a rule with headers is not an "any" rule.
    #[serde(default)]
    headers: Option<HashMap<String, Vec<String>>>,
}

/// Priority assigned to restriction rules that omit one so that they sort after explicit ones.
fn default_priority() -> i64 {
    i64::MAX
}

/// Decides whether an App Service / Function App main site is reachable from the open internet.
///
/// Evaluation order:
/// 1. `publicNetworkAccess == Disabled` -> `Blocked`.
/// 2. Rules are walked by ascending priority. The first "any" rule (any address, with no VNet,
///    header or service-tag qualifier) decides the outcome: `Deny` -> `Blocked`, otherwise `Allowed`.
/// 3. Otherwise an explicit `ipSecurityRestrictionsDefaultAction` decides (`Deny` -> `Blocked`).
/// 4. With no default action, at least one specific `Allow` rule (VNet, service tag or IP range)
///    implies Azure's implicit deny of everything else -> `Blocked`; no rules -> `Allowed`.
fn evaluate_web_config(props: &WebConfigProperties) -> FirewallDecision {
    if props
        .public_network_access
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("Disabled"))
    {
        return FirewallDecision::Blocked;
    }

    let mut rules: Vec<&IpSecurityRestriction> = props
        .ip_security_restrictions
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .collect();
    rules.sort_by_key(|r| r.priority);

    let mut has_specific_allow_rule = false;

    for rule in rules {
        let has_vnet = rule
            .vnet_subnet_resource_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_headers = rule.headers.as_ref().is_some_and(|h| !h.is_empty());
        let is_service_tag = rule
            .tag
            .as_deref()
            .is_some_and(|t| !t.is_empty() && !t.eq_ignore_ascii_case("Default"));
        let ip = rule.ip_address.as_deref().unwrap_or("").trim();
        let is_any_ip =
            ip.eq_ignore_ascii_case("Any") || ip == "0.0.0.0/0" || ip == "::/0" || ip == "*";

        let action = rule.action.as_deref().unwrap_or("Allow");

        if is_any_ip && !has_vnet && !has_headers && !is_service_tag {
            return if action.eq_ignore_ascii_case("Deny") {
                FirewallDecision::Blocked
            } else {
                FirewallDecision::Allowed
            };
        }

        if action.eq_ignore_ascii_case("Allow") && (has_vnet || is_service_tag || !ip.is_empty()) {
            has_specific_allow_rule = true;
        }
    }

    if let Some(def) = props.ip_security_restrictions_default_action.as_deref() {
        return if def.eq_ignore_ascii_case("Deny") {
            FirewallDecision::Blocked
        } else {
            FirewallDecision::Allowed
        };
    }

    if has_specific_allow_rule {
        FirewallDecision::Blocked
    } else {
        FirewallDecision::Allowed
    }
}

// ---------------------------------------------------------------------------
// Database & Redis firewall rules + Service Bus / Event Hub network rule sets
// ---------------------------------------------------------------------------

/// One item of a `.../firewallRules` list response (SQL, Synapse, PostgreSQL, MySQL, Redis).
#[derive(Debug, Deserialize)]
struct FirewallRuleItem {
    #[serde(default)]
    properties: FirewallRuleProperties,
}

/// IP range of a database / Redis firewall rule. Resource providers disagree on the member
/// names, so both `startIpAddress`/`endIpAddress` and `startIP`/`endIP` are accepted.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FirewallRuleProperties {
    #[serde(default)]
    start_ip_address: String,
    #[serde(default)]
    end_ip_address: String,
    #[serde(default, rename = "startIP")]
    start_ip: String,
    #[serde(default, rename = "endIP")]
    end_ip: String,
}

impl FirewallRuleProperties {
    /// `true` when the rule spans the whole IPv4 space (`0.0.0.0` - `255.255.255.255`).
    ///
    /// Note that the "Allow Azure services" rule is `0.0.0.0` - `0.0.0.0`, which is deliberately
    /// *not* treated as open to the internet.
    fn is_allow_all_internet(&self) -> bool {
        let start = if !self.start_ip_address.is_empty() {
            self.start_ip_address.trim()
        } else {
            self.start_ip.trim()
        };
        let end = if !self.end_ip_address.is_empty() {
            self.end_ip_address.trim()
        } else {
            self.end_ip.trim()
        };
        start == "0.0.0.0" && end == "255.255.255.255"
    }
}

/// Response of `GET {namespace}/networkRuleSets/default` (Event Hubs, Service Bus, Relay).
#[derive(Debug, Deserialize)]
struct MessagingNetRuleSetResponse {
    #[serde(default)]
    properties: MessagingNetRuleSetProperties,
}

/// Network rule set members relevant to internet exposure.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessagingNetRuleSetProperties {
    /// `Disabled` / `SecuredByPerimeter` / `Enabled`.
    #[serde(default)]
    public_network_access: Option<String>,
    /// `Allow` / `Deny`: behavior for traffic matching no IP or VNet rule.
    #[serde(default)]
    default_action: Option<String>,
    /// IP filter rules (CIDR masks).
    #[serde(default)]
    ip_rules: Vec<MessagingIpRule>,
}

/// One IP filter rule of a messaging namespace network rule set.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessagingIpRule {
    /// CIDR mask or single IP.
    #[serde(default)]
    ip_mask: String,
    /// `Allow` (default when absent) or `Deny`.
    #[serde(default)]
    action: Option<String>,
}

/// Decides whether a Service Bus / Event Hubs / Relay namespace is reachable from the internet.
///
/// Public access disabled (or secured by a network security perimeter) -> `Blocked`. A `Deny`
/// default action blocks everything except an explicit allow of `0.0.0.0/0` / `::/0`; any other
/// configuration (including no default action) leaves the namespace `Allowed`.
fn evaluate_messaging_net_rules(props: &MessagingNetRuleSetProperties) -> FirewallDecision {
    if props.public_network_access.as_deref().is_some_and(|v| {
        v.eq_ignore_ascii_case("Disabled") || v.eq_ignore_ascii_case("SecuredByPerimeter")
    }) {
        return FirewallDecision::Blocked;
    }
    if props
        .default_action
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("Deny"))
    {
        let allows_all = props.ip_rules.iter().any(|r| {
            let mask = r.ip_mask.trim();
            let is_allow = r
                .action
                .as_deref()
                .is_none_or(|a| a.eq_ignore_ascii_case("Allow"));
            is_allow && (mask == "0.0.0.0/0" || mask == "::/0")
        });
        return if allows_all {
            FirewallDecision::Allowed
        } else {
            FirewallDecision::Blocked
        };
    }
    FirewallDecision::Allowed
}

/// Resource descriptor for concurrent ARM-level PaaS firewall checks.
#[derive(Debug, Clone)]
pub struct ArmFirewallTarget {
    /// ARM ID of the resource whose child firewall resource is read.
    pub resource_id: String,
    /// ARM resource type (case-insensitive) selecting which child resource and API version to use.
    pub resource_type: String,
}

/// Checks ARM firewall / access restriction configurations concurrently for all PaaS resources
/// whose firewall rules are child ARM resources not indexed in Azure Resource Graph.
///
/// Returns a map keyed by the *normalized* resource ID. Resources whose type has no known
/// firewall child resource are reported as `Allowed`; read failures are `Unverified`.
/// Duplicate targets (same normalized ID) are queried only once. Tasks are spawned lazily so at
/// most [`MAX_PENDING_ARM_FIREWALL_TASKS`] exist at a time; the [`ArmClient`] itself bounds how
/// many of them hit the network concurrently.
pub async fn check_arm_firewalls(
    client: Arc<ArmClient>,
    targets: Vec<ArmFirewallTarget>,
) -> HashMap<String, FirewallDecision> {
    let mut decisions = HashMap::with_capacity(targets.len());
    if targets.is_empty() {
        return decisions;
    }

    let started = Instant::now();
    let mut tasks = JoinSet::new();
    let mut pending = targets.into_iter();
    let mut queued_ids: HashSet<String> = HashSet::with_capacity(pending.len());
    let mut blocked = 0usize;
    let mut unverified = 0usize;

    loop {
        // Top the pool up to the bound, skipping targets already scheduled.
        while tasks.len() < MAX_PENDING_ARM_FIREWALL_TASKS
            && let Some(target) = pending.next()
        {
            let norm_id = normalize_resource_id(&target.resource_id);
            if !queued_ids.insert(norm_id.clone()) {
                continue;
            }
            let client = Arc::clone(&client);
            tasks.spawn(async move {
                let decision = check_one_arm_firewall(&client, &target).await;
                (norm_id, decision)
            });
        }

        let Some(joined) = tasks.join_next().await else {
            break;
        };
        // A panicked worker simply yields no decision entry for that resource.
        if let Ok((id, decision)) = joined {
            match decision {
                FirewallDecision::Blocked => blocked += 1,
                FirewallDecision::Unverified => unverified += 1,
                FirewallDecision::Allowed => {}
            }
            decisions.insert(id, decision);
        }
    }

    if client.is_verbose() {
        eprintln!(
            "[firewall] Checked {} PaaS ARM firewall config(s) in {:.2}s ({blocked} blocked/restricted, {unverified} unverified)",
            queued_ids.len(),
            started.elapsed().as_secs_f64()
        );
    }

    decisions
}

/// Reads and evaluates the firewall configuration of one resource, choosing the child resource
/// and API version from its type:
///
/// - App Service sites/slots: `config/web` access restrictions ([`evaluate_web_config`]).
/// - SQL / Synapse / PostgreSQL / MySQL: `firewallRules`; open only if an allow-all rule exists.
/// - Redis: `firewallRules`; open when there are no rules (Redis allows everyone then) or an
///   allow-all rule exists.
/// - Event Hubs / Service Bus / Relay: `networkRuleSets/default` ([`evaluate_messaging_net_rules`]).
/// - Anything else: `Allowed` (no ARM-level firewall known).
async fn check_one_arm_firewall(
    client: &ArmClient,
    target: &ArmFirewallTarget,
) -> FirewallDecision {
    let rtype = target.resource_type.to_ascii_lowercase();
    match rtype.as_str() {
        "microsoft.web/sites" | "microsoft.web/sites/slots" => {
            let path = format!(
                "{}/config/web?api-version={WEB_CONFIG_API_VERSION}",
                target.resource_id
            );
            match client.get_json::<WebConfigResponse>(&path).await {
                Ok(resp) => evaluate_web_config(&resp.properties),
                Err(_) => FirewallDecision::Unverified,
            }
        }
        "microsoft.sql/servers"
        | "microsoft.synapse/workspaces"
        | "microsoft.dbforpostgresql/flexibleservers"
        | "microsoft.dbforpostgresql/servers"
        | "microsoft.dbformysql/flexibleservers"
        | "microsoft.dbformysql/servers" => {
            let api_ver = match rtype.as_str() {
                "microsoft.sql/servers" => SQL_FIREWALL_API_VERSION,
                "microsoft.synapse/workspaces" => SYNAPSE_FIREWALL_API_VERSION,
                "microsoft.dbforpostgresql/flexibleservers" => PG_FLEX_FIREWALL_API_VERSION,
                "microsoft.dbforpostgresql/servers" => PG_SINGLE_FIREWALL_API_VERSION,
                "microsoft.dbformysql/flexibleservers" => MYSQL_FLEX_FIREWALL_API_VERSION,
                _ => MYSQL_SINGLE_FIREWALL_API_VERSION,
            };
            let path = format!("{}/firewallRules?api-version={api_ver}", target.resource_id);
            match client.get_all_pages::<FirewallRuleItem>(&path).await {
                Ok(rules) => {
                    // A server with no rules at all denies public clients, so only an explicit
                    // 0.0.0.0-255.255.255.255 range counts as open to the internet.
                    if rules.iter().any(|r| r.properties.is_allow_all_internet()) {
                        FirewallDecision::Allowed
                    } else {
                        FirewallDecision::Blocked
                    }
                }
                Err(_) => FirewallDecision::Unverified,
            }
        }
        "microsoft.cache/redis" => {
            let path = format!(
                "{}/firewallRules?api-version={REDIS_FIREWALL_API_VERSION}",
                target.resource_id
            );
            match client.get_all_pages::<FirewallRuleItem>(&path).await {
                Ok(rules) => {
                    // Redis with no firewall rules allows all public connections; once any rule
                    // is configured, only listed ranges are permitted.
                    if rules.is_empty()
                        || rules.iter().any(|r| r.properties.is_allow_all_internet())
                    {
                        FirewallDecision::Allowed
                    } else {
                        FirewallDecision::Blocked
                    }
                }
                Err(_) => FirewallDecision::Unverified,
            }
        }
        "microsoft.eventhub/namespaces"
        | "microsoft.servicebus/namespaces"
        | "microsoft.relay/namespaces" => {
            let api_ver = match rtype.as_str() {
                "microsoft.eventhub/namespaces" => EVENTHUB_NETRULES_API_VERSION,
                "microsoft.servicebus/namespaces" => SERVICEBUS_NETRULES_API_VERSION,
                _ => RELAY_NETRULES_API_VERSION,
            };
            let path = format!(
                "{}/networkRuleSets/default?api-version={api_ver}",
                target.resource_id
            );
            match client
                .get_json_optional::<MessagingNetRuleSetResponse>(&path)
                .await
            {
                Ok(Some(resp)) => evaluate_messaging_net_rules(&resp.properties),
                // 400/404 on Basic/Standard namespaces that do not support network rule sets -> open.
                Ok(None) => FirewallDecision::Allowed,
                Err(_) => FirewallDecision::Unverified,
            }
        }
        _ => FirewallDecision::Allowed,
    }
}

// ---------------------------------------------------------------------------
// Inline ARG firewall predicates (zero extra ARM calls)
// ---------------------------------------------------------------------------

/// Evaluates Cosmos DB inline VNet and IP firewall filters.
///
/// Reachable unless a VNet filter is enabled, or `ipRules` is non-empty without a `0.0.0.0/0` entry.
pub fn cosmos_allows_internet(props: &Value) -> bool {
    if props
        .get("isVirtualNetworkFilterEnabled")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return false;
    }
    if let Some(ip_rules) = props.get("ipRules").and_then(Value::as_array)
        && !ip_rules.is_empty()
    {
        return ip_rules.iter().any(|r| {
            r.get("ipAddressOrRange")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|v| v == "0.0.0.0/0")
        });
    }
    true
}

/// Evaluates Azure AI Search inline `networkRuleSet.ipRules`.
///
/// Reachable unless `ipRules` is non-empty without a `0.0.0.0/0` entry.
pub fn search_allows_internet(props: &Value) -> bool {
    if let Some(ip_rules) = props
        .pointer("/networkRuleSet/ipRules")
        .and_then(Value::as_array)
        && !ip_rules.is_empty()
    {
        return ip_rules.iter().any(|r| {
            r.get("value")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|v| v == "0.0.0.0/0")
        });
    }
    true
}

/// Evaluates AKS API server exposure (private cluster flag and `authorizedIPRanges`).
///
/// Private clusters are never reachable; a non-empty `authorizedIPRanges` list restricts access
/// unless it contains `0.0.0.0/0` or `::/0`.
pub fn aks_allows_internet(props: &Value) -> bool {
    if props
        .pointer("/apiServerAccessProfile/enablePrivateCluster")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return false;
    }
    if let Some(ranges) = props
        .pointer("/apiServerAccessProfile/authorizedIPRanges")
        .and_then(Value::as_array)
        && !ranges.is_empty()
    {
        return ranges
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .any(|v| v == "0.0.0.0/0" || v == "::/0");
    }
    true
}

/// Evaluates Container App ingress exposure (external flag, internal managed environment, IP rules).
///
/// `internal_env_ids` holds normalized IDs of internal managed environments. With IP restrictions,
/// the app is blocked when a `Deny` covers all addresses, or when there are `Allow` rules but none
/// covers all addresses.
pub fn container_app_allows_internet(props: &Value, internal_env_ids: &HashSet<String>) -> bool {
    let external = props
        .pointer("/configuration/ingress/external")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !external {
        return false;
    }

    for key in ["managedEnvironmentId", "environmentId"] {
        if let Some(env_id) = props.get(key).and_then(Value::as_str)
            && internal_env_ids.contains(&normalize_resource_id(env_id))
        {
            return false;
        }
    }

    if let Some(rules) = props
        .pointer("/configuration/ingress/ipSecurityRestrictions")
        .and_then(Value::as_array)
        && !rules.is_empty()
    {
        let mut has_allow = false;
        let mut allows_all = false;
        let mut denies_all = false;
        for r in rules {
            let action = r.get("action").and_then(Value::as_str).unwrap_or("Allow");
            let range = r
                .get("ipAddressRange")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let is_all = range == "0.0.0.0/0" || range == "::/0";
            if action.eq_ignore_ascii_case("Allow") {
                has_allow = true;
                if is_all {
                    allows_all = true;
                }
            } else if action.eq_ignore_ascii_case("Deny") && is_all {
                denies_all = true;
            }
        }
        if denies_all || (has_allow && !allows_all) {
            return false;
        }
    }

    true
}

/// Evaluates Event Grid Topic/Domain/Namespace inline `inboundIpRules`.
///
/// Reachable unless the rule list is non-empty and lacks an `Allow` of `0.0.0.0/0` / `::/0`.
pub fn event_grid_allows_internet(props: &Value) -> bool {
    if let Some(rules) = props.get("inboundIpRules").and_then(Value::as_array)
        && !rules.is_empty()
    {
        return rules.iter().any(|r| {
            let action = r.get("action").and_then(Value::as_str).unwrap_or("Allow");
            let mask = r.get("ipMask").and_then(Value::as_str).unwrap_or("").trim();
            action.eq_ignore_ascii_case("Allow") && (mask == "0.0.0.0/0" || mask == "::/0")
        });
    }
    true
}

/// Evaluates Azure Data Explorer (Kusto) inline `allowedIpRangeList`.
///
/// Reachable unless the list is non-empty and lacks `0.0.0.0/0` / `::/0`.
pub fn kusto_allows_internet(props: &Value) -> bool {
    if let Some(ranges) = props.get("allowedIpRangeList").and_then(Value::as_array)
        && !ranges.is_empty()
    {
        return ranges
            .iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .any(|v| v == "0.0.0.0/0" || v == "::/0");
    }
    true
}

/// Evaluates IoT Hub inline `networkRuleSets` and legacy `ipFilterRules`.
///
/// A `Deny` default action in `networkRuleSets` makes the hub reachable only through an explicit
/// `0.0.0.0/0` / `::/0` allow. Otherwise the legacy filter applies: when it has `Accept` rules
/// but none accepts all addresses, the hub is restricted.
pub fn iothub_allows_internet(props: &Value) -> bool {
    if props
        .pointer("/networkRuleSets/defaultAction")
        .and_then(Value::as_str)
        .is_some_and(|v| v.eq_ignore_ascii_case("Deny"))
    {
        let allows_all = props
            .pointer("/networkRuleSets/ipRules")
            .and_then(Value::as_array)
            .is_some_and(|rules| {
                rules.iter().any(|r| {
                    let mask = r.get("ipMask").and_then(Value::as_str).unwrap_or("").trim();
                    mask == "0.0.0.0/0" || mask == "::/0"
                })
            });
        return allows_all;
    }

    if let Some(rules) = props.get("ipFilterRules").and_then(Value::as_array)
        && !rules.is_empty()
    {
        let has_accept = rules.iter().any(|r| {
            r.get("action")
                .and_then(Value::as_str)
                .is_some_and(|a| a.eq_ignore_ascii_case("Accept"))
        });
        let accepts_all = rules.iter().any(|r| {
            let act = r.get("action").and_then(Value::as_str).unwrap_or("");
            let mask = r.get("ipMask").and_then(Value::as_str).unwrap_or("").trim();
            act.eq_ignore_ascii_case("Accept") && (mask == "0.0.0.0/0" || mask == "::/0")
        });
        if has_accept && !accepts_all {
            return false;
        }
    }

    true
}

/// Evaluates Azure Batch `networkProfile.accountAccess.defaultAction`.
///
/// Only an explicit `Deny` default action blocks internet access.
pub fn batch_allows_internet(props: &Value) -> bool {
    !props
        .pointer("/networkProfile/accountAccess/defaultAction")
        .and_then(Value::as_str)
        .is_some_and(|v| v.eq_ignore_ascii_case("Deny"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn nsg_blocks_when_only_specific_source_or_appgw_mgmt_allowed() {
        let appgw_fd_only = vec![
            NsgRule {
                priority: 100,
                direction: "Inbound".to_owned(),
                access: "Allow".to_owned(),
                protocol: "Tcp".to_owned(),
                source_address_prefix: Some("GatewayManager".to_owned()),
                source_address_prefixes: vec![],
                destination_address_prefix: Some("*".to_owned()),
                destination_address_prefixes: vec![],
                destination_application_security_groups: vec![],
                destination_port_range: Some("65200-65535".to_owned()),
                destination_port_ranges: vec![],
            },
            NsgRule {
                priority: 110,
                direction: "Inbound".to_owned(),
                access: "Allow".to_owned(),
                protocol: "Tcp".to_owned(),
                source_address_prefix: Some("AzureFrontDoor.Backend".to_owned()),
                source_address_prefixes: vec![],
                destination_address_prefix: Some("*".to_owned()),
                destination_address_prefixes: vec![],
                destination_application_security_groups: vec![],
                destination_port_range: Some("443".to_owned()),
                destination_port_ranges: vec![],
            },
            // ASG-only destination cannot match an Application Gateway.
            NsgRule {
                priority: 115,
                direction: "Inbound".to_owned(),
                access: "Allow".to_owned(),
                protocol: "Tcp".to_owned(),
                source_address_prefix: Some("*".to_owned()),
                source_address_prefixes: vec![],
                destination_address_prefix: None,
                destination_address_prefixes: vec![],
                destination_application_security_groups: vec![json!({ "id": "/asg/fe" })],
                destination_port_range: Some("443".to_owned()),
                destination_port_ranges: vec![],
            },
        ];
        assert!(!nsg_rules_allow_internet_inbound(
            &appgw_fd_only,
            true,
            None
        ));
        // For a NIC not in `/asg/fe`, the ASG-only rule must also not match.
        let empty_asgs = HashSet::new();
        assert!(!nsg_rules_allow_internet_inbound(
            &appgw_fd_only,
            false,
            Some(&empty_asgs)
        ));
        let mut matching_asgs = HashSet::new();
        matching_asgs.insert("/asg/fe".to_owned());
        assert!(nsg_rules_allow_internet_inbound(
            &appgw_fd_only,
            false,
            Some(&matching_asgs)
        ));

        let mut open_appgw = appgw_fd_only;
        open_appgw.push(NsgRule {
            priority: 120,
            direction: "Inbound".to_owned(),
            access: "Allow".to_owned(),
            protocol: "Tcp".to_owned(),
            source_address_prefix: Some("Internet".to_owned()),
            source_address_prefixes: vec![],
            destination_address_prefix: Some("*".to_owned()),
            destination_address_prefixes: vec![],
            destination_application_security_groups: vec![],
            destination_port_range: Some("443".to_owned()),
            destination_port_ranges: vec![],
        });
        assert!(nsg_rules_allow_internet_inbound(&open_appgw, true, None));
    }

    #[test]
    fn web_config_blocks_front_door_service_tag_and_ip_allowlists() {
        let fd_only: WebConfigProperties = serde_json::from_value(json!({
            "ipSecurityRestrictions": [
                { "ipAddress": "AzureFrontDoor.Backend", "action": "Allow", "tag": "ServiceTag", "priority": 100 },
                { "ipAddress": "Any", "action": "Deny", "priority": 2147483647 }
            ]
        }))
        .unwrap();
        assert_eq!(evaluate_web_config(&fd_only), FirewallDecision::Blocked);

        let open_default: WebConfigProperties = serde_json::from_value(json!({
            "ipSecurityRestrictions": [
                { "ipAddress": "Any", "action": "Allow", "priority": 2147483647 }
            ]
        }))
        .unwrap();
        assert_eq!(
            evaluate_web_config(&open_default),
            FirewallDecision::Allowed
        );

        let header_restricted: WebConfigProperties = serde_json::from_value(json!({
            "ipSecurityRestrictionsDefaultAction": "Deny",
            "ipSecurityRestrictions": [
                {
                    "ipAddress": "0.0.0.0/0",
                    "action": "Allow",
                    "priority": 100,
                    "headers": { "x-azure-fdid": ["1234"] }
                }
            ]
        }))
        .unwrap();
        assert_eq!(
            evaluate_web_config(&header_restricted),
            FirewallDecision::Blocked
        );
    }

    #[test]
    fn inline_paas_predicates_filter_restricted_cosmos_search_aks_and_aca() {
        assert!(!cosmos_allows_internet(
            &json!({ "isVirtualNetworkFilterEnabled": true })
        ));
        assert!(!cosmos_allows_internet(
            &json!({ "ipRules": [{ "ipAddressOrRange": "192.0.2.4" }] })
        ));
        assert!(cosmos_allows_internet(
            &json!({ "isVirtualNetworkFilterEnabled": false, "ipRules": [] })
        ));

        assert!(!search_allows_internet(
            &json!({ "networkRuleSet": { "ipRules": [{ "value": "10.0.0.1" }] } })
        ));
        assert!(search_allows_internet(
            &json!({ "networkRuleSet": { "ipRules": [] } })
        ));

        assert!(!aks_allows_internet(
            &json!({ "apiServerAccessProfile": { "authorizedIPRanges": ["198.51.100.0/24"] } })
        ));
        assert!(aks_allows_internet(
            &json!({ "apiServerAccessProfile": { "enablePrivateCluster": false } })
        ));

        let mut internal_envs = HashSet::new();
        internal_envs.insert("/env/internal".to_owned());
        assert!(!container_app_allows_internet(
            &json!({ "managedEnvironmentId": "/ENV/INTERNAL", "configuration": { "ingress": { "external": true } } }),
            &internal_envs
        ));

        assert!(!event_grid_allows_internet(
            &json!({ "inboundIpRules": [{ "ipMask": "192.0.2.4", "action": "Allow" }] })
        ));
        assert!(event_grid_allows_internet(&json!({ "inboundIpRules": [] })));

        assert!(!kusto_allows_internet(
            &json!({ "allowedIpRangeList": ["203.0.113.0/24"] })
        ));
        assert!(kusto_allows_internet(&json!({ "allowedIpRangeList": [] })));

        assert!(!iothub_allows_internet(
            &json!({ "networkRuleSets": { "defaultAction": "Deny", "ipRules": [{ "ipMask": "198.51.100.1" }] } })
        ));
        assert!(!iothub_allows_internet(
            &json!({ "ipFilterRules": [{ "action": "Accept", "ipMask": "198.51.100.0/24" }] })
        ));
        assert!(iothub_allows_internet(&json!({ "ipFilterRules": [] })));

        assert!(!batch_allows_internet(
            &json!({ "networkProfile": { "accountAccess": { "defaultAction": "Deny" } } })
        ));
        assert!(batch_allows_internet(
            &json!({ "networkProfile": { "accountAccess": { "defaultAction": "Allow" } } })
        ));
    }
}
