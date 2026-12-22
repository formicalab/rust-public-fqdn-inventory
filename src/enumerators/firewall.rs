//! Firewall, Private Endpoint, IP-restriction, and Network Security Group (NSG) evaluation.
//!
//! Azure exposes network restrictions in two places:
//! 1. **Inline in Azure Resource Graph (ARG)**: `publicNetworkAccess`, `networkAcls`, Cosmos `ipRules`,
//!    AKS `authorizedIPRanges`, Container Apps `ipSecurityRestrictions`, Kusto `allowedIpRangeList`,
//!    IoT Hub `ipFilterRules`, Event Grid `inboundIpRules`, and VNet Subnet / NIC NSGs.
//! 2. **ARM child subresources** (not indexed by ARG): App Service / Slot `config/web`, SQL/Synapse/
//!    PostgreSQL/MySQL/Redis/MongoDB vCore `firewallRules`, and Service Bus/Event Hubs/Relay
//!    `networkRuleSets/default`.
//!
//! This module evaluates both layers concurrently so any resource whose network policy restricts
//! access to Private Endpoints, VNets, Service Tags (e.g. `AzureFrontDoor.Backend`), or narrow IP
//! allow-lists is excluded from the public internet exposure inventory.
//!
//! # Layout
//!
//! - **NSG evaluation** ([`NsgIndex`], [`NsgRule`], [`nsg_rules_allow_internet_inbound`]): decides
//!   whether a Network Security Group lets *arbitrary internet sources* reach a resource. NSG
//!   rules are loaded once (inbound only, pre-sorted by priority) so each evaluation is a single
//!   linear walk.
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
use crate::enumerators::{EnumerationContext, array_at, flag, properties_of, str_at};
use crate::error::Result;
use crate::model::{format_proto_port, normalize_resource_id};
use crate::pool::run_bounded;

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

impl FirewallDecision {
    /// `Allowed` when `open`, otherwise `Blocked`; for policies that could be read.
    fn allowed_if(open: bool) -> Self {
        if open { Self::Allowed } else { Self::Blocked }
    }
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
        for rule in rules.iter().filter(|r| rule_matches_internet_source(r)) {
            if rule.access.eq_ignore_ascii_case("Allow") {
                ports.extend(destination_ports(rule).map(|p| format_proto_port(&rule.protocol, p)));
            } else if rule.access.eq_ignore_ascii_case("Deny") && is_catch_all_destination(rule) {
                break;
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
            let quoted = resource_graph::quoted_list(chunk);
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

/// Fetches only the NSGs that some public endpoint depends on (NIC, subnet, App Gateway, APIM).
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

    let mut nsg_rules = HashMap::with_capacity(rows.len());
    for val in rows {
        let Some(id) = str_at(&val, "/id") else {
            continue;
        };
        let mut rules: Vec<NsgRule> = array_at(&val, "/securityRules")
            .iter()
            .filter_map(|item| NsgRule::deserialize(properties_of(item)).ok())
            .filter(|rule| rule.direction.eq_ignore_ascii_case("Inbound"))
            .collect();
        // Stable sort: rules sharing a priority keep their ARM order.
        rules.sort_by_key(|r| r.priority);
        nsg_rules.insert(normalize_resource_id(id), rules);
    }

    Ok(NsgIndex {
        subnet_to_nsg,
        nsg_rules,
    })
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

/// The non-blank, trimmed destination ports / ranges of a rule (singular and plural members).
fn destination_ports(rule: &NsgRule) -> impl Iterator<Item = &str> {
    rule.destination_port_range
        .iter()
        .chain(&rule.destination_port_ranges)
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
}

/// The non-blank, trimmed destination address prefixes of a rule (singular and plural members).
fn destination_prefixes(rule: &NsgRule) -> impl Iterator<Item = &str> {
    rule.destination_address_prefix
        .iter()
        .chain(&rule.destination_address_prefixes)
        .map(|p| p.trim())
        .filter(|p| !p.is_empty())
}

/// `true` when the rule targets Application Security Groups only (no destination address prefix).
fn is_asg_only_destination(rule: &NsgRule) -> bool {
    !rule.destination_application_security_groups.is_empty()
        && destination_prefixes(rule).next().is_none()
}

/// `true` when any source prefix of the rule represents "any internet client".
fn rule_matches_internet_source(rule: &NsgRule) -> bool {
    rule.source_address_prefix
        .iter()
        .chain(&rule.source_address_prefixes)
        .any(|p| is_any_internet_source(p))
}

/// `true` for `*`, the `Internet` service tag, `0.0.0.0/0` and `::/0`.
fn is_any_internet_source(prefix: &str) -> bool {
    let p = prefix.trim();
    p == "*" || p.eq_ignore_ascii_case("Internet") || is_all_addresses(p)
}

/// `true` for the IPv4 and IPv6 CIDRs that cover every address.
fn is_all_addresses(range: &str) -> bool {
    range == "0.0.0.0/0" || range == "::/0"
}

/// `true` when the rule's destination ports are exclusively Application Gateway v2's mandatory
/// infrastructure range `65200-65535` (and it names at least one port).
fn is_only_appgw_management_port(rule: &NsgRule) -> bool {
    let mut ports = destination_ports(rule).peekable();
    ports.peek().is_some() && ports.all(|p| p == "65200-65535")
}

/// `true` when the rule covers *every* destination: all ports (`*` / `0-65535`) and all addresses
/// (`*` / `0.0.0.0/0`). Only such a rule can shadow every later (lower-priority) `Allow`.
fn is_catch_all_destination(rule: &NsgRule) -> bool {
    destination_ports(rule).any(|p| p == "*" || p == "0-65535")
        && destination_prefixes(rule).any(|a| a == "*" || a == "0.0.0.0/0")
}

// ---------------------------------------------------------------------------
// App Service / Function App (`config/web`) access restriction evaluation
// ---------------------------------------------------------------------------

/// Response envelope of `GET {site}/config/web`; only the access-restriction fields are read.
#[derive(Debug, Deserialize)]
struct WebConfigResponse {
    /// The site configuration bag.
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
            return FirewallDecision::allowed_if(!action.eq_ignore_ascii_case("Deny"));
        }

        if action.eq_ignore_ascii_case("Allow") && (has_vnet || is_service_tag || !ip.is_empty()) {
            has_specific_allow_rule = true;
        }
    }

    let denies_unmatched = props
        .ip_security_restrictions_default_action
        .as_deref()
        .map_or(has_specific_allow_rule, |d| d.eq_ignore_ascii_case("Deny"));
    FirewallDecision::allowed_if(!denies_unmatched)
}

// ---------------------------------------------------------------------------
// Database & Redis firewall rules + Service Bus / Event Hub network rule sets
// ---------------------------------------------------------------------------

/// One item of a `.../firewallRules` list response (SQL, Synapse, PostgreSQL, MySQL, Redis,
/// MongoDB vCore).
#[derive(Debug, Deserialize)]
struct FirewallRuleItem {
    /// The rule's IP range.
    #[serde(default)]
    properties: FirewallRuleProperties,
}

/// IP range of a database / Redis firewall rule. Resource providers disagree on the member
/// names: databases send `startIpAddress`/`endIpAddress`, Redis sends `startIP`/`endIP`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FirewallRuleProperties {
    /// First address of the range.
    #[serde(default, alias = "startIP")]
    start_ip_address: String,
    /// Last address of the range (inclusive).
    #[serde(default, alias = "endIP")]
    end_ip_address: String,
}

impl FirewallRuleProperties {
    /// `true` when the rule spans the whole IPv4 space (`0.0.0.0` - `255.255.255.255`).
    ///
    /// Note that the "Allow Azure services" rule is `0.0.0.0` - `0.0.0.0`, which is deliberately
    /// *not* treated as open to the internet.
    fn is_allow_all_internet(&self) -> bool {
        self.start_ip_address.trim() == "0.0.0.0" && self.end_ip_address.trim() == "255.255.255.255"
    }
}

/// Response of `GET {namespace}/networkRuleSets/default` (Event Hubs, Service Bus, Relay).
#[derive(Debug, Deserialize)]
struct MessagingNetRuleSetResponse {
    /// The rule set itself.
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
    let default_deny = props
        .default_action
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("Deny"));
    let allows_all = || {
        props.ip_rules.iter().any(|r| {
            r.action
                .as_deref()
                .is_none_or(|a| a.eq_ignore_ascii_case("Allow"))
                && is_all_addresses(r.ip_mask.trim())
        })
    };
    FirewallDecision::allowed_if(!default_deny || allows_all())
}

/// The child resource that holds a PaaS resource's firewall, with the ARM API version to read it.
#[derive(Debug, Clone, Copy)]
enum ArmFirewallKind {
    /// App Service site / slot `config/web` access restrictions.
    WebConfig,
    /// `firewallRules` collection of database and Redis servers.
    FirewallRules {
        /// ARM API version.
        api_version: &'static str,
        /// `true` when a server without any rule accepts every client (Redis); databases deny.
        open_without_rules: bool,
    },
    /// `networkRuleSets/default` of messaging namespaces.
    NetworkRuleSet {
        /// ARM API version.
        api_version: &'static str,
    },
}

/// Resource descriptor for concurrent ARM-level PaaS firewall checks.
#[derive(Debug)]
pub struct ArmFirewallTarget {
    /// ARM ID of the resource whose child firewall resource is read.
    resource_id: String,
    /// Which child resource to read.
    kind: ArmFirewallKind,
}

impl ArmFirewallTarget {
    /// Describes the check for `resource_id`, or `None` when resources of `resource_type`
    /// (any casing) keep no firewall in a child resource.
    pub fn new(resource_id: &str, resource_type: &str) -> Option<Self> {
        use ArmFirewallKind::{FirewallRules, NetworkRuleSet, WebConfig};
        let database = |api_version| FirewallRules {
            api_version,
            open_without_rules: false,
        };
        let kind = match resource_type.to_ascii_lowercase().as_str() {
            "microsoft.web/sites" | "microsoft.web/sites/slots" => WebConfig,
            "microsoft.sql/servers" => database("2021-11-01"),
            "microsoft.synapse/workspaces" => database("2021-06-01"),
            "microsoft.dbforpostgresql/flexibleservers" => database("2022-12-01"),
            "microsoft.dbforpostgresql/servers" => database("2017-12-01"),
            "microsoft.dbformysql/flexibleservers" => database("2023-06-30"),
            "microsoft.dbformysql/servers" => database("2017-12-01"),
            // MongoDB vCore clusters admit public clients only through firewall rules.
            "microsoft.documentdb/mongoclusters" => database("2024-07-01"),
            "microsoft.cache/redis" => FirewallRules {
                api_version: "2023-08-01",
                open_without_rules: true,
            },
            "microsoft.eventhub/namespaces" => NetworkRuleSet {
                api_version: "2024-01-01",
            },
            "microsoft.servicebus/namespaces" => NetworkRuleSet {
                api_version: "2022-10-01-preview",
            },
            "microsoft.relay/namespaces" => NetworkRuleSet {
                api_version: "2021-11-01",
            },
            _ => return None,
        };
        Some(Self {
            resource_id: resource_id.to_owned(),
            kind,
        })
    }
}

/// Checks ARM firewall / access restriction configurations concurrently for all PaaS resources
/// whose firewall rules are child ARM resources not indexed in Azure Resource Graph.
///
/// Returns a map keyed by the *normalized* resource ID; read failures are `Unverified`.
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
    let mut queued_ids = HashSet::with_capacity(targets.len());
    let unique = targets.into_iter().filter_map(|target| {
        let id = normalize_resource_id(&target.resource_id);
        queued_ids.insert(id.clone()).then_some((id, target))
    });
    // A panicked worker simply yields no decision entry for that resource.
    run_bounded(
        unique,
        MAX_PENDING_ARM_FIREWALL_TASKS,
        |(id, target)| {
            let client = Arc::clone(&client);
            async move { (id, check_one_arm_firewall(&client, &target).await) }
        },
        |(id, decision)| {
            decisions.insert(id, decision);
        },
    )
    .await;

    if client.is_verbose() {
        let count = |wanted| decisions.values().filter(|d| **d == wanted).count();
        eprintln!(
            "[firewall] Checked {} PaaS ARM firewall config(s) in {:.2}s ({} blocked/restricted, {} unverified)",
            queued_ids.len(),
            started.elapsed().as_secs_f64(),
            count(FirewallDecision::Blocked),
            count(FirewallDecision::Unverified)
        );
    }

    decisions
}

/// Reads and evaluates the firewall child resource of one target; any read error is `Unverified`.
async fn check_one_arm_firewall(
    client: &ArmClient,
    target: &ArmFirewallTarget,
) -> FirewallDecision {
    let id = &target.resource_id;
    match target.kind {
        ArmFirewallKind::WebConfig => {
            let path = format!("{id}/config/web?api-version=2023-12-01");
            client
                .get_json::<WebConfigResponse>(&path)
                .await
                .map_or(FirewallDecision::Unverified, |resp| {
                    evaluate_web_config(&resp.properties)
                })
        }
        ArmFirewallKind::FirewallRules {
            api_version,
            open_without_rules,
        } => {
            let path = format!("{id}/firewallRules?api-version={api_version}");
            client
                .get_all_pages::<FirewallRuleItem>(&path)
                .await
                .map_or(FirewallDecision::Unverified, |rules| {
                    FirewallDecision::allowed_if(
                        (open_without_rules && rules.is_empty())
                            || rules.iter().any(|r| r.properties.is_allow_all_internet()),
                    )
                })
        }
        ArmFirewallKind::NetworkRuleSet { api_version } => {
            let path = format!("{id}/networkRuleSets/default?api-version={api_version}");
            match client
                .get_json_optional::<MessagingNetRuleSetResponse>(&path)
                .await
            {
                Ok(Some(resp)) => evaluate_messaging_net_rules(&resp.properties),
                // 400/404 on namespaces that do not support network rule sets -> open.
                Ok(None) => FirewallDecision::Allowed,
                Err(_) => FirewallDecision::Unverified,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Inline ARG firewall predicates (zero extra ARM calls)
// ---------------------------------------------------------------------------

/// Trimmed string member `key` of a JSON rule; `""` when absent.
fn member<'a>(rule: &'a Value, key: &str) -> &'a str {
    rule.get(key).and_then(Value::as_str).unwrap_or("").trim()
}

/// Allow-list semantics shared by several services: no list (or an empty one) leaves the service
/// open; otherwise some entry must satisfy `opens_to_all`.
fn allow_list_is_open(props: &Value, pointer: &str, opens_to_all: impl Fn(&Value) -> bool) -> bool {
    let entries = array_at(props, pointer);
    entries.is_empty() || entries.iter().any(opens_to_all)
}

/// `true` when a plain CIDR string entry covers every address.
fn is_open_range(entry: &Value) -> bool {
    entry
        .as_str()
        .is_some_and(|range| is_all_addresses(range.trim()))
}

/// Evaluates Cosmos DB inline VNet and IP firewall filters.
///
/// Reachable unless a VNet filter is enabled, or `ipRules` is non-empty without a `0.0.0.0/0` entry.
pub fn cosmos_allows_internet(props: &Value) -> bool {
    !flag(props, "/isVirtualNetworkFilterEnabled")
        && allow_list_is_open(props, "/ipRules", |r| {
            member(r, "ipAddressOrRange") == "0.0.0.0/0"
        })
}

/// Evaluates Azure AI Search inline `networkRuleSet.ipRules`.
///
/// Reachable unless `ipRules` is non-empty without a `0.0.0.0/0` entry.
pub fn search_allows_internet(props: &Value) -> bool {
    allow_list_is_open(props, "/networkRuleSet/ipRules", |r| {
        member(r, "value") == "0.0.0.0/0"
    })
}

/// Evaluates AKS API server exposure (private cluster flag and `authorizedIPRanges`).
///
/// Private clusters are never reachable; a non-empty `authorizedIPRanges` list restricts access
/// unless it contains `0.0.0.0/0` or `::/0`.
pub fn aks_allows_internet(props: &Value) -> bool {
    !flag(props, "/apiServerAccessProfile/enablePrivateCluster")
        && allow_list_is_open(
            props,
            "/apiServerAccessProfile/authorizedIPRanges",
            is_open_range,
        )
}

/// Evaluates Container App ingress exposure (external flag, internal managed environment, IP rules).
///
/// `internal_env_ids` holds normalized IDs of internal managed environments. With IP restrictions,
/// the app is blocked when a `Deny` covers all addresses, or when there are `Allow` rules but none
/// covers all addresses.
pub fn container_app_allows_internet(props: &Value, internal_env_ids: &HashSet<String>) -> bool {
    let in_internal_env = ["/managedEnvironmentId", "/environmentId"]
        .iter()
        .filter_map(|pointer| str_at(props, pointer))
        .any(|env_id| internal_env_ids.contains(&normalize_resource_id(env_id)));
    if !flag(props, "/configuration/ingress/external") || in_internal_env {
        return false;
    }

    let rules = array_at(props, "/configuration/ingress/ipSecurityRestrictions");
    let is_action = |rule: &Value, wanted: &str| {
        str_at(rule, "/action")
            .unwrap_or("Allow")
            .eq_ignore_ascii_case(wanted)
    };
    let covers_all = |action: &str| {
        rules
            .iter()
            .any(|r| is_action(r, action) && is_all_addresses(member(r, "ipAddressRange")))
    };
    !covers_all("Deny") && (covers_all("Allow") || !rules.iter().any(|r| is_action(r, "Allow")))
}

/// Evaluates Event Grid Topic/Domain/Namespace inline `inboundIpRules`.
///
/// Reachable unless the rule list is non-empty and lacks an `Allow` of `0.0.0.0/0` / `::/0`.
pub fn event_grid_allows_internet(props: &Value) -> bool {
    allow_list_is_open(props, "/inboundIpRules", |r| {
        str_at(r, "/action")
            .unwrap_or("Allow")
            .eq_ignore_ascii_case("Allow")
            && is_all_addresses(member(r, "ipMask"))
    })
}

/// Evaluates Azure Data Explorer (Kusto) inline `allowedIpRangeList`.
///
/// Reachable unless the list is non-empty and lacks `0.0.0.0/0` / `::/0`.
pub fn kusto_allows_internet(props: &Value) -> bool {
    allow_list_is_open(props, "/allowedIpRangeList", is_open_range)
}

/// Evaluates IoT Hub inline `networkRuleSets` and legacy `ipFilterRules`.
///
/// A `Deny` default action in `networkRuleSets` makes the hub reachable only through an explicit
/// `0.0.0.0/0` / `::/0` allow. Otherwise the legacy filter applies: when it has `Accept` rules
/// but none accepts all addresses, the hub is restricted.
pub fn iothub_allows_internet(props: &Value) -> bool {
    let is_all = |rule: &Value| is_all_addresses(member(rule, "ipMask"));
    if str_at(props, "/networkRuleSets/defaultAction")
        .is_some_and(|v| v.eq_ignore_ascii_case("Deny"))
    {
        return array_at(props, "/networkRuleSets/ipRules")
            .iter()
            .any(is_all);
    }

    let accepts =
        |rule: &Value| str_at(rule, "/action").is_some_and(|a| a.eq_ignore_ascii_case("Accept"));
    let legacy = array_at(props, "/ipFilterRules");
    !legacy.iter().any(accepts) || legacy.iter().any(|r| accepts(r) && is_all(r))
}

/// Evaluates Azure Batch `networkProfile.accountAccess.defaultAction`.
///
/// Only an explicit `Deny` default action blocks internet access.
pub fn batch_allows_internet(props: &Value) -> bool {
    !str_at(props, "/networkProfile/accountAccess/defaultAction")
        .is_some_and(|v| v.eq_ignore_ascii_case("Deny"))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// An inbound TCP `Allow` rule from `source` to `port`, built from the ARM JSON shape.
    /// An empty `destination` targets the Application Security Group `/asg/fe` instead.
    fn allow(priority: u32, source: &str, destination: &str, port: &str) -> NsgRule {
        let asgs = if destination.is_empty() {
            json!([{ "id": "/asg/fe" }])
        } else {
            json!([])
        };
        serde_json::from_value(json!({
            "priority": priority,
            "direction": "Inbound",
            "access": "Allow",
            "protocol": "Tcp",
            "sourceAddressPrefix": source,
            "destinationAddressPrefix": destination,
            "destinationApplicationSecurityGroups": asgs,
            "destinationPortRange": port,
        }))
        .unwrap()
    }

    #[test]
    fn nsg_blocks_when_only_specific_source_or_appgw_mgmt_allowed() {
        let mut rules = vec![
            allow(100, "GatewayManager", "*", "65200-65535"),
            allow(110, "AzureFrontDoor.Backend", "*", "443"),
            // ASG-only destination cannot match an Application Gateway.
            allow(115, "*", "", "443"),
        ];
        assert!(!nsg_rules_allow_internet_inbound(&rules, true, None));
        // For a NIC not in `/asg/fe`, the ASG-only rule must also not match.
        let empty_asgs = HashSet::new();
        assert!(!nsg_rules_allow_internet_inbound(
            &rules,
            false,
            Some(&empty_asgs)
        ));
        let matching_asgs = HashSet::from(["/asg/fe".to_owned()]);
        assert!(nsg_rules_allow_internet_inbound(
            &rules,
            false,
            Some(&matching_asgs)
        ));

        rules.push(allow(120, "Internet", "*", "443"));
        assert!(nsg_rules_allow_internet_inbound(&rules, true, None));
    }

    #[test]
    fn allow_all_rule_accepts_database_and_redis_member_names() {
        for names in [["startIpAddress", "endIpAddress"], ["startIP", "endIP"]] {
            let rule: FirewallRuleItem = serde_json::from_value(json!({
                "properties": { names[0]: "0.0.0.0", names[1]: "255.255.255.255" }
            }))
            .unwrap();
            assert!(rule.properties.is_allow_all_internet());
        }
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
