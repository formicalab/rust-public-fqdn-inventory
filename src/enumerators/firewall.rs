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
const VNET_SUBNETS_KQL: &str = r#"
resources
| where type =~ 'microsoft.network/virtualnetworks'
| mv-expand subnet = properties.subnets
| where isnotempty(subnet.properties.networkSecurityGroup.id)
| project
    subnetId = tostring(subnet.id),
    nsgId = tostring(subnet.properties.networkSecurityGroup.id)
"#;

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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SubnetNsgRow {
    subnet_id: String,
    nsg_id: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NsgRule {
    #[serde(default)]
    pub priority: u32,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub source_address_prefix: Option<String>,
    #[serde(default)]
    pub source_address_prefixes: Vec<String>,
    #[serde(default)]
    pub destination_address_prefix: Option<String>,
    #[serde(default)]
    pub destination_address_prefixes: Vec<String>,
    #[serde(default)]
    pub destination_application_security_groups: Vec<Value>,
    #[serde(default)]
    pub destination_port_range: Option<String>,
    #[serde(default)]
    pub destination_port_ranges: Vec<String>,
}

/// Index mapping subnet IDs -> NSG IDs and NSG IDs -> custom inbound security rules.
#[derive(Debug, Default)]
pub struct NsgIndex {
    pub subnet_to_nsg: HashMap<String, String>,
    pub nsg_rules: HashMap<String, Vec<NsgRule>>,
}

impl NsgIndex {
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

    /// Collects the destination port ranges allowed from arbitrary internet sources by this NSG.
    pub fn internet_allowed_ports(&self, nsg_id: &str) -> Vec<String> {
        let Some(rules) = self.nsg_rules.get(&normalize_resource_id(nsg_id)) else {
            return Vec::new();
        };
        let mut inbound: Vec<&NsgRule> = rules
            .iter()
            .filter(|r| r.direction.eq_ignore_ascii_case("Inbound"))
            .collect();
        inbound.sort_by_key(|r| r.priority);

        let mut ports = Vec::new();
        for rule in inbound {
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

    let ids: Vec<String> = needed_nsg_ids.iter().cloned().collect();
    let mut all_rows = Vec::new();

    for chunk in ids.chunks(150) {
        let quoted = chunk
            .iter()
            .map(|id| format!("'{}'", id.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(", ");
        let kql = format!(
            "resources | where type =~ 'microsoft.network/networksecuritygroups' and id in~ ({quoted}) | project id, securityRules = properties.securityRules"
        );
        let rows =
            resource_graph::query_all(&ctx.client, &ctx.subscription_ids, "nsg_rules", &kql)
                .await?;
        all_rows.extend(rows);
    }

    for val in all_rows {
        let Some(id) = val.get("id").and_then(Value::as_str) else {
            continue;
        };
        let mut rules = Vec::new();
        if let Some(arr) = val.get("securityRules").and_then(Value::as_array) {
            for item in arr {
                let props = item.get("properties").unwrap_or(item);
                if let Ok(rule) = serde_json::from_value::<NsgRule>(props.clone()) {
                    rules.push(rule);
                }
            }
        }
        index.nsg_rules.insert(normalize_resource_id(id), rules);
    }

    Ok(index)
}

/// Evaluates Azure NSG custom inbound rules (sorted by priority ascending).
///
/// Azure's built-in `DenyAllInBound` (priority 65500) denies all Internet traffic unless an
/// explicit custom `Allow` rule permits arbitrary internet (`*`, `Internet`, `0.0.0.0/0`, `::/0`).
/// When `nic_asg_ids` is provided, an ASG-only destination rule matches only if the NIC belongs
/// to at least one of the rule's `destinationApplicationSecurityGroups`.
pub fn nsg_rules_allow_internet_inbound(
    rules: &[NsgRule],
    ignore_appgw_mgmt_ports: bool,
    nic_asg_ids: Option<&HashSet<String>>,
) -> bool {
    let mut inbound: Vec<&NsgRule> = rules
        .iter()
        .filter(|r| r.direction.eq_ignore_ascii_case("Inbound"))
        .collect();
    inbound.sort_by_key(|r| r.priority);

    for rule in inbound {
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

fn rule_destination_matches_asg(rule: &NsgRule, member_asgs: &HashSet<String>) -> bool {
    rule.destination_application_security_groups
        .iter()
        .filter_map(|v| v.get("id").and_then(Value::as_str))
        .any(|id| member_asgs.contains(&normalize_resource_id(id)))
}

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

fn is_any_internet_source(prefix: &str) -> bool {
    let p = prefix.trim();
    p == "*" || p.eq_ignore_ascii_case("Internet") || p == "0.0.0.0/0" || p == "::/0"
}

fn is_only_appgw_management_port(rule: &NsgRule) -> bool {
    let mut ports = Vec::new();
    if let Some(p) = rule.destination_port_range.as_deref()
        && !p.trim().is_empty()
    {
        ports.push(p.trim());
    }
    for p in &rule.destination_port_ranges {
        if !p.trim().is_empty() {
            ports.push(p.trim());
        }
    }
    !ports.is_empty() && ports.iter().all(|&p| p == "65200-65535")
}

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

#[derive(Debug, Deserialize)]
struct WebConfigResponse {
    #[serde(default)]
    properties: WebConfigProperties,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WebConfigProperties {
    #[serde(default)]
    public_network_access: Option<String>,
    #[serde(default)]
    ip_security_restrictions_default_action: Option<String>,
    #[serde(default)]
    ip_security_restrictions: Option<Vec<IpSecurityRestriction>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IpSecurityRestriction {
    #[serde(default)]
    ip_address: Option<String>,
    #[serde(default)]
    vnet_subnet_resource_id: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    tag: Option<String>,
    #[serde(default = "default_priority")]
    priority: i64,
    #[serde(default)]
    headers: Option<HashMap<String, Vec<String>>>,
}

fn default_priority() -> i64 {
    i64::MAX
}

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
        let is_any_ip = ip.eq_ignore_ascii_case("Any")
            || ip == "0.0.0.0/0"
            || ip == "::/0"
            || ip == "*";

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

#[derive(Debug, Deserialize)]
struct FirewallRuleItem {
    #[serde(default)]
    properties: FirewallRuleProperties,
}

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

#[derive(Debug, Deserialize)]
struct MessagingNetRuleSetResponse {
    #[serde(default)]
    properties: MessagingNetRuleSetProperties,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessagingNetRuleSetProperties {
    #[serde(default)]
    public_network_access: Option<String>,
    #[serde(default)]
    default_action: Option<String>,
    #[serde(default)]
    ip_rules: Vec<MessagingIpRule>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MessagingIpRule {
    #[serde(default)]
    ip_mask: String,
    #[serde(default)]
    action: Option<String>,
}

fn evaluate_messaging_net_rules(props: &MessagingNetRuleSetProperties) -> FirewallDecision {
    if props
        .public_network_access
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("Disabled") || v.eq_ignore_ascii_case("SecuredByPerimeter"))
    {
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
    pub resource_id: String,
    pub resource_type: String,
}

/// Checks ARM firewall / access restriction configurations concurrently for all PaaS resources
/// whose firewall rules are child ARM resources not indexed in Azure Resource Graph.
pub async fn check_arm_firewalls(
    client: Arc<ArmClient>,
    targets: Vec<ArmFirewallTarget>,
) -> HashMap<String, FirewallDecision> {
    let mut decisions = HashMap::with_capacity(targets.len());
    if targets.is_empty() {
        return decisions;
    }

    let started = Instant::now();
    let total = targets.len();
    let mut tasks = JoinSet::new();

    for target in targets {
        let client = Arc::clone(&client);
        tasks.spawn(async move {
            let norm_id = normalize_resource_id(&target.resource_id);
            let decision = check_one_arm_firewall(&client, &target).await;
            (norm_id, decision)
        });
    }

    let mut blocked = 0usize;
    let mut unverified = 0usize;
    while let Some(joined) = tasks.join_next().await {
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
            "[firewall] Checked {total} PaaS ARM firewall config(s) in {:.2}s ({blocked} blocked/restricted, {unverified} unverified)",
            started.elapsed().as_secs_f64()
        );
    }

    decisions
}

async fn check_one_arm_firewall(client: &ArmClient, target: &ArmFirewallTarget) -> FirewallDecision {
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
        assert!(!nsg_rules_allow_internet_inbound(&appgw_fd_only, true, None));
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
        assert_eq!(evaluate_web_config(&open_default), FirewallDecision::Allowed);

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
        assert_eq!(evaluate_web_config(&header_restricted), FirewallDecision::Blocked);
    }

    #[test]
    fn inline_paas_predicates_filter_restricted_cosmos_search_aks_and_aca() {
        assert!(!cosmos_allows_internet(&json!({ "isVirtualNetworkFilterEnabled": true })));
        assert!(!cosmos_allows_internet(&json!({ "ipRules": [{ "ipAddressOrRange": "192.0.2.4" }] })));
        assert!(cosmos_allows_internet(&json!({ "isVirtualNetworkFilterEnabled": false, "ipRules": [] })));

        assert!(!search_allows_internet(&json!({ "networkRuleSet": { "ipRules": [{ "value": "10.0.0.1" }] } })));
        assert!(search_allows_internet(&json!({ "networkRuleSet": { "ipRules": [] } })));

        assert!(!aks_allows_internet(&json!({ "apiServerAccessProfile": { "authorizedIPRanges": ["198.51.100.0/24"] } })));
        assert!(aks_allows_internet(&json!({ "apiServerAccessProfile": { "enablePrivateCluster": false } })));

        let mut internal_envs = HashSet::new();
        internal_envs.insert("/env/internal".to_owned());
        assert!(!container_app_allows_internet(
            &json!({ "managedEnvironmentId": "/ENV/INTERNAL", "configuration": { "ingress": { "external": true } } }),
            &internal_envs
        ));

        assert!(!event_grid_allows_internet(&json!({ "inboundIpRules": [{ "ipMask": "192.0.2.4", "action": "Allow" }] })));
        assert!(event_grid_allows_internet(&json!({ "inboundIpRules": [] })));

        assert!(!kusto_allows_internet(&json!({ "allowedIpRangeList": ["203.0.113.0/24"] })));
        assert!(kusto_allows_internet(&json!({ "allowedIpRangeList": [] })));

        assert!(!iothub_allows_internet(&json!({ "networkRuleSets": { "defaultAction": "Deny", "ipRules": [{ "ipMask": "198.51.100.1" }] } })));
        assert!(!iothub_allows_internet(&json!({ "ipFilterRules": [{ "action": "Accept", "ipMask": "198.51.100.0/24" }] })));
        assert!(iothub_allows_internet(&json!({ "ipFilterRules": [] })));

        assert!(!batch_allows_internet(&json!({ "networkProfile": { "accountAccess": { "defaultAction": "Deny" } } })));
        assert!(batch_allows_internet(&json!({ "networkProfile": { "accountAccess": { "defaultAction": "Allow" } } })));
    }
}
