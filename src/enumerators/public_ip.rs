//! Direct Public IP enumerator for IaaS & networking resources (VMs, Load Balancers, Firewalls,
//! VPN Gateways, etc.) not already claimed by Application Gateway or PaaS enumerators.
//!
//! Filters out unattached Public IPs, outbound-only NAT Gateway IPs, Load Balancer frontends
//! with zero inbound LB/NAT rules (e.g. AKS egress IPs), and NICs blocked by NIC/Subnet NSGs
//! (including Azure's secure-by-default drop behavior for Standard SKU PIPs without an NSG).
//!
//! Resolves FQDNs exhaustively (Azure DNS, Traffic Manager, `dnsSettings.fqdn`, `reverseFqdn`)
//! and falls back to the raw Public IP only when no FQDN can be found anywhere.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

use serde::Deserialize;
use serde_json::Value;

use crate::azure::resource_graph;
use crate::enumerators::EnumerationContext;
use crate::enumerators::dns::DnsIndex;
use crate::enumerators::firewall::NsgIndex;
use crate::enumerators::paas::TrafficManagerIndex;
use crate::error::Result;
use crate::model::{
    EndpointKind, ExposureCategory, ExposureRecord, format_proto_port, format_resource_kind,
    normalize_fqdn, normalize_resource_id,
};

const PUBLIC_IPS_KQL: &str = r#"
resources
| where type =~ 'microsoft.network/publicipaddresses'
| where isnotempty(properties.ipAddress)
| project
    id,
    name,
    type,
    subscriptionId,
    tenantId,
    resourceGroup,
    location,
    skuName = tostring(sku.name),
    ipAddress = tostring(properties.ipAddress),
    dnsFqdn = tostring(properties.dnsSettings.fqdn),
    reverseFqdn = tostring(properties.dnsSettings.reverseFqdn),
    ipConfigId = tostring(properties.ipConfiguration.id),
    natGatewayId = tostring(properties.natGateway.id)
"#;

const NICS_KQL: &str = r#"
resources
| where type =~ 'microsoft.network/networkinterfaces'
| where tostring(properties.ipConfigurations) has 'publicIPAddress'
| project
    id,
    vmId = tostring(properties.virtualMachine.id),
    nicNsgId = tostring(properties.networkSecurityGroup.id),
    subnetId = tostring(properties.ipConfigurations[0].properties.subnet.id),
    asgIds = properties.ipConfigurations[0].properties.applicationSecurityGroups
"#;

const LOAD_BALANCERS_KQL: &str = r#"
resources
| where type =~ 'microsoft.network/loadbalancers'
| where tostring(properties.frontendIPConfigurations) has 'publicIPAddress'
| project
    id,
    name,
    frontendIPConfigurations = properties.frontendIPConfigurations,
    backendAddressPools = properties.backendAddressPools,
    loadBalancingRules = properties.loadBalancingRules,
    inboundNatRules = properties.inboundNatRules,
    inboundNatPools = properties.inboundNatPools,
    outboundRules = properties.outboundRules
"#;

/// Identifies third-party NVA firewall appliances (VMs and VMSS) via Azure Marketplace
/// `plan.publisher` / `imageReference.publisher` so Public IPs fronting NVA firewalls
/// that drop port 443 can be excluded after TLS probing.
const NVA_FIREWALLS_KQL: &str = r#"
resources
| where type in~ ('microsoft.compute/virtualmachines', 'microsoft.compute/virtualmachinescalesets')
| extend pub = tolower(strcat(
    tostring(plan.publisher), ' ',
    tostring(properties.storageProfile.imageReference.publisher), ' ',
    tostring(properties.virtualMachineProfile.storageProfile.imageReference.publisher)
))
| where pub has 'checkpoint'
     or pub has 'paloaltonetworks'
     or pub has 'fortinet'
     or pub has 'barracudanetworks'
     or pub has 'sophos'
| project
    id,
    type,
    nicIds = properties.networkProfile.networkInterfaces
"#;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicIpInfo {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub resource_type: String,
    pub subscription_id: String,
    pub tenant_id: Option<String>,
    pub resource_group: String,
    pub location: Option<String>,
    #[serde(default)]
    pub sku_name: String,
    pub ip_address: String,
    #[serde(default)]
    pub dns_fqdn: String,
    #[serde(default)]
    pub reverse_fqdn: String,
    #[serde(default)]
    pub ip_config_id: String,
    #[serde(default)]
    pub nat_gateway_id: String,
}

impl PublicIpInfo {
    pub fn normalized_dns_fqdn(&self) -> Option<String> {
        normalize_fqdn(&self.dns_fqdn)
    }

    pub fn normalized_reverse_fqdn(&self) -> Option<String> {
        normalize_fqdn(&self.reverse_fqdn)
    }
}

#[derive(Debug, Clone)]
pub struct NicInfo {
    pub id: String,
    pub vm_id: String,
    pub nic_nsg_id: String,
    pub subnet_id: String,
    /// Normalized Application Security Group (ASG) IDs assigned to this NIC.
    pub asg_ids: HashSet<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawNicRow {
    id: String,
    #[serde(default)]
    vm_id: String,
    #[serde(default)]
    nic_nsg_id: String,
    #[serde(default)]
    subnet_id: String,
    #[serde(default)]
    asg_ids: Option<Vec<Value>>,
}

impl From<RawNicRow> for NicInfo {
    fn from(raw: RawNicRow) -> Self {
        let asg_ids = raw
            .asg_ids
            .unwrap_or_default()
            .into_iter()
            .filter_map(|v| {
                v.get("id")
                    .and_then(Value::as_str)
                    .map(normalize_resource_id)
            })
            .collect();
        Self {
            id: raw.id,
            vm_id: raw.vm_id,
            nic_nsg_id: raw.nic_nsg_id,
            subnet_id: raw.subnet_id,
            asg_ids,
        }
    }
}

#[derive(Debug, Default)]
pub struct LbFrontendUsage {
    pub has_inbound_rule: bool,
    pub has_outbound_rule: bool,
    /// `true` when at least one backend target (NIC, VMSS, or IP) exists for this frontend's inbound rules.
    pub has_backend_target: bool,
    /// `true` when this Load Balancer forwards to a third-party NVA firewall or a Microsoft-managed
    /// Batch/ML CloudService VMSS whose internal NSGs live outside tenant ARG visibility.
    pub backed_by_nva_firewall: bool,
    /// Normalized NIC resource IDs of customer-visible backend targets behind this frontend.
    pub backend_nic_ids: HashSet<String>,
    pub inbound_ports: BTreeSet<String>,
}

/// Snapshot of all allocated Public IPs, public NIC metadata, NVA firewall IDs, and Load Balancer
/// frontend usage across the tenant.
#[derive(Debug, Default)]
pub struct PublicIpData {
    pub by_id: HashMap<String, PublicIpInfo>,
    pub nics: HashMap<String, NicInfo>,
    /// Keyed by normalized Load Balancer `frontendIPConfiguration` resource ID.
    pub lb_frontends: HashMap<String, LbFrontendUsage>,
    /// Normalized ARM IDs of third-party NVA firewall VMs and VMSS.
    pub nva_compute_ids: HashSet<String>,
    /// Normalized ARM IDs of NICs belonging to third-party NVA firewall VMs.
    pub nva_nic_ids: HashSet<String>,
}

/// Fetches all allocated Public IP addresses, public NIC metadata, public Load Balancer rules,
/// and third-party NVA firewall compute IDs concurrently via Resource Graph.
pub async fn fetch_public_ip_data(ctx: &EnumerationContext) -> Result<PublicIpData> {
    let (pip_rows, nic_rows, lb_rows, nva_rows) = tokio::try_join!(
        resource_graph::query_all(
            &ctx.client,
            &ctx.subscription_ids,
            "public_ips",
            PUBLIC_IPS_KQL
        ),
        resource_graph::query_all(&ctx.client, &ctx.subscription_ids, "nic_vm_map", NICS_KQL),
        resource_graph::query_all(
            &ctx.client,
            &ctx.subscription_ids,
            "load_balancers",
            LOAD_BALANCERS_KQL
        ),
        resource_graph::query_all(
            &ctx.client,
            &ctx.subscription_ids,
            "nva_firewalls",
            NVA_FIREWALLS_KQL
        ),
    )?;

    let mut data = PublicIpData::default();
    for val in pip_rows {
        if let Ok(pip) = serde_json::from_value::<PublicIpInfo>(val)
            && !pip.ip_address.trim().is_empty()
        {
            data.by_id.insert(normalize_resource_id(&pip.id), pip);
        }
    }

    for val in nic_rows {
        if let Ok(raw) = serde_json::from_value::<RawNicRow>(val) {
            let nic = NicInfo::from(raw);
            data.nics.insert(normalize_resource_id(&nic.id), nic);
        }
    }

    for val in nva_rows {
        if let Some(id) = val.get("id").and_then(Value::as_str) {
            data.nva_compute_ids.insert(normalize_resource_id(id));
        }
        if let Some(nics) = val.get("nicIds").and_then(Value::as_array) {
            for nic in nics {
                if let Some(nic_id) = nic.get("id").and_then(Value::as_str) {
                    data.nva_nic_ids.insert(normalize_resource_id(nic_id));
                }
            }
        }
    }

    for val in lb_rows {
        index_load_balancer_frontends(
            &val,
            &data.nva_compute_ids,
            &data.nva_nic_ids,
            &mut data.lb_frontends,
        );
    }

    Ok(data)
}

/// Fetches NIC metadata (`nicNsgId`, `subnetId`, `asgIds`) for all customer-visible Load Balancer
/// backend NICs so their NIC and Subnet NSGs can be evaluated accurately.
pub async fn fetch_lb_backend_nics(
    ctx: &EnumerationContext,
    pip_data: &mut PublicIpData,
) -> Result<()> {
    let mut missing_nic_ids: Vec<String> = pip_data
        .lb_frontends
        .values()
        .flat_map(|u| u.backend_nic_ids.iter())
        .filter(|id| !pip_data.nics.contains_key(*id))
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    missing_nic_ids.sort();

    if missing_nic_ids.is_empty() {
        return Ok(());
    }

    for chunk in missing_nic_ids.chunks(150) {
        let quoted = chunk
            .iter()
            .map(|id| format!("'{}'", id.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(", ");
        let kql = format!(
            "resources | where type =~ 'microsoft.network/networkinterfaces' and id in~ ({quoted}) | project id, vmId = tostring(properties.virtualMachine.id), nicNsgId = tostring(properties.networkSecurityGroup.id), subnetId = tostring(properties.ipConfigurations[0].properties.subnet.id), asgIds = properties.ipConfigurations[0].properties.applicationSecurityGroups"
        );
        let rows = resource_graph::query_all(
            &ctx.client,
            &ctx.subscription_ids,
            "lb_backend_nics",
            &kql,
        )
        .await?;
        for val in rows {
            if let Ok(raw) = serde_json::from_value::<RawNicRow>(val) {
                let nic = NicInfo::from(raw);
                pip_data.nics.insert(normalize_resource_id(&nic.id), nic);
            }
        }
    }

    Ok(())
}

/// Collects the normalized NSG IDs attached directly to public/LB-backend NICs or to their subnets.
pub fn collect_needed_nsg_ids(
    pip_data: &PublicIpData,
    subnet_to_nsg: &HashMap<String, String>,
    out: &mut HashSet<String>,
) {
    for nic in pip_data.nics.values() {
        if !nic.nic_nsg_id.is_empty() {
            out.insert(normalize_resource_id(&nic.nic_nsg_id));
        }
        if !nic.subnet_id.is_empty()
            && let Some(nsg_id) = subnet_to_nsg.get(&normalize_resource_id(&nic.subnet_id))
        {
            out.insert(nsg_id.clone());
        }
    }
}

fn index_load_balancer_frontends(
    val: &Value,
    nva_compute_ids: &HashSet<String>,
    nva_nic_ids: &HashSet<String>,
    map: &mut HashMap<String, LbFrontendUsage>,
) {
    let lb_name = val.get("name").and_then(Value::as_str).unwrap_or("");
    let is_batch_managed_lb = lb_name
        .to_ascii_lowercase()
        .ends_with("-azurebatch-cloudserviceloadbalancer");
    let lb_backed_by_nva =
        is_batch_managed_lb || is_lb_backed_by_nva_firewall(val, nva_compute_ids, nva_nic_ids);

    // Map each backendAddressPool ID -> (member_count, customer_nic_ids).
    let mut pool_members: HashMap<String, (usize, HashSet<String>)> = HashMap::new();
    let mut any_pool_has_members = false;
    if let Some(pools) = val.get("backendAddressPools").and_then(Value::as_array) {
        for pool in pools {
            let Some(pool_id) = pool.get("id").and_then(Value::as_str) else {
                continue;
            };
            let props = pool.get("properties").unwrap_or(pool);
            let mut count = 0usize;
            let mut nics = HashSet::new();
            if let Some(ip_cfgs) = props.get("backendIPConfigurations").and_then(Value::as_array) {
                count += ip_cfgs.len();
                for cfg in ip_cfgs {
                    if let Some(cfg_id) = cfg.get("id").and_then(Value::as_str)
                        && let Some((top_id, top_type, _)) = parse_top_level_arm_resource(cfg_id)
                        && top_type.eq_ignore_ascii_case("microsoft.network/networkinterfaces")
                    {
                        nics.insert(normalize_resource_id(&top_id));
                    }
                }
            }
            if let Some(addrs) = props
                .get("loadBalancerBackendAddresses")
                .and_then(Value::as_array)
            {
                count += addrs.len();
                for addr in addrs {
                    if let Some(cfg_id) = addr
                        .pointer("/properties/networkInterfaceIPConfiguration/id")
                        .and_then(Value::as_str)
                        && let Some((top_id, top_type, _)) = parse_top_level_arm_resource(cfg_id)
                        && top_type.eq_ignore_ascii_case("microsoft.network/networkinterfaces")
                    {
                        nics.insert(normalize_resource_id(&top_id));
                    }
                }
            }
            if count > 0 {
                any_pool_has_members = true;
            }
            pool_members.insert(normalize_resource_id(pool_id), (count, nics));
        }
    }

    if let Some(frontends) = val.get("frontendIPConfigurations").and_then(Value::as_array) {
        for fe in frontends {
            let has_pip = fe
                .pointer("/properties/publicIPAddress/id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            if has_pip && let Some(fe_id) = fe.get("id").and_then(Value::as_str) {
                let entry = map.entry(normalize_resource_id(fe_id)).or_default();
                if lb_backed_by_nva {
                    entry.backed_by_nva_firewall = true;
                }
            }
        }
    }

    if let Some(rules) = val.get("loadBalancingRules").and_then(Value::as_array) {
        for rule in rules {
            let props = rule.get("properties").unwrap_or(rule);
            if let Some(fe_id) = props
                .pointer("/frontendIPConfiguration/id")
                .and_then(Value::as_str)
                && let Some(usage) = map.get_mut(&normalize_resource_id(fe_id))
            {
                usage.has_inbound_rule = true;
                let proto = props
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("All");
                let port = props
                    .get("frontendPort")
                    .and_then(Value::as_u64)
                    .map(|p| if p == 0 { "*".to_owned() } else { p.to_string() })
                    .unwrap_or_else(|| "*".to_owned());
                usage.inbound_ports.insert(format_proto_port(proto, &port));

                // Resolve referenced backend pool(s) to check for non-empty members & NICs.
                let mut referenced_pool_ids = Vec::new();
                if let Some(pid) = props
                    .pointer("/backendAddressPool/id")
                    .and_then(Value::as_str)
                {
                    referenced_pool_ids.push(normalize_resource_id(pid));
                }
                if let Some(arr) = props.get("backendAddressPools").and_then(Value::as_array) {
                    for p in arr {
                        if let Some(pid) = p.get("id").and_then(Value::as_str) {
                            referenced_pool_ids.push(normalize_resource_id(pid));
                        }
                    }
                }
                for pid in referenced_pool_ids {
                    if let Some((cnt, nics)) = pool_members.get(&pid)
                        && *cnt > 0
                    {
                        usage.has_backend_target = true;
                        usage.backend_nic_ids.extend(nics.iter().cloned());
                    }
                }
            }
        }
    }

    if let Some(rules) = val.get("inboundNatRules").and_then(Value::as_array) {
        for rule in rules {
            let props = rule.get("properties").unwrap_or(rule);
            if let Some(fe_id) = props
                .pointer("/frontendIPConfiguration/id")
                .and_then(Value::as_str)
                && let Some(usage) = map.get_mut(&normalize_resource_id(fe_id))
            {
                usage.has_inbound_rule = true;
                let proto = props
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("TCP");
                let port = props
                    .get("frontendPort")
                    .and_then(Value::as_u64)
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "*".to_owned());
                usage.inbound_ports.insert(format_proto_port(proto, &port));

                if let Some(backend_cfg_id) = props
                    .pointer("/backendIPConfiguration/id")
                    .and_then(Value::as_str)
                    && !backend_cfg_id.is_empty()
                {
                    usage.has_backend_target = true;
                    if let Some((top_id, top_type, _)) =
                        parse_top_level_arm_resource(backend_cfg_id)
                        && top_type.eq_ignore_ascii_case("microsoft.network/networkinterfaces")
                    {
                        usage.backend_nic_ids.insert(normalize_resource_id(&top_id));
                    }
                }
            }
        }
    }

    if let Some(pools) = val.get("inboundNatPools").and_then(Value::as_array) {
        for pool in pools {
            let props = pool.get("properties").unwrap_or(pool);
            if let Some(fe_id) = props
                .pointer("/frontendIPConfiguration/id")
                .and_then(Value::as_str)
                && let Some(usage) = map.get_mut(&normalize_resource_id(fe_id))
            {
                usage.has_inbound_rule = true;
                if any_pool_has_members || is_batch_managed_lb {
                    usage.has_backend_target = true;
                }
                let proto = props
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("TCP");
                let start = props.get("frontendPortRangeStart").and_then(Value::as_u64);
                let end = props.get("frontendPortRangeEnd").and_then(Value::as_u64);
                let range = match (start, end) {
                    (Some(s), Some(e)) => format!("{s}-{e}"),
                    _ => "*".to_owned(),
                };
                usage.inbound_ports.insert(format_proto_port(proto, &range));
            }
        }
    }

    if let Some(rules) = val.get("outboundRules").and_then(Value::as_array) {
        for rule in rules {
            let props = rule.get("properties").unwrap_or(rule);
            if let Some(fe_refs) = props
                .get("frontendIPConfigurations")
                .and_then(Value::as_array)
            {
                for fe in fe_refs {
                    if let Some(fe_id) = fe.get("id").and_then(Value::as_str)
                        && let Some(usage) = map.get_mut(&normalize_resource_id(fe_id))
                    {
                        usage.has_outbound_rule = true;
                    }
                }
            }
        }
    }
}

/// Checks whether any backend address pool of a Load Balancer points to a third-party NVA firewall
/// VM NIC or VM Scale Set.
fn is_lb_backed_by_nva_firewall(
    lb_val: &Value,
    nva_compute_ids: &HashSet<String>,
    nva_nic_ids: &HashSet<String>,
) -> bool {
    let Some(pools) = lb_val.get("backendAddressPools").and_then(Value::as_array) else {
        return false;
    };
    for pool in pools {
        let props = pool.get("properties").unwrap_or(pool);
        if let Some(ip_cfgs) = props.get("backendIPConfigurations").and_then(Value::as_array) {
            for cfg in ip_cfgs {
                if let Some(cfg_id) = cfg.get("id").and_then(Value::as_str)
                    && ip_config_belongs_to_nva(cfg_id, nva_compute_ids, nva_nic_ids)
                {
                    return true;
                }
            }
        }
        if let Some(addrs) = props
            .get("loadBalancerBackendAddresses")
            .and_then(Value::as_array)
        {
            for addr in addrs {
                if let Some(cfg_id) = addr
                    .pointer("/properties/networkInterfaceIPConfiguration/id")
                    .and_then(Value::as_str)
                    && ip_config_belongs_to_nva(cfg_id, nva_compute_ids, nva_nic_ids)
                {
                    return true;
                }
            }
        }
    }
    false
}

fn ip_config_belongs_to_nva(
    ip_config_id: &str,
    nva_compute_ids: &HashSet<String>,
    nva_nic_ids: &HashSet<String>,
) -> bool {
    let Some((top_id, top_type, _)) = parse_top_level_arm_resource(ip_config_id) else {
        return false;
    };
    let norm_top = normalize_resource_id(&top_id);
    if top_type.eq_ignore_ascii_case("microsoft.network/networkinterfaces") {
        nva_nic_ids.contains(&norm_top)
    } else if top_type.eq_ignore_ascii_case("microsoft.compute/virtualmachinescalesets") {
        nva_compute_ids.contains(&norm_top)
    } else {
        false
    }
}

/// Collects all Public IP addresses (lowercased) attached to third-party NVA firewalls
/// (either directly on a firewall VM NIC or via a firewall-backed Load Balancer frontend).
///
/// Used post-probe to also identify custom domains (e.g. App Service / Function App custom
/// hostnames) whose public DNS `A` record routes through a blocking firewall IP.
pub fn collect_nva_firewall_public_ips(pip_data: &PublicIpData) -> HashSet<String> {
    let mut ips = HashSet::new();
    for pip in pip_data.by_id.values() {
        let ip_norm = pip.ip_address.trim().to_ascii_lowercase();
        if ip_norm.is_empty() || pip.ip_config_id.is_empty() {
            continue;
        }
        if let Some(usage) = pip_data
            .lb_frontends
            .get(&normalize_resource_id(&pip.ip_config_id))
            && usage.backed_by_nva_firewall
        {
            ips.insert(ip_norm);
            continue;
        }
        let att = resolve_attachment(&pip.ip_config_id, &pip_data.nics);
        let nic_is_nva = att
            .nic_id
            .as_deref()
            .is_some_and(|id| pip_data.nva_nic_ids.contains(&normalize_resource_id(id)));
        let target_is_nva = att.target.as_ref().is_some_and(|t| {
            pip_data
                .nva_compute_ids
                .contains(&normalize_resource_id(&t.resource_id))
        });
        if nic_is_nva || target_is_nva {
            ips.insert(ip_norm);
        }
    }
    ips
}

/// Emits exposure records for all remaining attached Public IPs (not already handled by
/// Application Gateway or PaaS enumerators).
///
/// Skips unattached IPs, NAT Gateway (egress-only) IPs, and Load Balancer frontend IPs that
/// have zero inbound LB/NAT rules (e.g. AKS outbound-only egress IPs).
///
/// Exhaustively attempts to resolve FQDNs (Azure DNS `A`/`AAAA`/Alias/`CNAME`, Traffic Manager,
/// Public IP `dnsSettings.fqdn`, `dnsSettings.reverseFqdn`) and falls back to the raw Public IP
/// only when zero FQDNs can be found.
pub fn enumerate_direct_public_ips(
    ctx: &EnumerationContext,
    pip_data: &PublicIpData,
    dns: &DnsIndex,
    tm_index: &TrafficManagerIndex,
    nsg_index: &NsgIndex,
    claimed_pip_ids: &HashSet<String>,
    claimed_ip_addrs: &HashSet<String>,
) -> Vec<ExposureRecord> {
    let started = Instant::now();
    let mut records = Vec::new();
    let mut skipped_claimed = 0usize;
    let mut skipped_unattached = 0usize;
    let mut skipped_nat_only = 0usize;
    let mut skipped_lb_no_inbound = 0usize;
    let mut skipped_nsg_blocked = 0usize;
    let mut resolved_fqdn_pips = 0usize;
    let mut fallback_ip_pips = 0usize;

    for (norm_pip_id, pip) in &pip_data.by_id {
        let ip_norm = pip.ip_address.trim().to_ascii_lowercase();
        if claimed_pip_ids.contains(norm_pip_id) || claimed_ip_addrs.contains(&ip_norm) {
            skipped_claimed += 1;
            continue;
        }

        // NAT Gateway public IPs are strictly outbound-only (no inbound internet exposure).
        if pip.ip_config_id.is_empty() && !pip.nat_gateway_id.is_empty() {
            skipped_nat_only += 1;
            continue;
        }

        // Unattached public IPs do not expose any running resource.
        if pip.ip_config_id.is_empty() {
            skipped_unattached += 1;
            continue;
        }

        // If attached to a Load Balancer frontend with zero inbound rules (e.g. outbound-only egress IP),
        // zero backend members (empty backend pool), or where every backend NIC is blocked by NSG, skip it.
        let mut lb_ports_detail: Option<String> = None;
        let mut backed_by_nva_firewall = false;
        if let Some(usage) = pip_data
            .lb_frontends
            .get(&normalize_resource_id(&pip.ip_config_id))
        {
            if !usage.has_inbound_rule || !usage.has_backend_target {
                skipped_lb_no_inbound += 1;
                continue;
            }
            if is_lb_frontend_blocked_by_backend_nsgs(
                usage,
                &pip.sku_name,
                &pip_data.nics,
                nsg_index,
            ) {
                skipped_nsg_blocked += 1;
                continue;
            }
            backed_by_nva_firewall = usage.backed_by_nva_firewall;
            if !usage.inbound_ports.is_empty() {
                let ports = usage
                    .inbound_ports
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ");
                lb_ports_detail = Some(format!("ports={ports}"));
            }
        }

        let attachment = resolve_attachment(&pip.ip_config_id, &pip_data.nics);

        // If attached to a NIC, check both NIC-level and Subnet-level NSGs (and Standard PIP secure-by-default),
        // and flag whether the NIC/VM belongs to a third-party NVA firewall appliance.
        let mut nsg_ports_str: Option<String> = None;
        if let Some(nic_id) = attachment.nic_id.as_deref() {
            if is_nic_blocked_by_nsg(nic_id, &pip.sku_name, &pip_data.nics, nsg_index) {
                skipped_nsg_blocked += 1;
                continue;
            }
            nsg_ports_str = collect_nic_internet_ports(nic_id, &pip_data.nics, nsg_index);
            if pip_data.nva_nic_ids.contains(&normalize_resource_id(nic_id)) {
                backed_by_nva_firewall = true;
            }
        }
        if let Some(ref target) = attachment.target
            && pip_data
                .nva_compute_ids
                .contains(&normalize_resource_id(&target.resource_id))
        {
            backed_by_nva_firewall = true;
        }

        let fqdns = resolve_fqdns_for_pip(pip, attachment.parent_resource_id.as_deref(), dns, tm_index);

        let sub_name = ctx.subscription_name(&pip.subscription_id);
        let lb_ports_value = lb_ports_detail
            .as_deref()
            .and_then(|s| s.strip_prefix("ports="))
            .map(str::to_owned);
        let (target_type, target_name, target_id, details) = match attachment.target {
            Some(target) => {
                let mut detail = format!("pip={}", pip.name);
                if backed_by_nva_firewall {
                    detail.push_str(", behind_nva_firewall");
                }
                (
                    target.resource_type,
                    target.resource_name,
                    target.resource_id,
                    Some(detail),
                )
            }
            None => (
                pip.resource_type.clone(),
                pip.name.clone(),
                pip.id.clone(),
                None,
            ),
        };
        let port = lb_ports_value
            .or(nsg_ports_str)
            .or_else(|| default_port_for_network_resource(&target_type));
        let resource_kind = format_resource_kind(&target_type, None);

        if !fqdns.is_empty() {
            resolved_fqdn_pips += 1;
            for (fqdn, source) in fqdns {
                records.push(ExposureRecord {
                    endpoint: fqdn.clone(),
                    endpoint_kind: EndpointKind::Fqdn,
                    fqdn: Some(fqdn),
                    fqdn_source: Some(source.to_owned()),
                    public_ip: Some(pip.ip_address.clone()),
                    port: port.clone(),
                    category: ExposureCategory::DirectPublicIp,
                    tenant_id: pip.tenant_id.clone(),
                    subscription_id: pip.subscription_id.clone(),
                    subscription_name: sub_name.clone(),
                    resource_group: pip.resource_group.clone(),
                    resource_type: target_type.clone(),
                    resource_kind: resource_kind.clone(),
                    resource_name: target_name.clone(),
                    resource_id: target_id.clone(),
                    location: pip.location.clone(),
                    details: details.clone(),
                    tls: None,
                    backed_by_nva_firewall,
                });
            }
        } else {
            fallback_ip_pips += 1;
            records.push(ExposureRecord {
                endpoint: pip.ip_address.clone(),
                endpoint_kind: EndpointKind::PublicIpFallback,
                fqdn: None,
                fqdn_source: None,
                public_ip: Some(pip.ip_address.clone()),
                port,
                category: ExposureCategory::DirectPublicIp,
                tenant_id: pip.tenant_id.clone(),
                subscription_id: pip.subscription_id.clone(),
                subscription_name: sub_name,
                resource_group: pip.resource_group.clone(),
                resource_type: target_type,
                resource_kind,
                resource_name: target_name,
                resource_id: target_id,
                location: pip.location.clone(),
                details,
                tls: None,
                backed_by_nva_firewall,
            });
        }
    }

    if ctx.client.is_verbose() {
        eprintln!(
            "[public_ip] {} record(s) ({resolved_fqdn_pips} PIP(s) resolved to FQDN, {fallback_ip_pips} IP fallback; skipped: {skipped_claimed} claimed, {skipped_nsg_blocked} NSG-blocked, {skipped_lb_no_inbound} LB outbound/no-inbound, {skipped_nat_only} NAT-only, {skipped_unattached} unattached) in {:.2}s",
            records.len(),
            started.elapsed().as_secs_f64()
        );
    }

    records
}

fn is_lb_frontend_blocked_by_backend_nsgs(
    usage: &LbFrontendUsage,
    pip_sku: &str,
    nics: &HashMap<String, NicInfo>,
    nsg_index: &NsgIndex,
) -> bool {
    // Only evaluate when we have at least one resolved customer-visible backend NIC.
    let resolved_nics: Vec<&str> = usage
        .backend_nic_ids
        .iter()
        .filter(|id| nics.contains_key(*id))
        .map(String::as_str)
        .collect();
    if resolved_nics.is_empty() {
        return false;
    }
    resolved_nics
        .into_iter()
        .all(|nic_id| is_nic_blocked_by_nsg(nic_id, pip_sku, nics, nsg_index))
}

fn is_nic_blocked_by_nsg(
    nic_id: &str,
    pip_sku: &str,
    nics: &HashMap<String, NicInfo>,
    nsg_index: &NsgIndex,
) -> bool {
    let Some(nic) = nics.get(&normalize_resource_id(nic_id)) else {
        return false;
    };

    let nic_nsg = (!nic.nic_nsg_id.is_empty()).then_some(nic.nic_nsg_id.as_str());
    let subnet_nsg = (!nic.subnet_id.is_empty())
        .then(|| nsg_index.nsg_id_for_subnet(&nic.subnet_id))
        .flatten();

    // Azure Standard SKU Public IPs are secure-by-default: without an NSG allowing inbound traffic,
    // all inbound internet packets are dropped.
    if nic_nsg.is_none() && subnet_nsg.is_none() {
        return pip_sku.eq_ignore_ascii_case("Standard");
    }

    if let Some(nsg_id) = nic_nsg
        && !nsg_index.nsg_allows_internet(nsg_id, false, Some(&nic.asg_ids))
    {
        return true;
    }
    if let Some(nsg_id) = subnet_nsg
        && !nsg_index.nsg_allows_internet(nsg_id, false, Some(&nic.asg_ids))
    {
        return true;
    }

    false
}

fn collect_nic_internet_ports(
    nic_id: &str,
    nics: &HashMap<String, NicInfo>,
    nsg_index: &NsgIndex,
) -> Option<String> {
    let nic = nics.get(&normalize_resource_id(nic_id))?;
    let mut ports = BTreeSet::new();
    if !nic.nic_nsg_id.is_empty() {
        for p in nsg_index.internet_allowed_ports(&nic.nic_nsg_id) {
            ports.insert(p);
        }
    }
    if !nic.subnet_id.is_empty()
        && let Some(nsg_id) = nsg_index.nsg_id_for_subnet(&nic.subnet_id)
    {
        for p in nsg_index.internet_allowed_ports(nsg_id) {
            ports.insert(p);
        }
    }
    if ports.is_empty() {
        None
    } else {
        Some(ports.into_iter().collect::<Vec<_>>().join(", "))
    }
}

fn default_port_for_network_resource(resource_type: &str) -> Option<String> {
    match resource_type.to_ascii_lowercase().as_str() {
        "microsoft.network/virtualnetworkgateways" => Some("UDP:500, UDP:4500".to_owned()),
        "microsoft.network/bastionhosts" => Some("TCP:443".to_owned()),
        _ => None,
    }
}

fn resolve_fqdns_for_pip(
    pip: &PublicIpInfo,
    parent_resource_id: Option<&str>,
    dns: &DnsIndex,
    tm_index: &TrafficManagerIndex,
) -> Vec<(String, &'static str)> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    let mut push = |fqdn: String, source: &'static str| {
        if seen.insert(fqdn.clone()) {
            results.push((fqdn, source));
        }
    };

    // 1. Azure Public DNS A/AAAA records (and CNAME aliases) pointing to this IP.
    for (fqdn, src) in dns.fqdns_for_ip(&pip.ip_address) {
        push(fqdn, src);
    }

    // 2. Azure Public DNS Alias records targeting this Public IP (or its parent LB/resource).
    for (fqdn, src) in dns.fqdns_for_resource_id(&pip.id) {
        push(fqdn, src);
    }
    if let Some(parent_id) = parent_resource_id {
        for (fqdn, src) in dns.fqdns_for_resource_id(parent_id) {
            push(fqdn, src);
        }
    }

    // 3. Azure Traffic Manager profiles targeting this Public IP ID, IP address, or PIP FQDN.
    for tm_fqdn in tm_index.fqdns_for_resource_id(&pip.id) {
        for alias in dns.cname_aliases_for(&tm_fqdn) {
            push(alias, "azure_dns_cname");
        }
        push(tm_fqdn, "traffic_manager_endpoint");
    }
    for tm_fqdn in tm_index.fqdns_for_host(&pip.ip_address) {
        for alias in dns.cname_aliases_for(&tm_fqdn) {
            push(alias, "azure_dns_cname");
        }
        push(tm_fqdn, "traffic_manager_endpoint");
    }

    // 4. Public IP's own dnsSettings.fqdn (e.g. *.cloudapp.azure.com) and any CNAMEs to it.
    if let Some(pip_fqdn) = pip.normalized_dns_fqdn() {
        for tm_fqdn in tm_index.fqdns_for_host(&pip_fqdn) {
            for alias in dns.cname_aliases_for(&tm_fqdn) {
                push(alias, "azure_dns_cname");
            }
            push(tm_fqdn, "traffic_manager_endpoint");
        }
        for alias in dns.cname_aliases_for(&pip_fqdn) {
            push(alias, "azure_dns_cname");
        }
        push(pip_fqdn, "pip_dns_settings");
    }

    // 5. Public IP's configured reverseFqdn (custom PTR record in ARM).
    if let Some(rev_fqdn) = pip.normalized_reverse_fqdn() {
        push(rev_fqdn, "pip_reverse_fqdn");
    }

    results
}

struct AttachmentTarget {
    resource_type: String,
    resource_name: String,
    resource_id: String,
}

struct AttachmentResolution {
    parent_resource_id: Option<String>,
    nic_id: Option<String>,
    target: Option<AttachmentTarget>,
}

/// Extracts the parent resource (e.g. VM via NIC, Load Balancer, Firewall, Bastion, VPN Gateway)
/// from a Public IP's `properties.ipConfiguration.id`.
fn resolve_attachment(
    ip_config_id: &str,
    nics: &HashMap<String, NicInfo>,
) -> AttachmentResolution {
    let Some((parent_id, parent_type, parent_name)) = parse_top_level_arm_resource(ip_config_id)
    else {
        return AttachmentResolution {
            parent_resource_id: None,
            nic_id: None,
            target: None,
        };
    };

    // If attached to a NIC, track the NIC ID for NSG checking and attribute to the VM if attached.
    if parent_type.eq_ignore_ascii_case("microsoft.network/networkinterfaces") {
        let nic_id = Some(parent_id.clone());
        if let Some(nic) = nics.get(&normalize_resource_id(&parent_id))
            && !nic.vm_id.is_empty()
            && let Some((vm_res_id, vm_type, vm_name)) = parse_top_level_arm_resource(&nic.vm_id)
        {
            return AttachmentResolution {
                parent_resource_id: Some(parent_id),
                nic_id,
                target: Some(AttachmentTarget {
                    resource_type: vm_type,
                    resource_name: vm_name,
                    resource_id: vm_res_id,
                }),
            };
        }
        return AttachmentResolution {
            parent_resource_id: Some(parent_id.clone()),
            nic_id,
            target: Some(AttachmentTarget {
                resource_type: parent_type,
                resource_name: parent_name,
                resource_id: parent_id,
            }),
        };
    }

    AttachmentResolution {
        parent_resource_id: Some(parent_id.clone()),
        nic_id: None,
        target: Some(AttachmentTarget {
            resource_type: parent_type,
            resource_name: parent_name,
            resource_id: parent_id,
        }),
    }
}

/// Parses `/subscriptions/{sub}/resourceGroups/{rg}/providers/{ns}/{type}/{name}[/...]`
/// into `(top_level_id, "{ns}/{type}", name)`.
pub fn parse_top_level_arm_resource(arm_id: &str) -> Option<(String, String, String)> {
    let trimmed = arm_id.trim();
    let segments: Vec<&str> = trimmed.split('/').collect();
    // ["", "subscriptions", sub, "resourceGroups", rg, "providers", ns, type, name, ...]
    if segments.len() < 9
        || !segments[1].eq_ignore_ascii_case("subscriptions")
        || !segments[3].eq_ignore_ascii_case("resourceGroups")
        || !segments[5].eq_ignore_ascii_case("providers")
    {
        return None;
    }

    let top_id = segments[..9].join("/");
    let resource_type = format!("{}/{}", segments[6], segments[7]);
    let resource_name = segments[8].to_owned();
    Some((top_id, resource_type, resource_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_nic_attachment_to_vm_and_lb_attachment_to_lb() {
        let mut nics = HashMap::new();
        nics.insert(
            "/subscriptions/sub1/resourcegroups/rg1/providers/microsoft.network/networkinterfaces/nic1".to_owned(),
            NicInfo {
                id: "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkInterfaces/nic1".to_owned(),
                vm_id: "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm-web-01".to_owned(),
                nic_nsg_id: String::new(),
                subnet_id: String::new(),
                asg_ids: HashSet::new(),
            },
        );

        let vm_att = resolve_attachment(
            "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkInterfaces/nic1/ipConfigurations/ipconfig1",
            &nics,
        );
        let vm_target = vm_att.target.unwrap();
        assert_eq!(vm_target.resource_type, "Microsoft.Compute/virtualMachines");
        assert_eq!(vm_target.resource_name, "vm-web-01");

        let lb_att = resolve_attachment(
            "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/loadBalancers/lb-prod/frontendIPConfigurations/fe1",
            &nics,
        );
        let lb_target = lb_att.target.unwrap();
        assert_eq!(lb_target.resource_type, "Microsoft.Network/loadBalancers");
        assert_eq!(lb_target.resource_name, "lb-prod");
    }

    #[test]
    fn falls_back_to_ip_only_when_no_fqdn_source_exists() {
        let pip_with_fqdn = PublicIpInfo {
            id: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/publicIPAddresses/pip1".to_owned(),
            name: "pip1".to_owned(),
            resource_type: "Microsoft.Network/publicIPAddresses".to_owned(),
            subscription_id: "s".to_owned(),
            tenant_id: None,
            resource_group: "rg".to_owned(),
            location: Some("westeurope".to_owned()),
            sku_name: "Standard".to_owned(),
            ip_address: "198.51.100.3".to_owned(),
            dns_fqdn: "myvm.westeurope.cloudapp.azure.com".to_owned(),
            reverse_fqdn: String::new(),
            ip_config_id: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1/ipConfigurations/c1".to_owned(),
            nat_gateway_id: String::new(),
        };

        let dns = DnsIndex::default();
        let tm = TrafficManagerIndex::default();

        let fqdns = resolve_fqdns_for_pip(&pip_with_fqdn, None, &dns, &tm);
        assert_eq!(
            fqdns,
            vec![("myvm.westeurope.cloudapp.azure.com".to_owned(), "pip_dns_settings")]
        );

        let mut pip_no_fqdn = pip_with_fqdn;
        pip_no_fqdn.dns_fqdn.clear();
        assert!(resolve_fqdns_for_pip(&pip_no_fqdn, None, &dns, &tm).is_empty());
    }

    #[test]
    fn distinguishes_inbound_vs_outbound_only_load_balancer_frontends() {
        let lb = serde_json::json!({
            "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/loadBalancers/kubernetes",
            "frontendIPConfigurations": [
                {
                    "id": "/lb/fe-outbound",
                    "properties": { "publicIPAddress": { "id": "/pip/outbound" } }
                },
                {
                    "id": "/lb/fe-inbound",
                    "properties": { "publicIPAddress": { "id": "/pip/inbound" } }
                }
            ],
            "loadBalancingRules": [
                {
                    "properties": {
                        "frontendIPConfiguration": { "id": "/lb/fe-inbound" },
                        "backendAddressPool": { "id": "/lb/pool1" },
                        "protocol": "Tcp",
                        "frontendPort": 443
                    }
                }
            ],
            "backendAddressPools": [
                {
                    "id": "/lb/pool1",
                    "properties": {
                        "backendIPConfigurations": [
                            {
                                "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/fw-nic1/ipConfigurations/ip1"
                            }
                        ]
                    }
                }
            ],
            "outboundRules": [
                {
                    "properties": {
                        "frontendIPConfigurations": [{ "id": "/lb/fe-outbound" }]
                    }
                }
            ]
        });

        let mut nva_nics = HashSet::new();
        nva_nics.insert(
            "/subscriptions/s/resourcegroups/rg/providers/microsoft.network/networkinterfaces/fw-nic1".to_owned(),
        );
        let mut map = HashMap::new();
        index_load_balancer_frontends(&lb, &HashSet::new(), &nva_nics, &mut map);

        let outbound = &map["/lb/fe-outbound"];
        assert!(!outbound.has_inbound_rule);
        assert!(outbound.has_outbound_rule);
        assert!(outbound.backed_by_nva_firewall);

        let inbound = &map["/lb/fe-inbound"];
        assert!(inbound.has_inbound_rule);
        assert!(inbound.has_backend_target);
        assert!(inbound.backed_by_nva_firewall);
        assert!(inbound.inbound_ports.contains("TCP:443"));
        assert!(inbound.backend_nic_ids.contains(
            "/subscriptions/s/resourcegroups/rg/providers/microsoft.network/networkinterfaces/fw-nic1"
        ));
    }
}
