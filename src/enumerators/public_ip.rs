//! Direct Public IP enumerator for IaaS & networking resources (VMs, Load Balancers, Firewalls,
//! VPN Gateways, etc.) not already claimed by Application Gateway or PaaS enumerators.
//!
//! Filters out unattached Public IPs, outbound-only NAT Gateway IPs, Load Balancer frontends
//! with zero inbound LB/NAT rules (e.g. AKS egress IPs), and NICs blocked by NIC/Subnet NSGs
//! (including Azure's secure-by-default drop behavior for Standard SKU PIPs without an NSG).
//!
//! Resolves FQDNs exhaustively (Azure DNS, Traffic Manager, `dnsSettings.fqdn`, `reverseFqdn`)
//! and falls back to the raw Public IP only when no FQDN can be found anywhere.
//!
//! # Pipeline
//!
//! 1. [`fetch_public_ip_data`] runs four ARG queries concurrently (Public IPs, NICs that carry a
//!    public IP, Load Balancers with a public frontend, NVA firewall VMs/VMSS) and indexes them
//!    into a [`PublicIpData`] snapshot. [`fetch_lb_backend_nics`] then adds the NICs that sit
//!    behind those Load Balancers.
//! 2. [`collect_needed_nsg_ids`] reports which NSGs must be loaded (see `firewall::fetch_nsg_index`).
//! 3. [`enumerate_direct_public_ips`] attributes every Public IP to its owner and emits records.
//!
//! # How a Public IP is attributed
//!
//! A Public IP's `properties.ipConfiguration.id` points at the object that consumes it. The
//! top-level ARM resource in that ID decides the owner:
//!
//! - **NIC** -> the VM owning the NIC (`NicInfo::vm_id`) when known, otherwise the NIC itself.
//! - **Load Balancer** (`.../loadBalancers/{lb}/frontendIPConfigurations/{fe}`) -> the Load
//!   Balancer, kept only if the frontend has an inbound rule *and* a backend target.
//! - **Anything else** (Azure Firewall, Bastion, VPN/ExpressRoute gateway, ...) -> that resource.
//! - **No `ipConfiguration`** -> unattached, or an outbound-only NAT Gateway IP; both are skipped.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

use serde::Deserialize;
use serde_json::Value;

use crate::azure::resource_graph;
use crate::enumerators::EnumerationContext;
use crate::enumerators::dns::DnsIndex;
use crate::enumerators::firewall::{NsgIndex, query_resources_by_ids};
use crate::enumerators::paas::TrafficManagerIndex;
use crate::error::Result;
use crate::model::{
    EndpointKind, ExposureCategory, ExposureRecord, format_proto_port, format_resource_kind,
    normalize_fqdn, normalize_resource_id,
};

/// ARG query returning every Public IP that has an allocated address. `ipConfigId` is the
/// consumer (NIC/LB frontend/gateway IP configuration); `natGatewayId` is set for IPs attached
/// to a NAT Gateway.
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

/// ARG query returning NICs that reference a public IP, with the data needed for NSG evaluation.
/// Only the first IP configuration's subnet and ASGs are projected.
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

/// ARG query returning Load Balancers that have at least one public frontend, together with the
/// rule/pool arrays needed by [`index_load_balancer_frontends`].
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

/// ARM resource type of a network interface, as it appears in parsed ARM IDs.
const NIC_TYPE: &str = "microsoft.network/networkinterfaces";

/// ARM resource type of a VM scale set, as it appears in parsed ARM IDs.
const VMSS_TYPE: &str = "microsoft.compute/virtualmachinescalesets";

/// Suffix of the name of Load Balancers that Azure Batch / ML create for CloudService pools.
const BATCH_LB_NAME_SUFFIX: &str = "-azurebatch-cloudserviceloadbalancer";

/// One allocated Azure Public IP address resource, as returned by [`PUBLIC_IPS_KQL`].
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicIpInfo {
    /// ARM ID of the Public IP resource (original casing).
    pub id: String,
    /// Resource name.
    pub name: String,
    /// ARM resource type (`Microsoft.Network/publicIPAddresses`).
    #[serde(rename = "type")]
    pub resource_type: String,
    /// Subscription GUID owning the resource.
    pub subscription_id: String,
    /// Entra tenant GUID, when ARG returns it.
    pub tenant_id: Option<String>,
    /// Resource group name.
    pub resource_group: String,
    /// Azure region, when known.
    pub location: Option<String>,
    /// SKU name (`Basic` / `Standard`); Standard IPs are closed unless an NSG allows traffic.
    #[serde(default)]
    pub sku_name: String,
    /// The allocated IP address.
    pub ip_address: String,
    /// Value of `dnsSettings.fqdn` (e.g. `*.cloudapp.azure.com`); empty when unset.
    #[serde(default)]
    pub dns_fqdn: String,
    /// Value of `dnsSettings.reverseFqdn`; empty when unset.
    #[serde(default)]
    pub reverse_fqdn: String,
    /// ARM ID of the consuming IP configuration; empty when the IP is not attached.
    #[serde(default)]
    pub ip_config_id: String,
    /// ARM ID of the NAT Gateway using this IP; empty when none.
    #[serde(default)]
    pub nat_gateway_id: String,
}

impl PublicIpInfo {
    /// `dnsSettings.fqdn` normalized (trimmed, lowercased, no trailing dot); `None` when empty.
    pub fn normalized_dns_fqdn(&self) -> Option<String> {
        normalize_fqdn(&self.dns_fqdn)
    }

    /// `dnsSettings.reverseFqdn` normalized (trimmed, lowercased, no trailing dot); `None` when empty.
    pub fn normalized_reverse_fqdn(&self) -> Option<String> {
        normalize_fqdn(&self.reverse_fqdn)
    }
}

/// A network interface that carries a public IP or sits behind a public Load Balancer, with the
/// data needed to decide whether its NSGs allow internet traffic.
#[derive(Debug, Clone)]
pub struct NicInfo {
    /// ARM ID of the NIC (original casing).
    pub id: String,
    /// ARM ID of the VM the NIC is attached to; empty when ARG reports no `virtualMachine`.
    pub vm_id: String,
    /// ARM ID of the NIC-level NSG; empty when none.
    pub nic_nsg_id: String,
    /// ARM ID of the subnet of the NIC's first IP configuration; empty when unknown.
    pub subnet_id: String,
    /// Normalized Application Security Group (ASG) IDs assigned to this NIC.
    pub asg_ids: HashSet<String>,
}

/// Raw NIC row as projected by the NIC KQL queries; `asgIds` is kept as JSON because ARG returns
/// an array of `{ "id": ... }` objects (or null).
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

/// What a public Load Balancer frontend IP configuration is used for, aggregated over every
/// rule that references it (see [`index_load_balancer_frontends`]).
#[derive(Debug, Default)]
pub struct LbFrontendUsage {
    /// At least one load-balancing rule, inbound NAT rule or inbound NAT pool uses this frontend.
    pub has_inbound_rule: bool,
    /// At least one outbound rule uses this frontend. Informational: outbound rules never make a
    /// frontend internet-reachable, so [`enumerate_direct_public_ips`] does not consult it.
    pub has_outbound_rule: bool,
    /// `true` when at least one backend target (NIC, VMSS, or IP) exists for this frontend's inbound rules.
    pub has_backend_target: bool,
    /// `true` when this Load Balancer forwards to a third-party NVA firewall or a Microsoft-managed
    /// Batch/ML CloudService VMSS whose internal NSGs live outside tenant ARG visibility.
    pub backed_by_nva_firewall: bool,
    /// Normalized NIC resource IDs of customer-visible backend targets behind this frontend.
    pub backend_nic_ids: HashSet<String>,
    /// Inbound frontend ports as `PROTO:PORT` strings (sorted, de-duplicated).
    pub inbound_ports: BTreeSet<String>,
}

/// Snapshot of all allocated Public IPs, public NIC metadata, NVA firewall IDs, and Load Balancer
/// frontend usage across the tenant.
#[derive(Debug, Default)]
pub struct PublicIpData {
    /// Allocated Public IPs keyed by normalized Public IP resource ID.
    pub by_id: HashMap<String, PublicIpInfo>,
    /// NICs keyed by normalized NIC resource ID (public-IP NICs plus LB backend NICs).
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
///
/// The NVA rows are indexed before the Load Balancers because LB indexing consults
/// `nva_compute_ids` / `nva_nic_ids` to flag firewall-backed frontends. Rows that fail to
/// deserialize, and Public IPs without an address, are dropped.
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

    let mut data = PublicIpData {
        by_id: HashMap::with_capacity(pip_rows.len()),
        nics: HashMap::with_capacity(nic_rows.len()),
        ..PublicIpData::default()
    };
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
///
/// Only NICs not already present in `pip_data.nics` are requested (NICs with their own public IP
/// were fetched earlier). The lookups are chunked by NIC ID and run concurrently.
pub async fn fetch_lb_backend_nics(
    ctx: &EnumerationContext,
    pip_data: &mut PublicIpData,
) -> Result<()> {
    // BTreeSet de-duplicates NIC IDs shared by several frontends and gives a stable chunk order.
    let missing_nic_ids: Vec<String> = pip_data
        .lb_frontends
        .values()
        .flat_map(|u| u.backend_nic_ids.iter())
        .filter(|id| !pip_data.nics.contains_key(*id))
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    if missing_nic_ids.is_empty() {
        return Ok(());
    }

    let rows = query_resources_by_ids(
        ctx,
        "lb_backend_nics",
        "microsoft.network/networkinterfaces",
        "id, vmId = tostring(properties.virtualMachine.id), nicNsgId = tostring(properties.networkSecurityGroup.id), subnetId = tostring(properties.ipConfigurations[0].properties.subnet.id), asgIds = properties.ipConfigurations[0].properties.applicationSecurityGroups",
        &missing_nic_ids,
    )
    .await?;

    pip_data.nics.reserve(rows.len());
    for val in rows {
        if let Ok(raw) = serde_json::from_value::<RawNicRow>(val) {
            let nic = NicInfo::from(raw);
            pip_data.nics.insert(normalize_resource_id(&nic.id), nic);
        }
    }

    Ok(())
}

/// Collects the normalized NSG IDs attached directly to public/LB-backend NICs or to their subnets.
///
/// `subnet_to_nsg` maps normalized subnet IDs to normalized NSG IDs. NIC-level NSG IDs are
/// normalized on insertion so `out` can be unioned with the sets from other enumerators.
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

/// Returns the `properties` object of an ARM sub-resource, or the value itself when ARG already
/// flattened it (both shapes occur in Resource Graph output).
fn properties_of(v: &Value) -> &Value {
    v.get("properties").unwrap_or(v)
}

/// Looks up the aggregated usage entry of the frontend referenced by
/// `props.frontendIPConfiguration.id`. `None` when the rule references no frontend or one that
/// is not a public frontend of an indexed Load Balancer.
fn frontend_usage_mut<'m>(
    props: &Value,
    map: &'m mut HashMap<String, LbFrontendUsage>,
) -> Option<&'m mut LbFrontendUsage> {
    let fe_id = props
        .pointer("/frontendIPConfiguration/id")
        .and_then(Value::as_str)?;
    map.get_mut(&normalize_resource_id(fe_id))
}

/// Digests one Load Balancer ARG row into per-frontend usage entries, added to `map` keyed by
/// the normalized frontend IP configuration ID.
///
/// Only frontends that carry a public IP get an entry. Then, in order:
/// - every backend pool is resolved once into its customer-visible NIC IDs and a member count, and
///   checked against the NVA firewall sets (a Load Balancer in front of an NVA, or Azure Batch's
///   managed `*-azurebatch-cloudserviceloadbalancer`, flags all its public frontends as
///   `backed_by_nva_firewall`);
/// - load-balancing rules and inbound NAT rules mark the frontend as having an inbound rule,
///   record the `PROTO:PORT` they expose, and attach backend targets;
/// - inbound NAT pools mark inbound exposure (with a backend target if any pool has members);
/// - outbound rules only set `has_outbound_rule`, which never counts as inbound exposure.
fn index_load_balancer_frontends(
    val: &Value,
    nva_compute_ids: &HashSet<String>,
    nva_nic_ids: &HashSet<String>,
    map: &mut HashMap<String, LbFrontendUsage>,
) {
    let lb_name = val
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .as_bytes();
    let is_batch_managed_lb = lb_name.len() >= BATCH_LB_NAME_SUFFIX.len()
        && lb_name[lb_name.len() - BATCH_LB_NAME_SUFFIX.len()..]
            .eq_ignore_ascii_case(BATCH_LB_NAME_SUFFIX.as_bytes());
    let mut lb_backed_by_nva = is_batch_managed_lb;

    // Backend pool ID -> customer-visible NIC IDs, for pools that have at least one member.
    let mut pool_members: HashMap<String, HashSet<String>> = HashMap::new();
    let mut any_pool_has_members = false;
    if let Some(pools) = val.get("backendAddressPools").and_then(Value::as_array) {
        for pool in pools {
            let props = properties_of(pool);
            let ip_cfgs = props
                .get("backendIPConfigurations")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            let addrs = props
                .get("loadBalancerBackendAddresses")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            let member_count = ip_cfgs.len() + addrs.len();

            // Backends are referenced by IP configuration IDs (`.../networkInterfaces/{nic}/
            // ipConfigurations/{cfg}` or a VMSS instance path); reduce each to its top-level resource.
            let cfg_ids = ip_cfgs
                .iter()
                .filter_map(|cfg| cfg.get("id").and_then(Value::as_str))
                .chain(addrs.iter().filter_map(|addr| {
                    addr.pointer("/properties/networkInterfaceIPConfiguration/id")
                        .and_then(Value::as_str)
                }));
            let mut nics = HashSet::new();
            for cfg_id in cfg_ids {
                let Some(top) = parse_top_level_arm_resource_ref(cfg_id) else {
                    continue;
                };
                if top.resource_type.eq_ignore_ascii_case(NIC_TYPE) {
                    let norm_nic = normalize_resource_id(top.id);
                    lb_backed_by_nva |= nva_nic_ids.contains(&norm_nic);
                    nics.insert(norm_nic);
                } else if top.resource_type.eq_ignore_ascii_case(VMSS_TYPE) {
                    lb_backed_by_nva |= nva_compute_ids.contains(&normalize_resource_id(top.id));
                }
            }

            // A pool without an `id` cannot be referenced by any rule, so it never counts.
            let Some(pool_id) = pool.get("id").and_then(Value::as_str) else {
                continue;
            };
            if member_count > 0 {
                any_pool_has_members = true;
                pool_members.insert(normalize_resource_id(pool_id), nics);
            }
        }
    }

    // Only frontends that actually hold a public IP are of interest.
    if let Some(frontends) = val
        .get("frontendIPConfigurations")
        .and_then(Value::as_array)
    {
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
            let props = properties_of(rule);
            if let Some(usage) = frontend_usage_mut(props, map) {
                usage.has_inbound_rule = true;
                let proto = props
                    .get("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("All");
                // Port 0 means "HA ports": every port.
                let port = props
                    .get("frontendPort")
                    .and_then(Value::as_u64)
                    .map(|p| {
                        if p == 0 {
                            "*".to_owned()
                        } else {
                            p.to_string()
                        }
                    })
                    .unwrap_or_else(|| "*".to_owned());
                usage.inbound_ports.insert(format_proto_port(proto, &port));

                // A rule references one pool (`backendAddressPool`) or several (`backendAddressPools`);
                // the frontend has a backend target when any referenced pool has members.
                let single_pool = props
                    .pointer("/backendAddressPool/id")
                    .and_then(Value::as_str);
                let multi_pools = props
                    .get("backendAddressPools")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|p| p.get("id").and_then(Value::as_str));
                for pid in single_pool.into_iter().chain(multi_pools) {
                    if let Some(nics) = pool_members.get(&normalize_resource_id(pid)) {
                        usage.has_backend_target = true;
                        usage.backend_nic_ids.extend(nics.iter().cloned());
                    }
                }
            }
        }
    }

    // Inbound NAT rules forward one frontend port to a single backend IP configuration.
    if let Some(rules) = val.get("inboundNatRules").and_then(Value::as_array) {
        for rule in rules {
            let props = properties_of(rule);
            if let Some(usage) = frontend_usage_mut(props, map) {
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
                    if let Some(top) = parse_top_level_arm_resource_ref(backend_cfg_id)
                        && top.resource_type.eq_ignore_ascii_case(NIC_TYPE)
                    {
                        usage.backend_nic_ids.insert(normalize_resource_id(top.id));
                    }
                }
            }
        }
    }

    // Inbound NAT pools (used by VM scale sets) expose a port range per instance. They carry no
    // explicit backend, so a backend target is assumed when any pool of this LB has members (or
    // for the Batch-managed LB, whose pools are not visible to ARG).
    if let Some(pools) = val.get("inboundNatPools").and_then(Value::as_array) {
        for pool in pools {
            let props = properties_of(pool);
            if let Some(usage) = frontend_usage_mut(props, map) {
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
            let props = properties_of(rule);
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

/// Collects all Public IP addresses (lowercased) attached to third-party NVA firewalls
/// (either directly on a firewall VM NIC or via a firewall-backed Load Balancer frontend).
///
/// Used post-probe to also identify custom domains (e.g. App Service / Function App custom
/// hostnames) whose public DNS `A` record routes through a blocking firewall IP.
pub fn collect_nva_firewall_public_ips(pip_data: &PublicIpData) -> HashSet<String> {
    let mut ips = HashSet::new();
    for pip in pip_data.by_id.values() {
        // Unattached IPs cannot front a firewall.
        if pip.ip_config_id.is_empty() {
            continue;
        }
        let ip_norm = pip.ip_address.trim().to_ascii_lowercase();
        if ip_norm.is_empty() {
            continue;
        }
        // Case 1: the IP is a Load Balancer frontend whose backends are an NVA.
        if let Some(usage) = pip_data
            .lb_frontends
            .get(&normalize_resource_id(&pip.ip_config_id))
            && usage.backed_by_nva_firewall
        {
            ips.insert(ip_norm);
            continue;
        }
        // Case 2: the IP sits directly on an NVA NIC, or on a (VMSS) resource flagged as NVA.
        let att = resolve_attachment(&pip.ip_config_id, &pip_data.nics);
        let nic_is_nva = att
            .nic_id
            .is_some_and(|id| pip_data.nva_nic_ids.contains(&normalize_resource_id(id)));
        let target_is_nva = att.target.as_ref().is_some_and(|t| {
            pip_data
                .nva_compute_ids
                .contains(&normalize_resource_id(t.resource_id))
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
///
/// `claimed_pip_ids` / `claimed_ip_addrs` come from the Application Gateway and PaaS enumerators
/// (normalized Public IP resource IDs / lowercased IP addresses) so no Public IP is reported twice.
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
    // Many Public IPs share the same subnet NSG; evaluate each NSG's rules only once.
    let mut nsg_cache = NsgVerdictCache::new(nsg_index);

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
        let mut lb_ports: Option<String> = None;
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
                &mut nsg_cache,
            ) {
                skipped_nsg_blocked += 1;
                continue;
            }
            backed_by_nva_firewall = usage.backed_by_nva_firewall;
            // The frontend's own LB/NAT rule ports take precedence over NSG-derived ports below.
            if !usage.inbound_ports.is_empty() {
                lb_ports = Some(
                    usage
                        .inbound_ports
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", "),
                );
            }
        }

        let attachment = resolve_attachment(&pip.ip_config_id, &pip_data.nics);

        // If attached to a NIC, check both NIC-level and Subnet-level NSGs (and Standard PIP secure-by-default),
        // and flag whether the NIC/VM belongs to a third-party NVA firewall appliance.
        let mut nsg_ports: Option<String> = None;
        if let Some(nic_id) = attachment.nic_id {
            if let Some(nic) = attachment.nic {
                let nsgs = nic_nsgs(nic, nsg_index);
                if nsg_cache.is_nic_blocked(nic, &nsgs, &pip.sku_name) {
                    skipped_nsg_blocked += 1;
                    continue;
                }
                nsg_ports = nsg_cache.nic_internet_ports(&nsgs);
            }
            if pip_data
                .nva_nic_ids
                .contains(&normalize_resource_id(nic_id))
            {
                backed_by_nva_firewall = true;
            }
        }
        if let Some(target) = &attachment.target
            && pip_data
                .nva_compute_ids
                .contains(&normalize_resource_id(target.resource_id))
        {
            backed_by_nva_firewall = true;
        }

        let fqdns = resolve_fqdns_for_pip(pip, attachment.parent_resource_id, dns, tm_index);

        let sub_name = ctx.subscription_name(&pip.subscription_id);
        // Attribute the record to the owning resource (VM / LB / gateway / ...). When the IP
        // configuration ID cannot be parsed, report the Public IP resource itself.
        let (target_type, target_name, target_id, details) = match attachment.target {
            Some(target) => {
                let mut detail = format!("pip={}", pip.name);
                if backed_by_nva_firewall {
                    detail.push_str(", behind_nva_firewall");
                }
                (
                    target.resource_type.to_owned(),
                    target.resource_name.to_owned(),
                    target.resource_id.to_owned(),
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
        let port = lb_ports
            .or(nsg_ports)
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

/// Memoizes per-NSG verdicts for the duration of one enumeration pass.
///
/// A subnet NSG is shared by every NIC in the subnet, so without memoization its rule list would
/// be re-walked (and its port list re-formatted) once per Public IP. Verdicts are keyed by the
/// NSG ID exactly as it was looked up; differently-cased spellings of the same NSG just occupy
/// separate, equally correct entries.
struct NsgVerdictCache<'a> {
    nsg_index: &'a NsgIndex,
    verdicts: HashMap<String, NsgVerdict>,
    /// Stand-in ASG membership for NICs that belong to no ASG.
    no_asgs: HashSet<String>,
}

/// Cached evaluation of one NSG for a NIC that belongs to no Application Security Group.
struct NsgVerdict {
    /// Result of `NsgIndex::nsg_allows_internet` (`false` for NSGs that block the internet).
    allows_internet: bool,
    /// Result of `NsgIndex::internet_allowed_ports`.
    ports: Vec<String>,
}

/// The NSGs that apply to a NIC: the one attached to the NIC itself and the one attached to its
/// subnet. Both are IDs as stored on the NIC / in the NSG index; `None` when no NSG is attached.
struct NicNsgs<'a> {
    nic_nsg: Option<&'a str>,
    subnet_nsg: Option<&'a str>,
}

/// Resolves the NIC-level and subnet-level NSG of `nic`.
fn nic_nsgs<'a>(nic: &'a NicInfo, nsg_index: &'a NsgIndex) -> NicNsgs<'a> {
    NicNsgs {
        nic_nsg: (!nic.nic_nsg_id.is_empty()).then_some(nic.nic_nsg_id.as_str()),
        subnet_nsg: (!nic.subnet_id.is_empty())
            .then(|| nsg_index.nsg_id_for_subnet(&nic.subnet_id))
            .flatten(),
    }
}

impl<'a> NsgVerdictCache<'a> {
    fn new(nsg_index: &'a NsgIndex) -> Self {
        Self {
            nsg_index,
            verdicts: HashMap::new(),
            no_asgs: HashSet::new(),
        }
    }

    /// Returns the (possibly freshly computed) verdict for `nsg_id`.
    fn verdict(&mut self, nsg_id: &str) -> &NsgVerdict {
        if !self.verdicts.contains_key(nsg_id) {
            let verdict = NsgVerdict {
                allows_internet: self.nsg_index.nsg_allows_internet(
                    nsg_id,
                    false,
                    Some(&self.no_asgs),
                ),
                ports: self.nsg_index.internet_allowed_ports(nsg_id),
            };
            self.verdicts.insert(nsg_id.to_owned(), verdict);
        }
        &self.verdicts[nsg_id]
    }

    /// Whether `nsg_id` lets internet traffic reach `nic`. The verdict depends on the NIC only
    /// through its ASG membership, so NICs without ASGs share the cached result.
    fn allows_internet(&mut self, nsg_id: &str, nic: &NicInfo) -> bool {
        if nic.asg_ids.is_empty() {
            self.verdict(nsg_id).allows_internet
        } else {
            self.nsg_index
                .nsg_allows_internet(nsg_id, false, Some(&nic.asg_ids))
        }
    }

    /// Decides whether inbound internet traffic to a NIC carrying a Public IP of SKU `pip_sku`
    /// is dropped.
    ///
    /// - With **no NSG at all** (neither NIC nor subnet), the SKU decides: Standard Public IPs are
    ///   secure-by-default and drop all inbound traffic; other SKUs (Basic) are open.
    /// - Otherwise the traffic must pass *both* NSGs, so the NIC is blocked as soon as either NSG
    ///   denies arbitrary internet sources (see `nsg_rules_allow_internet_inbound`).
    fn is_nic_blocked(&mut self, nic: &NicInfo, nsgs: &NicNsgs<'_>, pip_sku: &str) -> bool {
        if nsgs.nic_nsg.is_none() && nsgs.subnet_nsg.is_none() {
            return pip_sku.eq_ignore_ascii_case("Standard");
        }
        if let Some(nsg_id) = nsgs.nic_nsg
            && !self.allows_internet(nsg_id, nic)
        {
            return true;
        }
        if let Some(nsg_id) = nsgs.subnet_nsg
            && !self.allows_internet(nsg_id, nic)
        {
            return true;
        }
        false
    }

    /// Union of the internet-allowed `PROTO:PORT` entries of the NIC and subnet NSGs, sorted and
    /// comma-joined; `None` when neither NSG allows any specific port.
    fn nic_internet_ports(&mut self, nsgs: &NicNsgs<'_>) -> Option<String> {
        let mut ports = BTreeSet::new();
        if let Some(nsg_id) = nsgs.nic_nsg {
            ports.extend(self.verdict(nsg_id).ports.iter().cloned());
        }
        if let Some(nsg_id) = nsgs.subnet_nsg {
            ports.extend(self.verdict(nsg_id).ports.iter().cloned());
        }
        if ports.is_empty() {
            None
        } else {
            Some(ports.into_iter().collect::<Vec<_>>().join(", "))
        }
    }
}

/// Decides whether a Load Balancer frontend is unreachable because every customer-visible backend
/// NIC is blocked by its NSGs.
///
/// Only backend NICs resolved in `nics` are considered; if none are known (e.g. VMSS instances or
/// NICs we could not read) the frontend is conservatively kept (`false`).
fn is_lb_frontend_blocked_by_backend_nsgs(
    usage: &LbFrontendUsage,
    pip_sku: &str,
    nics: &HashMap<String, NicInfo>,
    nsg_cache: &mut NsgVerdictCache<'_>,
) -> bool {
    let mut any_resolved = false;
    for nic_id in &usage.backend_nic_ids {
        let Some(nic) = nics.get(nic_id) else {
            continue;
        };
        any_resolved = true;
        let nsgs = nic_nsgs(nic, nsg_cache.nsg_index);
        // One reachable backend is enough to keep the frontend.
        if !nsg_cache.is_nic_blocked(nic, &nsgs, pip_sku) {
            return false;
        }
    }
    any_resolved
}

/// Port to report for resource types whose Public IP serves a fixed, well-known protocol and for
/// which no NSG/LB port information exists: VPN gateways (IKE/NAT-T) and Bastion (HTTPS).
fn default_port_for_network_resource(resource_type: &str) -> Option<String> {
    match resource_type.to_ascii_lowercase().as_str() {
        "microsoft.network/virtualnetworkgateways" => Some("UDP:500, UDP:4500".to_owned()),
        "microsoft.network/bastionhosts" => Some("TCP:443".to_owned()),
        _ => None,
    }
}

/// Resolves every FQDN that points at a Public IP, tagged with the source that revealed it
/// (Azure DNS sources from [`DnsIndex`], `traffic_manager_endpoint`, `azure_dns_cname`,
/// `pip_dns_settings`, `pip_reverse_fqdn`). Each FQDN appears once, labelled with the first
/// source that produced it (sources are tried in the order of the numbered steps below).
///
/// `parent_resource_id` is the top-level resource owning the IP configuration (NIC, Load
/// Balancer, ...); Azure DNS alias records may target it instead of the Public IP.
fn resolve_fqdns_for_pip(
    pip: &PublicIpInfo,
    parent_resource_id: Option<&str>,
    dns: &DnsIndex,
    tm_index: &TrafficManagerIndex,
) -> Vec<(String, &'static str)> {
    let mut results: Vec<(String, &'static str)> = Vec::new();

    // The result list is tiny (a handful of entries), so a linear duplicate check is cheaper than
    // maintaining a separate hash set of cloned strings.
    let mut push = |fqdn: String, source: &'static str| {
        if !results.iter().any(|(existing, _)| *existing == fqdn) {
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

/// The resource a Public IP is attributed to in the output (borrowed from the ARM IDs it was
/// parsed from).
struct AttachmentTarget<'a> {
    /// ARM resource type in the casing used by the ID, e.g. `Microsoft.Compute/virtualMachines`.
    resource_type: &'a str,
    /// Resource name.
    resource_name: &'a str,
    /// Top-level ARM resource ID.
    resource_id: &'a str,
}

/// Outcome of [`resolve_attachment`].
struct AttachmentResolution<'a> {
    /// Top-level resource that owns the IP configuration (the NIC, Load Balancer, Firewall, ...).
    /// Azure DNS alias records may point at this rather than at the Public IP.
    parent_resource_id: Option<&'a str>,
    /// Top-level ID of the NIC when the IP configuration belongs to a NIC.
    nic_id: Option<&'a str>,
    /// The NIC's metadata when `nic_id` is set and the NIC is known to `PublicIpData::nics`.
    nic: Option<&'a NicInfo>,
    /// Owner to report: the VM for a VM NIC, otherwise the parent resource itself.
    target: Option<AttachmentTarget<'a>>,
}

/// Extracts the parent resource (e.g. VM via NIC, Load Balancer, Firewall, Bastion, VPN Gateway)
/// from a Public IP's `properties.ipConfiguration.id`.
///
/// For a NIC-based IP configuration the target is the VM the NIC is attached to (from
/// `NicInfo::vm_id`), falling back to the NIC itself when the VM is unknown. All other parents
/// are reported as-is. When the ID is not a parseable ARM resource ID, nothing is resolved.
fn resolve_attachment<'a>(
    ip_config_id: &'a str,
    nics: &'a HashMap<String, NicInfo>,
) -> AttachmentResolution<'a> {
    let Some(parent) = parse_top_level_arm_resource_ref(ip_config_id) else {
        return AttachmentResolution {
            parent_resource_id: None,
            nic_id: None,
            nic: None,
            target: None,
        };
    };

    // If attached to a NIC, track the NIC ID for NSG checking and attribute to the VM if attached.
    if parent.resource_type.eq_ignore_ascii_case(NIC_TYPE) {
        let nic = nics.get(&normalize_resource_id(parent.id));
        let vm_target = nic
            .filter(|nic| !nic.vm_id.is_empty())
            .and_then(|nic| parse_top_level_arm_resource_ref(&nic.vm_id))
            .map(|vm| AttachmentTarget {
                resource_type: vm.resource_type,
                resource_name: vm.name,
                resource_id: vm.id,
            });
        return AttachmentResolution {
            parent_resource_id: Some(parent.id),
            nic_id: Some(parent.id),
            nic,
            target: Some(vm_target.unwrap_or(AttachmentTarget {
                resource_type: parent.resource_type,
                resource_name: parent.name,
                resource_id: parent.id,
            })),
        };
    }

    AttachmentResolution {
        parent_resource_id: Some(parent.id),
        nic_id: None,
        nic: None,
        target: Some(AttachmentTarget {
            resource_type: parent.resource_type,
            resource_name: parent.name,
            resource_id: parent.id,
        }),
    }
}

/// Borrowed pieces of a top-level ARM resource ID; see [`parse_top_level_arm_resource_ref`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TopLevelArmResource<'a> {
    /// ID truncated to the top-level resource (child segments removed).
    id: &'a str,
    /// `{namespace}/{type}`, e.g. `Microsoft.Network/networkInterfaces`.
    resource_type: &'a str,
    /// Resource name.
    name: &'a str,
}

/// Parses `/subscriptions/{sub}/resourceGroups/{rg}/providers/{ns}/{type}/{name}[/...]`
/// into the top-level ID, `"{ns}/{type}"` and name, borrowing from `arm_id` (surrounding
/// whitespace is trimmed). Returns `None` when the ID is not in that shape.
///
/// Zero-allocation on purpose: this runs for every backend of every Load Balancer and every Public IP.
fn parse_top_level_arm_resource_ref(arm_id: &str) -> Option<TopLevelArmResource<'_>> {
    let trimmed = arm_id.trim();
    // Byte offsets of the first nine '/' separators. The segments are
    // ["", "subscriptions", sub, "resourceGroups", rg, "providers", ns, type, name, ...], so a
    // valid ID has at least eight separators (the ninth only exists when child segments follow).
    let mut slashes = [0usize; 9];
    let mut found = 0;
    for (idx, _) in trimmed.match_indices('/').take(9) {
        slashes[found] = idx;
        found += 1;
    }
    if found < 8 {
        return None;
    }
    // Segment `k` spans from just after separator `k - 1` up to separator `k` (or the string end).
    let segment = |k: usize| {
        let start = slashes[k - 1] + 1;
        let end = if k < found { slashes[k] } else { trimmed.len() };
        &trimmed[start..end]
    };
    if !segment(1).eq_ignore_ascii_case("subscriptions")
        || !segment(3).eq_ignore_ascii_case("resourceGroups")
        || !segment(5).eq_ignore_ascii_case("providers")
    {
        return None;
    }

    let top_level_end = if found > 8 { slashes[8] } else { trimmed.len() };
    Some(TopLevelArmResource {
        id: &trimmed[..top_level_end],
        // `{ns}/{type}` is the contiguous span covering segments 6 and 7.
        resource_type: &trimmed[slashes[5] + 1..slashes[7]],
        name: segment(8),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_top_level_arm_resource_without_allocating_child_segments() {
        let top = parse_top_level_arm_resource_ref(
            "  /subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1/ipConfigurations/c1 ",
        )
        .unwrap();
        assert_eq!(
            top.id,
            "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1"
        );
        assert_eq!(top.resource_type, "Microsoft.Network/networkInterfaces");
        assert_eq!(top.name, "nic1");

        // No child segments: the whole (trimmed) ID is the top-level resource.
        let bare = parse_top_level_arm_resource_ref(
            "/SUBSCRIPTIONS/s/RESOURCEGROUPS/rg/PROVIDERS/Microsoft.Compute/virtualMachines/vm1",
        )
        .unwrap();
        assert_eq!(bare.name, "vm1");
        assert_eq!(bare.resource_type, "Microsoft.Compute/virtualMachines");

        assert!(parse_top_level_arm_resource_ref("/subscriptions/s/resourceGroups/rg").is_none());
        assert!(
            parse_top_level_arm_resource_ref("/subscriptions/s/locations/x/providers/a/b/c")
                .is_none()
        );
    }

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
            vec![(
                "myvm.westeurope.cloudapp.azure.com".to_owned(),
                "pip_dns_settings"
            )]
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
