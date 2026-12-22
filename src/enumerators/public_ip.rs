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

use serde::{Deserialize, Deserializer};
use serde_json::Value;

use crate::azure::resource_graph;
use crate::enumerators::dns::DnsIndex;
use crate::enumerators::firewall::{NsgIndex, query_resources_by_ids};
use crate::enumerators::paas::TrafficManagerIndex;
use crate::enumerators::{EnumerationContext, array_at, join_ports, properties_of, str_at};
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
    resourceGroup,
    skuName = tostring(sku.name),
    ipAddress = tostring(properties.ipAddress),
    dnsFqdn = tostring(properties.dnsSettings.fqdn),
    reverseFqdn = tostring(properties.dnsSettings.reverseFqdn),
    ipConfigId = tostring(properties.ipConfiguration.id),
    natGatewayId = tostring(properties.natGateway.id)
"#;

/// Columns of a NIC row ([`NicInfo`]), shared by both NIC queries. Only the first IP
/// configuration's subnet and ASGs are projected.
macro_rules! nic_projection {
    () => {
        "id,
    vmId = tostring(properties.virtualMachine.id),
    nicNsgId = tostring(properties.networkSecurityGroup.id),
    subnetId = tostring(properties.ipConfigurations[0].properties.subnet.id),
    asgIds = properties.ipConfigurations[0].properties.applicationSecurityGroups"
    };
}

/// ARG query returning NICs that reference a public IP, with the data needed for NSG evaluation.
const NICS_KQL: &str = concat!(
    r#"
resources
| where type =~ 'microsoft.network/networkinterfaces'
| where tostring(properties.ipConfigurations) has 'publicIPAddress'
| project
    "#,
    nic_projection!()
);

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
    inboundNatPools = properties.inboundNatPools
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
    /// Resource group name.
    pub resource_group: String,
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
/// data needed to decide whether its NSGs allow internet traffic (see `nic_projection!`).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NicInfo {
    /// ARM ID of the NIC (original casing).
    pub id: String,
    /// ARM ID of the VM the NIC is attached to; empty when ARG reports no `virtualMachine`.
    #[serde(default)]
    pub vm_id: String,
    /// ARM ID of the NIC-level NSG; empty when none.
    #[serde(default)]
    pub nic_nsg_id: String,
    /// ARM ID of the subnet of the NIC's first IP configuration; empty when unknown.
    #[serde(default)]
    pub subnet_id: String,
    /// Normalized Application Security Group (ASG) IDs assigned to this NIC.
    #[serde(default, deserialize_with = "asg_id_set")]
    pub asg_ids: HashSet<String>,
}

/// Reads ARG's `asgIds` column (an array of `{ "id": ... }` objects, or null) as normalized IDs.
fn asg_id_set<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<HashSet<String>, D::Error> {
    let entries = Option::<Vec<Value>>::deserialize(deserializer)?.unwrap_or_default();
    Ok(entries
        .iter()
        .filter_map(|asg| str_at(asg, "/id"))
        .map(normalize_resource_id)
        .collect())
}

/// Adds NIC rows to `nics`, keyed by normalized ID; rows that do not deserialize are dropped.
fn index_nics(rows: Vec<Value>, nics: &mut HashMap<String, NicInfo>) {
    nics.reserve(rows.len());
    nics.extend(
        rows.into_iter()
            .filter_map(|row| serde_json::from_value::<NicInfo>(row).ok())
            .map(|nic| (normalize_resource_id(&nic.id), nic)),
    );
}

/// What a public Load Balancer frontend IP configuration is used for, aggregated over every
/// inbound rule that references it (see [`index_load_balancer_frontends`]).
#[derive(Debug, Default)]
pub struct LbFrontendUsage {
    /// At least one load-balancing rule, inbound NAT rule or inbound NAT pool uses this frontend.
    pub has_inbound_rule: bool,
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
        ..PublicIpData::default()
    };
    for val in pip_rows {
        if let Ok(pip) = serde_json::from_value::<PublicIpInfo>(val)
            && !pip.ip_address.trim().is_empty()
        {
            data.by_id.insert(normalize_resource_id(&pip.id), pip);
        }
    }

    index_nics(nic_rows, &mut data.nics);

    for val in nva_rows {
        if let Some(id) = str_at(&val, "/id") {
            data.nva_compute_ids.insert(normalize_resource_id(id));
        }
        data.nva_nic_ids.extend(
            array_at(&val, "/nicIds")
                .iter()
                .filter_map(|nic| str_at(nic, "/id"))
                .map(normalize_resource_id),
        );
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
        NIC_TYPE,
        nic_projection!(),
        &missing_nic_ids,
    )
    .await?;
    index_nics(rows, &mut pip_data.nics);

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

/// Looks up the aggregated usage entry of the frontend referenced by
/// `props.frontendIPConfiguration.id`. `None` when the rule references no frontend or one that
/// is not a public frontend of an indexed Load Balancer.
fn frontend_usage_mut<'m>(
    props: &Value,
    map: &'m mut HashMap<String, LbFrontendUsage>,
) -> Option<&'m mut LbFrontendUsage> {
    let fe_id = str_at(props, "/frontendIPConfiguration/id")?;
    map.get_mut(&normalize_resource_id(fe_id))
}

/// `PROTO:PORT` exposed by a load-balancing or inbound NAT rule. Port `0` ("HA ports") and a
/// missing port both mean every port.
fn rule_port(props: &Value, default_protocol: &str) -> String {
    let port = props
        .get("frontendPort")
        .and_then(Value::as_u64)
        .map_or_else(|| "*".to_owned(), |p| p.to_string());
    format_proto_port(
        str_at(props, "/protocol").unwrap_or(default_protocol),
        &port,
    )
}

/// `START-END` frontend port range of an inbound NAT pool, or of a NAT rule that targets a whole
/// backend pool; `None` when the entry has no range.
fn frontend_port_range(props: &Value) -> Option<String> {
    let start = props
        .get("frontendPortRangeStart")
        .and_then(Value::as_u64)?;
    let end = props.get("frontendPortRangeEnd").and_then(Value::as_u64)?;
    Some(format!("{start}-{end}"))
}

/// Digests one Load Balancer ARG row into per-frontend usage entries, added to `map` keyed by
/// the normalized frontend IP configuration ID.
///
/// Only frontends that carry a public IP get an entry. Then, in order:
/// - every backend pool is resolved once into its customer-visible NIC IDs and checked against
///   the NVA firewall sets (a Load Balancer in front of an NVA, or Azure Batch's managed
///   `*-azurebatch-cloudserviceloadbalancer`, flags all its public frontends as
///   `backed_by_nva_firewall`);
/// - load-balancing rules and inbound NAT rules mark the frontend as having an inbound rule,
///   record the `PROTO:PORT` they expose, and attach backend targets;
/// - inbound NAT pools mark inbound exposure (with a backend target if any pool has members).
///
/// Outbound rules never make a frontend internet-reachable, so they are not read.
fn index_load_balancer_frontends(
    val: &Value,
    nva_compute_ids: &HashSet<String>,
    nva_nic_ids: &HashSet<String>,
    map: &mut HashMap<String, LbFrontendUsage>,
) {
    let is_batch_managed_lb = str_at(val, "/name")
        .is_some_and(|name| name.to_ascii_lowercase().ends_with(BATCH_LB_NAME_SUFFIX));
    let mut lb_backed_by_nva = is_batch_managed_lb;

    // Backend pool ID -> customer-visible NIC IDs, for pools that have at least one member.
    let mut pool_members: HashMap<String, HashSet<String>> = HashMap::new();
    for pool in array_at(val, "/backendAddressPools") {
        let props = properties_of(pool);
        let ip_cfgs = array_at(props, "/backendIPConfigurations");
        let addresses = array_at(props, "/loadBalancerBackendAddresses");

        // Backends are referenced by IP configuration IDs (`.../networkInterfaces/{nic}/
        // ipConfigurations/{cfg}` or a VMSS instance path); reduce each to its top-level resource.
        let cfg_ids =
            ip_cfgs
                .iter()
                .filter_map(|cfg| str_at(cfg, "/id"))
                .chain(addresses.iter().filter_map(|address| {
                    str_at(address, "/properties/networkInterfaceIPConfiguration/id")
                }));
        let mut nics = HashSet::new();
        for top in cfg_ids.filter_map(parse_top_level_arm_resource_ref) {
            if top.is_type(NIC_TYPE) {
                let norm_nic = normalize_resource_id(top.id);
                lb_backed_by_nva |= nva_nic_ids.contains(&norm_nic);
                nics.insert(norm_nic);
            } else if top.is_type(VMSS_TYPE) {
                lb_backed_by_nva |= nva_compute_ids.contains(&normalize_resource_id(top.id));
            }
        }

        // A pool without an `id` cannot be referenced by any rule, so it never counts.
        if let Some(pool_id) = str_at(pool, "/id")
            && !(ip_cfgs.is_empty() && addresses.is_empty())
        {
            pool_members.insert(normalize_resource_id(pool_id), nics);
        }
    }

    // Only frontends that actually hold a public IP are of interest.
    for fe in array_at(val, "/frontendIPConfigurations") {
        if str_at(fe, "/properties/publicIPAddress/id").is_some_and(|s| !s.is_empty())
            && let Some(fe_id) = str_at(fe, "/id")
        {
            map.entry(normalize_resource_id(fe_id))
                .or_default()
                .backed_by_nva_firewall |= lb_backed_by_nva;
        }
    }

    for props in array_at(val, "/loadBalancingRules")
        .iter()
        .map(properties_of)
    {
        let Some(usage) = frontend_usage_mut(props, map) else {
            continue;
        };
        usage.has_inbound_rule = true;
        usage.inbound_ports.insert(rule_port(props, "All"));

        // A rule references one pool (`backendAddressPool`) or several (`backendAddressPools`);
        // the frontend has a backend target when any referenced pool has members.
        let multi_pools = array_at(props, "/backendAddressPools")
            .iter()
            .filter_map(|pool| str_at(pool, "/id"));
        for pool_id in str_at(props, "/backendAddressPool/id")
            .into_iter()
            .chain(multi_pools)
        {
            if let Some(nics) = pool_members.get(&normalize_resource_id(pool_id)) {
                usage.has_backend_target = true;
                usage.backend_nic_ids.extend(nics.iter().cloned());
            }
        }
    }

    // Inbound NAT rules forward either one frontend port to a single backend IP configuration, or
    // a frontend port range to every member of a backend pool.
    for props in array_at(val, "/inboundNatRules").iter().map(properties_of) {
        let Some(usage) = frontend_usage_mut(props, map) else {
            continue;
        };
        usage.has_inbound_rule = true;
        usage
            .inbound_ports
            .insert(match frontend_port_range(props) {
                Some(range) => {
                    format_proto_port(str_at(props, "/protocol").unwrap_or("TCP"), &range)
                }
                None => rule_port(props, "TCP"),
            });

        if let Some(nics) = str_at(props, "/backendAddressPool/id")
            .and_then(|id| pool_members.get(&normalize_resource_id(id)))
        {
            usage.has_backend_target = true;
            usage.backend_nic_ids.extend(nics.iter().cloned());
        }
        if let Some(backend_cfg_id) =
            str_at(props, "/backendIPConfiguration/id").filter(|id| !id.is_empty())
        {
            usage.has_backend_target = true;
            if let Some(top) = parse_top_level_arm_resource_ref(backend_cfg_id)
                && top.is_type(NIC_TYPE)
            {
                usage.backend_nic_ids.insert(normalize_resource_id(top.id));
            }
        }
    }

    // Inbound NAT pools (used by VM scale sets) expose a port range per instance. They carry no
    // explicit backend, so a backend target is assumed when any pool of this LB has members (or
    // for the Batch-managed LB, whose pools are not visible to ARG).
    for props in array_at(val, "/inboundNatPools").iter().map(properties_of) {
        let Some(usage) = frontend_usage_mut(props, map) else {
            continue;
        };
        usage.has_inbound_rule = true;
        usage.has_backend_target |= !pool_members.is_empty() || is_batch_managed_lb;
        let range = frontend_port_range(props).unwrap_or_else(|| "*".to_owned());
        let protocol = str_at(props, "/protocol").unwrap_or("TCP");
        usage
            .inbound_ports
            .insert(format_proto_port(protocol, &range));
    }
}

/// Whether traffic to a Public IP ends on a third-party NVA firewall: it is a firewall-backed Load
/// Balancer frontend (`usage`), sits on a firewall NIC, or is owned by a firewall VM / scale set.
fn is_behind_nva(
    pip_data: &PublicIpData,
    usage: Option<&LbFrontendUsage>,
    attachment: Option<&Attachment<'_>>,
) -> bool {
    usage.is_some_and(|u| u.backed_by_nva_firewall)
        || attachment.is_some_and(|a| {
            (a.parent.is_type(NIC_TYPE)
                && pip_data
                    .nva_nic_ids
                    .contains(&normalize_resource_id(a.parent.id)))
                || pip_data
                    .nva_compute_ids
                    .contains(&normalize_resource_id(a.target.id))
        })
}

/// Collects all Public IP addresses (lowercased) attached to third-party NVA firewalls
/// (either directly on a firewall VM NIC or via a firewall-backed Load Balancer frontend).
///
/// Used post-probe to also identify custom domains (e.g. App Service / Function App custom
/// hostnames) whose public DNS `A` record routes through a blocking firewall IP.
pub fn collect_nva_firewall_public_ips(pip_data: &PublicIpData) -> HashSet<String> {
    pip_data
        .by_id
        .values()
        // Unattached IPs cannot front a firewall.
        .filter(|pip| !pip.ip_config_id.is_empty())
        .filter(|pip| {
            let usage = pip_data
                .lb_frontends
                .get(&normalize_resource_id(&pip.ip_config_id));
            let attachment = resolve_attachment(&pip.ip_config_id, &pip_data.nics);
            is_behind_nva(pip_data, usage, attachment.as_ref())
        })
        .map(|pip| pip.ip_address.trim().to_ascii_lowercase())
        .collect()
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

        // Unattached public IPs expose no running resource; NAT Gateway ones are egress-only.
        if pip.ip_config_id.is_empty() {
            if pip.nat_gateway_id.is_empty() {
                skipped_unattached += 1;
            } else {
                skipped_nat_only += 1;
            }
            continue;
        }

        // If attached to a Load Balancer frontend with zero inbound rules (e.g. outbound-only egress IP),
        // zero backend members (empty backend pool), or where every backend NIC is blocked by NSG, skip it.
        let mut lb_ports = None;
        let usage = pip_data
            .lb_frontends
            .get(&normalize_resource_id(&pip.ip_config_id));
        if let Some(usage) = usage {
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
            // The frontend's own LB/NAT rule ports take precedence over NSG-derived ports below.
            lb_ports = join_ports(&usage.inbound_ports);
        }

        let attachment = resolve_attachment(&pip.ip_config_id, &pip_data.nics);

        // If attached to a NIC, check NIC and subnet NSGs (and Standard PIP secure-by-default).
        let mut nsg_ports = None;
        if let Some(nic) = attachment.as_ref().and_then(|a| a.nic) {
            let nsgs = nic_nsgs(nic, nsg_index);
            if nsg_cache.is_nic_blocked(nic, nsgs, &pip.sku_name) {
                skipped_nsg_blocked += 1;
                continue;
            }
            nsg_ports = nsg_cache.nic_internet_ports(nsgs);
        }

        let backed_by_nva_firewall = is_behind_nva(pip_data, usage, attachment.as_ref());
        let parent_id = attachment.as_ref().map(|a| a.parent.id);
        let fqdns = resolve_fqdns_for_pip(pip, parent_id, dns, tm_index);

        // Attribute the record to the owning resource (VM / LB / gateway / ...). When the IP
        // configuration ID cannot be parsed, report the Public IP resource itself.
        let (target_type, target_name, target_id, details) = match attachment {
            Some(Attachment { target, .. }) => {
                let mut detail = format!("pip={}", pip.name);
                if backed_by_nva_firewall {
                    detail.push_str(", behind_nva_firewall");
                }
                (
                    target.resource_type.to_owned(),
                    target.name.to_owned(),
                    target.id.to_owned(),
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
        // Everything but the endpoint itself is shared by all rows of this Public IP.
        let shared = ExposureRecord {
            endpoint: String::new(),
            endpoint_kind: EndpointKind::Fqdn,
            fqdn: None,
            fqdn_source: None,
            public_ip: Some(pip.ip_address.clone()),
            port: lb_ports
                .or(nsg_ports)
                .or_else(|| default_port_for_network_resource(&target_type)),
            category: ExposureCategory::DirectPublicIp,
            subscription_id: pip.subscription_id.clone(),
            subscription_name: ctx.subscription_name(&pip.subscription_id),
            resource_group: pip.resource_group.clone(),
            resource_kind: format_resource_kind(&target_type, None),
            resource_type: target_type,
            resource_name: target_name,
            resource_id: target_id,
            details,
            tls: None,
            backed_by_nva_firewall,
        };

        if fqdns.is_empty() {
            fallback_ip_pips += 1;
            records.push(ExposureRecord {
                endpoint: pip.ip_address.clone(),
                endpoint_kind: EndpointKind::PublicIpFallback,
                ..shared
            });
        } else {
            resolved_fqdn_pips += 1;
            records.extend(fqdns.into_iter().map(|(fqdn, source)| ExposureRecord {
                endpoint: fqdn.clone(),
                fqdn: Some(fqdn),
                fqdn_source: Some(source.to_owned()),
                ..shared.clone()
            }));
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
    /// The rules being evaluated.
    nsg_index: &'a NsgIndex,
    /// NSG ID -> verdict computed so far.
    verdicts: HashMap<String, NsgVerdict>,
}

/// Cached evaluation of one NSG for a NIC that belongs to no Application Security Group.
struct NsgVerdict {
    /// Result of `NsgIndex::nsg_allows_internet` (`false` for NSGs that block the internet).
    allows_internet: bool,
    /// Result of `NsgIndex::internet_allowed_ports`.
    ports: Vec<String>,
}

/// The NSGs that apply to a NIC, as `[NIC-level, subnet-level]`; `None` where none is attached.
fn nic_nsgs<'a>(nic: &'a NicInfo, nsg_index: &'a NsgIndex) -> [Option<&'a str>; 2] {
    [
        (!nic.nic_nsg_id.is_empty()).then_some(nic.nic_nsg_id.as_str()),
        (!nic.subnet_id.is_empty())
            .then(|| nsg_index.nsg_id_for_subnet(&nic.subnet_id))
            .flatten(),
    ]
}

impl<'a> NsgVerdictCache<'a> {
    /// An empty cache over `nsg_index`.
    fn new(nsg_index: &'a NsgIndex) -> Self {
        Self {
            nsg_index,
            verdicts: HashMap::new(),
        }
    }

    /// Returns the (possibly freshly computed) verdict for `nsg_id`.
    fn verdict(&mut self, nsg_id: &str) -> &NsgVerdict {
        if !self.verdicts.contains_key(nsg_id) {
            let verdict = NsgVerdict {
                allows_internet: self.nsg_index.nsg_allows_internet(
                    nsg_id,
                    false,
                    Some(&HashSet::new()),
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
    fn is_nic_blocked(&mut self, nic: &NicInfo, nsgs: [Option<&str>; 2], pip_sku: &str) -> bool {
        if nsgs == [None, None] {
            return pip_sku.eq_ignore_ascii_case("Standard");
        }
        nsgs.into_iter()
            .flatten()
            .any(|nsg_id| !self.allows_internet(nsg_id, nic))
    }

    /// Union of the internet-allowed `PROTO:PORT` entries of the NIC and subnet NSGs, sorted and
    /// comma-joined; `None` when neither NSG allows any specific port.
    fn nic_internet_ports(&mut self, nsgs: [Option<&str>; 2]) -> Option<String> {
        let mut ports = BTreeSet::new();
        for nsg_id in nsgs.into_iter().flatten() {
            ports.extend(self.verdict(nsg_id).ports.iter().cloned());
        }
        join_ports(&ports)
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
    let mut known = usage
        .backend_nic_ids
        .iter()
        .filter_map(|nic_id| nics.get(nic_id))
        .peekable();
    // One reachable backend is enough to keep the frontend.
    known.peek().is_some()
        && known.all(|nic| {
            let nsgs = nic_nsgs(nic, nsg_cache.nsg_index);
            nsg_cache.is_nic_blocked(nic, nsgs, pip_sku)
        })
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
    // 2. Azure Public DNS Alias records targeting this Public IP (or its parent LB/resource).
    let dns_names = dns
        .fqdns_for_ip(&pip.ip_address)
        .into_iter()
        .chain(dns.fqdns_for_resource_id(&pip.id))
        .chain(
            parent_resource_id
                .into_iter()
                .flat_map(|id| dns.fqdns_for_resource_id(id)),
        );
    for (fqdn, src) in dns_names {
        push(fqdn, src);
    }

    // 3. Azure Traffic Manager profiles targeting this Public IP ID, IP address, or PIP FQDN.
    let pip_fqdn = pip.normalized_dns_fqdn();
    let tm_fqdns = tm_index
        .fqdns_for_resource_id(&pip.id)
        .into_iter()
        .chain(tm_index.fqdns_for_host(&pip.ip_address))
        .chain(
            pip_fqdn
                .iter()
                .flat_map(|fqdn| tm_index.fqdns_for_host(fqdn)),
        );
    for tm_fqdn in tm_fqdns {
        for alias in dns.cname_aliases_for(&tm_fqdn) {
            push(alias, "azure_dns_cname");
        }
        push(tm_fqdn, "traffic_manager_endpoint");
    }

    // 4. Public IP's own dnsSettings.fqdn (e.g. *.cloudapp.azure.com) and any CNAMEs to it.
    if let Some(pip_fqdn) = pip_fqdn {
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

/// Who consumes a Public IP, as parsed from its `ipConfiguration.id` (borrowed from that ID and
/// from the NIC map).
struct Attachment<'a> {
    /// Top-level resource that owns the IP configuration (the NIC, Load Balancer, Firewall, ...).
    /// Azure DNS alias records may point at this rather than at the Public IP.
    parent: TopLevelArmResource<'a>,
    /// Resource the Public IP is reported against: the VM of a VM NIC, otherwise `parent`.
    target: TopLevelArmResource<'a>,
    /// NIC metadata when `parent` is a NIC known to `PublicIpData::nics`.
    nic: Option<&'a NicInfo>,
}

/// Resolves the owner (e.g. VM via NIC, Load Balancer, Firewall, Bastion, VPN Gateway) of a
/// Public IP's `properties.ipConfiguration.id`; `None` when it is not a parseable ARM resource ID.
///
/// A NIC is attributed to the VM it is attached to (from `NicInfo::vm_id`), falling back to the
/// NIC itself when the VM is unknown. All other parents are reported as-is.
fn resolve_attachment<'a>(
    ip_config_id: &'a str,
    nics: &'a HashMap<String, NicInfo>,
) -> Option<Attachment<'a>> {
    let parent = parse_top_level_arm_resource_ref(ip_config_id)?;
    let nic = parent
        .is_type(NIC_TYPE)
        .then(|| nics.get(&normalize_resource_id(parent.id)))
        .flatten();
    let target = nic
        .filter(|nic| !nic.vm_id.is_empty())
        .and_then(|nic| parse_top_level_arm_resource_ref(&nic.vm_id))
        .unwrap_or(parent);
    Some(Attachment {
        parent,
        target,
        nic,
    })
}

/// Borrowed pieces of a top-level ARM resource ID; see [`parse_top_level_arm_resource_ref`].
#[derive(Debug, Clone, Copy)]
struct TopLevelArmResource<'a> {
    /// ID truncated to the top-level resource (child segments removed).
    id: &'a str,
    /// `{namespace}/{type}`, e.g. `Microsoft.Network/networkInterfaces`.
    resource_type: &'a str,
    /// Resource name.
    name: &'a str,
}

impl TopLevelArmResource<'_> {
    /// Case-insensitive resource type test.
    fn is_type(&self, resource_type: &str) -> bool {
        self.resource_type.eq_ignore_ascii_case(resource_type)
    }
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

        let vm_target = resolve_attachment(
            "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/networkInterfaces/nic1/ipConfigurations/ipconfig1",
            &nics,
        )
        .unwrap()
        .target;
        assert_eq!(vm_target.resource_type, "Microsoft.Compute/virtualMachines");
        assert_eq!(vm_target.name, "vm-web-01");

        let lb_target = resolve_attachment(
            "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/loadBalancers/lb-prod/frontendIPConfigurations/fe1",
            &nics,
        )
        .unwrap()
        .target;
        assert_eq!(lb_target.resource_type, "Microsoft.Network/loadBalancers");
        assert_eq!(lb_target.name, "lb-prod");
    }

    #[test]
    fn reads_nic_rows_with_null_or_object_asg_ids() {
        let mut nics = HashMap::new();
        index_nics(
            vec![
                serde_json::json!({ "id": "/nic/A", "asgIds": null }),
                serde_json::json!({ "id": "/nic/B", "asgIds": [{ "id": "/ASG/fe" }] }),
            ],
            &mut nics,
        );
        assert!(nics["/nic/a"].asg_ids.is_empty());
        assert!(nics["/nic/b"].asg_ids.contains("/asg/fe"));
    }

    #[test]
    fn falls_back_to_ip_only_when_no_fqdn_source_exists() {
        let pip_with_fqdn = PublicIpInfo {
            id: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/publicIPAddresses/pip1".to_owned(),
            name: "pip1".to_owned(),
            resource_type: "Microsoft.Network/publicIPAddresses".to_owned(),
            subscription_id: "s".to_owned(),
            resource_group: "rg".to_owned(),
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
    fn nat_rule_targeting_a_backend_pool_counts_its_members_and_port_range() {
        let lb = serde_json::json!({
            "frontendIPConfigurations": [
                { "id": "/lb/fe", "properties": { "publicIPAddress": { "id": "/pip/nat" } } }
            ],
            "backendAddressPools": [{
                "id": "/lb/pool1",
                "properties": { "backendIPConfigurations": [{
                    "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1/ipConfigurations/ip1"
                }] }
            }],
            "inboundNatRules": [{ "properties": {
                "frontendIPConfiguration": { "id": "/lb/fe" },
                "backendAddressPool": { "id": "/lb/pool1" },
                "protocol": "Tcp",
                "frontendPortRangeStart": 50000,
                "frontendPortRangeEnd": 50010
            } }]
        });
        let mut map = HashMap::new();
        index_load_balancer_frontends(&lb, &HashSet::new(), &HashSet::new(), &mut map);

        let usage = &map["/lb/fe"];
        assert!(usage.has_backend_target);
        assert_eq!(usage.backend_nic_ids.len(), 1);
        assert!(usage.inbound_ports.contains("TCP:50000-50010"));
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
