//! Final-destination classification of the Front Door ingress chains.
//!
//! For every `Front Door Routing` row this module answers "**where does the request finally
//! land?**" and "**which Azure resource is that, if it is one of ours?**":
//!
//! - rows behind an Application Gateway: the backend pool members (FQDNs, literal IPs, NIC IPs);
//! - every other row: the origin itself.
//!
//! The answer is a short *location* label plus, when the destination is a resource of this
//! tenant, its ARM resource ID(s). Evidence is combined in this order of reliability:
//!
//! 1. **Tenant inventory** (no extra Azure call): a destination FQDN that is the public hostname of
//!    an inventoried resource (App Service, storage static website, ...) and a destination public
//!    IP that belongs to a Public IP resource of the tenant (attributed to the VM / Load Balancer /
//!    gateway it is attached to).
//! 2. **Private IPs**: looked up in the tenant's NICs, Load Balancer and Application Gateway
//!    frontends via Resource Graph (a private IP seen in several VNets is reported as ambiguous
//!    rather than guessed).
//! 3. **Azure public IP space**: the `AzureCloud` service tag (one ARM call) tells an Azure IP that
//!    is *not* in this inventory (another tenant / subscription / service) from a non-Azure one.
//! 4. **Reverse DNS (PTR)** of the remaining public IPs, to recognise well-known clouds
//!    (`*.cloudfront.net` / `*.amazonaws.com` -> AWS, ...), asked to public resolvers first. Anything
//!    else is `External (non-Azure)`, which in practice is on-premises or a provider without a
//!    recognisable PTR.
//!
//! The module also builds the per-FQDN `Ingress Destinations` summary (one row per distinct
//! destination of an FQDN) from the classified rows.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;

use crate::azure::resource_graph;
use crate::enumerators::EnumerationContext;
use crate::enumerators::public_ip::PublicIpData;
use crate::model::{ExposureRecord, FrontDoorRouteRecord, is_non_public_ip, normalize_resource_id};
use crate::pool::collect_bounded;
use crate::tls::RunDns;

/// Label: the destination is a resource of this tenant (see the resource ID column).
pub const LOC_AZURE_TENANT: &str = "Azure (tenant resource)";
/// Label: a public IP inside the Azure address space that is not part of this inventory.
pub const LOC_AZURE_OTHER: &str = "Azure (outside inventory)";
/// Label: a private (RFC 1918 / CGNAT / ...) address that no tenant resource owns.
pub const LOC_PRIVATE: &str = "Private network (outside inventory)";
/// Label: a public IP that is neither Azure nor a recognised cloud (e.g. on-premises).
pub const LOC_EXTERNAL: &str = "External (non-Azure)";

/// Addresses per Resource Graph `in (...)` list when resolving private IP owners.
const PRIVATE_IP_CHUNK: usize = 150;
/// Concurrent Resource Graph jobs; the shared ARM semaphore bounds the real request rate, this
/// only bounds spawned tasks.
const MAX_PARALLEL_JOBS: usize = 32;
/// Concurrent reverse lookups. Most addresses of non-Azure providers have no PTR record and a
/// lookup can take seconds, so this is much higher than [`MAX_PARALLEL_JOBS`]; the DNS pacer
/// (`--dns-qps`) still bounds the queries on the wire.
const MAX_PARALLEL_REVERSE: usize = 128;
/// Region used to read the (global) `AzureCloud` service tag; any valid region returns it.
const SERVICE_TAG_REGION: &str = "westeurope";
/// ARM API version of the `serviceTags` list call.
const SERVICE_TAG_API_VERSION: &str = "2024-05-01";
/// Subscriptions tried (in order) when reading the service tag: a subscription that is not
/// registered with the network resource provider answers `409` and the next one is used.
const SERVICE_TAG_MAX_SUBSCRIPTIONS: usize = 8;

// ---------------------------------------------------------------------------------------------
// Azure public IP space
// ---------------------------------------------------------------------------------------------

/// IPv4 ranges of the Azure public address space (`AzureCloud` service tag), stored as sorted,
/// merged, inclusive `(first, last)` pairs so membership is a binary search.
#[derive(Debug, Default)]
pub struct AzureRanges {
    /// Sorted, non-overlapping, non-adjacent `(first, last)` address pairs.
    ranges: Vec<(u32, u32)>,
}

impl AzureRanges {
    /// Builds the lookup from CIDR strings. IPv6 and malformed prefixes are ignored.
    pub fn from_prefixes<'a>(prefixes: impl IntoIterator<Item = &'a str>) -> Self {
        let mut ranges: Vec<(u32, u32)> = prefixes.into_iter().filter_map(parse_cidr_v4).collect();
        ranges.sort_unstable();
        // Merge overlapping / adjacent ranges so `contains` can rely on strictly ordered ranges.
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
        for (start, end) in ranges {
            match merged.last_mut() {
                Some(last) if start <= last.1.saturating_add(1) => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Self { ranges: merged }
    }

    /// `true` when `ip` lies inside one of the ranges.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let n = u32::from(ip);
        // First range starting after `n`; the candidate is the one just before it.
        let idx = self.ranges.partition_point(|r| r.0 <= n);
        idx > 0 && n <= self.ranges[idx - 1].1
    }
}

/// Parses `a.b.c.d/len` into an inclusive `(first, last)` pair; `None` for IPv6 or bad input.
fn parse_cidr_v4(prefix: &str) -> Option<(u32, u32)> {
    let (addr, len) = prefix.split_once('/')?;
    let addr: Ipv4Addr = addr.parse().ok()?;
    let len: u32 = len.parse().ok().filter(|l| *l <= 32)?;
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    let start = u32::from(addr) & mask;
    Some((start, start | !mask))
}

/// Subset of the ARM `serviceTags` list response that is needed.
#[derive(Deserialize)]
struct ServiceTagList {
    /// All service tags.
    #[serde(default)]
    values: Vec<ServiceTag>,
}

/// One service tag of [`ServiceTagList`].
#[derive(Deserialize)]
struct ServiceTag {
    /// Tag name, e.g. `AzureCloud` or `AzureCloud.westeurope`.
    name: String,
    /// Tag contents.
    #[serde(default)]
    properties: ServiceTagProperties,
}

/// `properties` of a [`ServiceTag`].
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ServiceTagProperties {
    /// IPv4 and IPv6 CIDR blocks of the tag.
    #[serde(default)]
    address_prefixes: Vec<String>,
}

/// Reads the `AzureCloud` service tag (all Azure public IP ranges) with a single ARM call.
///
/// The call is made against the first subscription that accepts it (a subscription not registered
/// with the network provider answers `409`; up to [`SERVICE_TAG_MAX_SUBSCRIPTIONS`] are tried).
/// Best effort: if none works a warning is printed and an empty set is returned, which only means
/// Azure IPs outside the inventory are reported as `External (non-Azure)`.
pub async fn fetch_azure_ranges(ctx: &EnumerationContext) -> AzureRanges {
    let mut last_error = String::from("no subscription in scope");
    for subscription in ctx
        .subscription_ids
        .iter()
        .take(SERVICE_TAG_MAX_SUBSCRIPTIONS)
    {
        let path = format!(
            "/subscriptions/{subscription}/providers/Microsoft.Network/locations/{SERVICE_TAG_REGION}/serviceTags?api-version={SERVICE_TAG_API_VERSION}"
        );
        match ctx.client.get_json::<ServiceTagList>(&path).await {
            Ok(list) => {
                return list
                    .values
                    .iter()
                    .find(|t| t.name.eq_ignore_ascii_case("AzureCloud"))
                    .map(|t| {
                        AzureRanges::from_prefixes(
                            t.properties.address_prefixes.iter().map(String::as_str),
                        )
                    })
                    .unwrap_or_default();
            }
            Err(err) => last_error = err.to_string(),
        }
    }
    eprintln!(
        "[warn] Could not read the AzureCloud service tag ({last_error}); Azure IPs outside the inventory will be labelled `{LOC_EXTERNAL}`."
    );
    AzureRanges::default()
}

// ---------------------------------------------------------------------------------------------
// Inventory index
// ---------------------------------------------------------------------------------------------

/// Evidence available without touching Azure again: hostnames and public IPs of tenant resources
/// plus the Azure public address space.
#[derive(Debug, Default)]
pub struct LocationIndex {
    /// Lowercased public hostname -> ARM resource ID of the inventoried resource serving it.
    by_fqdn: HashMap<String, String>,
    /// Public IP address -> ARM resource ID of the resource it is attached to (or of the Public IP
    /// resource itself when it is unattached).
    by_public_ip: HashMap<String, String>,
    /// Azure public IPv4 space.
    azure: AzureRanges,
}

impl LocationIndex {
    /// Builds the index from the public exposure records, the Public IP inventory and the Azure
    /// IP ranges.
    pub fn build(records: &[ExposureRecord], pip_data: &PublicIpData, azure: AzureRanges) -> Self {
        let mut by_fqdn = HashMap::new();
        for r in records {
            if let Some(fqdn) = r.fqdn.as_deref() {
                by_fqdn
                    .entry(fqdn.to_ascii_lowercase())
                    .or_insert_with(|| r.resource_id.clone());
            }
        }

        let mut by_public_ip = HashMap::new();
        for pip in pip_data.by_id.values() {
            let ip = pip.ip_address.trim();
            if ip.is_empty() {
                continue;
            }
            let owner = if pip.ip_config_id.is_empty() {
                pip.id.clone()
            } else {
                let top = top_level_resource_id(&pip.ip_config_id);
                // A NIC is more useful as the VM it belongs to, when that link is known.
                match pip_data
                    .nics
                    .get(&normalize_resource_id(&top))
                    .map(|nic| nic.vm_id.as_str())
                    .filter(|vm| !vm.is_empty())
                {
                    Some(vm) => vm.to_owned(),
                    None => top,
                }
            };
            by_public_ip.insert(ip.to_owned(), owner);
        }
        Self {
            by_fqdn,
            by_public_ip,
            azure,
        }
    }
}

/// Truncates a sub-resource ID (`.../networkInterfaces/nic1/ipConfigurations/c1`) to its top-level
/// resource (`.../networkInterfaces/nic1`); IDs without a `/providers/` segment are unchanged.
fn top_level_resource_id(id: &str) -> String {
    const MARKER: &str = "/providers/";
    let lower = id.to_ascii_lowercase();
    let Some(pos) = lower.find(MARKER) else {
        return id.to_owned();
    };
    let head = &id[..pos + MARKER.len()];
    let tail = &id[pos + MARKER.len()..];
    // `<namespace>/<type>/<name>`
    let top: Vec<&str> = tail.split('/').take(3).collect();
    format!("{head}{}", top.join("/"))
}

// ---------------------------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------------------------

/// Classification of one destination member.
#[derive(Debug, Clone)]
struct Verdict {
    /// Location label (one of the `LOC_*` values, a cloud provider or an ambiguity note).
    label: String,
    /// Tenant resource ID; set only for [`LOC_AZURE_TENANT`].
    resource: Option<String>,
}

impl Verdict {
    /// A verdict that names no tenant resource.
    fn label(label: &str) -> Self {
        Self {
            label: label.to_owned(),
            resource: None,
        }
    }

    /// The destination is the tenant resource `resource`.
    fn tenant(resource: String) -> Self {
        Self {
            label: LOC_AZURE_TENANT.to_owned(),
            resource: Some(resource),
        }
    }
}

/// Maps a reverse-DNS name to a well-known cloud / CDN, if it reveals one.
fn provider_from_ptr(name: &str) -> Option<&'static str> {
    const PROVIDERS: [(&str, &str); 9] = [
        (".cloudfront.net", "AWS"),
        (".amazonaws.com", "AWS"),
        (".awsglobalaccelerator.com", "AWS"),
        (".googleusercontent.com", "Google Cloud"),
        (".1e100.net", "Google Cloud"),
        (".akamaitechnologies.com", "Akamai"),
        (".akamai.net", "Akamai"),
        (".oraclecloud.com", "Oracle Cloud"),
        (".aliyuncs.com", "Alibaba Cloud"),
    ];
    let name = name.trim_end_matches('.');
    PROVIDERS
        .iter()
        .find(|(suffix, _)| name.ends_with(suffix))
        .map(|(_, provider)| *provider)
}

impl LocationIndex {
    /// Classifies an IPv4 address from local evidence; `None` means a reverse-DNS lookup is
    /// needed to decide (public, not in the tenant, not in the Azure space).
    fn classify_ip_locally(
        &self,
        ip: Ipv4Addr,
        private_owners: &HashMap<Ipv4Addr, Vec<String>>,
    ) -> Option<Verdict> {
        let text = ip.to_string();
        if is_non_public_ip(&text) {
            return Some(match private_owners.get(&ip).map(Vec::as_slice) {
                Some([only]) => Verdict::tenant(only.clone()),
                Some([]) | None => Verdict::label(LOC_PRIVATE),
                Some(many) => Verdict::label(&format!(
                    "Private network (ambiguous: {} Azure resources use this IP)",
                    many.len()
                )),
            });
        }
        if let Some(owner) = self.by_public_ip.get(&text) {
            return Some(Verdict::tenant(owner.clone()));
        }
        if self.azure.contains(ip) {
            return Some(Verdict::label(LOC_AZURE_OTHER));
        }
        None
    }
}

/// Destination of one row: every FQDN and IP address it lands on (which of the IPs are counted is
/// decided by [`classify_destinations`]).
struct Members {
    /// Destination hostnames (lowercase).
    fqdns: Vec<String>,
    /// IPv4 addresses of the destination (literal, NIC and resolved).
    ips: Vec<Ipv4Addr>,
    /// `true` for rows behind an Application Gateway (the destination is the gateway backend).
    via_gateway: bool,
}

/// Non-empty, trimmed items of an optional comma-separated cell.
fn split_list(list: Option<&str>) -> impl Iterator<Item = &str> {
    list.into_iter()
        .flat_map(|l| l.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Extracts the destination of a row: the gateway backend when the origin is an Application
/// Gateway, otherwise the origin. Unrouted and `No Origin` rows, and gateway rows without a
/// backend pool (redirect, unmatched listener), have no destination and yield `None`.
fn destination_members(r: &FrontDoorRouteRecord) -> Option<Members> {
    let a = &r.appgw;
    let via_gateway = a.gateway_name.is_some();
    let (fqdns, ips) = if via_gateway {
        a.backend_pool.as_ref()?;
        (a.backend_fqdn.as_deref(), a.backend_ip.as_deref())
    } else {
        (r.origin_fqdn.as_deref(), r.origin_ip.as_deref())
    };
    let fqdns: Vec<String> = split_list(fqdns).map(str::to_ascii_lowercase).collect();
    let ips: Vec<Ipv4Addr> = split_list(ips).filter_map(|i| i.parse().ok()).collect();
    (!fqdns.is_empty() || !ips.is_empty()).then_some(Members {
        fqdns,
        ips,
        via_gateway,
    })
}

/// Resolves the IPv4 addresses that are private to the tenant's NICs, Load Balancer frontends and
/// Application Gateway frontends with Resource Graph. An address owned by several resources maps
/// to all of them (the caller reports it as ambiguous).
async fn fetch_private_ip_owners(
    ctx: &EnumerationContext,
    ips: &[Ipv4Addr],
) -> HashMap<Ipv4Addr, Vec<String>> {
    // (resource type, its IP configuration array, owner expression). A NIC attached to a VM is
    // attributed to the VM.
    const SOURCES: [(&str, &str, &str); 3] = [
        (
            "microsoft.network/networkinterfaces",
            "ipConfigurations",
            "iff(tostring(properties.virtualMachine.id) != '', tostring(properties.virtualMachine.id), id)",
        ),
        (
            "microsoft.network/loadbalancers",
            "frontendIPConfigurations",
            "id",
        ),
        (
            "microsoft.network/applicationgateways",
            "frontendIPConfigurations",
            "id",
        ),
    ];

    let mut jobs = Vec::new();
    for chunk in ips.chunks(PRIVATE_IP_CHUNK) {
        let list = chunk
            .iter()
            .map(|ip| format!("'{ip}'"))
            .collect::<Vec<_>>()
            .join(", ");
        for (resource_type, configurations, owner) in SOURCES {
            let kql = format!(
                "resources | where type =~ '{resource_type}' | mv-expand ipc = properties.{configurations} | extend ip = tostring(ipc.properties.privateIPAddress) | where ip in ({list}) | project ip, owner = {owner}"
            );
            let client = Arc::clone(&ctx.client);
            let subscriptions = Arc::clone(&ctx.subscription_ids);
            jobs.push(async move {
                resource_graph::query_all(&client, &subscriptions, "private_ip_owners", &kql)
                    .await
                    .map_err(|e| e.to_string())
            });
        }
    }

    let mut owners: HashMap<Ipv4Addr, BTreeSet<String>> = HashMap::new();
    for result in collect_bounded(jobs, MAX_PARALLEL_JOBS).await {
        match result {
            Ok(rows) => {
                for row in rows {
                    if let (Some(ip), Some(owner)) = (
                        row.get("ip")
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.parse().ok()),
                        row.get("owner").and_then(|v| v.as_str()),
                    ) {
                        owners.entry(ip).or_default().insert(owner.to_owned());
                    }
                }
            }
            Err(err) => eprintln!("[warn] Failed to resolve private destination IP owners: {err}"),
        }
    }
    owners
        .into_iter()
        .map(|(ip, set)| (ip, set.into_iter().collect()))
        .collect()
}

/// Classifies the destination of every row and fills `destination_location` /
/// `destination_resource_id` on [`crate::model::AppGwChain`].
///
/// Evidence is gathered once per *unique* IP (not per row): private owners via Resource Graph, and
/// reverse DNS (paced through the shared [`RunDns`]) only for public IPs that neither the tenant
/// inventory nor the Azure ranges explain.
pub async fn classify_destinations(
    ctx: &EnumerationContext,
    index: &LocationIndex,
    dns: &Arc<RunDns>,
    rows: &mut [FrontDoorRouteRecord],
) {
    let started = Instant::now();
    let members: Vec<Option<Members>> = rows.iter().map(destination_members).collect();

    // Unique addresses, split by the kind of evidence they need beyond the in-memory index.
    let unique_ips: BTreeSet<Ipv4Addr> = members
        .iter()
        .flatten()
        .flat_map(|m| m.ips.iter().copied())
        .collect();
    let unique_count = unique_ips.len();
    let (private_ips, public_ips): (Vec<Ipv4Addr>, Vec<Ipv4Addr>) = unique_ips
        .into_iter()
        .partition(|ip| is_non_public_ip(&ip.to_string()));

    // Public IPs: the tenant inventory and the Azure ranges decide most of them locally; the rest
    // needs a reverse lookup. This does not depend on the private-IP owners, so both kinds of
    // evidence are gathered concurrently below.
    let no_owners = HashMap::new();
    let mut verdicts: HashMap<Ipv4Addr, Verdict> = HashMap::new();
    let mut needs_ptr: Vec<Ipv4Addr> = Vec::new();
    for ip in public_ips {
        match index.classify_ip_locally(ip, &no_owners) {
            Some(v) => {
                verdicts.insert(ip, v);
            }
            None => needs_ptr.push(ip),
        }
    }
    let ptr_jobs = needs_ptr.iter().map(|&ip| {
        let dns = Arc::clone(dns);
        async move { (ip, dns.reverse_lookup(ip).await) }
    });
    let (private_owners, ptr_results) = tokio::join!(
        fetch_private_ip_owners(ctx, &private_ips),
        collect_bounded(ptr_jobs, MAX_PARALLEL_REVERSE)
    );

    for &ip in &private_ips {
        if let Some(v) = index.classify_ip_locally(ip, &private_owners) {
            verdicts.insert(ip, v);
        }
    }
    let mut by_provider: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (ip, ptr) in ptr_results {
        let verdict = match ptr.as_deref().and_then(provider_from_ptr) {
            Some(provider) => {
                *by_provider.entry(provider).or_default() += 1;
                Verdict::label(provider)
            }
            None => Verdict::label(LOC_EXTERNAL),
        };
        verdicts.insert(ip, verdict);
    }

    // Row verdicts: hostnames of inventoried resources are authoritative for their members.
    let mut classified = 0usize;
    for (row, member) in rows.iter_mut().zip(members) {
        let Some(m) = member else { continue };
        let static_ips: HashSet<Ipv4Addr> = row
            .appgw
            .static_ips
            .iter()
            .filter_map(|i| i.parse().ok())
            .collect();

        let mut parts: Vec<Verdict> = Vec::new();
        let mut unmatched_fqdn = m.fqdns.is_empty();
        for fqdn in &m.fqdns {
            match index.by_fqdn.get(fqdn) {
                Some(id) => parts.push(Verdict::tenant(id.clone())),
                None => unmatched_fqdn = true,
            }
        }
        // While every FQDN member is a tenant resource, the IPs are the ones those FQDNs resolved
        // to and add nothing; only literal / NIC pool IPs still count. Once an FQDN stays
        // unexplained all IPs count, because resolved IPs are not tracked per member.
        for &ip in &m.ips {
            if !unmatched_fqdn && !static_ips.contains(&ip) {
                continue;
            }
            if let Some(v) = verdicts.get(&ip) {
                parts.push(v.clone());
            }
        }

        if let Some((label, resources)) = combine(parts) {
            row.appgw.destination_location = Some(label);
            row.appgw.destination_resource_id =
                (!resources.is_empty()).then(|| resources.join("; "));
            classified += 1;
        }
    }

    let providers: Vec<String> = by_provider
        .iter()
        .map(|(p, n)| format!("{p}: {n}"))
        .collect();
    eprintln!(
        "Classified the destination of {classified} Front Door row(s) ({unique_count} unique IP(s), {} reverse lookup(s){}) in {:.2}s.",
        needs_ptr.len(),
        if providers.is_empty() {
            String::new()
        } else {
            format!(" [{}]", providers.join(", "))
        },
        started.elapsed().as_secs_f64()
    );
}

/// Merges the verdicts of all members of one destination into a single label and resource list.
///
/// One distinct label is reported as is; several become `Mixed: a; b` (sorted). Returns `None`
/// when there is nothing to report.
fn combine(parts: Vec<Verdict>) -> Option<(String, Vec<String>)> {
    if parts.is_empty() {
        return None;
    }
    let labels: BTreeSet<&str> = parts.iter().map(|v| v.label.as_str()).collect();
    let label = match Vec::from_iter(labels).as_slice() {
        [only] => (*only).to_owned(),
        many => format!("Mixed: {}", many.join("; ")),
    };
    let resources: BTreeSet<String> = parts.into_iter().filter_map(|v| v.resource).collect();
    Some((label, resources.into_iter().collect()))
}

// ---------------------------------------------------------------------------------------------
// Per-FQDN destination summary
// ---------------------------------------------------------------------------------------------

/// One row of the `Ingress Destinations` sheet: a distinct final destination of one FQDN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationRow {
    /// Subscription display name (ID when unknown) of the Front Door.
    pub subscription_name: String,
    /// Front Door profile name.
    pub front_door_name: String,
    /// Front Door FQDN (lowercased) the traffic enters on.
    pub fqdn: String,
    /// Destination location label; empty when the destination could not be classified.
    pub location: String,
    /// Destination hostname(s); empty for IP-only destinations.
    pub destination_fqdn: String,
    /// Destination IPv4 address(es), comma-separated.
    pub destination_ip: String,
    /// Tenant resource ID(s) of the destination, `; `-separated.
    pub resource_id: String,
    /// Application Gateway(s) the traffic passes through (`-` for direct origins).
    pub via_gateways: String,
    /// Backend pool(s) on those gateways, or the origin group(s) for direct origins.
    pub via_pools: String,
    /// `Yes` when the gateway's default (catch-all) path leads here, `No` otherwise, and `n/a`
    /// for direct origins.
    pub serves_default_path: String,
    /// How many `Front Door Routing` rows lead to this destination.
    pub ingress_rows: usize,
}

/// Accumulator for one destination while scanning the rows.
#[derive(Default)]
struct DestinationAcc {
    /// Destination hostnames.
    destination_fqdn: BTreeSet<String>,
    /// Destination IPv4 addresses.
    ips: BTreeSet<String>,
    /// Tenant resource IDs of the destination.
    resource_ids: BTreeSet<String>,
    /// Application Gateways leading here (empty when only direct origins do).
    gateways: BTreeSet<String>,
    /// Backend pools / origin groups leading here.
    pools: BTreeSet<String>,
    /// Some gateway row reaches here through the path-map default.
    default_path: bool,
    /// Number of routing rows leading here.
    rows: usize,
}

/// Builds the `Ingress Destinations` summary: one row per (subscription, Front Door, FQDN,
/// location, destination).
///
/// A destination is identified by its hostname list when it has one (so the same FQDN reached
/// through different pools or gateways collapses into one row); otherwise by its IP list behind a
/// gateway, or by its origin group for direct origins. Rows without a destination (unrouted,
/// redirect-only) are left out. The result is sorted by those keys.
pub fn summarize_destinations(rows: &[FrontDoorRouteRecord]) -> Vec<DestinationRow> {
    // (subscription, front door, fqdn, location, destination key)
    type Key = (String, String, String, String, String);
    let mut groups: BTreeMap<Key, DestinationAcc> = BTreeMap::new();

    for r in rows {
        let Some(m) = destination_members(r) else {
            continue;
        };
        let a = &r.appgw;
        let ips: BTreeSet<String> = m.ips.iter().map(Ipv4Addr::to_string).collect();
        let dest_key = match &r.origin_group {
            _ if !m.fqdns.is_empty() => m.fqdns.join(","),
            // One row for an origin group of N literal IPs instead of N rows.
            Some(group) if !m.via_gateway => group.clone(),
            _ => Vec::from_iter(ips.iter().map(String::as_str)).join(","),
        };
        let key = (
            r.subscription_name
                .clone()
                .unwrap_or_else(|| r.subscription_id.clone()),
            r.front_door_name.clone(),
            r.fqdn.to_ascii_lowercase(),
            a.destination_location.clone().unwrap_or_default(),
            dest_key,
        );
        let acc = groups.entry(key).or_default();
        acc.destination_fqdn.extend(m.fqdns);
        acc.ips.extend(ips);
        if let Some(ids) = &a.destination_resource_id {
            acc.resource_ids.extend(ids.split("; ").map(str::to_owned));
        }
        if m.via_gateway {
            acc.gateways.extend(a.gateway_name.clone());
            acc.pools.extend(a.backend_pool.clone());
            acc.default_path |= a.serves_default;
        } else {
            // Direct origin: the origin group plays the role of the gateway's backend pool.
            acc.pools.extend(r.origin_group.clone());
        }
        acc.rows += 1;
    }

    groups
        .into_iter()
        .map(
            |((subscription_name, front_door_name, fqdn, location, _), acc)| {
                let join =
                    |set: BTreeSet<String>, separator: &str| Vec::from_iter(set).join(separator);
                let join_or_dash = |set: BTreeSet<String>| {
                    if set.is_empty() {
                        "-".to_owned()
                    } else {
                        join(set, ", ")
                    }
                };
                let serves_default_path = if acc.gateways.is_empty() {
                    "n/a (direct origin)"
                } else if acc.default_path {
                    "Yes"
                } else {
                    "No"
                };
                DestinationRow {
                    subscription_name,
                    front_door_name,
                    fqdn,
                    location,
                    destination_fqdn: join(acc.destination_fqdn, ", "),
                    destination_ip: join(acc.ips, ", "),
                    resource_id: join(acc.resource_ids, "; "),
                    via_gateways: join_or_dash(acc.gateways),
                    via_pools: join_or_dash(acc.pools),
                    serves_default_path: serves_default_path.to_owned(),
                    ingress_rows: acc.rows,
                }
            },
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppGwChain;

    #[test]
    fn azure_ranges_merge_and_match_boundaries() {
        let ranges = AzureRanges::from_prefixes([
            "20.0.0.0/8",
            "20.1.0.0/16", // fully inside the /8
            "52.10.0.0/16",
            "52.11.0.0/16",   // adjacent to the previous one
            "2603:1000::/24", // IPv6 is ignored
            "garbage",
        ]);
        assert!(ranges.contains("20.82.73.241".parse().unwrap()));
        assert!(ranges.contains("20.255.255.255".parse().unwrap()));
        assert!(!ranges.contains("21.0.0.0".parse().unwrap()));
        assert!(ranges.contains("52.10.0.0".parse().unwrap()));
        assert!(ranges.contains("52.11.255.255".parse().unwrap()));
        assert!(!ranges.contains("52.12.0.0".parse().unwrap()));
        assert!(!ranges.contains("19.255.255.255".parse().unwrap()));
        // No ranges known (failed service-tag read): nothing is classified as Azure.
        assert!(!AzureRanges::default().contains("20.1.1.1".parse().unwrap()));
    }

    #[test]
    fn top_level_resource_id_drops_sub_resources() {
        assert_eq!(
            top_level_resource_id(
                "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1/ipConfigurations/c1"
            ),
            "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1"
        );
        assert_eq!(
            top_level_resource_id("no-providers-here"),
            "no-providers-here"
        );
    }

    #[test]
    fn reverse_dns_names_reveal_well_known_clouds() {
        assert_eq!(
            provider_from_ptr("server-198-51-100-7.mxp64.r.cloudfront.net"),
            Some("AWS")
        );
        assert_eq!(
            provider_from_ptr("ec2-1-2-3-4.eu-west-1.compute.amazonaws.com."),
            Some("AWS")
        );
        assert_eq!(provider_from_ptr("host.example.org"), None);
    }

    /// An index knowing one tenant hostname, one tenant public IP and `20.0.0.0/8` as Azure.
    fn index() -> LocationIndex {
        let mut by_fqdn = HashMap::new();
        by_fqdn.insert(
            "site.web.core.windows.net".to_owned(),
            "/subscriptions/s/.../storageAccounts/site".to_owned(),
        );
        let mut by_public_ip = HashMap::new();
        by_public_ip.insert(
            "20.1.1.1".to_owned(),
            "/subscriptions/s/.../virtualMachines/vm1".to_owned(),
        );
        LocationIndex {
            by_fqdn,
            by_public_ip,
            azure: AzureRanges::from_prefixes(["20.0.0.0/8"]),
        }
    }

    #[test]
    fn local_evidence_orders_tenant_then_private_then_azure_range() {
        let idx = index();
        let mut owners: HashMap<Ipv4Addr, Vec<String>> = HashMap::new();
        owners.insert("10.0.0.4".parse().unwrap(), vec!["/vm/a".to_owned()]);
        owners.insert(
            "10.0.0.5".parse().unwrap(),
            vec!["/vm/a".to_owned(), "/vm/b".to_owned()],
        );

        let v = idx
            .classify_ip_locally("20.1.1.1".parse().unwrap(), &owners)
            .unwrap();
        assert_eq!(v.label, LOC_AZURE_TENANT);
        assert_eq!(
            v.resource.as_deref(),
            Some("/subscriptions/s/.../virtualMachines/vm1")
        );
        assert_eq!(
            idx.classify_ip_locally("10.0.0.4".parse().unwrap(), &owners)
                .unwrap()
                .resource
                .as_deref(),
            Some("/vm/a")
        );
        assert!(
            idx.classify_ip_locally("10.0.0.5".parse().unwrap(), &owners)
                .unwrap()
                .label
                .contains("ambiguous")
        );
        assert_eq!(
            idx.classify_ip_locally("10.9.9.9".parse().unwrap(), &owners)
                .unwrap()
                .label,
            LOC_PRIVATE
        );
        assert_eq!(
            idx.classify_ip_locally("20.5.5.5".parse().unwrap(), &owners)
                .unwrap()
                .label,
            LOC_AZURE_OTHER
        );
        // Public, not ours, not Azure: needs reverse DNS.
        assert!(
            idx.classify_ip_locally("203.0.113.1".parse().unwrap(), &owners)
                .is_none()
        );
    }

    #[test]
    fn combine_reports_one_label_or_a_sorted_mix() {
        let one = combine(vec![Verdict::label("AWS"), Verdict::label("AWS")]).unwrap();
        assert_eq!(one.0, "AWS");
        let mixed = combine(vec![
            Verdict::label(LOC_EXTERNAL),
            Verdict::tenant("/x".to_owned()),
        ])
        .unwrap();
        assert_eq!(
            mixed.0,
            format!("Mixed: {LOC_AZURE_TENANT}; {LOC_EXTERNAL}")
        );
        assert_eq!(mixed.1, vec!["/x".to_owned()]);
        assert!(combine(Vec::new()).is_none());
    }

    /// A classified Front Door row; `gateway` is `(name, pool, path match)`.
    fn row(
        fqdn: &str,
        gateway: Option<(&str, &str, &str)>,
        backend_fqdn: Option<&str>,
        ip: &str,
        location: &str,
    ) -> FrontDoorRouteRecord {
        let mut r = crate::model::test_support::front_door_row();
        r.subscription_name = Some("Sub".to_owned());
        r.fqdn = fqdn.to_owned();
        r.origin_ip = Some(ip.to_owned());
        if let Some((gw, pool, path)) = gateway {
            r.appgw = AppGwChain {
                gateway_name: Some(gw.to_owned()),
                backend_pool: Some(pool.to_owned()),
                path_match: Some(path.to_owned()),
                serves_default: path == "(default)",
                backend_fqdn: backend_fqdn.map(str::to_owned),
                backend_ip: Some(ip.to_owned()),
                ..AppGwChain::default()
            };
        }
        r.appgw.destination_location = Some(location.to_owned());
        r
    }

    #[test]
    fn summary_groups_paths_and_pools_into_one_row_per_destination() {
        let rows = vec![
            row(
                "www.contoso.com",
                Some(("gw1", "poolA", "/a/*")),
                Some("cms.contoso.net"),
                "1.1.1.1",
                "AWS",
            ),
            row(
                "www.contoso.com",
                Some(("gw1", "poolA", "(default)")),
                Some("cms.contoso.net"),
                "1.1.1.1",
                "AWS",
            ),
            row(
                "www.contoso.com",
                Some(("gw2", "poolB", "/b/*")),
                None,
                "62.1.1.1, 62.1.1.2",
                LOC_EXTERNAL,
            ),
            row("api.contoso.com", None, None, "20.1.1.1", LOC_AZURE_OTHER),
        ];
        let out = summarize_destinations(&rows);
        assert_eq!(out.len(), 3);

        let aws = out.iter().find(|d| d.location == "AWS").unwrap();
        assert_eq!(aws.ingress_rows, 2);
        assert_eq!(aws.serves_default_path, "Yes");
        assert_eq!(aws.destination_fqdn, "cms.contoso.net");
        assert_eq!(aws.via_pools, "poolA");

        let onprem = out.iter().find(|d| d.location == LOC_EXTERNAL).unwrap();
        assert_eq!(onprem.serves_default_path, "No");
        assert_eq!(onprem.destination_ip, "62.1.1.1, 62.1.1.2");

        let direct = out.iter().find(|d| d.fqdn == "api.contoso.com").unwrap();
        assert_eq!(direct.via_gateways, "-");
        assert_eq!(direct.via_pools, "og-web");
        assert_eq!(direct.serves_default_path, "n/a (direct origin)");
    }

    #[test]
    fn direct_ip_only_origins_of_one_group_collapse_into_one_row() {
        let mut rows = Vec::new();
        for ip in ["62.1.1.1", "62.1.1.2", "62.1.1.3"] {
            rows.push(row("www.contoso.com", None, None, ip, LOC_EXTERNAL));
        }
        let out = summarize_destinations(&rows);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].destination_ip, "62.1.1.1, 62.1.1.2, 62.1.1.3");
        assert_eq!(out[0].ingress_rows, 3);
    }
}
