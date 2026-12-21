//! Tenant-wide Azure Public DNS reverse-lookup index (`A`, `AAAA`, Alias, and transitive `CNAME`).
//!
//! Used by every enumerator to maximize FQDN resolution (custom domains, apex aliases pointing
//! to Public IPs or Traffic Manager, and chained `CNAME` records) before falling back to raw IPs.
//!
//! # How the index is built
//! 1. One Azure Resource Graph (ARG) query lists every public DNS zone (`microsoft.network/dnszones`;
//!    private zones are a different resource type and are intentionally out of scope).
//! 2. For each zone, a single ARM call (`<zoneId>/all`, paged via `nextLink`) lists *every* record
//!    set. Zones are fetched concurrently; the shared [`ArmClient`] semaphore bounds the number of
//!    in-flight HTTP requests, so spawning one cheap task per zone is safe even for thousands of zones.
//! 3. Each record set is folded into three reverse maps (see [`DnsIndex`]):
//!    - IP address -> FQDNs (from `A` / `AAAA` records),
//!    - ARM resource ID -> FQDNs (from Alias records, i.e. `properties.targetResource.id`),
//!    - CNAME target -> FQDNs that point at it (from `CNAME` records).
//!
//! # Determinism
//! All value sets are `BTreeSet`s, so the order in which zones finish (which is non-deterministic)
//! never influences lookup results or the produced report.
//!
//! # Failure handling
//! A zone whose records cannot be listed (e.g. missing RBAC) is counted and reported as a warning
//! but never aborts the run: the index simply lacks that zone's names.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;
use tokio::task::JoinSet;

use crate::azure::{ArmClient, resource_graph};
use crate::error::Result;
use crate::model::{normalize_fqdn, normalize_resource_id};

/// ARG query listing all public DNS zones. Only `id` (to build the record-set URL) and `name`
/// (for warning messages) are consumed by [`DnsZoneRow`], so nothing else is projected.
const DNS_ZONES_KQL: &str = r#"
resources
| where type =~ 'microsoft.network/dnszones'
| project id, name
"#;

/// ARM API version of `Microsoft.Network/dnsZones/all` (lists record sets of every type in a zone).
const DNS_RECORDS_API_VERSION: &str = "2018-05-01";

/// One public DNS zone row returned by [`DNS_ZONES_KQL`].
#[derive(Debug, Deserialize)]
struct DnsZoneRow {
    /// Full ARM resource ID of the zone; used as the prefix of the record-set listing URL.
    id: String,
    /// Zone name (e.g. `contoso.com`), used only to make warnings actionable.
    name: String,
}

/// A DNS record set as returned by the ARM `.../all` listing; only the parts we index are modeled.
#[derive(Debug, Deserialize)]
struct RecordSet {
    /// Record payload; defaults to an empty set so malformed items are skipped (no `fqdn`).
    #[serde(default)]
    properties: RecordSetProperties,
}

/// The `properties` bag of a record set, restricted to the fields relevant for reverse lookups.
#[derive(Debug, Default, Deserialize)]
struct RecordSetProperties {
    /// Fully qualified name of the record set (e.g. `www.contoso.com.`). Record sets without it are ignored.
    #[serde(default)]
    fqdn: Option<String>,
    /// IPv4 addresses of an `A` record set.
    #[serde(rename = "ARecords", default)]
    a_records: Vec<ARecord>,
    /// IPv6 addresses of an `AAAA` record set.
    #[serde(rename = "AAAARecords", default)]
    aaaa_records: Vec<AaaaRecord>,
    /// Target of a `CNAME` record set (a CNAME record set holds at most one record).
    #[serde(rename = "CNAMERecord", default)]
    cname_record: Option<CnameRecord>,
    /// Alias record target: an ARM resource (Public IP, Traffic Manager profile, Front Door, CDN
    /// endpoint, ...) the record set transparently resolves to, instead of holding literal records.
    #[serde(rename = "targetResource", default)]
    target_resource: Option<SubResource>,
}

/// A single `A` record.
#[derive(Debug, Deserialize)]
struct ARecord {
    #[serde(rename = "ipv4Address")]
    ipv4_address: String,
}

/// A single `AAAA` record.
#[derive(Debug, Deserialize)]
struct AaaaRecord {
    #[serde(rename = "ipv6Address")]
    ipv6_address: String,
}

/// A `CNAME` record: the canonical name the record set points to.
#[derive(Debug, Deserialize)]
struct CnameRecord {
    cname: String,
}

/// ARM sub-resource reference (`{ "id": "..." }`) used by Alias records.
#[derive(Debug, Deserialize)]
struct SubResource {
    id: Option<String>,
}

/// Tenant-wide reverse lookup index built from all Azure Public DNS Zones (`A`, `AAAA`, `CNAME`, and Alias records).
///
/// All keys are normalized (lowercase; FQDNs without trailing dot) so lookups are case-insensitive.
#[derive(Debug, Default)]
pub struct DnsIndex {
    /// Lowercased IP address -> normalized FQDNs of the `A`/`AAAA` record sets that contain it.
    ip_to_fqdns: HashMap<String, BTreeSet<String>>,
    /// Lowercased ARM resource ID -> normalized FQDNs of Alias record sets targeting that resource.
    resource_id_to_fqdns: HashMap<String, BTreeSet<String>>,
    /// Normalized CNAME target -> normalized FQDNs of the CNAME record sets pointing at it
    /// (the *reverse* direction of a CNAME, so a chain can be walked from the final target outwards).
    cname_target_to_aliases: HashMap<String, BTreeSet<String>>,
    /// Number of public DNS zones discovered via Resource Graph (including zones that failed to list).
    pub zone_count: usize,
    /// Number of record sets (with an `fqdn`) successfully indexed across all zones.
    pub record_count: usize,
}

impl DnsIndex {
    /// Records that the `A`/`AAAA` record set `fqdn` contains `ip`. Blank IPs/FQDNs are ignored.
    fn insert_ip(&mut self, ip: &str, fqdn: &str) {
        let ip_norm = ip.trim().to_ascii_lowercase();
        if !ip_norm.is_empty()
            && let Some(fqdn_norm) = normalize_fqdn(fqdn)
        {
            self.ip_to_fqdns
                .entry(ip_norm)
                .or_default()
                .insert(fqdn_norm);
        }
    }

    /// Records that the Alias record set `fqdn` targets the ARM resource `resource_id`
    /// (e.g. an apex `@` alias pointing at a Public IP or a Traffic Manager profile).
    fn insert_alias_resource(&mut self, resource_id: &str, fqdn: &str) {
        let id_norm = normalize_resource_id(resource_id);
        if !id_norm.is_empty()
            && let Some(fqdn_norm) = normalize_fqdn(fqdn)
        {
            self.resource_id_to_fqdns
                .entry(id_norm)
                .or_default()
                .insert(fqdn_norm);
        }
    }

    /// Records that the `CNAME` record set `alias_fqdn` points at `target`.
    /// Self-referencing CNAMEs are dropped so they cannot appear as their own alias.
    fn insert_cname(&mut self, target: &str, alias_fqdn: &str) {
        if let (Some(target_norm), Some(alias_norm)) =
            (normalize_fqdn(target), normalize_fqdn(alias_fqdn))
            && target_norm != alias_norm
        {
            self.cname_target_to_aliases
                .entry(target_norm)
                .or_default()
                .insert(alias_norm);
        }
    }

    /// Folds every record set of one zone into the index and counts those that carry an `fqdn`.
    fn ingest_record_sets(&mut self, record_sets: Vec<RecordSet>) {
        for rs in record_sets {
            let Some(fqdn) = rs.properties.fqdn.as_deref() else {
                continue;
            };
            self.record_count += 1;

            for a in &rs.properties.a_records {
                self.insert_ip(&a.ipv4_address, fqdn);
            }
            for aaaa in &rs.properties.aaaa_records {
                self.insert_ip(&aaaa.ipv6_address, fqdn);
            }
            if let Some(cname) = &rs.properties.cname_record {
                self.insert_cname(&cname.cname, fqdn);
            }
            if let Some(target_id) = rs
                .properties
                .target_resource
                .as_ref()
                .and_then(|tr| tr.id.as_deref())
            {
                self.insert_alias_resource(target_id, fqdn);
            }
        }
    }

    /// Returns all `A`/`AAAA` FQDNs pointing directly to `ip` plus any transitive `CNAME` aliases.
    ///
    /// Direct matches are tagged `azure_dns_a`; names reached through CNAME chains `azure_dns_cname`.
    /// `ip` is matched case-insensitively (relevant for IPv6 literals).
    pub fn fqdns_for_ip(&self, ip: &str) -> Vec<(String, &'static str)> {
        let key = ip.trim();
        // Avoid allocating for the common already-lowercase case (all IPv4, most IPv6).
        let lowered;
        let key = if key.bytes().any(|b| b.is_ascii_uppercase()) {
            lowered = key.to_ascii_lowercase();
            lowered.as_str()
        } else {
            key
        };
        match self.ip_to_fqdns.get(key) {
            Some(direct) => self.expand_with_cname_aliases(direct, "azure_dns_a"),
            None => Vec::new(),
        }
    }

    /// Returns all Azure DNS Alias FQDNs targeting `resource_id` plus any transitive `CNAME` aliases.
    ///
    /// Direct matches are tagged `azure_dns_alias`; names reached through CNAME chains `azure_dns_cname`.
    pub fn fqdns_for_resource_id(&self, resource_id: &str) -> Vec<(String, &'static str)> {
        match self
            .resource_id_to_fqdns
            .get(&normalize_resource_id(resource_id))
        {
            Some(direct) => self.expand_with_cname_aliases(direct, "azure_dns_alias"),
            None => Vec::new(),
        }
    }

    /// Lists every directly matching FQDN (tagged `direct_source`) followed by the CNAME aliases
    /// that transitively point at it (tagged `azure_dns_cname`), de-duplicated across the whole result:
    /// a name that is both a direct match and an alias of another direct match is emitted once,
    /// with whichever tag it met first.
    fn expand_with_cname_aliases(
        &self,
        direct: &BTreeSet<String>,
        direct_source: &'static str,
    ) -> Vec<(String, &'static str)> {
        let mut results = Vec::with_capacity(direct.len());
        let mut seen = HashSet::with_capacity(direct.len());

        for fqdn in direct {
            if seen.insert(fqdn.clone()) {
                results.push((fqdn.clone(), direct_source));
            }
            // `fqdn` is already normalized (it comes from the index), so skip re-normalization.
            for alias in self.cname_aliases_of_normalized(fqdn) {
                if seen.insert(alias.clone()) {
                    results.push((alias, "azure_dns_cname"));
                }
            }
        }

        results
    }

    /// Transitively resolves all `CNAME` records whose chain ends at `target_fqdn` (cycle-safe).
    ///
    /// Example: with `www -> origin` and `shop -> www`, `cname_aliases_for("origin")` yields
    /// `["shop", "www"]`. The result is sorted and never contains `target_fqdn` itself, even when
    /// the zone data contains a CNAME loop.
    pub fn cname_aliases_for(&self, target_fqdn: &str) -> Vec<String> {
        // Most tenants resolve far more hosts than they have CNAMEs; bail out before any allocation.
        if self.cname_target_to_aliases.is_empty() {
            return Vec::new();
        }
        match normalize_fqdn(target_fqdn) {
            Some(start) => self.cname_aliases_of_normalized(&start),
            None => Vec::new(),
        }
    }

    /// Breadth-first walk of the reverse-CNAME graph starting at an already-normalized FQDN.
    fn cname_aliases_of_normalized(&self, start: &str) -> Vec<String> {
        // Fast path: nothing points at `start`, so there is nothing to walk or allocate.
        if !self.cname_target_to_aliases.contains_key(start) {
            return Vec::new();
        }

        // The `visited` set doubles as cycle protection (`start` is pre-seeded so a loop back to it is ignored)
        // and as the de-duplicator for diamonds in the CNAME graph. All names borrow from the index.
        let mut visited: HashSet<&str> = HashSet::new();
        visited.insert(start);
        let mut queue: VecDeque<&str> = VecDeque::new();
        queue.push_back(start);
        let mut aliases: Vec<&str> = Vec::new();

        while let Some(current) = queue.pop_front() {
            if let Some(parents) = self.cname_target_to_aliases.get(current) {
                for parent in parents {
                    if visited.insert(parent.as_str()) {
                        aliases.push(parent.as_str());
                        queue.push_back(parent.as_str());
                    }
                }
            }
        }

        // Sorted output keeps reports deterministic regardless of graph traversal order.
        aliases.sort_unstable();
        aliases.into_iter().map(str::to_owned).collect()
    }
}

/// Discovers all Azure Public DNS zones via Resource Graph and fetches their record sets concurrently.
///
/// One task per zone is spawned up-front; actual HTTP parallelism is bounded by the shared
/// [`ArmClient`] concurrency semaphore (and 429 retries), so this scales to thousands of zones.
/// Results are folded into the index as each zone completes. A failing zone only produces a
/// warning (the first three, or all of them in verbose mode) and leaves the rest of the index intact.
pub async fn build_dns_index(
    client: Arc<ArmClient>,
    subscription_ids: &[String],
) -> Result<DnsIndex> {
    let started = Instant::now();
    let rows =
        resource_graph::query_all(&client, subscription_ids, "dns_zones", DNS_ZONES_KQL).await?;

    // Rows that do not match the expected shape are silently dropped (and not counted as zones).
    let zones: Vec<DnsZoneRow> = rows
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect();

    let mut index = DnsIndex {
        zone_count: zones.len(),
        ..Default::default()
    };

    if zones.is_empty() {
        return Ok(index);
    }

    let mut tasks = JoinSet::new();
    for zone in zones {
        let client = Arc::clone(&client);
        tasks.spawn(async move {
            let path = format!("{}/all?api-version={DNS_RECORDS_API_VERSION}", zone.id);
            let res: Result<Vec<RecordSet>> = client.get_all_pages(&path).await;
            (zone.name, res)
        });
    }

    let mut failed_zones = 0usize;
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((_, Ok(record_sets))) => index.ingest_record_sets(record_sets),
            Ok((zone_name, Err(err))) => {
                failed_zones += 1;
                if client.is_verbose() || failed_zones <= 3 {
                    eprintln!("[warn] Failed to list DNS records for zone '{zone_name}': {err}");
                }
            }
            Err(join_err) => {
                failed_zones += 1;
                eprintln!("[warn] DNS zone worker panicked: {join_err}");
            }
        }
    }

    if client.is_verbose() {
        eprintln!(
            "[dns] Indexed {} record set(s) across {} public DNS zone(s) ({failed_zones} failed) in {:.2}s",
            index.record_count,
            index.zone_count,
            started.elapsed().as_secs_f64()
        );
    }

    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_ip_alias_and_transitive_cname_chains_safely() {
        let mut idx = DnsIndex::default();
        idx.insert_ip("198.51.100.3", "origin.contoso.com.");
        idx.insert_cname("origin.contoso.com.", "www.contoso.com.");
        idx.insert_cname("www.contoso.com", "shop.contoso.com.");
        // Intentional cycle to verify termination
        idx.insert_cname("shop.contoso.com", "www.contoso.com");

        let resolved = idx.fqdns_for_ip("198.51.100.3");
        assert_eq!(
            resolved,
            vec![
                ("origin.contoso.com".to_owned(), "azure_dns_a"),
                ("shop.contoso.com".to_owned(), "azure_dns_cname"),
                ("www.contoso.com".to_owned(), "azure_dns_cname"),
            ]
        );
    }

    #[test]
    fn resolves_ipv6_case_insensitively_and_chains_cnames_behind_alias_targets() {
        let mut idx = DnsIndex::default();
        idx.insert_ip("2001:DB8::1", "origin.contoso.com.");
        idx.insert_cname("origin.contoso.com", "www.contoso.com");

        assert_eq!(
            idx.fqdns_for_ip(" 2001:db8::1 "),
            vec![
                ("origin.contoso.com".to_owned(), "azure_dns_a"),
                ("www.contoso.com".to_owned(), "azure_dns_cname"),
            ]
        );
        assert!(idx.fqdns_for_ip("203.0.113.9").is_empty());
        assert!(idx.cname_aliases_for("unrelated.contoso.com").is_empty());
    }

    #[test]
    fn resolves_azure_alias_resource_ids_case_insensitively() {
        let mut idx = DnsIndex::default();
        idx.insert_alias_resource(
            "/subscriptions/SUB1/resourceGroups/RG1/providers/Microsoft.Network/publicIPAddresses/pip1",
            "apex.contoso.com.",
        );

        let resolved = idx.fqdns_for_resource_id(
            "/subscriptions/sub1/resourcegroups/rg1/providers/microsoft.network/publicipaddresses/pip1",
        );
        assert_eq!(
            resolved,
            vec![("apex.contoso.com".to_owned(), "azure_dns_alias")]
        );
    }
}
