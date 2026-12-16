//! Tenant-wide Azure Public DNS reverse-lookup index (`A`, `AAAA`, Alias, and transitive `CNAME`).
//!
//! Used by every enumerator to maximize FQDN resolution (custom domains, apex aliases pointing
//! to Public IPs or Traffic Manager, and chained `CNAME` records) before falling back to raw IPs.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;
use tokio::task::JoinSet;

use crate::azure::{ArmClient, resource_graph};
use crate::error::Result;
use crate::model::{normalize_fqdn, normalize_resource_id};

const DNS_ZONES_KQL: &str = r#"
resources
| where type =~ 'microsoft.network/dnszones'
| project id, name, subscriptionId, resourceGroup
"#;

const DNS_RECORDS_API_VERSION: &str = "2018-05-01";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DnsZoneRow {
    id: String,
    name: String,
}

#[derive(Debug, Deserialize)]
struct RecordSet {
    #[serde(default)]
    properties: RecordSetProperties,
}

#[derive(Debug, Default, Deserialize)]
struct RecordSetProperties {
    #[serde(default)]
    fqdn: Option<String>,
    #[serde(rename = "ARecords", default)]
    a_records: Vec<ARecord>,
    #[serde(rename = "AAAARecords", default)]
    aaaa_records: Vec<AaaaRecord>,
    #[serde(rename = "CNAMERecord", default)]
    cname_record: Option<CnameRecord>,
    #[serde(rename = "targetResource", default)]
    target_resource: Option<SubResource>,
}

#[derive(Debug, Deserialize)]
struct ARecord {
    #[serde(rename = "ipv4Address")]
    ipv4_address: String,
}

#[derive(Debug, Deserialize)]
struct AaaaRecord {
    #[serde(rename = "ipv6Address")]
    ipv6_address: String,
}

#[derive(Debug, Deserialize)]
struct CnameRecord {
    cname: String,
}

#[derive(Debug, Deserialize)]
struct SubResource {
    id: Option<String>,
}

/// Tenant-wide reverse lookup index built from all Azure Public DNS Zones (`A`, `AAAA`, `CNAME`, and Alias records).
#[derive(Debug, Default)]
pub struct DnsIndex {
    ip_to_fqdns: HashMap<String, BTreeSet<String>>,
    resource_id_to_fqdns: HashMap<String, BTreeSet<String>>,
    cname_target_to_aliases: HashMap<String, BTreeSet<String>>,
    pub zone_count: usize,
    pub record_count: usize,
}

impl DnsIndex {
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

    /// Returns all `A`/`AAAA` FQDNs pointing directly to `ip` plus any transitive `CNAME` aliases.
    pub fn fqdns_for_ip(&self, ip: &str) -> Vec<(String, &'static str)> {
        let mut results = Vec::new();
        let mut seen = HashSet::new();

        if let Some(direct) = self.ip_to_fqdns.get(&ip.trim().to_ascii_lowercase()) {
            for fqdn in direct {
                if seen.insert(fqdn.clone()) {
                    results.push((fqdn.clone(), "azure_dns_a"));
                }
                for alias in self.cname_aliases_for(fqdn) {
                    if seen.insert(alias.clone()) {
                        results.push((alias, "azure_dns_cname"));
                    }
                }
            }
        }

        results
    }

    /// Returns all Azure DNS Alias FQDNs targeting `resource_id` plus any transitive `CNAME` aliases.
    pub fn fqdns_for_resource_id(&self, resource_id: &str) -> Vec<(String, &'static str)> {
        let mut results = Vec::new();
        let mut seen = HashSet::new();

        if let Some(direct) = self
            .resource_id_to_fqdns
            .get(&normalize_resource_id(resource_id))
        {
            for fqdn in direct {
                if seen.insert(fqdn.clone()) {
                    results.push((fqdn.clone(), "azure_dns_alias"));
                }
                for alias in self.cname_aliases_for(fqdn) {
                    if seen.insert(alias.clone()) {
                        results.push((alias, "azure_dns_cname"));
                    }
                }
            }
        }

        results
    }

    /// Transitively resolves all `CNAME` records whose chain ends at `target_fqdn` (cycle-safe).
    pub fn cname_aliases_for(&self, target_fqdn: &str) -> Vec<String> {
        let Some(start) = normalize_fqdn(target_fqdn) else {
            return Vec::new();
        };

        let mut visited = HashSet::new();
        visited.insert(start.clone());
        let mut queue = VecDeque::new();
        queue.push_back(start);
        let mut aliases = BTreeSet::new();

        while let Some(current) = queue.pop_front() {
            if let Some(parents) = self.cname_target_to_aliases.get(&current) {
                for parent in parents {
                    if visited.insert(parent.clone()) {
                        aliases.insert(parent.clone());
                        queue.push_back(parent.clone());
                    }
                }
            }
        }

        aliases.into_iter().collect()
    }
}

/// Discovers all Azure Public DNS zones via Resource Graph and fetches their record sets concurrently.
pub async fn build_dns_index(client: Arc<ArmClient>, subscription_ids: &[String]) -> Result<DnsIndex> {
    let started = Instant::now();
    let rows = resource_graph::query_all(&client, subscription_ids, "dns_zones", DNS_ZONES_KQL).await?;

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
            Ok((zone_name, Ok(record_sets))) => {
                for rs in record_sets {
                    let Some(fqdn) = rs.properties.fqdn.as_deref() else {
                        continue;
                    };
                    index.record_count += 1;

                    for a in &rs.properties.a_records {
                        index.insert_ip(&a.ipv4_address, fqdn);
                    }
                    for aaaa in &rs.properties.aaaa_records {
                        index.insert_ip(&aaaa.ipv6_address, fqdn);
                    }
                    if let Some(cname) = &rs.properties.cname_record {
                        index.insert_cname(&cname.cname, fqdn);
                    }
                    if let Some(target_id) = rs
                        .properties
                        .target_resource
                        .as_ref()
                        .and_then(|tr| tr.id.as_deref())
                    {
                        index.insert_alias_resource(target_id, fqdn);
                    }
                }
                let _ = zone_name;
            }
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
