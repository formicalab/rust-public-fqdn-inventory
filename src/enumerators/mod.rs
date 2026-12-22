//! Coordinator for all Azure public IP and FQDN exposure enumerators.
//!
//! Enumeration is split into an I/O-bound discovery phase and a CPU-only correlation phase to
//! minimize wall-clock time across hundreds of subscriptions while staying well within Azure
//! Resource Graph (ARG) and ARM throttling limits (the shared [`ArmClient`] enforces a global
//! concurrency cap, so running many branches at once only keeps that budget saturated):
//!
//! - **Phase 1 (concurrent discovery)** — four independent branches joined with
//!   `tokio::try_join!`:
//!   1. Azure Public DNS zones -> [`dns::DnsIndex`];
//!   2. Front Door: ARG rows, then the per-profile ARM fan-out (custom domains, origins,
//!      routes, rule sets) as soon as the rows arrive;
//!   3. "network": Public IPs (+ Load Balancer backend NICs), Application Gateways, PaaS rows and
//!      the subnet -> NSG map in parallel, then a *targeted* NSG rule download for just the NSGs
//!      those resources reference;
//!   4. PaaS firewall checks, which start the moment branch 3's PaaS rows yield their ARM
//!      firewall targets (handed over through a one-shot channel) instead of waiting for the
//!      NSG lookup.
//! - **Phase 2 (in-memory correlation)** — pure functions over the Phase 1 data: Front Door and
//!   PaaS first (they produce the origin/Traffic Manager indexes that Application Gateway
//!   processing needs), then Application Gateways, then direct Public IPs (which must skip the
//!   Public IPs already claimed by gateways and PaaS services). Records are finally
//!   de-duplicated and sorted.

pub mod app_gateway;
pub mod appgw_chain;
pub mod dns;
pub mod firewall;
pub mod front_door;
pub mod paas;
pub mod public_ip;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use serde_json::Value;

use crate::azure::ArmClient;
use crate::azure::subscriptions::Subscription;
use crate::error::Result;
use crate::model::{ExposureRecord, FrontDoorRouteRecord, normalize_resource_id};

/// Shared context passed to all exposure enumerators.
#[derive(Debug, Clone)]
pub struct EnumerationContext {
    /// Shared ARM / Resource Graph HTTP client (global concurrency limit + retry handling).
    pub client: Arc<ArmClient>,
    /// IDs of all subscriptions in scope, as returned by discovery (original casing).
    pub subscription_ids: Arc<Vec<String>>,
    /// Lowercased subscription ID -> display name, used to label every emitted record.
    pub subscription_names: Arc<HashMap<String, String>>,
}

impl EnumerationContext {
    /// Builds the context from the discovered subscriptions.
    pub fn new(client: Arc<ArmClient>, subscriptions: Vec<Subscription>) -> Self {
        let subscription_ids = subscriptions
            .iter()
            .map(|s| s.subscription_id.clone())
            .collect();
        let subscription_names = subscriptions
            .iter()
            .map(|s| {
                (
                    s.subscription_id.to_ascii_lowercase(),
                    s.display_name.clone(),
                )
            })
            .collect();

        Self {
            client,
            subscription_ids: Arc::new(subscription_ids),
            subscription_names: Arc::new(subscription_names),
        }
    }

    /// Display name of a subscription (case-insensitive ID lookup), if known. Called once per
    /// emitted resource, so the common already-lowercase ID avoids allocating a lowercase copy.
    pub fn subscription_name(&self, subscription_id: &str) -> Option<String> {
        let name = if subscription_id.bytes().any(|b| b.is_ascii_uppercase()) {
            self.subscription_names
                .get(&subscription_id.to_ascii_lowercase())
        } else {
            self.subscription_names.get(subscription_id)
        };
        name.cloned()
    }
}

/// String at the JSON `pointer` of `value`, if present.
fn str_at<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

/// `true` only when the JSON `pointer` of `value` holds the boolean `true`.
fn flag(value: &Value, pointer: &str) -> bool {
    value.pointer(pointer).and_then(Value::as_bool) == Some(true)
}

/// Array at the JSON `pointer` of `value`; empty when absent or not an array.
fn array_at<'a>(value: &'a Value, pointer: &str) -> &'a [Value] {
    value
        .pointer(pointer)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Items of the array `value[key]` (empty when missing or not an array).
fn json_items<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// The `properties` object of an ARM sub-resource, or the value itself where Resource Graph
/// already flattened it (both shapes occur).
fn properties_of(value: &Value) -> &Value {
    value.get("properties").unwrap_or(value)
}

/// Comma-joins a sorted set of `PROTO:PORT` entries for the port column; `None` when empty.
fn join_ports(ports: &BTreeSet<String>) -> Option<String> {
    (!ports.is_empty()).then(|| {
        ports
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    })
}

/// Combined output of Azure control-plane enumeration.
#[derive(Default)]
pub struct EnumerationOutput {
    /// Exposure records (deduplicated, sorted) for the "Public FQDNs" report.
    pub records: Vec<ExposureRecord>,
    /// Detailed Azure Front Door FQDN -> Route / RuleSet -> Origin mappings (Standard/Premium + non-migrated Classic).
    pub fd_routes: Vec<FrontDoorRouteRecord>,
    /// Lowercased Public IP addresses belonging to third-party NVA firewalls (direct NICs or
    /// firewall-backed Load Balancers), used post-probe to filter unresponsive custom domains
    /// whose DNS routes through a blocking firewall.
    pub nva_firewall_ips: HashSet<String>,
    /// Application Gateway public frontend IPs, used to extend Front Door origins to the final backends.
    pub appgw_frontends: appgw_chain::AppGwFrontendIndex,
    /// Public IP inventory (kept so the final-destination classification can attribute public IPs
    /// to the tenant resources they belong to).
    pub pip_data: public_ip::PublicIpData,
}

/// Runs all public IP / FQDN exposure enumerators across the discovered subscriptions.
///
/// - Runs concurrent discovery branches; each starts its dependent ARM calls as soon as its ARG data arrives.
/// - Looks up NSG rules once the Public IP, Application Gateway, and PaaS discovery rows are available.
/// - Phase 2 correlates DNS, Front Door origins, NSGs, firewalls, Traffic Manager, Application Gateways,
///   PaaS services, and Direct Public IPs in memory, skipping firewalled/private-only resources and
///   emitting raw Public IPs strictly as fallback when no FQDN can be resolved.
///
/// Returns an empty output immediately when no subscription is in scope. Any discovery error
/// aborts the run (`try_join!` cancels the remaining branches).
pub async fn enumerate_all(ctx: &EnumerationContext) -> Result<EnumerationOutput> {
    if ctx.subscription_ids.is_empty() {
        return Ok(EnumerationOutput::default());
    }

    // Branch: Front Door ARG rows, then the ARM fan-out per profile.
    let front_door = async {
        let rows = front_door::fetch_front_door_arg_data(ctx).await?;
        Ok(front_door::fetch_front_door_arm_details(ctx, rows).await)
    };
    // The PaaS branch publishes its ARM firewall targets through this channel as soon as the
    // rows are known, so firewall checks overlap with the (slower) NSG lookup below.
    let (firewall_tx, firewall_rx) = tokio::sync::oneshot::channel();
    let paas = async {
        let (web, data) = paas::fetch_paas_rows(ctx).await?;
        let targets = paas::collect_arm_firewall_targets(&web, &data);
        firewall_tx
            .send(targets)
            .map_err(|_| std::io::Error::other("PaaS firewall worker stopped"))?;
        Ok((web, data))
    };
    // Public IPs plus the Load Balancer backend NIC lookup that depends on them.
    let public_ips = async {
        let mut data = public_ip::fetch_public_ip_data(ctx).await?;
        public_ip::fetch_lb_backend_nics(ctx, &mut data).await?;
        Ok(data)
    };
    // Branch: network resources. NSG rules can only be fetched selectively (just the NSGs that
    // matter) once every consumer of subnets/NICs has reported which NSGs it needs.
    let network = async {
        let (pip_data, appgw_rows, (paas_web_rows, paas_data_rows), subnet_to_nsg) = tokio::try_join!(
            public_ips,
            app_gateway::fetch_app_gateways(ctx),
            paas,
            firewall::fetch_subnet_nsg_map(ctx),
        )?;
        let mut needed_nsgs = HashSet::new();
        public_ip::collect_needed_nsg_ids(&pip_data, &subnet_to_nsg, &mut needed_nsgs);
        app_gateway::collect_needed_nsg_ids(&appgw_rows, &subnet_to_nsg, &mut needed_nsgs);
        paas::collect_needed_nsg_ids(&paas_web_rows, &subnet_to_nsg, &mut needed_nsgs);
        let nsg_index = firewall::fetch_nsg_index(ctx, subnet_to_nsg, &needed_nsgs).await?;
        Ok((
            pip_data,
            appgw_rows,
            paas_web_rows,
            paas_data_rows,
            nsg_index,
        ))
    };
    // Branch: probe the PaaS firewalls over ARM as soon as their targets arrive.
    let paas_firewalls = async {
        let targets = firewall_rx
            .await
            .map_err(|_| std::io::Error::other("PaaS firewall target discovery stopped"))?;
        Ok(firewall::check_arm_firewalls(Arc::clone(&ctx.client), targets).await)
    };
    let (
        dns_index,
        fd_raw,
        (pip_data, appgw_rows, paas_web_rows, paas_data_rows, nsg_index),
        firewall_decisions,
    ) = tokio::try_join!(
        // Poll discovery first so its original error wins over the closed channel.
        biased;
        dns::build_dns_index(Arc::clone(&ctx.client), &ctx.subscription_ids),
        front_door,
        network,
        paas_firewalls,
    )?;

    // Phase 2: In-memory correlation, firewall filtering, and FQDN-first resolution.
    let fd = front_door::process_front_doors(ctx, fd_raw, &dns_index);
    let paas_res = paas::process_paas_rows(
        ctx,
        paas_web_rows,
        paas_data_rows,
        &dns_index,
        &firewall_decisions,
        &nsg_index,
    );
    // Index the gateway public frontends for the later Front Door -> gateway chain correlation
    // before `process_app_gateways` consumes the rows.
    let appgw_frontends = appgw_chain::AppGwFrontendIndex::from_rows(&appgw_rows, &pip_data);
    let appgw = app_gateway::process_app_gateways(
        ctx,
        appgw_rows,
        &pip_data,
        &dns_index,
        &paas_res.traffic_manager_index,
        &fd.origin_index,
        &nsg_index,
    );

    // Combine Public IP resource IDs claimed by Application Gateways and PaaS services (APIM, Bastion)
    // so Direct Public IP enumeration never emits duplicate bare-IP records for them.
    let mut claimed_pip_ids = appgw.claimed_pip_ids;
    claimed_pip_ids.extend(paas_res.claimed_pip_ids);

    let direct_pips = public_ip::enumerate_direct_public_ips(
        ctx,
        &pip_data,
        &dns_index,
        &paas_res.traffic_manager_index,
        &nsg_index,
        &claimed_pip_ids,
        &paas_res.claimed_ip_addrs,
    );

    let nva_firewall_ips = public_ip::collect_nva_firewall_public_ips(&pip_data);

    // Reuse the Front Door record vector as the accumulator (usually the largest one).
    let mut combined = fd.records;
    combined.reserve(appgw.records.len() + paas_res.records.len() + direct_pips.len());
    combined.extend(appgw.records);
    combined.extend(paas_res.records);
    combined.extend(direct_pips);

    deduplicate_and_sort(&mut combined);
    Ok(EnumerationOutput {
        records: combined,
        fd_routes: fd.fd_routes,
        nva_firewall_ips,
        appgw_frontends,
        pip_data,
    })
}

/// Sorts records by subscription (display name, ID), resource group, resource kind and name,
/// endpoint kind, endpoint and resource ID (all case-insensitive), then drops repeats of the same
/// (category, endpoint, resource) keeping the first one.
///
/// Category and Public IP break the remaining ties: direct Public IPs are produced in hash-map
/// order, so without them a resource reached through two addresses under one name would keep a
/// different address from run to run.
///
/// Sort keys are computed once per record (`sort_by_cached_key`) instead of per comparison.
fn deduplicate_and_sort(records: &mut Vec<ExposureRecord>) {
    records.sort_by_cached_key(|r| {
        let sub_label = r
            .subscription_name
            .as_deref()
            .unwrap_or(&r.subscription_id)
            .to_ascii_lowercase();
        (
            sub_label,
            r.subscription_id.to_ascii_lowercase(),
            r.resource_group.to_ascii_lowercase(),
            r.resource_kind.to_ascii_lowercase(),
            r.resource_name.to_ascii_lowercase(),
            r.endpoint_kind,
            r.endpoint.to_ascii_lowercase(),
            normalize_resource_id(&r.resource_id),
            r.category,
            r.public_ip.clone(),
        )
    });

    let mut seen = HashSet::with_capacity(records.len());
    records.retain(|r| {
        seen.insert((
            r.category,
            r.endpoint.to_ascii_lowercase(),
            normalize_resource_id(&r.resource_id),
        ))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EndpointKind, ExposureCategory};

    /// A minimal PaaS record; the endpoint doubles as resource name.
    fn rec(sub_name: &str, rg: &str, kind: &str, ep: &str) -> ExposureRecord {
        ExposureRecord {
            endpoint: ep.to_owned(),
            endpoint_kind: EndpointKind::Fqdn,
            fqdn: Some(ep.to_owned()),
            fqdn_source: Some("test".to_owned()),
            public_ip: None,
            port: Some("TCP:443".to_owned()),
            category: ExposureCategory::PaasPublicEndpoint,
            subscription_id: format!("id-{sub_name}"),
            subscription_name: Some(sub_name.to_owned()),
            resource_group: rg.to_owned(),
            resource_type: kind.to_owned(),
            resource_kind: kind.to_owned(),
            resource_name: ep.to_owned(),
            resource_id: format!(
                "/subscriptions/{sub_name}/resourceGroups/{rg}/providers/{kind}/{ep}"
            ),
            details: None,
            tls: None,
            backed_by_nva_firewall: false,
        }
    }

    #[test]
    fn keeps_the_same_public_ip_of_a_duplicate_endpoint_whatever_the_input_order() {
        let with_ip = |ip: &str| {
            let mut record = rec("Sub-A", "rg-a", "Microsoft.Web/sites", "a.contoso.com");
            record.public_ip = Some(ip.to_owned());
            record
        };
        for ips in [
            ["198.51.100.1", "198.51.100.2"],
            ["198.51.100.2", "198.51.100.1"],
        ] {
            let mut records = ips.map(with_ip).to_vec();
            deduplicate_and_sort(&mut records);
            assert_eq!(records, [with_ip("198.51.100.1")]);
        }
    }

    #[test]
    fn sorts_by_subscription_then_resource_group_then_resource_kind() {
        let mut records = vec![
            rec("Sub-B", "rg-a", "Microsoft.Web/sites", "b.contoso.com"),
            rec(
                "Sub-A",
                "rg-z",
                "Microsoft.KeyVault/vaults",
                "az.contoso.com",
            ),
            rec("Sub-A", "rg-a", "Microsoft.Web/sites", "aw.contoso.com"),
            rec(
                "Sub-A",
                "rg-a",
                "Microsoft.KeyVault/vaults",
                "ak.contoso.com",
            ),
        ];

        deduplicate_and_sort(&mut records);

        let order: Vec<&str> = records.iter().map(|r| r.endpoint.as_str()).collect();
        assert_eq!(
            order,
            vec![
                "ak.contoso.com",
                "aw.contoso.com",
                "az.contoso.com",
                "b.contoso.com",
            ]
        );
    }
}
