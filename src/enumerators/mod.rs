//! Coordinator for all Azure public IP and FQDN exposure enumerators.
//!
//! Enumeration runs in three pipelined phases to minimize wall-clock time across hundreds
//! of subscriptions while staying well within Azure Resource Graph and ARM throttling limits:
//! - **Phase 1a**: All fast Azure Resource Graph queries + Public DNS zone listing run concurrently.
//! - **Phase 1b**: All ARM REST subresource fan-outs (Front Door custom domains/origins/routes/rule
//!   sets and PaaS firewalls) run in parallel with the targeted NSG rules lookup.
//! - **Phase 2**: In-memory correlation, firewall/NSG filtering, FQDN-first resolution, and deduplication.

pub mod app_gateway;
pub mod dns;
pub mod firewall;
pub mod front_door;
pub mod paas;
pub mod public_ip;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::azure::ArmClient;
use crate::azure::subscriptions::Subscription;
use crate::error::Result;
use crate::model::{ExposureRecord, FrontDoorRouteRecord, normalize_resource_id};

/// Shared context passed to all exposure enumerators.
#[derive(Debug, Clone)]
pub struct EnumerationContext {
    pub client: Arc<ArmClient>,
    pub subscription_ids: Arc<Vec<String>>,
    pub subscription_names: Arc<HashMap<String, String>>,
}

impl EnumerationContext {
    pub fn new(client: Arc<ArmClient>, subscriptions: Vec<Subscription>) -> Self {
        let subscription_ids = subscriptions
            .iter()
            .map(|s| s.subscription_id.clone())
            .collect();
        let subscription_names = subscriptions
            .iter()
            .map(|s| (s.subscription_id.to_ascii_lowercase(), s.display_name.clone()))
            .collect();

        Self {
            client,
            subscription_ids: Arc::new(subscription_ids),
            subscription_names: Arc::new(subscription_names),
        }
    }

    pub fn subscription_name(&self, subscription_id: &str) -> Option<String> {
        self.subscription_names
            .get(&subscription_id.to_ascii_lowercase())
            .cloned()
    }
}

/// Combined output of Azure control-plane enumeration.
pub struct EnumerationOutput {
    pub records: Vec<ExposureRecord>,
    /// Detailed Azure Front Door FQDN -> Route / RuleSet -> Origin mappings (Standard/Premium + non-migrated Classic).
    pub fd_routes: Vec<FrontDoorRouteRecord>,
    /// Lowercased Public IP addresses belonging to third-party NVA firewalls (direct NICs or
    /// firewall-backed Load Balancers), used post-probe to filter unresponsive custom domains
    /// whose DNS routes through a blocking firewall.
    pub nva_firewall_ips: HashSet<String>,
}

/// Runs all public IP / FQDN exposure enumerators across the discovered subscriptions.
///
/// - Runs concurrent discovery branches; each starts its dependent ARM calls as soon as its ARG data arrives.
/// - Looks up NSG rules once the Public IP, Application Gateway, and PaaS discovery rows are available.
/// - Phase 2 correlates DNS, Front Door origins, NSGs, firewalls, Traffic Manager, Application Gateways,
///   PaaS services, and Direct Public IPs in memory, skipping firewalled/private-only resources and
///   emitting raw Public IPs strictly as fallback when no FQDN can be resolved.
pub async fn enumerate_all(ctx: &EnumerationContext) -> Result<EnumerationOutput> {
    if ctx.subscription_ids.is_empty() {
        return Ok(EnumerationOutput {
            records: Vec::new(),
            fd_routes: Vec::new(),
            nva_firewall_ips: HashSet::new(),
        });
    }

    let front_door = async {
        let rows = front_door::fetch_front_door_arg_data(ctx).await?;
        Ok(front_door::fetch_front_door_arm_details(ctx, rows).await)
    };
    let (firewall_tx, firewall_rx) = tokio::sync::oneshot::channel();
    let paas = async {
        let (web, data) = paas::fetch_paas_rows(ctx).await?;
        let targets = paas::collect_arm_firewall_targets(&web, &data);
        firewall_tx
            .send(targets)
            .map_err(|_| std::io::Error::other("PaaS firewall worker stopped"))?;
        Ok((web, data))
    };
    let public_ips = async {
        let mut data = public_ip::fetch_public_ip_data(ctx).await?;
        public_ip::fetch_lb_backend_nics(ctx, &mut data).await?;
        Ok(data)
    };
    let network = async {
        let (pip_data, appgw_rows, (paas_web_rows, paas_data_rows), subnet_to_nsg) =
            tokio::try_join!(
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
        Ok((pip_data, appgw_rows, paas_web_rows, paas_data_rows, nsg_index))
    };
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
    let fd_routes = fd.fd_routes;

    let mut combined = Vec::with_capacity(
        fd.records.len()
            + appgw.records.len()
            + paas_res.records.len()
            + direct_pips.len(),
    );
    combined.extend(fd.records);
    combined.extend(appgw.records);
    combined.extend(paas_res.records);
    combined.extend(direct_pips);

    deduplicate_and_sort(&mut combined);
    Ok(EnumerationOutput {
        records: combined,
        fd_routes,
        nva_firewall_ips,
    })
}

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
        )
    });

    let mut seen = HashSet::new();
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

    fn rec(sub_name: &str, rg: &str, kind: &str, ep: &str) -> ExposureRecord {
        ExposureRecord {
            endpoint: ep.to_owned(),
            endpoint_kind: EndpointKind::Fqdn,
            fqdn: Some(ep.to_owned()),
            fqdn_source: Some("test".to_owned()),
            public_ip: None,
            port: Some("TCP:443".to_owned()),
            category: ExposureCategory::PaasPublicEndpoint,
            tenant_id: None,
            subscription_id: format!("id-{sub_name}"),
            subscription_name: Some(sub_name.to_owned()),
            resource_group: rg.to_owned(),
            resource_type: kind.to_owned(),
            resource_kind: kind.to_owned(),
            resource_name: ep.to_owned(),
            resource_id: format!("/subscriptions/{sub_name}/resourceGroups/{rg}/providers/{kind}/{ep}"),
            location: None,
            details: None,
            tls: None,
            backed_by_nva_firewall: false,
        }
    }

    #[test]
    fn sorts_by_subscription_then_resource_group_then_resource_kind() {
        let mut records = vec![
            rec("Sub-B", "rg-a", "Microsoft.Web/sites", "b.contoso.com"),
            rec("Sub-A", "rg-z", "Microsoft.KeyVault/vaults", "az.contoso.com"),
            rec("Sub-A", "rg-a", "Microsoft.Web/sites", "aw.contoso.com"),
            rec("Sub-A", "rg-a", "Microsoft.KeyVault/vaults", "ak.contoso.com"),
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
