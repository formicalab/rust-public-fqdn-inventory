//! Application Gateway backend health (opt-in via `--backend-health`).
//!
//! `Matched` in the chain status only says that the gateway *configuration* leads to a backend. The
//! real state of each backend comes from the gateway's health probes, which Azure exposes through
//! the `backendhealth` action (a long-running POST). This module queries it once per gateway that
//! sits behind Front Door and attaches an aggregated verdict (`2 Healthy, 1 Unhealthy`) to every
//! chain row, keyed by backend pool + HTTP setting.
//!
//! The action is **not** part of the `Reader` role (it needs
//! `Microsoft.Network/applicationGateways/backendhealth/action`, e.g. *Network Contributor*), so a
//! `403` is expected on read-only accounts and is reported in the column instead of failing the
//! run.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use serde::Deserialize;

use crate::enumerators::EnumerationContext;
use crate::error::AppError;
use crate::model::{FrontDoorRouteRecord, normalize_resource_id};
use crate::pool::collect_bounded;

const API_VERSION: &str = "2024-05-01";
/// Gateways queried at once (each call runs the gateway's probes, which can take a while).
const MAX_PARALLEL_GATEWAYS: usize = 8;
/// How long one `backendhealth` operation may run before it is reported as timed out.
const MAX_WAIT: Duration = Duration::from_secs(180);

// ---------------------------------------------------------------------------------------------
// Response model (only the fields that are needed)
// ---------------------------------------------------------------------------------------------

/// Body of the `backendhealth` result.
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct BackendHealthReport {
    #[serde(default)]
    backend_address_pools: Vec<PoolHealth>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PoolHealth {
    backend_address_pool: Option<ResourceRef>,
    #[serde(default)]
    backend_http_settings_collection: Vec<SettingsHealth>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingsHealth {
    backend_http_settings: Option<ResourceRef>,
    #[serde(default)]
    servers: Vec<ServerHealth>,
}

#[derive(Debug, Deserialize)]
struct ResourceRef {
    id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ServerHealth {
    /// `Healthy`, `Unhealthy`, `Unknown` or `Draining`.
    health: Option<String>,
}

// ---------------------------------------------------------------------------------------------
// Aggregation
// ---------------------------------------------------------------------------------------------

/// Number of backend servers per health state for one pool + HTTP setting.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Counts {
    healthy: usize,
    unhealthy: usize,
    unknown: usize,
    draining: usize,
}

impl Counts {
    /// Renders the non-zero counts, e.g. `2 Healthy, 1 Unhealthy`.
    fn describe(&self) -> String {
        let parts: Vec<String> = [
            (self.healthy, "Healthy"),
            (self.unhealthy, "Unhealthy"),
            (self.unknown, "Unknown"),
            (self.draining, "Draining"),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, label)| format!("{n} {label}"))
        .collect();
        if parts.is_empty() {
            "No servers".to_owned()
        } else {
            parts.join(", ")
        }
    }
}

/// Last path segment of an ARM resource ID, lowercased (pool / settings names are matched
/// case-insensitively).
fn leaf_lower(id: &str) -> String {
    id.rsplit('/').next().unwrap_or(id).to_ascii_lowercase()
}

/// Folds a `backendhealth` report into per-(pool, settings) counts.
fn aggregate(report: &BackendHealthReport) -> HashMap<(String, String), Counts> {
    let mut out: HashMap<(String, String), Counts> = HashMap::new();
    for pool in &report.backend_address_pools {
        let Some(pool_id) = pool
            .backend_address_pool
            .as_ref()
            .and_then(|r| r.id.as_deref())
        else {
            continue;
        };
        for settings in &pool.backend_http_settings_collection {
            let Some(settings_id) = settings
                .backend_http_settings
                .as_ref()
                .and_then(|r| r.id.as_deref())
            else {
                continue;
            };
            let counts = out
                .entry((leaf_lower(pool_id), leaf_lower(settings_id)))
                .or_default();
            for server in &settings.servers {
                match server
                    .health
                    .as_deref()
                    .map(str::to_ascii_lowercase)
                    .as_deref()
                {
                    Some("healthy") => counts.healthy += 1,
                    Some("unhealthy") => counts.unhealthy += 1,
                    Some("draining") => counts.draining += 1,
                    _ => counts.unknown += 1,
                }
            }
        }
    }
    out
}

/// Outcome of the health query of one gateway.
#[derive(Debug)]
enum GatewayHealth {
    /// Per (pool, settings) counts.
    Report(HashMap<(String, String), Counts>),
    /// Why no data is available (shown in the column).
    Unavailable(String),
}

/// Health of every queried gateway, keyed by lowercased gateway resource ID.
#[derive(Debug, Default)]
pub struct HealthMap {
    gateways: HashMap<String, GatewayHealth>,
}

// ---------------------------------------------------------------------------------------------
// Query and application
// ---------------------------------------------------------------------------------------------

/// Queries the backend health of `gateway_ids` (ARM resource IDs, duplicates ignored) with a small
/// bounded parallelism. Never fails: every problem becomes an `Unavailable (...)` entry.
pub async fn fetch_backend_health(ctx: &EnumerationContext, gateway_ids: Vec<String>) -> HealthMap {
    let started = Instant::now();
    let mut ids = gateway_ids;
    ids.sort_unstable_by_key(|id| id.to_ascii_lowercase());
    ids.dedup_by_key(|id| id.to_ascii_lowercase());
    if ids.is_empty() {
        return HealthMap::default();
    }

    let jobs = ids.into_iter().map(|id| {
        let client = Arc::clone(&ctx.client);
        async move {
            let path = format!("{id}/backendhealth?api-version={API_VERSION}");
            let result = client
                .post_long_running::<BackendHealthReport>(&path, MAX_WAIT)
                .await;
            (id, result)
        }
    });

    let mut map = HealthMap::default();
    let mut unavailable = 0usize;
    for (id, result) in collect_bounded(jobs, MAX_PARALLEL_GATEWAYS).await {
        let health = match result {
            Ok(report) => GatewayHealth::Report(aggregate(&report)),
            Err(err) => {
                unavailable += 1;
                GatewayHealth::Unavailable(describe_error(&err))
            }
        };
        map.gateways.insert(normalize_resource_id(&id), health);
    }
    eprintln!(
        "Queried backend health of {} Application Gateway(s) ({unavailable} unavailable) in {:.2}s.",
        map.gateways.len(),
        started.elapsed().as_secs_f64()
    );
    map
}

/// Short, user-facing reason for a failed health query.
fn describe_error(err: &AppError) -> String {
    match err {
        AppError::AzureApi { status, .. } if *status == StatusCode::FORBIDDEN => {
            "Unavailable (no permission: needs Microsoft.Network/applicationGateways/backendhealth/action)"
                .to_owned()
        }
        AppError::AzureApi { status, .. } => format!("Unavailable (HTTP {})", status.as_u16()),
        other => format!("Unavailable ({other})"),
    }
}

/// Writes the aggregated health onto every chain row that has a backend pool.
///
/// Rows of gateways missing from `health`, or whose pool/settings pair is absent from the report
/// (for example a pool without probes), get `No data`.
pub fn apply_backend_health(rows: &mut [FrontDoorRouteRecord], health: &HealthMap) {
    if health.gateways.is_empty() {
        return;
    }
    for row in rows.iter_mut() {
        let (Some(gateway_id), Some(pool)) = (
            row.appgw.gateway_id.as_deref(),
            row.appgw.backend_pool.as_deref(),
        ) else {
            continue;
        };
        let Some(gateway) = health.gateways.get(&normalize_resource_id(gateway_id)) else {
            continue;
        };
        row.appgw.backend_health = Some(match gateway {
            GatewayHealth::Unavailable(reason) => reason.clone(),
            GatewayHealth::Report(by_pool) => {
                // `backend_settings` reads `name (Https:443, ...)`; only the name is the key.
                let settings = row
                    .appgw
                    .backend_settings
                    .as_deref()
                    .map(|s| s.split(" (").next().unwrap_or(s).to_ascii_lowercase())
                    .unwrap_or_default();
                by_pool
                    .get(&(pool.to_ascii_lowercase(), settings))
                    .map(Counts::describe)
                    .unwrap_or_else(|| "No data".to_owned())
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppGwChain;

    /// Shape documented for the `backendhealth` action.
    const REPORT: &str = r#"{
        "backendAddressPools": [
          { "backendAddressPool": { "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/gw/backendAddressPools/PoolA" },
            "backendHttpSettingsCollection": [
              { "backendHttpSettings": { "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/gw/backendHttpSettingsCollection/set1" },
                "servers": [
                  { "address": "10.0.0.4", "health": "Healthy" },
                  { "address": "10.0.0.5", "health": "Unhealthy", "healthProbeLog": "timeout" },
                  { "address": "10.0.0.6", "health": "Healthy" }
                ] },
              { "backendHttpSettings": { "id": "/x/backendHttpSettingsCollection/set2" },
                "servers": [] }
            ] }
        ] }"#;

    fn row(gateway: &str, pool: &str, settings: &str) -> FrontDoorRouteRecord {
        let mut r = crate::model::test_support::front_door_row();
        r.appgw = AppGwChain {
            gateway_id: Some(gateway.to_owned()),
            backend_pool: Some(pool.to_owned()),
            backend_settings: Some(settings.to_owned()),
            ..AppGwChain::default()
        };
        r
    }

    #[test]
    fn aggregates_server_states_per_pool_and_settings() {
        let report: BackendHealthReport = serde_json::from_str(REPORT).unwrap();
        let by_pool = aggregate(&report);
        let counts = &by_pool[&("poola".to_owned(), "set1".to_owned())];
        assert_eq!(
            counts,
            &Counts {
                healthy: 2,
                unhealthy: 1,
                unknown: 0,
                draining: 0
            }
        );
        assert_eq!(counts.describe(), "2 Healthy, 1 Unhealthy");
        assert_eq!(
            by_pool[&("poola".to_owned(), "set2".to_owned())].describe(),
            "No servers"
        );
    }

    #[test]
    fn applies_health_to_rows_case_insensitively_and_reports_gaps() {
        let report: BackendHealthReport = serde_json::from_str(REPORT).unwrap();
        let mut map = HealthMap::default();
        map.gateways.insert(
            "/subscriptions/s/resourcegroups/rg/providers/microsoft.network/applicationgateways/gw"
                .to_owned(),
            GatewayHealth::Report(aggregate(&report)),
        );
        map.gateways.insert(
            "/subscriptions/s/resourcegroups/rg/providers/microsoft.network/applicationgateways/denied".to_owned(),
            GatewayHealth::Unavailable("Unavailable (HTTP 500)".to_owned()),
        );
        let gw =
            "/subscriptions/S/resourceGroups/RG/providers/Microsoft.Network/applicationGateways/GW";
        let denied = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/denied";
        let mut rows = vec![
            row(gw, "poolA", "SET1 (Https:443)"),
            row(gw, "poolA", "unknown-settings (Https:443)"),
            row(denied, "poolA", "set1 (Https:443)"),
            row("/not/queried", "poolA", "set1 (Https:443)"),
        ];
        apply_backend_health(&mut rows, &map);
        assert_eq!(
            rows[0].appgw.backend_health.as_deref(),
            Some("2 Healthy, 1 Unhealthy")
        );
        assert_eq!(rows[1].appgw.backend_health.as_deref(), Some("No data"));
        assert_eq!(
            rows[2].appgw.backend_health.as_deref(),
            Some("Unavailable (HTTP 500)")
        );
        assert_eq!(rows[3].appgw.backend_health, None);
    }

    #[test]
    fn forbidden_is_reported_as_a_missing_permission() {
        let err = AppError::AzureApi {
            status: StatusCode::FORBIDDEN,
            url: "u".to_owned(),
            body: String::new(),
        };
        assert!(describe_error(&err).contains("backendhealth/action"));
    }
}
