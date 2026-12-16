//! PaaS public endpoint enumerator covering web, compute, API, edge, data, analytics,
//! AI/ML, IoT, and messaging services across the tenant.
//!
//! Uses two compact Azure Resource Graph (ARG) queries that project only endpoint and
//! inline network-filter properties, then combines inline firewall predicates with
//! concurrent ARM firewall/access-restriction results from [`crate::enumerators::firewall`]
//! and subnet NSGs for VNet-injected services (such as External-mode APIM).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

use serde::Deserialize;
use serde_json::Value;

use crate::azure::resource_graph;
use crate::enumerators::EnumerationContext;
use crate::enumerators::dns::DnsIndex;
use crate::enumerators::firewall::{
    ArmFirewallTarget, FirewallDecision, NsgIndex, aks_allows_internet, batch_allows_internet,
    container_app_allows_internet, cosmos_allows_internet, event_grid_allows_internet,
    iothub_allows_internet, kusto_allows_internet, search_allows_internet,
};
use crate::error::Result;
use crate::model::{
    EndpointKind, ExposureCategory, ExposureRecord, format_proto_port, format_resource_kind,
    is_non_public_ip, normalize_fqdn, normalize_resource_id,
};

/// ARG query for web, compute, API, CDN, Bastion, and Traffic Manager PaaS resources.
const PAAS_WEB_COMPUTE_KQL: &str = r#"
resources
| where type in~ (
    'microsoft.web/sites',
    'microsoft.web/sites/slots',
    'microsoft.web/hostingenvironments',
    'microsoft.web/staticsites',
    'microsoft.app/containerapps',
    'microsoft.app/managedenvironments',
    'microsoft.apimanagement/service',
    'microsoft.containerservice/managedclusters',
    'microsoft.containerinstance/containergroups',
    'microsoft.network/trafficmanagerprofiles',
    'microsoft.network/bastionhosts',
    'microsoft.cdn/profiles/endpoints',
    'microsoft.servicefabric/clusters',
    'microsoft.dashboard/grafana',
    'microsoft.batch/batchaccounts',
    'microsoft.communication/communicationservices'
)
| project
    id,
    name,
    type,
    kind,
    subscriptionId,
    tenantId,
    resourceGroup,
    location,
    properties = pack(
        'publicNetworkAccess', properties.publicNetworkAccess,
        'state', properties.state,
        'hostingEnvironmentProfile', properties.hostingEnvironmentProfile,
        'internalLoadBalancingMode', properties.internalLoadBalancingMode,
        'defaultHostName', properties.defaultHostName,
        'hostNames', properties.hostNames,
        'defaultHostname', properties.defaultHostname,
        'customDomains', properties.customDomains,
        'managedEnvironmentId', properties.managedEnvironmentId,
        'environmentId', properties.environmentId,
        'vnetConfiguration', properties.vnetConfiguration,
        'configuration', pack('ingress', properties.configuration.ingress),
        'virtualNetworkType', properties.virtualNetworkType,
        'virtualNetworkConfiguration', properties.virtualNetworkConfiguration,
        'publicIPAddresses', properties.publicIPAddresses,
        'publicIpAddressId', properties.publicIpAddressId,
        'hostnameConfigurations', properties.hostnameConfigurations,
        'gatewayUrl', properties.gatewayUrl,
        'developerPortalUrl', properties.developerPortalUrl,
        'developerPortalStatus', properties.developerPortalStatus,
        'apiServerAccessProfile', properties.apiServerAccessProfile,
        'fqdn', properties.fqdn,
        'ipAddress', properties.ipAddress,
        'instanceView', pack('state', properties.instanceView.state),
        'profileStatus', properties.profileStatus,
        'dnsConfig', properties.dnsConfig,
        'endpoints', properties.endpoints,
        'dnsName', properties.dnsName,
        'ipConfigurations', properties.ipConfigurations,
        'hostName', properties.hostName,
        'resourceState', properties.resourceState,
        'managementEndpoint', properties.managementEndpoint,
        'endpoint', properties.endpoint,
        'accountEndpoint', properties.accountEndpoint,
        'networkProfile', properties.networkProfile
    )
"#;

/// ARG query for data, analytics, AI/ML, IoT, configuration, and messaging PaaS resources.
/// Pre-filters resources whose inline `publicNetworkAccess` or `defaultAction` already blocks public access.
const PAAS_DATA_SERVICES_KQL: &str = r#"
resources
| where type in~ (
    'microsoft.storage/storageaccounts',
    'microsoft.keyvault/vaults',
    'microsoft.containerregistry/registries',
    'microsoft.appconfiguration/configurationstores',
    'microsoft.sql/servers',
    'microsoft.sql/managedinstances',
    'microsoft.dbforpostgresql/flexibleservers',
    'microsoft.dbforpostgresql/servers',
    'microsoft.dbformysql/flexibleservers',
    'microsoft.dbformysql/servers',
    'microsoft.documentdb/databaseaccounts',
    'microsoft.documentdb/mongoclusters',
    'microsoft.cache/redis',
    'microsoft.cache/redisenterprise',
    'microsoft.cognitiveservices/accounts',
    'microsoft.search/searchservices',
    'microsoft.signalrservice/signalr',
    'microsoft.signalrservice/webpubsub',
    'microsoft.servicebus/namespaces',
    'microsoft.eventhub/namespaces',
    'microsoft.relay/namespaces',
    'microsoft.eventgrid/topics',
    'microsoft.eventgrid/domains',
    'microsoft.eventgrid/namespaces',
    'microsoft.devices/iothubs',
    'microsoft.databricks/workspaces',
    'microsoft.synapse/workspaces',
    'microsoft.kusto/clusters',
    'microsoft.hdinsight/clusters',
    'microsoft.machinelearningservices/workspaces/onlineendpoints',
    'microsoft.purview/accounts'
)
| where tostring(properties.publicNetworkAccess) !~ 'Disabled'
    and tostring(properties.publicNetworkAccess) !~ 'SecuredByPerimeter'
    and tostring(properties.network.publicNetworkAccess) !~ 'Disabled'
    and isempty(properties.network.delegatedSubnetResourceId)
    and isempty(properties.subnetId)
    and tostring(properties.networkAcls.defaultAction) !~ 'Deny'
    and tostring(properties.networkACLs.defaultAction) !~ 'Deny'
    and tostring(properties.networkRuleSet.defaultAction) !~ 'Deny'
| project
    id,
    name,
    type,
    kind,
    subscriptionId,
    tenantId,
    resourceGroup,
    location,
    properties = pack(
        'customDomain', properties.customDomain,
        'primaryEndpoints', pack('web', properties.primaryEndpoints.web, 'blob', properties.primaryEndpoints.blob),
        'vaultUri', properties.vaultUri,
        'loginServer', properties.loginServer,
        'fullyQualifiedDomainName', properties.fullyQualifiedDomainName,
        'publicDataEndpointEnabled', properties.publicDataEndpointEnabled,
        'documentEndpoint', properties.documentEndpoint,
        'connectionString', properties.connectionString,
        'isVirtualNetworkFilterEnabled', properties.isVirtualNetworkFilterEnabled,
        'ipRules', properties.ipRules,
        'networkRuleSet', properties.networkRuleSet,
        'networkRuleSets', properties.networkRuleSets,
        'ipFilterRules', properties.ipFilterRules,
        'inboundIpRules', properties.inboundIpRules,
        'allowedIpRangeList', properties.allowedIpRangeList,
        'hostName', properties.hostName,
        'endpoint', properties.endpoint,
        'endpoints', properties.endpoints,
        'serviceBusEndpoint', properties.serviceBusEndpoint,
        'workspaceUrl', properties.workspaceUrl,
        'connectivityEndpoints', properties.connectivityEndpoints,
        'networkProperties', properties.networkProperties,
        'uri', properties.uri,
        'dataIngestionUri', properties.dataIngestionUri,
        'scoringUri', properties.scoringUri,
        'hasPrivateEndpoint', array_length(properties.privateEndpointConnections) > 0,
        'hasIgnoredAclRules', (
            tostring(properties.networkAcls.defaultAction) =~ 'Allow'
            and (
                array_length(properties.networkAcls.ipRules) > 0
                or array_length(properties.networkAcls.virtualNetworkRules) > 0
            )
        )
    )
"#;

/// Maps backend targets (Public IP resource IDs, hostnames, IPs) to Traffic Manager FQDNs.
#[derive(Debug, Default)]
pub struct TrafficManagerIndex {
    resource_id_to_fqdns: HashMap<String, BTreeSet<String>>,
    host_to_fqdns: HashMap<String, BTreeSet<String>>,
}

impl TrafficManagerIndex {
    fn insert_resource_target(&mut self, resource_id: &str, tm_fqdn: &str) {
        let id = normalize_resource_id(resource_id);
        if !id.is_empty()
            && let Some(fqdn) = normalize_fqdn(tm_fqdn)
        {
            self.resource_id_to_fqdns.entry(id).or_default().insert(fqdn);
        }
    }

    fn insert_host_target(&mut self, host_or_ip: &str, tm_fqdn: &str) {
        if let (Some(target), Some(fqdn)) =
            (normalize_fqdn(host_or_ip), normalize_fqdn(tm_fqdn))
        {
            self.host_to_fqdns.entry(target).or_default().insert(fqdn);
        }
    }

    pub fn fqdns_for_resource_id(&self, resource_id: &str) -> Vec<String> {
        self.resource_id_to_fqdns
            .get(&normalize_resource_id(resource_id))
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn fqdns_for_host(&self, host_or_ip: &str) -> Vec<String> {
        normalize_fqdn(host_or_ip)
            .and_then(|h| self.host_to_fqdns.get(&h))
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }
}

#[derive(Debug)]
pub struct PaasDiscovery {
    pub records: Vec<ExposureRecord>,
    pub traffic_manager_index: TrafficManagerIndex,
    /// Public IP addresses (lowercased) owned by PaaS services (e.g. APIM, ACI) so the Direct
    /// Public IP enumerator does not emit duplicate bare-IP records for them.
    pub claimed_ip_addrs: HashSet<String>,
    /// Public IP ARM resource IDs (lowercased) owned by PaaS services (e.g. Bastion, APIM)
    /// so the Direct Public IP enumerator does not duplicate or leak them.
    pub claimed_pip_ids: HashSet<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PaasRow {
    id: String,
    name: String,
    #[serde(rename = "type")]
    resource_type: String,
    #[serde(default)]
    kind: Option<String>,
    subscription_id: String,
    tenant_id: Option<String>,
    resource_group: String,
    location: Option<String>,
    #[serde(default)]
    properties: Value,
}

/// Fetches raw PaaS rows via two compact Resource Graph queries run concurrently.
pub async fn fetch_paas_rows(ctx: &EnumerationContext) -> Result<(Vec<Value>, Vec<Value>)> {
    tokio::try_join!(
        resource_graph::query_all(
            &ctx.client,
            &ctx.subscription_ids,
            "paas_web_compute",
            PAAS_WEB_COMPUTE_KQL
        ),
        resource_graph::query_all(
            &ctx.client,
            &ctx.subscription_ids,
            "paas_data_services",
            PAAS_DATA_SERVICES_KQL
        ),
    )
}

/// Collects NSG IDs attached to subnets of External-VNet API Management instances.
pub fn collect_needed_nsg_ids(
    web_compute_rows: &[Value],
    subnet_to_nsg: &HashMap<String, String>,
    out: &mut HashSet<String>,
) {
    for val in web_compute_rows {
        if val
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("microsoft.apimanagement/service"))
            && val
                .pointer("/properties/virtualNetworkType")
                .and_then(Value::as_str)
                .is_some_and(|v| v.eq_ignore_ascii_case("External"))
            && let Some(subnet_id) = val
                .pointer("/properties/virtualNetworkConfiguration/subnetResourceId")
                .and_then(Value::as_str)
            && let Some(nsg_id) = subnet_to_nsg.get(&normalize_resource_id(subnet_id))
        {
            out.insert(nsg_id.clone());
        }
    }
}

/// Collects the PaaS resources whose firewall/access-restriction configs must be queried via ARM REST.
pub fn collect_arm_firewall_targets(
    web_compute_rows: &[Value],
    data_service_rows: &[Value],
) -> Vec<ArmFirewallTarget> {
    let internal_ases = collect_internal_ase_ids(web_compute_rows);
    let mut targets = Vec::new();
    for val in web_compute_rows.iter().chain(data_service_rows.iter()) {
        let Some(id) = val.get("id").and_then(Value::as_str) else {
            continue;
        };
        let Some(rtype) = val.get("type").and_then(Value::as_str) else {
            continue;
        };
        let lower = rtype.to_ascii_lowercase();
        let needs_arm_check = match lower.as_str() {
            "microsoft.web/sites" | "microsoft.web/sites/slots" => {
                let props = val.get("properties");
                let disabled = props.is_some_and(is_public_access_disabled);
                let in_internal_ase = props
                    .and_then(|p| p.pointer("/hostingEnvironmentProfile/id"))
                    .and_then(Value::as_str)
                    .is_some_and(|ase_id| internal_ases.contains(&normalize_resource_id(ase_id)));
                !disabled && !in_internal_ase
            }
            "microsoft.sql/servers"
            | "microsoft.synapse/workspaces"
            | "microsoft.dbforpostgresql/flexibleservers"
            | "microsoft.dbforpostgresql/servers"
            | "microsoft.dbformysql/flexibleservers"
            | "microsoft.dbformysql/servers"
            | "microsoft.cache/redis"
            | "microsoft.eventhub/namespaces"
            | "microsoft.servicebus/namespaces"
            | "microsoft.relay/namespaces" => true,
            _ => false,
        };
        if needs_arm_check {
            targets.push(ArmFirewallTarget {
                resource_id: id.to_owned(),
                resource_type: rtype.to_owned(),
            });
        }
    }
    targets
}

/// Converts raw PaaS Resource Graph rows into FQDN-first `ExposureRecord`s, filtering out
/// every resource whose firewall / private-endpoint / IP-restriction / NSG configuration precludes
/// real internet access, and builds `TrafficManagerIndex` + claimed Public IP sets.
pub fn process_paas_rows(
    ctx: &EnumerationContext,
    web_compute_rows: Vec<Value>,
    data_service_rows: Vec<Value>,
    dns: &DnsIndex,
    firewall_decisions: &HashMap<String, FirewallDecision>,
    nsg_index: &NsgIndex,
) -> PaasDiscovery {
    let started = Instant::now();
    let mut records = Vec::new();
    let mut tm_index = TrafficManagerIndex::default();
    let mut claimed_ip_addrs = HashSet::new();
    let mut claimed_pip_ids = HashSet::new();
    let mut skipped_firewall = 0usize;

    // Identify internal-only Container Apps Environments and Internal Load Balancer (ILB) ASEs first.
    let mut internal_aca_envs = HashSet::new();
    let internal_ases = collect_internal_ase_ids(&web_compute_rows);
    for val in &web_compute_rows {
        if val
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("microsoft.app/managedenvironments"))
            && val
                .pointer("/properties/vnetConfiguration/internal")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            && let Some(id) = val.get("id").and_then(Value::as_str)
        {
            internal_aca_envs.insert(normalize_resource_id(id));
        }
    }

    for val in web_compute_rows.into_iter().chain(data_service_rows) {
        let Ok(row) = serde_json::from_value::<PaasRow>(val) else {
            continue;
        };

        let rtype = row.resource_type.to_ascii_lowercase();
        if rtype == "microsoft.app/managedenvironments"
            || rtype == "microsoft.web/hostingenvironments"
        {
            continue;
        }

        // Apply ARM-level firewall check decision (Web Apps, SQL, Postgres, MySQL, Redis, ServiceBus, EventHubs).
        let fw_decision = firewall_decisions
            .get(&normalize_resource_id(&row.id))
            .copied()
            .unwrap_or(FirewallDecision::Allowed);
        if fw_decision == FirewallDecision::Blocked {
            skipped_firewall += 1;
            continue;
        }
        let fw_note = (fw_decision == FirewallDecision::Unverified)
            .then_some("firewall=unverified");
        let acl_hint = build_public_misconfig_hint(&row.properties);
        let base_note = join_details(fw_note.map(str::to_owned), acl_hint.as_deref());

        match rtype.as_str() {
            "microsoft.web/sites" | "microsoft.web/sites/slots" => {
                // Skip if public access is disabled OR if hosted inside a private ILB App Service Environment.
                let in_internal_ase = row
                    .properties
                    .pointer("/hostingEnvironmentProfile/id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| internal_ases.contains(&normalize_resource_id(id)));
                if is_public_access_disabled(&row.properties) || in_internal_ase {
                    skipped_firewall += 1;
                    continue;
                }
                let mut hosts: Vec<(String, &'static str)> = Vec::new();
                let default_host = str_prop(&row.properties, &["defaultHostName"])
                    .and_then(normalize_fqdn);
                if let Some(arr) = row.properties.get("hostNames").and_then(Value::as_array) {
                    for h in arr.iter().filter_map(Value::as_str).filter_map(normalize_fqdn) {
                        let src = if default_host.as_deref() == Some(h.as_str()) {
                            "app_service_default_hostname"
                        } else {
                            "app_service_custom_domain"
                        };
                        hosts.push((h, src));
                    }
                }
                if hosts.is_empty()
                    && let Some(def) = default_host
                {
                    hosts.push((def, "app_service_default_hostname"));
                }
                let detail = join_details(
                    row.kind.as_deref().map(|k| format!("kind={k}")),
                    fw_note,
                );
                emit_fqdn_records(ctx, &row, hosts, None, detail, dns, &mut records);
            }
            "microsoft.web/staticsites" => {
                if is_public_access_disabled(&row.properties) {
                    skipped_firewall += 1;
                    continue;
                }
                let mut hosts = Vec::new();
                if let Some(arr) = row.properties.get("customDomains").and_then(Value::as_array) {
                    for h in arr.iter().filter_map(Value::as_str).filter_map(normalize_fqdn) {
                        hosts.push((h, "static_web_app_custom_domain"));
                    }
                }
                if let Some(def) =
                    str_prop(&row.properties, &["defaultHostname"]).and_then(normalize_fqdn)
                {
                    hosts.push((def, "static_web_app_default_hostname"));
                }
                emit_fqdn_records(ctx, &row, hosts, None, None, dns, &mut records);
            }
            "microsoft.app/containerapps" => {
                if !container_app_allows_internet(&row.properties, &internal_aca_envs) {
                    skipped_firewall += 1;
                    continue;
                }
                let mut hosts = Vec::new();
                if let Some(arr) = row
                    .properties
                    .pointer("/configuration/ingress/customDomains")
                    .and_then(Value::as_array)
                {
                    for cd in arr {
                        if let Some(h) = cd.get("name").and_then(Value::as_str).and_then(normalize_fqdn) {
                            hosts.push((h, "container_app_custom_domain"));
                        }
                    }
                }
                if let Some(fqdn) = row
                    .properties
                    .pointer("/configuration/ingress/fqdn")
                    .and_then(Value::as_str)
                    .and_then(normalize_fqdn)
                {
                    hosts.push((fqdn, "container_app_fqdn"));
                }
                emit_fqdn_records(ctx, &row, hosts, None, None, dns, &mut records);
            }
            "microsoft.apimanagement/service" => {
                // Claim APIM's associated Public IP resource ID & IP addresses even if skipped as
                // Internal/NSG-blocked so Direct PIP does not re-emit them as bare IPs.
                if let Some(pip_id) = str_prop(&row.properties, &["publicIpAddressId"])
                    && !pip_id.trim().is_empty()
                {
                    claimed_pip_ids.insert(normalize_resource_id(pip_id));
                }
                let mut first_ip = None;
                let mut dns_ip_hosts = Vec::new();
                if let Some(ips) = row
                    .properties
                    .get("publicIPAddresses")
                    .and_then(Value::as_array)
                {
                    for ip in ips.iter().filter_map(Value::as_str) {
                        let norm_ip = ip.trim().to_ascii_lowercase();
                        if !norm_ip.is_empty() {
                            if first_ip.is_none() {
                                first_ip = Some(ip.trim().to_owned());
                            }
                            claimed_ip_addrs.insert(norm_ip);
                            for (dns_fqdn, src) in dns.fqdns_for_ip(ip) {
                                dns_ip_hosts.push((dns_fqdn, src));
                            }
                        }
                    }
                }

                let vnet_type = str_prop(&row.properties, &["virtualNetworkType"]);
                if is_public_access_disabled(&row.properties)
                    || vnet_type.is_some_and(|v| v.eq_ignore_ascii_case("Internal"))
                {
                    skipped_firewall += 1;
                    continue;
                }
                // External VNet-injected APIM can still be restricted from the internet by its subnet NSG.
                if vnet_type.is_some_and(|v| v.eq_ignore_ascii_case("External"))
                    && let Some(subnet_id) = row
                        .properties
                        .pointer("/virtualNetworkConfiguration/subnetResourceId")
                        .and_then(Value::as_str)
                    && let Some(nsg_id) = nsg_index.nsg_id_for_subnet(subnet_id)
                    && !nsg_index.nsg_allows_internet(nsg_id, false, None)
                {
                    skipped_firewall += 1;
                    continue;
                }

                let mut hosts = dns_ip_hosts;
                if let Some(cfgs) = row
                    .properties
                    .get("hostnameConfigurations")
                    .and_then(Value::as_array)
                {
                    for cfg in cfgs {
                        if let Some(h) = cfg
                            .get("hostName")
                            .and_then(Value::as_str)
                            .and_then(normalize_fqdn)
                        {
                            hosts.push((h, "apim_hostname"));
                        }
                    }
                }
                if let Some(gw) = str_prop(&row.properties, &["gatewayUrl"]).and_then(extract_host)
                {
                    hosts.push((gw, "apim_gateway_url"));
                }
                if !str_prop(&row.properties, &["developerPortalStatus"])
                    .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
                    && let Some(dev_portal) =
                        str_prop(&row.properties, &["developerPortalUrl"]).and_then(extract_host)
                {
                    hosts.push((dev_portal, "apim_developer_portal"));
                }
                emit_fqdn_records(ctx, &row, hosts, first_ip, None, dns, &mut records);
            }
            "microsoft.network/bastionhosts" => {
                // Claim Bastion's Public IP(s) and expose Bastion via its dnsName FQDN instead of bare IP.
                if let Some(cfgs) = row
                    .properties
                    .get("ipConfigurations")
                    .and_then(Value::as_array)
                {
                    for cfg in cfgs {
                        if let Some(pip_id) = cfg
                            .pointer("/properties/publicIPAddress/id")
                            .and_then(Value::as_str)
                            && !pip_id.trim().is_empty()
                        {
                            claimed_pip_ids.insert(normalize_resource_id(pip_id));
                        }
                    }
                }
                if let Some(dns_name) =
                    str_prop(&row.properties, &["dnsName"]).and_then(normalize_fqdn)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(dns_name, "bastion_dns_name")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.cdn/profiles/endpoints" => {
                if str_prop(&row.properties, &["resourceState"])
                    .is_some_and(|s| s.eq_ignore_ascii_case("Stopped") || s.eq_ignore_ascii_case("Deleting"))
                {
                    continue;
                }
                let mut hosts = Vec::new();
                if let Some(arr) = row.properties.get("customDomains").and_then(Value::as_array) {
                    for cd in arr {
                        let h = cd
                            .pointer("/properties/hostName")
                            .or_else(|| cd.get("hostName"))
                            .and_then(Value::as_str)
                            .and_then(normalize_fqdn);
                        if let Some(host) = h {
                            hosts.push((host, "cdn_custom_domain"));
                        }
                    }
                }
                if let Some(host) =
                    str_prop(&row.properties, &["hostName"]).and_then(normalize_fqdn)
                {
                    hosts.push((host, "cdn_endpoint_hostname"));
                }
                emit_fqdn_records(ctx, &row, hosts, None, None, dns, &mut records);
            }
            "microsoft.dashboard/grafana" => {
                if is_public_access_disabled(&row.properties) {
                    skipped_firewall += 1;
                    continue;
                }
                if let Some(host) =
                    str_prop(&row.properties, &["endpoint"]).and_then(extract_host)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "managed_grafana_endpoint")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.batch/batchaccounts" => {
                if is_public_access_disabled(&row.properties)
                    || !batch_allows_internet(&row.properties)
                {
                    skipped_firewall += 1;
                    continue;
                }
                if let Some(host) =
                    str_prop(&row.properties, &["accountEndpoint"]).and_then(extract_host)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "batch_account_endpoint")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.servicefabric/clusters" => {
                if let Some(host) =
                    str_prop(&row.properties, &["managementEndpoint"]).and_then(extract_host)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "service_fabric_management_endpoint")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.communication/communicationservices" => {
                if let Some(host) =
                    str_prop(&row.properties, &["hostName"]).and_then(normalize_fqdn)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "communication_services_hostname")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.containerservice/managedclusters" => {
                if !aks_allows_internet(&row.properties) {
                    skipped_firewall += 1;
                    continue;
                }
                if let Some(fqdn) = str_prop(&row.properties, &["fqdn"]).and_then(normalize_fqdn) {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(fqdn, "aks_api_server_fqdn")],
                        None,
                        Some("aks_api_server".to_owned()),
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.containerinstance/containergroups" => {
                let is_public = row
                    .properties
                    .pointer("/ipAddress/type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.eq_ignore_ascii_case("Public"));
                if !is_public {
                    continue;
                }
                let ip = row
                    .properties
                    .pointer("/ipAddress/ip")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let mut hosts = Vec::new();
                if let Some(ip_ref) = ip.as_deref() {
                    claimed_ip_addrs.insert(ip_ref.to_ascii_lowercase());
                    for (dns_fqdn, src) in dns.fqdns_for_ip(ip_ref) {
                        hosts.push((dns_fqdn, src));
                    }
                }
                if let Some(fqdn) = row
                    .properties
                    .pointer("/ipAddress/fqdn")
                    .and_then(Value::as_str)
                    .and_then(normalize_fqdn)
                {
                    hosts.push((fqdn, "aci_fqdn"));
                }
                let aci_ports = extract_aci_ports(&row.properties);
                let aci_state_note = row
                    .properties
                    .pointer("/instanceView/state")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("Running"))
                    .map(|s| format!("state={s}"));
                if !hosts.is_empty() {
                    emit_fqdn_records(ctx, &row, hosts, ip, aci_state_note, dns, &mut records);
                } else if let Some(ip_val) = ip {
                    let detail = join_details(Some("aci_no_fqdn_found".to_owned()), aci_state_note.as_deref());
                    records.push(ExposureRecord {
                        endpoint: ip_val.clone(),
                        endpoint_kind: EndpointKind::PublicIpFallback,
                        fqdn: None,
                        fqdn_source: None,
                        public_ip: Some(ip_val),
                        port: aci_ports,
                        category: ExposureCategory::PaasPublicEndpoint,
                        tenant_id: row.tenant_id.clone(),
                        subscription_id: row.subscription_id.clone(),
                        subscription_name: ctx.subscription_name(&row.subscription_id),
                        resource_group: row.resource_group.clone(),
                        resource_type: row.resource_type.clone(),
                        resource_kind: format_resource_kind(&row.resource_type, row.kind.as_deref()),
                        resource_name: row.name.clone(),
                        resource_id: row.id.clone(),
                        location: row.location.clone(),
                        details: detail,
                        tls: None,
                        backed_by_nva_firewall: false,
                    });
                }
            }
            "microsoft.network/trafficmanagerprofiles" => {
                if str_prop(&row.properties, &["profileStatus"])
                    .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
                {
                    continue;
                }
                let Some(tm_fqdn) = row
                    .properties
                    .pointer("/dnsConfig/fqdn")
                    .and_then(Value::as_str)
                    .and_then(normalize_fqdn)
                else {
                    continue;
                };

                if let Some(endpoints) =
                    row.properties.get("endpoints").and_then(Value::as_array)
                {
                    for ep in endpoints {
                        let ep_props = ep.get("properties").unwrap_or(ep);
                        if ep_props
                            .get("endpointStatus")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
                        {
                            continue;
                        }
                        if let Some(res_id) =
                            ep_props.get("targetResourceId").and_then(Value::as_str)
                        {
                            tm_index.insert_resource_target(res_id, &tm_fqdn);
                        }
                        if let Some(target) = ep_props.get("target").and_then(Value::as_str) {
                            tm_index.insert_host_target(target, &tm_fqdn);
                        }
                    }
                }

                emit_fqdn_records(
                    ctx,
                    &row,
                    vec![(tm_fqdn, "traffic_manager_fqdn")],
                    None,
                    None,
                    dns,
                    &mut records,
                );
            }
            "microsoft.storage/storageaccounts" => {
                let mut hosts = Vec::new();
                if let Some(custom) = row
                    .properties
                    .pointer("/customDomain/name")
                    .and_then(Value::as_str)
                    .and_then(normalize_fqdn)
                {
                    hosts.push((custom, "storage_custom_domain"));
                }
                if let Some(web) = row
                    .properties
                    .pointer("/primaryEndpoints/web")
                    .and_then(Value::as_str)
                    .and_then(extract_host)
                {
                    hosts.push((web, "storage_static_website"));
                }
                if let Some(blob) = row
                    .properties
                    .pointer("/primaryEndpoints/blob")
                    .and_then(Value::as_str)
                    .and_then(extract_host)
                {
                    hosts.push((blob, "storage_blob_endpoint"));
                }
                emit_fqdn_records(ctx, &row, hosts, None, base_note, dns, &mut records);
            }
            "microsoft.keyvault/vaults" => {
                if let Some(host) =
                    str_prop(&row.properties, &["vaultUri"]).and_then(extract_host)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "key_vault_uri")],
                        None,
                        base_note,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.containerregistry/registries" => {
                if let Some(host) =
                    str_prop(&row.properties, &["loginServer"]).and_then(normalize_fqdn)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "acr_login_server")],
                        None,
                        base_note,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.sql/servers"
            | "microsoft.dbforpostgresql/flexibleservers"
            | "microsoft.dbforpostgresql/servers"
            | "microsoft.dbformysql/flexibleservers"
            | "microsoft.dbformysql/servers" => {
                if let Some(host) = str_prop(&row.properties, &["fullyQualifiedDomainName"])
                    .and_then(normalize_fqdn)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "database_fqdn")],
                        None,
                        fw_note.map(str::to_owned),
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.documentdb/databaseaccounts" => {
                if !cosmos_allows_internet(&row.properties) {
                    skipped_firewall += 1;
                    continue;
                }
                if let Some(host) =
                    str_prop(&row.properties, &["documentEndpoint"]).and_then(extract_host)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "cosmos_endpoint")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.cache/redis" => {
                if let Some(host) =
                    str_prop(&row.properties, &["hostName"]).and_then(normalize_fqdn)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "redis_hostname")],
                        None,
                        fw_note.map(str::to_owned),
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.cognitiveservices/accounts" => {
                if let Some(host) =
                    str_prop(&row.properties, &["endpoint"]).and_then(extract_host)
                {
                    let detail = row.kind.as_deref().map(|k| format!("kind={k}"));
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "cognitive_services_endpoint")],
                        None,
                        detail,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.search/searchservices" => {
                if !search_allows_internet(&row.properties) {
                    skipped_firewall += 1;
                    continue;
                }
                let host = format!("{}.search.windows.net", row.name.to_ascii_lowercase());
                emit_fqdn_records(
                    ctx,
                    &row,
                    vec![(host, "ai_search_endpoint")],
                    None,
                    None,
                    dns,
                    &mut records,
                );
            }
            "microsoft.signalrservice/signalr" | "microsoft.signalrservice/webpubsub" => {
                if let Some(host) =
                    str_prop(&row.properties, &["hostName"]).and_then(normalize_fqdn)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "signalr_hostname")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.servicebus/namespaces"
            | "microsoft.eventhub/namespaces"
            | "microsoft.relay/namespaces" => {
                if let Some(host) =
                    str_prop(&row.properties, &["serviceBusEndpoint"]).and_then(extract_host)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "messaging_endpoint")],
                        None,
                        fw_note.map(str::to_owned),
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.appconfiguration/configurationstores" => {
                if let Some(host) =
                    str_prop(&row.properties, &["endpoint"]).and_then(extract_host)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "app_config_endpoint")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.sql/managedinstances" => {
                let public_enabled = row
                    .properties
                    .get("publicDataEndpointEnabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !public_enabled {
                    skipped_firewall += 1;
                    continue;
                }
                if let Some(host) = str_prop(&row.properties, &["fullyQualifiedDomainName"])
                    .and_then(normalize_fqdn)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "sql_managed_instance_public_endpoint")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.documentdb/mongoclusters" => {
                if let Some(host) = str_prop(&row.properties, &["connectionString"])
                    .and_then(extract_host_from_connection_string)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "cosmos_mongo_cluster_endpoint")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.cache/redisenterprise" => {
                if let Some(host) =
                    str_prop(&row.properties, &["hostName"]).and_then(normalize_fqdn)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "redis_enterprise_hostname")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.eventgrid/topics"
            | "microsoft.eventgrid/domains"
            | "microsoft.eventgrid/namespaces" => {
                if !event_grid_allows_internet(&row.properties) {
                    skipped_firewall += 1;
                    continue;
                }
                if let Some(host) =
                    str_prop(&row.properties, &["endpoint"]).and_then(extract_host)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "event_grid_endpoint")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.devices/iothubs" => {
                if !iothub_allows_internet(&row.properties) {
                    skipped_firewall += 1;
                    continue;
                }
                if let Some(host) =
                    str_prop(&row.properties, &["hostName"]).and_then(normalize_fqdn)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "iot_hub_hostname")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.databricks/workspaces" => {
                if let Some(host) =
                    str_prop(&row.properties, &["workspaceUrl"]).and_then(extract_host)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "databricks_workspace_url")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.synapse/workspaces" => {
                let mut hosts = Vec::new();
                for (key, src) in [
                    ("web", "synapse_web_endpoint"),
                    ("dev", "synapse_dev_endpoint"),
                    ("sql", "synapse_sql_endpoint"),
                ] {
                    if let Some(h) = row
                        .properties
                        .pointer(&format!("/connectivityEndpoints/{key}"))
                        .and_then(Value::as_str)
                        .and_then(extract_host)
                    {
                        hosts.push((h, src));
                    }
                }
                emit_fqdn_records(
                    ctx,
                    &row,
                    hosts,
                    None,
                    fw_note.map(str::to_owned),
                    dns,
                    &mut records,
                );
            }
            "microsoft.kusto/clusters" => {
                if !kusto_allows_internet(&row.properties) {
                    skipped_firewall += 1;
                    continue;
                }
                let mut hosts = Vec::new();
                if let Some(h) = str_prop(&row.properties, &["uri"]).and_then(extract_host) {
                    hosts.push((h, "kusto_uri"));
                }
                if let Some(h) =
                    str_prop(&row.properties, &["dataIngestionUri"]).and_then(extract_host)
                {
                    hosts.push((h, "kusto_ingestion_uri"));
                }
                emit_fqdn_records(ctx, &row, hosts, None, None, dns, &mut records);
            }
            "microsoft.hdinsight/clusters" => {
                let is_private_only = row
                    .properties
                    .pointer("/networkProperties/privateLink")
                    .and_then(Value::as_str)
                    .is_some_and(|v| v.eq_ignore_ascii_case("Enabled"))
                    && row
                        .properties
                        .pointer("/networkProperties/resourceProviderConnection")
                        .and_then(Value::as_str)
                        .is_some_and(|v| v.eq_ignore_ascii_case("Outbound"));
                if is_private_only {
                    skipped_firewall += 1;
                    continue;
                }
                let mut hosts = Vec::new();
                if let Some(eps) = row
                    .properties
                    .get("connectivityEndpoints")
                    .and_then(Value::as_array)
                {
                    for ep in eps {
                        let proto = ep.get("protocol").and_then(Value::as_str).unwrap_or("");
                        if proto.eq_ignore_ascii_case("HTTPS")
                            && let Some(loc) = ep
                                .get("location")
                                .and_then(Value::as_str)
                                .and_then(extract_host)
                        {
                            hosts.push((loc, "hdinsight_https_endpoint"));
                        }
                    }
                }
                emit_fqdn_records(ctx, &row, hosts, None, None, dns, &mut records);
            }
            "microsoft.machinelearningservices/workspaces/onlineendpoints" => {
                if let Some(host) =
                    str_prop(&row.properties, &["scoringUri"]).and_then(extract_host)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "azure_ml_scoring_endpoint")],
                        None,
                        None,
                        dns,
                        &mut records,
                    );
                }
            }
            "microsoft.purview/accounts" => {
                let mut hosts = Vec::new();
                for (key, src) in [
                    ("catalog", "purview_catalog_endpoint"),
                    ("scan", "purview_scan_endpoint"),
                ] {
                    if let Some(h) = row
                        .properties
                        .pointer(&format!("/endpoints/{key}"))
                        .and_then(Value::as_str)
                        .and_then(extract_host)
                    {
                        hosts.push((h, src));
                    }
                }
                emit_fqdn_records(ctx, &row, hosts, None, None, dns, &mut records);
            }
            _ => {}
        }
    }

    if ctx.client.is_verbose() {
        eprintln!(
            "[paas] Collected {} record(s) (skipped {skipped_firewall} restricted by firewall/VNet/private-endpoint/NSG) in {:.2}s",
            records.len(),
            started.elapsed().as_secs_f64()
        );
    }

    PaasDiscovery {
        records,
        traffic_manager_index: tm_index,
        claimed_ip_addrs,
        claimed_pip_ids,
    }
}

fn join_details(base: Option<String>, extra: Option<&str>) -> Option<String> {
    match (base, extra) {
        (Some(b), Some(e)) => Some(format!("{b}, {e}")),
        (Some(b), None) => Some(b),
        (None, Some(e)) => Some(e.to_owned()),
        (None, None) => None,
    }
}

/// Surfaces common Azure PaaS firewall misconfigurations (e.g. Private Endpoint attached while
/// public access remains enabled, or IP/VNet rules configured while `defaultAction` is `Allow`).
fn build_public_misconfig_hint(props: &Value) -> Option<String> {
    let mut notes = Vec::new();
    if props
        .get("hasPrivateEndpoint")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        notes.push("Private Endpoint present but public access still open");
    }
    if props
        .get("hasIgnoredAclRules")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        notes.push("IP/VNet rules ignored because defaultAction=Allow");
    }
    (!notes.is_empty()).then(|| notes.join("; "))
}

fn emit_fqdn_records(
    ctx: &EnumerationContext,
    row: &PaasRow,
    hosts: Vec<(String, &'static str)>,
    public_ip: Option<String>,
    details: Option<String>,
    dns: &DnsIndex,
    records: &mut Vec<ExposureRecord>,
) {
    let mut seen = HashSet::new();
    let mut expanded: Vec<(String, &'static str, Option<String>)> = Vec::new();

    for (host, source) in hosts {
        // Ignore internal/RFC 1918 IP endpoints (e.g. VNet-internal Service Fabric clusters).
        if is_non_public_ip(&host) {
            continue;
        }
        if seen.insert(host.clone()) {
            expanded.push((host.clone(), source, details.clone()));
        }
        for alias in dns.cname_aliases_for(&host) {
            if seen.insert(alias.clone()) {
                let alias_detail = match &details {
                    Some(d) => Some(format!("{d}, cname_to={host}")),
                    None => Some(format!("cname_to={host}")),
                };
                expanded.push((alias, "azure_dns_cname", alias_detail));
            }
        }
    }

    // Also include Azure DNS Alias records targeting this PaaS resource directly.
    for (alias_fqdn, src) in dns.fqdns_for_resource_id(&row.id) {
        if seen.insert(alias_fqdn.clone()) {
            expanded.push((alias_fqdn, src, details.clone()));
        }
    }

    let sub_name = ctx.subscription_name(&row.subscription_id);
    let resource_kind = format_resource_kind(&row.resource_type, row.kind.as_deref());
    let dynamic_port = if row
        .resource_type
        .eq_ignore_ascii_case("microsoft.containerinstance/containergroups")
    {
        extract_aci_ports(&row.properties)
    } else {
        None
    };

    for (fqdn, source, detail) in expanded {
        let port = dynamic_port
            .clone()
            .or_else(|| default_port_for_paas(&row.resource_type, source));
        records.push(ExposureRecord {
            endpoint: fqdn.clone(),
            endpoint_kind: EndpointKind::Fqdn,
            fqdn: Some(fqdn),
            fqdn_source: Some(source.to_owned()),
            public_ip: public_ip.clone(),
            port,
            category: ExposureCategory::PaasPublicEndpoint,
            tenant_id: row.tenant_id.clone(),
            subscription_id: row.subscription_id.clone(),
            subscription_name: sub_name.clone(),
            resource_group: row.resource_group.clone(),
            resource_type: row.resource_type.clone(),
            resource_kind: resource_kind.clone(),
            resource_name: row.name.clone(),
            resource_id: row.id.clone(),
            location: row.location.clone(),
            details: detail,
            tls: None,
            backed_by_nva_firewall: false,
        });
    }
}

/// Extracts exposed ports from an Azure Container Instance's `properties.ipAddress.ports` array.
fn extract_aci_ports(props: &Value) -> Option<String> {
    let arr = props.pointer("/ipAddress/ports").and_then(Value::as_array)?;
    let mut set = BTreeSet::new();
    for item in arr {
        if let Some(p) = item.get("port").and_then(Value::as_u64) {
            let proto = item
                .get("protocol")
                .and_then(Value::as_str)
                .unwrap_or("TCP");
            set.insert(format_proto_port(proto, &p.to_string()));
        }
    }
    (!set.is_empty()).then(|| set.into_iter().collect::<Vec<_>>().join(", "))
}

/// Returns the standard exposed service port(s) in consistent `PROTO:PORT` format.
fn default_port_for_paas(resource_type: &str, source: &str) -> Option<String> {
    if source == "synapse_sql_endpoint" {
        return Some("TCP:1433".to_owned());
    }
    let port = match resource_type.to_ascii_lowercase().as_str() {
        "microsoft.sql/servers" => "TCP:1433",
        "microsoft.sql/managedinstances" => "TCP:3342",
        "microsoft.dbforpostgresql/flexibleservers" | "microsoft.dbforpostgresql/servers" => {
            "TCP:5432"
        }
        "microsoft.dbformysql/flexibleservers" | "microsoft.dbformysql/servers" => "TCP:3306",
        "microsoft.documentdb/mongoclusters" => "TCP:10255",
        "microsoft.cache/redis" => "TCP:6380",
        "microsoft.cache/redisenterprise" => "TCP:10000",
        "microsoft.servicefabric/clusters" => "TCP:19080",
        "microsoft.servicebus/namespaces"
        | "microsoft.eventhub/namespaces"
        | "microsoft.relay/namespaces" => "TCP:443, TCP:5671",
        "microsoft.devices/iothubs" => "TCP:443, TCP:5671, TCP:8883",
        _ => "TCP:443",
    };
    Some(port.to_owned())
}

/// Collects normalized ARM IDs of App Service Environments configured with an Internal Load Balancer (ILB ASE).
fn collect_internal_ase_ids(web_compute_rows: &[Value]) -> HashSet<String> {
    let mut ids = HashSet::new();
    for val in web_compute_rows {
        if val
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("microsoft.web/hostingenvironments"))
            && val
                .pointer("/properties/internalLoadBalancingMode")
                .and_then(Value::as_str)
                .map(str::trim)
                .is_some_and(|m| !m.is_empty() && !m.eq_ignore_ascii_case("None") && m != "0")
            && let Some(id) = val.get("id").and_then(Value::as_str)
        {
            ids.insert(normalize_resource_id(id));
        }
    }
    ids
}

fn is_public_access_disabled(props: &Value) -> bool {
    str_prop(props, &["publicNetworkAccess"])
        .is_some_and(|v| v.eq_ignore_ascii_case("Disabled"))
}

fn str_prop<'a>(props: &'a Value, keys: &[&str]) -> Option<&'a str> {
    let mut cur = props;
    for key in keys {
        cur = cur.get(*key)?;
    }
    cur.as_str()
}

/// Extracts and normalizes a hostname from a full URL (`https://foo.example.com:443/path`) or bare host.
pub fn extract_host(url_or_host: &str) -> Option<String> {
    let trimmed = url_or_host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest);
    let authority = without_scheme.split('/').next()?;
    let without_creds = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_port)| host_port);
    let host = without_creds.split(':').next()?;
    normalize_fqdn(host)
}

/// Extracts the primary hostname from a MongoDB/vCore connection string
/// (e.g. `mongodb+srv://<user>:<password>@mycluster.mongocluster.cosmos.azure.com/?tls=true`).
fn extract_host_from_connection_string(conn: &str) -> Option<String> {
    let without_query = conn.split('?').next()?;
    extract_host(without_query)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_normalized_hostname_from_azure_urls() {
        assert_eq!(
            extract_host("https://MyApp.Blob.Core.Windows.Net:443/"),
            Some("myapp.blob.core.windows.net".to_owned())
        );
        assert_eq!(
            extract_host("https://kv-prod.vault.azure.net/"),
            Some("kv-prod.vault.azure.net".to_owned())
        );
        assert_eq!(
            extract_host("api.contoso.com."),
            Some("api.contoso.com".to_owned())
        );
        assert_eq!(
            extract_host_from_connection_string(
                "mongodb+srv://<user>:<password>@mycluster.mongocluster.cosmos.azure.com/?tls=true"
            ),
            Some("mycluster.mongocluster.cosmos.azure.com".to_owned())
        );
    }
}
