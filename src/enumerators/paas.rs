//! PaaS public endpoint enumerator covering web, compute, API, edge, data, analytics,
//! AI/ML, IoT, and messaging services across the tenant.
//!
//! Uses two compact Azure Resource Graph (ARG) queries that project only endpoint and
//! inline network-filter properties, then combines inline firewall predicates with
//! concurrent ARM firewall/access-restriction results from [`crate::enumerators::firewall`]
//! and subnet NSGs for VNet-injected services (such as External-mode APIM).
//!
//! # Pipeline (driven by [`crate::enumerators`])
//! 1. [`fetch_paas_rows`] runs both ARG queries concurrently.
//! 2. [`collect_arm_firewall_targets`] / [`collect_needed_nsg_ids`] pick out the resources that need
//!    extra ARM lookups (firewall rules stored as child resources, subnet NSGs) so those lookups can
//!    start while the rest of discovery is still running.
//! 3. [`process_paas_rows`] runs purely in memory: for every row it decides whether the service is
//!    really reachable from the internet and, if so, emits one [`ExposureRecord`] per public FQDN
//!    (own hostnames, Azure DNS CNAME aliases, and DNS Alias records targeting the resource).
//!
//! # What "public" means here
//! A resource is dropped (counted as "skipped") when any of the following makes it unreachable
//! from arbitrary internet clients: `publicNetworkAccess = Disabled`, a firewall whose default
//! action is `Deny` without an allow-all (`0.0.0.0/0`) rule, VNet/ILB/internal-only deployment,
//! or a subnet NSG that has no inbound-from-Internet allow rule. A resource whose firewall could
//! not be read (e.g. RBAC) is kept and tagged `firewall=unverified` rather than silently hidden.
//!
//! # Side outputs
//! Besides records, [`PaasDiscovery`] exposes a [`TrafficManagerIndex`] (so other enumerators can
//! name Public IPs / hosts that are Traffic Manager endpoints) and the Public IPs/IP resource IDs
//! "claimed" by PaaS services (APIM, ACI, Bastion) so the Direct Public IP enumerator does not
//! emit duplicate bare-IP rows for them.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

use serde_json::{Map, Value};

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
///
/// No row pre-filtering happens here: whether these services are public depends on nested
/// settings (ILB ASE, internal Container Apps environments, APIM VNet mode, NSGs, ARM-only
/// access restrictions) that are evaluated in [`process_paas_rows`]. Instead the projection is kept
/// narrow with `pack(...)` so only the properties consumed by this module and by the inline
/// predicates in [`crate::enumerators::firewall`] are transferred over the wire.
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
///
/// Filter semantics (KQL `tostring(<missing>)` is `''`, so a missing property never excludes a row):
/// - `publicNetworkAccess` = `Disabled` / `SecuredByPerimeter` (also under `network.`) -> private only.
/// - `network.delegatedSubnetResourceId` / `subnetId` set -> the service is injected into a VNet subnet
///   (e.g. PostgreSQL/MySQL flexible servers with private access), i.e. not internet facing.
/// - `networkAcls` / `networkACLs` / `networkRuleSet` `defaultAction = Deny` -> firewall is default-deny,
///   so the row is dropped here (it is not re-examined in Rust). Remaining rows are "possibly public"
///   and are refined by the inline predicates in [`crate::enumerators::firewall`] and ARM firewall checks.
///
/// The two synthetic flags at the end are used only for the `details` column:
/// - `hasPrivateEndpoint`: a Private Endpoint exists although public access is still enabled.
/// - `hasIgnoredAclRules`: IP/VNet rules exist but `networkAcls.defaultAction = Allow` makes them moot.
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
///
/// Built while processing `microsoft.network/trafficmanagerprofiles` rows from every *enabled*
/// endpoint of every *enabled* profile. It lets the Public IP / Application Gateway enumerators
/// attach the Traffic Manager name (`<profile>.trafficmanager.net`) to the Public IP that backs one
/// of its endpoints. All keys are normalized so lookups are case-insensitive.
#[derive(Debug, Default)]
pub struct TrafficManagerIndex {
    /// Lowercased ARM resource ID of an Azure endpoint (`targetResourceId`) -> Traffic Manager FQDNs.
    resource_id_to_fqdns: HashMap<String, BTreeSet<String>>,
    /// Normalized external endpoint target (`target`: hostname or IP literal) -> Traffic Manager FQDNs.
    host_to_fqdns: HashMap<String, BTreeSet<String>>,
}

impl TrafficManagerIndex {
    /// Registers `tm_fqdn` as fronting the Azure resource `resource_id` (blank IDs are ignored).
    fn insert_resource_target(&mut self, resource_id: &str, tm_fqdn: &str) {
        let id = normalize_resource_id(resource_id);
        if !id.is_empty()
            && let Some(fqdn) = normalize_fqdn(tm_fqdn)
        {
            self.resource_id_to_fqdns
                .entry(id)
                .or_default()
                .insert(fqdn);
        }
    }

    /// Registers `tm_fqdn` as fronting the external hostname or IP `host_or_ip`.
    fn insert_host_target(&mut self, host_or_ip: &str, tm_fqdn: &str) {
        if let (Some(target), Some(fqdn)) = (normalize_fqdn(host_or_ip), normalize_fqdn(tm_fqdn)) {
            self.host_to_fqdns.entry(target).or_default().insert(fqdn);
        }
    }

    /// Traffic Manager FQDNs (sorted) whose Azure endpoint is the resource `resource_id`.
    pub fn fqdns_for_resource_id(&self, resource_id: &str) -> Vec<String> {
        self.resource_id_to_fqdns
            .get(&normalize_resource_id(resource_id))
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Traffic Manager FQDNs (sorted) whose external endpoint target is `host_or_ip`.
    pub fn fqdns_for_host(&self, host_or_ip: &str) -> Vec<String> {
        normalize_fqdn(host_or_ip)
            .and_then(|h| self.host_to_fqdns.get(&h))
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// Result of [`process_paas_rows`].
#[derive(Debug)]
pub struct PaasDiscovery {
    /// One record per public PaaS FQDN (plus ACI bare-IP fallbacks).
    pub records: Vec<ExposureRecord>,
    /// Traffic Manager endpoint -> profile FQDN lookup consumed by other enumerators.
    pub traffic_manager_index: TrafficManagerIndex,
    /// Public IP addresses (lowercased) owned by PaaS services (e.g. APIM, ACI) so the Direct
    /// Public IP enumerator does not emit duplicate bare-IP records for them.
    pub claimed_ip_addrs: HashSet<String>,
    /// Public IP ARM resource IDs (lowercased) owned by PaaS services (e.g. Bastion, APIM)
    /// so the Direct Public IP enumerator does not duplicate or leak them.
    pub claimed_pip_ids: HashSet<String>,
}

/// Common ARG envelope of a PaaS resource plus its (already trimmed) `properties` bag.
#[derive(Debug)]
struct PaasRow {
    /// ARM resource ID.
    id: String,
    /// Resource name (not the FQDN; e.g. an AI Search service name).
    name: String,
    /// ARM resource type as returned by ARG (original casing preserved for the report).
    resource_type: String,
    /// Optional ARM `kind` (e.g. `app,linux`, `OpenAI`).
    kind: Option<String>,
    subscription_id: String,
    tenant_id: Option<String>,
    resource_group: String,
    location: Option<String>,
    /// The `pack(...)` projection from the KQL; `Value::Null` when absent.
    properties: Value,
}

impl PaasRow {
    /// Builds a row by *moving* the fields out of the ARG JSON object (no deep clone of `properties`).
    ///
    /// Returns `None` (the row is skipped) when the value is not an object, a required field
    /// (`id`, `name`, `type`, `subscriptionId`, `resourceGroup`) is missing or not a string, or an
    /// optional field (`kind`, `tenantId`, `location`) has a non-string, non-null value.
    fn from_value(mut val: Value) -> Option<Self> {
        let obj = val.as_object_mut()?;
        Some(Self {
            id: take_string(obj, "id")?,
            name: take_string(obj, "name")?,
            resource_type: take_string(obj, "type")?,
            kind: take_optional_string(obj, "kind")?,
            subscription_id: take_string(obj, "subscriptionId")?,
            tenant_id: take_optional_string(obj, "tenantId")?,
            resource_group: take_string(obj, "resourceGroup")?,
            location: take_optional_string(obj, "location")?,
            properties: obj.remove("properties").unwrap_or(Value::Null),
        })
    }
}

/// Removes `key` from `obj` and returns it if it is a JSON string.
fn take_string(obj: &mut Map<String, Value>, key: &str) -> Option<String> {
    match obj.remove(key) {
        Some(Value::String(s)) => Some(s),
        _ => None,
    }
}

/// Removes `key` from `obj`: `Some(None)` if absent/null, `Some(Some(s))` for a string,
/// and `None` (invalid row) for any other JSON type.
fn take_optional_string(obj: &mut Map<String, Value>, key: &str) -> Option<Option<String>> {
    match obj.remove(key) {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(s)) => Some(Some(s)),
        Some(_) => None,
    }
}

/// Fetches raw PaaS rows via two compact Resource Graph queries run concurrently.
///
/// Returns `(web_compute_rows, data_service_rows)`; both are raw ARG objects whose
/// `properties` field follows the projections of [`PAAS_WEB_COMPUTE_KQL`] / [`PAAS_DATA_SERVICES_KQL`].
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
///
/// External-mode APIM is injected into a customer subnet but keeps a public gateway endpoint, so
/// whether it is really internet-reachable depends on the subnet NSG. These IDs are added to `out`
/// so the NSG rules can be fetched once, tenant-wide, before [`process_paas_rows`] evaluates them.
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
///
/// Only services whose network rules are *child ARM resources* (not part of the ARG row) need an
/// extra call: SQL/Synapse/PostgreSQL/MySQL `firewallRules`, Redis `firewallRules`, and the
/// Event Hubs/Service Bus/Relay `networkRuleSets/default`. Web Apps (`config/web` access
/// restrictions) are included unless they are already known to be private (public network access
/// disabled, or hosted in an Internal Load Balancer ASE), which saves one call per private app.
/// The returned list is consumed by [`crate::enumerators::firewall::check_arm_firewalls`].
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
///
/// Inputs:
/// - `web_compute_rows` / `data_service_rows`: raw ARG rows from [`fetch_paas_rows`] (consumed).
/// - `dns`: Azure Public DNS index used to add custom/CNAME/Alias names for each endpoint.
/// - `firewall_decisions`: ARM firewall verdicts keyed by lowercased resource ID. A missing entry
///   means "not checked" and is treated as `Allowed`; `Blocked` drops the row; `Unverified` keeps it
///   and adds a `firewall=unverified` note.
/// - `nsg_index`: subnet/NSG rules, used for External-mode APIM.
///
/// Output order follows the input order (web/compute rows first, then data rows) and, within a
/// row, own hostnames first, then their CNAME aliases, then Alias records targeting the resource.
/// The caller sorts and de-duplicates the combined records afterwards.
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

    // Pre-pass over the web/compute rows: dependent resources (Web Apps in an ASE, Container Apps in
    // an environment) are evaluated by looking up their *parent's* visibility, so the parents
    // must be indexed before any child row is processed. Both sets hold lowercased ARM IDs.
    // - ILB ASE (`internalLoadBalancingMode` != None): every app inside is private.
    // - Container Apps environment with `vnetConfiguration.internal = true`: every app inside is private.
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
        let Some(row) = PaasRow::from_value(val) else {
            continue;
        };

        let rtype = row.resource_type.to_ascii_lowercase();
        // Environments/ASEs are containers only: they have no endpoint of their own and were
        // fetched solely to classify the apps hosted in them (see pre-pass above).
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
        let fw_note =
            (fw_decision == FirewallDecision::Unverified).then_some("firewall=unverified");
        // Details for the services that report an ARG-level "public but misconfigured" hint
        // (Storage, Key Vault, ACR). Built lazily because most resource types never use it.
        let base_note = || {
            join_details(
                fw_note.map(str::to_owned),
                build_public_misconfig_hint(&row.properties).as_deref(),
            )
        };

        match rtype.as_str() {
            // App Service / Functions (and their deployment slots). Network-level restrictions
            // (IP/service-tag access restrictions) were already folded into `firewall_decisions`.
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
                // `hostNames` lists the default `*.azurewebsites.net` name plus every bound custom
                // domain; the entry equal to `defaultHostName` is labelled as the default one.
                let mut hosts: Vec<(String, &'static str)> = Vec::new();
                let default_host =
                    str_prop(&row.properties, &["defaultHostName"]).and_then(normalize_fqdn);
                if let Some(arr) = row.properties.get("hostNames").and_then(Value::as_array) {
                    for h in arr
                        .iter()
                        .filter_map(Value::as_str)
                        .filter_map(normalize_fqdn)
                    {
                        let src = if default_host.as_deref() == Some(h.as_str()) {
                            "app_service_default_hostname"
                        } else {
                            "app_service_custom_domain"
                        };
                        hosts.push((h, src));
                    }
                }
                // Fall back to the default host name if `hostNames` was missing/empty.
                if hosts.is_empty()
                    && let Some(def) = default_host
                {
                    hosts.push((def, "app_service_default_hostname"));
                }
                let detail =
                    join_details(row.kind.as_deref().map(|k| format!("kind={k}")), fw_note);
                emit_fqdn_records(ctx, &row, hosts, None, detail, dns, &mut records);
            }
            // Static Web Apps have no ARM-level firewall; only `publicNetworkAccess` can hide them.
            "microsoft.web/staticsites" => {
                if is_public_access_disabled(&row.properties) {
                    skipped_firewall += 1;
                    continue;
                }
                let mut hosts = Vec::new();
                if let Some(arr) = row
                    .properties
                    .get("customDomains")
                    .and_then(Value::as_array)
                {
                    for h in arr
                        .iter()
                        .filter_map(Value::as_str)
                        .filter_map(normalize_fqdn)
                    {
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
            // Container Apps: public only when ingress is external, the hosting environment is not
            // internal, and any IP restrictions still admit the internet (see `container_app_allows_internet`).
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
                        if let Some(h) = cd
                            .get("name")
                            .and_then(Value::as_str)
                            .and_then(normalize_fqdn)
                        {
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
            // API Management. The service owns a Public IP in every VNet mode, so its IP/ID are
            // claimed first (before any early `continue`); only then is public reachability decided.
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
                            // Names in Azure DNS that point (A/AAAA) at the APIM gateway IP.
                            dns_ip_hosts.extend(dns.fqdns_for_ip(ip));
                        }
                    }
                }

                // Internal VNet mode (or disabled public access) means no internet-facing gateway.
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

                // Host names: DNS names pointing at the gateway IP, then custom hostnames, the
                // gateway URL and (unless disabled) the developer portal.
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
            // Bastion is not a "public endpoint" in itself, but its Public IP must be claimed so
            // the Direct Public IP enumerator does not list it; the `dnsName` FQDN is reported instead.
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
            // Classic CDN endpoints: stopped/deleting endpoints do not serve traffic, so they are
            // ignored. Custom domains may be returned either nested (`properties.hostName`) or flat.
            "microsoft.cdn/profiles/endpoints" => {
                if str_prop(&row.properties, &["resourceState"]).is_some_and(|s| {
                    s.eq_ignore_ascii_case("Stopped") || s.eq_ignore_ascii_case("Deleting")
                }) {
                    continue;
                }
                let mut hosts = Vec::new();
                if let Some(arr) = row
                    .properties
                    .get("customDomains")
                    .and_then(Value::as_array)
                {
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
            // Azure Managed Grafana: public unless `publicNetworkAccess = Disabled`.
            "microsoft.dashboard/grafana" => {
                if is_public_access_disabled(&row.properties) {
                    skipped_firewall += 1;
                    continue;
                }
                if let Some(host) = str_prop(&row.properties, &["endpoint"]).and_then(extract_host)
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
            // Azure Batch: hidden when public access is disabled or the account-level network
            // profile defaults to Deny (see `batch_allows_internet`).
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
            // Service Fabric: the management endpoint is only exposed when it resolves to a public
            // host; private IP literals are dropped later by `emit_fqdn_records`.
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
            // AKS: the API server FQDN is public unless the cluster is private or `authorizedIPRanges`
            // excludes the internet (see `aks_allows_internet`).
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
            // Azure Container Instances: only groups with a *Public* IP address type are exposed.
            // They are reported by FQDN (DNS names pointing at the IP plus the `dnsNameLabel` FQDN);
            // when no name exists, a bare-IP fallback record is emitted instead. The IP is claimed
            // in both cases so the Direct Public IP enumerator does not duplicate it.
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
                    hosts.extend(dns.fqdns_for_ip(ip_ref));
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
                // Non-running groups are still reported, but annotated with their state.
                let aci_state_note = row
                    .properties
                    .pointer("/instanceView/state")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("Running"))
                    .map(|s| format!("state={s}"));
                if !hosts.is_empty() {
                    emit_fqdn_records(ctx, &row, hosts, ip, aci_state_note, dns, &mut records);
                } else if let Some(ip_val) = ip {
                    let detail = join_details(
                        Some("aci_no_fqdn_found".to_owned()),
                        aci_state_note.as_deref(),
                    );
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
                        resource_kind: format_resource_kind(
                            &row.resource_type,
                            row.kind.as_deref(),
                        ),
                        resource_name: row.name.clone(),
                        resource_id: row.id.clone(),
                        location: row.location.clone(),
                        details: detail,
                        tls: None,
                        backed_by_nva_firewall: false,
                    });
                }
            }
            // Traffic Manager: a DNS-level load balancer, always public by design. Besides emitting
            // the profile FQDN it records every enabled endpoint in `tm_index`, so other enumerators
            // can attach this FQDN to the Public IP / host that backs an endpoint. Disabled profiles
            // and endpoints are ignored since they do not answer DNS queries.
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

                if let Some(endpoints) = row.properties.get("endpoints").and_then(Value::as_array) {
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
            // Storage account: custom domain, static-website and blob endpoints. (ARG already dropped
            // accounts with public access disabled / default-deny firewall.) The ARG-derived
            // hint flags "private endpoint present but public still open" and "ACL rules ignored".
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
                emit_fqdn_records(ctx, &row, hosts, None, base_note(), dns, &mut records);
            }
            "microsoft.keyvault/vaults" => {
                if let Some(host) = str_prop(&row.properties, &["vaultUri"]).and_then(extract_host)
                {
                    emit_fqdn_records(
                        ctx,
                        &row,
                        vec![(host, "key_vault_uri")],
                        None,
                        base_note(),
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
                        base_note(),
                        dns,
                        &mut records,
                    );
                }
            }
            // Relational databases. ARG dropped servers in a delegated subnet or with public access
            // disabled; the server firewall rules (ARM child resource) are reflected in `fw_note`
            // (`Blocked` rows never get here).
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
            // Cosmos DB: the VNet filter and IP rules are inline in ARG (see `cosmos_allows_internet`).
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
            // Azure Cache for Redis: ARM firewall result is in `fw_note`; no rules at all means open.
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
            // Azure AI Foundry / OpenAI / Cognitive Services accounts; `kind` tells the API family.
            "microsoft.cognitiveservices/accounts" => {
                if let Some(host) = str_prop(&row.properties, &["endpoint"]).and_then(extract_host)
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
            // Azure AI Search: the endpoint is derived rather than read from ARG; it is always
            // `<service-name>.search.windows.net`. Hidden when IP rules exclude the internet.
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
            // SignalR Service / Web PubSub share the same `hostName` shape.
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
            // Service Bus / Event Hubs / Relay namespaces: the network rule set is an ARM child
            // resource, so the verdict comes from `firewall_decisions` (via `fw_note`).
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
            // App Configuration stores expose a single `endpoint`.
            "microsoft.appconfiguration/configurationstores" => {
                if let Some(host) = str_prop(&row.properties, &["endpoint"]).and_then(extract_host)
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
            // SQL Managed Instance: only the public data endpoint (TCP:3342) is reported, and only
            // when `publicDataEndpointEnabled` is explicitly true.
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
            // Cosmos DB for MongoDB vCore: the host is parsed out of the connection string.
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
            // Azure Cache for Redis Enterprise / Managed Redis.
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
            // Event Grid topics/domains/namespaces: inline `inboundIpRules` (see `event_grid_allows_internet`).
            "microsoft.eventgrid/topics"
            | "microsoft.eventgrid/domains"
            | "microsoft.eventgrid/namespaces" => {
                if !event_grid_allows_internet(&row.properties) {
                    skipped_firewall += 1;
                    continue;
                }
                if let Some(host) = str_prop(&row.properties, &["endpoint"]).and_then(extract_host)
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
            // IoT Hub: inline network rule sets / legacy IP filters (see `iothub_allows_internet`).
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
            // Synapse: three endpoints (web/dev/SQL); the SQL one is reported on TCP:1433 (see
            // `default_port_for_paas`). Workspace firewall rules come from the ARM check (`fw_note`).
            "microsoft.synapse/workspaces" => {
                let mut hosts = Vec::new();
                for (pointer, src) in [
                    ("/connectivityEndpoints/web", "synapse_web_endpoint"),
                    ("/connectivityEndpoints/dev", "synapse_dev_endpoint"),
                    ("/connectivityEndpoints/sql", "synapse_sql_endpoint"),
                ] {
                    if let Some(h) = row
                        .properties
                        .pointer(pointer)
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
            // Azure Data Explorer (Kusto): inline `allowedIpRangeList` (see `kusto_allows_internet`);
            // both the query and the ingestion URIs are public names.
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
            // HDInsight: a cluster with Private Link enabled and outbound-only resource-provider
            // connection has no public inbound endpoints. Otherwise only the HTTPS connectivity
            // endpoints are reported.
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
            // Azure ML managed online endpoints: reported via their scoring URI.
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
            // Microsoft Purview: catalog and scan endpoints.
            "microsoft.purview/accounts" => {
                let mut hosts = Vec::new();
                for (pointer, src) in [
                    ("/endpoints/catalog", "purview_catalog_endpoint"),
                    ("/endpoints/scan", "purview_scan_endpoint"),
                ] {
                    if let Some(h) = row
                        .properties
                        .pointer(pointer)
                        .and_then(Value::as_str)
                        .and_then(extract_host)
                    {
                        hosts.push((h, src));
                    }
                }
                emit_fqdn_records(ctx, &row, hosts, None, None, dns, &mut records);
            }
            // Types matched by the ARG queries but not handled above produce no record.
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

/// Joins two optional detail fragments with `", "`, skipping whichever is absent.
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
///
/// Reads the two boolean flags synthesized by [`PAAS_DATA_SERVICES_KQL`]
/// (`hasPrivateEndpoint`, `hasIgnoredAclRules`); returns `None` when neither is set.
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

/// Turns the endpoint host names found for one PaaS resource into `ExposureRecord`s.
///
/// For each `(host, source)` in `hosts` (in order):
/// 1. IP-literal hosts in private ranges (RFC 1918, CGNAT, ULA, ...) are dropped: they cannot be
///    reached from the internet (e.g. VNet-internal Service Fabric management endpoints).
/// 2. The host itself is emitted with `source`.
/// 3. Every Azure DNS `CNAME` that transitively points at the host is emitted as `azure_dns_cname`
///    with a `cname_to=<host>` detail, since customers typically publish their own domain this way.
///
/// Finally, Azure DNS Alias records whose target is this very resource (`row.id`) are added.
/// Names are de-duplicated per call (first source wins). `public_ip` is copied onto every record;
/// `details` is copied onto direct hosts and Alias names, and prefixed onto CNAME details.
/// ACI groups use their real exposed ports, every other type a standard per-service default.
fn emit_fqdn_records(
    ctx: &EnumerationContext,
    row: &PaasRow,
    hosts: Vec<(String, &'static str)>,
    public_ip: Option<String>,
    details: Option<String>,
    dns: &DnsIndex,
    records: &mut Vec<ExposureRecord>,
) {
    let sub_name = ctx.subscription_name(&row.subscription_id);
    let resource_kind = format_resource_kind(&row.resource_type, row.kind.as_deref());
    let rtype_lower = row.resource_type.to_ascii_lowercase();
    let dynamic_port = if rtype_lower == "microsoft.containerinstance/containergroups" {
        extract_aci_ports(&row.properties)
    } else {
        None
    };

    // Builds one record; `source` also selects the port for the handful of multi-endpoint types.
    let mut push_record = |fqdn: String, source: &'static str, detail: Option<String>| {
        let port = dynamic_port
            .clone()
            .or_else(|| Some(default_port_for_paas(&rtype_lower, source).to_owned()));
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
    };

    let mut seen = HashSet::new();

    for (host, source) in hosts {
        // Ignore internal/RFC 1918 IP endpoints (e.g. VNet-internal Service Fabric clusters).
        if is_non_public_ip(&host) {
            continue;
        }
        if seen.insert(host.clone()) {
            push_record(host.clone(), source, details.clone());
        }
        // A host that was already seen still contributes its CNAME aliases (deduplicated via `seen`).
        for alias in dns.cname_aliases_for(&host) {
            if seen.insert(alias.clone()) {
                let alias_detail = match &details {
                    Some(d) => Some(format!("{d}, cname_to={host}")),
                    None => Some(format!("cname_to={host}")),
                };
                push_record(alias, "azure_dns_cname", alias_detail);
            }
        }
    }

    // Also include Azure DNS Alias records targeting this PaaS resource directly.
    for (alias_fqdn, src) in dns.fqdns_for_resource_id(&row.id) {
        if seen.insert(alias_fqdn.clone()) {
            push_record(alias_fqdn, src, details.clone());
        }
    }
}

/// Extracts exposed ports from an Azure Container Instance's `properties.ipAddress.ports` array.
///
/// Returns a sorted, de-duplicated, comma-separated `PROTO:PORT` list (protocol defaults to TCP),
/// or `None` when no valid port entry exists.
fn extract_aci_ports(props: &Value) -> Option<String> {
    let arr = props
        .pointer("/ipAddress/ports")
        .and_then(Value::as_array)?;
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
///
/// `resource_type_lower` must already be lowercased. Types not listed use HTTPS (`TCP:443`).
/// The Synapse SQL endpoint is special-cased by `source` because it shares its resource type
/// with the web/dev endpoints (which are plain HTTPS).
fn default_port_for_paas(resource_type_lower: &str, source: &str) -> &'static str {
    if source == "synapse_sql_endpoint" {
        return "TCP:1433";
    }
    match resource_type_lower {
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
    }
}

/// Collects normalized ARM IDs of App Service Environments configured with an Internal Load Balancer (ILB ASE).
///
/// `internalLoadBalancingMode` is `None` (or `0`) for an external ASE; any other non-empty value
/// (`Web`, `Publishing`, `Web, Publishing`, ...) puts at least part of the ASE behind an ILB, which
/// this inventory treats as private.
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

/// `true` when `properties.publicNetworkAccess` is explicitly `Disabled` (case-insensitive).
/// A missing value means the service default, which is public.
fn is_public_access_disabled(props: &Value) -> bool {
    str_prop(props, &["publicNetworkAccess"]).is_some_and(|v| v.eq_ignore_ascii_case("Disabled"))
}

/// Walks `keys` through nested JSON objects and returns the string at the end, if any.
fn str_prop<'a>(props: &'a Value, keys: &[&str]) -> Option<&'a str> {
    let mut cur = props;
    for key in keys {
        cur = cur.get(*key)?;
    }
    cur.as_str()
}

/// Extracts and normalizes a hostname from a full URL (`https://foo.example.com:443/path`) or bare host.
///
/// Strips the scheme, path, userinfo (`user:pass@`) and port, then lowercases and removes a trailing dot.
/// Bracketed IPv6 literals are not supported (the text before the first `:` is used).
pub fn extract_host(url_or_host: &str) -> Option<String> {
    let trimmed = url_or_host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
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
    fn builds_paas_row_by_moving_fields_and_rejects_malformed_rows() {
        let row = PaasRow::from_value(serde_json::json!({
            "id": "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites/app",
            "name": "app",
            "type": "microsoft.web/sites",
            "kind": null,
            "subscriptionId": "s",
            "tenantId": "t",
            "resourceGroup": "rg",
            "properties": { "defaultHostName": "app.azurewebsites.net" }
        }))
        .expect("valid row");
        assert_eq!(row.kind, None);
        assert_eq!(row.tenant_id.as_deref(), Some("t"));
        assert_eq!(row.location, None);
        assert_eq!(
            str_prop(&row.properties, &["defaultHostName"]),
            Some("app.azurewebsites.net")
        );

        // Missing required field and non-string optional field are both rejected.
        assert!(PaasRow::from_value(serde_json::json!({ "id": "x" })).is_none());
        assert!(
            PaasRow::from_value(serde_json::json!({
                "id": "x", "name": "n", "type": "t", "subscriptionId": "s",
                "resourceGroup": "rg", "location": 5
            }))
            .is_none()
        );
    }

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
