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
//! A resource is dropped when something makes it unreachable from arbitrary internet clients:
//! `publicNetworkAccess = Disabled`, a firewall whose default action is `Deny` without an
//! allow-all (`0.0.0.0/0`) rule, VNet/ILB/internal-only deployment, or a subnet NSG that has no
//! inbound-from-Internet allow rule. A resource whose firewall could not be read (e.g. RBAC) is
//! kept and tagged `firewall=unverified` rather than silently hidden.
//!
//! # Side outputs
//! Besides records, [`PaasDiscovery`] exposes a [`TrafficManagerIndex`] (so other enumerators can
//! name Public IPs / hosts that are Traffic Manager endpoints) and the Public IPs/IP resource IDs
//! "claimed" by PaaS services (APIM, ACI, Bastion) so the Direct Public IP enumerator does not
//! emit duplicate bare-IP rows for them.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Instant;

use serde::Deserialize;
use serde_json::Value;

use crate::azure::resource_graph;
use crate::enumerators::dns::DnsIndex;
use crate::enumerators::firewall::{
    ArmFirewallTarget, FirewallDecision, NsgIndex, aks_allows_internet, batch_allows_internet,
    container_app_allows_internet, cosmos_allows_internet, event_grid_allows_internet,
    iothub_allows_internet, kusto_allows_internet, search_allows_internet,
};
use crate::enumerators::{EnumerationContext, array_at, flag, join_ports, properties_of, str_at};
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
    resourceGroup,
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
///   (e.g. PostgreSQL/MySQL flexible servers with private access), i.e. not internet facing. SQL
///   managed instances are exempt from the `subnetId` test: they all live in a subnet, and their
///   public data endpoint is a separate opt-in (`publicDataEndpointEnabled`).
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
    and (isempty(properties.subnetId) or type =~ 'microsoft.sql/managedinstances')
    and tostring(properties.networkAcls.defaultAction) !~ 'Deny'
    and tostring(properties.networkACLs.defaultAction) !~ 'Deny'
    and tostring(properties.networkRuleSet.defaultAction) !~ 'Deny'
| project
    id,
    name,
    type,
    kind,
    subscriptionId,
    resourceGroup,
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
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    }

    /// Traffic Manager FQDNs (sorted) whose external endpoint target is `host_or_ip`.
    pub fn fqdns_for_host(&self, host_or_ip: &str) -> Vec<String> {
        normalize_fqdn(host_or_ip)
            .and_then(|h| self.host_to_fqdns.get(&h))
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    }

    /// Registers every enabled endpoint of the profile named `tm_fqdn`; disabled endpoints do not
    /// answer DNS queries.
    fn insert_endpoints(&mut self, endpoints: &[Value], tm_fqdn: &str) {
        for endpoint in endpoints.iter().map(properties_of) {
            if str_at(endpoint, "/endpointStatus")
                .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
            {
                continue;
            }
            if let Some(resource_id) = str_at(endpoint, "/targetResourceId") {
                self.insert_resource_target(resource_id, tm_fqdn);
            }
            if let Some(target) = str_at(endpoint, "/target") {
                self.insert_host_target(target, tm_fqdn);
            }
        }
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

/// Common ARG envelope of a PaaS resource plus its (already trimmed) `properties` bag. Rows that do
/// not match this shape are skipped.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PaasRow {
    /// ARM resource ID.
    id: String,
    /// Resource name (not the FQDN; e.g. an AI Search service name).
    name: String,
    /// ARM resource type as returned by ARG (original casing preserved for the report).
    #[serde(rename = "type")]
    resource_type: String,
    /// Optional ARM `kind` (e.g. `app,linux`, `OpenAI`).
    kind: Option<String>,
    /// Owning subscription GUID.
    subscription_id: String,
    /// Resource group name.
    resource_group: String,
    /// The `pack(...)` projection from the KQL; `Value::Null` when absent.
    #[serde(default)]
    properties: Value,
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
        if is_type(val, "microsoft.apimanagement/service")
            && str_at(val, "/properties/virtualNetworkType")
                .is_some_and(|v| v.eq_ignore_ascii_case("External"))
            && let Some(subnet_id) = str_at(
                val,
                "/properties/virtualNetworkConfiguration/subnetResourceId",
            )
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
        let (Some(id), Some(rtype)) = (str_at(val, "/id"), str_at(val, "/type")) else {
            continue;
        };
        let is_private_app = (rtype.eq_ignore_ascii_case("microsoft.web/sites")
            || rtype.eq_ignore_ascii_case("microsoft.web/sites/slots"))
            && val
                .get("properties")
                .is_some_and(|props| is_private_web_app(props, &internal_ases));
        if !is_private_app {
            targets.extend(ArmFirewallTarget::new(id, rtype));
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
    let internal_ases = collect_internal_ase_ids(&web_compute_rows);
    let internal_aca_envs = ids_where(
        &web_compute_rows,
        "microsoft.app/managedenvironments",
        |env| flag(env, "/properties/vnetConfiguration/internal"),
    );

    for val in web_compute_rows.into_iter().chain(data_service_rows) {
        let Ok(row) = serde_json::from_value::<PaasRow>(val) else {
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

        let props = &row.properties;
        // Apply ARM-level firewall check decision (Web Apps, SQL, Postgres, MySQL, Redis, ServiceBus, EventHubs).
        let fw_decision = firewall_decisions
            .get(&normalize_resource_id(&row.id))
            .copied()
            .unwrap_or(FirewallDecision::Allowed);
        if fw_decision == FirewallDecision::Blocked
            || is_restricted_inline(&rtype, props, &internal_ases, &internal_aca_envs)
        {
            skipped_firewall += 1;
            continue;
        }
        let mut details =
            (fw_decision == FirewallDecision::Unverified).then(|| "firewall=unverified".to_owned());
        let mut public_ip = None;

        // Each arm names the endpoints of a reachable resource. `None` emits nothing at all,
        // whereas an empty list still reports the Azure DNS Alias records targeting the resource.
        let hosts: Option<Hosts> = match rtype.as_str() {
            // App Service / Functions (and their deployment slots).
            "microsoft.web/sites" | "microsoft.web/sites/slots" => {
                let kind = row.kind.as_deref().map(|k| format!("kind={k}"));
                details = join_details(kind, details.as_deref());
                Some(web_app_hosts(props))
            }
            "microsoft.web/staticsites" => {
                let custom = array_at(props, "/customDomains")
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(normalize_fqdn)
                    .map(|h| (h, "static_web_app_custom_domain"));
                let default = fqdn_at(props, "/defaultHostname")
                    .map(|h| (h, "static_web_app_default_hostname"));
                Some(custom.chain(default).collect())
            }
            "microsoft.app/containerapps" => {
                let custom = array_at(props, "/configuration/ingress/customDomains")
                    .iter()
                    .filter_map(|domain| fqdn_at(domain, "/name"))
                    .map(|h| (h, "container_app_custom_domain"));
                let default = fqdn_at(props, "/configuration/ingress/fqdn")
                    .map(|h| (h, "container_app_fqdn"));
                Some(custom.chain(default).collect())
            }
            // API Management. The service owns a Public IP in every VNet mode, so its IP/ID are
            // claimed first (before any early `continue`); only then is public reachability decided.
            "microsoft.apimanagement/service" => {
                // Claim APIM's associated Public IP resource ID & IP addresses even if skipped as
                // Internal/NSG-blocked so Direct PIP does not re-emit them as bare IPs.
                if let Some(pip_id) = str_at(props, "/publicIpAddressId")
                    && !pip_id.trim().is_empty()
                {
                    claimed_pip_ids.insert(normalize_resource_id(pip_id));
                }
                let mut hosts = Vec::new();
                for ip in array_at(props, "/publicIPAddresses")
                    .iter()
                    .filter_map(Value::as_str)
                {
                    let trimmed = ip.trim();
                    if !trimmed.is_empty() {
                        public_ip.get_or_insert_with(|| trimmed.to_owned());
                        claimed_ip_addrs.insert(trimmed.to_ascii_lowercase());
                        // Names in Azure DNS that point (A/AAAA) at the APIM gateway IP.
                        hosts.extend(dns.fqdns_for_ip(ip));
                    }
                }

                // Internal VNet mode (or disabled public access) means no internet-facing gateway.
                let vnet_type = str_at(props, "/virtualNetworkType");
                if is_public_access_disabled(props)
                    || vnet_type.is_some_and(|v| v.eq_ignore_ascii_case("Internal"))
                {
                    skipped_firewall += 1;
                    continue;
                }
                // External VNet-injected APIM can still be restricted from the internet by its subnet NSG.
                if vnet_type.is_some_and(|v| v.eq_ignore_ascii_case("External"))
                    && let Some(subnet_id) =
                        str_at(props, "/virtualNetworkConfiguration/subnetResourceId")
                    && let Some(nsg_id) = nsg_index.nsg_id_for_subnet(subnet_id)
                    && !nsg_index.nsg_allows_internet(nsg_id, false, None)
                {
                    skipped_firewall += 1;
                    continue;
                }

                // After the DNS names of the gateway IP: custom hostnames, the gateway URL and
                // (unless disabled) the developer portal.
                hosts.extend(
                    array_at(props, "/hostnameConfigurations")
                        .iter()
                        .filter_map(|config| fqdn_at(config, "/hostName"))
                        .map(|h| (h, "apim_hostname")),
                );
                hosts.extend(url_host_at(props, "/gatewayUrl").map(|h| (h, "apim_gateway_url")));
                if !str_at(props, "/developerPortalStatus")
                    .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
                {
                    hosts.extend(
                        url_host_at(props, "/developerPortalUrl")
                            .map(|h| (h, "apim_developer_portal")),
                    );
                }
                Some(hosts)
            }
            // Bastion is not a "public endpoint" in itself, but its Public IP must be claimed so
            // the Direct Public IP enumerator does not list it; the `dnsName` FQDN is reported instead.
            "microsoft.network/bastionhosts" => {
                for config in array_at(props, "/ipConfigurations") {
                    if let Some(pip_id) = str_at(config, "/properties/publicIPAddress/id")
                        && !pip_id.trim().is_empty()
                    {
                        claimed_pip_ids.insert(normalize_resource_id(pip_id));
                    }
                }
                single(fqdn_at(props, "/dnsName"), "bastion_dns_name")
            }
            // Classic CDN endpoints: stopped/deleting endpoints do not serve traffic, so they are
            // ignored. Custom domains may be returned either nested (`properties.hostName`) or flat.
            "microsoft.cdn/profiles/endpoints" => {
                if str_at(props, "/resourceState").is_some_and(|s| {
                    s.eq_ignore_ascii_case("Stopped") || s.eq_ignore_ascii_case("Deleting")
                }) {
                    continue;
                }
                let custom = array_at(props, "/customDomains")
                    .iter()
                    .filter_map(|domain| {
                        domain
                            .pointer("/properties/hostName")
                            .or_else(|| domain.get("hostName"))
                            .and_then(Value::as_str)
                            .and_then(normalize_fqdn)
                    })
                    .map(|h| (h, "cdn_custom_domain"));
                let default = fqdn_at(props, "/hostName").map(|h| (h, "cdn_endpoint_hostname"));
                Some(custom.chain(default).collect())
            }
            "microsoft.dashboard/grafana" => {
                single(url_host_at(props, "/endpoint"), "managed_grafana_endpoint")
            }
            "microsoft.batch/batchaccounts" => single(
                url_host_at(props, "/accountEndpoint"),
                "batch_account_endpoint",
            ),
            // Private IP literals (VNet-internal clusters) are dropped by `emit_fqdn_records`.
            "microsoft.servicefabric/clusters" => single(
                url_host_at(props, "/managementEndpoint"),
                "service_fabric_management_endpoint",
            ),
            "microsoft.communication/communicationservices" => single(
                fqdn_at(props, "/hostName"),
                "communication_services_hostname",
            ),
            "microsoft.containerservice/managedclusters" => {
                details = Some("aks_api_server".to_owned());
                single(fqdn_at(props, "/fqdn"), "aks_api_server_fqdn")
            }
            // Azure Container Instances: only groups with a *Public* IP address type are exposed.
            // They are reported by FQDN (DNS names pointing at the IP plus the `dnsNameLabel` FQDN);
            // when no name exists, a bare-IP fallback record is emitted instead. The IP is claimed
            // in both cases so the Direct Public IP enumerator does not duplicate it.
            "microsoft.containerinstance/containergroups" => {
                if !str_at(props, "/ipAddress/type")
                    .is_some_and(|t| t.eq_ignore_ascii_case("Public"))
                {
                    continue;
                }
                let ip = str_at(props, "/ipAddress/ip")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let mut hosts = Vec::new();
                if let Some(ip) = &ip {
                    claimed_ip_addrs.insert(ip.to_ascii_lowercase());
                    hosts.extend(dns.fqdns_for_ip(ip));
                }
                hosts.extend(fqdn_at(props, "/ipAddress/fqdn").map(|h| (h, "aci_fqdn")));
                // Non-running groups are still reported, but annotated with their state.
                details = str_at(props, "/instanceView/state")
                    .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("Running"))
                    .map(|s| format!("state={s}"));
                if hosts.is_empty() {
                    if let Some(ip) = ip {
                        records.push(ExposureRecord {
                            endpoint: ip.clone(),
                            endpoint_kind: EndpointKind::PublicIpFallback,
                            public_ip: Some(ip),
                            port: extract_aci_ports(props),
                            details: join_details(
                                Some("aci_no_fqdn_found".to_owned()),
                                details.as_deref(),
                            ),
                            ..record_template(ctx, &row)
                        });
                    }
                    None
                } else {
                    public_ip = ip;
                    Some(hosts)
                }
            }
            // Traffic Manager: a DNS-level load balancer, always public by design. Besides emitting
            // the profile FQDN it records every enabled endpoint in `tm_index`, so other enumerators
            // can attach this FQDN to the Public IP / host that backs an endpoint. Disabled profiles
            // are ignored since they do not answer DNS queries.
            "microsoft.network/trafficmanagerprofiles" => {
                if str_at(props, "/profileStatus")
                    .is_some_and(|s| s.eq_ignore_ascii_case("Disabled"))
                {
                    continue;
                }
                let Some(tm_fqdn) = fqdn_at(props, "/dnsConfig/fqdn") else {
                    continue;
                };
                tm_index.insert_endpoints(array_at(props, "/endpoints"), &tm_fqdn);
                Some(vec![(tm_fqdn, "traffic_manager_fqdn")])
            }
            "microsoft.storage/storageaccounts" => {
                details = join_details(details, build_public_misconfig_hint(props).as_deref());
                Some(present([
                    (
                        fqdn_at(props, "/customDomain/name"),
                        "storage_custom_domain",
                    ),
                    (
                        url_host_at(props, "/primaryEndpoints/web"),
                        "storage_static_website",
                    ),
                    (
                        url_host_at(props, "/primaryEndpoints/blob"),
                        "storage_blob_endpoint",
                    ),
                ]))
            }
            "microsoft.keyvault/vaults" => {
                details = join_details(details, build_public_misconfig_hint(props).as_deref());
                single(url_host_at(props, "/vaultUri"), "key_vault_uri")
            }
            "microsoft.containerregistry/registries" => {
                details = join_details(details, build_public_misconfig_hint(props).as_deref());
                single(fqdn_at(props, "/loginServer"), "acr_login_server")
            }
            "microsoft.sql/servers"
            | "microsoft.dbforpostgresql/flexibleservers"
            | "microsoft.dbforpostgresql/servers"
            | "microsoft.dbformysql/flexibleservers"
            | "microsoft.dbformysql/servers" => {
                single(fqdn_at(props, "/fullyQualifiedDomainName"), "database_fqdn")
            }
            "microsoft.documentdb/databaseaccounts" => {
                single(url_host_at(props, "/documentEndpoint"), "cosmos_endpoint")
            }
            "microsoft.cache/redis" => single(fqdn_at(props, "/hostName"), "redis_hostname"),
            // Azure AI Foundry / OpenAI / Cognitive Services accounts; `kind` tells the API family.
            "microsoft.cognitiveservices/accounts" => {
                details = row.kind.as_deref().map(|k| format!("kind={k}"));
                single(
                    url_host_at(props, "/endpoint"),
                    "cognitive_services_endpoint",
                )
            }
            // Azure AI Search: the endpoint is derived rather than read from ARG; it is always
            // `<service-name>.search.windows.net`.
            "microsoft.search/searchservices" => {
                let host = format!("{}.search.windows.net", row.name.to_ascii_lowercase());
                Some(vec![(host, "ai_search_endpoint")])
            }
            // SignalR Service / Web PubSub share the same `hostName` shape.
            "microsoft.signalrservice/signalr" | "microsoft.signalrservice/webpubsub" => {
                single(fqdn_at(props, "/hostName"), "signalr_hostname")
            }
            "microsoft.servicebus/namespaces"
            | "microsoft.eventhub/namespaces"
            | "microsoft.relay/namespaces" => single(
                url_host_at(props, "/serviceBusEndpoint"),
                "messaging_endpoint",
            ),
            "microsoft.appconfiguration/configurationstores" => {
                single(url_host_at(props, "/endpoint"), "app_config_endpoint")
            }
            // Only the public data endpoint (TCP:3342) of a managed instance is of interest.
            "microsoft.sql/managedinstances" => single(
                sql_mi_public_host(props),
                "sql_managed_instance_public_endpoint",
            ),
            // Cosmos DB for MongoDB vCore: the host is parsed out of the connection string.
            "microsoft.documentdb/mongoclusters" => single(
                str_at(props, "/connectionString").and_then(extract_host_from_connection_string),
                "cosmos_mongo_cluster_endpoint",
            ),
            // Azure Cache for Redis Enterprise / Managed Redis.
            "microsoft.cache/redisenterprise" => {
                single(fqdn_at(props, "/hostName"), "redis_enterprise_hostname")
            }
            "microsoft.eventgrid/topics"
            | "microsoft.eventgrid/domains"
            | "microsoft.eventgrid/namespaces" => {
                single(url_host_at(props, "/endpoint"), "event_grid_endpoint")
            }
            "microsoft.devices/iothubs" => single(fqdn_at(props, "/hostName"), "iot_hub_hostname"),
            "microsoft.databricks/workspaces" => single(
                url_host_at(props, "/workspaceUrl"),
                "databricks_workspace_url",
            ),
            // The SQL endpoint is reported on TCP:1433 (see `default_port_for_paas`).
            "microsoft.synapse/workspaces" => Some(present([
                (
                    url_host_at(props, "/connectivityEndpoints/web"),
                    "synapse_web_endpoint",
                ),
                (
                    url_host_at(props, "/connectivityEndpoints/dev"),
                    "synapse_dev_endpoint",
                ),
                (
                    url_host_at(props, "/connectivityEndpoints/sql"),
                    "synapse_sql_endpoint",
                ),
            ])),
            // Azure Data Explorer: both the query and the ingestion URIs are public names.
            "microsoft.kusto/clusters" => Some(present([
                (url_host_at(props, "/uri"), "kusto_uri"),
                (
                    url_host_at(props, "/dataIngestionUri"),
                    "kusto_ingestion_uri",
                ),
            ])),
            // HDInsight: only the HTTPS connectivity endpoints are reported.
            "microsoft.hdinsight/clusters" => Some(
                array_at(props, "/connectivityEndpoints")
                    .iter()
                    .filter(|ep| {
                        str_at(ep, "/protocol").is_some_and(|p| p.eq_ignore_ascii_case("HTTPS"))
                    })
                    .filter_map(|ep| url_host_at(ep, "/location"))
                    .map(|h| (h, "hdinsight_https_endpoint"))
                    .collect(),
            ),
            // Azure ML managed online endpoints: reported via their scoring URI.
            "microsoft.machinelearningservices/workspaces/onlineendpoints" => single(
                url_host_at(props, "/scoringUri"),
                "azure_ml_scoring_endpoint",
            ),
            "microsoft.purview/accounts" => Some(present([
                (
                    url_host_at(props, "/endpoints/catalog"),
                    "purview_catalog_endpoint",
                ),
                (
                    url_host_at(props, "/endpoints/scan"),
                    "purview_scan_endpoint",
                ),
            ])),
            // Types matched by the ARG queries but not handled above produce no record.
            _ => None,
        };
        if let Some(hosts) = hosts {
            emit_fqdn_records(ctx, &row, hosts, public_ip, details, dns, &mut records);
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
        (base, extra) => base.or_else(|| extra.map(str::to_owned)),
    }
}

/// Surfaces common Azure PaaS firewall misconfigurations (e.g. Private Endpoint attached while
/// public access remains enabled, or IP/VNet rules configured while `defaultAction` is `Allow`).
///
/// Reads the two boolean flags synthesized by [`PAAS_DATA_SERVICES_KQL`]
/// (`hasPrivateEndpoint`, `hasIgnoredAclRules`); returns `None` when neither is set.
fn build_public_misconfig_hint(props: &Value) -> Option<String> {
    let mut notes = Vec::new();
    if flag(props, "/hasPrivateEndpoint") {
        notes.push("Private Endpoint present but public access still open");
    }
    if flag(props, "/hasIgnoredAclRules") {
        notes.push("IP/VNet rules ignored because defaultAction=Allow");
    }
    (!notes.is_empty()).then(|| notes.join("; "))
}

/// A record carrying everything the rows of one PaaS resource share; callers fill in the endpoint.
fn record_template(ctx: &EnumerationContext, row: &PaasRow) -> ExposureRecord {
    ExposureRecord {
        endpoint: String::new(),
        endpoint_kind: EndpointKind::Fqdn,
        fqdn: None,
        fqdn_source: None,
        public_ip: None,
        port: None,
        category: ExposureCategory::PaasPublicEndpoint,
        subscription_id: row.subscription_id.clone(),
        subscription_name: ctx.subscription_name(&row.subscription_id),
        resource_group: row.resource_group.clone(),
        resource_type: row.resource_type.clone(),
        resource_kind: format_resource_kind(&row.resource_type, row.kind.as_deref()),
        resource_name: row.name.clone(),
        resource_id: row.id.clone(),
        details: None,
        tls: None,
        backed_by_nva_firewall: false,
    }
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
    hosts: Hosts,
    public_ip: Option<String>,
    details: Option<String>,
    dns: &DnsIndex,
    records: &mut Vec<ExposureRecord>,
) {
    let rtype = row.resource_type.to_ascii_lowercase();
    let aci_ports = (rtype == "microsoft.containerinstance/containergroups")
        .then(|| extract_aci_ports(&row.properties))
        .flatten();
    let template = ExposureRecord {
        public_ip,
        ..record_template(ctx, row)
    };

    // Builds one record; `source` also selects the port for the handful of multi-endpoint types.
    let mut push_record = |fqdn: String, source: &'static str, details: Option<String>| {
        let port = aci_ports
            .clone()
            .or_else(|| Some(default_port_for_paas(&rtype, source).to_owned()));
        records.push(ExposureRecord {
            endpoint: fqdn.clone(),
            fqdn: Some(fqdn),
            fqdn_source: Some(source.to_owned()),
            port,
            details,
            ..template.clone()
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
                let cname_to = format!("cname_to={host}");
                let alias_details = join_details(details.clone(), Some(&cname_to));
                push_record(alias, "azure_dns_cname", alias_details);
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
    let ports = array_at(props, "/ipAddress/ports")
        .iter()
        .filter_map(|item| {
            let port = item.get("port").and_then(Value::as_u64)?;
            let protocol = str_at(item, "/protocol").unwrap_or("TCP");
            Some(format_proto_port(protocol, &port.to_string()))
        })
        .collect::<BTreeSet<_>>();
    join_ports(&ports)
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
        "microsoft.documentdb/mongoclusters" => "TCP:10260",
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

/// `true` when the ARG row is of `resource_type` (case-insensitive).
fn is_type(row: &Value, resource_type: &str) -> bool {
    str_at(row, "/type").is_some_and(|t| t.eq_ignore_ascii_case(resource_type))
}

/// Normalized IDs of the ARG rows of `resource_type` that satisfy `predicate`.
fn ids_where(
    rows: &[Value],
    resource_type: &str,
    predicate: impl Fn(&Value) -> bool,
) -> HashSet<String> {
    rows.iter()
        .filter(|row| is_type(row, resource_type) && predicate(row))
        .filter_map(|row| str_at(row, "/id"))
        .map(normalize_resource_id)
        .collect()
}

/// Collects normalized ARM IDs of App Service Environments configured with an Internal Load Balancer (ILB ASE).
///
/// `internalLoadBalancingMode` is `None` (or `0`) for an external ASE; any other non-empty value
/// (`Web`, `Publishing`, `Web, Publishing`, ...) puts at least part of the ASE behind an ILB, which
/// this inventory treats as private.
fn collect_internal_ase_ids(web_compute_rows: &[Value]) -> HashSet<String> {
    ids_where(
        web_compute_rows,
        "microsoft.web/hostingenvironments",
        |ase| {
            str_at(ase, "/properties/internalLoadBalancingMode")
                .map(str::trim)
                .is_some_and(|m| !m.is_empty() && !m.eq_ignore_ascii_case("None") && m != "0")
        },
    )
}

/// `true` when `properties.publicNetworkAccess` is explicitly `Disabled` (case-insensitive).
/// A missing value means the service default, which is public.
fn is_public_access_disabled(props: &Value) -> bool {
    str_at(props, "/publicNetworkAccess").is_some_and(|v| v.eq_ignore_ascii_case("Disabled"))
}

/// `true` for a Web App / slot that is private whatever its access restrictions say: public
/// network access disabled, or hosted in an ILB App Service Environment.
fn is_private_web_app(props: &Value, internal_ases: &HashSet<String>) -> bool {
    is_public_access_disabled(props)
        || str_at(props, "/hostingEnvironmentProfile/id")
            .is_some_and(|id| internal_ases.contains(&normalize_resource_id(id)))
}

/// Whether the network settings carried by the ARG row itself keep internet clients out.
///
/// API Management is not covered: its check needs the subnet NSG and runs after its Public IPs
/// have been claimed (see [`process_paas_rows`]).
fn is_restricted_inline(
    resource_type_lower: &str,
    props: &Value,
    internal_ases: &HashSet<String>,
    internal_aca_envs: &HashSet<String>,
) -> bool {
    match resource_type_lower {
        "microsoft.web/sites" | "microsoft.web/sites/slots" => {
            is_private_web_app(props, internal_ases)
        }
        "microsoft.web/staticsites" | "microsoft.dashboard/grafana" => {
            is_public_access_disabled(props)
        }
        "microsoft.app/containerapps" => !container_app_allows_internet(props, internal_aca_envs),
        "microsoft.batch/batchaccounts" => {
            is_public_access_disabled(props) || !batch_allows_internet(props)
        }
        "microsoft.containerservice/managedclusters" => !aks_allows_internet(props),
        "microsoft.documentdb/databaseaccounts" => !cosmos_allows_internet(props),
        "microsoft.search/searchservices" => !search_allows_internet(props),
        "microsoft.eventgrid/topics"
        | "microsoft.eventgrid/domains"
        | "microsoft.eventgrid/namespaces" => !event_grid_allows_internet(props),
        "microsoft.devices/iothubs" => !iothub_allows_internet(props),
        "microsoft.kusto/clusters" => !kusto_allows_internet(props),
        "microsoft.sql/managedinstances" => !flag(props, "/publicDataEndpointEnabled"),
        // Private Link with an outbound-only resource-provider connection leaves no public inbound.
        "microsoft.hdinsight/clusters" => {
            str_at(props, "/networkProperties/privateLink")
                .is_some_and(|v| v.eq_ignore_ascii_case("Enabled"))
                && str_at(props, "/networkProperties/resourceProviderConnection")
                    .is_some_and(|v| v.eq_ignore_ascii_case("Outbound"))
        }
        _ => false,
    }
}

/// Endpoint host names of one resource, each with its `fqdn_source` label.
type Hosts = Vec<(String, &'static str)>;

/// The host name stored at `pointer`, normalized.
fn fqdn_at(props: &Value, pointer: &str) -> Option<String> {
    str_at(props, pointer).and_then(normalize_fqdn)
}

/// The host of the URL (or bare host) stored at `pointer`.
fn url_host_at(props: &Value, pointer: &str) -> Option<String> {
    str_at(props, pointer).and_then(extract_host)
}

/// Public data endpoint of a SQL managed instance, `<name>.public.<zone>...`, derived from
/// `fullyQualifiedDomainName` (`<name>.<zone>...`), which is the VNet-only endpoint.
fn sql_mi_public_host(props: &Value) -> Option<String> {
    let private = fqdn_at(props, "/fullyQualifiedDomainName")?;
    let (name, zone) = private.split_once('.')?;
    Some(format!("{name}.public.{zone}"))
}

/// Labels the only endpoint of a resource; `None` (emit nothing) when it has none.
fn single(host: Option<String>, source: &'static str) -> Option<Hosts> {
    host.map(|h| vec![(h, source)])
}

/// Keeps the endpoints that are present, in order.
fn present<const N: usize>(endpoints: [(Option<String>, &'static str); N]) -> Hosts {
    endpoints
        .into_iter()
        .filter_map(|(host, source)| host.map(|h| (h, source)))
        .collect()
}

/// Every name bound to a Web App: `hostNames` (the default `*.azurewebsites.net` name plus custom
/// domains), or `defaultHostName` alone when that list is missing or empty.
fn web_app_hosts(props: &Value) -> Hosts {
    let default_host = fqdn_at(props, "/defaultHostName");
    let mut hosts: Hosts = array_at(props, "/hostNames")
        .iter()
        .filter_map(Value::as_str)
        .filter_map(normalize_fqdn)
        .map(|h| {
            let source = if default_host.as_ref() == Some(&h) {
                "app_service_default_hostname"
            } else {
                "app_service_custom_domain"
            };
            (h, source)
        })
        .collect();
    if hosts.is_empty()
        && let Some(default_host) = default_host
    {
        hosts.push((default_host, "app_service_default_hostname"));
    }
    hosts
}

/// Extracts and normalizes a hostname from a full URL (`https://foo.example.com:443/path`) or bare host.
///
/// Strips the scheme, path, userinfo (`user:pass@`) and port, then lowercases and removes a trailing dot.
/// Bracketed IPv6 literals are not supported (the text before the first `:` is used).
fn extract_host(url_or_host: &str) -> Option<String> {
    let trimmed = url_or_host.trim();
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
    fn sql_managed_instance_reports_its_public_endpoint_host() {
        let props = serde_json::json!({
            "fullyQualifiedDomainName": "mi1.abc123.database.windows.net"
        });
        assert_eq!(
            sql_mi_public_host(&props).as_deref(),
            Some("mi1.public.abc123.database.windows.net")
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
