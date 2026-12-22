# rust-public-fqdn-inventory

Fast, asynchronous Rust CLI to enumerate **every internet-exposed FQDN (and fallback Public IP)** across an entire Azure Entra tenant, filter out resources whose firewall/NSG/private-endpoint configuration precludes real internet access, and probe exposed endpoints (full TLS + X.509 certificate chain capture on port `443` and known implicit-TLS ports, plus fast TCP reachability checks on non-443 TCP ports).

---

## Architecture

The tool is engineered for high throughput across large Azure tenants (hundreds of subscriptions and thousands of endpoints) using your existing developer CLI login (`az login` / `azd auth login`).

```text
  DeveloperToolsCredential / AzureCliCredential (cached in-memory ARM bearer token)
                                      │
                                      ▼
                     ARM Subscriptions API (enabled only)
                                      │
       ┌──────────────────────────────┴──────────────────────────────┐
       ▼                                                             ▼
 Phase 1a — Parallel Azure Resource Graph (ARG)           Public DNS Zone Records
  • DNS zones, Front Door profiles + afdEndpoints         (concurrent ARM REST)
  • Public IPs, public NICs, public Load Balancers, NVA firewalls
  • Application Gateways, VNet Subnet -> NSG map
  • PaaS Web/Compute (incl. ILB ASEs) & PaaS Data/AI/Messaging
       │
       ▼
 Phase 1b — Overlapped Concurrent ARM REST Fan-out (HTTP/2, semaphore-bounded, 429-aware)
  • Front Door Standard/Premium: customDomains, originGroups & origins, routes, ruleSets & rules
    (Classic rulesEngines when ARG omits them)
  • PaaS firewalls not in ARG: Web App / Slot config/web, SQL/Synapse/PG/MySQL/Redis/MongoDB
    vCore firewallRules, Service Bus/Event Hubs/Relay networkRuleSets/default
    (bounded to 1,024 live tasks; duplicate resource IDs are checked once)
  • Targeted ARG lookups for Load Balancer backend NICs and for ONLY the NSGs attached to
    public NICs, LB backend NICs, AppGWs, and External APIM (`id in~ (...)` chunks run 4 at a time)
       │
       ▼
 Phase 2 — In-Memory Correlation, Firewall Filtering & FQDN-First Resolution
  • Exclude firewalled / Private-Endpoint-only / VNet-only / NSG-blocked / migrated resources
  • Exclude Application Gateways fronted by Azure Front Door or with private-only listeners
  • Resolve FQDNs first (custom domains -> listeners -> Azure DNS A/AAAA/Alias/CNAME
    -> Traffic Manager -> PIP dnsSettings.fqdn -> reverseFqdn); raw IP only as fallback
  • Sort deterministically by Subscription -> Resource Group -> Resource Kind
       │
       ▼
 Phase 3 — High-Parallelism TLS & Non-443 TCP Reachability Probing
  • Deduplicates unique targets; smooth DNS rate pacer (--dns-qps, A-only lookups) + retry/backoff
  • Bounded worker pool (`--tls-concurrency` tasks alive at any time, however many targets)
  • Implicit-TLS ports (443, Redis 6380, Redis Enterprise 10000, MongoDB vCore 10260,
    Service Fabric 19080, alt-HTTPS 8443/4443/9443): full TLS + X.509 cert chain capture
  • Other non-443 TCP ports (SQL 1433, PostgreSQL 5432, MySQL 3306, SSH, etc.):
    fast TCP connect probe on the actual exposed port (TLS skipped)
  • UDP-only endpoints: marked Not Applicable (UDP Only) with zero timeout delay
  • Promotes IP-only endpoints whose TLS certificate reveals a public DNS SAN/CN
    (`fqdn_source = tls_cert_san`) and re-verifies TLS using that FQDN as SNI
  • Excludes Public IPs & custom domains routed through third-party NVA firewalls that do not
    reply (while keeping open default PaaS hostnames like *.azurewebsites.net)
       │
       ▼
 Phase 4 — Front Door Origin DNS, Application Gateway Chain & Destinations (DNS skippable with --skip-origin-dns)
  • Resolves every unique Front Door origin hostname (shared DNS pacer + public-DNS recovery pass)
  • Literal-IP origins are reported as `Direct IP` without a lookup
  • Origins that are Application Gateway public frontends: the gateway is read via ARM
    (bounded, concurrent) and the request Front Door would send is replayed against it
    (listener → rule/path map → backend pool), then pool FQDNs are resolved too
  • Classifies where every chain finally lands: tenant resource (+ resource ID), Azure outside
    the inventory, private network, AWS / Google Cloud / ... (reverse DNS), or external
       │
       ▼
 Structured Output (`.xlsx` multi-sheet workbook with frozen-header Tables + Summary,
 or `csv` with an optional companion `--fd-routes-csv`); diagnostics & timings on stderr
```

### Source Layout

| Path | Responsibility |
| :--- | :--- |
| `src/main.rs` | CLI entry point and pipeline orchestration (auth → enumerate → probe → origin DNS → Application Gateway chain → destinations → output), CSV writer, run summary |
| `src/cli.rs`, `src/auth.rs`, `src/error.rs` | `clap` arguments, cached ARM bearer-token provider, error type |
| `src/azure/` | ARM client (retry/backoff/throttling), Resource Graph pager, subscription discovery |
| `src/columns.rs` | **Single definition** of the `Public Exposure`, `Front Door Routing` and `Ingress Destinations` columns (Excel header, CSV header, width, record → cell mapping) shared by the Excel and CSV writers, so they cannot drift apart; also composes the one-line `Ingress Chain` summary |
| `src/model.rs` | Domain types: `ExposureRecord`, `FrontDoorRouteRecord`, `AppGwChain`, `TlsProbeResult` |
| `src/enumerators/` | One module per resource family (`front_door`, `app_gateway`, `public_ip`, `firewall` (NSG/PaaS ACL evaluation), `paas`, `dns`) plus `appgw_chain` (Front Door → Application Gateway → backend replay) and `mod.rs` (phase orchestration) |
| `src/destination.rs` | Final-destination classification (tenant inventory, private-IP owners, Azure IP ranges, reverse DNS) and the per-FQDN `Ingress Destinations` summary |
| `src/tls.rs` | Paced DNS resolver (A-only OS lookups, public-DNS recovery, reverse lookups), TLS/TCP probing, certificate chain extraction, Front Door origin / Application Gateway backend DNS |
| `src/pool.rs` | Bounded-concurrency helpers shared by every fan-out stage |
| `src/excel.rs` | `.xlsx` workbook (tables, status formats, Summary sheet) |

### Key Design Choices
- **Windows-friendly native TLS & static CRT**: ARM/ARG REST calls use `reqwest` with Windows `native-tls`, and TLS:443 probing uses `tokio-rustls` + `ring` + `webpki-roots` + `x509-parser` (no CMake/NASM/AWS-LC C build required).
- **Zero redundant CLI auth calls**: [`TokenProvider`](./src/auth.rs) caches the ARM bearer token in memory behind a `RwLock` and refreshes it 5 minutes before expiry (single-flight, so concurrent callers share one refresh).
- **Throttling resilience**: [`ArmClient`](./src/azure/mod.rs) honors `429`/`408`/`5xx`, `Retry-After`, and Azure Resource Graph's `x-ms-user-quota-resets-after` (`HH:MM:SS`) header with exponential backoff and per-call jitter (concurrent workers no longer retry in lock-step). Connection resets while sending a request or reading a response body are retried too.
- **Run-scoped DNS reuse, A-only lookups and paced recovery**: TLS probing, Front Door origin resolution and Application Gateway backend resolution share successful and in-flight DNS lookups by hostname, even when the ports differ. Failures remain eligible for retry. Primary lookups ask the OS resolver for IPv4 (`A`) records only (via `getaddrinfo` with an `AF_INET` hint), so one lookup is **one query on the wire** (excluding retries); this is why one lookup normally costs one query, and the default pace of `120` lookups/sec stays under the 150 queries/sec per client that home routers commonly allow (`unbound`'s `ip-ratelimit`), dropping the excess without a reply. A name that exists but has no `A` record is retried once without the family restriction, so IPv6-only hosts are still found (such names cost extra, unpaced queries). After a quiet window, unresolved names are checked with UDP queries against public recursive DNS (`1.1.1.1` / `8.8.8.8`) at up to `40` queries/sec (never above `--dns-qps`): `A` first, `AAAA` when `A` returns neither an address nor NXDOMAIN. Recovery distinguishes NXDOMAIN from having neither address record and falls back to the OS resolver if public DNS cannot give a usable result.
- **Bounded concurrency everywhere**: fan-out stages (TLS probes, DNS batches, cert-SAN re-verification, ARM firewall checks, Application Gateway / NIC fetches, chunked ARG `id in~` lookups) use bounded worker pools, so memory and task counts stay flat for tens of thousands of targets. Every HTTP request additionally passes through the shared `--concurrency` semaphore in `ArmClient`.
- **Compute once, reuse**: Front Door rule conditions/actions are compiled once per rule (not once per route × FQDN × rule); NSG rules are stored inbound-only and priority-sorted, with verdicts cached per NSG for direct Public IPs on NICs without application security groups; Application Gateway replays are memoized per (frontend, host header, origin ports, route patterns).
- **Deterministic output**: rows are sorted/de-duplicated with stable keys, and a gateway's public frontends are processed in ARM configuration order (not hash order), so repeated runs on the same tenant produce the same rows.

Use `--verbose` to see DNS attempt and reuse counts and total elapsed time. To measure DNS reuse without Azure credentials or external DNS, run `cargo test --release --locked benchmark_dns_reuse -- --ignored --nocapture`. This compares cached and uncached lookup scheduling on a fixed loopback workload; it does not measure tenant scan time.

---

## Checked Azure Resource Types & Implemented Skip Conditions

Application Gateways and direct Public IPs use every FQDN source (listeners / custom domains, Azure Public DNS `A`/`AAAA`/Alias/transitive `CNAME`, Traffic Manager, Public IP `dnsSettings.fqdn`/`reverseFqdn`). PaaS resources use their service hostnames plus Azure DNS `CNAME`/Alias records (`A`/`AAAA` records only for APIM and ACI). A raw Public IP is emitted **only** when no FQDN can be determined.

For resources whose firewall is read through a separate ARM call (web apps, databases, Redis, messaging namespaces, Synapse), a resource whose configuration cannot be read is kept and annotated `firewall=unverified`.

### Edge, Networking & IaaS

| Resource Type | Category | Exposed Endpoints Checked | Implemented Skip Conditions |
| :--- | :--- | :--- | :--- |
| `Microsoft.Cdn/profiles` + `Microsoft.Cdn/profiles/afdEndpoints` (Azure Front Door Standard/Premium) | `Azure Front Door` | Custom domains, `*.azurefd.net` endpoints, transitive Azure DNS `CNAME`s | Skips disabled `afdEndpoints` (`enabledState == Disabled`). Also indexes all enabled origins & Private Link targets to exclude downstream Application Gateways. The `Front Door Routing` dataset still lists disabled endpoints/routes/origins with a `State`. |
| `Microsoft.Network/frontDoors` (Azure Front Door Classic) | `Azure Front Door` | Frontend endpoint hostnames (custom domains & `*.azurefd.net`), `CNAME` aliases | Skips migrated or deleting profiles (`resourceState` in `Migrated`/`Deleting`, or `extendedProperties.MigratedTo` non-empty) everywhere; disabled profiles are skipped in `Public Exposure` but listed (as `Disabled (Profile)`) in `Front Door Routing`. |
| `Microsoft.Cdn/profiles/endpoints` (Classic Azure CDN) | `Other PaaS Public Endpoint` | Custom domains, CDN endpoint `hostName`, `CNAME` aliases | Skips endpoints with `resourceState` in `Stopped` or `Deleting`. |
| `Microsoft.Network/applicationGateways` | `Public App Gateway` | Public `httpListeners` `hostName`/`hostNames`, Azure DNS `A`/Alias/`CNAME`, Traffic Manager, PIP `dnsSettings.fqdn`/`reverseFqdn`, or IP fallback | Skips private-only gateways (no public `frontendIPConfiguration` OR zero `httpListeners` bound to a public frontend, e.g. v2 management-only PIPs); skips gateways behind Azure Front Door (matched via Private Link target ID, Public IP, PIP FQDN, DNS FQDN, or when all public listener hostnames are fronted by Front Door); skips gateways whose subnet NSG blocks arbitrary internet inbound (`*`/`Internet`/`0.0.0.0/0`/`::/0`, ignoring `65200-65535` management port and ASG-only destination rules); skips individual listeners bound to private frontends or fronted by Front Door. *(Stopped gateways with public listeners and no NSG/Front Door block are kept and annotated `state=Stopped`.)* |
| `Microsoft.Network/trafficManagerProfiles` | `Other PaaS Public Endpoint` | `dnsConfig.fqdn` + Azure DNS `CNAME`s (also indexes backend targets for PIP/AppGW FQDN enrichment) | Skips disabled profiles (`profileStatus == Disabled`); ignores disabled endpoints when building target mappings. |
| `Microsoft.Network/bastionHosts` | `Other PaaS Public Endpoint` | `properties.dnsName` (`*.bastion.azure.com`) + `CNAME`/Alias records | Claims its Public IP(s) so Direct PIP does not emit a duplicate bare IP. |
| `Microsoft.Network/publicIPAddresses` (VMs via NICs, Load Balancers, Azure Firewalls, VPN Gateways, etc.) | `Direct Public IP` | Azure DNS `A`/`AAAA`/Alias/`CNAME`, Traffic Manager, `dnsSettings.fqdn`, `reverseFqdn`, or raw IP fallback | Skips unallocated IPs; skips unattached IPs; skips outbound-only NAT Gateway IPs; skips Public IPs already claimed by Application Gateway, APIM, Bastion, or ACI; skips Load Balancer frontend IPs with zero inbound LB/NAT rules (e.g. AKS egress-only IPs), zero backend pool members (empty backend pools), or where every customer-visible backend NIC is blocked from arbitrary internet inbound by its NIC/Subnet NSG (with ASG membership checks); for NIC-attached IPs (VMs), skips when NIC NSG or Subnet NSG denies arbitrary internet inbound (with ASG membership checks) OR when a `Standard` SKU Public IP has no NSG (Azure secure-by-default); for Public IPs fronting third-party NVA firewalls (detected via Marketplace VM/VMSS publisher and correlated to NICs & Load Balancer backend pools) or Microsoft-managed Azure Batch/ML CloudService Load Balancers (`*-azurebatch-cloudserviceloadbalancer`), **automatically excludes any endpoint that does not reply to TLS/TCP probing** (indicating the firewall or managed NSG actively drops inbound traffic). |

### Web, Compute & API PaaS

| Resource Type | Category | Exposed Endpoints Checked | Implemented Skip Conditions |
| :--- | :--- | :--- | :--- |
| `Microsoft.Web/sites` (Web Apps, Function Apps, Standard Logic Apps) & `Microsoft.Web/sites/slots` (Deployment Slots) | `Other PaaS Public Endpoint` | Custom domains, `defaultHostName`, `hostNames`, Azure DNS `CNAME`/Alias | Skips when `publicNetworkAccess == Disabled`; skips apps hosted inside an Internal Load Balancer App Service Environment (`Microsoft.Web/hostingEnvironments` with `internalLoadBalancingMode != None`); fetches ARM `config/web`, where the first unconditional `Any`/`0.0.0.0/0` rule in `ipSecurityRestrictions` decides; otherwise `ipSecurityRestrictionsDefaultAction` decides, and without a default action any specific Allow rule (Private Endpoint, VNet, Service Tag such as `AzureFrontDoor.Backend`, header filter such as `x-azure-fdid`, or IP allow-list) hides the app; post-probe, excludes any custom domain whose public DNS resolves to a tenant NVA firewall Public IP and does not reply (while keeping the default `*.azurewebsites.net` hostname whenever it responds). |
| `Microsoft.Web/staticSites` (Static Web Apps) | `Other PaaS Public Endpoint` | `customDomains`, `defaultHostname`, `CNAME`/Alias | Skips when `publicNetworkAccess == Disabled`. |
| `Microsoft.App/containerApps` (with `Microsoft.App/managedEnvironments`) | `Other PaaS Public Endpoint` | Ingress `customDomains`, `ingress.fqdn`, `CNAME`/Alias | Skips when `ingress.external != true`, when hosted inside an internal-only `managedEnvironment` (`vnetConfiguration.internal == true`), or when `ingress.ipSecurityRestrictions` restrict access to specific IP ranges (or deny `0.0.0.0/0`). |
| `Microsoft.ApiManagement/service` (APIM) | `Other PaaS Public Endpoint` | Custom `hostnameConfigurations`, `gatewayUrl`, `developerPortalUrl` (if enabled), Azure DNS `A`/`CNAME` for public IPs | Skips when `publicNetworkAccess == Disabled`, when `virtualNetworkType == Internal`, or when `virtualNetworkType == External` and its subnet NSG denies arbitrary internet inbound. Claims APIM's Public IP(s) & `publicIpAddressId` to prevent bare-IP duplication. |
| `Microsoft.ContainerService/managedClusters` (AKS API Server) | `Other PaaS Public Endpoint` | Cluster API server `fqdn`, `CNAME`/Alias | Skips private clusters (`enablePrivateCluster == true`) and clusters with restricted `apiServerAccessProfile.authorizedIPRanges` (non-empty and not containing `0.0.0.0/0` or `::/0`). |
| `Microsoft.ContainerInstance/containerGroups` (ACI) | `Other PaaS Public Endpoint` | `ipAddress.fqdn`, Azure DNS `A`/`CNAME`, or IP fallback | Skips private container groups (`ipAddress.type != Public`). Claims its IP to prevent Direct PIP duplication. *(Public container groups that are not `Running` are kept and annotated `state=<state>`.)* |
| `Microsoft.Dashboard/grafana` (Managed Grafana) | `Other PaaS Public Endpoint` | `endpoint` | Skips when `publicNetworkAccess == Disabled`. |
| `Microsoft.Batch/batchAccounts` | `Other PaaS Public Endpoint` | `accountEndpoint` | Skips when `publicNetworkAccess == Disabled` or `networkProfile.accountAccess.defaultAction == Deny`. |
| `Microsoft.ServiceFabric/clusters` | `Other PaaS Public Endpoint` | `managementEndpoint` | Skips private/RFC 1918 IP management endpoints (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, etc.); public endpoints are kept (typically listening on non-443 port `19080`). |
| `Microsoft.Communication/communicationServices` | `Other PaaS Public Endpoint` | `hostName` | Emitted when `hostName` is present. |

### Data, Analytics, AI/ML, IoT, Configuration & Messaging PaaS

> **Shared ARG pre-filter across all resources in this group**: automatically skips any resource with `publicNetworkAccess` in `Disabled`/`SecuredByPerimeter`, `network.publicNetworkAccess == Disabled`, VNet-injected `network.delegatedSubnetResourceId` or `subnetId` set (SQL Managed Instances are exempt from the `subnetId` test, as they always have one), or `networkAcls`/`networkACLs`/`networkRuleSet.defaultAction == Deny`.

| Resource Type | Category | Exposed Endpoints Checked | Additional Implemented Skip Conditions |
| :--- | :--- | :--- | :--- |
| `Microsoft.Storage/storageAccounts` | `Other PaaS Public Endpoint` | `customDomain.name`, `primaryEndpoints.web` (static website), `primaryEndpoints.blob`, `CNAME`/Alias | Shared pre-filter (`publicNetworkAccess == Disabled` or `networkAcls.defaultAction == Deny`). Annotates `details` if a Private Endpoint exists or IP/VNet rules are ignored due to `defaultAction == Allow`. |
| `Microsoft.KeyVault/vaults` | `Other PaaS Public Endpoint` | `vaultUri` | Shared pre-filter (`publicNetworkAccess == Disabled` or `networkAcls.defaultAction == Deny`). Annotates `details` if a Private Endpoint exists while public access is still open, or if IP/VNet rules are ignored because `defaultAction == Allow`. |
| `Microsoft.ContainerRegistry/registries` (ACR) | `Other PaaS Public Endpoint` | `loginServer` | Shared pre-filter (`publicNetworkAccess == Disabled` or `networkRuleSet.defaultAction == Deny`). Annotates `details` if a Private Endpoint exists while public access remains open. |
| `Microsoft.AppConfiguration/configurationStores` | `Other PaaS Public Endpoint` | `endpoint` | Shared pre-filter (`publicNetworkAccess == Disabled`). |
| `Microsoft.Sql/servers` | `Other PaaS Public Endpoint` | `fullyQualifiedDomainName` | Shared pre-filter + concurrent ARM `/firewallRules` check: skips unless an explicit `0.0.0.0`–`255.255.255.255` allow-all rule exists. |
| `Microsoft.Sql/managedInstances` | `Other PaaS Public Endpoint` | Public data endpoint `<name>.public.<zone>` (`TCP:3342`), derived from `fullyQualifiedDomainName` | Skips unless `publicDataEndpointEnabled == true`. |
| `Microsoft.DBforPostgreSQL/flexibleServers` & `servers` | `Other PaaS Public Endpoint` | `fullyQualifiedDomainName` | Shared pre-filter (including VNet `delegatedSubnetResourceId`) + concurrent ARM `/firewallRules` check: skips unless `0.0.0.0`–`255.255.255.255` is allowed. |
| `Microsoft.DBforMySQL/flexibleServers` & `servers` | `Other PaaS Public Endpoint` | `fullyQualifiedDomainName` | Shared pre-filter (including VNet `delegatedSubnetResourceId`) + concurrent ARM `/firewallRules` check: skips unless `0.0.0.0`–`255.255.255.255` is allowed. |
| `Microsoft.DocumentDB/databaseAccounts` (Cosmos DB) | `Other PaaS Public Endpoint` | `documentEndpoint` | Shared pre-filter + skips when `isVirtualNetworkFilterEnabled == true` or `ipRules` is non-empty without `0.0.0.0/0`. |
| `Microsoft.DocumentDB/mongoClusters` (Cosmos MongoDB vCore) | `Other PaaS Public Endpoint` | Host parsed from `connectionString` (`TCP:10260`) | Shared pre-filter (`publicNetworkAccess == Disabled`) + concurrent ARM `/firewallRules` check: skips unless `0.0.0.0`–`255.255.255.255` is allowed. |
| `Microsoft.Cache/Redis` | `Other PaaS Public Endpoint` | `hostName` | Shared pre-filter (including VNet `subnetId`) + concurrent ARM `/firewallRules` check: skips when firewall rules exist and none allows `0.0.0.0`–`255.255.255.255`. |
| `Microsoft.Cache/redisEnterprise` | `Other PaaS Public Endpoint` | `hostName` | Shared pre-filter (`publicNetworkAccess == Disabled`). |
| `Microsoft.CognitiveServices/accounts` (Azure OpenAI / AI Services) | `Other PaaS Public Endpoint` | `endpoint` | Shared pre-filter (`publicNetworkAccess == Disabled` or `networkAcls.defaultAction == Deny`). |
| `Microsoft.Search/searchServices` (Azure AI Search) | `Other PaaS Public Endpoint` | `<name>.search.windows.net` | Shared pre-filter + skips when `networkRuleSet.ipRules` is non-empty without `0.0.0.0/0`. |
| `Microsoft.SignalRService/signalR` & `webPubSub` | `Other PaaS Public Endpoint` | `hostName` | Shared pre-filter (`publicNetworkAccess == Disabled` or `networkACLs.defaultAction == Deny`). |
| `Microsoft.ServiceBus/namespaces`, `Microsoft.EventHub/namespaces`, `Microsoft.Relay/namespaces` | `Other PaaS Public Endpoint` | `serviceBusEndpoint` | Shared pre-filter + concurrent ARM `/networkRuleSets/default` check: skips when `publicNetworkAccess` is `Disabled`/`SecuredByPerimeter` or `defaultAction == Deny` without a `0.0.0.0/0` allow rule (400/404 on Basic tier treated as open). |
| `Microsoft.EventGrid/topics`, `domains`, `namespaces` | `Other PaaS Public Endpoint` | `endpoint` | Shared pre-filter + skips when `inboundIpRules` is non-empty without `0.0.0.0/0` allowed. |
| `Microsoft.Devices/IotHubs` | `Other PaaS Public Endpoint` | `hostName` | Shared pre-filter + skips when `networkRuleSets.defaultAction == Deny` (without `0.0.0.0/0`) or legacy `ipFilterRules` has `Accept` rules without `0.0.0.0/0`. |
| `Microsoft.Databricks/workspaces` | `Other PaaS Public Endpoint` | `workspaceUrl` | Shared pre-filter (`publicNetworkAccess == Disabled`). |
| `Microsoft.Synapse/workspaces` | `Other PaaS Public Endpoint` | `connectivityEndpoints.web`, `.dev`, `.sql` | Shared pre-filter + concurrent ARM `/firewallRules` check: skips unless `0.0.0.0`–`255.255.255.255` is allowed. |
| `Microsoft.Kusto/clusters` (Azure Data Explorer) | `Other PaaS Public Endpoint` | `uri`, `dataIngestionUri` | Shared pre-filter + skips when `allowedIpRangeList` is non-empty without `0.0.0.0/0`. |
| `Microsoft.HDInsight/clusters` | `Other PaaS Public Endpoint` | HTTPS `connectivityEndpoints` | Shared pre-filter + skips when Private Link with outbound resource-provider connection is enabled (`privateLink == Enabled` & `resourceProviderConnection == Outbound`). |
| `Microsoft.MachineLearningServices/workspaces/onlineEndpoints` | `Other PaaS Public Endpoint` | `scoringUri` | Shared pre-filter (`publicNetworkAccess == Disabled`). |
| `Microsoft.Purview/accounts` | `Other PaaS Public Endpoint` | `endpoints.catalog`, `endpoints.scan` | Shared pre-filter (`publicNetworkAccess == Disabled`). |

---

## Output Columns & Sorting

Output rows are sorted case-insensitively by **Subscription → Resource Group → Resource Kind** (then resource name and endpoint).

When exporting to **Excel (`.xlsx`)**, the workbook contains four sheets:
- **`Public Exposure`**: A native Excel Table (`PublicExposureTable`) with AutoFilter dropdowns on all 22 columns, frozen first header row, and color-coded `TLS Status` & `Days to Expiry` cells.
- **`Front Door Routing`**: A native Excel Table (`FrontDoorRoutingTable`, 37 columns) that mirrors how the Azure Portal matches a request: `FQDN` + `Patterns` + `Accepted Protocols` select a `Route`, whose default origin group can be replaced by Rule Sets. Covers Standard/Premium and non-migrated Classic profiles, default `*.azurefd.net` domains, and unrouted/dangling FQDNs, and follows origins through Application Gateways to their final backends (see [Front Door Routing columns](#front-door-routing-columns)).
- **`Ingress Destinations`**: A native Excel Table (`IngressDestinationsTable`, 11 columns) with **one row per distinct final destination of each Front Door FQDN** (see [Ingress Destinations](#ingress-destinations)). Excel only (there is no CSV equivalent).
- **`Summary`**: Executive overview tables (Totals, **By Resource Type** showing `FQDNs`, `IP Only`, and `Total Records` sorted descending by FQDNs owned, **By TLS / Reachability Status**, **Front Door Routing Summary** (including `Application Gateways Behind Front Door` and `Rows Extended to App Gateway Backends`)).

Existing output files at `-f` / `--out-file` are overwritten; a preflight check runs before scanning to fail fast if the parent folder is missing or the file is locked (e.g. open in Excel). Cell text longer than Excel's 32,767-character limit is truncated with a ` ...[truncated]` suffix instead of aborting the export. All data tables and the CSV headers are generated from the single column definition in [`src/columns.rs`](./src/columns.rs).

In Excel (`.xlsx`) and CSV output, every discovered exposure record includes:

| Column | Description |
| :--- | :--- |
| `subscription_id` | Azure subscription GUID |
| `subscription_name` | Subscription display name |
| `resource_group` | Resource group name |
| `resource_name` | Azure resource name (or attached VM/LB name for Direct Public IPs) |
| `resource_kind` | Resource type with SKU/kind qualifier (e.g. `Microsoft.Web/sites (functionapp)`) |
| `category` | `Azure Front Door`, `Public App Gateway`, `Other PaaS Public Endpoint`, or `Direct Public IP` |
| `fqdn` | Resolved FQDN (populated whenever resolvable) |
| `public_ip` | Associated Public IP (populated for Direct PIP, App Gateway, APIM, ACI) |
| `port` | Exposed protocol and port(s) in consistent uppercase `PROTO:PORT` format (e.g. `TCP:443`, `TCP:443, TCP:444`, `TCP:6380`, `TCP:5432`, `TCP:1433`, `TCP:4000-4100`, `UDP:500, UDP:4500`, `ANY:*`) |
| `fqdn_source` | Origin of the FQDN (e.g. `front_door_custom_domain`, `appgw_listener`, `azure_dns_a`, `pip_dns_settings`, `tls_cert_san` when discovered from the presented TLS certificate on an IP-only endpoint (wildcard names are promoted but not re-verified), or `No FQDN (IP Only)` when no FQDN could be resolved anywhere) |
| `tls_status` | Single human-readable TLS & certificate verification summary (see table below) |
| `tls_version` | Negotiated TLS protocol version (`TLS 1.3`, `TLS 1.2`) |
| `tls_details` | Short technical explanation when `tls_status` is not `Valid` |
| `cert_subject` | Leaf certificate Subject (`CN` / `O`) |
| `cert_issuer` | Leaf certificate emitting entity / Issuer (`CN` / `O`) |
| `cert_not_after` | Leaf certificate expiration timestamp (UTC ISO-8601) |
| `cert_days_to_expiry` | Signed days remaining until leaf expiration (negative when expired) |
| `cert_chain_length` | Number of certificates returned in the TLS handshake |
| `cert_chain_issuers` | Emitting entities for every certificate in the chain (` \| `-delimited, leaf → root) |
| `cert_chain_expirations` | Expiration timestamps for every certificate in the chain (` \| `-delimited) |
| `cert_chain_min_not_after` | Earliest expiration timestamp across the entire returned certificate chain |
| `details` | Extra context (SKU, listener name, operational `state=...`, `cname_to=`, `pip=`, `behind_nva_firewall`, `firewall=unverified`, or firewall misconfiguration hints such as `Private Endpoint present but public access still open` / `IP/VNet rules ignored because defaultAction=Allow`) |

### `TLS Status` Values

| Value | Meaning |
| :--- | :--- |
| `Valid` | TLS service (port `443` or known implicit-TLS port such as Redis `6380` / alt-HTTPS `8443`) responded with a valid, publicly trusted certificate matching the hostname |
| `TCP Reachable` | Non-TLS / STARTTLS TCP service (e.g. SQL `1433`, PostgreSQL `5432`, MySQL `3306`, SSH, Batch NAT pools) accepted a fast TCP connection on its exposed port (TLS skipped) |
| `Cert Expired` | HTTPS responded and returned its certificate chain, but the certificate is expired |
| `Cert Hostname Mismatch` | HTTPS responded, but the certificate does not match the probed FQDN/IP (e.g. default `*.azureedge.net` cert) |
| `Cert Untrusted Issuer` | HTTPS responded, but the certificate is self-signed or issued by an untrusted CA |
| `Cert Not Yet Valid` | HTTPS responded, but the certificate's start date is in the future |
| `Cert Revoked` | HTTPS responded, but the certificate has been revoked |
| `Cert Invalid` | HTTPS responded, but certificate verification failed for another reason (see `tls_details`) |
| `DNS Not Found` | Hostname could not be resolved, even after the recovery pass |
| `Connection Refused` | Target TCP port actively refused the connection |
| `Timed Out` | The TCP connect or TLS handshake did not finish within `--tls-timeout-ms` (typically dropped by a firewall) |
| `TLS Handshake Failed` | TCP connected on a TLS port, but TLS negotiation failed |
| `Unreachable` | Other TCP connection error |
| `Not Applicable (UDP Only)` | UDP-only endpoint (e.g. IPSec VPN Gateway `UDP:500, UDP:4500`); TCP/TLS probe skipped |
| `Wildcard (Not Probed)` | Wildcard listener hostname with no associated Public IP |
| `Skipped` | `--skip-tls` was specified |

### Front Door Routing columns

The `Front Door Routing` sheet (or the CSV written with `--fd-routes-csv`, which uses the same columns in `snake_case`) reads left to right as the portal does: *if a request matches the **FQDN** AND the **Patterns** AND the **Accepted Protocols**, THEN this is the **Route**.*

| Column | Description |
| :--- | :--- |
| `Subscription ID`, `Subscription Name`, `Resource Group`, `Front Door Name`, `SKU`, `Endpoint` | Where the Front Door lives (`Endpoint` is the Standard/Premium `afdEndpoint` or the Classic frontend endpoint; empty for unassociated domains and CNAME aliases) |
| `FQDN`, `FQDN Type` | Frontend hostname and its kind: `Custom Domain`, `Default (*.azurefd.net)` or `DNS CNAME Alias` |
| `Patterns` | Route "Patterns to match" (`/*` when empty; `-` when unrouted) |
| `Accepted Protocols` | `HTTP`, `HTTPS`, or `HTTP, HTTPS` (with `(HTTPS Redirect)` when enabled); `-` when unrouted |
| `Route` | Route (Classic: routing rule) name; `-` when no route serves the FQDN |
| `Origin Routing` | How traffic reaches the origin group (see below) |
| `Rule Condition` | Conditions/rewrite of the Rule Set rule(s) that change the origin group |
| `Origin Group`, `Origin Path` | Origin group (Classic: backend pool) and its path prefix |
| `Origin FQDN`, `Origin Host Header`, `Origin IP` | Origin hostname, host header sent to it, and its resolved (or literal) **IPv4** addresses. IPv6 addresses are never reported anywhere in the workbook/CSV (lookups ask for `A` records first and use `AAAA` only as a fallback; a hostname that only has IPv6 addresses is shown as `Unresolved (No IPv4 records)`) |
| `Origin Resolution Status`, `Resolved At (UTC)` | DNS outcome and timestamp (empty for `Direct IP`) |
| `State` | Composite enabled/validated state of the whole path |
| `Ingress Chain` | **One-line summary of the whole ingress path of the row**, e.g. `www.contoso.com -> route www-route (Changed by RuleSet 'X') -> origin group og-appgw [203.0.113.12] -> App Gateway agw-prod -> listener www.contoso.com -> rule rule-static -> path /assets/*, /widgets/* -> pool pool-static -> cms.contoso.net [198.51.100.7, ...] (AWS)`. Filled for every row (unrouted rows say why nothing is reachable); lists are abbreviated to 3 items (`+N more`), the individual columns below carry the longer values. Useful when the sheet is scrolled right and the FQDN is off-screen. In Excel, this column and all following ones have a teal header to mark the ingress-chain block. |
| `Origin App Gateway`, `Origin App Gateway Resource ID` | Set when the origin IP (literal, or resolved from the origin FQDN) is the **public frontend IP of an Application Gateway** (see [App Gateway chain](#app-gateway-chain-front-door--application-gateway--backend)) |
| `Host Header Sent to App Gateway` | `Origin Host Header` if configured, otherwise the requested Front Door `FQDN` (Front Door forwards the request host when no override is set) |
| `App Gateway Listener`, `App Gateway Routing Rule` | Listener (`name (HTTPS:443, exact host \| wildcard host \| basic listener)`) and request routing rule (`name (type, priority N)`) selected for that host header |
| `App Gateway Path Match` | Gateway URL path(s) (path-map rules, `(default)`, or `/*` for basic rules) served by this backend pool, limited to those overlapping the Front Door `Patterns`; only the first 12 are listed |
| `App Gateway Backend Pool`, `App Gateway Backend Settings` | Final backend pool and HTTP setting (`name (Https:443[, path override ...])`), or the redirect target for redirect rules |
| `Final Backend FQDN`, `Final Backend IP` | FQDN member(s) of the pool, and every **IPv4** address: literal pool IPs, NIC private IPs, and DNS-resolved FQDN IPs (IPv6 is omitted) |
| `Final Backend Host Header` | Host header the gateway sends to the backend (setting override, backend address, or the incoming host) |
| `Final Backend FQDN/NIC -> IP` | Per-member mapping (only when a pool mixes several FQDN/NIC members) |
| `Destination Location` | **Where the request finally lands** (gateway backend, or the origin itself for direct origins): `Azure (tenant resource)`, `Azure (outside inventory)`, `Private network (outside inventory)`, `Private network (ambiguous: N Azure resources use this IP)`, a recognised cloud such as `AWS` / `Google Cloud` / `Akamai`, or `External (non-Azure)` (typically on-premises). Several kinds in one destination read `Mixed: a; b`. Blank when there is no destination, or neither an IPv4 address nor an inventory match. See [Destination classification](#destination-classification) |
| `Destination Azure Resource ID` | ARM resource ID(s) (`; `-separated) when the destination is a resource of this tenant: the resource serving the hostname, or the one owning the IP (VM, Load Balancer, gateway, NIC or the Public IP itself) |
| `App Gateway Chain Status` | `Matched` (the gateway configuration leads from the sent host header to a backend pool or redirect; it does **not** mean the backend is healthy), `No Listener Match (host '...')`, `Listener Has No Routing Rule`, `No Backend Configured`, `Gateway Details Unavailable (...)`; `Matched` and `No Backend Configured` may carry notes such as `port mismatch` or `N lower-precedence listener(s) also match`. Empty when the origin is not an Application Gateway |

#### Destination classification

`Destination Location` is decided from the strongest available evidence (see [`src/destination.rs`](./src/destination.rs)):
1. **Tenant inventory**: a destination hostname that is the public hostname of a resource listed in `Public Exposure` (App Service, storage static website, ...), or a public IP that belongs to a Public IP resource of the tenant (attributed to whatever it is attached to).
2. **Private IPs**: looked up in the tenant's NICs, Load Balancer and Application Gateway frontends (Resource Graph). An IP used by several resources is reported as ambiguous, never guessed.
3. **Azure public IP space**: the `AzureCloud` service tag (normally one ARM call, trying up to 8 subscriptions, read concurrently with TLS probing) separates Azure IPs outside this inventory from non-Azure ones.
4. **Reverse DNS (PTR)** of the remaining public IPs recognises well-known clouds (`*.cloudfront.net` / `*.amazonaws.com` → AWS, ...). The addresses are asked to the public resolvers `1.1.1.1` / `8.8.8.8`, which tell "no record" apart from a lost or slow answer (retried) and are not subject to a local router's rate limit; the OS resolver is used only if neither can be reached. Everything else is `External (non-Azure)`. This is a heuristic: a provider without a PTR record cannot be told apart from on-premises.

#### Ingress Destinations

One row per (subscription, Front Door, FQDN, location, destination), summarising the `Front Door Routing` rows: `Destination Location`, `Destination FQDN` / `Destination IP` / `Destination Azure Resource ID`, the `Via App Gateway` and `Via Backend Pool / Origin Group` it is reached through, `Serves Default Path` (`Yes` when the gateway's catch-all path leads here, `n/a` for direct origins) and `Ingress Rows` (how many routing rows lead here). A destination is identified by its hostname when it has one; IP-only gateway backends by their IP list and IP-only direct origins by their origin group. Rows without a destination (unrouted, redirect-only) are left out.

#### App Gateway chain (Front Door → Application Gateway → backend)

When an origin is an Application Gateway, its configuration is read via ARM and the request Front Door would send is replayed against it. **One Front Door row becomes one row per winning listener and backend pool / HTTP setting (or redirect)**, so the final FQDN and IPs can be correlated directly. Rows for other origins are unchanged and the new columns stay empty.

Selection rules (assumptions are listed so results can be sanity-checked):
- Only gateways whose **public** frontend IP equals the origin IP are followed (private IPs are ambiguous across VNets).
- Listener: bound to that frontend, with a routing rule, and with a host name (`hostName`/`hostNames`, wildcards supported) matching the sent host header. Listeners on the origin ports (default 443/80) are preferred, then HTTPS ones; then the lowest rule `priority` wins, and ties fall back to exact > wildcard > basic. When the host header sent is a wildcard, all remaining listeners are reported.
- Path-based rules: every path rule overlapping the Front Door route `Patterns` (leniently) plus the path-map default. Path filtering is skipped when the row has an `Origin Path`, or a Rule Set rewrite on a rule that also overrides the origin group or redirects.
- Not evaluated: gateway rewrite rule sets, WAF, and VMSS-based NIC members (shown as `(unresolved NIC IP)`). Backend health is not reported. Backend FQDNs are resolved from the machine running the tool, so private zones will show as unresolved.
- `--skip-origin-dns` also skips backend FQDN resolution (literal pool IPs are still reported).

#### `Origin Routing`
| Value | Meaning |
| :--- | :--- |
| `Default (Route)` | The origin group configured on the route (listed first for each route) |
| `Changed by RuleSet '<rs>' (rule: X)` | A Rule Set rule may replace the route's origin group with this one when its conditions match (`rules: X, Y` when several rules in the same Rule Set target the same group) |
| `Redirected by RuleSet '<rs>' (rule: X)` | An unconditional rule redirects the traffic; the route's placeholder origin group is not reported. Omitted when override rows exist for the route |
| `Redirect Only (Route)` | The route has no origin of its own and only redirects |
| `Default Domain Unlinked` | The default `*.azurefd.net` name exists but `linkToDefaultDomain` is disabled on every route |
| `No Route` | The FQDN is attached to the profile but no route serves it |
| `No Route (CNAME -> <host>)` | An Azure DNS `CNAME` points at Front Door but the hostname is not onboarded on the profile |

Rules that provably cannot match the row's FQDN (Host header, `UrlPath`/`RequestPath`, full-URL conditions) or route patterns are pruned. For a wildcard FQDN, a condition naming one of its subdomains keeps the rule without hiding the route's default origin group. On Standard/Premium, an enabled `Stop` override that applies to all of the FQDN's traffic ends evaluation.

If ARM refuses to list part of a profile (typically a permission gap), the run prints `[warn]` lines and the affected rows say so: `Routes Not Listed` (status `No Origin (Route Listing Failed)`, state `Unknown (Routes Not Listed)`), status `No Origin (Origin Listing Failed)`, or an `Origin Routing` suffix such as `[RuleSet 'x' not listed]`, `[custom domains not listed]` or `[rules engines not listed]`. FQDNs of custom domains that could not be listed are missing from the report.

### `Front Door Routing` Status & State Values

#### `Origin Resolution Status`
| Value | Meaning |
| :--- | :--- |
| `Resolved` | Origin is configured in Front Door as a **DNS hostname** (`Origin FQDN`), and live DNS lookup returned one or more `A` IPv4 addresses (`Origin IP`) at `Resolved At (UTC)` |
| `Direct IP` | Origin is configured in Front Door **directly as a literal IP address** rather than a hostname (`Origin FQDN` is empty; no DNS lookup needed). A literal IPv6 origin is shown as `Direct IP (IPv6 omitted)` with an empty `Origin IP` |
| `Unresolved (NXDOMAIN)` / `Unresolved (Timeout)` / `Unresolved (No A/AAAA records)` / `Unresolved (No IPv4 records)` / `Unresolved` | Origin is configured as a hostname, and live DNS lookup (including public-DNS `1.1.1.1`/`8.8.8.8` verification) could not resolve it, or it only answered with IPv6 addresses (not reported). Plain `Unresolved` means no more specific reason is known |
| `No Origin (...)` | FQDN or route has no backend origin (`linkToDefaultDomain=Disabled`, `No Routes on Endpoint`, `Unassociated Custom Domain`, `Redirect Only`, `Unassigned` / `Missing` / `Empty` origin group or backend pool, `Blank` origin hostname or backend address, or `Dangling/Unonboarded CNAME`) |
| `... [Private Link (...)]` | Suffix indicating the origin connects via Azure Front Door Premium / Classic Private Link |

#### `State`
| Value | Meaning |
| :--- | :--- |
| `Active` | Every layer in the path (`Profile/Endpoint` → `Domain Validation` → `Route` → `Rule` → `Origin`) is enabled and serving traffic |
| `Disabled (Origin)` | Endpoint and route are enabled, **but this specific origin has `enabledState = Disabled`** inside its Origin Group / Backend Pool (e.g. passive DR or maintenance drain while sibling origins remain `Active`) |
| `Disabled (Rule)` | The Rule Set rule selecting this origin group is disabled |
| `Disabled (Route)` | The Front Door route (`afdEndpoints/routes` or Classic `routingRule`) has `enabledState = Disabled` |
| `Disabled (Endpoint)` / `Disabled (Profile)` | The entire `afdEndpoint` or Classic Front Door profile has `enabledState = Disabled` |
| `Disabled (No Route)` | The FQDN exists on the Front Door profile, **but zero routes serve it** (e.g. custom domain never attached to a route, or default `*.azurefd.net` endpoint with `linkToDefaultDomain = Disabled` on all routes) |
| `Disabled (Domain Validation: Pending \| TimedOut \| Rejected \| Expired)` | The custom domain, routed or not, is in one of these DNS TXT ownership validation states (other states are not flagged) |
| `Disabled (Unonboarded Domain)` | An Azure Public DNS `CNAME` points to Front Door, **but the hostname is not onboarded** on the Front Door profile |

---

## Prerequisites & Build

- **Rust** toolchain (`cargo` / `rustc`, Rust edition 2024)
- **Azure CLI** (`az login`) or **Azure Developer CLI** (`azd auth login`) with Reader access across the target subscriptions/tenant

```powershell
# Build optimized release binary
cargo build --release
```

The release binary is written to `target\release\rust-public-fqdn-inventory.exe`.

---

## CLI Syntax & Examples

```text
Usage: rust-public-fqdn-inventory.exe [OPTIONS]

Options:
  -t, --tenant-id <TENANT_ID>             Target Azure Entra tenant ID (defaults to active az CLI tenant)
  -s, --subscription <SUBSCRIPTIONS>      Restrict to specific subscription ID(s) (repeatable)
  -p, --concurrency <CONCURRENCY>         Max concurrent Azure API requests [default: 64]
      --tls-concurrency <TLS_CONCURRENCY> Max concurrent TLS/TCP probes; also origin and backend DNS concurrency [default: 256]
      --dns-qps <DNS_QPS>                 Max DNS lookups/sec (TLS, origin, backend and reverse lookups) [default: 120]
      --tls-timeout-ms <TLS_TIMEOUT_MS>   Per-probe timeout in ms (TCP connect, plus TLS handshake on TLS ports) [default: 4000]
      --skip-tls                          Skip TLS/TCP probing (Azure control-plane inventory only)
      --skip-origin-dns                   Skip DNS resolution of Azure Front Door origin hostnames
  -o, --output <OUTPUT>                   Output format: excel (alias: xlsx) or csv [default: excel, or inferred from -f]
  -f, --out-file <OUT_FILE>               Output file path (aliases: --file, --output-file; defaults to azure-public-exposure.xlsx for excel, or stdout for csv)
      --fd-routes-csv <FD_ROUTES_CSV>     Companion CSV file path for Front Door routing (only valid when main output is CSV; .xlsx output includes the Front Door Routing sheet automatically)
  -v, --verbose                           Print detailed per-phase diagnostics and timings to stderr
  -h, --help                              Print help
  -V, --version                           Print version
```

### Examples

```powershell
# 1. Export to the default multi-sheet Excel workbook (azure-public-exposure.xlsx)
.\target\release\rust-public-fqdn-inventory.exe

# 2. Export to a custom Excel workbook path with verbose progress on stderr
.\target\release\rust-public-fqdn-inventory.exe -f C:\reports\tenant-exposure.xlsx -v

# 3. Export UTF-8 CSV + companion Front Door routing CSV
.\target\release\rust-public-fqdn-inventory.exe -f exposures.csv --fd-routes-csv fd-routes.csv -v

# 4. Scan a specific tenant and two subscriptions into Excel
.\target\release\rust-public-fqdn-inventory.exe -t <tenant-guid> -s <sub-1> -s <sub-2> -f exposures.xlsx

# 5. Fast control-plane report (skip TLS/TCP probing; add --skip-origin-dns to also skip origin DNS)
.\target\release\rust-public-fqdn-inventory.exe --skip-tls -f exposures_no_tls.xlsx

# 6. Tune DNS cap and probe concurrency for stricter/faster networks
.\target\release\rust-public-fqdn-inventory.exe -f exposures.xlsx --concurrency 64 --tls-concurrency 256 --dns-qps 100 --tls-timeout-ms 3000
```
