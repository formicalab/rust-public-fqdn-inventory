//! Front Door -> Application Gateway -> backend chain correlation.
//!
//! When a Front Door origin resolves to the public frontend IP of an Azure Application Gateway,
//! the gateway configuration is read via ARM and replayed with the request Front Door would send
//! (host header + origin ports + route path patterns):
//!
//! 1. **Listener**: listeners bound to that public frontend whose host name(s) match the host
//!    header (`originHostHeader`, else the requested Front Door FQDN). v2 rule priority decides
//!    among several matches; ties fall back to exact > wildcard > basic listener.
//! 2. **Rule / path map**: every path rule whose paths overlap the Front Door route patterns,
//!    plus the path-map default.
//! 3. **Backend pool + HTTP settings**: pool members (FQDN, IP, NIC IP configuration) and the
//!    host header the gateway sends to the backend.
//!
//! One Front Door origin row becomes one row per distinct backend pool, so FQDNs and IPs of the
//! final destinations can be correlated directly.
//!
//! # Pipeline
//!
//! [`attach_app_gateway_chains`] is the only entry point that talks to Azure:
//!
//! 1. **Match** every Front Door row's origin IP(s) against the [`AppGwFrontendIndex`] (public
//!    frontend IP -> gateway). Rows that do not point at a gateway pass through untouched.
//! 2. **Fetch** the full ARM definition of every distinct matched gateway concurrently (bounded;
//!    the shared `ArmClient` additionally enforces a global in-flight request limit) and parse it
//!    once into the in-memory [`Gateway`] model.
//! 3. **Resolve NIC IPs**: pools can reference NIC IP configurations instead of addresses, so the
//!    private IPs behind those IDs are looked up with a few concurrent Resource Graph queries.
//! 4. **Expand** (pure, synchronous, [`expand_routes`]): replay each row against its gateway and
//!    emit one row per backend pool. Many rows typically share the same replay inputs (same
//!    gateway frontend, host header, origin ports and route patterns), so the replay result is
//!    memoized and only cloned/stamped per row.
//!
//! The FQDN members of the final pools are resolved to IPs later by
//! [`finalize_backend_ips`] (called from the DNS phase once resolution results are known).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;

use serde_json::Value;

use crate::azure::resource_graph;
use crate::enumerators::EnumerationContext;
use crate::enumerators::public_ip::PublicIpData;
use crate::model::{AppGwChain, FrontDoorRouteRecord, normalize_fqdn, normalize_resource_id};
use crate::pool::collect_bounded;

/// ARM API version used to read a single Application Gateway.
const APPGW_API_VERSION: &str = "2024-05-01";
/// Longest list of gateway path patterns rendered in one Excel cell before it is abbreviated.
const MAX_PATHS_IN_CELL: usize = 12;
/// NIC resource IDs per Resource Graph `id in~ (...)` query (keeps the KQL text small).
const NIC_LOOKUP_CHUNK: usize = 150;
/// Maximum gateway GET requests queued/in flight at once. The shared `ArmClient` semaphore is the
/// real throttle; this only prevents spawning one task per gateway in very large tenants.
const MAX_PARALLEL_GATEWAY_FETCHES: usize = 16;
/// Maximum concurrent NIC Resource Graph queries (ARG has a per-user quota, so stay small).
const MAX_PARALLEL_NIC_QUERIES: usize = 4;

/// Public frontend of an Application Gateway, keyed by IP address in [`AppGwFrontendIndex`].
#[derive(Debug, Clone)]
pub struct GatewayRef {
    /// ARM resource ID of the gateway (original casing, used for the ARM GET and reporting).
    pub id: String,
    /// Gateway display name.
    pub name: String,
    /// Lowercased ID of the public `frontendIPConfiguration` that owns the matched IP. Listeners
    /// are bound to a frontend configuration, so this is what selects the listeners to replay.
    pub frontend_id: String,
}

/// Public frontend IP -> Application Gateway lookup built from the Resource Graph gateway rows.
#[derive(Debug, Default)]
pub struct AppGwFrontendIndex {
    /// Lowercased public IP address -> owning gateway frontend.
    by_public_ip: HashMap<String, GatewayRef>,
}

impl AppGwFrontendIndex {
    /// Builds the index from the Application Gateway ARG rows and the Public IP inventory.
    ///
    /// Only frontends that reference a Public IP resource known to `pip_data` *and* that have an
    /// allocated IP address are indexed: private frontends cannot be Front Door origins. If two
    /// frontends report the same IP the later row wins.
    pub fn from_rows(rows: &[Value], pip_data: &PublicIpData) -> Self {
        let mut by_public_ip = HashMap::new();
        for row in rows {
            let (Some(id), Some(name)) = (
                row.get("id").and_then(Value::as_str),
                row.get("name").and_then(Value::as_str),
            ) else {
                continue;
            };
            let Some(frontends) = row
                .pointer("/properties/frontendIPConfigurations")
                .and_then(Value::as_array)
            else {
                continue;
            };
            for fe in frontends {
                let Some(pip_id) = fe
                    .pointer("/properties/publicIPAddress/id")
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                let Some(pip) = pip_data.by_id.get(&normalize_resource_id(pip_id)) else {
                    continue;
                };
                let ip = pip.ip_address.trim().to_ascii_lowercase();
                let Some(frontend_id) = fe.get("id").and_then(Value::as_str) else {
                    continue;
                };
                if ip.is_empty() {
                    continue;
                }
                by_public_ip.insert(
                    ip,
                    GatewayRef {
                        id: id.to_owned(),
                        name: name.to_owned(),
                        frontend_id: normalize_resource_id(frontend_id),
                    },
                );
            }
        }
        Self { by_public_ip }
    }

    /// `true` when no gateway exposes a public frontend (chain correlation can be skipped).
    pub fn is_empty(&self) -> bool {
        self.by_public_ip.is_empty()
    }

    /// Finds the gateway frontend owning `ip` (case-insensitive for IPv6, whitespace-tolerant).
    /// Allocation-free for the common already-lowercase case because it runs once per origin IP
    /// of every Front Door row.
    fn lookup(&self, ip: &str) -> Option<&GatewayRef> {
        let ip = ip.trim();
        if ip.bytes().any(|b| b.is_ascii_uppercase()) {
            self.by_public_ip.get(&ip.to_ascii_lowercase())
        } else {
            self.by_public_ip.get(ip)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Gateway configuration model
// ---------------------------------------------------------------------------------------------

/// What a rule (or a path rule / path-map default) sends traffic to. All IDs are lowercased ARM
/// resource IDs that key into the owning [`Gateway`] maps.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Target {
    /// Backend address pool ID.
    pool: Option<String>,
    /// Backend HTTP settings ID (port, protocol, host header handling).
    settings: Option<String>,
    /// Redirect configuration ID (mutually exclusive with pool + settings in practice).
    redirect: Option<String>,
}

impl Target {
    /// `true` when nothing is configured (e.g. a path map without a default target).
    fn is_empty(&self) -> bool {
        self.pool.is_none() && self.settings.is_none() && self.redirect.is_none()
    }
}

/// An `httpListeners` entry: a frontend IP + port + protocol (+ optional host names) that accepts
/// requests on the gateway.
#[derive(Debug)]
struct Listener {
    /// Lowercased listener resource ID (key used by routing rules).
    id: String,
    /// Display name.
    name: String,
    /// Lowercased frontend IP configuration ID; empty when the listener has none.
    frontend_id: String,
    /// Resolved listener port (via `frontendPort`), when known.
    port: Option<u16>,
    /// `Http` / `Https` (defaults to `Http` when absent).
    protocol: String,
    /// Normalized host names (single `hostName` plus multi-site `hostNames`, may contain
    /// wildcards). Empty for a *basic* listener that accepts any host.
    hosts: Vec<String>,
}

/// A `requestRoutingRules` entry binding exactly one listener to a [`Target`] or a path map.
#[derive(Debug)]
struct Rule {
    /// Rule name.
    name: String,
    /// Lowercased ID of the listener this rule serves.
    listener_id: String,
    /// `Basic` or `PathBasedRouting` (defaults to `Basic`).
    rule_type: String,
    /// v2 rule priority (lower number = evaluated first); `None` on v1 gateways.
    priority: Option<u32>,
    /// Target used by `Basic` rules.
    target: Target,
    /// Lowercased URL path map ID used by `PathBasedRouting` rules.
    path_map: Option<String>,
}

/// A URL path (gateway path rule) or Front Door route pattern, pre-normalized **once** so the
/// overlap test never allocates. Path rules are tested against every Front Door pattern of every
/// replayed row, so normalizing at parse time removes the dominant allocation in the hot loop.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PathSpec {
    /// Original text, exactly as shown to the user in the `path match` column.
    raw: String,
    /// Normalized comparison prefix: lowercase, leading `/`, cut at the first `*` / `?` and
    /// stripped of trailing `/`.
    prefix: String,
    /// `true` when the original path contained a wildcard (`*` / `?`).
    wildcard: bool,
}

impl PathSpec {
    /// Pre-computes the normalized form of `raw` (see [`PathSpec::prefix`]).
    fn new(raw: &str) -> Self {
        let (prefix, wildcard) = split_wildcard(&normalize_path(raw));
        Self {
            raw: raw.to_owned(),
            prefix,
            wildcard,
        }
    }
}

/// One entry of a URL path map: a set of paths sharing one [`Target`].
#[derive(Debug)]
struct PathRule {
    /// Paths (usually `/prefix/*`) that select this rule.
    paths: Vec<PathSpec>,
    /// Target for requests matching any of the paths.
    target: Target,
}

/// A `urlPathMaps` entry: ordered path rules plus the default target for unmatched paths.
#[derive(Debug, Default)]
struct PathMap {
    /// Target used when no path rule matches.
    default: Target,
    /// Path rules in ARM order.
    rules: Vec<PathRule>,
}

/// One backend pool member.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Member {
    /// Literal IP address.
    Ip(String),
    /// Normalized FQDN (resolved through DNS later).
    Fqdn(String),
    /// NIC IP configuration (`id` lowercased, display label); the private IP is looked up in
    /// Resource Graph ([`fetch_nic_private_ips`]).
    NicConfig(String, String),
}

/// A backend address pool.
#[derive(Debug)]
struct Pool {
    /// Pool name.
    name: String,
    /// FQDN / IP / NIC members in ARM order (addresses first, then NIC configurations).
    members: Vec<Member>,
}

/// A `backendHttpSettingsCollection` entry (how the gateway talks to the backend).
#[derive(Debug)]
struct Settings {
    /// Settings name.
    name: String,
    /// `Http` / `Https` towards the backend.
    protocol: String,
    /// Backend port, when set.
    port: Option<u16>,
    /// Explicit host name override sent to the backend.
    host_name: Option<String>,
    /// `pickHostNameFromBackendAddress`: send the backend pool member's FQDN as host header.
    pick_from_backend: bool,
    /// Path override prepended to the backend request path.
    path: Option<String>,
}

/// A `redirectConfigurations` entry.
#[derive(Debug)]
struct Redirect {
    /// `Permanent`, `Found`, ... (defaults to `Redirect`).
    kind: String,
    /// Name of the redirect target listener (leaf of its ID), if redirecting to a listener.
    target_listener: Option<String>,
    /// Redirect target URL, if redirecting to an external URL.
    target_url: Option<String>,
}

/// In-memory model of one Application Gateway, parsed once from its ARM JSON. Cross references
/// between the maps use lowercased resource IDs.
#[derive(Debug, Default)]
struct Gateway {
    /// All HTTP listeners (public and private frontends).
    listeners: Vec<Listener>,
    /// All request routing rules in ARM order.
    rules: Vec<Rule>,
    /// Index of the first rule serving each listener ID, so listener -> rule is O(1) instead of
    /// a scan of every rule per candidate listener. Built at the end of [`Gateway::parse`].
    rule_by_listener: HashMap<String, usize>,
    /// URL path maps by ID.
    path_maps: HashMap<String, PathMap>,
    /// Backend address pools by ID.
    pools: HashMap<String, Pool>,
    /// Backend HTTP settings by ID.
    settings: HashMap<String, Settings>,
    /// Redirect configurations by ID.
    redirects: HashMap<String, Redirect>,
}

/// Lowercased ID of the sub-resource referenced by `v[key].id` (an ARM `SubResource` reference).
fn ref_id(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|r| r.get("id"))
        .and_then(Value::as_str)
        .map(normalize_resource_id)
        .filter(|s| !s.is_empty())
}

/// Trimmed, non-empty string value of `v[key]`.
fn str_of<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Last `/`-separated segment of an ARM ID (the resource name).
fn leaf(id: &str) -> &str {
    id.rsplit('/').next().unwrap_or(id)
}

/// ARM nests settings under `properties`; tolerate flattened objects too.
fn props(v: &Value) -> &Value {
    v.get("properties").unwrap_or(v)
}

/// Array value of `v[key]`, or an empty slice.
fn array<'a>(v: &'a Value, key: &str) -> &'a [Value] {
    v.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

/// Reads a `u16` port from a JSON number (out-of-range values are ignored).
fn port_of(v: &Value, key: &str) -> Option<u16> {
    v.get(key)
        .and_then(Value::as_u64)
        .and_then(|n| u16::try_from(n).ok())
}

/// Extracts a routing target from a rule / path rule / path map. Path maps name their fallback
/// `default*`, rules and path rules use the plain names, so both spellings are accepted.
fn parse_target(p: &Value) -> Target {
    Target {
        pool: ref_id(p, "backendAddressPool").or_else(|| ref_id(p, "defaultBackendAddressPool")),
        settings: ref_id(p, "backendHttpSettings")
            .or_else(|| ref_id(p, "defaultBackendHttpSettings")),
        redirect: ref_id(p, "redirectConfiguration")
            .or_else(|| ref_id(p, "defaultRedirectConfiguration")),
    }
}

/// Human label for a NIC IP configuration ID: `nic/ipconfig` (VMSS members get a `vmss:` prefix
/// because their ID points at the scale set NIC template).
fn nic_config_label(id: &str) -> String {
    let lower = id.to_ascii_lowercase();
    let (nic_part, cfg) = lower
        .split_once("/ipconfigurations/")
        .unwrap_or((lower.as_str(), ""));
    let nic = leaf(nic_part);
    let prefix = if lower.contains("/virtualmachinescalesets/") {
        "vmss:"
    } else {
        ""
    };
    if cfg.is_empty() {
        format!("{prefix}{nic}")
    } else {
        format!("{prefix}{nic}/{cfg}")
    }
}

impl Gateway {
    /// Parses the ARM JSON of an Application Gateway (`GET .../applicationGateways/{name}`).
    /// Missing or malformed sections are skipped rather than failing the whole gateway.
    fn parse(value: &Value) -> Self {
        let p = props(value);
        let mut gw = Gateway::default();

        // Listeners refer to their port by ID; resolve the port numbers first.
        let mut frontend_ports: HashMap<String, u16> = HashMap::new();
        for fp in array(p, "frontendPorts") {
            if let (Some(id), Some(port)) = (
                fp.get("id").and_then(Value::as_str),
                port_of(props(fp), "port"),
            ) {
                frontend_ports.insert(normalize_resource_id(id), port);
            }
        }

        for l in array(p, "httpListeners") {
            let lp = props(l);
            let (Some(id), Some(name)) = (str_of(l, "id"), str_of(l, "name")) else {
                continue;
            };
            // A listener is either single-site (`hostName`) or multi-site (`hostNames`); an
            // empty list means a basic listener that accepts every host.
            let mut hosts = Vec::new();
            if let Some(h) = str_of(lp, "hostName").and_then(normalize_fqdn) {
                hosts.push(h);
            }
            hosts.extend(
                lp.get("hostNames")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .filter_map(normalize_fqdn),
            );
            gw.listeners.push(Listener {
                id: normalize_resource_id(id),
                name: name.to_owned(),
                frontend_id: ref_id(lp, "frontendIPConfiguration").unwrap_or_default(),
                port: ref_id(lp, "frontendPort").and_then(|id| frontend_ports.get(&id).copied()),
                protocol: str_of(lp, "protocol").unwrap_or("Http").to_owned(),
                hosts,
            });
        }

        for r in array(p, "requestRoutingRules") {
            let rp = props(r);
            let (Some(name), Some(listener_id)) = (str_of(r, "name"), ref_id(rp, "httpListener"))
            else {
                continue;
            };
            gw.rules.push(Rule {
                name: name.to_owned(),
                listener_id,
                rule_type: str_of(rp, "ruleType").unwrap_or("Basic").to_owned(),
                priority: rp
                    .get("priority")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok()),
                target: parse_target(rp),
                path_map: ref_id(rp, "urlPathMap"),
            });
        }
        // Azure allows one rule per listener; if malformed data has several, the first wins
        // (matching the previous linear `find`).
        for (i, rule) in gw.rules.iter().enumerate() {
            gw.rule_by_listener
                .entry(rule.listener_id.clone())
                .or_insert(i);
        }

        for m in array(p, "urlPathMaps") {
            let (Some(id), mp) = (str_of(m, "id"), props(m)) else {
                continue;
            };
            let rules = array(mp, "pathRules")
                .iter()
                .map(|pr| {
                    let prp = props(pr);
                    PathRule {
                        paths: prp
                            .get("paths")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .map(PathSpec::new)
                            .collect(),
                        target: parse_target(prp),
                    }
                })
                .collect();
            gw.path_maps.insert(
                normalize_resource_id(id),
                PathMap {
                    default: parse_target(mp),
                    rules,
                },
            );
        }

        for pool in array(p, "backendAddressPools") {
            let (Some(id), Some(name)) = (str_of(pool, "id"), str_of(pool, "name")) else {
                continue;
            };
            let pp = props(pool);
            let mut members = Vec::new();
            // An address entry carries either an FQDN or a literal IP; FQDN takes precedence.
            for addr in array(pp, "backendAddresses") {
                let a = props(addr);
                if let Some(fqdn) = str_of(a, "fqdn").and_then(normalize_fqdn) {
                    members.push(Member::Fqdn(fqdn));
                } else if let Some(ip) = str_of(a, "ipAddress") {
                    // IPv6 addresses are never reported, so IPv6 literals are not pool members.
                    if !ip.parse::<IpAddr>().is_ok_and(|parsed| parsed.is_ipv6()) {
                        members.push(Member::Ip(ip.to_owned()));
                    }
                }
            }
            // VM / VMSS members are exposed as NIC IP configuration references.
            for cfg in array(pp, "backendIPConfigurations") {
                if let Some(cfg_id) = str_of(cfg, "id") {
                    members.push(Member::NicConfig(
                        normalize_resource_id(cfg_id),
                        nic_config_label(cfg_id),
                    ));
                }
            }
            gw.pools.insert(
                normalize_resource_id(id),
                Pool {
                    name: name.to_owned(),
                    members,
                },
            );
        }

        for s in array(p, "backendHttpSettingsCollection") {
            let (Some(id), Some(name)) = (str_of(s, "id"), str_of(s, "name")) else {
                continue;
            };
            let sp = props(s);
            gw.settings.insert(
                normalize_resource_id(id),
                Settings {
                    name: name.to_owned(),
                    protocol: str_of(sp, "protocol").unwrap_or("Http").to_owned(),
                    port: port_of(sp, "port"),
                    host_name: str_of(sp, "hostName").and_then(normalize_fqdn),
                    pick_from_backend: sp
                        .get("pickHostNameFromBackendAddress")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    path: str_of(sp, "path").map(str::to_owned),
                },
            );
        }

        for r in array(p, "redirectConfigurations") {
            let Some(id) = str_of(r, "id") else {
                continue;
            };
            let rp = props(r);
            gw.redirects.insert(
                normalize_resource_id(id),
                Redirect {
                    kind: str_of(rp, "redirectType").unwrap_or("Redirect").to_owned(),
                    target_listener: ref_id(rp, "targetListener").map(|id| leaf(&id).to_owned()),
                    target_url: str_of(rp, "targetUrl").map(str::to_owned),
                },
            );
        }

        gw
    }

    /// The routing rule serving `listener_id` (O(1) through [`Gateway::rule_by_listener`]).
    fn rule_for_listener(&self, listener_id: &str) -> Option<&Rule> {
        self.rule_by_listener
            .get(listener_id)
            .map(|&i| &self.rules[i])
    }

    /// Replays a Front Door request against the gateway; one [`HopResult`] per winning listener
    /// (several only when the requested Front Door domain is itself a wildcard).
    ///
    /// Selection mirrors how the gateway picks a listener:
    /// 1. only listeners on the matched **public** frontend are considered (that is the address
    ///    Front Door connects to; listeners on a private frontend are unreachable from it);
    /// 2. the listener host name(s) must match the host header Front Door sends;
    /// 3. the listener needs a routing rule, otherwise it cannot forward anything;
    /// 4. listeners on the origin's HTTPS/HTTP port are preferred (ports default to 443/80);
    /// 5. HTTPS listeners are preferred over HTTP ones, because an HTTP listener on the same
    ///    host is usually only an HTTPS redirect and would hide the real backend;
    /// 6. the lowest v2 rule priority number wins; ties are broken by host specificity
    ///    (exact, then wildcard, then basic listener), then ARM order.
    ///
    /// The result depends only on the inputs in `ctx`, which is what makes memoizing it per
    /// distinct context safe (see [`expand_routes`]).
    fn resolve(&self, ctx: &HopContext<'_>) -> Vec<HopResult> {
        let host_is_wild = ctx.host.contains(['*', '?']);

        // Listeners on the public frontend whose host names match, ranked by specificity, that
        // also have a routing rule.
        let mut candidates: Vec<(&Listener, u8)> = self
            .listeners
            .iter()
            .filter(|l| l.frontend_id == ctx.frontend_id)
            .filter_map(|l| host_rank(&l.hosts, ctx.host).map(|rank| (l, rank)))
            .collect();
        let host_matched = !candidates.is_empty();
        candidates.retain(|(l, _)| self.rule_for_listener(&l.id).is_some());

        if candidates.is_empty() {
            let status = if host_matched {
                "Listener Has No Routing Rule".to_owned()
            } else {
                format!("No Listener Match (host '{}')", ctx.host)
            };
            return vec![HopResult::unmatched(status)];
        }

        let wanted = [ctx.https_port.unwrap_or(443), ctx.http_port.unwrap_or(80)];
        let mut notes: Vec<String> = Vec::new();
        let on_wanted_port = |l: &Listener| l.port.is_some_and(|p| wanted.contains(&p));
        if candidates.iter().any(|(l, _)| on_wanted_port(l)) {
            candidates.retain(|(l, _)| on_wanted_port(l));
        } else {
            // Keep the candidates (the gateway may still be reachable on a custom port) but flag it.
            notes.push(format!("port mismatch: origin {}/{}", wanted[0], wanted[1]));
        }

        let https_count = candidates
            .iter()
            .filter(|(l, _)| l.protocol.eq_ignore_ascii_case("https"))
            .count();
        if https_count > 0 && https_count != candidates.len() {
            candidates.retain(|(l, _)| l.protocol.eq_ignore_ascii_case("https"));
        }

        // `sort_by_cached_key` is stable, so equal (priority, rank) keep ARM order. Rules without
        // a priority (v1 gateways) sort last.
        candidates.sort_by_cached_key(|(l, rank)| {
            let priority = self
                .rule_for_listener(&l.id)
                .and_then(|r| r.priority)
                .unwrap_or(u32::MAX);
            (priority, *rank)
        });
        let overlapping = candidates.len() - 1;
        if host_is_wild {
            // A wildcard Front Door domain can be served by several different listeners, so all
            // candidates are reported instead of just the winner.
            notes.push("wildcard Front Door domain".to_owned());
        } else {
            if overlapping > 0 {
                notes.push(format!(
                    "{overlapping} lower-precedence listener(s) also match"
                ));
            }
            candidates.truncate(1);
        }

        candidates
            .into_iter()
            .filter_map(|(listener, rank)| {
                let rule = self.rule_for_listener(&listener.id)?;
                Some(self.build_hop(ctx, listener, rank, rule, &notes))
            })
            .collect()
    }

    /// Builds the hop for one winning listener: describes listener + rule and expands the rule
    /// into one [`HopTarget`] per distinct (pool, settings, redirect) combination.
    fn build_hop(
        &self,
        ctx: &HopContext<'_>,
        listener: &Listener,
        rank: u8,
        rule: &Rule,
        notes: &[String],
    ) -> HopResult {
        let kind = match rank {
            0 => "exact host",
            1 => "wildcard host",
            _ => "basic listener",
        };
        let port = listener.port.map(|p| format!(":{p}")).unwrap_or_default();
        let listener_desc = format!(
            "{} ({}{port}, {kind})",
            listener.name,
            listener.protocol.to_ascii_uppercase()
        );
        let rule_desc = match rule.priority {
            Some(p) => format!("{} ({}, priority {p})", rule.name, rule.rule_type),
            None => format!("{} ({})", rule.name, rule.rule_type),
        };

        // Collect the gateway paths per distinct target so a pool reachable through many paths
        // yields a single row listing those paths.
        let mut groups: Vec<PathGroup<'_>> = Vec::new();
        match rule.path_map.as_ref().and_then(|id| self.path_maps.get(id)) {
            Some(map) => {
                // Path-based rule: keep only the path rules reachable from the Front Door route
                // patterns (when path filtering is active), then always add the path-map default
                // because any request not matching a path rule lands there.
                for pr in &map.rules {
                    for path in &pr.paths {
                        if ctx
                            .fd_patterns
                            .as_deref()
                            .is_none_or(|pats| paths_overlap(pats, path))
                        {
                            push_path(&mut groups, &pr.target, &path.raw);
                        }
                    }
                }
                push_path(&mut groups, &map.default, "(default)");
            }
            // Basic rule: a single target serving every path.
            None => push_path(&mut groups, &rule.target, "/*"),
        }

        let targets = groups
            .into_iter()
            .map(|g| self.build_target(ctx, g.target, &g.paths))
            .collect::<Vec<_>>();

        let redirect_only = !targets.is_empty() && targets.iter().all(|t| t.redirect);
        let mut status = if redirect_only {
            "Redirect".to_owned()
        } else if targets.is_empty() {
            "No Backend Configured".to_owned()
        } else {
            "Matched".to_owned()
        };
        if !notes.is_empty() {
            status = format!("{status} ({})", notes.join("; "));
        }

        HopResult {
            status,
            listener: Some(listener_desc),
            rule: Some(rule_desc),
            targets,
        }
    }

    /// Resolves one target (redirect, or pool + HTTP settings) into its display model.
    fn build_target(&self, ctx: &HopContext<'_>, target: &Target, paths: &[&str]) -> HopTarget {
        let path_match = format_paths(paths);
        if let Some(redirect) = target
            .redirect
            .as_ref()
            .and_then(|id| self.redirects.get(id))
        {
            let dest = redirect
                .target_listener
                .as_ref()
                .map(|l| format!("listener '{l}'"))
                .or_else(|| redirect.target_url.clone())
                .unwrap_or_else(|| "(unspecified)".to_owned());
            return HopTarget {
                path_match,
                pool: None,
                settings: Some(format!("Redirect {} -> {dest}", redirect.kind)),
                backend_host_header: None,
                members: Vec::new(),
                redirect: true,
            };
        }

        let pool = target.pool.as_ref().and_then(|id| self.pools.get(id));
        let settings = target
            .settings
            .as_ref()
            .and_then(|id| self.settings.get(id));
        let members = pool.map(|p| p.members.clone()).unwrap_or_default();

        // Host header the gateway sends to the backend, in precedence order: explicit override in
        // the HTTP settings, the pool member FQDN(s) when "pick from backend address" is on,
        // otherwise the incoming host header is passed through unchanged.
        let backend_host_header = settings.map(|s| match (&s.host_name, s.pick_from_backend) {
            (Some(h), _) => h.clone(),
            (None, true) => {
                let fqdns: Vec<&str> = members
                    .iter()
                    .filter_map(|m| match m {
                        Member::Fqdn(f) => Some(f.as_str()),
                        _ => None,
                    })
                    .collect();
                if fqdns.is_empty() {
                    "(backend address)".to_owned()
                } else {
                    fqdns.join(", ")
                }
            }
            (None, false) => ctx.host.to_owned(),
        });

        HopTarget {
            path_match,
            pool: pool.map(|p| p.name.clone()),
            settings: settings.map(|s| {
                let port = s.port.map(|p| format!(":{p}")).unwrap_or_default();
                let path = s
                    .path
                    .as_deref()
                    .map(|p| format!(", path override {p}"))
                    .unwrap_or_default();
                format!("{} ({}{port}{path})", s.name, s.protocol)
            }),
            backend_host_header,
            members,
            redirect: false,
        }
    }
}

/// Gateway paths collected for one distinct [`Target`] while building a hop.
struct PathGroup<'g> {
    /// The shared target.
    target: &'g Target,
    /// Distinct paths in first-seen order.
    paths: Vec<&'g str>,
    /// Same paths as a set, so de-duplication stays O(1) even for hundreds of path rules.
    seen: HashSet<&'g str>,
}

/// Adds `path` to the group of `target` (creating it on first use). Empty targets (nothing
/// configured) are ignored; repeated paths inside a group are listed once.
fn push_path<'g>(groups: &mut Vec<PathGroup<'g>>, target: &'g Target, path: &'g str) {
    if target.is_empty() {
        return;
    }
    match groups.iter_mut().find(|g| *g.target == *target) {
        Some(group) => {
            if group.seen.insert(path) {
                group.paths.push(path);
            }
        }
        None => groups.push(PathGroup {
            target,
            paths: vec![path],
            seen: HashSet::from([path]),
        }),
    }
}

/// Joins gateway paths for a cell, abbreviating after [`MAX_PATHS_IN_CELL`] entries.
fn format_paths(paths: &[&str]) -> String {
    if paths.len() <= MAX_PATHS_IN_CELL {
        paths.join(", ")
    } else {
        format!(
            "{}, ... (+{} more)",
            paths[..MAX_PATHS_IN_CELL].join(", "),
            paths.len() - MAX_PATHS_IN_CELL
        )
    }
}

// ---------------------------------------------------------------------------------------------
// Matching helpers
// ---------------------------------------------------------------------------------------------

/// Inputs of one replay (see [`Gateway::resolve`]).
struct HopContext<'a> {
    /// Lowercased host header Front Door sends to the gateway.
    host: &'a str,
    /// Lowercased public frontend IP configuration ID Front Door connects to.
    frontend_id: &'a str,
    /// Origin `httpPort` (default 80).
    http_port: Option<u16>,
    /// Origin `httpsPort` (default 443).
    https_port: Option<u16>,
    /// Front Door route patterns; `None` disables path filtering (origin path / rewrites in play).
    fd_patterns: Option<Vec<PathSpec>>,
}

/// One backend target of a hop (one distinct pool/settings/redirect with the paths reaching it).
struct HopTarget {
    /// Gateway paths that reach this target (`(default)` marks the path-map default).
    path_match: String,
    /// Backend pool name (`None` for redirects or unresolved references).
    pool: Option<String>,
    /// `name (Https:443, path override /x)` or `Redirect <kind> -> <destination>`.
    settings: Option<String>,
    /// Host header sent to the backend, when determinable.
    backend_host_header: Option<String>,
    /// Pool members (empty for redirects).
    members: Vec<Member>,
    /// `true` when the target is a redirect configuration.
    redirect: bool,
}

/// Outcome of replaying a request against one winning listener (or a failed match).
struct HopResult {
    /// `Matched`, `Redirect`, `No Listener Match (...)`, ... possibly with notes in parentheses.
    status: String,
    /// `name (HTTPS:443, exact host)`; `None` when no listener matched.
    listener: Option<String>,
    /// `name (PathBasedRouting, priority 100)`; `None` when no listener matched.
    rule: Option<String>,
    /// Backend targets; empty when nothing could be resolved.
    targets: Vec<HopTarget>,
}

impl HopResult {
    /// A hop for which no listener/rule could be selected.
    fn unmatched(status: String) -> Self {
        Self {
            status,
            listener: None,
            rule: None,
            targets: Vec::new(),
        }
    }
}

/// `*` / `?` glob match, case-insensitive.
///
/// This runs for every listener host of every replay, so ASCII input (host names are normally
/// ASCII/punycode) is matched directly on bytes without allocating. Non-ASCII input falls back
/// to a per-`char` match so `?` still consumes exactly one character.
fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        glob_match_units(pattern.as_bytes(), text.as_bytes(), |b| {
            b.to_ascii_lowercase()
        })
    } else {
        let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
        let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
        glob_match_units(&p, &t, |c| c)
    }
}

/// Iterative glob matcher with single-star backtracking (O(pattern x text) worst case, no
/// recursion). `fold` normalizes a unit (e.g. ASCII lowercase) before comparison; `*` and `?`
/// in the pattern are never affected by folding.
fn glob_match_units<T: Copy + PartialEq + From<u8>>(p: &[T], t: &[T], fold: fn(T) -> T) -> bool {
    let (any_seq, any_one) = (T::from(b'*'), T::from(b'?'));
    let (mut pi, mut ti) = (0usize, 0usize);
    // Position of the last `*` in the pattern and the text index it is currently absorbing up to.
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == any_one || fold(p[pi]) == fold(t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == any_seq {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            // Let the last `*` swallow one more text unit and retry after it.
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == any_seq {
        pi += 1;
    }
    pi == p.len()
}

/// Specificity rank (0 exact, 1 wildcard, 2 basic) of the best listener host matching `host`.
/// A basic listener (no host names) accepts everything, with the lowest specificity. When the
/// Front Door domain is itself a wildcard it is also tested as a pattern against the listener
/// hosts (e.g. `*.contoso.com` reaches listener `www.contoso.com`).
fn host_rank(listener_hosts: &[String], host: &str) -> Option<u8> {
    if listener_hosts.is_empty() {
        return Some(2);
    }
    let host_is_wild = host.contains(['*', '?']);
    listener_hosts
        .iter()
        .filter(|lp| glob_match(lp, host) || (host_is_wild && glob_match(host, lp)))
        .map(|lp| if lp.contains(['*', '?']) { 1 } else { 0 })
        .min()
}

/// Lowercases, trims and anchors a path with a leading `/`.
fn normalize_path(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.starts_with('/') {
        lower
    } else {
        format!("/{lower}")
    }
}

/// Splits a normalized path at its first wildcard: (prefix without trailing `/`, had wildcard).
fn split_wildcard(path: &str) -> (String, bool) {
    match path.find(['*', '?']) {
        Some(i) => (path[..i].trim_end_matches('/').to_owned(), true),
        None => (path.trim_end_matches('/').to_owned(), false),
    }
}

/// Lenient overlap test between Front Door route patterns and one gateway path (false positives
/// are preferred over dropping a reachable backend). An exact path only equals another exact
/// path; a wildcard path overlaps anything sharing its prefix in either direction.
fn paths_overlap(fd_patterns: &[PathSpec], gw_path: &PathSpec) -> bool {
    if fd_patterns.is_empty() {
        return true;
    }
    fd_patterns
        .iter()
        .any(|fd| match (fd.wildcard, gw_path.wildcard) {
            (false, false) => fd.prefix == gw_path.prefix,
            (true, false) => gw_path.prefix.starts_with(&fd.prefix),
            (false, true) => fd.prefix.starts_with(&gw_path.prefix),
            (true, true) => {
                fd.prefix.starts_with(&gw_path.prefix) || gw_path.prefix.starts_with(&fd.prefix)
            }
        })
}

/// ASCII case-insensitive substring test without allocating a lowercase copy.
fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let needle = needle.as_bytes();
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Returns the Front Door `patterns` text when route-path filtering applies to `row`, else `None`.
///
/// Filtering is disabled whenever the request path reaching the gateway may differ from the
/// route pattern: an `originPath` prefix or a URL rewrite rule changes it, so every gateway path
/// must then be kept.
fn fd_filter_input(row: &FrontDoorRouteRecord) -> Option<&str> {
    let has_rewrite = row
        .rule_condition
        .as_deref()
        .is_some_and(|c| contains_ignore_ascii_case(c, "rewrite"));
    (row.origin_path.is_none() && !has_rewrite).then_some(row.patterns.as_str())
}

/// Parses the comma-separated Front Door `patterns` text (`-` marks an unrouted row); `None`
/// when no usable pattern remains.
fn parse_fd_patterns(patterns: &str) -> Option<Vec<PathSpec>> {
    let specs: Vec<PathSpec> = patterns
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "-")
        .map(PathSpec::new)
        .collect();
    (!specs.is_empty()).then_some(specs)
}

// ---------------------------------------------------------------------------------------------
// Chain attachment
// ---------------------------------------------------------------------------------------------

/// Parsed gateways by the (original-casing) gateway ID of [`GatewayRef::id`]; an `Err` records
/// why the ARM read failed so affected rows can say so.
type GatewayMap = HashMap<String, Result<Gateway, String>>;

/// Expands Front Door rows whose origin IP is an Application Gateway public frontend into one row
/// per reachable backend pool. Rows for other origins are returned unchanged.
pub async fn attach_app_gateway_chains(
    ctx: &EnumerationContext,
    index: &AppGwFrontendIndex,
    routes: Vec<FrontDoorRouteRecord>,
) -> Vec<FrontDoorRouteRecord> {
    if index.is_empty() || routes.is_empty() {
        return routes;
    }
    let started = Instant::now();

    // Phase 1: which rows point at a gateway? An origin can resolve to several IPs
    // (comma-separated); the first one that is a gateway public frontend wins.
    let matches: Vec<Option<&GatewayRef>> = routes
        .iter()
        .map(|r| {
            r.origin_ip
                .as_deref()
                .into_iter()
                .flat_map(|ips| ips.split(','))
                .find_map(|ip| index.lookup(ip))
        })
        .collect();

    let mut gateway_ids: Vec<String> = matches.iter().flatten().map(|g| g.id.clone()).collect();
    gateway_ids.sort_unstable();
    gateway_ids.dedup();
    if gateway_ids.is_empty() {
        return routes;
    }

    // Phase 2: read every distinct gateway once; parsing happens inside the task so it also
    // runs off the calling task.
    let fetches = gateway_ids.iter().map(|id| {
        let client = Arc::clone(&ctx.client);
        let id = id.clone();
        async move {
            let path = format!("{id}?api-version={APPGW_API_VERSION}");
            let parsed = client
                .get_json::<Value>(&path)
                .await
                .map(|v| Gateway::parse(&v))
                .map_err(|e| e.to_string());
            (id, parsed)
        }
    });
    let gateways: GatewayMap = collect_bounded(fetches, MAX_PARALLEL_GATEWAY_FETCHES)
        .await
        .into_iter()
        .collect();

    // Phase 3: NIC-backed pool members need their private IPs from Resource Graph.
    let nic_ips = fetch_nic_private_ips(ctx, &gateways).await;

    // Phase 4: pure in-memory expansion.
    let (out, stats) = expand_routes(routes, &matches, &gateways, &nic_ips);

    eprintln!(
        "Correlated {} Front Door origin row(s) with {} Application Gateway(s) into {} chain row(s) in {:.2}s.",
        stats.expanded_origins,
        gateway_ids.len(),
        out.len(),
        started.elapsed().as_secs_f64()
    );
    if ctx.client.is_verbose() {
        eprintln!(
            "[appgw_chain] {} distinct gateway replay(s) served {} origin row(s)",
            stats.distinct_replays, stats.expanded_origins
        );
    }
    out
}

/// Counters describing one [`expand_routes`] run.
#[derive(Debug, Default, PartialEq, Eq)]
struct ExpandStats {
    /// Rows whose origin is a gateway frontend (attempted expansion).
    expanded_origins: usize,
    /// Gateway replays actually computed (the rest were served from the memo).
    distinct_replays: usize,
}

/// Everything that determines a gateway replay result. Rows with an equal key are guaranteed to
/// produce the same gateway hops, so the result is computed once and reused.
///
/// `frontend_id` also identifies the gateway (it is a child resource ID of it), so the gateway
/// does not need a separate key component.
#[derive(Debug, PartialEq, Eq, Hash)]
struct ReplayKey {
    /// Lowercased public frontend IP configuration ID.
    frontend_id: String,
    /// Lowercased host header sent to the gateway.
    host: String,
    /// Origin `httpPort`.
    http_port: Option<u16>,
    /// Origin `httpsPort`.
    https_port: Option<u16>,
    /// Front Door route patterns text when path filtering applies ([`fd_filter_input`]).
    patterns: Option<String>,
}

/// Turns the matched Front Door rows into chain rows (synchronous core of
/// [`attach_app_gateway_chains`]).
///
/// `matches` is parallel to `routes`. For each matched row the gateway is replayed with the host
/// header Front Door sends: `originHostHeader` when configured, otherwise the requested Front
/// Door FQDN (Front Door forwards the original host when no override exists). A large tenant has
/// tens of thousands of rows aimed at a few hundred gateways and most share the same replay
/// inputs, so each distinct [`ReplayKey`] is replayed once and the resulting per-target chain
/// templates are cloned and stamped with the row-specific gateway/host fields.
fn expand_routes(
    routes: Vec<FrontDoorRouteRecord>,
    matches: &[Option<&GatewayRef>],
    gateways: &GatewayMap,
    nic_ips: &HashMap<String, String>,
) -> (Vec<FrontDoorRouteRecord>, ExpandStats) {
    let mut out = Vec::with_capacity(routes.len());
    let mut stats = ExpandStats::default();
    let mut replays: HashMap<ReplayKey, Vec<AppGwChain>> = HashMap::new();

    for (route, gw_ref) in routes.into_iter().zip(matches.iter().copied()) {
        let Some(gw_ref) = gw_ref else {
            out.push(route);
            continue;
        };
        stats.expanded_origins += 1;
        let host_sent = route
            .origin_host_header
            .as_deref()
            .unwrap_or(&route.fqdn)
            .to_owned();

        let gateway = match gateways.get(gw_ref.id.as_str()) {
            Some(Ok(gw)) => gw,
            other => {
                // Keep the row and explain why it could not be extended.
                let reason = match other {
                    Some(Err(e)) => e.as_str(),
                    _ => "not fetched",
                };
                let mut row = route;
                row.appgw = AppGwChain {
                    status: Some(format!("Gateway Details Unavailable ({reason})")),
                    ..stamp(&AppGwChain::default(), gw_ref, &host_sent)
                };
                out.push(row);
                continue;
            }
        };

        let key = ReplayKey {
            frontend_id: gw_ref.frontend_id.clone(),
            host: host_sent.to_ascii_lowercase(),
            http_port: route.appgw.origin_http_port,
            https_port: route.appgw.origin_https_port,
            patterns: fd_filter_input(&route).map(str::to_owned),
        };
        let templates = replays.entry(key).or_insert_with_key(|k| {
            stats.distinct_replays += 1;
            let hop_ctx = HopContext {
                host: &k.host,
                frontend_id: &k.frontend_id,
                http_port: k.http_port,
                https_port: k.https_port,
                fd_patterns: k.patterns.as_deref().and_then(parse_fd_patterns),
            };
            chain_templates(&gateway.resolve(&hop_ctx), nic_ips)
        });

        // One output row per chain; the last one takes ownership of the source row so only
        // `n - 1` full row clones are made.
        if let Some((last, rest)) = templates.split_last() {
            for template in rest {
                let mut row = route.clone();
                row.appgw = stamp(template, gw_ref, &host_sent);
                out.push(row);
            }
            let mut row = route;
            row.appgw = stamp(last, gw_ref, &host_sent);
            out.push(row);
        }
    }
    (out, stats)
}

/// Copies a chain template and fills the row-specific gateway identity and host header sent.
fn stamp(template: &AppGwChain, gw_ref: &GatewayRef, host_sent: &str) -> AppGwChain {
    AppGwChain {
        gateway_name: Some(gw_ref.name.clone()),
        gateway_id: Some(gw_ref.id.clone()),
        host_header_sent: Some(host_sent.to_owned()),
        ..template.clone()
    }
}

/// One chain template per backend target of every hop (or one for a hop without targets), in the
/// order the rows are emitted. Templates carry everything except the gateway name/id and the
/// host header sent, which depend on the individual Front Door row ([`stamp`]).
fn chain_templates(hops: &[HopResult], nic_ips: &HashMap<String, String>) -> Vec<AppGwChain> {
    let mut chains = Vec::new();
    for hop in hops {
        if hop.targets.is_empty() {
            chains.push(AppGwChain {
                listener: hop.listener.clone(),
                rule: hop.rule.clone(),
                status: Some(hop.status.clone()),
                ..AppGwChain::default()
            });
        } else {
            chains.extend(
                hop.targets
                    .iter()
                    .map(|target| target_chain(hop, target, nic_ips)),
            );
        }
    }
    chains
}

/// Builds the chain for one backend target: splits its members into FQDNs awaiting DNS, literal
/// IPs and NIC private IPs (`nic_ips`, keyed by lowercased IP configuration ID).
fn target_chain(
    hop: &HopResult,
    target: &HopTarget,
    nic_ips: &HashMap<String, String>,
) -> AppGwChain {
    let mut fqdns: Vec<String> = Vec::new();
    let mut static_ips: Vec<String> = Vec::new();
    let mut static_detail: Vec<String> = Vec::new();
    // Hash sets keep de-duplication linear for pools with thousands of members.
    let mut seen_fqdns: HashSet<&str> = HashSet::new();
    let mut seen_ips: HashSet<&str> = HashSet::new();
    for member in &target.members {
        match member {
            Member::Ip(ip) => {
                if seen_ips.insert(ip) {
                    static_ips.push(ip.clone());
                }
            }
            Member::Fqdn(f) => {
                if seen_fqdns.insert(f) {
                    fqdns.push(f.clone());
                }
            }
            Member::NicConfig(id, label) => match nic_ips.get(id) {
                Some(ip) => {
                    if seen_ips.insert(ip) {
                        static_ips.push(ip.clone());
                    }
                    static_detail.push(format!("{label} -> {ip}"));
                }
                None => static_detail.push(format!("{label} -> (unresolved NIC IP)")),
            },
        }
    }

    AppGwChain {
        listener: hop.listener.clone(),
        rule: hop.rule.clone(),
        path_match: Some(target.path_match.clone()),
        backend_pool: target.pool.clone(),
        backend_settings: target.settings.clone(),
        backend_host_header: target.backend_host_header.clone(),
        backend_fqdn: (!fqdns.is_empty()).then(|| fqdns.join(", ")),
        status: Some(if target.redirect {
            "Redirect".to_owned()
        } else if target.members.is_empty() {
            "No Backend Members".to_owned()
        } else {
            hop.status.clone()
        }),
        pending_fqdns: fqdns,
        static_ips,
        static_detail,
        ..AppGwChain::default()
    }
}

/// Appends `value` unless already present (lists stay tiny, so a linear scan is cheapest).
fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// Completes the backend IP columns once FQDN members have been resolved (`resolved` maps a
/// lowercased FQDN to its IPs; missing entries are reported as unresolved / skipped).
///
/// `backend_detail` is only produced when it adds information beyond the plain IP list, i.e.
/// when more than one member contributed a line.
pub fn finalize_backend_ips(
    chain: &mut AppGwChain,
    resolved: &HashMap<String, Vec<String>>,
    dns_skipped: bool,
) {
    let mut ips = chain.static_ips.clone();
    let mut detail = chain.static_detail.clone();
    for fqdn in &chain.pending_fqdns {
        match resolved.get(fqdn).filter(|v| !v.is_empty()) {
            Some(found) => {
                for ip in found {
                    push_unique(&mut ips, ip.clone());
                }
                detail.push(format!("{fqdn} -> {}", found.join(", ")));
            }
            None => detail.push(format!(
                "{fqdn} -> {}",
                if dns_skipped {
                    "(DNS skipped)"
                } else {
                    "(unresolved)"
                }
            )),
        }
    }
    chain.backend_ip = (!ips.is_empty()).then(|| ips.join(", "));
    chain.backend_detail = (detail.len() > 1).then(|| detail.join("; "));
}

/// Resolves NIC IP configuration IDs referenced by gateway pools to their private IPs via ARG.
///
/// Only plain NICs are looked up (VMSS NIC templates have no stable per-instance IP). The IDs are
/// queried in chunks; the chunks are independent so they run concurrently (bounded by
/// [`MAX_PARALLEL_NIC_QUERIES`]). A failing chunk only leaves its NICs reported as unresolved.
async fn fetch_nic_private_ips(
    ctx: &EnumerationContext,
    gateways: &GatewayMap,
) -> HashMap<String, String> {
    let mut nic_ids: HashSet<&str> = HashSet::new();
    for gw in gateways.values().flatten() {
        for pool in gw.pools.values() {
            for m in &pool.members {
                if let Member::NicConfig(id, _) = m
                    && id.contains("/networkinterfaces/")
                    && !id.contains("/virtualmachinescalesets/")
                    && let Some((nic, _)) = id.split_once("/ipconfigurations/")
                {
                    nic_ids.insert(nic);
                }
            }
        }
    }
    let mut nic_ids: Vec<&str> = nic_ids.into_iter().collect();
    nic_ids.sort_unstable();

    let queries = nic_ids.chunks(NIC_LOOKUP_CHUNK).map(|chunk| {
        let quoted = chunk
            .iter()
            .map(|id| format!("'{}'", id.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(", ");
        let kql = format!(
            "resources | where type =~ 'microsoft.network/networkinterfaces' and id in~ ({quoted}) | mv-expand ipc = properties.ipConfigurations | project ipcId = tolower(tostring(ipc.id)), ip = tostring(ipc.properties.privateIPAddress)"
        );
        let client = Arc::clone(&ctx.client);
        let subscription_ids = Arc::clone(&ctx.subscription_ids);
        async move {
            resource_graph::query_all(&client, &subscription_ids, "appgw_backend_nics", &kql)
                .await
                .map_err(|e| e.to_string())
        }
    });

    let mut out = HashMap::new();
    for result in collect_bounded(queries, MAX_PARALLEL_NIC_QUERIES).await {
        match result {
            Ok(rows) => {
                for row in rows {
                    if let (Some(id), Some(ip)) = (
                        row.get("ipcId").and_then(Value::as_str),
                        row.get("ip").and_then(Value::as_str),
                    ) && ip.parse::<Ipv4Addr>().is_ok()
                    {
                        out.insert(id.to_owned(), ip.to_owned());
                    }
                }
            }
            Err(err) => {
                eprintln!("[warn] Failed to resolve Application Gateway backend NICs: {err}")
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const GW: &str =
        "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/gw";

    fn id(kind: &str, name: &str) -> Value {
        json!({ "id": format!("{GW}/{kind}/{name}") })
    }

    fn sample_gateway() -> Gateway {
        let v = json!({ "properties": {
            "frontendPorts": [
                { "id": format!("{GW}/frontendPorts/p443"), "properties": { "port": 443 } },
                { "id": format!("{GW}/frontendPorts/p80"), "properties": { "port": 80 } }
            ],
            "httpListeners": [
                { "id": format!("{GW}/httpListeners/www"), "name": "www", "properties": {
                    "frontendIPConfiguration": id("frontendIPConfigurations", "pub"),
                    "frontendPort": id("frontendPorts", "p443"),
                    "protocol": "Https", "hostName": "www.contoso.com" } },
                { "id": format!("{GW}/httpListeners/catchall"), "name": "catchall", "properties": {
                    "frontendIPConfiguration": id("frontendIPConfigurations", "pub"),
                    "frontendPort": id("frontendPorts", "p443"),
                    "protocol": "Https" } },
                { "id": format!("{GW}/httpListeners/www-http"), "name": "www-http", "properties": {
                    "frontendIPConfiguration": id("frontendIPConfigurations", "pub"),
                    "frontendPort": id("frontendPorts", "p80"),
                    "protocol": "Http", "hostName": "www.contoso.com" } }
            ],
            "requestRoutingRules": [
                { "name": "www-rule", "properties": {
                    "httpListener": id("httpListeners", "www"), "ruleType": "PathBasedRouting",
                    "priority": 100, "urlPathMap": id("urlPathMaps", "www-map") } },
                { "name": "catchall-rule", "properties": {
                    "httpListener": id("httpListeners", "catchall"), "ruleType": "Basic",
                    "priority": 10, "backendAddressPool": id("backendAddressPools", "default"),
                    "backendHttpSettings": id("backendHttpSettings", "https") } },
                { "name": "www-http-rule", "properties": {
                    "httpListener": id("httpListeners", "www-http"), "ruleType": "Basic",
                    "priority": 200, "redirectConfiguration": id("redirectConfigurations", "to-https") } }
            ],
            "urlPathMaps": [
                { "id": format!("{GW}/urlPathMaps/www-map"), "properties": {
                    "defaultBackendAddressPool": id("backendAddressPools", "web"),
                    "defaultBackendHttpSettings": id("backendHttpSettings", "https"),
                    "pathRules": [
                        { "name": "api", "properties": { "paths": ["/api/*", "/v2/*"],
                            "backendAddressPool": id("backendAddressPools", "api"),
                            "backendHttpSettings": id("backendHttpSettings", "pick") } },
                        { "name": "img", "properties": { "paths": ["/img/*"],
                            "backendAddressPool": id("backendAddressPools", "web"),
                            "backendHttpSettings": id("backendHttpSettings", "https") } }
                    ] } }
            ],
            "backendAddressPools": [
                { "id": format!("{GW}/backendAddressPools/web"), "name": "web", "properties": {
                    "backendAddresses": [ { "ipAddress": "10.0.0.4" }, { "ipAddress": "10.0.0.5" } ] } },
                { "id": format!("{GW}/backendAddressPools/api"), "name": "api", "properties": {
                    "backendAddresses": [ { "fqdn": "API.Contoso.Net" } ] } },
                { "id": format!("{GW}/backendAddressPools/default"), "name": "default", "properties": {
                    "backendAddresses": [ { "ipAddress": "10.9.9.9" } ] } }
            ],
            "backendHttpSettingsCollection": [
                { "id": format!("{GW}/backendHttpSettings/https"), "name": "https",
                  "properties": { "port": 443, "protocol": "Https", "pickHostNameFromBackendAddress": false } },
                { "id": format!("{GW}/backendHttpSettings/pick"), "name": "pick",
                  "properties": { "port": 443, "protocol": "Https", "pickHostNameFromBackendAddress": true } }
            ],
            "redirectConfigurations": [
                { "id": format!("{GW}/redirectConfigurations/to-https"), "properties": {
                    "redirectType": "Permanent", "targetListener": id("httpListeners", "www") } }
            ]
        } });
        Gateway::parse(&v)
    }

    /// Lowercased ID of the public frontend used by the sample gateway.
    fn frontend_id() -> String {
        normalize_resource_id(&format!("{GW}/frontendIPConfigurations/pub"))
    }

    /// Builds a replay context; `patterns` is Front Door `patternsToMatch` text.
    fn ctx<'a>(host: &'a str, frontend_id: &'a str, patterns: Option<&str>) -> HopContext<'a> {
        HopContext {
            host,
            frontend_id,
            http_port: None,
            https_port: None,
            fd_patterns: patterns.and_then(parse_fd_patterns),
        }
    }

    /// Sample gateway where the catch-all rule no longer outranks the path-based rule.
    fn path_based_gateway() -> Gateway {
        let mut gw = sample_gateway();
        gw.rules
            .iter_mut()
            .find(|r| r.name == "catchall-rule")
            .unwrap()
            .priority = Some(500);
        gw
    }

    #[test]
    fn lowest_priority_number_wins_over_exact_host_specificity() {
        let fe = frontend_id();
        let hops = sample_gateway().resolve(&ctx("www.contoso.com", &fe, None));
        // catchall has priority 10 (< 100) so v2 precedence selects the basic listener first.
        assert_eq!(hops.len(), 1);
        assert!(hops[0].listener.as_deref().unwrap().starts_with("catchall"));
    }

    #[test]
    fn path_groups_collapse_by_pool_and_default_is_labelled() {
        let fe = frontend_id();
        let hops = path_based_gateway().resolve(&ctx("www.contoso.com", &fe, None));
        let hop = &hops[0];
        assert!(
            hop.listener
                .as_deref()
                .unwrap()
                .starts_with("www (HTTPS:443, exact host)")
        );
        let pools: Vec<(&str, &str)> = hop
            .targets
            .iter()
            .map(|t| (t.pool.as_deref().unwrap(), t.path_match.as_str()))
            .collect();
        assert_eq!(
            pools,
            vec![("api", "/api/*, /v2/*"), ("web", "/img/*, (default)")]
        );
        let api = &hop.targets[0];
        assert_eq!(api.backend_host_header.as_deref(), Some("api.contoso.net"));
        assert_eq!(
            hop.targets[1].backend_host_header.as_deref(),
            Some("www.contoso.com")
        );
    }

    #[test]
    fn front_door_patterns_filter_path_rules_but_keep_default() {
        let fe = frontend_id();
        let hops = path_based_gateway().resolve(&ctx("www.contoso.com", &fe, Some("/img/*")));
        let pools: Vec<&str> = hops[0]
            .targets
            .iter()
            .map(|t| t.pool.as_deref().unwrap())
            .collect();
        assert_eq!(pools, vec!["web"]);
    }

    #[test]
    fn unmatched_host_on_gateway_without_basic_listener_reports_status() {
        let fe = frontend_id();
        let mut gw = sample_gateway();
        gw.listeners.retain(|l| l.name != "catchall");
        let hops = gw.resolve(&ctx("other.example.org", &fe, None));
        assert_eq!(hops.len(), 1);
        assert!(hops[0].status.starts_with("No Listener Match"));
    }

    #[test]
    fn http_redirect_listener_is_reported_when_only_port_80_is_targeted() {
        let fe = frontend_id();
        let mut gw = sample_gateway();
        gw.listeners.retain(|l| l.name == "www-http");
        let hops = gw.resolve(&ctx("www.contoso.com", &fe, None));
        assert_eq!(hops[0].status.split(' ').next(), Some("Redirect"));
        assert_eq!(
            hops[0].targets[0].settings.as_deref(),
            Some("Redirect Permanent -> listener 'www'")
        );
    }

    #[test]
    fn glob_and_overlap_helpers() {
        let overlap =
            |fd: &str, gw: &str| paths_overlap(&parse_fd_patterns(fd).unwrap(), &PathSpec::new(gw));

        assert!(glob_match("*.contoso.com", "a.b.contoso.com"));
        assert!(!glob_match("*.contoso.com", "contoso.com"));
        assert!(glob_match("*.CONTOSO.com", "A.contoso.COM"));
        // Non-ASCII input takes the per-char path, where `?` must consume one whole character.
        assert!(glob_match("caf?.example", "caf\u{e9}.example"));
        assert!(!glob_match("caf??.example", "caf\u{e9}.example"));
        assert_eq!(
            host_rank(&["www.contoso.com".to_owned()], "www.contoso.com"),
            Some(0)
        );
        assert_eq!(
            host_rank(&["*.contoso.com".to_owned()], "www.contoso.com"),
            Some(1)
        );
        assert_eq!(host_rank(&[], "x"), Some(2));
        assert!(overlap("/*", "/img/*"));
        assert!(overlap("/img/*", "/img*"));
        assert!(!overlap("/api/*", "/img/*"));
        assert!(overlap("/index.html", "/index.html"));
        assert!(contains_ignore_ascii_case("Url ReWrite 'x'", "rewrite"));
        assert!(!contains_ignore_ascii_case("rewr", "rewrite"));
    }

    #[test]
    fn finalize_merges_literal_nic_and_resolved_ips() {
        let mut chain = AppGwChain {
            static_ips: vec!["10.0.0.4".to_owned()],
            static_detail: vec!["nic1/ipconfig1 -> 10.0.0.4".to_owned()],
            pending_fqdns: vec!["api.contoso.net".to_owned()],
            ..AppGwChain::default()
        };
        let mut resolved = HashMap::new();
        resolved.insert("api.contoso.net".to_owned(), vec!["20.1.1.1".to_owned()]);
        finalize_backend_ips(&mut chain, &resolved, false);
        assert_eq!(chain.backend_ip.as_deref(), Some("10.0.0.4, 20.1.1.1"));
        assert_eq!(
            chain.backend_detail.as_deref(),
            Some("nic1/ipconfig1 -> 10.0.0.4; api.contoso.net -> 20.1.1.1")
        );
    }

    fn route(fqdn: &str, host_header: Option<&str>, patterns: &str) -> FrontDoorRouteRecord {
        FrontDoorRouteRecord {
            subscription_id: "s".to_owned(),
            subscription_name: None,
            resource_group: "rg".to_owned(),
            front_door_name: "fd".to_owned(),
            sku: "Premium_AzureFrontDoor".to_owned(),
            endpoint_name: None,
            fqdn: fqdn.to_owned(),
            fqdn_type: "Custom Domain".to_owned(),
            patterns: patterns.to_owned(),
            accepted_protocols: "HTTPS".to_owned(),
            route: "r".to_owned(),
            origin_routing: "Default (Route)".to_owned(),
            rule_condition: None,
            origin_group: None,
            origin_path: None,
            origin_fqdn: None,
            origin_host_header: host_header.map(str::to_owned),
            origin_ip: Some("198.51.100.7".to_owned()),
            origin_resolution_status: "Resolved".to_owned(),
            resolved_at_utc: None,
            state: "Active".to_owned(),
            raw_origin_target: None,
            private_link_note: None,
            appgw: AppGwChain::default(),
        }
    }

    /// Replays one row without any memoization, as the pre-optimization code did.
    fn expand_uncached(
        row: &FrontDoorRouteRecord,
        gw_ref: &GatewayRef,
        gw: &Gateway,
    ) -> Vec<FrontDoorRouteRecord> {
        let host_sent = row
            .origin_host_header
            .clone()
            .unwrap_or_else(|| row.fqdn.clone());
        let hop_ctx = HopContext {
            host: &host_sent.to_ascii_lowercase(),
            frontend_id: &gw_ref.frontend_id,
            http_port: row.appgw.origin_http_port,
            https_port: row.appgw.origin_https_port,
            fd_patterns: fd_filter_input(row).and_then(parse_fd_patterns),
        };
        let nic_ips = HashMap::new();
        chain_templates(&gw.resolve(&hop_ctx), &nic_ips)
            .iter()
            .map(|t| {
                let mut r = row.clone();
                r.appgw = stamp(t, gw_ref, &host_sent);
                r
            })
            .collect()
    }

    #[test]
    fn memoized_expansion_matches_uncached_replay_for_every_row() {
        let gw_ref = GatewayRef {
            id: GW.to_owned(),
            name: "gw".to_owned(),
            frontend_id: frontend_id(),
        };
        let mut gateways: GatewayMap = HashMap::new();
        gateways.insert(GW.to_owned(), Ok(path_based_gateway()));
        let missing_ref = GatewayRef {
            id: "/other/gw".to_owned(),
            name: "other".to_owned(),
            frontend_id: "/other/gw/frontendipconfigurations/pub".to_owned(),
        };

        let mut rewrite = route("www.contoso.com", None, "/api/*");
        rewrite.rule_condition = Some("URL Rewrite: /x".to_owned());
        let mut with_path = route("www.contoso.com", None, "/img/*");
        with_path.origin_path = Some("/base".to_owned());
        let mut ported = route("www.contoso.com", None, "/img/*");
        ported.appgw.origin_https_port = Some(8443);

        // Rows 0 and 1 differ only in header casing / FQDN, so they must share one replay.
        let rows = vec![
            route("www.contoso.com", None, "/img/*"),
            route("alias.contoso.net", Some("WWW.Contoso.com"), "/img/*"),
            route("www.contoso.com", None, "/api/*, /v2/*"),
            route("other.example.org", None, "/*"),
            rewrite,
            with_path,
            ported,
            route("unrelated.example.org", None, "/*"),
            route("www.contoso.com", None, "/img/*"),
        ];
        let matches: Vec<Option<&GatewayRef>> = vec![
            Some(&gw_ref),
            Some(&gw_ref),
            Some(&gw_ref),
            Some(&gw_ref),
            Some(&gw_ref),
            Some(&gw_ref),
            Some(&gw_ref),
            None,
            Some(&gw_ref),
        ];

        let mut expected = Vec::new();
        for (row, m) in rows.iter().zip(&matches) {
            match m {
                Some(g) => expected.extend(expand_uncached(row, g, parsed_gateway(&gateways))),
                None => expected.push(row.clone()),
            }
        }

        let (out, stats) = expand_routes(rows.clone(), &matches, &gateways, &HashMap::new());
        assert_eq!(out, expected);
        assert!(out.len() > rows.len());
        assert_eq!(stats.expanded_origins, 8);
        // Distinct replays: {rows 0,1,8}, {row 2}, {row 3}, {rows 4,5: path filtering disabled
        // by rewrite / origin path}, {row 6: other origin port}.
        assert_eq!(stats.distinct_replays, 5);

        // A gateway that could not be read keeps the row and reports why.
        let (out, stats) = expand_routes(
            vec![route("www.contoso.com", None, "/*")],
            &[Some(&missing_ref)],
            &gateways,
            &HashMap::new(),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].appgw.status.as_deref(),
            Some("Gateway Details Unavailable (not fetched)")
        );
        assert_eq!(out[0].appgw.gateway_name.as_deref(), Some("other"));
        assert_eq!(stats.distinct_replays, 0);
    }

    fn parsed_gateway(gateways: &GatewayMap) -> &Gateway {
        gateways.get(GW).unwrap().as_ref().unwrap()
    }
}
