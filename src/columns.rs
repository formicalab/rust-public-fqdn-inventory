//! Single source of truth for the tabular report layout shared by the Excel and CSV writers.
//!
//! Both output formats emit two tables: the main *exposure* table (one row per
//! [`ExposureRecord`]) and the *Front Door routing* table (one row per
//! [`FrontDoorRouteRecord`]). Their column order, header names and the mapping from a record to its
//! cell values used to be spelled out separately for each writer (a hand-maintained CSV header
//! string, a matching `writeln!` format string and a hand-maintained Excel column list), which made
//! it easy for the formats to drift apart. This module defines each table exactly once:
//!
//! - [`EXPOSURE_COLUMNS`] / [`FD_ROUTING_COLUMNS`] list, per column, the Excel header, the CSV
//!   header and the Excel column width;
//! - [`exposure_cells`] / [`fd_route_cells`] turn a record into its cell values in that same order;
//! - the `*_COL` constants give the indexes of the columns that Excel colours conditionally.
//!
//! The writers only decide *how* to render a cell (formatting, escaping); *what* the cells are and
//! in which order comes from here. Cell values are borrowed from the records, so building a row
//! allocates nothing.

use std::borrow::Cow;

use crate::destination::DestinationRow;
use crate::model::{ExposureRecord, FrontDoorRouteRecord, TlsProbeResult};

/// Static description of one report column.
#[derive(Debug, Clone, Copy)]
pub struct Column {
    /// Header shown in the Excel Table (human-friendly, e.g. `Subscription ID`).
    pub excel_header: &'static str,
    /// Header used in CSV output (machine-friendly `snake_case`, e.g. `subscription_id`).
    pub csv_header: &'static str,
    /// Excel column width in characters. Widths are fixed rather than auto-fitted: auto-fit has to
    /// measure every cell (expensive for ~100k rows) and would make the layout data dependent.
    pub width: f64,
}

/// Shorthand constructor so the column tables below stay one line per column.
const fn col(excel_header: &'static str, csv_header: &'static str, width: f64) -> Column {
    Column {
        excel_header,
        csv_header,
        width,
    }
}

/// Number of columns in the exposure table.
pub const EXPOSURE_COLUMN_COUNT: usize = 22;

/// Number of columns in the Front Door routing table.
pub const FD_ROUTING_COLUMN_COUNT: usize = 38;

/// Number of columns in the `Ingress Destinations` table.
pub const DESTINATION_COLUMN_COUNT: usize = 12;

/// Columns of the main exposure table (`Public Exposure` sheet / primary CSV).
pub const EXPOSURE_COLUMNS: [Column; EXPOSURE_COLUMN_COUNT] = [
    col("Subscription ID", "subscription_id", 38.0),
    col("Subscription Name", "subscription_name", 30.0),
    col("Resource Group", "resource_group", 28.0),
    col("Resource Name", "resource_name", 30.0),
    col("Resource Kind", "resource_kind", 40.0),
    col("Category", "category", 27.0),
    col("FQDN", "fqdn", 44.0),
    col("Public IP", "public_ip", 16.0),
    col("Port", "port", 18.0),
    col("FQDN Source", "fqdn_source", 24.0),
    col("TLS Status", "tls_status", 24.0),
    col("TLS Version", "tls_version", 12.0),
    col("TLS Details", "tls_details", 36.0),
    col("Cert Subject", "cert_subject", 38.0),
    col("Cert Issuer", "cert_issuer", 38.0),
    col("Cert Expires (UTC)", "cert_not_after", 22.0),
    col("Days to Expiry", "cert_days_to_expiry", 15.0),
    col("Chain Length", "cert_chain_length", 13.0),
    col("Cert Chain Issuers", "cert_chain_issuers", 54.0),
    col("Cert Chain Expirations", "cert_chain_expirations", 44.0),
    col("Chain Earliest Expiry", "cert_chain_min_not_after", 22.0),
    col("Details", "details", 42.0),
];

/// Columns of the Front Door routing table (`Front Door Routing` sheet / `--fd-routes-csv`).
///
/// The first 21 columns describe the Front Door side (FQDN -> route -> origin). The remaining
/// columns, starting at `Ingress Chain` ([`FD_CHAIN_FIRST_COL`]), describe the whole ingress path:
/// `Ingress Chain` is a one-line human-readable summary of the full path (filled for every row),
/// and the following 13 columns (`Origin App Gateway` .. `App Gateway Chain Status`) are the
/// structured Application Gateway hop behind an origin (empty for origins that are not a gateway).
pub const FD_ROUTING_COLUMNS: [Column; FD_ROUTING_COLUMN_COUNT] = [
    col("Subscription ID", "subscription_id", 38.0),
    col("Subscription Name", "subscription_name", 30.0),
    col("Resource Group", "resource_group", 28.0),
    col("Front Door Name", "front_door_name", 30.0),
    col("SKU", "sku", 26.0),
    col("Endpoint", "endpoint", 28.0),
    col("FQDN", "fqdn", 44.0),
    col("FQDN Type", "fqdn_type", 24.0),
    col("Patterns", "patterns", 40.0),
    col("Accepted Protocols", "accepted_protocols", 28.0),
    col("Route", "route", 32.0),
    col("Origin Routing", "origin_routing", 56.0),
    col("Rule Condition", "rule_condition", 48.0),
    col("Origin Group", "origin_group", 32.0),
    col("Origin Path", "origin_path", 26.0),
    col("Origin FQDN", "origin_fqdn", 42.0),
    col("Origin Host Header", "origin_host_header", 36.0),
    col("Origin IP", "origin_ip", 28.0),
    col("Origin Resolution Status", "origin_resolution_status", 34.0),
    col("Resolved At (UTC)", "resolved_at_utc", 22.0),
    col("State", "state", 28.0),
    col("Ingress Chain", "ingress_chain", 130.0),
    col("Origin App Gateway", "appgw_name", 30.0),
    col("Origin App Gateway Resource ID", "appgw_resource_id", 60.0),
    col(
        "Host Header Sent to App Gateway",
        "appgw_host_header_sent",
        36.0,
    ),
    col("App Gateway Listener", "appgw_listener", 38.0),
    col("App Gateway Routing Rule", "appgw_routing_rule", 40.0),
    col("App Gateway Path Match", "appgw_path_match", 40.0),
    col("App Gateway Backend Pool", "appgw_backend_pool", 30.0),
    col(
        "App Gateway Backend Settings",
        "appgw_backend_settings",
        38.0,
    ),
    col("Final Backend FQDN", "final_backend_fqdn", 40.0),
    col("Final Backend IP", "final_backend_ip", 36.0),
    col(
        "Final Backend Host Header",
        "final_backend_host_header",
        36.0,
    ),
    col("Final Backend FQDN/NIC -> IP", "final_backend_detail", 52.0),
    col("Destination Location", "destination_location", 34.0),
    col(
        "Destination Azure Resource ID",
        "destination_resource_id",
        60.0,
    ),
    col("Backend Health", "backend_health", 30.0),
    col("App Gateway Chain Status", "appgw_chain_status", 34.0),
];

/// Columns of the `Ingress Destinations` table (Excel only): one row per distinct final
/// destination of an FQDN, summarising the `Front Door Routing` rows.
pub const DESTINATION_COLUMNS: [Column; DESTINATION_COLUMN_COUNT] = [
    col("Subscription Name", "subscription_name", 30.0),
    col("Front Door Name", "front_door_name", 30.0),
    col("FQDN", "fqdn", 44.0),
    col("Destination Location", "destination_location", 34.0),
    col("Destination FQDN", "destination_fqdn", 44.0),
    col("Destination IP", "destination_ip", 40.0),
    col(
        "Destination Azure Resource ID",
        "destination_resource_id",
        60.0,
    ),
    col("Via App Gateway", "via_app_gateways", 32.0),
    col(
        "Via Backend Pool / Origin Group",
        "via_backend_pool_or_origin_group",
        36.0,
    ),
    col("Serves Default Path", "serves_default_path", 22.0),
    col("Backend Health", "backend_health", 30.0),
    col("Ingress Rows", "ingress_rows", 14.0),
];

/// Exposure table column holding the TLS / reachability status (colour-coded in Excel).
pub const EXPOSURE_TLS_STATUS_COL: usize = 10;
/// Exposure table column holding the signed days until leaf certificate expiry (numeric).
pub const EXPOSURE_DAYS_COL: usize = 16;
/// Exposure table column holding the certificate chain length (numeric).
pub const EXPOSURE_CHAIN_LEN_COL: usize = 17;

/// Front Door table column holding the origin DNS resolution status (colour-coded in Excel).
pub const FD_ORIGIN_STATUS_COL: usize = 18;
/// Front Door table column holding the effective `Active` / `Disabled (...)` state (colour-coded).
pub const FD_STATE_COL: usize = 20;
/// First column of the ingress-chain block (`Ingress Chain` summary + Application Gateway hop).
/// Excel gives the block's headers a distinct colour so it stands out from the Front Door columns.
pub const FD_CHAIN_FIRST_COL: usize = 21;
/// Front Door table column holding the Application Gateway chain status (colour-coded).
pub const FD_CHAIN_STATUS_COL: usize = 37;

/// A single cell value of the exposure table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cell<'a> {
    /// Text cell. An empty string means "no value".
    Text(&'a str),
    /// Numeric cell (`None` when the value is unknown, e.g. TLS probing was skipped). Excel leaves
    /// such cells absent; CSV renders them as an empty field.
    Int(Option<i64>),
}

/// Returns the cells of one exposure record in [`EXPOSURE_COLUMNS`] order.
///
/// Missing optional values become empty text. `TLS Status` falls back to `Skipped` when no probe
/// ran, and `FQDN Source` falls back to the endpoint kind label so the column is never blank.
pub fn exposure_cells(r: &ExposureRecord) -> [Cell<'_>; EXPOSURE_COLUMN_COUNT] {
    let tls = r.tls.as_ref();
    // Helper for the many optional TLS text fields (absent probe or absent field -> empty text).
    let tls_text =
        |f: fn(&TlsProbeResult) -> Option<&str>| Cell::Text(tls.and_then(f).unwrap_or(""));

    [
        Cell::Text(&r.subscription_id),
        Cell::Text(r.subscription_name.as_deref().unwrap_or("")),
        Cell::Text(&r.resource_group),
        Cell::Text(&r.resource_name),
        Cell::Text(&r.resource_kind),
        Cell::Text(r.category.label()),
        Cell::Text(r.fqdn.as_deref().unwrap_or("")),
        Cell::Text(r.public_ip.as_deref().unwrap_or("")),
        Cell::Text(r.port.as_deref().unwrap_or("")),
        Cell::Text(r.fqdn_source.as_deref().unwrap_or(r.endpoint_kind.as_str())),
        Cell::Text(tls.map(|t| t.status.as_str()).unwrap_or("Skipped")),
        tls_text(|t| t.tls_version.as_deref()),
        tls_text(|t| t.details.as_deref()),
        tls_text(|t| t.cert_subject.as_deref()),
        tls_text(|t| t.cert_issuer.as_deref()),
        tls_text(|t| t.cert_not_after.as_deref()),
        Cell::Int(tls.and_then(|t| t.cert_days_to_expiry)),
        Cell::Int(tls.and_then(|t| t.cert_chain_length).map(|n| n as i64)),
        tls_text(|t| t.cert_chain_issuers.as_deref()),
        tls_text(|t| t.cert_chain_expirations.as_deref()),
        tls_text(|t| t.cert_chain_min_not_after.as_deref()),
        Cell::Text(r.details.as_deref().unwrap_or("")),
    ]
}

/// Returns the text of every cell of one Front Door routing row in [`FD_ROUTING_COLUMNS`] order.
///
/// All Front Door columns are textual; missing optional values become empty strings. Every cell
/// borrows from the record except `Ingress Chain`, which is composed by [`ingress_chain`].
pub fn fd_route_cells(r: &FrontDoorRouteRecord) -> [Cow<'_, str>; FD_ROUTING_COLUMN_COUNT] {
    let a = &r.appgw;
    // Borrow a record field as a cell (a named fn, because a closure cannot tie the returned
    // `Cow`'s lifetime to its argument).
    fn b(s: &str) -> Cow<'_, str> {
        Cow::Borrowed(s)
    }
    [
        b(&r.subscription_id),
        b(r.subscription_name.as_deref().unwrap_or("")),
        b(&r.resource_group),
        b(&r.front_door_name),
        b(&r.sku),
        b(r.endpoint_name.as_deref().unwrap_or("")),
        b(&r.fqdn),
        b(&r.fqdn_type),
        b(&r.patterns),
        b(&r.accepted_protocols),
        b(&r.route),
        b(&r.origin_routing),
        b(r.rule_condition.as_deref().unwrap_or("")),
        b(r.origin_group.as_deref().unwrap_or("")),
        b(r.origin_path.as_deref().unwrap_or("")),
        b(r.origin_fqdn.as_deref().unwrap_or("")),
        b(r.origin_host_header.as_deref().unwrap_or("")),
        b(r.origin_ip.as_deref().unwrap_or("")),
        b(&r.origin_resolution_status),
        b(r.resolved_at_utc.as_deref().unwrap_or("")),
        b(&r.state),
        Cow::Owned(ingress_chain(r)),
        b(a.gateway_name.as_deref().unwrap_or("")),
        b(a.gateway_id.as_deref().unwrap_or("")),
        b(a.host_header_sent.as_deref().unwrap_or("")),
        b(a.listener.as_deref().unwrap_or("")),
        b(a.rule.as_deref().unwrap_or("")),
        b(a.path_match.as_deref().unwrap_or("")),
        b(a.backend_pool.as_deref().unwrap_or("")),
        b(a.backend_settings.as_deref().unwrap_or("")),
        b(a.backend_fqdn.as_deref().unwrap_or("")),
        b(a.backend_ip.as_deref().unwrap_or("")),
        b(a.backend_host_header.as_deref().unwrap_or("")),
        b(a.backend_detail.as_deref().unwrap_or("")),
        b(a.destination_location.as_deref().unwrap_or("")),
        b(a.destination_resource_id.as_deref().unwrap_or("")),
        b(a.backend_health.as_deref().unwrap_or("")),
        b(a.status.as_deref().unwrap_or("")),
    ]
}

/// Returns the cells of one `Ingress Destinations` row in [`DESTINATION_COLUMNS`] order
/// (`Ingress Rows` is numeric).
pub fn destination_cells(d: &DestinationRow) -> [Cell<'_>; DESTINATION_COLUMN_COUNT] {
    [
        Cell::Text(&d.subscription_name),
        Cell::Text(&d.front_door_name),
        Cell::Text(&d.fqdn),
        Cell::Text(&d.location),
        Cell::Text(&d.destination_fqdn),
        Cell::Text(&d.destination_ip),
        Cell::Text(&d.resource_id),
        Cell::Text(&d.via_gateways),
        Cell::Text(&d.via_pools),
        Cell::Text(&d.serves_default_path),
        Cell::Text(&d.backend_health),
        Cell::Int(Some(d.ingress_rows as i64)),
    ]
}

/// Number of addresses / paths spelled out in the one-line chain summary before `+N more`; the
/// full lists stay available in their own columns.
const CHAIN_SUMMARY_MAX_ITEMS: usize = 3;

/// Shortens a comma-separated list to its first [`CHAIN_SUMMARY_MAX_ITEMS`] items (`a, b, c +7 more`).
fn abbreviate_list(list: &str) -> String {
    let items: Vec<&str> = list
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if items.len() <= CHAIN_SUMMARY_MAX_ITEMS {
        items.join(", ")
    } else {
        format!(
            "{} +{} more",
            items[..CHAIN_SUMMARY_MAX_ITEMS].join(", "),
            items.len() - CHAIN_SUMMARY_MAX_ITEMS
        )
    }
}

/// Drops the parenthesised detail of a column value (`poste-it-AWS (PathBasedRouting, priority 100)`
/// -> `poste-it-AWS`) so the summary keeps the object names only.
fn name_only(value: &str) -> &str {
    value.split(" (").next().unwrap_or(value)
}

/// Composes the one-line, human-readable ingress path of a Front Door row, e.g.
///
/// `www.poste.it -> route wwwposteit-routing (Changed by RuleSet 'X') -> origin group AppGw-TO
/// [172.213.252.12] -> App Gateway ponewebappgwTO01azin -> listener www.poste.it -> rule
/// poste-it-AWS -> path /assets/*, /img/* -> pool poste-it-AWS -> awscms.poste.it [54.1.1.1, ...]`
///
/// It exists because the structured chain columns sit far to the right of the FQDN: once the sheet
/// is scrolled, the reader would otherwise lose the context of the row. Only names are kept
/// (settings, priorities and full lists stay in their own columns). Rows without a route
/// (`No Route`, unonboarded domains, ...) just state why nothing is reachable.
fn ingress_chain(r: &FrontDoorRouteRecord) -> String {
    let mut hops: Vec<String> = Vec::with_capacity(8);

    // Hop 1: what the client requests.
    if r.patterns.is_empty() || r.patterns == "/*" || r.patterns == "-" {
        hops.push(r.fqdn.clone());
    } else {
        hops.push(format!("{} {}", r.fqdn, r.patterns));
    }

    // Unrouted FQDNs have no further hops; the routing column explains why.
    if r.route == "-" {
        hops.push(r.origin_routing.clone());
        return hops.join(" -> ");
    }

    // Hop 2: the Front Door route, noting when a Rule Set (not the route default) picked the origin.
    let routing = r.origin_routing.split(" (rule").next().unwrap_or("");
    if routing.is_empty() || routing.starts_with("Default (") {
        hops.push(format!("route {}", r.route));
    } else {
        hops.push(format!("route {} ({routing})", r.route));
    }

    // Hop 3: the origin group and the origin it points at (hostname and/or resolved IPs).
    let target = match (r.origin_fqdn.as_deref(), r.origin_ip.as_deref()) {
        (Some(f), Some(ip)) => format!("{f} [{}]", abbreviate_list(ip)),
        (Some(f), None) => f.to_owned(),
        (None, Some(ip)) => abbreviate_list(ip),
        (None, None) => r.origin_resolution_status.clone(),
    };
    match r.origin_group.as_deref() {
        Some(group) => hops.push(format!("origin group {group} [{target}]")),
        None => hops.push(target),
    }

    // Hops 4..: the Application Gateway replay, when the origin is a gateway.
    let a = &r.appgw;
    let location = a.destination_location.as_deref();
    let Some(gateway) = a.gateway_name.as_deref() else {
        // Direct origin: the origin is the destination, so its location closes the chain.
        if let (Some(last), Some(loc)) = (hops.last_mut(), location) {
            last.push_str(&format!(" ({loc})"));
        }
        return hops.join(" -> ");
    };
    hops.push(format!("App Gateway {gateway}"));
    if let Some(l) = a.listener.as_deref() {
        hops.push(format!("listener {}", name_only(l)));
    }
    if let Some(rule) = a.rule.as_deref() {
        hops.push(format!("rule {}", name_only(rule)));
    }
    if let Some(p) = a.path_match.as_deref() {
        hops.push(format!("path {}", abbreviate_list(p)));
    }
    match (a.backend_pool.as_deref(), a.backend_settings.as_deref()) {
        (Some(pool), _) => hops.push(format!("pool {pool}")),
        // Redirect rules have no pool: the settings column carries the redirect target.
        (None, Some(settings)) => hops.push(settings.to_owned()),
        (None, None) => {}
    }
    let backend = match (a.backend_fqdn.as_deref(), a.backend_ip.as_deref()) {
        (Some(f), Some(ip)) => Some(format!("{f} [{}]", abbreviate_list(ip))),
        (Some(f), None) => Some(f.to_owned()),
        (None, Some(ip)) => Some(abbreviate_list(ip)),
        (None, None) => None,
    };
    if let Some(backend) = backend {
        // The location of the final destination closes the chain, e.g. `awscms.poste.it [...] (AWS)`.
        match location {
            Some(loc) => hops.push(format!("{backend} ({loc})")),
            None => hops.push(backend),
        }
    }
    // Anything other than a clean match (no listener, gateway unreadable, ...) must be visible.
    if let Some(status) = a.status.as_deref()
        && !status.starts_with("Matched")
        && !status.starts_with("Redirect")
    {
        hops.push(format!("[{status}]"));
    }
    hops.join(" -> ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppGwChain;

    /// Minimal routed row; tests override only the fields they care about.
    fn sample_row() -> FrontDoorRouteRecord {
        crate::model::test_support::front_door_row()
    }

    #[test]
    fn ingress_chain_for_plain_origin_names_route_group_and_origin() {
        assert_eq!(
            ingress_chain(&sample_row()),
            "www.contoso.com -> route www-route -> origin group og-web [203.0.113.10]"
        );
    }

    #[test]
    fn ingress_chain_spells_out_gateway_hop_and_abbreviates_long_lists() {
        let mut r = sample_row();
        r.origin_routing = "Changed by RuleSet 'rs1' (rule: r1)".to_owned();
        r.appgw = AppGwChain {
            gateway_name: Some("gw1".to_owned()),
            listener: Some("www.contoso.com (HTTPS:443, exact host)".to_owned()),
            rule: Some("rule1 (PathBasedRouting, priority 100)".to_owned()),
            path_match: Some("/a/*, /b/*, /c/*, /d/*, /e/*".to_owned()),
            backend_pool: Some("pool1".to_owned()),
            backend_fqdn: Some("app.contoso.net".to_owned()),
            backend_ip: Some("10.0.0.1, 10.0.0.2".to_owned()),
            status: Some("Matched".to_owned()),
            destination_location: Some("AWS".to_owned()),
            ..AppGwChain::default()
        };
        assert_eq!(
            ingress_chain(&r),
            "www.contoso.com -> route www-route (Changed by RuleSet 'rs1') -> origin group og-web \
             [203.0.113.10] -> App Gateway gw1 -> listener www.contoso.com -> rule rule1 -> path \
             /a/*, /b/*, /c/* +2 more -> pool pool1 -> app.contoso.net [10.0.0.1, 10.0.0.2] (AWS)"
        );
    }

    #[test]
    fn ingress_chain_for_direct_origin_ends_with_its_location() {
        let mut r = sample_row();
        r.appgw.destination_location = Some(crate::destination::LOC_EXTERNAL.to_owned());
        assert_eq!(
            ingress_chain(&r),
            "www.contoso.com -> route www-route -> origin group og-web [203.0.113.10] (External (non-Azure))"
        );
    }

    #[test]
    fn ingress_chain_flags_unmatched_gateway_and_unrouted_rows() {
        let mut r = sample_row();
        r.appgw = AppGwChain {
            gateway_name: Some("gw1".to_owned()),
            status: Some("No Listener Match (host 'x')".to_owned()),
            ..AppGwChain::default()
        };
        assert!(ingress_chain(&r).ends_with("App Gateway gw1 -> [No Listener Match (host 'x')]"));

        let mut unrouted = sample_row();
        unrouted.route = "-".to_owned();
        unrouted.origin_routing = "No Route".to_owned();
        assert_eq!(ingress_chain(&unrouted), "www.contoso.com -> No Route");
    }

    #[test]
    fn chain_block_starts_at_the_ingress_chain_column() {
        assert_eq!(
            FD_ROUTING_COLUMNS[FD_CHAIN_FIRST_COL].excel_header,
            "Ingress Chain"
        );
        assert_eq!(
            FD_ROUTING_COLUMNS[FD_CHAIN_FIRST_COL - 1].excel_header,
            "State"
        );
    }

    #[test]
    fn colour_coded_column_indexes_point_at_the_expected_headers() {
        assert_eq!(
            EXPOSURE_COLUMNS[EXPOSURE_TLS_STATUS_COL].excel_header,
            "TLS Status"
        );
        assert_eq!(
            EXPOSURE_COLUMNS[EXPOSURE_DAYS_COL].excel_header,
            "Days to Expiry"
        );
        assert_eq!(
            EXPOSURE_COLUMNS[EXPOSURE_CHAIN_LEN_COL].excel_header,
            "Chain Length"
        );
        assert_eq!(
            FD_ROUTING_COLUMNS[FD_ORIGIN_STATUS_COL].excel_header,
            "Origin Resolution Status"
        );
        assert_eq!(FD_ROUTING_COLUMNS[FD_STATE_COL].excel_header, "State");
        assert_eq!(
            FD_ROUTING_COLUMNS[FD_CHAIN_STATUS_COL].excel_header,
            "App Gateway Chain Status"
        );
    }
}
