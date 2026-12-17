//! Native Excel (`.xlsx`) workbook exporter with formatted Excel Tables and a Summary sheet.
//!
//! Produces a three-sheet workbook designed for both technical teams and non-technical reviewers:
//! - **Public Exposure**: Native Excel Table with AutoFilter dropdowns, frozen header row,
//!   color-coded `TLS Status` and certificate expiry cells, and readable column widths.
//! - **Front Door Routing**: Detailed FQDN → Route / Rule Set → Origin mapping across all
//!   Standard/Premium and active non-migrated Classic Front Doors, including default
//!   `*.azurefd.net` domains, unrouted/orphan FQDNs, origin DNS resolution IPs, UTC timestamps,
//!   and composite active/disabled state.
//! - **Summary**: High-level counts by endpoint kind, resource type, TLS status, and Front Door routing health.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use rust_xlsxwriter::{Color, Format, FormatAlign, Table, TableColumn, TableStyle, Workbook};

use crate::error::Result;
use crate::model::{EndpointKind, ExposureRecord, FrontDoorRouteRecord};

/// Column headers and capped widths (in characters) for the main `Public Exposure` Excel Table.
const COLUMNS: &[(&str, f64)] = &[
    ("Subscription ID", 38.0),
    ("Subscription Name", 30.0),
    ("Resource Group", 28.0),
    ("Resource Name", 30.0),
    ("Resource Kind", 40.0),
    ("Category", 27.0),
    ("FQDN", 44.0),
    ("Public IP", 16.0),
    ("Port", 18.0),
    ("FQDN Source", 24.0),
    ("TLS Status", 24.0),
    ("TLS Version", 12.0),
    ("TLS Details", 36.0),
    ("Cert Subject", 38.0),
    ("Cert Issuer", 38.0),
    ("Cert Expires (UTC)", 22.0),
    ("Days to Expiry", 15.0),
    ("Chain Length", 13.0),
    ("Cert Chain Issuers", 54.0),
    ("Cert Chain Expirations", 44.0),
    ("Chain Earliest Expiry", 22.0),
    ("Details", 42.0),
];

/// Column headers and widths (in characters) for the `Front Door Routing` Excel Table.
const FD_ROUTING_COLUMNS: &[(&str, f64)] = &[
    ("Subscription ID", 38.0),
    ("Subscription Name", 30.0),
    ("Resource Group", 28.0),
    ("Front Door Name", 30.0),
    ("SKU", 26.0),
    ("Endpoint", 28.0),
    ("FQDN", 44.0),
    ("FQDN Type", 24.0),
    ("Patterns", 40.0),
    ("Accepted Protocols", 28.0),
    ("Route", 32.0),
    ("Origin Routing", 56.0),
    ("Rule Condition", 48.0),
    ("Origin Group", 32.0),
    ("Origin Path", 26.0),
    ("Origin FQDN", 42.0),
    ("Origin Host Header", 36.0),
    ("Origin IP", 28.0),
    ("Origin Resolution Status", 34.0),
    ("Resolved At (UTC)", 22.0),
    ("State", 28.0),
];

/// Exports all discovered exposure records and Front Door route mappings to a formatted `.xlsx` workbook at `path`.
pub fn write_excel(
    records: &[ExposureRecord],
    fd_routes: &[FrontDoorRouteRecord],
    path: &Path,
) -> Result<()> {
    let mut workbook = Workbook::new();

    write_exposure_sheet(&mut workbook, records)?;
    write_front_door_routing_sheet(&mut workbook, fd_routes)?;
    write_summary_sheet(&mut workbook, records, fd_routes)?;

    workbook.save(path)?;
    Ok(())
}

fn write_exposure_sheet(workbook: &mut Workbook, records: &[ExposureRecord]) -> Result<()> {
    let sheet = workbook.add_worksheet();
    sheet.set_name("Public Exposure")?;
    sheet.set_freeze_panes(1, 0)?;

    // Status & expiry cell formats for quick visual scanning.
    let fmt_valid = Format::new()
        .set_background_color(Color::RGB(0xE2EFDA))
        .set_font_color(Color::RGB(0x1E4620))
        .set_bold();
    let fmt_danger = Format::new()
        .set_background_color(Color::RGB(0xFCE4D6))
        .set_font_color(Color::RGB(0x9C0006))
        .set_bold();
    let fmt_warn = Format::new()
        .set_background_color(Color::RGB(0xFFF2CC))
        .set_font_color(Color::RGB(0x7F6000))
        .set_bold();
    let fmt_muted = Format::new()
        .set_background_color(Color::RGB(0xEDEDED))
        .set_font_color(Color::RGB(0x595959));
    let fmt_int = Format::new().set_num_format("0");
    let fmt_int_danger = Format::new()
        .set_num_format("0")
        .set_background_color(Color::RGB(0xFCE4D6))
        .set_font_color(Color::RGB(0x9C0006))
        .set_bold();
    let fmt_int_warn = Format::new()
        .set_num_format("0")
        .set_background_color(Color::RGB(0xFFF2CC))
        .set_font_color(Color::RGB(0x7F6000))
        .set_bold();

    for (col_idx, (title, width)) in COLUMNS.iter().enumerate() {
        sheet.write_string(0, col_idx as u16, *title)?;
        sheet.set_column_width(col_idx as u16, *width)?;
    }

    for (idx, r) in records.iter().enumerate() {
        let row = (idx + 1) as u32;
        let tls = r.tls.as_ref();
        let tls_status = tls.map(|t| t.status.as_str()).unwrap_or("Skipped");

        sheet.write_string(row, 0, &r.subscription_id)?;
        sheet.write_string(row, 1, r.subscription_name.as_deref().unwrap_or(""))?;
        sheet.write_string(row, 2, &r.resource_group)?;
        sheet.write_string(row, 3, &r.resource_name)?;
        sheet.write_string(row, 4, &r.resource_kind)?;
        sheet.write_string(row, 5, r.category.label())?;
        sheet.write_string(row, 6, r.fqdn.as_deref().unwrap_or(""))?;
        sheet.write_string(row, 7, r.public_ip.as_deref().unwrap_or(""))?;
        sheet.write_string(row, 8, r.port.as_deref().unwrap_or(""))?;
        sheet.write_string(
            row,
            9,
            r.fqdn_source.as_deref().unwrap_or(r.endpoint_kind.as_str()),
        )?;

        let status_fmt = match tls_status {
            "Valid" | "TCP Reachable" => &fmt_valid,
            "Cert Expired" | "Cert Revoked" | "Cert Untrusted Issuer" | "Cert Invalid" => {
                &fmt_danger
            }
            "Cert Hostname Mismatch" | "Cert Not Yet Valid" | "TLS Handshake Failed" => &fmt_warn,
            _ => &fmt_muted,
        };
        sheet.write_string_with_format(row, 10, tls_status, status_fmt)?;

        sheet.write_string(
            row,
            11,
            tls.and_then(|t| t.tls_version.as_deref()).unwrap_or(""),
        )?;
        sheet.write_string(
            row,
            12,
            tls.and_then(|t| t.details.as_deref()).unwrap_or(""),
        )?;
        sheet.write_string(
            row,
            13,
            tls.and_then(|t| t.cert_subject.as_deref()).unwrap_or(""),
        )?;
        sheet.write_string(
            row,
            14,
            tls.and_then(|t| t.cert_issuer.as_deref()).unwrap_or(""),
        )?;
        sheet.write_string(
            row,
            15,
            tls.and_then(|t| t.cert_not_after.as_deref()).unwrap_or(""),
        )?;

        if let Some(days) = tls.and_then(|t| t.cert_days_to_expiry) {
            let days_fmt = if days <= 0 {
                &fmt_int_danger
            } else if days <= 30 {
                &fmt_int_warn
            } else {
                &fmt_int
            };
            sheet.write_number_with_format(row, 16, days as f64, days_fmt)?;
        }

        if let Some(chain_len) = tls.and_then(|t| t.cert_chain_length) {
            sheet.write_number_with_format(row, 17, chain_len as f64, &fmt_int)?;
        }

        sheet.write_string(
            row,
            18,
            tls.and_then(|t| t.cert_chain_issuers.as_deref())
                .unwrap_or(""),
        )?;
        sheet.write_string(
            row,
            19,
            tls.and_then(|t| t.cert_chain_expirations.as_deref())
                .unwrap_or(""),
        )?;
        sheet.write_string(
            row,
            20,
            tls.and_then(|t| t.cert_chain_min_not_after.as_deref())
                .unwrap_or(""),
        )?;
        sheet.write_string(row, 21, r.details.as_deref().unwrap_or(""))?;
    }

    // Add a real Excel Table (requires at least 1 data row; if empty, row 1 is a blank data row).
    let last_row = records.len().max(1) as u32;
    let last_col = (COLUMNS.len() - 1) as u16;
    let table_columns: Vec<TableColumn> = COLUMNS
        .iter()
        .map(|(header, _)| TableColumn::new().set_header(*header))
        .collect();
    let table = Table::new()
        .set_name("PublicExposureTable")
        .set_style(TableStyle::Medium9)
        .set_header_row(true)
        .set_autofilter(true)
        .set_columns(&table_columns);

    sheet.add_table(0, 0, last_row, last_col, &table)?;
    Ok(())
}

fn write_front_door_routing_sheet(
    workbook: &mut Workbook,
    fd_routes: &[FrontDoorRouteRecord],
) -> Result<()> {
    let sheet = workbook.add_worksheet();
    sheet.set_name("Front Door Routing")?;
    sheet.set_freeze_panes(1, 0)?;

    let fmt_valid = Format::new()
        .set_background_color(Color::RGB(0xE2EFDA))
        .set_font_color(Color::RGB(0x1E4620))
        .set_bold();
    let fmt_danger = Format::new()
        .set_background_color(Color::RGB(0xFCE4D6))
        .set_font_color(Color::RGB(0x9C0006))
        .set_bold();
    let fmt_warn = Format::new()
        .set_background_color(Color::RGB(0xFFF2CC))
        .set_font_color(Color::RGB(0x7F6000))
        .set_bold();
    let fmt_muted = Format::new()
        .set_background_color(Color::RGB(0xEDEDED))
        .set_font_color(Color::RGB(0x595959));

    for (col_idx, (title, width)) in FD_ROUTING_COLUMNS.iter().enumerate() {
        sheet.write_string(0, col_idx as u16, *title)?;
        sheet.set_column_width(col_idx as u16, *width)?;
    }

    for (idx, r) in fd_routes.iter().enumerate() {
        let row = (idx + 1) as u32;

        sheet.write_string(row, 0, &r.subscription_id)?;
        sheet.write_string(row, 1, r.subscription_name.as_deref().unwrap_or(""))?;
        sheet.write_string(row, 2, &r.resource_group)?;
        sheet.write_string(row, 3, &r.front_door_name)?;
        sheet.write_string(row, 4, &r.sku)?;
        sheet.write_string(row, 5, r.endpoint_name.as_deref().unwrap_or(""))?;
        sheet.write_string(row, 6, &r.fqdn)?;
        sheet.write_string(row, 7, &r.fqdn_type)?;
        sheet.write_string(row, 8, &r.patterns)?;
        sheet.write_string(row, 9, &r.accepted_protocols)?;
        sheet.write_string(row, 10, &r.route)?;
        sheet.write_string(row, 11, &r.origin_routing)?;
        sheet.write_string(row, 12, r.rule_condition.as_deref().unwrap_or(""))?;
        sheet.write_string(row, 13, r.origin_group.as_deref().unwrap_or(""))?;
        sheet.write_string(row, 14, r.origin_path.as_deref().unwrap_or(""))?;
        sheet.write_string(row, 15, r.origin_fqdn.as_deref().unwrap_or(""))?;
        sheet.write_string(row, 16, r.origin_host_header.as_deref().unwrap_or(""))?;
        sheet.write_string(row, 17, r.origin_ip.as_deref().unwrap_or(""))?;

        let res_fmt = if r.origin_resolution_status.starts_with("Resolved")
            || r.origin_resolution_status.starts_with("Direct IP")
        {
            &fmt_valid
        } else if r.origin_resolution_status.starts_with("Unresolved") {
            &fmt_danger
        } else if r.origin_resolution_status.starts_with("No Origin") {
            &fmt_warn
        } else {
            &fmt_muted
        };
        sheet.write_string_with_format(row, 18, &r.origin_resolution_status, res_fmt)?;

        sheet.write_string(row, 19, r.resolved_at_utc.as_deref().unwrap_or(""))?;

        let state_fmt = if r.state == "Active" {
            &fmt_valid
        } else {
            &fmt_muted
        };
        sheet.write_string_with_format(row, 20, &r.state, state_fmt)?;
    }

    let last_row = fd_routes.len().max(1) as u32;
    let last_col = (FD_ROUTING_COLUMNS.len() - 1) as u16;
    let table_columns: Vec<TableColumn> = FD_ROUTING_COLUMNS
        .iter()
        .map(|(header, _)| TableColumn::new().set_header(*header))
        .collect();
    let table = Table::new()
        .set_name("FrontDoorRoutingTable")
        .set_style(TableStyle::Medium9)
        .set_header_row(true)
        .set_autofilter(true)
        .set_columns(&table_columns);

    sheet.add_table(0, 0, last_row, last_col, &table)?;
    Ok(())
}

fn write_summary_sheet(
    workbook: &mut Workbook,
    records: &[ExposureRecord],
    fd_routes: &[FrontDoorRouteRecord],
) -> Result<()> {
    let sheet = workbook.add_worksheet();
    sheet.set_name("Summary")?;

    let fmt_title = Format::new().set_bold().set_font_size(14);
    let fmt_section = Format::new().set_bold().set_font_size(11);
    let fmt_count = Format::new()
        .set_num_format("#,##0")
        .set_align(FormatAlign::Right);

    sheet.set_column_width(0, 48.0)?;
    sheet.set_column_width(1, 16.0)?;
    sheet.set_column_width(2, 14.0)?;
    sheet.set_column_width(3, 16.0)?;

    sheet.write_string_with_format(0, 0, "Azure Public Exposure Inventory — Summary", &fmt_title)?;

    // Section 1: Overview
    let fqdn_count = records
        .iter()
        .filter(|r| r.endpoint_kind == EndpointKind::Fqdn)
        .count();
    let ip_fallback_count = records
        .iter()
        .filter(|r| r.endpoint_kind == EndpointKind::PublicIpFallback)
        .count();

    sheet.write_string_with_format(2, 0, "Overview", &fmt_section)?;
    let overview_rows = [
        ("Total Internet-Exposed Records", records.len()),
        ("Resolved to FQDN", fqdn_count),
        ("Public IP Fallback (No FQDN Found)", ip_fallback_count),
    ];
    write_kv_table(
        sheet,
        3,
        "OverviewTable",
        "Metric",
        "Count",
        &overview_rows,
        &fmt_count,
    )?;

    // Section 2: By Resource Type (sorted descending by FQDNs owned, then total records)
    let rtype_start = 3 + overview_rows.len() as u32 + 3;
    sheet.write_string_with_format(rtype_start - 1, 0, "By Resource Type", &fmt_section)?;
    let mut by_rtype: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for r in records {
        let entry = by_rtype
            .entry(r.resource_type.to_ascii_lowercase())
            .or_default();
        match r.endpoint_kind {
            EndpointKind::Fqdn => entry.0 += 1,
            EndpointKind::PublicIpFallback => entry.1 += 1,
        }
    }
    let mut rtype_rows: Vec<(String, usize, usize, usize)> = by_rtype
        .into_iter()
        .map(|(rtype, (fqdns, ips))| (rtype, fqdns, ips, fqdns + ips))
        .collect();
    rtype_rows.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.0.cmp(&b.0))
    });
    write_resource_type_table(sheet, rtype_start, &rtype_rows, &fmt_count)?;

    // Section 3: By TLS / Reachability Status
    let tls_start = rtype_start + rtype_rows.len().max(1) as u32 + 3;
    sheet.write_string_with_format(tls_start - 1, 0, "By TLS / Reachability Status", &fmt_section)?;
    let mut by_tls: BTreeMap<&str, usize> = BTreeMap::new();
    for r in records {
        let status = r.tls.as_ref().map(|t| t.status.as_str()).unwrap_or("Skipped");
        *by_tls.entry(status).or_default() += 1;
    }
    let mut tls_rows: Vec<(&str, usize)> = by_tls.into_iter().collect();
    tls_rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    write_kv_table(
        sheet,
        tls_start,
        "TlsSummaryTable",
        "TLS Status",
        "Records",
        &tls_rows,
        &fmt_count,
    )?;

    // Section 4: Front Door Routing Summary
    let fd_start = tls_start + tls_rows.len().max(1) as u32 + 3;
    sheet.write_string_with_format(fd_start - 1, 0, "Front Door Routing Summary", &fmt_section)?;

    let distinct_fd_fqdns: HashSet<String> = fd_routes
        .iter()
        .map(|r| r.fqdn.to_ascii_lowercase())
        .collect();
    let default_fd_fqdns: HashSet<String> = fd_routes
        .iter()
        .filter(|r| r.fqdn_type == "Default (*.azurefd.net)")
        .map(|r| r.fqdn.to_ascii_lowercase())
        .collect();
    let active_mappings = fd_routes.iter().filter(|r| r.state == "Active").count();
    let disabled_mappings = fd_routes
        .iter()
        .filter(|r| r.state.starts_with("Disabled"))
        .count();
    let ruleset_mappings = fd_routes
        .iter()
        .filter(|r| r.origin_routing.starts_with("Changed by RuleSet"))
        .count();
    let no_origin_rows = fd_routes
        .iter()
        .filter(|r| r.origin_resolution_status.starts_with("No Origin"))
        .count();
    let unresolved_origins: HashSet<String> = fd_routes
        .iter()
        .filter(|r| r.origin_resolution_status.starts_with("Unresolved"))
        .filter_map(|r| r.origin_fqdn.as_ref().map(|h| h.to_ascii_lowercase()))
        .collect();

    let fd_summary_rows = [
        ("Total Front Door Route / FQDN Rows", fd_routes.len()),
        ("Distinct Front Door FQDNs", distinct_fd_fqdns.len()),
        ("Default (*.azurefd.net) FQDNs", default_fd_fqdns.len()),
        ("Active Route / Origin Mappings", active_mappings),
        ("Disabled Route / Origin Mappings", disabled_mappings),
        ("Origins Reached via Rule Set", ruleset_mappings),
        ("FQDNs / Routes Without Origin", no_origin_rows),
        ("Unresolved Origin Hostnames", unresolved_origins.len()),
    ];
    write_kv_table(
        sheet,
        fd_start,
        "FrontDoorSummaryTable",
        "Front Door Metric",
        "Count",
        &fd_summary_rows,
        &fmt_count,
    )?;

    Ok(())
}

fn write_resource_type_table(
    sheet: &mut rust_xlsxwriter::Worksheet,
    header_row: u32,
    rows: &[(String, usize, usize, usize)],
    fmt_count: &Format,
) -> Result<()> {
    let headers = ["Resource Type", "FQDNs", "IP Only", "Total Records"];
    for (col, h) in headers.iter().enumerate() {
        sheet.write_string(header_row, col as u16, *h)?;
    }

    for (i, (rtype, fqdns, ips, total)) in rows.iter().enumerate() {
        let r = header_row + 1 + i as u32;
        sheet.write_string(r, 0, rtype)?;
        sheet.write_number_with_format(r, 1, *fqdns as f64, fmt_count)?;
        sheet.write_number_with_format(r, 2, *ips as f64, fmt_count)?;
        sheet.write_number_with_format(r, 3, *total as f64, fmt_count)?;
    }

    let last_row = header_row + rows.len().max(1) as u32;
    let table_cols: Vec<TableColumn> = headers
        .iter()
        .map(|h| TableColumn::new().set_header(*h))
        .collect();
    let table = Table::new()
        .set_name("ResourceTypeSummaryTable")
        .set_style(TableStyle::Medium2)
        .set_header_row(true)
        .set_autofilter(true)
        .set_columns(&table_cols);
    sheet.add_table(header_row, 0, last_row, 3, &table)?;
    Ok(())
}

fn write_kv_table(
    sheet: &mut rust_xlsxwriter::Worksheet,
    header_row: u32,
    table_name: &str,
    col0: &str,
    col1: &str,
    rows: &[(&str, usize)],
    fmt_count: &Format,
) -> Result<()> {
    sheet.write_string(header_row, 0, col0)?;
    sheet.write_string(header_row, 1, col1)?;

    for (i, (label, count)) in rows.iter().enumerate() {
        let r = header_row + 1 + i as u32;
        sheet.write_string(r, 0, *label)?;
        sheet.write_number_with_format(r, 1, *count as f64, fmt_count)?;
    }

    let last_row = header_row + rows.len().max(1) as u32;
    let table = Table::new()
        .set_name(table_name)
        .set_style(TableStyle::Medium2)
        .set_columns(&[
            TableColumn::new().set_header(col0),
            TableColumn::new().set_header(col1),
        ]);
    sheet.add_table(header_row, 0, last_row, 1, &table)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ExposureCategory, TlsProbeResult};

    #[test]
    fn writes_valid_excel_workbook_with_tables() {
        let tmp = std::env::temp_dir().join("rust-public-fqdn-inventory-test.xlsx");
        let rec = ExposureRecord {
            endpoint: "app.contoso.com".to_owned(),
            endpoint_kind: EndpointKind::Fqdn,
            fqdn: Some("app.contoso.com".to_owned()),
            fqdn_source: Some("front_door_custom_domain".to_owned()),
            public_ip: None,
            port: Some("443".to_owned()),
            category: ExposureCategory::FrontDoor,
            tenant_id: None,
            subscription_id: "00000000-0000-0000-0000-000000000001".to_owned(),
            subscription_name: Some("Prod Sub".to_owned()),
            resource_group: "rg-prod".to_owned(),
            resource_type: "Microsoft.Cdn/profiles".to_owned(),
            resource_kind: "Microsoft.Cdn/profiles (Premium_AzureFrontDoor)".to_owned(),
            resource_name: "afd-prod".to_owned(),
            resource_id: "/subscriptions/1/resourceGroups/rg-prod/providers/Microsoft.Cdn/profiles/afd-prod".to_owned(),
            location: Some("global".to_owned()),
            details: None,
            backed_by_nva_firewall: false,
            tls: Some(TlsProbeResult {
                status: "Valid".to_owned(),
                tls_version: Some("TLS 1.3".to_owned()),
                details: None,
                cert_subject: Some("CN=app.contoso.com".to_owned()),
                cert_issuer: Some("CN=DigiCert, O=DigiCert Inc".to_owned()),
                cert_not_after: Some("2027-06-01T00:00:00Z".to_owned()),
                cert_days_to_expiry: Some(165),
                cert_chain_length: Some(3),
                cert_chain_issuers: Some("CN=DigiCert | CN=Root".to_owned()),
                cert_chain_expirations: Some("2027-06-01T00:00:00Z | 2038-01-15T12:00:00Z".to_owned()),
                cert_chain_min_not_after: Some("2027-06-01T00:00:00Z".to_owned()),
                resolved_ips: Vec::new(),
                cert_dns_names: Vec::new(),
            }),
        };

        let fd_rows = vec![
            FrontDoorRouteRecord {
                subscription_id: "00000000-0000-0000-0000-000000000001".to_owned(),
                subscription_name: Some("Prod Sub".to_owned()),
                resource_group: "rg-prod".to_owned(),
                front_door_name: "afd-prod".to_owned(),
                sku: "Premium_AzureFrontDoor".to_owned(),
                endpoint_name: Some("ep-prod".to_owned()),
                fqdn: "app.contoso.com".to_owned(),
                fqdn_type: "Custom Domain".to_owned(),
                patterns: "/*".to_owned(),
                accepted_protocols: "HTTPS".to_owned(),
                route: "default".to_owned(),
                origin_routing: "Changed by RuleSet 'rsApi' (rule: toBackend)".to_owned(),
                rule_condition: Some("UrlPath BeginsWith '/api'".to_owned()),
                origin_group: Some("og-api".to_owned()),
                origin_path: Some("/v1".to_owned()),
                origin_fqdn: Some("api.contoso.internal".to_owned()),
                origin_host_header: Some("api.contoso.com".to_owned()),
                origin_ip: None,
                origin_resolution_status: "Unresolved (NXDOMAIN) [Private Link (Approved, westeurope)]".to_owned(),
                resolved_at_utc: Some("2026-12-17T14:00:00Z".to_owned()),
                state: "Active".to_owned(),
                raw_origin_target: None,
                private_link_note: None,
            },
            FrontDoorRouteRecord {
                subscription_id: "00000000-0000-0000-0000-000000000001".to_owned(),
                subscription_name: Some("Prod Sub".to_owned()),
                resource_group: "rg-prod".to_owned(),
                front_door_name: "afd-prod".to_owned(),
                sku: "Premium_AzureFrontDoor".to_owned(),
                endpoint_name: Some("ep-prod".to_owned()),
                fqdn: "ep-prod-xyz.z01.azurefd.net".to_owned(),
                fqdn_type: "Default (*.azurefd.net)".to_owned(),
                patterns: "-".to_owned(),
                accepted_protocols: "-".to_owned(),
                route: "-".to_owned(),
                origin_routing: "Default Domain Unlinked".to_owned(),
                rule_condition: None,
                origin_group: None,
                origin_path: None,
                origin_fqdn: None,
                origin_host_header: None,
                origin_ip: None,
                origin_resolution_status: "No Origin (linkToDefaultDomain=Disabled)".to_owned(),
                resolved_at_utc: None,
                state: "Disabled (No Route)".to_owned(),
                raw_origin_target: None,
                private_link_note: None,
            },
        ];

        write_excel(&[rec], &fd_rows, &tmp).unwrap();
        let meta = std::fs::metadata(&tmp).unwrap();
        assert!(meta.len() > 2_000);
        let _ = std::fs::remove_file(&tmp);
    }
}
