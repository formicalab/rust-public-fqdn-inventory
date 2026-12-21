//! Native Excel (`.xlsx`) workbook exporter with formatted Excel Tables and a Summary sheet.
//!
//! Produces a three-sheet workbook designed for both technical teams and non-technical reviewers:
//! - **Public Exposure**: Native Excel Table with AutoFilter dropdowns, frozen header row,
//!   color-coded `TLS Status` and certificate expiry cells, and readable column widths.
//! - **Front Door Routing**: Detailed FQDN → Route / Rule Set → Origin mapping across all
//!   Standard/Premium and active non-migrated Classic Front Doors, including default
//!   `*.azurefd.net` domains, unrouted/orphan FQDNs, origin DNS resolution IPs, UTC timestamps,
//!   composite active/disabled state and, for origins that are Application Gateways, the gateway
//!   hop (listener, rule, backend pool, final backends).
//! - **Summary**: High-level counts by endpoint kind, resource type, TLS status, and Front Door routing health.
//!
//! # Design notes
//!
//! - Column order, headers and widths come from [`crate::columns`], shared with the CSV writer, so
//!   the two formats cannot drift apart.
//! - All cell [`Format`]s are created once per sheet and passed by reference; creating a `Format`
//!   per cell would be needlessly expensive for ~100k rows x 22 columns.
//! - Column widths are fixed (not auto-fitted): auto-fit measures every cell, and the widths are
//!   part of the intended layout.
//! - The workbook is built in memory (the default `rust_xlsxwriter` mode). The library's
//!   constant-memory mode is not used: it needs an extra cargo feature and stores strings inline
//!   instead of in the shared string table, which would change the produced file.
//! - Statistics for the Summary sheet are gathered in one pass over each record slice
//!   ([`ExposureSummary`], [`FrontDoorSummary`]) instead of one pass per metric.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use rust_xlsxwriter::{
    Color, Format, FormatAlign, Table, TableColumn, TableStyle, Workbook, Worksheet,
};

use crate::columns::{
    Cell, Column, DESTINATION_COLUMNS, EXPOSURE_CHAIN_LEN_COL, EXPOSURE_COLUMNS, EXPOSURE_DAYS_COL,
    EXPOSURE_TLS_STATUS_COL, FD_CHAIN_FIRST_COL, FD_CHAIN_STATUS_COL, FD_ORIGIN_STATUS_COL,
    FD_ROUTING_COLUMNS, FD_STATE_COL, destination_cells, exposure_cells, fd_route_cells,
};
use crate::destination::summarize_destinations;
use crate::error::Result;
use crate::model::{EndpointKind, ExposureRecord, FrontDoorRouteRecord};

/// Maximum number of UTF-16 code units Excel accepts in one cell; `rust_xlsxwriter` fails the whole
/// export with `MaxStringLengthExceeded` for longer strings.
const MAX_CELL_UTF16_UNITS: usize = 32_767;

/// Marker appended to cells that had to be shortened to fit [`MAX_CELL_UTF16_UNITS`].
const TRUNCATION_MARKER: &str = " ...[truncated]";

/// The four status colours shared by the conditional cell formats of the data sheets.
struct StatusFormats {
    /// Green, bold: healthy (`Valid`, `Resolved`, `Active`, `Matched`).
    valid: Format,
    /// Red, bold: needs attention (expired / untrusted certificates, unresolved origins).
    danger: Format,
    /// Amber, bold: suspicious but not necessarily broken.
    warn: Format,
    /// Grey: informational / neutral / not applicable.
    muted: Format,
}

impl StatusFormats {
    /// Builds the four formats once per sheet.
    fn new() -> Self {
        Self {
            valid: Format::new()
                .set_background_color(Color::RGB(0xE2EFDA))
                .set_font_color(Color::RGB(0x1E4620))
                .set_bold(),
            danger: Format::new()
                .set_background_color(Color::RGB(0xFCE4D6))
                .set_font_color(Color::RGB(0x9C0006))
                .set_bold(),
            warn: Format::new()
                .set_background_color(Color::RGB(0xFFF2CC))
                .set_font_color(Color::RGB(0x7F6000))
                .set_bold(),
            muted: Format::new()
                .set_background_color(Color::RGB(0xEDEDED))
                .set_font_color(Color::RGB(0x595959)),
        }
    }
}

/// Exports all discovered exposure records and Front Door route mappings to a formatted `.xlsx` workbook at `path`.
///
/// Sheet order is `Public Exposure`, `Front Door Routing`, `Ingress Destinations`, `Summary`. The
/// data sheets are always created, even when empty (an empty table then consists of the header and
/// one blank data row, which is the minimum Excel accepts).
pub fn write_excel(
    records: &[ExposureRecord],
    fd_routes: &[FrontDoorRouteRecord],
    path: &Path,
) -> Result<()> {
    let mut workbook = Workbook::new();

    write_exposure_sheet(&mut workbook, records)?;
    write_front_door_routing_sheet(&mut workbook, fd_routes)?;
    write_destinations_sheet(&mut workbook, fd_routes)?;
    write_summary_sheet(&mut workbook, records, fd_routes)?;

    workbook.save(path)?;
    Ok(())
}

/// Writes the `Ingress Destinations` sheet: one row per distinct final destination of each Front
/// Door FQDN (see [`summarize_destinations`]), so the answer to "where does this FQDN finally
/// go?" fits on a few rows instead of hundreds of path/pool combinations.
fn write_destinations_sheet(
    workbook: &mut Workbook,
    fd_routes: &[FrontDoorRouteRecord],
) -> Result<()> {
    let destinations = summarize_destinations(fd_routes);
    let sheet = workbook.add_worksheet();
    sheet.set_name("Ingress Destinations")?;
    sheet.set_freeze_panes(1, 0)?;

    write_header_row(sheet, &DESTINATION_COLUMNS)?;
    let integer = Format::new().set_num_format("0");
    for (idx, d) in destinations.iter().enumerate() {
        // Row 0 is the header.
        let row = (idx + 1) as u32;
        for (col, cell) in destination_cells(d).into_iter().enumerate() {
            match cell {
                Cell::Text(text) => write_text(sheet, row, col as u16, text)?,
                Cell::Int(Some(n)) => {
                    sheet.write_number_with_format(row, col as u16, n as f64, &integer)?;
                }
                Cell::Int(None) => {}
            }
        }
    }
    add_data_table(
        sheet,
        "IngressDestinationsTable",
        &DESTINATION_COLUMNS,
        destinations.len(),
        None,
    )
}

/// Shortens `text` so it fits into one Excel cell.
///
/// Excel cells hold at most [`MAX_CELL_UTF16_UNITS`] UTF-16 code units and the writer rejects
/// longer strings, which would abort the entire export because of one oversized value (for example
/// a huge origin-routing description). Overlong values are cut on a character boundary and
/// suffixed with [`TRUNCATION_MARKER`]; everything else is borrowed unchanged.
fn clip_cell(text: &str) -> Cow<'_, str> {
    // A string never has more UTF-16 units than UTF-8 bytes, so short strings need no scan.
    if text.len() <= MAX_CELL_UTF16_UNITS
        || text.chars().map(char::len_utf16).sum::<usize>() <= MAX_CELL_UTF16_UNITS
    {
        return Cow::Borrowed(text);
    }
    // Keep room for the marker, then cut at the last character boundary that still fits.
    let budget = MAX_CELL_UTF16_UNITS - TRUNCATION_MARKER.len();
    let mut units = 0;
    let mut cut = text.len();
    for (idx, ch) in text.char_indices() {
        units += ch.len_utf16();
        if units > budget {
            cut = idx;
            break;
        }
    }
    Cow::Owned(format!("{}{TRUNCATION_MARKER}", &text[..cut]))
}

/// Writes a plain (unformatted) text cell, skipping empty values.
///
/// `rust_xlsxwriter` ignores empty unformatted strings anyway; skipping them here just avoids the
/// per-cell `String` allocation for the many empty optional columns.
fn write_text(sheet: &mut Worksheet, row: u32, col: u16, text: &str) -> Result<()> {
    if !text.is_empty() {
        sheet.write_string(row, col, clip_cell(text))?;
    }
    Ok(())
}

/// Writes the header row and column widths of a data sheet from the shared column definitions.
fn write_header_row(sheet: &mut Worksheet, columns: &[Column]) -> Result<()> {
    for (col, column) in columns.iter().enumerate() {
        sheet.write_string(0, col as u16, column.excel_header)?;
        sheet.set_column_width(col as u16, column.width)?;
    }
    Ok(())
}

/// Turns the written cell range of a data sheet into a native Excel Table (banded rows, filter
/// dropdowns on the header).
///
/// The table spans the header row plus `data_rows` rows; an empty sheet still gets one blank data
/// row because Excel requires a table to contain at least one. When `accent_from` is set, the
/// headers of that column and every column after it get a distinct (teal) fill so the reader can
/// see where a block of related columns starts (used for the ingress-chain columns).
fn add_data_table(
    sheet: &mut Worksheet,
    name: &str,
    columns: &[Column],
    data_rows: usize,
    accent_from: Option<usize>,
) -> Result<()> {
    let last_row = data_rows.max(1) as u32;
    let last_col = (columns.len() - 1) as u16;
    let accent = Format::new()
        .set_bold()
        .set_font_color(Color::White)
        .set_background_color(Color::RGB(0x1F6F6B));
    let table_columns: Vec<TableColumn> = columns
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let column = TableColumn::new().set_header(c.excel_header);
            match accent_from {
                Some(first) if i >= first => column.set_header_format(&accent),
                _ => column,
            }
        })
        .collect();
    let table = Table::new()
        .set_name(name)
        .set_style(TableStyle::Medium9)
        .set_header_row(true)
        .set_autofilter(true)
        .set_columns(&table_columns);

    sheet.add_table(0, 0, last_row, last_col, &table)?;
    Ok(())
}

/// Writes the `Public Exposure` sheet: one row per [`ExposureRecord`] as an Excel Table.
///
/// Conditional formatting is applied by writing selected cells with a pre-built [`Format`]:
/// - `TLS Status`: green for healthy (`Valid`, `TCP Reachable`), red for certificate failures,
///   amber for hostname mismatch / not-yet-valid / handshake failure, grey for everything else
///   (timeouts, DNS failures, `Skipped`, ...);
/// - `Days to Expiry`: red when already expired (<= 0), amber within 30 days, otherwise plain.
fn write_exposure_sheet(workbook: &mut Workbook, records: &[ExposureRecord]) -> Result<()> {
    let sheet = workbook.add_worksheet();
    sheet.set_name("Public Exposure")?;
    sheet.set_freeze_panes(1, 0)?;

    // Status & expiry cell formats for quick visual scanning (built once, reused for every row).
    let status = StatusFormats::new();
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

    write_header_row(sheet, &EXPOSURE_COLUMNS)?;

    for (idx, r) in records.iter().enumerate() {
        // Row 0 is the header.
        let row = (idx + 1) as u32;

        for (col, cell) in exposure_cells(r).into_iter().enumerate() {
            let col_idx = col as u16;
            match cell {
                Cell::Text(text) if col == EXPOSURE_TLS_STATUS_COL => {
                    let fmt = match text {
                        "Valid" | "TCP Reachable" => &status.valid,
                        "Cert Expired"
                        | "Cert Revoked"
                        | "Cert Untrusted Issuer"
                        | "Cert Invalid" => &status.danger,
                        "Cert Hostname Mismatch"
                        | "Cert Not Yet Valid"
                        | "TLS Handshake Failed" => &status.warn,
                        _ => &status.muted,
                    };
                    sheet.write_string_with_format(row, col_idx, clip_cell(text), fmt)?;
                }
                Cell::Text(text) => write_text(sheet, row, col_idx, text)?,
                // Numeric cells are only written when known; unknown values leave the cell absent.
                Cell::Int(Some(value)) => {
                    let fmt = if col == EXPOSURE_DAYS_COL {
                        if value <= 0 {
                            &fmt_int_danger
                        } else if value <= 30 {
                            &fmt_int_warn
                        } else {
                            &fmt_int
                        }
                    } else {
                        debug_assert_eq!(col, EXPOSURE_CHAIN_LEN_COL);
                        &fmt_int
                    };
                    sheet.write_number_with_format(row, col_idx, value as f64, fmt)?;
                }
                Cell::Int(None) => {}
            }
        }
    }

    add_data_table(
        sheet,
        "PublicExposureTable",
        &EXPOSURE_COLUMNS,
        records.len(),
        None,
    )
}

/// Writes the `Front Door Routing` sheet: one row per [`FrontDoorRouteRecord`] as an Excel Table.
///
/// Three columns are colour-coded:
/// - `Origin Resolution Status`: green for `Resolved*` / `Direct IP*`, red for `Unresolved*`,
///   amber for `No Origin*`, grey otherwise (e.g. `Skipped`);
/// - `State`: green when `Active`, grey for any `Disabled (...)` state;
/// - `App Gateway Chain Status`: green for `Matched*`, grey for `Redirect*` or empty (origin is not
///   an Application Gateway), amber for every other outcome (`No Listener Match`,
///   `Gateway Not Readable`, ...).
fn write_front_door_routing_sheet(
    workbook: &mut Workbook,
    fd_routes: &[FrontDoorRouteRecord],
) -> Result<()> {
    let sheet = workbook.add_worksheet();
    sheet.set_name("Front Door Routing")?;
    sheet.set_freeze_panes(1, 0)?;

    let status = StatusFormats::new();

    write_header_row(sheet, &FD_ROUTING_COLUMNS)?;

    for (idx, r) in fd_routes.iter().enumerate() {
        // Row 0 is the header.
        let row = (idx + 1) as u32;

        for (col, text) in fd_route_cells(r).iter().enumerate() {
            let col_idx = col as u16;
            let text: &str = text;
            let fmt = match col {
                FD_ORIGIN_STATUS_COL => Some(
                    if text.starts_with("Resolved") || text.starts_with("Direct IP") {
                        &status.valid
                    } else if text.starts_with("Unresolved") {
                        &status.danger
                    } else if text.starts_with("No Origin") {
                        &status.warn
                    } else {
                        &status.muted
                    },
                ),
                FD_STATE_COL => Some(if text == "Active" {
                    &status.valid
                } else {
                    &status.muted
                }),
                FD_CHAIN_STATUS_COL => Some(if text.starts_with("Matched") {
                    &status.valid
                } else if text.starts_with("Redirect") || text.is_empty() {
                    &status.muted
                } else {
                    &status.warn
                }),
                _ => None,
            };
            match fmt {
                // Formatted cells are always written: an empty string with a format becomes a
                // blank, coloured cell.
                Some(fmt) => {
                    sheet.write_string_with_format(row, col_idx, clip_cell(text), fmt)?;
                }
                None => write_text(sheet, row, col_idx, text)?,
            }
        }
    }

    add_data_table(
        sheet,
        "FrontDoorRoutingTable",
        &FD_ROUTING_COLUMNS,
        fd_routes.len(),
        Some(FD_CHAIN_FIRST_COL),
    )
}

/// Statistics over the exposure records, computed in a single pass.
#[derive(Debug, Default, PartialEq, Eq)]
struct ExposureSummary<'a> {
    /// Records whose endpoint is a real FQDN.
    fqdn_count: usize,
    /// Records that only have a Public IP (no FQDN could be determined).
    ip_fallback_count: usize,
    /// Per ARM resource type (lower-cased so `Microsoft.Network/publicIPAddresses` and
    /// `microsoft.network/publicipaddresses` merge): `(records with FQDN, IP-only records)`.
    by_resource_type: BTreeMap<String, (usize, usize)>,
    /// Records per TLS / reachability status; records that were never probed count as `Skipped`.
    by_tls_status: BTreeMap<&'a str, usize>,
}

impl<'a> ExposureSummary<'a> {
    /// Computes every exposure metric of the Summary sheet in one traversal of `records`.
    fn from_records(records: &'a [ExposureRecord]) -> Self {
        let mut summary = Self::default();
        // Reused scratch buffer: the lower-cased resource type is only turned into an owned map key
        // when the type has not been seen yet, so the (few) distinct types allocate, not every record.
        let mut key = String::new();

        for r in records {
            let is_fqdn = r.endpoint_kind == EndpointKind::Fqdn;
            match r.endpoint_kind {
                EndpointKind::Fqdn => summary.fqdn_count += 1,
                EndpointKind::PublicIpFallback => summary.ip_fallback_count += 1,
            }

            key.clear();
            key.push_str(&r.resource_type);
            key.make_ascii_lowercase();
            if !summary.by_resource_type.contains_key(key.as_str()) {
                summary.by_resource_type.insert(key.clone(), (0, 0));
            }
            let counts = summary
                .by_resource_type
                .get_mut(key.as_str())
                .expect("key inserted above");
            if is_fqdn {
                counts.0 += 1;
            } else {
                counts.1 += 1;
            }

            let status = r
                .tls
                .as_ref()
                .map(|t| t.status.as_str())
                .unwrap_or("Skipped");
            *summary.by_tls_status.entry(status).or_default() += 1;
        }
        summary
    }
}

/// Statistics over the Front Door routing rows, computed in a single pass.
#[derive(Debug, Default, PartialEq, Eq)]
struct FrontDoorSummary {
    /// Distinct frontend FQDNs (case-insensitive).
    distinct_fqdns: usize,
    /// Distinct default `*.azurefd.net` frontend FQDNs (case-insensitive).
    default_fqdns: usize,
    /// Rows whose effective state is exactly `Active`.
    active_mappings: usize,
    /// Rows whose effective state starts with `Disabled`.
    disabled_mappings: usize,
    /// Rows whose origin was selected by a Rule Set override (`Changed by RuleSet ...`).
    ruleset_mappings: usize,
    /// Rows without any origin (`No Origin ...`), e.g. unrouted FQDNs.
    no_origin_rows: usize,
    /// Distinct origin hostnames (case-insensitive) that failed DNS resolution.
    unresolved_origins: usize,
    /// Distinct Application Gateways (by resource ID, case-insensitive) used as origins.
    appgw_gateways: usize,
    /// Rows extended with an Application Gateway backend pool.
    appgw_chain_rows: usize,
}

impl FrontDoorSummary {
    /// Computes every Front Door metric of the Summary sheet in one traversal of `routes`.
    fn from_routes(routes: &[FrontDoorRouteRecord]) -> Self {
        let mut summary = Self::default();
        let mut distinct_fqdns = HashSet::new();
        let mut default_fqdns = HashSet::new();
        let mut unresolved_origins = HashSet::new();
        let mut appgw_gateways = HashSet::new();
        // Scratch buffer shared by all case-insensitive set insertions (see `insert_lowercase`).
        let mut key = String::new();

        for r in routes {
            insert_lowercase(&mut distinct_fqdns, &mut key, &r.fqdn);
            if r.fqdn_type == "Default (*.azurefd.net)" {
                insert_lowercase(&mut default_fqdns, &mut key, &r.fqdn);
            }
            if r.state == "Active" {
                summary.active_mappings += 1;
            }
            if r.state.starts_with("Disabled") {
                summary.disabled_mappings += 1;
            }
            if r.origin_routing.starts_with("Changed by RuleSet") {
                summary.ruleset_mappings += 1;
            }
            if r.origin_resolution_status.starts_with("No Origin") {
                summary.no_origin_rows += 1;
            }
            if r.origin_resolution_status.starts_with("Unresolved")
                && let Some(origin) = &r.origin_fqdn
            {
                insert_lowercase(&mut unresolved_origins, &mut key, origin);
            }
            if let Some(id) = &r.appgw.gateway_id {
                insert_lowercase(&mut appgw_gateways, &mut key, id);
            }
            if r.appgw.backend_pool.is_some() {
                summary.appgw_chain_rows += 1;
            }
        }

        summary.distinct_fqdns = distinct_fqdns.len();
        summary.default_fqdns = default_fqdns.len();
        summary.unresolved_origins = unresolved_origins.len();
        summary.appgw_gateways = appgw_gateways.len();
        summary
    }
}

/// Inserts the ASCII-lower-cased `value` into `set`, using `scratch` as a reusable buffer so that
/// values already present (the common case for repeated FQDNs) cause no allocation.
fn insert_lowercase(set: &mut HashSet<String>, scratch: &mut String, value: &str) {
    scratch.clear();
    scratch.push_str(value);
    scratch.make_ascii_lowercase();
    if !set.contains(scratch.as_str()) {
        set.insert(scratch.clone());
    }
}

/// Writes the `Summary` sheet: an overview, counts by resource type and by TLS status, and Front
/// Door routing health metrics, each as a small Excel Table stacked down column A.
///
/// Metric definitions: the by-resource-type table counts records per lower-cased ARM resource type
/// split into FQDN vs IP-only records; the TLS table counts records per probe status (`Skipped`
/// when TLS probing was disabled); the Front Door counts are defined on [`FrontDoorSummary`].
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

    sheet.write_string_with_format(
        0,
        0,
        "Azure Public Exposure Inventory — Summary",
        &fmt_title,
    )?;

    // Section 1: Overview (all exposure statistics come from one pass over the records).
    let exposure = ExposureSummary::from_records(records);

    sheet.write_string_with_format(2, 0, "Overview", &fmt_section)?;
    let overview_rows = [
        ("Total Internet-Exposed Records", records.len()),
        ("Resolved to FQDN", exposure.fqdn_count),
        (
            "Public IP Fallback (No FQDN Found)",
            exposure.ip_fallback_count,
        ),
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

    // Section 2: By Resource Type (sorted descending by FQDNs owned, then total records, then name).
    // Sections are stacked vertically: each starts with a bold title row directly above its
    // table header, separated from the previous table by one blank row. An empty table still
    // occupies one (blank) data row, matching the range created by the table helpers below.
    let rtype_start = 3 + overview_rows.len() as u32 + 3;
    sheet.write_string_with_format(rtype_start - 1, 0, "By Resource Type", &fmt_section)?;
    let mut rtype_rows: Vec<(String, usize, usize, usize)> = exposure
        .by_resource_type
        .into_iter()
        .map(|(rtype, (fqdns, ips))| (rtype, fqdns, ips, fqdns + ips))
        .collect();
    rtype_rows.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| a.0.cmp(&b.0))
    });
    write_resource_type_table(sheet, rtype_start, &rtype_rows, &fmt_count)?;

    // Section 3: By TLS / Reachability Status (most frequent first, ties alphabetical).
    let tls_start = rtype_start + rtype_rows.len().max(1) as u32 + 3;
    sheet.write_string_with_format(
        tls_start - 1,
        0,
        "By TLS / Reachability Status",
        &fmt_section,
    )?;
    let mut tls_rows: Vec<(&str, usize)> = exposure.by_tls_status.into_iter().collect();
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

    let fd = FrontDoorSummary::from_routes(fd_routes);
    let fd_summary_rows = [
        ("Total Front Door Route / FQDN Rows", fd_routes.len()),
        ("Distinct Front Door FQDNs", fd.distinct_fqdns),
        ("Default (*.azurefd.net) FQDNs", fd.default_fqdns),
        ("Active Route / Origin Mappings", fd.active_mappings),
        ("Disabled Route / Origin Mappings", fd.disabled_mappings),
        ("Origins Reached via Rule Set", fd.ruleset_mappings),
        ("FQDNs / Routes Without Origin", fd.no_origin_rows),
        ("Unresolved Origin Hostnames", fd.unresolved_origins),
        ("Application Gateways Behind Front Door", fd.appgw_gateways),
        ("Rows Extended to App Gateway Backends", fd.appgw_chain_rows),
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

/// Writes the four-column `By Resource Type` table (`Resource Type`, `FQDNs`, `IP Only`,
/// `Total Records`) with its header at `header_row` and registers it as an Excel Table.
///
/// `rows` are `(resource_type, fqdn_records, ip_only_records, total)` tuples, already sorted.
fn write_resource_type_table(
    sheet: &mut Worksheet,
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

/// Writes a two-column label/count table (`col0`, `col1` headers) with its header at `header_row`
/// and registers it as an Excel Table named `table_name` (names must be unique per workbook).
/// Counts are right-aligned with a thousands separator via `fmt_count`.
fn write_kv_table(
    sheet: &mut Worksheet,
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
    use crate::model::{AppGwChain, ExposureCategory, TlsProbeResult};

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
            resource_id:
                "/subscriptions/1/resourceGroups/rg-prod/providers/Microsoft.Cdn/profiles/afd-prod"
                    .to_owned(),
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
                cert_chain_expirations: Some(
                    "2027-06-01T00:00:00Z | 2038-01-15T12:00:00Z".to_owned(),
                ),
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
                origin_resolution_status:
                    "Unresolved (NXDOMAIN) [Private Link (Approved, westeurope)]".to_owned(),
                resolved_at_utc: Some("2026-12-17T14:00:00Z".to_owned()),
                state: "Active".to_owned(),
                raw_origin_target: None,
                private_link_note: None,
                appgw: AppGwChain::default(),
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
                appgw: AppGwChain::default(),
            },
        ];

        write_excel(&[rec], &fd_rows, &tmp).unwrap();
        let meta = std::fs::metadata(&tmp).unwrap();
        assert!(meta.len() > 2_000);
        let _ = std::fs::remove_file(&tmp);
    }

    /// Minimal Front Door row for summary tests; callers override the fields under test.
    fn fd_row(fqdn: &str, fqdn_type: &str, state: &str, status: &str) -> FrontDoorRouteRecord {
        FrontDoorRouteRecord {
            subscription_id: "s".to_owned(),
            subscription_name: None,
            resource_group: "rg".to_owned(),
            front_door_name: "afd".to_owned(),
            sku: "Premium_AzureFrontDoor".to_owned(),
            endpoint_name: None,
            fqdn: fqdn.to_owned(),
            fqdn_type: fqdn_type.to_owned(),
            patterns: "/*".to_owned(),
            accepted_protocols: "HTTPS".to_owned(),
            route: "r".to_owned(),
            origin_routing: "Default (Route)".to_owned(),
            rule_condition: None,
            origin_group: None,
            origin_path: None,
            origin_fqdn: None,
            origin_host_header: None,
            origin_ip: None,
            origin_resolution_status: status.to_owned(),
            resolved_at_utc: None,
            state: state.to_owned(),
            raw_origin_target: None,
            private_link_note: None,
            appgw: AppGwChain::default(),
        }
    }

    #[test]
    fn front_door_summary_counts_distinct_values_case_insensitively() {
        let mut a = fd_row(
            "EP.z01.azurefd.net",
            "Default (*.azurefd.net)",
            "Active",
            "Resolved",
        );
        a.origin_routing = "Changed by RuleSet 'rs' (rule: r1)".to_owned();
        a.appgw.gateway_id = Some("/subscriptions/S/gw1".to_owned());
        a.appgw.backend_pool = Some("pool".to_owned());
        let mut b = fd_row(
            "ep.z01.azurefd.net",
            "Default (*.azurefd.net)",
            "Disabled (Route)",
            "Unresolved (NXDOMAIN)",
        );
        b.origin_fqdn = Some("Origin.Contoso.com".to_owned());
        b.appgw.gateway_id = Some("/SUBSCRIPTIONS/s/GW1".to_owned());
        let mut c = fd_row(
            "www.contoso.com",
            "Custom Domain",
            "Active",
            "No Origin (unrouted)",
        );
        c.origin_fqdn = Some("origin.contoso.com".to_owned());
        let mut d = fd_row(
            "www.contoso.com",
            "Custom Domain",
            "Active",
            "Unresolved (timeout)",
        );
        d.origin_fqdn = Some("ORIGIN.contoso.com".to_owned());

        let summary = FrontDoorSummary::from_routes(&[a, b, c, d]);
        assert_eq!(
            summary,
            FrontDoorSummary {
                distinct_fqdns: 2,
                default_fqdns: 1,
                active_mappings: 3,
                disabled_mappings: 1,
                ruleset_mappings: 1,
                no_origin_rows: 1,
                unresolved_origins: 1,
                appgw_gateways: 1,
                appgw_chain_rows: 1,
            }
        );
    }

    #[test]
    fn exposure_summary_merges_resource_types_case_insensitively() {
        let base = ExposureRecord {
            endpoint: "x".to_owned(),
            endpoint_kind: EndpointKind::Fqdn,
            fqdn: None,
            fqdn_source: None,
            public_ip: None,
            port: None,
            category: ExposureCategory::DirectPublicIp,
            tenant_id: None,
            subscription_id: "s".to_owned(),
            subscription_name: None,
            resource_group: "rg".to_owned(),
            resource_type: "Microsoft.Network/publicIPAddresses".to_owned(),
            resource_kind: "k".to_owned(),
            resource_name: "n".to_owned(),
            resource_id: "id".to_owned(),
            location: None,
            details: None,
            backed_by_nva_firewall: false,
            tls: None,
        };
        let mut lower_ip_only = base.clone();
        lower_ip_only.resource_type = "microsoft.network/publicipaddresses".to_owned();
        lower_ip_only.endpoint_kind = EndpointKind::PublicIpFallback;
        lower_ip_only.tls = Some(TlsProbeResult {
            status: "Timed Out".to_owned(),
            ..Default::default()
        });

        let records = [base, lower_ip_only];
        let summary = ExposureSummary::from_records(&records);
        assert_eq!(summary.fqdn_count, 1);
        assert_eq!(summary.ip_fallback_count, 1);
        assert_eq!(
            summary
                .by_resource_type
                .get("microsoft.network/publicipaddresses"),
            Some(&(1, 1))
        );
        assert_eq!(summary.by_resource_type.len(), 1);
        assert_eq!(summary.by_tls_status.get("Skipped"), Some(&1));
        assert_eq!(summary.by_tls_status.get("Timed Out"), Some(&1));
    }

    #[test]
    fn clip_cell_keeps_normal_text_and_truncates_oversized_text_on_a_char_boundary() {
        assert_eq!(clip_cell("short"), "short");
        assert!(matches!(clip_cell("short"), Cow::Borrowed(_)));

        // 3-byte characters: > 32,767 bytes but only 20,000 UTF-16 units, so nothing is cut.
        let wide = "€".repeat(20_000);
        assert!(matches!(clip_cell(&wide), Cow::Borrowed(_)));

        let huge = "é".repeat(40_000);
        let clipped = clip_cell(&huge);
        assert!(clipped.ends_with(TRUNCATION_MARKER));
        assert!(clipped.chars().map(char::len_utf16).sum::<usize>() <= MAX_CELL_UTF16_UNITS);
    }
}
