//! Fast Azure tenant-wide inventory of internet-facing FQDNs and fallback Public IPs.
//!
//! Execution pipeline:
//! 1. Authenticate using Azure developer credentials (`az` CLI / `azd`) via [`auth::TokenProvider`].
//! 2. Discover enabled subscriptions in the target Entra tenant via ARM.
//! 3. Run parallel Azure Resource Graph queries + targeted ARM REST calls in [`enumerators`]
//!    to collect internet-facing resources, filter out firewalled / private-endpoint-only /
//!    NSG-blocked / Front-Door-backed resources, and resolve FQDNs before falling back to raw IPs.
//!    The same step builds the Front Door FQDN -> Route -> Origin dataset.
//! 4. Optionally probe port 443 over TLS with paced DNS lookups and X.509 certificate chain
//!    extraction via [`tls::probe_records`].
//! 5. Unless `--skip-origin-dns` is set, resolve Front Door origin hostnames via
//!    [`tls::resolve_front_door_origins`] (Excel output, or CSV with `--fd-routes-csv`), then
//!    extend origins that are Application Gateway frontends to the gateway's final backends
//!    ([`enumerators::appgw_chain`]).
//! 6. Emit structured output (a multi-sheet `.xlsx` workbook by default, or `csv` with an
//!    optional companion `--fd-routes-csv`) while keeping all diagnostics and timing summaries on
//!    `stderr`.

mod auth;
mod azure;
mod cli;
mod columns;
mod destination;
mod enumerators;
mod error;
mod excel;
mod model;
mod pool;
mod tls;

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;

use crate::auth::TokenProvider;
use crate::azure::ArmClient;
use crate::azure::subscriptions::list_enabled_subscriptions;
use crate::cli::{Args, OutputFormat};
use crate::columns::{Cell, Column, EXPOSURE_COLUMNS, FD_ROUTING_COLUMNS};
use crate::enumerators::{EnumerationContext, enumerate_all};
use crate::error::Result;
use crate::model::{EndpointKind, ExposureCategory, ExposureRecord, FrontDoorRouteRecord};
use crate::tls::{OriginDnsConfig, TlsProbeConfig};

/// Output path used for the Excel workbook when `-f/--out-file` is not given.
const DEFAULT_EXCEL_FILENAME: &str = "azure-public-exposure.xlsx";

/// Buffer size for CSV output. Larger than `BufWriter`'s 8 KiB default so that a 100k-row export
/// results in far fewer write syscalls.
const CSV_BUFFER_BYTES: usize = 64 * 1024;

/// Process entry point: runs the pipeline and maps any error to a message on `stderr` plus exit
/// code 1 (all diagnostics go to `stderr` so that CSV on `stdout` stays machine-readable).
#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

/// Runs the whole inventory pipeline described in the module documentation, from argument
/// parsing and authentication through enumeration, optional TLS probing / origin DNS resolution
/// and finally writing the report(s).
async fn run() -> Result<()> {
    let args = Args::parse();
    let started_at = Instant::now();

    let output_format = resolve_and_validate_format(&args)?;

    // Fail fast before scanning the tenant if the destination folder is missing or the file is locked (e.g. open in Excel).
    let resolved_out_file = resolve_output_path(output_format, args.out_file.as_deref());
    if let Some(path) = &resolved_out_file {
        preflight_output_path(path)?;
    }
    if let Some(fd_csv_path) = &args.fd_routes_csv {
        preflight_output_path(fd_csv_path)?;
    }

    // One token provider (with an in-memory token cache) and one HTTP client are shared by every
    // task for the whole run; `--concurrency` bounds the number of in-flight ARM/ARG requests.
    let token_provider = Arc::new(TokenProvider::new(args.tenant_id.clone())?);
    let arm_client = Arc::new(ArmClient::new(
        token_provider,
        args.concurrency.get(),
        args.verbose,
    )?);

    // Step 1: Verify developer (Azure CLI / azd) authentication against ARM.
    let token = arm_client.verify_auth().await?;
    if args.verbose {
        eprintln!(
            "[auth] Acquired ARM token (expires {}) in {:.2}s",
            token.expires_on,
            started_at.elapsed().as_secs_f64()
        );
    }

    // Step 2: Discover enabled subscriptions across the target tenant.
    let subscriptions =
        list_enabled_subscriptions(&arm_client, args.tenant_id.as_deref(), &args.subscriptions)
            .await?;

    eprintln!(
        "Authenticated via Azure developer credentials. Found {} enabled subscription(s) in {:.2}s.",
        subscriptions.len(),
        started_at.elapsed().as_secs_f64()
    );

    if args.verbose {
        for sub in &subscriptions {
            eprintln!(
                "  - {} ({}, tenant: {})",
                sub.display_name,
                sub.subscription_id,
                sub.tenant_id.as_deref().unwrap_or("unknown")
            );
        }
    }

    // Step 3: Run resource exposure & firewall enumerators.
    let enum_started = Instant::now();
    let ctx = EnumerationContext::new(Arc::clone(&arm_client), subscriptions);
    let enum_out = enumerate_all(&ctx).await?;
    let mut records = enum_out.records;
    let mut fd_routes = enum_out.fd_routes;
    let nva_firewall_ips = enum_out.nva_firewall_ips;
    let appgw_frontends = enum_out.appgw_frontends;
    let pip_data = enum_out.pip_data;
    print_summary(
        &records,
        fd_routes.len(),
        enum_started.elapsed().as_secs_f64(),
    );

    // The Front Door dataset (routing + chain + destinations) is only needed for the Excel
    // workbook or the companion `--fd-routes-csv`.
    let need_fd_dataset = !fd_routes.is_empty()
        && (output_format == OutputFormat::Excel || args.fd_routes_csv.is_some());

    // A single DNS rate limiter is shared by the TLS probes and the Front Door origin lookups so
    // that `--dns-qps` bounds the total DNS load of the run, not each phase separately.
    let dns = Arc::new(tls::RunDns::new(args.dns_qps.get()));

    // Step 4: Run high-parallelism TLS / non-443 TCP reachability check + certificate chain
    // inspection. The Azure public IP ranges (needed later to classify destinations) are read
    // concurrently, so that single ARM call adds no wall-clock time.
    let probing = async {
        if args.skip_tls {
            return;
        }
        let probe_cfg = TlsProbeConfig {
            concurrency: args.tls_concurrency.get(),
            timeout: Duration::from_millis(args.tls_timeout_ms),
            verbose: args.verbose,
        };
        tls::probe_records(&mut records, probe_cfg, &dns).await;

        // Exclude endpoints fronted by a third-party NVA firewall (either directly or because
        // their public DNS resolves to a firewall Public IP) when they do not reply to TLS/TCP.
        // Direct Azure hostnames (e.g. `*.azurewebsites.net`) resolve to Azure PaaS IPs and stay
        // in the report whenever they respond.
        let before_nva_filter = records.len();
        records.retain(|r| !should_exclude_filtered_nva_record(r, &nva_firewall_ips));
        let excluded_nva = before_nva_filter - records.len();
        if excluded_nva > 0 {
            eprintln!(
                "Excluded {excluded_nva} firewall-filtered endpoint record(s) (no TLS/TCP reply); {} record(s) remaining.",
                records.len()
            );
        }
    };
    let azure_ranges_read = async {
        if need_fd_dataset {
            destination::fetch_azure_ranges(&ctx).await
        } else {
            destination::AzureRanges::default()
        }
    };
    let ((), azure_ranges) = tokio::join!(probing, azure_ranges_read);

    // Step 5: Resolve DNS for Front Door origin hostnames, extend gateway origins to their final
    // backends and classify where every chain finally lands (Excel or --fd-routes-csv output).
    if need_fd_dataset {
        let origin_dns_cfg = OriginDnsConfig {
            concurrency: args.tls_concurrency.get(),
            skip_dns: args.skip_origin_dns,
            verbose: args.verbose,
        };
        tls::resolve_front_door_origins(&mut fd_routes, origin_dns_cfg, &dns).await;

        // Extend origins that are Application Gateway public frontends to the final backends.
        // This may expand one routing row into several (one per reachable backend pool), so the
        // vector is moved in and the extended vector returned.
        fd_routes =
            enumerators::appgw_chain::attach_app_gateway_chains(&ctx, &appgw_frontends, fd_routes)
                .await;

        // The backends' hostnames are resolved with the same DNS settings as the origins, while
        // (opt-in) the gateways' backend health is queried concurrently; the health call is slow
        // and only reads, so it is applied to the rows afterwards.
        let gateway_ids: Vec<String> = if args.backend_health {
            fd_routes
                .iter()
                .filter_map(|r| r.appgw.gateway_id.clone())
                .collect()
        } else {
            Vec::new()
        };
        let (_, health) = tokio::join!(
            tls::resolve_appgw_backends(&mut fd_routes, origin_dns_cfg, &dns),
            enumerators::appgw_health::fetch_backend_health(&ctx, gateway_ids),
        );
        enumerators::appgw_health::apply_backend_health(&mut fd_routes, &health);

        let location_index = destination::LocationIndex::build(&records, &pip_data, azure_ranges);
        destination::classify_destinations(&ctx, &location_index, &dns, &mut fd_routes).await;
    }

    if args.verbose {
        dns.print_stats();
    }

    // Step 6: Write the report(s). Output is only produced once everything has been collected so
    // a failure during enumeration never leaves a truncated file behind.
    print_output(
        &records,
        &fd_routes,
        output_format,
        resolved_out_file.as_deref(),
    )?;
    if let Some(fd_csv_path) = &args.fd_routes_csv {
        write_fd_routes_csv(&fd_routes, fd_csv_path)?;
    }
    if args.verbose {
        eprintln!(
            "[total] Finished in {:.2}s",
            started_at.elapsed().as_secs_f64()
        );
    }
    Ok(())
}

/// Determines the effective output format and validates flag combinations.
///
/// An explicit `-o/--output` always wins; otherwise a `.csv` extension on `-f/--out-file` selects
/// CSV, and everything else defaults to Excel. `--fd-routes-csv` is only meaningful for CSV output
/// (the workbook already contains the `Front Door Routing` sheet), so combining it with Excel is
/// rejected up front, before any Azure call is made.
fn resolve_and_validate_format(args: &Args) -> Result<OutputFormat> {
    let format = match args.output {
        Some(explicit) => explicit,
        None => match args
            .out_file
            .as_deref()
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str())
        {
            Some(ext) if ext.eq_ignore_ascii_case("csv") => OutputFormat::Csv,
            _ => OutputFormat::Excel,
        },
    };

    if args.fd_routes_csv.is_some() && format != OutputFormat::Csv {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--fd-routes-csv can only be used when the main output is CSV (-o csv or -f <file>.csv); Excel (.xlsx) output already includes the 'Front Door Routing' worksheet",
        )
        .into());
    }

    Ok(format)
}

/// Returns the file the main report is written to: the explicit `-f` path if given, otherwise
/// [`DEFAULT_EXCEL_FILENAME`] for Excel, or `None` for CSV (which then goes to `stdout`).
fn resolve_output_path(format: OutputFormat, out_file: Option<&Path>) -> Option<PathBuf> {
    match (format, out_file) {
        (_, Some(path)) => Some(path.to_path_buf()),
        (OutputFormat::Excel, None) => Some(PathBuf::from(DEFAULT_EXCEL_FILENAME)),
        (_, None) => None,
    }
}

/// Verifies upfront that the parent directory exists and that an existing file is not locked
/// (without truncating it yet) so a locked Excel workbook fails immediately rather than after scanning.
fn preflight_output_path(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("output directory '{}' does not exist", parent.display()),
        )
        .into());
    }
    if path.exists() {
        OpenOptions::new().write(true).open(path)?;
    }
    Ok(())
}

/// Returns `true` when a record is fronted by a third-party NVA firewall appliance (either
/// directly on the firewall / its Load Balancer, or via DNS resolving to a firewall Public IP)
/// and did not respond to TLS/TCP probing (indicating the firewall actively dropped the traffic).
///
/// Records without a TLS result (probing skipped) are never excluded, and records that are not
/// associated with an NVA firewall in either way are always kept.
fn should_exclude_filtered_nva_record(
    record: &ExposureRecord,
    nva_firewall_ips: &HashSet<String>,
) -> bool {
    let routed_via_nva_dns = record.tls.as_ref().is_some_and(|t| {
        t.resolved_ips
            .iter()
            .any(|ip| nva_firewall_ips.contains(ip))
    });
    if !record.backed_by_nva_firewall && !routed_via_nva_dns {
        return false;
    }
    match record.tls.as_ref().map(|t| t.status.as_str()) {
        // Keep records that actually responded (TLS on 443/implicit-TLS or TCP reachability).
        Some(status)
            if status == "Valid" || status == "TCP Reachable" || status.starts_with("Cert ") =>
        {
            false
        }
        // Drop records that timed out, refused, failed DNS, or failed to respond.
        Some(_) => true,
        None => false,
    }
}

/// Record counts printed after enumeration, gathered in a single pass over the records.
#[derive(Debug, Default, PartialEq, Eq)]
struct EnumerationCounts {
    /// Records whose endpoint is a real FQDN.
    fqdn: usize,
    /// Records that only have a Public IP (no FQDN could be determined).
    ip_fallback: usize,
    /// Records per exposure category.
    front_door: usize,
    public_app_gateway: usize,
    paas: usize,
    direct_public_ip: usize,
}

impl EnumerationCounts {
    /// Counts every record exactly once per dimension (endpoint kind and category).
    fn from_records(records: &[ExposureRecord]) -> Self {
        let mut counts = Self::default();
        for r in records {
            match r.endpoint_kind {
                EndpointKind::Fqdn => counts.fqdn += 1,
                EndpointKind::PublicIpFallback => counts.ip_fallback += 1,
            }
            match r.category {
                ExposureCategory::FrontDoor => counts.front_door += 1,
                ExposureCategory::PublicApplicationGateway => counts.public_app_gateway += 1,
                ExposureCategory::PaasPublicEndpoint => counts.paas += 1,
                ExposureCategory::DirectPublicIp => counts.direct_public_ip += 1,
            }
        }
        counts
    }
}

/// Prints the one-line enumeration summary (record counts by kind and category) to `stderr`.
fn print_summary(records: &[ExposureRecord], fd_route_count: usize, elapsed_secs: f64) {
    let c = EnumerationCounts::from_records(records);
    eprintln!(
        "Enumerated {} internet-exposed record(s) in {elapsed_secs:.2}s: {} FQDN(s), {} IP fallback(s) \
         [FrontDoor: {} ({fd_route_count} routing row(s)), PublicAppGw: {}, PaaS: {}, DirectPIP: {}].",
        records.len(),
        c.fqdn,
        c.ip_fallback,
        c.front_door,
        c.public_app_gateway,
        c.paas,
        c.direct_public_ip
    );
}

/// Writes the main report: an Excel workbook (both tables, plus the summary sheet) or the exposure
/// table as CSV to `out_file` / `stdout`.
///
/// For Excel, `out_file` is expected to be `Some` (see [`resolve_output_path`]); the default file
/// name is only a defensive fallback.
fn print_output(
    records: &[ExposureRecord],
    fd_routes: &[FrontDoorRouteRecord],
    format: OutputFormat,
    out_file: Option<&Path>,
) -> Result<()> {
    if format == OutputFormat::Excel {
        let target = out_file.unwrap_or(Path::new(DEFAULT_EXCEL_FILENAME));
        excel::write_excel(records, fd_routes, target)?;
        eprintln!(
            "Wrote {} exposure record(s) and {} Front Door routing row(s) to Excel workbook '{}'.",
            records.len(),
            fd_routes.len(),
            target.display()
        );
        return Ok(());
    }

    match out_file {
        Some(path) => {
            let mut writer = BufWriter::with_capacity(CSV_BUFFER_BYTES, File::create(path)?);
            write_exposure_csv(&mut writer, records)?;
            writer.flush()?;
            eprintln!("Wrote {} record(s) to '{}'.", records.len(), path.display());
        }
        None => {
            let mut writer = BufWriter::with_capacity(CSV_BUFFER_BYTES, io::stdout().lock());
            write_exposure_csv(&mut writer, records)?;
            writer.flush()?;
        }
    }
    Ok(())
}

/// Writes the exposure table as CSV (header row + one row per record) to `writer`.
///
/// Columns and their order come from [`EXPOSURE_COLUMNS`] / [`columns::exposure_cells`], the same
/// definitions the Excel sheet uses. `Days to Expiry` and `Chain Length` are plain integers (empty
/// when unknown); every text field is escaped per RFC 4180 by [`write_csv_text`].
fn write_exposure_csv<W: Write>(writer: &mut W, records: &[ExposureRecord]) -> io::Result<()> {
    write_csv_header(writer, &EXPOSURE_COLUMNS)?;
    for r in records {
        write_csv_record(writer, columns::exposure_cells(r))?;
    }
    Ok(())
}

/// Writes the Front Door routing table as CSV to `path` (used for `--fd-routes-csv`).
///
/// Columns and their order come from [`FD_ROUTING_COLUMNS`] / [`columns::fd_route_cells`], the
/// same definitions the `Front Door Routing` Excel sheet uses.
fn write_fd_routes_csv(fd_routes: &[FrontDoorRouteRecord], path: &Path) -> Result<()> {
    let mut writer = BufWriter::with_capacity(CSV_BUFFER_BYTES, File::create(path)?);
    write_fd_routes_csv_to(&mut writer, fd_routes)?;
    writer.flush()?;
    eprintln!(
        "Wrote {} Front Door routing row(s) to '{}'.",
        fd_routes.len(),
        path.display()
    );
    Ok(())
}

/// Writes the Front Door routing table (header + one row per route) to an arbitrary writer.
fn write_fd_routes_csv_to<W: Write>(
    writer: &mut W,
    fd_routes: &[FrontDoorRouteRecord],
) -> io::Result<()> {
    write_csv_header(writer, &FD_ROUTING_COLUMNS)?;
    for r in fd_routes {
        let cells = columns::fd_route_cells(r);
        write_csv_record(writer, cells.iter().map(|c| Cell::Text(c.as_ref())))?;
    }
    Ok(())
}

/// Writes the CSV header line (`csv_header` of every column, comma separated).
fn write_csv_header<W: Write>(writer: &mut W, columns: &[Column]) -> io::Result<()> {
    for (i, column) in columns.iter().enumerate() {
        if i > 0 {
            writer.write_all(b",")?;
        }
        writer.write_all(column.csv_header.as_bytes())?;
    }
    writer.write_all(b"\n")
}

/// Writes one CSV record (comma separated cells terminated by `\n`).
///
/// Text cells are escaped, integers are written verbatim and unknown integers as empty fields.
fn write_csv_record<'a, W: Write>(
    writer: &mut W,
    cells: impl IntoIterator<Item = Cell<'a>>,
) -> io::Result<()> {
    for (i, cell) in cells.into_iter().enumerate() {
        if i > 0 {
            writer.write_all(b",")?;
        }
        match cell {
            Cell::Text(text) => write_csv_text(writer, text)?,
            Cell::Int(Some(n)) => write!(writer, "{n}")?,
            Cell::Int(None) => {}
        }
    }
    writer.write_all(b"\n")
}

/// Writes a text field, quoting it only when needed (it contains a comma, double quote, `\n` or
/// `\r`) and doubling embedded double quotes. Streams straight into `writer`, so unlike building
/// an escaped `String` it never allocates per field.
fn write_csv_text<W: Write>(writer: &mut W, field: &str) -> io::Result<()> {
    if !field
        .bytes()
        .any(|b| matches!(b, b',' | b'"' | b'\n' | b'\r'))
    {
        return writer.write_all(field.as_bytes());
    }

    writer.write_all(b"\"")?;
    let mut rest = field;
    while let Some(quote_at) = rest.find('"') {
        // Emit everything up to and including the quote, then the doubling quote.
        writer.write_all(&rest.as_bytes()[..=quote_at])?;
        writer.write_all(b"\"")?;
        rest = &rest[quote_at + 1..];
    }
    writer.write_all(rest.as_bytes())?;
    writer.write_all(b"\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TlsProbeResult;

    fn sample_nva_record(backed: bool, tls_status: &str) -> ExposureRecord {
        ExposureRecord {
            endpoint: "198.51.100.1".to_owned(),
            endpoint_kind: EndpointKind::PublicIpFallback,
            fqdn: None,
            fqdn_source: None,
            public_ip: Some("198.51.100.1".to_owned()),
            port: Some("Tcp:443".to_owned()),
            category: ExposureCategory::DirectPublicIp,
            tenant_id: None,
            subscription_id: "sub1".to_owned(),
            subscription_name: None,
            resource_group: "rg1".to_owned(),
            resource_type: "Microsoft.Network/loadBalancers".to_owned(),
            resource_kind: "Microsoft.Network/loadBalancers".to_owned(),
            resource_name: "frontend-lb".to_owned(),
            resource_id: "/subscriptions/sub1/resourceGroups/rg1/providers/Microsoft.Network/loadBalancers/frontend-lb".to_owned(),
            location: None,
            details: None,
            backed_by_nva_firewall: backed,
            tls: Some(TlsProbeResult {
                status: tls_status.to_owned(),
                ..Default::default()
            }),
        }
    }

    #[test]
    fn excludes_nva_firewall_records_without_tls_reply_but_keeps_active_443_and_non_nva() {
        let mut nva_ips = HashSet::new();
        nva_ips.insert("198.51.100.50".to_owned());

        assert!(should_exclude_filtered_nva_record(
            &sample_nva_record(true, "Timed Out"),
            &nva_ips
        ));
        assert!(should_exclude_filtered_nva_record(
            &sample_nva_record(true, "Connection Refused"),
            &nva_ips
        ));
        assert!(!should_exclude_filtered_nva_record(
            &sample_nva_record(true, "Valid"),
            &nva_ips
        ));
        assert!(!should_exclude_filtered_nva_record(
            &sample_nva_record(true, "Cert Expired"),
            &nva_ips
        ));
        assert!(!should_exclude_filtered_nva_record(
            &sample_nva_record(false, "Timed Out"),
            &nva_ips
        ));

        // Custom domain on a Function App whose DNS points to an NVA firewall IP and times out -> excluded.
        let mut custom_domain_via_fw = sample_nva_record(false, "Timed Out");
        custom_domain_via_fw.tls.as_mut().unwrap().resolved_ips = vec!["198.51.100.50".to_owned()];
        assert!(should_exclude_filtered_nva_record(
            &custom_domain_via_fw,
            &nva_ips
        ));

        // Same Function App's default `*.azurewebsites.net` hostname resolves to Azure PaaS IP and replies -> kept!
        let mut default_paas_host = sample_nva_record(false, "Valid");
        default_paas_host.tls.as_mut().unwrap().resolved_ips = vec!["203.0.113.20".to_owned()];
        assert!(!should_exclude_filtered_nva_record(
            &default_paas_host,
            &nva_ips
        ));
    }

    /// Renders `text` through the CSV field writer.
    fn csv_text(text: &str) -> String {
        let mut out = Vec::new();
        write_csv_text(&mut out, text).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn csv_fields_are_quoted_only_when_needed_and_quotes_are_doubled() {
        assert_eq!(csv_text("plain"), "plain");
        assert_eq!(csv_text(""), "");
        assert_eq!(csv_text("a,b"), "\"a,b\"");
        assert_eq!(csv_text("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_text("\"\""), "\"\"\"\"\"\"");
        assert_eq!(csv_text("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(csv_text("cr\rhere"), "\"cr\rhere\"");
        assert_eq!(csv_text("ünï,cödé"), "\"ünï,cödé\"");
    }

    #[test]
    fn exposure_csv_header_and_rows_have_one_field_per_column() {
        let mut rec = sample_nva_record(false, "Valid");
        rec.resource_name = "name, with comma".to_owned();
        {
            let tls = rec.tls.as_mut().unwrap();
            tls.cert_days_to_expiry = Some(-3);
            tls.cert_chain_length = Some(2);
        }
        let mut no_tls = sample_nva_record(false, "Valid");
        no_tls.tls = None;

        let mut out = Vec::new();
        write_exposure_csv(&mut out, &[rec, no_tls]).unwrap();
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();

        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with("subscription_id,subscription_name,resource_group,"));
        assert!(lines[0].ends_with(",cert_chain_min_not_after,details"));
        assert_eq!(lines[0].split(',').count(), EXPOSURE_COLUMNS.len());
        // Numeric columns are plain integers, and empty when TLS probing did not run.
        assert!(lines[1].contains("\"name, with comma\""));
        assert!(lines[1].contains(",-3,2,"));
        assert!(lines[2].contains(",Skipped,,,,,,,,,,"));
        assert_eq!(lines[2].split(',').count(), EXPOSURE_COLUMNS.len());
    }

    #[test]
    fn fd_routes_csv_golden_line_pins_layout_quoting_and_values_of_a_chain_row() {
        let mut row = crate::model::test_support::front_door_row();
        row.appgw = crate::model::AppGwChain {
            gateway_name: Some("gw1".to_owned()),
            gateway_id: Some("/gw1-id".to_owned()),
            host_header_sent: Some("www.contoso.com".to_owned()),
            listener: Some("www.contoso.com (HTTPS:443, exact host)".to_owned()),
            rule: Some("rule1 (PathBasedRouting, priority 100)".to_owned()),
            path_match: Some("/a/*".to_owned()),
            backend_pool: Some("pool1".to_owned()),
            backend_settings: Some("set1 (Https:443)".to_owned()),
            backend_host_header: Some("app.contoso.net".to_owned()),
            backend_fqdn: Some("app.contoso.net".to_owned()),
            backend_ip: Some("10.0.0.1".to_owned()),
            destination_location: Some("AWS".to_owned()),
            status: Some("Matched".to_owned()),
            ..crate::model::AppGwChain::default()
        };
        let mut out = Vec::new();
        write_fd_routes_csv_to(&mut out, &[row]).unwrap();
        let text = String::from_utf8(out).unwrap();
        let line = text.lines().nth(1).unwrap();
        assert_eq!(
            line,
            "sub,,rg,afd,Premium_AzureFrontDoor,,www.contoso.com,Custom Domain,/*,HTTPS,www-route,\
             Default (Route),,og-web,,,,203.0.113.10,Direct IP,,Active,\
             www.contoso.com -> route www-route -> origin group og-web [203.0.113.10] -> App Gateway gw1 -> listener www.contoso.com -> rule rule1 -> path /a/* -> pool pool1 -> app.contoso.net [10.0.0.1] (AWS),\
             gw1,/gw1-id,www.contoso.com,\"www.contoso.com (HTTPS:443, exact host)\",\
             \"rule1 (PathBasedRouting, priority 100)\",/a/*,pool1,set1 (Https:443),\
             app.contoso.net,10.0.0.1,app.contoso.net,,AWS,,,Matched"
        );
        // One field per header column (the quoted fields contain commas, so count via the header).
        assert_eq!(
            text.lines().next().unwrap().split(',').count(),
            FD_ROUTING_COLUMNS.len()
        );
    }

    #[test]
    fn fd_routes_csv_header_matches_the_shared_column_definition() {
        let mut out = Vec::new();
        write_fd_routes_csv_to(&mut out, &[]).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert_eq!(
            text.lines().next().unwrap().split(',').count(),
            FD_ROUTING_COLUMNS.len()
        );
        assert!(text.starts_with("subscription_id,"));
        assert!(text.trim_end().ends_with(
            ",final_backend_detail,destination_location,destination_resource_id,backend_health,appgw_chain_status"
        ));
    }

    #[test]
    fn counts_endpoint_kinds_and_categories_in_one_pass() {
        let mut fqdn_paas = sample_nva_record(false, "Valid");
        fqdn_paas.endpoint_kind = EndpointKind::Fqdn;
        fqdn_paas.category = ExposureCategory::PaasPublicEndpoint;
        let ip_pip = sample_nva_record(false, "Valid");

        let counts = EnumerationCounts::from_records(&[fqdn_paas, ip_pip]);
        assert_eq!(
            counts,
            EnumerationCounts {
                fqdn: 1,
                ip_fallback: 1,
                paas: 1,
                direct_public_ip: 1,
                ..Default::default()
            }
        );
    }

    #[test]
    fn enforces_fd_routes_csv_only_for_csv_output_not_xlsx() {
        let default_args = Args::try_parse_from(["app"]).unwrap();
        assert_eq!(
            resolve_and_validate_format(&default_args).unwrap(),
            OutputFormat::Excel
        );

        let xlsx_with_fd_csv =
            Args::try_parse_from(["app", "-f", "report.xlsx", "--fd-routes-csv", "fd.csv"])
                .unwrap();
        assert!(resolve_and_validate_format(&xlsx_with_fd_csv).is_err());

        let default_with_fd_csv =
            Args::try_parse_from(["app", "--fd-routes-csv", "fd.csv"]).unwrap();
        assert!(resolve_and_validate_format(&default_with_fd_csv).is_err());

        let xlsx_only = Args::try_parse_from(["app", "-f", "report.xlsx"]).unwrap();
        assert_eq!(
            resolve_and_validate_format(&xlsx_only).unwrap(),
            OutputFormat::Excel
        );

        let csv_with_fd_csv =
            Args::try_parse_from(["app", "-f", "main.csv", "--fd-routes-csv", "fd.csv"]).unwrap();
        assert_eq!(
            resolve_and_validate_format(&csv_with_fd_csv).unwrap(),
            OutputFormat::Csv
        );
    }
}
