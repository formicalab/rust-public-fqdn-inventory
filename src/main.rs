//! Fast Azure tenant-wide inventory of internet-facing FQDNs and fallback Public IPs.
//!
//! Execution pipeline:
//! 1. Authenticate using Azure developer credentials (`az` CLI / `azd`) via [`auth::TokenProvider`].
//! 2. Discover enabled subscriptions in the target Entra tenant via ARM.
//! 3. Run parallel Azure Resource Graph queries + targeted ARM REST calls in [`enumerators`]
//!    to collect internet-facing resources, filter out firewalled / private-endpoint-only /
//!    NSG-blocked / Front-Door-backed resources, and resolve FQDNs before falling back to raw IPs.
//! 4. Optionally probe port 443 over TLS with paced DNS lookups and X.509 certificate chain
//!    extraction via [`tls::probe_records`].
//! 5. Emit structured output (`table`, `csv`, or `json`) on `stdout` while keeping all
//!    diagnostics and timing summaries on `stderr`.

mod auth;
mod azure;
mod cli;
mod enumerators;
mod error;
mod excel;
mod model;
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
use crate::enumerators::{EnumerationContext, enumerate_all};
use crate::error::Result;
use crate::model::{EndpointKind, ExposureCategory, ExposureRecord};
use crate::tls::TlsProbeConfig;

const DEFAULT_EXCEL_FILENAME: &str = "azure-public-exposure.xlsx";

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let mut args = Args::parse();
    let started_at = Instant::now();

    // Auto-select Excel output if the user passed a `.xlsx` path without explicitly setting `-o excel`.
    if args.output == OutputFormat::Table
        && args
            .out_file
            .as_deref()
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xlsx"))
    {
        args.output = OutputFormat::Excel;
    }

    // Fail fast before scanning the tenant if the destination folder is missing or the file is locked (e.g. open in Excel).
    let resolved_out_file = resolve_output_path(args.output, args.out_file.as_deref());
    if let Some(ref path) = resolved_out_file {
        preflight_output_path(path)?;
    }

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
    let subscriptions = list_enabled_subscriptions(
        &arm_client,
        args.tenant_id.as_deref(),
        &args.subscriptions,
    )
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
    let nva_firewall_ips = enum_out.nva_firewall_ips;
    print_summary(&records, enum_started.elapsed().as_secs_f64());

    // Step 4: Run high-parallelism TLS / non-443 TCP reachability check + certificate chain inspection.
    if !args.skip_tls {
        let probe_cfg = TlsProbeConfig {
            concurrency: args.tls_concurrency.get(),
            dns_qps: args.dns_qps.get(),
            timeout: Duration::from_millis(args.tls_timeout_ms),
            verbose: args.verbose,
        };
        tls::probe_records(&mut records, probe_cfg).await;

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
    }

    print_output(&records, args.output, resolved_out_file.as_deref())?;
    Ok(())
}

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

fn print_summary(records: &[ExposureRecord], elapsed_secs: f64) {
    let fqdn_count = records
        .iter()
        .filter(|r| r.endpoint_kind == EndpointKind::Fqdn)
        .count();
    let ip_fallback_count = records
        .iter()
        .filter(|r| r.endpoint_kind == EndpointKind::PublicIpFallback)
        .count();
    let fd_count = records
        .iter()
        .filter(|r| r.category == ExposureCategory::FrontDoor)
        .count();
    let appgw_count = records
        .iter()
        .filter(|r| r.category == ExposureCategory::PublicApplicationGateway)
        .count();
    let paas_count = records
        .iter()
        .filter(|r| r.category == ExposureCategory::PaasPublicEndpoint)
        .count();
    let pip_count = records
        .iter()
        .filter(|r| r.category == ExposureCategory::DirectPublicIp)
        .count();

    eprintln!(
        "Enumerated {} internet-exposed record(s) in {elapsed_secs:.2}s: {fqdn_count} FQDN(s), {ip_fallback_count} IP fallback(s) \
         [FrontDoor: {fd_count}, PublicAppGw: {appgw_count}, PaaS: {paas_count}, DirectPIP: {pip_count}].",
        records.len()
    );
}

fn print_output(
    records: &[ExposureRecord],
    format: OutputFormat,
    out_file: Option<&Path>,
) -> Result<()> {
    if format == OutputFormat::Excel {
        let target = out_file
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_EXCEL_FILENAME));
        excel::write_excel(records, &target)?;
        eprintln!(
            "Wrote {} record(s) to Excel workbook '{}'.",
            records.len(),
            target.display()
        );
        return Ok(());
    }

    let mut writer: Box<dyn Write> = match out_file {
        Some(path) => Box::new(BufWriter::new(File::create(path)?)),
        None => Box::new(BufWriter::new(io::stdout().lock())),
    };

    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut writer, records)?;
            writeln!(writer)?;
        }
        OutputFormat::Csv => {
            writeln!(
                writer,
                "subscription_id,subscription_name,resource_group,resource_name,resource_kind,category,fqdn,public_ip,port,fqdn_source,tls_status,tls_version,tls_details,cert_subject,cert_issuer,cert_not_after,cert_days_to_expiry,cert_chain_length,cert_chain_issuers,cert_chain_expirations,cert_chain_min_not_after,details"
            )?;
            for r in records {
                let tls = r.tls.as_ref();
                let days = tls
                    .and_then(|t| t.cert_days_to_expiry)
                    .map(|d| d.to_string())
                    .unwrap_or_default();
                let chain_len = tls
                    .and_then(|t| t.cert_chain_length)
                    .map(|n| n.to_string())
                    .unwrap_or_default();

                writeln!(
                    writer,
                    "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                    csv_escape(&r.subscription_id),
                    csv_escape(r.subscription_name.as_deref().unwrap_or("")),
                    csv_escape(&r.resource_group),
                    csv_escape(&r.resource_name),
                    csv_escape(&r.resource_kind),
                    csv_escape(r.category.label()),
                    csv_escape(r.fqdn.as_deref().unwrap_or("")),
                    csv_escape(r.public_ip.as_deref().unwrap_or("")),
                    csv_escape(r.port.as_deref().unwrap_or("")),
                    csv_escape(r.fqdn_source.as_deref().unwrap_or(r.endpoint_kind.as_str())),
                    csv_escape(tls.map(|t| t.status.as_str()).unwrap_or("Skipped")),
                    csv_escape(tls.and_then(|t| t.tls_version.as_deref()).unwrap_or("")),
                    csv_escape(tls.and_then(|t| t.details.as_deref()).unwrap_or("")),
                    csv_escape(tls.and_then(|t| t.cert_subject.as_deref()).unwrap_or("")),
                    csv_escape(tls.and_then(|t| t.cert_issuer.as_deref()).unwrap_or("")),
                    csv_escape(tls.and_then(|t| t.cert_not_after.as_deref()).unwrap_or("")),
                    days,
                    chain_len,
                    csv_escape(tls.and_then(|t| t.cert_chain_issuers.as_deref()).unwrap_or("")),
                    csv_escape(
                        tls.and_then(|t| t.cert_chain_expirations.as_deref())
                            .unwrap_or("")
                    ),
                    csv_escape(
                        tls.and_then(|t| t.cert_chain_min_not_after.as_deref())
                            .unwrap_or("")
                    ),
                    csv_escape(r.details.as_deref().unwrap_or("")),
                )?;
            }
        }
        OutputFormat::Table => {
            if records.is_empty() {
                writeln!(writer, "No internet-exposed public IP or FQDN resources found.")?;
            } else {
                writeln!(
                    writer,
                    "{:<36} {:<28} {:<26} {:<28} {:<42} {:<44} {:<15} {:<14} {:<22} {:<20} CERT_ISSUER (CHAIN)",
                    "SUBSCRIPTION_ID",
                    "SUBSCRIPTION_NAME",
                    "RESOURCE_GROUP",
                    "RESOURCE_NAME",
                    "RESOURCE_KIND",
                    "FQDN",
                    "IP",
                    "PORT",
                    "TLS_STATUS",
                    "CERT_EXPIRES"
                )?;
                for r in records {
                    let tls = r.tls.as_ref();
                    let tls_status = tls.map(|t| t.status.as_str()).unwrap_or("Skipped");
                    let expires = tls
                        .and_then(|t| t.cert_not_after.as_deref())
                        .unwrap_or("-");
                    let issuers = tls
                        .and_then(|t| t.cert_chain_issuers.as_deref())
                        .or_else(|| tls.and_then(|t| t.cert_issuer.as_deref()))
                        .unwrap_or("-");
                    writeln!(
                        writer,
                        "{:<36} {:<28} {:<26} {:<28} {:<42} {:<44} {:<15} {:<14} {:<22} {:<20} {}",
                        r.subscription_id,
                        r.subscription_name.as_deref().unwrap_or("-"),
                        r.resource_group,
                        r.resource_name,
                        r.resource_kind,
                        r.fqdn.as_deref().unwrap_or("-"),
                        r.public_ip.as_deref().unwrap_or("-"),
                        r.port.as_deref().unwrap_or("-"),
                        tls_status,
                        expires,
                        issuers,
                    )?;
                }
            }
        }
        OutputFormat::Excel => unreachable!("handled above"),
    }

    writer.flush()?;
    if let Some(path) = out_file {
        eprintln!("Wrote {} record(s) to '{}'.", records.len(), path.display());
    }
    Ok(())
}

fn csv_escape(field: &str) -> String {
    if field.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_owned()
    }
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
}
