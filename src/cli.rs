//! Command-line argument definitions parsed via `clap`.

use std::num::NonZeroUsize;
use std::path::PathBuf;

use clap::{Parser, ValueEnum};

/// Output format for the public IP / FQDN exposure inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    #[value(alias = "xlsx")]
    Excel,
    Csv,
}

/// Fast Azure tenant-wide inventory of public IP and FQDN exposure.
#[derive(Debug, Parser)]
#[command(version, about, long_about = None)]
pub struct Args {
    /// Target Azure Entra tenant ID (defaults to the active Azure CLI tenant)
    #[arg(short = 't', long)]
    pub tenant_id: Option<String>,

    /// Restrict enumeration to specific subscription ID(s) (repeatable; defaults to all enabled subscriptions in the tenant)
    #[arg(short = 's', long = "subscription")]
    pub subscriptions: Vec<String>,

    /// Maximum number of concurrent Azure API requests
    #[arg(short = 'p', long, default_value = "64")]
    pub concurrency: NonZeroUsize,

    /// Maximum number of concurrent TLS:443 probes
    #[arg(long, default_value = "256")]
    pub tls_concurrency: NonZeroUsize,

    /// Maximum DNS lookups per second for TLS probing (default 75 keeps A+AAAA + CNAME hops safely under ~300 qps router caps)
    #[arg(long, default_value = "75")]
    pub dns_qps: NonZeroUsize,

    /// Timeout in milliseconds for each TLS:443 connect + handshake
    #[arg(long, default_value = "4000")]
    pub tls_timeout_ms: u64,

    /// Skip TLS:443 probing (enumerate Azure control-plane exposure only)
    #[arg(long)]
    pub skip_tls: bool,

    /// Skip DNS resolution of Azure Front Door origin hostnames
    #[arg(long)]
    pub skip_origin_dns: bool,

    /// Output format (`excel`/`xlsx` or `csv`; defaults to `excel`, or inferred from `-f` extension)
    #[arg(short = 'o', long, value_enum)]
    pub output: Option<OutputFormat>,

    /// Output file path (defaults to `azure-public-exposure.xlsx` for excel, or stdout for csv)
    #[arg(short = 'f', long = "out-file", alias = "file", alias = "output-file")]
    pub out_file: Option<PathBuf>,

    /// Companion CSV file path for Front Door routing (only valid when main output is CSV; `.xlsx` output includes the `Front Door Routing` sheet automatically)
    #[arg(long)]
    pub fd_routes_csv: Option<PathBuf>,

    /// Print verbose diagnostic progress to stderr
    #[arg(short = 'v', long)]
    pub verbose: bool,
}
