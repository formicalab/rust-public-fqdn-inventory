//! Command-line argument definitions parsed via `clap`.
//!
//! Note: `///` doc comments on [`Args`] fields and the [`Args`] struct itself are used by `clap` as
//! the `--help` text, so implementation notes in this file use plain `//` comments instead.

use std::num::{NonZeroU64, NonZeroUsize};
use std::path::PathBuf;

use clap::{Parser, ValueEnum};

/// Output format for the public IP / FQDN exposure inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    // Multi-sheet `.xlsx` workbook; also accepted as `xlsx` on the command line.
    #[value(alias = "xlsx")]
    Excel,
    // Flat CSV of the exposure table (stdout or file), optionally with a companion Front Door CSV.
    Csv,
}

// Every numeric knob uses a `NonZero` type so `0` is rejected at parse time instead of producing a
// zero-permit semaphore, a zero rate limit or an instant timeout later. The defaults favour
// throughput on large tenants and can be lowered if Azure throttles or a resolver pushes back.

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

    /// Maximum number of concurrent TLS / TCP probes (also the concurrency of origin and backend
    /// DNS lookups)
    #[arg(long, default_value = "256")]
    pub tls_concurrency: NonZeroUsize,

    /// Maximum DNS lookups per second, shared by TLS, Front Door origin, backend and reverse
    /// lookups (forward lookups ask for IPv4 `A` records first)
    // Home routers commonly cap each client at 150 queries/s (e.g. `unbound`'s `ip-ratelimit`)
    // and silently drop the excess; 120 leaves room for resolver retries and other traffic.
    #[arg(long, default_value = "120")]
    pub dns_qps: NonZeroUsize,

    /// Timeout in milliseconds for each probe (TCP connect, plus TLS handshake on TLS ports)
    #[arg(long, default_value = "4000")]
    pub tls_timeout_ms: NonZeroU64,

    /// Skip TLS / TCP probing (enumerate Azure control-plane exposure only)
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
