//! High-parallelism TLS/TCP prober with router-safe paced DNS resolution and X.509 chain parsing.
//! It also resolves Azure Front Door origin hostnames for the `Front Door Routing` dataset
//! ([`resolve_front_door_origins`]), sharing run-scoped lookups via [`RunDns`].
//!
//! Key design goals:
//! - **Fast**: Probes up to `--tls-concurrency` (default 256) unique endpoints in parallel and
//!   deduplicates identical targets across records so each FQDN/IP is probed at most once.
//! - **Router-safe DNS**: Uses [`DnsPacer`] (`--dns-qps`, default 75) to smooth lookups below
//!   consumer router DNS rate limits (~300 qps when accounting for dual-stack `A`+`AAAA`), and
//!   retries transient DNS failures/timeouts with exponential backoff.
//! - **Complete certificate inspection**: Wraps `rustls`'s `WebPkiServerVerifier` in
//!   [`CapturingCertVerifier`] so certificate trust/expiry/hostname validity is verified accurately
//!   while still capturing the full returned X.509 chain on expired, self-signed, or mismatched certs.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use azure_core::time::OffsetDateTime;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{OnceCell, Semaphore};
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate, X509Name};

use crate::model::{
    EndpointKind, ExposureRecord, FrontDoorRouteRecord, TlsProbeResult, normalize_fqdn,
};

const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
const DNS_MAX_RETRIES: usize = 3;
const DNS_RETRY_BACKOFFS_MS: [u64; DNS_MAX_RETRIES] = [500, 1500, 3000];
const DNS_RECOVERY_COOLDOWN: Duration = Duration::from_secs(3);
const DNS_RECOVERY_QPS: usize = 40;
const PUBLIC_DNS_SERVERS: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
];

static DNS_TX_ID: AtomicU16 = AtomicU16::new(1);

/// Configuration for parallel TLS:443 probing and DNS rate-limiting.
#[derive(Debug, Clone, Copy)]
pub struct TlsProbeConfig {
    pub concurrency: usize,
    pub timeout: Duration,
    pub verbose: bool,
}

/// Configuration for paced DNS resolution of Azure Front Door origin hostnames.
#[derive(Debug, Clone, Copy)]
pub struct OriginDnsConfig {
    pub concurrency: usize,
    pub skip_dns: bool,
    pub verbose: bool,
}

/// Paced DNS rate limiter that keeps outbound DNS lookups smoothly below router caps
/// (e.g. 200 qps for a 300 qps router limit) with zero burst spikes.
struct DnsPacer {
    interval: Duration,
    next_slot: tokio::sync::Mutex<Instant>,
    attempts: AtomicUsize,
}

impl DnsPacer {
    fn new(qps: usize) -> Self {
        let qps = qps.max(1) as u64;
        let interval = Duration::from_nanos(1_000_000_000 / qps);
        Self {
            interval,
            next_slot: tokio::sync::Mutex::new(Instant::now()),
            attempts: AtomicUsize::new(0),
        }
    }

    async fn acquire_slot(&self) {
        let wait_until = {
            let mut next = self.next_slot.lock().await;
            let now = Instant::now();
            let slot = (*next).max(now);
            *next = slot + self.interval;
            slot
        };

        let now = Instant::now();
        if wait_until > now {
            tokio::time::sleep(wait_until - now).await;
        }
        self.attempts.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct DnsLookup {
    ips: Vec<IpAddr>,
    resolved_at: String,
}

type DnsEntry = Arc<OnceCell<Result<DnsLookup, String>>>;

/// One resolver for both report stages. IP literals bypass DNS, and ports are applied after lookup.
pub struct RunDns {
    qps: usize,
    normal: DnsPacer,
    recovery: DnsPacer,
    entries: Mutex<HashMap<String, DnsEntry>>,
    reused: AtomicUsize,
}

impl RunDns {
    pub fn new(qps: usize) -> Self {
        Self {
            qps,
            normal: DnsPacer::new(qps),
            recovery: DnsPacer::new(DNS_RECOVERY_QPS.min(qps)),
            entries: Mutex::new(HashMap::new()),
            reused: AtomicUsize::new(0),
        }
    }

    async fn lookup(&self, host: &str, recovery: bool) -> Result<DnsLookup, String> {
        self.lookup_with(host, async || {
            let pacer = if recovery {
                &self.recovery
            } else {
                &self.normal
            };
            resolve_with_pacing_and_retry(host, pacer, recovery).await
        })
        .await
    }

    async fn lookup_with(
        &self,
        host: &str,
        resolve: impl AsyncFnOnce() -> Result<Vec<IpAddr>, String>,
    ) -> Result<DnsLookup, String> {
        let host = host.to_ascii_lowercase();
        let entry = {
            let mut entries = self.entries.lock().expect("DNS cache lock poisoned");
            if let Some(entry) = entries.get(&host) {
                self.reused.fetch_add(1, Ordering::Relaxed);
                Arc::clone(entry)
            } else {
                let entry = Arc::new(OnceCell::new());
                entries.insert(host.clone(), Arc::clone(&entry));
                entry
            }
        };
        let result = entry
            .get_or_init(|| async {
                resolve().await.map(|ips| DnsLookup {
                    ips,
                    resolved_at: current_utc_iso8601(),
                })
            })
            .await;
        if result.is_err() {
            // Existing waiters share this failure; a later lookup may retry it.
            let mut entries = self.entries.lock().expect("DNS cache lock poisoned");
            if entries
                .get(&host)
                .is_some_and(|current| Arc::ptr_eq(current, &entry))
            {
                entries.remove(&host);
            }
        }
        result.clone()
    }

    pub fn print_stats(&self) {
        eprintln!(
            "[dns] {} primary lookup attempt(s), {} recovery query/lookup attempt(s), {} cached or in-flight result(s) reused",
            self.normal.attempts.load(Ordering::Relaxed),
            self.recovery.attempts.load(Ordering::Relaxed),
            self.reused.load(Ordering::Relaxed),
        );
    }
}

#[derive(Debug, Clone)]
struct CapturedChain {
    certs: Vec<Vec<u8>>,
    /// Human-readable status derived from WebPKI verification (e.g. `Valid`, `Cert Expired`).
    status: &'static str,
    verify_details: Option<String>,
}

/// Wraps a real WebPKI `ServerCertVerifier` to record trust validity while still allowing
/// the handshake to complete so expired, self-signed, or mismatched certificate chains are captured.
#[derive(Debug)]
struct CapturingCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    captured: Arc<Mutex<Option<CapturedChain>>>,
}

impl ServerCertVerifier for CapturingCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let verify_res =
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now);

        let mut raw_chain = Vec::with_capacity(1 + intermediates.len());
        raw_chain.push(end_entity.as_ref().to_vec());
        for cert in intermediates {
            raw_chain.push(cert.as_ref().to_vec());
        }

        let (status, verify_details) = match verify_res {
            Ok(_) => ("Valid", None),
            Err(err) => classify_cert_error(&err),
        };

        if let Ok(mut guard) = self.captured.lock() {
            *guard = Some(CapturedChain {
                certs: raw_chain,
                status,
                verify_details,
            });
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ProbeMode {
    /// Endpoint speaks implicit TLS on `port` (443, Redis 6380, Redis Enterprise 10000,
    /// Cosmos Mongo 10255, Service Fabric 19080, or alt-HTTPS 8443/4443/9443).
    Tls(u16),
    /// Endpoint exposes non-TLS / STARTTLS TCP port(s) -> skip TLS and run a fast TCP connect probe.
    TcpReach(u16),
    /// Endpoint exposes only UDP port(s) (e.g. IPSec VPN Gateway) -> TCP/TLS probe not applicable.
    UdpOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProbeKey {
    /// Hostname or IP to connect to.
    connect_host: String,
    /// SNI / hostname to verify against (same as `connect_host` except for wildcard fallback to IP).
    server_name: String,
    /// Whether to run full TLS:443 inspection or a fast non-443 TCP reachability check.
    mode: ProbeMode,
}

/// Probes port 443 over TLS for every unique endpoint across `records` with high parallelism,
/// paced DNS resolution with retries, and full X.509 certificate chain inspection.
pub async fn probe_records(records: &mut [ExposureRecord], cfg: TlsProbeConfig, dns: &Arc<RunDns>) {
    if records.is_empty() {
        return;
    }

    let started = Instant::now();
    // Intentionally use `ring` rather than `aws-lc-rs` to avoid CMake/NASM build requirements on Windows.
    #[allow(deprecated)]
    let crypto_provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let webpki_verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), Arc::clone(&crypto_provider))
            .build()
            .expect("valid built-in WebPKI root store");

    let semaphore = Arc::new(Semaphore::new(cfg.concurrency.max(1)));

    // Deduplicate unique targets so each unique (FQDN/IP, probe mode) is resolved and probed at most once.
    let mut unique_targets: HashSet<ProbeKey> = HashSet::new();
    let mut record_keys: Vec<Option<ProbeKey>> = Vec::with_capacity(records.len());

    for rec in records.iter() {
        let key = build_probe_key(rec);
        if let Some(ref k) = key
            && k.mode != ProbeMode::UdpOnly
        {
            unique_targets.insert(k.clone());
        }
        record_keys.push(key);
    }

    let unique_count = unique_targets.len();
    if cfg.verbose {
        eprintln!(
            "[tls] Probing {unique_count} unique target(s) across {} record(s) (concurrency={}, dns_qps={}, timeout={}ms)...",
            records.len(),
            cfg.concurrency,
            dns.qps,
            cfg.timeout.as_millis()
        );
    }

    let mut tasks = JoinSet::new();
    for key in unique_targets {
        let sem = Arc::clone(&semaphore);
        let dns = Arc::clone(dns);
        let provider = Arc::clone(&crypto_provider);
        let verifier = Arc::clone(&webpki_verifier);
        let timeout = cfg.timeout;

        tasks.spawn(async move {
            let _permit = sem.acquire_owned().await.expect("semaphore never closed");
            let res = probe_one(&key, &dns, provider, verifier, timeout, false).await;
            (key, res)
        });
    }

    let mut results: HashMap<ProbeKey, TlsProbeResult> = HashMap::with_capacity(unique_count);
    let mut completed = 0usize;
    while let Some(joined) = tasks.join_next().await {
        if let Ok((key, res)) = joined {
            results.insert(key, res);
            completed += 1;
            if cfg.verbose && completed.is_multiple_of(500) {
                eprintln!(
                    "[tls] Progress: {completed}/{unique_count} target(s) in {:.2}s",
                    started.elapsed().as_secs_f64()
                );
            }
        }
    }

    // Quiet-window DNS recovery pass: if any targets returned `DNS Not Found` during the bulk
    // wave (e.g. router DNS rate-limiter dropping multi-hop CNAME queries or Windows Dnscache
    // negative caching), wait briefly and verify ONLY those targets directly over UDP against
    // public recursive DNS (`1.1.1.1` / `8.8.8.8`, reading the authoritative RCODE), falling back
    // to gentle OS-resolver retries if outbound UDP:53 is blocked.
    let dns_failed_keys: Vec<ProbeKey> = results
        .iter()
        .filter(|(_, res)| res.status == "DNS Not Found")
        .map(|(k, _)| k.clone())
        .collect();
    if !dns_failed_keys.is_empty() {
        let failed_total = dns_failed_keys.len();
        let recovery_qps = DNS_RECOVERY_QPS.min(dns.qps);
        if cfg.verbose {
            eprintln!(
                "[tls] Waiting {}s then verifying {failed_total} unresolved DNS target(s) against public DNS at {recovery_qps} qps...",
                DNS_RECOVERY_COOLDOWN.as_secs()
            );
        }
        tokio::time::sleep(DNS_RECOVERY_COOLDOWN).await;

        let mut recovery_tasks = JoinSet::new();
        for key in dns_failed_keys {
            let sem = Arc::clone(&semaphore);
            let dns = Arc::clone(dns);
            let provider = Arc::clone(&crypto_provider);
            let verifier = Arc::clone(&webpki_verifier);
            let timeout = cfg.timeout;
            recovery_tasks.spawn(async move {
                let _permit = sem.acquire_owned().await.expect("semaphore never closed");
                let res = probe_one(&key, &dns, provider, verifier, timeout, true).await;
                (key, res)
            });
        }

        let mut recovered = 0usize;
        while let Some(joined) = recovery_tasks.join_next().await {
            if let Ok((key, res)) = joined {
                if res.status != "DNS Not Found" {
                    recovered += 1;
                }
                results.insert(key, res);
            }
        }
        let unresolved = failed_total.saturating_sub(recovered);
        if recovered > 0 || cfg.verbose {
            eprintln!(
                "DNS verification pass: recovered {recovered}, {unresolved} still unresolved."
            );
        }
    }

    for (rec, key_opt) in records.iter_mut().zip(record_keys) {
        let probe = match key_opt {
            Some(key) if key.mode == ProbeMode::UdpOnly => TlsProbeResult {
                status: "Not Applicable (UDP Only)".to_owned(),
                details: Some(format!(
                    "UDP-only endpoint ({}); TCP/TLS probe skipped",
                    rec.port.as_deref().unwrap_or("UDP")
                )),
                ..Default::default()
            },
            Some(key) => results.get(&key).cloned().unwrap_or_else(|| TlsProbeResult {
                status: "TLS Handshake Failed".to_owned(),
                details: Some("probe task missing".to_owned()),
                ..Default::default()
            }),
            None => TlsProbeResult {
                status: "Wildcard (Not Probed)".to_owned(),
                details: Some("Wildcard hostname without an associated Public IP".to_owned()),
                ..Default::default()
            },
        };
        rec.tls = Some(probe);
    }

    // Second pass (zero extra DNS): for any IP-only endpoint whose TLS probe returned a
    // certificate containing a valid public DNS SAN/CN, promote that FQDN and re-verify TLS
    // directly against the already-known Public IP using the discovered FQDN as SNI.
    let promoted = promote_ip_only_records_from_certs(
        records,
        &semaphore,
        dns,
        &crypto_provider,
        &webpki_verifier,
        cfg.timeout,
    )
    .await;

    let mut valid_count = 0usize;
    let mut tcp_reachable_count = 0usize;
    let mut cert_issue_count = 0usize;
    let mut unreachable_count = 0usize;
    for rec in records.iter() {
        let status = rec.tls.as_ref().map(|t| t.status.as_str()).unwrap_or("");
        if status == "Valid" {
            valid_count += 1;
        } else if status == "TCP Reachable" {
            tcp_reachable_count += 1;
        } else if status.starts_with("Cert ") {
            cert_issue_count += 1;
        } else {
            unreachable_count += 1;
        }
    }

    eprintln!(
        "Probed {unique_count} unique target(s) in {:.2}s (records: {valid_count} Valid TLS, {cert_issue_count} cert issues, {tcp_reachable_count} TCP Reachable non-443, {unreachable_count} unreachable/UDP/DNS failed; promoted {promoted} IP-only record(s) to FQDN via TLS cert).",
        started.elapsed().as_secs_f64()
    );
}

/// Resolves DNS (`A`/`AAAA`) for all unique non-IP Front Door origin hostnames with smooth QPS
/// pacing, public-DNS (`1.1.1.1`/`8.8.8.8`) verification for unresolved names, and UTC timestamps.
pub async fn resolve_front_door_origins(
    fd_routes: &mut [FrontDoorRouteRecord],
    cfg: OriginDnsConfig,
    dns: &Arc<RunDns>,
) {
    if fd_routes.is_empty() {
        return;
    }

    let started = Instant::now();
    let mut unique_hosts: HashSet<String> = HashSet::new();

    for row in fd_routes.iter_mut() {
        let Some(raw) = row
            .raw_origin_target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        if let Ok(ip) = raw.parse::<IpAddr>() {
            row.origin_fqdn = None;
            row.origin_ip = Some(ip.to_string());
            row.origin_resolution_status =
                with_private_link_note("Direct IP", row.private_link_note.as_deref());
            row.resolved_at_utc = None;
        } else if let Some(norm_host) = normalize_fqdn(raw) {
            row.origin_fqdn = Some(norm_host.clone());
            if cfg.skip_dns {
                row.origin_resolution_status =
                    with_private_link_note("Skipped", row.private_link_note.as_deref());
            } else {
                unique_hosts.insert(norm_host);
            }
        }
    }

    if cfg.skip_dns || unique_hosts.is_empty() {
        return;
    }

    let unique_count = unique_hosts.len();
    if cfg.verbose {
        eprintln!(
            "[origin-dns] Resolving {unique_count} unique Front Door origin hostname(s) (concurrency={}, dns_qps={})...",
            cfg.concurrency, dns.qps
        );
    }

    let semaphore = Arc::new(Semaphore::new(cfg.concurrency.max(1)));
    let mut tasks = JoinSet::new();

    for host in unique_hosts {
        let sem = Arc::clone(&semaphore);
        let dns = Arc::clone(dns);
        tasks.spawn(async move {
            let _permit = sem.acquire_owned().await.expect("semaphore never closed");
            let res = dns.lookup(&host, false).await;
            (host, res, current_utc_iso8601())
        });
    }

    let mut outcomes = HashMap::with_capacity(unique_count);
    while let Some(joined) = tasks.join_next().await {
        if let Ok((host, res, ts)) = joined {
            outcomes.insert(host, (res, ts));
        }
    }

    // Verify any unresolved origin hostnames directly against public DNS (`1.1.1.1` / `8.8.8.8`)
    // after a brief quiet window so router DNS rate-limits or local negative caches never cause false positives.
    let failed_hosts: Vec<String> = outcomes
        .iter()
        .filter(|(_, (res, _))| res.is_err())
        .map(|(h, _)| h.clone())
        .collect();
    if !failed_hosts.is_empty() {
        let recovery_qps = DNS_RECOVERY_QPS.min(dns.qps);
        if cfg.verbose {
            eprintln!(
                "[origin-dns] Waiting {}s then verifying {} unresolved origin(s) via public DNS at {recovery_qps} qps...",
                DNS_RECOVERY_COOLDOWN.as_secs(),
                failed_hosts.len()
            );
        }
        tokio::time::sleep(DNS_RECOVERY_COOLDOWN).await;

        let mut recovery_tasks = JoinSet::new();
        for host in failed_hosts {
            let sem = Arc::clone(&semaphore);
            let dns = Arc::clone(dns);
            recovery_tasks.spawn(async move {
                let _permit = sem.acquire_owned().await.expect("semaphore never closed");
                let res = dns.lookup(&host, true).await;
                (host, res, current_utc_iso8601())
            });
        }

        while let Some(joined) = recovery_tasks.join_next().await {
            if let Ok((host, res, ts)) = joined {
                outcomes.insert(host, (res, ts));
            }
        }
    }

    let mut resolved_ok = 0usize;
    let mut unresolved_count = 0usize;
    for (res, _) in outcomes.values() {
        if res.is_ok() {
            resolved_ok += 1;
        } else {
            unresolved_count += 1;
        }
    }

    for row in fd_routes.iter_mut() {
        let Some(ref host) = row.origin_fqdn else {
            continue;
        };
        if let Some((res, ts)) = outcomes.get(host) {
            row.resolved_at_utc = Some(ts.clone());
            match res {
                Ok(lookup) => {
                    row.resolved_at_utc = Some(lookup.resolved_at.clone());
                    row.origin_ip = Some(dedup_resolved_ips(&lookup.ips).join(", "));
                    row.origin_resolution_status =
                        with_private_link_note("Resolved", row.private_link_note.as_deref());
                }
                Err(err) => {
                    row.origin_ip = None;
                    let label = classify_origin_dns_error(err);
                    row.origin_resolution_status =
                        with_private_link_note(&label, row.private_link_note.as_deref());
                }
            }
        }
    }

    eprintln!(
        "Resolved {unique_count} unique Front Door origin hostname(s) in {:.2}s ({resolved_ok} resolved, {unresolved_count} unresolved).",
        started.elapsed().as_secs_f64()
    );
}

fn dedup_resolved_ips(addrs: &[IpAddr]) -> Vec<String> {
    let mut ips: Vec<(u8, String)> = addrs
        .iter()
        .map(|a| (if a.is_ipv4() { 0 } else { 1 }, a.to_string()))
        .collect();
    ips.sort();
    ips.dedup();
    ips.into_iter().map(|(_, s)| s).collect()
}

fn classify_origin_dns_error(err: &str) -> String {
    let lower = err.to_ascii_lowercase();
    if lower.contains("nxdomain") {
        "Unresolved (NXDOMAIN)".to_owned()
    } else if lower.contains("no public a or aaaa records") {
        "Unresolved (No A/AAAA records)".to_owned()
    } else if lower.contains("timed out") {
        "Unresolved (Timeout)".to_owned()
    } else {
        "Unresolved".to_owned()
    }
}

fn with_private_link_note(status: &str, pl_note: Option<&str>) -> String {
    match pl_note.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pl) => format!("{status} [{pl}]"),
        None => status.to_owned(),
    }
}

fn current_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    format_unix_utc(secs)
}

/// Promotes `PublicIpFallback` records to real FQDNs whenever the presented TLS certificate
/// reveals a valid public DNS hostname in its SAN or Subject CN, and re-verifies TLS directly
/// against the known Public IP with that FQDN as SNI (zero extra DNS lookups).
async fn promote_ip_only_records_from_certs(
    records: &mut [ExposureRecord],
    semaphore: &Arc<Semaphore>,
    dns: &Arc<RunDns>,
    crypto_provider: &Arc<CryptoProvider>,
    webpki_verifier: &Arc<WebPkiServerVerifier>,
    timeout: Duration,
) -> usize {
    let mut reverify_targets: HashSet<ProbeKey> = HashSet::new();
    let mut candidates: Vec<(usize, String, Option<ProbeKey>, Vec<String>)> = Vec::new();

    for (idx, rec) in records.iter().enumerate() {
        if rec.endpoint_kind != EndpointKind::PublicIpFallback {
            continue;
        }
        let Some(ref tls) = rec.tls else {
            continue;
        };
        let Some((primary_fqdn, extra_sans)) = pick_primary_cert_fqdn(&tls.cert_dns_names) else {
            continue;
        };
        let Some(ip) = rec
            .public_ip
            .as_deref()
            .or(Some(rec.endpoint.as_str()))
            .map(str::trim)
            .filter(|s| s.parse::<IpAddr>().is_ok())
        else {
            continue;
        };

        let reverify_key = if !primary_fqdn.starts_with("*.")
            && let ProbeMode::Tls(port) = select_probe_mode(rec.port.as_deref(), &rec.resource_type)
        {
            let k = ProbeKey {
                connect_host: ip.to_owned(),
                server_name: primary_fqdn.clone(),
                mode: ProbeMode::Tls(port),
            };
            reverify_targets.insert(k.clone());
            Some(k)
        } else {
            None
        };

        candidates.push((idx, primary_fqdn, reverify_key, extra_sans));
    }

    if candidates.is_empty() {
        return 0;
    }

    let mut tasks = JoinSet::new();
    for key in reverify_targets {
        let sem = Arc::clone(semaphore);
        let dns = Arc::clone(dns);
        let provider = Arc::clone(crypto_provider);
        let verifier = Arc::clone(webpki_verifier);
        tasks.spawn(async move {
            let _permit = sem.acquire_owned().await.expect("semaphore never closed");
            let res = probe_one(&key, &dns, provider, verifier, timeout, false).await;
            (key, res)
        });
    }

    let mut reverified: HashMap<ProbeKey, TlsProbeResult> = HashMap::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok((key, res)) = joined {
            reverified.insert(key, res);
        }
    }

    let promoted = candidates.len();
    for (idx, primary_fqdn, key_opt, extra_sans) in candidates {
        let rec = &mut records[idx];
        rec.endpoint = primary_fqdn.clone();
        rec.endpoint_kind = EndpointKind::Fqdn;
        rec.fqdn = Some(primary_fqdn);
        rec.fqdn_source = Some("tls_cert_san".to_owned());

        // Replace any stale `no_fqdn_found` marker in `details`, and note extra SANs if present.
        let mut cleaned_details = rec
            .details
            .take()
            .map(|d| {
                d.split(", ")
                    .filter(|part| *part != "no_fqdn_found")
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty());

        if !extra_sans.is_empty() {
            let san_note = format!("cert_alt_sans={}", extra_sans.join(";"));
            cleaned_details = match cleaned_details {
                Some(d) => Some(format!("{d}, {san_note}")),
                None => Some(san_note),
            };
        }
        rec.details = cleaned_details;

        if let Some(key) = key_opt
            && let Some(new_tls) = reverified.get(&key)
        {
            rec.tls = Some(new_tls.clone());
        }
    }

    promoted
}

/// Picks the best public DNS hostname from the leaf certificate's extracted DNS names.
/// Prefers concrete (non-wildcard) public hostnames over wildcards and ignores local/internal names.
fn pick_primary_cert_fqdn(dns_names: &[String]) -> Option<(String, Vec<String>)> {
    let valid: Vec<&str> = dns_names
        .iter()
        .map(String::as_str)
        .filter(|name| is_usable_public_cert_hostname(name))
        .collect();
    if valid.is_empty() {
        return None;
    }

    let primary = *valid
        .iter()
        .find(|n| !n.starts_with("*."))
        .or_else(|| valid.first())?;
    let extras: Vec<String> = valid
        .iter()
        .copied()
        .filter(|&n| n != primary)
        .take(4)
        .map(str::to_owned)
        .collect();
    Some((primary.to_owned(), extras))
}

fn is_usable_public_cert_hostname(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || !trimmed.contains('.')
        || trimmed.contains(' ')
        || trimmed.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    !(lower == "localhost"
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".lan")
        || lower.ends_with(".localdomain")
        || lower.ends_with(".corp")
        || lower == "*.azureedge.net"
        || lower == "*.azurefd.net")
}

fn build_probe_key(rec: &ExposureRecord) -> Option<ProbeKey> {
    let ep = rec.endpoint.trim();
    if ep.is_empty() {
        return None;
    }
    let mode = select_probe_mode(rec.port.as_deref(), &rec.resource_type);

    // Wildcard hostnames (e.g. `*.contoso.com` from wildcard App Gateway listeners) cannot be resolved via DNS.
    // If we have an associated Public IP, probe the IP directly to capture the presented cert chain.
    if ep.starts_with("*.") {
        return rec
            .public_ip
            .as_deref()
            .map(str::trim)
            .filter(|ip| !ip.is_empty())
            .map(|ip| ProbeKey {
                connect_host: ip.to_owned(),
                server_name: ip.to_owned(),
                mode,
            });
    }

    Some(ProbeKey {
        connect_host: ep.to_owned(),
        server_name: ep.to_owned(),
        mode,
    })
}

/// Chooses whether an endpoint should receive a full TLS probe (on 443 or a known implicit-TLS
/// service port), a fast TCP reachability probe, or be marked UDP-only.
fn select_probe_mode(port_spec: Option<&str>, resource_type: &str) -> ProbeMode {
    let Some(spec) = port_spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return ProbeMode::Tls(443);
    };

    let mut first_tls_port: Option<u16> = None;
    let mut first_tcp_port: Option<u16> = None;
    let mut saw_udp = false;

    for token in spec.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let (proto, port_part) = match token.split_once(':') {
            Some((p, rest)) => (p.trim().to_ascii_uppercase(), rest.trim()),
            None => ("TCP".to_owned(), token),
        };

        if proto == "UDP" {
            saw_udp = true;
            continue;
        }
        if proto != "TCP" && proto != "ANY" {
            continue;
        }

        if port_part == "*" || port_part == "443" {
            return ProbeMode::Tls(443);
        }
        if let Some((start_s, end_s)) = port_part.split_once('-') {
            if let (Ok(start), Ok(end)) =
                (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>())
            {
                if start <= 443 && 443 <= end {
                    return ProbeMode::Tls(443);
                }
                if first_tcp_port.is_none() && start > 0 {
                    first_tcp_port = Some(start);
                }
            }
        } else if let Ok(p) = port_part.parse::<u16>() {
            if p == 443 {
                return ProbeMode::Tls(443);
            }
            if is_known_implicit_tls_port(p, resource_type) && first_tls_port.is_none() {
                first_tls_port = Some(p);
            }
            if first_tcp_port.is_none() && p > 0 {
                first_tcp_port = Some(p);
            }
        }
    }

    if let Some(p) = first_tls_port {
        ProbeMode::Tls(p)
    } else if let Some(p) = first_tcp_port {
        ProbeMode::TcpReach(p)
    } else if saw_udp {
        ProbeMode::UdpOnly
    } else {
        ProbeMode::Tls(443)
    }
}

/// Returns `true` for non-443 ports known to speak implicit TLS directly on connect
/// (as opposed to plaintext, SSH, UDP, or protocol-specific STARTTLS like SQL/PostgreSQL/MySQL).
fn is_known_implicit_tls_port(port: u16, resource_type: &str) -> bool {
    let rtype = resource_type.to_ascii_lowercase();
    matches!(
        (rtype.as_str(), port),
        ("microsoft.cache/redis", 6380)
            | ("microsoft.cache/redisenterprise", 10000)
            | ("microsoft.documentdb/mongoclusters", 10255)
            | ("microsoft.servicefabric/clusters", 19080)
            | (_, 8443 | 4443 | 9443)
    )
}

async fn resolve_with_pacing_and_retry(
    host: &str,
    pacer: &DnsPacer,
    recovery_mode: bool,
) -> Result<Vec<IpAddr>, String> {
    // In recovery mode, first verify directly via UDP A/AAAA queries against public recursive DNS
    // (`1.1.1.1`, `8.8.8.8`). This bypasses local router DNS caps and Windows Dnscache negative
    // caching, and returns the exact RFC 1035 RCODE so only genuine NXDOMAIN stays `DNS Not Found`.
    if recovery_mode {
        match resolve_via_public_udp_dns(host, pacer).await {
            PublicDnsOutcome::Resolved(addrs) => return Ok(addrs),
            PublicDnsOutcome::AuthoritativeNotFound(msg) => return Err(msg),
            PublicDnsOutcome::Unavailable => {
                // Outbound UDP:53 blocked or truncated -> fall through to gentle OS-resolver retries.
            }
        }
    }

    let mut attempt = 0usize;
    loop {
        pacer.acquire_slot().await;

        let lookup =
            tokio::time::timeout(DNS_LOOKUP_TIMEOUT, tokio::net::lookup_host((host, 0))).await;
        let (err_msg, is_nxdomain) = match lookup {
            Ok(Ok(addrs)) => {
                let mut list: Vec<IpAddr> = addrs.map(|addr| addr.ip()).collect();
                if !list.is_empty() {
                    // Prefer IPv4 first to avoid slow IPv6 connect timeouts on IPv4-only networks.
                    list.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
                    return Ok(list);
                }
                ("DNS returned no addresses".to_owned(), true)
            }
            Ok(Err(err)) => {
                let nx = err.raw_os_error() == Some(11001);
                (err.to_string(), nx)
            }
            Err(_) => ("DNS lookup timed out".to_owned(), false),
        };

        let max_retries = if is_nxdomain && !recovery_mode {
            1
        } else {
            DNS_MAX_RETRIES
        };
        if attempt >= max_retries {
            return Err(err_msg);
        }
        tokio::time::sleep(Duration::from_millis(DNS_RETRY_BACKOFFS_MS[attempt])).await;
        attempt += 1;
    }
}

#[derive(Debug, PartialEq, Eq)]
enum PublicDnsOutcome {
    Resolved(Vec<IpAddr>),
    AuthoritativeNotFound(String),
    Unavailable,
}

/// Performs a lightweight RFC 1035 UDP `A`-record lookup against `1.1.1.1:53` and `8.8.8.8:53`
/// with retries on transient errors (`SERVFAIL`, `REFUSED`, or packet loss).
async fn resolve_via_public_udp_dns(host: &str, pacer: &DnsPacer) -> PublicDnsOutcome {
    for backoff_ms in [Some(DNS_RETRY_BACKOFFS_MS[0]), Some(DNS_RETRY_BACKOFFS_MS[1]), None] {
        for &server in &PUBLIC_DNS_SERVERS {
            let (a, aaaa) = tokio::join!(
                query_public_dns(host, server, 1, pacer),
                query_public_dns(host, server, 28, pacer),
            );
            let outcome = combine_address_answers(a, aaaa);
            if outcome != PublicDnsOutcome::Unavailable {
                return outcome;
            }
        }
        if let Some(ms) = backoff_ms {
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }

    PublicDnsOutcome::Unavailable
}

async fn query_public_dns(
    host: &str,
    server: SocketAddr,
    qtype: u16,
    pacer: &DnsPacer,
) -> DnsPacketResult {
    let tx_id = DNS_TX_ID.fetch_add(1, Ordering::Relaxed);
    let Some(query) = build_dns_query(tx_id, host, qtype) else {
        return DnsPacketResult::TransientError;
    };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return DnsPacketResult::TransientError;
    };
    pacer.acquire_slot().await;
    if sock.connect(server).await.is_err() || sock.send(&query).await.is_err() {
        return DnsPacketResult::TransientError;
    }
    let mut buf = [0u8; 1500];
    match tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await {
        Ok(Ok(len)) => parse_dns_response(&buf[..len], tx_id, qtype),
        _ => DnsPacketResult::TransientError,
    }
}

fn combine_address_answers(a: DnsPacketResult, aaaa: DnsPacketResult) -> PublicDnsOutcome {
    let both_answered = matches!(a, DnsPacketResult::Addresses(_))
        && matches!(aaaa, DnsPacketResult::Addresses(_));
    let nx = matches!(a, DnsPacketResult::NxDomain) || matches!(aaaa, DnsPacketResult::NxDomain);
    let mut ips = Vec::new();
    for answer in [a, aaaa] {
        if let DnsPacketResult::Addresses(addresses) = answer {
            ips.extend(addresses);
        }
    }
    if !ips.is_empty() {
        PublicDnsOutcome::Resolved(ips)
    } else if nx {
        PublicDnsOutcome::AuthoritativeNotFound("NXDOMAIN (verified via public DNS)".to_owned())
    } else if both_answered {
        PublicDnsOutcome::AuthoritativeNotFound("No public A or AAAA records".to_owned())
    } else {
        PublicDnsOutcome::Unavailable
    }
}

#[derive(Debug, PartialEq, Eq)]
enum DnsPacketResult {
    Addresses(Vec<IpAddr>),
    NxDomain,
    TransientError,
}

/// Encodes a recursive IN A or AAAA query packet for `host`.
fn build_dns_query(tx_id: u16, host: &str, qtype: u16) -> Option<Vec<u8>> {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }

    let mut pkt = Vec::with_capacity(trimmed.len() + 18);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1 (recursion desired)
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0

    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // Root label terminator
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Some(pkt)
}

fn parse_dns_response(buf: &[u8], expected_tx_id: u16, qtype: u16) -> DnsPacketResult {
    if buf.len() < 12 {
        return DnsPacketResult::TransientError;
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    let is_response = (buf[2] & 0x80) != 0;
    let is_truncated = (buf[2] & 0x02) != 0;
    if tx_id != expected_tx_id || !is_response || is_truncated {
        return DnsPacketResult::TransientError;
    }

    let rcode = buf[3] & 0x0F;
    if rcode == 3 {
        return DnsPacketResult::NxDomain;
    }
    if rcode != 0 {
        return DnsPacketResult::TransientError;
    }

    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(buf, offset) else {
            return DnsPacketResult::TransientError;
        };
        offset = next + 4; // QTYPE (2) + QCLASS (2)
        if offset > buf.len() {
            return DnsPacketResult::TransientError;
        }
    }

    let mut ips = Vec::new();
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(buf, offset) else {
            return DnsPacketResult::TransientError;
        };
        if next + 10 > buf.len() {
            return DnsPacketResult::TransientError;
        }
        let rtype = u16::from_be_bytes([buf[next], buf[next + 1]]);
        let rclass = u16::from_be_bytes([buf[next + 2], buf[next + 3]]);
        let rdlength = u16::from_be_bytes([buf[next + 8], buf[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlength;
        if rdata_end > buf.len() {
            return DnsPacketResult::TransientError;
        }
        if rclass == 1 && rtype == qtype {
            match (qtype, &buf[rdata_start..rdata_end]) {
                (1, &[a, b, c, d]) => ips.push(Ipv4Addr::new(a, b, c, d).into()),
                (28, data) if let Ok(octets) = <[u8; 16]>::try_from(data) => {
                    ips.push(Ipv6Addr::from(octets).into());
                }
                _ => {}
            }
        }
        offset = rdata_end;
    }

    DnsPacketResult::Addresses(ips)
}

fn skip_dns_name(buf: &[u8], mut offset: usize) -> Option<usize> {
    let mut steps = 0usize;
    while offset < buf.len() && steps < 128 {
        steps += 1;
        let len = buf[offset];
        if len == 0 {
            return Some(offset + 1);
        }
        // Compression pointer (top two bits set: 0b11xxxxxx) consumes 2 bytes and terminates the name.
        if (len & 0xC0) == 0xC0 {
            return (offset + 2 <= buf.len()).then_some(offset + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        offset += 1 + (len as usize);
    }
    None
}

async fn probe_one(
    key: &ProbeKey,
    dns: &RunDns,
    crypto_provider: Arc<CryptoProvider>,
    webpki_verifier: Arc<WebPkiServerVerifier>,
    timeout: Duration,
    retry_nxdomain_fully: bool,
) -> TlsProbeResult {
    let target_port = match key.mode {
        ProbeMode::Tls(p) | ProbeMode::TcpReach(p) => p,
        ProbeMode::UdpOnly => {
            return TlsProbeResult {
                status: "Not Applicable (UDP Only)".to_owned(),
                ..Default::default()
            };
        }
    };

    let addrs: Vec<_> = if let Ok(ip) = key.connect_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, target_port)]
    } else {
        match dns.lookup(&key.connect_host, retry_nxdomain_fully).await {
            Ok(lookup) => lookup
                .ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, target_port))
                .collect(),
            Err(err) => {
                return TlsProbeResult {
                    status: "DNS Not Found".to_owned(),
                    details: Some(err),
                    ..Default::default()
                };
            }
        }
    };
    let resolved_ips: Vec<String> = addrs
        .iter()
        .map(|a| a.ip().to_string().to_ascii_lowercase())
        .collect();

    // Fast TCP-only reachability probe for non-443 TCP ports (skips TLS handshake).
    if let ProbeMode::TcpReach(port) = key.mode {
        let tcp_fut = async {
            let mut tcp_err: Option<std::io::Error> = None;
            for addr in addrs.iter().take(2) {
                match TcpStream::connect(addr).await {
                    Ok(_) => {
                        return TlsProbeResult {
                            status: "TCP Reachable".to_owned(),
                            details: Some(format!(
                                "TCP port {port} accepted connection (non-443, TLS skipped)"
                            )),
                            resolved_ips: resolved_ips.clone(),
                            ..Default::default()
                        };
                    }
                    Err(e) => tcp_err = Some(e),
                }
            }
            let err = tcp_err.expect("addrs is non-empty");
            let status = if err.kind() == std::io::ErrorKind::ConnectionRefused {
                "Connection Refused"
            } else {
                "Unreachable"
            };
            TlsProbeResult {
                status: status.to_owned(),
                details: Some(format!("TCP port {port}: {err}")),
                resolved_ips: resolved_ips.clone(),
                ..Default::default()
            }
        };

        return match tokio::time::timeout(timeout, tcp_fut).await {
            Ok(res) => res,
            Err(_) => TlsProbeResult {
                status: "Timed Out".to_owned(),
                details: Some(format!(
                    "TCP port {port} timed out after {}ms",
                    timeout.as_millis()
                )),
                resolved_ips,
                ..Default::default()
            },
        };
    }

    let server_name = match ServerName::try_from(key.server_name.clone()) {
        Ok(sn) => sn,
        Err(err) => {
            return TlsProbeResult {
                status: "TLS Handshake Failed".to_owned(),
                details: Some(format!("Invalid server name: {err}")),
                resolved_ips,
                ..Default::default()
            };
        }
    };

    let captured = Arc::new(Mutex::new(None::<CapturedChain>));
    let verifier = Arc::new(CapturingCertVerifier {
        inner: webpki_verifier,
        captured: Arc::clone(&captured),
    });

    let config = match ClientConfig::builder_with_provider(crypto_provider)
        .with_safe_default_protocol_versions()
    {
        Ok(b) => b
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
        Err(err) => {
            return TlsProbeResult {
                status: "TLS Handshake Failed".to_owned(),
                details: Some(err.to_string()),
                resolved_ips,
                ..Default::default()
            };
        }
    };

    let connector = TlsConnector::from(Arc::new(config));

    let probe_fut = async {
        // Try the first resolved address (IPv4 preferred); fall back to second if dual-stack fails fast.
        let mut tcp_err: Option<std::io::Error> = None;
        let mut connected_stream: Option<TcpStream> = None;
        for addr in addrs.iter().take(2) {
            match TcpStream::connect(addr).await {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    connected_stream = Some(stream);
                    break;
                }
                Err(e) => tcp_err = Some(e),
            }
        }

        let stream = match connected_stream {
            Some(s) => s,
            None => {
                let err = tcp_err.expect("addrs is non-empty");
                let status = if err.kind() == std::io::ErrorKind::ConnectionRefused {
                    "Connection Refused"
                } else {
                    "Unreachable"
                };
                return TlsProbeResult {
                    status: status.to_owned(),
                    details: Some(err.to_string()),
                    resolved_ips: resolved_ips.clone(),
                    ..Default::default()
                };
            }
        };

        match connector.connect(server_name, stream).await {
            Ok(tls_stream) => {
                let tls_version = tls_stream
                    .get_ref()
                    .1
                    .protocol_version()
                    .map(|v| format_tls_version(&format!("{v:?}")));
                let chain_opt = captured.lock().ok().and_then(|mut g| g.take());
                let mut res = build_cert_result(tls_version, chain_opt);
                res.resolved_ips = resolved_ips.clone();
                res
            }
            Err(err) => {
                let chain_opt = captured.lock().ok().and_then(|mut g| g.take());
                let mut res = build_cert_result(None, chain_opt);
                res.status = "TLS Handshake Failed".to_owned();
                res.details = Some(err.to_string());
                res.resolved_ips = resolved_ips.clone();
                res
            }
        }
    };

    match tokio::time::timeout(timeout, probe_fut).await {
        Ok(res) => res,
        Err(_) => TlsProbeResult {
            status: "Timed Out".to_owned(),
            details: Some(format!("Timed out after {}ms", timeout.as_millis())),
            resolved_ips,
            ..Default::default()
        },
    }
}

fn build_cert_result(
    tls_version: Option<String>,
    chain_opt: Option<CapturedChain>,
) -> TlsProbeResult {
    let Some(chain) = chain_opt else {
        return TlsProbeResult {
            status: "Valid".to_owned(),
            tls_version,
            ..Default::default()
        };
    };

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let mut leaf_subject = None;
    let mut leaf_issuer = None;
    let mut leaf_not_after = None;
    let mut leaf_days_to_expiry = None;
    let mut leaf_dns_names = Vec::new();
    let mut chain_issuers = Vec::with_capacity(chain.certs.len());
    let mut chain_expirations = Vec::with_capacity(chain.certs.len());
    let mut min_not_after_ts: Option<i64> = None;

    for (idx, der) in chain.certs.iter().enumerate() {
        match X509Certificate::from_der(der) {
            Ok((_, cert)) => {
                let issuer = format_x509_name(cert.issuer());
                let not_after_ts = cert.validity().not_after.timestamp();
                let not_after_str = format_unix_utc(not_after_ts);

                if idx == 0 {
                    leaf_subject = Some(format_x509_name(cert.subject()));
                    leaf_issuer = Some(issuer.clone());
                    leaf_not_after = Some(not_after_str.clone());
                    leaf_days_to_expiry = Some((not_after_ts - now_unix) / 86_400);
                    leaf_dns_names = extract_leaf_dns_names(&cert);
                }

                min_not_after_ts = Some(match min_not_after_ts {
                    Some(cur) => cur.min(not_after_ts),
                    None => not_after_ts,
                });
                chain_issuers.push(issuer);
                chain_expirations.push(not_after_str);
            }
            Err(_) => {
                chain_issuers.push("<unparseable>".to_owned());
                chain_expirations.push("<unparseable>".to_owned());
            }
        }
    }

    TlsProbeResult {
        status: chain.status.to_owned(),
        tls_version,
        details: chain.verify_details,
        cert_subject: leaf_subject,
        cert_issuer: leaf_issuer,
        cert_not_after: leaf_not_after,
        cert_days_to_expiry: leaf_days_to_expiry,
        cert_chain_length: Some(chain.certs.len()),
        cert_chain_issuers: (!chain_issuers.is_empty()).then(|| chain_issuers.join(" | ")),
        cert_chain_expirations: (!chain_expirations.is_empty())
            .then(|| chain_expirations.join(" | ")),
        cert_chain_min_not_after: min_not_after_ts.map(format_unix_utc),
        resolved_ips: Vec::new(),
        cert_dns_names: leaf_dns_names,
    }
}

/// Extracts normalized DNS hostnames from a leaf certificate's Subject CN (first) and SAN DNSName entries.
fn extract_leaf_dns_names(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut names = Vec::new();
    let mut seen = HashSet::new();

    if let Some(cn) = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .and_then(normalize_fqdn)
        && seen.insert(cn.clone())
    {
        names.push(cn);
    }

    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for general_name in &san_ext.value.general_names {
            if let GeneralName::DNSName(dns) = general_name
                && let Some(norm) = normalize_fqdn(dns)
                && seen.insert(norm.clone())
            {
                names.push(norm);
            }
        }
    }

    names
}

fn format_tls_version(raw: &str) -> String {
    match raw {
        "TLSv1_3" => "TLS 1.3".to_owned(),
        "TLSv1_2" => "TLS 1.2".to_owned(),
        other => other.to_owned(),
    }
}

fn format_x509_name(name: &X509Name<'_>) -> String {
    let mut parts = Vec::new();
    if let Some(cn) = name.iter_common_name().next().and_then(|a| a.as_str().ok()) {
        parts.push(format!("CN={cn}"));
    }
    if let Some(org) = name.iter_organization().next().and_then(|a| a.as_str().ok()) {
        parts.push(format!("O={org}"));
    }
    if parts.is_empty() {
        name.to_string()
    } else {
        parts.join(", ")
    }
}

fn format_unix_utc(ts: i64) -> String {
    match OffsetDateTime::from_unix_timestamp(ts) {
        Ok(dt) => format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            dt.year(),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        ),
        Err(_) => ts.to_string(),
    }
}

/// Maps a `rustls` WebPKI verification error into a clear, non-technical status label + detail note.
fn classify_cert_error(err: &RustlsError) -> (&'static str, Option<String>) {
    match err {
        RustlsError::InvalidCertificate(cert_err) => match cert_err {
            rustls::CertificateError::Expired | rustls::CertificateError::ExpiredContext { .. } => {
                ("Cert Expired", Some("Certificate has expired".to_owned()))
            }
            rustls::CertificateError::NotValidYet
            | rustls::CertificateError::NotValidYetContext { .. } => (
                "Cert Not Yet Valid",
                Some("Certificate validity period has not started".to_owned()),
            ),
            rustls::CertificateError::UnknownIssuer => (
                "Cert Untrusted Issuer",
                Some("Self-signed or issued by an untrusted CA".to_owned()),
            ),
            rustls::CertificateError::NotValidForName
            | rustls::CertificateError::NotValidForNameContext { .. } => (
                "Cert Hostname Mismatch",
                Some("Certificate SAN/CN does not match the probed FQDN/IP".to_owned()),
            ),
            rustls::CertificateError::Revoked => {
                ("Cert Revoked", Some("Certificate has been revoked".to_owned()))
            }
            other => ("Cert Invalid", Some(format!("{other:?}"))),
        },
        other => ("Cert Invalid", Some(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_unix_timestamps_as_iso8601_utc() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_767_225_599), "2025-12-31T23:59:59Z");
    }

    #[tokio::test]
    async fn dns_pacer_enforces_configured_rate() {
        let pacer = DnsPacer::new(50); // 20ms per slot
        let started = Instant::now();
        for _ in 0..4 {
            pacer.acquire_slot().await;
        }
        // 4 slots require at least 3 intervals (~60ms)
        assert!(started.elapsed() >= Duration::from_millis(45));
    }

    #[test]
    fn selects_tls_tcp_reach_or_udp_mode_from_port_spec_and_service() {
        assert_eq!(select_probe_mode(None, "Microsoft.Web/sites"), ProbeMode::Tls(443));
        assert_eq!(
            select_probe_mode(Some("TCP:443"), "Microsoft.Web/sites"),
            ProbeMode::Tls(443)
        );
        assert_eq!(
            select_probe_mode(Some("TCP:443, TCP:5671"), "Microsoft.ServiceBus/namespaces"),
            ProbeMode::Tls(443)
        );
        assert_eq!(
            select_probe_mode(Some("ANY:*"), "Microsoft.Compute/virtualMachines"),
            ProbeMode::Tls(443)
        );
        assert_eq!(
            select_probe_mode(Some("TCP:80-500"), "Microsoft.Network/loadBalancers"),
            ProbeMode::Tls(443)
        );

        // Known implicit-TLS non-443 services get full TLS + certificate chain probing on their real port.
        assert_eq!(
            select_probe_mode(Some("TCP:6380"), "Microsoft.Cache/Redis"),
            ProbeMode::Tls(6380)
        );
        assert_eq!(
            select_probe_mode(Some("TCP:10000"), "Microsoft.Cache/redisEnterprise"),
            ProbeMode::Tls(10000)
        );
        assert_eq!(
            select_probe_mode(Some("TCP:19080"), "Microsoft.ServiceFabric/clusters"),
            ProbeMode::Tls(19080)
        );
        assert_eq!(
            select_probe_mode(Some("TCP:8443"), "Microsoft.Network/applicationGateways"),
            ProbeMode::Tls(8443)
        );

        // Non-TLS / STARTTLS TCP services get fast TCP reachability probing without TLS.
        assert_eq!(
            select_probe_mode(Some("TCP:5432"), "Microsoft.DBforPostgreSQL/flexibleServers"),
            ProbeMode::TcpReach(5432)
        );
        assert_eq!(
            select_probe_mode(Some("TCP:1433"), "Microsoft.Sql/servers"),
            ProbeMode::TcpReach(1433)
        );
        assert_eq!(
            select_probe_mode(
                Some("TCP:4000-4100, TCP:60000-60100"),
                "Microsoft.Network/loadBalancers"
            ),
            ProbeMode::TcpReach(4000)
        );
        assert_eq!(
            select_probe_mode(
                Some("UDP:500, UDP:4500"),
                "Microsoft.Network/virtualNetworkGateways"
            ),
            ProbeMode::UdpOnly
        );
    }

    #[test]
    fn picks_best_public_non_wildcard_fqdn_from_cert_sans() {
        let names = vec![
            "localhost".to_owned(),
            "internal.corp.local".to_owned(),
            "*.contoso.com".to_owned(),
            "app.contoso.com".to_owned(),
            "www.contoso.com".to_owned(),
        ];
        let (primary, extras) = pick_primary_cert_fqdn(&names).unwrap();
        assert_eq!(primary, "app.contoso.com");
        assert_eq!(extras, vec!["*.contoso.com", "www.contoso.com"]);

        assert!(pick_primary_cert_fqdn(&["localhost".to_owned(), "host.local".to_owned()]).is_none());
    }

    #[test]
    fn encodes_and_parses_rfc1035_dns_a_packets() {
        let query = build_dns_query(0x1234, "app.contoso.com", 1).unwrap();
        assert_eq!(&query[0..2], &[0x12, 0x34]);

        // Craft a valid response with a compressed pointer answer -> 198.51.100.42.
        let mut resp = query.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1, RCODE=0
        resp[6] = 0x00;
        resp[7] = 0x01; // ANCOUNT=1
        resp.extend_from_slice(&[
            0xC0, 0x0C, // Name pointer to offset 12
            0x00, 0x01, // TYPE = A
            0x00, 0x01, // CLASS = IN
            0x00, 0x00, 0x00, 0x3C, // TTL = 60
            0x00, 0x04, // RDLENGTH = 4
            198, 51, 100, 42,
        ]);
        assert_eq!(
            parse_dns_response(&resp, 0x1234, 1),
            DnsPacketResult::Addresses(vec![Ipv4Addr::new(198, 51, 100, 42).into()])
        );

        // Craft an NXDOMAIN response (RCODE = 3).
        let mut nx = query;
        nx[2] = 0x81;
        nx[3] = 0x83;
        assert_eq!(parse_dns_response(&nx, 0x1234, 1), DnsPacketResult::NxDomain);
    }

    #[test]
    fn public_dns_recovers_ipv6_only_and_distinguishes_empty_answers() {
        let ipv6: Ipv6Addr = "2001:db8::42".parse().unwrap();
        let mut answer = build_dns_query(42, "ipv6.example", 28).unwrap();
        answer[2..4].copy_from_slice(&[0x81, 0x80]);
        answer[7] = 1;
        answer.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
        answer.extend_from_slice(&ipv6.octets());
        let no_data = || DnsPacketResult::Addresses(vec![]);
        assert_eq!(
            combine_address_answers(no_data(), parse_dns_response(&answer, 42, 28)),
            PublicDnsOutcome::Resolved(vec![ipv6.into()])
        );
        assert_eq!(
            combine_address_answers(no_data(), DnsPacketResult::TransientError),
            PublicDnsOutcome::Unavailable
        );
        assert_eq!(
            combine_address_answers(no_data(), no_data()),
            PublicDnsOutcome::AuthoritativeNotFound("No public A or AAAA records".to_owned())
        );
    }

    #[tokio::test]
    async fn shares_in_flight_dns_results_and_retries_failures() {
        let dns = RunDns::new(75);
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let (first, second) = tokio::join!(
            dns.lookup_with("Example.test", || async {
                tokio::task::yield_now().await;
                Ok(vec![ip])
            }),
            dns.lookup_with("example.test", || async { panic!("duplicate lookup") }),
        );
        assert_eq!(first.unwrap().ips, vec![ip]);
        assert_eq!(second.unwrap().ips, vec![ip]);
        assert!(dns.lookup_with("retry.test", || async { Err("temporary".to_owned()) }).await.is_err());
        assert_eq!(
            dns.lookup_with("retry.test", || async { Ok(vec![ip]) }).await.unwrap().ips,
            vec![ip]
        );
    }

    #[tokio::test]
    #[ignore = "controlled DNS throughput benchmark"]
    async fn benchmark_dns_reuse() {
        const HOSTS: usize = 32;
        for cached in [false, true] {
            let dns = Arc::new(RunDns::new(75));
            let mut retained = Vec::new();
            let started = Instant::now();
            // Two probes per host in stage 1, one origin resolution per host in stage 2.
            for copies in [2, 1] {
                let mut tasks = JoinSet::new();
                for n in 0..HOSTS {
                    for _ in 0..copies {
                        let dns = Arc::clone(&dns);
                        tasks.spawn(async move {
                            let resolve = || resolve_with_pacing_and_retry("localhost", &dns.normal, false);
                            if cached {
                                dns.lookup_with(&format!("host{n}.test"), resolve).await.unwrap().ips
                            } else {
                                resolve().await.unwrap()
                            }
                        });
                    }
                }
                while let Some(joined) = tasks.join_next().await {
                    retained.push(joined.unwrap());
                }
            }
            assert_eq!(retained.len(), 3 * HOSTS);
            assert!(retained.iter().all(|ips| !ips.is_empty() && *ips == retained[0]));
            let attempts = dns.normal.attempts.load(Ordering::Relaxed);
            assert_eq!(attempts, if cached { HOSTS } else { 3 * HOSTS });
            eprintln!("cached={cached} attempts={attempts} elapsed={:.3}s", started.elapsed().as_secs_f64());
        }
    }

    #[tokio::test]
    async fn resolves_ip_literal_origins_and_preserves_no_origin_rows() {
        let mut routes = vec![
            FrontDoorRouteRecord {
                subscription_id: "sub1".to_owned(),
                subscription_name: None,
                resource_group: "rg1".to_owned(),
                front_door_name: "afd1".to_owned(),
                sku: "Standard_AzureFrontDoor".to_owned(),
                endpoint_name: Some("ep1".to_owned()),
                fqdn: "app.contoso.com".to_owned(),
                fqdn_type: "Custom Domain".to_owned(),
                patterns: "/*".to_owned(),
                accepted_protocols: "HTTPS".to_owned(),
                route: "default".to_owned(),
                origin_routing: "Default (Route)".to_owned(),
                rule_condition: None,
                origin_group: Some("og1".to_owned()),
                origin_path: None,
                origin_fqdn: None,
                origin_host_header: Some("app.contoso.com".to_owned()),
                origin_ip: None,
                origin_resolution_status: "Pending DNS".to_owned(),
                resolved_at_utc: None,
                state: "Active".to_owned(),
                raw_origin_target: Some("198.51.100.77".to_owned()),
                private_link_note: Some("Private Link (Approved)".to_owned()),
            },
            FrontDoorRouteRecord {
                subscription_id: "sub1".to_owned(),
                subscription_name: None,
                resource_group: "rg1".to_owned(),
                front_door_name: "afd1".to_owned(),
                sku: "Standard_AzureFrontDoor".to_owned(),
                endpoint_name: None,
                fqdn: "orphan.contoso.com".to_owned(),
                fqdn_type: "Custom Domain".to_owned(),
                patterns: "-".to_owned(),
                accepted_protocols: "-".to_owned(),
                route: "-".to_owned(),
                origin_routing: "No Route".to_owned(),
                rule_condition: None,
                origin_group: None,
                origin_path: None,
                origin_fqdn: None,
                origin_host_header: None,
                origin_ip: None,
                origin_resolution_status: "No Origin (Unassociated Custom Domain)".to_owned(),
                resolved_at_utc: None,
                state: "Disabled (No Route)".to_owned(),
                raw_origin_target: None,
                private_link_note: None,
            },
        ];

        resolve_front_door_origins(
            &mut routes,
            OriginDnsConfig {
                concurrency: 4,
                skip_dns: false,
                verbose: false,
            },
            &Arc::new(RunDns::new(50)),
        )
        .await;

        assert_eq!(routes[0].origin_fqdn, None);
        assert_eq!(routes[0].origin_ip.as_deref(), Some("198.51.100.77"));
        assert_eq!(
            routes[0].origin_resolution_status,
            "Direct IP [Private Link (Approved)]"
        );
        assert!(routes[0].resolved_at_utc.is_none());

        assert_eq!(
            routes[1].origin_resolution_status,
            "No Origin (Unassociated Custom Domain)"
        );
        assert!(routes[1].resolved_at_utc.is_none());
    }
}
