//! TLS/TCP prober with paced DNS resolution and X.509 chain capture, plus the DNS stages of the
//! `Front Door Routing` dataset ([`resolve_front_door_origins`], [`resolve_appgw_backends`]) and
//! reverse lookups ([`RunDns::reverse_lookup`]).
//!
//! Design points:
//! - Work runs through a bounded pool ([`run_bounded`]); identical targets are probed once.
//! - DNS is paced by [`DnsPacer`] (`--dns-qps`) to stay under router rate limits. Primary lookups
//!   ask the OS resolver for `A` records only, so one lookup is normally one wire query. Reverse
//!   lookups ask the public resolvers directly (see [`RunDns::reverse_lookup`]).
//! - [`CapturingCertVerifier`] records the real WebPKI verdict but lets the handshake finish, so
//!   broken certificate chains can still be reported.
//!
//! Pipeline of [`probe_records`]:
//! 1. Deduplicate records into unique [`ProbeKey`]s.
//! 2. Bulk wave: resolve and probe every key.
//! 3. DNS recovery pass: after a quiet window, retry only the `DNS Not Found` keys, asking public
//!    resolvers first at a lower rate (see [`DNS_RECOVERY_QPS`]).
//! 4. Copy results back onto the records.
//! 5. Promote IP-only records to FQDN records using names found in the presented certificate.
//!
//! All stages share one [`RunDns`], so successful and in-flight lookups are reused; failures are
//! not cached and can be retried.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use azure_core::time::OffsetDateTime;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, ProtocolVersion, RootCertStore,
    SignatureScheme,
};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::OnceCell;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate, X509Name};

use crate::enumerators::appgw_chain;
use crate::model::{
    EndpointKind, ExposureRecord, FrontDoorRouteRecord, TlsProbeResult, normalize_fqdn,
};
use crate::pool::run_bounded;

/// Per-attempt timeout for one OS-resolver (`getaddrinfo`) lookup.
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);
/// Sleep before OS-resolver retry `n` (0-based); its length is the maximum number of retries.
const DNS_RETRY_BACKOFFS: [Duration; 3] = [
    Duration::from_millis(500),
    Duration::from_millis(1500),
    Duration::from_millis(3000),
];
/// Quiet window before a recovery pass so router rate limiters / negative caches can drain.
const DNS_RECOVERY_COOLDOWN: Duration = Duration::from_secs(3);
/// Upper bound on the recovery-pass query rate; never exceeds the user's `--dns-qps`.
const DNS_RECOVERY_QPS: usize = 40;
/// Per-query receive timeout for the raw UDP queries sent to public resolvers.
const PUBLIC_DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
/// Public recursive resolvers used (in order) by the recovery pass.
const PUBLIC_DNS_SERVERS: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
];
/// DNS record type `A` (RFC 1035).
const QTYPE_A: u16 = 1;
/// DNS record type `AAAA` (RFC 3596).
const QTYPE_AAAA: u16 = 28;
/// DNS record type `PTR` (RFC 1035).
const QTYPE_PTR: u16 = 12;
/// Time allowed for one OS reverse lookup (the fallback); it routinely takes well over
/// [`DNS_LOOKUP_TIMEOUT`].
const OS_REVERSE_TIMEOUT: Duration = Duration::from_secs(15);

/// Rolling transaction-id counter for raw DNS queries (wraps naturally at `u16::MAX`).
/// Responses are matched on id, and every query uses its own connected socket, so collisions
/// after wrap-around are harmless.
static DNS_TX_ID: AtomicU16 = AtomicU16::new(1);

/// Configuration for parallel TLS:443 probing and DNS rate-limiting.
#[derive(Debug, Clone, Copy)]
pub struct TlsProbeConfig {
    /// Maximum number of endpoints probed at the same time (`--tls-concurrency`).
    pub concurrency: usize,
    /// Overall budget for one endpoint's connect + handshake (`--tls-timeout-ms`).
    pub timeout: Duration,
    /// Emit extra progress lines on stderr.
    pub verbose: bool,
}

/// Configuration for paced DNS resolution of Azure Front Door origin hostnames
/// (also reused for Application Gateway backend FQDNs).
#[derive(Debug, Clone, Copy)]
pub struct OriginDnsConfig {
    /// Maximum number of hostnames resolved at the same time (pacing still applies on top).
    pub concurrency: usize,
    /// When `true` no DNS is performed and rows are marked `Skipped`.
    pub skip_dns: bool,
    /// Emit extra progress lines on stderr.
    pub verbose: bool,
}

/// DNS rate limiter without bursts: it hands out slots `1s / qps` apart, and each caller reserves
/// the next free one and sleeps until it is due.
struct DnsPacer {
    /// Spacing between two consecutive slots.
    interval: Duration,
    /// Earliest instant the next caller may fire. A std mutex is enough: it is only held for a
    /// few instructions and never across an `.await`.
    next_slot: Mutex<Instant>,
    /// Number of slots handed out (reported by [`RunDns::print_stats`]).
    attempts: AtomicUsize,
}

impl DnsPacer {
    /// Creates a pacer allowing `qps` slots per second (`0` is treated as `1`).
    fn new(qps: usize) -> Self {
        let qps = qps.max(1) as u64;
        let interval = Duration::from_nanos(1_000_000_000 / qps);
        Self {
            interval,
            next_slot: Mutex::new(Instant::now()),
            attempts: AtomicUsize::new(0),
        }
    }

    /// Reserves the next free slot and sleeps until it is due.
    async fn acquire_slot(&self) {
        // Reserve under the lock, sleep outside it so waiters do not serialize on the lock.
        let slot = {
            let mut next = self
                .next_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let slot = (*next).max(Instant::now());
            *next = slot + self.interval;
            slot
        };

        // Skipped when already due: even a zero sleep can wait for the next timer tick.
        if slot > Instant::now() {
            tokio::time::sleep_until(slot.into()).await;
        }
        self.attempts.fetch_add(1, Ordering::Relaxed);
    }
}

/// Successful DNS answer cached for the run.
#[derive(Clone)]
struct DnsLookup {
    /// Resolved addresses, IPv4 first for OS lookups (see [`resolve_with_pacing_and_retry`]).
    ips: Vec<IpAddr>,
    /// UTC ISO-8601 time the lookup finished (shown in the Front Door origins sheet).
    resolved_at: String,
}

/// One cache slot: the `OnceCell` lets concurrent callers for the same host await a single
/// in-flight lookup instead of each issuing their own.
type DnsEntry = Arc<OnceCell<Result<DnsLookup, String>>>;

/// Lookup rate of the recovery pass for a given `--dns-qps`.
fn recovery_qps(qps: usize) -> usize {
    DNS_RECOVERY_QPS.min(qps)
}

/// The run-scoped, paced DNS resolver shared by every stage. Callers do not pass IP literals to
/// it for forward lookups, and ports are applied after lookup.
pub struct RunDns {
    /// The user-configured `--dns-qps` (also printed in verbose output).
    qps: usize,
    /// Pacer for the bulk wave and reverse lookups (full `--dns-qps`).
    normal: DnsPacer,
    /// Slower pacer for the recovery pass (see [`recovery_qps`]).
    recovery: DnsPacer,
    /// Run-scoped cache keyed by lowercase hostname. Locked only for map operations, never
    /// across an `.await`.
    entries: Mutex<HashMap<String, DnsEntry>>,
    /// How many lookups were answered by an existing (finished or in-flight) entry.
    reused: AtomicUsize,
}

impl RunDns {
    /// Creates an empty run-scoped resolver paced at `qps` lookups per second.
    pub fn new(qps: usize) -> Self {
        Self {
            qps,
            normal: DnsPacer::new(qps),
            recovery: DnsPacer::new(recovery_qps(qps)),
            entries: Mutex::new(HashMap::new()),
            reused: AtomicUsize::new(0),
        }
    }

    /// Reverse-resolves `ip`: its lowercase PTR host name, or `None` when it has none.
    ///
    /// The [`PUBLIC_DNS_SERVERS`] are asked first. A direct query tells "no record" apart from a
    /// lost or slow answer, which the OS resolver does not do within a short timeout, so the
    /// latter can be retried instead of being mistaken for a missing record. It also spares a
    /// local resolver that rate-limits. The OS resolver is the fallback when neither server can
    /// be reached (e.g. UDP 53 blocked). Not cached: the caller asks for each address once.
    pub async fn reverse_lookup(&self, ip: Ipv4Addr) -> Option<String> {
        let [a, b, c, d] = ip.octets();
        let name = format!("{d}.{c}.{b}.{a}.in-addr.arpa");
        for backoff in [Duration::ZERO, DNS_RETRY_BACKOFFS[0]] {
            tokio::time::sleep(backoff).await;
            for server in PUBLIC_DNS_SERVERS {
                match query_public_dns(&name, server, QTYPE_PTR, &self.normal).await {
                    DnsPacketResult::Pointer(host) => return host,
                    DnsPacketResult::NxDomain => return None,
                    DnsPacketResult::Addresses(_) | DnsPacketResult::TransientError => {}
                }
            }
        }

        self.normal.acquire_slot().await;
        let lookup = tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip.into()));
        match tokio::time::timeout(OS_REVERSE_TIMEOUT, lookup).await {
            Ok(Ok(Ok(name))) => normalize_fqdn(&name),
            _ => None,
        }
    }

    /// Resolves `host`, sharing the cached/in-flight answer when one exists. With
    /// `recovery == true` the slower recovery pacer and the public-DNS-first strategy are used.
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

    /// Cache core: runs `resolve` at most once per hostname at a time, and drops failed entries
    /// so a later call (e.g. the recovery pass) can try again.
    async fn lookup_with(
        &self,
        host: &str,
        resolve: impl AsyncFnOnce() -> Result<Vec<IpAddr>, String>,
    ) -> Result<DnsLookup, String> {
        // Hostnames are case-insensitive: `Example.com` and `example.com` share a slot.
        let host = host.to_ascii_lowercase();
        let entry = match self
            .entries
            .lock()
            .expect("DNS cache lock poisoned")
            .entry(host.clone())
        {
            Entry::Occupied(slot) => {
                self.reused.fetch_add(1, Ordering::Relaxed);
                Arc::clone(slot.get())
            }
            Entry::Vacant(slot) => Arc::clone(slot.insert(DnsEntry::default())),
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
            // Existing waiters share this failure; a later lookup may retry it. Only remove the
            // slot if it is still *our* entry (another caller may already have replaced it).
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

    /// Prints one stderr line summarising pacer usage (the "primary" count includes reverse
    /// lookups) and cache reuse for the whole run.
    pub fn print_stats(&self) {
        eprintln!(
            "[dns] {} primary lookup attempt(s), {} recovery query/lookup attempt(s), {} cached or in-flight result(s) reused",
            self.normal.attempts.load(Ordering::Relaxed),
            self.recovery.attempts.load(Ordering::Relaxed),
            self.reused.load(Ordering::Relaxed),
        );
    }
}

/// Raw certificate chain and verification verdict recorded during the TLS handshake.
#[derive(Debug)]
struct CapturedChain {
    /// DER bytes of the leaf (index 0) followed by the intermediates as sent by the server.
    certs: Vec<Vec<u8>>,
    /// Human-readable status derived from WebPKI verification (e.g. `Valid`, `Cert Expired`).
    status: &'static str,
    /// Extra explanation when `status` is not `Valid`.
    verify_details: Option<String>,
}

/// Wraps the real WebPKI verifier to record its verdict while letting the handshake complete, so
/// expired, self-signed or mismatched chains are still captured.
///
/// One instance per probe, because `captured` is that probe's private result slot.
#[derive(Debug)]
struct CapturingCertVerifier {
    /// The real verifier (shared by all probes; built once from the bundled root store).
    inner: Arc<WebPkiServerVerifier>,
    /// Set by `verify_server_cert` with the chain and verdict of this probe's handshake.
    captured: Arc<OnceLock<CapturedChain>>,
}

impl ServerCertVerifier for CapturingCertVerifier {
    /// Runs the real WebPKI verification and stores its verdict in `captured`, but *always*
    /// reports success to `rustls` so broken certificates can be reported.
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let verify_res = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );

        // Copy the DER out of the borrowed handshake buffers so the chain outlives the handshake.
        let certs = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|cert| cert.as_ref().to_vec())
            .collect();

        let (status, verify_details) = match verify_res {
            Ok(_) => ("Valid", None),
            Err(err) => classify_cert_error(&err),
        };

        // A handshake verifies the server certificate once, so the slot is always free here.
        let _ = self.captured.set(CapturedChain {
            certs,
            status,
            verify_details,
        });

        Ok(ServerCertVerified::assertion())
    }

    // The signature checks below are delegated unchanged, so they stay strict.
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

/// How an endpoint is inspected, derived from its port specification
/// (see [`select_probe_mode`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ProbeMode {
    /// Endpoint speaks implicit TLS on `port` (443, Redis 6380, Redis Enterprise 10000,
    /// MongoDB vCore 10260, Service Fabric 19080, or alt-HTTPS 8443/4443/9443).
    Tls(u16),
    /// Endpoint exposes non-TLS / STARTTLS TCP port(s) -> skip TLS and run a fast TCP connect probe.
    TcpReach(u16),
    /// Endpoint exposes only UDP port(s) (e.g. IPSec VPN Gateway) -> TCP/TLS probe not applicable.
    UdpOnly,
}

/// Identity of one unique probe. Records that share the same key share one network probe.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProbeKey {
    /// Hostname or IP to connect to.
    connect_host: String,
    /// SNI / hostname to verify against. It differs from `connect_host` only when a promoted
    /// IP-only record is re-verified with the name found in its certificate.
    server_name: String,
    /// Which kind of probe to run, and on which port.
    mode: ProbeMode,
}

/// Run-wide probe settings, shared by every probe task through one `Arc`.
struct ProbeContext {
    /// Shared run-scoped, paced DNS resolver and cache.
    dns: Arc<RunDns>,
    /// TLS crypto backend (`ring`).
    crypto_provider: Arc<CryptoProvider>,
    /// WebPKI verifier over the bundled Mozilla root store (built once, wrapped per probe).
    webpki_verifier: Arc<WebPkiServerVerifier>,
    /// Per-endpoint connect + handshake budget (DNS time is *not* included).
    timeout: Duration,
}

/// Builds the `ring` crypto provider, used instead of `aws-lc-rs` to avoid CMake/NASM build
/// requirements on Windows. `rustls` deprecated this constructor (no post-quantum key exchange),
/// but it is the only public one for the ring provider.
fn ring_crypto_provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Probes every unique endpoint across `records` (TLS with certificate capture, or plain TCP
/// reachability, per [`select_probe_mode`]) and writes the outcome to `ExposureRecord::tls`.
///
/// IP-only records whose certificate reveals a public hostname are then promoted to FQDN records
/// (see [`promote_ip_only_records_from_certs`]). Does nothing for an empty slice.
pub async fn probe_records(records: &mut [ExposureRecord], cfg: TlsProbeConfig, dns: &Arc<RunDns>) {
    if records.is_empty() {
        return;
    }

    let started = Instant::now();
    let crypto_provider = ring_crypto_provider();
    // The root store and verifier are comparatively expensive, so they are built only once.
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let webpki_verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(root_store),
        Arc::clone(&crypto_provider),
    )
    .build()
    .expect("valid built-in WebPKI root store");

    let ctx = Arc::new(ProbeContext {
        dns: Arc::clone(dns),
        crypto_provider,
        webpki_verifier,
        timeout: cfg.timeout,
    });

    // Records sharing a key share one probe; UDP-only keys are never probed.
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

    // Bulk wave.
    let mut results: HashMap<ProbeKey, TlsProbeResult> = HashMap::with_capacity(unique_count);
    let mut completed = 0usize;
    probe_all(unique_targets, &ctx, cfg.concurrency, false, |key, res| {
        results.insert(key, res);
        completed += 1;
        if cfg.verbose && completed.is_multiple_of(500) {
            eprintln!(
                "[tls] Progress: {completed}/{unique_count} target(s) in {:.2}s",
                started.elapsed().as_secs_f64()
            );
        }
    })
    .await;

    // DNS recovery pass: a `DNS Not Found` may be a router rate limiter or a negative cache, so
    // after a quiet window only those targets are checked again, against public DNS first.
    let dns_failed_keys: Vec<ProbeKey> = results
        .iter()
        .filter(|(_, res)| res.status == "DNS Not Found")
        .map(|(k, _)| k.clone())
        .collect();
    if !dns_failed_keys.is_empty() {
        let failed_total = dns_failed_keys.len();
        if cfg.verbose {
            eprintln!(
                "[tls] Waiting {}s then verifying {failed_total} unresolved DNS target(s) against public DNS at {} qps...",
                DNS_RECOVERY_COOLDOWN.as_secs(),
                recovery_qps(dns.qps)
            );
        }
        tokio::time::sleep(DNS_RECOVERY_COOLDOWN).await;

        // Recovery results replace the bulk-wave failures, including their error message.
        let mut recovered = 0usize;
        probe_all(dns_failed_keys, &ctx, cfg.concurrency, true, |key, res| {
            if res.status != "DNS Not Found" {
                recovered += 1;
            }
            results.insert(key, res);
        })
        .await;
        let unresolved = failed_total.saturating_sub(recovered);
        if recovered > 0 || cfg.verbose {
            eprintln!(
                "DNS verification pass: recovered {recovered}, {unresolved} still unresolved."
            );
        }
    }

    // Copy each probe result onto every record that shares its key.
    for (rec, key) in records.iter_mut().zip(record_keys) {
        rec.tls = Some(match key {
            Some(key) if key.mode == ProbeMode::UdpOnly => status_result(
                "Not Applicable (UDP Only)",
                format!(
                    "UDP-only endpoint ({}); TCP/TLS probe skipped",
                    rec.port.as_deref().unwrap_or("UDP")
                ),
            ),
            // A result is missing only if its probe task panicked.
            Some(key) => results.get(&key).cloned().unwrap_or_else(|| {
                status_result("TLS Handshake Failed", "probe task missing".to_owned())
            }),
            None => status_result(
                "Wildcard (Not Probed)",
                "Wildcard hostname without an associated Public IP".to_owned(),
            ),
        });
    }

    let promoted = promote_ip_only_records_from_certs(records, &ctx, cfg.concurrency).await;

    // Summary counters are per *record* (not per unique target), matching the report rows.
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

/// Probes `keys` through the bounded pool, handing each result to `on_result` as it completes.
/// `recovery` selects the recovery-pass DNS behaviour.
async fn probe_all(
    keys: impl IntoIterator<Item = ProbeKey>,
    ctx: &Arc<ProbeContext>,
    concurrency: usize,
    recovery: bool,
    mut on_result: impl FnMut(ProbeKey, TlsProbeResult),
) {
    run_bounded(
        keys,
        concurrency,
        |key| {
            let ctx = Arc::clone(ctx);
            async move {
                let res = probe_one(&key, &ctx, recovery).await;
                (key, res)
            }
        },
        |(key, res)| on_result(key, res),
    )
    .await;
}

/// Resolves all unique Front Door origin hostnames (see [`resolve_host_batch`]) and fills the
/// origin IP, status and timestamp columns.
///
/// Row outcomes (`origin_resolution_status`, with an optional ` [private link note]` suffix):
/// - literal IP origin -> `Direct IP` or `Direct IP (IPv6 omitted)` (no DNS, `origin_fqdn`
///   cleared);
/// - `--skip-origin-dns` -> `Skipped`;
/// - answered -> `Resolved` + comma-joined IPv4 addresses, or `Unresolved (No IPv4 records)`;
/// - otherwise `Unresolved (NXDOMAIN | No A/AAAA records | Timeout)` or plain `Unresolved`.
///
/// Rows without a usable `raw_origin_target` are left untouched.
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

    // Pass 1: settle IP literals and collect the unique hostnames.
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
            // IPv6 is never reported: a literal IPv6 origin shows no address.
            let (address, status) = match ip {
                IpAddr::V4(v4) => (Some(v4.to_string()), "Direct IP"),
                IpAddr::V6(_) => (None, "Direct IP (IPv6 omitted)"),
            };
            row.origin_fqdn = None;
            row.origin_ip = address;
            row.origin_resolution_status =
                with_private_link_note(status, row.private_link_note.as_deref());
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
    let outcomes = resolve_host_batch(unique_hosts, cfg, dns, "Front Door origin").await;

    let resolved_ok = outcomes.values().filter(|(res, _)| res.is_ok()).count();
    let unresolved_count = outcomes.len() - resolved_ok;

    // Pass 2: write each hostname's outcome back to every row that references it.
    for row in fd_routes.iter_mut() {
        let Some((res, finished_at)) = row.origin_fqdn.as_ref().and_then(|h| outcomes.get(h))
        else {
            continue;
        };
        let (resolved_at, addresses, status) = match res {
            Ok(lookup) => {
                let ipv4 = dedup_resolved_ips(&lookup.ips);
                let (addresses, status) = if ipv4.is_empty() {
                    // The name only answered with IPv6 addresses, which are not reported.
                    (None, "Unresolved (No IPv4 records)")
                } else {
                    (Some(ipv4.join(", ")), "Resolved")
                };
                (&lookup.resolved_at, addresses, status)
            }
            // Failed lookups carry no cached timestamp, so stamp the attempt time.
            Err(err) => (finished_at, None, classify_origin_dns_error(err)),
        };
        row.resolved_at_utc = Some(resolved_at.clone());
        row.origin_ip = addresses;
        row.origin_resolution_status =
            with_private_link_note(status, row.private_link_note.as_deref());
    }

    eprintln!(
        "Resolved {unique_count} unique Front Door origin hostname(s) in {:.2}s ({resolved_ok} resolved, {unresolved_count} unresolved).",
        started.elapsed().as_secs_f64()
    );
}

/// Per-hostname outcome of [`resolve_host_batch`]: the lookup result plus the UTC time the
/// lookup finished (used as the row timestamp for failures, which have no cached timestamp).
type HostOutcomes = HashMap<String, (Result<DnsLookup, String>, String)>;

/// Resolves a set of hostnames with bounded concurrency, then retries failures after a quiet
/// window, against public DNS first, so router rate limits or negative caches do not cause false
/// "unresolved" rows.
///
/// Shared by Front Door origins and Application Gateway backend FQDNs; names already resolved in
/// this run come from the [`RunDns`] cache. `label` is only used in verbose log lines.
async fn resolve_host_batch(
    hosts: HashSet<String>,
    cfg: OriginDnsConfig,
    dns: &Arc<RunDns>,
    label: &str,
) -> HostOutcomes {
    let unique_count = hosts.len();
    if cfg.verbose {
        eprintln!(
            "[origin-dns] Resolving {unique_count} unique {label} hostname(s) (concurrency={}, dns_qps={})...",
            cfg.concurrency, dns.qps
        );
    }

    let mut outcomes: HostOutcomes = HashMap::with_capacity(unique_count);
    lookup_all(hosts, cfg.concurrency, dns, false, &mut outcomes).await;

    // Recovery pass: failures are not cached, so they are queried again and replaced.
    let failed_hosts: Vec<String> = outcomes
        .iter()
        .filter(|(_, (res, _))| res.is_err())
        .map(|(h, _)| h.clone())
        .collect();
    if !failed_hosts.is_empty() {
        if cfg.verbose {
            eprintln!(
                "[origin-dns] Waiting {}s then verifying {} unresolved {label}(s) via public DNS at {} qps...",
                DNS_RECOVERY_COOLDOWN.as_secs(),
                failed_hosts.len(),
                recovery_qps(dns.qps)
            );
        }
        tokio::time::sleep(DNS_RECOVERY_COOLDOWN).await;
        lookup_all(failed_hosts, cfg.concurrency, dns, true, &mut outcomes).await;
    }

    outcomes
}

/// Looks `hosts` up through the bounded pool and records each outcome, replacing earlier ones.
async fn lookup_all(
    hosts: impl IntoIterator<Item = String>,
    concurrency: usize,
    dns: &Arc<RunDns>,
    recovery: bool,
    outcomes: &mut HostOutcomes,
) {
    run_bounded(
        hosts,
        concurrency,
        |host| {
            let dns = Arc::clone(dns);
            async move {
                let res = dns.lookup(&host, recovery).await;
                (host, res, current_utc_iso8601())
            }
        },
        |(host, res, ts)| {
            outcomes.insert(host, (res, ts));
        },
    )
    .await;
}

/// Resolves the FQDN members of Application Gateway backend pools behind Front Door origins and
/// completes the `Final Backend IP` columns (literal and NIC IPs need no DNS).
///
/// Only hostnames that resolved are handed to [`appgw_chain::finalize_backend_ips`]; the rest
/// (and everything when `--skip-origin-dns` is set) are reported by that function as
/// unresolved/skipped.
pub async fn resolve_appgw_backends(
    fd_routes: &mut [FrontDoorRouteRecord],
    cfg: OriginDnsConfig,
    dns: &Arc<RunDns>,
) {
    let hosts: HashSet<String> = fd_routes
        .iter()
        .flat_map(|r| r.appgw.pending_fqdns.iter().cloned())
        .collect();

    let mut resolved: HashMap<String, Vec<String>> = HashMap::new();
    if !cfg.skip_dns && !hosts.is_empty() {
        let started = Instant::now();
        let unique_count = hosts.len();
        let outcomes = resolve_host_batch(hosts, cfg, dns, "Application Gateway backend").await;
        resolved = outcomes
            .into_iter()
            .filter_map(|(host, (res, _))| Some((host, dedup_resolved_ips(&res.ok()?.ips))))
            .collect();
        eprintln!(
            "Resolved {unique_count} unique Application Gateway backend hostname(s) in {:.2}s ({} resolved, {} unresolved).",
            started.elapsed().as_secs_f64(),
            resolved.len(),
            unique_count - resolved.len()
        );
    }

    for row in fd_routes.iter_mut() {
        if row.appgw.gateway_name.is_some() {
            appgw_chain::finalize_backend_ips(&mut row.appgw, &resolved, cfg.skip_dns);
        }
    }
}

/// Renders resolved addresses for the report: **IPv4 only** (IPv6 would mostly add CDN noise),
/// sorted and de-duplicated so the column is stable between runs.
fn dedup_resolved_ips(addrs: &[IpAddr]) -> Vec<String> {
    let mut ips: Vec<String> = addrs
        .iter()
        .filter(|a| a.is_ipv4())
        .map(IpAddr::to_string)
        .collect();
    ips.sort();
    ips.dedup();
    ips
}

/// Maps a raw DNS error message (from either the OS resolver or the public-DNS path) to the
/// short status label used in the Front Door origins sheet.
fn classify_origin_dns_error(err: &str) -> &'static str {
    let lower = err.to_ascii_lowercase();
    if lower.contains("nxdomain") {
        "Unresolved (NXDOMAIN)"
    } else if lower.contains("no public a or aaaa records") {
        "Unresolved (No A/AAAA records)"
    } else if lower.contains("timed out") {
        "Unresolved (Timeout)"
    } else {
        "Unresolved"
    }
}

/// Appends ` [note]` to `status` when a non-blank Private Link note exists.
fn with_private_link_note(status: &str, pl_note: Option<&str>) -> String {
    match pl_note.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pl) => format!("{status} [{pl}]"),
        None => status.to_owned(),
    }
}

/// Current time as `YYYY-MM-DDTHH:MM:SSZ`.
fn current_utc_iso8601() -> String {
    format_unix_utc(OffsetDateTime::now_utc().unix_timestamp())
}

/// An IP-only record to be renamed after a hostname found in its certificate.
struct Promotion {
    /// Position of the record in the slice.
    index: usize,
    /// Hostname that becomes the record's endpoint.
    fqdn: String,
    /// Other usable certificate names, noted in `details`.
    alt_sans: Vec<String>,
    /// Probe that validates the certificate against `fqdn`; `None` when it cannot be run.
    reverify: Option<ProbeKey>,
}

/// Promotes `PublicIpFallback` records whose certificate carries a public DNS hostname, and
/// re-verifies TLS against the known IP with that name as SNI (no DNS involved).
///
/// For each promoted record: `endpoint`/`fqdn` become the chosen name, `fqdn_source` is set to
/// `tls_cert_san`, the `no_fqdn_found` marker is dropped from `details`, up to four further
/// certificate names are appended as `cert_alt_sans=...`, and `tls` is replaced by the
/// re-verified result. Wildcard names are promoted but not re-verified. Returns the number of
/// promoted records.
async fn promote_ip_only_records_from_certs(
    records: &mut [ExposureRecord],
    ctx: &Arc<ProbeContext>,
    concurrency: usize,
) -> usize {
    let mut promotions = Vec::new();
    for (index, rec) in records.iter().enumerate() {
        if rec.endpoint_kind != EndpointKind::PublicIpFallback {
            continue;
        }
        let Some(ref tls) = rec.tls else {
            continue;
        };
        let Some((fqdn, alt_sans)) = pick_primary_cert_fqdn(&tls.cert_dns_names) else {
            continue;
        };
        // For IP-only records without a Public IP the endpoint is the address itself. Anything
        // that is not an IP literal is skipped so promotion never triggers DNS.
        let ip = rec.public_ip.as_deref().unwrap_or(&rec.endpoint).trim();
        if ip.parse::<IpAddr>().is_err() {
            continue;
        }

        // A wildcard cannot be used as SNI, and only TLS ports can be re-verified.
        let reverify = match select_probe_mode(rec.port.as_deref(), &rec.resource_type) {
            mode @ ProbeMode::Tls(_) if !fqdn.starts_with("*.") => Some(ProbeKey {
                connect_host: ip.to_owned(),
                server_name: fqdn.clone(),
                mode,
            }),
            _ => None,
        };

        promotions.push(Promotion {
            index,
            fqdn,
            alt_sans,
            reverify,
        });
    }

    let targets: HashSet<ProbeKey> = promotions
        .iter()
        .filter_map(|p| p.reverify.clone())
        .collect();
    let mut reverified = HashMap::with_capacity(targets.len());
    probe_all(targets, ctx, concurrency, false, |key, res| {
        reverified.insert(key, res);
    })
    .await;

    let promoted = promotions.len();
    for promotion in promotions {
        let rec = &mut records[promotion.index];
        rec.endpoint = promotion.fqdn.clone();
        rec.endpoint_kind = EndpointKind::Fqdn;
        rec.fqdn = Some(promotion.fqdn);
        rec.fqdn_source = Some("tls_cert_san".to_owned());

        let kept = rec.details.take().map(|d| {
            d.split(", ")
                .filter(|part| *part != "no_fqdn_found")
                .collect::<Vec<_>>()
                .join(", ")
        });
        let san_note = (!promotion.alt_sans.is_empty())
            .then(|| format!("cert_alt_sans={}", promotion.alt_sans.join(";")));
        let details: Vec<String> = kept
            .into_iter()
            .chain(san_note)
            .filter(|s| !s.is_empty())
            .collect();
        rec.details = (!details.is_empty()).then(|| details.join(", "));

        if let Some(new_tls) = promotion.reverify.and_then(|key| reverified.get(&key)) {
            rec.tls = Some(new_tls.clone());
        }
    }

    promoted
}

/// Picks the best public hostname among the certificate's DNS names (a concrete name is preferred
/// over a wildcard) and returns it with up to four of the other usable names.
fn pick_primary_cert_fqdn(dns_names: &[String]) -> Option<(String, Vec<String>)> {
    let valid: Vec<&str> = dns_names
        .iter()
        .map(String::as_str)
        .filter(|name| is_usable_public_cert_hostname(name))
        .collect();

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

/// Returns `true` for certificate names (already normalized by [`extract_leaf_dns_names`]) that
/// look like public DNS names: dotted, without spaces, not an IP literal, not under a private
/// suffix, and not an Azure-wide wildcard that says nothing about the endpoint.
fn is_usable_public_cert_hostname(name: &str) -> bool {
    name.contains('.')
        && !name.contains(' ')
        && name.parse::<IpAddr>().is_err()
        && ![".local", ".internal", ".lan", ".localdomain", ".corp"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
        && name != "*.azureedge.net"
        && name != "*.azurefd.net"
}

/// Derives the unique probe identity for a record, or `None` when there is nothing to probe
/// (empty endpoint, or a wildcard hostname without an associated Public IP).
fn build_probe_key(rec: &ExposureRecord) -> Option<ProbeKey> {
    let ep = rec.endpoint.trim();
    if ep.is_empty() {
        return None;
    }
    let mode = select_probe_mode(rec.port.as_deref(), &rec.resource_type);

    // A wildcard (e.g. `*.contoso.com`) cannot be resolved, so its Public IP is probed directly
    // to capture the presented chain.
    let host = if ep.starts_with("*.") {
        rec.public_ip
            .as_deref()
            .map(str::trim)
            .filter(|ip| !ip.is_empty())?
    } else {
        ep
    };

    Some(ProbeKey {
        connect_host: host.to_owned(),
        server_name: host.to_owned(),
        mode,
    })
}

/// Chooses between a TLS probe, a plain TCP reachability probe and UDP-only for a record.
///
/// `port_spec` is the comma-separated list stored on the record (`TCP:443, UDP:500`, `TCP:80-500`,
/// `ANY:*`, or bare ports meaning TCP). Precedence: TLS on 443 if any entry covers it (or `*`);
/// else the first known implicit-TLS port; else the first TCP port (reachability only); else
/// UDP-only. A missing or unparseable spec means TLS on 443.
fn select_probe_mode(port_spec: Option<&str>, resource_type: &str) -> ProbeMode {
    let Some(spec) = port_spec.map(str::trim).filter(|s| !s.is_empty()) else {
        return ProbeMode::Tls(443);
    };

    let mut first_tls_port: Option<u16> = None;
    let mut first_tcp_port: Option<u16> = None;
    let mut saw_udp = false;

    for token in spec.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        // Tokens look like `PROTO:PORT[-PORT]`; a bare port is assumed to be TCP.
        let (proto, port_part) = match token.split_once(':') {
            Some((p, rest)) => (p.trim(), rest.trim()),
            None => ("TCP", token),
        };

        if proto.eq_ignore_ascii_case("UDP") {
            saw_udp = true;
            continue;
        }
        if !proto.eq_ignore_ascii_case("TCP") && !proto.eq_ignore_ascii_case("ANY") {
            continue;
        }

        if port_part == "*" {
            return ProbeMode::Tls(443);
        }
        if let Some((start_s, end_s)) = port_part.split_once('-') {
            // A range containing 443 is probed on 443; otherwise remember its first port.
            if let (Ok(start), Ok(end)) =
                (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>())
            {
                if (start..=end).contains(&443) {
                    return ProbeMode::Tls(443);
                }
                first_tcp_port = first_tcp_port.or((start > 0).then_some(start));
            }
        } else if let Ok(p) = port_part.parse::<u16>() {
            if p == 443 {
                return ProbeMode::Tls(443);
            }
            if is_known_implicit_tls_port(p, resource_type) {
                first_tls_port = first_tls_port.or(Some(p));
            }
            first_tcp_port = first_tcp_port.or((p > 0).then_some(p));
        }
    }

    match (first_tls_port, first_tcp_port) {
        (Some(p), _) => ProbeMode::Tls(p),
        (None, Some(p)) => ProbeMode::TcpReach(p),
        (None, None) if saw_udp => ProbeMode::UdpOnly,
        (None, None) => ProbeMode::Tls(443),
    }
}

/// Returns `true` for non-443 ports that speak TLS directly on connect (unlike plaintext, SSH or
/// STARTTLS-style protocols such as SQL, PostgreSQL and MySQL).
fn is_known_implicit_tls_port(port: u16, resource_type: &str) -> bool {
    let is_type = |name: &str| resource_type.eq_ignore_ascii_case(name);
    match port {
        // Alternative HTTPS ports are accepted for every resource type.
        8443 | 4443 | 9443 => true,
        6380 => is_type("microsoft.cache/redis"),
        10000 => is_type("microsoft.cache/redisenterprise"),
        10260 => is_type("microsoft.documentdb/mongoclusters"),
        19080 => is_type("microsoft.servicefabric/clusters"),
        _ => false,
    }
}

/// Resolves `host` to addresses (IPv4 before IPv6), or returns a human-readable error.
///
/// - **Recovery mode**: asks public resolvers over UDP first ([`resolve_via_public_udp_dns`]) and
///   only falls back to the OS resolver when they give no conclusive answer.
/// - **OS resolver** ([`os_lookup_ipv4_first`]): every attempt takes a `pacer` slot, is bounded by
///   [`DNS_LOOKUP_TIMEOUT`] and is retried on the [`DNS_RETRY_BACKOFFS`] schedule. In the bulk
///   wave a "not found" answer is retried only once, because it is usually genuine and the
///   recovery pass checks it again.
async fn resolve_with_pacing_and_retry(
    host: &str,
    pacer: &DnsPacer,
    recovery_mode: bool,
) -> Result<Vec<IpAddr>, String> {
    // Direct queries bypass router DNS caps and the Windows DNS client's negative cache.
    if recovery_mode {
        match resolve_via_public_udp_dns(host, pacer).await {
            PublicDnsOutcome::Resolved(addrs) => return Ok(addrs),
            PublicDnsOutcome::AuthoritativeNotFound(msg) => return Err(msg),
            // E.g. outbound UDP:53 blocked: fall through to the OS resolver.
            PublicDnsOutcome::Unavailable => {}
        }
    }

    let mut attempt = 0usize;
    loop {
        pacer.acquire_slot().await;

        let lookup = tokio::time::timeout(DNS_LOOKUP_TIMEOUT, os_lookup_ipv4_first(host)).await;
        let (err_msg, is_nxdomain) = match lookup {
            Ok(Ok(list)) if !list.is_empty() => return Ok(list),
            Ok(Ok(_)) => ("DNS returned no addresses".to_owned(), true),
            Ok(Err(failure)) => (failure.message, failure.not_found),
            Err(_) => ("DNS lookup timed out".to_owned(), false),
        };

        let max_retries = if is_nxdomain && !recovery_mode {
            1
        } else {
            DNS_RETRY_BACKOFFS.len()
        };
        if attempt >= max_retries {
            return Err(err_msg);
        }
        tokio::time::sleep(DNS_RETRY_BACKOFFS[attempt]).await;
        attempt += 1;
    }
}

/// Failure of one OS-resolver lookup.
struct OsLookupFailure {
    /// Human-readable resolver error.
    message: String,
    /// `true` when the resolver said the name does not exist at all (NXDOMAIN / "no such host").
    not_found: bool,
}

/// `AF_INET`: the same value on Windows and every Unix, used as the `getaddrinfo` family hint.
const AF_INET: i32 = 2;

/// Resolves `host` through the OS resolver asking for **IPv4 (`A`) records only**.
///
/// Without a family hint `getaddrinfo` sends both an `A` and an `AAAA` query, and IPv6 is not
/// reported, so the hint halves the wire traffic. Only when the name exists without an `A` record
/// is the lookup repeated unrestricted, so IPv6-only hosts are still found; that fallback takes no
/// extra pacer slot. NXDOMAIN skips it: such a name has no `AAAA` record either.
async fn os_lookup_ipv4_first(host: &str) -> Result<Vec<IpAddr>, OsLookupFailure> {
    let owned = host.to_owned();
    let v4_only = tokio::task::spawn_blocking(move || {
        let hints = dns_lookup::AddrInfoHints {
            address: AF_INET,
            ..dns_lookup::AddrInfoHints::default()
        };
        dns_lookup::getaddrinfo(Some(&owned), None, Some(hints)).map(|iter| {
            iter.filter_map(Result::ok)
                .map(|info| info.sockaddr.ip())
                .collect::<Vec<IpAddr>>()
        })
    })
    .await
    .map_err(|e| OsLookupFailure {
        message: format!("resolver task failed: {e}"),
        not_found: false,
    })?;

    match v4_only {
        Ok(list) if !list.is_empty() => Ok(list),
        Err(err) if !matches!(err.kind(), dns_lookup::LookupErrorKind::NoData) => {
            Err(OsLookupFailure {
                not_found: matches!(err.kind(), dns_lookup::LookupErrorKind::NoName),
                message: std::io::Error::from(err).to_string(),
            })
        }
        // The name exists without an A record (or the answer was empty).
        _ => os_lookup_any_family(host).await,
    }
}

/// Fallback lookup without a family restriction (`A` + `AAAA`), IPv4 addresses first.
async fn os_lookup_any_family(host: &str) -> Result<Vec<IpAddr>, OsLookupFailure> {
    match tokio::net::lookup_host((host, 0)).await {
        Ok(addrs) => {
            let mut list: Vec<IpAddr> = addrs.map(|addr| addr.ip()).collect();
            // IPv4 first, to avoid IPv6 connect timeouts on IPv4-only networks.
            list.sort_by_key(IpAddr::is_ipv6);
            Ok(list)
        }
        Err(err) => Err(OsLookupFailure {
            // 11001 is Windows' WSAHOST_NOT_FOUND ("no such host"); it never matches elsewhere.
            not_found: err.raw_os_error() == Some(11001),
            message: err.to_string(),
        }),
    }
}

/// Verdict of the direct public-DNS check, distinguishing "the world says no" from "could not ask".
#[derive(Debug, PartialEq, Eq)]
enum PublicDnsOutcome {
    /// At least one `A`/`AAAA` address was returned.
    Resolved(Vec<IpAddr>),
    /// A resolver answered definitively that nothing exists (NXDOMAIN, or empty `A` and `AAAA`
    /// answers); carries the message surfaced as the error.
    AuthoritativeNotFound(String),
    /// No conclusive answer (packet loss, SERVFAIL/REFUSED, truncation, UDP:53 blocked, ...).
    Unavailable,
}

/// Queries [`PUBLIC_DNS_SERVERS`] over UDP until one answers conclusively.
///
/// One round over both servers per [`DNS_RETRY_BACKOFFS`] step, backing off between rounds (the
/// last step is not slept). Every query takes its own pacer slot.
async fn resolve_via_public_udp_dns(host: &str, pacer: &DnsPacer) -> PublicDnsOutcome {
    for (round, &backoff) in DNS_RETRY_BACKOFFS.iter().enumerate() {
        for &server in &PUBLIC_DNS_SERVERS {
            // `AAAA` is only asked when `A` settles nothing: empty (possibly IPv6-only) or failed.
            let a = query_public_dns(host, server, QTYPE_A, pacer).await;
            let settled = match &a {
                DnsPacketResult::Addresses(list) => !list.is_empty(),
                DnsPacketResult::NxDomain => true,
                DnsPacketResult::TransientError | DnsPacketResult::Pointer(_) => false,
            };
            let aaaa = if settled {
                DnsPacketResult::TransientError // not asked
            } else {
                query_public_dns(host, server, QTYPE_AAAA, pacer).await
            };
            let outcome = combine_address_answers(a, aaaa);
            if outcome != PublicDnsOutcome::Unavailable {
                return outcome;
            }
        }
        if round + 1 < DNS_RETRY_BACKOFFS.len() {
            tokio::time::sleep(backoff).await;
        }
    }

    PublicDnsOutcome::Unavailable
}

/// Sends one UDP query (`qtype` = [`QTYPE_A`], [`QTYPE_AAAA`] or [`QTYPE_PTR`]) to `server` and
/// parses the reply.
///
/// Each query uses a fresh socket connected to `server`, so the kernel drops datagrams from any
/// other source, and the transaction id is additionally checked while parsing. Every failure mode
/// (invalid name, socket error, timeout of [`PUBLIC_DNS_QUERY_TIMEOUT`], malformed/truncated reply)
/// is reported as `TransientError`.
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
    // Wait for the slot before binding, so queued lookups do not each pin a socket.
    pacer.acquire_slot().await;
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return DnsPacketResult::TransientError;
    };
    if sock.connect(server).await.is_err() || sock.send(&query).await.is_err() {
        return DnsPacketResult::TransientError;
    }
    // 1500 bytes covers any non-EDNS UDP answer (classic limit is 512); we do not send an EDNS
    // OPT record, so larger answers arrive truncated (TC bit) and are treated as transient.
    let mut buf = [0u8; 1500];
    match tokio::time::timeout(PUBLIC_DNS_QUERY_TIMEOUT, sock.recv(&mut buf)).await {
        Ok(Ok(len)) => parse_dns_response(&buf[..len], tx_id, qtype),
        _ => DnsPacketResult::TransientError,
    }
}

/// Merges the `A` and `AAAA` answers from one server into a single verdict.
///
/// - any address from either query -> `Resolved` (IPv4 addresses first);
/// - otherwise an NXDOMAIN on either -> authoritative "not found";
/// - otherwise both queries answered cleanly but empty -> "no A/AAAA records" (NODATA);
/// - otherwise (at least one query failed/transient) -> `Unavailable`, so the caller retries.
fn combine_address_answers(a: DnsPacketResult, aaaa: DnsPacketResult) -> PublicDnsOutcome {
    let both_answered =
        matches!(a, DnsPacketResult::Addresses(_)) && matches!(aaaa, DnsPacketResult::Addresses(_));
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

/// Parsed result of a single DNS reply packet.
#[derive(Debug, PartialEq, Eq)]
enum DnsPacketResult {
    /// RCODE 0; the addresses of the requested type found in the answer section (may be empty
    /// for NODATA).
    Addresses(Vec<IpAddr>),
    /// RCODE 0 to a `PTR` query; the first host name in the answer section, if any.
    Pointer(Option<String>),
    NxDomain,
    /// Anything unusable: short/mismatched/truncated packet, other RCODE, or I/O failure.
    TransientError,
}

/// Encodes a recursive IN query packet for `host`.
///
/// Wire format (RFC 1035 section 4.1): a 12-byte header (id, flags with only RD set, QDCOUNT=1,
/// all other counts 0), then the QNAME as length-prefixed labels ended by a zero byte, then
/// QTYPE and QCLASS (IN). Returns `None` for names that cannot be encoded (empty, over 253 bytes,
/// empty or over-63-byte labels, non-ASCII labels, i.e. IDNs must already be punycode).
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

/// Parses an RFC 1035 DNS reply and extracts the records of type `qtype` from its answer section:
/// addresses for `A` / `AAAA`, the host name for `PTR`.
///
/// Rejects (as `TransientError`) packets that are too short, have a mismatched transaction id,
/// are not responses, have the TC (truncated) bit set, carry an RCODE other than 0/3, or whose
/// records run past the end of the buffer. RCODE 3 maps to `NxDomain`. Answer records of other
/// types or classes (for example the `CNAME` chain preceding the final address) are skipped.
fn parse_dns_response(buf: &[u8], expected_tx_id: u16, qtype: u16) -> DnsPacketResult {
    if buf.len() < 12 {
        return DnsPacketResult::TransientError;
    }
    // Header flag bits: byte 2 = QR|Opcode|AA|TC|RD, byte 3 = RA|Z|RCODE.
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    let is_response = (buf[2] & 0x80) != 0; // QR
    let is_truncated = (buf[2] & 0x02) != 0; // TC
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

    // Skip the echoed question section to reach the first answer record.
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

    // Each answer record: NAME, TYPE(2), CLASS(2), TTL(4), RDLENGTH(2), RDATA. After the name
    // the fixed part is 10 bytes, so TYPE/CLASS sit at +0/+2 and RDLENGTH at +8.
    let mut ips = Vec::new();
    let mut pointer = None;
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
                (QTYPE_A, &[a, b, c, d]) => ips.push(Ipv4Addr::new(a, b, c, d).into()),
                (QTYPE_AAAA, data) if let Ok(octets) = <[u8; 16]>::try_from(data) => {
                    ips.push(Ipv6Addr::from(octets).into());
                }
                (QTYPE_PTR, _) if pointer.is_none() => {
                    pointer = read_dns_name(buf, rdata_start).and_then(|n| normalize_fqdn(&n));
                }
                _ => {}
            }
        }
        offset = rdata_end;
    }

    if qtype == QTYPE_PTR {
        DnsPacketResult::Pointer(pointer)
    } else {
        DnsPacketResult::Addresses(ips)
    }
}

/// Decodes the (possibly compressed) domain name starting at `offset` into dot-separated labels;
/// `None` if it is malformed, runs off the buffer or loops (the step cap bounds that).
fn read_dns_name(buf: &[u8], mut offset: usize) -> Option<String> {
    let mut labels: Vec<&[u8]> = Vec::new();
    for _ in 0..128 {
        let len = usize::from(*buf.get(offset)?);
        match len & 0xC0 {
            0 if len == 0 => return String::from_utf8(labels.join(&b'.')).ok(),
            0 => {
                labels.push(buf.get(offset + 1..offset + 1 + len)?);
                offset += 1 + len;
            }
            0xC0 => offset = ((len & 0x3F) << 8) | usize::from(*buf.get(offset + 1)?),
            _ => return None,
        }
    }
    None
}

/// Returns the offset just past the (possibly compressed) domain name starting at `offset`, or
/// `None` if it is malformed or runs off the buffer. Names are not decoded, only skipped.
/// The step cap (128) bounds the work on hostile or corrupt packets.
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

/// Builds a `TlsProbeResult` carrying only a status and its details.
fn status_result(status: &str, details: String) -> TlsProbeResult {
    TlsProbeResult {
        status: status.to_owned(),
        details: Some(details),
        ..Default::default()
    }
}

/// Status label for a failed TCP connect: an active refusal is distinguished from everything
/// else (filtered, unreachable network, reset, ...).
fn connect_failure_status(err: &std::io::Error) -> &'static str {
    if err.kind() == std::io::ErrorKind::ConnectionRefused {
        "Connection Refused"
    } else {
        "Unreachable"
    }
}

/// Connects to the first of the first two addresses that accepts, returning the last error
/// otherwise. The second is tried only after the first *fails*; a silently dropped first address
/// uses up the whole probe timeout.
async fn connect_first_two(addrs: &[SocketAddr]) -> std::io::Result<TcpStream> {
    let mut last_err = std::io::Error::new(
        std::io::ErrorKind::AddrNotAvailable,
        "no addresses to connect to",
    );
    for addr in addrs.iter().take(2) {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Probes one unique target: resolves the host (unless it is an IP literal), then runs
/// [`probe_tcp`] or [`probe_tls`] according to `key.mode`.
///
/// `recovery` selects the recovery-pass DNS behaviour. `ctx.timeout` covers connecting and the
/// handshake only; DNS has its own timeouts. Never fails: errors become the result's status.
/// UDP-only keys must not be passed in.
async fn probe_one(key: &ProbeKey, ctx: &ProbeContext, recovery: bool) -> TlsProbeResult {
    let (ProbeMode::Tls(port) | ProbeMode::TcpReach(port)) = key.mode else {
        unreachable!("UDP-only keys are never queued for probing");
    };

    let addrs: Vec<SocketAddr> = if let Ok(ip) = key.connect_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        match ctx.dns.lookup(&key.connect_host, recovery).await {
            Ok(lookup) => lookup
                .ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
            Err(err) => return status_result("DNS Not Found", err),
        }
    };

    let mut result = if matches!(key.mode, ProbeMode::TcpReach(_)) {
        probe_tcp(&addrs, port, ctx.timeout).await
    } else {
        probe_tls(&addrs, &key.server_name, ctx).await
    };
    result.resolved_ips = addrs.iter().map(|a| a.ip().to_string()).collect();
    result
}

/// TCP reachability check for non-TLS ports; the connection is dropped as soon as it is open.
async fn probe_tcp(addrs: &[SocketAddr], port: u16, timeout: Duration) -> TlsProbeResult {
    match tokio::time::timeout(timeout, connect_first_two(addrs)).await {
        Ok(Ok(_)) => status_result(
            "TCP Reachable",
            format!("TCP port {port} accepted connection (non-443, TLS skipped)"),
        ),
        Ok(Err(err)) => status_result(
            connect_failure_status(&err),
            format!("TCP port {port}: {err}"),
        ),
        Err(_) => status_result(
            "Timed Out",
            format!("TCP port {port} timed out after {}ms", timeout.as_millis()),
        ),
    }
}

/// Connects and completes a TLS handshake for `server_name`, capturing the certificate chain.
async fn probe_tls(addrs: &[SocketAddr], server_name: &str, ctx: &ProbeContext) -> TlsProbeResult {
    let server_name = match ServerName::try_from(server_name.to_owned()) {
        Ok(sn) => sn,
        Err(err) => {
            return status_result(
                "TLS Handshake Failed",
                format!("Invalid server name: {err}"),
            );
        }
    };

    let captured = Arc::new(OnceLock::new());
    let verifier = Arc::new(CapturingCertVerifier {
        inner: Arc::clone(&ctx.webpki_verifier),
        captured: Arc::clone(&captured),
    });
    let config = ClientConfig::builder_with_provider(Arc::clone(&ctx.crypto_provider))
        .with_safe_default_protocol_versions()
        .expect("ring provider supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));

    let handshake = async {
        let stream = match connect_first_two(addrs).await {
            Ok(stream) => stream,
            Err(err) => return status_result(connect_failure_status(&err), err.to_string()),
        };
        let _ = stream.set_nodelay(true);

        // The capturing verifier accepts any certificate, so an error here is a protocol-level
        // failure. The chain may already have been captured and is then still reported.
        match connector.connect(server_name, stream).await {
            Ok(tls_stream) => {
                let tls_version = tls_stream
                    .get_ref()
                    .1
                    .protocol_version()
                    .map(format_tls_version);
                build_cert_result(tls_version, captured.get())
            }
            Err(err) => {
                let mut res = build_cert_result(None, captured.get());
                res.status = "TLS Handshake Failed".to_owned();
                res.details = Some(err.to_string());
                res
            }
        }
    };

    tokio::time::timeout(ctx.timeout, handshake)
        .await
        .unwrap_or_else(|_| {
            status_result(
                "Timed Out",
                format!("Timed out after {}ms", ctx.timeout.as_millis()),
            )
        })
}

/// Turns the captured handshake data into a `TlsProbeResult`: status/details from the WebPKI
/// verdict, leaf subject/issuer/expiry/names, and a summary of the whole chain.
///
/// - No captured chain (the verifier never ran) -> plain `Valid`.
/// - `cert_days_to_expiry` is whole days, truncated toward zero, negative once expired.
/// - Unparseable certificates show as `<unparseable>` in the chain columns and are ignored for
///   the minimum expiry.
/// - `resolved_ips` is left for the caller to fill in.
fn build_cert_result(tls_version: Option<String>, chain: Option<&CapturedChain>) -> TlsProbeResult {
    let Some(chain) = chain else {
        return TlsProbeResult {
            status: "Valid".to_owned(),
            tls_version,
            ..Default::default()
        };
    };

    let parsed: Vec<Option<X509Certificate<'_>>> = chain
        .certs
        .iter()
        .map(|der| X509Certificate::from_der(der).ok().map(|(_, cert)| cert))
        .collect();
    let leaf = parsed.first().and_then(Option::as_ref);
    let not_after = |cert: &X509Certificate<'_>| cert.validity().not_after.timestamp();
    // One ` | `-separated entry per certificate, leaf first.
    let column = |render: &dyn Fn(&X509Certificate<'_>) -> String| {
        parsed
            .iter()
            .map(|c| {
                c.as_ref()
                    .map_or_else(|| "<unparseable>".to_owned(), render)
            })
            .collect::<Vec<_>>()
            .join(" | ")
    };

    TlsProbeResult {
        status: chain.status.to_owned(),
        tls_version,
        details: chain.verify_details.clone(),
        cert_subject: leaf.map(|c| format_x509_name(c.subject())),
        cert_issuer: leaf.map(|c| format_x509_name(c.issuer())),
        cert_not_after: leaf.map(|c| format_unix_utc(not_after(c))),
        cert_days_to_expiry: leaf
            .map(|c| (not_after(c) - OffsetDateTime::now_utc().unix_timestamp()) / 86_400),
        cert_chain_length: Some(chain.certs.len()),
        cert_chain_issuers: Some(column(&|c| format_x509_name(c.issuer()))),
        cert_chain_expirations: Some(column(&|c| format_unix_utc(not_after(c)))),
        cert_chain_min_not_after: parsed
            .iter()
            .flatten()
            .map(not_after)
            .min()
            .map(format_unix_utc),
        resolved_ips: Vec::new(),
        cert_dns_names: leaf.map(extract_leaf_dns_names).unwrap_or_default(),
    }
}

/// Extracts the leaf's normalized, de-duplicated DNS names: Subject CN first, then SAN entries.
fn extract_leaf_dns_names(cert: &X509Certificate<'_>) -> Vec<String> {
    let common_name = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok());
    let sans = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .into_iter()
        .flat_map(|ext| &ext.value.general_names)
        .filter_map(|name| match name {
            GeneralName::DNSName(dns) => Some(*dns),
            _ => None,
        });

    let mut seen = HashSet::new();
    common_name
        .into_iter()
        .chain(sans)
        .filter_map(normalize_fqdn)
        .filter(|name| seen.insert(name.clone()))
        .collect()
}

/// Renders a negotiated protocol version for the report (`TLS 1.3`, `TLS 1.2`); anything else
/// falls back to its `Debug` name.
fn format_tls_version(version: ProtocolVersion) -> String {
    match version {
        ProtocolVersion::TLSv1_3 => "TLS 1.3".to_owned(),
        ProtocolVersion::TLSv1_2 => "TLS 1.2".to_owned(),
        other => format!("{other:?}"),
    }
}

/// Short `CN=..., O=...` rendering of an X.509 name; falls back to the name's full string form
/// when neither attribute is present.
fn format_x509_name(name: &X509Name<'_>) -> String {
    let common_name = name.iter_common_name().next().and_then(|a| a.as_str().ok());
    let organization = name
        .iter_organization()
        .next()
        .and_then(|a| a.as_str().ok());
    let parts: Vec<String> = common_name
        .map(|cn| format!("CN={cn}"))
        .into_iter()
        .chain(organization.map(|org| format!("O={org}")))
        .collect();
    if parts.is_empty() {
        name.to_string()
    } else {
        parts.join(", ")
    }
}

/// Formats a Unix timestamp as `YYYY-MM-DDTHH:MM:SSZ` (UTC); out-of-range values are returned
/// as the plain number so a bad certificate date never aborts a probe.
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

/// Maps a `rustls` verification error to the report's status label and detail note.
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
            rustls::CertificateError::Revoked => (
                "Cert Revoked",
                Some("Certificate has been revoked".to_owned()),
            ),
            other => ("Cert Invalid", Some(format!("{other:?}"))),
        },
        other => ("Cert Invalid", Some(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AppGwChain;
    use tokio::task::JoinSet;

    #[test]
    fn reported_origin_ips_are_ipv4_only_sorted_and_deduplicated() {
        let addrs: Vec<IpAddr> = [
            "2001:db8:20::1",
            "198.51.100.91",
            "198.51.100.22",
            "198.51.100.91",
            "2001:db8:20::2",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        assert_eq!(
            dedup_resolved_ips(&addrs),
            vec!["198.51.100.22".to_owned(), "198.51.100.91".to_owned()]
        );
        // A name that answered with IPv6 only yields nothing to report.
        assert!(dedup_resolved_ips(&["2001:db8::1".parse().unwrap()]).is_empty());
    }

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
        assert_eq!(
            select_probe_mode(None, "Microsoft.Web/sites"),
            ProbeMode::Tls(443)
        );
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
            select_probe_mode(
                Some("TCP:5432"),
                "Microsoft.DBforPostgreSQL/flexibleServers"
            ),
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

        assert!(
            pick_primary_cert_fqdn(&["localhost".to_owned(), "host.local".to_owned()]).is_none()
        );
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
        assert_eq!(
            parse_dns_response(&nx, 0x1234, 1),
            DnsPacketResult::NxDomain
        );
    }

    #[test]
    fn parses_ptr_answers_through_compression_and_cname_delegation() {
        let mut reply = build_dns_query(7, "7.100.51.198.in-addr.arpa", 12).unwrap();
        reply[2..4].copy_from_slice(&[0x81, 0x80]);
        reply[7] = 2; // A CNAME (RFC 2317 delegation) followed by the PTR.
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c]);
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 12, 0, 1, 0, 0, 0, 60, 0, 13]);
        reply.extend_from_slice(b"\x04Edge\x07contoso");
        reply.push(0);
        assert_eq!(
            parse_dns_response(&reply, 7, 12),
            DnsPacketResult::Pointer(Some("edge.contoso".to_owned()))
        );

        reply[7] = 0; // NOERROR without a record: the address has no name.
        assert_eq!(
            parse_dns_response(&reply, 7, 12),
            DnsPacketResult::Pointer(None)
        );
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
        assert!(
            dns.lookup_with("retry.test", || async { Err("temporary".to_owned()) })
                .await
                .is_err()
        );
        assert_eq!(
            dns.lookup_with("retry.test", || async { Ok(vec![ip]) })
                .await
                .unwrap()
                .ips,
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
                            let resolve =
                                || resolve_with_pacing_and_retry("localhost", &dns.normal, false);
                            if cached {
                                dns.lookup_with(&format!("host{n}.test"), resolve)
                                    .await
                                    .unwrap()
                                    .ips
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
            assert!(
                retained
                    .iter()
                    .all(|ips| !ips.is_empty() && *ips == retained[0])
            );
            let attempts = dns.normal.attempts.load(Ordering::Relaxed);
            assert_eq!(attempts, if cached { HOSTS } else { 3 * HOSTS });
            eprintln!(
                "cached={cached} attempts={attempts} elapsed={:.3}s",
                started.elapsed().as_secs_f64()
            );
        }
    }

    #[tokio::test]
    async fn resolves_ip_literal_origins_and_preserves_no_origin_rows() {
        let routed = FrontDoorRouteRecord {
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
            appgw: AppGwChain::default(),
        };
        let unrouted = FrontDoorRouteRecord {
            origin_resolution_status: "No Origin (Unassociated Custom Domain)".to_owned(),
            raw_origin_target: None,
            private_link_note: None,
            ..routed.clone()
        };
        let mut routes = vec![routed, unrouted];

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
