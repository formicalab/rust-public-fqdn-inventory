//! High-parallelism TLS/TCP prober with router-safe paced DNS resolution and X.509 chain parsing.
//! It also resolves Azure Front Door origin hostnames for the `Front Door Routing` dataset
//! ([`resolve_front_door_origins`]) and the FQDN members of Application Gateway backend pools
//! behind them ([`resolve_appgw_backends`]), sharing run-scoped lookups via [`RunDns`].
//!
//! Key design goals:
//! - **Fast**: Probes up to `--tls-concurrency` (default 256) unique endpoints in parallel and
//!   deduplicates identical targets across records so each FQDN/IP is probed at most once.
//!   Work is fed through a bounded worker pool ([`run_bounded`]) so only `concurrency` tasks
//!   ever exist at once, however many targets a very large tenant produces.
//! - **Router-safe DNS**: Uses [`DnsPacer`] (`--dns-qps`, default 150) to smooth lookups below
//!   consumer router DNS rate limits. Primary lookups ask the OS resolver for IPv4 (`A`) records
//!   only, so one lookup is one wire query (the previous dual-stack `A`+`AAAA` lookups needed a
//!   default of 75 for the same wire rate); transient failures are retried with exponential
//!   backoff.
//! - **Complete certificate inspection**: Wraps `rustls`'s `WebPkiServerVerifier` in
//!   [`CapturingCertVerifier`] so certificate trust/expiry/hostname validity is verified accurately
//!   while still capturing the full returned X.509 chain on expired, self-signed, or mismatched certs.
//!
//! Pipeline of [`probe_records`]:
//! 1. Deduplicate records into unique [`ProbeKey`]s (host + SNI + [`ProbeMode`]).
//! 2. Bulk wave: resolve (through the shared [`RunDns`] cache) and probe every key.
//! 3. DNS recovery pass: after a quiet window, re-verify only the `DNS Not Found` keys directly
//!    against public resolvers at a lower rate (see [`DNS_RECOVERY_QPS`]).
//! 4. Copy results back onto the records.
//! 5. Promote IP-only records to FQDN records using names found in the presented certificate.
//!
//! The DNS cache ([`RunDns`]) is shared between TLS probing and Front Door origin resolution so a
//! hostname is resolved at most once per run (failures are not cached so the recovery pass
//! can retry them).

use std::borrow::Cow;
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
/// Maximum number of retries after the first OS-resolver attempt (so up to 4 attempts in total).
const DNS_MAX_RETRIES: usize = 3;
/// Sleep before retry number `n` (0-based): exponential-ish backoff of 0.5s, 1.5s, 3s.
const DNS_RETRY_BACKOFFS_MS: [u64; DNS_MAX_RETRIES] = [500, 1500, 3000];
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
/// DNS record type codes (RFC 1035 / RFC 3596) used when building and parsing queries.
const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;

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

/// Paced DNS rate limiter that keeps outbound DNS lookups smoothly below router caps
/// (e.g. 200 qps for a 300 qps router limit) with zero burst spikes.
///
/// Pacing math: the pacer hands out evenly spaced "slots" `interval = 1s / qps` apart. Each
/// caller reserves the next free slot (`max(next_slot, now)`) and sleeps until it, so N callers
/// arriving at once are spread over N * interval instead of firing as a burst.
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
        // Reserve under the lock (no await), then sleep outside it so waiters never serialize
        // on the lock for the duration of their sleep.
        let wait_until = {
            let mut next = self
                .next_slot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let slot = (*next).max(Instant::now());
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

/// One resolver for both report stages. IP literals bypass DNS, and ports are applied after lookup.
pub struct RunDns {
    /// The user-configured `--dns-qps` (also printed in verbose output).
    qps: usize,
    /// Pacer for the bulk wave (full `--dns-qps`).
    normal: DnsPacer,
    /// Slower pacer for the recovery pass (`min(DNS_RECOVERY_QPS, qps)`).
    recovery: DnsPacer,
    /// Run-scoped cache keyed by lowercase hostname. Held only for map operations, never
    /// across an `.await`.
    entries: Mutex<HashMap<String, DnsEntry>>,
    /// How many lookups were answered by an existing (finished or in-flight) entry.
    reused: AtomicUsize,
    /// Run-scoped reverse (PTR) cache keyed by address; `None` means "no PTR record". Like
    /// `entries`, the lock is never held across an `.await`.
    reverse: Mutex<HashMap<IpAddr, Arc<OnceCell<Option<String>>>>>,
}

impl RunDns {
    /// Creates an empty run-scoped resolver paced at `qps` lookups per second.
    pub fn new(qps: usize) -> Self {
        Self {
            qps,
            normal: DnsPacer::new(qps),
            recovery: DnsPacer::new(DNS_RECOVERY_QPS.min(qps)),
            entries: Mutex::new(HashMap::new()),
            reused: AtomicUsize::new(0),
            reverse: Mutex::new(HashMap::new()),
        }
    }

    /// Reverse-resolves `ip` (PTR) through the OS resolver and returns the lowercase host name, or
    /// `None` when the address has no PTR record (or the lookup failed or timed out).
    ///
    /// Used to recognise where a backend lives (e.g. `*.cloudfront.net` / `*.amazonaws.com`
    /// reveal AWS). Each address is looked up once per run, takes a pacer slot like any other DNS
    /// query, and concurrent callers share the in-flight lookup. A missing PTR is a normal
    /// outcome, so failures are cached as `None` and never retried.
    pub async fn reverse_lookup(&self, ip: IpAddr) -> Option<String> {
        let cell = {
            let mut map = self
                .reverse
                .lock()
                .expect("reverse DNS cache lock poisoned");
            Arc::clone(map.entry(ip).or_insert_with(|| Arc::new(OnceCell::new())))
        };
        cell.get_or_init(|| async {
            self.normal.acquire_slot().await;
            let lookup = tokio::time::timeout(
                DNS_LOOKUP_TIMEOUT,
                tokio::task::spawn_blocking(move || dns_lookup::lookup_addr(&ip)),
            )
            .await;
            match lookup {
                Ok(Ok(Ok(name))) => normalize_fqdn(&name),
                _ => None,
            }
        })
        .await
        .clone()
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
        // Hostnames are case-insensitive; normalise so `Example.com` and `example.com` share a slot.
        // Only allocate when the input actually contains upper-case characters.
        let host: Cow<'_, str> = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(host.to_ascii_lowercase())
        } else {
            Cow::Borrowed(host)
        };
        let entry = {
            let mut entries = self.entries.lock().expect("DNS cache lock poisoned");
            if let Some(entry) = entries.get(host.as_ref()) {
                self.reused.fetch_add(1, Ordering::Relaxed);
                Arc::clone(entry)
            } else {
                let entry = Arc::new(OnceCell::new());
                entries.insert(host.clone().into_owned(), Arc::clone(&entry));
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
            // Existing waiters share this failure; a later lookup may retry it. Only remove the
            // slot if it is still *our* entry (another caller may already have replaced it).
            let mut entries = self.entries.lock().expect("DNS cache lock poisoned");
            if entries
                .get(host.as_ref())
                .is_some_and(|current| Arc::ptr_eq(current, &entry))
            {
                entries.remove(host.as_ref());
            }
        }
        result.clone()
    }

    /// Prints one stderr line summarising pacer usage and cache reuse for the whole run.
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
#[derive(Debug, Clone)]
struct CapturedChain {
    /// DER bytes of the leaf (index 0) followed by the intermediates as sent by the server.
    certs: Vec<Vec<u8>>,
    /// Human-readable status derived from WebPKI verification (e.g. `Valid`, `Cert Expired`).
    status: &'static str,
    /// Extra explanation when `status` is not `Valid`.
    verify_details: Option<String>,
}

/// Wraps a real WebPKI `ServerCertVerifier` to record trust validity while still allowing
/// the handshake to complete so expired, self-signed, or mismatched certificate chains are captured.
///
/// One instance is created per probe because `captured` is that probe's private result slot;
/// `rustls` offers no per-connection hook, so the slot cannot live in a shared verifier.
#[derive(Debug)]
struct CapturingCertVerifier {
    /// The real verifier (shared by all probes; built once from the bundled root store).
    inner: Arc<WebPkiServerVerifier>,
    /// Filled by `verify_server_cert` with the chain and verdict of this probe's handshake.
    captured: Arc<Mutex<Option<CapturedChain>>>,
}

impl ServerCertVerifier for CapturingCertVerifier {
    /// Runs the real WebPKI verification but *always* reports success to `rustls`, so the
    /// handshake finishes and the inventory can report on broken certificates. The real verdict
    /// is stored in `captured`; signature checks below stay strict.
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

/// How an endpoint is inspected, derived from its listening port specification
/// (see [`select_probe_mode`]).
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

/// Identity of one unique probe. Records that share the same key share one network probe.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ProbeKey {
    /// Hostname or IP to connect to.
    connect_host: String,
    /// SNI / hostname to verify against (same as `connect_host` except for wildcard fallback to IP).
    server_name: String,
    /// Whether to run full TLS:443 inspection or a fast non-443 TCP reachability check.
    mode: ProbeMode,
}

/// Everything a probe task needs that is identical for all probes of one run. Built once and
/// shared through a single `Arc`, so spawning a probe costs one refcount bump instead of cloning
/// each component separately.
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

/// Builds the `ring` crypto provider.
///
/// `ring` is used intentionally instead of `aws-lc-rs` to avoid CMake/NASM build requirements on
/// Windows. `rustls` deprecated `ring::default_provider()` in 0.23.48 only because it lacks
/// post-quantum key exchange; it is still the only public constructor for the ring provider
/// (its `Ring` key/random provider types are private), so the deprecation cannot be avoided
/// without switching crypto backend.
fn ring_crypto_provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Probes port 443 over TLS for every unique endpoint across `records` with high parallelism,
/// paced DNS resolution with retries, and full X.509 certificate chain inspection.
///
/// Results are written to `ExposureRecord::tls`. IP-only records whose certificate reveals a
/// public hostname are promoted to FQDN records at the end (see
/// [`promote_ip_only_records_from_certs`]). Does nothing for an empty slice.
pub async fn probe_records(records: &mut [ExposureRecord], cfg: TlsProbeConfig, dns: &Arc<RunDns>) {
    if records.is_empty() {
        return;
    }

    let started = Instant::now();
    let crypto_provider = ring_crypto_provider();
    // The root store and verifier are expensive relative to a probe, so they are built exactly
    // once; each probe only wraps the shared verifier in a tiny `CapturingCertVerifier`.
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

    // Bulk wave: bounded worker pool; each worker resolves (paced, cached) and probes one key.
    let mut results: HashMap<ProbeKey, TlsProbeResult> = HashMap::with_capacity(unique_count);
    let mut completed = 0usize;
    run_bounded(
        unique_targets,
        cfg.concurrency,
        |key| {
            let ctx = Arc::clone(&ctx);
            async move {
                let res = probe_one(&key, &ctx, false).await;
                (key, res)
            }
        },
        |(key, res)| {
            results.insert(key, res);
            completed += 1;
            if cfg.verbose && completed.is_multiple_of(500) {
                eprintln!(
                    "[tls] Progress: {completed}/{unique_count} target(s) in {:.2}s",
                    started.elapsed().as_secs_f64()
                );
            }
        },
    )
    .await;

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

        // Recovery results overwrite the bulk-wave `DNS Not Found` entries; a target that is
        // still unresolved simply gets its (more authoritative) failure message.
        let mut recovered = 0usize;
        run_bounded(
            dns_failed_keys,
            cfg.concurrency,
            |key| {
                let ctx = Arc::clone(&ctx);
                async move {
                    let res = probe_one(&key, &ctx, true).await;
                    (key, res)
                }
            },
            |(key, res)| {
                if res.status != "DNS Not Found" {
                    recovered += 1;
                }
                results.insert(key, res);
            },
        )
        .await;
        let unresolved = failed_total.saturating_sub(recovered);
        if recovered > 0 || cfg.verbose {
            eprintln!(
                "DNS verification pass: recovered {recovered}, {unresolved} still unresolved."
            );
        }
    }

    // Copy each unique probe result back onto every record that shares its key.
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
            Some(key) => results
                .get(&key)
                .cloned()
                .unwrap_or_else(|| TlsProbeResult {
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

/// Resolves DNS (`A`/`AAAA`) for all unique non-IP Front Door origin hostnames with smooth QPS
/// pacing, public-DNS (`1.1.1.1`/`8.8.8.8`) verification for unresolved names, and UTC timestamps.
///
/// Row outcomes (`origin_resolution_status`, with an optional ` [private link note]` suffix):
/// - literal IP origin -> `Direct IP` (no DNS, `origin_fqdn` cleared);
/// - `--skip-origin-dns` -> `Skipped`;
/// - answered -> `Resolved` + comma-joined IPs (IPv4 first);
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

    // Pass 1: classify every row (IP literal vs hostname) and collect the unique hostnames so each
    // is resolved once no matter how many routes share the origin.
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
            // IPv6 is never reported: a literal IPv6 origin keeps its `Direct IP` status but shows
            // no address.
            match ip {
                IpAddr::V4(v4) => {
                    row.origin_ip = Some(v4.to_string());
                    row.origin_resolution_status =
                        with_private_link_note("Direct IP", row.private_link_note.as_deref());
                }
                IpAddr::V6(_) => {
                    row.origin_ip = None;
                    row.origin_resolution_status = with_private_link_note(
                        "Direct IP (IPv6 omitted)",
                        row.private_link_note.as_deref(),
                    );
                }
            }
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

    // Pass 2: write the outcome of each unique hostname back to every row that references it.
    for row in fd_routes.iter_mut() {
        let Some(ref host) = row.origin_fqdn else {
            continue;
        };
        if let Some((res, ts)) = outcomes.get(host) {
            match res {
                Ok(lookup) => {
                    row.resolved_at_utc = Some(lookup.resolved_at.clone());
                    let ipv4 = dedup_resolved_ips(&lookup.ips);
                    if ipv4.is_empty() {
                        // The name only answered with IPv6 addresses, which are not reported.
                        row.origin_ip = None;
                        row.origin_resolution_status = with_private_link_note(
                            "Unresolved (No IPv4 records)",
                            row.private_link_note.as_deref(),
                        );
                    } else {
                        row.origin_ip = Some(ipv4.join(", "));
                        row.origin_resolution_status =
                            with_private_link_note("Resolved", row.private_link_note.as_deref());
                    }
                }
                Err(err) => {
                    // Failed lookups carry no cached timestamp, so stamp the attempt time.
                    row.resolved_at_utc = Some(ts.clone());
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

/// Per-hostname outcome of [`resolve_host_batch`]: the lookup result plus the UTC time the
/// lookup finished (used as the row timestamp for failures, which have no cached timestamp).
type HostOutcomes = HashMap<String, (Result<DnsLookup, String>, String)>;

/// Resolves a set of hostnames with bounded concurrency, then re-verifies failures against public
/// DNS (`1.1.1.1` / `8.8.8.8`) after a brief quiet window so router DNS rate-limits or local
/// negative caches never cause false positives.
///
/// Shared by Front Door origins and Application Gateway backend FQDNs. Both stages use the same
/// [`RunDns`], so a name already resolved during TLS probing (or by the other stage) is answered
/// from the run-scoped cache without a new query. `label` is only used in verbose log lines.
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

    // Bulk wave through the normal pacer (bounded worker pool; pacing still spaces the queries).
    let mut outcomes: HostOutcomes = HashMap::with_capacity(unique_count);
    run_bounded(
        hosts,
        cfg.concurrency,
        |host| {
            let dns = Arc::clone(dns);
            async move {
                let res = dns.lookup(&host, false).await;
                (host, res, current_utc_iso8601())
            }
        },
        |(host, res, ts)| {
            outcomes.insert(host, (res, ts));
        },
    )
    .await;

    // Recovery pass: only for failures. Failed lookups are not cached by `RunDns`, so these go
    // back out (public-DNS-first, slower pacer) and their results replace the failed outcomes.
    let failed_hosts: Vec<String> = outcomes
        .iter()
        .filter(|(_, (res, _))| res.is_err())
        .map(|(h, _)| h.clone())
        .collect();
    if !failed_hosts.is_empty() {
        let recovery_qps = DNS_RECOVERY_QPS.min(dns.qps);
        if cfg.verbose {
            eprintln!(
                "[origin-dns] Waiting {}s then verifying {} unresolved {label}(s) via public DNS at {recovery_qps} qps...",
                DNS_RECOVERY_COOLDOWN.as_secs(),
                failed_hosts.len()
            );
        }
        tokio::time::sleep(DNS_RECOVERY_COOLDOWN).await;

        run_bounded(
            failed_hosts,
            cfg.concurrency,
            |host| {
                let dns = Arc::clone(dns);
                async move {
                    let res = dns.lookup(&host, true).await;
                    (host, res, current_utc_iso8601())
                }
            },
            |(host, res, ts)| {
                outcomes.insert(host, (res, ts));
            },
        )
        .await;
    }

    outcomes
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
    if hosts.is_empty() && fd_routes.iter().all(|r| r.appgw.gateway_name.is_none()) {
        return;
    }

    let started = Instant::now();
    let mut resolved: HashMap<String, Vec<String>> = HashMap::new();
    if !cfg.skip_dns && !hosts.is_empty() {
        let unique_count = hosts.len();
        let outcomes = resolve_host_batch(hosts, cfg, dns, "Application Gateway backend").await;
        let resolved_ok = outcomes.values().filter(|(res, _)| res.is_ok()).count();
        for (host, (res, _)) in outcomes {
            if let Ok(lookup) = res {
                resolved.insert(host, dedup_resolved_ips(&lookup.ips));
            }
        }
        eprintln!(
            "Resolved {unique_count} unique Application Gateway backend hostname(s) in {:.2}s ({resolved_ok} resolved, {} unresolved).",
            started.elapsed().as_secs_f64(),
            unique_count - resolved_ok
        );
    }

    for row in fd_routes.iter_mut() {
        if row.appgw.gateway_name.is_some() {
            appgw_chain::finalize_backend_ips(&mut row.appgw, &resolved, cfg.skip_dns);
        }
    }
}

/// Renders resolved addresses as strings for the report: **IPv4 only**, sorted and de-duplicated so
/// the column is stable between runs. IPv6 (`AAAA`) answers are deliberately dropped from the
/// report (they only added noise, e.g. a dozen CDN IPv6 addresses per hostname). A hostname that
/// answered with IPv6 only therefore yields an empty list.
fn dedup_resolved_ips(addrs: &[IpAddr]) -> Vec<String> {
    let mut ips: Vec<String> = addrs
        .iter()
        .filter_map(|a| match a {
            IpAddr::V4(v4) => Some(v4.to_string()),
            IpAddr::V6(_) => None,
        })
        .collect();
    ips.sort();
    ips.dedup();
    ips
}

/// Maps a raw DNS error message (from either the OS resolver or the public-DNS path) to the
/// short status label used in the Front Door origins sheet.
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

/// Appends ` [note]` to `status` when a non-blank Private Link note exists.
fn with_private_link_note(status: &str, pl_note: Option<&str>) -> String {
    match pl_note.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pl) => format!("{status} [{pl}]"),
        None => status.to_owned(),
    }
}

/// Current Unix time in whole seconds (`0` if the clock is before the epoch).
fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Current time as `YYYY-MM-DDTHH:MM:SSZ`.
fn current_utc_iso8601() -> String {
    format_unix_utc(unix_now_secs())
}

/// Promotes `PublicIpFallback` records to real FQDNs whenever the presented TLS certificate
/// reveals a valid public DNS hostname in its SAN or Subject CN, and re-verifies TLS directly
/// against the known Public IP with that FQDN as SNI (zero extra DNS lookups).
///
/// For each promoted record: `endpoint`/`fqdn` become the chosen name, `fqdn_source` is set to
/// `tls_cert_san`, a stale `no_fqdn_found` marker is dropped from `details`, up to four further
/// certificate names are appended as `cert_alt_sans=...`, and `tls` is replaced by the re-verified
/// result (so hostname validation is judged against the real name rather than the bare IP).
/// Wildcard names and non-TLS probe modes are promoted but not re-verified. Returns the number of
/// promoted records.
async fn promote_ip_only_records_from_certs(
    records: &mut [ExposureRecord],
    ctx: &Arc<ProbeContext>,
    concurrency: usize,
) -> usize {
    let mut reverify_targets: HashSet<ProbeKey> = HashSet::new();
    // (record index, chosen FQDN, optional re-verification key, alternative SANs)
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
        // The IP to re-probe: the record's Public IP, or (when none is recorded) the endpoint
        // itself, which for IP-only records is the literal address. Anything that is not an
        // IP literal is skipped so promotion never triggers DNS.
        let Some(ip) = rec
            .public_ip
            .as_deref()
            .or(Some(rec.endpoint.as_str()))
            .map(str::trim)
            .filter(|s| s.parse::<IpAddr>().is_ok())
        else {
            continue;
        };

        // Wildcards are not re-verified (no concrete name to use as SNI), and only implicit-TLS
        // ports can be re-verified.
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

    // Re-verify through the same bounded pool; the targets are IP literals so no DNS is involved.
    let mut reverified: HashMap<ProbeKey, TlsProbeResult> =
        HashMap::with_capacity(reverify_targets.len());
    run_bounded(
        reverify_targets,
        concurrency,
        |key| {
            let ctx = Arc::clone(ctx);
            async move {
                let res = probe_one(&key, &ctx, false).await;
                (key, res)
            }
        },
        |(key, res)| {
            reverified.insert(key, res);
        },
    )
    .await;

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

/// Returns `true` for hostnames in a certificate that look like real public DNS names: they
/// contain a dot, no spaces, are not IP literals, and are not local/internal suffixes or the
/// Azure-owned wildcards (`*.azureedge.net`, `*.azurefd.net`) that say nothing about the endpoint.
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

/// Derives the unique probe identity for a record, or `None` when there is nothing to probe
/// (empty endpoint, or a wildcard hostname without an associated Public IP).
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
///
/// `port_spec` is the comma-separated list stored on the record (`TCP:443, UDP:500`, `TCP:80-500`,
/// `ANY:*`, or bare ports meaning TCP). Precedence: any spec covering 443 (or `*`) wins; otherwise
/// the first known implicit-TLS port; otherwise the first TCP port (plain reachability); otherwise
/// UDP-only. A missing/blank/unparseable spec defaults to TLS on 443.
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

        if port_part == "*" || port_part == "443" {
            return ProbeMode::Tls(443);
        }
        if let Some((start_s, end_s)) = port_part.split_once('-') {
            // A range containing 443 is probed on 443; otherwise remember its first port.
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
    // Case-insensitive comparison without allocating a lowercase copy per call.
    let is_type = |name: &str| resource_type.eq_ignore_ascii_case(name);
    match port {
        // Alternative HTTPS ports are accepted for every resource type.
        8443 | 4443 | 9443 => true,
        6380 => is_type("microsoft.cache/redis"),
        10000 => is_type("microsoft.cache/redisenterprise"),
        10255 => is_type("microsoft.documentdb/mongoclusters"),
        19080 => is_type("microsoft.servicefabric/clusters"),
        _ => false,
    }
}

/// Resolves `host` to addresses for the run, returning a human-readable error string on failure.
///
/// Strategy:
/// - **Recovery mode** (`recovery_mode == true`): first ask public resolvers directly over UDP
///   ([`resolve_via_public_udp_dns`]); only if those are unreachable fall back to the OS resolver.
/// - **OS resolver** (`getaddrinfo` via [`tokio::net::lookup_host`]): every attempt first takes a
///   `pacer` slot (so retries are paced too) and is bounded by [`DNS_LOOKUP_TIMEOUT`]. Failures are
///   retried with the [`DNS_RETRY_BACKOFFS_MS`] schedule up to [`DNS_MAX_RETRIES`] times. A "host
///   not found" answer is retried only once in the bulk wave (it is usually genuine, and the
///   recovery pass will double-check it); timeouts and other errors, and everything in recovery
///   mode, use the full retry budget.
///
/// Successful results list IPv4 addresses before IPv6.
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
            DNS_MAX_RETRIES
        };
        if attempt >= max_retries {
            return Err(err_msg);
        }
        tokio::time::sleep(Duration::from_millis(DNS_RETRY_BACKOFFS_MS[attempt])).await;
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
/// `getaddrinfo` without a family hint sends an `A` *and* an `AAAA` query for every name; since
/// IPv6 is neither reported nor needed for probing, restricting the family halves the DNS queries
/// that go on the wire (and therefore lets the pacer run twice as many lookups per second at the
/// same wire rate). Only when the name exists but has no `A` record (NODATA, i.e. possibly an
/// IPv6-only host) is the lookup repeated without the restriction, so such hosts are still found.
/// NXDOMAIN skips the fallback: a name that does not exist has no `AAAA` record either.
///
/// The blocking resolver call runs on tokio's blocking pool, like `tokio::net::lookup_host`.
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
        // Exists but has no A record (or an empty answer): look for IPv6-only hosts.
        Ok(_) => os_lookup_any_family(host).await,
        Err(err) if matches!(err.kind(), dns_lookup::LookupErrorKind::NoData) => {
            os_lookup_any_family(host).await
        }
        Err(err) => Err(OsLookupFailure {
            not_found: matches!(err.kind(), dns_lookup::LookupErrorKind::NoName),
            message: std::io::Error::from(err).to_string(),
        }),
    }
}

/// Fallback lookup without a family restriction (`A` + `AAAA`), IPv4 addresses first.
async fn os_lookup_any_family(host: &str) -> Result<Vec<IpAddr>, OsLookupFailure> {
    match tokio::net::lookup_host((host, 0)).await {
        Ok(addrs) => {
            let mut list: Vec<IpAddr> = addrs.map(|addr| addr.ip()).collect();
            // Prefer IPv4 first to avoid slow IPv6 connect timeouts on IPv4-only networks.
            list.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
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

/// Performs lightweight RFC 1035 UDP lookups (`A`, then `AAAA` only when `A` is inconclusive)
/// against `1.1.1.1:53` and `8.8.8.8:53` with retries on transient errors (`SERVFAIL`,
/// `REFUSED`, or packet loss).
///
/// Schedule: up to three rounds; each round tries both servers in order (and returns on the first
/// conclusive answer), then sleeps 0.5s / 1.5s between rounds (no sleep after the last round).
/// Every query takes its own pacer slot.
async fn resolve_via_public_udp_dns(host: &str, pacer: &DnsPacer) -> PublicDnsOutcome {
    for backoff_ms in [
        Some(DNS_RETRY_BACKOFFS_MS[0]),
        Some(DNS_RETRY_BACKOFFS_MS[1]),
        None,
    ] {
        for &server in &PUBLIC_DNS_SERVERS {
            // Ask for `A` first. An address answer or an NXDOMAIN already settles the question, so
            // the `AAAA` query (the second packet on the wire) is only sent when `A` came back
            // empty (NODATA, possibly an IPv6-only host) or failed transiently.
            let a = query_public_dns(host, server, QTYPE_A, pacer).await;
            let outcome = match &a {
                DnsPacketResult::Addresses(list) if !list.is_empty() => {
                    combine_address_answers(a, DnsPacketResult::TransientError)
                }
                DnsPacketResult::NxDomain => {
                    combine_address_answers(a, DnsPacketResult::TransientError)
                }
                _ => {
                    let aaaa = query_public_dns(host, server, QTYPE_AAAA, pacer).await;
                    combine_address_answers(a, aaaa)
                }
            };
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

/// Sends one UDP query (`qtype` = [`QTYPE_A`] or [`QTYPE_AAAA`]) to `server` and parses the reply.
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
    // Take the pacing slot first so sockets are not held open while waiting for a slot; with
    // hundreds of concurrent lookups queued behind the pacer that would pin one socket per waiter.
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
    /// RCODE 3 (name does not exist).
    NxDomain,
    /// Anything unusable: short/mismatched/truncated packet, other RCODE, or I/O failure.
    TransientError,
}

/// Encodes a recursive IN A or AAAA query packet for `host`.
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

/// Parses an RFC 1035 DNS reply and extracts the addresses of type `qtype` from its answer section.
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
                _ => {}
            }
        }
        offset = rdata_end;
    }

    DnsPacketResult::Addresses(ips)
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

/// Builds a `TlsProbeResult` carrying only a status, optional details and the resolved IPs.
fn probe_failure(
    status: &str,
    details: Option<String>,
    resolved_ips: Vec<String>,
) -> TlsProbeResult {
    TlsProbeResult {
        status: status.to_owned(),
        details,
        resolved_ips,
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

/// Connects to the first reachable of the first two addresses (IPv4 first when resolved via the
/// OS or the public-DNS path). The second address is only tried if the first fails, so
/// dual-stack endpoints with a broken IPv6 path still succeed over IPv4 without a long wait.
/// Returns the last error on failure.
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

/// Probes a single unique target: resolves the host (unless it is an IP literal), then either
/// opens a plain TCP connection ([`ProbeMode::TcpReach`]) or completes a TLS handshake while
/// capturing the certificate chain ([`ProbeMode::Tls`]).
///
/// `recovery` selects the recovery-pass DNS behaviour (public DNS first, full retry budget).
/// The `ctx.timeout` budget covers connecting (and the handshake) only; DNS has its own
/// timeouts/retries. Never fails: every error is mapped to a status string on the result, e.g.
/// `DNS Not Found`, `Connection Refused`, `Unreachable`, `Timed Out`, `TLS Handshake Failed`, or
/// the certificate verdicts produced by [`CapturingCertVerifier`].
async fn probe_one(key: &ProbeKey, ctx: &ProbeContext, recovery: bool) -> TlsProbeResult {
    let timeout = ctx.timeout;
    let target_port = match key.mode {
        ProbeMode::Tls(p) | ProbeMode::TcpReach(p) => p,
        ProbeMode::UdpOnly => {
            return TlsProbeResult {
                status: "Not Applicable (UDP Only)".to_owned(),
                ..Default::default()
            };
        }
    };

    // IP literals skip DNS entirely; hostnames go through the shared, paced, cached resolver.
    let addrs: Vec<_> = if let Ok(ip) = key.connect_host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, target_port)]
    } else {
        match ctx.dns.lookup(&key.connect_host, recovery).await {
            Ok(lookup) => lookup
                .ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, target_port))
                .collect(),
            Err(err) => return probe_failure("DNS Not Found", Some(err), Vec::new()),
        }
    };
    // `IpAddr`'s Display output is already lowercase (IPv6 hex digits are emitted in lowercase).
    let resolved_ips: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();

    // Fast TCP-only reachability probe for non-443 TCP ports (skips TLS handshake).
    if let ProbeMode::TcpReach(port) = key.mode {
        let tcp_fut = async {
            match connect_first_two(&addrs).await {
                // The connection is dropped immediately; only reachability matters.
                Ok(_) => probe_failure(
                    "TCP Reachable",
                    Some(format!(
                        "TCP port {port} accepted connection (non-443, TLS skipped)"
                    )),
                    resolved_ips.clone(),
                ),
                Err(err) => probe_failure(
                    connect_failure_status(&err),
                    Some(format!("TCP port {port}: {err}")),
                    resolved_ips.clone(),
                ),
            }
        };

        return match tokio::time::timeout(timeout, tcp_fut).await {
            Ok(res) => res,
            Err(_) => probe_failure(
                "Timed Out",
                Some(format!(
                    "TCP port {port} timed out after {}ms",
                    timeout.as_millis()
                )),
                resolved_ips,
            ),
        };
    }

    let server_name = match ServerName::try_from(key.server_name.clone()) {
        Ok(sn) => sn,
        Err(err) => {
            return probe_failure(
                "TLS Handshake Failed",
                Some(format!("Invalid server name: {err}")),
                resolved_ips,
            );
        }
    };

    // Per-probe verifier wrapper: records the chain and verdict of *this* handshake (see
    // `CapturingCertVerifier`). The expensive parts (root store, WebPKI verifier, crypto
    // provider) are shared through `ctx`.
    let captured = Arc::new(Mutex::new(None::<CapturedChain>));
    let verifier = Arc::new(CapturingCertVerifier {
        inner: Arc::clone(&ctx.webpki_verifier),
        captured: Arc::clone(&captured),
    });

    let config = match ClientConfig::builder_with_provider(Arc::clone(&ctx.crypto_provider))
        .with_safe_default_protocol_versions()
    {
        Ok(b) => b
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
        Err(err) => {
            return probe_failure("TLS Handshake Failed", Some(err.to_string()), resolved_ips);
        }
    };

    let connector = TlsConnector::from(Arc::new(config));

    let probe_fut = async {
        let stream = match connect_first_two(&addrs).await {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                stream
            }
            Err(err) => {
                return probe_failure(
                    connect_failure_status(&err),
                    Some(err.to_string()),
                    resolved_ips.clone(),
                );
            }
        };

        // The capturing verifier always accepts the certificate, so a handshake error here is a
        // protocol-level failure (no common version/cipher, bad handshake signature, alert,
        // reset, ...). Even then the chain may already have been captured, so it is still reported.
        match connector.connect(server_name, stream).await {
            Ok(tls_stream) => {
                let tls_version = tls_stream
                    .get_ref()
                    .1
                    .protocol_version()
                    .map(format_tls_version);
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
        Err(_) => probe_failure(
            "Timed Out",
            Some(format!("Timed out after {}ms", timeout.as_millis())),
            resolved_ips,
        ),
    }
}

/// Turns the captured handshake data into a `TlsProbeResult`: status/details from the WebPKI
/// verdict, plus leaf subject/issuer/expiry/SAN names and a summary of the whole chain.
///
/// - No captured chain (handshake succeeded without our verifier running) -> plain `Valid`.
/// - `cert_days_to_expiry` is whole days, truncated toward zero, and negative once expired.
/// - Unparseable DER certificates are reported as `<unparseable>` in the chain columns and do
///   not contribute to the minimum expiry.
/// - `resolved_ips` is left empty; the caller fills it in.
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

    let now_unix = unix_now_secs();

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
    let mut parts = Vec::new();
    if let Some(cn) = name.iter_common_name().next().and_then(|a| a.as_str().ok()) {
        parts.push(format!("CN={cn}"));
    }
    if let Some(org) = name
        .iter_organization()
        .next()
        .and_then(|a| a.as_str().ok())
    {
        parts.push(format!("O={org}"));
    }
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
    use tokio::task::JoinSet;

    #[test]
    fn reported_origin_ips_are_ipv4_only_sorted_and_deduplicated() {
        let addrs: Vec<IpAddr> = [
            "2600:9000:20dd::1",
            "54.230.183.91",
            "54.230.183.22",
            "54.230.183.91",
            "2600:9000:20dd::2",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        assert_eq!(
            dedup_resolved_ips(&addrs),
            vec!["54.230.183.22".to_owned(), "54.230.183.91".to_owned()]
        );
        // A name that answered with IPv6 only yields nothing to report.
        assert!(dedup_resolved_ips(&["2001:db8::1".parse().unwrap()]).is_empty());
    }
    use crate::model::AppGwChain;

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
                appgw: AppGwChain::default(),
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
                appgw: AppGwChain::default(),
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
