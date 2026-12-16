//! High-parallelism TLS:443 prober with router-safe paced DNS resolution and X.509 chain parsing.
//!
//! Key design goals:
//! - **Fast**: Probes up to `--tls-concurrency` (default 256) unique endpoints in parallel and
//!   deduplicates identical targets across records so each FQDN/IP is probed at most once.
//! - **Router-safe DNS**: Uses [`DnsPacer`] (`--dns-qps`, default 140) to smooth lookups below
//!   consumer router DNS rate limits (~300 qps when accounting for dual-stack `A`+`AAAA`), and
//!   retries transient DNS failures/timeouts with exponential backoff.
//! - **Complete certificate inspection**: Wraps `rustls`'s `WebPkiServerVerifier` in
//!   [`CapturingCertVerifier`] so certificate trust/expiry/hostname validity is verified accurately
//!   while still capturing the full returned X.509 chain on expired, self-signed, or mismatched certs.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use azure_core::time::OffsetDateTime;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::{FromDer, X509Certificate, X509Name};

use crate::model::{ExposureRecord, TlsProbeResult};

const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);
const DNS_MAX_RETRIES: usize = 3;
const DNS_RETRY_BACKOFFS_MS: [u64; DNS_MAX_RETRIES] = [250, 750, 1500];

/// Configuration for parallel TLS:443 probing and DNS rate-limiting.
#[derive(Debug, Clone, Copy)]
pub struct TlsProbeConfig {
    pub concurrency: usize,
    pub dns_qps: usize,
    pub timeout: Duration,
    pub verbose: bool,
}

/// Paced DNS rate limiter that keeps outbound DNS lookups smoothly below router caps
/// (e.g. 200 qps for a 300 qps router limit) with zero burst spikes.
struct DnsPacer {
    interval: Duration,
    next_slot: tokio::sync::Mutex<Instant>,
}

impl DnsPacer {
    fn new(qps: usize) -> Self {
        let qps = qps.max(1) as u64;
        let interval = Duration::from_nanos(1_000_000_000 / qps);
        Self {
            interval,
            next_slot: tokio::sync::Mutex::new(Instant::now()),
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
pub async fn probe_records(records: &mut [ExposureRecord], cfg: TlsProbeConfig) {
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

    let pacer = Arc::new(DnsPacer::new(cfg.dns_qps));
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
            cfg.dns_qps,
            cfg.timeout.as_millis()
        );
    }

    let mut tasks = JoinSet::new();
    for key in unique_targets {
        let sem = Arc::clone(&semaphore);
        let pacer = Arc::clone(&pacer);
        let provider = Arc::clone(&crypto_provider);
        let verifier = Arc::clone(&webpki_verifier);
        let timeout = cfg.timeout;

        tasks.spawn(async move {
            let _permit = sem.acquire_owned().await.expect("semaphore never closed");
            let res = probe_one(&key, &pacer, provider, verifier, timeout).await;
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

    let mut valid_count = 0usize;
    let mut tcp_reachable_count = 0usize;
    let mut cert_issue_count = 0usize;
    let mut unreachable_count = 0usize;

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

        if probe.status == "Valid" {
            valid_count += 1;
        } else if probe.status == "TCP Reachable" {
            tcp_reachable_count += 1;
        } else if probe.status.starts_with("Cert ") {
            cert_issue_count += 1;
        } else {
            unreachable_count += 1;
        }
        rec.tls = Some(probe);
    }

    eprintln!(
        "Probed {unique_count} unique target(s) in {:.2}s (records: {valid_count} Valid TLS, {cert_issue_count} cert issues, {tcp_reachable_count} TCP Reachable non-443, {unreachable_count} unreachable/UDP/DNS failed).",
        started.elapsed().as_secs_f64()
    );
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
    port: u16,
    pacer: &DnsPacer,
) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let mut attempt = 0usize;
    loop {
        pacer.acquire_slot().await;

        let lookup =
            tokio::time::timeout(DNS_LOOKUP_TIMEOUT, tokio::net::lookup_host((host, port))).await;
        let (err_msg, is_nxdomain) = match lookup {
            Ok(Ok(addrs)) => {
                let mut list: Vec<SocketAddr> = addrs.collect();
                if !list.is_empty() {
                    // Prefer IPv4 first to avoid slow IPv6 connect timeouts on IPv4-only networks.
                    list.sort_by_key(|a| if a.is_ipv4() { 0u8 } else { 1u8 });
                    return Ok(list);
                }
                ("DNS returned no addresses".to_owned(), true)
            }
            Ok(Err(err)) => {
                // Windows WSAHOST_NOT_FOUND (11001) is usually NXDOMAIN, whereas 11002/timeout is transient.
                let nx = err.raw_os_error() == Some(11001);
                (err.to_string(), nx)
            }
            Err(_) => ("DNS lookup timed out".to_owned(), false),
        };

        // Always retry at least once (protects against a dropped router DNS packet);
        // retry up to DNS_MAX_RETRIES times for timeouts / transient resolver errors.
        let max_retries = if is_nxdomain { 1 } else { DNS_MAX_RETRIES };
        if attempt >= max_retries {
            return Err(err_msg);
        }
        tokio::time::sleep(Duration::from_millis(DNS_RETRY_BACKOFFS_MS[attempt])).await;
        attempt += 1;
    }
}

async fn probe_one(
    key: &ProbeKey,
    pacer: &DnsPacer,
    crypto_provider: Arc<CryptoProvider>,
    webpki_verifier: Arc<WebPkiServerVerifier>,
    timeout: Duration,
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

    let addrs = match resolve_with_pacing_and_retry(&key.connect_host, target_port, pacer).await {
        Ok(addrs) => addrs,
        Err(err) => {
            return TlsProbeResult {
                status: "DNS Not Found".to_owned(),
                details: Some(err),
                ..Default::default()
            };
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
    }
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
}
