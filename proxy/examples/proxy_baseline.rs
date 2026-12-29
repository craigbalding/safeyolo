//! Loopback performance & allocation baseline harness for the SafeYOLO proxy.
//!
//! Measures:
//! 1. Micro-benchmarks of key hot-path components (MITM cert generation,
//!    TraceStore append at different fill levels, Metrics request/response).
//! 2. End-to-end loopback proxy workloads (plain H1 keep-alive, HTTPS H1
//!    keep-alive, HTTPS H2 multiplexed c=1 & c=16, HTTPS CONNECT burst,
//!    Agent LLM profile with pattern scanner + credential guard + 64 KiB body,
//!    and HTTPS H2 with X-SafeYolo-Trace: 1 opt-in).
//!
//! Uses a thread-tagged counting global allocator so heap allocation counts
//! and bytes reflect ONLY proxy runtime + proxy background threads (excluding
//! the benchmark client and loopback origin server), plus direct-vs-proxied
//! wall-clock and process CPU deltas.
//!
//! Usage:
//!   cargo run --release --example proxy_baseline
//!   cargo run --release --example proxy_baseline -- --json

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    convert::Infallible,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode, body::Incoming, header, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use safeyolo_http_proxy::start_proxy;
use safeyolo_proxy::{AgentListener, Config, Inspection};
use safeyolo_request_trace::{Settings as TraceSettings, Step as TraceStep, TraceStore};
use serde_json::json;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UnixStream},
    sync::Semaphore,
};

// ---------------------------------------------------------------------------
// Thread-tagged counting allocator (counts proxy threads only)
// ---------------------------------------------------------------------------

thread_local! {
    static IS_HARNESS_THREAD: Cell<bool> = const { Cell::new(false) };
}

static RECORDING: AtomicBool = AtomicBool::new(false);
static PROXY_ALLOCS: AtomicU64 = AtomicU64::new(0);
static PROXY_ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);

struct CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null()
            && RECORDING.load(Ordering::Relaxed)
            && !IS_HARNESS_THREAD.try_with(Cell::get).unwrap_or(true)
        {
            PROXY_ALLOCS.fetch_add(1, Ordering::Relaxed);
            PROXY_ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null()
            && RECORDING.load(Ordering::Relaxed)
            && !IS_HARNESS_THREAD.try_with(Cell::get).unwrap_or(true)
        {
            PROXY_ALLOCS.fetch_add(1, Ordering::Relaxed);
            PROXY_ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let next = unsafe { System.realloc(ptr, layout, new_size) };
        if !next.is_null()
            && RECORDING.load(Ordering::Relaxed)
            && !IS_HARNESS_THREAD.try_with(Cell::get).unwrap_or(true)
        {
            PROXY_ALLOCS.fetch_add(1, Ordering::Relaxed);
            PROXY_ALLOC_BYTES.fetch_add(new_size as u64, Ordering::Relaxed);
        }
        next
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

struct AllocSnapshot {
    allocs: u64,
    bytes: u64,
}

fn start_alloc_recording() {
    PROXY_ALLOCS.store(0, Ordering::SeqCst);
    PROXY_ALLOC_BYTES.store(0, Ordering::SeqCst);
    RECORDING.store(true, Ordering::SeqCst);
}

fn stop_alloc_recording() -> AllocSnapshot {
    RECORDING.store(false, Ordering::SeqCst);
    AllocSnapshot {
        allocs: PROXY_ALLOCS.load(Ordering::SeqCst),
        bytes: PROXY_ALLOC_BYTES.load(Ordering::SeqCst),
    }
}

fn process_cpu_us() -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "CLOCK_PROCESS_CPUTIME_ID unavailable");
    (ts.tv_sec as f64) * 1_000_000.0 + (ts.tv_nsec as f64) / 1_000.0
}

fn rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Stats helpers
// ---------------------------------------------------------------------------

struct MicroResult {
    name: &'static str,
    iterations: usize,
    mean_us: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    allocs_per_op: f64,
    bytes_per_op: f64,
}

struct E2eResult {
    name: &'static str,
    requests: usize,
    concurrency: usize,
    wall_ms: f64,
    rps: f64,
    p50_us: f64,
    p95_us: f64,
    p99_us: f64,
    cpu_us_per_req: f64,
    proxy_allocs_per_req: f64,
    proxy_bytes_per_req: f64,
    origin_accepts: usize,
    audit_bytes_per_req: f64,
    direct_p50_us: Option<f64>,
    direct_cpu_us_per_req: Option<f64>,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn run_micro<F: FnMut()>(
    name: &'static str,
    warmup: usize,
    iterations: usize,
    mut f: F,
) -> MicroResult {
    for _ in 0..warmup {
        f();
    }
    let mut samples = Vec::with_capacity(iterations);
    IS_HARNESS_THREAD.with(|c| c.set(false));
    start_alloc_recording();
    for _ in 0..iterations {
        let t0 = Instant::now();
        f();
        samples.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    let alloc = stop_alloc_recording();
    IS_HARNESS_THREAD.with(|c| c.set(true));

    samples.sort_by(|a, b| a.total_cmp(b));
    let mean_us = samples.iter().sum::<f64>() / samples.len() as f64;
    MicroResult {
        name,
        iterations,
        mean_us,
        p50_us: percentile(&samples, 0.50),
        p95_us: percentile(&samples, 0.95),
        p99_us: percentile(&samples, 0.99),
        allocs_per_op: alloc.allocs as f64 / iterations as f64,
        bytes_per_op: alloc.bytes as f64 / iterations as f64,
    }
}

// ---------------------------------------------------------------------------
// Micro-benchmarks of individual suspected hot spots
// ---------------------------------------------------------------------------

fn run_micro_suite() -> Vec<MicroResult> {
    let mut results = Vec::new();

    // 1. Uncached MITM leaf certificate issuance + ServerConfig construction
    let (ca_pem, _) = safeyolo_proxy::tls::CertificateAuthority::create().unwrap();
    let ca = safeyolo_proxy::tls::CertificateAuthority::from_pem(ca_pem.as_bytes()).unwrap();
    let now = time::OffsetDateTime::now_utc();
    results.push(run_micro("ca.server_config(issue+sign)", 5, 100, || {
        let cfg = ca.server_config("api.anthropic.com", now).unwrap();
        std::hint::black_box(cfg);
    }));

    // 2. TraceStore::append when store is nearly empty vs filled to default cap (1000)
    {
        let store = TraceStore::new(TraceSettings::default());
        let mut seq = 0u64;
        results.push(run_micro("trace_store.append(n=1)", 10, 500, || {
            seq += 1;
            let mut step = TraceStep::new("network-guard", "request", "evaluated", 1000.0);
            step.outcome = Some("allowed".into());
            step.duration_us = Some(42.into());
            store
                .append("req-single", Some("alice"), step, 1000.0)
                .unwrap();
            std::hint::black_box(seq);
        }));
    }
    {
        let store = TraceStore::new(TraceSettings::default());
        for i in 0..1000 {
            let step = TraceStep::new("network-guard", "request", "evaluated", 1000.0);
            store
                .append(
                    &format!("req-seed-{i}"),
                    Some(&format!("agent-{}", i % 10)),
                    step,
                    1000.0,
                )
                .unwrap();
        }
        let mut seq = 0u64;
        results.push(run_micro("trace_store.append(n=1000)", 10, 500, || {
            seq += 1;
            let mut step = TraceStep::new("credential-guard", "request", "evaluated", 1001.0);
            step.outcome = Some("no_detection".into());
            step.duration_us = Some(42.into());
            store
                .append("req-seed-500", Some("agent-0"), step, 1001.0)
                .unwrap();
            std::hint::black_box(seq);
        }));
    }

    // 3. Metrics::request + Metrics::response (2 mutexes + BigInt + IndexMap)
    {
        let metrics = safeyolo_proxy::metrics::Metrics::new(|| 1000.0);
        results.push(run_micro("metrics.request+response", 50, 2000, || {
            let started = metrics.request("api.anthropic.com", || 1001.0).unwrap();
            metrics
                .response("api.anthropic.com", Some(started), None, Some(200), || {
                    1001.005
                })
                .unwrap();
        }));
    }

    results
}

// ---------------------------------------------------------------------------
// Loopback origin servers (H1 plain, H1 TLS, H2 TLS)
// ---------------------------------------------------------------------------

struct BenchTls {
    proxy_ca: rustls::pki_types::CertificateDer<'static>,
    origin_cert: rustls::pki_types::CertificateDer<'static>,
    origin_key: Vec<u8>,
}

fn setup_tls(dir: &TempDir, cfg: &mut Config, host: &str) -> BenchTls {
    let proxy_ca = {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca = params.self_signed(&key).unwrap();
        let path = dir.path().join("mitmproxy-ca.pem");
        std::fs::write(&path, format!("{}{}", key.serialize_pem(), ca.pem())).unwrap();
        cfg.tls_ca_file = Some(path);
        ca.der().clone()
    };
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
    let upstream_path = dir.path().join("upstream.pem");
    std::fs::write(&upstream_path, cert.pem()).unwrap();
    cfg.upstream_ca_file = Some(upstream_path);
    BenchTls {
        proxy_ca,
        origin_cert: cert.der().clone(),
        origin_key: signing_key.serialize_der(),
    }
}

fn origin_tls_config(tls: &BenchTls, alpn: Vec<Vec<u8>>) -> Arc<rustls::ServerConfig> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![tls.origin_cert.clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(tls.origin_key.clone()).into(),
    )
    .unwrap();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

fn client_tls_config(
    ca: rustls::pki_types::CertificateDer<'static>,
    alpn: Vec<Vec<u8>>,
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

async fn start_plain_h1_origin(
    body: Bytes,
    accepts: Arc<AtomicUsize>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let _ = stream.set_nodelay(true);
            accepts.fetch_add(1, Ordering::Relaxed);
            let body = body.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let body = body.clone();
                    async move {
                        let _ = req.into_body().collect().await;
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(body))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

async fn start_tls_origin(
    tls_cfg: Arc<rustls::ServerConfig>,
    http2: bool,
    body: Bytes,
    accepts: Arc<AtomicUsize>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_cfg);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let _ = stream.set_nodelay(true);
            accepts.fetch_add(1, Ordering::Relaxed);
            let acceptor = acceptor.clone();
            let body = body.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| {
                    let body = body.clone();
                    async move {
                        let _ = req.into_body().collect().await;
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(body))
                                .unwrap(),
                        )
                    }
                });
                if http2 {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(true)
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                }
            });
        }
    });
    (addr, handle)
}

fn make_proxy_config(
    dir: &TempDir,
    policy_path: &Path,
    socket: &Path,
    with_inspection: bool,
) -> Config {
    let token_path = dir.path().join("admin-token");
    std::fs::write(&token_path, b"bench-admin-token").unwrap();
    Config {
        native_product: false,
        ingress_bindings: vec![],
        native_settings: None,
        native_config_dir: None,
        native_config_path: None,
        listeners: vec![AgentListener {
            agent_id: "bench-agent".into(),
            socket_path: socket.to_owned(),
            source_id: None,
        }],
        data_dir: Some(dir.path().join("data")),
        policy_file: Some(policy_path.to_owned()),
        gateway_builtin_services_dir: None,
        gateway_services_dir: None,
        network_guard_enabled: true,
        network_guard_block: true,
        network_guard_homoglyph: true,
        credential_guard_block: true,
        circuit_breaker_enabled: true,
        circuit_state_file: None,
        agent_api_enabled: false,
        test_context_block: true,
        test_context_inject_declared: false,
        test_context_declared_ttl: json!(900),
        sse_streaming_enabled: true,
        sse_stream_json: false,
        flow_store_enabled: false,
        flow_store_db_path: dir.path().join("flows.sqlite3"),
        flow_pruner_max: 5000,
        flow_pruner_max_body_bytes: 1024 * 1024 * 1024,
        admin_port: Some(0),
        admin_api_token_file: Some(token_path),
        admin_shield_extra_ports: String::new(),
        readiness_file: dir.path().join("ready.json"),
        reload_id: None,
        audit_log_path: Some(dir.path().join("audit.jsonl")),
        audit_log_request_start: false,
        retired_event_log: Default::default(),
        parent_proxy: None,
        parent_proxy_agents: Vec::new(),
        parent_proxy_hosts: Vec::new(),
        gateway_loopback_endpoints: Vec::new(),
        target_ip_mappings: Vec::new(),
        upstream_ca_file: None,
        tls_ca_file: None,
        ignore_hosts: Vec::new(),
        via_token: Some("safeyolo-bench".into()),
        inspection: with_inspection.then(|| Inspection {
            policy_file: policy_path.to_owned(),
            block_request: true,
            block_response: true,
            block_websocket_request: false,
            block_websocket_response: false,
        }),
        collaboration: Default::default(),
        resource_diagnostics: Default::default(),
    }
}

fn write_policy(path: &Path, with_patterns: bool) {
    let mut doc = json!({
        "permissions": [
            {"action": "network:request", "resource": "*", "effect": "allow"}
        ],
        "addons": {
            "credential_guard": {"enabled": true}
        }
    });
    if with_patterns {
        doc["scan_patterns"] = json!([
            {"name": "req-secret-1", "pattern": "SUPER_SECRET_CANARY_TOKEN_9999", "scope": ["body", "headers"], "target": "request", "action": "block"},
            // Match the same text without embedding a literal key marker in source.
            {"name": "req-secret-2", "pattern": "BEGIN RSA PRIVATE[ ]KEY", "scope": ["body"], "target": "request", "action": "block"},
            {"name": "req-secret-3", "pattern": "AKIA[0-9A-Z]{16}", "scope": ["body", "headers"], "target": "request", "action": "block"},
            {"name": "resp-secret-1", "pattern": "EXFIL_MARKER_CANARY_8888", "scope": ["body"], "target": "response", "action": "block"}
        ]);
    }
    std::fs::write(path, doc.to_string()).unwrap();
}

async fn open_connect_tunnel(
    socket: &Path,
    authority: &str,
    server_name: &str,
    tls_cfg: Arc<rustls::ClientConfig>,
) -> tokio_rustls::client::TlsStream<UnixStream> {
    let mut uds = UnixStream::connect(socket).await.unwrap();
    uds.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut reply = Vec::with_capacity(64);
    while !reply.ends_with(b"\r\n\r\n") {
        reply.push(uds.read_u8().await.unwrap());
    }
    assert!(
        reply.starts_with(b"HTTP/1.1 200"),
        "CONNECT failed: {}",
        String::from_utf8_lossy(&reply)
    );
    tokio_rustls::TlsConnector::from(tls_cfg)
        .connect(
            rustls::pki_types::ServerName::try_from(server_name.to_owned()).unwrap(),
            uds,
        )
        .await
        .unwrap()
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Scenario runners
// ---------------------------------------------------------------------------

async fn bench_direct_h1_plain(addr: SocketAddr, warmup: usize, n: usize) -> (f64, f64) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    for _ in 0..warmup {
        sender.ready().await.unwrap();
        let req = Request::builder()
            .method("GET")
            .uri("/ping")
            .header(header::HOST, "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
    }
    let mut latencies = Vec::with_capacity(n);
    let cpu0 = process_cpu_us();
    for _ in 0..n {
        let t0 = Instant::now();
        sender.ready().await.unwrap();
        let req = Request::builder()
            .method("GET")
            .uri("/ping")
            .header(header::HOST, "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
        latencies.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    let cpu_us = (process_cpu_us() - cpu0) / n as f64;
    driver.abort();
    latencies.sort_by(|a, b| a.total_cmp(b));
    (percentile(&latencies, 0.50), cpu_us)
}

async fn bench_direct_h2_tls(
    addr: SocketAddr,
    ca: rustls::pki_types::CertificateDer<'static>,
    warmup: usize,
    n: usize,
    concurrency: usize,
    req_body: Bytes,
) -> (f64, f64) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let _ = stream.set_nodelay(true);
    let tls_cfg = client_tls_config(ca, vec![b"h2".to_vec()]);
    let tls = tokio_rustls::TlsConnector::from(tls_cfg)
        .connect(
            rustls::pki_types::ServerName::try_from("localhost").unwrap(),
            stream,
        )
        .await
        .unwrap();
    let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    for _ in 0..warmup {
        let mut s = sender.clone();
        s.ready().await.unwrap();
        let req = Request::builder()
            .method(if req_body.is_empty() { "GET" } else { "POST" })
            .uri("https://localhost/v1/messages")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(req_body.clone()))
            .unwrap();
        let resp = s.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
    }

    let sem = Arc::new(Semaphore::new(concurrency));
    let cpu0 = process_cpu_us();
    let mut handles = Vec::with_capacity(n);
    for _ in 0..n {
        let permit = sem.clone().acquire_owned().await.unwrap();
        let mut s = sender.clone();
        let body = req_body.clone();
        handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            s.ready().await.unwrap();
            let req = Request::builder()
                .method(if body.is_empty() { "GET" } else { "POST" })
                .uri("https://localhost/v1/messages")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(body))
                .unwrap();
            let resp = s.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = resp.into_body().collect().await.unwrap();
            drop(permit);
            t0.elapsed().as_nanos() as f64 / 1000.0
        }));
    }
    let mut latencies = Vec::with_capacity(n);
    for h in handles {
        latencies.push(h.await.unwrap());
    }
    let cpu_us = (process_cpu_us() - cpu0) / n as f64;
    driver.abort();
    latencies.sort_by(|a, b| a.total_cmp(b));
    (percentile(&latencies, 0.50), cpu_us)
}

async fn bench_proxied_h1_plain(
    socket: &Path,
    authority: &str,
    audit_path: &Path,
    origin_accepts: &Arc<AtomicUsize>,
    warmup: usize,
    n: usize,
    direct: (f64, f64),
) -> E2eResult {
    let uds = UnixStream::connect(socket).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(uds))
        .await
        .unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let uri = format!("http://{authority}/ping");
    for _ in 0..warmup {
        sender.ready().await.unwrap();
        let req = Request::builder()
            .method("GET")
            .uri(&uri)
            .header(header::HOST, authority)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    origin_accepts.store(0, Ordering::SeqCst);
    let audit0 = file_len(audit_path);
    let mut latencies = Vec::with_capacity(n);
    let cpu0 = process_cpu_us();
    let wall0 = Instant::now();
    start_alloc_recording();
    for _ in 0..n {
        let t0 = Instant::now();
        sender.ready().await.unwrap();
        let req = Request::builder()
            .method("GET")
            .uri(&uri)
            .header(header::HOST, authority)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
        latencies.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    let wall_ms = wall0.elapsed().as_secs_f64() * 1000.0;
    let cpu_us = (process_cpu_us() - cpu0) / n as f64;
    let alloc = stop_alloc_recording();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let audit_delta = file_len(audit_path).saturating_sub(audit0);
    let accepts = origin_accepts.load(Ordering::SeqCst);
    driver.abort();

    latencies.sort_by(|a, b| a.total_cmp(b));
    E2eResult {
        name: "1. plain_h1_keepalive",
        requests: n,
        concurrency: 1,
        wall_ms,
        rps: (n as f64) / (wall_ms / 1000.0),
        p50_us: percentile(&latencies, 0.50),
        p95_us: percentile(&latencies, 0.95),
        p99_us: percentile(&latencies, 0.99),
        cpu_us_per_req: cpu_us,
        proxy_allocs_per_req: alloc.allocs as f64 / n as f64,
        proxy_bytes_per_req: alloc.bytes as f64 / n as f64,
        origin_accepts: accepts,
        audit_bytes_per_req: audit_delta as f64 / n as f64,
        direct_p50_us: Some(direct.0),
        direct_cpu_us_per_req: Some(direct.1),
    }
}

async fn bench_proxied_https_h1_keepalive(
    socket: &Path,
    authority: &str,
    proxy_ca: rustls::pki_types::CertificateDer<'static>,
    audit_path: &Path,
    origin_accepts: &Arc<AtomicUsize>,
    warmup: usize,
    n: usize,
) -> E2eResult {
    let tls_cfg = client_tls_config(proxy_ca, vec![b"http/1.1".to_vec()]);
    let tls = open_connect_tunnel(socket, authority, "localhost", tls_cfg).await;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });

    for _ in 0..warmup {
        sender.ready().await.unwrap();
        let req = Request::builder()
            .method("GET")
            .uri("/ping")
            .header(header::HOST, authority)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    origin_accepts.store(0, Ordering::SeqCst);
    let audit0 = file_len(audit_path);
    let mut latencies = Vec::with_capacity(n);
    let cpu0 = process_cpu_us();
    let wall0 = Instant::now();
    start_alloc_recording();
    for _ in 0..n {
        let t0 = Instant::now();
        sender.ready().await.unwrap();
        let req = Request::builder()
            .method("GET")
            .uri("/ping")
            .header(header::HOST, authority)
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
        latencies.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    let wall_ms = wall0.elapsed().as_secs_f64() * 1000.0;
    let cpu_us = (process_cpu_us() - cpu0) / n as f64;
    let alloc = stop_alloc_recording();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let audit_delta = file_len(audit_path).saturating_sub(audit0);
    let accepts = origin_accepts.load(Ordering::SeqCst);
    driver.abort();

    latencies.sort_by(|a, b| a.total_cmp(b));
    E2eResult {
        name: "2. https_h1_keepalive(1_tunnel)",
        requests: n,
        concurrency: 1,
        wall_ms,
        rps: (n as f64) / (wall_ms / 1000.0),
        p50_us: percentile(&latencies, 0.50),
        p95_us: percentile(&latencies, 0.95),
        p99_us: percentile(&latencies, 0.99),
        cpu_us_per_req: cpu_us,
        proxy_allocs_per_req: alloc.allocs as f64 / n as f64,
        proxy_bytes_per_req: alloc.bytes as f64 / n as f64,
        origin_accepts: accepts,
        audit_bytes_per_req: audit_delta as f64 / n as f64,
        direct_p50_us: None,
        direct_cpu_us_per_req: None,
    }
}

#[allow(clippy::too_many_arguments)]
async fn bench_proxied_https_h2(
    name: &'static str,
    socket: &Path,
    authority: &str,
    proxy_ca: rustls::pki_types::CertificateDer<'static>,
    audit_path: &Path,
    origin_accepts: &Arc<AtomicUsize>,
    warmup: usize,
    n: usize,
    concurrency: usize,
    req_body: Bytes,
    trace_opt_in: bool,
    extra_headers: bool,
    direct: Option<(f64, f64)>,
) -> E2eResult {
    let tls_cfg = client_tls_config(proxy_ca, vec![b"h2".to_vec()]);
    let tls = open_connect_tunnel(socket, authority, "localhost", tls_cfg).await;
    let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(tls))
        .await
        .unwrap();
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    let uri = format!("https://{authority}/v1/messages");

    let build_req = |body: Bytes| {
        let mut b = Request::builder()
            .method(if body.is_empty() { "GET" } else { "POST" })
            .uri(&uri)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::USER_AGENT, "safeyolo-bench/1.0");
        if extra_headers {
            b = b
                .header("x-request-id", "550e8400-e29b-41d4-a716-446655440000")
                .header("anthropic-version", "2023-06-01")
                .header("accept", "text/event-stream, application/json")
                .header("accept-encoding", "identity")
                .header("x-client-version", "1.0.0")
                .header(
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                );
        }
        if trace_opt_in {
            b = b.header("x-safeyolo-trace", "1");
        }
        b.body(Full::new(body)).unwrap()
    };

    for _ in 0..warmup {
        let mut s = sender.clone();
        s.ready().await.unwrap();
        let resp = s.send_request(build_req(req_body.clone())).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    origin_accepts.store(0, Ordering::SeqCst);
    let audit0 = file_len(audit_path);
    let sem = Arc::new(Semaphore::new(concurrency));
    let cpu0 = process_cpu_us();
    let wall0 = Instant::now();
    start_alloc_recording();

    let mut handles = Vec::with_capacity(n);
    for _ in 0..n {
        let permit = sem.clone().acquire_owned().await.unwrap();
        let mut s = sender.clone();
        let req = build_req(req_body.clone());
        handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            s.ready().await.unwrap();
            let resp = s.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = resp.into_body().collect().await.unwrap();
            drop(permit);
            t0.elapsed().as_nanos() as f64 / 1000.0
        }));
    }
    let mut latencies = Vec::with_capacity(n);
    for h in handles {
        latencies.push(h.await.unwrap());
    }
    let wall_ms = wall0.elapsed().as_secs_f64() * 1000.0;
    let cpu_us = (process_cpu_us() - cpu0) / n as f64;
    let alloc = stop_alloc_recording();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let audit_delta = file_len(audit_path).saturating_sub(audit0);
    let accepts = origin_accepts.load(Ordering::SeqCst);
    driver.abort();

    latencies.sort_by(|a, b| a.total_cmp(b));
    E2eResult {
        name,
        requests: n,
        concurrency,
        wall_ms,
        rps: (n as f64) / (wall_ms / 1000.0),
        p50_us: percentile(&latencies, 0.50),
        p95_us: percentile(&latencies, 0.95),
        p99_us: percentile(&latencies, 0.99),
        cpu_us_per_req: cpu_us,
        proxy_allocs_per_req: alloc.allocs as f64 / n as f64,
        proxy_bytes_per_req: alloc.bytes as f64 / n as f64,
        origin_accepts: accepts,
        audit_bytes_per_req: audit_delta as f64 / n as f64,
        direct_p50_us: direct.map(|d| d.0),
        direct_cpu_us_per_req: direct.map(|d| d.1),
    }
}

async fn bench_proxied_connect_burst(
    socket: &Path,
    authority: &str,
    proxy_ca: rustls::pki_types::CertificateDer<'static>,
    audit_path: &Path,
    origin_accepts: &Arc<AtomicUsize>,
    warmup: usize,
    n: usize,
) -> E2eResult {
    let tls_cfg = client_tls_config(proxy_ca, vec![b"http/1.1".to_vec()]);
    for _ in 0..warmup {
        let tls = open_connect_tunnel(socket, authority, "localhost", tls_cfg.clone()).await;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("GET")
            .uri("/ping")
            .header(header::HOST, authority)
            .header(header::CONNECTION, "close")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
        driver.abort();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    origin_accepts.store(0, Ordering::SeqCst);
    let audit0 = file_len(audit_path);
    let mut latencies = Vec::with_capacity(n);
    let cpu0 = process_cpu_us();
    let wall0 = Instant::now();
    start_alloc_recording();
    for _ in 0..n {
        let t0 = Instant::now();
        let tls = open_connect_tunnel(socket, authority, "localhost", tls_cfg.clone()).await;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("GET")
            .uri("/ping")
            .header(header::HOST, authority)
            .header(header::CONNECTION, "close")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
        driver.abort();
        latencies.push(t0.elapsed().as_nanos() as f64 / 1000.0);
    }
    let wall_ms = wall0.elapsed().as_secs_f64() * 1000.0;
    let cpu_us = (process_cpu_us() - cpu0) / n as f64;
    let alloc = stop_alloc_recording();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let audit_delta = file_len(audit_path).saturating_sub(audit0);
    let accepts = origin_accepts.load(Ordering::SeqCst);

    latencies.sort_by(|a, b| a.total_cmp(b));
    E2eResult {
        name: "5. https_connect_burst(new_tls)",
        requests: n,
        concurrency: 1,
        wall_ms,
        rps: (n as f64) / (wall_ms / 1000.0),
        p50_us: percentile(&latencies, 0.50),
        p95_us: percentile(&latencies, 0.95),
        p99_us: percentile(&latencies, 0.99),
        cpu_us_per_req: cpu_us,
        proxy_allocs_per_req: alloc.allocs as f64 / n as f64,
        proxy_bytes_per_req: alloc.bytes as f64 / n as f64,
        origin_accepts: accepts,
        audit_bytes_per_req: audit_delta as f64 / n as f64,
        direct_p50_us: None,
        direct_cpu_us_per_req: None,
    }
}

fn main() {
    let json_mode = std::env::args().any(|a| a == "--json");
    IS_HARNESS_THREAD.with(|c| c.set(true));

    // Separate runtimes so proxy threads have IS_HARNESS_THREAD == false
    // and harness (client + origin) threads have IS_HARNESS_THREAD == true.
    let proxy_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("bench-proxy")
        .enable_all()
        .build()
        .unwrap();

    let harness_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("bench-harness")
        .on_thread_start(|| {
            IS_HARNESS_THREAD.with(|c| c.set(true));
        })
        .enable_all()
        .build()
        .unwrap();

    let micros = run_micro_suite();

    // --- Baseline proxy (no pattern scanner) ---
    let dir_base = tempfile::tempdir().unwrap();
    let policy_base = dir_base.path().join("policy.json");
    write_policy(&policy_base, false);
    let sock_base = dir_base.path().join("agent.sock");
    let mut cfg_base = make_proxy_config(&dir_base, &policy_base, &sock_base, false);
    let tls_base = setup_tls(&dir_base, &mut cfg_base, "localhost");
    let audit_base = cfg_base.audit_log_path.clone().unwrap();

    let proxy_base = proxy_rt.block_on(async { start_proxy(cfg_base).await.unwrap() });

    let small_resp = Bytes::from_static(br#"{"ok":true,"status":"ready"}"#);
    let llm_resp = Bytes::from(format!(
        r#"{{"id":"msg_bench","type":"message","content":[{{"type":"text","text":"{}"}}]}}"#,
        "a".repeat(4000)
    ));
    let llm_req = Bytes::from(format!(
        r#"{{"model":"claude-sonnet","max_tokens":1024,"messages":[{{"role":"user","content":"{}"}}]}}"#,
        "The quick brown fox jumps over the lazy dog. ".repeat(1450)
    ));

    let mut e2e = Vec::new();

    harness_rt.block_on(async {
        // 1. Plain H1 keep-alive
        let accepts = Arc::new(AtomicUsize::new(0));
        let (h1_addr, h1_origin) = start_plain_h1_origin(small_resp.clone(), accepts.clone()).await;
        let authority = format!("127.0.0.1:{}", h1_addr.port());
        let direct_h1 = bench_direct_h1_plain(h1_addr, 30, 300).await;
        e2e.push(
            bench_proxied_h1_plain(
                &sock_base,
                &authority,
                &audit_base,
                &accepts,
                30,
                300,
                direct_h1,
            )
            .await,
        );
        h1_origin.abort();

        // 2. HTTPS H1 keep-alive (1 tunnel, 150 requests)
        let accepts = Arc::new(AtomicUsize::new(0));
        let (tls_h1_addr, tls_h1_origin) = start_tls_origin(
            origin_tls_config(&tls_base, vec![b"http/1.1".to_vec()]),
            false,
            small_resp.clone(),
            accepts.clone(),
        )
        .await;
        let h1_tls_auth = format!("localhost:{}", tls_h1_addr.port());
        e2e.push(
            bench_proxied_https_h1_keepalive(
                &sock_base,
                &h1_tls_auth,
                tls_base.proxy_ca.clone(),
                &audit_base,
                &accepts,
                10,
                150,
            )
            .await,
        );

        // 3 & 4. HTTPS H2 multiplexed (c=1 and c=16)
        let accepts_h2 = Arc::new(AtomicUsize::new(0));
        let (tls_h2_addr, tls_h2_origin) = start_tls_origin(
            origin_tls_config(&tls_base, vec![b"h2".to_vec()]),
            true,
            small_resp.clone(),
            accepts_h2.clone(),
        )
        .await;
        let h2_auth = format!("localhost:{}", tls_h2_addr.port());
        let direct_h2_c1 = bench_direct_h2_tls(
            tls_h2_addr,
            tls_base.origin_cert.clone(),
            30,
            300,
            1,
            Bytes::new(),
        )
        .await;
        let direct_h2_c16 = bench_direct_h2_tls(
            tls_h2_addr,
            tls_base.origin_cert.clone(),
            30,
            300,
            16,
            Bytes::new(),
        )
        .await;
        e2e.push(
            bench_proxied_https_h2(
                "3. https_h2_reuse(c=1)",
                &sock_base,
                &h2_auth,
                tls_base.proxy_ca.clone(),
                &audit_base,
                &accepts_h2,
                30,
                300,
                1,
                Bytes::new(),
                false,
                false,
                Some(direct_h2_c1),
            )
            .await,
        );
        e2e.push(
            bench_proxied_https_h2(
                "4. https_h2_reuse(c=16)",
                &sock_base,
                &h2_auth,
                tls_base.proxy_ca.clone(),
                &audit_base,
                &accepts_h2,
                30,
                300,
                16,
                Bytes::new(),
                false,
                false,
                Some(direct_h2_c16),
            )
            .await,
        );

        // 5. HTTPS CONNECT burst (new tunnel + MITM cert issue + client/origin TLS each)
        e2e.push(
            bench_proxied_connect_burst(
                &sock_base,
                &h1_tls_auth,
                tls_base.proxy_ca.clone(),
                &audit_base,
                &accepts,
                5,
                60,
            )
            .await,
        );

        // 6. Same H2 c=1 WITH X-SafeYolo-Trace: 1 enabled (cost of existing step tracer)
        e2e.push(
            bench_proxied_https_h2(
                "6. https_h2_with_trace(c=1)",
                &sock_base,
                &h2_auth,
                tls_base.proxy_ca.clone(),
                &audit_base,
                &accepts_h2,
                30,
                300,
                1,
                Bytes::new(),
                true,
                false,
                Some(direct_h2_c1),
            )
            .await,
        );

        tls_h1_origin.abort();
        tls_h2_origin.abort();
    });

    proxy_rt.block_on(async { proxy_base.shutdown().await });

    // --- LLM-profile proxy (pattern scanner active on req+resp, 64 KiB POST, 4 KiB resp) ---
    let dir_llm = tempfile::tempdir().unwrap();
    let policy_llm = dir_llm.path().join("policy.json");
    write_policy(&policy_llm, true);
    let sock_llm = dir_llm.path().join("agent.sock");
    let mut cfg_llm = make_proxy_config(&dir_llm, &policy_llm, &sock_llm, true);
    let tls_llm = setup_tls(&dir_llm, &mut cfg_llm, "localhost");
    let audit_llm = cfg_llm.audit_log_path.clone().unwrap();
    let proxy_llm = proxy_rt.block_on(async { start_proxy(cfg_llm).await.unwrap() });

    harness_rt.block_on(async {
        let accepts = Arc::new(AtomicUsize::new(0));
        let (addr, origin) = start_tls_origin(
            origin_tls_config(&tls_llm, vec![b"h2".to_vec()]),
            true,
            llm_resp.clone(),
            accepts.clone(),
        )
        .await;
        let auth = format!("localhost:{}", addr.port());
        let direct_llm = bench_direct_h2_tls(
            addr,
            tls_llm.origin_cert.clone(),
            10,
            100,
            1,
            llm_req.clone(),
        )
        .await;
        e2e.push(
            bench_proxied_https_h2(
                "7. llm_64k_post+scanner(c=1)",
                &sock_llm,
                &auth,
                tls_llm.proxy_ca.clone(),
                &audit_llm,
                &accepts,
                10,
                100,
                1,
                llm_req.clone(),
                false,
                true,
                Some(direct_llm),
            )
            .await,
        );
        origin.abort();
    });

    proxy_rt.block_on(async { proxy_llm.shutdown().await });

    let rss_mb = rss_kib().map(|k| k as f64 / 1024.0);

    if json_mode {
        let report = json!({
            "rss_mb": rss_mb,
            "micro": micros.iter().map(|m| json!({
                "name": m.name,
                "iterations": m.iterations,
                "mean_us": m.mean_us,
                "p50_us": m.p50_us,
                "p95_us": m.p95_us,
                "p99_us": m.p99_us,
                "allocs_per_op": m.allocs_per_op,
                "bytes_per_op": m.bytes_per_op,
            })).collect::<Vec<_>>(),
            "e2e": e2e.iter().map(|r| json!({
                "name": r.name,
                "requests": r.requests,
                "concurrency": r.concurrency,
                "wall_ms": r.wall_ms,
                "rps": r.rps,
                "p50_us": r.p50_us,
                "p95_us": r.p95_us,
                "p99_us": r.p99_us,
                "direct_p50_us": r.direct_p50_us,
                "proxy_p50_delta_us": r.direct_p50_us.map(|d| r.p50_us - d),
                "cpu_us_per_req": r.cpu_us_per_req,
                "direct_cpu_us_per_req": r.direct_cpu_us_per_req,
                "proxy_cpu_delta_us": r.direct_cpu_us_per_req.map(|d| r.cpu_us_per_req - d),
                "proxy_allocs_per_req": r.proxy_allocs_per_req,
                "proxy_bytes_per_req": r.proxy_bytes_per_req,
                "origin_accepts": r.origin_accepts,
                "audit_bytes_per_req": r.audit_bytes_per_req,
            })).collect::<Vec<_>>(),
        });
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!("\n=== MICRO-BENCHMARKS (release, in-process) ===");
        println!(
            "{:<32} {:>9} {:>9} {:>9} {:>10} {:>11}",
            "operation", "p50_us", "p95_us", "p99_us", "allocs/op", "bytes/op"
        );
        println!("{}", "-".repeat(86));
        for m in &micros {
            println!(
                "{:<32} {:>9.1} {:>9.1} {:>9.1} {:>10.1} {:>11.0}",
                m.name, m.p50_us, m.p95_us, m.p99_us, m.allocs_per_op, m.bytes_per_op
            );
        }

        println!("\n=== END-TO-END LOOPBACK PROXY BASELINE (release, proxy-only allocs) ===");
        println!(
            "{:<32} {:>7} {:>8} {:>8} {:>8} {:>8} {:>8} {:>9} {:>10} {:>7} {:>8}",
            "scenario",
            "rps",
            "p50_us",
            "p95_us",
            "p99_us",
            "dir_p50",
            "cpu_us",
            "allocs/r",
            "bytes/r",
            "accepts",
            "auditB/r"
        );
        println!("{}", "-".repeat(126));
        for r in &e2e {
            let dir_s = r
                .direct_p50_us
                .map(|v| format!("{v:.0}"))
                .unwrap_or_else(|| "-".into());
            println!(
                "{:<32} {:>7.0} {:>8.0} {:>8.0} {:>8.0} {:>8} {:>8.0} {:>9.0} {:>10.0} {:>7} {:>8.0}",
                r.name,
                r.rps,
                r.p50_us,
                r.p95_us,
                r.p99_us,
                dir_s,
                r.cpu_us_per_req,
                r.proxy_allocs_per_req,
                r.proxy_bytes_per_req,
                r.origin_accepts,
                r.audit_bytes_per_req,
            );
        }
        if let Some(mb) = rss_mb {
            println!("\nProcess RSS at end: {mb:.1} MiB");
        }
    }
}
