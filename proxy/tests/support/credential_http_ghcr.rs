// GHCR exchanges cross the real UDS, CONNECT, verified TLS and HTTP pipeline.
use super::*;
use safeyolo_proxy::credentials::Secret;

const QUERY: &str = "/token?service=ghcr.io&scope=repository:owner/image:pull";
const READ: &str = "/v2/owner/image/manifests/latest";
const FIRST: &str = "v1.abcdefgh0123456789ZYXWVUTSRQPOnmlkjihg";
const SECOND: &str = "v1.replacementZYXW9876543210abcdefghJKLMN";

struct OriginRequest {
    host: String,
    path: String,
    authenticated: bool,
    headers: hyper::HeaderMap,
}

struct Fixture {
    directory: TempDir,
    config: Config,
    ca: rustls::pki_types::CertificateDer<'static>,
    parent: tokio::task::JoinHandle<()>,
    seen: Arc<Mutex<Vec<OriginRequest>>>,
    response_mode: Arc<AtomicUsize>,
}

impl Fixture {
    async fn new(policy: Value) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("agent.sock");
        let policy_path = directory.path().join("policy.json");
        std::fs::write(&policy_path, policy.to_string()).unwrap();
        let mut config = super::config(&directory, &policy_path, &socket, true);
        let tls = configure_h2_test_tls(&directory, &mut config, "ghcr.io");
        let origin =
            rcgen::generate_simple_self_signed(vec!["ghcr.io".into(), "other.test".into()])
                .unwrap();
        std::fs::write(config.upstream_ca_file.as_ref().unwrap(), origin.cert.pem()).unwrap();
        let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![origin.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(origin.signing_key.serialize_der()).into(),
        )
        .unwrap();
        server_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let (listener, address) = test_owned_endpoint::bind().await;
        config.parent_proxy = Some(format!("http://{address}"));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let counter = Arc::new(AtomicUsize::new(0));
        let response_mode = Arc::new(AtomicUsize::new(0));
        let parent = tokio::spawn({
            let seen = seen.clone();
            let response_mode = response_mode.clone();
            async move {
                let mut children = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        peer=listener.accept() => {
                            let (mut peer,_)=peer.unwrap();
                            let acceptor=acceptor.clone(); let seen=seen.clone(); let counter=counter.clone(); let response_mode=response_mode.clone();
                            children.spawn(async move {
                                let mut head=Vec::new();
                                while !head.ends_with(b"\r\n\r\n") {head.push(peer.read_u8().await.unwrap());}
                                let host=std::str::from_utf8(&head).unwrap().lines().next().unwrap().split_whitespace().nth(1).unwrap().to_owned();
                                assert!(matches!(host.as_str(),"ghcr.io:443"|"other.test:443"));
                                peer.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                                // A TLS failure is an expected negative control.
                                let Ok(tls)=acceptor.accept(peer).await else { return; };
                                let h2=tls.get_ref().1.alpn_protocol()==Some(b"h2".as_slice());
                                let service=service_fn(move |request:Request<Incoming>| {
                                    let seen=seen.clone(); let counter=counter.clone(); let host=host.clone(); let response_mode=response_mode.clone();
                                    async move {
                                        let (request,body)=request.into_parts();
                                        let body=body.collect().await.unwrap();
                                        let path=request.uri.path_and_query().unwrap().as_str().to_owned();
                                        let authenticated=request.headers.contains_key("authorization") || request.headers.contains_key("x-final-auth")
                                            || body.trailers().is_some_and(|trailers|trailers.contains_key("authorization"));
                                        seen.lock().unwrap().push(OriginRequest {host:host.clone(),path:path.clone(),authenticated,headers:request.headers.clone()});
                                        let (status,body,location) = if path.starts_with("/token") {
                                            let token=if counter.fetch_add(1,Ordering::SeqCst).is_multiple_of(2) {FIRST} else {SECOND};
                                            match response_mode.load(Ordering::SeqCst) {
                                                1 => (401,json!({"token":token}).to_string(),None),
                                                2 => (200,format!("{{\"token\":\"{token}\",\"expires_in\":\"bad\"}}"),None),
                                                3 => (302,json!({"token":token}).to_string(),Some("https://other.test/token")),
                                                4 => (200,format!("{{\"token\":\"{token}\",\"unused\":\"{}\"}}","x".repeat(65536)),None),
                                                5 => (200,json!({"token":"opaque"}).to_string(),None),
                                                _ => (200,json!({"token":token}).to_string(),None),
                                            }
                                        } else if path.contains("redirect") {
                                            (307,String::new(),Some("https://other.test/v2/owner/image/manifests/latest"))
                                        } else {(200,"small-public-blob".to_owned(),None)};
                                        let mut reply=hyper::Response::builder().status(status).header("content-type","application/json");
                                        if let Some(location)=location {reply=reply.header("location",location);}
                                        let body=if request.method==hyper::Method::HEAD {String::new()} else {body};
                                        Ok::<_,Infallible>(reply.body(Full::new(Bytes::from(body))).unwrap())
                                    }
                                });
                                if h2 {
                                    let _=hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(tls),service).await;
                                } else {
                                    let _=hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls),service).await;
                                }
                            });
                        }
                        _=children.join_next(), if !children.is_empty() => {}
                    }
                }
            }
        });
        Self {
            directory,
            config,
            ca: tls.proxy_ca,
            parent,
            seen,
            response_mode,
        }
    }
    async fn fetch(
        &self,
        host: &str,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        h2: bool,
    ) -> (u16, Vec<u8>) {
        tokio::time::timeout(
            Duration::from_secs(10),
            fetch(
                &self.config.listeners[0].socket_path,
                self.ca.clone(),
                host,
                method,
                path,
                headers,
                h2,
            ),
        )
        .await
        .expect("GHCR request deadline")
    }
    async fn token(&self, h2: bool) -> String {
        let (status, bytes) = self.fetch("ghcr.io", "GET", QUERY, &[], h2).await;
        assert_eq!(status, 200);
        serde_json::from_slice::<Value>(&bytes).unwrap()["token"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.parent.abort();
    }
}

fn default_policy() -> Value {
    json!({"hosts":{"*":{"egress":"allow","unknown_credentials":"prompt"}}})
}

async fn assert_no_pending(directory: &TempDir) {
    let reply = super::raw_admin_exchange(directory,b"GET /admin/approvals HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer credential-http-admin\r\nConnection: close\r\n\r\n").await;
    let split = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    assert!(reply.starts_with(b"HTTP/1.1 200"));
    let body: Value = serde_json::from_slice(&reply[split + 4..]).unwrap();
    assert!(body["approvals"].as_array().unwrap().is_empty());
}

async fn fetch(
    socket: &std::path::Path,
    ca: rustls::pki_types::CertificateDer<'static>,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    h2: bool,
) -> (u16, Vec<u8>) {
    let reply = fetch_response(socket, ca, host, method, path, headers, h2).await;
    (reply.status().as_u16(), reply.into_body())
}

async fn fetch_response(
    socket: &std::path::Path,
    ca: rustls::pki_types::CertificateDer<'static>,
    host: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    h2: bool,
) -> hyper::Response<Vec<u8>> {
    let mut request = Request::builder()
        .method(method)
        .uri(format!("https://{host}{path}"))
        .header("host", host);
    for (key, value) in headers {
        request = request.header(*key, *value);
    }
    fetch_request(
        socket,
        ca,
        request.body(Full::new(Bytes::new())).unwrap(),
        h2,
    )
    .await
}

pub(super) async fn fetch_request(
    socket: &std::path::Path,
    ca: rustls::pki_types::CertificateDer<'static>,
    request: Request<Full<Bytes>>,
    h2: bool,
) -> hyper::Response<Vec<u8>> {
    tokio::time::timeout(Duration::from_secs(30), async {
        let host = request.uri().host().unwrap().to_owned();
        let stream = connect_tls(socket, ca, &host, h2).await;
        let (reply, connection) = if h2 {
            let (mut sender, connection) =
                hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
                    .await
                    .unwrap();
            let connection = tokio::spawn(connection);
            (sender.send_request(request).await.unwrap(), connection)
        } else {
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .unwrap();
            let connection = tokio::spawn(connection);
            (sender.send_request(request).await.unwrap(), connection)
        };
        let (parts, body) = reply.into_parts();
        let bytes = http_body_util::Limited::new(body, 256 * 1024)
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        connection.abort();
        hyper::Response::from_parts(parts, bytes)
    })
    .await
    .expect("owned HTTPS response deadline")
}

pub(super) async fn connect_tls(
    socket: &std::path::Path,
    ca: rustls::pki_types::CertificateDer<'static>,
    host: &str,
    h2: bool,
) -> tokio_rustls::client::TlsStream<UnixStream> {
    let mut stream = UnixStream::connect(socket).await.unwrap();
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = super::response_head(&mut stream).await;
    assert!(head.starts_with(b"HTTP/1.1 200"), "CONNECT failed");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![if h2 {
        b"h2".to_vec()
    } else {
        b"http/1.1".to_vec()
    }];
    tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(
            rustls::pki_types::ServerName::try_from(host.to_owned()).unwrap(),
            stream,
        )
        .await
        .unwrap()
}
