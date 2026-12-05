"""HTTPS forwarding through real policy with verification enabled at both peers."""

import hashlib
import http.client
import json
import os
import socket
import ssl
import threading
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from safeyolo.rust_proxy import _ensure_signing_ca
from tests.blackbox.harness.sinkhole_parent import Parent, Request
from tests.proxy_contracts.harness import launch_proxy, request, request_log_report
from tests.proxy_contracts.scenarios import POLICY, Origin
from tests.proxy_contracts.test_http2_contract import origin_certificate


@contextmanager
def mapped_https_origin(chain, key, hosts):
    """Map named fixture authorities through the existing owned parent."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain, key)
    origin = Origin(capture_heads=True)
    origin.socket = context.wrap_socket(origin.socket, server_side=True)

    class MappedRequest(Request):
        def _peer(self, host, port, *, tls_origin):
            assert tls_origin and host in hosts and port == 443, (host, port)
            return socket.create_connection(origin.server_address, timeout=5), False

    parent = Parent(None, None, request_handler=MappedRequest)
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (origin, parent)]
    for thread in threads:
        thread.start()
    try:
        yield origin, f"http://127.0.0.1:{parent.server_address[1]}"
    finally:
        for server in (parent, origin):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=5)
            assert not thread.is_alive()


def intercepted_request(proxy, host, *, method="GET", headers=None, body=None,
                        agent="alice", path="/preserved-chain", ca_file=None):
    """Verify the intercepted leaf, then observe native upstream verification."""
    with socket.socket(socket.AF_UNIX) as raw:
        raw.settimeout(5)
        raw.connect(proxy.paths[agent])
        raw.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
        head = bytearray()
        while not head.endswith(b"\r\n\r\n"):
            byte = raw.recv(1)
            assert byte, head
            head.extend(byte)
        assert head.startswith(b"HTTP/1.1 200"), head
        ca_file = ca_file or proxy.readiness_file.parent / "ca/mitmproxy-ca-cert.pem"
        context = ssl.create_default_context(cafile=ca_file)
        with context.wrap_socket(raw, server_hostname=host) as stream:
            client = http.client.HTTPConnection(host, timeout=5)
            client.sock = stream
            try:
                client.request(method, path, headers=headers or {}, body=body)
                response = client.getresponse()
                return response.status, dict(response.getheaders()), response.read()
            finally:
                client.close()


@pytest.mark.parametrize("host,chain,status", [
    ("rsa-deep-chain.test", "rsa_deep_chain", 200),
    ("nc-constrained.test", "nc_chain", 200),
    ("extra-intermediates.test", "extra_chain", 200),
    ("aia-only.test", "aia_chain", 502),
])
def test_preserved_upstream_chain_variants(proxy_backend, tmp_path, blackbox_chain_material, host, chain, status):
    public, private = blackbox_chain_material
    directory = tmp_path / proxy_backend
    _ensure_signing_ca(directory / "ca")
    policy = f'''budget = 12000
[hosts."{host}"]
egress = "allow"
[hosts."*"]
egress = "deny"
'''
    with mapped_https_origin(public / f"{chain}.pem", private / f"{chain}.key", (host,)) as (origin, parent):
        with launch_proxy(proxy_backend, directory, policy, native_policy=True, tls=True,
                          upstream_ca=public / "ca.crt", parent_proxy=parent) as proxy:
            observed, _, body = intercepted_request(proxy, host)
            assert observed == status, body
            assert origin.requests == ([{"method": "GET", "target": "/preserved-chain"}] if status == 200 else [])
            assert proxy.events("tls.passthrough.start") == []


@pytest.mark.parametrize("effect,default_effect,status", [("deny", "allow", 200), ("allow", "deny", 403)])
def test_connect_has_no_http_path(proxy_backend, tmp_path, effect, default_effect, status):
    """An authority-form CONNECT must not match an HTTP slash-path condition."""
    directory = tmp_path / proxy_backend
    directory.mkdir()
    _ensure_signing_ca(directory / "ca")
    policy = f'''[[permissions]]
action = "network:request"
resource = "*"
effect = "{default_effect}"
[[permissions]]
action = "network:request"
resource = "localhost/*"
effect = "{effect}"
condition = {{ method = "CONNECT", path_prefix = "/" }}
'''
    # Restore the production eager CONNECT behavior. Admission authorizes this
    # TCP contact; a denied CONNECT still opens no destination connection.
    with socket.socket() as origin:
        origin.bind(("127.0.0.1", 0))
        origin.listen()
        origin.settimeout(0.2)
        authority = f"localhost:{origin.getsockname()[1]}"
        with launch_proxy(proxy_backend, directory, policy, tls=True, eager_connect=True) as proxy:
            with socket.socket(socket.AF_UNIX) as raw:
                raw.settimeout(5)
                raw.connect(proxy.paths["alice"])
                raw.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                response = http.client.HTTPResponse(raw)
                response.begin()
                assert response.status == status
                response.close()
            if status == 200:
                accepted, _ = origin.accept()
                with accepted:
                    accepted.settimeout(2)
                    assert accepted.recv(1) == b""
                assert len(proxy.events("traffic.egress")) == 1
            else:
                with pytest.raises(TimeoutError):
                    origin.accept()
                assert proxy.events("traffic.egress") == []


@pytest.mark.parametrize("certificate_host,trusted,status", [
    ("localhost", True, 200),
    ("wrong.invalid", True, 502),
    ("localhost", False, 502),
])
def test_https_origin_verification(proxy_backend, tmp_path, certificate_host, trusted, status):
    directory = tmp_path / proxy_backend
    directory.mkdir()
    _ensure_signing_ca(directory / "ca")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, certificate_host)])
    now = datetime.now(UTC)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName(certificate_host)]), critical=False)
                   .sign(key, hashes.SHA256()))
    server_pem = directory / "origin.pem"
    server_pem.touch(mode=0o600)
    server_pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()) + certificate.public_bytes(serialization.Encoding.PEM))
    origin_ca = directory / "origin-ca.pem"
    origin_ca.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(server_pem)
    origin = Origin(port=int(os.environ.get("SAFEYOLO_TEST_HTTPS_PORT", "0")))
    origin.socket = context.wrap_socket(origin.socket, server_side=True)
    thread = threading.Thread(target=origin.serve_forever, daemon=True)
    thread.start()
    try:
        port = origin.server_address[1]
        authority = f"localhost:{port}"
        with launch_proxy(proxy_backend, directory, POLICY, tls=True, upstream_ca=origin_ca if trusted else None) as proxy:
            denied, _, _ = request(proxy.paths["bob"], authority, method="CONNECT",
                                    headers={"Host": authority, "X-SafeYolo-Agent": "alice"})
            assert denied == 403
            raw = socket.socket(socket.AF_UNIX)
            raw.settimeout(5)
            try:
                raw.connect(proxy.paths["alice"])
                raw.sendall(f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode())
                head = b""
                while not head.endswith(b"\r\n\r\n"):
                    byte = raw.recv(1)
                    assert byte, head
                    head += byte
                assert head.startswith(b"HTTP/1.1 200"), head
                client_context = ssl.create_default_context(cafile=directory / "ca/mitmproxy-ca-cert.pem")
                tls = client_context.wrap_socket(raw, server_hostname="localhost")
                client = http.client.HTTPConnection("localhost", port, timeout=5)
                client.sock = tls
                try:
                    client.request("GET", "/signed?x=one&x=two%2Fthree")
                    response = client.getresponse()
                    inner_id = response.getheader("x-safeyolo-request-id")
                    body = response.read()
                    assert response.status == status, body
                    if status == 200:
                        assert body == b"hello"
                        assert origin.requests == [{"method": "GET", "target": "/signed?x=one&x=two%2Fthree"}]
                    else:
                        assert origin.requests == []
                finally:
                    client.close()
            finally:
                raw.close()
    finally:
        origin.shutdown()
        origin.server_close()
        thread.join(timeout=5)
    flows = {row["request_id"]: row["details"] for row in proxy.events("traffic.flow")}
    inner = flows[inner_id]
    outer = flows[inner["connect_request_id"]]
    assert inner["server_connection_id"] == outer["server_connection_id"] is not None
    assert outer["prepared_status"] == 200 and inner["prepared_status"] == status
    if trusted and certificate_host == "localhost":
        assert inner["upstream_status"] == 200 and inner["first_failure"] is None
    else:
        assert inner["upstream_status"] is None
        assert inner["first_failure"]["component"] == "proxy"
        assert inner["first_failure"]["stage"] == "origin_tls"
        assert inner["first_failure"]["category"] == ("certificate_name_mismatch" if trusted else "unknown_issuer")
    denied = next(flow for flow in flows.values() if flow["prepared_status"] == 403)
    assert denied["server_connection_id"] is None and denied["upstream_status"] is None
    inner_event = next(row for row in proxy.events("traffic.flow") if row["request_id"] == inner_id)
    lookup = request_log_report(proxy, inner_event)
    records = [entry["record"] for entry in lookup["records"]]
    assert {row["request_id"] for row in records if row["event"] == "traffic.flow"} == {
        inner_id, inner["connect_request_id"]}
    connect_link, = [link for link in lookup["links"] if link["field"] == "details.connect_request_id"]
    assert connect_link["status"] == "available"
    assert all(row["agent"] == "alice" for row in records)
    assert any(row["event"] == "network.connection" for row in records)
    errors = [row["details"]["error"] for row in records
              if row["event"] == "network.connection" and row["details"].get("error")]
    if status == 502:
        assert errors.index("origin_tls_failed") < errors.index("write_error")
    # Text and JSON use the same scoped reader, after the producer has stopped.
    rendered = request_log_report(proxy, inner_event, structured=False)
    assert inner_id in rendered
    assert f"Prepared HTTP: {status}" in rendered
    if status == 502:
        assert "origin_tls" in rendered
        assert inner["first_failure"]["category"] in rendered



def test_https_not_yet_valid_origin_certificate_is_rejected(proxy_backend, tmp_path):
    """A trusted-but-not-yet-valid origin certificate cannot reach HTTP."""
    directory = tmp_path / proxy_backend
    directory.mkdir()
    _ensure_signing_ca(directory / "ca")
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    not_valid_before = now + timedelta(days=1)
    not_valid_after = now + timedelta(days=2)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    certificate = (x509.CertificateBuilder()
                   .subject_name(name).issuer_name(name)
                   .public_key(key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(not_valid_before)
                   .not_valid_after(not_valid_after)
                   .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
                   .sign(key, hashes.SHA256()))
    server_pem = directory / "not-yet-valid-origin.pem"
    server_pem.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption())
        + certificate.public_bytes(serialization.Encoding.PEM)
    )
    origin_ca = directory / "not-yet-valid-origin-ca.pem"
    origin_ca.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    origin_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    origin_context.load_cert_chain(server_pem)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(5)
    authority = f"localhost:{listener.getsockname()[1]}"
    observation = {
        "accepted": False,
        "peer": None,
        "handshake": None,
        "application_bytes": b"",
        "error": None,
    }

    def serve_origin():
        try:
            raw, peer = listener.accept()
            observation["accepted"] = True
            observation["peer"] = list(peer)
            try:
                with origin_context.wrap_socket(raw, server_side=True) as stream:
                    observation["handshake"] = "succeeded"
                    stream.settimeout(2)
                    observation["application_bytes"] = stream.recv(4096)
            except ssl.SSLError as error:
                observation["handshake"] = "failed"
                observation["error"] = f"{type(error).__name__}: {error}"
            finally:
                raw.close()
        except BaseException as error:  # report listener failures in the test thread
            observation["error"] = f"{type(error).__name__}: {error}"

    thread = threading.Thread(target=serve_origin)
    thread.start()
    certificate_sha256 = hashlib.sha256(
        certificate.public_bytes(serialization.Encoding.DER)
    ).hexdigest()
    try:
        with launch_proxy(
            proxy_backend,
            directory,
            POLICY,
            tls=True,
            upstream_ca=origin_ca,
            native_policy=proxy_backend == "rust",
        ) as proxy:
            raw = socket.socket(socket.AF_UNIX)
            raw.settimeout(5)
            try:
                raw.connect(proxy.paths["alice"])
                raw.sendall(
                    f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode()
                )
                tunnel_response = http.client.HTTPResponse(raw)
                tunnel_response.begin()
                assert tunnel_response.status == 200
                tunnel_response.close()
                client_context = ssl.create_default_context(
                    cafile=directory / "ca/mitmproxy-ca-cert.pem"
                )
                tls = client_context.wrap_socket(raw, server_hostname="localhost")
                client = http.client.HTTPConnection("localhost", listener.getsockname()[1], timeout=5)
                client.sock = tls
                try:
                    client.request("GET", "/not-yet-valid")
                    response = client.getresponse()
                    body = response.read()
                    assert response.status == 502, body
                finally:
                    client.close()
            finally:
                raw.close()
            assert proxy.process.poll() is None
            thread.join(timeout=5)
            assert not thread.is_alive()
            provenance = None
            if proxy_backend == "rust":
                provenance = json.loads(
                    (directory / "native-policy-provenance.json").read_text()
                )
                assert provenance == {
                    "backend": "rust",
                    "policy_mode": "native",
                    "policy_file": str(directory / "policy.toml"),
                    "temporary_policy_socket": None,
                    "temporary_policy_adapter": False,
                }
            (directory / "not-yet-valid-certificate.json").write_text(
                json.dumps(
                    {
                        "backend": proxy_backend,
                        "authority": authority,
                        "certificate_sha256": certificate_sha256,
                        "not_valid_before": not_valid_before.isoformat(),
                        "not_valid_after": not_valid_after.isoformat(),
                        "client_tunnel_status": 200,
                        "client_http_status": 502,
                        "origin_observed": {
                            "accepted": observation["accepted"],
                            "peer": observation["peer"],
                            "handshake": observation["handshake"],
                            "application_bytes_hex": observation["application_bytes"].hex(),
                            "error": observation["error"],
                        },
                        "proxy_egress_events": proxy.events("traffic.egress"),
                        "native_policy_provenance": provenance,
                        "limits": [
                            "This proves one trusted-by-file but not-yet-valid origin certificate rejection.",
                            "It does not establish mTLS/client-certificate, OCSP/CRL, TLS version, cipher or renegotiation behavior.",
                        ],
                    },
                    indent=2,
                )
                + "\n"
            )
    finally:
        listener.close()
        thread.join(timeout=6)
    assert not thread.is_alive()
    assert observation["accepted"] is True
    assert observation["handshake"] == "failed", observation
    assert observation["application_bytes"] == b""


def _write_mtls_material(directory):
    """Create disposable CA, server and client certificates for one fixture."""
    now = datetime.now(UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "owned-mtls-ca")])
    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                     key_encipherment=False, data_encipherment=False,
                                     key_agreement=False, key_cert_sign=True, crl_sign=True,
                                     encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    def leaf(common_name, usage):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName(common_name)]),
                critical=False,
            )
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        return key, certificate

    server_key, server_certificate = leaf("localhost", ExtendedKeyUsageOID.SERVER_AUTH)
    client_key, client_certificate = leaf("owned-client", ExtendedKeyUsageOID.CLIENT_AUTH)

    def private_key_pem(key):
        return key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    ca_file = directory / "mtls-ca.pem"
    server_file = directory / "mtls-server.pem"
    client_file = directory / "mtls-client.pem"
    ca_file.write_bytes(ca_certificate.public_bytes(serialization.Encoding.PEM))
    server_file.write_bytes(
        private_key_pem(server_key)
        + server_certificate.public_bytes(serialization.Encoding.PEM)
    )
    client_file.write_bytes(
        private_key_pem(client_key)
        + client_certificate.public_bytes(serialization.Encoding.PEM)
    )
    return ca_file, server_file, client_file


class MtlsOrigin(Origin):
    """Origin that records TLS handshakes before handing HTTP to OriginHandler."""

    def __init__(self, context):
        self.mtls_context = context
        self.tls_successes = 0
        self.tls_failures = []
        self.tls_failure_recorded = threading.Event()
        super().__init__()

    def get_request(self):
        raw, address = super().get_request()
        try:
            stream = self.mtls_context.wrap_socket(raw, server_side=True)
        except ssl.SSLError as error:
            self.tls_failures.append(type(error).__name__)
            raw.close()
            self.tls_failure_recorded.set()
            raise
        self.tls_successes += 1
        return stream, address


class TlsNegotiationOrigin(Origin):
    """Origin that records the negotiated upstream TLS version and cipher."""

    def __init__(self, context):
        self.tls_context = context
        self.negotiations = []
        super().__init__()

    def get_request(self):
        raw, address = super().get_request()
        try:
            stream = self.tls_context.wrap_socket(raw, server_side=True)
        except BaseException:
            raw.close()
            raise
        self.negotiations.append({
            "version": stream.version(),
            "cipher": list(stream.cipher()),
        })
        return stream, address


def test_https_origin_requires_client_certificate_before_http(proxy_backend, tmp_path):
    """A mutual-TLS origin rejects the proxy before it can send HTTP bytes."""
    directory = tmp_path / proxy_backend
    directory.mkdir()
    _ensure_signing_ca(directory / "ca")
    ca_file, server_file, client_file = _write_mtls_material(directory)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(server_file)
    context.load_verify_locations(cafile=ca_file)
    context.verify_mode = ssl.CERT_REQUIRED
    # TLS 1.3's missing-certificate alert can leave the historical comparator
    # waiting after CONNECT. TLS 1.2 rejects during the handshake, keeping
    # the same fail-closed HTTP 502 observable on both platforms.
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    origin = MtlsOrigin(context)
    thread = threading.Thread(target=origin.serve_forever, daemon=True)
    thread.start()
    try:
        port = origin.server_address[1]

        # This direct control proves that the origin really requires and accepts
        # a valid client certificate. The proxy path below receives no client
        # certificate configuration.
        direct_context = ssl.create_default_context(cafile=ca_file)
        direct_context.load_cert_chain(client_file)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with direct_context.wrap_socket(raw, server_hostname="localhost") as tls:
                direct = http.client.HTTPConnection("localhost", port, timeout=5)
                direct.sock = tls
                direct.request("GET", "/direct-mtls")
                direct_response = direct.getresponse()
                assert direct_response.status == 200
                assert direct_response.read() == b"hello"
                direct.close()

        with launch_proxy(
            proxy_backend,
            directory,
            POLICY,
            tls=True,
            upstream_ca=ca_file,
            eager_connect=True,
            native_policy=True,
        ) as proxy:
            raw = socket.socket(socket.AF_UNIX)
            raw.settimeout(5)
            try:
                raw.connect(proxy.paths["alice"])
                raw.sendall(
                    f"CONNECT localhost:{port} HTTP/1.1\r\n"
                    f"Host: localhost:{port}\r\n\r\n".encode()
                )
                head = bytearray()
                while not head.endswith(b"\r\n\r\n"):
                    data = raw.recv(1)
                    assert data, bytes(head)
                    head.extend(data)
                assert head.startswith(b"HTTP/1.1 200"), bytes(head)
                client_context = ssl.create_default_context(
                    cafile=directory / "ca/mitmproxy-ca-cert.pem"
                )
                with client_context.wrap_socket(raw, server_hostname="localhost") as tls:
                    client = http.client.HTTPConnection("localhost", port, timeout=5)
                    client.sock = tls
                    client.request("GET", "/missing-client-certificate")
                    response = client.getresponse()
                    body = response.read()
                    assert response.status == 502, body
                    client.close()
            finally:
                raw.close()

            assert origin.tls_successes == 1
            # A backend may make more than one failed TLS attempt while
            # completing the one CONNECT request. The origin thread may record
            # a failed handshake after the client receives 502.
            assert origin.tls_failure_recorded.wait(timeout=5)
            # Every attempt must fail before HTTP application data reaches the origin.
            assert len(origin.tls_failures) >= 1
            assert origin.accepts == 1 + len(origin.tls_failures)
            assert origin.requests == [{"method": "GET", "target": "/direct-mtls"}]
            events = proxy.events("traffic.request_outcome")
            if proxy_backend == "rust":
                provenance = json.loads(
                    (directory / "native-policy-provenance.json").read_text()
                )
                assert provenance == {
                    "backend": "rust",
                    "policy_mode": "native",
                    "policy_file": str(directory / "policy.toml"),
                    "temporary_policy_socket": None,
                    "temporary_policy_adapter": False,
                }
                error_events = [event for event in events if event["details"]["status"] == 502]
                assert len(error_events) == 1
                assert error_events[0]["agent"] == "alice"
                assert error_events[0]["details"]["decision"] == "error"
            (directory / "mtls-negative-observation.json").write_text(
                json.dumps(
                    {
                        "backend": proxy_backend,
                        "authority": f"localhost:{port}",
                        "direct_positive_control": {
                            "client_certificate_sha256": hashlib.sha256(
                                client_file.read_bytes()
                            ).hexdigest(),
                            "status": direct_response.status,
                            "body": "hello",
                        },
                        "proxied_without_client_certificate": {
                            "status": response.status,
                            "body_sha256": hashlib.sha256(body).hexdigest(),
                        },
                        "origin": {
                            "tcp_accepts": origin.accepts,
                            "tls_successes": origin.tls_successes,
                            "tls_failures": origin.tls_failures,
                            "http_requests": origin.requests,
                        },
                        "proxy_request_events": events if proxy_backend == "rust" else [],
                        "native_policy_provenance": (
                            provenance if proxy_backend == "rust" else None
                        ),
                        "limits": [
                            "One direct client-certificate success and one proxy connection without a client certificate.",
                            "This proves the current proxy path fails closed at the origin TLS handshake; it does not implement or test proxy client-certificate configuration.",
                            "TLS version, cipher, OCSP/CRL and renegotiation matrices remain outside this control.",
                        ],
                    },
                    indent=2,
                )
                + "\n"
            )
    finally:
        origin.shutdown()
        origin.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


def test_https_tls12_origin_records_version_and_cipher(proxy_backend, tmp_path):
    """An allowed request reaches an origin restricted to TLS 1.2 and one cipher."""
    directory = tmp_path / proxy_backend
    directory.mkdir()
    _ensure_signing_ca(directory / "ca")
    server_pem, origin_ca = origin_certificate(directory)
    cipher_name = "ECDHE-RSA-AES128-GCM-SHA256"
    origin_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    origin_context.minimum_version = ssl.TLSVersion.TLSv1_2
    origin_context.maximum_version = ssl.TLSVersion.TLSv1_2
    origin_context.set_ciphers(cipher_name)
    origin_context.load_cert_chain(server_pem)
    origin = TlsNegotiationOrigin(origin_context)
    thread = threading.Thread(target=origin.serve_forever, daemon=True)
    thread.start()
    try:
        port = origin.server_address[1]
        authority = f"localhost:{port}"

        # A direct TLS 1.2 client control proves the origin restriction and
        # certificate trust independently of either proxy implementation.
        direct_context = ssl.create_default_context(cafile=origin_ca)
        direct_context.minimum_version = ssl.TLSVersion.TLSv1_2
        direct_context.maximum_version = ssl.TLSVersion.TLSv1_2
        direct_context.set_ciphers(cipher_name)
        with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
            with direct_context.wrap_socket(raw, server_hostname="localhost") as tls:
                direct = http.client.HTTPConnection("localhost", port, timeout=5)
                direct.sock = tls
                direct.request("GET", "/direct-tls12")
                response = direct.getresponse()
                assert response.status == 200
                assert response.read() == b"hello"
                direct.close()

        with launch_proxy(
            proxy_backend,
            directory,
            POLICY,
            tls=True,
            upstream_ca=origin_ca,
            eager_connect=True,
            native_policy=proxy_backend == "rust",
        ) as proxy:
            raw = socket.socket(socket.AF_UNIX)
            raw.settimeout(5)
            try:
                raw.connect(proxy.paths["alice"])
                raw.sendall(
                    f"CONNECT {authority} HTTP/1.1\r\n"
                    f"Host: {authority}\r\n\r\n".encode()
                )
                head = bytearray()
                while not head.endswith(b"\r\n\r\n"):
                    data = raw.recv(1)
                    assert data, bytes(head)
                    head.extend(data)
                assert head.startswith(b"HTTP/1.1 200"), bytes(head)
                client_context = ssl.create_default_context(
                    cafile=directory / "ca/mitmproxy-ca-cert.pem"
                )
                with client_context.wrap_socket(raw, server_hostname="localhost") as tls:
                    client = http.client.HTTPConnection("localhost", port, timeout=5)
                    client.sock = tls
                    client.request("GET", "/proxied-tls12")
                    response = client.getresponse()
                    assert response.status == 200
                    assert response.read() == b"hello"
                    client.close()
            finally:
                raw.close()

            provenance = None
            if proxy_backend == "rust":
                provenance = json.loads(
                    (directory / "native-policy-provenance.json").read_text()
                )
                assert provenance == {
                    "backend": "rust",
                    "policy_mode": "native",
                    "policy_file": str(directory / "policy.toml"),
                    "temporary_policy_socket": None,
                    "temporary_policy_adapter": False,
                }
            (directory / "tls12-negotiation-observation.json").write_text(
                json.dumps(
                    {
                        "backend": proxy_backend,
                        "authority": authority,
                        "certificate_sha256": hashlib.sha256(
                            origin_ca.read_bytes()
                        ).hexdigest(),
                        "required_tls_version": "TLSv1.2",
                        "required_cipher": cipher_name,
                        "direct_request": {"target": "/direct-tls12", "status": 200},
                        "proxied_request": {"target": "/proxied-tls12", "status": 200},
                        "origin": {
                            "tcp_accepts": origin.accepts,
                            "negotiations": origin.negotiations,
                            "http_requests": origin.requests,
                        },
                        "proxy_request_events": (
                            proxy.events("traffic.request_outcome") if proxy_backend == "rust" else []
                        ),
                        "native_policy_provenance": provenance,
                        "limits": [
                            "One direct control and one proxied request against a TLS 1.2-only origin.",
                            "The origin records the negotiated TLS version and cipher; this does not configure a proxy TLS policy.",
                            "It does not establish TLS 1.3, cipher matrices, OCSP/CRL, renegotiation, or long-duration behavior.",
                        ],
                    },
                    indent=2,
                )
                + "\n"
            )
    finally:
        origin.shutdown()
        origin.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()
    assert origin.accepts == 2
    assert origin.negotiations == [
        {"version": "TLSv1.2", "cipher": [cipher_name, "TLSv1.2", 128]},
        {"version": "TLSv1.2", "cipher": [cipher_name, "TLSv1.2", 128]},
    ]
    assert origin.requests == [
        {"method": "GET", "target": "/direct-tls12"},
        {"method": "GET", "target": "/proxied-tls12"},
    ]


def test_host_flow_records_direct_dial_refusal(proxy_backend, tmp_path):
    with socket.socket() as reserved:
        # A bound port that never listens gives a deterministic TCP refusal.
        reserved.bind(("127.0.0.1", 0))
        url = f"http://127.0.0.1:{reserved.getsockname()[1]}/"
        with launch_proxy(proxy_backend, tmp_path / "direct", POLICY) as proxy:
            status, headers, _ = request(proxy.paths["alice"], url)
            assert status == 502
        request_id = {k.lower(): v for k, v in headers.items()}["x-safeyolo-request-id"]
        flow, = [e["details"] for e in proxy.events("traffic.flow") if e["request_id"] == request_id]
        assert flow["first_failure"]["stage"] == "direct_tcp"
        assert flow["first_failure"]["category"] == "connection_refused"
        assert flow["route"] == "direct" and flow["upstream_status"] is None
        flow_event = next(row for row in proxy.events("traffic.flow") if row["request_id"] == request_id)
        lookup = request_log_report(proxy, flow_event)
        looked_up, = [entry["record"]["details"] for entry in lookup["records"]
                      if entry["record"]["event"] == "traffic.flow"]
        assert looked_up == flow
