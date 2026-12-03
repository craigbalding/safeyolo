"""Drive native OCI acquisition through TLS, extraction and installed selection.

The registry is an owned local fixture reached through the maintained CONNECT
parent. Acquisition cases are source controls. The explicit rootless guest
selection reuses an installed public guest for two real systrap boots.
"""

import argparse
import copy
import hashlib
import io
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import tarfile
import tempfile
import threading
import time
import tomllib
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from tests.blackbox.harness.sinkhole_parent import Parent, Request

REPO = Path(__file__).resolve().parents[1]
REPOSITORY = "ghcr.io/craigbalding/safeyolo-guest"
PREFIX = "/v2/craigbalding/safeyolo-guest/"
INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
ARCHIVE = "application/vnd.safeyolo.guest.v1.tar+zstd"
CONFIG = "application/vnd.safeyolo.guest.platform.v1+json"


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def descriptor(data, media_type):
    return {"digest": digest(data), "size": len(data), "mediaType": media_type}


def release(archive, version="guest-2026-10-12.1", compatibility="v1", edit_child=None, encode_config=None,
            profile=None, platforms=(("darwin", "arm64"), ("linux", "amd64"), ("linux", "arm64"))):
    annotations = {"org.opencontainers.image.version": version,
                   "org.opencontainers.image.source": "https://github.com/craigbalding/safeyolo",
                   "org.opencontainers.image.revision": "a" * 40,
                   "dev.safeyolo.guest.compatibility": compatibility}
    if profile:
        annotations["dev.safeyolo.guest.profile"] = profile
    contents = {"blobs/" + digest(archive): archive}
    manifests = []
    for os_name, architecture in platforms:
        platform = {"os": os_name, "architecture": architecture}
        config = encode_config(platform) if encode_config else json.dumps(platform).encode()
        contents["blobs/" + digest(config)] = config
        child = {"schemaVersion": 2, "mediaType": MANIFEST, "artifactType": "application/vnd.safeyolo.guest.v1",
                 "annotations": {**annotations, "dev.safeyolo.guest.build-base":
                                 "docker.io/library/debian@sha256:" + "b" * 64},
                 "config": descriptor(config, CONFIG), "layers": [descriptor(archive, ARCHIVE)]}
        if profile:
            child["annotations"]["dev.safeyolo.guest.build-inputs"] = digest(b"declared fixture inputs")
        if edit_child:
            edit_child(child)
        child_bytes = json.dumps(child).encode()
        contents["manifests/" + digest(child_bytes)] = child_bytes
        manifests.append({**descriptor(child_bytes, MANIFEST), "platform": platform})
    index = {"schemaVersion": 2, "mediaType": INDEX, "artifactType": "application/vnd.safeyolo.guest.v1",
             "annotations": annotations, "manifests": manifests}
    contents["manifests/compat-v1"] = json.dumps(index).encode()
    return contents


def compressed_archive(extra=(), content=b"guest bytes", owner=100000, missing_cache=False, child_owner=None,
                       command_pax_headers=None):
    """Use tar's real wire formats, including malicious link and path entries."""
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.PAX_FORMAT) as archive:
        entries = [("rootfs-tree", tarfile.DIRTYPE, b"", ""),
                   ("rootfs-tree/command", tarfile.REGTYPE, content, ""),
                   ("rootfs-tree/hard", tarfile.LNKTYPE, b"", "rootfs-tree/command"),
                   ("rootfs-tree/symbolic", tarfile.SYMTYPE, b"", "command")]
        if not missing_cache:
            entries.append(("cache-paths.txt", tarfile.REGTYPE, b"/var/cache/apt\n", ""))
        for name, kind, data, target in (*entries, *extra):
            entry = tarfile.TarInfo(name)
            entry.type, entry.linkname = kind, target
            entry.uid = entry.gid = owner
            if name == "rootfs-tree/command" and child_owner is not None:
                entry.uid = entry.gid = child_owner
            if name == "rootfs-tree/command" and command_pax_headers:
                entry.pax_headers = command_pax_headers
            entry.mode = 0o644 if name == "cache-paths.txt" else (0o751 if kind in (tarfile.DIRTYPE, tarfile.REGTYPE) else 0o777)
            entry.size = len(data) if kind == tarfile.REGTYPE else 0
            archive.addfile(entry, io.BytesIO(data) if entry.size else None)
    return subprocess.run(["zstd", "-q", "-c"], input=output.getvalue(), capture_output=True, check=True).stdout


@pytest.fixture
def native_cli():
    binary = Path(os.environ.get("SAFEYOLO_NATIVE_CLI", REPO / "proxy/target/release/safeyolo"))
    if not binary.is_file():
        pytest.skip("build the candidate native CLI or set SAFEYOLO_NATIVE_CLI")
    if os.uname().sysname != "Linux":
        pytest.skip("Linux extraction controls; Mac installed proof belongs to #239")
    if os.environ.get("SAFEYOLO_BLACKBOX_ROOTLESS") == "1":
        prepared, _config = rootless_settings()
        assert binary.samefile(prepared / "bin/safeyolo"), "select the prepared package's native CLI"
    else:
        assert subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0, "owned Linux extraction fixture requires guest sudo"
    return binary.resolve()


def rootless_settings():
    """Reuse an operator-prepared entry and its actual account/ranges."""
    prepared = Path(os.environ["SAFEYOLO_ROOTLESS_PREPARED_CONFIG"]).resolve()
    config = tomllib.loads((prepared / "config.toml").read_text())["linux"]
    assert os.getuid() != 0 and (config["host_uid"], config["host_gid"]) == (os.getuid(), os.getgid())
    return prepared, config


def read_guest_file(path, environment):
    """Read a remapped fixture through its delegated namespace as an observer."""
    if os.environ.get("SAFEYOLO_BLACKBOX_ROOTLESS") != "1":
        return subprocess.check_output(["sudo", "-n", "cat", "--", str(path)])
    from experiments.rootless_guest.import_guest import import_namespace

    prepared, config = rootless_settings()
    with import_namespace(prepared, config["uid_base"], config["gid_base"]) as (prefix, _maps):
        return subprocess.check_output([*prefix, "cat", "--", str(path)], env=environment)


@pytest.fixture
def guest_store(tmp_path, registry):
    # Tiny synthetic blobs/trees need numeric ownership. The nested disk-backed
    # bind mount cannot supply that metadata; the guest filesystem can.
    rootless = os.environ.get("SAFEYOLO_BLACKBOX_ROOTLESS") == "1"
    with tempfile.TemporaryDirectory(prefix="guest-acquisition-", dir=tmp_path if rootless else None) as directory:
        store = Path(directory) / ".local/share/safeyolo/guests"
        try:
            yield store
        finally:
            if rootless:
                from experiments.rootless_guest.import_guest import import_namespace

                prepared, config = rootless_settings()
                with import_namespace(prepared, config["uid_base"], config["gid_base"]) as (prefix, _maps):
                    subprocess.run([*prefix, "rm", "-rf", "--", str(Path(directory) / ".local")], check=True)
            else:
                subprocess.run(["sudo", "-n", "rm", "-rf", "--", str(Path(directory) / ".local")], check=True)


@pytest.fixture
def registry(tmp_path, native_cli):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ghcr.io")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host) for host in
                           ("ghcr.io", "github.com", "api.github.com")]), False)
            .sign(key, hashes.SHA256()))
    pem = tmp_path / "registry.pem"
    pem.touch(mode=0o600)
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()) + cert.public_bytes(serialization.Encoding.PEM))
    ca = tmp_path / "registry-ca.pem"
    ca.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    contents, requests = {}, []
    faults = {"partial": None, "advance": None, "pause": None, "written": {},
              "entered": threading.Event(), "resume": threading.Event()}

    class RegistryRequest(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_args):
            pass

        def do_GET(self):
            path = urlsplit(self.path).path
            requests.append(path)
            assert not self.headers.get("Authorization", "").startswith("Basic ")
            if path == "/craigbalding/safeyolo/releases/latest" and faults.get("host_release"):
                self.send_response(302)
                self.send_header("Location", f'https://github.com/craigbalding/safeyolo/releases/tag/{faults["host_release"]}')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == "/v2/":
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Bearer realm="https://ghcr.io/token",service="fixture"')
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if path == "/token":
                data = b'{"token":"synthetic-fixture-token","expires_in":3600}'
                key = None
            else:
                key = path.removeprefix(PREFIX)
                data = contents.get(key)
            if data is None:
                self.send_error(404)
                return
            self.send_response(200)
            if key is not None and key == faults.get("gzip"):
                assert "gzip" in self.headers.get("Accept-Encoding", "")
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Docker-Content-Digest", digest(data))
            self.send_header("Connection", "close")
            self.end_headers()
            if key == "manifests/compat-v1" and faults["advance"] is not None:
                contents.update(faults["advance"])
                faults["advance"] = None
            if key is not None and key == faults["pause"]:
                faults["entered"].set()
                faults["resume"].wait(timeout=10)
            try:
                if key is not None and key == faults.get("pause_after"):
                    self.wfile.write(data[:len(data) // 2])
                    self.wfile.flush()
                    faults["entered"].set()
                    faults["resume"].wait(timeout=10)
                    data = data[len(data) // 2:]
                self.wfile.write(data[:len(data) // 2] if key == faults["partial"] else data)
                if key in faults["written"]:
                    faults["written"][key].set()
            except (BrokenPipeError, ConnectionResetError):
                # The native client closes deliberate digest/size refusals early.
                pass
            self.close_connection = True

    server = ThreadingHTTPServer(("127.0.0.1", 0), RegistryRequest)
    server.socket = context.wrap_socket(server.socket, server_side=True)

    class RegistryParent(Request):
        def _peer(self, host, port, *, tls_origin):
            assert tls_origin and host in ("ghcr.io", "github.com", "api.github.com") and port == 443
            return socket.create_connection(server.server_address, timeout=5), False

    parent = Parent(None, None, request_handler=RegistryParent)
    # BaseServer.shutdown waits for serve_forever's next poll when idle.
    threads = [
        threading.Thread(
            target=fixture.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True,
        )
        for fixture in (server, parent)
    ]
    for thread in threads:
        thread.start()
    proxy = f"http://127.0.0.1:{parent.server_port}"
    # curl prefers lowercase proxy variables; all fixture clients must reach
    # this owned CONNECT parent and its test CA rather than the outer proxy.
    environment = dict(os.environ, HTTPS_PROXY=proxy, HTTP_PROXY=proxy,
                       https_proxy=proxy, http_proxy=proxy,
                       SSL_CERT_FILE=str(ca), REQUESTS_CA_BUNDLE=str(ca))
    # Legitimate namespace authorization is fixture preparation, separate from
    # the consumer PATH below. Direct acquire/download controls share this
    # owned entry; the real installer controls still prepare their final root.
    rootless = os.environ.get("SAFEYOLO_BLACKBOX_ROOTLESS") == "1"
    namespace_root = rootless_settings()[0] if rootless else tmp_path / "authorized-host"
    entry = namespace_root / "host/namespace-entry"
    if not rootless:
        entry.parent.mkdir(parents=True)
        entry.write_text('#!/bin/sh\nexec "$@"\n')
        entry.chmod(0o755)
    restriction = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
    profile = None
    if not rootless and restriction.exists() and restriction.read_text().strip() == "1":
        profile = entry.with_suffix(".apparmor")
        profile.write_text(f'profile safeyolo-test-{hashlib.sha256(str(entry).encode()).hexdigest()[:16]} "{entry}" flags=(unconfined) {{\n  userns,\n}}\n')
        subprocess.run(["sudo", "-n", "apparmor_parser", "-r", str(profile)], check=True)
    consumer_tools = tmp_path / "consumer-tools"
    consumer_tools.mkdir()
    refused_sudo = consumer_tools / "sudo"
    sudo_attempts = tmp_path / "unexpected-consumer-sudo"
    refused_sudo.write_text('#!/bin/sh\nprintf "unexpected guest preparation sudo\\n" >> "$SAFEYOLO_TEST_SUDO_ATTEMPTS"\nexit 93\n')
    refused_sudo.chmod(0o755)
    environment.update(PATH=f"{consumer_tools}:{os.environ['PATH']}",
                       SAFEYOLO_TEST_NAMESPACE_ROOT=str(namespace_root),
                       SAFEYOLO_TEST_SUDO_ATTEMPTS=str(sudo_attempts),
                       SAFEYOLO_TEST_HOST_PATH=os.environ["PATH"])
    if rootless:
        environment["SAFEYOLO_TEST_HOST_SETTINGS"] = str(namespace_root / "config.toml")
    try:
        yield contents, requests, faults, environment
    finally:
        faults["resume"].set()
        if profile is not None:
            subprocess.run(["sudo", "-n", "apparmor_parser", "-R", str(profile)], check=True)
        for fixture in (parent, server):
            fixture.shutdown()
            fixture.server_close()
        for thread in threads:
            thread.join(timeout=5)
            assert not thread.is_alive()
        assert not sudo_attempts.exists(), "candidate attempted unavailable sudo"


def install(binary, root, store, environment, package_info, *arguments):
    if environment.get("SAFEYOLO_TEST_HOST_SETTINGS"):
        arguments = (*arguments, "--host-settings", environment["SAFEYOLO_TEST_HOST_SETTINGS"])
    result = subprocess.run([str(binary), "--instance-dir", str(root), "guest", "acquire",
                           "--package-info", str(package_info), "--store", str(store),
                           "--write-selection", str(root / "prepared-selection.json"),
                           "--namespace-root", environment.get("SAFEYOLO_TEST_NAMESPACE_ROOT", str(root)), *arguments],
                          env=environment, capture_output=True, text=True, timeout=30)
    if result.returncode == 0:
        restriction = Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        if restriction.exists() and restriction.read_text().strip() == "1":
            entry = root / "host/namespace-entry"
            if not entry.exists():
                entry.parent.mkdir(parents=True, exist_ok=True)
                entry.symlink_to(Path(environment["SAFEYOLO_TEST_NAMESPACE_ROOT"]) / "host/namespace-entry")
        # Exercise the same backend function used by the actual installer.
        record = root / "prepared-selection.json"
        if not (root / "share/guest-selection.json").exists():
            subprocess.run(["bash", "-c", 'source "$1"; install_platform_assets "$2" "$3"; cp "$4" "$3/guest-selection.json"',
                            "guest-test", str(REPO / "scripts/native_package.sh"), result.stdout.strip(),
                            str(root / "share"), str(record)], env=environment, check=True, capture_output=True)
        record.unlink()
    return result


def owned_root_ids(tree):
    """Check prepared root ownership against the account's real allocations."""
    metadata = tree.stat()
    account = subprocess.check_output(["id", "-un"], text=True).strip()
    for arguments, base in (([], metadata.st_uid), (["-g"], metadata.st_gid)):
        output = subprocess.check_output(["getsubids", *arguments, account], text=True)
        ranges = sorted(tuple(map(int, line.split()[2:4])) for line in output.splitlines())
        end = base
        for start, count in ranges:
            if start <= end:
                end = max(end, start + count)
        assert end >= base + 65536, f"root ID {base} is outside the account's owned ranges: {output}"
    return metadata.st_uid, metadata.st_gid


@pytest.fixture
def package_info(tmp_path):
    architecture = "amd64" if os.uname().machine == "x86_64" else "arm64"
    path = tmp_path / "package-info"
    path.write_text(f"source_commit={'a' * 40}\nprofile=debug\nplatform=linux-{architecture}\nminimum_runtime=2.34\n"
                    f"guest_compatibility=v1\nguest_repository={REPOSITORY}\nguest_discovery_tag=compat-v1\n")
    return path


@pytest.mark.parametrize("encoding", ["publisher", "whitespace", "reordered", "escaped"])
def test_native_acquisition_omits_only_publisher_identical_config(
    native_cli, registry, package_info, tmp_path, guest_store, encoding,
):
    contents, requests, _faults, environment = registry

    def encode_config(platform):
        if encoding == "whitespace":
            return json.dumps(platform, indent=2).encode()
        if encoding == "reordered":
            platform = dict(reversed(platform.items()))
        data = json.dumps(platform, separators=(",", ":")).encode()
        return data.replace(b"linux", br"l\u0069nux") if encoding == "escaped" else data

    archive = compressed_archive()
    data = release(archive, encode_config=encode_config)
    architecture = package_info.read_text().split("platform=linux-", 1)[1].splitlines()[0]
    index = json.loads(data["manifests/compat-v1"])
    selected = next(child for child in index["manifests"] if child["platform"] == {
        "os": "linux", "architecture": architecture,
    })
    child = json.loads(data["manifests/" + selected["digest"]])
    config_path = "blobs/" + child["config"]["digest"]
    if encoding == "publisher":
        # A missing endpoint makes an accidental config request fail acquisition.
        del data[config_path]
    contents.update(data)
    root = tmp_path / "installed"
    result = install(native_cli, root, guest_store, environment, package_info)
    assert result.returncode == 0, result.stderr
    selection = json.loads((root / "share/guest-selection.json").read_bytes())
    assert selection["index"]["digest"] == digest(data["manifests/compat-v1"])
    assert selection["manifest"]["digest"] == selected["digest"]
    assert selection["archive"] == {"digest": digest(archive), "size": len(archive)}
    assert selection["platform"] == f"linux/{architecture}"
    expected = ["manifests/compat-v1", "manifests/" + selected["digest"]]
    if encoding != "publisher":
        expected.append(config_path)
    expected.append("blobs/" + digest(archive))
    assert [path.removeprefix(PREFIX) for path in requests if path.startswith(PREFIX)] == expected


@pytest.mark.parametrize("fault", ["size", "hash", "partial", "wrong-platform", "extra-field", "malformed"])
def test_native_acquisition_refuses_invalid_config_before_archive(
    native_cli, registry, package_info, tmp_path, guest_store, fault,
):
    contents, requests, faults, environment = registry

    def encode_config(platform):
        if fault == "wrong-platform":
            platform = {**platform, "os": "darwin"}
        if fault == "extra-field":
            platform = {**platform, "extra": True}
        if fault in ("hash", "partial"):
            return json.dumps(platform, indent=2).encode()
        data = json.dumps(platform, separators=(",", ":")).encode()
        return data[:-1] if fault == "malformed" else data

    archive = compressed_archive()
    edit_child = (lambda child: child["config"].update(size=child["config"]["size"] + 1)) if fault == "size" else None
    data = release(archive, encode_config=encode_config, edit_child=edit_child)
    index = json.loads(data["manifests/compat-v1"])
    architecture = "amd64" if os.uname().machine == "x86_64" else "arm64"
    selected = next(child for child in index["manifests"] if child["platform"] == {
        "os": "linux", "architecture": architecture,
    })
    child = json.loads(data["manifests/" + selected["digest"]])
    config_path = "blobs/" + child["config"]["digest"]
    if fault == "hash":
        data[config_path] = b"!" + data[config_path][1:]
    if fault == "partial":
        faults["partial"] = config_path
    contents.update(data)
    root = tmp_path / "refused"
    result = install(native_cli, root, guest_store, environment, package_info)
    assert result.returncode != 0
    assert any("/blobs/" in path for path in requests), "unmatched local bytes must use remote validation"
    assert PREFIX + "blobs/" + digest(archive) not in requests
    assert not (root / "share").exists()
    assert not (root / "config.toml").exists()
    assert not (guest_store / "trees").exists()


@pytest.mark.parametrize("prepared_host", [False, True])
def test_copied_instance_keeps_installed_guest_binding(native_cli, registry, package_info, tmp_path, guest_store, prepared_host):
    """Fresh section state must keep the installed host's guest selection."""
    from tests.blackbox.installed_sections import prepare_native_instance

    contents, requests, _faults, environment = registry
    contents.update(release(compressed_archive()))
    source = tmp_path / "installed"
    acquired = install(native_cli, source, guest_store, environment, package_info)
    assert acquired.returncode == 0, acquired.stderr
    # Match install_native.sh's installed root, including its host metadata.
    (source / "bin").mkdir()
    (source / "bin/safeyolo").symlink_to(native_cli)
    shutil.copy2(package_info, source / "package-info")
    selection = (source / "share/guest-selection.json").read_bytes()
    request_count = len(requests)
    if prepared_host:
        initialized = subprocess.run([str(native_cli), "--dangerously-allow-root", "--instance-dir", str(source), "init"], capture_output=True, text=True)
        assert initialized.returncode == 0, initialized.stderr
        uid_base, gid_base = owned_root_ids(source / "share/rootfs-tree")
        with (source / "config.toml").open("a") as configuration:
            configuration.write(f'\n[linux]\nhost_uid={os.getuid()}\nhost_gid={os.getgid()}\n'
                                f'uid_base={uid_base}\ngid_base={gid_base}\nrunsc={json.dumps(str(source / "libexec/runsc"))}\n'
                                'runsc_origin="bundled"\napparmor_profile="safeyolo-runsc-retained"\n')
        (source / "SHA256SUMS").write_text("retained package integrity input\n")
        original = (source / "config.toml").read_bytes()

    root = tmp_path / "section"
    prepare_native_instance(source, root)
    selected = subprocess.run([str(root / "bin/safeyolo"), "--instance-dir", str(root), "--json", "guest", "rollback"],
                              env=environment, capture_output=True, text=True, timeout=10)
    assert selected.returncode == 0, selected.stderr
    assert json.loads(selected.stdout) == json.loads(selection)
    assert (root / "package-info").read_bytes() == package_info.read_bytes()
    assert (root / "share/guest-selection.json").read_bytes() == selection
    assert (source / "share/guest-selection.json").read_bytes() == selection
    assert len(requests) == request_count
    if prepared_host:
        import tomllib
        assert tomllib.loads((root / "config.toml").read_text())["linux"] == tomllib.loads(original.decode())["linux"]
        assert (source / "config.toml").read_bytes() == original
        assert (root / "data/instance_id").read_bytes() != (source / "data/instance_id").read_bytes()
        assert (root / "SHA256SUMS").read_bytes() == (source / "SHA256SUMS").read_bytes()
    else:
        assert not (source / "config.toml").exists()


def test_explicit_first_acquisition_selects_each_index_without_discovery(
        native_cli, registry, package_info, tmp_path, guest_store):
    contents, requests, _faults, environment = registry
    first = release(compressed_archive())
    second = release(compressed_archive(content=b"new guest bytes"), version="guest-2026-10-12.2")
    contents.update(first)
    contents.update(second)
    metadata = package_info.read_bytes()
    for name, data in (("baseline", first), ("candidate", second)):
        index = digest(data["manifests/compat-v1"])
        contents["manifests/" + index] = data["manifests/compat-v1"]
        root = tmp_path / name
        before = len(requests)
        result = install(native_cli, root, guest_store / name, environment, package_info, "--index", index)
        assert result.returncode == 0, result.stderr
        selected = json.loads((root / "share/guest-selection.json").read_bytes())
        assert selected["index"]["digest"] == index
        assert selected["archive"]["digest"] == digest(data["blobs/" + selected["archive"]["digest"]])
        assert requests[before:].count(PREFIX + "manifests/" + index) == 1
        assert PREFIX + "manifests/compat-v1" not in requests[before:]
        owned_root_ids(root / "share/rootfs-tree")
        read = subprocess.run(["sudo", "-n", "cat", str(root / "share/rootfs-tree/command")],
                              check=True, capture_output=True)
        assert read.stdout == (b"guest bytes" if name == "baseline" else b"new guest bytes")
    assert package_info.read_bytes() == metadata
    original = (tmp_path / "baseline/share/guest-selection.json").read_bytes()
    before = len(requests)
    result = install(native_cli, tmp_path / "baseline", guest_store / "unused", environment, package_info,
                     "--index", digest(second["manifests/compat-v1"]))
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "baseline/share/guest-selection.json").read_bytes() == original
    assert result.stdout.strip() == json.loads(original)["assets"]
    assert len(requests) == before
    assert not (guest_store / "unused").exists()


def test_custom_profile_requires_explicit_index_and_reuses_native_preparation(
    native_cli, registry, package_info, tmp_path, guest_store,
):
    contents, requests, _faults, environment = registry
    architecture = package_info.read_text().split("platform=linux-", 1)[1].splitlines()[0]
    data = release(compressed_archive(child_owner=101000), profile="kali-pentest",
                   platforms=(("linux", architecture),))
    contents.update(data)
    index = digest(data["manifests/compat-v1"])
    contents["manifests/" + index] = data["manifests/compat-v1"]
    refused = install(native_cli, tmp_path / "discovery", guest_store, environment, package_info)
    assert refused.returncode != 0 and "explicit --index" in refused.stderr
    first = install(native_cli, tmp_path / "explicit", guest_store, environment, package_info, "--index", index)
    assert first.returncode == 0, first.stderr
    tree = (tmp_path / "explicit/share/rootfs-tree").resolve()
    owned_root_ids(tree)
    assert (tree / "command").stat().st_uid == os.getuid()
    before = len(requests)
    second = install(native_cli, tmp_path / "reuse", guest_store, environment, package_info, "--index", index)
    assert second.returncode == 0, second.stderr
    assert (tmp_path / "reuse/share/rootfs-tree").resolve() == tree
    assert not requests[before:]


def test_guest_validation_failure_keeps_verified_archive_for_retry(native_cli, registry, package_info, tmp_path, guest_store):
    contents, requests, _faults, environment = registry
    archive = compressed_archive()
    contents.update(release(archive))
    tools = tmp_path / "tools"
    tools.mkdir()
    wrapper = tools / "nsenter"
    wrapper.write_text('#!/bin/sh\n'
                       'if [ "${6:-}" = host ] && [ "${7:-}" = validate-guest-import ]; then\n'
                       '  echo "fixture ownership validation denied" >&2\n  exit 77\nfi\n'
                       f'exec "{shutil.which("nsenter")}" "$@"\n')
    wrapper.chmod(0o755)
    root = tmp_path / "first"
    denied = install(native_cli, root, guest_store,
                     {**environment, "PATH": f"{tools}:{environment['PATH']}"}, package_info)
    assert denied.returncode != 0 and "fixture ownership validation denied" in denied.stderr
    assert not (root / "share/guest-selection.json").exists()
    assert not list((guest_store / "trees/sha256").iterdir())
    blob = guest_store / "blobs/sha256" / digest(archive).removeprefix("sha256:")
    assert blob.read_bytes() == archive
    retried = install(native_cli, root, guest_store, environment, package_info)
    assert retried.returncode == 0, retried.stderr
    assert (root / "share/guest-selection.json").is_file()
    assert requests.count(PREFIX + "blobs/" + digest(archive)) == 1


@pytest.mark.parametrize("cached", [False, True])
@pytest.mark.parametrize("inherited_group", [False, True])
def test_linux_extraction_preserves_metadata_across_tar_records(
        native_cli, registry, package_info, tmp_path, guest_store, cached, inherited_group):
    contents, requests, _faults, environment = registry
    if inherited_group:
        # An owned cache may inherit a shared host group outside the import
        # mapping. This fixture setup is separate from the consumer's PATH.
        guest_store.mkdir(parents=True)
        subprocess.run(["sudo", "-n", "chown", f"{os.getuid()}:42", str(guest_store)], check=True)
        guest_store.chmod(0o2700)
    # Cross several 128 KiB records and end inside a tar block.
    payload = hashlib.shake_256(b"guest extraction metadata").digest(384 * 1024 + 7)
    archive = compressed_archive(
        extra=[("host-state", tarfile.REGTYPE, b"unselected", "")], content=payload,
        command_pax_headers={
            "org.safeyolo.fixture-note": "harmless unknown header",
            "SCHILY.xattr.user.safeyolo.fixture": "guest metadata",
            "SCHILY.acl.access": "user::rwx,user:101000:r--,group::r-x,group:101234:--x,mask::r-x,other::--x",
        })
    contents.update(release(archive))
    if cached:
        downloaded = subprocess.run(
            [str(native_cli), "guest", "download", "--package-info", str(package_info),
             "--namespace-root", environment["SAFEYOLO_TEST_NAMESPACE_ROOT"], "--store", str(guest_store)], env=environment, capture_output=True, text=True, timeout=30)
        assert downloaded.returncode == 0, downloaded.stderr
    root = tmp_path / "installed"
    result = install(native_cli, root, guest_store, environment, package_info)
    assert result.returncode == 0, result.stderr
    assert "Ignoring unknown extended header keyword" in result.stderr
    tree = root / "share/rootfs-tree"
    uid_base, gid_base = owned_root_ids(tree)
    command = tree / "command"
    assert (command.stat().st_uid, command.stat().st_gid) == (uid_base, gid_base)
    assert command.stat().st_mode & 0o777 == 0o751
    assert command.read_bytes() == payload  # The remapped named-user ACL grants this read.
    assert os.getxattr(command, "user.safeyolo.fixture") == b"guest metadata"
    acl = subprocess.check_output(["getfacl", "-ncp", str(command)], text=True).splitlines()
    assert f"user:{os.getuid()}:r--" in acl
    assert f"group:{gid_base + 1234}:--x" in acl
    assert (tree / "hard").stat().st_ino == command.stat().st_ino
    assert (tree / "symbolic").readlink() == Path("command")
    assert (root / "share/cache-paths.txt").read_bytes() == b"/var/cache/apt\n"
    assert not (tree.resolve().parent / "host-state").exists()
    assert not list(guest_store.rglob("extract-*"))
    assert requests.count(PREFIX + "blobs/" + digest(archive)) == 1


def test_acquisition_installs_backend_inputs_and_reuses_selected_digests(native_cli, registry, package_info, tmp_path, guest_store):
    contents, requests, faults, environment = registry
    archive = compressed_archive(child_owner=101000, extra=(
        ("rootfs-tree/usr", tarfile.DIRTYPE, b"", ""),
        ("rootfs-tree/usr/bin", tarfile.DIRTYPE, b"", ""),
        ("rootfs-tree/usr/bin/fixture", tarfile.REGTYPE, b"guest bytes", ""),
        ("rootfs-tree/usr/bin/hardlink", tarfile.LNKTYPE, b"", "rootfs-tree/usr/bin/fixture"),
        ("rootfs-tree/bin", tarfile.SYMTYPE, b"", "usr/bin"),
    ))
    first = release(archive)
    second = release(compressed_archive(content=b"new guest bytes"), version="guest-2026-10-12.2")
    contents.update(first)
    faults["advance"] = second
    host_metadata = package_info.read_bytes()
    store, root = guest_store, tmp_path / "first"
    result = install(native_cli, root, store, environment, package_info)
    assert result.returncode == 0, result.stderr
    selection = json.loads((root / "share/guest-selection.json").read_bytes())
    assert selection["index"]["digest"] == digest(first["manifests/compat-v1"])
    assert selection["version"] == "guest-2026-10-12.1"
    assert selection["archive"] == {"digest": digest(archive), "size": len(archive)}
    assert requests.count(PREFIX + "manifests/compat-v1") == 1
    assert (root / "share/rootfs-tree").is_symlink()
    tree = root / "share/rootfs-tree"
    owned_root_ids(tree)
    assert ((tree / "command").stat().st_uid, (tree / "command").stat().st_gid) == (os.getuid(), os.getgid())
    assert (tree / "command").stat().st_mode & 0o777 == 0o751
    assert (tree / "hard").stat().st_ino == (tree / "command").stat().st_ino
    assert (tree / "symbolic").readlink() == Path("command")
    assert (tree / "bin").readlink() == Path("usr/bin")
    assert (tree / "usr/bin/fixture").stat().st_ino == (tree / "usr/bin/hardlink").stat().st_ino
    assert (root / "share/cache-paths.txt").read_text() == "/var/cache/apt\n"
    initialized = subprocess.run([str(native_cli), "--dangerously-allow-root", "--instance-dir", str(root), "init"], env=environment,
                                 capture_output=True, text=True, timeout=10)
    assert initialized.returncode == 0, initialized.stderr
    preserved = {path: (root / path).read_bytes() for path in ("policy.toml", "data/admin_token", "data/agent_token", "data/instance_id")}
    before = len(requests)
    result = install(native_cli, root, store, environment, package_info)
    assert result.returncode == 0, result.stderr
    assert len(requests) == before
    assert json.loads((root / "share/guest-selection.json").read_bytes()) == selection
    assert all((root / path).read_bytes() == value for path, value in preserved.items())
    fresh = tmp_path / "second"
    result = install(native_cli, fresh, store, environment, package_info)
    assert result.returncode == 0, result.stderr
    newer = json.loads((fresh / "share/guest-selection.json").read_bytes())
    assert newer["version"] == "guest-2026-10-12.2"
    assert newer["archive"]["digest"] != selection["archive"]["digest"]
    assert package_info.read_bytes() == host_metadata
    assert read_guest_file(tree / "command", environment) == b"guest bytes"
    before = len(requests)
    inode = (fresh / "share/rootfs-tree").resolve().stat().st_ino
    result = install(native_cli, tmp_path / "third", store, environment, package_info)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "third/share/rootfs-tree").resolve().stat().st_ino == inode
    assert all("/blobs/" not in path for path in requests[before:])

    assert requests.count(PREFIX + "manifests/compat-v1") == 3


def test_partial_and_corrupt_pulls_do_not_publish_blobs_or_trees(
        native_cli, registry, package_info, tmp_path, guest_store):
    contents, requests, faults, environment = registry
    archive = compressed_archive()
    contents.update(release(archive))
    key = "blobs/" + digest(archive)
    root = tmp_path / "refused"
    trees = guest_store / "trees/sha256"
    blobs = guest_store / "blobs/sha256"
    faults["partial"] = key
    first = install(native_cli, root, guest_store, environment, package_info)
    assert first.returncode != 0, first.stderr
    assert not (blobs / digest(archive).removeprefix("sha256:")).exists()
    assert all(len(path.name) == 64 for path in blobs.iterdir())
    assert trees.is_dir() and not list(trees.iterdir())
    faults["partial"] = None
    contents[key] = b"!" + archive[1:]
    second = install(native_cli, root, guest_store, environment, package_info)
    assert second.returncode != 0, second.stderr
    assert trees.is_dir() and not list(trees.iterdir())
    assert not (blobs / digest(archive).removeprefix("sha256:")).exists()
    assert requests.count(PREFIX + key) >= 2
    for path in ("share", "config.toml", "data"):
        assert not (root / path).exists()



@pytest.mark.parametrize("fault,pinned", [
    (fault, pinned)
    for fault in ("partial", "hash", "size", "compatibility", "missing-platform", "ambiguous-platform", "manifest-hash", "manifest-size", "zstd", "tar", "ownership", "child-owner", "missing-cache", "acl-principal")
    for pinned in (False, True, "download")
    if pinned != "download" or fault in ("partial", "hash", "size", "compatibility", "missing-platform", "ambiguous-platform", "manifest-hash", "manifest-size")
])
def test_native_acquisition_refuses_before_activation(native_cli, registry, package_info, tmp_path, fault, guest_store, pinned):
    contents, _requests, faults, environment = registry
    archive = compressed_archive(owner=0 if fault == "ownership" else 100000,
                                 missing_cache=fault == "missing-cache",
                                 child_owner=0 if fault == "child-owner" else None,
                                 command_pax_headers={"SCHILY.acl.access": "user::rwx,user:42:r--,group::r-x,mask::r-x,other::--x"}
                                 if fault == "acl-principal" else None)
    if fault == "zstd":
        archive = b"not a zstd archive"
    if fault == "tar":
        archive = subprocess.run(["zstd", "-q", "-c"], input=b"not a tar archive", capture_output=True, check=True).stdout
    edit_child = (lambda child: child["layers"][0].update(size=len(archive) + 1)) if fault == "size" else None
    data = release(archive, compatibility="v2" if fault == "compatibility" else "v1", edit_child=edit_child)
    if fault in ("missing-platform", "ambiguous-platform"):
        index = json.loads(data["manifests/compat-v1"])
        if fault == "missing-platform":
            index["manifests"] = index["manifests"][:1]
        else:
            index["manifests"].append(copy.deepcopy(index["manifests"][1]))
        data["manifests/compat-v1"] = json.dumps(index).encode()
    if fault == "manifest-hash":
        for key, value in data.items():
            if key.startswith("manifests/sha256:"):
                data[key] = b"!" + value[1:]
    if fault == "manifest-size":
        index = json.loads(data["manifests/compat-v1"])
        for child in index["manifests"]:
            child["size"] += 1
        data["manifests/compat-v1"] = json.dumps(index).encode()
    key = "blobs/" + digest(archive)
    if fault == "partial":
        faults["partial"] = key
    if fault == "hash":
        data[key] = b"!" + archive[1:]
    contents.update(data)
    arguments = []
    if pinned is True:
        index = digest(data["manifests/compat-v1"])
        contents["manifests/" + index] = data["manifests/compat-v1"]
        arguments = ["--index", index]
    root, store = tmp_path / "refused", guest_store
    if pinned == "download":
        result = subprocess.run([str(native_cli), "guest", "download", "--package-info", str(package_info), "--namespace-root", environment["SAFEYOLO_TEST_NAMESPACE_ROOT"], "--store", str(store)],
                                env=environment, capture_output=True, text=True, timeout=30)
    else:
        result = install(native_cli, root, store, environment, package_info, *arguments)
    assert result.returncode != 0, result.stderr
    assert "panic" not in result.stderr.lower()
    assert not (root / "share").exists()
    assert not (root / "config.toml").exists()
    assert not (root / "data").exists()
    trees = store / "trees/sha256"
    assert not trees.exists() or not list(trees.iterdir())
    blobs = store / "blobs/sha256"
    assert not blobs.exists() or all(len(path.name) == 64 for path in blobs.iterdir())


@pytest.mark.parametrize("publisher_encoding", [True, False])
@pytest.mark.parametrize("prepare", [False, True])
def test_guest_download_pins_index_and_reuses_verified_inputs(
        native_cli, registry, package_info, tmp_path, guest_store, publisher_encoding, prepare):
    contents, requests, _faults, environment = registry
    archive = compressed_archive()
    data = release(archive, encode_config=(lambda value: json.dumps(value, separators=(",", ":")).encode()) if publisher_encoding else None)
    index = digest(data["manifests/compat-v1"])
    contents.update(data)
    contents["manifests/" + index] = data["manifests/compat-v1"]
    root = tmp_path / "not-an-instance"
    downloaded = subprocess.run([str(native_cli), "--instance-dir", str(root), "guest", "download", "--package-info", str(package_info), "--namespace-root", environment["SAFEYOLO_TEST_NAMESPACE_ROOT"], "--store", str(guest_store), *(["--prepare"] if prepare else [])],
                                env=environment, capture_output=True, text=True, timeout=30)
    assert downloaded.returncode == 0, downloaded.stderr
    assert downloaded.stdout.strip() == index
    assert not root.exists()
    prepared_inode = None
    if prepare:
        tree, = (guest_store / "trees/sha256").iterdir()
        owned_root_ids(tree / "rootfs-tree")
        prepared_inode = (tree / "rootfs-tree").stat().st_ino
    else:
        assert not (guest_store / "trees").exists()
    assert (guest_store / "blobs/sha256" / digest(archive).removeprefix("sha256:")).read_bytes() == archive
    contents.update(release(compressed_archive(content=b"new compatible guest")))
    before = list(requests)
    acquired = install(native_cli, root, guest_store, environment, package_info, "--index", index)
    assert acquired.returncode == 0, acquired.stderr
    assert requests == before, "the pinned handoff must not resolve metadata or transfer blobs again"
    selection = json.loads((root / "share/guest-selection.json").read_bytes())
    assert selection["index"]["digest"] == index
    assert selection["archive"]["digest"] == digest(archive)
    if prepare:
        assert (root / "share/rootfs-tree").stat().st_ino == prepared_inode


@pytest.mark.parametrize("part", ["index", "manifest", "config", "archive"])
@pytest.mark.parametrize("damage", ["missing", "hash", "size", "mismatched"])
def test_pinned_handoff_revalidates_retained_content(
        native_cli, registry, package_info, tmp_path, guest_store, part, damage):
    contents, requests, _faults, environment = registry
    archive = compressed_archive()
    data = release(archive)
    index_bytes = data["manifests/compat-v1"]
    index = digest(index_bytes)
    contents.update(data)
    contents["manifests/" + index] = index_bytes
    downloaded = subprocess.run(
        [str(native_cli), "guest", "download", "--prepare", "--package-info", str(package_info),
         "--namespace-root", environment["SAFEYOLO_TEST_NAMESPACE_ROOT"], "--store", str(guest_store)], env=environment, capture_output=True, text=True, timeout=30)
    assert downloaded.returncode == 0, downloaded.stderr
    architecture = package_info.read_text().split("platform=linux-", 1)[1].splitlines()[0]
    selected = next(child for child in json.loads(index_bytes)["manifests"]
                    if child["platform"] == {"os": "linux", "architecture": architecture})
    manifest_bytes = data["manifests/" + selected["digest"]]
    child = json.loads(manifest_bytes)
    identities = {"index": index, "manifest": selected["digest"],
                  "config": child["config"]["digest"], "archive": digest(archive)}
    path = guest_store / "blobs/sha256" / identities[part].removeprefix("sha256:")
    original = path.read_bytes()
    if damage == "missing":
        path.unlink()
    elif damage == "hash":
        path.write_bytes(b"!" + original[1:])
    elif damage == "size":
        path.write_bytes(original + b" ")
    else:
        # Valid content for a different release/platform is still not the
        # content named by this path and its parent descriptor.
        replacement = release(compressed_archive(content=b"different guest"), version="guest-2026-10-12.2")
        other_index = json.loads(replacement["manifests/compat-v1"])
        other_manifest = replacement["manifests/" + other_index["manifests"][0]["digest"]]
        other_child = json.loads(other_manifest)
        path.write_bytes({"index": replacement["manifests/compat-v1"], "manifest": other_manifest,
                          "config": replacement["blobs/" + other_child["config"]["digest"]],
                          "archive": compressed_archive(content=b"different guest")}[part])
    root = tmp_path / "installed"
    before = list(requests)
    result = install(native_cli, root, guest_store, environment, package_info, "--index", index)
    if damage == "missing":
        assert result.returncode == 0, result.stderr
        endpoint = "manifests/" if part in ("index", "manifest") else "blobs/"
        assert [request for request in requests[len(before):] if request.startswith(PREFIX)] == [
            PREFIX + endpoint + identities[part]]
        assert path.read_bytes() == original
    else:
        assert result.returncode != 0
        assert "mismatch" in result.stderr
        assert requests == before
        assert not (root / "share").exists()
        assert not (root / "config.toml").exists()
        assert not (root / "prepared-selection.json").exists()
    assert not list((guest_store / "trees").rglob("extract-*"))


@pytest.mark.parametrize("replacement", ["fifo", "pathname"])
def test_acquisition_reads_the_verified_file_and_refuses_nonregular_cache(
        native_cli, registry, package_info, tmp_path, guest_store, replacement):
    contents, _requests, _faults, environment = registry
    archive = compressed_archive()
    contents.update(release(archive))
    downloaded = subprocess.run([str(native_cli), "guest", "download", "--package-info", str(package_info),
                                 "--store", str(guest_store)], env=environment, capture_output=True, text=True, timeout=30)
    assert downloaded.returncode == 0, downloaded.stderr
    retained = guest_store / "blobs/sha256" / digest(archive).removeprefix("sha256:")
    tools = tmp_path / "replace-tools"
    tools.mkdir()
    if replacement == "fifo":
        retained.unlink()
        os.mkfifo(retained)
    else:
        # Namespace entry occurs after verification. Replace the pathname at
        # that real boundary; the importer must continue reading its open FD.
        wrapper = tools / "unshare"
        wrapper.write_text(f'#!/bin/sh\nrm -- "{retained}"\nprintf invalid > "{retained}"\nexec "{shutil.which("unshare")}" "$@"\n')
        wrapper.chmod(0o755)
        environment = {**environment, "PATH": f"{tools}:{environment['PATH']}"}
    result = install(native_cli, tmp_path / "installed", guest_store, environment, package_info)
    if replacement == "fifo":
        assert result.returncode != 0 and "regular file" in result.stderr
    else:
        assert result.returncode == 0, result.stderr
        assert retained.read_bytes() == b"invalid"


def test_download_metadata_keeps_discovery_fresh_and_checks_package_compatibility(
        native_cli, registry, package_info, tmp_path, guest_store):
    contents, requests, _faults, environment = registry
    data = release(compressed_archive())
    index = digest(data["manifests/compat-v1"])
    contents.update(data)
    downloaded = subprocess.run(
        [str(native_cli), "guest", "download", "--package-info", str(package_info), "--namespace-root", environment["SAFEYOLO_TEST_NAMESPACE_ROOT"], "--store", str(guest_store)],
        env=environment, capture_output=True, text=True, timeout=30)
    assert downloaded.returncode == 0, downloaded.stderr
    contents.update(release(compressed_archive(content=b"new compatible guest"), version="guest-2026-10-12.2"))
    root = tmp_path / "installed"
    result = install(native_cli, root, guest_store, environment, package_info)
    assert result.returncode == 0, result.stderr
    selection = json.loads((root / "share/guest-selection.json").read_bytes())
    assert selection["index"]["digest"] != index
    assert selection["version"] == "guest-2026-10-12.2"
    assert requests.count(PREFIX + "manifests/compat-v1") == 2
    package_info.write_text(package_info.read_text().replace("=v1", "=v2").replace("=compat-v1", "=compat-v2"))
    before = list(requests)
    refused_root = tmp_path / "incompatible"
    refused = install(native_cli, refused_root, guest_store, environment, package_info, "--index", index)
    assert refused.returncode != 0 and "compatibility does not match" in refused.stderr
    assert requests == before
    assert not (refused_root / "share").exists()


@pytest.mark.parametrize("fault", ["mapping", "namespace", "extraction", "validation", "cleanup"])
def test_early_preparation_defers_unavailable_setup_and_reports_cleanup_failure(
        native_cli, registry, package_info, tmp_path, guest_store, fault):
    contents, requests, _faults, environment = registry
    archive = compressed_archive()
    data = release(archive)
    contents.update(data)
    index = digest(data["manifests/compat-v1"])
    contents["manifests/" + index] = data["manifests/compat-v1"]
    tools = tmp_path / "tools"
    tools.mkdir()
    if fault == "mapping":
        wrapper = tools / "getent"
        wrapper.write_text("#!/bin/sh\nexit 2\n")
    elif fault == "namespace":
        wrapper = tools / "unshare"
        wrapper.write_text("#!/bin/sh\necho 'fixture namespace entry unavailable' >&2\nexit 77\n")
    else:
        wrapper = tools / "nsenter"
        wrapper.write_text(
            '#!/bin/sh\n'
            + ('if [ "${5:-}" = tar ]; then exit 77; fi\n' if fault == "extraction" else
               'if [ "${6:-}" = host ] && [ "${7:-}" = validate-guest-import ]; then exit 77; fi\n')
            + ('if [ "${5:-}" = rm ]; then exit 78; fi\n' if fault == "cleanup" else '')
            + f'exec "{shutil.which("nsenter")}" "$@"\n')
    wrapper.chmod(0o755)
    root = tmp_path / "not-an-instance"
    downloaded = subprocess.run(
        [str(native_cli), "--instance-dir", str(root), "guest", "download", "--prepare",
         "--package-info", str(package_info), "--namespace-root", environment["SAFEYOLO_TEST_NAMESPACE_ROOT"], "--store", str(guest_store)],
        env={**environment, "PATH": f"{tools}:{environment['PATH']}"},
        capture_output=True, text=True, timeout=30)
    assert not root.exists()
    assert (guest_store / "blobs/sha256" / digest(archive).removeprefix("sha256:")).read_bytes() == archive
    if fault == "cleanup":
        assert downloaded.returncode != 0 and "staging cleanup failed" in downloaded.stderr
        return
    assert downloaded.returncode == 0 and downloaded.stdout.strip() == index, downloaded.stderr
    assert "after host consent" in downloaded.stderr
    assert not list((guest_store / "trees").rglob("extract-*"))
    before = list(requests)
    acquired = install(native_cli, root, guest_store, environment, package_info, "--index", index)
    assert acquired.returncode == 0, acquired.stderr
    owned_root_ids(root / "share/rootfs-tree")
    assert not any("/blobs/" in path or path.endswith("compat-v1") for path in requests[len(before):])


@pytest.mark.parametrize("interruption", [signal.SIGINT, signal.SIGTERM])
def test_guest_download_interruption_removes_partial_blob_and_allows_retry(
        native_cli, registry, package_info, tmp_path, guest_store, interruption):
    contents, _requests, faults, environment = registry
    archive = compressed_archive()
    contents.update(release(archive))
    faults["pause"] = "blobs/" + digest(archive)
    command = [str(native_cli), "guest", "download", "--package-info", str(package_info), "--namespace-root", environment["SAFEYOLO_TEST_NAMESPACE_ROOT"], "--store", str(guest_store)]
    process = subprocess.Popen(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert faults["entered"].wait(timeout=10)
        process.send_signal(interruption)
        stdout, stderr = process.communicate(timeout=10)
        assert process.returncode != 0 and "interrupted" in stderr, (stdout, stderr)
        assert not (guest_store / "trees").exists()
        assert all(len(path.name) == 64 for path in (guest_store / "blobs/sha256").iterdir())
    finally:
        faults["resume"].set()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
    faults["pause"] = None
    retry = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=30)
    assert retry.returncode == 0, retry.stderr


@pytest.mark.parametrize("setting", [None, "0", "1"])
def test_guest_download_timing_is_opt_in(native_cli, registry, package_info, guest_store, setting):
    contents, _requests, _faults, environment = registry
    archive = compressed_archive()
    contents.update(release(archive))
    environment = {key: value for key, value in environment.items() if key != "SAFEYOLO_GUEST_DOWNLOAD_TIMING"}
    if setting is not None:
        environment["SAFEYOLO_GUEST_DOWNLOAD_TIMING"] = setting
    command = [str(native_cli), "guest", "download", "--package-info", str(package_info), "--namespace-root", environment["SAFEYOLO_TEST_NAMESPACE_ROOT"], "--store", str(guest_store)]
    result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == digest(contents["manifests/compat-v1"])
    prefix = "SafeYolo: guest download timing "
    summaries = [json.loads(line.removeprefix(prefix)) for line in result.stderr.splitlines() if line.startswith(prefix)]
    if setting != "1":
        assert not summaries, result.stderr
        return
    summary, = summaries
    assert summary["bytes"] == len(archive) and summary["chunks"] > 0
    assert not summary["cache_hit"] and summary["archive_verified"]
    assert summary["request_setup_s"] <= summary["first_chunk_at_s"] <= summary["last_chunk_at_s"]
    assert summary["last_chunk_at_s"] <= summary["eof_at_s"] <= summary["elapsed_s"]
    for key in ("stream_try_next_s", "compressed_write_s", "compressed_flush_s", "compressed_sync_s"):
        assert 0 <= summary[key] <= summary["elapsed_s"]
    assert summary["decoder_status"] == "not_requested"
    assert summary["decoder_enqueue_s"] is None and summary["decoder_finish_s"] is None
    # A failed diagnostic write must not change acquisition's result.
    with open("/dev/full", "w") as unavailable_stderr:
        cached = subprocess.run(command, env=environment, stdout=subprocess.PIPE, stderr=unavailable_stderr,
                                text=True, timeout=30)
    assert cached.returncode == 0 and cached.stdout == result.stdout


@pytest.mark.parametrize("fault", ["none", "hash", "partial", "interrupt", "extract-interrupt"])
def test_guest_download_decodes_during_transfer_but_extracts_only_verified_bytes(
        native_cli, registry, package_info, tmp_path, guest_store, fault):
    contents, requests, faults, environment = registry
    # Enough output to flush a decoded batch before the registry pauses.
    payload = hashlib.shake_256(b"guest download overlap fixture").digest(3 * 1024 * 1024)
    archive = compressed_archive(content=payload)
    key = "blobs/" + digest(archive)
    contents.update(release(archive))
    if fault == "hash":
        contents[key] = archive[:-1] + bytes([archive[-1] ^ 1])
    elif fault == "partial":
        faults["partial"] = key
    faults["pause_after"] = key
    tools = tmp_path / "tools"
    tools.mkdir()
    extraction = tmp_path / "namespace-extraction"
    release_extraction = tmp_path / "release-extraction"
    entered = tools / "nsenter"
    entered.write_text('#!/bin/sh\nif [ "${5:-}" = tar ]; then\n'
                    f'if [ -f /dev/stdin ]; then echo file > "{extraction}"; '
                    f'else echo pipe > "{extraction}"; fi\n'
                    + (f'while [ ! -f "{release_extraction}" ]; do sleep 0.01; done\n'
                       if fault == "extract-interrupt" else '')
                    + 'fi\n'
                    f'exec "{shutil.which("nsenter")}" "$@"\n')
    entered.chmod(0o755)
    environment = {**environment, "PATH": f"{tools}:{environment['PATH']}", "SAFEYOLO_GUEST_DOWNLOAD_TIMING": "1"}
    root = tmp_path / "not-an-instance"
    command = [str(native_cli), "--instance-dir", str(root), "guest", "download", "--prepare",
               "--package-info", str(package_info), "--namespace-root", environment["SAFEYOLO_TEST_NAMESPACE_ROOT"], "--store", str(guest_store)]
    process = subprocess.Popen(command, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert faults["entered"].wait(timeout=10)
        deadline = time.monotonic() + 5
        while True:
            # Observe the actual anonymous decoded file in the native process.
            # No production diagnostic or extraction is needed to signal it.
            decoded = False
            for fd in Path(f"/proc/{process.pid}/fd").iterdir():
                try:
                    target = str(fd.readlink())
                    if target.startswith(f"{guest_store}/") and target.endswith(" (deleted)"):
                        decoded |= fd.stat().st_size > 0
                except FileNotFoundError:
                    continue  # The async filesystem operation closed a descriptor.
            if decoded:
                break
            assert process.poll() is None and time.monotonic() < deadline, "download did not decode before EOF"
            time.sleep(0.01)
        assert not extraction.exists() and not root.exists()
        assert not (guest_store / "blobs/sha256" / digest(archive).removeprefix("sha256:")).exists()
        assert not (guest_store / "trees").exists()
        if fault == "interrupt":
            process.send_signal(signal.SIGTERM)
        else:
            faults["resume"].set()
        if fault == "extract-interrupt":
            deadline = time.monotonic() + 5
            while not extraction.exists():
                assert process.poll() is None and time.monotonic() < deadline
                time.sleep(0.01)
            assert extraction.read_text() == "file\n"
            process.send_signal(signal.SIGTERM)
            # Cancellation must wait until the child stops using its stage.
            with pytest.raises(subprocess.TimeoutExpired):
                process.wait(timeout=0.2)
            release_extraction.touch()
        stdout, stderr = process.communicate(timeout=10)
        prefix = "SafeYolo: guest download timing "
        summary, = [json.loads(line.removeprefix(prefix)) for line in stderr.splitlines() if line.startswith(prefix)]
        assert summary["chunks"] > 0 and summary["bytes"] > 0
        assert summary["stream_try_next_s"] > 0 and summary["decoder_enqueue_s"] > 0
        assert summary["archive_verified"] == (fault in ("none", "extract-interrupt"))
        if summary["archive_verified"]:
            assert summary["bytes"] == len(archive)
            assert summary["first_chunk_at_s"] <= summary["last_chunk_at_s"] <= summary["eof_at_s"]
            assert summary["compressed_flush_s"] >= 0 and summary["compressed_sync_s"] >= 0
            assert summary["decoder_finish_s"] >= 0 and summary["decoder_status"] == "complete"
        else:
            assert summary["eof_at_s"] is None and summary["decoder_finish_s"] is None
        if fault == "none":
            assert process.returncode == 0, (stdout, stderr)
        else:
            assert process.returncode != 0, (stdout, stderr)
            assert extraction.exists() == (fault == "extract-interrupt")
            if fault == "extract-interrupt":
                assert not list((guest_store / "trees/sha256").iterdir())
            else:
                assert not (guest_store / "trees").exists()
            assert all(len(path.name) == 64 for path in (guest_store / "blobs/sha256").iterdir())
    finally:
        faults["resume"].set()
        release_extraction.touch()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
    contents[key] = archive
    faults["partial"] = faults["pause_after"] = None
    if fault == "extract-interrupt":
        # Reuse the verified compressed blob after cancellation; no decoded
        # temporary file remains, so the existing streaming fallback is used.
        extraction.unlink()
    retried = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=30)
    assert retried.returncode == 0, retried.stderr
    summary, = [json.loads(line.removeprefix(prefix)) for line in retried.stderr.splitlines() if line.startswith(prefix)]
    assert summary["archive_verified"]
    assert summary["cache_hit"] == (fault in ("none", "extract-interrupt"))
    tree, = (guest_store / "trees/sha256").iterdir()
    assert extraction.exists()
    expected_stdin = "pipe\n" if fault == "extract-interrupt" else "file\n"
    assert extraction.read_text() == expected_stdin
    assert read_guest_file(tree / "rootfs-tree/command", environment) == payload
    owned_root_ids(tree / "rootfs-tree")
    inode = tree.stat().st_ino
    before = len(requests)
    reused = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=30)
    assert reused.returncode == 0, reused.stderr
    assert tree.stat().st_ino == inode and not root.exists()
    assert not any("/blobs/" in path for path in requests[before:])
    assert not list(guest_store.rglob("extract-*"))


def test_first_acquisition_rejects_wrong_index_digest(native_cli, registry, package_info, tmp_path, guest_store):
    contents, requests, _faults, environment = registry
    data = release(compressed_archive())
    index = "sha256:" + "a" * 64
    contents["manifests/" + index] = data["manifests/compat-v1"]
    root = tmp_path / "refused"
    result = install(native_cli, root, guest_store, environment, package_info, "--index", index)
    assert result.returncode != 0 and "panic" not in result.stderr.lower()
    assert not (root / "share").exists()
    assert not (root / "prepared-selection.json").exists()
    assert not any("/blobs/" in path or path.endswith("compat-v1") for path in requests)


@pytest.mark.parametrize("arguments", [("--index",), ("--index", ""), ("--index", "compat-v1"),
                                      ("--index", "--store"), ("--index", "sha256:" + "A" * 64),
                                      ("--index", os.fsdecode(b"sha256:\xff")),
                                      ("--index", "sha256:" + "a" * 64, "--index", "sha256:" + "b" * 64)])
def test_invalid_acquisition_index_options_make_no_changes(
        native_cli, registry, package_info, tmp_path, guest_store, arguments):
    _contents, requests, _faults, environment = registry
    root = tmp_path / "refused"
    result = install(native_cli, root, guest_store, environment, package_info, *arguments)
    assert result.returncode != 0 and "panic" not in result.stderr.lower()
    assert not root.exists() and not guest_store.exists()
    assert not requests


@settings(max_examples=16, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(value=st.text(max_size=64).filter(lambda value: "\0" not in value))
def test_generated_malformed_acquisition_digests_make_no_changes(
        native_cli, registry, package_info, tmp_path, guest_store, value):
    # Valid SHA-256 references need 71 characters, including the prefix.
    _contents, requests, _faults, environment = registry
    root = tmp_path / "refused"
    result = install(native_cli, root, guest_store, environment, package_info, "--index", value)
    assert result.returncode != 0 and "panic" not in result.stderr.lower()
    assert not root.exists() and not guest_store.exists()
    assert not requests


@pytest.mark.parametrize("marker", ["config.toml", "policy.toml", "data/admin_token", "share/explicit-input"])
def test_pinned_acquisition_preserves_nonfresh_roots(
        native_cli, registry, package_info, tmp_path, guest_store, marker):
    _contents, requests, _faults, environment = registry
    root = tmp_path / "retained"
    path = root / marker
    path.parent.mkdir(parents=True)
    path.write_bytes(b"retained input")
    result = install(native_cli, root, guest_store, environment, package_info, "--index", "sha256:" + "a" * 64)
    assert result.returncode != 0 and "panic" not in result.stderr.lower()
    assert path.read_bytes() == b"retained input"
    assert not (root / "prepared-selection.json").exists()
    assert not guest_store.exists() and not requests


@settings(max_examples=24, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(kind=st.sampled_from(["parent", "symlink", "hardlink"]),
       name=st.text(alphabet="abcXYZ09 _-\né", min_size=1, max_size=12))
@pytest.mark.parametrize("prepare", [False, True])
def test_generated_archive_paths_cannot_escape_staging(native_cli, registry, package_info, tmp_path, guest_store, kind, name, prepare):
    contents, _requests, _faults, environment = registry
    canary = tmp_path / "canary"
    canary.write_bytes(b"preserved host bytes")
    if kind == "parent":
        extra = [("rootfs-tree/../../../../" + name, tarfile.REGTYPE, b"changed", "")]
    elif kind == "symlink":
        extra = [("rootfs-tree/escape", tarfile.SYMTYPE, b"", str(tmp_path)),
                 ("rootfs-tree/escape/canary", tarfile.REGTYPE, b"changed", "")]
    else:
        extra = [("rootfs-tree/" + name, tarfile.LNKTYPE, b"", str(canary))]
    contents.clear()
    contents.update(release(compressed_archive(extra)))
    root, store = tmp_path / "generated", guest_store
    if prepare:
        prepared = subprocess.run(
            [str(native_cli), "guest", "download", "--prepare", "--package-info", str(package_info),
             "--namespace-root", environment["SAFEYOLO_TEST_NAMESPACE_ROOT"], "--store", str(store)], env=environment, capture_output=True, text=True, timeout=30)
        assert prepared.returncode == 0, prepared.stderr
        assert not list((store / "trees/sha256").iterdir())
    result = install(native_cli, root, store, environment, package_info)
    assert result.returncode != 0, result.stdout
    assert canary.read_bytes() == b"preserved host bytes"
    assert not (root / "share").exists()
    assert not list((store / "trees/sha256").iterdir())


def test_rootless_production_metadata_and_distinct_mappings(tmp_path):
    """Run the retained production-import witness, including native access effects."""
    if os.environ.get("SAFEYOLO_BLACKBOX_ROOTLESS") != "1":
        pytest.skip("select rootless-preparation --execute on a prepared host")
    from tests.blackbox.rootless_metadata import qualify

    prepared, _config = rootless_settings()
    qualify(tmp_path / "metadata", prepared, REPO,
            Path(os.environ["SAFEYOLO_ROOTLESS_BASELINE"]),
            Path(os.environ["SAFEYOLO_ROOTLESS_SPECIMENS"]))


def test_native_client_reports_bad_proxy_and_ca_without_panicking(native_cli, package_info, tmp_path):
    for key, value in (("HTTPS_PROXY", "http://[invalid"), ("SSL_CERT_FILE", str(tmp_path / "missing-ca"))):
        environment = dict(os.environ, **{key: value})
        result = install(native_cli, tmp_path / "refused", tmp_path / "store", environment, package_info)
        assert result.returncode != 0
        assert "panic" not in result.stderr.lower()
        assert not (tmp_path / "refused/share").exists()


def test_verified_bundle_installer_and_proxy_restart_retain_guest(native_cli, registry, tmp_path, guest_store):
    bundle = os.environ.get("SAFEYOLO_NATIVE_BUNDLE")
    nats = os.environ.get("SAFEYOLO_COORD_NATS_BINARY")
    if not bundle or not nats:
        pytest.skip("set SAFEYOLO_NATIVE_BUNDLE and SAFEYOLO_COORD_NATS_BINARY for the real native bundle caller")
    contents, requests, _faults, environment = registry
    contents.update(release(compressed_archive()))
    root = tmp_path / "h"
    environment = {**environment, "PATH": environment["SAFEYOLO_TEST_HOST_PATH"], "HOME": str(guest_store.parents[3]),
                   "SAFEYOLO_NATS_TEST_INSTANCE": "guest-acquisition-installed", "TERM": "xterm-256color"}
    installer = Path(bundle) / "install.sh"
    result = subprocess.run([str(installer), "--instance-dir", str(root), "--command-dir", str(root / "commands"), "--yes"],
                            env=environment, input="", umask=0o077, capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    mapping = tomllib.loads((root / "config.toml").read_text())["linux"]
    assert Path(mapping["runsc"]) == root / "libexec/runsc"
    # Installation under a private parent must grant mapped root access to
    # the final runtime and companions without exposing identity or trust.
    access = subprocess.run([
        "sudo", "-n", "setpriv", f"--reuid={mapping['uid_base']}",
        f"--regid={mapping['gid_base']}", "--clear-groups", "/usr/bin/python3", "-c",
        "import os,sys; from pathlib import Path; root=Path(sys.argv[1]); "
        "assert all(os.access(root / name, os.X_OK) for name in "
        "('libexec', 'libexec/gvisor-bin')); "
        "assert all(os.access(root / 'libexec' / name, os.R_OK | os.X_OK) for name in "
        "('runsc', 'gvisor-bin/gvisor-sentry-prewarmer', 'gvisor-bin/gvisor_sentry', "
        "'gvisor-bin/runsc-fd-parking', 'gvisor-bin/gvisor-proc-umounter')); "
        "assert all(not os.access(root / name, os.R_OK) for name in "
        "('config.toml', 'data/admin_token', 'data/agent_token', 'certs/mitmproxy-ca.pem'))",
        str(root),
    ], capture_output=True, text=True, timeout=10)
    assert access.returncode == 0, access.stderr
    selection = (root / "share/guest-selection.json").read_bytes()
    preserved = {name: (root / name).read_bytes() for name in ("policy.toml", "data/instance_id", "data/admin_token", "data/agent_token")}
    config = root / "config.toml"
    config.write_text(config.read_text().replace("admin_port = 9090", "admin_port = 0"))
    cli = root / "bin/safeyolo"

    def command(*arguments):
        return subprocess.run([str(cli), "--instance-dir", str(root), "--json", *arguments], env=environment,
                              capture_output=True, text=True, timeout=20)

    before = len(requests)
    try:
        coord = command("coord", "start", "--binary", nats)
        assert coord.returncode == 0, coord.stderr
        for _ in range(2):
            started = command("start")
            assert started.returncode == 0, started.stderr
            assert json.loads(command("status").stdout)["proxy_state"] == "running"
            stopped = command("stop")
            assert stopped.returncode == 0, stopped.stderr
        assert len(requests) == before
        assert (root / "share/guest-selection.json").read_bytes() == selection
        assert all((root / name).read_bytes() == data for name, data in preserved.items())
        repeated = subprocess.run([str(installer), "--instance-dir", str(root), "--command-dir", str(root / "commands")],
                                 env=environment, input="", umask=0o077, capture_output=True, text=True, timeout=10)
        assert repeated.returncode == 0, repeated.stderr
        assert "SafeYolo needs these host changes" not in repeated.stderr
        assert (root / "share/guest-selection.json").read_bytes() == selection
        assert len(requests) == before
        assert all((root / name).read_bytes() == data for name, data in preserved.items())
    finally:
        assert command("stop").returncode == 0
        assert command("coord", "stop").returncode == 0
        assert json.loads(command("status").stdout)["proxy_state"] == "unavailable"
        assert json.loads(command("coord", "status").stdout)["state"] == "stopped"


def test_host_archive_smoke_runs_normal_native_guest_acquisition(registry, tmp_path, guest_store):
    """Exercise the actual archive wrapper against controlled anonymous TLS."""
    if os.uname().sysname != "Linux":
        pytest.skip("uses the existing tiny Linux guest payload; physical Mac proof belongs to #239")
    archive = os.environ.get("SAFEYOLO_TEST_HOST_ARCHIVE")
    nats = os.environ.get("SAFEYOLO_COORD_NATS_BINARY")
    if not archive or not nats:
        pytest.skip("requires a native host archive and pinned NATS binary")
    contents, requests, _faults, environment = registry
    guest = release(compressed_archive())
    contents.update(guest)
    # Keep host archives/installations on disk; only the tiny numeric-ownership
    # guest fixture uses the guest filesystem, as in the existing controls.
    # The maintained Unix listeners need a short parent, independently of the
    # long pytest node name; retain disk-backed host state in this owned root.
    test_home = tmp_path.parent / "archive"
    guest_link = test_home / ".local/share/safeyolo/guests"
    guest_link.parent.mkdir(parents=True)
    guest_store.mkdir(parents=True)
    guest_link.symlink_to(guest_store, target_is_directory=True)
    reports = tmp_path / "reports"
    with Path(archive).open("rb") as stream:
        archive_digest = hashlib.file_digest(stream, "sha256").hexdigest()
    environment.update(HOME=str(test_home), SAFEYOLO_BLACKBOX_ARTIFACTS_DIR=str(reports))
    result = subprocess.run([
        str(REPO / "tests/blackbox/run-installed-package.sh"), "--package", archive,
        "--sha256", archive_digest,
    ], env=environment, input="yes\n", capture_output=True, text=True, timeout=120)
    if result.returncode != 0:
        # Assertion rewriting would append the uncropped CompletedProcess.
        raise AssertionError(result.stdout[-6000:] + result.stderr[-6000:])
    smoke = json.loads((reports / "host-package.json").read_text())
    assert smoke["status"] == "host_package_passed" and smoke["cleanup"]["status"] == "stopped"
    assert smoke["cli"]["source"]["root"] is None
    root = Path(smoke["cli"]["package_root"])
    selected = json.loads((root / "share/guest-selection.json").read_text())
    architecture = {"aarch64": "arm64", "x86_64": "amd64"}[os.uname().machine]
    assert selected["platform"] == f"linux/{architecture}"
    assert selected["index"]["digest"] == digest(guest["manifests/compat-v1"])
    assert selected["archive"]["digest"] == digest(compressed_archive())
    mapping = tomllib.loads((root / "config.toml").read_text())["linux"]
    ownership = (root / "share/rootfs-tree").stat()
    assert ownership.st_uid == mapping["uid_base"]
    assert ownership.st_gid == mapping["gid_base"]
    assert requests.count(PREFIX + "manifests/compat-v1") == 1
    continuity = json.loads((reports / "installed-continuity.json").read_text())
    assert continuity["result"] == "installed_native_continuity_passed"
    assert continuity["agents_started"] == 0 and continuity["cleanup"] == "stopped"
    assert f"sha256:{archive_digest}" in result.stdout


@pytest.fixture
def prepared_rootless_guest(tmp_path, monkeypatch):
    if os.environ.get("SAFEYOLO_BLACKBOX_ROOTLESS") != "1":
        pytest.skip("select rootless-preparation --boot on a prepared Linux host")
    prepared, _settings = rootless_settings()
    assert Path(os.environ["SAFEYOLO_NATIVE_CLI"]).samefile(prepared / "bin/safeyolo"), \
        "select the prepared package's native CLI"
    package = dict(line.split("=", 1) for line in (prepared / "package-info").read_text().splitlines())
    tools = tmp_path / "host-tools"
    tools.mkdir()
    attempts = tmp_path / "unexpected-host-sudo"
    sudo = tools / "sudo"
    sudo.write_text('#!/bin/sh\nprintf "unexpected host sudo\\n" >> "$SAFEYOLO_TEST_SUDO_ATTEMPTS"\nexit 93\n')
    sudo.chmod(0o755)
    monkeypatch.setenv("PATH", str(tools) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("SAFEYOLO_TEST_SUDO_ATTEMPTS", str(attempts))
    try:
        yield argparse.Namespace(
            prepared_config=prepared, host_settings=prepared / "config.toml",
            archive=Path(os.environ["SAFEYOLO_ROOTLESS_GUEST_ARCHIVE"]),
            archive_sha256=os.environ["SAFEYOLO_ROOTLESS_GUEST_SHA256"],
            index=os.environ["SAFEYOLO_ROOTLESS_GUEST_INDEX"],
            install_commit=package["source_commit"], output=tmp_path / "guest")
    finally:
        assert not attempts.exists(), "candidate attempted unavailable host sudo"


def test_prepared_rootless_guest_remains_usable_after_restart(prepared_rootless_guest):
    """Keep root/user files and ownership; discard only the owned root overlay."""
    from tests.blackbox.installed_storage import qualify

    qualify(prepared_rootless_guest, reuse_prepared_guest=True)
