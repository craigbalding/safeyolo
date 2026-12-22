"""Native producer and installer checks with controlled executable identities.

These fixtures test packaging failures. The installed journey runs real product
binaries through tests/proxy_contracts/native-package-journey.sh.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from scripts import build_host_packages as builder

REPO = Path(__file__).resolve().parents[1]
REVISION = "a" * 40


@pytest.mark.parametrize("defect", [None, "hash", "pid"])
def test_runsc_creation_hook_verifies_live_sentry_before_execution(tmp_path, defect):
    if not Path("/proc/self/exe").exists():
        pytest.skip("running sentry verification requires Linux procfs")
    executable = Path(f"/proc/{os.getpid()}/exe")
    expected = hashlib.sha256(executable.read_bytes()).hexdigest()
    if defect == "hash":
        expected = "0" * 64
    state = {"id": "qualification", "pid": -1 if defect == "pid" else os.getpid()}
    state_report, hash_report = tmp_path / "state.json", tmp_path / "sentry-sha256.txt"
    result = run(
        sys.executable, str(REPO / "scripts/check_runsc_sentry.py"), expected,
        str(state_report), str(hash_report), input=json.dumps(state),
    )
    assert (result.returncode == 0) == (defect is None), result.stderr
    assert json.loads(state_report.read_text()) == state
    if defect == "pid":
        assert not hash_report.exists()
    else:
        assert hash_report.read_text().split()[0] == hashlib.sha256(executable.read_bytes()).hexdigest()
    if defect == "hash":
        assert "running sentry differs from the selected bundle" in result.stderr


@pytest.fixture
def prepared_runsc(tmp_path):
    if os.uname().sysname != "Linux":
        pytest.skip("gVisor runtime acquisition requires Linux")
    directory = tmp_path / "prepared-runsc"
    (directory / "gvisor-bin").mkdir(parents=True)
    executable(directory / "runsc", "runsc version release-20261109.0-safeyolo.1")
    for name in ("gvisor_sentry", "gvisor-sentry-prewarmer", "runsc-fd-parking", "gvisor-proc-umounter"):
        shutil.copy2(directory / "runsc", directory / "gvisor-bin" / name)
    return directory


@pytest.mark.parametrize("defect", [None, "missing", "missing-proc-umounter", "version", "architecture"])
def test_runsc_acquisition_checks_the_complete_prepared_input(
    tmp_path, monkeypatch, prepared_runsc, defect,
):
    monkeypatch.setenv("SAFEYOLO_RUNSC_ARTIFACTS", str(prepared_runsc))
    if defect == "missing":
        (prepared_runsc / "gvisor-bin/runsc-fd-parking").unlink()
    elif defect == "missing-proc-umounter":
        (prepared_runsc / "gvisor-bin/gvisor-proc-umounter").unlink()
    elif defect == "version":
        executable(prepared_runsc / "runsc", "runsc version release-20261005.0")
    elif defect == "architecture":
        sidecar = prepared_runsc / "gvisor-bin/gvisor_sentry"
        contents = bytearray(sidecar.read_bytes())
        contents[18:20] = (62 if os.uname().machine in ("aarch64", "arm64") else 183).to_bytes(2, "little")
        sidecar.write_bytes(contents)
    destination = tmp_path / "acquired"
    result = run("bash", str(REPO / "scripts/acquire_runsc.sh"), str(destination))
    assert (result.returncode == 0) == (defect is None), result.stderr
    if defect is not None:
        assert not destination.exists()
    else:
        assert sorted(str(path.relative_to(destination)) for path in destination.rglob("*")
                      if path.is_file()) == [
            "gvisor-bin/gvisor-proc-umounter", "gvisor-bin/gvisor-sentry-prewarmer", "gvisor-bin/gvisor_sentry",
            "gvisor-bin/runsc-fd-parking", "runsc",
        ]
        for path in destination.rglob("*"):
            if path.is_file():
                assert path.read_bytes() == (prepared_runsc / path.relative_to(destination)).read_bytes()


@pytest.fixture
def runsc_build_inputs(
    tmp_path, monkeypatch, prepared_runsc,
):
    scripts = tmp_path / "scripts"
    (scripts / "gvisor").mkdir(parents=True)
    for name in ("native_package.sh", "acquire_runsc.sh"):
        shutil.copy2(REPO / "scripts" / name, scripts / name)
    for name in ("portforward.patch", "host-uds-paths.patch"):
        shutil.copy2(REPO / "scripts/gvisor" / name, scripts / "gvisor" / name)
    build_calls = tmp_path / "build-calls"
    (scripts / "build_runsc.sh").write_text(
        '#!/bin/bash\nset -eu\nprintf "build\\n" >> "$RUNSC_TEST_BUILD_CALLS"\n'
        'mkdir -p "$2/gvisor-bin"\ncp "$RUNSC_TEST_FIXTURE/runsc" "$2/runsc"\n'
        'cp "$RUNSC_TEST_FIXTURE/gvisor-bin/"* "$2/gvisor-bin/"\n',
    )
    (scripts / "build_runsc.sh").chmod(0o755)
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "bazel").write_text('#!/bin/sh\nprintf "bazel 9.3.1\\n"\n')
    (tools / "git").write_text('#!/bin/sh\nif [ "$1" = init ]; then mkdir "$2"; fi\n')
    for tool in tools.iterdir():
        tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}:{os.environ['PATH']}")
    monkeypatch.delenv("SAFEYOLO_RUNSC_ARTIFACTS", raising=False)
    monkeypatch.setenv("RUNSC_TEST_FIXTURE", str(prepared_runsc))
    monkeypatch.setenv("RUNSC_TEST_BUILD_CALLS", str(build_calls))
    cache = tmp_path / "cache"
    monkeypatch.setenv("XDG_CACHE_HOME", str(cache))
    return scripts, tools, build_calls, cache


def test_runsc_builder_ignores_android_sdk_hints_for_linux_targets(
    tmp_path, monkeypatch, prepared_runsc,
):
    tools, upstream = tmp_path / "tools", tmp_path / "upstream"
    tools.mkdir()
    upstream.mkdir()
    builder = REPO / "scripts/build_runsc.sh"
    revision = re.search(r"^revision=(\w+)$", builder.read_text(), re.MULTILINE)[1]
    (tools / "git").write_text(
        f'#!/bin/sh\nif [ "$3" = rev-parse ]; then echo {revision}; fi\n',
    )
    (tools / "bazel").write_text(
        '#!/bin/bash\nset -eu\n'
        '[[ ! ${ANDROID_HOME+x} && ! ${ANDROID_SDK_ROOT+x} ]] || exit 91\n'
        'if [[ $1 == cquery ]]; then\n'
        '  case "${@: -1}" in\n'
        '    //runsc:runsc) name=runsc;;\n'
        '    //runsc/cmd/sentry:gvisor_sentry) name=gvisor-bin/gvisor_sentry;;\n'
        '    //runsc/prewarmer:prewarmer_binary) name=gvisor-bin/gvisor-sentry-prewarmer;;\n'
        '    //runsc/fdparking:fdparking_binary) name=gvisor-bin/runsc-fd-parking;;\n'
        '    //runsc/procumounter:procumounter_binary) name=gvisor-bin/gvisor-proc-umounter;;\n'
        '    *) exit 92;;\n'
        '  esac\n'
        '  printf "%s/%s\\n" "$RUNSC_TEST_FIXTURE" "$name"\n'
        'fi\n',
    )
    for tool in tools.iterdir():
        tool.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}:{os.environ['PATH']}")
    monkeypatch.setenv("RUNSC_TEST_FIXTURE", str(prepared_runsc))
    monkeypatch.setenv("ANDROID_HOME", str(tmp_path / "removed-sdk"))
    monkeypatch.setenv("ANDROID_SDK_ROOT", str(tmp_path / "removed-sdk"))
    output = tmp_path / "runtime"
    result = run("bash", str(builder), str(upstream), str(output))
    assert result.returncode == 0, result.stdout + result.stderr
    for path in prepared_runsc.rglob("*"):
        if path.is_file():
            assert (output / path.relative_to(prepared_runsc)).read_bytes() == path.read_bytes()


def test_runsc_acquisition_reuses_its_build_and_refuses_corrupt_cached_companions(
    tmp_path, runsc_build_inputs,
):
    scripts, _, build_calls, cache = runsc_build_inputs
    for name in ("first", "second"):
        result = run("bash", str(scripts / "acquire_runsc.sh"), str(tmp_path / name))
        assert result.returncode == 0, result.stderr
    assert build_calls.read_text().splitlines() == ["build"]

    companion, = cache.glob("**/runtime/gvisor-bin/gvisor_sentry")
    with companion.open("ab") as stream:
        stream.write(b"corruption after the valid ELF header")
    result = run("bash", str(scripts / "acquire_runsc.sh"), str(tmp_path / "corrupt"))
    assert result.returncode != 0 and "FAILED" in result.stdout
    assert not (tmp_path / "corrupt").exists()
    assert build_calls.read_text().splitlines() == ["build"]

    # Every changed patch or build recipe selects a fresh cache component.
    for index, name in enumerate(("gvisor/portforward.patch",
                                  "gvisor/host-uds-paths.patch", "build_runsc.sh"), 2):
        source = scripts / name
        source.write_bytes(source.read_bytes() + b"\n")
        result = run("bash", str(scripts / "acquire_runsc.sh"), str(tmp_path / f"repaired-{index}"))
        assert result.returncode == 0, result.stderr
        assert build_calls.read_text().splitlines() == ["build"] * index
    components = list((cache / "safeyolo/gvisor/release-20261109.0-safeyolo.1").iterdir())
    assert len(components) == 4 and all(len(path.name) == 64 for path in components)


@pytest.mark.parametrize("failure", ["http", "reset"])
@pytest.mark.parametrize("outcome", ["transient", "exhausted", "checksum"])
def test_bazel_acquisition_retries_download_failures_before_building(
    tmp_path, runsc_build_inputs, failure, outcome,
):
    from tests.proxy_contracts.test_http2_contract import origin_certificate

    scripts, tools, build_calls, cache = runsc_build_inputs
    # Keep the real curl retry and SHA-256 checks; substitute only the owned
    # HTTPS origin, tiny Bazel bytes and their fixture pin, not their logic.
    payload = b'#!/bin/sh\nprintf "bazel 9.3.1\\n"\n'
    acquire = scripts / "acquire_runsc.sh"
    acquire.write_text(re.sub(r"bazel_sha=[0-9a-f]{64}",
                              f"bazel_sha={hashlib.sha256(payload).hexdigest()}",
                              acquire.read_text()))
    (tools / "bazel").write_text("#!/bin/sh\nexit 1\n")
    attempts = []

    class BazelDownload(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            attempts.append(self.path)
            if failure == "reset" and (outcome == "exhausted" or len(attempts) == 1):
                self.send_response(200)
                self.send_header("Content-Length", "65536")
                self.end_headers()
                self.wfile.write(b"partial download that must be discarded\n")
                # Let curl consume partial bytes, then send a TCP reset instead
                # of a TLS close notification. Real curl must report exit 56.
                threading.Event().wait(0.05)
                self.close_connection = True
                self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                os.close(self.connection.detach())
                return
            unavailable = outcome == "exhausted" or (outcome == "transient" and len(attempts) == 1)
            body = b"gateway unavailable" if unavailable else payload
            if outcome == "checksum":
                body += b"corrupted download"
            self.send_response(504 if unavailable else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    pem, ca = origin_certificate(tmp_path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pem)
    server = ThreadingHTTPServer(("127.0.0.1", 0), BazelDownload)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    curl = shutil.which("curl")
    assert curl
    arguments = tmp_path / "curl-arguments"
    (tools / "curl").write_text(
        '#!/bin/bash\nset -eu\n'
        f'printf "%s\\n" "$@" > {shlex.quote(str(arguments))}\n'
        'args=("$@")\nfor i in "${!args[@]}"; do\n'
        '  case "${args[i]}" in https://github.com/bazelbuild/bazel/releases/download/9.3.1/*)\n'
        f'    args[i]="https://localhost:{server.server_port}/bazel";; esac\ndone\n'
        f'exec {shlex.quote(curl)} --cacert {shlex.quote(str(ca))} "${{args[@]}}"\n',
    )
    (tools / "curl").chmod(0o755)
    destination = tmp_path / "acquired"
    try:
        result = run("bash", str(acquire), str(destination))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert not thread.is_alive()
    args = arguments.read_text().splitlines()
    assert args[args.index("--proto") + 1] == "=https"
    assert args[args.index("--proto-redir") + 1] == "=https"
    for option in ("--retry-max-time", "--connect-timeout", "--max-time"):
        assert int(args[args.index(option) + 1]) > 0
    architecture = "arm64" if os.uname().machine in ("aarch64", "arm64") else "x86_64"
    assert f"https://github.com/bazelbuild/bazel/releases/download/9.3.1/bazel-9.3.1-linux-{architecture}" in args
    if failure == "reset":
        assert "curl: (56)" in result.stderr, result.stderr
    if outcome == "transient":
        assert result.returncode == 0, result.stderr
        assert len(attempts) == 2 and destination.is_dir()
        assert build_calls.read_text().splitlines() == ["build"]
        bazel, = cache.glob("**/tools/bazel")
        assert bazel.read_bytes() == payload
        # A later source build must still refuse an altered cached Bazel.
        bazel.write_bytes(payload + b"corruption")
        runtime, = cache.glob("**/runtime")
        shutil.rmtree(runtime)
        result = run("bash", str(acquire), str(tmp_path / "corrupt-bazel"))
        assert result.returncode != 0 and "cached Bazel checksum differs" in result.stderr
        assert build_calls.read_text().splitlines() == ["build"]
    else:
        assert result.returncode != 0 and not destination.exists()
        assert not build_calls.exists() and not list(cache.glob("**/tools/bazel"))
        if outcome == "exhausted":
            assert result.returncode == (56 if failure == "reset" else 22), result.stderr
            assert len(attempts) == 1 + int(args[args.index("--retry") + 1])
        else:
            assert "Bazel checksum differs" in result.stderr
            assert len(attempts) == (2 if failure == "reset" else 1)


@pytest.mark.parametrize("architecture,cross_compiler", [
    ("aarch64", "crossbuild-essential-amd64"),
    ("x86_64", "crossbuild-essential-arm64"),
])
@pytest.mark.parametrize("outcome", ["transient", "exhausted", "missing", "reserve"])
def test_workflow_apt_acquisition_retries_before_runtime_preparation(
    tmp_path, monkeypatch, architecture, cross_compiler, outcome,
):
    import yaml

    if not shutil.which("apt-get"):
        pytest.skip("the Ubuntu workflow acquisition check requires apt-get")
    workflow = yaml.safe_load((REPO / ".github/workflows/guest-test-inputs.yml").read_text())
    steps = workflow["jobs"]["build"]["steps"]
    step = next(s for s in steps if s.get("name") == "Install patched runtime build dependencies")
    preparation = next(s for s in steps if s.get("name") == "Prepare the complete patched gVisor runtime")
    assert steps.index(step) < steps.index(preparation)
    assert "shell" not in step and "defaults" not in workflow
    assert "defaults" not in workflow["jobs"]["build"]
    # An unspecified Linux Actions shell runs bash -e, without pipefail.

    packages = ["tmux", cross_compiler, "clang", "libbpf-dev"]
    payloads = {f"/{name}.deb": f"controlled archive for {name}\n".encode() for name in packages}
    index = "".join(
        f"Package: {name}\nVersion: 1\nArchitecture: all\nFilename: ./{name}.deb\n"
        f"Size: {len(payloads[f'/{name}.deb'])}\n"
        f"SHA256: {hashlib.sha256(payloads[f'/{name}.deb']).hexdigest()}\n"
        f"Description: controlled acquisition input\n\n"
        for name in packages if outcome != "missing" or name != "clang"
    ).encode()
    attempts = []

    class AptDownload(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            path = self.path.removeprefix("/.")
            attempts.append(path)
            body = index if path == "/Packages" else payloads.get(path)
            unavailable = path in ("/Packages", "/tmux.deb") and (
                attempts.count(path) == 1 or (outcome == "exhausted" and path == "/tmux.deb")
            )
            status = 503 if unavailable else (200 if body is not None else 404)
            body = b"temporarily unavailable" if unavailable else body or b""
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), AptDownload)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    tools = tmp_path / "tools"
    tools.mkdir()
    # Keep apt and the workflow arguments real. Substitute sudo, disk capacity
    # and uname; download-only acquisition cannot install on the host.
    for name, contents in {
        "sudo": '#!/bin/sh\n[ "$1" = -n ] || exit 2\nshift\nprintf "%s\\n" "$*" >> "$APT_TEST_ARGUMENTS"\nexec "$@"\n',
        "uname": f"#!/bin/sh\necho {architecture}\n",
        "df": '#!/bin/sh\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted\\nfixture 20000000 0 '
              + ("10485759" if outcome == "reserve" else "10485760") + ' 0%% /\\n"\n',
    }.items():
        (tools / name).write_text(contents)
        (tools / name).chmod(0o755)
    for directory in ("etc", "state/lists/partial", "cache/archives/partial", "log"):
        (tmp_path / directory).mkdir(parents=True, exist_ok=True)
    (tmp_path / "state/status").touch()
    sources = tmp_path / "etc/ubuntu.sources"
    sources.write_text(f"Types: deb\nURIs: http://127.0.0.1:{server.server_port}/\nSuites: ./\nTrusted: yes\n")
    config = tmp_path / "apt.conf"
    config.write_text(
        f'Dir::Etc "{tmp_path}/etc";\nDir::Etc::parts "-";\nDir::Etc::main "-";\n'
        'Dir::Etc::sourceparts "-";\n'
        f'Dir::State "{tmp_path}/state";\nDir::State::status "{tmp_path}/state/status";\n'
        f'Dir::Cache "{tmp_path}/cache";\nDir::Log "{tmp_path}/log";\n'
        # Require the workflow's explicit retry option regardless of apt's default.
        'Acquire::Retries "0";\nAcquire::Languages "none";\nAPT::Get::Download-Only "true";\n',
    )
    monkeypatch.setenv("APT_CONFIG", str(config))
    arguments = tmp_path / "apt-arguments"
    monkeypatch.setenv("APT_TEST_ARGUMENTS", str(arguments))
    monkeypatch.setenv("PATH", f"{tools}:{os.environ['PATH']}")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    marker = tmp_path / "runtime-preparation-reached"
    try:
        # Use the selected step's default Actions shell. A subsequent command
        # represents admission of the next step, not a runtime build.
        commands = step["run"].replace("/etc/apt/sources.list.d/ubuntu.sources", shlex.quote(str(sources)))
        result = run("bash", "-e", "-c", commands + f"\ntouch {shlex.quote(str(marker))}\n")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert not thread.is_alive()
    assert marker.exists() == (outcome == "transient"), result.stderr
    if outcome == "reserve":
        assert result.returncode != 0 and not attempts and not arguments.exists()
        return
    commands = [shlex.split(line) for line in arguments.read_text().splitlines()]
    selection = ["-o", f"Dir::Etc::sourcelist={sources}", "-o", "Dir::Etc::sourceparts=-"]
    assert commands[0] == ["apt-get", *selection, "-o", "Acquire::Retries=3",
                           "-o", "APT::Update::Error-Mode=any", "update", "-qq"]
    assert commands[1] == ["apt-get", *selection, "-o", "Acquire::Retries=3", "install", "-y", "-qq",
                           "--no-install-recommends", *packages]
    assert attempts.count("/Packages") == 2, result.stderr
    if outcome == "missing":
        assert result.returncode == 100 and "Unable to locate package clang" in result.stderr
    elif outcome == "exhausted":
        assert result.returncode == 100 and attempts.count("/tmux.deb") == 4, result.stderr
    else:
        assert result.returncode == 0 and attempts.count("/tmux.deb") == 2, result.stderr
        assert {path.name for path in (tmp_path / "cache/archives").glob("*.deb")} == {
            f"{name}_1_all.deb" for name in packages
        }


@pytest.mark.parametrize("setup", [
    "resolve", "amd64", "arm64", "guest", "terminal", "runtime-amd64", "runtime-arm64", "cli",
])
@pytest.mark.parametrize("failure", [None, "source", "signature", "package", "archive", "source-file"])
def test_hosted_ubuntu_setup_uses_only_ubuntu_sources_and_preserves_apt_failures(tmp_path, setup, failure):
    import yaml

    if not shutil.which("apt-get"):
        pytest.skip("the hosted Ubuntu source check requires apt-get")
    if setup in ("resolve", "amd64", "arm64"):
        workflow_name, job_name = "guest-oci.yml", "resolve" if setup == "resolve" else "build"
        names = {"Install input resolver tools from Ubuntu"} if setup == "resolve" else {
            "Install maintained builder and archive prerequisites",
        }
        if setup == "arm64":
            names.add("Install ARM kernel and initramfs prerequisites")
    elif setup == "cli":
        workflow_name, job_name = "ci.yml", "test-cli"
        names = {"Install CLI test system dependencies"}
    else:
        workflow_name, job_name = "guest-test-inputs.yml", "build"
        names = {{
            "guest": "Install Linux guest build tools", "terminal": "Build Linux guest terminal input",
        }.get(setup, "Install patched runtime build dependencies")}
    workflow = yaml.safe_load((REPO / ".github/workflows" / workflow_name).read_text())
    job = workflow["jobs"][job_name]
    steps = [step for step in job["steps"] if step.get("name") in names]
    assert len(steps) == len(names)
    assert "defaults" not in workflow and "defaults" not in job
    assert all("shell" not in step for step in steps)
    if setup in ("amd64", "arm64"):
        assert workflow["jobs"]["build"]["strategy"]["matrix"]["architecture"] == ["amd64", "arm64"]
        arm = next(step for step in job["steps"] if step.get("name") == "Install ARM kernel and initramfs prerequisites")
        assert arm["if"] == "matrix.architecture == 'arm64'"
    commands = "\n".join(step["run"] for step in steps)
    # Exercise setup through its actual shell, stopping before product builds.
    if setup in ("guest", "terminal"):
        boundary = "\nrustup target add" if setup == "guest" else "\nmake -C vm guest-tools"
        commands, separator, _build = commands.partition(boundary)
        assert separator
    architecture = "aarch64" if setup in ("terminal", "runtime-arm64") else "x86_64"
    packages = set()
    for line in commands.replace("\\\n", "").splitlines():
        if " install " in line:
            arguments = shlex.split(line.split(" || ", 1)[0])
            packages.update(arg for arg in arguments[arguments.index("install") + 1:] if not arg.startswith("-"))
    if "$cross_compiler_package" in packages:
        packages.remove("$cross_compiler_package")
        packages.add("crossbuild-essential-amd64" if architecture == "aarch64" else "crossbuild-essential-arm64")
    assert packages
    selected_package = sorted(packages)[0]
    payloads = {name: f"controlled archive for {name}\n".encode() for name in packages}

    def package_index(version):
        return "".join(
            f"Package: {name}\nVersion: {version}\nArchitecture: all\nFilename: ./{name}.deb\n"
            f"Size: {len(payloads[name])}\nSHA256: {hashlib.sha256(payloads[name]).hexdigest()}\n"
            "Description: controlled acquisition input\n\n"
            for name in sorted(packages) if failure != "package" or name != selected_package
        ).encode()

    requests = []
    broken = False

    class AptSources(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            path = self.path.replace("/./", "/")
            requests.append(path)
            vendor = path.startswith("/vendor/")
            body = None
            if path.endswith("/Packages") and not (broken and failure == "source" and not vendor):
                body = package_index("9" if vendor else "1")
            elif path.endswith(".deb") and not (failure == "archive" and path.endswith(f"/{selected_package}.deb")):
                body = payloads.get(Path(path).stem)
            elif path == "/ubuntu/Release" and broken and failure == "signature":
                body = b"Origin: unsigned Ubuntu fixture\n"
            status = 403 if broken and vendor else (200 if body is not None else 404)
            body = b"vendor feed forbidden" if status == 403 else body or b""
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), AptSources)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    for directory in ("etc/sources.list.d", "state/lists/partial", "cache/archives/partial", "log", "tools"):
        (tmp_path / directory).mkdir(parents=True, exist_ok=True)
    (tmp_path / "state/status").touch()
    sources = tmp_path / "etc/sources.list.d/ubuntu.sources"
    # Trust applies only to these unsigned local fixtures. The signature case
    # removes it and requires the actual workflow to refuse the unsigned source.
    sources.write_text(f"Types: deb\nURIs: http://127.0.0.1:{server.server_port}/ubuntu/\nSuites: ./\nTrusted: yes\n")
    (sources.parent / "vendor.list").write_text(
        f"deb [trusted=yes] http://127.0.0.1:{server.server_port}/vendor/ ./\n",
    )
    config = tmp_path / "apt.conf"
    config.write_text(
        f'Dir::Etc "{tmp_path}/etc";\nDir::Etc::parts "-";\nDir::Etc::main "-";\n'
        f'Dir::State "{tmp_path}/state";\nDir::State::status "{tmp_path}/state/status";\n'
        f'Dir::Cache "{tmp_path}/cache";\nDir::Log "{tmp_path}/log";\n'
        'Acquire::Retries "0";\nAcquire::Languages "none";\nAPT::Get::Download-Only "true";\n',
    )
    sudo = tmp_path / "tools/sudo"
    sudo.write_text('#!/bin/sh\nif [ "$1" = -n ]; then shift; fi\n[ "$1" = apt-get ] || exit 2\nprintf "%s\\n" "$*" >> "$APT_TEST_ARGUMENTS"\nexec "$@"\n')
    sudo.chmod(0o755)
    for name, script in {
        "uname": f"#!/bin/sh\necho {architecture}\n",
        "df": '#!/bin/sh\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted\\nfixture 20000000 0 10485760 0%% /\\n"\n',
        "python3": '#!/bin/sh\nprintf "diagnostic: %s\\n" "$*"\n',
    }.items():
        (sudo.parent / name).write_text(script)
        (sudo.parent / name).chmod(0o755)
    arguments = tmp_path / "apt-arguments"
    environment = dict(os.environ, APT_CONFIG=str(config), APT_TEST_ARGUMENTS=str(arguments),
                       PATH=f"{sudo.parent}:{os.environ['PATH']}", BASH_ENV=os.devnull, RUNNER_TEMP=str(tmp_path))
    try:
        # Retain a higher-version vendor index. Installation must ignore it too.
        prime = run("apt-get", "-o", "APT::Update::Error-Mode=any", "update", "-qq", env=environment)
        assert prime.returncode == 0, prime.stderr
        broken = True
        unscoped = run("apt-get", "-o", "APT::Update::Error-Mode=any", "update", "-qq", env=environment)
        assert unscoped.returncode == 100 and "403" in unscoped.stderr
        requests.clear()
        if failure == "signature":
            sources.write_text(sources.read_text().replace("Trusted: yes\n", ""))
        elif failure == "source-file":
            sources.unlink()
        # Substitute only the runner's source-file location. Execute the actual
        # workflow with its implicit Bash -e shell and real download-only APT.
        commands = commands.replace("/etc/apt/sources.list.d/ubuntu.sources", shlex.quote(str(sources)))
        result = run("bash", "-e", "-c", commands + '\nprintf "staging setup reached\\n"', env=environment)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert not thread.is_alive()
    assert not any(path.startswith("/vendor/") for path in requests), requests
    assert ("staging setup reached" in result.stdout) == (failure is None), result.stderr
    assert result.returncode == (0 if failure is None else 1 if failure == "source-file" else 100), result.stderr
    if failure is None:
        assert {path.name for path in (tmp_path / "cache/archives").glob("*.deb")} == {
            f"{name}_1_all.deb" for name in packages
        }
    elif failure == "signature":
        assert "not signed" in result.stderr
    elif failure == "package":
        assert f"Unable to locate package {selected_package}" in result.stderr
    if failure == "source-file":
        assert not arguments.exists()


@pytest.mark.parametrize("workflow_name,job,consumer", [
    ("proxy-rust.yml", "focused-pr-build", "Qualify the packaged patched gVisor runtime"),
    ("guest-test-inputs.yml", "build", "Retain complete Linux production bundle"),
])
@pytest.mark.parametrize("missing_companion", [False, True])
def test_workflow_prepares_runtime_before_installation_and_propagates_failure(
    tmp_path, monkeypatch, prepared_runsc, workflow_name, job, consumer, missing_companion,
):
    import yaml

    workflow = yaml.safe_load((REPO / ".github/workflows" / workflow_name).read_text())
    steps = workflow["jobs"][job]["steps"]
    preparation = next(s for s in steps if s.get("name") == "Prepare the complete patched gVisor runtime")
    assert preparation["shell"] == "bash"
    assert steps.index(preparation) < next(i for i, s in enumerate(steps) if s.get("name") == consumer)
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    for name in ("acquire_runsc.sh", "build_runsc.sh", "native_package.sh"):
        shutil.copy2(REPO / "scripts" / name, scripts / name)
    shutil.copytree(REPO / "scripts/gvisor", scripts / "gvisor")
    if missing_companion:
        (prepared_runsc / "gvisor-bin/runsc-fd-parking").unlink()
    runner = tmp_path / "runner"
    runner.mkdir()
    environment_file = tmp_path / "github-env"
    monkeypatch.setenv("RUNNER_TEMP", str(runner))
    monkeypatch.setenv("GITHUB_ENV", str(environment_file))
    monkeypatch.setenv("SAFEYOLO_RUNSC_ARTIFACTS", str(prepared_runsc))
    # Match Actions' explicit Bash shell, including pipefail through tee.
    result = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", preparation["run"], cwd=tmp_path)
    assert (result.returncode == 0) == (not missing_companion), (result.stdout, result.stderr)
    assert (runner / "gvisor-preparation.log").is_file()
    if missing_companion:
        assert "runsc-fd-parking" in (runner / "gvisor-preparation.log").read_text()
        assert not environment_file.exists()
        assert not (runner / "gvisor-runtime").exists()
    else:
        assert environment_file.read_text() == f"SAFEYOLO_RUNSC_ARTIFACTS={runner}/gvisor-runtime\n"
        result = run("sha256sum", "--check", "--strict", "SHA256SUMS", cwd=runner / "gvisor-runtime")
        assert result.returncode == 0, result.stderr
        assert len(result.stdout.splitlines()) == 5


@pytest.mark.parametrize("defect", [None, "checksum", "missing", "version", "architecture"])
def test_overnight_consumer_validates_complete_downloaded_runtime(tmp_path, prepared_runsc, defect):
    import yaml

    runner = tmp_path / "runner"
    runtime = runner / "gvisor-runtime"
    shutil.copytree(prepared_runsc, runtime)
    if defect == "version":
        executable(runtime / "runsc", "runsc version release-20261005.0")
    elif defect == "architecture":
        companion = runtime / "gvisor-bin/gvisor_sentry"
        contents = bytearray(companion.read_bytes())
        contents[18:20] = (62 if os.uname().machine in ("aarch64", "arm64") else 183).to_bytes(2, "little")
        companion.write_bytes(contents)
    files = sorted(path for path in runtime.rglob("*") if path.is_file())
    (runtime / "SHA256SUMS").write_text("".join(
        f"{builder.sha256(path)}  {path.relative_to(runtime)}\n" for path in files
    ))
    if defect == "checksum":
        with (runtime / "gvisor-bin/gvisor_sentry").open("ab") as stream:
            stream.write(b"damaged download")
    elif defect == "missing":
        (runtime / "gvisor-bin/runsc-fd-parking").unlink()
    # Actions artifacts lose executable permissions; the consumer restores them.
    for path in files:
        if path.exists():
            path.chmod(0o644)
    environment_file = tmp_path / "github-env"
    workflow = yaml.safe_load((REPO / ".github/workflows/proxy-rust.yml").read_text())
    steps = workflow["jobs"]["contracts"]["steps"]
    validation = next(s for s in steps if s.get("name") == "Validate the prepared patched gVisor runtime")
    assert validation["if"] == "runner.os == 'Linux'"
    assert steps.index(validation) < next(i for i, s in enumerate(steps) if s.get("name") == "Run native proxy component contracts")
    result = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", validation["run"], cwd=REPO,
                 env={**os.environ, "RUNNER_TEMP": str(runner), "GITHUB_ENV": str(environment_file)})
    assert (result.returncode == 0) == (defect is None), (result.stdout, result.stderr)
    assert environment_file.exists() == (defect is None)


def run(*arguments, **kwargs):
    return subprocess.run(arguments, capture_output=True, text=True, timeout=30, **kwargs)


@pytest.fixture
def musl_runtime(tmp_path, monkeypatch):
    """Control libc detection; compiled fixtures still use the test host's libc."""
    tools = tmp_path / "musl-runtime-tools"
    tools.mkdir()
    (tools / "getconf").write_text("#!/bin/sh\nexit 1\n")
    ldd = shutil.which("ldd")
    (tools / "ldd").write_text(
        '#!/bin/sh\nif [ "$1" = --version ]; then\n'
        "printf 'musl libc (test architecture)\\nVersion 1.2.5\\n' >&2\nexit 1\nfi\n"
        f"exec {shlex.quote(ldd)} \"$@\"\n",
    )
    for path in tools.iterdir():
        path.chmod(0o755)
    monkeypatch.setenv("PATH", f'{tools}:{os.environ["PATH"]}')
    return tools


@pytest.fixture(params=["gnu", "mac-short-options", "shasum"])
def checksum_bundle(tmp_path, monkeypatch, request):
    """Run real checksum tools and installers without compiling test binaries."""
    if os.uname().sysname != "Linux":
        pytest.skip("controlled shell identities run on Linux; macOS uses actual Tart tools")
    bundle = tmp_path / "bundle"
    for name in ("bin", "libexec", "assets/guest", "assets/launchers"):
        (bundle / name).mkdir(parents=True)
    platform = "linux-amd64" if os.uname().machine == "x86_64" else "linux-arm64"
    (bundle / "package-info").write_text(
        f"source_commit={REVISION}\nprofile=production\nplatform={platform}\nminimum_runtime=2.31\n"
        "guest_compatibility=test\nguest_repository=ghcr.io/craigbalding/safeyolo-guest\n"
        "guest_discovery_tag=compat-test\n",
    )
    for relative in ("bin/safeyolo", "bin/safeyolo-proxy", "bin/safeyolo-coord", "bin/safeyolo-troubleshoot",
                     "assets/guest/safeyolo-guest", "assets/guest/safeyolo-coord"):
        path = bundle / relative
        identity = f"{path.name} 0.1.0 commit={REVISION} profile=production"
        path.write_text(
            '#!/bin/sh\nif [ "${3:-}" = init ]; then\n'
            ': > "$2/config.toml"; : > "$2/policy.toml"\nelse\n'
            f"printf '%s\\n' '{identity}'\nfi\n",
        )
        path.chmod(0o755)
        if relative.startswith("assets/"):
            path.with_suffix(".version").write_text(identity + "\n")
            path.with_suffix(".sha256").write_text(hashlib.sha256(path.read_bytes()).hexdigest() + "\n")
    for relative in ("bin/tmux", "libexec/tmux", "bin/watch-backlog-factory"):
        path = bundle / relative
        path.write_text("#!/bin/sh\nprintf 'tmux fixture\\n'\n")
        path.chmod(0o755)
    for name in ("guest-init", "guest-init-static", "guest-init-per-run", "guest-proxy-forwarder",
                 "guest-shell-bridge", "guest-desktop", "guest-sudo"):
        (bundle / "assets/guest" / name).touch()
    for name in ("tmux-common", "tmux-window", "tmux-pane"):
        (bundle / "assets/launchers" / f"{name}.sh").touch()
    for source, destination in (("install_host_package.sh", "install.sh"),
                                ("install_native.sh", "install_native.sh"),
                                ("native_package.sh", "native_package.sh")):
        shutil.copy2(REPO / "scripts" / source, bundle / destination)
    (bundle / "LICENSE").write_text("fixture notice\n")
    (bundle / "payload with spaces").write_text("checked bundle bytes\n")
    (bundle / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{path.relative_to(bundle)}\n"
        for path in sorted(bundle.rglob("*")) if path.is_file()
    ))

    tools = tmp_path / "tools"
    tools.mkdir()
    for name in ("bash", "uname", "getconf", "tr", "cat", "dirname", "mkdir", "mktemp", "rmdir",
                 "cp", "mv", "ln", "readlink", "cmp", "rm"):
        (tools / name).symlink_to(shutil.which(name))
    # Only architecture inspection is controlled. Every manifest and digest
    # check reads the real fixture bytes through the selected checksum tool.
    architecture = "3e00" if platform == "linux-amd64" else "b700"
    (tools / "od").write_text(f"#!/bin/sh\nprintf '7f454c460201000000000000000000000200{architecture}\\n'\n")
    (tools / "od").chmod(0o755)
    if request.param == "shasum":
        (tools / "shasum").symlink_to(shutil.which("shasum"))
    elif request.param == "gnu":
        (tools / "sha256sum").symlink_to(shutil.which("sha256sum"))
    else:
        backend = shlex.quote(shutil.which("sha256sum"))
        (tools / "sha256sum").write_text(
            '#!/bin/sh\ncheck=false; input=false\nfor argument do\ncase "$argument" in\n'
            '--*) echo "GNU long options are unsupported" >&2; exit 2;;\n'
            '-c) check=true;;\n-b|-t|-w|-z) ;;\n*) input=true;;\nesac\ndone\n'
            'if $check && ! $input; then echo "check requires an input operand" >&2; exit 2; fi\n'
            f'exec {backend} "$@"\n',
        )
        (tools / "sha256sum").chmod(0o755)
    # Keep inherited shell activation from adding an unselected backend.
    activation = tmp_path / "activation.sh"
    activation.write_text('export PATH="$CHECKSUM_TOOLS"\n')
    monkeypatch.setenv("BASH_ENV", str(activation))
    monkeypatch.setenv("CHECKSUM_TOOLS", str(tools))
    monkeypatch.setenv("PATH", str(tools))
    return bundle


@pytest.mark.parametrize("entry", ["source", "bundle"])
@pytest.mark.parametrize("damage", [None, "bytes", "missing", "malformed", "empty", "malformed-only"])
def test_checksum_backends_through_installers(checksum_bundle, tmp_path, entry, damage):
    bundle = checksum_bundle
    payload = bundle / "payload with spaces"
    if damage == "bytes":
        payload.write_text("changed bytes\n")
    elif damage == "missing":
        payload.unlink()
    elif damage == "malformed":
        manifest = bundle / "SHA256SUMS"
        digest = hashlib.sha256(payload.read_bytes()).hexdigest()
        manifest.write_text(manifest.read_text().replace(digest, "g" * 64))
    elif damage == "empty":
        (bundle / "SHA256SUMS").write_text("")
    elif damage == "malformed-only":
        (bundle / "SHA256SUMS").write_text("malformed checksum\n")
    root = tmp_path / "installed"
    command = [str(bundle / "install.sh")]
    if entry == "source":
        command = [str(REPO / "install.sh"), "--bundle", str(bundle)]
    result = run(*command, "--instance-dir", str(root), "--command-dir", str(tmp_path / "commands"),
                 "--no-guest-download")
    if damage:
        assert result.returncode != 0
        assert "bundle checksum verification failed" in result.stderr
        assert not root.exists()
        assert not (tmp_path / "commands").exists()
    else:
        assert result.returncode == 0, result.stderr
        assert "Verified SafeYolo package" in result.stdout
        assert (root / "config.toml").exists()


def test_pre_fallback_package_accepts_only_its_original_executables(checksum_bundle, tmp_path):
    bundle = checksum_bundle
    manifest = bundle / "SHA256SUMS"
    manifest.write_text("".join(line for line in manifest.read_text().splitlines(keepends=True)
                                if not line.endswith("  ./bin/safeyolo-troubleshoot\n")))
    root = tmp_path / "installed"
    commands = tmp_path / "commands"
    install = [str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir",
               str(commands), "--no-guest-download"]
    result = run(*install)
    assert result.returncode != 0
    assert "absent from bundle checksums" in result.stderr
    (bundle / "bin/safeyolo-troubleshoot").unlink()
    result = run(*install)
    assert result.returncode == 0, result.stderr
    assert (commands / "safeyolo").exists()
    assert not (commands / "safeyolo-troubleshoot").is_symlink()


def test_checksum_digest_preserves_tool_failure(checksum_bundle):
    payload = checksum_bundle / "payload with spaces"
    command = ("bash", "-c", 'source "$1"; file_sha256 "$2"',
               "digest", str(REPO / "scripts/native_package.sh"))
    result = run(*command, str(payload))
    assert result.returncode == 0
    assert result.stdout.strip() == hashlib.sha256(payload.read_bytes()).hexdigest()
    result = run(*command, str(checksum_bundle / "missing"))
    assert result.returncode != 0 and not result.stdout


def test_bootstrap_owned_bundle_moves_verified_files_without_copying(checksum_bundle, tmp_path):
    bundle = checksum_bundle
    binary = bundle / "bin/safeyolo"
    previous = binary.stat()
    contents = binary.read_bytes()
    root = tmp_path / "installed"
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(tmp_path / "commands"),
                 "--no-guest-download", "--move-bundle")
    assert result.returncode == 0, result.stderr
    installed = root / "bin/safeyolo"
    assert installed.read_bytes() == contents
    assert (installed.stat().st_dev, installed.stat().st_ino) == (previous.st_dev, previous.st_ino)
    assert not binary.exists()
    assert result.stdout.count("Verified SafeYolo package:") == 1


def test_only_installed_layout_allows_original_installer_omissions(checksum_bundle):
    bundle = checksum_bundle
    command = ("bash", "-c", 'source "$1"; verify_native_package "$2" "${3:-}"',
               "verify", str(REPO / "scripts/native_package.sh"), str(bundle))
    for name in ("install.sh", "install_native.sh", "native_package.sh"):
        (bundle / name).unlink()
    assert run(*command).returncode != 0
    installed = run(*command, "--installed")
    assert installed.returncode == 0, installed.stderr
    manifest = bundle / "SHA256SUMS"
    complete = manifest.read_text()
    manifest.write_text("".join(line for line in complete.splitlines(keepends=True)
                                if line.endswith(("  ./install.sh\n", "  ./install_native.sh\n", "  ./native_package.sh\n"))))
    assert run(*command, "--installed").returncode != 0
    manifest.write_text(complete)
    # This exception never hides a present, changed script or a dangling link.
    (bundle / "install.sh").write_text("changed packaging script\n")
    assert run(*command, "--installed").returncode != 0
    (bundle / "install.sh").unlink()
    (bundle / "install.sh").symlink_to("missing-script")
    assert run(*command, "--installed").returncode != 0


def executable(path, identity, guest_exit=None, guest_assets=None):
    # Real ELF header/architecture, controlled identity; never a runtime witness.
    source = path.with_suffix(".c")
    guest_command = ('if(argc>2 && strcmp(argv[1],"codex")==0 && strcmp(argv[2],"prefetch")==0){'
                     'char *download=getenv("PACKAGE_CODEX_PREFETCH_CLI");'
                     'if(download){execv(download,argv);return 96;}return 0;}')
    guest_command += ('if(argc>1 && strcmp(argv[1],"host-package")==0){'
                      'char *decoder=getenv("PACKAGE_HOST_GUNZIP_CLI");'
                      'if(!decoder)return 1;'
                      'char *marker=getenv("PACKAGE_HOST_GUNZIP_CALLS");'
                      'if(marker){FILE *out=fopen(marker,"a");if(!out)return 98;'
                      'for(int i=1;i<argc;i++)fprintf(out,"%s\\n",argv[i]);fclose(out);}'
                      'execv(decoder,argv);return 99;}')
    if guest_exit is not None or guest_assets is not None:
        guest_command += ('if((argc>2 && strcmp(argv[1],"guest")==0 && strcmp(argv[2],"download")==0)||'
                          '(argc>4 && strcmp(argv[1],"--instance-dir")==0 && strcmp(argv[3],"guest")==0 && strcmp(argv[4],"download")==0)){'
                         'char *download=getenv("PACKAGE_GUEST_DOWNLOAD_CLI");'
                         'if(download){execv(download,argv);return 95;}'
                         + (f'return {guest_exit};' if guest_exit is not None else 'puts("sha256:' + 'b' * 64 + '");return 0;') + '}')
        guest_command += ('if(argc>3 && strcmp(argv[3],"guest")==0){'
                         'char *marker=getenv("PACKAGE_GUEST_CALLS");'
                         'if(marker){FILE *out=fopen(marker,"w");if(!out)return 90;'
                         'for(int i=1;i<argc;i++)fprintf(out,"%s\\n",argv[i]);fclose(out);}'
                         'char *acquire=getenv("PACKAGE_GUEST_ACQUIRE_CLI");'
                         'if(acquire){execv(acquire,argv);return 95;}'
                         )
        if guest_exit is not None:
            guest_command += f'fprintf(stderr,"controlled guest acquisition refusal\\n");return {guest_exit};'
        else:
            guest_command += ('for(int i=1;i+1<argc;i++){if(strcmp(argv[i],"--write-selection")==0){'
                              'FILE *out=fopen(argv[i+1],"w");if(!out)return 91;fputs("{}",out);fclose(out);}}'
                              f'puts("{guest_assets}");return 0;')
        guest_command += '}'
    host_command = (
        'if(argc>5 && strcmp(argv[1],"--instance-dir")==0 && strcmp(argv[3],"coord")==0){'
        'char *coord=getenv("PACKAGE_COORD_CLI");'
        'if(coord){execv(coord,argv);return 99;}}'
        'if(argc>4 && strcmp(argv[3],"host")==0 && strcmp(argv[4],"prepare")==0){'
        'char *code=getenv("PACKAGE_HOST_EXIT");if(code)return atoi(code);'
        'char *installed="/fixture";char *settings=NULL;'
        'for(int i=5;i+1<argc;i++){if(strcmp(argv[i],"--installed-root")==0)installed=argv[i+1];'
        'if(strcmp(argv[i],"--write-settings")==0)settings=argv[i+1];}'
        'char *marker=getenv("PACKAGE_HOST_CALLS");if(marker){FILE *out=fopen(marker,"w");'
        'if(!out)return 92;for(int i=1;i<argc;i++)fprintf(out,"%s\\n",argv[i]);fclose(out);}'
        'if(settings){FILE *out=fopen(settings,"w");if(!out)return 93;'
        'fprintf(out,"[linux]\\nhost_uid=%u\\nhost_gid=%u\\nuid_base=100000\\ngid_base=100000\\nrunsc=\\\"%s/libexec/runsc\\\"\\nrunsc_origin=\\\"bundled\\\"\\n",(unsigned)getuid(),(unsigned)getgid(),installed);fclose(out);}return 0;}'
        'if(argc>4 && strcmp(argv[3],"host")==0 && strcmp(argv[4],"grant-runtime-access")==0){'
        'char *grant=getenv("PACKAGE_RUNTIME_ACCESS_CLI");'
        'if(grant){execv(grant,argv);return 99;}return 0;}'
    )
    launch_command = (
        'if(argc>4 && strcmp(argv[3],"agent")==0 && strcmp(argv[4],"launch")==0){'
        'char *marker=getenv("PACKAGE_LAUNCH_CALLS");if(marker){FILE *out=fopen(marker,"w");'
        'if(!out)return 94;for(int i=1;i<argc;i++)fprintf(out,"%s\\n",argv[i]);fclose(out);}'
        'char *handoff=getenv("PACKAGE_CODEX_HANDOFF");if(handoff){FILE *out=fopen(handoff,"w");'
        'if(!out)return 97;char *input=getenv("SAFEYOLO_CODEX_PACKAGE");if(input)fputs(input,out);fclose(out);}'
        'char *code=getenv("PACKAGE_LAUNCH_EXIT");return code?atoi(code):0;}'
    )
    restart_command = (
        'if(argc>5 && strcmp(argv[3],"agent")==0 && '
        '(strcmp(argv[4],"stop")==0 || strcmp(argv[4],"start")==0)){'
        'char *marker=getenv("PACKAGE_AGENT_COMMANDS");if(marker){'
        'FILE *out=fopen(marker,"a");if(!out)return 98;'
        'fprintf(out,"%s %s\\n",argv[4],argv[5]);fclose(out);'
        'char *fail=getenv("PACKAGE_AGENT_START_FAILURE");'
        'if(fail && strcmp(argv[4],"start")==0 && strcmp(argv[5],fail)==0)return 73;'
        'return 0;}}'
    )
    source.write_text('#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <unistd.h>\n'
                      f'int main(int argc,char **argv){{{host_command}{guest_command}{launch_command}{restart_command}puts("{identity}");return 0;}}\n')
    subprocess.run(["cc", "-g", str(source), "-o", str(path)], check=True, timeout=15)
    source.unlink()



@pytest.fixture
def package_inputs(tmp_path, request, monkeypatch):
    return prepare_package_inputs(tmp_path, monkeypatch, variant=getattr(request, "param", None))


def prepare_package_inputs(tmp_path, monkeypatch, *, variant=None):
    if os.uname().sysname != "Linux":
        pytest.skip("controlled ELF producer fixture runs on Linux; macOS uses actual Tart artifacts")
    source = tmp_path / "source"
    scripts = source / "scripts"
    scripts.mkdir(parents=True)
    for name in ("build_host_packages.sh", "build_host_packages.py", "native_package.sh", "install_native.sh", "install_host_package.sh", "tmux_runtime.sh", "watch_backlog_factory.sh"):
        shutil.copy2(REPO / "scripts" / name, scripts / name)
    # Only upstream acquisition is controlled. Include its optional executables
    # so the real producer must omit them from the package.
    (scripts / "acquire_runsc.sh").write_text(
        '#!/bin/bash\nset -euo pipefail\nmkdir "$1"\n'
        'cp -R "$PACKAGE_RUNSC_FIXTURE/"* "$1/"\n',
    )
    (scripts / "acquire_runsc.sh").chmod(0o755)
    shutil.copy2(REPO / "install.sh", source / "install.sh")
    shutil.copytree(REPO / "proxy/licenses", source / "proxy/licenses")
    assets = source / "cli/src/safeyolo"
    assets.mkdir(parents=True)
    for name in ("guest-init", "guest-init-static", "guest-init-per-run", "guest-proxy-forwarder", "guest-shell-bridge", "guest-desktop"):
        (assets / f"{name}.sh").write_text("#!/bin/sh\nexit 0\n")
    for name in ("launchers", "agent_context/skills/safeyolo", "services"):
        (assets / name).mkdir(parents=True)
    for name in ("safeyolo-lab-controller", "safeyolo-factory", "job-authoring", "safeyolo-commission", "harness-authoring", "operator-ux"):
        shutil.copytree(
            REPO / "cli/src/safeyolo/agent_context/skills" / name,
            assets / "agent_context/skills" / name,
        )
    for name in ("tmux-common", "tmux-window", "tmux-pane"):
        (assets / "launchers" / f"{name}.sh").write_text("#!/bin/sh\nexit 0\n")
    skill = assets / "agent_context/skills/safeyolo"
    if variant == "shipped-skill":
        shutil.copytree(REPO / "cli/src/safeyolo/agent_context/skills/safeyolo", skill, dirs_exist_ok=True)
    else:
        (skill / "scripts/__pycache__").mkdir(parents=True)
        (skill / "references").mkdir()
        (skill / "SKILL.md").write_text(
            "fixture skill\n- Read [GitHub composite checks](references/github-checks.md)\n"
            "  Optional repository tooling.\n- Keep the next instruction.\n",
        )
        (skill / "scripts/github_checks.py").write_text("# optional checker\n")
        (skill / "scripts/__pycache__/old.pyc").write_bytes(b"old cache")
        (skill / "references/github-checks.md").write_text("optional checker instructions\n")
    (source / "repo-map.toml").write_text("# fixture\n")
    (source / "LICENSE").write_text("fixture project notice\n")
    (source / "docs").mkdir()
    (source / "docs/AGENTS.md").write_text("fixture baseline\n")
    shutil.copy2(REPO / "docs/signals.md", source / "docs/signals.md")
    shutil.copy2(REPO / "docs/github-check-jobs.md", source / "docs/github-check-jobs.md")
    shutil.copytree(REPO / "jobs/checks", source / "jobs/checks", ignore=shutil.ignore_patterns("__pycache__"))
    (source / "tools/assurance").mkdir(parents=True)
    shutil.copy2(REPO / "tools/review_evidence.py", source / "tools/review_evidence.py")
    shutil.copy2(REPO / "tools/assurance/check_map_checksum.py", source / "tools/assurance/check_map_checksum.py")
    (source / "guest/rootfs").mkdir(parents=True)
    (source / "guest/rootfs/safeyolo-sudo").write_text("#!/bin/sh\nexit 0\n")
    shutil.copytree(REPO / "contrib", source / "contrib")
    (source / ".gitignore").write_text("proxy/target/\nguest/command/target/\n__pycache__/\n")
    subprocess.run(["git", "init", "-q", str(source)], check=True)
    subprocess.run(["git", "-C", str(source), "add", "."], check=True)
    subprocess.run(["git", "-C", str(source), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", "commit", "-qm", "package fixture"], check=True)
    revision = run("git", "-C", str(source), "rev-parse", "HEAD").stdout.strip()
    # This producer and its executables belong to the committed fixture.
    # CI's inherited revision identifies the separately built real CLI.
    monkeypatch.setenv("SAFEYOLO_BUILD_REVISION", revision)
    host, guest, runtime = (tmp_path / name for name in ("host", "guest", "runtime"))
    for directory in (host, guest, runtime):
        directory.mkdir()
    prepared = tmp_path / "prepared-guest"
    (prepared / "rootfs-tree").mkdir(parents=True)
    (prepared / "cache-paths.txt").write_text("/var/cache/apt\n")
    profile = "production" if variant == "production" else "debug"
    for name in ("safeyolo", "safeyolo-proxy", "safeyolo-coord", "safeyolo-troubleshoot"):
        executable(host / name, f"{name} 0.1.0 commit={revision} profile={profile}",
                   guest_assets=str(prepared) if name == "safeyolo" else None)
    for name in ("safeyolo-guest", "safeyolo-coord"):
        identity = f"{name} 0.1.0 commit={revision} profile={profile}"
        executable(guest / name, identity)
        (guest / f"{name}.version").write_text(identity + "\n")
        (guest / f"{name}.sha256").write_text(hashlib.sha256((guest / name).read_bytes()).hexdigest() + "\n")
    shutil.copy2(shutil.which("tmux"), runtime / "tmux")
    runsc = tmp_path / "gvisor"
    (runsc / "gvisor-bin").mkdir(parents=True)
    executable(runsc / "runsc", "runsc version release-20261109.0-safeyolo.1")
    for name in ("gvisor-bin/checkpointgofer", "gvisor-bin/gvisor-sentry-prewarmer",
                 "gvisor-bin/gvisor_sentry", "gvisor-bin/runsc-fd-parking", "gvisor-bin/gvisor-proc-umounter", "gvisor-bin/runsc-metric-server"):
        shutil.copy2(runsc / "runsc", runsc / name)
    monkeypatch.setenv("PACKAGE_RUNSC_FIXTURE", str(runsc))
    (runtime / "licenses").mkdir()
    (runtime / "licenses/tmux.txt").write_text("fixture runtime notice\n")
    arguments = [str(scripts / "build_host_packages.sh"), "--profile", profile, "--artifacts", str(host), "--guest-artifacts", str(guest), "--runtime-artifacts", str(runtime)]
    return source, host, guest, runtime, arguments, revision


def build_bundle(inputs, tmp_path):
    directory = tmp_path / "bundle"
    result = run(*inputs[4], "--directory", str(directory))
    assert result.returncode == 0, result.stderr
    return directory


@pytest.mark.parametrize("bundle", [False, True], ids=["source", "bundle"])
@pytest.mark.parametrize("platform,lane", [("Linux", "systrap"), ("Darwin", "vz"),
                                          ("Linux", "proxy"), ("Darwin", "proxy")])
@pytest.mark.parametrize("separate_checkout", [False, True])
def test_blackbox_preparation_binds_available_native_inputs(tmp_path, monkeypatch, platform, lane, separate_checkout, bundle):
    """Guest lanes retain prepared inputs; proxy lanes opt out of acquisition."""
    checkout = tmp_path / "source"
    scripts = checkout / "tests/blackbox"
    scripts.mkdir(parents=True)
    shutil.copy2(REPO / "tests/blackbox/run-lane.sh", scripts / "run-lane.sh")
    tools, host, guest, runtime, vm, images, root = (tmp_path / name for name in
                                                ("tools", "host", "guest", "runtime", "vm", "images", "root"))
    for path in (tools, host, guest, runtime, vm, images):
        path.mkdir()
    for name in ("Image", "initramfs.cpio.gz", "rootfs-base.ext4"):
        (images / name).touch()
    (images / "rootfs-tree").mkdir()
    selected = tmp_path / "selected" if separate_checkout else checkout
    selected.mkdir(exist_ok=True)
    installer = selected / "install.sh"
    fixture_cli = '#!/bin/sh\nprintf "native %s\\n" "$*"\n'
    installer.write_text(f"#!{os.sys.executable}\nimport json,pathlib,sys\n"
        "arguments = [arg for arg in sys.argv[1:] if arg not in {'--no-guest-download', '--yes'}]\n"
        "options = dict(zip(arguments[::2], arguments[1::2]))\n"
        "if '--no-guest-download' in sys.argv: options['--no-guest-download'] = True\n"
        "assert '--yes' in sys.argv\n"
        "root = pathlib.Path(options['--instance-dir']); (root / 'bin').mkdir(parents=True)\n"
        "(root / 'native-inputs.json').write_text(json.dumps(options))\n"
        "cli = root / 'bin/safeyolo'\n"
        f"cli.write_text({fixture_cli!r})\ncli.chmod(0o755)\n")
    installer.chmod(0o755)
    for name in ('uv', 'runsc', 'newuidmap', 'newgidmap', 'setfacl', 'unshare'):
        path = tools / name
        path.write_text('#!/bin/sh\nexit 0\n')
        path.chmod(0o755)
    (tools / 'uname').write_text(f'#!/bin/sh\nprintf "{platform}\\n"\n')
    (tools / 'uname').chmod(0o755)
    activation = tmp_path / 'activation.sh'
    activation.write_text('export PATH="$PREPARE_TOOLS:$PATH"\n')
    monkeypatch.setenv('BASH_ENV', str(activation))
    monkeypatch.setenv('PREPARE_TOOLS', str(tools))
    monkeypatch.setenv('PATH', f'{tools}:{os.environ["PATH"]}')
    for name in ('SAFEYOLO_NATIVE_BUNDLE', 'SAFEYOLO_NATIVE_VM_ARTIFACTS'):
        monkeypatch.delenv(name, raising=False)
    for name, path in {'SAFEYOLO_CONFIG_DIR': root, 'SAFEYOLO_NATIVE_ARTIFACTS': host,
                       'SAFEYOLO_NATIVE_GUEST_ARTIFACTS': guest, 'SAFEYOLO_NATIVE_RUNTIME_ARTIFACTS': runtime,
                       'SAFEYOLO_PLATFORM_ASSETS': images}.items():
        monkeypatch.setenv(name, str(path))
    if platform == 'Darwin':
        monkeypatch.setenv('SAFEYOLO_NATIVE_VM_ARTIFACTS', str(vm))
    if bundle:
        monkeypatch.setenv('SAFEYOLO_NATIVE_BUNDLE', str(tmp_path / 'bundle'))
    selection = ['--install-checkout', str(selected)] if separate_checkout else []
    result = run(str(scripts / 'run-lane.sh'), lane, *selection, '--prepare-only', cwd=checkout)
    assert result.returncode == 0, result.stderr
    options = json.loads((root / 'native-inputs.json').read_text())
    if bundle:
        assert Path(options['--bundle']) == tmp_path / 'bundle'
        assert not {'--artifacts', '--guest-artifacts', '--runtime-artifacts', '--vm-artifacts'} & options.keys()
    else:
        assert Path(options['--artifacts']) == host
        assert Path(options['--guest-artifacts']) == guest
        assert Path(options['--runtime-artifacts']) == runtime
        if platform == 'Darwin':
            assert Path(options['--vm-artifacts']) == vm
    if lane == 'proxy':
        assert options['--no-guest-download'] is True
        assert '--platform-assets' not in options
    else:
        assert Path(options['--platform-assets']) == images
        assert '--no-guest-download' not in options
    assert 'native --instance-dir' in result.stdout and 'coord stop' in result.stdout
    if separate_checkout:
        failed = run(str(scripts / 'run-lane.sh'), lane, '--install-checkout', str(tmp_path / 'missing'), cwd=checkout)
        assert failed.returncode == 2 and 'requires a source checkout' in failed.stderr
        assert (root / 'native-inputs.json').read_text() == json.dumps(options)


@pytest.mark.parametrize("bundle", [False, True], ids=["source", "bundle"])
@pytest.mark.parametrize("prepared", [False, True], ids=["proxy-only", "prepared-assets"])
def test_native_policy_instance_selects_required_guest_inputs(tmp_path, monkeypatch, bundle, prepared):
    from tests.proxy_contracts import test_native_policy_cli as native_policy

    class InstallationBoundary(Exception):
        pass

    bundle_path = tmp_path / "bundle"
    if bundle:
        monkeypatch.setenv("SAFEYOLO_NATIVE_BUNDLE", str(bundle_path))
    else:
        monkeypatch.delenv("SAFEYOLO_NATIVE_BUNDLE", raising=False)
    assets = tmp_path / "prepared" if prepared else None
    observed = []

    def install(command, **kwargs):
        observed.append(command)
        assert command[0] == str(REPO / "scripts/install_native.sh")
        if bundle:
            assert command[command.index("--bundle") + 1] == str(bundle_path)
            assert "--artifacts" not in command
        else:
            assert "--artifacts" in command and "--bundle" not in command
            assert command[command.index("--profile") + 1] == "production"
        if prepared:
            assert command[command.index("--platform-assets") + 1] == str(assets)
            assert "--no-guest-download" not in command
        else:
            assert "--no-guest-download" in command and "--platform-assets" not in command
        raise InstallationBoundary

    monkeypatch.setattr(native_policy.subprocess, "run", install)
    with pytest.raises(InstallationBoundary), native_policy.native_instance(tmp_path, platform_assets=assets):
        pytest.fail("argv control must stop at installation")
    assert len(observed) == 1


@pytest.mark.parametrize("profile", ["production", "debug"])
def test_native_source_fixture_selects_matching_profile_inputs(monkeypatch, profile):
    from tests.proxy_contracts.test_native_policy_cli import native_inputs

    monkeypatch.setenv("SAFEYOLO_BUILD_PROFILE", profile)
    monkeypatch.delenv("SAFEYOLO_NATIVE_ARTIFACTS", raising=False)
    monkeypatch.delenv("SAFEYOLO_GUEST_ARTIFACTS", raising=False)
    host, guest, selected = native_inputs()
    directory = "release" if profile == "production" else "debug"
    assert selected == profile
    assert host == REPO / "proxy/target" / directory
    assert guest == REPO / "guest/command/target" / directory


@pytest.mark.parametrize("bundle", [False, True], ids=["source", "bundle"])
def test_local_policy_refusals_select_cli_without_installing(tmp_path, monkeypatch, bundle):
    from tests.proxy_contracts import test_native_policy_cli as native_policy

    monkeypatch.setenv("SAFEYOLO_NATIVE_ARTIFACTS", str(tmp_path / "host"))
    monkeypatch.delenv("SAFEYOLO_NATIVE_BUNDLE", raising=False)
    expected = tmp_path / "host/safeyolo"
    if bundle:
        monkeypatch.setenv("SAFEYOLO_NATIVE_BUNDLE", str(tmp_path / "bundle"))
        expected = tmp_path / "bundle/bin/safeyolo"
    calls = []

    def invoke(command, **kwargs):
        assert command[0] == str(expected)
        calls.append(command)
        return subprocess.CompletedProcess(command, 1, stderr="unsupported field; missing required context field(s): agent")

    monkeypatch.setattr(native_policy.subprocess, "run", invoke)
    policy, context = tmp_path / "policy", tmp_path / "context"
    policy.mkdir()
    context.mkdir()
    native_policy.test_native_check_rejects_replaced_policy_fields(policy, '[addons.network_guard]\nenabled=false')
    native_policy.test_installed_context_invalid_input_keeps_previous_file(
        context, ["--run", "native"], "missing required context field(s): agent",
    )
    assert len(calls) == 2
    assert not list((policy / "selected-instance").iterdir())
    assert not list((context / "selected-instance").iterdir())


def test_native_product_fixture_refuses_debug_bundle_when_production_is_selected(tmp_path, monkeypatch):
    from tests.proxy_contracts import test_native_policy_cli as native_policy

    monkeypatch.setenv("SAFEYOLO_NATIVE_BUNDLE", str(tmp_path / "bundle"))
    monkeypatch.setenv("SAFEYOLO_BUILD_PROFILE", "production")

    def install(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, stdout=f"safeyolo commit={REVISION} profile=debug\n", stderr="")

    monkeypatch.setattr(native_policy.subprocess, "run", install)
    with pytest.raises(AssertionError), native_policy.native_instance(tmp_path):
        pytest.fail("A wrong-profile bundle must fail before starting a product process")


@pytest.mark.parametrize("profile,wrong_profile", [("production", False), ("debug", False), ("production", True)])
@pytest.mark.parametrize("job,step_name", [("build", "Build Linux host test inputs"), ("macos-host", "Build and check Mac host test inputs")])
def test_shared_host_input_step_selects_release_and_refuses_wrong_profile(
    package_inputs, tmp_path, profile, wrong_profile, job, step_name,
):
    import yaml

    source, host, guest, _, _, revision = package_inputs
    selected = "release" if profile == "production" else "debug"
    actual = "debug" if wrong_profile else profile
    for directory, names in ((host, ("safeyolo", "safeyolo-proxy", "safeyolo-coord", "safeyolo-troubleshoot")),
                             (guest, ("safeyolo-guest", "safeyolo-coord"))):
        for name in names:
            executable(directory / name, f"{name} 0.1.0 commit={revision} profile={actual}")
            if directory == guest:
                (guest / f"{name}.version").write_text(f"{name} 0.1.0 commit={revision} profile={actual}\n")
                (guest / f"{name}.sha256").write_text(builder.sha256(guest / name) + "\n")
    shutil.copytree(host, source / "proxy/target" / selected)
    shutil.copytree(guest, source / "guest/command/target" / selected)
    # Capture Cargo arguments. The normal validator checks real controlled ELF
    # executables, not an assertion about the compiler output or Mac execution.
    cargo = source / "scripts/cargo_with_space.sh"
    cargo.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$CARGO_ARGUMENTS"\n')
    cargo.chmod(0o755)
    arguments = tmp_path / "cargo-arguments"
    workflow = yaml.safe_load((REPO / ".github/workflows/guest-test-inputs.yml").read_text())
    step = next(s for s in workflow["jobs"][job]["steps"] if s.get("name") == step_name)
    result = run("bash", "-euo", "pipefail", "-c", step["run"], cwd=source,
                 env={**os.environ, "SAFEYOLO_BUILD_PROFILE": profile, "CARGO_ARGUMENTS": str(arguments)})
    assert ("--release" in arguments.read_text().splitlines()) == (profile == "production")
    if wrong_profile:
        assert result.returncode != 0 and "build profile is incorrect" in result.stderr
    else:
        assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("package_inputs", ["production"], indirect=True)
@pytest.mark.parametrize("workflow_name,job,step_name", [
    ("ci.yml", "test-cli", "Restore native test executable permissions"),
    ("ci.yml", "test-addons", "Restore native test executable permissions"),
    ("proxy-rust.yml", "contracts", "Restore Linux guest executable permissions"),
])
@pytest.mark.parametrize("damage", [None, "missing-guest", "profile", "checksum"])
def test_workflow_consumers_validate_prepared_native_inputs(package_inputs, tmp_path, workflow_name, job, step_name, damage):
    import yaml

    source, host, guest, _, _, _ = package_inputs
    host_inputs = source / "proxy/target/release"
    guest_inputs = source / "guest/command/target/release"
    shutil.copytree(host, host_inputs)
    shutil.copytree(guest, guest_inputs)
    if damage == "missing-guest":
        (guest_inputs / "safeyolo-coord").unlink()
    elif damage == "profile":
        receipt = guest_inputs / "safeyolo-coord.version"
        receipt.write_text(receipt.read_text().replace("production", "debug"))
    elif damage == "checksum":
        (guest_inputs / "safeyolo-coord.sha256").write_text("0" * 64 + "\n")
    workflow = yaml.safe_load((REPO / ".github/workflows" / workflow_name).read_text())
    step = next(s for s in workflow["jobs"][job]["steps"] if s.get("name") == step_name)
    result = run("bash", "-euo", "pipefail", "-c", step["run"], cwd=source,
                 env={**os.environ, "SAFEYOLO_NATIVE_ARTIFACTS": str(host_inputs)})
    if damage is None:
        assert result.returncode == 0, result.stderr
    else:
        assert result.returncode != 0
        assert "safeyolo-coord" in result.stderr


@pytest.mark.parametrize("package_inputs", ["debug", "production"], indirect=True)
@pytest.mark.parametrize("read_only_runtime", [False, True])
def test_native_bundle_archives_checked_bytes_and_private_runtime(package_inputs, tmp_path, read_only_runtime):
    runtime = Path(os.environ["PACKAGE_RUNSC_FIXTURE"])
    if read_only_runtime:
        for path in runtime.rglob("*"):
            if path.is_file():
                path.chmod(0o555)
    upstream = {path.relative_to(runtime): path.read_bytes() for path in runtime.rglob("*") if path.is_file()}
    output = tmp_path / "output"
    result = run(*package_inputs[4], "--output", str(output))
    assert result.returncode == 0, result.stderr
    bootstrap = output / "install-safeyolo.sh"
    assert f"release=host-{package_inputs[5]}" in bootstrap.read_text()
    assert os.access(bootstrap, os.X_OK)
    archive, = (path for path in output.glob("*.tar.gz") if not path.name.endswith("-guest-download.tar.gz"))
    early = output / (archive.name.removesuffix(".tar.gz") + "-guest-download.tar.gz")
    with tarfile.open(archive) as full, tarfile.open(early) as download:
        assert download.getnames() == [archive.name.removesuffix(".tar.gz") + "/" + path
                                       for path in ("bin/safeyolo", "package-info")]
        for member in download.getnames():
            assert download.extractfile(member).read() == full.extractfile(member).read()
    with tarfile.open(archive) as stream:
        names = stream.getnames()
        metadata = stream.extractfile(archive.name.removesuffix(".tar.gz") + "/package-info").read().decode()
        profile = dict(line.split("=", 1) for line in metadata.splitlines())["profile"]
        checksums = stream.extractfile(archive.name.removesuffix(".tar.gz") + "/SHA256SUMS").read().decode()
        for relative, original in upstream.items():
            member = archive.name.removesuffix(".tar.gz") + "/libexec/" + str(relative)
            assert (runtime / relative).read_bytes() == original
            if read_only_runtime:
                assert stat.S_IMODE((runtime / relative).stat().st_mode) == 0o555
            if relative.name in ("checkpointgofer", "runsc-metric-server"):
                assert member not in names
                assert f"./libexec/{relative}" not in checksums
                continue
            packaged = stream.extractfile(member).read()
            assert f"{hashlib.sha256(packaged).hexdigest()}  ./libexec/{relative}\n" in checksums
            assert b".debug_info\0" in original
            assert (b".debug_info\0" in packaged) == (profile == "debug")
            if profile == "debug":
                assert packaged == original
        assert any(name.endswith("/assets/skills/safeyolo/SKILL.md") for name in names)
        assert not any(name.endswith(("/github_checks.py", "/github-checks.md", ".pyc")) for name in names)
        skill_path, = [name for name in names if name.endswith("/assets/skills/safeyolo/SKILL.md")]
        assert stream.extractfile(skill_path).read() == b"fixture skill\n- Keep the next instruction.\n"
        assert not any(name.endswith("/repo_map.py") for name in names)
        for relative in ("repo-map.toml", "docs/AGENTS.md", "docs/signals.md", "docs/github-check-jobs.md", "contrib/codex-command.sh",
                         "contrib/coord-mcp-bootstrap.sh", "contrib/safeyolo-coord-mcp-launcher.sh",
                         "contrib/codex-coord-host-setup.sh", "contrib/pi-host-setup.sh",
                         "contrib/pi-coord-host-setup.sh", "contrib/pi-coord-extension.ts"):
            path, = [name for name in names if name.endswith(f"/assets/{relative}")]
            assert stream.extractfile(path).read() == (package_inputs[0] / relative).read_bytes()
        check_assets = {path.name: path for path in (package_inputs[0] / "jobs/checks").glob("*.py")}
        check_assets["review_evidence_verifier.py"] = package_inputs[0] / "tools/review_evidence.py"
        check_assets["check_map_checksum.py"] = package_inputs[0] / "tools/assurance/check_map_checksum.py"
        for name, original in check_assets.items():
            path, = [member for member in names if member.endswith(f"/assets/github-checks/{name}")]
            assert stream.extractfile(path).read() == original.read_bytes()
        assert any(name.endswith("/libexec/tmux") for name in names)
        assert any(name.endswith("/assets/licenses/tmux.txt") for name in names)
        assert any(name.endswith("/LICENSE") for name in names)
        assert any("/lib/" in name for name in names)
        assert not any(name.endswith((".whl", "/dependencies.txt", "/verify.py")) for name in names)
        path, = [name for name in names if name.endswith("/bin/safeyolo-proxy")]
        assert stream.extractfile(path).read() == (package_inputs[1] / "safeyolo-proxy").read_bytes()
        watcher, = [name for name in names if name.endswith("/bin/watch-backlog-factory")]
        assert stream.extractfile(watcher).read() == (package_inputs[0] / "scripts/watch_backlog_factory.sh").read_bytes()
        assert stream.getmember(watcher).mode & 0o111
        for notice in (package_inputs[0] / "proxy/licenses").iterdir():
            path, = [name for name in names if name.endswith(f"/assets/licenses/{notice.name}")]
            assert stream.extractfile(path).read() == notice.read_bytes()


@pytest.fixture
def hyperlight_runtime(package_inputs, tmp_path):
    runtime = tmp_path / "hyperlight"
    runtime.mkdir()
    shutil.copy2(package_inputs[1] / "safeyolo-proxy", runtime / "safeyolo-hyperlight")
    for name in ("runtime.json", "python.cpio", "core.elf", "checker.py", "service_checker.py", "artifact_checker.py", "network_checker.py", "template_probe.py",
                 "hyperlight.json", "hyperlight-unikraft.json", "hyperlight-service.json", "hyperlight-unikraft-service.json",
                 "hyperlight-artifact.json", "hyperlight-unikraft-artifact.json", "hyperlight-network.json", "hyperlight-unikraft-network.json"):
        (runtime / name).write_text("controlled runtime fixture\n")
    (runtime / "licenses").mkdir()
    (runtime / "licenses/NOTICE").write_text("runtime notice\n")
    return runtime


@pytest.mark.parametrize("notices", [True, False])
def test_hyperlight_runtime_is_packaged_with_pinned_definitions_and_notices(
    package_inputs, hyperlight_runtime, tmp_path, notices,
):
    runtime = hyperlight_runtime
    if not notices:
        shutil.rmtree(runtime / "licenses")
    output = tmp_path / "output"
    result = run(*package_inputs[4], "--output", str(output), "--hyperlight-artifacts", str(runtime))
    if not notices:
        assert result.returncode != 0
        assert "license notices are missing" in result.stderr
        return
    assert result.returncode == 0, result.stderr
    archive, = (path for path in output.glob("*.tar.gz") if not path.name.endswith("-guest-download.tar.gz"))
    with tarfile.open(archive) as stream:
        prefix = archive.name.removesuffix(".tar.gz")
        checksums = stream.extractfile(prefix + "/SHA256SUMS").read().decode()
        for path in runtime.rglob("*"):
            if not path.is_file():
                continue
            relative = "assets/hyperlight/" + str(path.relative_to(runtime))
            assert stream.extractfile(prefix + "/" + relative).read() == path.read_bytes()
            assert f"{hashlib.sha256(path.read_bytes()).hexdigest()}  ./{relative}\n" in checksums


@pytest.mark.parametrize("package_inputs", ["production"], indirect=True)
@pytest.mark.parametrize("missing_runtime", [False, True])
def test_normal_linux_production_workflow_packages_hyperlight(
    package_inputs, hyperlight_runtime, tmp_path, monkeypatch, missing_runtime,
):
    import yaml

    source, host, guest, runtime, _, revision = package_inputs
    shutil.copytree(host, source / "proxy/target/release")
    shutil.copytree(guest, source / "guest/command/target/release")
    if missing_runtime:
        (hyperlight_runtime / "core.elf").unlink()
    monkeypatch.setenv("PATH", f"{runtime}:{os.environ['PATH']}")
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("BASH_ENV", os.devnull)
    for name, value in {"GITHUB_REPOSITORY": "craigbalding/safeyolo", "GITHUB_RUN_ID": "10",
                        "GITHUB_RUN_ATTEMPT": "1", "GITHUB_JOB": "build", "RUNNER_NAME": "controlled-producer",
                        "GITHUB_WORKFLOW_REF": "craigbalding/safeyolo/.github/workflows/proxy-rust.yml@refs/heads/master"}.items():
        monkeypatch.setenv(name, value)
    workflow = yaml.safe_load((REPO / ".github/workflows/guest-test-inputs.yml").read_text())
    step = next(s for s in workflow["jobs"]["build"]["steps"]
                if s.get("name") == "Retain complete Linux production bundle")
    # Execute the normal Actions shell and producer, without adding a bundle
    # argument from the test. Only compiled native/runtime bytes are controlled.
    result = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"], cwd=source)
    output = tmp_path / "host-package"
    if missing_runtime:
        assert result.returncode != 0
        assert "core.elf" in result.stderr
        assert not list(output.glob("*.tar.gz"))
        assert not (output / "build.json").exists()
        return
    assert result.returncode == 0, result.stderr
    receipt = json.loads((output / "build.json").read_text())
    assert receipt["source_revision"] == revision
    archive = output / receipt["archive"]["name"]
    assert receipt["archive"]["sha256"] == builder.sha256(archive)
    with tarfile.open(archive) as package:
        prefix = archive.name.removesuffix(".tar.gz")
        for path in hyperlight_runtime.rglob("*"):
            if path.is_file():
                assert package.extractfile(prefix + "/assets/hyperlight/" +
                                           str(path.relative_to(hyperlight_runtime))).read() == path.read_bytes()
        assert package.getmember(prefix + "/assets/skills/job-authoring/SKILL.md").isfile()
        assert package.getmember(prefix + "/assets/skills/job-authoring/references/walkthrough.md").isfile()


def test_native_bundle_metadata_records_guest_discovery_without_pinning_an_archive(package_inputs, tmp_path):
    bundle = build_bundle(package_inputs, tmp_path)
    fields = dict(line.split("=", 1) for line in (bundle / "package-info").read_text().splitlines())
    assert set(fields) == {"source_commit", "profile", "platform", "minimum_runtime",
                           "guest_compatibility", "guest_repository", "guest_discovery_tag",
                           "runsc_version", "runsc_source", "runsc_origin"}
    assert fields["runsc_version"] == "release-20261109.0-safeyolo.1"
    assert fields["runsc_origin"] == "bundled"
    assert fields["guest_compatibility"] == "v1"
    assert fields["guest_repository"] == "ghcr.io/craigbalding/safeyolo-guest"
    assert fields["guest_discovery_tag"] == "compat-v1"
    recipe = Path("assets/skills/safeyolo-commission/recipes/media-ingestion/v1")
    source = REPO / "cli/src/safeyolo/agent_context/skills/safeyolo-commission/recipes/media-ingestion/v1"
    checksums = (bundle / "SHA256SUMS").read_text()
    for path in source.iterdir():
        if path.is_file():
            packaged = bundle / recipe / path.name
            assert packaged.read_bytes() == path.read_bytes()
            assert f"{builder.sha256(packaged)}  ./{recipe / path.name}\n" in checksums


@pytest.mark.parametrize("package_inputs", ["production"], indirect=True)
def test_musl_bundle_uses_distinct_archive_and_existing_guest_contract(package_inputs, musl_runtime, tmp_path, monkeypatch):
    output = tmp_path / "output"
    result = run(*package_inputs[4], "--output", str(output))
    assert result.returncode == 0, result.stderr
    archive, = (path for path in output.glob("*.tar.gz") if not path.name.endswith("-guest-download.tar.gz"))
    assert archive.name.endswith("-musl-production.tar.gz")
    with tarfile.open(archive) as stream:
        metadata = stream.extractfile(archive.name.removesuffix(".tar.gz") + "/package-info").read().decode()
        fields = dict(line.split("=", 1) for line in metadata.splitlines())
    assert fields["libc"] == "musl"
    assert fields["minimum_runtime"] == "1.2.5"
    assert fields["platform"] == ("linux-amd64" if os.uname().machine == "x86_64" else "linux-arm64")
    assert fields["guest_discovery_tag"] == "compat-v1"
    assert fields["source_commit"] == package_inputs[5]
    # The shell producer checked this committed fixture. Bind its archive to
    # the Python receipt writer without compiling or consulting live Actions.
    monkeypatch.setattr(builder, "ROOT", package_inputs[0])
    monkeypatch.setattr(builder, "commit", lambda: package_inputs[5])
    monkeypatch.setattr(builder, "actions_producer", lambda: {"run_id": 1})
    builder.save_production(output)
    receipt = json.loads((output / "build.json").read_text())
    assert receipt["archive"]["name"] == archive.name
    assert receipt["archive"]["sha256"] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert receipt["source_revision"] == fields["source_commit"]
    early = output / receipt["guest_download"]["name"]
    assert receipt["guest_download"]["sha256"] == hashlib.sha256(early.read_bytes()).hexdigest()
    assert receipt["guest_download"]["size"] == early.stat().st_size
    assert len((output / "SHA256SUMS").read_text().splitlines()) == 2


@pytest.mark.parametrize("libc,minimum,diagnosis", [
    ("glibc", "2.31", "package requires glibc; this host uses musl"),
    ("musl", "9.0", "requires musl 9.0"),
    ("unknown", "1.2.5", "invalid package libc"),
])
def test_libc_refusal_precedes_installation(package_inputs, tmp_path, request, libc, minimum, diagnosis):
    bundle = build_bundle(package_inputs, tmp_path)
    metadata = bundle / "package-info"
    fields = dict(line.split("=", 1) for line in metadata.read_text().splitlines())
    fields.update(libc=libc, minimum_runtime=minimum)
    metadata.write_text("".join(f"{key}={value}\n" for key, value in fields.items()))
    request.getfixturevalue("musl_runtime")
    root = tmp_path / "refused"
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"))
    assert result.returncode != 0 and diagnosis in result.stderr
    assert not root.exists()


def test_musl_package_is_refused_on_glibc_before_installation(package_inputs, tmp_path):
    bundle = build_bundle(package_inputs, tmp_path)
    metadata = bundle / "package-info"
    metadata.write_text(metadata.read_text() + "libc=musl\n")
    root = tmp_path / "refused"
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"))
    assert result.returncode != 0 and "package requires musl; this host uses glibc" in result.stderr
    assert not root.exists()


@pytest.mark.parametrize("damage", ["missing", "corrupt", "architecture", "unlisted", "empty-metadata", "missing-metadata"])
@pytest.mark.parametrize("package_inputs", ["debug", "production"], indirect=True)
def test_runtime_payload_refusal_preserves_other_installation(package_inputs, tmp_path, damage):
    bundle = build_bundle(package_inputs, tmp_path)
    sidecar = bundle / "libexec/gvisor-bin/gvisor_sentry"
    if damage == "missing":
        sidecar.unlink()
    elif damage == "corrupt":
        sidecar.write_bytes(sidecar.read_bytes() + b"corrupt")
    elif damage == "architecture":
        data = bytearray(sidecar.read_bytes())
        data[18:20] = (62 if os.uname().machine in ("arm64", "aarch64") else 183).to_bytes(2, "little")
        sidecar.write_bytes(data)
        sums = bundle / "SHA256SUMS"
        sums.write_text("".join(f"{builder.sha256(sidecar)}  ./libexec/gvisor-bin/gvisor_sentry\n" if line.endswith(" ./libexec/gvisor-bin/gvisor_sentry\n") else line
                                for line in sums.read_text().splitlines(keepends=True)))
    elif damage == "unlisted":
        sums = bundle / "SHA256SUMS"
        sums.write_text("".join(line for line in sums.read_text().splitlines(keepends=True)
                                if not line.endswith(" ./libexec/gvisor-bin/gvisor_sentry\n")))
    else:
        metadata = bundle / "package-info"
        metadata.write_text("".join((line.split("=")[0] + "=\n" if damage == "empty-metadata" else "")
                                    if line.startswith("runsc_") else line
                                    for line in metadata.read_text().splitlines(keepends=True)))
    other = tmp_path / "other-instance"
    other.mkdir()
    canary = other / "policy.toml"
    canary.write_bytes(b"kept operator policy")
    root = tmp_path / "refused"
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"))
    assert result.returncode != 0, result.stdout
    assert not root.exists()
    assert canary.read_bytes() == b"kept operator policy"
    assert "gvisor" in result.stderr.lower() or "checksum" in result.stderr


@pytest.mark.parametrize("change,diagnosis", [
    (lambda text: text.replace("guest_compatibility=v1\n", ""), "compatibility/discovery"),
    (lambda text: text.replace("guest_compatibility=v1", "guest_compatibility=../v1"), "compatibility/discovery"),
    (lambda text: text.replace("compat-v1", "compat-v2"), "compatibility/discovery"),
    (lambda text: text.replace("ghcr.io/craigbalding/safeyolo-guest", "example.test/guest"), "untrusted guest repository"),
    (lambda text: text + "guest_repository=ghcr.io/craigbalding/safeyolo-guest\n", "duplicate package field"),
    (lambda text: text + "source_commit=" + "b" * 40 + "\n", "duplicate package field"),
    (lambda text: text + "unknown=field", "unknown package field"),
])
def test_package_reader_refuses_invalid_guest_metadata_before_installation(package_inputs, tmp_path, change, diagnosis):
    bundle = build_bundle(package_inputs, tmp_path)
    metadata = bundle / "package-info"
    metadata.write_text(change(metadata.read_text()))
    root = tmp_path / "refused"
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"))
    assert result.returncode != 0 and diagnosis in result.stderr
    assert not root.exists()


@pytest.mark.parametrize("guest_index", [None, "sha256:" + "b" * 64])
def test_default_installer_calls_native_guest_before_creating_configuration(package_inputs, tmp_path, guest_index):
    executable(package_inputs[1] / "safeyolo", f"safeyolo 0.1.0 commit={package_inputs[5]} profile=debug", guest_exit=31)
    bundle = build_bundle(package_inputs, tmp_path)
    root, marker = tmp_path / "fresh", tmp_path / "guest-argv"
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"),
                 *(["--guest-index", guest_index] if guest_index else []),
                 env=dict(os.environ, PACKAGE_GUEST_CALLS=str(marker)))
    assert result.returncode == 31 and "controlled guest acquisition refusal" in result.stderr
    arguments = marker.read_text().splitlines()
    staging = Path(arguments[1])
    assert staging.parent == root.parent and staging.name.startswith("safeyolo-install.")
    assert arguments == ["--instance-dir", str(staging), "guest", "acquire", "--package-info", str(staging / "package-info"), "--write-selection", str(staging / "guest-selection.json"),
                         *(["--index", guest_index] if guest_index else []),
                         "--namespace-root", str(root),
                         "--host-settings", str(staging / "host-settings.toml")]
    assert not staging.exists()
    assert not (root / "config.toml").exists()
    assert not (root / "bin").exists()
    assert not (root / "data").exists()
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"), "--no-guest-download")
    assert result.returncode == 0, result.stderr
    platform = tmp_path / "explicit"
    (platform / "rootfs-tree").mkdir(parents=True)
    supplied = tmp_path / "supplied"
    selection = supplied / "share/guest-selection.json"
    selection.parent.mkdir(parents=True)
    selection.write_bytes(b'{"index": "prepared acquisition selection"}\n')
    acquisition_call = marker.read_bytes()
    result = run(str(bundle / "install.sh"), "--instance-dir", str(supplied), "--command-dir", str(supplied / "commands"),
                 "--platform-assets", str(platform), env=dict(os.environ, PACKAGE_GUEST_CALLS=str(marker)))
    assert result.returncode == 0, result.stderr
    assert (supplied / "share/rootfs-tree").resolve() == (platform / "rootfs-tree").resolve()
    assert selection.read_bytes() == b'{"index": "prepared acquisition selection"}\n'
    assert marker.read_bytes() == acquisition_call


def packaged_flow_token_recipe(package_inputs, tmp_path):
    skill = build_bundle(package_inputs, tmp_path) / "assets/skills/safeyolo"
    source = REPO / "cli/src/safeyolo/agent_context/skills/safeyolo"
    for relative in ("references/agent-api.md", "references/graph/triage-credential-guard.yaml",
                     "references/graph/triage-request-failing.yaml"):
        assert (skill / relative).read_bytes() == (source / relative).read_bytes()
    assert not (skill / "scripts/render_skill_graph.py").exists()
    reference = (skill / "references/agent-api.md").read_text()
    provision = reference.split("### Provision a read-all flow token\n", 1)[1]
    return provision.split("```sh\n", 1)[1].split("```", 1)[0]


def flow_token_environment(tmp_path):
    """Only host primitives are available; wrappers record real child argv."""
    tools = tmp_path / "product-tools"
    tools.mkdir()
    for name in ("mktemp", "od", "tr", "mv", "rm"):
        executable_path = shutil.which(name)
        assert executable_path is not None
        wrapper = tools / name
        wrapper.write_text('#!/bin/sh\nprintf "%s\\n" "$0" "$@" >> "$FLOW_RECIPE_ARGV"\n'
                           f'exec "{executable_path}" "$@"\n')
        wrapper.chmod(0o755)
    return dict(os.environ, PATH=str(tools), FLOW_RECIPE_ARGV=str(tmp_path / "argv"))


@pytest.mark.parametrize("package_inputs", ["shipped-skill"], indirect=True)
@pytest.mark.parametrize("custom_data", [False, True], ids=["default", "custom"])
def test_packaged_flow_token_creation_rotation_and_revocation_without_python(package_inputs, tmp_path, custom_data):
    recipe = packaged_flow_token_recipe(package_inputs, tmp_path)
    environment = flow_token_environment(tmp_path)
    environment.pop("flow_data_dir", None)
    environment["HOME"] = str(tmp_path / "operator")
    data = tmp_path / "custom data" if custom_data else Path(environment["HOME"]) / ".safeyolo/data"
    data.mkdir(parents=True, mode=0o700)
    if custom_data:
        environment["flow_data_dir"] = str(data)
    token = data / "flow_read_token"
    previous = None
    previous_inode = None
    for _ in range(2):
        result = run("/bin/sh", "-c", "umask 000\n" + recipe, env=environment)
        assert result.returncode == 0, result.stderr
        assert not result.stdout and not result.stderr
        metadata = token.lstat()
        assert stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o600
        contents = token.read_bytes()
        assert len(contents) == 65 and contents[-1:] == b"\n"
        assert all(byte in b"0123456789abcdef" for byte in contents[:-1])
        assert contents != previous and metadata.st_ino != previous_inode
        assert contents[:-1] not in (tmp_path / "argv").read_bytes()
        assert not list(data.glob(".flow_read_token.*"))
        previous, previous_inode = contents, metadata.st_ino
    reference = REPO / "cli/src/safeyolo/agent_context/skills/safeyolo/references/agent-api.md"
    revoke = reference.read_text().split("remove the file to revoke the credential:", 1)[1]
    revoke = revoke.split("```sh\n", 1)[1].split("```", 1)[0]
    result = run("/bin/sh", "-c", revoke, env=environment)
    assert result.returncode == 0 and not result.stdout and not token.exists()


@pytest.mark.parametrize("package_inputs", ["shipped-skill"], indirect=True)
@pytest.mark.parametrize("fault", ["random-error", "random-short", "rename-error", "directory"])
def test_packaged_flow_token_failure_preserves_original(package_inputs, tmp_path, fault):
    recipe = packaged_flow_token_recipe(package_inputs, tmp_path)
    environment = flow_token_environment(tmp_path)
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    environment["flow_data_dir"] = str(data)
    token = data / "flow_read_token"
    if fault == "directory":
        token.mkdir()
        original = token / "keep"
    else:
        original = token
    original.write_bytes(b"a" * 64 + b"\n")
    original.chmod(0o600)
    inode = original.stat().st_ino
    if fault != "directory":
        primitive = "mv" if fault == "rename-error" else "od"
        (Path(environment["PATH"]) / primitive).write_text(
            '#!/bin/sh\nprintf "%s\\n" "$0" >> "$FLOW_RECIPE_ARGV"\n'
            + ('printf "01\\n"\n' if primitive == "od" else "")
            + ("exit 0\n" if fault == "random-short" else "exit 73\n"),
        )
    result = run("/bin/sh", "-c", recipe, env=environment)
    assert result.returncode != 0
    assert not result.stdout
    assert original.read_bytes() == b"a" * 64 + b"\n" and original.stat().st_ino == inode
    assert stat.S_IMODE(original.stat().st_mode) == 0o600
    assert not list(data.glob(".flow_read_token.*"))
    if fault != "directory":
        assert primitive in (tmp_path / "argv").read_text()


@pytest.mark.parametrize("damage", ["missing", "checksum", "profile", "source", "mode"])
def test_producer_rejects_incomplete_or_different_guest_inputs(package_inputs, tmp_path, damage):
    guest = package_inputs[2]
    if damage == "missing":
        (guest / "safeyolo-guest.sha256").unlink()
    elif damage == "checksum":
        (guest / "safeyolo-guest").write_bytes((guest / "safeyolo-guest").read_bytes() + b"damaged")
    elif damage == "mode":
        (guest / "safeyolo-guest").chmod(0o644)
    else:
        receipt = guest / "safeyolo-guest.version"
        receipt.write_text(receipt.read_text().replace("debug", "production") if damage == "profile"
                           else receipt.read_text().replace(package_inputs[5], "b" * 40))
    result = run(*package_inputs[4], "--directory", str(tmp_path / "bundle"))
    assert result.returncode != 0
    assert "guest" in result.stderr.lower()
    assert not (tmp_path / "bundle").exists()


def test_producer_rejects_a_different_build_revision(package_inputs, tmp_path, monkeypatch):
    monkeypatch.setenv("SAFEYOLO_BUILD_REVISION", "b" * 40)
    result = run(*package_inputs[4], "--directory", str(tmp_path / "bundle"))
    assert result.returncode != 0
    assert "build revision differs from this source" in result.stderr
    assert not (tmp_path / "bundle").exists()


@pytest.mark.parametrize("damage", ["source", "profile"])
def test_producer_rejects_a_different_host_coord_identity(package_inputs, tmp_path, damage):
    coord = package_inputs[1] / "safeyolo-coord"
    revision = "b" * 40 if damage == "source" else package_inputs[5]
    profile = "production" if damage == "profile" else "debug"
    executable(coord, f"safeyolo-coord 0.1.0 commit={revision} profile={profile}")
    result = run(*package_inputs[4], "--directory", str(tmp_path / "bundle"))
    assert result.returncode != 0
    assert "host source/profile identities differ: safeyolo-coord" in result.stderr
    assert not (tmp_path / "bundle").exists()


def test_producer_rejects_script_substitution(package_inputs, tmp_path):
    proxy = package_inputs[1] / "safeyolo-proxy"
    proxy.write_text(f'#!/bin/sh\necho "safeyolo-proxy 0.1.0 commit={package_inputs[5]} profile=debug"\n')
    result = run(*package_inputs[4], "--directory", str(tmp_path / "bundle"))
    assert result.returncode != 0
    assert "not a" in result.stderr and "executable" in result.stderr


def test_missing_bundle_input_is_reported_before_fresh_root_changes(package_inputs, tmp_path):
    bundle = build_bundle(package_inputs, tmp_path)
    (bundle / "bin/safeyolo-proxy").unlink()
    root = tmp_path / "fresh"
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"), cwd=tmp_path)
    assert result.returncode != 0
    assert "required artifact is missing" in result.stderr and "safeyolo-proxy" in result.stderr
    assert not root.exists()


def test_installer_preserves_existing_instance(package_inputs, tmp_path):
    bundle = build_bundle(package_inputs, tmp_path)
    root = tmp_path / "existing"
    root.mkdir()
    (root / "config.toml").write_text("operator configuration\n")
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"))
    assert result.returncode != 0 and "fresh root" in result.stderr
    assert (root / "config.toml").read_text() == "operator configuration\n"
    assert not (root / "bin").exists()


def test_fresh_install_preserves_prepared_platform_inputs(package_inputs, tmp_path):
    bundle = build_bundle(package_inputs, tmp_path)
    root = tmp_path / "prepared"
    (root / "share").mkdir(parents=True)
    image = root / "share/Image"
    image.write_bytes(b"prepared boot input")
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"), "--no-guest-download", cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert image.read_bytes() == b"prepared boot input"
    assert (root / "LICENSE").read_bytes() == (bundle / "LICENSE").read_bytes()
    # Preserve the retired wheel fixture's sudo/helper byte and mode checks
    # through the native package consumed outside the source checkout.
    sudo = root / "assets/guest/guest-sudo"
    assert sudo.read_bytes() == (package_inputs[0] / "guest/rootfs/safeyolo-sudo").read_bytes()
    assert sudo.stat().st_mode & 0o777 == 0o755
    helper = root / "assets/guest/safeyolo-guest"
    assert helper.read_bytes() == (package_inputs[2] / "safeyolo-guest").read_bytes()
    assert helper.stat().st_mode & 0o777 == 0o755
    # The Codex setup script loads this adjacent command at agent preparation.
    assert (root / "assets/contrib/codex-command.sh").read_bytes() == (
        REPO / "contrib/codex-command.sh"
    ).read_bytes()
    skill_source = REPO / "cli/src/safeyolo/agent_context/skills"
    for name, relative in (
        ("safeyolo-lab-controller", "scripts/prepare-nested.sh"),
        ("operator-ux", "SKILL.md"),
        ("operator-ux", "agents/openai.yaml"),
        ("operator-ux", "LICENSE"),
        ("safeyolo-factory", "SKILL.md"),
        ("job-authoring", "SKILL.md"),
        ("job-authoring", "references/walkthrough.md"),
        ("job-authoring", "references/engines.md"),
        ("job-authoring", "scripts/prepare.py"),
        ("safeyolo-commission", "SKILL.md"),
        ("safeyolo-commission", "references/discovery.md"),
        ("safeyolo-commission", "references/movie-trial.md"),
        ("safeyolo-commission", "references/adoption.md"),
        ("safeyolo-commission", "references/evolution.md"),
        ("safeyolo-commission", "references/operations.md"),
        ("safeyolo-commission", "examples/website-role.toml"),
        ("safeyolo-commission", "examples/website-role.md"),
        ("harness-authoring", "SKILL.md"),
        ("harness-authoring", "references/contract.md"),
        ("harness-authoring", "references/qualification.md"),
        ("harness-authoring", "scripts/qualify.py"),
    ):
        assert (root / "assets/skills" / name / relative).read_bytes() == (
            skill_source / name / relative
        ).read_bytes()


@pytest.mark.parametrize("from_source", [False, True], ids=["bundle", "source"])
def test_install_discovers_command_in_fresh_shell_without_selection_overrides(package_inputs, tmp_path, from_source):
    bundle = build_bundle(package_inputs, tmp_path)
    home = tmp_path / "operator"
    commands = home / ".local/bin"
    if from_source:
        # A conventional PATH directory may itself be an operator symlink.
        actual_commands = tmp_path / "command-files"
        actual_commands.mkdir()
        commands.parent.mkdir(parents=True)
        commands.symlink_to(actual_commands, target_is_directory=True)
    else:
        commands.mkdir(parents=True)
    root = home / ".safeyolo"
    environment = dict(os.environ, HOME=str(home), PATH=f"{commands}:/usr/local/bin:/usr/bin:/bin")
    for key in ("SAFEYOLO_CONFIG_DIR", "SAFEYOLO_HOME", "SAFEYOLO_NATIVE_CONFIG_PATH", "BASH_ENV"):
        environment.pop(key, None)
    entry = bundle / "install.sh"
    arguments = []
    if from_source:
        entry = package_inputs[0] / "install.sh"
        shutil.copy2(REPO / "install.sh", entry)
        arguments = ["--bundle", str(bundle)]
    result = run(str(entry), "--instance-dir", str(root), *arguments, env=environment)
    assert result.returncode == 0, result.stderr
    assert (commands / "safeyolo-troubleshoot").resolve(strict=True) == root / "bin/safeyolo-troubleshoot"
    assert (commands / "safeyolo").is_symlink()
    assert (commands / "safeyolo").resolve() == root / "bin/safeyolo"
    shell = run("/bin/bash", "--noprofile", "--norc", "-c",
                "command -v safeyolo; safeyolo --version", env=environment)
    assert shell.returncode == 0, shell.stderr
    assert shell.stdout.splitlines() == [
        str(commands / "safeyolo"),
        f"safeyolo 0.1.0 commit={package_inputs[5]} profile=debug",
    ]


@pytest.mark.parametrize("kind", ["file", "symlink", "directory"])
def test_install_preserves_unrelated_command_and_instance_state(package_inputs, tmp_path, kind):
    bundle = build_bundle(package_inputs, tmp_path)
    home = tmp_path / "operator"
    commands = home / ".local/bin"
    commands.mkdir(parents=True)
    unrelated = commands / "safeyolo"
    target = tmp_path / "unrelated-command"
    target.write_text("operator-owned command")
    if kind == "symlink":
        unrelated.symlink_to(target)
    elif kind == "directory":
        unrelated.mkdir()
        (unrelated / "marker").write_text("operator-owned directory")
    else:
        unrelated.write_text("operator-owned command")
        unrelated.chmod(0o755)
    root = home / ".safeyolo"
    (root / "share").mkdir(parents=True)
    boot = root / "share/prepared-image"
    boot.write_bytes(b"retained prepared boot input")
    environment = dict(os.environ, HOME=str(home), PATH=f"{commands}:/usr/local/bin:/usr/bin:/bin")
    environment.pop("BASH_ENV", None)
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), env=environment)
    assert result.returncode != 0
    assert f"Existing command {unrelated} was preserved" in result.stderr
    assert not (root / "config.toml").exists() and not (root / "bin").exists()
    assert boot.read_bytes() == b"retained prepared boot input"
    assert target.read_text() == "operator-owned command"
    if kind == "directory":
        assert (unrelated / "marker").read_text() == "operator-owned directory"
    else:
        assert unrelated.read_text() == "operator-owned command"


@pytest.mark.parametrize("with_cache_paths", [False, True])
def test_platform_install_stages_cache_paths_without_changing_prepared_tree(package_inputs, tmp_path, with_cache_paths):
    bundle = build_bundle(package_inputs, tmp_path)
    platform = tmp_path / "platform"
    tree = platform / "rootfs-tree"
    tree.mkdir(parents=True)
    (tree / "prepared-input").write_bytes(b"unchanged rootfs input")
    cache_paths = "/var/cache/apt\n/var/cache/apk\n"
    if with_cache_paths:
        (platform / "cache-paths.txt").write_text(cache_paths)
    root = tmp_path / "installed"
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"), "--platform-assets", str(platform))
    assert result.returncode == 0, result.stderr
    assert (root / "share/rootfs-tree").is_symlink()
    assert (root / "share/rootfs-tree").resolve() == tree.resolve()
    assert (tree / "prepared-input").read_bytes() == b"unchanged rootfs input"
    installed_caches = root / "share/cache-paths.txt"
    if with_cache_paths:
        assert installed_caches.read_text() == cache_paths
    else:
        assert not installed_caches.exists()


@pytest.mark.parametrize("grant_status", [0, 37])
def test_installer_grants_final_runtime_access_before_publishing_config(package_inputs, tmp_path, grant_status):
    bundle = build_bundle(package_inputs, tmp_path)
    root = tmp_path / "private-instance"
    marker = tmp_path / "granted-runtime"
    grant = tmp_path / "grant-access"
    grant.write_text(
        f"#!{os.sys.executable}\nimport pathlib, sys, tomllib\n"
        "config = pathlib.Path(sys.argv[2]) / 'config.toml'\n"
        "runtime = pathlib.Path(tomllib.loads(config.read_text())['linux']['runsc'])\n"
        "root = runtime.parent.parent\n"
        "assert not (root / 'config.toml').exists()\n"
        "assert all((runtime.parent / name).is_file() for name in "
        "('runsc', 'gvisor-bin/gvisor-sentry-prewarmer', 'gvisor-bin/gvisor_sentry', "
        "'gvisor-bin/runsc-fd-parking', 'gvisor-bin/gvisor-proc-umounter'))\n"
        f"pathlib.Path({str(marker)!r}).write_text(str(runtime))\n"
        f"raise SystemExit({grant_status})\n",
    )
    grant.chmod(0o700)
    result = run(str(bundle / "install.sh"), "--instance-dir", str(root), "--command-dir", str(root / "commands"),
                 env={**os.environ, "PACKAGE_RUNTIME_ACCESS_CLI": str(grant)}, input="", umask=0o077)
    assert result.returncode == grant_status, result.stderr
    assert marker.read_text() == str(root / "libexec/runsc")
    assert (root / "libexec/runsc").is_file()
    assert (root / "config.toml").exists() == (grant_status == 0)
    assert (root / "commands/safeyolo").is_symlink() == (grant_status == 0)


# Python saves CI debug metadata only; production uses the shell producer.

def test_component_settings_survive_artifact_json_roundtrip(monkeypatch):
    monkeypatch.setattr(builder, "output", lambda *args, **kwargs: "rustc pinned")
    monkeypatch.setenv("CARGO_TARGET_DIR", "/different/target/cache")
    settings = builder.proxy_settings("debug")
    assert settings == json.loads(json.dumps(settings))
    assert "CARGO_TARGET_DIR" not in settings["environment"]


def test_runtime_verification_rejects_test_and_script_outputs(tmp_path):
    binary = tmp_path / "safeyolo-proxy"
    binary.write_text("#!/bin/sh\nprintf 'safeyolo-proxy fake'\n")
    binary.chmod(0o755)
    with pytest.raises(ValueError, match="host runtime"):
        builder.verify_proxy(binary, "debug")




def test_source_installer_runs_native_bundle_without_python_or_uv(tmp_path, package_inputs, monkeypatch):
    bundle = build_bundle(package_inputs, tmp_path)
    entry = package_inputs[0] / 'install.sh'
    shutil.copy2(REPO / 'install.sh', entry)
    canaries = tmp_path / 'canaries'
    canaries.mkdir()
    marker = tmp_path / 'python-fallback'
    for name in ('python', 'python3', 'uv', 'pip'):
        path = canaries / name
        path.write_text(f'#!/bin/sh\ntouch "{marker}"\nexit 99\n')
        path.chmod(0o755)
    # BASH_ENV may add mise's global commands; put canaries first after it.
    activation = tmp_path / 'activation.sh'
    activation.write_text('export PATH="$INSTALL_CANARIES:$PATH"\n')
    monkeypatch.setenv('BASH_ENV', str(activation))
    monkeypatch.setenv('INSTALL_CANARIES', str(canaries))
    monkeypatch.setenv('PATH', f'{canaries}:{os.environ["PATH"]}')
    root = tmp_path / 'selected root'
    result = run(str(entry), '--instance-dir', str(root), '--command-dir', str(root / 'commands'), '--bundle', str(bundle), cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert (root / 'bin/safeyolo').read_bytes().startswith(b'\x7fELF')
    assert (root / 'package-info').read_bytes() == (bundle / 'package-info').read_bytes()
    assert (root / 'config.toml').exists()
    assert not marker.exists()
    assert not list(root.rglob('*.whl'))
    # Challenge the same detector with a disposable hidden-fallback fixture.
    fallback = tmp_path / 'hidden-fallback.sh'
    fallback.write_text('#!/bin/bash\nexec python3 -c "print(123)"\n')
    fallback.chmod(0o755)
    control = run(str(fallback), cwd=tmp_path)
    assert control.returncode == 99
    assert marker.exists()


def test_source_installer_preserves_missing_artifact_error_and_fresh_root(tmp_path, package_inputs):
    bundle = build_bundle(package_inputs, tmp_path)
    entry = package_inputs[0] / 'install.sh'
    shutil.copy2(REPO / 'install.sh', entry)
    (bundle / 'bin/safeyolo-proxy').unlink()
    root = tmp_path / 'fresh'
    result = run(str(entry), '--instance-dir', str(root), '--command-dir', str(root / 'commands'), '--bundle', str(bundle))
    assert result.returncode != 0
    assert 'required artifact is missing' in result.stderr and 'safeyolo-proxy' in result.stderr
    assert not root.exists()


@pytest.mark.parametrize("guest_input", ["default", "offline", "proxy", "bad-checksum"])
def test_installed_package_wrapper_selects_the_archive_installer_without_source_fallback(tmp_path, guest_input):
    """Stop at the real shell caller boundary; no synthetic runtime is claimed."""
    repository = tmp_path / "test-driver"
    scripts = repository / "tests/blackbox"
    scripts.mkdir(parents=True)
    shutil.copy2(REPO / "tests/blackbox/run-installed-package.sh", scripts)
    (repository / "scripts").mkdir()
    shutil.copy2(REPO / "scripts/native_package.sh", repository / "scripts")
    bundle = tmp_path / "host-bundle"
    bundle.mkdir()
    calls = tmp_path / "installer-arguments"
    installer = bundle / "install.sh"
    installer.write_text('#!/bin/bash\nprintf "%s\\n" "$@" > "$INSTALLER_CALLS"\nexit 42\n')
    installer.chmod(0o755)
    archive = tmp_path / "host package.tar.gz"
    with tarfile.open(archive, "w:gz") as stream:
        stream.add(bundle, arcname="host-bundle")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    home = tmp_path / "owned-home"
    home.mkdir()
    env = {**os.environ, "HOME": str(home), "INSTALLER_CALLS": str(calls),
           "SAFEYOLO_BLACKBOX_ARTIFACTS_DIR": str(tmp_path / "reports")}
    options = ["--package", str(archive), "--sha256", "0" * 64 if guest_input == "bad-checksum" else digest]
    if guest_input == "offline":
        options += ["--platform-assets", str(tmp_path / "offline guest")]
    elif guest_input == "proxy":
        options += ["--no-guest-download"]
    result = run(str(scripts / "run-installed-package.sh"), *options, cwd=tmp_path, env=env)
    if guest_input == "bad-checksum":
        assert result.returncode == 1 and "Host archive checksum differs" in result.stderr
        assert not calls.exists()
        assert not list(home.glob("*/archive"))
    else:
        assert result.returncode == 42, result.stdout + result.stderr
        arguments = calls.read_text().splitlines()
        root = Path(arguments[arguments.index("--instance-dir") + 1])
        assert root.parent.parent == home
        assert arguments[:4] == ["--instance-dir", str(root), "--command-dir", str(root / "commands")]
        assert arguments[4:] == options[4:]
        assert f"sha256:{digest}" in result.stdout
