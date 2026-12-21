"""Exercise Image-addressed kernel assets with real ARM64 DWARF and OCI transport."""

import hashlib
import io
import json
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from guest.kernel_assets import retain
from tests import test_guest_acquisition as acquisition
from tests.test_guest_acquisition import (
    PREFIX,
    descriptor,
    digest,
    release,
)

# Register the same maintained registry and native CLI fixtures in this module.
native_cli = acquisition.native_cli
registry = acquisition.registry


@pytest.fixture
def analysis(tmp_path, monkeypatch):
    for program in ("aarch64-linux-gnu-gcc", "aarch64-linux-gnu-readelf", "aarch64-linux-gnu-nm"):
        if not shutil.which(program):
            pytest.skip("the maintained ARM64 cross-toolchain is required")
    source = tmp_path / "build"
    (source / "arch/arm64/boot").mkdir(parents=True)
    (source / "arch/arm64/boot/Image").write_bytes(b"controlled Image subject")
    probe = source / "kernel-probe.c"
    probe.write_text("int kernel_probe(int x) { return x + 3; }\nvoid _start(void) { kernel_probe(2); }\n")
    subprocess.run(["aarch64-linux-gnu-gcc", "-g", "-nostdlib", "-Wl,-e,_start",
                    "-o", str(source / "vmlinux"), str(probe)], check=True, capture_output=True)
    symbols = subprocess.check_output(["aarch64-linux-gnu-nm", "-n", str(source / "vmlinux")], text=True)
    (source / "System.map").write_text(symbols)
    address = next(line.split()[0] for line in symbols.splitlines() if line.endswith(" kernel_probe"))
    (source / ".config").write_text("CONFIG_DEBUG_INFO=y\nCONFIG_KALLSYMS=y\n# CONFIG_KFENCE is not set\nCONFIG_KEXEC_FILE=y\nCONFIG_CRASH_DUMP=y\nCONFIG_PROC_VMCORE=y\n")
    tarball = tmp_path / "source.tar.xz"
    with tarfile.open(tarball, "w:xz") as archive:
        archive.add(probe, arcname="kernel-probe.c")
    output = tmp_path / "output"
    provenance = output / "provenance"
    provenance.mkdir(parents=True)
    (provenance / "kernel-inputs.json").write_text(json.dumps({"tools": {"kernel": {
        "version": "controlled-ARM64-probe", "sha256": hashlib.sha256(tarball.read_bytes()).hexdigest()
    }}}))
    (provenance / "kernel-verification.json").write_text('{"kind":"controlled source input"}')
    (provenance / "kernel-builder.txt").write_text(subprocess.check_output(
        ["aarch64-linux-gnu-gcc", "--version"], text=True))
    for key in ("KBUILD_BUILD_TIMESTAMP", "KBUILD_BUILD_USER", "KBUILD_BUILD_HOST"):
        monkeypatch.setenv(key, "controlled probe")
    retain(source, tarball, output)
    assets = output / "kernel-analysis"
    subject = json.loads((assets / "manifest.json").read_text())["image_sha256"]
    return assets, subject, "0x" + address


def invoke(binary, tmp_path, *arguments, environment=None, timeout=30):
    return subprocess.run([str(binary), "--instance-dir", str(tmp_path / "instance"),
                           "guest", "kernel-assets", *map(str, arguments)],
                          capture_output=True, text=True, env=environment, timeout=timeout)


def test_recorded_image_survives_installed_replacement_and_resolves_arm64_source(native_cli, analysis, tmp_path):
    assets, subject, address = analysis
    record = tmp_path / "snapshot.json"
    record.write_text(json.dumps({"schema": 4, "kernelSHA256": subject.removeprefix("sha256:")}))
    current = tmp_path / "instance/share"
    current.mkdir(parents=True)
    (current / "Image").write_bytes(b"replacement installed Image")
    result = invoke(native_cli, tmp_path, "--snapshot-metadata", record, "--assets", assets,
                    "--address", address, "--kaslr-offset", "0x0", "--addr2line", "aarch64-linux-gnu-addr2line")
    assert result.returncode == 0, result.stderr
    assert "kernel_probe" in result.stdout and "kernel-probe.c:1" in result.stdout
    assert subject in result.stdout and "KFENCE=false" in result.stdout
    structured = invoke(native_cli, tmp_path, "--image-sha256", subject, "--assets", assets, "--json")
    assert structured.returncode == 0, structured.stderr
    support = json.loads(structured.stdout)
    assert support["image_sha256"] == subject
    assert support["support"]["kexec_file"] is True
    assert support["support"]["kexec"] is False
    assert support["support"]["proc_vmcore"] is True


@pytest.mark.parametrize("file", ["Image", "vmlinux", "System.map", "config", "source.tar.xz", "inputs.json"])
def test_corrupt_analysis_files_refuse_resolution(native_cli, analysis, tmp_path, file):
    assets, subject, address = analysis
    with (assets / file).open("ab") as stream:
        stream.write(b"corrupt")
    result = invoke(native_cli, tmp_path, "--image-sha256", subject, "--assets", assets,
                    "--address", address, "--kaslr-offset", "0x0")
    assert result.returncode != 0 and "integrity" in result.stderr
    assert "kernel_probe" not in result.stdout


def test_mismatched_subject_and_missing_relocation_are_limits(native_cli, analysis, tmp_path):
    assets, subject, address = analysis
    wrong = invoke(native_cli, tmp_path, "--image-sha256", "sha256:" + "b" * 64, "--assets", assets)
    assert wrong.returncode != 0 and "recorded subject" in wrong.stderr
    unknown_offset = invoke(native_cli, tmp_path, "--image-sha256", subject, "--assets", assets, "--address", address)
    assert unknown_offset.returncode != 0 and "no relocation is guessed" in unknown_offset.stderr
    unresolved = invoke(native_cli, tmp_path, "--image-sha256", subject, "--assets", assets,
                        "--address", "0xffff000000000001", "--kaslr-offset", "0x0",
                        "--addr2line", "aarch64-linux-gnu-addr2line")
    assert unresolved.returncode != 0 and "resolution unavailable" in unresolved.stderr


def published_analysis(assets, subject):
    bundle = io.BytesIO()
    with tarfile.open(fileobj=bundle, mode="w") as archive:
        for file in sorted(assets.iterdir()):
            archive.add(file, arcname="./" + file.name)
    payload = subprocess.run(["zstd", "-q", "-c"], input=bundle.getvalue(), capture_output=True, check=True).stdout
    def edit(child):
        child["annotations"]["dev.safeyolo.guest.kernel-image"] = subject
        child["layers"].append(descriptor(payload, "application/vnd.safeyolo.kernel-analysis.v1.tar+zstd"))
    contents = release(b"ordinary guest archive is not downloaded", edit_child=edit, platforms=(("darwin", "arm64"),))
    child = next(value for key, value in contents.items() if key.startswith("manifests/sha256:"))
    contents["manifests/kernel-" + subject.removeprefix("sha256:")] = child
    contents["blobs/" + digest(payload)] = payload
    return contents, payload


def test_image_lookup_acquires_only_analysis_then_reuses_offline_cache(native_cli, registry, analysis, tmp_path):
    contents, requests, _faults, environment = registry
    assets, subject, _address = analysis
    published, payload = published_analysis(assets, subject)
    contents.update(published)
    store = tmp_path / "store"
    result = invoke(native_cli, tmp_path, "--image-sha256", subject, "--store", store, "--json", environment=environment)
    assert result.returncode == 0, result.stderr
    obtained = Path(json.loads(result.stdout)["assets"])
    assert (obtained / "vmlinux").read_bytes() == (assets / "vmlinux").read_bytes()
    assert PREFIX + "blobs/" + digest(payload) in requests
    assert not any("compat-v1" in path or digest(b"ordinary guest archive is not downloaded") in path for path in requests)
    requests.clear()
    contents.clear()
    cached = invoke(native_cli, tmp_path, "--image-sha256", subject, "--store", store, environment=environment)
    assert cached.returncode == 0, cached.stderr
    assert requests == []
    (obtained / "System.map").write_text("corrupt cache")
    corrupted = invoke(native_cli, tmp_path, "--image-sha256", subject, "--store", store, environment=environment)
    assert corrupted.returncode != 0 and "integrity" in corrupted.stderr
    assert requests == []


def test_unknown_image_reports_unavailable_without_current_guest_fallback(native_cli, registry, tmp_path):
    _contents, requests, _faults, environment = registry
    result = invoke(native_cli, tmp_path, "--image-sha256", "sha256:" + "c" * 64,
                    "--store", tmp_path / "store", environment=environment)
    assert result.returncode != 0 and "assets unavailable" in result.stderr
    assert not any("compat-v1" in path for path in requests)


def test_interrupted_analysis_download_keeps_verified_metadata_without_partial_assets(
    native_cli, registry, analysis, tmp_path,
):
    import signal

    contents, _requests, faults, environment = registry
    assets, subject, _address = analysis
    published, payload = published_analysis(assets, subject)
    contents.update(published)
    faults["pause"] = "blobs/" + digest(payload)
    store = tmp_path / "store"
    process = subprocess.Popen([str(native_cli), "guest", "kernel-assets", "--image-sha256", subject,
                                "--store", str(store)], env=environment, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    try:
        assert faults["entered"].wait(10), "consumer never requested the analysis archive"
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=10)
        assert process.returncode != 0 and "interrupted" in stderr
        assert "verified for" not in stdout
        assert not (store / "blobs/sha256" / digest(payload).removeprefix("sha256:")).exists()
        retained = store / "kernel-analysis" / subject.removeprefix("sha256:")
        assert (retained / "publication.json").is_file()
        assert not (retained / "assets").exists()
    finally:
        faults["resume"].set()
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=10)


def test_kernel_assets_help_exposes_the_recorded_subject_and_resolution(native_cli, tmp_path):
    help_result = invoke(native_cli, tmp_path, "--help")
    assert help_result.returncode == 0
    assert "--snapshot-metadata" in help_result.stdout
    assert "--kaslr-offset" in help_result.stdout
    assert "--assets" in help_result.stdout
    guest_help = subprocess.run([str(native_cli), "guest", "--help"], capture_output=True, text=True)
    assert guest_help.returncode == 0 and "kernel-assets" in guest_help.stdout


def test_missing_cached_manifest_recovers_the_pinned_publication(native_cli, registry, analysis, tmp_path):
    contents, requests, _faults, environment = registry
    assets, subject, _address = analysis
    published, _payload = published_analysis(assets, subject)
    contents.update(published)
    store = tmp_path / "store"
    first = invoke(native_cli, tmp_path, "--image-sha256", subject, "--store", store, "--json", environment=environment)
    assert first.returncode == 0, first.stderr
    shutil.rmtree(Path(json.loads(first.stdout)["assets"]))
    receipt = json.loads((store / "kernel-analysis" / subject.removeprefix("sha256:") / "publication.json").read_text())
    (store / "blobs/sha256" / receipt["digest"].removeprefix("sha256:")).unlink()
    requests.clear()
    recovered = invoke(native_cli, tmp_path, "--image-sha256", subject, "--store", store, environment=environment)
    assert recovered.returncode == 0, recovered.stderr
    assert PREFIX + "manifests/" + receipt["digest"] in requests
    assert not any("/manifests/kernel-" in request for request in requests)
