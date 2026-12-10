"""Exercise the maintained archive producer and actual ORAS publication boundary."""

import hashlib
import io
import json
import os
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
from pathlib import Path

import certifi
import pytest
import yaml

from scripts import prepare_guest_transport_fixture
from tests import test_kernel_analysis as kernel_tests
from tests.blackbox.registry_fixture import distribution_registry

ROOT = Path(__file__).resolve().parents[1]
REVISION = "a" * 40
BASE = "docker.io/library/debian@sha256:" + "b" * 64
analysis = kernel_tests.analysis
analysis_registry = kernel_tests.registry
native_cli = kernel_tests.native_cli


def run(*args, **kwargs):
    return subprocess.run(args, capture_output=True, text=True, **kwargs)


def test_verifier_consumers_build_only_the_shared_oci_component():
    builds = []
    for name in ("guest-oci", "installed-arm64", "ci"):
        workflow = yaml.safe_load((ROOT / f".github/workflows/{name}.yml").read_text())
        builds.extend(step["run"] for job in workflow["jobs"].values() for step in job.get("steps", [])
                      if "--example verify_guest_oci" in step.get("run", ""))
    assert len(builds) == 6
    assert all("-p safeyolo-guest-oci --example verify_guest_oci" in command for command in builds)


@pytest.fixture
def archive_tools():
    if not all(shutil.which(tool) for tool in ("tar", "zstd", "sudo")):
        pytest.skip("GNU tar, zstd and guest sudo are required")
    if run("sudo", "-n", "true").returncode:
        pytest.skip("guest sudo is unavailable")
    assert "GNU tar" in run("tar", "--version").stdout, "put GNU tar on PATH for archive fixtures"


@pytest.fixture
def publisher_tools():
    oras = os.environ.get("ORAS", shutil.which("oras"))
    verifier = os.environ.get("GUEST_OCI_VERIFIER")
    if not oras or not verifier:
        pytest.skip("set ORAS and GUEST_OCI_VERIFIER to the retained publisher tools")
    assert run(oras, "manifest", "index", "create", "--help").returncode == 0
    assert Path(verifier).is_file()
    return oras, verifier


def archive(platform, source, destination):
    result = run(str(ROOT / "guest/archive-default.sh"), platform, str(source), str(destination))
    assert result.returncode == 0, result.stderr
    metrics = dict(field.split("=", 1) for field in result.stdout.split()[1:])
    assert int(metrics["archive_bytes"]) == (destination / "guest.tar.zst").stat().st_size
    files = ["rootfs-tree", "cache-paths.txt"] if platform.startswith("linux/") else [
        "Image", "initramfs.cpio.gz", "rootfs-base.ext4",
    ]
    if (source / "build-inputs.json").exists():
        files.append("build-inputs.json")
    paths = [str(source / name) for name in files]
    for field, options in (("apparent_bytes", ["--apparent-size"]), ("allocated_bytes", [])):
        measured = run("sudo", "-n", shutil.which("du"), "-sc", "-B1", *options, "--", *paths)
        assert measured.returncode == 0, measured.stderr
        assert int(metrics[field]) == int(measured.stdout.splitlines()[-1].split()[0])
    return destination / "guest.tar.zst"


@pytest.fixture
def built(tmp_path, archive_tools):
    source = tmp_path / "built"
    source.mkdir()
    (source / "rootfs-tree/etc").mkdir(parents=True)
    (source / "rootfs-tree/etc/os-release").write_text("ID=debian\n")
    (source / "build-base.txt").write_text(BASE + "\n")
    tree = source / "rootfs-tree"
    tree.mkdir(mode=0o751, exist_ok=True)
    (tree / "command").write_text("guest command\n")
    (tree / "command").chmod(0o751)
    (tree / "private").write_text("private\n")
    (tree / "private").chmod(0o600)
    (tree / "symbolic").symlink_to("command")
    os.link(tree / "command", tree / "hard")
    (source / "cache-paths.txt").write_text("/var/cache/apt\n/var/lib/apt/lists\n")
    (source / "Image").write_bytes(b"kernel fixture")
    (source / "initramfs.cpio.gz").write_bytes(b"initramfs fixture")
    with (source / "rootfs-base.ext4").open("wb") as image:
        image.seek(1024 * 1024 - 1)
        image.write(b"x")
    return source


def test_archive_preserves_numeric_owners_modes_links_and_cache_paths(tmp_path, built):
    # Only a few KiB of metadata fixtures use /tmp. SafeYolo's persistent 9p
    # mounts report the caller's UID even after chown; the guest filesystem
    # preserves numeric ownership. Archives and all publisher data stay on disk.
    with tempfile.TemporaryDirectory(prefix="guest-oci-owners-") as temporary:
        source = Path(temporary) / "built"
        source.mkdir()
        tree = source / "rootfs-tree"
        shutil.copytree(built / "rootfs-tree", tree, symlinks=True)
        (tree / "hard").unlink()
        os.link(tree / "command", tree / "hard")
        for file in ("cache-paths.txt", "build-base.txt"):
            shutil.copyfile(built / file, source / file)
        linux_metadata = []
        if sys.platform == "linux":
            # The release builds on Linux. Mac publisher fixtures use synthetic
            # inputs; Homebrew GNU tar cannot retain Linux ACLs and xattrs.
            private = tree / "private"
            os.setxattr(private, "user.safeyolo.fixture", b"guest metadata")
            # Linux POSIX ACL version 2: owner, named user, group, mask, other.
            acl = struct.pack("<I", 2) + b"".join(
                struct.pack("<HHI", tag, permissions, uid) for tag, permissions, uid in (
                    (1, 6, 0xFFFFFFFF), (2, 4, 100001), (4, 0, 0xFFFFFFFF),
                    (16, 0, 0xFFFFFFFF), (32, 0, 0xFFFFFFFF),
                )
            )
            os.setxattr(private, "system.posix_acl_access", acl)
            linux_metadata = ["--acls", "--xattrs", "--xattrs-include=*"]
        extracted = Path(temporary) / "extracted"
        extracted.mkdir()
        assert run("sudo", "-n", "chown", "-Rh", "100000:100000", str(tree)).returncode == 0
        assert tree.stat().st_uid == 100000
        try:
            output = archive("linux/arm64", source, tmp_path / "archive")
            result = run("sudo", "-n", shutil.which("tar"), "--zstd", *linux_metadata,
                         "--numeric-owner", "--same-owner", "--same-permissions",
                         "-xf", str(output), "-C", str(extracted))
            assert result.returncode == 0, result.stderr
            for file in ("rootfs-tree", "rootfs-tree/command", "rootfs-tree/private", "rootfs-tree/symbolic"):
                assert (extracted / file).lstat().st_uid == 100000
                assert (extracted / file).lstat().st_gid == 100000
            assert (extracted / "rootfs-tree/command").stat().st_mode & 0o777 == 0o751
            assert (extracted / "rootfs-tree/private").stat().st_mode & 0o777 == 0o600
            if sys.platform == "linux":
                private = extracted / "rootfs-tree/private"
                attributes = run("sudo", "-n", sys.executable, "-c",
                                 "import json, os, sys; print(json.dumps([os.getxattr(sys.argv[1], name).hex() "
                                 "for name in ('user.safeyolo.fixture', 'system.posix_acl_access')]))", str(private))
                assert attributes.returncode == 0, attributes.stderr
                assert json.loads(attributes.stdout) == [b"guest metadata".hex(), acl.hex()]
            assert (extracted / "rootfs-tree/symbolic").readlink() == Path("command")
            assert (extracted / "rootfs-tree/command").stat().st_ino == (extracted / "rootfs-tree/hard").stat().st_ino
            assert (extracted / "cache-paths.txt").read_bytes() == (built / "cache-paths.txt").read_bytes()
            assert sorted(path.name for path in extracted.iterdir()) == ["cache-paths.txt", "rootfs-tree"]
            first = output.read_bytes()
            assert archive("linux/arm64", source, tmp_path / "retry").read_bytes() == first
        finally:
            for directory in (tree, extracted):
                assert run("sudo", "-n", "chown", "-Rh", f"{os.getuid()}:{os.getgid()}", str(directory)).returncode == 0


def test_archive_contains_finished_mac_files(tmp_path, built):
    output = archive("darwin/arm64", built, tmp_path / "archive")
    extracted = tmp_path / "extracted"
    extracted.mkdir()
    assert run("tar", "--zstd", "-xf", str(output), "-C", str(extracted)).returncode == 0
    image = extracted / "rootfs-base.ext4"
    assert image.read_bytes() == (built / "rootfs-base.ext4").read_bytes()
    assert sorted(path.name for path in extracted.iterdir()) == ["Image", "initramfs.cpio.gz", "rootfs-base.ext4"]
    assert output.stat().st_size < 8192


def test_mac_profile_export_aligns_ext4_and_preserves_it_in_archive(tmp_path, built):
    if sys.platform != "linux" or not all(shutil.which(tool) for tool in ("mkfs.ext4", "e2fsck", "debugfs")):
        pytest.skip("Linux e2fsprogs is required for the real profile export")
    (built / "build-inputs.json").write_text(json.dumps({"architecture": "arm64", "output_kind": "tree"}))
    # Make the old sizing expression end within a disk sector on this filesystem.
    command = built / "rootfs-tree/command"
    tree_bytes = int(run("du", "-sx", "--apparent-size", "-B1", str(built / "rootfs-tree")).stdout.split()[0])
    if (tree_bytes + tree_bytes // 4) % 512 == 0:
        command.write_text(command.read_text() + "x")
        tree_bytes += 1
    minimum_bytes = tree_bytes + tree_bytes // 4 + 512 * 1024 * 1024
    assert minimum_bytes % 512 != 0

    exported = tmp_path / "exported"
    result = run(str(ROOT / "guest/export-profile.sh"), "--build", str(built),
                 "--platform", "darwin/arm64", "--output", str(exported), "--kernel-assets", str(built))
    assert result.returncode == 0, result.stderr
    image = exported / "rootfs-base.ext4"
    assert image.stat().st_size % 512 == 0
    with image.open("rb") as stream:
        stream.seek(1024)
        superblock = stream.read(1024)
    assert struct.unpack_from("<H", superblock, 56)[0] == 0xEF53
    block_bytes = 1024 << struct.unpack_from("<I", superblock, 24)[0]
    block_count = struct.unpack_from("<I", superblock, 4)[0]
    assert block_bytes == 4096
    assert image.stat().st_size % block_bytes == 0
    assert 0 < block_count * block_bytes <= image.stat().st_size
    assert minimum_bytes <= image.stat().st_size < minimum_bytes + block_bytes
    checked = run("e2fsck", "-fn", str(image))
    assert checked.returncode == 0, checked.stdout + checked.stderr
    content = run("debugfs", "-R", "cat /command", str(image))
    assert content.returncode == 0 and content.stdout == command.read_text()

    output = archive("darwin/arm64", exported, tmp_path / "archive")
    extracted = tmp_path / "extracted"
    extracted.mkdir()
    assert run("tar", "--zstd", "--sparse", "-xf", str(output), "-C", str(extracted)).returncode == 0
    assert sorted(path.name for path in extracted.iterdir()) == [
        "Image", "build-inputs.json", "initramfs.cpio.gz", "rootfs-base.ext4",
    ]
    for name in ("Image", "initramfs.cpio.gz", "build-inputs.json", "rootfs-base.ext4"):
        with (exported / name).open("rb") as before, (extracted / name).open("rb") as after:
            assert hashlib.file_digest(before, "sha256").digest() == hashlib.file_digest(after, "sha256").digest()
    assert (extracted / "rootfs-base.ext4").stat().st_size == image.stat().st_size


def test_sparse_map_on_a_filesystem_reporting_holes(tmp_path, built):
    image = built / "rootfs-base.ext4"
    if image.stat().st_blocks * 512 >= image.stat().st_size // 4:
        pytest.skip("filesystem reports sparse fixture as fully allocated; sparse-map witness requires native filesystem")
    output = archive("darwin/arm64", built, tmp_path / "archive")
    raw = subprocess.check_output(["zstd", "-d", "-q", "-c", str(output)])
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        member = tar.getmember("rootfs-base.ext4")
        assert member.sparse and any(offset > 0 for offset, _ in member.sparse)
        assert len(raw) < member.size // 4


@pytest.mark.parametrize("missing", ["cache-paths.txt", "build-base.txt"])
def test_archive_refuses_missing_required_output(tmp_path, built, missing):
    (built / missing).unlink()
    result = run(str(ROOT / "guest/archive-default.sh"), "linux/amd64", str(built), str(tmp_path / "out"))
    assert result.returncode != 0
    assert not (tmp_path / "out/guest.tar.zst").exists()


@pytest.fixture
def artifacts(tmp_path, built):
    directory = tmp_path / "artifacts"
    for platform in ("darwin/arm64", "linux/amd64", "linux/arm64"):
        # Distinct architecture content represents independent builder outputs.
        (built / "rootfs-tree/command").write_text(platform)
        archive(platform, built, directory / platform.replace("/", "-"))
    return directory


@pytest.fixture
def registry():
    with distribution_registry() as registry:
        yield registry


def publish(tmp_path, artifacts, publisher_tools, repository=None, version="guest-2026-10-12.1", compatibility="v1", revision=REVISION, from_layout=False, profile=None, timeout=30):
    oras, verifier = publisher_tools
    args = [str(ROOT / "scripts/publish_guest_oci.sh"),
            "--layout", str(tmp_path / f"layout-{version}"), "--version", version,
            "--compatibility", compatibility, "--revision", revision, "--verifier", verifier]
    args += ["--from-layout"] if from_layout else ["--artifacts", str(artifacts)]
    if repository:
        args += ["--publish", repository, "--plain-http"]
    if profile:
        args += ["--profile", profile]
    return run(*args, env={**os.environ, "ORAS": oras}, timeout=timeout)


def test_actual_oras_local_release_and_no_registry_writes(tmp_path, artifacts, publisher_tools, registry):
    result = publish(tmp_path, artifacts, publisher_tools)
    assert result.returncode == 0, result.stderr
    assert all(f"verified {platform}" in result.stdout for platform in ("darwin/arm64", "linux/amd64", "linux/arm64"))
    fetched = run(publisher_tools[0], "manifest", "fetch", "--oci-layout",
                  f"{tmp_path / 'layout-guest-2026-10-12.1'}:guest-2026-10-12.1")
    assert fetched.returncode == 0, fetched.stderr
    index = json.loads(fetched.stdout)
    assert {(child["platform"]["os"], child["platform"]["architecture"]) for child in index["manifests"]} == {
        ("darwin", "arm64"), ("linux", "amd64"), ("linux", "arm64"),
    }
    blobs = tmp_path / "layout-guest-2026-10-12.1/blobs/sha256"
    for descriptor in index["manifests"]:
        child = json.loads((blobs / descriptor["digest"].removeprefix("sha256:")).read_bytes())
        config = (blobs / child["config"]["digest"].removeprefix("sha256:")).read_bytes()
        platform = descriptor["platform"]
        assert config == json.dumps({"os": platform["os"], "architecture": platform["architecture"]},
                                    separators=(",", ":")).encode()
        assert child["config"]["size"] == len(config)
        assert child["config"]["digest"] == "sha256:" + hashlib.sha256(config).hexdigest()
    assert not registry[4]


def test_explicit_custom_profile_publishes_one_consumer_with_input_provenance(
    tmp_path, built, publisher_tools, registry,
):
    inputs = {"profile": {"name": "kali-pentest"}, "architecture": "arm64",
              "files": {"build.sh": {"sha256": "a" * 64}}}
    (built / "build-inputs.json").write_text(json.dumps(inputs))
    artifacts = tmp_path / "custom"
    archive("linux/arm64", built, artifacts / "linux-arm64")
    result = publish(tmp_path, artifacts, publisher_tools, registry[0], profile="kali-pentest")
    assert result.returncode == 0, result.stderr
    _, blobs, manifests, tags, _, _ = registry
    index = json.loads(manifests[tags["guest-2026-10-12.1"]])
    assert index["annotations"]["dev.safeyolo.guest.profile"] == "kali-pentest"
    assert len(index["manifests"]) == 1
    child = json.loads(manifests[index["manifests"][0]["digest"]])
    assert child["annotations"]["dev.safeyolo.guest.build-inputs"] == "sha256:" + hashlib.sha256(
        (built / "build-inputs.json").read_bytes()).hexdigest()
    assert child["layers"][0]["digest"] in blobs
    assert "compat-v1" not in tags
    # Profile identity must be explicit on retained-layout publication too.
    refused = publish(tmp_path, artifacts, publisher_tools, registry[0], from_layout=True)
    assert refused.returncode != 0 and "does not match" in refused.stderr


@pytest.fixture
def layout_release(tmp_path, monkeypatch):
    """Keep the gh CLI boundary local while exercising the actual upload/download shells."""
    assets = tmp_path / "release-assets"
    assets.mkdir()
    tools = tmp_path / "release-tools"
    tools.mkdir()
    gh = tools / "gh"
    gh.write_text(f"#!{sys.executable}\n" + textwrap.dedent(f"""\
        import json, shutil, sys
        from pathlib import Path
        root = Path({str(assets)!r})
        args = sys.argv[1:]
        with (root / 'calls.jsonl').open('a') as output:
            output.write(json.dumps(args) + '\\n')
        if args[:2] == ['release', 'create']:
            assert '--prerelease' in args and '--latest=false' in args
            assert args[args.index('--target') + 1] == {REVISION!r}
            rows = []
            for number, name in enumerate(args[3:args.index('--repo')], 100):
                source = Path(name)
                shutil.copyfile(source, root / str(number))
                rows.append({{'id': number, 'name': source.name, 'state': 'uploaded'}})
            (root / 'assets.json').write_text(json.dumps(rows))
        elif args[:2] == ['release', 'view']:
            assert args[-4:] == ['--json', 'databaseId', '--jq', '.databaseId']
            print(123)
        elif args[:3] == ['api', '--paginate', '--slurp']:
            assert args[3] == 'repos/craigbalding/safeyolo/releases/123/assets?per_page=100'
            print(json.dumps([json.loads((root / 'assets.json').read_bytes())]))
        else:
            assert args[:3] == ['api', '--header', 'Accept: application/octet-stream']
            assert args[3].startswith('repos/craigbalding/safeyolo/releases/assets/')
            name = args[3].rsplit('/', 1)[1]
            if not (root / name).is_file():
                sys.exit(1)
            sys.stdout.buffer.write((root / name).read_bytes())
        """))
    gh.chmod(0o755)
    monkeypatch.setenv("PATH", str(tools) + os.pathsep + os.environ["PATH"])
    return assets


@pytest.fixture
def custom_publication(tmp_path, built, publisher_tools, layout_release):
    """Small consumer archives use the real archive/layout producers, without a distro build."""
    artifacts = tmp_path / "custom"
    selected = {}
    for platform in ("darwin/arm64", "linux/amd64", "linux/arm64"):
        inputs = {"profile": {"name": "kali-pentest"}, "architecture": platform.split("/")[1],
                  "files": {"build.sh": {"sha256": "a" * 64}}}
        (built / "build-inputs.json").write_text(json.dumps(inputs))
        (built / "rootfs-tree/command").write_text(platform)
        compressed = archive(platform, built, artifacts / platform.replace("/", "-"))
        selected[platform] = {"archive": "sha256:" + hashlib.sha256(compressed.read_bytes()).hexdigest(),
                              "build_inputs": "sha256:" + hashlib.sha256((built / "build-inputs.json").read_bytes()).hexdigest()}
    prepared = publish(tmp_path, artifacts, publisher_tools, profile="kali-pentest")
    assert prepared.returncode == 0, prepared.stderr
    layout = tmp_path / "layout-guest-2026-10-12.1"
    index = run(publisher_tools[0], "resolve", "--oci-layout", f"{layout}:guest-2026-10-12.1").stdout.strip()
    transferred = run(str(ROOT / "scripts/upload_guest_profile_layout.sh"), str(layout), REVISION,
                      "guest-layout-input", str(tmp_path / "layout-upload"), timeout=15)
    assert transferred.returncode == 0, transferred.stderr
    request = {**json.loads((tmp_path / "layout-upload/layout-upload.json").read_bytes()), "index": index,
               "source_revision": REVISION, "profile": "kali-pentest", "platforms": selected}
    return request


def custom_workflow_step(tmp_path, name, **environment):
    workflow = yaml.safe_load((ROOT / ".github/workflows/guest-oci.yml").read_text())
    step = next(step for step in workflow["jobs"]["custom-profile"]["steps"] if step.get("name") == name)
    assert step["shell"] == "bash" and "${{" not in step["run"]
    return run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"],
               cwd=tmp_path, env={**os.environ, "RUNNER_TEMP": str(tmp_path), **environment}, timeout=30)


@pytest.fixture
def custom_workflow_checkout(tmp_path, publisher_tools):
    (tmp_path / "scripts").symlink_to(ROOT / "scripts", target_is_directory=True)
    examples = tmp_path / "proxy/target/release/examples"
    examples.mkdir(parents=True)
    (examples / "verify_guest_oci").symlink_to(Path(publisher_tools[1]).resolve())


@pytest.mark.parametrize("defect", [None, "source", "profile", "index", "archive", "build-inputs", "platforms", "blob", "compatibility"])
def test_custom_workflow_verifies_exact_selected_inputs_before_authentication(
    tmp_path, custom_publication, custom_workflow_checkout, defect,
):
    request = custom_publication
    if defect in {"source", "profile", "index"}:
        field, value = {"source": ("source_revision", "c" * 40),
                        "profile": ("profile", "$(touch injected)"),
                        "index": ("index", "sha256:" + "c" * 64)}[defect]
        request[field] = value
    elif defect in {"archive", "build-inputs"}:
        request["platforms"]["linux/amd64"]["archive" if defect == "archive" else "build_inputs"] = "sha256:" + "c" * 64
    elif defect == "platforms":
        del request["platforms"]["linux/amd64"]
    retained = custom_workflow_step(tmp_path, "Retain the requested custom profile identities", CUSTOM_PROFILE=json.dumps(request))
    assert retained.returncode == 0, retained.stderr
    downloaded = custom_workflow_step(tmp_path, "Download the selected layout release assets in order", GH_TOKEN="local-test-only")
    assert downloaded.returncode == 0, downloaded.stderr
    if defect == "blob":
        # Keep the transport digest valid while corrupting a referenced OCI blob.
        transferred = tmp_path / "custom-profile-layout.tar"
        with tarfile.open(transferred) as original:
            members = [(member, original.extractfile(member).read() if member.isfile() else None)
                       for member in original.getmembers()]
        with tarfile.open(transferred, "w") as changed:
            for member, contents in members:
                if member.name.endswith(request["platforms"]["linux/amd64"]["archive"].removeprefix("sha256:")):
                    contents = b"!" + contents[1:]
                changed.addfile(member, io.BytesIO(contents) if contents is not None else None)
        request["layout_sha256"] = hashlib.sha256(transferred.read_bytes()).hexdigest()
        (tmp_path / "custom-profile-request.json").write_text(json.dumps(request))
    result = custom_workflow_step(tmp_path, "Verify the selected custom layout before registry authentication",
                                  COMPATIBILITY="wrong" if defect == "compatibility" else "v1")
    assert (result.returncode == 0) == (defect is None), result.stdout + result.stderr
    selection = tmp_path / "custom-profile-selection.json"
    assert selection.exists() == (defect is None)
    assert not (tmp_path / "injected").exists() and not (tmp_path / "custom-profile-publication").exists()
    if defect is None:
        selected = json.loads(selection.read_bytes())
        assert selected["request"] == request
        assert selected["index"]["digest"] == request["index"]
        assert {platform: {"archive": row["archive"]["digest"], "build_inputs": row["build_inputs"]}
                for platform, row in selected["platforms"].items()} == request["platforms"]


@pytest.mark.parametrize("fault", [None, "archive", "index", "upload", "login"])
def test_custom_workflow_publishes_same_bytes_and_requires_complete_readback(
    tmp_path, custom_publication, custom_workflow_checkout, publisher_tools, registry, fault,
):
    request = custom_publication
    assert custom_workflow_step(tmp_path, "Retain the requested custom profile identities",
                                CUSTOM_PROFILE=json.dumps(request)).returncode == 0
    downloaded = custom_workflow_step(tmp_path, "Download the selected layout release assets in order", GH_TOKEN="local-test-only")
    assert downloaded.returncode == 0, downloaded.stderr
    verified = custom_workflow_step(tmp_path, "Verify the selected custom layout before registry authentication", COMPATIBILITY="v1")
    assert verified.returncode == 0, verified.stderr
    oras, _ = publisher_tools
    tools = tmp_path / "tools"
    tools.mkdir()
    wrapper = tools / "oras"
    wrapper.write_text(f"#!{sys.executable}\nimport os, sys\n"
                       f"repository = {registry[0]!r}\nargs = [arg.replace('ghcr.io/craigbalding/safeyolo-guest', repository) for arg in sys.argv[1:]]\n"
                       f"if args[0] == 'login':\n    sys.stdin.read()\n    sys.exit({1 if fault == 'login' else 0})\n"
                       "if args[0] == 'cp':\n    args += ['--to-plain-http' if '--from-oci-layout' in args else '--from-plain-http']\n"
                       "else:\n    args += ['--plain-http']\n"
                       f"os.execv({str(Path(oras).resolve())!r}, [{str(Path(oras).resolve())!r}, *args])\n")
    wrapper.chmod(0o755)
    _, blobs, manifests, tags, events, faults = registry
    # Existing versions/channels must retain their original targets.
    raw_index = (tmp_path / "custom-profile-layout/blobs/sha256" / request["index"].removeprefix("sha256:")).read_bytes()
    manifests[request["index"]] = raw_index
    tags["compat-v1"] = tags["guest-2026-10-11.1"] = request["index"]
    before = dict(tags)
    if fault == "archive":
        faults["blob"] = request["platforms"]["linux/amd64"]["archive"]
    elif fault in {"index", "upload"}:
        faults[fault] = True
    result = custom_workflow_step(tmp_path, "Publish the unchanged custom index and verify complete registry readback",
                                  PATH=str(tools) + os.pathsep + os.environ["PATH"], ORAS=str(wrapper),
                                  GH_TOKEN="local-test-only", GITHUB_ACTOR="controlled-operator", GITHUB_SHA="d" * 40,
                                  COMPATIBILITY="v1")
    assert (result.returncode == 0) == (fault is None), result.stdout + result.stderr
    assert tags == before
    assert all(path.rsplit("/", 1)[1].startswith("sha256:") for method, path in events
               if method == "PUT" and "/manifests/" in path)
    completed = tmp_path / "custom-profile-publication/result.json"
    assert completed.exists() == (fault is None)
    if fault is None:
        report = json.loads(completed.read_bytes())
        assert report["request"] == request and report["publisher_revision"] == "d" * 40
        assert report["repository"] == "ghcr.io/craigbalding/safeyolo-guest"
        assert (tmp_path / "custom-profile-publication/public-index.json").read_bytes() == manifests[request["index"]]
        for platform, row in request["platforms"].items():
            digest = row["archive"]
            assert ("GET", f"/v2/guest/blobs/{digest}") in events
            assert (tmp_path / "custom-profile-publication/readback/blobs/sha256" / digest.removeprefix("sha256:")).read_bytes() == blobs[digest]
    elif fault == "login":
        assert not events and not (tmp_path / "custom-profile-publication").exists()
    elif fault == "archive":
        assert ("GET", f"/v2/guest/blobs/{request['platforms']['linux/amd64']['archive']}") in events
    elif fault == "index":
        assert ("GET", f"/v2/guest/manifests/{request['index']}") in events
    elif fault == "upload":
        assert any(method == "PUT" and "/manifests/" in path for method, path in events)


@pytest.mark.parametrize("field,value", [("layout_assets", []), ("layout_assets", ["1,2"]),
                                         ("layout_assets", ["$(touch injected)"]), ("layout_assets", [123]),
                                         ("layout_assets", None), ("layout_sha256", "bad")])
def test_custom_workflow_requires_explicit_asset_ids_and_transport_digest(tmp_path, field, value):
    request = {"layout_assets": ["123"], "layout_sha256": "a" * 64, field: value}
    retained = custom_workflow_step(tmp_path, "Retain the requested custom profile identities", CUSTOM_PROFILE=json.dumps(request))
    assert retained.returncode != 0 and not (tmp_path / "injected").exists()
    assert json.loads((tmp_path / "custom-profile-request.json").read_bytes()) == request


@pytest.mark.parametrize("defect", [None, "missing-asset", "corrupt-part", "wrong-digest", "reversed-parts"])
def test_custom_layout_upload_download_preserves_bytes_and_extracts_the_layout_root(
    tmp_path, custom_publication, custom_workflow_checkout, layout_release, defect,
):
    request = custom_publication
    # Exercise ordered multi-asset reassembly without making a GiB-size fixture.
    original = (layout_release / request["layout_assets"][0]).read_bytes()
    middle = len(original) // 2
    (layout_release / "201").write_bytes(original[:middle])
    (layout_release / "202").write_bytes(original[middle:])
    request["layout_assets"] = ["201", "202"]
    if defect == "missing-asset":
        (layout_release / "202").unlink()
    elif defect == "corrupt-part":
        (layout_release / "202").write_bytes(b"!" + original[middle + 1:])
    elif defect == "wrong-digest":
        request["layout_sha256"] = "c" * 64
    elif defect == "reversed-parts":
        request["layout_assets"].reverse()
    retained = custom_workflow_step(tmp_path, "Retain the requested custom profile identities", CUSTOM_PROFILE=json.dumps(request))
    assert retained.returncode == 0, retained.stderr
    downloaded = custom_workflow_step(tmp_path, "Download the selected layout release assets in order", GH_TOKEN="local-test-only")
    if defect == "missing-asset":
        assert downloaded.returncode != 0 and not (tmp_path / "custom-profile-layout").exists()
        return
    assert downloaded.returncode == 0, downloaded.stderr
    checked = custom_workflow_step(tmp_path, "Verify the selected custom layout before registry authentication", COMPATIBILITY="v1")
    assert (checked.returncode == 0) == (defect is None), checked.stdout + checked.stderr
    selection = tmp_path / "custom-profile-selection.json"
    assert selection.exists() == (defect is None)
    if defect is None:
        assert (tmp_path / "custom-profile-layout.tar").read_bytes() == original
        extracted = tmp_path / "custom-profile-layout"
        expected = tmp_path / "layout-guest-2026-10-12.1"
        assert sorted(path.name for path in extracted.iterdir()) == ["blobs", "index.json", "oci-layout"]
        assert {str(path.relative_to(extracted)): path.read_bytes() for path in extracted.rglob("*") if path.is_file()} == {
            str(path.relative_to(expected)): path.read_bytes() for path in expected.rglob("*")
            if path.is_file() and path.relative_to(expected).parts[0] in {"blobs", "index.json", "oci-layout"}
        }
        assert json.loads(selection.read_bytes())["request"] == request
    else:
        assert "archive SHA-256 differs" in checked.stderr and not (tmp_path / "custom-profile-layout").exists()


@pytest.mark.parametrize("member", ["../escaped", "escaping-link"])
def test_custom_layout_extraction_cannot_write_outside_its_owned_root(tmp_path, member):
    from scripts.verify_guest_profile import unpack_layout

    archive = tmp_path / "unsafe.tar"
    with tarfile.open(archive, "w") as stream:
        entry = tarfile.TarInfo(member)
        if member == "escaping-link":
            entry.type = tarfile.SYMTYPE
            entry.linkname = "../escaped"
        stream.addfile(entry)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    with pytest.raises(tarfile.FilterError):
        unpack_layout(archive, digest, tmp_path / "layout")
    assert not (tmp_path / "escaped").exists()


@pytest.mark.parametrize(("defect", "error"), [
    ("missing-platform", "missing guest platform"),
    ("missing-consumer", "missing linux/arm64 guest"),
    ("unsupported-platform", "unsupported guest consumer platform"),
    ("duplicate-platform", "duplicate guest consumer platform"),
    ("wrong-platform", "guest config must contain only the selected consumer os and architecture"),
])
def test_invalid_index_platforms_refused_before_upload(tmp_path, artifacts, publisher_tools, registry, defect, error):
    prepared = publish(tmp_path, artifacts, publisher_tools)
    assert prepared.returncode == 0, prepared.stderr
    oras, _ = publisher_tools
    reference = f"{tmp_path / 'layout-guest-2026-10-12.1'}:guest-2026-10-12.1"
    fetched = run(oras, "manifest", "fetch", "--oci-layout", reference)
    assert fetched.returncode == 0, fetched.stderr
    index = json.loads(fetched.stdout)
    children = index["manifests"]
    if defect == "missing-platform":
        del children[0]["platform"]
    elif defect == "missing-consumer":
        children.pop()
    elif defect == "unsupported-platform":
        children[0]["platform"]["architecture"] = "ppc64le"
    elif defect == "duplicate-platform":
        children[1]["platform"] = children[0]["platform"]
    elif defect == "wrong-platform":
        children[0]["platform"], children[1]["platform"] = children[1]["platform"], children[0]["platform"]
    invalid = tmp_path / "invalid-index.json"
    invalid.write_text(json.dumps(index))
    # ORAS records the changed index's true digest. Refusal must come from the
    # platform checks, rather than an unrelated stale digest or length.
    pushed = run(oras, "manifest", "push", "--oci-layout", reference, str(invalid))
    assert pushed.returncode == 0, pushed.stderr
    refused = publish(tmp_path, artifacts, publisher_tools, registry[0], from_layout=True)
    assert refused.returncode != 0 and error in refused.stderr
    assert not registry[4]


def test_actual_oras_publication_retry_versions_and_generations(tmp_path, artifacts, publisher_tools, registry):
    repository, _, manifests, tags, events, _ = registry
    prepared = publish(tmp_path, artifacts, publisher_tools)
    assert prepared.returncode == 0, prepared.stderr
    resolved = run(publisher_tools[0], "resolve", "--oci-layout",
                   f"{tmp_path / 'layout-guest-2026-10-12.1'}:guest-2026-10-12.1")
    assert resolved.returncode == 0, resolved.stderr
    first = publish(tmp_path, artifacts, publisher_tools, repository, from_layout=True)
    assert first.returncode == 0, first.stderr
    g1 = tags["guest-2026-10-12.1"]
    assert g1 == resolved.stdout.strip()
    assert "compat-v1" not in tags
    tags["compat-v1"] = g1
    first_events = list(events)
    assert not any(path.endswith("/compat-v1") for method, path in first_events if method == "PUT")
    version_put = first_events.index(("PUT", "/v2/guest/manifests/guest-2026-10-12.1"))
    index_put = first_events.index(("PUT", f"/v2/guest/manifests/{g1}"))
    assert index_put < version_put
    index = json.loads(manifests[g1])
    for child_descriptor in index["manifests"]:
        child_digest = child_descriptor["digest"]
        assert first_events.index(("GET", f"/v2/guest/manifests/{child_digest}")) < index_put
        child = json.loads(manifests[child_digest])
        for descriptor in [child["config"], *child["layers"]]:
            assert first_events.index(("GET", f"/v2/guest/blobs/{descriptor['digest']}")) < index_put
    retry = publish(tmp_path, artifacts, publisher_tools, repository)
    assert retry.returncode == 0, retry.stderr
    assert tags["guest-2026-10-12.1"] == g1
    prior_tags = dict(tags)
    conflict = publish(tmp_path, artifacts, publisher_tools, repository, revision="c" * 40)
    assert conflict.returncode != 0 and "Immutable guest version conflict" in conflict.stderr
    assert tags == prior_tags
    g2_result = publish(tmp_path, artifacts, publisher_tools, repository, version="guest-2026-10-12.2")
    assert g2_result.returncode == 0, g2_result.stderr
    g2 = tags["guest-2026-10-12.2"]
    assert g2 != g1 and tags["compat-v1"] == g1
    incompatible = publish(tmp_path, artifacts, publisher_tools, repository,
                           version="guest-2026-10-12.3", compatibility="v2")
    assert incompatible.returncode == 0, incompatible.stderr
    assert tags["compat-v1"] == g1
    assert "compat-v2" not in tags
    assert tags["guest-2026-10-12.1"] == g1 and g1 in manifests


@pytest.mark.parametrize("fault", ["blob", "index"])
def test_corrupt_readback_does_not_promote(tmp_path, artifacts, publisher_tools, registry, fault):
    repository, _, _, tags, _, faults = registry
    first = publish(tmp_path, artifacts, publisher_tools, repository)
    assert first.returncode == 0, first.stderr
    prior_tags = dict(tags)
    faults[fault] = True
    result = publish(tmp_path, artifacts, publisher_tools, repository, version="guest-2026-10-12.2")
    assert result.returncode != 0
    assert tags == prior_tags


@pytest.mark.parametrize("defect", ["incomplete", "same-arm", "unpinned", "bad-compatibility"])
def test_invalid_release_refused_before_upload(tmp_path, artifacts, publisher_tools, registry, defect):
    if defect == "incomplete":
        shutil.rmtree(artifacts / "linux-amd64")
    elif defect == "same-arm":
        shutil.copyfile(artifacts / "linux-arm64/guest.tar.zst", artifacts / "darwin-arm64/guest.tar.zst")
    elif defect == "unpinned":
        (artifacts / "linux-arm64/build-base.txt").write_text("docker.io/library/debian:trixie")
    result = publish(tmp_path, artifacts, publisher_tools, registry[0],
                     compatibility="invalid/compat" if defect == "bad-compatibility" else "v1")
    assert result.returncode != 0
    assert not registry[4]



@pytest.mark.parametrize("enough_space", [True, False])
def test_digest_only_transport_has_no_channel_write(tmp_path, artifacts, publisher_tools, registry, monkeypatch, enough_space):
    repository, _, _, tags, events, _ = registry
    staged = publish(tmp_path, artifacts, publisher_tools, repository)
    assert staged.returncode == 0, staged.stderr
    seed = tags["guest-2026-10-12.1"]
    tags["compat-v1"] = seed
    layout = tmp_path / "layout-guest-2026-10-12.1"
    output = tmp_path / "transport"
    oras, verifier = publisher_tools
    monkeypatch.setattr(prepare_guest_transport_fixture, "RANDOM_IMAGE_BYTES", 8192)
    monkeypatch.setattr(prepare_guest_transport_fixture, "MINIMUM_ARCHIVE_BYTES", 1024)
    monkeypatch.setenv("ORAS", oras)
    from types import SimpleNamespace
    # The transport payload is only 8 KiB in this control. Exercise the real
    # production capacity guard explicitly instead of reserving its 8 GiB.
    monkeypatch.setattr(prepare_guest_transport_fixture.shutil, "disk_usage",
                        lambda path: SimpleNamespace(free=8 * 1024**3 if enough_space else 0))
    if not enough_space:
        before = dict(tags)
        with pytest.raises(RuntimeError, match="8 GiB"):
            prepare_guest_transport_fixture.prepare(layout, seed, output, REVISION, Path(verifier))
        assert tags == before
        return
    recipe = prepare_guest_transport_fixture.prepare(layout, seed, output, REVISION, Path(verifier))
    before = dict(tags)
    events.clear()
    result = run(str(ROOT / "scripts/publish_guest_by_digest.sh"), str(output / "layout"),
                 recipe["index"]["digest"], verifier, repository, str(tmp_path / "publication"), "--plain-http",
                 env={**os.environ, "ORAS": oras}, timeout=30)
    assert result.returncode == 0, result.stderr
    assert tags == before
    assert all(path.rsplit("/", 1)[1].startswith("sha256:") for method, path in events
               if method == "PUT" and "/manifests/" in path)

@pytest.mark.parametrize("missing_parent", [False, True])
def test_normalized_tree_publication_preserves_metadata_and_cleans_stage(missing_parent):
    native_cli = os.environ.get("SAFEYOLO_NATIVE_CLI")
    if sys.platform != "linux" or os.geteuid() == 0 or not native_cli or not shutil.which("sudo"):
        pytest.skip("set SAFEYOLO_NATIVE_CLI for an ordinary Linux builder with guest sudo")
    if run("sudo", "-n", "true").returncode:
        pytest.skip("guest sudo is unavailable")
    builder = (ROOT / "guest/build-rootfs.sh").read_text()
    cleanup = builder[builder.index("cleanup_workdir() {"):builder.index("trap cleanup_workdir EXIT")]
    publication = builder[builder.index('sudo rm -rf "$OUTPUT_TREE"'):builder.index('echo "tree:')]
    # Tiny metadata fixtures need the guest filesystem's real numeric owners,
    # rather than the caller-UID projection of persistent workspace mounts.
    with tempfile.TemporaryDirectory(prefix="guest-tree-publication-") as temporary:
        directory = Path(temporary)
        stage = directory / "extract-default.fixture"
        stage.mkdir(mode=0o700)
        tree = stage / "rootfs-tree"
        target = directory / ("missing/rootfs-tree" if missing_parent else "rootfs-tree")
        try:
            prepared = run("sudo", "-n", sys.executable, "-c", """
import os, pathlib, struct, sys
tree = pathlib.Path(sys.argv[1])
tree.mkdir(mode=0o755)
(tree / 'command').write_bytes(b'guest command')
(tree / 'command').chmod(0o751)
os.link(tree / 'command', tree / 'hard')
(tree / 'symbolic').symlink_to('command')
(tree / 'private').write_bytes(b'guest user data')
os.chown(tree / 'private', 1000, 1000)
acl = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in (
    (1, 6, 0xffffffff), (2, 4, 1), (4, 0, 0xffffffff), (8, 4, 2),
    (16, 4, 0xffffffff), (32, 0, 0xffffffff)))
os.setxattr(tree / 'private', 'system.posix_acl_access', acl)
os.setxattr(tree / 'private', 'user.safeyolo.fixture', b'guest metadata')
os.setxattr(tree / 'command', 'security.capability', struct.pack('<6I', 0x03000001, 1024, 0, 0, 0, 1000))
""", str(tree))
            assert prepared.returncode == 0, prepared.stderr
            normalized = run("sudo", "-n", native_cli, "host", "archive-profile-tree", str(tree), str(os.getuid()))
            assert normalized.returncode == 0, normalized.stderr
            assert stage.stat().st_uid == os.getuid()
            assert stage.stat().st_mode & 0o777 == 0o700
            snapshot = """
import json, os, pathlib, sys
tree = pathlib.Path(sys.argv[1])
result = {}
for path in [tree, *sorted(tree.iterdir())]:
    info = path.lstat()
    attrs = {} if path.is_symlink() else {key: os.getxattr(path, key).hex() for key in os.listxattr(path)}
    result[path.name] = [info.st_uid, info.st_gid, info.st_mode, info.st_ino, info.st_nlink, attrs]
print(json.dumps(result))
"""
            before = run("sudo", "-n", sys.executable, "-c", snapshot, str(tree))
            assert before.returncode == 0, before.stderr
            metadata = json.loads(before.stdout)
            assert metadata["rootfs-tree"][:2] == [100000, 100000]
            assert metadata["private"][:2] == [101000, 101000]
            acl = bytes.fromhex(metadata["private"][5]["system.posix_acl_access"])
            assert struct.unpack_from("<I", acl, 16)[0] == 100001
            assert struct.unpack_from("<I", acl, 32)[0] == 100002
            capability = bytes.fromhex(metadata["command"][5]["security.capability"])
            assert struct.unpack_from("<I", capability, 20)[0] == 101000
            assert metadata["command"][3] == metadata["hard"][3]
            if not missing_parent:
                refused = run("mv", "--", str(tree), str(target))
                assert refused.returncode != 0 and "Permission denied" in refused.stderr
                assert tree.is_dir() and not target.exists()
            result = run("bash", "-c", "set -euo pipefail\n" + cleanup + "trap cleanup_workdir EXIT\n" + publication,
                         env={**os.environ, "WORK_DIR": "", "TREE_STAGE": str(stage), "OUTPUT_TREE": str(target)})
            assert not stage.exists(), result.stderr
            if missing_parent:
                assert result.returncode != 0
                assert not target.exists()
            else:
                assert result.returncode == 0, result.stderr
                after = run("sudo", "-n", sys.executable, "-c", snapshot, str(target))
                assert after.returncode == 0, after.stderr
                assert json.loads(after.stdout) == metadata
                assert (target / "symbolic").readlink() == Path("command")
        finally:
            removed = run("sudo", "-n", "rm", "-rf", "--", str(stage), str(target))
            assert removed.returncode == 0, removed.stderr


@pytest.mark.parametrize("architecture", ["amd64", "arm64"])
def test_rootfs_uses_pinned_input_and_records_copied_manifest(tmp_path, architecture):
    # Drive the real builder's input/output wiring without building another
    # Debian filesystem. Real skopeo parses each source before a deliberately
    # invalid destination stops the command without a package/network call.
    real_skopeo = shutil.which("skopeo")
    if not real_skopeo:
        pytest.skip("skopeo is required to exercise the actual OCI reference parser")
    tools = tmp_path / "tools"
    tools.mkdir()
    builder = tmp_path / "guest"
    builder.mkdir()
    shutil.copyfile(ROOT / "guest/build-rootfs.sh", builder / "build-rootfs.sh")
    shutil.copyfile(ROOT / "guest/input-functions.sh", builder / "input-functions.sh")
    shutil.copyfile(ROOT / "guest/resolve_inputs.py", builder / "resolve_inputs.py")
    (builder / "rootfs-customize-hook.sh").write_text("#!/bin/bash\nset -eu\nmkdir -p \"$1/etc\"\nrm -rf \"$1/var/lib/apt/lists/\"*\n")
    script = """#!/usr/bin/env python3
import json, os, pathlib, shutil, subprocess, sys
name=pathlib.Path(sys.argv[0]).name
args=sys.argv[1:]
with open(os.environ['BUILD_CALLS'], 'a') as calls:
    calls.write(json.dumps([name,*args])+'\\n')
if args in (['--version'], ['-V']):
    print(name+' fixture-version'); sys.exit(0)
if name=='sudo':
    while args[0].startswith('-'): args.pop(0)
    os.execvp(args[0],args)
elif name=='skopeo':
    reference=args[-2] if 'copy' in args else args[-1]
    parsed=subprocess.run([os.environ['SKOPEO_PARSER'], 'copy', reference, 'safeyolo-parser-test:destination'],
                          capture_output=True, text=True, timeout=10)
    if 'Invalid destination name' not in parsed.stderr:
        sys.stderr.write(parsed.stderr)
        sys.exit(parsed.returncode or 1)
    if 'copy' in args:
        _,directory,ref=args[-1].split(':')
        path=pathlib.Path(directory)
        path.mkdir(parents=True,exist_ok=True)
        (path/'index.json').write_text(json.dumps({'manifests':[{'digest':'sha256:'+'d'*64,'annotations':{'org.opencontainers.image.ref.name':ref}}]}))
    elif '--config' in args:
        print(json.dumps({'os':'linux','architecture':os.environ['ARCH']}))
    else: print('docker.io/library/debian')
elif name=='umoci':
    tree=pathlib.Path(args[-1])/'rootfs'
    (tree/'etc').mkdir(parents=True)
    (tree/'var/lib/apt/lists').mkdir(parents=True)
    (tree/'var/lib/apt/lists/fixture_InRelease').write_bytes(b'fixture')
    (tree/'var/lib/apt/lists/fixture_Packages').write_bytes(b'fixture')
    (tree/'usr/share/keyrings').mkdir(parents=True)
    (tree/'usr/share/keyrings/debian-archive-keyring.gpg').write_bytes(b'fixture')
elif name=='chroot':
    if '/usr/bin/apt-get' in args:
        assert 'Acquire::https::CaInfo=/tmp/safeyolo-build-ca.pem' in args
        assert (pathlib.Path(args[0])/'tmp/safeyolo-build-ca.pem').read_bytes() == pathlib.Path(os.environ['SSL_CERT_FILE']).read_bytes()
    if '/usr/local/bin/mise' in args: print('1.2.3 fixture')
    if '/usr/local/bin/gh' in args: print('gh version 1.2.3 fixture')
    if 'update' in args and os.environ.get('APT_FAULT')=='update': sys.exit(100)
    if '--upgradable' in args and os.environ.get('APT_FAULT')=='held-back': print('Listing...\\nheld-package 2.0 [upgradable from: 1.0]')
elif name=='curl':
    pathlib.Path(args[args.index('-o')+1]).write_bytes(b'fixture')
elif name=='rsync':
    shutil.copytree(args[-2],args[-1],dirs_exist_ok=True)
# chroot/mkfs/chown are controlled no-ops for this producer-wiring test.
"""
    for name in ("sudo", "skopeo", "umoci", "curl", "rsync", "chroot", "mkfs.ext4", "chown", "safeyolo"):
        path = tools / name
        path.write_text(script)
        path.chmod(0o755)
    output = tmp_path / "output"
    work = tmp_path / "work"
    work.mkdir()
    calls_path = tmp_path / "calls"
    digest = hashlib.sha256(b"fixture").hexdigest()
    output.mkdir()
    cache=output / '.download-cache'
    cache.mkdir()
    for tool in ('mise','gh'):
        (cache / f'{tool}-1.2.3-{architecture}.tar.gz').write_bytes(b'fixture')
    inputs=tmp_path / 'inputs.json'
    inputs.write_text(json.dumps({'schema':'safeyolo.guest-inputs/v1', 'tools':{
        tool:{'version':'1.2.3','assets':{architecture:{'url':'https://fixture.invalid/tool','sha256':digest}}}
        for tool in ('mise','gh')}, 'debian':{'manifests':{architecture:{'reference':
            'docker://docker.io/library/debian@sha256:'+'c'*64}}}}))
    env = {**os.environ, "PATH": f"{tools}:{Path(os.sys.executable).parent}:{os.environ['PATH']}",
           "SAFEYOLO_BUILD_PYTHON": sys.executable, "SSL_CERT_FILE": certifi.where(),
           "ARCH": architecture, "OUTPUT_DIR": str(output), "TMPDIR": str(work), "BUILD_CALLS": str(calls_path),
           "SKOPEO_PARSER": real_skopeo, "GUEST_INPUTS": str(inputs), "SAFEYOLO_NATIVE_CLI": str(tools / "safeyolo"),
           "MISE_SHA256_AMD64": digest, "MISE_SHA256_ARM64": digest,
           "GH_SHA256_AMD64": digest, "GH_SHA256_ARM64": digest, "ROOTFS_SIZE_MB": "1"}
    env.pop("DEBIAN_IMAGE", None)
    result = run("bash", str(builder / "build-rootfs.sh"), env=env, timeout=30)
    assert result.returncode == 0, result.stderr
    calls = [json.loads(line) for line in calls_path.read_text().splitlines()]
    copies = [call for call in calls if call[0] == "skopeo" and "copy" in call]
    assert len(copies) == 1
    assert "--preserve-digests" in copies[0]
    assert f"--override-arch={architecture}" in copies[0]
    assert any(arg.startswith("docker://docker.io/library/debian@sha256:") for arg in copies[0])
    assert (output / "build-base.txt").read_text() == "docker.io/library/debian@sha256:" + "d" * 64 + "\n"
    normalizers = [call for call in calls if call[0] == "safeyolo"]
    assert len(normalizers) == 1 and normalizers[0][1:3] == ["host", "archive-profile-tree"]
    assert Path(normalizers[0][3]).parent.name.startswith("extract-default.")
    assert normalizers[0][4] == str(os.getuid())
    assert (output / "rootfs-tree").is_dir()
    assert not (output / "rootfs-tree/tmp/safeyolo-build-ca.pem").exists()
    assert (output / "rootfs-base.ext4").is_file()
    assert (output / "cache-paths.txt").read_text() == "/var/cache/apt\n/var/lib/apt/lists\n"
    before = calls_path.read_bytes()
    env["DEBIAN_IMAGE"] = "docker://example.test/changed@sha256:" + "e" * 64
    cached = run("bash", str(builder / "build-rootfs.sh"), env=env, timeout=30)
    assert cached.returncode == 0, cached.stderr
    assert calls_path.read_bytes() != before
    assert (output / "build-base.txt").read_text().endswith("d" * 64 + "\n")

    for fault in ("update", "held-back"):
        env.pop("DEBIAN_IMAGE", None)
        env["APT_FAULT"] = fault
        refused = run("bash", str(builder / "build-rootfs.sh"), env=env, timeout=30)
        assert refused.returncode != 0
        assert not (output / "build-base.txt").exists()
        if fault == "held-back":
            assert "remain upgradable" in refused.stderr
    env.pop("APT_FAULT")

    # Reject the malformed explicit input in the real reference parser. The same real
    # input parser must fail before copy rather than let the controlled tools
    # hide the regression again. Neither run builds or downloads Debian.
    env["DEBIAN_IMAGE"] = "docker://docker.io/library/debian:trixie@sha256:" + "e" * 64
    rejected = run("bash", str(builder / "build-rootfs.sh"), env=env, timeout=30)
    assert rejected.returncode != 0
    assert "Docker references with both a tag and digest" in rejected.stderr


def test_real_oras_receipt_attachment_discovery_and_inventory_retrieval(tmp_path, artifacts, publisher_tools, registry, monkeypatch, capsys):
    from scripts import guest_release
    repository, _, _, tags, _, _ = registry
    prior = publish(tmp_path, artifacts, publisher_tools, repository, version="guest-2026-10-11.1")
    assert prior.returncode == 0, prior.stderr
    tags["compat-v1"] = tags["guest-2026-10-11.1"]
    old_index = tags["compat-v1"]
    result = publish(tmp_path, artifacts, publisher_tools, repository)
    assert result.returncode == 0, result.stderr
    index, metadata = None, None
    oras, _ = publisher_tools
    monkeypatch.setenv("PATH", str(Path(oras).parent) + os.pathsep + os.environ["PATH"])
    monkeypatch.setattr(guest_release.selection, "GUEST_REPOSITORY", repository)
    original = subprocess.run
    def local_run(args, **kwargs):
        if args[0] in {"oras", oras}:
            args = [oras, *args[1:]]
            if args[1] == "cp":
                args += ["--from-plain-http"]
            elif args[1] != "version":
                args += ["--plain-http"]
        return original(args, **kwargs)
    monkeypatch.setattr(subprocess, "run", local_run)
    index, metadata = guest_release.selection.manifest(repository + ":guest-2026-10-12.1")
    from datetime import UTC, datetime, timedelta
    now = datetime.now(UTC)
    provenance = tmp_path / "origins"
    provenance.mkdir()
    frozen = {"schema": "safeyolo.guest-inputs/v1", "resolved_at": (now - timedelta(minutes=6)).isoformat(),
              "resolution_started_at": (now - timedelta(minutes=7)).isoformat(), "producer": {"repository": "craigbalding/safeyolo", "workflow": ".github/workflows/guest-oci.yml",
                          "run_id": 1, "run_attempt": 2, "job_id": 7},
              "debian": {"manifests": {arch: {"reference": "docker://" + BASE} for arch in ("amd64", "arm64")}},
              "tools": {"mise": {"version": "1.2.3"}}}
    (provenance / "inputs.json").write_text(json.dumps(frozen))
    (provenance / "oras-inputs.json").write_text(json.dumps(frozen))
    (provenance / "publisher-oras.txt").write_text("controlled publisher version")
    (provenance / "publisher-builder.txt").write_text("controlled Rust publisher identity")
    for arch in ("amd64", "arm64"):
        directory = provenance / arch
        directory.mkdir()
        for name in (f"dpkg-{arch}.tsv", f"apt-sources-{arch}.txt", f"apt-{arch}.tar", f"apt-indexes-{arch}.sha256", f"builder-{arch}.txt",
                     f"mise-version-{arch}.txt", f"gh-version-{arch}.txt"):
            (directory / name).write_text("controlled inventory\n")
        (directory / "build-base.txt").write_text(BASE)
        (directory / "run-attempt.txt").write_text("2")
        (directory / "inputs.json").write_text(json.dumps(frozen))
        (directory / "build-started-at.txt").write_text((now - timedelta(minutes=5)).isoformat())
        (directory / "build-completed-at.txt").write_text((now - timedelta(minutes=1)).isoformat())
    for name in ("kernel.config", "kernel-builder.txt", "kernel-verification.json"):
        (provenance / "arm64" / name).write_text("controlled kernel identity\n")
    (provenance / "arm64/kernel-inputs.json").write_text(json.dumps(frozen))
    identity = {"repository": "craigbalding/safeyolo", "workflow": ".github/workflows/guest-oci.yml",
                "run_id": 1, "run_attempt": 2, "job_id": 3}
    monkeypatch.setenv("GITHUB_SHA", REVISION)
    monkeypatch.setattr(guest_release, "producer", lambda job, attempt: identity)
    monkeypatch.setattr(guest_release, "branch", lambda: "master")
    monkeypatch.setattr(guest_release.selection, "verify_producer", lambda *args: {
        "id": 7, "started_at": (now - timedelta(hours=1)).isoformat(), "completed_at": now.isoformat()})
    from types import SimpleNamespace
    args = SimpleNamespace(index=index["digest"], staged_at=now.isoformat(), stage_attempt=2, provenance=provenance)
    before = {key: value for key, value in tags.items() if key.startswith(("guest-", "compat-"))}
    receipt = guest_release.stage(args)
    shutil.rmtree(provenance)
    # Retry without the original local files. The trustworthy original remains.
    assert guest_release.stage(args)["staged_at"] == receipt["staged_at"]
    assert guest_release.records(index, guest_release.STAGING) == [receipt]
    recovered = guest_release.selection.staging_receipt(index, REVISION)
    assert recovered["producer"]["run_attempt"] == 2
    assert recovered["staged_at"] == receipt["staged_at"]
    assert {key: value for key, value in tags.items() if key.startswith(("guest-", "compat-"))} == before
    assert json.loads(guest_release.selection.capture("oras", "manifest", "fetch", "--output", "-", repository + "@" + index["digest"])) == metadata
    # Retrieve package bytes after the local build/report tree has gone away.
    _, attachment = guest_release.selection.manifest(repository + "@" + recovered["receipt_manifest"]["digest"])
    package_layer = next(layer for layer in attachment["layers"] if
                         layer.get("annotations", {}).get("org.opencontainers.image.title", "").endswith("dpkg-arm64.tsv"))
    assert guest_release.selection.capture("oras", "blob", "fetch", "--output", "-", repository + "@" + package_layer["digest"]) == b"controlled inventory\n"

    # Drive the real guard, registry content pull, native verifier and tag write.
    # Only the clock and trusted Actions/operator records are controlled here.
    promotion = SimpleNamespace(compatibility="v1", verifier=Path(publisher_tools[1]), work_directory=tmp_path)
    origin = {"repository": guest_release.selection.REPOSITORY, "workflow": guest_release.selection.GUEST_WORKFLOW,
              "run_id": 321, "run_attempt": 3, "job_id": 654}
    monkeypatch.setattr(guest_release, "promotion_context", lambda: {
        "source_revision": REVISION, "publisher_version": "controlled", "producer": origin})
    monkeypatch.setattr(guest_release, "paused", lambda: False)
    monkeypatch.setattr(guest_release, "datetime", SimpleNamespace(now=lambda *args: now + timedelta(seconds=172799)))
    assert guest_release.promote(promotion)["decision"] == "held"
    assert tags["compat-v1"] == old_index
    # Exercise the failed gate through the real CLI renderer and OCI reader.
    # The failure precedes content verification; inspection needs no verifier.
    monkeypatch.setattr(guest_release, "datetime", SimpleNamespace(now=lambda *args: now + timedelta(seconds=172800)))
    failed_smoke = {"schema": "safeyolo.guest-smoke/v1", "index_digest": index["digest"],
                    "platform": "linux-amd64", "result": "failed", "finished_at": now.isoformat(),
                    "reason": "original failed attempt", "gate_url": "https://example.invalid/failed-run",
                    "operator": "controlled-operator"}
    guest_release.attach(index, guest_release.SMOKE, failed_smoke)
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setattr(sys, "argv", ["guest_release.py", "promote", "--verifier", "/absent-verifier",
                                     "--work-directory", str(tmp_path)])
    with pytest.raises(SystemExit) as stopped:
        guest_release.main()
    assert stopped.value.code == 2
    output = capsys.readouterr().out
    held = json.loads(output)
    assert held["decision"] == "held" and held["failed_smoke"] == failed_smoke
    assert held["old_index"] == old_index and held["index_digest"] == held["new_index"] == index["digest"]
    assert summary.read_text() == "```json\n" + output + "```\n"
    assert tags["compat-v1"] == old_index
    monkeypatch.delenv("GITHUB_STEP_SUMMARY")
    monkeypatch.setattr(sys, "argv", ["guest_release.py", "inspect", "--reference", repository + "@" + index["digest"]])
    guest_release.main()
    recovered = json.loads(capsys.readouterr().out)
    assert recovered["promotion"] == [held] and recovered["smoke"] == [failed_smoke]
    assert recovered["index"] == index
    # Execute the maintained workflow consumer, shell wrapper and real reader.
    # Only Actions metadata/login and the disposable registry address are local.
    tools = tmp_path / "inspection-tools"
    tools.mkdir()
    oras_wrapper = tools / "oras"
    oras_wrapper.write_text("#!/bin/sh\nif [ \"$1\" = login ]; then cat >/dev/null; exit 0; fi\n"
                            f"exec {shlex.quote(shutil.which(oras) or oras)} \"$@\" --plain-http\n")
    oras_wrapper.chmod(0o755)
    job = {"name": "promote", "id": origin["job_id"], "run_id": origin["run_id"],
           "run_attempt": origin["run_attempt"], "html_url": "https://example.invalid/promotion-job"}
    launcher = tools / "inspection-python"
    launcher.write_text(f"#!{sys.executable}\nimport sys\nsys.path.insert(0, {str(ROOT)!r})\n"
                        "from scripts import guest_release as release\n"
                        f"release.selection.GUEST_REPOSITORY = {repository!r}\n"
                        f"def gh(endpoint):\n    assert endpoint == 'actions/jobs/{origin['job_id']}'\n    return {job!r}\n"
                        "release.selection.gh = gh\nsys.argv = sys.argv[1:]\nrelease.main()\n")
    launcher.chmod(0o755)
    inspection = tmp_path / "inspection-run"
    inspection.mkdir()
    workflow = yaml.safe_load((ROOT / ".github/workflows/guest-oci.yml").read_text())
    step = next(step for step in workflow["jobs"]["inspect"]["steps"] if step.get("name") == "Read the retained promotion decision")
    registry[4].clear()
    inspected = run("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"], cwd=ROOT,
                    env={**os.environ, "PATH": str(tools) + os.pathsep + os.environ["PATH"],
                         "SAFEYOLO_BUILD_PYTHON": str(launcher), "RUNNER_TEMP": str(inspection),
                         "GITHUB_STEP_SUMMARY": str(inspection / "summary.md"), "GH_TOKEN": "test-only",
                         "GITHUB_ACTOR": "controlled-operator", "PROMOTION_JOB": str(origin["job_id"])}, timeout=30)
    assert inspected.returncode == 0, inspected.stderr
    report_text = (inspection / "guest-inspection.json").read_text()
    report = json.loads(report_text)
    assert report["requested_promotion"] == origin and report["matches"] == [recovered]
    assert (inspection / "summary.md").read_text() == "```json\n" + report_text + "```\n"
    assert tags["compat-v1"] == old_index and all(method in {"GET", "HEAD"} for method, _ in registry[4])
    for attachments in report["matches"][0]["attachments"].values():
        for row in attachments:
            assert row["manifest"] == json.loads(registry[2][row["attachment"]["digest"]])
            assert row["manifest"]["subject"] == index
            layer = next(layer for layer in row["manifest"]["layers"] if layer["mediaType"] == row["manifest"]["artifactType"])
            assert row["receipt_text"].encode() == registry[1][layer["digest"]]
            assert json.loads(row["receipt_text"]) == row["receipt"]
    for platform in guest_release.selection.PLATFORMS:
        smoke = {"schema": "safeyolo.guest-smoke/v1", "index_digest": index["digest"], "platform": platform,
                 "operator": "controlled-operator", "result": "passed", "finished_at": (now + timedelta(hours=1)).isoformat(),
                 "host_id": "controlled-host-" + platform, "gate_url": "https://example.invalid/retained-result",
                 "host": {"profile": "production", "platform": platform, "compatibility": "v1", "source_revision": REVISION,
                          "archive": {"sha256": "c" * 64}},
                 "lane": "vz" if platform == "darwin-arm64" else "systrap", "guest": {"index": index, "compatibility": "v1"}}
        guest_release.attach(index, guest_release.SMOKE, smoke)
    monkeypatch.setattr(guest_release, "verify_operator", lambda *args: None)
    monkeypatch.setattr(guest_release, "datetime", SimpleNamespace(now=lambda *args: now + timedelta(seconds=172800)))
    saved_blobs = dict(registry[1])
    saved_manifests = dict(registry[2])
    assert guest_release.promote(promotion)["decision"] == "promoted"
    assert tags["compat-v1"] == index["digest"]
    assert all(registry[1][key] == value for key, value in saved_blobs.items())
    assert all(registry[2][key] == value for key, value in saved_manifests.items())
    assert tags["guest-2026-10-11.1"] == old_index
    assert {row["decision"] for row in guest_release.records(index, guest_release.DECISION)} == {"held", "qualified", "promoted"}



def test_manual_promote_entrypoint_cannot_accept_bypass_flags(tmp_path):
    command = [str(ROOT / "scripts/publish_guest_oci.sh"), "--promote", "--verifier", "/unused", "--work-directory", str(tmp_path), "--force", "--now", "2099-01-01"]
    result = run(*command, env={**os.environ, "SAFEYOLO_BUILD_PYTHON": sys.executable})
    assert result.returncode != 0 and "unrecognized arguments" in result.stderr


def test_separate_kernel_layer_and_image_tag_survive_guest_republication(
    tmp_path, built, analysis, publisher_tools, registry,
):
    assets, subject, _address = analysis
    shutil.copyfile(assets / "Image", built / "Image")
    shutil.copytree(assets, built / "kernel-analysis")
    archives = tmp_path / "analysis-archives"
    for platform in ("darwin/arm64", "linux/amd64", "linux/arm64"):
        (built / "rootfs-tree/command").write_text(platform)
        archive(platform, built, archives / platform.replace("/", "-"))
    assert (archives / "darwin-arm64/kernel-analysis.tar.zst").is_file()
    assert not (archives / "linux-arm64/kernel-analysis.tar.zst").exists()
    repository, _blobs, manifests, tags, _events, _faults = registry
    first = publish(tmp_path, archives, publisher_tools, repository)
    assert first.returncode == 0, first.stderr
    tag = "kernel-" + subject.removeprefix("sha256:")
    original = tags[tag]
    child = json.loads(manifests[original])
    assert child["annotations"]["dev.safeyolo.guest.kernel-image"] == subject
    assert len(child["layers"]) == 2
    assert child["layers"][1]["mediaType"] == "application/vnd.safeyolo.kernel-analysis.v1.tar+zstd"
    next_guest = publish(tmp_path, archives, publisher_tools, repository, version="guest-2026-10-12.2")
    assert next_guest.returncode == 0, next_guest.stderr
    assert tags[tag] == original
    (archives / "darwin-arm64/kernel-analysis.tar.zst").write_bytes(b"different analysis bytes")
    conflict = publish(tmp_path, archives, publisher_tools, repository, version="guest-2026-10-12.3")
    assert conflict.returncode != 0 and "Immutable kernel analysis conflict" in conflict.stderr
    assert tags[tag] == original and "guest-2026-10-12.3" not in tags
    shutil.rmtree(built / "kernel-analysis")
    (built / "Image").write_bytes(b"custom Image with unavailable symbols")
    archive("darwin/arm64", built, archives / "darwin-arm64")
    assert not (archives / "darwin-arm64/kernel-analysis.tar.zst").exists()
    assert not (archives / "darwin-arm64/kernel-image.sha256").exists()


def test_produced_arm64_kernel_archive_acquisition_and_source_resolution(
    tmp_path, built, publisher_tools, native_cli, analysis_registry,
):
    """Use a real maintained kernel build; companion boot files are controlled."""
    selected = os.environ.get("SAFEYOLO_KERNEL_BUILD_OUTPUT")
    if not selected:
        pytest.skip("set SAFEYOLO_KERNEL_BUILD_OUTPUT to a completed maintained ARM64 kernel build")
    output = Path(selected)
    assets = output / "kernel-analysis"
    manifest = json.loads((assets / "manifest.json").read_text())
    subject = manifest["image_sha256"]
    shutil.copyfile(output / "Image", built / "Image")
    shutil.copytree(assets, built / "kernel-analysis")
    archives = tmp_path / "real-kernel-archives"
    started = time.monotonic()
    for platform in ("darwin/arm64", "linux/amd64", "linux/arm64"):
        (built / "rootfs-tree/command").write_text(platform)
        archive(platform, built, archives / platform.replace("/", "-"))
    prepared = publish(tmp_path, archives, publisher_tools, timeout=300)
    assert prepared.returncode == 0, prepared.stderr
    package_seconds = time.monotonic() - started
    layout = tmp_path / "layout-guest-2026-10-12.1"
    index_digest = run(publisher_tools[0], "resolve", "--oci-layout", str(layout) + ":guest-2026-10-12.1")
    assert index_digest.returncode == 0, index_digest.stderr
    blobs = layout / "blobs/sha256"
    index = json.loads((blobs / index_digest.stdout.strip().removeprefix("sha256:")).read_bytes())
    child_descriptor = next(item for item in index["manifests"] if item["platform"]["os"] == "darwin")
    child = (blobs / child_descriptor["digest"].removeprefix("sha256:")).read_bytes()
    contents, requests, _faults, environment = analysis_registry
    for file in blobs.iterdir():
        contents["blobs/sha256:" + file.name] = file.read_bytes()
    contents["manifests/kernel-" + subject.removeprefix("sha256:")] = child
    address = next(line.split()[0] for line in (assets / "System.map").read_text().splitlines()
                   if line.endswith(" start_kernel"))
    started = time.monotonic()
    resolved = kernel_tests.invoke(native_cli, tmp_path, "--image-sha256", subject,
                                  "--store", tmp_path / "real-kernel-cache", "--address", "0x" + address,
                                  "--kaslr-offset", "0x0", "--addr2line", "aarch64-linux-gnu-addr2line",
                                  "--json", environment=environment, timeout=300)
    assert resolved.returncode == 0, resolved.stderr
    result = json.loads(resolved.stdout)
    assert result["image_sha256"] == subject
    assert "start_kernel" in result["resolution"] and "init/main.c:" in result["resolution"]
    assert not any("compat-v1" in request for request in requests)
    print(json.dumps({"real_kernel_image": subject, "image_bytes": (output / "Image").stat().st_size,
                      "vmlinux_bytes": (assets / "vmlinux").stat().st_size,
                      "analysis_file_bytes": sum(entry["size"] for entry in manifest["files"].values()),
                      "analysis_archive_bytes": (archives / "darwin-arm64/kernel-analysis.tar.zst").stat().st_size,
                      "package_seconds": package_seconds, "acquire_resolve_seconds": time.monotonic() - started,
                      "resolution": result["resolution"]}, sort_keys=True))
