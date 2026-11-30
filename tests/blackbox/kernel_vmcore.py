#!/usr/bin/env python3
"""Exercise managed ARM64 kdump in an owned, network-free QEMU runtime."""
import argparse
import gzip
import hashlib
import json
import os
import resource
import shutil
import signal
import stat
import subprocess
import time
from pathlib import Path

CASES = ("capture", "disabled", "missing-reservation", "mismatched-image",
         "invalid-image", "unavailable-destination", "stale-boot", "destination-write-failure")


def limit_destination_writes():
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))


def digest(path):
    with path.open("rb") as source:
        return "sha256:" + hashlib.file_digest(source, "sha256").hexdigest()


def initramfs(root, output):
    paths = sorted(str(path.relative_to(root)) for path in root.rglob("*"))
    archive = subprocess.run(["cpio", "-o", "-H", "newc", "--quiet"], cwd=root,
                             input=("\n".join(paths) + "\n").encode(), capture_output=True, check=True)
    with gzip.open(output, "wb") as compressed:
        compressed.write(archive.stdout)


def probe(image, capture_initrd, helper, init, output, case, sandbox="namespace", seccomp="kill"):
    os.umask(0o077)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    root = output / "primary-initrd"
    for name in ("bin", "usr/bin", "safeyolo/vmcore", "safeyolo-status"):
        (root / name).mkdir(parents=True)
    shutil.copyfile(init, root / "init")
    (root / "init").chmod(0o755)
    shutil.copy("/bin/busybox", root / "bin/busybox")
    for name in ("sh", "mount", "mountpoint", "cat", "mkdir"):
        (root / "bin" / name).symlink_to("busybox")
    shutil.copyfile(helper, root / "usr/bin/safeyolo-guest")
    (root / "usr/bin/safeyolo-guest").chmod(0o755)
    # A static ARM64 helper needs no libraries. For a native Linux ARM64 GNU
    # helper, lddtree uses the distribution interpreter and installed pyelftools.
    dependencies = subprocess.check_output(["lddtree", "-l", str(helper)], text=True).splitlines()
    for dependency in dependencies:
        source = Path(dependency)
        if source.resolve() == helper.resolve():
            continue
        destination = root / source.relative_to("/")
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(source, destination)
    staged_image = root / "safeyolo/vmcore/Image"
    shutil.copyfile(image, staged_image)
    if case == "invalid-image":
        staged_image.write_bytes(b"not an ARM64 kernel Image\n")
    shutil.copyfile(capture_initrd, root / "safeyolo/vmcore/initramfs.cpio.gz")
    run = "vmcore-probe-" + case
    destination = output / "destination"
    destination.mkdir(mode=0o700)
    slot = destination / f"vmcore-{run}.incomplete"
    reservation = 513 * 1024 * 1024
    if case != "disabled":
        with os.fdopen(os.open(slot, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as file:
            if case == "capture":
                os.posix_fallocate(file.fileno(), 0, reservation)
            else:
                file.truncate(reservation)  # Sparse fixture; only the positive case reserves storage.
    context = {"generation": run, "vmcore": {"enabled": case != "disabled",
               "reserved_memory_mb": 128, "reserved_storage_bytes": reservation,
               "image_sha256": "sha256:" + "0" * 64 if case == "mismatched-image" else digest(staged_image)}}
    (root / "safeyolo/host-launch-context.json").write_text(json.dumps(context))
    (root / "expected-exit").write_text("0" if case in ("capture", "disabled", "stale-boot", "destination-write-failure") else "1")
    if case in ("capture", "destination-write-failure"):
        (root / "panic-after-prepare").touch()
    if case == "stale-boot":
        (root / "stale-preparation").touch()
        (root / "probe-run").write_text(run)
    initramfs(root, output / "primary.cpio.gz")
    command = ["qemu-system-aarch64", "-machine", "virt", "-cpu", "cortex-a72",
               "-m", "512", "-smp", "2", "-display", "none", "-monitor", "none",
               "-serial", "null", "-nic", "none", "-no-reboot",
               "-chardev", "stdio,id=console,signal=off", "-device", "virtio-serial-device",
               "-device", "virtconsole,chardev=console", "-kernel", str(image),
               "-initrd", str(output / "primary.cpio.gz"), "-append",
               "console=hvc0 rdinit=/init" + (" crashkernel=128M" if case not in ("disabled", "missing-reservation") else "")]
    daemon = None
    result = {"case": case, "environment": "ARM64 QEMU TCG; not physical VZ or native performance",
              "image_sha256": digest(image), "capture_initrd_sha256": digest(capture_initrd),
              "guest_helper_sha256": digest(helper), "command": command,
              "reserved_storage_bytes": reservation if case == "capture" else 0,
              "state": "preparing"}
    started = time.monotonic()
    try:
        if case not in ("disabled", "missing-reservation", "unavailable-destination"):
            socket = output / "virtiofs.sock"
            with (output / "virtiofsd.log").open("wb") as log:
                server = ["/usr/libexec/virtiofsd", "--shared-dir", str(destination),
                          "--socket-path", str(socket), "--sandbox", sandbox, "--seccomp", seccomp]
                result["virtiofsd_command"] = server
                daemon = subprocess.Popen(server,
                                          stdout=log, stderr=subprocess.STDOUT,
                                          preexec_fn=limit_destination_writes if case == "destination-write-failure" else None)
            deadline = time.monotonic() + 5
            while not socket.exists():
                if daemon.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("virtiofsd did not start; inspect virtiofsd.log")
                time.sleep(0.05)
            command += ["-object", "memory-backend-memfd,id=ram,size=512M,share=on",
                        "-numa", "node,memdev=ram", "-chardev", f"socket,id=fs,path={socket}",
                        "-device", "vhost-user-fs-pci,chardev=fs,tag=vmcore"]
        result["state"] = "running"
        with (output / "console.log").open("wb") as console:
            completed = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=console,
                                       stderr=subprocess.STDOUT, timeout=180, check=False)
        result["exit_code"] = completed.returncode
        text = (output / "console.log").read_text(errors="replace").replace("\r", "")
        records = [json.loads(line) for line in text.splitlines() if line.startswith('{"')]
        result["guest_records"] = records
        assert completed.returncode == 0 and "VMCORE_PROBE_FAIL" not in text, text[-4000:]
        assert "VMCORE_PROBE_PREPARATION_COMPLETE" in text, text[-4000:]
        core = destination / f"vmcore-{run}.elf"
        receipt = destination / f"vmcore-{run}.json"
        if case == "capture":
            assert "SafeYolo vmcore capture complete:" in text and core.is_file() and receipt.is_file(), text[-4000:]
            metadata = json.loads(receipt.read_text())
            assert metadata["sha256"] == digest(core)
            assert metadata["image_sha256"] == digest(image)
            assert metadata["size"] == core.stat().st_size
            assert stat.S_IMODE(core.stat().st_mode) == 0o600
            assert stat.S_IMODE(receipt.stat().st_mode) == 0o600
            assert stat.S_IMODE(destination.stat().st_mode) == 0o700
            result["capture"] = metadata
            result["vmcore"] = str(core)
        elif case == "destination-write-failure":
            assert records[-1]["state"] == "ready", records
            assert "vmcore write did not complete" in text and not core.exists() and not receipt.exists(), text[-4000:]
            with slot.open("rb") as partial:
                assert partial.read(4) == b"\x7fELF"
            result["partial_vmcore"] = str(slot)
        else:
            assert "VMCORE_PROBE_NO_PANIC_COMPLETE" in text and not core.exists() and not receipt.exists()
            expected = "disabled" if case == "disabled" else "stale" if case == "stale-boot" else "not_ready"
            assert records[-1]["state"] == expected, records
            reason = records[-1].get("preparation", {}).get("reason", "")
            expected_reason = {
                "missing-reservation": "crashkernel reservation",
                "mismatched-image": "differs from its host-recorded identity",
                "invalid-image": "capture kernel load failed",
                "unavailable-destination": "destination could not be mounted",
            }.get(case)
            if expected_reason:
                assert expected_reason in reason, records
        result["state"] = "passed"
    finally:
        if daemon is not None:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait()
        result["elapsed_wall_seconds"] = time.monotonic() - started
        (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        shutil.rmtree(root)  # QEMU and its owned file server have stopped.
        if slot.exists():
            with slot.open("rb") as content:
                untouched = content.read(4) == b"\0" * 4
            if untouched:
                slot.unlink()  # Preserve partial dumps; retire only untouched space.
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "capture-initrd", "helper", "init", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--virtiofsd-sandbox", choices=("namespace", "chroot", "none"), default="namespace")
    parser.add_argument("--virtiofsd-seccomp", choices=("kill", "log", "trap", "none"), default="kill")
    args = parser.parse_args()
    print(json.dumps(probe(args.image, args.capture_initrd, args.helper, args.init, args.output,
                           args.case, args.virtiofsd_sandbox, args.virtiofsd_seccomp), indent=2))
