#!/usr/bin/env python3
"""Boot one selected ARM64 kernel in disposable QEMU and retain its observations."""
import argparse
import hashlib
import json
import re
import subprocess
import time
from pathlib import Path


def probe(image: Path, initrd: Path, output: Path, interval: int, fault: bool,
          qemu: str = "qemu-system-aarch64") -> dict:
    output.mkdir(parents=True, exist_ok=False)
    command_line = f"console=hvc0 rdinit=/init kfence.sample_interval={interval}"
    if fault:
        command_line += " kunit.filter_glob=kfence.test_use_after_free_read"
    command = [qemu, "-machine", "virt", "-cpu", "cortex-a72", "-m", "512", "-smp", "2",
               "-display", "none", "-monitor", "none", "-serial", "null", "-nic", "none", "-no-reboot",
               "-chardev", "stdio,id=console,signal=off", "-device", "virtio-serial-device",
               "-device", "virtconsole,chardev=console", "-kernel", str(image),
               "-initrd", str(initrd), "-append", command_line]
    started = time.monotonic()
    with (output / "console.log").open("wb") as console:
        completed = subprocess.run(command, stdout=console, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL, timeout=180, check=False)
    elapsed = time.monotonic() - started
    text = (output / "console.log").read_text(errors="replace").replace("\r", "")
    match = re.search(r"KFENCE_PROBE_BEGIN\n(.*?)KFENCE_PROBE_END", text, re.S)
    if not match:
        raise RuntimeError(f"kernel did not supply running observations; inspect {output / 'console.log'}")
    running = match.group(1)
    lines = running.splitlines()
    enabled = re.search(r"^enabled:\s*([01])$", running, re.M)
    measurements = [json.loads(line.removeprefix("MEASURE "))
                    for line in text.splitlines() if line.startswith("MEASURE ")]
    reports = re.findall(r"BUG: KFENCE: [^\n]+", text)
    result = {"environment": "QEMU TCG ARM64 emulation; not native VZ performance",
              "image_sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
              "command": command, "elapsed_wall_s": elapsed, "exit_code": completed.returncode,
              "kernel_release": lines[0], "boot_id": lines[1],
              "sample_interval_ms": int(lines[2]),
              "enabled": bool(int(enabled.group(1))) if enabled else None,
              "measurements": measurements, "reports": reports}
    (output / "running-kfence-probe.txt").write_text(running)
    (output / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    assert completed.returncode == 0, result
    assert "KFENCE_PROBE_COMPLETE" in text and "PROBE FAILED" not in text
    assert result["sample_interval_ms"] == interval, result
    if interval > 0:
        assert result["enabled"] is True, result
    else:
        # This kernel does not create debugfs statistics when disabled at boot.
        assert result["enabled"] is not True, result
    assert [m["phase"] for m in measurements] == ["before_idle", "after_idle", "after_workload"]
    if fault:
        assert any("use-after-free read" in report for report in reports), result
        assert "not ok" not in text, "the selected upstream KFENCE KUnit case failed"
    else:
        assert not reports, result
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "initrd", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--interval", type=int, required=True)
    parser.add_argument("--fault", action="store_true")
    parser.add_argument("--qemu", default="qemu-system-aarch64")
    args = parser.parse_args()
    result = probe(args.image, args.initrd, args.output, args.interval, args.fault, args.qemu)
    print(json.dumps(result, indent=2))
