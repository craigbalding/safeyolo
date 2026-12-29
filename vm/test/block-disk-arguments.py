#!/usr/bin/env python3
"""Check data-disk argument safety with a signed helper on a VZ-capable Mac."""

import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> None:
    helper = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="disk-arguments-") as temporary:
        root = Path(temporary)
        kernel = root / "missing-kernel"
        base = [str(helper), "run", "--kernel", str(kernel),
                "--initrd", str(root / "missing-initrd"),
                "--rootfs", str(root / "missing-rootfs")]
        disk = ["--disk", f"{root / 'missing-data'}:sy-data:rw"]
        refusal = "--disk requires --overlay or safeyolo.ephemeral_upper=1 in --cmdline"
        cases = [
            ("default-upper", disk, refusal),
            ("disabled-tmpfs", disk + ["--cmdline", "safeyolo.ephemeral_upper=0"], refusal),
            ("partial-token", disk + ["--cmdline", "other=safeyolo.ephemeral_upper=1"], refusal),
            ("token-suffix", disk + ["--cmdline", "safeyolo.ephemeral_upper=10"], refusal),
            ("explicit-overlay", disk + ["--overlay", str(root / "missing-overlay")],
             f"File not found: kernel: {kernel}"),
            ("explicit-tmpfs", disk + ["--cmdline", "console=hvc0  safeyolo.ephemeral_upper=1 quiet"],
             f"File not found: kernel: {kernel}"),
            ("no-data-disk", [], f"File not found: kernel: {kernel}"),
            ("duplicate-id", disk + ["--disk", f"{root / 'other'}:sy-data"],
             "duplicate --disk identifier"),
            ("duplicate-path", disk + ["--disk", f"{root / 'missing-data'}:other"],
             "duplicate --disk path"),
            ("invalid-id", ["--disk", f"{root / 'missing-data'}:bad/id"], "--disk format is"),
            ("snapshot", disk + ["--snapshot-on-signal", str(root / "snapshot")],
             "--disk cannot be combined with"),
            ("restore", disk + ["--restore-from", str(root / "snapshot")],
             "--disk cannot be combined with"),
        ]
        for name, options, expected in cases:
            result = subprocess.run(base + options, capture_output=True, text=True, timeout=10)
            assert result.returncode != 0, (name, result.stdout, result.stderr)
            assert expected in result.stderr, (name, result.stderr)
            assert not list(root.iterdir()), (name, "helper wrote files before validation")
            print(f"PASS {name}: {expected}")


if __name__ == "__main__":
    main()
