#!/usr/bin/env python3
"""Retain analysis files from the same kernel build that produced Image."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path


def retain(source: Path, tarball: Path, output: Path) -> None:
    # Refuse a stripped or debug-disabled build before publishing its assets.
    sections = subprocess.check_output(
        ["aarch64-linux-gnu-readelf", "-SW", str(source / "vmlinux")], text=True
    )
    if ".debug_info" not in sections or ".debug_line" not in sections:
        raise ValueError("vmlinux has no DWARF debug information; analysis assets unavailable")
    assets = output / "kernel-analysis"
    assets.mkdir(exist_ok=True)
    sources = {
        "Image": source / "arch/arm64/boot/Image",
        "vmlinux": source / "vmlinux",
        "System.map": source / "System.map",
        "config": source / ".config",
        "source.tar.xz": tarball,
        "defconfig": Path(__file__).with_name("defconfig"),
        "inputs.json": output / "provenance/kernel-inputs.json",
        "verification.json": output / "provenance/kernel-verification.json",
        "builder.txt": output / "provenance/kernel-builder.txt",
    }
    files = {}
    for name, original in sources.items():
        destination = assets / name
        shutil.copyfile(original, destination)
        with destination.open("rb") as content:
            digest = hashlib.file_digest(content, "sha256").hexdigest()
        files[name] = {"digest": "sha256:" + digest, "size": destination.stat().st_size}
    inputs = json.loads(sources["inputs.json"].read_text())
    manifest = {
        "schema": "safeyolo.kernel-analysis/v1",
        "image_sha256": files["Image"]["digest"],
        "architecture": "arm64",
        "kernel_input": inputs["tools"]["kernel"],
        "patches": [],
        "build_environment": {key: os.environ[key] for key in (
            "KBUILD_BUILD_TIMESTAMP", "KBUILD_BUILD_USER", "KBUILD_BUILD_HOST"
        )},
        "files": files,
    }
    (assets / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("source", "tarball", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    retain(args.source, args.tarball, args.output)
