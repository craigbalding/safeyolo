"""Offline controls for #2072. Emits one JSON record per observation."""

import argparse
import hashlib
import json
import os
import platform
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TARGET = Path(os.environ.get("CARGO_TARGET_DIR", Path(__file__).parent / "target")).resolve()


def emit(**row):
    print(json.dumps(row), flush=True)


def timed(argv, output):
    # wait4 records this child's usage, including reaped descendants on Linux.
    start = time.perf_counter_ns()
    with subprocess.Popen(argv, stdout=output, stderr=subprocess.PIPE) as child:
        err = child.stderr.read()
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        elapsed = (time.perf_counter_ns() - start) / 1e6
    peak = usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    return {
        "wall_ms": elapsed,
        "cpu_ms": (usage.ru_utime + usage.ru_stime) * 1000,
        "maxrss_bytes": peak,
        "status": child.returncode,
        "stderr": err.decode(errors="replace"),
    }


def snapshot(path, repeats, rng):
    for mib in (8, 64, 128):
        with path.open("wb") as stream:
            block = bytes(range(256)) * 4096
            for _ in range(mib):
                stream.write(block)
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        cases = [
            (p, b, op)
            for p in ("debug", "release")
            for b, op in (("auto", "read"), ("auto", "verify"), ("soft", "verify"))
        ]
        cases.append(("debug", "optsha", "verify"))
        for trial in range(-1, repeats):
            rng.shuffle(cases)
            for profile, backend, op in cases:
                exe = TARGET / (backend if backend != "auto" else "") / profile / "probe"
                args = [exe, op, path, digest]
                with tempfile.TemporaryFile() as output:
                    metrics = timed(args, output)
                    output.seek(0)
                    if metrics["status"] or metrics["stderr"]:
                        raise RuntimeError(metrics)
                    emit(
                        profile=profile,
                        backend=backend,
                        operation=op,
                        mib=mib,
                        trial=trial,
                        inner_ms=int(output.read()) / 1e6,
                        **metrics,
                    )
                if trial == -1 and mib == 8 and op == "verify":
                    bad = subprocess.run([*args[:-1], "0" * 64], capture_output=True)
                    if not bad.returncode or b"digest mismatch" not in bad.stderr:
                        raise RuntimeError("negative digest check failed")


def text(path, repeats, rng):
    rust = TARGET / "release" / "probe"
    python = [sys.executable, Path(__file__).resolve().with_name("payload.py")]
    commands = {"busybox": ["busybox"], "toybox": ["toybox"], "system": []}
    for cmd in ("busybox", "toybox", "grep", "sed", str(rust), sys.executable):
        binary = Path(shutil.which(cmd) or cmd)
        with binary.open("rb") as stream:
            emit(
                binary=binary.name, sha256=hashlib.file_digest(stream, "sha256").hexdigest(), size=binary.stat().st_size
            )
    # Exact 4 KiB blocks, including a comment, two similar keys and a non-ASCII value.
    block = (
        b"[server]\ntimeout=30\nretries=2\n#timeout=30\nread_timeout=30\n"
        + "name=café\n".encode()
        + b"cache=true\n" * 365
    )
    block += b"#" + b"x" * (4094 - len(block)) + b"\n"
    if len(block) != 4096:
        raise ValueError("fixture size")
    for blocks in (1, 2048):
        path.write_bytes(block * blocks)
        single = block.replace(b"\ntimeout=30\n", b"\ntimeout=120\n")
        expected = {"grep": b"timeout=30\n", "sed": single, "batch": single.replace(b"\nretries=2\n", b"\nretries=5\n")}
        hashes = {k: hashlib.sha256(v * blocks).hexdigest() for k, v in expected.items()}
        cases = {}
        for op in expected:
            for name, prefix in commands.items():
                argv = ["grep", "^timeout="] if op == "grep" else ["sed", "-e", "s/^timeout=30$/timeout=120/"]
                if op == "batch":
                    argv += ["-e", "s/^retries=2$/retries=5/"]
                cases[name, op] = [*prefix, *argv, path]
            cases["python", op] = [*python, op, path]
            cases["rust", op] = [rust, op, path]
        # Compare a two-process pipeline to a single sed with two expressions.
        for name, prefix in commands.items():
            cases[name, "pipe"] = [
                "bash",
                "-o",
                "pipefail",
                "-c",
                '"$@" sed "s/^timeout=30$/timeout=120/" "$input" | "$@" sed "s/^retries=2$/retries=5/"',
                "pipeline",
                *prefix,
            ]
        os.environ["input"] = str(path)
        keys = list(cases)
        failed = False
        for trial in range(-2, repeats):
            rng.shuffle(keys)
            for name, op in keys:
                with tempfile.TemporaryFile(dir=path.parent) as output:
                    metrics = timed(cases[name, op], output)
                    output.seek(0)
                    actual = hashlib.file_digest(output, "sha256").hexdigest()
                    ok = (
                        metrics["status"] == 0
                        and not metrics["stderr"]
                        and actual == hashes["batch" if op == "pipe" else op]
                    )
                    emit(engine=name, operation=op, kib=4 * blocks, trial=trial, sha256=actual, ok=ok, **metrics)
                    failed |= not ok
        if failed:
            raise RuntimeError("see failed observations")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("suite", choices=["snapshot", "text"])
    parser.add_argument("trials", type=int)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("need at least one measured trial")
    os.environ["LC_ALL"] = "C"
    emit(
        suite=args.suite,
        system=platform.system(),
        machine=platform.machine(),
        kernel=platform.release(),
        python=platform.python_version(),
        seed=2072,
        trials=args.trials,
        rust=subprocess.check_output(["rustc", "-V"], text=True).strip(),
    )
    with tempfile.TemporaryDirectory(dir=".") as scratch:
        run = snapshot if args.suite == "snapshot" else text
        run(Path(scratch).resolve() / "input", args.trials, random.Random(2072))


if __name__ == "__main__":
    main()
