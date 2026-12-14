"""Linux synthetic proxy measurements with an independent SQLite workload.

Run python -m tests.proxy_contracts.ws_storage_load with SAFEYOLO_RUST_PROXY
and LOAD_BIN pointing at the proxy and the FlowStore unit-test executable.
No proxy data is passed to the store. Results measure resource contention.
"""

import json
import os
import statistics
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path

from tests.proxy_contracts.harness import connection, launch_proxy
from tests.proxy_contracts.run import memory_kib
from tests.proxy_contracts.scenarios import POLICY, origin_server

WARMUP = 30
COUNT = 400
LOAD_TEST = "websocket_tests::synthetic_block_timing"


def cpu_ticks(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return int(fields[11]) + int(fields[12])


def storage_load(stop, ready):
    runs = 0
    while not stop.is_set():
        result = subprocess.run(
            [os.environ["LOAD_BIN"], LOAD_TEST, "--ignored", "--exact"],
            capture_output=True,
            timeout=60,
            check=True,
        )
        if b"1 passed" not in result.stdout:
            raise RuntimeError("Expected one completed storage benchmark")
        runs += 1
        ready.set()
    return runs


def echo(client, response, count):
    samples = []
    for _ in range(count):
        before = time.perf_counter_ns()
        client.sock.sendall(b"\x81\x85\x00\x00\x00\x00hello")
        if response.fp.read(7) != b"\x81\x05hello":
            raise RuntimeError("Unexpected echo")
        samples.append((time.perf_counter_ns() - before) / 1e6)
    return samples


def measure(directory, connections, loaded):
    with origin_server() as origin, launch_proxy("rust", directory, POLICY) as proxy, ExitStack() as stack:
        peers = []
        for _ in range(connections):
            client = connection(proxy.paths["alice"])
            stack.callback(client.close)
            client.request(
                "GET",
                f"http://127.0.0.1:{origin.server_address[1]}/ws",
                headers={
                    "Connection": "Upgrade",
                    "Upgrade": "websocket",
                    "Sec-WebSocket-Version": "13",
                    "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
                },
            )
            response = client.getresponse()
            if response.status != 101:
                raise RuntimeError(f"Upgrade failed with status {response.status}")
            peers.append((client, response))

        pid = proxy.process.pid
        stop, ready = threading.Event(), threading.Event()
        with ThreadPoolExecutor(max_workers=connections + 1) as pool:
            load = pool.submit(storage_load, stop, ready) if loaded else None
            try:
                if load and not ready.wait(30):
                    stop.set()
                    load.result()
                    raise TimeoutError("Storage warmup failed")
                for job in [pool.submit(echo, *peer, WARMUP) for peer in peers]:
                    job.result()
                cpu_start = cpu_ticks(pid)
                start = time.perf_counter()
                jobs = [pool.submit(echo, *peer, COUNT) for peer in peers]
                samples = [v for job in jobs for v in job.result()]
                elapsed = time.perf_counter() - start
                cpu = (cpu_ticks(pid) - cpu_start) / os.sysconf("SC_CLK_TCK")
                peak = memory_kib(pid)["VmHWM"]
            finally:
                stop.set()
            runs = load.result() if load else 0
        if loaded and runs < 2:
            raise RuntimeError("No storage work after warmup")
        if len(origin.websocket_frames) != connections * (WARMUP + COUNT):
            raise RuntimeError("Origin and client counts differ")
        samples.sort()
        return {
            "connections": connections,
            "loaded": loaded,
            "echoes": len(samples),
            "p50_ms": statistics.median(samples),
            "p95_ms": samples[len(samples) * 95 // 100 - 1],
            "p99_ms": samples[len(samples) * 99 // 100 - 1],
            "echoes_per_second": len(samples) / elapsed,
            "proxy_cpu_s": cpu,
            "proxy_peak_kib": peak,
            "storage_runs_including_warmup": runs,
        }


if __name__ == "__main__":
    for n in (1, 6):
        for trial in range(4):
            for mode in (False, True) if trial % 2 == 0 else (True, False):
                with tempfile.TemporaryDirectory(prefix="ws-load-") as tmp:
                    print(json.dumps(dict(trial=trial + 1, **measure(Path(tmp), n, mode))), flush=True)
