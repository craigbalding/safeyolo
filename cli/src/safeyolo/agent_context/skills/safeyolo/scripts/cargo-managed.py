#!/usr/bin/env python3
"""Submit Cargo builds to the single-slot build service and run verified test binaries locally."""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

AGENT_API_URL = "http://_safeyolo.proxy.internal"
AGENT_TOKEN_PATH = Path("/app/agent_token")
DEFAULT_SERVICE_NAME = "cargo-build"
POLL_INTERVAL_SECONDS = 0.25
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class BuildServiceError(Exception):
    """Error reported by the build service or transport."""

    def __init__(self, message: str, payload: dict[str, Any] | None = None):
        super().__init__(message)
        self.payload = payload


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 60.0):
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class _ForcedHTTPProxyHandler(urllib.request.BaseHandler):
    """Route HTTP/HTTPS requests unconditionally through the configured SafeYOLO proxy, ignoring NO_PROXY."""

    handler_order = 100

    def __init__(self, proxy_url: str):
        parsed = urllib.parse.urlsplit(proxy_url)
        self._proxy_host = parsed.netloc
        self._proxy_scheme = parsed.scheme or "http"

    def http_open(self, req: urllib.request.Request) -> Any:
        # Rewrite the request to send full origin URL to the proxy host directly.
        req.set_proxy(self._proxy_host, self._proxy_scheme)
        return None

    def https_open(self, req: urllib.request.Request) -> Any:
        req.set_proxy(self._proxy_host, self._proxy_scheme)
        return None


class BuildClient:
    """HTTP client supporting SafeYOLO Service Gateway, direct HTTP, and Unix sockets."""

    def __init__(self, base_url: str, token: str, proxy_url: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.proxy_url = proxy_url

    def _headers(self, content_type: str | None = None) -> dict[str, str]:
        headers = {"Authorization": f"Bearer {self.token}"}
        if content_type is not None:
            headers["Content-Type"] = content_type
        return headers

    def _open_urllib(self, method: str, path: str, body: bytes | None, timeout: float) -> Any:
        handlers: list[Any] = [_NoRedirect(), urllib.request.ProxyHandler({})]
        if self.proxy_url:
            handlers.append(_ForcedHTTPProxyHandler(self.proxy_url))
        opener = urllib.request.build_opener(*handlers)
        content_type = "application/json" if body is not None else None
        req = urllib.request.Request(
            self.base_url + path,
            data=body,
            headers=self._headers(content_type),
            method=method,
        )
        try:
            return opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as err:
            raw = err.read()
            err.close()
            try:
                payload = json.loads(raw.decode("utf-8", errors="replace"))
            except ValueError:
                payload = {"error": f"http_{err.code}", "message": raw.decode("utf-8", errors="replace").strip()}
            message = payload.get("message") or payload.get("error") or f"HTTP {err.code}"
            raise BuildServiceError(f"build service error ({err.code}): {message}", payload) from err
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as err:
            raise BuildServiceError(f"build service unreachable: {err}") from err

    def request_json(
        self, method: str, path: str, payload: dict[str, Any] | None = None, timeout: float = 60.0
    ) -> dict[str, Any]:
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        if self.base_url.startswith("unix://"):
            sock_path = self.base_url[len("unix://") :]
            conn = _UnixHTTPConnection(sock_path, timeout=timeout)
            try:
                content_type = "application/json" if body is not None else None
                conn.request(method, path, body=body, headers=self._headers(content_type))
                resp = conn.getresponse()
                raw = resp.read()
            except (http.client.HTTPException, TimeoutError, OSError) as err:
                raise BuildServiceError(f"build service socket error: {err}") from err
            finally:
                conn.close()
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except ValueError as err:
                raise BuildServiceError(f"invalid JSON from build service (HTTP {resp.status})") from err
            if resp.status >= 400:
                message = parsed.get("message") or parsed.get("error") or f"HTTP {resp.status}"
                raise BuildServiceError(f"build service error ({resp.status}): {message}", parsed)
            return parsed

        try:
            with self._open_urllib(method, path, body, timeout) as resp:
                raw = resp.read()
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as err:
            raise BuildServiceError(f"build service read failed: {err}") from err
        try:
            return json.loads(raw.decode("utf-8"))
        except ValueError as err:
            raise BuildServiceError("invalid JSON response from build service") from err

    @staticmethod
    def _stream_to_file(stream: Any, destination: Path) -> tuple[int, str]:
        digest = hashlib.sha256()
        written = 0
        with destination.open("xb") as output:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                output.write(chunk)
                digest.update(chunk)
                written += len(chunk)
        return written, digest.hexdigest()

    def download_to(self, path: str, destination: Path, expected_bytes: int, expected_sha256: str) -> None:
        if self.base_url.startswith("unix://"):
            sock_path = self.base_url[len("unix://") :]
            conn = _UnixHTTPConnection(sock_path, timeout=300.0)
            try:
                conn.request("GET", path, headers=self._headers())
                resp = conn.getresponse()
                if resp.status >= 400:
                    err_text = resp.read().decode("utf-8", errors="replace").strip()
                    raise BuildServiceError(f"artifact download failed ({resp.status}): {err_text}")
                written, actual_sha256 = self._stream_to_file(resp, destination)
            except (http.client.HTTPException, TimeoutError, OSError) as err:
                destination.unlink(missing_ok=True)
                raise BuildServiceError(f"artifact download failed: {err}") from err
            finally:
                conn.close()
        else:
            try:
                with self._open_urllib("GET", path, None, timeout=300.0) as resp:
                    written, actual_sha256 = self._stream_to_file(resp, destination)
            except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as err:
                destination.unlink(missing_ok=True)
                raise BuildServiceError(f"artifact download failed: {err}") from err
            except Exception:
                destination.unlink(missing_ok=True)
                raise

        if written != expected_bytes or actual_sha256 != expected_sha256:
            destination.unlink(missing_ok=True)
            raise ValueError("Managed Cargo artifact digest differs; no test was run")
        destination.chmod(0o500)


def _resolve_gateway_origin(entry: dict[str, Any], service_name: str) -> str:
    """Resolve full origin (scheme + host + port) from SafeYOLO gateway discovery entry."""
    endpoints = entry.get("endpoints")
    if isinstance(endpoints, dict):
        fallback_origin: str | None = None
        for endpoint in endpoints.values():
            if not isinstance(endpoint, dict):
                continue
            origin = endpoint.get("origin")
            if isinstance(origin, str) and origin:
                if endpoint.get("credential") == "inject":
                    return origin
                if fallback_origin is None:
                    fallback_origin = origin
        if fallback_origin is not None:
            return fallback_origin

    host = entry.get("host")
    if isinstance(host, str) and host:
        return host if host.startswith(("http://", "https://")) else f"http://{host}"
    raise ValueError(f"Gateway service '{service_name}' has no endpoint origin or host; set SAFEYOLO_CARGO_URL")


def _discover_gateway_service(service_name: str) -> tuple[str, str, str | None]:
    proxy_url = os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
    handlers: list[Any] = [_NoRedirect(), urllib.request.ProxyHandler({})]
    if proxy_url:
        handlers.append(_ForcedHTTPProxyHandler(proxy_url))
    opener = urllib.request.build_opener(*handlers)
    try:
        agent_token = AGENT_TOKEN_PATH.read_text(encoding="utf-8").strip()
    except OSError as err:
        raise ValueError(f"Cannot read agent token at {AGENT_TOKEN_PATH}: {err}") from err
    req = urllib.request.Request(
        AGENT_API_URL + "/gateway/services",
        headers={"Authorization": f"Bearer {agent_token}"},
    )
    try:
        with opener.open(req, timeout=30) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError, ValueError) as err:
        raise BuildServiceError(f"Cannot discover SafeYOLO gateway service '{service_name}': {err}") from err

    authorized = payload.get("authorized", {})
    entry = authorized.get(service_name)
    if not isinstance(entry, dict) or not entry.get("token"):
        raise ValueError(
            f"SafeYOLO gateway service '{service_name}' is not authorized for this worker"
        )
    explicit_url = os.environ.get("SAFEYOLO_CARGO_URL")
    base_url = explicit_url if explicit_url else _resolve_gateway_origin(entry, service_name)
    return base_url, str(entry["token"]), proxy_url


def connect() -> BuildClient:
    """Resolve endpoint and bearer token from environment or SafeYOLO Service Gateway."""
    explicit_url = os.environ.get("SAFEYOLO_CARGO_URL")
    service_name = os.environ.get("SAFEYOLO_CARGO_SERVICE")
    direct_token = os.environ.get("SAFEYOLO_CARGO_TOKEN")
    token_file = os.environ.get("SAFEYOLO_CARGO_TOKEN_FILE")
    if not direct_token and token_file:
        direct_token = Path(token_file).read_text(encoding="utf-8").strip()

    if explicit_url and not service_name and direct_token:
        return BuildClient(explicit_url, direct_token, proxy_url=None)

    base_url, gw_token, proxy_url = _discover_gateway_service(service_name or DEFAULT_SERVICE_NAME)
    return BuildClient(base_url, gw_token, proxy_url=proxy_url)


def _find_worktree_root(cwd: Path, source_root: Path) -> Path:
    """Find the Git worktree root between cwd and source_root (inclusive)."""
    current = cwd
    while True:
        if (current / ".git").exists():
            return current
        if current == source_root:
            return source_root
        parent = current.parent
        if parent == current:
            return source_root
        current = parent


def _find_nearest_manifest(cwd: Path, worktree: Path) -> str:
    """Walk upward from cwd to worktree (inclusive) to find the nearest Cargo.toml."""
    current = cwd
    while True:
        if (current / "Cargo.toml").is_file():
            return (current / "Cargo.toml").relative_to(worktree).as_posix()
        if current == worktree or current.parent == current:
            return "Cargo.toml"
        current = current.parent


def _resolve_manifest_rel(raw_value: str, cwd: Path, worktree: Path) -> str:
    if not raw_value:
        raise ValueError("Manifest path cannot be empty")
    try:
        return (cwd / raw_value).resolve().relative_to(worktree).as_posix()
    except ValueError as err:
        raise ValueError(f"Manifest path {raw_value!r} must stay inside worktree {worktree}") from err


def _extract_short_manifest(word: str) -> tuple[str, str | None] | None:
    """Return (prefix, attached_value_or_None) if a short-flag cluster contains -m."""
    if not (word.startswith("-") and not word.startswith("--") and len(word) > 1):
        return None
    for pos, ch in enumerate(word[1:], start=1):
        if ch in ("p", "F"):
            return None
        if ch == "m":
            rest = word[pos + 1 :]
            if rest.startswith("="):
                return word[: pos + 1], rest[1:]
            return word[: pos + 1], (rest if rest else None)
    return None


def _normalize_manifest_args(head: list[str], cwd: Path, worktree: Path) -> list[str]:
    result = list(head)
    found_manifest = False
    index = 0
    while index < len(result):
        word = result[index]
        if word == "--manifest-path":
            if index + 1 >= len(result):
                raise ValueError("--manifest-path needs a worktree-relative Cargo.toml")
            result[index + 1] = _resolve_manifest_rel(result[index + 1], cwd, worktree)
            found_manifest = True
            index += 2
            continue
        if word.startswith("--manifest-path="):
            rel = _resolve_manifest_rel(word.split("=", 1)[1], cwd, worktree)
            result[index] = "--manifest-path=" + rel
            found_manifest = True
            index += 1
            continue
        short_m = _extract_short_manifest(word)
        if short_m is not None:
            prefix, attached = short_m
            if attached is None:
                if index + 1 >= len(result):
                    raise ValueError("-m needs a worktree-relative Cargo.toml")
                result[index + 1] = _resolve_manifest_rel(result[index + 1], cwd, worktree)
                index += 2
            else:
                result[index] = prefix + _resolve_manifest_rel(attached, cwd, worktree)
                index += 1
            found_manifest = True
            continue
        index += 1

    if not found_manifest:
        manifest_rel = _find_nearest_manifest(cwd, worktree)
        if manifest_rel != "Cargo.toml":
            result.extend(["--manifest-path", manifest_rel])
    return result


def build_arguments(arguments: list[str], source_root: Path) -> tuple[str, list[str], list[str], bool]:
    """Resolve worktree subpath, normalized Cargo args, local test args, and run_tests flag."""
    if arguments and arguments[0].startswith("+"):
        raise ValueError("Managed Cargo uses the build service's pinned toolchain; omit +toolchain overrides")
    if not arguments or arguments[0] not in {"build", "test", "check", "clippy"}:
        raise ValueError("Managed Cargo supports build, check, test, and clippy")

    resolved_root = source_root.resolve()
    cwd = Path.cwd().resolve()
    try:
        cwd.relative_to(resolved_root)
    except ValueError as err:
        raise ValueError(
            f"Current directory {cwd} must be inside SAFEYOLO_CARGO_SOURCE_ROOT ({resolved_root})"
        ) from err

    worktree = _find_worktree_root(cwd, resolved_root)
    subpath = worktree.relative_to(resolved_root).as_posix()

    subcommand = arguments[0]
    if subcommand == "clippy":
        cargo, tests, run_tests = list(arguments), [], False
    else:
        separator = arguments.index("--") if "--" in arguments else len(arguments)
        cargo, tests = list(arguments[:separator]), list(arguments[separator + 1 :])
        run_tests = subcommand == "test" and "--no-run" not in cargo
        if tests and subcommand != "test":
            raise ValueError("Only cargo test accepts independent test arguments after --")
        cargo = selected_tests(cargo, tests, run_tests)

    split_at = cargo.index("--") if "--" in cargo else len(cargo)
    head = _normalize_manifest_args(cargo[:split_at], cwd, worktree)
    return subpath, head + cargo[split_at:], tests, run_tests


def _previous_takes_value(previous: str) -> bool:
    if previous in {
        "--package",
        "-p",
        "--features",
        "-F",
        "--manifest-path",
        "-m",
        "--target",
        "--profile",
        "--test",
        "--bin",
        "--example",
        "--bench",
        "--exclude",
        "--color",
    }:
        return True
    if previous.startswith("-") and not previous.startswith("--") and len(previous) > 1:
        for pos, ch in enumerate(previous[1:], start=1):
            if ch in ("p", "F", "m"):
                return pos == len(previous) - 1
    return False


def selected_tests(cargo: list[str], tests: list[str], run_tests: bool) -> list[str]:
    if "--doc" in cargo:
        raise ValueError("Documentation tests compile at execution time; use isolated CI")
    if run_tests and not any(
        word in {"--lib", "--tests", "--bins", "--examples", "--all-targets", "--test", "--bin", "--example"}
        or word.startswith(("--test=", "--bin=", "--example="))
        for word in cargo
    ):
        raise ValueError(
            "Select test executables with --lib, --tests, --test, --bin, --example, or --all-targets; "
            "documentation tests need isolated CI"
        )
    if cargo[0] == "test":
        selected: list[str] = []
        positional_filters: list[str] = []
        previous = ""
        for word in cargo[1:]:
            if not word.startswith("-") and not _previous_takes_value(previous):
                positional_filters.append(word)
            else:
                selected.append(word)
            previous = word
        tests[:0] = positional_filters
        cargo = [cargo[0], *selected]
    return cargo


def _verify_file(path: Path, expected_bytes: int, expected_sha256: str) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    if path.stat().st_size != expected_bytes:
        return False
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest() == expected_sha256


def resolve_worker_binary(
    client: BuildClient,
    artifact: dict[str, Any],
    artifacts_cache: Path,
    artifacts_ro: Path | None,
) -> Path:
    """Return a SHA-256-verified local binary path, preferring a shared read-only mount."""
    expected_sha = str(artifact["sha256"])
    if not SHA256_RE.match(expected_sha):
        raise ValueError("Managed Cargo artifact reported an invalid SHA-256 digest")
    expected_bytes = int(artifact["bytes"])

    if artifacts_ro is not None and artifact.get("relative_path"):
        shared = (artifacts_ro / artifact["relative_path"]).resolve()
        try:
            common = Path(os.path.commonpath([str(artifacts_ro.resolve()), str(shared)]))
        except ValueError:
            common = None
        if common == artifacts_ro.resolve() and shared.exists():
            if not _verify_file(shared, expected_bytes, expected_sha):
                raise ValueError("Shared read-only artifact digest differs; no test was run")
            return shared

    artifacts_cache.mkdir(parents=True, exist_ok=True)
    cached = artifacts_cache / expected_sha
    if cached.exists():
        if not _verify_file(cached, expected_bytes, expected_sha):
            raise ValueError("Managed Cargo cached artifact digest differs; no test was run")
        return cached

    fd, tmp_name = tempfile.mkstemp(prefix=".download-", dir=artifacts_cache)
    os.close(fd)
    tmp_path = Path(tmp_name)
    tmp_path.unlink()
    client.download_to(str(artifact["url"]), tmp_path, expected_bytes, expected_sha)
    tmp_path.replace(cached)
    return cached


def wait_for_job(client: BuildClient, job_id: str) -> dict[str, Any]:
    """Stream build diagnostics until completion; cancel once on KeyboardInterrupt."""
    offset = 0
    try:
        while True:
            job = client.request_json("GET", f"/builds/{urllib.parse.quote(job_id, safe='')}")
            while offset < int(job.get("output_bytes", 0)):
                chunk = client.request_json(
                    "GET",
                    f"/builds/{urllib.parse.quote(job_id, safe='')}/output?offset={offset}&limit=65536",
                )
                text = chunk.get("text", "")
                if text:
                    sys.stderr.write(text)
                    sys.stderr.flush()
                next_offset = int(chunk.get("next_offset", offset))
                if next_offset <= offset:
                    break
                offset = next_offset
            if job["state"] not in {"queued", "running"}:
                return job
            time.sleep(POLL_INTERVAL_SECONDS)
    except KeyboardInterrupt:
        try:
            cancelled = client.request_json(
                "POST", f"/builds/{urllib.parse.quote(job_id, safe='')}/cancel"
            )
            print(
                f"Managed Cargo cancel {job_id}: {cancelled.get('state', 'cancelled')}",
                file=sys.stderr,
            )
        except BuildServiceError as err:
            print(f"Managed Cargo cancel {job_id} failed: {err}", file=sys.stderr)
        raise


def _format_peak_memory(peak_bytes: Any) -> str:
    if isinstance(peak_bytes, int) and not isinstance(peak_bytes, bool) and peak_bytes >= 0:
        return f"; peak {peak_bytes / (1024 * 1024):.1f} MiB"
    return ""


def run(arguments: list[str]) -> int:
    source_root_raw = os.environ.get("SAFEYOLO_CARGO_SOURCE_ROOT")
    if not source_root_raw:
        raise ValueError("Managed Cargo needs SAFEYOLO_CARGO_SOURCE_ROOT")
    source_root = Path(source_root_raw)
    artifacts_cache = Path(
        os.environ.get("SAFEYOLO_CARGO_ARTIFACTS", str(Path(tempfile.gettempdir()) / "safeyolo-cargo-artifacts"))
    )
    artifacts_ro_raw = os.environ.get("SAFEYOLO_CARGO_ARTIFACTS_RO")
    artifacts_ro = Path(artifacts_ro_raw) if artifacts_ro_raw else None

    subpath, cargo_args, test_args, run_tests = build_arguments(arguments, source_root)
    client = connect()
    job = client.request_json(
        "POST",
        "/builds",
        {"subpath": subpath, "cargo_args": cargo_args},
    )
    job_id = str(job["job_id"])
    print(f"Managed Cargo {job_id} ({subpath}): {' '.join(cargo_args)}", file=sys.stderr, flush=True)

    if job["state"] in {"queued", "running"}:
        job = wait_for_job(client, job_id)

    peak_suffix = _format_peak_memory(job.get("peak_memory_bytes"))
    if job["state"] != "completed":
        print(
            f"Managed Cargo {job['state']}: {job.get('detail', '')}; job {job_id}{peak_suffix}",
            file=sys.stderr,
        )
        exit_code = job.get("exit_code")
        return int(exit_code) if isinstance(exit_code, int) and exit_code != 0 else 1

    action = "reused" if job.get("reused") else "built"
    print(
        f"Managed Cargo {action} {job['cache_key'][:12]}; source {job['source_sha256'][:12]}{peak_suffix}",
        file=sys.stderr,
    )

    test_binaries_run = 0
    for artifact in job.get("artifacts", []):
        binary = resolve_worker_binary(client, artifact, artifacts_cache, artifacts_ro)
        if run_tests and artifact.get("test"):
            test_binaries_run += 1
            print(
                f"Managed Cargo test in this worker: {artifact['sha256'][:12]}  {binary}",
                file=sys.stderr,
                flush=True,
            )
            rc = subprocess.run([str(binary), *test_args], check=False).returncode
            if rc != 0:
                return rc
            continue
        print(f"{artifact['sha256']}  {binary}")

    if run_tests and test_binaries_run == 0:
        print("Managed Cargo: Cargo produced no test executable for the selected arguments", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    try:
        return run(sys.argv[1:])
    except BuildServiceError as error:
        print(f"Managed Cargo: {error}", file=sys.stderr)
        return 1
    except (ValueError, OSError) as error:
        print(f"Managed Cargo: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
