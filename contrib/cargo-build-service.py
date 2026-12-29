#!/usr/bin/env python3
"""Single-slot Cargo build service with cgroup v2, bubblewrap, and artifact reuse.

Replaces the high-ceremony host-executor rust_build path with a standing local
HTTP service configured once per host and role:
- One FIFO compilation slot across all workers plus forced --jobs=1
- Per-job Linux cgroup v2 memory/PID limits and confirmed descendant cleanup
- Disconnected bubblewrap sandbox with private /proc (stock rust-lld works)
- External build volume and free-space reserve enforcement
- Role-scoped worktree parent roots (no per-branch config edits or restarts)
- Structural Cargo flag guard supporting build, check, test, and clippy
- Content-addressed immutable artifact reuse and bounded job/artifact retention
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import errno
import hashlib
import hmac
import http.server
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any

ALLOWED_SUBCOMMANDS = frozenset({"build", "check", "test", "clippy"})
FORBIDDEN_CARGO_FLAGS = frozenset({
    "--jobs",
    "--config",
    "--target-dir",
    "--out-dir",
    "--artifact-dir",
    "--message-format",
    "--lockfile-path",
})
CLIPPY_LINT_FLAGS = frozenset({
    "-D",
    "-W",
    "-A",
    "-F",
    "--deny",
    "--warn",
    "--allow",
    "--forbid",
    "--cap-lints",
})
LINT_NAME_RE = re.compile(r"^[A-Za-z0-9_:-]+$")
HEX_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
ARTIFACT_NAME_RE = re.compile(r"^binary-[0-9]+$")
DEFAULT_EXCLUDES = (
    ".git",
    "target",
    "proxy/target",
    "host-executor/target",
    ".venv",
    "cli/.venv",
    "tools/acceptance/.venv",
    ".pytest_cache",
    ".ruff_cache",
)
DEFAULT_CARGO_HOME_WRITABLE = (
    ".package-cache",
    ".package-cache-mutate",
    ".global-cache",
    ".global-cache-wal",
    ".global-cache-shm",
)


class RequestError(Exception):
    """Client-visible HTTP refusal with status code."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


@dataclasses.dataclass(frozen=True)
class RoleConfig:
    name: str
    token: str
    worktree_roots: tuple[Path, ...]


@dataclasses.dataclass(frozen=True)
class BuildConfig:
    listen: str | None
    socket_path: Path | None
    volume: Path
    expected_filesystem: str | None
    expected_device: str | None
    reserve_bytes: int
    cargo: Path
    target_dir: Path
    cargo_home: Path
    scratch_dir: Path
    artifacts_dir: Path
    sandbox: str
    bwrap: Path
    read_only_paths: tuple[Path, ...]
    cargo_home_writable_files: tuple[str, ...]
    cgroup_root: Path | None
    memory_bytes: int
    pids_max: int
    timeout_seconds: int
    max_output_bytes: int
    max_retained_jobs: int
    max_artifacts: int
    source_exclude: tuple[str, ...]
    env: dict[str, str]
    roles: dict[str, RoleConfig]
    allow_missing_swap_max: bool = False


@dataclasses.dataclass
class BuildArtifact:
    name: str
    sha256: str
    bytes: int
    test: bool

    def to_dict(self, cache_key: str) -> dict[str, Any]:
        return {
            "name": self.name,
            "sha256": self.sha256,
            "bytes": self.bytes,
            "test": self.test,
            "url": f"/artifacts/{cache_key}/{self.name}",
            "relative_path": f"{cache_key}/{self.name}",
        }


@dataclasses.dataclass
class BuildJob:
    job_id: str
    role: str
    worktree: Path
    subpath: str
    cargo_args: list[str]
    cache_key: str
    source_sha256: str
    root_index: int = 0
    cacheable: bool = True
    state: str = "queued"
    reused: bool = False
    exit_code: int | None = None
    detail: str = "queued"
    artifacts: list[dict[str, Any]] = dataclasses.field(default_factory=list)
    artifact_key: str = ""
    created_at: float = dataclasses.field(default_factory=time.time)
    started_at: float | None = None
    finished_at: float | None = None
    cancel_requested: bool = False
    output_truncated: bool = False
    peak_memory_bytes: int | None = None
    _output: bytearray = dataclasses.field(default_factory=bytearray, repr=False)

    def to_dict(self) -> dict[str, Any]:
        duration = None
        if self.started_at is not None:
            end = self.finished_at if self.finished_at is not None else time.time()
            duration = round(max(0.0, end - self.started_at), 3)
        return {
            "job_id": self.job_id,
            "role": self.role,
            "subpath": self.subpath,
            "cargo_args": self.cargo_args,
            "cache_key": self.cache_key,
            "artifact_key": self.artifact_key or self.cache_key,
            "source_sha256": self.source_sha256,
            "state": self.state,
            "reused": self.reused,
            "exit_code": self.exit_code,
            "detail": self.detail,
            "output_bytes": len(self._output),
            "output_truncated": self.output_truncated,
            "artifacts": self.artifacts,
            "duration_seconds": duration,
            "peak_memory_bytes": self.peak_memory_bytes,
        }


def _read_token(role_name: str, raw: dict[str, Any]) -> str:
    token = raw.get("token")
    token_file = raw.get("token_file")
    if token and token_file:
        raise ValueError(f"role {role_name}: specify only one of token or token_file")
    if token_file:
        token = Path(token_file).read_text(encoding="utf-8").strip()
    if not isinstance(token, str) or not token:
        raise ValueError(f"role {role_name}: non-empty token or token_file is required")
    return token


def load_config(path: Path) -> BuildConfig:
    """Load and validate static service configuration."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("configuration root must be a JSON object")

    listen = raw.get("listen")
    socket_raw = raw.get("socket")
    if bool(listen) == bool(socket_raw):
        raise ValueError("configure exactly one of 'listen' (host:port) or 'socket' (unix path)")

    volume = Path(raw["volume"]).resolve()
    if not volume.is_dir():
        raise ValueError(f"build volume does not exist: {volume}")

    sandbox = raw.get("sandbox", "bwrap")
    if sandbox not in {"bwrap", "none"}:
        raise ValueError("sandbox must be 'bwrap' or 'none'")

    roles_raw = raw.get("roles")
    if not isinstance(roles_raw, dict) or not roles_raw:
        raise ValueError("at least one role must be configured under 'roles'")

    roles: dict[str, RoleConfig] = {}
    for role_name, role_spec in roles_raw.items():
        if not isinstance(role_spec, dict):
            raise ValueError(f"role {role_name} must be an object")
        roots_raw = role_spec.get("worktree_roots")
        if not isinstance(roots_raw, list) or not roots_raw:
            raise ValueError(f"role {role_name} needs non-empty worktree_roots")
        roots = tuple(Path(item).resolve() for item in roots_raw)
        roles[role_name] = RoleConfig(
            name=role_name,
            token=_read_token(role_name, role_spec),
            worktree_roots=roots,
        )

    cgroup_raw = raw.get("cgroup_root")
    env_raw = raw.get("env", {})
    if not isinstance(env_raw, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in env_raw.items()
    ):
        raise ValueError("env must be a string-to-string object")

    config = BuildConfig(
        listen=listen,
        socket_path=Path(socket_raw).resolve() if socket_raw else None,
        volume=volume,
        expected_filesystem=raw.get("expected_filesystem"),
        expected_device=raw.get("expected_device"),
        reserve_bytes=int(raw.get("reserve_bytes", 20 * 1024 * 1024 * 1024)),
        cargo=Path(os.path.abspath(raw.get("cargo", shutil.which("cargo") or "/usr/bin/cargo"))),
        target_dir=Path(raw["target_dir"]).resolve(),
        cargo_home=Path(raw["cargo_home"]).resolve(),
        scratch_dir=Path(raw["scratch_dir"]).resolve(),
        artifacts_dir=Path(raw["artifacts_dir"]).resolve(),
        sandbox=sandbox,
        bwrap=Path(raw.get("bwrap", shutil.which("bwrap") or "/usr/bin/bwrap")).resolve(),
        read_only_paths=tuple(
            Path(item)
            for item in raw.get(
                "read_only_paths",
                ["/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache"],
            )
        ),
        cargo_home_writable_files=tuple(
            raw.get("cargo_home_writable_files", list(DEFAULT_CARGO_HOME_WRITABLE))
        ),
        cgroup_root=Path(cgroup_raw).resolve() if cgroup_raw else None,
        memory_bytes=int(raw.get("memory_bytes", 8 * 1024 * 1024 * 1024)),
        pids_max=int(raw.get("pids_max", 256)),
        timeout_seconds=int(raw.get("timeout_seconds", 900)),
        max_output_bytes=int(raw.get("max_output_bytes", 4 * 1024 * 1024)),
        max_retained_jobs=int(raw.get("max_retained_jobs", 200)),
        max_artifacts=int(raw.get("max_artifacts", 64)),
        source_exclude=tuple(raw.get("source_exclude", list(DEFAULT_EXCLUDES))),
        env=dict(env_raw),
        roles=roles,
        allow_missing_swap_max=bool(raw.get("allow_missing_swap_max", False)),
    )
    validate_config(config)
    return config


def validate_config(config: BuildConfig) -> None:
    """Verify static paths, positive bounds, and build directories."""
    positive_fields = (
        ("reserve_bytes", config.reserve_bytes),
        ("memory_bytes", config.memory_bytes),
        ("pids_max", config.pids_max),
        ("timeout_seconds", config.timeout_seconds),
        ("max_output_bytes", config.max_output_bytes),
        ("max_retained_jobs", config.max_retained_jobs),
        ("max_artifacts", config.max_artifacts),
    )
    for name, value in positive_fields:
        if value <= 0:
            raise ValueError(f"{name} must be positive")
    if not os.access(config.cargo, os.X_OK):
        raise ValueError(f"cargo executable is not executable: {config.cargo}")
    if config.sandbox == "bwrap" and not os.access(config.bwrap, os.X_OK):
        raise ValueError(f"bwrap executable is not executable: {config.bwrap}")
    if config.cgroup_root is not None and not config.cgroup_root.is_dir():
        raise ValueError(f"cgroup_root directory does not exist: {config.cgroup_root}")

    for directory in (config.target_dir, config.scratch_dir, config.artifacts_dir):
        directory.mkdir(parents=True, exist_ok=True)
    if not config.cargo_home.is_dir():
        raise ValueError(f"cargo_home directory does not exist: {config.cargo_home}")

    _check_separate_dirs((
        config.target_dir,
        config.cargo_home,
        config.scratch_dir,
        config.artifacts_dir,
    ))


def _check_separate_dirs(managed_dirs: tuple[Path, ...]) -> None:
    for index, first in enumerate(managed_dirs):
        for other_index, second in enumerate(managed_dirs):
            if index != other_index and (first == second or second in first.parents):
                raise ValueError(f"managed directories must be separate: {first} vs {second}")


def _decode_mountinfo_path(raw: str) -> str:
    return (
        raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def _find_mount(volume: Path) -> tuple[str, str] | None:
    mountinfo = Path("/proc/self/mountinfo")
    if not mountinfo.is_file():
        return None
    target = str(volume)
    best: tuple[int, str, str] | None = None
    for line in mountinfo.read_text(encoding="utf-8").splitlines():
        if " - " not in line:
            continue
        left, right = line.split(" - ", 1)
        left_parts = left.split()
        right_parts = right.split()
        if len(left_parts) < 5 or not right_parts:
            continue
        mount_point = _decode_mountinfo_path(left_parts[4])
        if target == mount_point or (
            mount_point == "/" or target.startswith(mount_point.rstrip("/") + "/")
        ):
            score = len(mount_point)
            if best is None or score > best[0]:
                best = (score, left_parts[2], right_parts[0])
    if best is None:
        return None
    return best[1], best[2]


def _check_volume_mount(config: BuildConfig) -> None:
    if not (config.expected_filesystem or config.expected_device):
        return
    observed = _find_mount(config.volume)
    if observed is None:
        raise RequestError(503, "storage_unavailable", "cannot observe build volume mount")
    device, filesystem = observed
    if config.expected_device and device != config.expected_device:
        raise RequestError(
            503,
            "storage_unavailable",
            f"build volume device {device} differs from expected {config.expected_device}",
        )
    if config.expected_filesystem and filesystem != config.expected_filesystem:
        raise RequestError(
            503,
            "storage_unavailable",
            f"build volume filesystem {filesystem} differs from expected {config.expected_filesystem}",
        )


def check_volume_reserve(config: BuildConfig) -> int:
    """Verify backing volume mount, managed-directory device containment, and free-space reserve."""
    if not config.volume.is_dir():
        raise RequestError(503, "storage_unavailable", f"build volume missing: {config.volume}")
    _check_volume_mount(config)

    try:
        volume_dev = os.stat(config.volume).st_dev
    except OSError as exc:
        raise RequestError(503, "storage_unavailable", f"build volume stat failed: {exc}") from exc
    for candidate in (
        config.target_dir,
        config.cargo_home,
        config.scratch_dir,
        config.artifacts_dir,
    ):
        try:
            stat_result = os.stat(candidate)
        except OSError as exc:
            raise RequestError(
                503, "storage_unavailable", f"build path unavailable ({candidate}): {exc}"
            ) from exc
        if stat_result.st_dev != volume_dev:
            raise RequestError(
                503,
                "storage_unavailable",
                f"build path is not on the configured build volume: {candidate}",
            )

    try:
        vfs = os.statvfs(config.volume)
    except OSError as exc:
        raise RequestError(503, "storage_unavailable", f"build volume statvfs failed: {exc}") from exc
    free_bytes = int(vfs.f_bavail) * int(vfs.f_frsize)
    if free_bytes < config.reserve_bytes:
        raise RequestError(
            507,
            "disk_reserve_exceeded",
            f"build volume free space ({free_bytes} B) is below reserve ({config.reserve_bytes} B)",
        )
    return free_bytes


def _is_safe_relative(raw_path: str) -> bool:
    if not raw_path or "\x00" in raw_path or raw_path.startswith("/"):
        return False
    parts = Path(raw_path).parts
    return all(part not in {"..", "/"} for part in parts)


def open_worktree_fd(role: RoleConfig, subpath: str, root_index: int = 0) -> tuple[int, Path]:
    """Pin a caller-supplied relative worktree directory via O_NOFOLLOW traversal."""
    if not isinstance(subpath, str) or "\x00" in subpath:
        raise RequestError(400, "invalid_subpath", "subpath must be a relative path string")
    if subpath not in {"", "."} and not _is_safe_relative(subpath):
        raise RequestError(
            400, "invalid_subpath", "subpath must stay inside the role worktree root without '..'"
        )
    if (
        isinstance(root_index, bool)
        or not isinstance(root_index, int)
        or root_index < 0
        or root_index >= len(role.worktree_roots)
    ):
        raise RequestError(400, "invalid_root", "root_index is out of range for this role")

    root = role.worktree_roots[root_index].resolve()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        current_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        raise RequestError(404, "worktree_not_found", f"role worktree root unavailable: {exc}") from exc

    parts = [part for part in Path(subpath).parts if part not in {"", "."}]
    current_path = root
    try:
        for part in parts:
            next_fd = os.open(part, flags, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
            current_path = current_path / part
    except OSError as exc:
        os.close(current_fd)
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise RequestError(
                403, "path_outside_root", "subpath cannot traverse symlinks or non-directories"
            ) from exc
        if exc.errno == errno.ENOENT:
            raise RequestError(
                404, "worktree_not_found", f"worktree directory does not exist: {subpath}"
            ) from exc
        raise RequestError(403, "path_outside_root", f"cannot open worktree subpath: {exc}") from exc
    return current_fd, current_path


def resolve_worktree(role: RoleConfig, subpath: str, root_index: int = 0) -> Path:
    """Resolve and validate a caller-supplied relative worktree path within the role's root."""
    fd, path = open_worktree_fd(role, subpath, root_index)
    os.close(fd)
    return path


CLIPPY_INLINE_FLAG_RE = re.compile(
    r"^(?:-[DWAF]|--(?:deny|warn|allow|forbid|cap-lints)=)([A-Za-z0-9_:-]+)$"
)


def _validate_clippy_tail(tail: list[str]) -> None:
    index = 0
    while index < len(tail):
        token = tail[index]
        if token in CLIPPY_LINT_FLAGS:
            if index + 1 >= len(tail) or not LINT_NAME_RE.match(tail[index + 1]):
                raise RequestError(
                    400,
                    "invalid_arguments",
                    f"clippy lint flag {token} requires a valid lint name",
                )
            index += 2
            continue
        if CLIPPY_INLINE_FLAG_RE.match(token):
            index += 1
            continue
        raise RequestError(
            400,
            "invalid_arguments",
            f"only lint flags (-D/-W/-A/-F/--cap-lints) are permitted after '--' for cargo clippy: {token}",
        )


def _validate_manifest_path(worktree: Path, manifest_value: str) -> None:
    if not _is_safe_relative(manifest_value):
        raise RequestError(
            400,
            "invalid_manifest_path",
            "manifest path must be relative to the selected worktree",
        )
    resolved_manifest = (worktree / manifest_value).resolve()
    try:
        common = Path(os.path.commonpath([str(worktree), str(resolved_manifest)]))
    except ValueError as exc:
        raise RequestError(
            400, "invalid_manifest_path", "manifest path escapes the selected worktree"
        ) from exc
    if common != worktree or not resolved_manifest.is_file():
        raise RequestError(
            400,
            "invalid_manifest_path",
            f"manifest path not found inside worktree: {manifest_value}",
        )


def _inspect_short_cluster(word: str) -> tuple[bool, str | None]:
    """Check a single-dash short-flag cluster for forbidden flags and return (has_m, attached_value)."""
    for pos, ch in enumerate(word[1:], start=1):
        if ch in ("j", "Z", "C"):
            raise RequestError(
                400,
                "forbidden_flag",
                f"build service owns job count, directory, and toolchain stability; flag not allowed: {word}",
            )
        if ch == "m":
            rest = word[pos + 1 :]
            if rest.startswith("="):
                return True, rest[1:]
            return True, (rest if rest else None)
        if ch in ("p", "F"):
            # Remaining characters (or the next argv token) belong to -p/--package or -F/--features.
            return False, None
    return False, None


def _check_cargo_flag(word: str) -> tuple[bool, str | None]:
    """Validate a single Cargo flag; returns (has_short_manifest, attached_manifest_value)."""
    if word == "--doc":
        raise RequestError(
            400,
            "unsupported_arguments",
            "documentation tests compile during execution; use isolated CI",
        )
    if word.startswith("--"):
        for forbidden in FORBIDDEN_CARGO_FLAGS:
            if word == forbidden or word.startswith(forbidden + "="):
                raise RequestError(
                    400,
                    "forbidden_flag",
                    f"build service owns {forbidden}; callers cannot override it",
                )
        return False, None
    if word.startswith("-") and len(word) > 1:
        return _inspect_short_cluster(word)
    return False, None


def _split_cargo_args(raw_args: list[str], subcommand: str) -> tuple[list[str], list[str]]:
    if "--" not in raw_args:
        return list(raw_args), []
    sep = raw_args.index("--")
    head, tail = list(raw_args[:sep]), list(raw_args[sep + 1 :])
    if subcommand != "clippy":
        raise RequestError(
            400,
            "invalid_arguments",
            "pass test arguments after '--' to the worker test runner, not the build service",
        )
    _validate_clippy_tail(tail)
    return head, tail


def _validate_head_flags(head: list[str], worktree: Path) -> None:
    index = 1
    while index < len(head):
        word = head[index]
        if word == "--manifest-path":
            if index + 1 >= len(head):
                raise RequestError(400, "invalid_manifest_path", "--manifest-path requires a value")
            _validate_manifest_path(worktree, head[index + 1])
            index += 2
            continue
        if word.startswith("--manifest-path="):
            _validate_manifest_path(worktree, word.split("=", 1)[1])
            index += 1
            continue
        has_short_m, attached = _check_cargo_flag(word)
        if has_short_m:
            if attached is None:
                if index + 1 >= len(head):
                    raise RequestError(400, "invalid_manifest_path", "-m requires a value")
                _validate_manifest_path(worktree, head[index + 1])
                index += 2
            else:
                _validate_manifest_path(worktree, attached)
                index += 1
            continue
        index += 1


def validate_cargo_args(raw_args: Any, worktree: Path, target_dir: Path) -> list[str]:
    """Validate and normalize Cargo arguments while keeping daemon ownership of jobs/paths."""
    if not isinstance(raw_args, list) or not raw_args or not all(isinstance(x, str) for x in raw_args):
        raise RequestError(400, "invalid_arguments", "cargo_args must be a non-empty list of strings")
    if any("\x00" in word for word in raw_args):
        raise RequestError(400, "invalid_arguments", "cargo_args cannot contain NUL bytes")

    subcommand = raw_args[0]
    if subcommand not in ALLOWED_SUBCOMMANDS:
        raise RequestError(
            400,
            "unsupported_subcommand",
            "cargo build service supports build, check, test, and clippy",
        )

    head, tail = _split_cargo_args(raw_args, subcommand)
    _validate_head_flags(head, worktree)

    # Canonicalize daemon-owned flags (--frozen = --offline + --locked; test --no-run)
    # so equivalent invocations share one cache key and Cargo never mutates Cargo.lock.
    strip_flags = {"--frozen", "--offline", "--locked"}
    if subcommand == "test":
        strip_flags.add("--no-run")
    normalized = [head[0], *(word for word in head[1:] if word not in strip_flags)]
    normalized.extend([
        "--frozen",
        "--jobs=1",
        "--message-format=json-render-diagnostics",
        f"--target-dir={target_dir}",
    ])
    if subcommand == "test":
        normalized.append("--no-run")
    if tail:
        normalized.extend(["--", *tail])
    return normalized


def _is_excluded(rel_posix: str, excludes: tuple[str, ...]) -> bool:
    for prefix in excludes:
        clean = prefix.strip("/")
        if clean and (rel_posix == clean or rel_posix.startswith(clean + "/")):
            return True
    return False


def _hash_regular_file(full_path: str, rel_path: str, digest: Any) -> bool:
    try:
        fd = os.open(full_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return False
        raise
    with os.fdopen(fd, "rb") as handle:
        fst = os.fstat(handle.fileno())
        if not stat.S_ISREG(fst.st_mode):
            return False
        file_hash = hashlib.file_digest(handle, "sha256").hexdigest()
    executable = "1" if (fst.st_mode & 0o111) else "0"
    digest.update(
        f"F\x00{rel_path}\x00{executable}\x00{file_hash}\n".encode("utf-8", "surrogateescape")
    )
    return True


def _hash_entry(
    full_path: str, rel_path: str, digest: Any, worktree_resolved: Path, excludes: tuple[str, ...],
) -> bool:
    """Hash one worktree entry without following symlinks; returns False if uncacheable."""
    try:
        st = os.lstat(full_path)
    except FileNotFoundError:
        # Expected race if an editor removes a temporary file during walk;
        # post-build verification catches any mid-build modification.
        return True
    if stat.S_ISLNK(st.st_mode):
        try:
            link_target = os.readlink(full_path)
        except FileNotFoundError:
            return False
        digest.update(f"L\x00{rel_path}\x00{link_target}\n".encode("utf-8", "surrogateescape"))
        try:
            resolved_target = Path(full_path).resolve(strict=True).relative_to(worktree_resolved).as_posix()
        except (OSError, ValueError, RuntimeError):
            # Unresolved or external links cannot supply a shared-cache identity.
            return False
        # An excluded alias can retarget this link without changing its spelling.
        digest.update(f"R\x00{rel_path}\x00{resolved_target}\n".encode("utf-8", "surrogateescape"))
        return not _is_excluded(resolved_target, excludes)
    if stat.S_ISREG(st.st_mode):
        return _hash_regular_file(full_path, rel_path, digest)
    return True


def hash_source_tree_checked(worktree: Path, excludes: tuple[str, ...]) -> tuple[str, bool]:
    """Compute a deterministic worktree digest and whether the tree is safe for shared caching."""
    digest = hashlib.sha256()
    root_resolved = worktree.resolve()
    root_str = str(root_resolved)
    cacheable = True
    for dirpath, dirnames, filenames in os.walk(root_str, topdown=True, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root_str)
        rel_dir_posix = "" if rel_dir == "." else rel_dir.replace(os.sep, "/")

        kept_dirs: list[str] = []
        for name in sorted(dirnames):
            rel_child = f"{rel_dir_posix}/{name}" if rel_dir_posix else name
            if _is_excluded(rel_child, excludes):
                continue
            full_child = os.path.join(dirpath, name)
            if os.path.islink(full_child):
                cacheable = (
                    _hash_entry(full_child, rel_child, digest, root_resolved, excludes) and cacheable
                )
            else:
                kept_dirs.append(name)
        dirnames[:] = kept_dirs

        for name in sorted(filenames):
            rel_file = f"{rel_dir_posix}/{name}" if rel_dir_posix else name
            if not _is_excluded(rel_file, excludes):
                cacheable = (
                    _hash_entry(os.path.join(dirpath, name), rel_file, digest, root_resolved, excludes)
                    and cacheable
                )
    return digest.hexdigest(), cacheable


def hash_source_tree(worktree: Path, excludes: tuple[str, ...]) -> str:
    """Compute a deterministic content digest of the worktree without copying or fsyncing."""
    digest, _ = hash_source_tree_checked(worktree, excludes)
    return digest


def probe_toolchain_id(config: BuildConfig) -> str:
    """Capture a lightweight toolchain fingerprint once at service startup."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "CARGO_HOME": str(config.cargo_home),
    }
    for key in ("RUSTUP_HOME", "RUSTUP_TOOLCHAIN"):
        if key in os.environ:
            env[key] = os.environ[key]
    env.update(config.env)
    cargo_ver = subprocess.run(
        [str(config.cargo), "--version"],
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    ).stdout.strip()
    rustc_path = config.cargo.with_name("rustc")
    if os.access(rustc_path, os.X_OK):
        rustc_ver = subprocess.run(
            [str(rustc_path), "--version", "--verbose"],
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        ).stdout.strip()
    else:
        rustc_ver = ""
    return hashlib.sha256(f"{cargo_ver}\n{rustc_ver}\n".encode()).hexdigest()


def compute_cache_key(
    source_sha256: str,
    toolchain_id: str,
    cargo_args: list[str],
    static_env: dict[str, str],
) -> str:
    payload = json.dumps(
        {
            "source_sha256": source_sha256,
            "toolchain_id": toolchain_id,
            "cargo_args": cargo_args,
            "env": sorted(static_env.items()),
        },
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class CgroupGuard:
    """Per-job cgroup v2 memory/PID cap and confirmed descendant termination."""

    def __init__(self, root: Path, job_id: str, memory_bytes: int, pids_max: int, allow_missing_swap_max: bool):
        self.path = root / job_id
        self.memory_bytes = memory_bytes
        self.pids_max = pids_max
        self.allow_missing_swap_max = allow_missing_swap_max
        self.peak_memory_bytes: int | None = None

    def setup(self) -> Path:
        self.path.mkdir(exist_ok=False)
        try:
            (self.path / "memory.max").write_text(str(self.memory_bytes), encoding="utf-8")
            (self.path / "memory.oom.group").write_text("1", encoding="utf-8")
            (self.path / "pids.max").write_text(str(self.pids_max), encoding="utf-8")
            swap_control = self.path / "memory.swap.max"
            if swap_control.exists():
                swap_control.write_text("0", encoding="utf-8")
            elif not self.allow_missing_swap_max:
                meminfo = Path("/proc/meminfo").read_text(encoding="utf-8")
                if not any(
                    line.startswith("SwapTotal:") and line.split() == ["SwapTotal:", "0", "kB"]
                    for line in meminfo.splitlines()
                ):
                    raise OSError("memory.swap.max is absent and host swap is non-zero")
        except OSError:
            self.kill_and_remove()
            raise
        return self.path / "cgroup.procs"

    def read_memory_peak(self) -> int | None:
        """Read cgroup v2 memory.peak in bytes when exposed by the kernel (Linux 5.19+)."""
        try:
            raw = (self.path / "memory.peak").read_text(encoding="utf-8").strip()
            value = int(raw)
        except (OSError, ValueError):
            # Pre-5.19 kernels or stripped cgroup mounts omit memory.peak; treat as unavailable.
            return None
        return value if value >= 0 else None

    def is_empty(self) -> bool:
        if not self.path.exists():
            return True
        try:
            events = (self.path / "cgroup.events").read_text(encoding="utf-8")
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return any(line.strip() == "populated 0" for line in events.splitlines())

    def _signal_cgroup(self) -> None:
        kill_file = self.path / "cgroup.kill"
        if kill_file.exists():
            try:
                kill_file.write_text("1", encoding="utf-8")
                return
            except OSError:
                # Fall back to signaling individual PIDs from cgroup.procs below.
                pass
        procs_file = self.path / "cgroup.procs"
        try:
            pids = procs_file.read_text(encoding="utf-8").splitlines()
        except OSError:
            return
        for raw_pid in pids:
            try:
                os.kill(int(raw_pid.strip()), signal.SIGKILL)
            except (ValueError, ProcessLookupError, PermissionError):
                # PID exited or could not be parsed; is_empty() verifies actual quiescence.
                pass

    def _remove_cgroup_dir(self, deadline: float) -> bool:
        while True:
            try:
                self.path.rmdir()
                return True
            except FileNotFoundError:
                return True
            except OSError as exc:
                if exc.errno == errno.EBUSY and time.monotonic() < deadline:
                    time.sleep(0.02)
                    continue
                return False

    def kill_and_remove(self, timeout_seconds: float = 5.0) -> bool:
        if not self.path.exists():
            return True
        self._signal_cgroup()
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            if self.is_empty():
                break
            self._signal_cgroup()
            time.sleep(0.02)
        peak = self.read_memory_peak()
        if peak is not None:
            self.peak_memory_bytes = peak
        if not self.is_empty():
            return False
        return self._remove_cgroup_dir(deadline)


def reconcile_cgroups(cgroup_root: Path) -> None:
    """Kill and remove any leftover per-job cgroups from a previous daemon run."""
    if not cgroup_root.is_dir():
        raise ValueError(f"cgroup_root does not exist: {cgroup_root}")
    for entry in sorted(cgroup_root.iterdir()):
        if entry.is_dir() and entry.name.startswith("build-"):
            guard = CgroupGuard(cgroup_root, entry.name, 1, 1, True)
            if not guard.kill_and_remove():
                raise RuntimeError(f"prior job cgroup remained populated after cgroup.kill: {entry}")


def _collect_ro_mounts(config: BuildConfig, child_env: dict[str, str]) -> list[Path]:
    candidates: list[Path] = [
        *config.read_only_paths,
        config.cargo.parent,
        config.cargo.resolve().parent,
        config.cargo_home,
    ]
    for bin_dir in (config.cargo.parent, config.cargo.resolve().parent):
        prefix = bin_dir.parent
        if bin_dir.name == "bin" and prefix not in (Path("/"), Path("/usr")) and (prefix / "lib").is_dir():
            candidates.append(prefix)
    rustup_home = child_env.get("RUSTUP_HOME")
    if rustup_home:
        candidates.append(Path(rustup_home))
    return candidates


def build_sandbox_command(
    config: BuildConfig,
    worktree: Path,
    cargo_args: list[str],
    child_env: dict[str, str],
    worktree_fd: int | None = None,
) -> list[str]:
    """Build the argv for launching Cargo, either confined in bubblewrap or direct."""
    cargo_cmd = [str(config.cargo), *cargo_args]
    if config.sandbox == "none":
        return cargo_cmd

    cmd: list[str] = [
        str(config.bwrap),
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-net",
        "--disable-userns",
        "--new-session",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
    ]
    seen_ro: set[Path] = set()
    for ro_path in _collect_ro_mounts(config, child_env):
        if ro_path.exists() and ro_path not in seen_ro:
            resolved = ro_path.resolve()
            cmd.extend(["--ro-bind", str(resolved), str(ro_path)])
            if resolved != ro_path and resolved not in seen_ro:
                cmd.extend(["--ro-bind", str(resolved), str(resolved)])
            seen_ro.add(ro_path)
            seen_ro.add(resolved)

    if worktree_fd is not None:
        cmd.extend(["--ro-bind-fd", str(worktree_fd), str(worktree)])
    else:
        cmd.extend(["--ro-bind", str(worktree), str(worktree)])

    job_scratch = Path(child_env.get("TMPDIR", str(config.scratch_dir)))
    cmd.extend(["--bind", str(config.target_dir), str(config.target_dir)])
    cmd.extend(["--bind", str(job_scratch), str(job_scratch)])

    for filename in config.cargo_home_writable_files:
        bookkeeping = config.cargo_home / filename
        if bookkeeping.exists() and not bookkeeping.is_symlink():
            cmd.extend(["--bind", str(bookkeeping), str(bookkeeping)])

    for key, value in sorted(child_env.items()):
        cmd.extend(["--setenv", key, value])

    cmd.extend(["--chdir", str(worktree), "--remount-ro", "/", "--", *cargo_cmd])
    return cmd


class BuildQueue:
    """Single-slot FIFO Cargo build queue with content-addressed artifact reuse."""

    def __init__(self, config: BuildConfig, toolchain_id: str | None = None):
        self.config = config
        self.toolchain_id = toolchain_id if toolchain_id is not None else probe_toolchain_id(config)
        self._lock = threading.Lock()
        self._condition = threading.Condition(self._lock)
        self._pending: collections.deque[str] = collections.deque()
        self._jobs: dict[str, BuildJob] = {}
        self._job_order: collections.deque[str] = collections.deque()
        self._active_job_id: str | None = None
        self._slot_unhealthy: str | None = None
        self._stop = False
        self._worker = threading.Thread(target=self._run_loop, name="cargo-build-slot", daemon=True)
        if config.cgroup_root is not None:
            reconcile_cgroups(config.cgroup_root)
        self._cleanup_leftover_dirs()
        self._worker.start()

    def _cleanup_leftover_dirs(self) -> None:
        for entry in self.config.artifacts_dir.iterdir():
            if entry.is_dir() and entry.name.startswith((".evict-", ".stage-")):
                try:
                    self._rmtree_readonly(entry)
                except OSError:
                    # Best-effort startup cleanup of previous crashed run's hidden dirs.
                    pass
        for entry in self.config.scratch_dir.iterdir():
            if entry.is_dir() and entry.name.startswith("job-"):
                try:
                    shutil.rmtree(entry)
                except OSError:
                    # Best-effort startup cleanup of prior job scratch directories.
                    pass

    def shutdown(self) -> None:
        with self._condition:
            self._stop = True
            for job in self._jobs.values():
                if job.state in {"queued", "running"}:
                    job.cancel_requested = True
            self._condition.notify_all()
        self._worker.join(timeout=10.0)

    def health(self) -> dict[str, Any]:
        free_bytes = None
        storage_ok = True
        try:
            free_bytes = check_volume_reserve(self.config)
        except RequestError:
            storage_ok = False
        with self._lock:
            queued_count = sum(
                1
                for jid in self._pending
                if (job := self._jobs.get(jid)) is not None and job.state == "queued"
            )
            return {
                "status": "ok" if (self._slot_unhealthy is None and storage_ok) else "degraded",
                "busy": self._active_job_id is not None,
                "queued": queued_count,
                "retained_jobs": len(self._jobs),
                "volume_free_bytes": free_bytes,
                "storage_ok": storage_ok,
                "slot_ok": self._slot_unhealthy is None,
                "toolchain_id": self.toolchain_id,
            }

    def authenticate(self, auth_header: str | None) -> RoleConfig:
        if not auth_header or not auth_header.startswith("Bearer "):
            raise RequestError(401, "unauthorized", "Bearer token required")
        presented = auth_header[len("Bearer ") :].strip()
        for role in self.config.roles.values():
            if hmac.compare_digest(presented, role.token):
                return role
        raise RequestError(403, "forbidden", "invalid build service token")

    def _verify_cached_item(self, entry_dir: Path, cache_key: str, item: dict[str, Any]) -> dict[str, Any] | None:
        name = item.get("name", "")
        if not ARTIFACT_NAME_RE.match(name):
            return None
        binary_path = entry_dir / name
        try:
            fd = os.open(binary_path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return None
        with os.fdopen(fd, "rb") as handle:
            fst = os.fstat(handle.fileno())
            if not stat.S_ISREG(fst.st_mode) or fst.st_size != item.get("bytes"):
                return None
            if hashlib.file_digest(handle, "sha256").hexdigest() != item.get("sha256"):
                return None
        return BuildArtifact(
            name=name,
            sha256=item["sha256"],
            bytes=item["bytes"],
            test=bool(item.get("test", False)),
        ).to_dict(cache_key)

    def _lookup_cached(self, cache_key: str) -> list[dict[str, Any]] | None:
        if not HEX_DIGEST_RE.match(cache_key):
            return None
        entry_dir = self.config.artifacts_dir / cache_key
        receipt_path = entry_dir / "receipt.json"
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if receipt.get("cache_key") != cache_key:
            return None
        verified: list[dict[str, Any]] = []
        for item in receipt.get("artifacts", []):
            checked = self._verify_cached_item(entry_dir, cache_key, item)
            if checked is None:
                return None
            verified.append(checked)
        try:
            os.utime(receipt_path, None)
        except OSError:
            # Touching mtime for LRU ordering is best-effort on read-only receipt files.
            pass
        return verified

    def _prune_old_jobs_locked(self) -> None:
        if len(self._jobs) <= self.config.max_retained_jobs:
            return
        kept: collections.deque[str] = collections.deque()
        excess = len(self._jobs) - self.config.max_retained_jobs
        while self._job_order:
            job_id = self._job_order.popleft()
            job = self._jobs.get(job_id)
            if job is None:
                continue
            if excess > 0 and job.state not in {"queued", "running"}:
                self._jobs.pop(job_id, None)
                excess -= 1
            else:
                kept.append(job_id)
        self._job_order = kept

    def submit(
        self,
        role: RoleConfig,
        subpath: str,
        raw_cargo_args: Any,
        root_index: int = 0,
    ) -> tuple[int, dict[str, Any]]:
        worktree = resolve_worktree(role, subpath, root_index)
        check_volume_reserve(self.config)
        cargo_args = validate_cargo_args(raw_cargo_args, worktree, self.config.target_dir)
        source_sha256, cacheable = hash_source_tree_checked(worktree, self.config.source_exclude)
        cache_key = compute_cache_key(source_sha256, self.toolchain_id, cargo_args, self.config.env)

        cached_artifacts = self._lookup_cached(cache_key) if cacheable else None
        job_id = "build-" + uuid.uuid4().hex[:16]
        if cached_artifacts is not None:
            now = time.time()
            job = BuildJob(
                job_id=job_id,
                role=role.name,
                worktree=worktree,
                subpath=subpath,
                cargo_args=cargo_args,
                cache_key=cache_key,
                artifact_key=cache_key,
                source_sha256=source_sha256,
                root_index=root_index,
                cacheable=cacheable,
                state="completed",
                reused=True,
                exit_code=0,
                detail="reused verified cached artifacts without taking the build slot",
                artifacts=cached_artifacts,
                created_at=now,
                started_at=now,
                finished_at=now,
            )
            with self._lock:
                self._jobs[job_id] = job
                self._job_order.append(job_id)
                self._prune_old_jobs_locked()
            return 200, job.to_dict()

        with self._condition:
            if self._slot_unhealthy is not None:
                raise RequestError(503, "slot_unhealthy", self._slot_unhealthy)
            job = BuildJob(
                job_id=job_id,
                role=role.name,
                worktree=worktree,
                subpath=subpath,
                cargo_args=cargo_args,
                cache_key=cache_key,
                artifact_key=cache_key,
                source_sha256=source_sha256,
                root_index=root_index,
                cacheable=cacheable,
            )
            self._jobs[job_id] = job
            self._job_order.append(job_id)
            self._pending.append(job_id)
            self._prune_old_jobs_locked()
            self._condition.notify()
            return 202, job.to_dict()

    def get_job(self, role: RoleConfig, job_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.role != role.name:
                raise RequestError(404, "job_not_found", f"unknown build job: {job_id}")
            return job.to_dict()

    @staticmethod
    def _utf8_safe_end(buf: bytes | bytearray, start: int, end: int, total: int) -> int:
        if end >= total or end <= start:
            return end
        # Back up over a trailing partial UTF-8 sequence so pagination never emits U+FFFD splits.
        safe = end
        while safe > start and (end - safe) < 4 and (buf[safe] & 0xC0) == 0x80:
            safe -= 1
        return safe if safe > start else end

    def get_output(self, role: RoleConfig, job_id: str, offset: int, limit: int) -> dict[str, Any]:
        if offset < 0 or limit <= 0:
            raise RequestError(400, "invalid_range", "offset must be >= 0 and limit > 0")
        capped_limit = min(limit, 512 * 1024)
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or job.role != role.name:
                raise RequestError(404, "job_not_found", f"unknown build job: {job_id}")
            total = len(job._output)
            start = min(offset, total)
            raw_end = min(start + capped_limit, total)
            end = self._utf8_safe_end(job._output, start, raw_end, total)
            chunk = bytes(job._output[start:end]).decode("utf-8", errors="replace")
            eof = end == total and job.state not in {"queued", "running"}
            return {
                "job_id": job_id,
                "offset": start,
                "next_offset": end,
                "total_bytes": total,
                "text": chunk,
                "eof": eof,
                "truncated": job.output_truncated,
            }

    def cancel(self, role: RoleConfig, job_id: str) -> dict[str, Any]:
        with self._condition:
            job = self._jobs.get(job_id)
            if job is None or job.role != role.name:
                raise RequestError(404, "job_not_found", f"unknown build job: {job_id}")
            if job.state == "queued":
                job.cancel_requested = True
                job.state = "cancelled"
                job.detail = "cancelled while queued"
                job.finished_at = time.time()
                try:
                    self._pending.remove(job_id)
                except ValueError:
                    # Job was already dequeued by the worker loop.
                    pass
            elif job.state == "running":
                job.cancel_requested = True
                job.detail = "cancellation requested"
            return job.to_dict()

    def open_artifact(self, role: RoleConfig, cache_key: str, name: str) -> tuple[int, str, int]:
        """Validate role scope and open an immutable artifact fd before HTTP headers are sent."""
        is_job_key = bool(re.match(r"^build-[0-9a-f]{16}$", cache_key))
        if not (HEX_DIGEST_RE.match(cache_key) or is_job_key):
            raise RequestError(400, "invalid_artifact_key", "invalid artifact key")
        if not ARTIFACT_NAME_RE.match(name):
            raise RequestError(400, "invalid_artifact_name", "invalid artifact name")
        entry_dir = self.config.artifacts_dir / cache_key
        receipt_path = entry_dir / "receipt.json"
        try:
            receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RequestError(404, "artifact_not_found", "artifact not found") from exc
        if is_job_key and receipt.get("producer_role") != role.name:
            raise RequestError(404, "artifact_not_found", "artifact not found")

        matched = next(
            (item for item in receipt.get("artifacts", []) if item.get("name") == name),
            None,
        )
        if matched is None:
            raise RequestError(404, "artifact_not_found", "artifact absent from receipt")

        try:
            expected_size = int(matched["bytes"])
            expected_sha256 = str(matched["sha256"])
        except (KeyError, TypeError, ValueError) as exc:
            raise RequestError(404, "artifact_not_found", "invalid artifact receipt") from exc
        try:
            fd = os.open(entry_dir / name, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError as exc:
            raise RequestError(404, "artifact_not_found", "artifact not found") from exc
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size != expected_size:
            os.close(fd)
            raise RequestError(404, "artifact_not_found", "artifact unavailable")
        return fd, expected_sha256, expected_size

    def _run_loop(self) -> None:
        while True:
            with self._condition:
                while not self._stop and (not self._pending or self._slot_unhealthy is not None):
                    self._condition.wait(timeout=0.5)
                if self._stop:
                    return
                job_id = self._pending.popleft()
                job = self._jobs.get(job_id)
                if job is None or job.state != "queued":
                    continue
                if job.cancel_requested:
                    job.state = "cancelled"
                    job.detail = "cancelled before launch"
                    job.finished_at = time.time()
                    continue
                job.state = "running"
                job.started_at = time.time()
                job.detail = "running"
                self._active_job_id = job_id

            try:
                self._execute_job(job)
            except Exception as exc:
                with self._lock:
                    self._slot_unhealthy = f"unexpected build worker error on {job.job_id}: {exc}"
                self._finish_job(job, "failed", f"unexpected worker error: {exc}")
            finally:
                with self._condition:
                    self._active_job_id = None
                    self._prune_old_jobs_locked()
                    self._condition.notify_all()

    def _append_output(self, job: BuildJob, data: bytes) -> None:
        if not data:
            return
        with self._lock:
            remaining = self.config.max_output_bytes - len(job._output)
            if job.output_truncated or remaining <= 0:
                job.output_truncated = True
                return
            if len(data) > remaining:
                cut = self._utf8_safe_end(data, 0, remaining, len(data))
                job._output.extend(data[:cut])
                job.output_truncated = True
            else:
                job._output.extend(data)

    def _build_child_env(self, job_scratch: Path) -> dict[str, str]:
        base_path = os.environ.get("PATH", "/usr/bin:/bin")
        cargo_bin = str(self.config.cargo.parent)
        path_value = f"{cargo_bin}:{base_path}" if cargo_bin not in base_path.split(":") else base_path
        env = {
            "PATH": path_value,
            "CARGO_HOME": str(self.config.cargo_home),
            "CARGO_TARGET_DIR": str(self.config.target_dir),
            "CARGO_BUILD_JOBS": "1",
            "TMPDIR": str(job_scratch),
            "TMP": str(job_scratch),
            "TEMP": str(job_scratch),
            "HOME": str(job_scratch),
        }
        for key in ("RUSTUP_HOME", "RUSTUP_TOOLCHAIN"):
            if key in os.environ:
                env[key] = os.environ[key]
        env.update(self.config.env)
        env["CARGO_BUILD_JOBS"] = "1"
        return env

    def _finish_job(
        self,
        job: BuildJob,
        state: str,
        detail: str,
        *,
        exit_code: int | None = None,
    ) -> None:
        with self._lock:
            job.state = state
            job.detail = detail
            job.exit_code = exit_code
            job.finished_at = time.time()

    def _finish_cached(self, job: BuildJob, artifacts: list[dict[str, Any]]) -> None:
        with self._lock:
            job.state = "completed"
            job.detail = "reused verified cached artifacts from earlier build"
            job.exit_code = 0
            job.reused = True
            job.artifacts = artifacts
            job.finished_at = time.time()

    def _finish_completed(
        self,
        job: BuildJob,
        detail: str,
        artifact_key: str,
        artifacts: list[dict[str, Any]],
    ) -> None:
        with self._lock:
            job.state = "completed"
            job.detail = detail
            job.exit_code = 0
            job.artifact_key = artifact_key
            job.artifacts = artifacts
            job.finished_at = time.time()

    def _monitor_process(self, proc: subprocess.Popen[bytes], job: BuildJob) -> str:
        deadline = time.monotonic() + self.config.timeout_seconds
        last_space_check = time.monotonic()
        while proc.poll() is None:
            if job.cancel_requested or self._stop:
                return "cancelled"
            now_mono = time.monotonic()
            if now_mono >= deadline:
                return "timeout"
            if now_mono - last_space_check >= 1.5:
                last_space_check = now_mono
                try:
                    check_volume_reserve(self.config)
                except RequestError as exc:
                    self._append_output(job, f"\ncargo-build-service: {exc.message}\n".encode())
                    return f"storage_refused: {exc.message}"
            time.sleep(0.05)
        return "exited"

    def _prepare_cgroup(self, job: BuildJob, cmd: list[str]) -> tuple[CgroupGuard | None, list[str]]:
        if self.config.cgroup_root is None:
            return None, cmd
        cgroup_guard = CgroupGuard(
            self.config.cgroup_root,
            job.job_id,
            self.config.memory_bytes,
            self.config.pids_max,
            self.config.allow_missing_swap_max,
        )
        cgroup_procs = cgroup_guard.setup()
        # Move the spawned shell into the job cgroup before exec'ing bwrap/cargo.
        # No Python runs after fork(), avoiding multithreaded preexec_fn deadlocks.
        wrapped = [
            "/bin/sh",
            "-c",
            'printf 0 > "$1" && shift && exec "$@"',
            "_",
            str(cgroup_procs),
            *cmd,
        ]
        return cgroup_guard, wrapped

    def _prepare_launch_worktree(self, job: BuildJob) -> tuple[int, Path]:
        role = self.config.roles[job.role]
        worktree_fd, pinned_worktree = open_worktree_fd(role, job.subpath, job.root_index)
        try:
            check_volume_reserve(self.config)
            pre_sha, pre_cacheable = hash_source_tree_checked(
                pinned_worktree, self.config.source_exclude
            )
            if not pre_cacheable or pre_sha != job.source_sha256:
                job.cacheable = False
        except Exception:
            os.close(worktree_fd)
            raise
        return worktree_fd, pinned_worktree

    def _spawn_cargo(
        self, job: BuildJob, stdout_handle: Any, job_scratch: Path, worktree_fd: int
    ) -> tuple[subprocess.Popen[bytes], CgroupGuard | None, threading.Thread]:
        cgroup_guard: CgroupGuard | None = None
        try:
            child_env = self._build_child_env(job_scratch)
            bind_fd = worktree_fd if self.config.sandbox == "bwrap" else None
            cmd = build_sandbox_command(
                self.config, job.worktree, job.cargo_args, child_env, worktree_fd=bind_fd
            )
            popen_env = {} if self.config.sandbox == "bwrap" else child_env
            popen_cwd = None if self.config.sandbox == "bwrap" else str(job.worktree)
            cgroup_guard, cmd = self._prepare_cgroup(job, cmd)
            pass_fds = (worktree_fd,) if bind_fd is not None else ()
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=stdout_handle,
                stderr=subprocess.PIPE,
                cwd=popen_cwd,
                env=popen_env,
                pass_fds=pass_fds,
                start_new_session=True,
            )
        except Exception:
            if cgroup_guard is not None:
                cgroup_guard.kill_and_remove()
            raise

        def _drain_stderr(stream: Any) -> None:
            try:
                while True:
                    chunk = stream.read(4096)
                    if not chunk:
                        break
                    self._append_output(job, chunk)
            finally:
                stream.close()

        assert proc.stderr is not None
        stderr_thread = threading.Thread(target=_drain_stderr, args=(proc.stderr,), daemon=True)
        stderr_thread.start()
        return proc, cgroup_guard, stderr_thread

    def _cleanup_job_files(self, messages_path: Path, job_scratch: Path) -> None:
        try:
            messages_path.unlink()
        except OSError:
            # Message file may not exist or already be removed; do not fail worker loop.
            pass
        try:
            shutil.rmtree(job_scratch)
        except OSError:
            # Best-effort per-job scratch cleanup; startup sweeps any leftover job-* dirs.
            pass

    def _execute_job(self, job: BuildJob) -> None:
        if job.cancel_requested or self._stop:
            self._finish_job(job, "cancelled", "cancelled before launch")
            return

        # Check cache again right before compilation in case an earlier queued job produced it.
        if job.cacheable:
            cached = self._lookup_cached(job.cache_key)
            if cached is not None:
                self._finish_cached(job, cached)
                return

        try:
            worktree_fd, pinned_worktree = self._prepare_launch_worktree(job)
            job.worktree = pinned_worktree
        except (RequestError, OSError) as exc:
            detail = exc.message if isinstance(exc, RequestError) else f"worktree read error: {exc}"
            self._finish_job(job, "failed", detail)
            return

        messages_path = self.config.scratch_dir / f"{job.job_id}.messages.jsonl"
        job_scratch = self.config.scratch_dir / f"job-{job.job_id}"
        cgroup_guard: CgroupGuard | None = None
        proc: subprocess.Popen[bytes] | None = None
        try:
            job_scratch.mkdir(mode=0o700, exist_ok=False)
            with messages_path.open("wb") as stdout_handle:
                try:
                    proc, cgroup_guard, stderr_thread = self._spawn_cargo(
                        job, stdout_handle, job_scratch, worktree_fd
                    )
                finally:
                    os.close(worktree_fd)
                    worktree_fd = -1
                termination_reason = self._monitor_process(proc, job)
                quiescent = self._terminate_and_confirm_quiescent(proc, cgroup_guard, job)
                stderr_thread.join(timeout=5.0)
            self._complete_after_exit(job, proc, quiescent, termination_reason, messages_path)
        except Exception as exc:
            if proc is not None or cgroup_guard is not None:
                quiescent = self._terminate_and_confirm_quiescent(proc, cgroup_guard, job)
                if not quiescent:
                    with self._lock:
                        self._slot_unhealthy = (
                            f"job {job.job_id} left live descendants after error cleanup; slot held"
                        )
            self._finish_job(job, "failed", f"build execution error: {exc}")
        finally:
            if worktree_fd >= 0:
                os.close(worktree_fd)
            self._cleanup_job_files(messages_path, job_scratch)

    def _check_post_build_cacheable(self, job: BuildJob) -> bool:
        if not job.cacheable:
            return False
        role = self.config.roles[job.role]
        try:
            pinned = resolve_worktree(role, job.subpath, job.root_index)
            post_sha, post_cacheable = hash_source_tree_checked(pinned, self.config.source_exclude)
        except (RequestError, OSError):
            return False
        return post_cacheable and post_sha == job.source_sha256

    def _complete_after_exit(
        self,
        job: BuildJob,
        proc: subprocess.Popen[bytes],
        quiescent: bool,
        termination_reason: str,
        messages_path: Path,
    ) -> None:
        if not quiescent:
            with self._lock:
                self._slot_unhealthy = (
                    f"job {job.job_id} left live descendants after termination; slot held"
                )
            self._finish_job(job, "failed", self._slot_unhealthy)
            return
        if termination_reason == "cancelled":
            self._finish_job(
                job, "cancelled", "cancelled and all build descendants stopped", exit_code=proc.returncode
            )
            return
        if termination_reason != "exited":
            self._finish_job(job, "failed", termination_reason, exit_code=proc.returncode)
            return
        if proc.returncode != 0:
            self._finish_job(
                job, "failed", f"cargo exited with status {proc.returncode}", exit_code=proc.returncode
            )
            return

        can_cache = self._check_post_build_cacheable(job)
        publish_key = job.cache_key if can_cache else job.job_id
        artifacts = self._publish_artifacts(publish_key, job, messages_path)
        detail = (
            "completed"
            if can_cache
            else "completed (source changed or uncacheable during build; artifacts published uncached)"
        )
        self._finish_completed(job, detail, publish_key, artifacts)

    def _terminate_and_confirm_quiescent(
        self,
        proc: subprocess.Popen[bytes] | None,
        cgroup_guard: CgroupGuard | None,
        job: BuildJob | None = None,
    ) -> bool:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                # Process group already exited between poll() and killpg().
                pass

        cgroup_ok = True
        if cgroup_guard is not None:
            cgroup_ok = cgroup_guard.kill_and_remove()
            if job is not None and cgroup_guard.peak_memory_bytes is not None:
                with self._lock:
                    job.peak_memory_bytes = cgroup_guard.peak_memory_bytes

        proc_ok = True
        if proc is not None:
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc_ok = False
        return cgroup_ok and proc_ok

    def _iter_compiler_executables(self, messages_path: Path) -> list[tuple[Path, bool]]:
        found: list[tuple[Path, bool]] = []
        seen: set[Path] = set()
        with messages_path.open("r", encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if record.get("reason") != "compiler-artifact":
                    continue
                kinds = record.get("target", {}).get("kind", [])
                executable = record.get("executable")
                if (isinstance(kinds, list) and "custom-build" in kinds) or not isinstance(executable, str) or not executable:
                    continue
                raw_path = Path(executable)
                if raw_path.is_symlink():
                    raise RuntimeError(f"Cargo artifact cannot be a symlink: {raw_path}")
                src = raw_path.resolve()
                try:
                    common = Path(os.path.commonpath([str(self.config.target_dir), str(src)]))
                except ValueError as exc:
                    raise RuntimeError("Cargo artifact escaped target_dir") from exc
                if common != self.config.target_dir or not src.is_file():
                    raise RuntimeError(f"Cargo artifact outside target_dir: {src}")
                if src not in seen:
                    seen.add(src)
                    found.append((src, bool(record.get("profile", {}).get("test", False))))
        return found

    def _publish_artifacts(
        self, publish_key: str, job: BuildJob, messages_path: Path
    ) -> list[dict[str, Any]]:
        check_volume_reserve(self.config)
        final_dir = self.config.artifacts_dir / publish_key
        if publish_key == job.cache_key:
            existing = self._lookup_cached(publish_key)
            if existing is not None:
                return existing

        staging = Path(
            tempfile.mkdtemp(prefix=f".stage-{job.job_id}-", dir=self.config.artifacts_dir)
        )
        try:
            published: list[BuildArtifact] = []
            for src, is_test in self._iter_compiler_executables(messages_path):
                name = f"binary-{len(published)}"
                dst = staging / name
                shutil.copyfile(src, dst)
                dst.chmod(0o555)
                published.append(
                    BuildArtifact(
                        name=name,
                        sha256=_sha256_file(dst),
                        bytes=dst.stat().st_size,
                        test=is_test,
                    )
                )

            receipt_data = {
                "cache_key": publish_key,
                "source_sha256": job.source_sha256,
                "toolchain_id": self.toolchain_id,
                "cargo_args": job.cargo_args,
                "producer_job_id": job.job_id,
                "producer_role": job.role,
                "peak_memory_bytes": job.peak_memory_bytes,
                "artifacts": [dataclasses.asdict(item) for item in published],
            }
            receipt_file = staging / "receipt.json"
            receipt_file.write_text(json.dumps(receipt_data, indent=2) + "\n", encoding="utf-8")
            receipt_file.chmod(0o444)
            staging.chmod(0o555)

            try:
                os.rename(staging, final_dir)
            except OSError:
                if publish_key == job.cache_key:
                    existing = self._lookup_cached(publish_key)
                    if existing is not None:
                        return existing
                raise

            self._prune_old_artifacts(keep=publish_key)
            return [item.to_dict(publish_key) for item in published]
        finally:
            if staging.exists():
                self._rmtree_readonly(staging)

    def _rmtree_readonly(self, path: Path) -> None:
        for root, dirs, files in os.walk(path, topdown=True):
            os.chmod(root, 0o700)
            for name in dirs:
                os.chmod(os.path.join(root, name), 0o700)
            for name in files:
                os.chmod(os.path.join(root, name), 0o600)
        shutil.rmtree(path)

    def _prune_old_artifacts(self, keep: str) -> None:
        entries: list[tuple[float, Path]] = []
        for entry in self.config.artifacts_dir.iterdir():
            if not entry.is_dir() or entry.name.startswith(".") or entry.name == keep:
                continue
            receipt = entry / "receipt.json"
            try:
                mtime = receipt.stat().st_mtime if receipt.exists() else entry.stat().st_mtime
            except OSError:
                continue
            entries.append((mtime, entry))
        if len(entries) + 1 <= self.config.max_artifacts:
            return
        entries.sort(key=lambda pair: pair[0])
        to_remove = len(entries) + 1 - self.config.max_artifacts
        for _, victim in entries[:to_remove]:
            hidden = self.config.artifacts_dir / f".evict-{uuid.uuid4().hex}"
            try:
                # Rename out of public view before mutating permissions so concurrent readers
                # either keep an already-open fd or get a clean 404.
                os.rename(victim, hidden)
            except OSError:
                continue
            try:
                self._rmtree_readonly(hidden)
            except OSError:
                # Best-effort cache eviction; startup sweeps any leftover .evict-* dirs.
                pass


class BuildHTTPHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30.0

    @property
    def build_queue(self) -> BuildQueue:
        return self.server.build_queue  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        sys.stderr.write(f"[cargo-build-service] {format % args}\n")

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = (json.dumps(payload) + "\n").encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self, max_bytes: int = 256 * 1024) -> dict[str, Any]:
        length_raw = self.headers.get("Content-Length")
        if length_raw is None:
            if self.headers.get("Transfer-Encoding"):
                raise RequestError(411, "length_required", "Content-Length header is required")
            return {}
        try:
            length = int(length_raw)
        except ValueError as exc:
            raise RequestError(400, "invalid_body", "invalid Content-Length") from exc
        if length < 0 or length > max_bytes:
            raise RequestError(413, "body_too_large", "request body exceeds size limit")
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise RequestError(400, "invalid_json", "request body must be valid JSON") from exc
        if not isinstance(data, dict):
            raise RequestError(400, "invalid_json", "request body must be a JSON object")
        return data

    def _stream_artifact(self, role: RoleConfig, cache_key: str, name: str) -> None:
        fd, digest, size = self.build_queue.open_artifact(role, cache_key, name)
        with os.fdopen(fd, "rb") as handle:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("X-Artifact-SHA256", digest)
            self.send_header("Connection", "close")
            self.end_headers()
            while True:
                chunk = handle.read(1024 * 1024)
                if not chunk:
                    break
                self.wfile.write(chunk)

    def _dispatch(self, method: str) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if method == "GET" and path == "/health":
            self._send_json(200, self.build_queue.health())
            return

        role = self.build_queue.authenticate(self.headers.get("Authorization"))
        parts = [part for part in path.split("/") if part]

        if method == "POST" and parts == ["builds"]:
            body = self._read_json_body()
            status, result = self.build_queue.submit(
                role=role,
                subpath=body.get("subpath", ""),
                raw_cargo_args=body.get("cargo_args"),
                root_index=body.get("root_index", 0),
            )
            self._send_json(status, result)
            return
        if method == "GET" and len(parts) == 2 and parts[0] == "builds":
            self._send_json(200, self.build_queue.get_job(role, parts[1]))
            return
        if method == "GET" and len(parts) == 3 and parts[0] == "builds" and parts[2] == "output":
            try:
                offset = int(query.get("offset", ["0"])[0])
                limit = int(query.get("limit", ["65536"])[0])
            except ValueError as exc:
                raise RequestError(400, "invalid_range", "offset and limit must be integers") from exc
            self._send_json(200, self.build_queue.get_output(role, parts[1], offset, limit))
            return
        if method == "POST" and len(parts) == 3 and parts[0] == "builds" and parts[2] == "cancel":
            self._send_json(200, self.build_queue.cancel(role, parts[1]))
            return
        if method == "GET" and len(parts) == 3 and parts[0] == "artifacts":
            self._stream_artifact(role, parts[1], parts[2])
            return
        raise RequestError(404, "not_found", f"unknown route: {method} {path}")

    def _handle_request(self, method: str) -> None:
        try:
            self._dispatch(method)
        except RequestError as exc:
            self._send_json(exc.status, {"error": exc.code, "message": exc.message})
        except (BrokenPipeError, ConnectionResetError):
            # Client disconnected before reading the response body.
            return
        except Exception as exc:
            self.log_message("internal error on %s %s: %s", method, self.path, exc)
            try:
                self._send_json(500, {"error": "internal_error", "message": "internal server error"})
            except OSError:
                # Response headers or connection were already closed.
                pass

    def do_GET(self) -> None:
        self._handle_request("GET")

    def do_POST(self) -> None:
        self._handle_request("POST")


class UnixThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    address_family = socket.AF_UNIX
    daemon_threads = True

    def server_bind(self) -> None:
        socket_path = Path(self.server_address)
        if socket_path.exists():
            socket_path.unlink()
        old_umask = os.umask(0o177)
        try:
            self.socket.bind(str(socket_path))
        finally:
            os.umask(old_umask)
        os.chmod(socket_path, 0o600)
        self.server_name = str(socket_path)
        self.server_port = 0


def start_server(
    config: BuildConfig,
    toolchain_id: str | None = None,
) -> tuple[http.server.HTTPServer, BuildQueue]:
    """Create and bind the HTTP server and single-slot build queue."""
    build_queue = BuildQueue(config, toolchain_id=toolchain_id)
    if config.socket_path is not None:
        server: http.server.HTTPServer = UnixThreadingHTTPServer(
            str(config.socket_path), BuildHTTPHandler
        )
    else:
        assert config.listen is not None
        host, port_str = config.listen.rsplit(":", 1)
        server = http.server.ThreadingHTTPServer((host, int(port_str)), BuildHTTPHandler)
        server.daemon_threads = True
    server.build_queue = build_queue  # type: ignore[attr-defined]
    return server, build_queue


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Single-slot SafeYOLO Cargo build service.")
    parser.add_argument("--config", required=True, help="Path to JSON service configuration")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate configuration, volume reserve, and toolchain without listening",
    )
    args = parser.parse_args(argv)
    config = load_config(Path(args.config))
    free_bytes = check_volume_reserve(config)
    toolchain_id = probe_toolchain_id(config)
    if args.check:
        print(
            json.dumps(
                {
                    "status": "ok",
                    "volume": str(config.volume),
                    "volume_free_bytes": free_bytes,
                    "toolchain_id": toolchain_id,
                    "roles": sorted(config.roles),
                },
                indent=2,
            )
        )
        return 0

    server, build_queue = start_server(config, toolchain_id=toolchain_id)

    def _handle_signal(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)
    endpoint = str(config.socket_path) if config.socket_path else str(config.listen)
    sys.stderr.write(f"[cargo-build-service] ready on {endpoint} (roles={sorted(config.roles)})\n")
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
        build_queue.shutdown()
        if config.socket_path is not None:
            try:
                config.socket_path.unlink()
            except FileNotFoundError:
                # Socket path may already have been unlinked during teardown.
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
