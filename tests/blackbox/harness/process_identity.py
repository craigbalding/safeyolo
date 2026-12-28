"""Standalone black-box observer for native Linux/macOS process birth receipts.

Adapted from the retired runtime_identity reader. Product execution does not
import this test instrument; it needs only the standard library.
"""

import ctypes
import errno
import os
import subprocess
import sys
import time
from pathlib import Path


class _DarwinBSDInfo(ctypes.Structure):
    """The proc_bsdinfo layout in macOS sys/proc_info.h."""

    _fields_ = [
        (name, ctypes.c_uint32) for name in (
            "pbi_flags", "pbi_status", "pbi_xstatus", "pbi_pid", "pbi_ppid",
            "pbi_uid", "pbi_gid", "pbi_ruid", "pbi_rgid", "pbi_svuid",
            "pbi_svgid", "rfu_1",
        )
    ] + [
        ("pbi_comm", ctypes.c_char * 16),
        ("pbi_name", ctypes.c_char * 32),
    ] + [
        (name, ctypes.c_uint32) for name in (
            "pbi_nfiles", "pbi_pgid", "pbi_pjobc", "e_tdev", "e_tpgid",
        )
    ] + [
        ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64),
        ("pbi_start_tvusec", ctypes.c_uint64),
    ]


def _darwin_process_info(process_id: int) -> _DarwinBSDInfo | None:
    """Read kernel process data without invoking ps, which may be seatbelt-denied."""
    info = _DarwinBSDInfo()
    if ctypes.sizeof(info) != 136:
        raise RuntimeError("Unexpected macOS process information layout")
    libproc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
    pidinfo = libproc.proc_pidinfo
    pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_int]
    pidinfo.restype = ctypes.c_int
    ctypes.set_errno(0)
    size = pidinfo(process_id, 3, 0, ctypes.byref(info), ctypes.sizeof(info))
    if size == 0 and ctypes.get_errno() == errno.ESRCH:
        return None
    if size != ctypes.sizeof(info):
        error = ctypes.get_errno() or errno.EIO
        raise OSError(error, os.strerror(error))
    if info.pbi_pid != process_id or not info.pbi_start_tvsec or info.pbi_start_tvusec >= 1_000_000:
        raise RuntimeError("Invalid macOS process information")
    return info


def _macos_process_start_token(process_id: int) -> str | None:
    """Read a PID's kernel start time without requiring process-list access."""
    try:
        info = _darwin_process_info(process_id)
    except (AttributeError, OSError, RuntimeError):
        return None
    if info is None:
        return None
    return f"darwin:{process_id}:{info.pbi_start_tvsec}:{info.pbi_start_tvusec}"


def process_start_token(process_id: int) -> str | None:
    """Return an OS-backed token that changes when a PID is reused."""
    if sys.platform.startswith("linux"):
        try:
            stat_text = Path(f"/proc/{process_id}/stat").read_text()
            # The command field can contain spaces or parentheses. Fields after
            # its final ')' begin at stat field 3; starttime is field 22.
            fields_after_command = stat_text.rsplit(")", 1)[1].split()
            start_ticks = fields_after_command[19]
            boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        except (IndexError, OSError):
            return None
        return f"linux:{boot_id}:{process_id}:{start_ticks}"

    if sys.platform == "darwin":
        token = _macos_process_start_token(process_id)
        if token is not None:
            return token

    return None


def child_exited(process_id: int) -> bool:
    """Observe an owned child's exit without reaping its PID or process group."""
    if sys.platform == "darwin":
        # proc_pidinfo returns ESRCH for zombies. ps still exposes their state.
        observed = subprocess.run(["ps", "-o", "stat=", "-p", str(process_id)],
                                  check=True, capture_output=True, text=True, timeout=3)
        state = observed.stdout.strip()
        if not state:
            raise ChildProcessError(f"Owned child {process_id} was not observed before reaping")
        return state.startswith("Z")
    return os.waitid(os.P_PID, process_id, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def _matches_runsc_boot(cmdline: bytes, sandbox_id: str, runsc_root: Path) -> bool:
    fields = cmdline.split(b"\0")
    exe_name = Path(os.fsdecode(fields[0])).name
    if exe_name not in ("runsc", "runsc-sandbox"):
        return False
    root_bytes = os.fsencode(runsc_root)
    has_root = any(
        fields[i] == b"--root" and fields[i + 1] == root_bytes
        for i in range(len(fields) - 1)
    ) or any(field == b"--root=" + root_bytes for field in fields)
    return sandbox_id.encode() in fields and b"boot" in fields and has_root


def wait_for_runsc_cmdline(
    process: subprocess.Popen,
    generation: str,
    runsc_root: Path | str,
    *,
    timeout: float = 5.0,
) -> None:
    """Wait for the synthetic Linux backend's host-visible runsc boot arguments."""
    if not sys.platform.startswith("linux"):
        return

    sandbox_id = f"safeyolo-{generation}"
    root_path = Path(runsc_root)
    cmdline_path = Path(f"/proc/{process.pid}/cmdline")
    deadline = time.monotonic() + timeout
    while True:
        try:
            cmdline = cmdline_path.read_bytes()
        except (FileNotFoundError, ProcessLookupError):
            # The child can exit before the proc read. Report its status below.
            cmdline = b""
        if _matches_runsc_boot(cmdline, sandbox_id, root_path):
            return
        if process.poll() is not None:
            raise AssertionError(
                f"synthetic runsc-sandbox child {process.pid} exited ({process.returncode}) before execve()"
            )
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"synthetic runsc-sandbox child {process.pid} cmdline did not match expected runsc boot argv "
                f"within {timeout}s: {cmdline!r}"
            )
        time.sleep(0.005)
