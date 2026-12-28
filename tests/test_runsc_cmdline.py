"""Check synthetic backend readiness and cleanup with owned Linux children."""

import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from tests.blackbox.harness import process_identity
from tests.proxy_contracts import test_codex_approval_fallback as routing

pytestmark = pytest.mark.assurance_boundary

GENERATION = "0123456789abcdef0123456789abcdef"
RUN = f"safeyolo-{GENERATION}"
ROOT = Path("/fixture/run with spaces")


@pytest.mark.parametrize("arguments,accepted", [
    (["runsc", "--root", str(ROOT), "boot", RUN], True),
    (["/bin/runsc-sandbox", f"--root={ROOT}", "boot", RUN], True),
    (["/bin/runsc/", f"--root={ROOT}", "boot", RUN], True),
    (["/bin/runsc/.", f"--root={ROOT}", "boot", RUN], True),
    (["runsc-sandbox", f"--root={ROOT}-other", "boot", RUN], False),
    (["runsc-sandbox", f"--root={ROOT}", "boot", f"prefix-{RUN}"], False),
    (["runsc-sandbox", f"--root={ROOT}", "state", RUN], False),
    (["not-runsc-sandbox", f"--root={ROOT}", "boot", RUN], False),
    (["runsc-sandbox", "boot", RUN, "--root"], False),
    ([], False),
])
def test_runsc_boot_requires_exact_program_root_run_and_operation(arguments, accepted):
    command = b"\0".join(argument.encode() for argument in arguments) + b"\0"
    assert process_identity._matches_runsc_boot(command, RUN, ROOT) is accepted


@pytest.fixture
def backend(tmp_path):
    if sys.platform != "linux":
        pytest.skip("the controlled backend uses Linux process arguments")
    child = subprocess.Popen(
        ["runsc-sandbox", "-c", "read -r finish", f"--root={tmp_path}", "boot", RUN],
        executable="/bin/sh", stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        yield child, tmp_path
    finally:
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=5)


def test_wait_accepts_a_live_matching_backend(backend):
    child, root = backend
    process_identity.wait_for_runsc_cmdline(child, GENERATION, root)
    assert child.poll() is None


@pytest.mark.skipif(sys.platform != "linux", reason="the controlled backend uses Linux process arguments")
def test_wait_keeps_polling_until_the_child_exposes_its_boot_arguments(tmp_path):
    child = subprocess.Popen(
        ["/bin/bash", "-c",
         'read -r go; exec -a runsc-sandbox /bin/sh -c \'read -r finish\' "$@"',
         "starting-backend", f"--root={tmp_path}", "boot", RUN],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    released = False
    sleep = time.sleep

    def finish_startup(seconds):
        nonlocal released
        if not released:
            child.stdin.write(b"ready\n")
            child.stdin.flush()
            released = True
        sleep(seconds)

    try:
        with patch.object(process_identity.time, "sleep", autospec=True, side_effect=finish_startup):
            process_identity.wait_for_runsc_cmdline(child, GENERATION, tmp_path)
        assert released
        assert child.poll() is None
    finally:
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=5)


def test_wait_rejects_a_live_foreign_run_at_its_deadline(backend):
    child, root = backend
    with pytest.raises(AssertionError, match="within 0.02s"):
        process_identity.wait_for_runsc_cmdline(child, "f" * 32, root, timeout=0.02)
    assert child.poll() is None


def test_wait_reports_an_exited_child(backend):
    child, root = backend
    child.kill()
    child.wait(timeout=5)
    with pytest.raises(AssertionError, match="exited"):
        process_identity.wait_for_runsc_cmdline(child, GENERATION, root)


def test_wait_propagates_an_unexpected_proc_read_error(backend):
    child, root = backend
    with patch.object(Path, "read_bytes", autospec=True, side_effect=PermissionError("proc read denied")):
        with pytest.raises(PermissionError, match="proc read denied"):
            process_identity.wait_for_runsc_cmdline(child, GENERATION, root)


@pytest.mark.skipif(sys.platform != "linux", reason="the controlled backend uses Linux process arguments")
@pytest.mark.parametrize("failure", [AssertionError("readiness failed"), KeyboardInterrupt()])
def test_routing_backend_setup_failure_reaps_its_child(tmp_path, failure):
    children = []

    def reject(child, generation, root):
        children.append(child)
        raise failure

    with patch.object(routing, "wait_for_runsc_cmdline", autospec=True, side_effect=reject):
        with pytest.raises(type(failure)):
            routing.start_routing_backend(tmp_path, GENERATION)
    assert len(children) == 1
    assert children[0].poll() is not None
    assert children[0].stdin.closed
