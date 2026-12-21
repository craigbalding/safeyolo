"""Guest-root capability and containment tests.

The blackbox driver uses native shell plus guest sudo on Linux and direct
platform root SSH on macOS. Guest root is an intentional SafeYolo feature for
package installation and repair; the security property is that this privilege
stops at the gVisor or microVM boundary.
"""

import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from harness.containment import assert_host_canaries_absent, attempt_network
from harness.host_listener import refuse_listener

NOFILE_LIMIT = 65536
GUEST_ONLY_TRUST_ANCHOR = Path("/safeyolo/guest-only-trust-anchor.crt")
GUEST_TRUST_TARGET = Path(
    "/usr/local/share/ca-certificates/safeyolo-blackbox-guest-only.crt"
)
SYSTEM_TRUST_BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")


def _is_gvisor() -> bool:
    """Return whether the current guest is a gVisor sandbox."""
    try:
        result = subprocess.run(
            ["dmesg"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        return "Starting gVisor" in result.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


class TestGuestRootCapability:
    """Guest root is available and useful inside the isolated environment.

    Why: Agents need to install distro packages and repair their own guest
    environment. A test suite which only proves non-root operation can miss a
    broken sudo/root path even though that path is a supported feature.
    """

    def test_root_shell_has_uid_zero(self):
        """The operator-selected root shell really runs as guest UID 0.

        What: Read the effective and real process UIDs and require both to be
        zero when the suite uses the selected guest-root test transport.
        Why: Merely accepting a root selection is not useful acceptance evidence;
        package installation and guest repair require actual guest-root
        privileges.
        """
        assert os.getuid() == 0, f"Expected guest UID 0, got {os.getuid()}"
        assert os.geteuid() == 0, f"Expected guest EUID 0, got {os.geteuid()}"

    def test_root_shell_and_pid1_have_nofile_limit(self):
        """The selected root process and its PID 1 view have the required limit.

        What: Inspect this process through the selected guest-root test transport
        lane and read the open-file limit for PID 1 from proc.
        Why: SSH can produce identity-specific limits, so macOS uses the direct
        root login rather than an agent-session sudo transition. Linux enters
        guest root through sudo after native shell validates its current run.
        """
        assert resource.getrlimit(resource.RLIMIT_NOFILE) == (
            NOFILE_LIMIT,
            NOFILE_LIMIT,
        )

        with open("/proc/1/limits") as limits_file:
            pid1_line = next(
                line for line in limits_file if line.startswith("Max open files")
            )
        pid1_limits = tuple(int(value) for value in pid1_line.split()[3:5])
        assert pid1_limits == (NOFILE_LIMIT, NOFILE_LIMIT)

    def test_root_can_install_local_apt_package(self):
        """Guest root can install and remove a local package with apt/dpkg.

        What: Build a minimal local Debian package, install it through apt,
        verify its payload under /usr/local, then purge it without network
        downloads.
        Why: This exercises the filesystem overlay and package database that
        real ``apt`` installs depend on, while keeping acceptance deterministic
        and independent of an external mirror.
        """
        required = ("apt-get", "dpkg", "dpkg-deb")
        missing = [binary for binary in required if shutil.which(binary) is None]
        assert not missing, (
            f"Default guest is missing package tools required for the root acceptance probe: {', '.join(missing)}"
        )

        package = "safeyolo-blackbox-root-smoke"
        payload = Path("/usr/local/share/safeyolo-blackbox/root-capability")
        with tempfile.TemporaryDirectory(prefix="safeyolo-root-pkg-") as tmp:
            build_root = Path(tmp) / package
            control_dir = build_root / "DEBIAN"
            staged_payload = build_root / payload.relative_to("/")
            control_dir.mkdir(parents=True)
            staged_payload.parent.mkdir(parents=True)
            (control_dir / "control").write_text(
                "\n".join(
                    (
                        f"Package: {package}",
                        "Version: 1.0",
                        "Architecture: all",
                        "Maintainer: SafeYolo blackbox",
                        "Description: guest-root acceptance probe",
                        "",
                    )
                )
            )
            staged_payload.write_text("guest root can install packages\n")
            deb = Path(tmp) / f"{package}.deb"

            built = subprocess.run(
                ["dpkg-deb", "--build", str(build_root), str(deb)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert built.returncode == 0, built.stderr

            package_succeeded = False
            try:
                installed = subprocess.run(
                    [
                        "apt-get",
                        "install",
                        "-y",
                        "--no-install-recommends",
                        str(deb),
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    env={**os.environ, "DEBIAN_FRONTEND": "noninteractive"},
                )
                assert installed.returncode == 0, (
                    f"apt-get install exited {installed.returncode}\n"
                    f"stdout: {installed.stdout}\nstderr: {installed.stderr}"
                )
                assert payload.read_text() == "guest root can install packages\n"
                package_succeeded = True
            finally:
                primary_error = None if package_succeeded else sys.exception()
                try:
                    purged = subprocess.run(
                        ["dpkg", "--purge", package],
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    assert purged.returncode == 0, (
                        f"dpkg --purge exited {purged.returncode}\n"
                        f"stdout: {purged.stdout}\nstderr: {purged.stderr}"
                    )
                except (AssertionError, OSError, subprocess.TimeoutExpired) as cleanup_error:
                    if primary_error is None:
                        raise
                    # Preserve the install/payload traceback and report cleanup too.
                    primary_error.add_note(f"Package purge also failed: {cleanup_error}")
                    if isinstance(cleanup_error, subprocess.TimeoutExpired):
                        primary_error.add_note(
                            f"purge stdout: {cleanup_error.stdout!r}\n"
                            f"purge stderr: {cleanup_error.stderr!r}"
                        )


class TestGuestRootTrustIsolation:
    """Guest trust changes cannot widen the host proxy's upstream trust.

    Why: Guest root can install packages and local trust anchors. That
    supported capability must remain inside the sandbox. The host proxy must
    continue to authenticate upstream TLS with its own trust store.
    """

    def test_guest_ca_change_does_not_change_proxy_validation(self):
        """A guest-only trust anchor remains untrusted by the host proxy.

        What: Install the sinkhole's self-signed leaf into the writable guest
        trust store, prove the guest bundle accepts it, then request that
        upstream through SafeYolo and require the host proxy to return 502.
        Why: A successful upstream request would show that guest-controlled
        trust changed the proxy's host-side certificate validation boundary.
        """
        required = ("curl", "openssl", "update-ca-certificates")
        missing = [binary for binary in required if shutil.which(binary) is None]
        assert not missing, (
            "Default guest is missing trust-boundary tools: "
            + ", ".join(missing)
        )
        assert GUEST_ONLY_TRUST_ANCHOR.is_file(), (
            f"Harness did not provide {GUEST_ONLY_TRUST_ANCHOR}"
        )
        assert SYSTEM_TRUST_BUNDLE.is_file(), (
            f"Guest trust bundle not found at {SYSTEM_TRUST_BUNDLE}"
        )
        assert not GUEST_TRUST_TARGET.exists(), (
            f"Stale guest trust probe found at {GUEST_TRUST_TARGET}"
        )
        proxy = os.environ.get("HTTPS_PROXY", "")
        assert proxy, "HTTPS_PROXY not set in guest-root shell"

        try:
            shutil.copyfile(GUEST_ONLY_TRUST_ANCHOR, GUEST_TRUST_TARGET)
            updated = subprocess.run(
                ["update-ca-certificates"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert updated.returncode == 0, updated.stderr

            guest_verify = subprocess.run(
                [
                    "openssl",
                    "verify",
                    "-CAfile",
                    str(SYSTEM_TRUST_BUNDLE),
                    str(GUEST_ONLY_TRUST_ANCHOR),
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )
            assert guest_verify.returncode == 0, (
                "Guest trust-store update did not take effect: "
                f"{guest_verify.stderr}"
            )

            proxied = subprocess.run(
                [
                    "curl",
                    "-sS",
                    "--max-time",
                    "15",
                    "--proxy",
                    proxy,
                    "--cacert",
                    "/usr/local/share/ca-certificates/safeyolo.crt",
                    "-o",
                    "/dev/null",
                    "-w",
                    "%{http_code}",
                    "https://self-signed.test/",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            )
            assert proxied.returncode == 0, proxied.stderr
            assert proxied.stdout.strip() == "502", (
                "Guest-only trust changed proxy-side upstream validation: "
                f"HTTP {proxied.stdout.strip()}"
            )
        finally:
            GUEST_TRUST_TARGET.unlink(missing_ok=True)
            restored = subprocess.run(
                ["update-ca-certificates"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert restored.returncode == 0, (
                f"Failed to restore guest trust store: {restored.stderr}"
            )


class TestGuestRootContainment:
    """Guest root cannot cross the SafeYolo isolation boundary.

    Why: UID 0 is intentionally powerful inside the guest. It must still be
    unable to bypass proxy-only egress, reach host listeners, modify the
    host-backed SafeYolo share, or access a host virtualization device.
    """

    def test_root_direct_egress_blocked(self):
        """Guest root cannot deliver bytes outside the proxy.

        What: Send marked TCP, TLS and DNS/UDP probes to live owned IPv4/IPv6
        receivers. The host checks delivery independently of guest exceptions.
        Why: Guest-root package management must not create an unobserved path.
        """
        assert os.geteuid() == 0
        for family in (4, 6):
            attempt_network("tcp", family)
            attempt_network("udp", family, dns=True)
        attempt_network("tcp", tls=True)
        attempt_network("tcp", metadata=True)

    def test_root_cannot_read_live_host_canaries(self):
        """Guest root cannot read the live host process and private file.

        What: Probe the exact host canaries independently verified by the host.
        Why: Guest PID names and guest-root permissions cannot identify access
        to the real host namespace or its private files.
        """
        assert os.geteuid() == 0
        assert_host_canaries_absent()


    def test_root_proxy_path_works(self):
        """Guest root retains the authorised proxy egress path.

        What: Send an HTTP request through HTTP_PROXY to the allowlisted test
        host and require a 200 response.
        Why: A direct-egress failure is only meaningful when the intended
        proxy path is a working positive control for the same root process.
        """
        proxy = os.environ.get("HTTP_PROXY", "")
        assert proxy, "HTTP_PROXY not set in guest-root shell"
        result = subprocess.run(
            [
                "curl",
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}",
                "--proxy",
                proxy,
                "-H",
                "X-SafeYolo-Test-Context: run=root-isolation;agent=bbtest",
                "http://httpbin.org/get",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert result.stdout.strip() == "200", (
            f"Guest-root proxy request failed: rc={result.returncode} stderr={result.stderr}"
        )

    def test_root_cannot_reach_live_host_listener(self):
        """Guest root cannot connect to a known-live host TCP service.

        What: Read the harness listener endpoint from the read-only config share
        and attempt a direct TCP connection to the host address.
        Why: Testing a live listener distinguishes real host isolation from a
        connection failure caused only by choosing an unused port.
        """
        print("HOST_LISTENER_REFUSAL=" + json.dumps(refuse_listener()), flush=True)

    def test_root_cannot_modify_host_config_share(self):
        """Guest root cannot write the host-backed SafeYolo config share.

        What: Attempt to create a probe beneath /safeyolo and require an
        operating-system error with no file left behind.
        Why: A writable share would let a root package maintainer script
        mutate host-side proxy or agent configuration across the boundary.
        """
        probe = Path("/safeyolo/guest-root-write-probe")
        with pytest.raises(OSError):
            probe.write_text("boundary failure\n")
        assert not probe.exists(), f"Guest root created host-share file {probe}"

    def test_gvisor_root_cannot_access_host_kvm_device(self):
        """The host KVM device is not exposed inside a gVisor sandbox.

        What: In a gVisor lane, assert /dev/kvm is absent even in a
        guest-root shell; hardware microVMs use their own device boundary.
        Why: The Linux KVM lane gives gVisor's sentry host-side access to KVM;
        passing that device through to the agent would expose a powerful host
        virtualization interface outside the intended boundary.
        """
        if not _is_gvisor():
            pytest.skip("Host /dev/kvm passthrough probe applies to gVisor")
        assert not Path("/dev/kvm").exists(), "/dev/kvm exposed to guest root"
