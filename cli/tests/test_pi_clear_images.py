"""Run Pi extension and gateway controls with the supported Node runtime."""

import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def pi_node() -> str:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Pi extension controls require Node >= 22.19.0")
    version = subprocess.check_output([node, "--version"], text=True).strip().removeprefix("v")
    if tuple(map(int, version.split("."))) < (22, 19, 0):
        pytest.skip("Pi extension controls require Node >= 22.19.0")
    return node


def test_pi_clear_images(pi_node: str) -> None:
    result = subprocess.run(
        [pi_node, "--experimental-strip-types", "--test", "contrib/pi-clear-images.test.mjs"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_pi_gateway(pi_node: str, tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    result = subprocess.run(
        [pi_node, "--test", "contrib/pi-gateway.test.mjs"], cwd=REPO_ROOT,
        capture_output=True, text=True, timeout=90,
    )
    assert result.returncode == 0, result.stdout + result.stderr
