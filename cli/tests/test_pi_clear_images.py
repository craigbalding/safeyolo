"""Run the optional Pi extension controls with its supported Node runtime."""

import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_pi_clear_images() -> None:
    node = shutil.which("node")
    if node is None:
        pytest.skip("Pi extension controls require Node >= 22.19.0")
    version = subprocess.check_output([node, "--version"], text=True).strip().removeprefix("v")
    if tuple(map(int, version.split("."))) < (22, 19, 0):
        pytest.skip("Pi extension controls require Node >= 22.19.0")
    result = subprocess.run(
        [node, "--experimental-strip-types", "--test", "contrib/pi-clear-images.test.mjs"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
