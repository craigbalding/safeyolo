"""Keep the native host seams free of a Python runtime, without Rust compilation."""

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("name", [
    "provider_stream", "desktop_present", "command_centre", "host_platform",
    "host_lifecycle", "desktop_preview", "tailnet",
])
def test_production_host_seams_do_not_dispatch_an_installed_python_module(name):
    source_path = "http_proxy/provider_stream.rs" if name == "provider_stream" else f"{name}.rs"
    source = (ROOT / "proxy/src" / source_path).read_text()
    for forbidden in (
        "SAFEYOLO_PROVIDER_PYTHON", "SAFEYOLO_DESKTOP_PRESENTER_PYTHON",
        "SAFEYOLO_OPERATOR_HOST_PYTHON", "safeyolo.provider_stream",
        "safeyolo.desktop_presenter_rpc", "safeyolo.command_centre_agent_host",
        "safeyolo.command_centre_tailnet_host", 'Command::new("python',
        'Command::new("/usr/bin/python', '.arg("-m")',
    ):
        assert forbidden not in source, (name, forbidden)
