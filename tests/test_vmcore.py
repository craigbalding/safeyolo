"""Saved capture intent must not claim readiness or grant dump disclosure."""
import json
import tomllib

import pytest

from tests import test_guest_acquisition as acquisition
from tests.test_kfence import configured, invoke

native_cli = acquisition.native_cli


def test_capture_choice_requires_destination_and_leaves_default_boot_unchanged(native_cli, tmp_path):
    root = configured(tmp_path)
    initial = invoke(native_cli, root, 'agent', 'diagnostics', 'work', '--json')
    assert initial.returncode == 0, initial.stderr
    assert json.loads(initial.stdout)['vmcore']['selected']['enabled'] is False
    before = (root / 'policy.toml').read_bytes()
    missing = invoke(native_cli, root, 'agent', 'configure', 'work', '--vmcore', 'true')
    assert missing.returncode != 0 and 'vmcore-directory' in missing.stderr
    assert (root / 'policy.toml').read_bytes() == before
    destination = tmp_path / 'private dumps'
    selected = invoke(native_cli, root, 'agent', 'configure', 'work', '--vmcore', 'true',
                      '--vmcore-directory', str(destination), '--json')
    assert selected.returncode == 0, selected.stderr
    saved = tomllib.loads((root / 'policy.toml').read_text())['agents']['work']
    assert saved['vmcore'] is True and saved['vmcore_directory'] == str(destination)
    assert not destination.exists()  # Saving intent allocates no dump storage.
    current = invoke(native_cli, root, 'agent', 'diagnostics', 'work', '--json')
    capture = json.loads(current.stdout)['vmcore']
    assert capture['selected']['enabled'] is True and capture['state'] == 'not_applicable'
    assert 'host kernel' in capture['reason']
    human = invoke(native_cli, root, 'agent', 'configure', 'work', '--vmcore', 'true')
    assert human.returncode == 0, human.stderr
    assert '128 MiB' in human.stdout and 'stop/start' in human.stdout.lower()
    disabled = invoke(native_cli, root, 'agent', 'configure', 'work', '--vmcore', 'false', '--json')
    assert disabled.returncode == 0, disabled.stderr
    assert json.loads(disabled.stdout)['configuration']['vmcore'] is False


@pytest.mark.parametrize('option,value', [('--vmcore', 'maybe'), ('--vmcore-memory-mb', '0'),
                                         ('--vmcore-memory-mb', '4096')])
def test_invalid_capture_selection_keeps_saved_policy(native_cli, tmp_path, option, value):
    root = configured(tmp_path)
    destination = tmp_path / 'dumps'
    selected = invoke(native_cli, root, 'agent', 'configure', 'work', '--vmcore', 'true',
                      '--vmcore-directory', str(destination))
    assert selected.returncode == 0, selected.stderr
    before = (root / 'policy.toml').read_bytes()
    result = invoke(native_cli, root, 'agent', 'configure', 'work', option, value)
    assert result.returncode != 0
    assert (root / 'policy.toml').read_bytes() == before
