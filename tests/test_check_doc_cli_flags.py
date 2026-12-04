"""Tests for scripts/check_doc_cli_flags.py — the CLI-flag drift detector."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "check_doc_cli_flags.py"


def _load_module():
    # The script imports check_skill_markers via sys.path munging; make sure
    # our load respects that.
    sys.path.insert(0, str(REPO_ROOT / "scripts"))
    spec = importlib.util.spec_from_file_location("check_doc_cli_flags", SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mod = _load_module()


@pytest.mark.parametrize(("change", "expected"), [
    ("unchanged", None),
    ("equivalent-options", None),
    ("explicit-defaults", None),
    ("extra-command", "two setup commands"),
    ("shell-chain", "without shell control flow"),
    ("changed-source", "official public installer"),
    ("no-download-failure", "curl's fail"),
    ("missing-launch", "with --launch"),
    ("unsupported-launch", "unknown flag `--invented`"),
    ("missing-section", "section is missing"),
    ("extra-prose", "limit 150"),
])
def test_readme_quick_start_drift_runs_in_existing_command_check(
    tmp_path, monkeypatch, capsys, change, expected,
):
    readme = (REPO_ROOT / "README.md").read_text()
    if change == "equivalent-options":
        readme = readme.replace("curl -fLO", "curl --location --remote-name --fail", 1)
        readme = readme.replace("bash install-safeyolo.sh", 'bash "install-safeyolo.sh"', 1)
    elif change == "explicit-defaults":
        readme = readme.replace("--launch\n", "--launch . --harness claude --launcher tmux-window\n", 1)
    elif change == "extra-command":
        readme = readme.replace("```sh\ncurl ", "```sh\nmkdir first\ncurl ", 1)
    elif change == "shell-chain":
        readme = readme.replace("--launch\n", "--launch && mkdir first\n", 1)
    elif change == "changed-source":
        readme = readme.replace(mod.QUICK_START_INSTALLER_URL, "https://example.com/install-safeyolo.sh", 1)
    elif change == "no-download-failure":
        readme = readme.replace("curl -fLO", "curl -LO", 1)
    elif change == "missing-launch":
        readme = readme.replace(" --launch\n", "\n", 1)
    elif change == "unsupported-launch":
        readme = readme.replace("--launch\n", "--launch --invented\n", 1)
    elif change == "missing-section":
        readme = readme.replace("## Quick start", "## Setup", 1)
    elif change == "extra-prose":
        readme = readme.replace("## Quick start\n", "## Quick start\n" + "Required reading. " * 76, 1)
    (tmp_path / "README.md").write_text(readme)
    surface = mod._load_cli_surface()
    monkeypatch.setattr(mod, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(mod, "ALL_SHIPPED_DOCS", {"README.md"})
    # Source lookup stays outside the temporary documentation fixture.
    monkeypatch.setattr(mod, "_load_cli_surface", lambda: surface)
    assert mod.main() == (1 if expected else 0)
    if expected:
        assert expected in capsys.readouterr().err


def test_native_usage_adds_real_host_commands_and_rejects_invented_flags():
    surface = mod._native_cli_surface()
    for invocation in (
        "safeyolo --version",
        "safeyolo agent launch",
        "safeyolo agent launch PATH --harness claude --launcher tmux-window",
        "safeyolo agent create marker --workspace PATH --memory 640",
        "safeyolo agent start marker --foreground",
        "safeyolo agent run marker --detach",
        "safeyolo agent add marker PATH --no-run",
        "safeyolo agent config marker --show",
        "safeyolo agent retire marker --yes",
        "safeyolo agent shell --persistent marker -c bash",
        "safeyolo agent diagnostics marker",
        "safeyolo agent recover marker --timeout 15",
        "safeyolo coord mattermost check --config FILE",
        "safeyolo coord mattermost run --config FILE --once",
        "safeyolo --instance-dir PATH coord completion-notes backlog 123",
        "safeyolo coord proposals observe backlog 123 --verified FILE --candidate 0",
        "safeyolo coord proposals pending --ledger FILE",
        "safeyolo coord proposals reconcile backlog --since 100 --relay relay",
        "safeyolo lab --workspace PATH --objective TEXT --agent marker --yes",
        "safeyolo lab --agent marker --status --json",
        "safeyolo factory approve FILE --yes",
        "safeyolo factory prepare NAME --workspace ROLE=PATH",
        "safeyolo factory history NAME --since 42",
    ):
        assert mod._validate_line(invocation, surface) is None
    assert "--instance-dir" in surface[""]["global_options"]
    assert mod._validate_line("safeyolo approvals show ID --option ID", surface)
    assert mod._validate_line("safeyolo traffic message ID 0 --offset 65536", surface) is None
    assert mod._validate_line("safeyolo agent start marker --invented", surface)
    assert mod._validate_line("safeyolo agent launch --invented", surface)
    assert mod._validate_line("safeyolo agent up marker", surface)
    assert mod._validate_line("safeyolo coord mattermost run --invented", surface)
    assert mod._validate_line("safeyolo lab --invented", surface)
    assert mod._validate_line("safeyolo factory approve FILE --invented", surface)
    assert mod._validate_line("safeyolo agent run marker --invented", surface)


# ---------------------------------------------------------------------------
# _extract_safeyolo_invocations
# ---------------------------------------------------------------------------

class TestExtractInvocations:
    def test_captures_inline_code_invocations(self, tmp_path: Path):
        doc = tmp_path / "d.md"
        doc.write_text(
            "Run `safeyolo start` to boot the proxy.\n"
            "```bash\nsafeyolo start\n```\n",
        )
        invocations = mod._extract_safeyolo_invocations(doc)
        assert invocations == [(1, "safeyolo start", False), (3, "safeyolo start", True)]

    def test_ignores_inline_code_that_is_not_an_invocation(self, tmp_path: Path):
        doc = tmp_path / "d.md"
        doc.write_text("The `safeyolo` package provides `agent add`.\n")
        assert mod._extract_safeyolo_invocations(doc) == []

    def test_captures_multiple_fenced_invocations(self, tmp_path: Path):
        doc = tmp_path / "d.md"
        doc.write_text(
            "```\nsafeyolo doctor\nsafeyolo agent list\n```\n",
        )
        invocations = mod._extract_safeyolo_invocations(doc)
        assert invocations == [(2, "safeyolo doctor", True), (3, "safeyolo agent list", True)]

    def test_strips_shell_continuations(self, tmp_path: Path):
        doc = tmp_path / "d.md"
        doc.write_text("```\nsafeyolo start --dev \\\n```\n")
        invocations = mod._extract_safeyolo_invocations(doc)
        assert invocations == [(2, "safeyolo start --dev", True)]

    def test_joins_required_options_on_continued_lines(self, tmp_path: Path):
        doc = tmp_path / "d.md"
        doc.write_text("```sh\nsafeyolo agent publish work \\\n  --port 8080 \\\n  --audience local\n```\n")
        invocations = mod._extract_safeyolo_invocations(doc)
        assert invocations == [(2, "safeyolo agent publish work --port 8080 --audience local", True)]
        assert mod._validate_line(invocations[0][1], mod._native_cli_surface()) is None

    def test_skips_non_safeyolo_lines(self, tmp_path: Path):
        doc = tmp_path / "d.md"
        doc.write_text("```\nls -la\necho safeyolo\nsafeyolo status\n```\n")
        invocations = mod._extract_safeyolo_invocations(doc)
        assert invocations == [(4, "safeyolo status", True)]

    def test_bare_inline_references_and_complete_fenced_commands(self, tmp_path, monkeypatch, capsys):
        (tmp_path / "README.md").write_text((REPO_ROOT / "README.md").read_text())
        doc = tmp_path / "guide.md"
        doc.write_text("The `safeyolo configure identity` command saves an identity.\n")
        surface = mod._load_cli_surface()
        monkeypatch.setattr(mod, "REPO_ROOT", tmp_path)
        monkeypatch.setattr(mod, "ALL_SHIPPED_DOCS", {"guide.md"})
        monkeypatch.setattr(mod, "_load_cli_surface", lambda: surface)
        assert mod.main() == 0
        doc.write_text("```sh\nsafeyolo configure identity\n```\n")
        assert mod.main() == 1
        assert "wrong number of operands" in capsys.readouterr().err


# ---------------------------------------------------------------------------
# _validate_line
# ---------------------------------------------------------------------------

# Minimal fake CLI surface used by validation tests.
FAKE_SURFACE = {
    "": {"global_options": {"--version": None}},
    "start": {"--dev", "--test", "--wait", "--no-wait"},
    "stop": {"--all"},
    "setup": set(),
    "setup apparmor": set(),
    "agent": set(),
    "agent add": {"--host-script", "--force", "-f"},
    "agent run": {"--yolo", "--no-yolo"},
    "proxy": set(),
    "proxy web": set(),
    "proxy web share": {"--tailnet", "--port"},
}
FAKE_SURFACE.update({
    path: {"path": path, "options": [
        [[flag], "FILE" if flag == "--host-script" else None, "Test option"]
        for flag in flags
    ]} if flags else {}
    for path, flags in FAKE_SURFACE.copy().items() if path
})


class TestValidateLine:
    def test_native_dispatch_commands_are_present_after_python_retirement(self):
        surface = mod._load_cli_surface()
        for invocation in (
            "safeyolo dispatch generate source.json --output-root site --check",
            "safeyolo dispatch check-site --site-root site --publication-base master",
            "safeyolo --instance-dir root coord dispatch-trigger backlog --date 2026-08-29 --weekly-on monday --publication-mode manual",
        ):
            assert mod._validate_line(invocation, surface) is None
        assert mod._validate_line("safeyolo dispatch generate source.json --publish", surface)
        assert mod._validate_line("safeyolo --instance-dir root coord dispatch-trigger backlog --invented", surface)
        assert mod._validate_line("safeyolo --instance-dir", surface)

    def test_output_options_and_instance_selection_belong_to_their_command(self):
        surface = mod._load_cli_surface()
        for invocation in (
            "safeyolo --json agent watch work",
            "safeyolo agent watch work --json",
            "safeyolo coord mattermost check --once",
            "safeyolo agent shell --instance-dir PATH work",
        ):
            assert mod._validate_line(invocation, surface)
        assert mod._validate_line("safeyolo --json --instance-dir PATH approvals list", surface) is None

    def test_builtin_help_is_valid_for_groups_and_commands(self):
        for invocation in (
            "safeyolo --help",
            "safeyolo proxy --help",
            "safeyolo proxy web share --help",
        ):
            assert mod._validate_line(invocation, FAKE_SURFACE) is None

    @pytest.mark.parametrize("invocation", [
        "safeyolo help configure identity",
        "safeyolo configure identity --help",
        "safeyolo configure identity -h",
        "safeyolo --json --help agent watch",
    ])
    def test_native_help_precedes_argument_validation(self, invocation):
        assert mod._validate_line(invocation, mod._native_cli_surface()) is None

    def test_valid_flag_passes(self):
        assert mod._validate_line("safeyolo start --dev", FAKE_SURFACE) is None

    def test_valid_subcommand_flag_passes(self):
        assert (
            mod._validate_line(
                "safeyolo agent add myproject ~/code --host-script setup.sh",
                FAKE_SURFACE,
            )
            is None
        )

    def test_unknown_flag_on_known_command_fails(self):
        err = mod._validate_line("safeyolo start --build", FAKE_SURFACE)
        assert err is not None
        assert "--build" in err
        assert "start" in err

    def test_unknown_command_fails(self):
        err = mod._validate_line("safeyolo token create --ttl 1h", FAKE_SURFACE)
        assert err is not None
        assert "unknown command" in err

    def test_unknown_nested_command_fails(self):
        err = mod._validate_line("safeyolo setup check", FAKE_SURFACE)
        assert err is not None
        assert "safeyolo setup check" in err

    def test_positional_placeholder_ignored(self):
        assert (
            mod._validate_line("safeyolo agent add NAME PATH", FAKE_SURFACE) is None
        )

    def test_double_dash_ends_option_parsing(self):
        assert (
            mod._validate_line(
                "safeyolo agent run myproject -- bash -l", FAKE_SURFACE,
            )
            is None
        )

    def test_short_flag_valid(self):
        assert (
            mod._validate_line("safeyolo agent add x y -f", FAKE_SURFACE) is None
        )

    def test_shell_operator_ends_parsing(self):
        # `| grep` after the safeyolo command must not tank validation
        assert (
            mod._validate_line("safeyolo start | grep --line-buffered X", FAKE_SURFACE)
            is None
        )

    def test_valued_flag_with_equals(self):
        assert mod._validate_line("safeyolo start --dev=false", FAKE_SURFACE)
        assert mod._validate_line("safeyolo agent add x y --host-script=setup.sh", FAKE_SURFACE) is None

    @pytest.mark.parametrize("invocation", [
        "safeyolo agent publish work --port 8080",
        "safeyolo agent watch work --since 1 --since 2",
        "safeyolo agent watch work --plain --no-color",
        "safeyolo agent watch work --max-text",
        "safeyolo agent watch work --plain=true",
        "safeyolo traffic list --unattributed --agent work",
        "safeyolo lab --keep-agent",
        "safeyolo guest kernel-assets --image-sha256 digest --snapshot-metadata file",
        "safeyolo agent diagnostics work dump",
        "safeyolo agent mounts work remove /data",
    ])
    def test_native_option_operands_and_constraints(self, invocation):
        assert mod._validate_line(invocation, mod._native_cli_surface())

    @pytest.mark.parametrize("invocation", [
        "safeyolo agent publish work --port=8080 --audience local",
        "safeyolo agent watch work --since 1 --max-text 10 --plain",
        "safeyolo agent start work -- --help --json --invented",
        "safeyolo traffic list -a work --test smoke --intent read --role worker --expect allow",
        "safeyolo lab --keep-agent --teardown",
        "safeyolo guest kernel-assets --image-sha256 digest",
        "safeyolo coord send room text --to forge --to lens",
        "safeyolo factory prepare backlog",
        "safeyolo agent diagnostics dump work",
    ])
    def test_native_valid_options_and_forwarded_arguments(self, invocation):
        assert mod._validate_line(invocation, mod._native_cli_surface()) is None

    def test_greedy_command_resolution(self):
        # `proxy web share` should be recognized as a 3-token command
        assert (
            mod._validate_line("safeyolo proxy web share --tailnet", FAKE_SURFACE)
            is None
        )
        err = mod._validate_line(
            "safeyolo proxy web share --nonsense", FAKE_SURFACE,
        )
        assert err is not None
        assert "proxy web share" in err


def test_native_credential_commands_replace_python_surface():
    surface = mod._load_cli_surface()
    assert mod._validate_line("safeyolo credentials reference NAME --provider onepassword --reference op://vault/item/field", surface) is None
    assert mod._validate_line("safeyolo services authorize alice slack --capability reader --credential account", surface) is None
    assert mod._validate_line("safeyolo credentials add NAME --value synthetic", surface) is not None
    assert mod._validate_line("safeyolo agent authorize alice slack", surface) is not None
