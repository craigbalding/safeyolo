#!/usr/bin/env python3
"""Select general CI checks from the complete diff."""

from __future__ import annotations

import argparse
import copy
import json
import re
import subprocess
import tomllib
from collections import Counter
from pathlib import Path

GENERAL_CHECKS = ("cli", "addons", "lint", "site", "codeql_tests")
GUEST_INPUT_WORKFLOW = ".github/workflows/guest-test-inputs.yml"
SITE_TOOL_INPUTS = {"tools/site/.gitignore", "tools/site/Cargo.toml", "tools/site/Cargo.lock"}
PUBLICATION_WORKFLOW_INPUTS = {
    ".github/workflows/dispatch-publication.yml",
    ".github/workflows/pages.yml",
    "tests/test_check_dispatch_site.py",
}
CHECKS = (*GENERAL_CHECKS, "native_input_tests")
ASSURANCE_SNAPSHOT = "tools/assurance/accepted.json"
# These fields are consumed by the trusted drift and exact-head checksum
# workflows. Classification does not approve their values or promote a baseline.
ASSURANCE_SNAPSHOT_FIELDS = {
    "checker_sha256", "checker_version", "codeowners_sha256", "function_count",
    "inputs", "map_sha256", "mapped_functions", "operations", "rules_sha256",
    "schema", "semgrep_version", "source_files", "source_revision", "stale_symbols",
    "tool_lock_sha256", "workflow_sha256",
}
ASSURANCE_CODE_INPUTS = {
    "tools/assurance/check.py", "tools/assurance/check_map_checksum.py",
    "tools/assurance/blackbox_changes.py", "tools/assurance/notify_blackbox.py",
    "tools/assurance/rules.yml", "tools/assurance/rust_dependencies.py",
    "tools/assurance/test_check.py", "tools/assurance/test_rust_dependencies.py",
}
GNU_PROOF_LOOKUP_COMMAND = ('export DEFERRED_PLATFORM="$VALIDATION_JOB"\n'
                        'if ! timeout 60s python3 tools/reuse_native_validation.py; then\n'
                        "  echo 'Queued proof unavailable; retain the selected checks.'\n"
                        '  echo \'reused=false\' >> "$GITHUB_OUTPUT"\nfi\n')
PROOF_LOOKUP_COMMAND = '''export DEFERRED_PLATFORM="$VALIDATION_JOB"
if ! python3 - <<'PY'
import os
import subprocess
import sys

command = [sys.executable, "tools/reuse_native_validation.py"]
if not os.environ.get("DEFERRED_VALIDATION"):
    os.execv(sys.executable, command)
try:
    raise SystemExit(subprocess.run(command, timeout=60).returncode)
except subprocess.TimeoutExpired:
    raise SystemExit(124) from None
PY
then
  echo 'Queued proof unavailable; retain the selected checks.'
  echo 'reused=false' >> "$GITHUB_OUTPUT"
fi
'''
MACOS_COORD_GUARD = "needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.coord == 'true'"
MACOS_COORD_PRIMARY_FALLBACK_IF = (
    "!cancelled() && needs.native-changes.result == 'success' && "
    "needs.native-changes.outputs.coord == 'true' && needs.native-changes.outputs.coord_timeline_only != 'true' && "
    "(needs.macos-pr.result != 'success' || "
    "needs.macos-pr.outputs.coord_proof != (github.event.pull_request.head.sha || github.sha))"
)
MACOS_COORD_FALLBACK_IF = (
    MACOS_COORD_PRIMARY_FALLBACK_IF
    + " && needs.native-changes.outputs.reuse_macos_coord != 'true'"
    " && needs.recheck-macos.outputs.reuse_macos_coord != 'true'"
)
MACOS_COORD_PROOF_COMMAND = '''uv run --frozen python - <<'PYTHON'
import os
import subprocess
from scripts.select_ci_checks import macos_coord_inputs_match, read_native_workflow

if macos_coord_inputs_match(read_native_workflow("HEAD", ".github/workflows/proxy-rust.yml")):
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        output.write(f"head={head}\\n")
PYTHON
'''
NATIVE_INPUT_TESTS = {
    GUEST_INPUT_WORKFLOW,
    ".github/workflows/blackbox.yml",
    "proxy/Cargo.lock",
    "proxy/Cargo.toml",
    "proxy/src/policy/Cargo.toml",
    "tests/blackbox/controls.toml",
    "tests/test_claude_blackbox_events.py",
    ".github/workflows/host-executor.yml",
    ".github/workflows/native-validation-recheck.yml",
    ".github/workflows/proxy-rust.yml",
    ".github/workflows/hyperlight-adapter.yml",
    "scripts/select_ci_checks.py",
    "scripts/select_native_checks.sh",
    "tools/reuse_native_validation.py",
    "tests/test_native_validation_reuse.py",
    "tests/test_ci_selection.py",
    "tests/test_proxy_rust_ci_events.py",
    "scripts/select_blackbox_artifacts.py",
    "tools/review_evidence.py",
    "tests/test_ci_input_reuse.py",
    "tests/test_review_evidence.py",
}
DISPATCH_PYTHON_TEST_INPUTS = {
    "tests/legacy_dispatch/__init__.py",
    "tests/legacy_dispatch/dispatch.py",
    "tests/legacy_dispatch/check_site.py",
    "tests/legacy_dispatch/commands.py",
    "tests/legacy_dispatch/dispatch_schedule.py",
    "cli/tests/test_coord_dispatch.py",
    "cli/tests/test_coord_dispatch_schedule.py",
}
# These are the existing quick suites. A changed assertion selects the suite
# that executes it; shared setup keeps the complete retained integration lane.
GENERAL_ADDON_TESTS = {
    "package_tests": {"tests/test_host_packages.py", "tests/test_public_installer.py"},
    "harness_tests": {
        "tests/test_blackbox_harness.py", "tests/test_blackbox_sinkhole.py", "tests/test_blackbox_containment.py",
        "tests/test_blackbox_guest_exec.py", "tests/test_blackbox_listener_restart.py", "tests/test_retained_hardware.py",
        "tests/test_claude_smoke.py", "tests/test_trusted_claude_blackbox.py", "tests/test_kvm_p1_route.py",
        "tests/test_p2_installed_fixture.py", "tests/test_installed_host_smoke.py", "tests/test_native_runtime_dependency.py",
    },
    "workflow_tests": {
        "tests/test_blackbox_catalogue.py", "tests/test_blackbox_execution_receipt.py", "tests/test_blackbox_changes.py",
        "tests/test_claude_blackbox_events.py", "tests/test_blackbox_cadence_contract.py",
        "tests/test_proxy_rust_ci_events.py", "tests/test_ci_selection.py", "tests/test_workflow_action_pins.py",
    },
}
# Workflow controls also import executable() from the package test module.
PACKAGE_TEST_INPUTS = {
    "scripts/build_host_packages.sh", "scripts/build_host_packages.py", "tests/blackbox/run-lane.sh",
    "tests/blackbox/run-installed-package.sh", "tests/test_host_packages.py",
}

CLI_SHELL_CONTRACTS = {
    "cli/tests/test_guest_proxy_environment.py",
    "cli/tests/test_launcher_tmux_socket.py",
}
FOCUSED_NATIVE_CONTRACTS = {
    "tests/proxy_contracts/test_native_flow_lookup.py",
    "tests/proxy_contracts/test_agent_api_budgets.py",
    "tests/proxy_contracts/test_connect_budgets.py",
    "tests/proxy_contracts/test_native_help.py",
    "tests/proxy_contracts/test_native_host_cli.py",
    "tests/proxy_contracts/test_offline_recovery.py",
    "tests/proxy_contracts/test_native_human_cli.py",
    "tests/proxy_contracts/test_native_host_journeys.py",
    "tests/proxy_contracts/test_native_desktop_approvals.py",
    "tests/proxy_contracts/test_native_desktop.py",
    "tests/proxy_contracts/test_native_desktop_delegation.py",
    "tests/proxy_contracts/test_native_desktop_optional.py",
    "tests/proxy_contracts/test_native_web_publication.py",
    "tests/proxy_contracts/test_native_agent_lifecycle.py",
    "tests/proxy_contracts/test_native_oauth_refresh.py",
    "tests/fixtures/agent-lifecycle-runsc.sh",
    "tests/proxy_contracts/desktop_transport.py",
    "tests/proxy_contracts/desktop.py",
    "tests/fixtures/desktop-runsc.sh",
    "tests/proxy_contracts/test_operator_budgets.py",
    "tests/proxy_contracts/test_work_timeline.py",
}
CIRCUIT_CONTRACTS = {
    "proxy/tests/circuit_nonfinite_source.json",
    "tests/proxy_contracts/test_circuit_bypass.py",
    "tests/proxy_contracts/test_circuit_completion.py",
    "tests/proxy_contracts/test_circuit_failure_recovery.py",
    "tests/proxy_contracts/test_circuit_reload.py",
    "tests/proxy_contracts/test_operator_circuits.py",
}
CLUSTERFUZZLITE_INPUTS = {
    ".clusterfuzzlite/Dockerfile", ".clusterfuzzlite/build.sh",
    ".clusterfuzzlite/project.yaml", ".clusterfuzzlite/pyproject.toml", ".clusterfuzzlite/uv.lock",
}
# These are the inputs of the existing Swift test and app build scripts.
# An unlisted file does not acquire an owner merely by sharing their directory.
COMMAND_CENTRE_INPUTS = {
    "command-centre/macos/Info.plist", "command-centre/macos/build-app.sh", "command-centre/macos/test.sh",
    "command-centre/macos/Resources/AppIcon.svg", "command-centre/macos/Resources/MenuBarTemplate.svg",
    "command-centre/macos/Resources/README.md",
    "command-centre/macos/Sources/App.swift", "command-centre/macos/Sources/Client.swift",
    "command-centre/macos/Sources/Connection.swift", "command-centre/macos/Sources/Controller.swift",
    "command-centre/macos/Sources/Credentials.swift", "command-centre/macos/Sources/Diagnostics.swift",
    "command-centre/macos/Sources/Models.swift", "command-centre/macos/Sources/SecurityNotifications.swift",
    "command-centre/macos/Sources/UI.swift", "command-centre/macos/Tests/ConnectionTests.swift",
    "command-centre/macos/Tests/CredentialStartupTests.swift", "command-centre/macos/Tests/KeychainProbe.swift",
    "command-centre/macos/Tests/ModelTests.swift", "command-centre/macos/Tests/OperatorContextTests.swift",
    "command-centre/macos/Tests/SupportTests.swift",
}
NESTED_LINUX_INPUTS = {
    "tests/nested-linux/acceptance.sh", "tests/nested-linux/flow_probe.py",
    "tests/nested-linux/mcp_probe.py", "tests/nested-linux/live_mount_backend_proof.py",
    "tests/nested-linux/launcher_acceptance.py", "tests/nested-linux/operator_coord_acceptance.py",
    "tests/nested-linux/diagnostics/README.md", "tests/nested-linux/diagnostics/budget.sh",
    "tests/nested-linux/diagnostics/connectivity.sh", "tests/nested-linux/diagnostics/docker-probe.c",
    "tests/nested-linux/diagnostics/docker-workload.sh", "tests/nested-linux/diagnostics/fixture.sh",
    "tests/nested-linux/diagnostics/qemu-workload.sh", "tests/nested-linux/diagnostics/sandbox-workload.sh",
}
# These files belong to the manual host-text research and installed-helper
# tests. No hosted build, test, lint or documentation check consumes them.
HOST_TEXT_RESEARCH_INPUTS = {
    f"experiments/host_text/{path}"
    for path in (
        "Cargo.lock", "Cargo.toml", "README.md", "build.sh", "hardware.py",
        "measure.py", "payload.py", "probe.rs", "summary.py", "test_installed.py", "test_reports.py",
        "results/emulation.txt", "results/example.diff", "results/glibc-preview.txt",
        "results/musl-preview.txt", "results/musl-stream.txt", "results/nommu.txt",
        "results/snapshot.csv", "results/snapshot.jsonl", "results/stock-shell.txt",
        "results/text.csv", "results/text.jsonl", "results/upstream-compare.txt",
        "results/upstream-preview.txt", "results/upstream-snapshot.md",
        "results/upstream-snapshot.txt", "results/upstream.md",
        "smoke/Cargo.lock", "smoke/Cargo.toml", "smoke/build-busybox.sh",
        "smoke/build-driver.sh", "smoke/build-text.sh", "smoke/core/Cargo.lock",
        "smoke/core/Cargo.toml", "smoke/core/src/main.rs", "smoke/emulate.sh",
        "smoke/make-image.sh", "smoke/preview.sh", "smoke/reports.sh",
        "smoke/snapshot-summary.py", "smoke/src/main.rs", "smoke/src/preview.rs",
        "smoke/src/snapshot.rs", "smoke/src/stage.rs", "smoke/toolkit.sh", "smoke/upstream.sh",
    )
}
AGENT_INSTRUCTION_INPUTS = {
    f"{client}/skills/{skill}"
    for client in (".agents", ".claude")
    for skill in ("human-acceptance", "operator-ux", "readme-usability", "safeyolo-commission")
}
ACCEPTANCE_GRAPH_INPUTS = {
    "cli/src/safeyolo/agent_context/skills/safeyolo/references/graph/accept-safeyolo.yaml",
    "cli/src/safeyolo/agent_context/skills/safeyolo/references/graph/accept-safeyolo.mmd",
}
CODEQL_INPUTS = {
    ".github/workflows/codeql.yml",
    ".github/codeql/codeql-config.yml",
    ".github/codeql/local-bundle.json",
    "scripts/select_codeql_checks.py",
    "scripts/check_codeql.py",
    "tests/test_codeql_selection.py",
    "tests/test_check_codeql.py",
}
PROJECT_CONTRACTS = {
    "tests/proxy_contracts/test_native_project_cli.py",
    "tests/proxy_contracts/test_project_reconciliation.py",
    "tests/proxy_contracts/test_project_launch.py",
    "tests/proxy_contracts/test_project_adoption.py",
    "tests/proxy_contracts/test_project_lifecycle.py",
}
# The general workflow tests the Python CLI, packaging, addons and workflow
# callers under these components. Native jobs retain their own build selection.
GENERAL_TEST_PREFIXES = (
    "cli/", "config/", "contrib/", "examples/", "guest/", "tools/",
    ".github/ISSUE_TEMPLATE/", "tests/fixtures/", "tests/reference/",
    "tests/legacy_coord/", "tests/legacy_dispatch/",
)
GENERAL_TEST_FILES = {
    "scripts/build_host_packages.sh", "scripts/build_host_packages.py",
    ".gitignore", ".pre-commit-config.yaml", "install.sh",
    "pyproject.toml", "uv.lock", "ruff.toml", "repo-map.toml", "renovate.json",
    ".github/CODEOWNERS", ".github/pull_request_template.md",
    "tests/__init__.py", "tests/conftest.py", "tests/assurance.toml",
    "scripts/_doc_config.py", "scripts/accept_herdr_native.py",
    "scripts/assemble_site.sh", "scripts/audit_doc_coverage.py",
    "scripts/check_agent_token_argv.py", "scripts/check_blackbox_cadence.py",
    "scripts/check_doc_cli_flags.py", "scripts/check_doc_constants.py",
    "scripts/check_doc_forbidden.py", "scripts/check_doc_links.py",
    "scripts/check_gvisor_pin.py", "scripts/check_proxy_perf.py",
    "scripts/check_scope.py", "scripts/check_skill_markers.py",
    "scripts/check_test_assurance.py", "scripts/check_website_claims.py",
    "scripts/claude_access_binding.sh", "scripts/claude_blackbox_events.py",
    "scripts/codex_deepseek_review.sh", "scripts/diagnose_ci_apt.py",
    "scripts/doc_allowlist.toml", "scripts/doc_constants.toml", "scripts/doc_forbidden.toml",
    "scripts/guest_release.py", "scripts/install_host_package.sh", "scripts/install_oras.sh",
    "scripts/no-docker-host.sh", "scripts/prepare_claude_access.py",
    "scripts/prepare_guest_transport_fixture.py",
    "scripts/publish_guest_by_digest.sh", "scripts/publish_guest_oci.sh",
    "scripts/render_skill_graph.py", "scripts/retire_cargo_target.py",
    "scripts/run_claude_blackbox.py", "scripts/safeyolo_herdr.py",
    "scripts/site_reference.py", "scripts/tmux_runtime.sh",
    "scripts/upload_guest_profile_layout.sh", "scripts/validate_rust_dependencies.py",
    "scripts/verify_guest_profile.py", "scripts/watch_backlog_factory.sh",
}
PROXY_PERF_INPUTS = {
    "proxy/perf-baseline.json",
    "scripts/check_proxy_perf.py",
}
# These workflow controls have general lint, packaging or workflow-test consumers.
GENERAL_WORKFLOWS = {
    "assurance-map-checksum", "blackbox-changes", "cflite_batch", "cflite_pr", "ci",
    "dispatch-publication", "guest-oci", "gvisor-pin", "installed-arm64", "pages",
    "proxy-assurance", "proxy-perf", "scorecard",
}
# Only these inputs reach the native selector's build and contract consumers.
# General-only inputs must not disable focused routing in a mixed change.
NATIVE_PREFIXES = (
    "proxy/src/", "proxy/component-tests/", "proxy/tests/", "proxy/examples/",
    "proxy/config/", "proxy/data/", "proxy/licenses/", "proxy/tools/", "proxy/vendor/",
    "proxy/coord/", "proxy/coord-client/", "proxy/coord-timeline/", "proxy/github-checks/",
    "proxy/project/", "proxy/python-json/", "proxy/records/", "proxy/src/http_proxy/",
    "host-executor/src/", "host-executor/tests/", "host-executor/examples/", "host-executor/run-identity/",
    "guest/command/src/", "guest/command/tests/",
    "jobs/hyperlight-host/", "jobs/hyperlight-guest/", "jobs/checks/", "jobs/licenses/",
    "vm/Sources/", "vm/test/",
    "tests/proxy_contracts/", "tests/reference/safeyolo/vm",
    "tests/reference/safeyolo/runtime_identity", "tests/reference/safeyolo/platform/",
    "cli/src/safeyolo/guest-", "cli/src/safeyolo/agent_command_supervisor",
    "cli/tests/test_vm_control", "cli/tests/test_vm_diagnostics",
    "cli/tests/test_agent_command_supervisor", "cli/tests/test_guest_command_observation",
    "cli/tests/test_vm_recovery_recipe",
)
EMBEDDED_PROXY_INPUTS = {"install.sh", "contrib/codex-command.sh", "contrib/safeyolo-coord-mcp-launcher.sh"}
# These files belong to cfg(test) modules in coord_rooms/federation.rs,
# http.rs and http/traffic.rs. Their mixed production parents stay native inputs.
PROXY_LIBRARY_TEST_INPUTS = {
    "proxy/src/host_platform/tests.rs",
    "proxy/src/http_proxy/vz_stop_tests.rs",
}
DELEGATED_EXPIRY_TEST = "proxy/runtime/tests/delegated_credential_expiry.rs"

# Integration tests registered by runtime/Cargo.toml. Source paths stay
# outside src so tests do not become production definition inputs. Shared
# fixtures used by executable journeys stay on the existing broad route.
RUNTIME_INTEGRATION_TARGETS = (
    "runtime_controls",
    "runtime_credentials",
    "runtime_services",
    "runtime_http",
    "runtime_host",
    "runtime_proxy",
    "admin_transport",
    "audit",
    "circuit_persistence_close",
    "gateway_contract_workflow",
    "grants",
    "host_execution",
    "nats_tls",
    "operator_controls",
    "peer_support",
    "shared_approvals",
    "state_policy_transition",
    "websocket",
    "command_centre_installed",
    "credential_http_runtime",
)

RUNTIME_INTEGRATION_INPUTS = {
    "proxy/component-tests/http-proxy.rs": ("runtime_proxy",),
    "proxy/component-tests/runtime/runtime_controls.rs": ("runtime_controls",),
    "proxy/component-tests/runtime/runtime_credentials.rs": ("runtime_credentials",),
    "proxy/component-tests/runtime/runtime_host.rs": ("runtime_host",),
    "proxy/component-tests/runtime/runtime_http.rs": ("runtime_http",),
    "proxy/component-tests/runtime/runtime_proxy.rs": ("runtime_proxy",),
    "proxy/component-tests/runtime/runtime_services.rs": ("runtime_services",),
    "proxy/src/admin_listener/commander_tests.rs": ("runtime_proxy",),
    "proxy/src/admin_listener/mutation_tests.rs": ("runtime_proxy",),
    "proxy/src/admin_listener/stats_tests.rs": ("runtime_proxy",),
    "proxy/src/audit_runtime_tests.rs": ("runtime_proxy",),
    "proxy/src/connection_events/novelty/tests.rs": ("runtime_proxy",),
    "proxy/src/connection_events/novelty/tests/origin_ip.rs": ("runtime_proxy",),
    "proxy/src/connection_events/tests.rs": ("runtime_proxy",),
    "proxy/src/listener_reload_tests.rs": ("runtime_proxy",),
    "proxy/src/observations/tests.rs": ("runtime_proxy",),
    "proxy/src/packet_capture/pcapng/tests.rs": ("runtime_proxy",),
    "proxy/src/packet_capture/pcapng/tests/native_tls.rs": ("runtime_proxy",),
    "proxy/src/packet_capture/tests.rs": ("runtime_proxy",),
    "proxy/src/prompt_injection/exposure/tests.rs": ("runtime_proxy",),
    "proxy/src/prompt_injection/tests.rs": ("runtime_proxy",),
    "proxy/src/tls_identity/server/tests.rs": ("runtime_proxy",),
    "proxy/src/tls_identity/tests.rs": ("runtime_proxy",),
    "proxy/src/traffic_view_runtime_tests.rs": ("runtime_proxy",),
    "proxy/tests/admin_audit_source.json": ("admin_transport",),
    "proxy/tests/admin_budgets.rs": ("runtime_controls",),
    "proxy/tests/admin_budgets_oracle.py": ("runtime_controls",),
    "proxy/tests/admin_budgets_source.json": ("runtime_controls",),
    "proxy/tests/admin_shield.rs": ("runtime_controls",),
    "proxy/tests/admin_shield_extra_source.json": ("runtime_controls",),
    "proxy/tests/admin_shield_failure_source.json": ("runtime_controls",),
    "proxy/tests/admin_shield_oracle.py": ("runtime_controls",),
    "proxy/tests/admin_shield_source.json": ("runtime_controls",),
    "proxy/tests/admin_transport.rs": ("admin_transport",),
    "proxy/tests/agent_status.rs": ("runtime_controls",),
    "proxy/tests/agent_status_oracle.py": ("runtime_controls",),
    "proxy/tests/agent_status_source.json": ("runtime_controls",),
    "proxy/tests/approvals.rs": ("runtime_credentials",),
    "proxy/tests/audit.rs": ("audit",),
    "proxy/tests/audit_durability.rs": ("runtime_host",),
    "proxy/tests/budget_reset.rs": ("runtime_controls",),
    "proxy/tests/budget_reset_oracle.py": ("runtime_controls",),
    "proxy/tests/budget_reset_source.json": ("runtime_controls",),
    "proxy/tests/budgets.rs": ("runtime_controls",),
    "proxy/tests/budgets_oracle.py": ("runtime_controls",),
    "proxy/tests/budgets_source.json": ("runtime_controls",),
    "proxy/tests/circuit_api.rs": ("runtime_controls",),
    "proxy/tests/circuit_api_source.json": ("runtime_controls",),
    "proxy/tests/circuit_api_source.py": ("runtime_controls",),
    "proxy/tests/circuit_json.rs": ("runtime_controls",),
    "proxy/tests/circuit_json_oracle.py": ("runtime_controls",),
    "proxy/tests/circuit_json_source.json": ("runtime_controls",),
    "proxy/tests/circuit_nonfinite_source.json": ("runtime_controls",),
    "proxy/tests/circuit_numeric.rs": ("runtime_controls",),
    "proxy/tests/circuit_numeric_cases.json": ("runtime_controls",),
    "proxy/tests/circuit_numeric_extra_oracle.py": ("runtime_controls",),
    "proxy/tests/circuit_numeric_oracle.py": ("runtime_controls",),
    "proxy/tests/circuit_numeric_source.json": ("runtime_controls",),
    "proxy/tests/circuit_persistence.rs": ("runtime_controls",),
    "proxy/tests/circuit_persistence_close.rs": ("circuit_persistence_close",),
    "proxy/tests/circuit_ratio_source.json": ("runtime_controls",),
    "proxy/tests/circuits.rs": ("runtime_controls",),
    "proxy/tests/contracts.rs": ("runtime_controls",),
    "proxy/tests/credential_guard.rs": ("runtime_credentials",),
    "proxy/tests/command_centre_installed.rs": ("command_centre_installed",),
    "proxy/tests/credential_http/boundary.rs": ("credential_http_runtime",),
    "proxy/tests/credential_http/ghcr.rs": ("credential_http_runtime",),
    "proxy/tests/credential_http/runtime.rs": ("credential_http_runtime",),
    "proxy/tests/credential_http_runtime.rs": ("credential_http_runtime",),
    "proxy/tests/credential_injection.rs": ("runtime_credentials",),
    "proxy/tests/credential_text.rs": ("runtime_credentials",),
    "proxy/tests/credentials.rs": ("runtime_credentials",),
    "proxy/tests/dispatch.rs": ("runtime_services",),
    "proxy/tests/docker_real_daemon.rs": ("runtime_services",),
    "proxy/tests/docker_transport.rs": ("runtime_services",),
    "proxy/tests/engine_stats.rs": ("runtime_controls",),
    "proxy/tests/engine_stats_oracle.py": ("runtime_controls",),
    "proxy/tests/engine_stats_source.json": ("runtime_controls",),
    "proxy/tests/fixtures/circuit_close_fault.c": ("circuit_persistence_close",),
    "proxy/tests/fixtures/docker/compose-exec-defaults.json": ("runtime_services",),
    "proxy/tests/fixtures/docker/create-defaults.json": ("runtime_services",),
    "proxy/tests/fixtures/docker/update-defaults.json": ("runtime_services",),
    "proxy/tests/fixtures/service-authoring/job.generated.yaml": ("runtime_services",),
    "proxy/tests/fixtures/service-authoring/job.openapi.json": ("runtime_services",),
    "proxy/tests/gateway_contract_workflow.rs": ("gateway_contract_workflow",),
    "proxy/tests/gateway_snapshot.rs": ("runtime_services",),
    "proxy/tests/github_app.rs": ("runtime_services",),
    "proxy/tests/github_check_contracts.rs": ("runtime_services",),
    "proxy/tests/github_git.rs": ("runtime_services",),
    "proxy/tests/grants.rs": ("grants",),
    "proxy/tests/guest_command_output.rs": ("runtime_host",),
    "proxy/tests/guest_probe_recovery.rs": ("runtime_host",),
    "proxy/tests/host_execution.rs": ("host_execution",),
    "proxy/tests/host_names.rs": ("runtime_host",),
    "proxy/tests/host_semantics.rs": ("runtime_host",),
    "proxy/tests/nats_tls.rs": ("nats_tls",),
    "proxy/tests/network_guard.rs": ("runtime_controls",),
    "proxy/tests/oauth.rs": ("runtime_credentials",),
    "proxy/tests/operator_controls.rs": ("operator_controls",),
    "proxy/tests/peer_support.rs": ("peer_support",),
    "proxy/tests/policy.rs": ("runtime_controls",),
    "proxy/tests/request_completion_h1.rs": ("runtime_http",),
    "proxy/tests/request_completion_h2.rs": ("runtime_http",),
    "proxy/tests/response_completion_h1.rs": ("runtime_http",),
    "proxy/tests/response_completion_h2.rs": ("runtime_http",),
    "proxy/tests/response_head_capture.rs": ("runtime_http",),
    "proxy/tests/service_authoring.rs": ("runtime_services",),
    "proxy/tests/service_effects.rs": ("runtime_services",),
    "proxy/tests/services.rs": ("runtime_services",),
    "proxy/tests/shared_approvals.rs": ("shared_approvals",),
    "proxy/tests/state_policy_transition.rs": ("state_policy_transition",),
    "proxy/tests/subscription_login.rs": ("runtime_credentials",),
    "proxy/tests/tasks.rs": ("runtime_controls",),
    "proxy/tests/tasks_oracle.py": ("runtime_controls",),
    "proxy/tests/tasks_source.json": ("runtime_controls",),
    "proxy/tests/test_context.rs": ("runtime_controls",),
    "proxy/tests/transport.rs": ("runtime_http",),
    "proxy/tests/websocket.rs": ("websocket",),
}

# These inputs are also compiled by existing library/component tests.
RUNTIME_SHARED_TEST_INPUTS = {
    "proxy/src/operator_views.rs": ("cli_commands_tests", "host_component_tests", "component_tests"),
    "proxy/src/http_proxy/http/circuit_completion.rs": ("proxy_dependency_tests",),
    "proxy/src/http_proxy/http/response_progress.rs": ("proxy_dependency_tests",),
    "proxy/tests/admin_shield_source.json": ("policy", "proxy_dependency_tests"),
    "proxy/tests/admin_budgets_source.json": ("policy", "proxy_dependency_tests"),
    "proxy/tests/circuit_api_source.json": ("policy", "proxy_dependency_tests"),
    "proxy/tests/circuit_nonfinite_source.json": ("policy", "circuit_unit_tests"),
    "proxy/tests/engine_stats_source.json": ("policy", "proxy_dependency_tests"),
    "proxy/tests/fixtures/docker/create-defaults.json": ("policy", "proxy_dependency_tests"),
    "proxy/tests/fixtures/docker/compose-exec-defaults.json": ("policy", "proxy_dependency_tests"),
}


def runtime_integration_targets(paths: list[str]) -> list[str]:
    if any(path.startswith(("proxy/tests/support/", "proxy/tests/test_owned_endpoint/")) for path in paths):
        return sorted(RUNTIME_INTEGRATION_TARGETS)
    return sorted({target for path in paths for target in RUNTIME_INTEGRATION_INPUTS.get(path, ())})


RUNTIME_PRIVATE_TEST_INPUTS = {
    "proxy/component-tests/runtime/network_trace.rs",
    *(f"proxy/component-tests/runtime/agent_api/{name}.rs" for name in (
        "agent_api", "agent_api_agents", "agent_api_declarations", "agent_api_explain",
        "agent_api_flow_details", "agent_api_flows", "agent_api_memory", "agent_api_trace",
    )),
    "proxy/component-tests/runtime/agent_api_audit.rs", "proxy/tests/agent_api_audit_source.json",
    "proxy/component-tests/runtime/tls.rs", "proxy/tests/fixtures/emsign-distrusted-spki.pem",
    "proxy/component-tests/runtime/native_configuration.rs", "proxy/component-tests/runtime/native_boot.rs",
    "proxy/component-tests/runtime/service_process.rs",
}
# These are existing crate boundaries. The lock graph supplies their dependency
# edges, so a shared component also selects the tests of its actual consumers.
FOCUSED_COMPONENTS = {
    "inspection_tests": ("safeyolo-inspection", "proxy/src/inspection/"),
    "audit_tests": ("safeyolo-audit-log", "proxy/src/audit/"),
    "archive_tests": ("safeyolo-guest-archive", "proxy/src/guest_acquisition/"),
    "boot_tests": ("safeyolo-boot", "proxy/src/host_boot/"),
    "flow_tests": ("safeyolo-flow-store", "proxy/src/flow_store/"),
    "trace_tests": ("safeyolo-request-trace", "proxy/src/trace/"),
    "client_tests": ("safeyolo-coord-client", "proxy/coord-client/"),
    "dispatch_component_tests": ("safeyolo-dispatch", "proxy/src/dispatch/"),
    "operator_cli_component_tests": ("safeyolo-operator-output", "proxy/operator-output/"),
    "cli_commands_tests": ("safeyolo-cli-commands", "proxy/src/cli_commands/"),
    "host_component_tests": ("safeyolo-host", "proxy/src/host/"),
    "observations_tests": ("safeyolo-observations", "proxy/src/observations/"),
    "traffic_view_tests": ("safeyolo-traffic-view", "proxy/src/traffic_view/"),
    "credentials_tests": ("safeyolo-credentials", "proxy/src/credentials/"),
    "tls_identity_tests": ("safeyolo-tls-identity", "proxy/src/tls_identity/"),
    "host_platform_tests": ("safeyolo-host-platform", "proxy/src/host_platform/"),
    "admin_api_tests": ("safeyolo-admin-api", "proxy/src/admin_api/"),
    "http_proxy_tests": ("safeyolo-http-proxy", "proxy/src/http_proxy/"),
    "coord_runtime_tests": ("safeyolo-coord-runtime", "proxy/src/coord_runtime/"),
    "host_lifecycle_tests": ("safeyolo-host-lifecycle", "proxy/src/host_lifecycle_runtime/"),
    "jobs_signals_tests": ("safeyolo-jobs-signals", "proxy/src/jobs_signals_runtime/"),
    "proxy_app_tests": ("safeyolo-proxy-app", "proxy/src/proxy_app/"),
}

# These files are compiled only by their owning component's test targets.
# Production parents and manifests remain ordinary dependency inputs.
COMPONENT_PRIVATE_TESTS = {
    "proxy/component-tests/http-proxy.rs": ("http_proxy_tests", "coord_runtime_tests", "jobs_signals_tests"),
    "proxy/component-tests/audit/": ("audit_tests",),
    "proxy/component-tests/boot.rs": ("boot_tests",),
    "proxy/component-tests/guest_archive/": ("archive_tests",),
    "proxy/component-tests/inspection/": ("inspection_tests",),
    "proxy/src/dispatch/content_tests.rs": ("dispatch_component_tests",),
    "proxy/src/traffic_view/tests.rs": ("traffic_view_tests",),
    "proxy/src/traffic_view/export/har_tests.rs": ("traffic_view_tests",),
    "proxy/src/traffic_view/filter/tests.rs": ("traffic_view_tests",),
    "proxy/src/traffic_view/filter/tests/": ("traffic_view_tests",),
    "proxy/src/host/tests/": ("host_component_tests",),
    "proxy/src/observations/observations/tests.rs": ("observations_tests",),
    "proxy/src/observations/packet_capture/tests.rs": ("observations_tests",),
    "proxy/src/observations/packet_capture/pcapng/tests.rs": ("observations_tests",),
    "proxy/src/observations/metrics/tests.rs": ("observations_tests",),
    "proxy/src/coord_rooms/federation/tests.rs": ("coord_runtime_tests",),
    "proxy/src/coord_rooms/membership/tests.rs": ("coord_runtime_tests",),
    "proxy/src/coord_rooms/room_status/tests.rs": ("coord_runtime_tests",),
    "proxy/src/coord_rooms/signals/tests.rs": ("coord_runtime_tests",),
    "proxy/src/coord_rooms/work/tests.rs": ("coord_runtime_tests",),
    "proxy/src/policy_adoption_tests.rs": ("jobs_signals_tests",),
}


def private_component_test(path: str) -> tuple[str, ...]:
    if path in PROXY_LIBRARY_TEST_INPUTS:
        return ()
    # These HTTP modules contain only tests selected by cfg(test).
    if path.startswith("proxy/src/http_proxy/") and (
        "tests" in Path(path).parts or path.endswith(("tests.rs", "_tests.rs"))
    ):
        return ("http_proxy_tests",)
    if path.startswith(("proxy/src/coord_runtime/", "proxy/src/agent_api/")) and (
        "tests" in Path(path).parts or path.endswith(("tests.rs", "_tests.rs"))
    ):
        return ("coord_runtime_tests",)
    if path.startswith("proxy/src/host_lifecycle_runtime/") and (
        "tests" in Path(path).parts or path.endswith(("tests.rs", "_tests.rs"))
    ):
        return ("host_lifecycle_tests",)
    if path.startswith(("proxy/src/jobs_signals_runtime/", "proxy/src/jobs/hyperlight/", "proxy/src/jobs/mediated/", "proxy/src/signals/", "proxy/src/policy_feeds/")) and (
        "tests" in Path(path).parts or path.endswith(("tests.rs", "_tests.rs"))
    ) and path != "proxy/src/policy_feeds/tests/shared.rs":
        return ("jobs_signals_tests",)
    return next((flags for prefix, flags in COMPONENT_PRIVATE_TESTS.items()
                 if path == prefix or (prefix.endswith("/") and path.startswith(prefix))), ())

FULL_NATIVE_CHECKS = (
    "rust", "guest", "macos", "linux", "policy_tests", "policy_unit_tests", "delegated_expiry_tests",
    "coord_tests", "coord_policy_tests", "project_tests", "project_launch_tests", "project_coord_tests",
    "runtime_private_tests", "component_tests", "gateway_refresh_tests", "circuit_unit_tests",
    *FOCUSED_COMPONENTS,
)
COORD_POLICY_INPUTS = {
    "proxy/src/lib.rs", "proxy/src/policy_runtime.rs", "proxy/src/policy.rs",
    "proxy/src/policy/native.rs", "proxy/src/policy/delegation.rs", "proxy/src/host_agents.rs",
    "proxy/src/agent_api/coord.rs", "proxy/src/agent_api/coord/work.rs",
    "proxy/src/agent_api/coord/signals.rs", "proxy/src/agent_api/coord/inventory.rs",
    "proxy/src/agent_api/coord/outbox.rs", "proxy/src/coord_rooms/membership.rs",
    "proxy/src/agent_api/coord/diagnostics.rs", "proxy/src/peer_support/diagnostics.rs", "proxy/src/agent_watch.rs",
    "proxy/src/agent_api/coord/federation.rs", "proxy/src/agent_api/coord/operational.rs",
    "proxy/src/coord_rooms/records.rs", "proxy/src/peer_support/operations.rs",
    "proxy/src/coord_rooms/collaboration.rs", "proxy/src/coord_rooms/work.rs",
    "proxy/src/coord_rooms/signals.rs", "proxy/src/factory/work.rs",
}
POLICY_ACCOUNTING_DIRECTORY = "tests/proxy_contracts/fixtures/policy_accounting/"
COORD_POLICY_FIXTURES = {
    POLICY_ACCOUNTING_DIRECTORY + name for name in (
        "policy_accounting.py", "policy_accounting.rs", "policy_file_observer.c", "policy_file_observer_darwin.c",
        "test_accounting_guards.py", "test_coord_policy.py", "test_work_page.py", "test_policy_accounting.py",
    )
}


def focused_native_checks(paths: list[str], head: str) -> dict[str, bool]:
    storage = ("proxy/src/flow_store/", "proxy/src/trace/", "proxy/component-tests/flow-store/", "proxy/component-tests/request-trace/")
    if paths and all(path.startswith(storage) for path in paths):
        return {}  # The existing storage job already tests both crates and their callers.
    selected = {flag: True for path in paths for flag in private_component_test(path)}
    components = (*FOCUSED_COMPONENTS.values(),
                  ("safeyolo-jobs-signals", "proxy/src/jobs_signals_runtime.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/host_execution.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/host_execution/gateway.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/host_execution/gateway/transport.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/host_execution/setup.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/jobs.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/jobs/hyperlight.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/jobs/hyperlight/"),
                  ("safeyolo-jobs-signals", "proxy/src/jobs/macos.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/jobs/mediated.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/jobs/mediated/"),
                  ("safeyolo-jobs-signals", "proxy/src/jobs/network.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/jobs/proxy_stream.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/jobs/scheduled.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/jobs/vz-exec.sh"),
                  ("safeyolo-jobs-signals", "proxy/src/jobs/vz-guest-init.sh"),
                  ("safeyolo-jobs-signals", "proxy/src/policy_feeds.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/policy_feeds/download.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/policy_feeds/parse.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/policy_feeds/status_projection.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/policy_feeds/tests.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/signals.rs"),
                  ("safeyolo-jobs-signals", "proxy/src/signals/"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_lifecycle_runtime.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/policy_setup.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/client_observations.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/codex_package.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/coord_supervisor_host.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/desktop_diagnostics.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/desktop_present.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/desktop_present/"),
                  ("safeyolo-host-lifecycle", "proxy/src/desktop_preview.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/desktop_session.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_boot.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_client_auth.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_commands.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_commands/"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_harness.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_launch.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_lifecycle.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_lifecycle/rename.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_lifecycle/scheduled.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_lifecycle/scheduled/"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_mounts.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_package.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/host_sudo.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/instance.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/kernel_kfence.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/kernel_vmcore.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/linux_host/ownership.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/linux_host/prepare.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/macos_mounts.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/macos_share_warning.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/operator_actions.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/subscription_login.rs"),
                  ("safeyolo-host-lifecycle", "proxy/src/vm_incidents.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/coord_runtime.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/agent_api"),
                  ("safeyolo-coord-runtime", "proxy/src/agent_watch.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/factory_proposals.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/dispatch/request.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/coord_rooms/inventory.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/coord_rooms/records_cli.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/coord_rooms/signals_cli.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/coord_rooms/timeline_cli.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/coord_rooms/watch_cli.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/coord_rooms/work_cli.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/peer_support/audit_delivery.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/peer_support/authority/collection.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/peer_support/diagnostics.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/peer_support/events.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/peer_support/grants.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/peer_support/operations.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/peer_support/operations/"),
                  ("safeyolo-coord-runtime", "proxy/src/project/workflow.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/project/lifecycle.rs"),
                  ("safeyolo-coord-runtime", "proxy/src/factory/setup.rs"),
                  ("safeyolo-host", "proxy/src/host_doctor"),
                  ("safeyolo-operator-cli", "proxy/src/operator_cli/"),
                  ("safeyolo-policy", "proxy/src/policy/"),
                  ("safeyolo-circuits", "proxy/src/circuits/"))
    runtime_only_tests = RUNTIME_PRIVATE_TEST_INPUTS | PROXY_LIBRARY_TEST_INPUTS | set(RUNTIME_INTEGRATION_INPUTS)
    changed = {package for package, prefix in components if any(path.startswith(prefix) and path not in runtime_only_tests for path in paths)}
    production_changed = {package for package, prefix in components
                          if any(path.startswith(prefix) and path not in runtime_only_tests
                                 and not path.startswith(prefix + "tests/")
                                 and not private_component_test(path) for path in paths)}
    if changed:
        closures = locked_dependency_closures(read_git_text(Path.cwd(), head, "proxy/Cargo.lock"))
        for flag, (package, _) in FOCUSED_COMPONENTS.items():
            dependencies = {row["name"] for row in closures.get(package, {}).values()}
            if package in changed:
                dependencies.add(package)
            if flag == "client_tests" and "safeyolo-coord-client" in changed:
                continue  # The existing Coord selection already runs these unit tests.
            if production_changed.intersection(dependencies) or package in changed:
                selected[flag] = True
    if set(selected) - {"operator_cli_component_tests"}:
        selected["component_tests"] = True
    component_paths = tuple(prefix for _, prefix in components)
    # Existing jobs own these private tests and the focused Project adapters.
    separately_tested_paths = PROXY_LIBRARY_TEST_INPUTS | set(RUNTIME_INTEGRATION_INPUTS) | {
        "proxy/src/host_execution/gateway/tests.rs", "proxy/src/host_execution/gateway/task_action_tests.rs",
        "proxy/src/project/reconciliation.rs", "proxy/src/project/contributions.rs",
    }
    if production_changed.intersection({"safeyolo-observations", "safeyolo-traffic-view", "safeyolo-credentials", "safeyolo-tls-identity", "safeyolo-host-platform", "safeyolo-admin-api", "safeyolo-http-proxy", "safeyolo-proxy-app", "safeyolo-coord-runtime", "safeyolo-host-lifecycle", "safeyolo-jobs-signals"}) or any(path in RUNTIME_PRIVATE_TEST_INPUTS or path == "proxy/src/policy/contracts.rs" or
           (path.startswith("proxy/src/") and path not in separately_tested_paths
            and not private_component_test(path)
            and not path.startswith((*component_paths, "proxy/src/bin/")))
           for path in paths):
        selected["runtime_private_tests"] = True
    if DELEGATED_EXPIRY_TEST in paths:
        selected["delegated_expiry_tests"] = True
    return selected


NATIVE_FILES = {
    "tests/fixtures/desktop-runsc.sh",
    "tests/fixtures/agent-lifecycle-runsc.sh",
    # Explicit admission for the new proxy crates. Shared inputs stay guarded.
    "proxy/operator-output/Cargo.toml",
    "proxy/operator-output/src/help.rs",
    "proxy/operator-output/src/lib.rs",
    "proxy/operator-output/tests/coord_output.rs",
    "proxy/runtime/Cargo.toml",
    "proxy/runtime/build.rs",
    "proxy/runtime/tests/delegated_credential_expiry.rs",
    *EMBEDDED_PROXY_INPUTS,
    ".cargo/config.toml", "proxy/.cargo/config.toml", "proxy/.gitignore",
    "proxy/Cargo.toml", "proxy/Cargo.lock", "proxy/build.rs", "proxy/definition_inputs.rs",
    "proxy/operator-cli.json", "proxy/operator_cli_codegen.rs", "proxy/rust-toolchain.toml",
    "host-executor/.gitignore", "host-executor/Cargo.toml", "host-executor/Cargo.lock", "host-executor/build.rs",
    "guest/command/.gitignore", "guest/command/Cargo.toml", "guest/command/Cargo.lock",
    "guest/command/build.rs", "guest/command/check-ci.sh", "guest/command/rust-toolchain.toml",
    "jobs/.gitignore", "jobs/THIRD-PARTY.md", "jobs/hypervisor.plist",
    "jobs/artifact_checker.py", "jobs/checker.py", "jobs/network_checker.py", "jobs/proxy_client.py",
    "jobs/service_checker.py", "jobs/task_action_checker.py", "jobs/template_probe.py",
    "vm/Makefile", "vm/Package.swift", "vm/build-info.swift",
    "vm/safeyolo-vm.development.entitlements", "vm/safeyolo-vm.entitlements",
    "rust-toolchain", "rust-toolchain.toml", "LICENSE", "docs/host-operations.md",
    "cli/src/safeyolo/vm.py", "cli/tests/test_coord_mcp_adapter.py",
    "cli/src/safeyolo/agent_context/skills/safeyolo/scripts/host-operation.py",
    "tests/blackbox/installed_guest_proxy_relay.py", "tests/blackbox/fixtures/relay_h2_client.go",
    "tests/test_host_executor_archive.py", "tests/test_proxy_rust_coord_fixture.py",
    "scripts/build_host_executor.py",
    "scripts/build_hyperlight_jobs.py", "scripts/build_guest_command.sh", "scripts/install_native.sh",
    "scripts/rust_build_identity.rs", "scripts/cargo_with_space.sh", "scripts/rust_cache_command.sh",
    "scripts/prune_ci_cargo_cache.py", "scripts/cargo_cache_source_times.py",
    "scripts/acquire_runsc.sh", "scripts/build_runsc.sh", "scripts/check_runsc_sentry.py",
    "scripts/probe_runsc_nofollow.py", "scripts/qualify_runsc_host_uds.sh", "scripts/qualify_runsc_nofollow.sh",
    "scripts/gvisor/portforward.patch", "scripts/gvisor/host-uds-paths.patch",
    "scripts/native_package.sh",
    ".github/workflows/proxy-rust.yml",
    ".github/workflows/hyperlight-adapter.yml",
    ".github/workflows/guest-test-inputs.yml",
    ".github/workflows/host-executor.yml",
}


def native_job_recipe(workflow: dict, job_key: str, *, include_tests: bool = False) -> dict:
    """Separate assertions for routing; retain every command for artifact qualification."""
    job = workflow["jobs"][job_key]
    recipe = {key: value for key, value in job.items()
              if key not in {"name", "needs", "if", "outputs", "permissions", "timeout-minutes", "steps"}}
    recipe["steps"] = []
    for step in job.get("steps", []):
        if not include_tests and (step.get("name", "").startswith("Test ") or step.get("name") == "Validate native workflow contracts before build preparation"):
            continue
        if step.get("name") in {"Install the candidate contract tests", "Install the candidate process tests"}:
            # Selecting the prepared test interpreter does not change Rust outputs.
            step = step | {"run": "\n".join(line for line in step.get("run", "").splitlines()
                                           if line != 'echo "$GITHUB_WORKSPACE/.venv/bin" >> "$GITHUB_PATH"')}
        recipe["steps"].append(step)
    return {"workflow": {key: value for key, value in workflow.items() if key != "jobs"}, "job": recipe}



def gateway_refresh_process_change(old: dict, new: dict) -> bool:
    """Recognize the Linux OAuth assertion group on the existing binary pair."""
    previous, current = copy.deepcopy(old), copy.deepcopy(new)
    environment = current.get("env", {})
    if environment.pop("GATEWAY_REFRESH_TESTS", None) != "${{ needs.native-changes.outputs.gateway_refresh_tests }}":
        return False
    output = "needs.native-changes.outputs."
    condition = f"{output}gateway_refresh_tests == 'true'"
    current["if"] = current["if"].replace(f" || {condition}", "")
    matrix = current["strategy"]["matrix"]["os"]
    current["strategy"]["matrix"]["os"] = matrix.replace(f"({output}desktop_tests == 'true' || {condition})", f"{output}desktop_tests == 'true'")
    assertions = 'if [ "$GATEWAY_REFRESH_TESTS" = true ] && [ "$RUNNER_OS" = Linux ]; then tests+=(tests/proxy_contracts/test_native_oauth_refresh.py); fi\n'
    matched = set()
    for step in current.get("steps", []):
        name = step.get("name")
        if name == "Reuse the qualified standalone CLI":
            step["if"] = step["if"].replace(" && env.GATEWAY_REFRESH_TESTS != 'true'", "")
        elif name == "Build unmatched production process executables":
            step["run"] = step["run"].replace(' || [ "$GATEWAY_REFRESH_TESTS" = true ]', "")
        elif name == "Run changed public CLI and host assertions":
            if step["run"].count(assertions) != 1:
                return False
            step["run"] = step["run"].replace(assertions, "")
            matched.add(name)
    return matched == {"Run changed public CLI and host assertions"} and previous == current


def process_consumer_checks(old: dict, new: dict) -> dict[str, bool] | None:
    """Recognize process setup and the Ubuntu sharing change without evaluating expressions."""
    dependency = next((step for step in old.get("steps", [])
                       if step.get("name") == "Restore outputs for an unmatched executable"), None)
    if dependency is not None:
        restore, prepare, prune, save = focused_workspace_cache_steps(dependency["if"])
        position = old["steps"].index(dependency) + 1
        steps = old["steps"][:position] + [restore, prepare] + old["steps"][position:] + [prune, save]
        if new == old | {"steps": steps}:
            return dict.fromkeys(("cli_tests", "host_tests", "host_journey_tests", "desktop_tests", "gateway_refresh_tests"), True)
    if gateway_refresh_process_change(old, new):
        return {"gateway_refresh_tests": True}
    if process_proof_reuse_change(old, new):
        # Required selector/evidence controls exercise reuse admission. The
        # runtime recipe and assertions below the new guard are unchanged.
        return {}
    old_settings = {name: value for name, value in old.items() if name != "steps"}
    new_settings = {name: value for name, value in new.items() if name != "steps"}
    old_steps, new_steps = old.get("steps", []), new.get("steps", [])
    if old_settings == new_settings and len(old_steps) == len(new_steps):
        changed_steps = [(left.get("name"), right.get("name"))
                         for left, right in zip(old_steps, new_steps, strict=True) if left != right]
        setup_step = "Install the candidate process tests"
        if changed_steps == [(setup_step, setup_step)]:
            return {"host_tests": True}
        assertions_step = "Run changed public CLI and host assertions"
        if changed_steps == [(assertions_step, assertions_step)]:
            left, right = next((left, right) for left, right in zip(old_steps, new_steps, strict=True)
                               if left != right)
            run = left.get("run", "")
            before = "tests+=(tests/proxy_contracts/test_native_host_cli.py)"
            after = before[:-1] + " tests/proxy_contracts/test_offline_recovery.py)"
            if run.count(before) == 1 and right == left | {"run": run.replace(before, after, 1)}:
                return {"host_tests": True}
    scheduling = {"if", "strategy"}
    if (old_steps != new_steps or
            {name: value for name, value in old_settings.items() if name not in scheduling} !=
            {name: value for name, value in new_settings.items() if name not in scheduling}):
        return None
    output = "needs.native-changes.outputs."
    macos_modes = " || ".join(f"{output}{name} == 'true'" for name in ("cli_tests", "host_tests", "host_journey_tests"))
    condition = f"{output}rust != 'true' && ({macos_modes} || {output}desktop_tests == 'true' || {output}gateway_refresh_tests == 'true')"
    no_macos_modes = " && ".join(f"{output}{name} != 'true'" for name in ("cli_tests", "host_tests", "host_journey_tests"))
    platforms = (f"({output}desktop_tests == 'true' || {output}gateway_refresh_tests == 'true') && {no_macos_modes} && fromJSON('[\"ubuntu-latest\"]') || "
                 "fromJSON('[\"ubuntu-latest\", \"macos-latest\"]')")
    expected = (
        (condition, platforms),
        (f"{condition} && ({output}shared_linux_process != 'true' || {macos_modes})",
         f"{output}shared_linux_process == 'true' && fromJSON('[\"macos-latest\"]') || {platforms}"),
    )
    for settings, (job_if, matrix) in zip((old_settings, new_settings), expected, strict=True):
        actual_if = settings.get("if")
        if (not isinstance(actual_if, str) or " ".join(actual_if.split()) != job_if or
                settings.get("strategy") != {"fail-fast": False, "matrix": {"os": "${{ " + matrix + " }}"}}):
            return None
    # These scheduling expressions move only Ubuntu. Source changes retain
    # their ordinary flags, so a mixed macOS assertion change still runs there.
    return {"desktop_tests": True}


DESKTOP_PROCESS_STEP = {
    "name": "Test native desktop and approval process contracts",
    "if": "needs.native-changes.outputs.rust == 'true'",
    "env": {"SAFEYOLO_BUILD_PROFILE": "production"},
    "run": "uv run --frozen pytest -q tests/proxy_contracts/test_native_desktop.py "
           "tests/proxy_contracts/test_native_desktop_approvals.py tests/proxy_contracts/test_native_desktop_delegation.py "
           "tests/proxy_contracts/test_native_desktop_optional.py tests/proxy_contracts/test_native_web_publication.py tests/proxy_contracts/test_native_agent_lifecycle.py "
           '--basetemp "$RUNNER_TEMP/native-desktop"',
}


def desktop_process_step_moved(old: dict, new: dict) -> bool:
    """Recognize the two former desktop steps becoming one process step."""
    previous = [
        DESKTOP_PROCESS_STEP | {
            "name": "Test native approval process contracts",
            "run": 'uv run --frozen pytest -q tests/proxy_contracts/test_native_desktop_approvals.py --basetemp "$RUNNER_TEMP/native-approvals"',
        },
        {"name": "Test native desktop presentation and host entry",
         "if": "needs.native-changes.outputs.rust == 'true'", "working-directory": "proxy",
         "run": "../scripts/cargo_with_space.sh test --release --locked --test desktop_native"},
    ]
    steps = old.get("steps", [])
    return any(steps[index:index + 2] == previous and
               old | {"steps": steps[:index] + [DESKTOP_PROCESS_STEP] + steps[index + 2:]} == new
               for index in range(len(steps) - 1))


def agent_lifecycle_process_step_moved(old: dict, new: dict) -> bool:
    """Recognize the complete Admin journey moving to the existing process step."""
    path = "tests/proxy_contracts/test_native_agent_lifecycle.py"
    command = "../scripts/cargo_with_space.sh test --release --locked --test command_centre_lifecycle\n"
    steps = []
    changed = set()
    for step in old.get("steps", []):
        if step.get("name") == "Test focused native boundaries" and step.get("run", "").count(command) == 1:
            step = step | {"run": step["run"].replace(command, "")}
            changed.add("compiled")
        elif step.get("name") == DESKTOP_PROCESS_STEP["name"]:
            expected = DESKTOP_PROCESS_STEP | {"run": DESKTOP_PROCESS_STEP["run"].replace(f" {path}", "")}
            if step != expected:
                return False
            step = DESKTOP_PROCESS_STEP
            changed.add("process")
        steps.append(step)
    return changed == {"compiled", "process"} and old | {"steps": steps} == new


# Ubuntu native validation lanes that fan into the required focused-pr gate.
LINUX_VALIDATION_LANE_JOBS = (
    "focused-pr-build",
    "focused-pr-rust-tests",
    "focused-pr-runtime-tests",
    "focused-pr-component-tests",
    "focused-pr-cli-contracts",
    "focused-pr-installed-contracts",
    "focused-pr-feature-contracts",
    "focused-pr-accounting-build",
    "focused-pr-accounting",
)
LINUX_VALIDATION_JOBS = ("focused-pr", *LINUX_VALIDATION_LANE_JOBS)

# macOS native validation lanes that fan into the required macos-pr gate.
MACOS_VALIDATION_LANE_JOBS = (
    "macos-pr-build",
    "macos-pr-runtime-tests",
)
MACOS_VALIDATION_JOBS = ("macos-pr", *MACOS_VALIDATION_LANE_JOBS)


def desktop_process_workflow_checks(key: str, old: dict, new: dict) -> dict[str, bool] | None:
    """Classify the desktop assertion move and its shared Linux prerequisite."""
    if key in {"focused-pr", "focused-pr-feature-contracts"}:
        return {"desktop_tests": True} if (desktop_process_step_moved(old, new) or agent_lifecycle_process_step_moved(old, new)) else None
    if key not in {"native-process-contracts", "policy-control"}:
        return None
    old_steps, new_steps = old.get("steps", []), new.get("steps", [])
    if len(old_steps) != len(new_steps) or old | {"steps": new_steps} != new:
        return None
    selected = {}
    for left, right in zip(old_steps, new_steps, strict=True):
        if left == right:
            continue
        run = left.get("run", "")
        if left.get("name") == "Install Linux process test prerequisites":
            before = "sudo -n apt-get install -y -qq --no-install-recommends tmux uidmap\n"
            after = before.replace("tmux uidmap", "socat tmux uidmap")
            # Every process group consumes the shared Linux setup command.
            flags = ("cli_tests", "host_tests", "host_journey_tests", "desktop_tests")
        elif left.get("name") == "Run changed public CLI and host assertions":
            before = "  tests+=(tests/proxy_contracts/test_native_desktop_approvals.py)\n"
            after = ("  tests+=(tests/proxy_contracts/test_native_desktop.py tests/proxy_contracts/test_native_desktop_approvals.py\n"
                     "          tests/proxy_contracts/test_native_desktop_delegation.py tests/proxy_contracts/test_native_desktop_optional.py\n"
                     "          tests/proxy_contracts/test_native_web_publication.py tests/proxy_contracts/test_native_agent_lifecycle.py)\n")
            lifecycle_before = "tests/proxy_contracts/test_native_web_publication.py)\n"
            lifecycle_after = "tests/proxy_contracts/test_native_web_publication.py tests/proxy_contracts/test_native_agent_lifecycle.py)\n"
            if run.count(lifecycle_before) == 1:
                before, after = lifecycle_before, lifecycle_after
            flags = ("desktop_tests",)
        elif left.get("name") in {
            "Reuse the matching CLI and proxy", "Stage verified process executables",
            "Build unmatched production process executables",
            "Locate verified host executables for policy test-only changes",
            "Stage the verified host executables", "Build only the required proxy and CLI",
        }:
            before = 'if [ "$HOST_JOURNEY_TESTS" = true ]'
            after = 'if [ "$HOST_TESTS" = true ] || [ "$HOST_JOURNEY_TESTS" = true ]'
            if key == "policy-control" and left["name"] != "Locate verified host executables for policy test-only changes":
                before = 'if [ "$PROCESS_TESTS" = true ] && ' + before.removeprefix("if ")
                after = 'if [ "$PROCESS_TESTS" = true ] && { ' + after.removeprefix("if ") + '; }'
            flags = ("host_tests",)
        else:
            return None
        if run.count(before) != 1 or right != left | {"run": run.replace(before, after, 1)}:
            return None
        selected.update(dict.fromkeys(flags, True))
    if selected and key == "policy-control":
        selected.update(policy=True, policy_tests=True)
    return selected or None


def process_proof_reuse_change(old: dict, new: dict) -> bool:
    """Recognize the proof guard without admitting other scheduling changes."""
    outputs = "needs.native-changes.outputs"
    pending = f"{outputs}[matrix.os == 'ubuntu-latest' && 'pending_process_linux' || 'pending_process_macos']"
    expected_concurrency = {
        "group": "safeyolo-process-${{ matrix.os }}-${{ fromJSON(" + pending + " || '{}').head || github.event.pull_request.head.sha || github.sha }}",
        "queue": "max",
    }
    if (new.get("concurrency") != expected_concurrency or "concurrency" in old
            or new.get("permissions") != old.get("permissions", {}) | {"pull-requests": "read"}):
        return False
    steps = new.get("steps", [])
    proof = [step for step in steps if step.get("id") == "proof"]
    expected = {
        "name": "Check equivalent successful proof", "id": "proof",
        "env": {
            "REUSE": "${{ " + outputs + "[matrix.os == 'ubuntu-latest' && 'reuse_process_linux' || 'reuse_process_macos'] }}",
            "DEFERRED_VALIDATION": "${{ " + pending + " }}",
            "VALIDATION_JOB": "${{ matrix.os == 'ubuntu-latest' && 'process_linux' || 'process_macos' }}",
            "BASE": "${{ needs.native-changes.outputs.comparison_base }}",
            "EXPECTED_HEAD": "${{ github.event.pull_request.head.sha || github.sha }}",
            "EVENT": "${{ github.event_name }}",
            "NATIVE_SELECTION": "${{ toJSON(needs.native-changes.outputs) }}",
        },
        "run": PROOF_LOOKUP_COMMAND,
    }
    if proof != [expected] or steps[1:2] != proof:
        return False
    before = old.get("steps", [])
    after = [step for step in steps if step.get("id") != "proof"]
    if len(before) != len(after):
        return False
    for index, (left, right) in enumerate(zip(before, after, strict=True)):
        condition = "steps.proof.outputs.reused != 'true'"
        if "if" in left:
            condition += f" && ({left['if']})"
        if index and right.get("if") != condition:
            return False
        if left != ({key: value for key, value in right.items() if key != "if"} | ({"if": left["if"]} if "if" in left else {})):
            return False
    return {key: value for key, value in old.items() if key not in {"steps", "permissions"}} == {
        key: value for key, value in new.items() if key not in {"steps", "concurrency", "permissions"}
    }


def proxy_library_check(key: str) -> dict:
    """Describe the existing library command and its actual lane guard."""
    is_macos = key in {"macos-pr", "macos-pr-runtime-tests"}
    name = ("Test the changed macOS proxy dependency closure" if is_macos else
            "Test the affected proxy library" if key == "policy-control" else
            "Test the affected proxy library after a shared build")
    command = "scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib"
    guard = "needs.native-changes.outputs.proxy_dependency_tests == 'true'"
    return {
        "name": name, "if": "steps.proof.outputs.reused != 'true' && " + guard if key == "policy-control" else guard,
        "env": {"SAFEYOLO_PYTHON": "${{ github.workspace }}/.venv/bin/python"},
        "run": command if not is_macos else (
            "scripts/cargo_with_space.sh clippy --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-proxy-runtime --lib -- -D warnings\n"
            + command + "\n"
            "scripts/cargo_with_space.sh clippy --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-jobs-signals --no-deps --lib -- -D warnings\n"
            "scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-jobs-signals --lib -- jobs::macos::\n"
            "scripts/cargo_with_space.sh clippy --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-http-proxy --no-deps --all-targets -- -D warnings\n"
            "scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-http-proxy --lib -- vz_stop_tests::\n"
        ),
    }


def proxy_dependency_workflow_checks(key: str, old: dict, new: dict) -> dict[str, bool] | None:
    """Route the named library checks without changing the existing producers."""
    library_steps = {
        "coord-client": "Test the affected proxy library after a shared build",
        "gateway-tests": "Test the Linux host gateway",
    }
    if key in library_steps:
        steps = old.get("steps", [])
        positions = [index for index, step in enumerate(steps) if step.get("name") == library_steps[key]]
        if len(positions) == 1:
            index = positions[0]
            step = steps[index]
            targets = ("-p safeyolo-proxy --lib",) if key == "coord-client" else (
                "-p safeyolo-proxy --lib", "-p safeyolo-proxy-runtime --lib",
            )
            destination = ("-p safeyolo-proxy-runtime --lib" if key == "coord-client"
                           else "-p safeyolo-http-proxy --lib")
            for target in targets:
                if step.get("run", "").count(target) == 1:
                    replacement = step | {"run": step["run"].replace(target, destination)}
                    if new == old | {"steps": [*steps[:index], replacement, *steps[index + 1:]]}:
                        return ({"coord": True, "coord_tests": True, "proxy_dependency_tests": True}
                                if key == "coord-client" else {"gateway_tests": True})
        return None
    if key not in {"focused-pr", "focused-pr-rust-tests", "focused-pr-runtime-tests", "macos-pr", "macos-pr-runtime-tests"}:
        return None
    expected = proxy_library_check(key)
    name = expected["name"]
    if any(step.get("name") == name for step in old.get("steps", [])):
        return None
    added = [step for step in new.get("steps", []) if step.get("name") == name]
    if not added:
        return None
    if added != [expected]:
        raise ValueError(f"unclassified native proxy dependency check: {key}")
    is_macos = key in {"macos-pr", "macos-pr-runtime-tests"}
    setup = {"Install the pinned Rust toolchain", "Restore Rust dependency cache",
             "Restore macOS workspace outputs", "Enable macOS incremental compilation"} if is_macos else set()
    previous_guard = "needs.native-changes.outputs.rust == 'true'"
    dependency_guard = f"({previous_guard} || needs.native-changes.outputs.proxy_dependency_tests == 'true')"
    restored = []
    for step in new["steps"]:
        if step.get("name") == name:
            continue
        if step.get("name") in setup and step.get("if") == dependency_guard:
            step = step | {"if": previous_guard}
        restored.append(step)
    if old != new | {"steps": restored}:
        raise ValueError(f"unclassified native proxy dependency setup: {key}")
    return {"proxy_dependency_tests": True, "policy" if not is_macos else "macos": True}


def added_component_test_checks(old: dict, new: dict) -> dict[str, bool] | None:
    """Qualify exact component-test additions without unrelated product builds."""
    known = {
        step["name"]: (flag, step)
        for step in focused_runtime_steps() for flag in FOCUSED_COMPONENTS
        if step["if"].startswith(f"needs.native-changes.outputs.{flag} == 'true'")
    }
    old_names = {step.get("name") for step in old.get("steps", [])}
    added = [step for step in new.get("steps", []) if step.get("name") not in old_names]
    retained = [step for step in new.get("steps", []) if step.get("name") in old_names]
    if not added or old != new | {"steps": retained}:
        return None
    if any(known.get(step.get("name"), (None, None))[1] != step for step in added):
        return None
    return {"component_tests": True} | {known[step["name"]][0]: True for step in added}


def policy_watch_runtime_tests_added(old: dict, new: dict) -> bool:
    """Recognize the watcher modules and their required passing results."""
    runtime = next((step for step in old.get("steps", []) if step.get("name") == "Test focused runtime logic"), {})
    run = runtime.get("run", "")
    replacements = (
        ("active_policy_tests:: policy_runtime::tests::",
         "active_policy_tests:: policy_runtime::tests:: policy::watch::"),
        ("-p safeyolo-jobs-signals --lib -- ",
         "-p safeyolo-jobs-signals --lib -- policy_adoption_tests:: "),
        ('  grep -Eq \'^test result: ok[.] [1-9][0-9]* passed; 0 failed;\' "$RUNNER_TEMP/runtime-unit-tests.txt"\n',
         '  scripts/cargo_with_space.sh test --release --locked --config profile.release.package.safeyolo-proxy-runtime.opt-level=0 --config profile.release.package.safeyolo-jobs-signals.opt-level=0 --config profile.release.package.safeyolo-host-lifecycle.opt-level=0 --config profile.release.package.safeyolo-coord-runtime.opt-level=0 --manifest-path proxy/Cargo.toml \\\n'
         '    -p safeyolo-http-proxy --lib -- service_catalog_tests::policy_watch:: \\\n'
         '    --nocapture | tee -a "$RUNNER_TEMP/runtime-unit-tests.txt"\n'
         '  grep -Eq \'^test result: ok[.] [1-9][0-9]* passed; 0 failed;\' "$RUNNER_TEMP/runtime-unit-tests.txt"\n'),
        ("network_guard::trace_tests; do",
         "network_guard::trace_tests policy::watch service_catalog_tests::policy_watch policy_adoption_tests; do"),
    )
    for before, after in replacements:
        if run.count(before) != 1:
            return False
        run = run.replace(before, after)
    steps = [runtime | {"run": run} if step is runtime else step for step in old["steps"]]
    return new == old | {"steps": steps}


def scheduled_runtime_tests_added(old: dict, new: dict) -> bool:
    """Recognize the scheduled runtime filters and their scoped broker witness."""
    runtime = next((step for step in old.get("steps", []) if step.get("name") == "Test focused runtime logic"), {})
    run = runtime.get("run", "")
    replacements = (
        ('if [ "$RUNTIME_PRIVATE_TESTS" = true ]; then\n',
         'if [ "$RUNTIME_PRIVATE_TESTS" = true ]; then\n'
         '  if [ "$RUST_SOURCE" = true ] || [ "$RUNTIME_INTEGRATION_TESTS" = true ]; then\n'
         '    test -x "$SAFEYOLO_COORD_NATS_BINARY"\n  fi\n'),
        ('-p safeyolo-jobs-signals --lib -- policy_adoption_tests:: | tee -a "$RUNNER_TEMP/runtime-unit-tests.txt"',
         '-p safeyolo-jobs-signals --lib -- policy_adoption_tests:: \\\n'
         '    signals::responses::tests::startup_ \\\n'
         '    --nocapture | tee -a "$RUNNER_TEMP/runtime-unit-tests.txt"'),
        ('-p safeyolo-host-lifecycle --lib -- host_commands::boot_tests active_policy_tests:: | tee -a "$RUNNER_TEMP/runtime-unit-tests.txt"',
         '-p safeyolo-host-lifecycle --lib -- host_commands::boot_tests active_policy_tests:: \\\n'
         '    host_lifecycle::scheduled:: \\\n'
         '    --nocapture | tee -a "$RUNNER_TEMP/runtime-unit-tests.txt"'),
        ('-p safeyolo-coord-runtime --lib -- agent_api::',
         '-p safeyolo-coord-runtime --lib -- agent_api:: jobs::scheduled::tests'),
        ('  grep -Eq \'^test result: ok[.] [1-9][0-9]* passed; 0 failed;\' "$RUNNER_TEMP/runtime-unit-tests.txt"\n',
         '  grep -Eq \'^test result: ok[.] [1-9][0-9]* passed; 0 failed;\' "$RUNNER_TEMP/runtime-unit-tests.txt"\n'
         '  # Private-only changes do not select the existing NATS producer.\n'
         '  if [ "$RUST_SOURCE" = true ] || [ "$RUNTIME_INTEGRATION_TESTS" = true ]; then\n'
         '    grep -Fq \'scheduled broker assertions reached: pending, rejected, active jobs and lifecycle\' "$RUNNER_TEMP/runtime-unit-tests.txt"\n'
         '  fi\n'),
    )
    for before, after in replacements:
        if run.count(before) != 1:
            return False
        run = run.replace(before, after)
    steps = [runtime | {"run": run} if step is runtime else step for step in old["steps"]]
    return new == old | {"steps": steps}


def shared_authorization_accounting_change(old: dict, new: dict) -> bool:
    """Match the gateway/approval move to one instrumented executable."""
    recipes = {step["name"]: step for step in focused_runtime_steps()}
    federated = recipes["Test federated approval activation"]
    if (new["steps"].count(federated) == 1
            and old == new | {"steps": [step for step in new["steps"] if step != federated]}):
        return True
    build = recipes["Build proxy for gateway and approval accounting"]
    if (new["steps"].count(build) == 1
            and old == new | {"steps": [step for step in new["steps"] if step != build]}):
        return True
    gateway = recipes["Count gateway authorization reads and compilations"]
    additions = [recipes[name] for name in (
        "Count approval authorization reads and compilations",
        "Retain approval authorization accounting",
    )]
    if build in new["steps"]:
        additions = [build, *additions]
    if federated in new["steps"]:
        additions = [federated, *additions]
    previous_gateway = gateway | {"run": r'''accounting_source="$RUNNER_TEMP/gateway-accounting-source"
accounting_results="$RUNNER_TEMP/gateway-accounting-results"
git worktree add --detach "$accounting_source" HEAD
python3 tests/proxy_contracts/fixtures/policy_accounting/policy_accounting.py "$accounting_source"
mkdir -p "$accounting_results"
git -C "$accounting_source" diff > "$accounting_results/accounting-hooks.patch"
CARGO_TARGET_DIR="$GITHUB_WORKSPACE/proxy/target" \
  scripts/cargo_with_space.sh build --release --locked --manifest-path "$accounting_source/proxy/Cargo.toml" \
  -p safeyolo-proxy --bin safeyolo-proxy
cp proxy/target/release/safeyolo-proxy "$accounting_results/safeyolo-proxy"
export SAFEYOLO_RUST_PROXY="$accounting_results/safeyolo-proxy"
uv run --frozen pytest -q -s \
  tests/proxy_contracts/fixtures/policy_accounting/test_policy_accounting.py::test_gateway_grant_hits_and_misses_use_active_state \
  --basetemp "$accounting_results/tests"
'''}
    retained = [previous_gateway if step == gateway else step
                for step in new["steps"] if step not in additions]
    return (all(new["steps"].count(step) == 1 for step in [gateway, *additions])
            and old == new | {"steps": retained})


def coord_policy_accounting_checks(old: dict, new: dict) -> dict[str, bool] | None:
    """Keep the new Coord controls in the existing Linux accounting producer."""
    checks = {"rust": True, "coord_policy_tests": True}
    previous_runtime = next((step for step in old["steps"] if step.get("name") == "Test focused runtime logic"), None)
    runtime = next((step for step in new["steps"] if step.get("name") == "Test focused runtime logic"), None)
    if (previous_runtime is None) != (runtime is None):
        return None
    if runtime is not None and runtime != previous_runtime:
        witnesses = (
            "coord_rooms::work::tests::factory_tests::online_factory_selection_keeps_active_identities_until_activation",
            "coord_rooms::work::tests::automatic_tests::prerequisite_pending_revocation_retains_uncertainty_and_prevents_commit",
            "coord_rooms::work::tests::automatic_tests::prerequisite_completed_effect_does_not_restore_revoked_requester_membership",
            "coord_rooms::work::tests::automatic_tests::prerequisite_never_retries_without_adoption_and_revoked_recovery_cannot_progress",
            "coord_rooms::work::tests::automatic_tests::prerequisite_lost_reply_requires_distinct_recovery_and_bounded_idempotent_retry",
            "coord_rooms::work::tests::automatic_tests::automatic_adopted_job_change_while_pending_prevents_work_commit",
            "coord_rooms::work::tests::automatic_tests::automatic_cli_reads_new_verifiers_and_identifies_recorded_offline_status",
            "coord_rooms::work::tests::automatic_tests::automatic_current_authority_read_invalidates_a_previously_accepted_finding",
        )
        run = previous_runtime.get("run", "")
        filters = "-p safeyolo-coord-runtime --lib -- agent_api:: jobs::scheduled::tests \\\n"
        boundary = "fi\n# A full native selection covers changed build inputs."
        if run.count(filters) != 1 or run.count(boundary) != 1:
            return None
        run = run.replace(filters, filters + "    " + " \\\n    ".join(witnesses) + " \\\n")
        results = ('  for witness in ' + ' '.join(witnesses) + '; do\n'
                   '    grep -Fxq "test ${witness} ... ok" "$RUNNER_TEMP/runtime-unit-tests.txt"\n'
                   '  done\n')
        run = run.replace(boundary, results + boundary)
        if runtime != previous_runtime | {"run": run}:
            return None
        new = new | {"steps": [previous_runtime if step is runtime else step for step in new["steps"]]}
        checks["runtime_private_tests"] = True
        if old == new:
            return checks
    recipes = {step["name"]: step for step in focused_runtime_steps()}
    additions = [recipes[name] for name in (
        "Count Coord authorization reads and compilations", "Retain Coord authorization accounting",
    ) if recipes[name] in new["steps"]]
    build = recipes["Build proxy for gateway and approval accounting"]
    before_build = build | {"run": build["run"].replace(
        "uv run --frozen pytest -q tests/proxy_contracts/fixtures/policy_accounting/test_accounting_guards.py\n", "",
    )}
    replacements = {build["name"]: before_build} if build in new["steps"] else {}
    selected = [*additions, *(recipes[name] for name in replacements)]
    if not selected or not all(new["steps"].count(step) == 1 for step in selected):
        return None
    retained = [replacements.get(step.get("name"), step) for step in new["steps"] if step not in additions]
    return checks if old == new | {"steps": retained} else None


def scheduler_policy_accounting_change(old: dict, new: dict) -> bool:
    """Match scheduler accounting inside the existing instrumented producer."""
    recipes = {step["name"]: step for step in focused_runtime_steps()}
    builder = recipes["Build proxy for gateway and approval accounting"]
    hooks = ('accounting_hooks=()\n'
             'if [ "$SCHEDULER_ACCOUNTING" = true ]; then accounting_hooks+=(--scheduler); fi\n'
             'python3 tests/proxy_contracts/fixtures/policy_accounting/policy_accounting.py "$accounting_source" "${accounting_hooks[@]}"\n')
    previous_builder = builder | {"run": builder["run"].replace(hooks,
        'python3 tests/proxy_contracts/fixtures/policy_accounting/policy_accounting.py "$accounting_source"\n')}
    previous_builder.pop("env")
    additions = [recipes[name] for name in (
        "Count scheduler policy reads and compilations",
        "Retain scheduler policy accounting and executable",
    )]
    retained = [previous_builder if step == builder else step
                for step in new["steps"] if step not in additions]
    retained_job = new | {"steps": retained}
    return (all(new["steps"].count(step) == 1 for step in [builder, *additions])
            and (old == retained_job or scheduled_runtime_tests_added(old, retained_job)))


def native_consumer_checks(key: str, old: dict, new: dict, changed_recipe: bool) -> dict[str, bool] | None:
    """Map changed native jobs to their existing contract consumers."""
    desktop_checks = desktop_process_workflow_checks(key, old, new)
    if desktop_checks is not None:
        return desktop_checks
    if key in {"focused-pr", "focused-pr-rust-tests", "focused-pr-runtime-tests", "focused-pr-accounting-build", "focused-pr-accounting"}:
        accounting = coord_policy_accounting_checks(old, new)
        if accounting is not None:
            return accounting
        if not changed_recipe and (policy_watch_runtime_tests_added(old, new) or scheduled_runtime_tests_added(old, new)):
            return {"runtime_private_tests": True}
        if shared_authorization_accounting_change(old, new):
            return {"rust": True, "policy_tests": True, "macos": True}
        if scheduler_policy_accounting_change(old, new):
            return {"rust": True, "runtime_private_tests": True, "scheduler_accounting": True}
        known = support_policy_proof_steps()
        added = [step for step in new["steps"] if step.get("name") not in {
            previous.get("name") for previous in old["steps"]}]
        retained = [step for step in new["steps"] if step not in added]
        if added and all(step in known for step in added) and old == new | {"steps": retained}:
            return {"rust": True}
    if key == "storage-components":
        return dict.fromkeys(("component_tests", "flow_tests", "trace_tests", "storage_components_only", "storage_callers"), True)
    if key == "host-executor":
        condition = old.get("if", "")
        if isinstance(condition, str):
            scoped = condition.replace("!inputs.packages_only &&", "!inputs.packages_only && !inputs.policy_proxy_only &&", 1)
            if scoped != condition and new == old | {"if": scoped}:
                return {}
    if key in {"native-changes", "operator-cli-component-tests"}:
        # The selector has required general controls; the component owns both modes.
        return (
            dict.fromkeys(("operator_cli_component_tests", "operator_cli_no_default_tests"), True)
            if key == "operator-cli-component-tests" else {}
        )
    if key in {"native-process-contracts", "policy-control", "project-contracts"}:
        proof = [step for step in old.get("steps", []) if step.get("id") == "proof"]
        if len(proof) == 1 and proof[0].get("run") == GNU_PROOF_LOOKUP_COMMAND:
            steps = [step | {"run": PROOF_LOOKUP_COMMAND} if step is proof[0] else step for step in old["steps"]]
            if old | {"steps": steps} == new:
                # Required workflow/reuse controls cover this command change.
                return {}
    if key == "native-process-contracts":
        return process_consumer_checks(old, new)
    dependency_checks = proxy_dependency_workflow_checks(key, old, new)
    if dependency_checks is not None:
        return dependency_checks
    if key == "policy-control":
        unit_changes = {
            flag: True for name, flag in (
                ("Test the affected policy implementation", "policy_unit_tests"),
                ("Test the affected circuit implementation", "circuit_unit_tests"),
                ("Test the affected proxy library", "proxy_dependency_tests"),
            ) if [step_without_proof_guard(step) for step in old.get("steps", []) if step.get("name") == name] != [
                step_without_proof_guard(step) for step in new.get("steps", []) if step.get("name") == name
            ]
        }
        return dict.fromkeys(("policy", "policy_tests", "circuit_tests", "policy_matching_tests"), True) | unit_changes | {
            "policy_source": changed_recipe,
        }
    if key == "project-contracts":
        selected = {"project": True, "project_source": changed_recipe, "project_tests": True}
        for name, flag in (("Test affected Project reconciliation with guest Coord", "project_coord_tests"),
                           ("Test affected project launch contracts", "project_launch_tests")):
            if changed_recipe or [step for step in old.get("steps", []) if step.get("name") == name] != [
                step for step in new.get("steps", []) if step.get("name") == name
            ]:
                selected[flag] = True
        matching = "Test native policy matching and gateway boundaries with project inputs"
        if [step for step in old.get("steps", []) if step.get("name") == matching] != [
            step for step in new.get("steps", []) if step.get("name") == matching
        ]:
            selected["policy_matching_tests"] = True
        return selected
    if key == "coord-client" and changed_recipe:
        return dict.fromkeys(("coord", "coord_tests", "coord_source"), True)
    if key in {"focused-pr", "focused-pr-rust-tests", "focused-pr-component-tests", "focused-pr-feature-contracts", "coord-client"} and not changed_recipe:
        if key in {"focused-pr", "focused-pr-rust-tests"}:
            codex = next(step for step in focused_runtime_steps()
                         if step.get("name") == "Test imported Codex credentials and scoped provider operations")
            retained = [step for step in new["steps"] if step != codex]
            if new["steps"].count(codex) == 1 and old == new | {"steps": retained}:
                return {"rust": True}
        if key in {"focused-pr", "focused-pr-rust-tests", "focused-pr-component-tests"} and (components := added_component_test_checks(old, new)) is not None:
            return components
        old_steps = {step.get("name"): step for step in old["steps"]}
        new_steps = {step.get("name"): step for step in new["steps"]}
        if len(old_steps) == len(old["steps"]) and len(new_steps) == len(new["steps"]):
            changed_steps = {name for name in old_steps.keys() | new_steps.keys()
                             if old_steps.get(name) != new_steps.get(name)}
            matching_steps = {"Test native policy matching and gateway boundaries after a shared build",
                              "Test mixed policy matching and gateway boundaries"}
            if changed_steps <= matching_steps | {"Validate native workflow contracts before build preparation"}:
                return {"policy": True, "policy_matching_tests": True} if changed_steps & matching_steps else {}
    return None


def step_without_proof_guard(step: dict) -> dict:
    condition = step.get("if", "")
    prefix = "steps.proof.outputs.reused != 'true' && ("
    if isinstance(condition, str) and condition.startswith(prefix) and condition.endswith(")"):
        return step | {"if": condition[len(prefix):-1]}
    return step


def parse_workflow_yaml(source: str | bytes) -> object:
    """Use PyYAML's C safe loader when installed; keep the Python safe fallback."""
    import yaml

    if hasattr(yaml, "CSafeLoader"):
        return yaml.load(source, Loader=yaml.CSafeLoader)
    return yaml.safe_load(source)


def read_native_workflow(revision: str, path: str) -> dict:
    """Read a complete workflow definition from its recorded Git source."""
    import yaml

    result = subprocess.run(["git", "show", f"{revision}:{path}"], capture_output=True, check=False)
    if result.returncode != 0:
        raise ValueError(f"cannot read native workflow at {revision}: {path}")
    try:
        workflow = parse_workflow_yaml(result.stdout)
    except yaml.YAMLError as error:
        raise ValueError(f"malformed native workflow at {revision}: {path}") from error
    if not isinstance(workflow, dict) or not isinstance(workflow.get("jobs"), dict):
        raise ValueError(f"unclassified native workflow structure at {revision}: {path}")
    if True in workflow and "on" not in workflow:
        workflow["on"] = workflow.pop(True)
    return workflow


def ci_input_proof_moved(base: str, head: str, event: str) -> bool:
    """Recognize the unchanged input proof moving from Addons to Lint.

    Any other workflow change keeps the existing broad General selection.
    The first selection pass can run before PyYAML is installed.
    """
    try:
        import yaml  # noqa: F401
    except ImportError:
        return False
    if event == "pull_request":
        base = subprocess.check_output(["git", "merge-base", base, head], text=True).strip()
    try:
        before, after = [read_native_workflow(revision, ".github/workflows/ci.yml")
                         for revision in (base, head)]
    except ValueError:
        return False
    expected = copy.deepcopy(before)
    try:
        addons = expected["jobs"]["test-addons"]
        proof, = [step for step in addons["steps"]
                  if step.get("name") == "Test native input selection and evidence"]
        addons["steps"].remove(proof)
        gate = addons["steps"][0]
        gate["env"]["SELECTOR_CONTROLS_SELECTED"] = gate["env"].pop("NATIVE_INPUT_TESTS_SELECTED").replace(
            "native_input_tests", "selector_controls")
        gate["run"] = gate["run"].replace("NATIVE_INPUT_TESTS_SELECTED", "SELECTOR_CONTROLS_SELECTED")
        for step in addons["steps"]:
            if "if" in step:
                step["if"] = step["if"].replace("outputs.native_input_tests", "outputs.selector_controls")

        lint = expected["jobs"]["lint"]
        lint["if"] = lint["if"].replace("outputs.site != 'false'",
                                       "outputs.site != 'false' || needs.ci-changes.outputs.native_input_tests != 'false'")
        gate = lint["steps"][0]
        gate["env"]["NATIVE_INPUT_TESTS_SELECTED"] = "${{ needs.ci-changes.outputs.native_input_tests }}"
        gate["run"] = gate["run"].replace('case "$SELECTED" in', 'case "$selected" in')
        lines = gate["run"].splitlines(keepends=True)
        gate["run"] = (lines[0] + 'for selected in "$SELECTED" "$NATIVE_INPUT_TESTS_SELECTED"; do\n'
                       + "".join("  " + line for line in lines[1:]) + "done\n")
        for step in lint["steps"][1:]:
            if step.get("if") == "needs.ci-changes.outputs.lint == 'true' || needs.ci-changes.outputs.site == 'true'":
                # The website assertion remains a website assertion. Only the
                # existing checkout and interpreter setup serve the moved proof.
                if step.get("name") != "Website claims grounding check":
                    step["if"] += " || needs.ci-changes.outputs.native_input_tests == 'true'"
        lint["steps"].append(proof | {"timeout-minutes": 15})
        selector = next(step for step in expected["jobs"]["ci-changes"]["steps"]
                        if step.get("id") == "selector-controls")
        selector["run"] = selector["run"].replace(".github/workflows/proxy-rust.yml",
                                                ".github/workflows/ci.yml .github/workflows/proxy-rust.yml")
        parser = next(step for step in expected["jobs"]["ci-changes"]["steps"] if step.get("id") == "workflow-parser")
        parser["run"] = parser["run"].replace("import json, sys; print(", "import json, sys; selected = json.load(sys.stdin); print(")
        parser["run"] = parser["run"].replace('json.load(sys.stdin)["native_workflow_changed"]',
                                            'selected["native_workflow_changed"] or selected["ci_workflow_changed"]')
    except (AttributeError, KeyError, TypeError, ValueError, StopIteration):
        # An absent or different prior job shape is not the recognized move.
        return False
    return expected == after


def known_embedded_path_admissions(before: dict, after: dict) -> bool:
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    old_pr, new_pr = before.get("pull_request"), after.get("pull_request")
    if not isinstance(old_pr, dict) or not isinstance(new_pr, dict):
        return False
    old_paths, new_paths = old_pr.get("paths"), new_pr.get("paths")
    if not isinstance(old_paths, list) or not isinstance(new_paths, list):
        return False
    if not all(isinstance(path, str) for path in old_paths + new_paths):
        return False
    additions = set(new_paths) - set(old_paths)
    if not additions or not additions <= EMBEDDED_PROXY_INPUTS | {"scripts/native_package.sh"}:
        return False
    if len(new_paths) != len(old_paths) + len(additions):
        return False
    return before == after | {"pull_request": new_pr | {"paths": [path for path in new_paths if path not in additions]}}


def known_policy_proxy_dispatch_headers(before: dict, after: dict) -> bool:
    """Recognize the scoped manual input and its isolated concurrency group."""
    expected = copy.deepcopy(before)
    try:
        inputs = expected["on"]["workflow_dispatch"]["inputs"]
        if "policy_proxy_only" in inputs or inputs["source_revision"]["description"] != (
            "Required full source SHA for PR selection or packages_only"
        ):
            return False
        inputs["policy_proxy_only"] = {
            "description": "Build and verify only the Linux AMD64 policy proxy without the CLI renderer",
            "type": "boolean", "default": False,
        }
        inputs["source_revision"]["description"] = "Required full source SHA for PR selection, packages_only or policy_proxy_only"
        scope = "${{ inputs.pull_request && github.sha || (inputs.packages_only && inputs.package_architecture || '') }}"
        group = expected["concurrency"]["group"]
        if not isinstance(group, str) or scope not in group:
            return False
        expected["concurrency"]["group"] = group.replace(
            scope, "${{ inputs.pull_request && github.sha || (inputs.policy_proxy_only && 'policy-proxy' || (inputs.packages_only && inputs.package_architecture || '')) }}",
        )
    except (KeyError, TypeError):
        # A missing or differently shaped header is not this maintained change.
        return False
    return expected == after


def known_nightly_schedule_shift(before: dict, after: dict) -> bool:
    """Recognize shifting the daily native nightly cron from 03:23 UTC to 21:23 UTC."""
    if not isinstance(before, dict) or not isinstance(after, dict):
        return False
    if before.get("schedule") != [{"cron": "23 3 * * *"}]:
        return False
    if after.get("schedule") != [{"cron": "23 21 * * *"}]:
        return False
    return before | {"schedule": after["schedule"]} == after


def native_step_counts(job: dict) -> Counter:
    """Count step identities without making a pin update a new action."""
    steps = job.get("steps", [])
    if not isinstance(steps, list) or any(not isinstance(step, dict) for step in steps):
        raise ValueError("unclassified native workflow step structure")
    identities = []
    for step in steps:
        name = str(step.get("id") or step.get("name") or "")
        if "uses" in step:
            identities.append(("action", name, str(step["uses"]).partition("@")[0]))
        else:
            identities.append(("run", name, ""))
    return Counter(identities)


def macos_coord_steps(coord: dict) -> list[dict]:
    """Use the existing Coord commands for the primary macOS witness."""
    steps = {step.get("name"): step for step in coord.get("steps", [])}
    names = (
        ("Build Coord and its affected host API callers", "Build the shared macOS Coord and host callers"),
        ("Prepare the pinned NATS test binary", "Prepare the pinned NATS test binary for macOS Coord"),
        ("Test the affected policy implementation alongside Coord", "Test the affected policy implementation alongside Coord on macOS"),
        ("Test current native Coord bootstrap and refusal boundaries", "Test current native Coord bootstrap and refusal boundaries on macOS"),
    )
    if not all(name in steps for name, _ in names):
        return []
    transferred = []
    for name, macos_name in names:
        condition = ("needs.native-changes.outputs.rust == 'true'"
                     if name == "Build Coord and its affected host API callers" else MACOS_COORD_GUARD)
        if "policy implementation" in name:
            condition += " && needs.native-changes.outputs.policy_unit_tests == 'true'"
        transferred.append(steps[name] | {"name": macos_name, "if": condition})
    return [*transferred, {
        "name": "Record the shared macOS Coord proof", "id": "coord-proof",
        "if": MACOS_COORD_GUARD + " && needs.native-changes.outputs.coord_tests == 'true'",
        "run": MACOS_COORD_PROOF_COMMAND,
    }]


def macos_coord_inputs_match(workflow: dict) -> bool:
    """Keep the Mac fallback unless the primary executes matching commands."""
    jobs = workflow.get("jobs", {})
    gate = jobs.get("macos-pr")
    coord = jobs.get("coord-client-macos")
    if not isinstance(gate, dict) or not isinstance(coord, dict):
        return False
    split = "macos-pr-build" in jobs or "macos-pr-runtime-tests" in jobs
    primary = jobs.get("macos-pr-build") if split else gate
    runtime_job = jobs.get("macos-pr-runtime-tests") if split else gate
    if not isinstance(primary, dict) or not isinstance(runtime_job, dict):
        return False
    macos = {step.get("name"): step for step in primary["steps"]}
    runtime_steps = {step.get("name"): step for step in runtime_job["steps"]}
    fallback = {step.get("name"): step for step in coord["steps"]}
    transferred = macos_coord_steps(coord)
    if (len(macos) != len(primary["steps"]) or len(runtime_steps) != len(runtime_job["steps"])
            or len(fallback) != len(coord["steps"])
            or not transferred or any(macos.get(step["name"]) != step for step in transferred)
            or not {"Install the pinned Rust toolchain", "Install uv", "Prepare platform test dependencies",
                    "Test affected Coord and direct MCP contracts on macOS"} <= macos.keys()
            or not {"Install the pinned Rust toolchain", "Install uv", "Prepare platform test dependencies",
                    "Test the changed macOS proxy dependency closure"} <= runtime_steps.keys()
            or not {"Install the pinned Rust toolchain", "Install uv", "Install the focused contract test environment",
                    "Test the affected proxy library after a shared build", "Test native MCP input, output and refusal contracts",
                    "Test Coord implementation without root integration targets"} <= fallback.keys()):
        return False

    def command(step):
        return {key: value for key, value in step.items() if key not in {"name", "if"}}

    guards = {
        "Test the affected proxy library after a shared build": "needs.native-changes.outputs.proxy_dependency_tests == 'true'",
        "Test Coord implementation without root integration targets": "needs.native-changes.outputs.coord_timeline_only != 'true'",
        "Test native MCP input, output and refusal contracts": "needs.native-changes.outputs.coord_timeline_only != 'true'",
        "Test current native Coord bootstrap and refusal boundaries": "needs.native-changes.outputs.coord_timeline_only != 'true'",
        "Test the affected policy implementation alongside Coord": "needs.native-changes.outputs.policy_unit_tests == 'true'",
    }
    library = fallback["Test the affected proxy library after a shared build"]
    owner = runtime_steps["Test the changed macOS proxy dependency closure"]
    test = library["run"]
    expected_library = command(library) | {"run": (
        test.replace(" test ", " clippy ", 1) + " -- -D warnings\n"
        + test + "\n"
        "scripts/cargo_with_space.sh clippy --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-jobs-signals --no-deps --lib -- -D warnings\n"
        "scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-jobs-signals --lib -- jobs::macos::\n"
        "scripts/cargo_with_space.sh clippy --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-http-proxy --no-deps --all-targets -- -D warnings\n"
        "scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-http-proxy --lib -- vz_stop_tests::\n"
    )}
    direct = macos["Test affected Coord and direct MCP contracts on macOS"]
    adapter = fallback["Test native MCP input, output and refusal contracts"]
    unit = fallback["Test Coord implementation without root integration targets"]
    build = "scripts/cargo_with_space.sh build --release --locked --manifest-path proxy/Cargo.toml --package safeyolo-coord --bin safeyolo-coord"
    expected_direct = command(adapter) | {"run": "\n".join((build, unit["run"], adapter["run"])) + "\n"}
    python = "uv sync --frozen --group dev --python 3.12"
    proof_index = primary["steps"].index(macos["Record the shared macOS Coord proof"])
    lane_jobs = (primary, runtime_job) if split else (primary,)
    lane_step_maps = (macos, runtime_steps) if split else (macos,)
    gate_ok = (not split) or all((
        gate.get("needs") == ["native-changes", "recheck-macos", *MACOS_VALIDATION_LANE_JOBS],
        gate.get("outputs", {}).get("coord_proof") == "${{ steps.gate.outputs.coord_proof }}",
        primary.get("outputs", {}).get("coord_proof") == "${{ steps.coord-proof.outputs.head }}",
        "needs.native-changes.outputs.proxy_dependency_tests == 'true'" in runtime_job.get("if", ""),
    ))
    order_ok = (
        all(primary["steps"].index(step) < proof_index for step in (*transferred[:-1], direct))
        and (split or primary["steps"].index(owner) < proof_index)
    )
    return all((
        gate_ok,
        all(lane.get("runs-on") == "macos-latest" for lane in lane_jobs),
        coord.get("strategy", {}).get("matrix", {}).get("os") == ["macos-latest"],
        all(lane.get("env", {}) == coord.get("env", {}) for lane in lane_jobs),
        all(lane.get("defaults", {}) == coord.get("defaults", {}) for lane in lane_jobs),
        all(lane["steps"][0].get("with", {}).get("ref") == coord["steps"][0].get("with", {}).get("ref") for lane in lane_jobs),
        all(command(step_map[name]) == command(fallback[name]) for step_map in lane_step_maps for name in ("Install the pinned Rust toolchain", "Install uv")),
        all(step_map["Install the pinned Rust toolchain"].get("if") == "(needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.proxy_dependency_tests == 'true')" for step_map in lane_step_maps),
        all(step_map["Prepare platform test dependencies"]["run"].strip() == python for step_map in lane_step_maps),
        fallback["Install the focused contract test environment"]["run"].splitlines() == ["uv python install 3.12", python],
        all(fallback.get(name, {}).get("if") == guard for name, guard in guards.items()),
        command(owner) == expected_library,
        owner.get("if") == "needs.native-changes.outputs.proxy_dependency_tests == 'true'",
        command(direct) == expected_direct,
        direct.get("if") == "needs.native-changes.outputs.coord_tests == 'true'",
        order_ok,
    ))



def delegated_expiry_steps() -> list[dict]:
    """The focused runtime regression and retained CLI cases."""
    return [
        {
            'name': 'Test delegated credential expiry without application binaries',
            'if': "needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true'",
            "run": (
                'set -o pipefail\n'
                'output="$RUNNER_TEMP/delegated-expiry"\n'
                'mkdir -p "$output"\n'
                'python3 tools/review_evidence.py build \\\n'
                '  --binary "$output/delegated_credential_expiry" --output "$output/build.json" --test-binary \\\n'
                '  --compiler "$(rustc -vV)" --profile production --target "$(rustc -vV | sed -n \'s/^host: //p\')" \\\n'
                "  -- bash -euo pipefail -c 'scripts/cargo_with_space.sh test --release --locked \\\n"
                '  --config profile.release.package.safeyolo-proxy-runtime.opt-level=0 \\\n'
                '  --manifest-path proxy/Cargo.toml \\\n'
                '  -p safeyolo-proxy-runtime --test delegated_credential_expiry --no-run --message-format=json \\\n'
                '  > "$RUNNER_TEMP/delegated-expiry/cargo.jsonl"\n'
                'python3 -c \'"\'"\'import json, os, shutil\n'
                'from pathlib import Path\n'
                'root = Path(os.environ["RUNNER_TEMP"]) / "delegated-expiry"\n'
                'rows = [json.loads(line) for line in (root / "cargo.jsonl").read_text().splitlines()]\n'
                'artifacts = [row for row in rows if row.get("reason") == "compiler-artifact"]\n'
                'applications = [row["target"]["name"] for row in artifacts if "bin" in row["target"]["kind"]]\n'
                'assert not applications, applications\n'
                'hits = [row for row in artifacts if row["target"]["name"] == "delegated_credential_expiry" and row.get("executable")]\n'
                'assert len(hits) == 1, hits\n'
                'shutil.copy2(hits[0]["executable"], root / "delegated_credential_expiry")\n'
                'print("Selected target:", hits[0]["package_id"], hits[0]["target"]["name"], "; application binaries: 0")\n'
                '\'"\'"\'\'\n'
                'python3 tools/review_evidence.py test --build "$output/build.json" --output "$output/review-evidence.json" \\\n'
                "  --actions-job 'Native runtime tests (Ubuntu)' \\\n"
                "  --actions-test-step 'Test delegated credential expiry without application binaries' \\\n"
                "  -- '{binary}' delegation_expiry_bounds_a_credential_grant_without_policy_reload --exact --nocapture\n"
                'grep -Eq \'^test result: ok[.] 1 passed; 0 failed;\' "$output/review-evidence.log"\n'
            ),
        },
        {
            'name': 'Retain the delegated expiry test and review evidence',
            'if': "${{ !cancelled() && (needs.native-changes.outputs.rust == 'true' || needs.native-changes.outputs.delegated_expiry_tests == 'true') }}",
            'uses': 'actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f',
            'with': {'name': 'delegated-credential-expiry', 'path': '${{ runner.temp }}/delegated-expiry', 'retention-days': 7, 'if-no-files-found': 'error'},
        },
        {
            'name': 'Test retained delegated approval cases',
            'if': "needs.native-changes.outputs.rust == 'true'",
            "run": (
                'scripts/cargo_with_space.sh test --release --locked '
                '--manifest-path proxy/Cargo.toml -p safeyolo-proxy --test delegated_approvals'
            ),
        },
    ]


def support_policy_proof_steps() -> list[dict]:
    return [{'name': 'Test support authority across four owners',
  'if': "needs.native-changes.outputs.rust == 'true' && "
        "contains(fromJSON(needs.native-changes.outputs.runtime_test_targets || '[]'), 'peer_support')",
  'env': {'SAFEYOLO_PYTHON': '${{ github.workspace }}/.venv/bin/python',
          'SAFEYOLO_POLICY_PYTHON': '${{ github.workspace }}/.venv/bin/python'},
  'run': 'set -euo pipefail\n'
         'output="$RUNNER_TEMP/support-authority"\n'
         'mkdir -p "$output"\n'
         'scripts/cargo_with_space.sh build --release --locked \\\n'
         '  --manifest-path proxy/Cargo.toml -p safeyolo-coord --bin safeyolo-coord\n'
         'scripts/cargo_with_space.sh test --release --locked \\\n'
         '  --manifest-path proxy/Cargo.toml \\\n'
         '  -p safeyolo-proxy --test native_coord --no-run --message-format=json > '
         '"$output/cargo.jsonl"\n'
         "python3 - <<'PYTHON'\n"
         'import json, os, shutil\n'
         'from pathlib import Path\n'
         "output = Path(os.environ['RUNNER_TEMP']) / 'support-authority'\n"
         "rows = [json.loads(line) for line in (output / 'cargo.jsonl').read_text().splitlines()]\n"
         "hits = [row['executable'] for row in rows if row.get('reason') == 'compiler-artifact' and "
         "row['target']['name'] == 'native_coord' and row.get('executable')]\n"
         'assert len(hits) == 1, hits\n'
         "shutil.copy2(hits[0], output / 'native_coord')\n"
         'PYTHON\n'
         'printf \'Source: %s\\nProfile: release\\n\' "$SAFEYOLO_BUILD_REVISION" > "$output/build.txt"\n'
         'rustc -vV >> "$output/build.txt"\n'
         '"$SAFEYOLO_COORD_NATS_BINARY" --version >> "$output/build.txt"\n'
         'sha256sum "$output/native_coord" '
         'proxy/target/release/{safeyolo,safeyolo-coord,safeyolo-proxy} \\\n'
         '  "$SAFEYOLO_COORD_NATS_BINARY" > "$output/SHA256SUMS"\n'
         '(cd proxy && "$output/native_coord" \\\n'
         '  '
         'federation::support::authority::four_owner_report_discovers_typed_upstream_downstream_and_destination_owned_authority '
         '\\\n'
         '  --exact --ignored --nocapture) 2>&1 | tee "$output/tests.txt"\n'
         'grep -Eq \'^test result: ok[.] 1 passed; 0 failed;\' "$output/tests.txt"\n'},
 {'name': 'Retain the four-owner support result and executable',
  'if': "always() && contains(fromJSON(needs.native-changes.outputs.runtime_test_targets || '[]'), "
        "'peer_support')",
  'uses': 'actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f',
  'with': {'name': 'support-authority-${{ env.SAFEYOLO_BUILD_REVISION }}',
           'path': '${{ runner.temp }}/support-authority/',
           'retention-days': 7,
           'if-no-files-found': 'warn'}},
 {'name': 'Count support authorization reads and compilations',
  'if': "${{ !cancelled() && needs.native-changes.outputs.rust == 'true' && "
        "contains(fromJSON(needs.native-changes.outputs.runtime_test_targets || '[]'), 'peer_support') "
        '}}',
  'env': {'SAFEYOLO_PYTHON': '${{ github.workspace }}/.venv/bin/python',
          'SAFEYOLO_POLICY_PYTHON': '${{ github.workspace }}/.venv/bin/python'},
  'run': 'set -euo pipefail\n'
         'accounting_source="$RUNNER_TEMP/support-accounting-source"\n'
         'output="$RUNNER_TEMP/support-accounting-results"\n'
         'mkdir -p "$output"\n'
         'git worktree add --detach "$accounting_source" HEAD\n'
         'python3 tests/proxy_contracts/fixtures/policy_accounting/policy_accounting.py '
         '"$accounting_source" \\\n'
         '  | tee "$output/hooks.txt"\n'
         'git -C "$accounting_source" diff > "$output/accounting-hooks.patch"\n'
         'cp "$accounting_source/proxy/src/policy_accounting.rs" "$output/"\n'
         'CARGO_TARGET_DIR="$GITHUB_WORKSPACE/proxy/target" \\\n'
         '  scripts/cargo_with_space.sh test --release --locked \\\n'
         '  --config profile.release.package.safeyolo-proxy-runtime.opt-level=0 \\\n'
         '  --manifest-path "$accounting_source/proxy/Cargo.toml" \\\n'
         '  -p safeyolo-proxy-runtime --test peer_support --no-run --message-format=json > '
         '"$output/cargo.jsonl"\n'
         "python3 - <<'PYTHON'\n"
         'import json, os, shutil\n'
         'from pathlib import Path\n'
         "output = Path(os.environ['RUNNER_TEMP']) / 'support-accounting-results'\n"
         "rows = [json.loads(line) for line in (output / 'cargo.jsonl').read_text().splitlines()]\n"
         "artifacts = [row for row in rows if row.get('reason') == 'compiler-artifact']\n"
         "assert not any('bin' in row['target']['kind'] for row in artifacts), 'application binary "
         "selected'\n"
         "hits = [row['executable'] for row in artifacts if row['target']['name'] == 'peer_support' and "
         "row.get('executable')]\n"
         'assert len(hits) == 1, hits\n'
         "shutil.copy2(hits[0], output / 'peer_support')\n"
         'PYTHON\n'
         "printf 'Source: %s\\nProfile: release\\nInstrumented source: %s\\n' \\\n"
         '  "$SAFEYOLO_BUILD_REVISION" "$accounting_source" > "$output/build.txt"\n'
         'rustc -vV >> "$output/build.txt"\n'
         'sha256sum "$output/peer_support" > "$output/SHA256SUMS"\n'
         'export SAFEYOLO_POLICY_ACCOUNTING_LOG="$output/policy-events.tsv"\n'
         'touch "$SAFEYOLO_POLICY_ACCOUNTING_LOG"\n'
         '(cd "$accounting_source/proxy/runtime" && "$output/peer_support" \\\n'
         '  support_reads_keep_active_authority_without_saved_source --exact --nocapture) 2>&1 | tee '
         '"$output/tests.txt"\n'
         'grep -Eq \'^test result: ok[.] 1 passed; 0 failed;\' "$output/tests.txt"\n'
         'test "$(grep -c \'^support authorization:\' "$output/tests.txt")" -eq 6\n'},
 {'name': 'Retain support authorization accounting and executable',
  'if': "always() && contains(fromJSON(needs.native-changes.outputs.runtime_test_targets || '[]'), "
        "'peer_support')",
  'uses': 'actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f',
  'with': {'name': 'support-accounting-${{ env.SAFEYOLO_BUILD_REVISION }}',
           'path': '${{ runner.temp }}/support-accounting-results/',
           'retention-days': 7,
           'if-no-files-found': 'warn'}}]


def focused_runtime_steps() -> list[dict]:
    steps = [{
        "name": "Test imported Codex credentials and scoped provider operations",
        "if": "needs.native-changes.outputs.rust == 'true'",
        "run": "scripts/cargo_with_space.sh test --release --locked "
               "--manifest-path proxy/Cargo.toml "
               "-p safeyolo-proxy --test credential_http codex::",
    }, {
        "name": "Test focused runtime logic",
        "if": "needs.native-changes.outputs.runtime_private_tests == 'true'",
        "timeout-minutes": 10,
        "run": "set -o pipefail\n"
               "scripts/cargo_with_space.sh test --release --locked --config profile.release.package.safeyolo-proxy-runtime.opt-level=0 --config profile.release.package.safeyolo-jobs-signals.opt-level=0 --config profile.release.package.safeyolo-host-lifecycle.opt-level=0 --config profile.release.package.safeyolo-coord-runtime.opt-level=0 --manifest-path proxy/Cargo.toml \\\n"
               "  -p safeyolo-proxy-runtime --lib -- tls::tests \\\n"
               '  native_configuration_tests host_lifecycle::service_process::tests network_guard::trace_tests | tee "$RUNNER_TEMP/runtime-unit-tests.txt"\n'
               "scripts/cargo_with_space.sh test --release --locked --config profile.release.package.safeyolo-proxy-runtime.opt-level=0 --config profile.release.package.safeyolo-jobs-signals.opt-level=0 --config profile.release.package.safeyolo-host-lifecycle.opt-level=0 --config profile.release.package.safeyolo-coord-runtime.opt-level=0 --manifest-path proxy/Cargo.toml \\\n"
               '  -p safeyolo-host-lifecycle --lib -- host_commands::boot_tests active_policy_tests:: | tee -a "$RUNNER_TEMP/runtime-unit-tests.txt"\n'
               "scripts/cargo_with_space.sh test --release --locked --config profile.release.package.safeyolo-proxy-runtime.opt-level=0 --config profile.release.package.safeyolo-jobs-signals.opt-level=0 --config profile.release.package.safeyolo-host-lifecycle.opt-level=0 --config profile.release.package.safeyolo-coord-runtime.opt-level=0 --manifest-path proxy/Cargo.toml \\\n"
               '  -p safeyolo-coord-runtime --lib -- agent_api:: | tee -a "$RUNNER_TEMP/runtime-unit-tests.txt"\n'
               'grep -Eq \'^test result: ok[.] [1-9][0-9]* passed; 0 failed;\' "$RUNNER_TEMP/runtime-unit-tests.txt"\n'
               "for module in agent_api::audit_tests agent_api::read_tests agent_api::agents_tests agent_api::declarations_tests agent_api::explain_tests agent_api::flow_details_tests agent_api::flows_tests agent_api::memory_tests agent_api::trace_tests tls::tests native_configuration_tests host_commands::boot_tests host_lifecycle::service_process::tests network_guard::trace_tests; do\n"
               '  grep -Eq "^test ${module}::.* [.]{3} ok$" "$RUNNER_TEMP/runtime-unit-tests.txt"\n'
               "done\n",
    }, {
        "name": "Retain the selected runtime test executables",
        "if": "always() && env.SAFEYOLO_RUNTIME_INTEGRATION_INPUTS_READY == 'true'",
        "uses": "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f",
        "with": {
            "name": "runtime-integration-inputs-${{ env.SAFEYOLO_BUILD_REVISION }}",
            "path": "${{ runner.temp }}/runtime-integration-inputs.tar.gz\n"
                    "${{ runner.temp }}/runtime-integration-tests.txt\n"
                    "${{ runner.temp }}/runtime-nats-tls-tests.txt\n",
            "compression-level": 0,
            "retention-days": 7,
            "if-no-files-found": "error",
        },
    }, {
        "name": "Test the retained-flow process contract after a shared build",
        "if": "needs.native-changes.outputs.rust == 'true'",
        "run": 'uv run --frozen pytest -q tests/proxy_contracts/test_native_flow_lookup.py --basetemp "$RUNNER_TEMP/storage-contracts"',
    }, {
        "name": "Test native OAuth refresh process contracts",
        "if": "needs.native-changes.outputs.rust == 'true'",
        "env": {"SAFEYOLO_NATIVE_CLI": "${{ github.workspace }}/proxy/target/release/safeyolo",
                "SAFEYOLO_RUST_PROXY": "${{ github.workspace }}/proxy/target/release/safeyolo-proxy"},
        "run": 'uv run --frozen pytest -q tests/proxy_contracts/test_native_oauth_refresh.py --basetemp "$RUNNER_TEMP/native-oauth"',
    }]
    steps.extend([{'name': 'Test gateway grant activation and lifecycle',
      'if': "needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_tests == 'true'",
      'run': 'scripts/cargo_with_space.sh test --release --locked '
             '--manifest-path proxy/Cargo.toml -p safeyolo-proxy --test gateway_workflow'},
     {'name': 'Build proxy for gateway and approval accounting',
      'if': "needs.native-changes.outputs.rust == 'true'",
      'env': {'SCHEDULER_ACCOUNTING': '${{ needs.native-changes.outputs.scheduler_accounting }}'},
      'run': 'accounting_source="$RUNNER_TEMP/authorization-accounting-source"\n'
             'accounting_build="$RUNNER_TEMP/authorization-accounting-build"\n'
             'git worktree add --detach "$accounting_source" HEAD\n'
             'uv run --frozen pytest -q tests/proxy_contracts/fixtures/policy_accounting/test_accounting_guards.py\n'
             'accounting_hooks=()\n'
             'if [ "$SCHEDULER_ACCOUNTING" = true ]; then accounting_hooks+=(--scheduler); fi\n'
             'python3 tests/proxy_contracts/fixtures/policy_accounting/policy_accounting.py "$accounting_source" '
             '"${accounting_hooks[@]}"\n'
             'mkdir -p "$accounting_build"\n'
             'git -C "$accounting_source" diff > "$accounting_build/accounting-hooks.patch"\n'
             'CARGO_TARGET_DIR="$GITHUB_WORKSPACE/proxy/target" \\\n'
             '  scripts/cargo_with_space.sh build --release --locked \\\n'
             '  --manifest-path "$accounting_source/proxy/Cargo.toml" \\\n'
             '  -p safeyolo-proxy --bin safeyolo-proxy\n'
             'cp proxy/target/release/safeyolo-proxy "$accounting_build/safeyolo-proxy"\n'},
     {'name': 'Count gateway authorization reads and compilations',
 'if': "needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.policy_tests == 'true'",
 'env': {'SAFEYOLO_NATIVE_ARTIFACTS': '${{ runner.temp }}/authorization-accounting-build',
         'SAFEYOLO_NATIVE_CLI': '${{ runner.temp }}/authorization-accounting-build/safeyolo',
         'SAFEYOLO_POLICY_ACCOUNTING_EXPECT': '1'},
 'run': 'accounting_build="$RUNNER_TEMP/authorization-accounting-build"\n'
        'accounting_results="$RUNNER_TEMP/gateway-accounting-results"\n'
        'mkdir -p "$accounting_results"\n'
        'cp "$accounting_build/accounting-hooks.patch" "$accounting_results/accounting-hooks.patch"\n'
        'cp "$RUNNER_TEMP/production-host"/{safeyolo,safeyolo-coord} "$accounting_build/"\n'
        'export SAFEYOLO_RUST_PROXY="$accounting_build/safeyolo-proxy"\n'
        'uv run --frozen pytest -q -s \\\n'
        '  '
        'tests/proxy_contracts/fixtures/policy_accounting/test_policy_accounting.py::test_gateway_grant_hits_and_misses_use_active_state '
        '\\\n'
        '  --basetemp "$accounting_results/tests"\n'},
     {'name': 'Retain gateway authorization accounting',
      'if': "${{ always() && needs.native-changes.outputs.rust == 'true' && "
            "needs.native-changes.outputs.policy_tests == 'true' }}",
      'uses': 'actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f',
      'with': {'name': 'gateway-grant-accounting',
               'path': '${{ runner.temp }}/gateway-accounting-results/accounting-hooks.patch\n'
                       '${{ runner.temp }}/gateway-accounting-results/tests/**/gateway-grants-accounting.json\n',
               'if-no-files-found': 'warn',
               'retention-days': 7}}])
    steps.extend([{'name': 'Test federated approval activation',
      'if': "needs.native-changes.outputs.rust == 'true'",
      'run': 'set -euo pipefail\n'
             'scripts/cargo_with_space.sh test --release --locked \\\n'
             '  --manifest-path proxy/Cargo.toml \\\n'
             '  -p safeyolo-proxy --test native_coord \\\n'
             '  '
             'federation::operator::remote_decisions_use_activated_authority_and_preserve_pending_on_failed_reload '
             '\\\n'
             '  -- --exact --ignored --nocapture | tee "$RUNNER_TEMP/approval-federation.txt"\n'
             'grep -Eq \'^test result: ok[.] 1 passed; 0 failed;\' "$RUNNER_TEMP/approval-federation.txt"\n'},
     {'name': 'Count approval authorization reads and compilations',
 'if': "needs.native-changes.outputs.rust == 'true'",
 'env': {'SAFEYOLO_NATIVE_ARTIFACTS': '${{ runner.temp }}/authorization-accounting-build',
         'SAFEYOLO_NATIVE_CLI': '${{ runner.temp }}/authorization-accounting-build/safeyolo',
         'SAFEYOLO_POLICY_ACCOUNTING_EXPECT': '1'},
 'run': 'set -euo pipefail\n'
        'accounting_build="$RUNNER_TEMP/authorization-accounting-build"\n'
        'accounting_results="$RUNNER_TEMP/approval-accounting-results"\n'
        'mkdir -p "$accounting_results"\n'
        'cp "$accounting_build/accounting-hooks.patch" "$accounting_results/accounting-hooks.patch"\n'
        'cp "$RUNNER_TEMP/production-host"/{safeyolo,safeyolo-coord} "$accounting_build/"\n'
        'export SAFEYOLO_RUST_PROXY="$accounting_build/safeyolo-proxy"\n'
        'uv run --frozen pytest -q -s \\\n'
        '  tests/proxy_contracts/fixtures/policy_accounting/test_approval_policy.py \\\n'
        '  --basetemp "$accounting_results/tests"\n'},
     {'name': 'Retain approval authorization accounting',
      'if': "${{ always() && needs.native-changes.outputs.rust == 'true' }}",
      'uses': 'actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f',
      'with': {'name': 'approval-policy-accounting',
               'path': '${{ runner.temp }}/approval-accounting-results/accounting-hooks.patch\n'
                       '${{ runner.temp }}/approval-accounting-results/tests/**/approval-policy-accounting.json\n'
                       '${{ runner.temp }}/approval-accounting-results/tests/**/process.log\n',
               'if-no-files-found': 'warn',
               'retention-days': 7}}])
    steps.extend([{'name': 'Count scheduler policy reads and compilations',
      'if': "needs.native-changes.outputs.scheduler_accounting == 'true'",
      'run': 'set -euo pipefail\n'
             'accounting_source="$RUNNER_TEMP/authorization-accounting-source"\n'
             'output="$RUNNER_TEMP/scheduler-accounting-results"\n'
             'mkdir -p "$output"\n'
             'cp "$RUNNER_TEMP/authorization-accounting-build/accounting-hooks.patch" "$output/"\n'
             'cp "$accounting_source/proxy/src/policy_accounting.rs" "$output/"\n'
             'started=$SECONDS\n'
             'CARGO_TARGET_DIR="$GITHUB_WORKSPACE/proxy/target" \\\n'
             '  scripts/cargo_with_space.sh test --release --locked \\\n'
             '  --config profile.release.package.safeyolo-proxy-runtime.opt-level=0 \\\n'
             '  --config profile.release.package.safeyolo-jobs-signals.opt-level=0 \\\n'
             '  --config profile.release.package.safeyolo-host-lifecycle.opt-level=0 \\\n'
             '  --config profile.release.package.safeyolo-coord-runtime.opt-level=0 \\\n'
             '  --manifest-path "$accounting_source/proxy/Cargo.toml" \\\n'
             '  -p safeyolo-host-lifecycle -p safeyolo-coord-runtime --lib --no-run --message-format=json > "$output/cargo.jsonl"\n'
             "printf 'Source: %s\\nProfile: release; safeyolo-proxy-runtime, safeyolo-jobs-signals, safeyolo-host-lifecycle and safeyolo-coord-runtime opt-level=0\\nBuild seconds: "
             "%s\\nInstrumented source: %s\\n' \\\n"
             '  "$SAFEYOLO_BUILD_REVISION" "$((SECONDS-started))" "$accounting_source" > "$output/build.txt"\n'
             'rustc -vV >> "$output/build.txt"\n'
             "python3 - <<'PYTHON'\n"
             'import json, os, shutil\n'
             'from pathlib import Path\n'
             "output = Path(os.environ['RUNNER_TEMP']) / 'scheduler-accounting-results'\n"
             "rows = [json.loads(line) for line in (output / 'cargo.jsonl').read_text().splitlines()]\n"
             "artifacts = [row for row in rows if row.get('reason') == 'compiler-artifact']\n"
             "assert not any('bin' in row['target']['kind'] for row in artifacts), 'application binary "
             "selected'\n"
             "for target_name, dest in (('safeyolo_host_lifecycle', 'scheduler-tests'), ('safeyolo_coord_runtime', 'coord-scheduler-tests')):\n"
             "    hits = [row['executable'] for row in artifacts if row['target']['name'] == target_name\n"
             "            and row['profile']['test'] and row.get('executable')]\n"
             '    assert len(hits) == 1, (target_name, hits)\n'
             "    shutil.copy2(hits[0], output / dest)\n"
             'PYTHON\n'
             'sha256sum "$output/scheduler-tests" "$output/coord-scheduler-tests" > "$output/SHA256SUMS"\n'
             'export SAFEYOLO_SCHEDULER_TEST_BINARY="$output/scheduler-tests"\n'
             'export SAFEYOLO_COORD_SCHEDULER_TEST_BINARY="$output/coord-scheduler-tests"\n'
             'uv run --frozen pytest -q -s \\\n'
             '  tests/proxy_contracts/fixtures/policy_accounting/test_scheduler_policy.py \\\n'
             '  --basetemp "$output/tests"\n'},
     {'name': 'Retain scheduler policy accounting and executable',
      'if': "${{ always() && needs.native-changes.outputs.scheduler_accounting == 'true' }}",
      'uses': 'actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f',
      'with': {'name': 'scheduler-policy-accounting-${{ env.SAFEYOLO_BUILD_REVISION }}',
               'path': '${{ runner.temp }}/scheduler-accounting-results/',
               'if-no-files-found': 'warn',
               'retention-days': 7}}])
    names = {"inspection_tests": "inspection", "audit_tests": "audit", "archive_tests": "guest archive",
             "boot_tests": "boot", "flow_tests": "flow store", "trace_tests": "request trace", "client_tests": "Coord client",
             "dispatch_component_tests": "Dispatch", "observations_tests": "observations", "traffic_view_tests": "traffic view", "credentials_tests": "credentials", "tls_identity_tests": "TLS identity", "host_platform_tests": "host platform", "admin_api_tests": "admin API", "http_proxy_tests": "HTTP proxy", "coord_runtime_tests": "Coord runtime", "host_lifecycle_tests": "host lifecycle", "jobs_signals_tests": "jobs and signals", "proxy_app_tests": "proxy app"}
    for flag, name in names.items():
        guard = f"needs.native-changes.outputs.{flag} == 'true'"
        if flag == "client_tests":
            guard += " && needs.native-changes.outputs.coord_tests != 'true'"
        test_target = " --lib" if flag == "dispatch_component_tests" else ""
        steps.append({"name": f"Test the affected {name} component", "if": guard,
                      "run": "scripts/cargo_with_space.sh clippy --release --locked --manifest-path proxy/Cargo.toml -p " + FOCUSED_COMPONENTS[flag][0] + {"observations_tests": " --no-deps", "traffic_view_tests": " --no-deps", "credentials_tests": " --no-deps", "tls_identity_tests": " --no-deps", "host_platform_tests": " --no-deps", "admin_api_tests": " --no-deps", "http_proxy_tests": " --no-deps", "coord_runtime_tests": " --no-deps", "host_lifecycle_tests": " --no-deps", "jobs_signals_tests": " --no-deps", "proxy_app_tests": " --no-deps"}.get(flag, "") + " --all-targets -- -D warnings\n"
                             "scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p " + FOCUSED_COMPONENTS[flag][0] + test_target + "\n"})
    for name, flag, packages, guard in (
        ("operator CLI", "operator_cli_component_tests", "safeyolo-operator-cli -p safeyolo-operator-output", ""),
        ("circuit", "circuit_unit_tests", "safeyolo-circuits", " && needs.native-changes.outputs.coord != 'true'"),
    ):
        steps.append({"name": f"Test the affected {name} component after a shared build",
                      "if": f"needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.{flag} == 'true'" + guard,
                      "run": "scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p " + packages})
    steps.append({"name": "Test the affected host component after a shared build",
                  "if": "needs.native-changes.outputs.host_component_tests == 'true'",
                  "run": "scripts/cargo_with_space.sh clippy --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-guest-archive --features oci --all-targets -- -D warnings\n"
                         "scripts/cargo_with_space.sh clippy --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-host --all-targets -- -D warnings\n"
                         "scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-guest-archive --features oci\n"
                         "scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-host\n"})
    steps.append({"name": "Test the affected CLI commands component after a shared build",
                  "if": "needs.native-changes.outputs.cli_commands_tests == 'true'",
                  "run": "scripts/cargo_with_space.sh clippy --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-cli-commands --no-deps --all-targets -- -D warnings\n"
                         "scripts/cargo_with_space.sh test --release --locked --manifest-path proxy/Cargo.toml -p safeyolo-cli-commands\n"})
    steps.extend([{'name': 'Count Coord authorization reads and compilations',
 'if': "needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.coord_policy_tests == "
       "'true'",
 'env': {'SAFEYOLO_NATIVE_ARTIFACTS': '${{ runner.temp }}/authorization-accounting-build',
         'SAFEYOLO_NATIVE_CLI': '${{ runner.temp }}/authorization-accounting-build/safeyolo',
         'SAFEYOLO_POLICY_ACCOUNTING_EXPECT': '1'},
 'run': 'set -euo pipefail\n'
        'accounting_build="$RUNNER_TEMP/authorization-accounting-build"\n'
        'accounting_results="$RUNNER_TEMP/coord-accounting-results"\n'
        'mkdir -p "$accounting_results"\n'
        'cp "$accounting_build/accounting-hooks.patch" "$accounting_results/"\n'
        'cp "$RUNNER_TEMP/production-host"/{safeyolo,safeyolo-coord} "$accounting_build/"\n'
        'printf \'Source: %s\\nProfile: production\\n\' "$SAFEYOLO_BUILD_REVISION" > '
        '"$accounting_results/build.txt"\n'
        'rustc -vV >> "$accounting_results/build.txt"\n'
        'sha256sum "$accounting_build"/{safeyolo,safeyolo-coord,safeyolo-proxy} > '
        '"$accounting_results/SHA256SUMS"\n'
        'export SAFEYOLO_RUST_PROXY="$accounting_build/safeyolo-proxy"\n'
        'uv run --frozen pytest -q -s \\\n'
        '  tests/proxy_contracts/fixtures/policy_accounting/test_coord_policy.py \\\n'
        '  tests/proxy_contracts/fixtures/policy_accounting/test_work_page.py \\\n'
        '  --basetemp "$accounting_results/tests"\n'},
     {'name': 'Retain Coord authorization accounting',
 'if': "${{ always() && needs.native-changes.outputs.rust == 'true' && "
       "needs.native-changes.outputs.coord_policy_tests == 'true' }}",
 'uses': 'actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f',
 'with': {'name': 'coord-policy-accounting',
          'path': '${{ runner.temp }}/coord-accounting-results/accounting-hooks.patch\n'
                  '${{ runner.temp }}/coord-accounting-results/build.txt\n'
                  '${{ runner.temp }}/coord-accounting-results/SHA256SUMS\n'
                  '${{ runner.temp }}/coord-accounting-results/tests/**/coord-policy-accounting.json\n'
                  '${{ runner.temp }}/coord-accounting-results/tests/**/coord-metadata-accounting.json\n'
                  '${{ runner.temp }}/coord-accounting-results/tests/**/work-page-accounting.json\n'
                  '${{ runner.temp }}/coord-accounting-results/tests/**/work-regression-accounting.json\n'
                  '${{ runner.temp }}/coord-accounting-results/tests/**/process.log\n',
          'if-no-files-found': 'warn',
          'retention-days': 7}}])
    return steps


def focused_workspace_cache_steps(guard: str) -> list[dict]:
    """Classify the cache steps under the existing job's build guard."""
    prefix = "native-focused-${{ github.job }}-${{ runner.os }}-${{ runner.arch }}-${{ env.RUSTUP_TOOLCHAIN }}-"
    cache_hash = "${{ hashFiles('**/Cargo.lock', '**/Cargo.toml', '**/rust-toolchain.toml', '**/.cargo/config.toml', '.github/workflows/proxy-rust.yml', 'scripts/cargo_with_space.sh', 'scripts/prune_ci_cargo_cache.py', 'scripts/cargo_cache_source_times.py') }}"
    save_guard = "${{ !cancelled() && steps.workspace_cache.outcome == 'success' && steps.workspace_cache.outputs.cache-hit != 'true' }}"
    return [{
        "name": "Restore focused workspace outputs", "id": "workspace_cache", "if": guard,
        "uses": "actions/cache/restore@caa296126883cff596d87d8935842f9db880ef25",
        "with": {"path": "proxy/target", "key": prefix + cache_hash + "-${{ env.SAFEYOLO_BUILD_REVISION }}",
                 "restore-keys": prefix + "\n"},
    }, {
        "name": "Restore matching source times and enable incremental compilation", "if": guard,
        "run": "python3 scripts/cargo_cache_source_times.py restore proxy/target\n"
               'if [[ "$RUNNER_OS" == macOS ]]; then cpus=$(sysctl -n hw.logicalcpu); else cpus=$(nproc); fi\n'
               "printf 'CARGO_BUILD_JOBS=%s\\nCARGO_INCREMENTAL=1\\n' \"${CARGO_BUILD_JOBS:-$cpus}\" >> \"$GITHUB_ENV\"\n",
    }, {
        "name": "Prune superseded focused incremental sessions", "if": save_guard,
        "run": "python3 scripts/prune_ci_cargo_cache.py proxy/target\n"
               "python3 scripts/cargo_cache_source_times.py save proxy/target\n",
    }, {
        "name": "Save focused workspace outputs", "if": save_guard,
        "uses": "actions/cache/save@caa296126883cff596d87d8935842f9db880ef25",
        "with": {"path": "proxy/target", "key": "${{ steps.workspace_cache.outputs.cache-primary-key }}"},
    }]


def validate_added_native_steps(key: str, old: dict, new: dict, macos_steps: list[dict] | None = None) -> None:
    """Classify additions before a known job can supply their check scope."""
    previous = native_step_counts(old)
    remaining = previous.copy()
    added = []
    for step in new.get("steps", []):
        identity = next(iter(native_step_counts({"steps": [step]})))
        if remaining[identity]:
            remaining[identity] -= 1
        else:
            if identity in previous:
                raise ValueError(f"unclassified native workflow step addition: {key} (duplicate identity)")
            added.append(step)
    if not added:
        return
    # The process mapping checks its complete command and guard changes.
    if key == "native-process-contracts" and process_proof_reuse_change(old, new):
        return
    allowed = (macos_steps or []).copy() if key in {"macos-pr", "macos-pr-build"} else []
    cache_dependency = {
        "native-process-contracts": "Restore outputs for an unmatched executable",
        "policy-control": "Restore Rust dependency cache",
        "project-contracts": "Restore the affected host outputs",
    }.get(key)
    if cache_dependency:
        dependency = next((step for step in old["steps"] if step.get("name") == cache_dependency), None)
        if dependency is not None:
            allowed.extend(focused_workspace_cache_steps(dependency["if"]))
    if key in {"focused-pr", *LINUX_VALIDATION_LANE_JOBS}:
        allowed.append(DESKTOP_PROCESS_STEP)
        allowed.extend(focused_runtime_steps())
        allowed.extend(support_policy_proof_steps())
        allowed.extend(delegated_expiry_steps())
    if key == "storage-components":
        names = {
            "Install uv", "Install the storage contract test environment",
            "Locate the matching storage proxy", "Stage the matching storage proxy",
            "Build the unmatched storage proxy", "Test the retained-flow process contract",
            "Record the new storage proxy", "Retain the verified storage proxy",
        }
        allowed.extend(step for step in new.get("steps", []) if step.get("name") in names)
    if key in {"focused-pr", "focused-pr-rust-tests", "focused-pr-runtime-tests", "macos-pr", "macos-pr-runtime-tests", "coord-client", "policy-control"}:
        allowed.append(proxy_library_check(key))
    if key == "project-contracts":
        allowed.append({
            "name": "Test affected Project reconciliation with guest Coord",
            "if": "steps.proof.outputs.reused != 'true' && needs.native-changes.outputs.project_coord_tests == 'true'",
            "run": 'uv run --frozen pytest -q tests/proxy_contracts/test_project_reconciliation.py --proxy-backend rust --basetemp "$RUNNER_TEMP/project-reconciliation"',
        })
    if key == "coord-client":
        guard = "github.event_name == 'push' && github.ref_name == github.event.repository.default_branch && runner.os == 'Linux' && needs.native-changes.outputs.coord_source == 'true'"
        allowed.extend([
            {
                "name": "Record the required host and guest Coord inputs", "if": guard,
                "run": 'mkdir -p "$RUNNER_TEMP/coord-pair/guest"\n'
                       'cp proxy/target/release/safeyolo-coord "$RUNNER_TEMP/coord-pair/"\n'
                       "for suffix in '' .version .sha256; do\n"
                       '  cp "guest/command/target/release/safeyolo-coord$suffix" "$RUNNER_TEMP/coord-pair/guest/"\n'
                       'done\n'
                       'python3 scripts/select_blackbox_artifacts.py --native-input coord-pair --save-native-input \\\n'
                       '  --platform linux-amd64 --profile production --revision "$SAFEYOLO_BUILD_REVISION" --output "$RUNNER_TEMP/coord-pair"\n',
            },
            {
                "name": "Retain the required host and guest Coord inputs", "if": guard,
                "uses": "actions/upload-artifact@b7c566a772e6b6bfb58ed0dc250532a479d7789f",
                "with": {"name": "linux-coord-amd64-production", "path": "${{ runner.temp }}/coord-pair",
                         "retention-days": 7, "if-no-files-found": "error"},
            },
        ])
    for step in added:
        if step not in allowed:
            raise ValueError(f"unclassified native workflow step addition in {key}: {step.get('name')!r}")
        allowed.remove(step)


def linux_job_without_shared_coord(before: dict, after: dict) -> dict[str, dict] | None:
    """Remove a verified Coord transfer so other changed inputs keep their checks."""
    sharded_keys = ("focused-pr-build", "focused-pr-component-tests", "focused-pr-feature-contracts")
    split_keys = ("focused-pr-build", "focused-pr-rust-tests", "focused-pr-feature-contracts")
    target_keys = (sharded_keys if all(k in before and k in after for k in sharded_keys)
                   else split_keys if all(k in before and k in after for k in split_keys)
                   else ("focused-pr",))
    if not all(isinstance(before.get(k), dict) and isinstance(after.get(k), dict) for k in target_keys):
        return None
    sharing = "needs.native-changes.outputs.shared_linux_coord == 'true'"
    label = "${{ " + sharing + " && 'ubuntu-24.04' || 'ubuntu-latest' }}"
    if any(before[k].get("runs-on") != "ubuntu-latest" or after[k].get("runs-on") != label for k in target_keys):
        return None
    publisher = after["coord-client"]["strategy"]["matrix"]["os"]
    shared_matrix = ("${{ fromJSON(" + sharing + " && '[\"macos-latest\"]' || "
                     "'[\"ubuntu-24.04\",\"macos-latest\"]') }}")
    timeline_matrix = shared_matrix.replace(
        "fromJSON(", "fromJSON(needs.native-changes.outputs.coord_timeline_only == 'true' && '[\"ubuntu-24.04\"]' || ",
    )
    if publisher not in (shared_matrix, timeline_matrix, ["ubuntu-24.04"]):
        return None
    guard = ("${{ steps.changes.outputs.rust == 'true' && steps.changes.outputs.coord == 'true' && "
             "steps.pr-validation.outputs.reuse_linux != 'true' && steps.pr-validation.outputs.pending_ubuntu == '' }}")
    candidate_guard = after["native-changes"]["outputs"].get("shared_linux_coord", "")
    if not isinstance(candidate_guard, str) or " ".join(candidate_guard.split()) != guard:
        return None
    moved_names = {
        "Test the affected circuit implementation alongside Coord",
        "Test real MCP, work authority and host supervision without Rust test compilation",
        "Record the required host and guest Coord inputs",
        "Retain the required host and guest Coord inputs",
    }
    # Existing steps retain their exact prior command and guard. A pair added
    # in this diff is also checked by validate_added_native_steps below.
    original_steps = {step.get("name"): step for step in before["coord-client"]["steps"]}
    scoped_steps = [step for step in after["coord-client"]["steps"] if step.get("name") in moved_names]
    if len(scoped_steps) != len(moved_names) or any(original_steps.get(step["name"], step) != step for step in scoped_steps):
        return None
    transferred = [step | {"if": step["if"].replace("runner.os == 'Linux'", sharing)}
                   for step in scoped_steps]
    unshared = {k: after[k]["steps"].copy() for k in target_keys}
    for step in transferred:
        owners = [k for k in target_keys if unshared[k].count(step) == 1]
        if len(owners) != 1 or any(unshared[k].count(step) > 1 for k in target_keys):
            return None
        unshared[owners[0]].remove(step)
    original = "needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.coord_tests == 'true'"
    widened = ("needs.native-changes.outputs.rust == 'true' && "
               f"(needs.native-changes.outputs.coord_tests == 'true' || {sharing})")
    for k in target_keys:
        for index, step in enumerate(unshared[k]):
            if step.get("name") == "Test affected Coord implementation and direct MCP contracts":
                if step.get("if") != widened:
                    return None
                unshared[k][index] = step | {"if": original}
    return {k: after[k] | {"runs-on": "ubuntu-latest", "steps": unshared[k]} for k in target_keys}


def macos_coord_fallback_matches(jobs: dict, *, reuse: bool) -> bool:
    if "coord-client" not in jobs:
        return False
    needs = ["native-changes", "macos-pr"]
    if reuse:
        needs.append("recheck-macos")
    return jobs.get("coord-client-macos") == jobs["coord-client"] | {
        "needs": needs,
        "if": MACOS_COORD_FALLBACK_IF if reuse else MACOS_COORD_PRIMARY_FALLBACK_IF,
        "strategy": {"fail-fast": False, "matrix": {"os": ["macos-latest"]}},
    }


NATIVE_PR_SELECTION_STEP = {
    "name": "Verify the selected PR and commit", "id": "selected-pr",
    "if": "inputs.pull_request != ''",
    "env": {
        "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
        "PR_NUMBER": "${{ inputs.pull_request }}",
        "SOURCE_REVISION": "${{ inputs.source_revision }}",
        "PACKAGES_ONLY": "${{ inputs.packages_only }}",
        "POLICY_PROXY_ONLY": "${{ inputs.policy_proxy_only }}",
    },
    "run": r'''if [[ ! "$PR_NUMBER" =~ ^[1-9][0-9]*$ || ! "$SOURCE_REVISION" =~ ^[0-9a-f]{40}$ || "$SOURCE_REVISION" != "$GITHUB_SHA" ]]; then
  echo '::error::Select a PR number and its full head SHA, and dispatch a ref at that commit.'
  exit 1
fi
if [[ "$PACKAGES_ONLY" == true || "$POLICY_PROXY_ONLY" == true ]]; then
  echo '::error::PR selection cannot be combined with a package or policy-only dispatch.'
  exit 1
fi
pr=$(gh api "repos/$GITHUB_REPOSITORY/pulls/$PR_NUMBER" --jq '[.base.repo.full_name, .base.sha, .head.sha] | @tsv')
IFS=$'\t' read -r repository base head <<< "$pr"
if [[ "$repository" != "$GITHUB_REPOSITORY" || "$head" != "$SOURCE_REVISION" || ! "$base" =~ ^[0-9a-f]{40}$ ]]; then
  echo '::error::The PR does not match the selected repository and commit. Read its current head and select it again.'
  exit 1
fi
printf 'base=%s\n' "$base" >> "$GITHUB_OUTPUT"
printf 'Selected PR #%s at `%s`, compared with `%s`.\n' "$PR_NUMBER" "$head" "$base" >> "$GITHUB_STEP_SUMMARY"
''',
}
NATIVE_PR_WAIT_JOB = {
    "name": "Native validation awaits selection",
    "if": "github.event_name == 'pull_request'",
    "runs-on": "ubuntu-latest",
    "steps": [{
        "name": "Show how to select this commit",
        "env": {
            "PR_NUMBER": "${{ github.event.pull_request.number }}",
            "EXPECTED_HEAD": "${{ github.event.pull_request.head.sha }}",
            "PR_BRANCH": "${{ github.event.pull_request.head.ref }}",
        },
        "run": r'''{
  printf 'Long native validation awaits selection for PR #%s at `%s`.\n\n' "$PR_NUMBER" "$EXPECTED_HEAD"
  echo 'Run affected local checks first. A maintainer can then select this exact head:'
  echo '```sh'
  printf 'gh workflow run proxy-rust.yml --ref %q -f pull_request=%q -f source_revision=%q\n' "$PR_BRANCH" "$PR_NUMBER" "$EXPECTED_HEAD"
  echo '```'
  echo 'The dispatch ref must contain this exact commit in this repository. A later push needs a new selection.'
  echo 'Ordinary required PR checks still apply. This notice does not establish native validation.'
} >> "$GITHUB_STEP_SUMMARY"
''',
    }],
}


def selected_native_pr_workflow(workflow: dict) -> dict:
    """Recognize the exact admission change without changing build recipes."""
    workflow = copy.deepcopy(workflow)
    inputs = workflow["on"]["workflow_dispatch"]["inputs"]
    inputs["pull_request"] = {"description": "PR number to validate at source_revision after affected local checks pass", "type": "string"}
    inputs["source_revision"]["description"] = "Required full source SHA for PR selection, packages_only or policy_proxy_only"
    concurrency = workflow["concurrency"]
    concurrency["group"] = concurrency["group"].replace(
        "${{ inputs.policy_proxy_only && 'policy-proxy' || (inputs.packages_only && inputs.package_architecture || '') }}",
        "${{ inputs.pull_request && github.sha || (inputs.policy_proxy_only && 'policy-proxy' || (inputs.packages_only && inputs.package_architecture || '')) }}",
    )
    jobs = workflow["jobs"]
    jobs["await-selection"] = copy.deepcopy(NATIVE_PR_WAIT_JOB)
    for job in jobs.values():
        if "if" in job:
            job["if"] = job["if"].replace(
                "(github.event_name == 'pull_request' && github.event.action != 'ready_for_review')",
                "(github.event_name == 'workflow_dispatch' && inputs.pull_request != '')",
            )
    for key in ("package-inputs", "guest-inputs", "contracts"):
        jobs[key]["if"] = jobs[key]["if"].replace("!inputs.policy_proxy_only", "!inputs.policy_proxy_only && !inputs.pull_request")
    jobs["host-executor"]["if"] = jobs["host-executor"]["if"].replace(
        "github.event_name == 'workflow_dispatch'", "(github.event_name == 'workflow_dispatch' && !inputs.pull_request)",
    )
    selection = jobs["native-changes"]
    selection["if"] = "github.event_name == 'push' || (github.event_name == 'workflow_dispatch' && (inputs.policy_proxy_only || inputs.pull_request != ''))"
    selection["outputs"]["comparison_base"] = "${{ steps.selected-pr.outputs.base || github.event.pull_request.base.sha || github.event.before }}"
    selection["steps"].insert(2, copy.deepcopy(NATIVE_PR_SELECTION_STEP))
    steps = {step.get("id"): step for step in selection["steps"]}
    steps["classify-trusted"]["if"] = "github.event_name == 'pull_request' || inputs.pull_request != ''"
    steps["classify-trusted"]["env"]["HEAD"] = "${{ github.event.pull_request.head.sha || github.sha }}"
    for key in ("workflow-parser", "pr-validation"):
        steps[key]["if"] = "github.event_name != 'workflow_dispatch' || inputs.pull_request != ''"
    for key in ("workflow-parser", "changes"):
        steps[key]["env"]["EVENT"] = "${{ inputs.pull_request && 'pull_request' || github.event_name }}"
    for key in ("classify-trusted", "workflow-parser", "changes", "pr-validation"):
        steps[key]["env"]["BASE"] = "${{ steps.selected-pr.outputs.base || github.event.pull_request.base.sha || github.event.before }}"
    steps["pr-validation"]["env"]["PR_NUMBER"] = "${{ inputs.pull_request || github.event.pull_request.number }}"
    proofs = {key: {step.get("id"): step for step in jobs[key]["steps"]}["proof"]
              for key in ("native-process-contracts", "policy-control", "project-contracts")}
    for step in proofs.values():
        step["env"]["BASE"] = "${{ needs.native-changes.outputs.comparison_base }}"
    proofs["policy-control"]["if"] = "github.event_name != 'workflow_dispatch' || inputs.pull_request != ''"
    relay = {step.get("name"): step for step in jobs["focused-pr-installed-contracts"]["steps"]}["Verify stock installed Linux guest proxy relay"]
    relay["if"] = "inputs.pull_request != '' && needs.native-changes.outputs.rust == 'true' && needs.native-changes.outputs.guest == 'true'"
    relay["env"]["RELAY_BASE"] = "${{ needs.native-changes.outputs.comparison_base }}"
    return workflow


def native_workflow_checks(base: str, head: str, event: str) -> dict[str, bool]:
    """Exercise changed consumers; shared setup keeps full native qualification."""
    if event == "pull_request":
        base = subprocess.check_output(["git", "merge-base", base, head], text=True).strip()
    workflows = [read_native_workflow(revision, ".github/workflows/proxy-rust.yml") for revision in (base, head)]
    full = dict.fromkeys(FULL_NATIVE_CHECKS, True)
    before, after = workflows
    # Admission and exact-commit selection run in the general workflow tests.
    # Normalize only this known change; recipe changes still select their jobs.
    dispatch_inputs = [workflow.get("on", workflow.get(True, {})).get("workflow_dispatch", {}).get("inputs", {}) for workflow in workflows]
    if "pull_request" in dispatch_inputs[1] and "pull_request" not in dispatch_inputs[0]:
        before = selected_native_pr_workflow(before)
    unshared = linux_job_without_shared_coord(before["jobs"], after["jobs"])
    if unshared is not None:
        after = after | {"jobs": after["jobs"] | unshared}
    headers = [{key: value for key, value in workflow.items() if key != "jobs"} for workflow in (before, after)]
    changed_headers = {key for key in headers[0].keys() | headers[1].keys()
                       if headers[0].get(key) != headers[1].get(key)}
    if known_policy_proxy_dispatch_headers(*({key: header.get(key) for key in ("on", "concurrency")} for header in headers)):
        changed_headers -= {"on", "concurrency"}
    if "on" in changed_headers and (
        known_embedded_path_admissions(headers[0].get("on"), headers[1].get("on"))
        or known_nightly_schedule_shift(headers[0].get("on"), headers[1].get("on"))
    ):
        changed_headers.remove("on")
    if changed_headers - {"env", "defaults"}:
        raise ValueError(f"unclassified native workflow header changes: {sorted(map(str, changed_headers))}")
    shared = bool(changed_headers)
    selected = (dict.fromkeys(("rust", "linux", "coord", "coord_tests", "coord_source", "circuit_unit_tests"), True)
                if unshared is not None else {})
    previous_macos_steps = macos_coord_steps(before["jobs"].get("coord-client", {}))
    macos_shared_steps = []
    added_ubuntu_lanes = set(LINUX_VALIDATION_LANE_JOBS) - before["jobs"].keys()
    ubuntu_split = (
        "focused-pr" in before["jobs"] and "focused-pr" in after["jobs"]
        and bool(added_ubuntu_lanes)
        and set(LINUX_VALIDATION_LANE_JOBS) <= after["jobs"].keys()
    )
    ubuntu_lane_needs = (
        ["native-changes", "recheck-ubuntu"],
        ["native-changes", "recheck-ubuntu", "focused-pr-build"],
        ["native-changes", "recheck-ubuntu", "focused-pr-build", "focused-pr-accounting-build"],
    )
    macos_split = (
        "macos-pr" in before["jobs"] and "macos-pr" in after["jobs"]
        and set(MACOS_VALIDATION_LANE_JOBS).isdisjoint(before["jobs"])
        and set(MACOS_VALIDATION_LANE_JOBS) <= after["jobs"].keys()
    )
    macos_coord_target = "macos-pr-build" if "macos-pr-build" in after["jobs"] else "macos-pr"
    if ("coord-client-macos" not in before["jobs"]
            and previous_macos_steps
            and after["jobs"].get(macos_coord_target, {}).get("outputs", {}).get("coord_proof") == "${{ steps.coord-proof.outputs.head }}"
            and macos_coord_inputs_match(after)):
        candidate_steps = macos_coord_steps(after["jobs"]["coord-client-macos"])
        build, *remaining_steps = previous_macos_steps
        prefix = "scripts/cargo_with_space.sh build --release --locked --manifest-path proxy/Cargo.toml"
        combined = f'{prefix} --bin safeyolo-coord --bin safeyolo --bin safeyolo-proxy --message-format=json > "$RUNNER_TEMP/coord-build.json"'
        split = (
            f'{prefix} -p safeyolo-coord --bin safeyolo-coord --message-format=json > "$RUNNER_TEMP/coord-build.json"\n'
            f'{prefix} -p safeyolo-proxy --bin safeyolo --bin safeyolo-proxy --message-format=json >> "$RUNNER_TEMP/coord-build.json"'
        )
        split_build = build | {"run": build["run"].replace(combined + "\n", split + "\n", 1)}
        if candidate_steps in (previous_macos_steps, [split_build, *remaining_steps]):
            macos_shared_steps = candidate_steps
    for key in before["jobs"].keys() | after["jobs"].keys():
        old, new = before["jobs"].get(key), after["jobs"].get(key)
        if old == new:
            continue
        if ubuntu_split and key in added_ubuntu_lanes and old is None and isinstance(new, dict):
            if new.get("needs") not in ubuntu_lane_needs:
                raise ValueError(f"unclassified native workflow job addition, removal or structure: {key}")
            shared = True
            continue
        if ubuntu_split and key == "focused-pr" and isinstance(old, dict) and isinstance(new, dict):
            if (new.get("name") != "Native platform validation (Ubuntu)"
                    or [step.get("name") for step in new.get("steps", [])] != ["Verify all selected Ubuntu validation lanes succeeded"]):
                raise ValueError(f"unclassified native workflow job change: {key}")
            shared = True
            continue
        if ubuntu_split and key in LINUX_VALIDATION_LANE_JOBS and isinstance(old, dict) and isinstance(new, dict):
            if new.get("needs") not in ubuntu_lane_needs:
                raise ValueError(f"unclassified native workflow job change: {key}")
            shared = True
            continue
        if macos_split and key in MACOS_VALIDATION_LANE_JOBS and old is None and isinstance(new, dict):
            if new.get("needs") != ["native-changes", "recheck-macos"]:
                raise ValueError(f"unclassified native workflow job addition, removal or structure: {key}")
            if key == "macos-pr-runtime-tests":
                selected["proxy_dependency_tests"] = True
            shared = True
            continue
        if macos_split and key == "macos-pr" and isinstance(old, dict) and isinstance(new, dict):
            if (new.get("name") != "Relevant macOS platform checks"
                    or [step.get("name") for step in new.get("steps", [])] != ["Verify all selected macOS validation lanes succeeded"]):
                raise ValueError(f"unclassified native workflow job change: {key}")
            shared = True
            continue
        if key == "publish-nightly-host":
            # The release job consumes scheduled packages and has no PR build targets.
            if new is not None and (
                new.get("if") != "github.event_name == 'schedule' && github.repository == 'craigbalding/safeyolo' && "
                "github.ref_name == github.event.repository.default_branch"
                or new.get("needs") != "guest-inputs"
                or new.get("permissions") != {"actions": "read", "contents": "write"}
            ):
                raise ValueError(f"unclassified native workflow job change: {key}")
            continue
        if key == "coord-client-macos":
            before_primary = macos_coord_fallback_matches(before["jobs"], reuse=False)
            after_primary = macos_coord_fallback_matches(after["jobs"], reuse=False)
            before_reuse = macos_coord_fallback_matches(before["jobs"], reuse=True)
            after_reuse = macos_coord_fallback_matches(after["jobs"], reuse=True)
            if (before_primary and after_primary) or (before_reuse and after_reuse):
                # The shared Coord job classifies the inherited recipe change.
                continue
            if (old is None and after_primary) or (after_reuse and (old is None or before_primary)):
                selected.update(dict.fromkeys(("coord", "coord_tests", "coord_source"), True))
                continue
        if not isinstance(old, dict) or not isinstance(new, dict):
            raise ValueError(f"unclassified native workflow job addition, removal or structure: {key}")
        old_steps, new_steps = native_step_counts(old), native_step_counts(new)
        added_steps = new_steps - old_steps
        removed_actions = {name for kind, name, _ in old_steps - new_steps if kind == "action"}
        if any(name in removed_actions for _, name, _ in added_steps):
            raise ValueError(f"unclassified native workflow action replacement: {key}")
        consumer = new
        if key == macos_coord_target and macos_shared_steps:
            # Attribute the verified transfer separately so a simultaneous
            # library-proof addition can still match its original recipe.
            selected.update(dict.fromkeys(("rust", "macos", "coord", "coord_tests", "proxy_dependency_tests"), True))
            outputs = new["outputs"].copy()
            outputs.pop("coord_proof")
            consumer = new | {"steps": [step for step in new["steps"] if step not in macos_shared_steps]}
            if outputs or "outputs" in old:
                consumer["outputs"] = outputs
            else:
                consumer.pop("outputs")
            added_steps = native_step_counts(consumer) - old_steps
        changed_recipe = (bool(changed_headers)
                          or native_job_recipe(before, key)["job"] != native_job_recipe(after, key)["job"])
        checks = native_consumer_checks(key, old, consumer, changed_recipe) if old != consumer else {}
        validate_added_native_steps(key, old, new, macos_shared_steps or previous_macos_steps)
        if checks is not None:
            selected.update(checks)
        elif key == macos_coord_target and macos_shared_steps:
            raise ValueError(f"unclassified native workflow changes alongside the shared Coord proof: {key}")
        elif key in {"macos-pr", "macos-pr-build"} and added_steps:
            # The exact transferred commands passed validation above. Keep
            # the proxy library selected alongside the wider shared setup.
            selected["proxy_dependency_tests"] = True
            shared = True
        elif key in {*LINUX_VALIDATION_JOBS, *MACOS_VALIDATION_JOBS, "contracts", "guest-inputs", "package-inputs"}:
            if added_steps and not (key in LINUX_VALIDATION_JOBS and all(
                    step in [*focused_runtime_steps(), *delegated_expiry_steps(), *support_policy_proof_steps()] for step in new["steps"]
                    if step.get("name") not in {old_step.get("name") for old_step in old["steps"]})):
                raise ValueError(f"unclassified native workflow step addition: {key}")
            # Existing shared steps still own broad native proof when they change.
            shared = True
        else:
            raise ValueError(f"unclassified native workflow job change: {key}")
    return full | selected if shared else selected


def is_native_input(path: str) -> bool:
    """Identify inputs to the existing native builds and contracts."""
    return path in NATIVE_FILES or path.startswith(NATIVE_PREFIXES)


def resolve_locked_dependencies(dependencies: list[str], packages: dict) -> list[tuple[str, str, str]]:
    if not isinstance(dependencies, list) or not all(isinstance(item, str) for item in dependencies):
        raise ValueError("invalid Cargo lock dependency list")
    resolved = []
    for dependency in dependencies:
        match = re.fullmatch(r"([\w-]+)(?: ([^ ]+))?(?: \(([^)]+)\))?", dependency)
        if match is None:
            raise ValueError(f"invalid Cargo lock dependency: {dependency!r}")
        name, version, origin = match.groups()
        candidates = [key for key in packages if key[0] == name
                      and (version is None or key[1] == version)
                      and (origin is None or key[2] == origin)]
        if len(candidates) != 1:
            raise ValueError(f"unresolved or ambiguous Cargo lock dependency: {dependency!r}")
        resolved.append(candidates[0])
    return resolved


def locked_dependency_closures(source: str) -> dict[str, dict]:
    """Resolve every lock edge, including optional and platform dependencies."""
    document = tomllib.loads(source)
    if (document.get("version") != 4 or set(document) != {"version", "package"}
            or not isinstance(document["package"], list)):
        raise ValueError("unsupported Cargo lock structure")
    packages = {}
    for package in document["package"]:
        if not isinstance(package, dict) or not isinstance(package.get("source", ""), str):
            raise ValueError("invalid Cargo lock package")
        identity = (package["name"], package["version"], package.get("source", ""))
        if identity in packages or not all(isinstance(part, str) and part for part in identity[:2]):
            raise ValueError("invalid or duplicate Cargo lock identity")
        packages[identity] = package
    edges = {identity: resolve_locked_dependencies(package.get("dependencies", []), packages)
             for identity, package in packages.items()}
    closures = {}
    reached = set()
    for root in (key for key in packages if not key[2]):
        if root[0] in closures:
            raise ValueError(f"ambiguous local Cargo package: {root[0]}")
        pending, seen = [root], set()
        while pending:
            identity = pending.pop()
            if identity not in seen:
                seen.add(identity)
                pending.extend(edges[identity])
        reached.update(seen)
        closures[root[0]] = {" ".join(key): packages[key] | {"dependencies": sorted(edges[key])}
                             for key in sorted(seen)}
    if not closures or reached != packages.keys():
        raise ValueError("Cargo lock has no local roots or contains unreachable packages")
    return closures


def read_git_text(repository: Path, revision: str, path: str) -> str:
    result = subprocess.run(["git", "-C", str(repository), "show", f"{revision}:{path}"],
                            capture_output=True, text=True, check=False)
    if result.returncode:
        raise ValueError(f"cannot read compiler input {path} at {revision}")
    return result.stdout


def check_changed_lock_roots(before: dict, after: dict, base: str, head: str, paths: list[str]) -> None:
    # This split has an explicit compiler owner. A manifest edit does not
    # classify an arbitrary new lock root or a different package name.
    owners = {
        "safeyolo-policy": "proxy/src/policy/Cargo.toml",
        "safeyolo-proxy-runtime": "proxy/runtime/Cargo.toml",
        "safeyolo-operator-output": "proxy/operator-output/Cargo.toml",
        "safeyolo-host": "proxy/src/host/Cargo.toml",
        "safeyolo-observations": "proxy/src/observations/Cargo.toml",
        "safeyolo-traffic-view": "proxy/src/traffic_view/Cargo.toml",
        "safeyolo-credentials": "proxy/src/credentials/Cargo.toml",
        "safeyolo-tls-identity": "proxy/src/tls_identity/Cargo.toml",
        "safeyolo-host-platform": "proxy/src/host_platform/Cargo.toml",
        "safeyolo-admin-api": "proxy/src/admin_api/Cargo.toml",
        "safeyolo-http-proxy": "proxy/src/http_proxy/Cargo.toml",
        "safeyolo-coord-runtime": "proxy/src/coord_runtime/Cargo.toml",
        "safeyolo-host-lifecycle": "proxy/src/host_lifecycle_runtime/Cargo.toml",
        "safeyolo-jobs-signals": "proxy/src/jobs_signals_runtime/Cargo.toml",
        "safeyolo-proxy-app": "proxy/src/proxy_app/Cargo.toml",
        "safeyolo-cli-commands": "proxy/src/cli_commands/Cargo.toml",
    }
    for name in before.keys() ^ after.keys():
        manifest = owners.get(name)
        if manifest is None or manifest not in paths or "proxy/Cargo.toml" not in paths:
            raise ValueError(f"changed local Cargo root needs an explicit owner: {name}")
        for revision, closures in ((base, before), (head, after)):
            workspace = tomllib.loads(read_git_text(Path.cwd(), revision, "proxy/Cargo.toml"))["workspace"]
            member = str(Path(manifest).parent.relative_to("proxy")) in workspace["members"]
            if member != (name in closures):
                raise ValueError(f"incomplete Cargo lock for owned root: {name}")
            if member:
                package = tomllib.loads(read_git_text(Path.cwd(), revision, manifest))["package"]
                if package["name"] != name:
                    raise ValueError(f"Cargo lock root differs from its manifest owner: {name}")


def changed_proxy_dependencies(base: str, head: str, event: str, paths: list[str]) -> list[str]:
    if event == "pull_request":
        base = subprocess.check_output(["git", "merge-base", base, head], text=True).strip()
    before, after = [locked_dependency_closures(read_git_text(Path.cwd(), ref, "proxy/Cargo.lock"))
                     for ref in (base, head)]
    if before.keys() != after.keys():
        check_changed_lock_roots(before, after, base, head, paths)
    return sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))


def is_general_test_input(path: str) -> bool:
    """Identify the general test, packaging, lint and workflow consumers."""
    name = Path(path)
    return not path.startswith(("proxy/", "host-executor/", "jobs/", "vm/", "guest/command/", ".cargo/")) and (
        path in GENERAL_TEST_FILES or path in ASSURANCE_CODE_INPUTS
        or (path.startswith(GENERAL_TEST_PREFIXES) and not path.startswith(("tools/site/", "tools/assurance/")))
        or (name.parent == Path("tests") and name.name.startswith("test_") and name.suffix == ".py")
        or (name.parent == Path(".github/workflows") and name.suffix == ".yml"
            and name.stem in GENERAL_WORKFLOWS)
        or path.startswith(("tests/blackbox/", "scripts/devstack_storage/"))
    )


def general_addon_tests_for_path(path: str) -> set[str]:
    """Match the retained quick suites to changed tests and their shared inputs."""
    groups = {name for name, tests in GENERAL_ADDON_TESTS.items() if path in tests}
    if path == "tools/publish_nightly_host.py" or path in PROXY_PERF_INPUTS:
        groups.add("workflow_tests")
    if path in PACKAGE_TEST_INPUTS:
        groups.update(("package_tests", "workflow_tests"))
    if path.startswith("tests/blackbox/"):
        groups.update(("harness_tests", "workflow_tests"))
    if (Path(path).parent == Path(".github/workflows") and Path(path).suffix == ".yml"
            and Path(path).stem in GENERAL_WORKFLOWS and path != ".github/workflows/ci.yml"):
        groups.add("workflow_tests")
    return groups


def is_commander_client_input(path: str) -> bool:
    """Match inputs owned by the Android/Windows builds in commander.yml."""
    name = Path(path)
    if path == ".github/workflows/commander.yml":
        return True
    if path.startswith("command-centre/android/"):
        return path.removeprefix("command-centre/android/") in {
            ".gitignore", "README.md", "settings.gradle", "gradle.properties", "app/build.gradle",
            "app/src/main/AndroidManifest.xml",
        } or (path.startswith("command-centre/android/app/src/main/java/") and name.suffix == ".java"
              or path.startswith("command-centre/android/app/src/main/res/") and name.suffix in {".xml", ".png"})
    return path.startswith("command-centre/windows/") and (
        name.parent == Path("command-centre/windows") and name.suffix == ".cs"
        or path.removeprefix("command-centre/windows/") in {
            ".gitignore", "README.md", "Commander.csproj", "Resources/AppIcon.ico", "Resources/TrayIcon.ico",
        }
    )


def changed_assurance_fields(paths: list[str], base: str, head: str, event: str) -> list[str]:
    """Classify the snapshot as Git data; never import candidate controls."""
    if ASSURANCE_SNAPSHOT not in paths:
        return []
    if event == "pull_request":
        base = subprocess.check_output(["git", "merge-base", base, head], text=True).strip()
    snapshots = []
    for revision in (base, head):
        entry = subprocess.check_output(
            ["git", "ls-tree", "-z", revision, "--", ASSURANCE_SNAPSHOT], text=True,
        )
        if not entry.startswith(("100644 blob ", "100755 blob ")):
            raise ValueError(f"assurance snapshot must be a regular Git file at {revision}")
        snapshot = json.loads(read_git_text(Path.cwd(), revision, ASSURANCE_SNAPSHOT))
        if not isinstance(snapshot, dict) or set(snapshot) != ASSURANCE_SNAPSHOT_FIELDS:
            raise ValueError("unclassified assurance snapshot fields; identify their consumers before retrying")
        snapshots.append(snapshot)
    before, after = snapshots
    return sorted(key for key in ASSURANCE_SNAPSHOT_FIELDS if before[key] != after[key])


def select(paths: list[str], *, assurance_fields: list[str] | None = None) -> dict[str, bool]:
    """Select known consumers and reject a path whose impact is unclassified."""
    selected = dict.fromkeys(CHECKS, False)
    addon_tests = set()
    for path in paths:
        if "\n" in path or "\r" in path:
            raise ValueError(f"unclassified CI input {path!r}; changed-path records require one line per path")
        if path == ASSURANCE_SNAPSHOT:
            if assurance_fields is None:
                raise ValueError("assurance snapshot requires a complete field comparison")
            # The independent assurance workflows consume this record. General
            # CLI, package, harness, lint and site checks do not read its fields.
            continue
        if path in RUNTIME_INTEGRATION_INPUTS:
            selected["lint"] = True
            continue
        if path in DISPATCH_PYTHON_TEST_INPUTS:
            # These retained oracles have direct generation and command tests.
            # They do not consume installer or blackbox-harness fixtures.
            selected.update(lint=True, dispatch_tests=True)
            continue
        if (path.startswith("cli/src/safeyolo/agent_context/skills/") and path.endswith(".md")) or path.startswith("tests/proxy_contracts/fixtures/"):
            # Guidance uses documentation checks. Native fixture consumers keep
            # their existing native selection rather than general runner tests.
            selected["lint"] = True
            continue
        groups = general_addon_tests_for_path(path)
        if groups and path not in NATIVE_INPUT_TESTS and path not in PUBLICATION_WORKFLOW_INPUTS:
            addon_tests.update(groups)
            selected["lint"] = True
            continue
        if path in CLI_SHELL_CONTRACTS:
            selected.update(cli=True, lint=True, shell_contract_tests=True)
            continue
        if path in FOCUSED_NATIVE_CONTRACTS or path in PROJECT_CONTRACTS or path in CIRCUIT_CONTRACTS or path in CLUSTERFUZZLITE_INPUTS or (
            path.endswith("_fuzzer.py") and Path(path).parent == Path("fuzz")
        ) or path in COMMAND_CENTRE_INPUTS or path in NESTED_LINUX_INPUTS or is_commander_client_input(path):
            # Separate workflows and documented acceptance lanes own runtime
            # checks. General lint must not request unrelated Rust producers.
            selected["lint"] = True
            continue
        if path in NATIVE_INPUT_TESTS:
            selected["native_input_tests"] = True
            selected["lint"] = True
            if path == GUEST_INPUT_WORKFLOW:
                addon_tests.update(("package_tests", "workflow_tests"))
            continue
        if path in EMBEDDED_PROXY_INPUTS:
            selected.update(dict.fromkeys(GENERAL_CHECKS, True))
            continue
        if path in CODEQL_INPUTS:
            selected["codeql_tests"] = True
            selected["lint"] = True
            continue
        if path.startswith("website/") or path in SITE_TOOL_INPUTS or path in PUBLICATION_WORKFLOW_INPUTS:
            selected["site"] = True
            continue
        if path.startswith("site/") or path in HOST_TEXT_RESEARCH_INPUTS:
            continue
        if path.startswith("docs/") or path in (
            "README.md", "SECURITY.md", "AGENTS.md", "CLAUDE.md", "tests/README.md",
        ) or path in AGENT_INSTRUCTION_INPUTS or path in ACCEPTANCE_GRAPH_INPUTS:
            selected["lint"] = True
        elif (path in {"proxy/coord/Cargo.toml", "guest/command/check-ci.sh"}
              or (is_native_input(path) and path.startswith("proxy/") and path.endswith(".rs"))
              or path.startswith("jobs/hyperlight-host/")):
            # Native jobs own compiled contracts and core-control proof. The
            # retained general Python suites still run on schedule and dispatch.
            selected["lint"] = True
        elif is_native_input(path) or is_general_test_input(path):
            # Keep checking later paths: known shared coverage cannot clear an
            # unclassified path in the same complete diff.
            selected.update(dict.fromkeys(GENERAL_CHECKS, True))
        else:
            raise ValueError(f"unclassified CI input {path!r}; identify its consumers before retrying")
    if addon_tests and not selected["addons"]:
        selected.update(addons=True, focused_addons=True)
        selected.update({name: name in addon_tests for name in GENERAL_ADDON_TESTS})
    return selected


def classify_native_inputs(paths: list[str], base: str, head: str, event: str) -> tuple[list[str], dict, list[str] | None]:
    native_paths = [path for path in paths if is_native_input(path)]
    workflow_checks = focused_native_checks(native_paths, head)
    if COORD_POLICY_FIXTURES.intersection(native_paths):
        workflow_checks.update(rust=True, coord_policy_tests=True)
    if any(path in COORD_POLICY_INPUTS or path.startswith(("proxy/src/coord_rooms/work/", "proxy/src/coord_rooms/signals/"))
           for path in native_paths):
        workflow_checks.update(rust=True, coord_policy_tests=True)
    native_paths = [path for path in native_paths if path not in COORD_POLICY_FIXTURES
                    and path != POLICY_ACCOUNTING_DIRECTORY + "policy_accounting.md"]
    if any(path in {"proxy/src/jobs/scheduled.rs", "proxy/src/host_lifecycle/scheduled.rs",
                    "proxy/src/agent_api/lifecycle.rs",
                    "tests/proxy_contracts/fixtures/policy_accounting/test_scheduler_policy.py"}
           or path.startswith(("proxy/src/jobs/scheduled/", "proxy/src/host_lifecycle/scheduled/"))
           for path in native_paths):
        workflow_checks.update(rust=True, runtime_private_tests=True, scheduler_accounting=True)
    workflow_checks.update({flag: True for path in native_paths for flag in RUNTIME_SHARED_TEST_INPUTS.get(path, ())})
    if runtime_integration_targets(native_paths):
        workflow_checks["runtime_integration_tests"] = True
    native_paths = [path for path in native_paths
                    if path != DELEGATED_EXPIRY_TEST and path not in RUNTIME_PRIVATE_TEST_INPUTS
                    and path not in RUNTIME_INTEGRATION_INPUTS
                    and not private_component_test(path)]
    changed_dependencies = None
    if PROXY_LIBRARY_TEST_INPUTS.intersection(native_paths):
        native_paths = [path for path in native_paths if path not in PROXY_LIBRARY_TEST_INPUTS]
        workflow_checks.update(dict.fromkeys(("policy", "proxy_dependency_tests", "macos"), True))
    if "proxy/Cargo.lock" in native_paths:
        try:
            changed_dependencies = changed_proxy_dependencies(base, head, event, paths)
        except (ValueError, KeyError, TypeError) as error:
            raise ValueError(f"invalid Cargo dependency comparison: {error}") from error
        for flag in ("cli_commands_tests", "host_component_tests", "observations_tests", "traffic_view_tests", "credentials_tests", "tls_identity_tests", "host_platform_tests", "admin_api_tests", "http_proxy_tests", "coord_runtime_tests", "host_lifecycle_tests", "jobs_signals_tests", "proxy_app_tests"):
            if FOCUSED_COMPONENTS[flag][0] in changed_dependencies:
                workflow_checks.update({flag: True, "component_tests": True})
        if (not changed_dependencies or (
            "safeyolo-proxy-runtime" in changed_dependencies
            and set(changed_dependencies) <= {"safeyolo-proxy", "safeyolo-proxy-runtime", "safeyolo-coord-runtime", "safeyolo-host-lifecycle", "safeyolo-jobs-signals", "safeyolo-cli-commands", "safeyolo-host", "safeyolo-observations", "safeyolo-traffic-view", "safeyolo-credentials", "safeyolo-tls-identity", "safeyolo-host-platform", "safeyolo-admin-api", "safeyolo-http-proxy", "safeyolo-proxy-app"}
        )):
            native_paths.remove("proxy/Cargo.lock")
            if changed_dependencies:
                workflow_checks.update(dict.fromkeys(("policy", "policy_tests", "policy_matching_tests",
                                                       "circuit_tests", "proxy_dependency_tests", "macos"), True))
    if ".github/workflows/proxy-rust.yml" in native_paths:
        workflow_checks.update(native_workflow_checks(base, head, event))
        native_paths.remove(".github/workflows/proxy-rust.yml")
    return native_paths, workflow_checks, changed_dependencies


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--event", required=True)
    parser.add_argument("--base", default="")
    parser.add_argument("--head", default="HEAD")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--native-paths", type=Path,
                        help="Write only classified native inputs for the native selector")
    args = parser.parse_args()
    paths: list[str] = []
    assurance_fields: list[str] = []
    if args.event in ("schedule", "workflow_dispatch"):
        result = dict.fromkeys(CHECKS, True)
        reason = "explicit full integration trigger"
    elif args.event in ("push", "pull_request"):
        if not args.base or set(args.base) == {"0"}:
            parser.exit(1, "Cannot select CI checks: missing comparison base for a change-triggered run.\n")
        revisions = [f"{args.base}...{args.head}"] if args.event == "pull_request" else [args.base, args.head]
        comparison = subprocess.run(
            ["git", "diff", "--no-renames", "--name-only", "-z", *revisions],
            capture_output=True, check=False,
        )
        if comparison.returncode != 0:
            detail = comparison.stderr.decode("utf-8", errors="replace").strip()[:1000]
            parser.exit(1, f"Cannot select CI checks: cannot read the complete candidate diff "
                          f"from {args.base!r} to {args.head!r}: {detail}\n")
        if comparison.stdout and not comparison.stdout.endswith(b"\0"):
            parser.exit(1, "Cannot select CI checks: incomplete changed-path records.\n")
        paths = comparison.stdout.decode("utf-8", errors="surrogateescape").split("\0")[:-1]
        try:
            assurance_fields = changed_assurance_fields(paths, args.base, args.head, args.event)
            result = select(paths, assurance_fields=assurance_fields)
            if ".github/workflows/ci.yml" in paths and ci_input_proof_moved(args.base, args.head, args.event):
                result = select([path for path in paths if path != ".github/workflows/ci.yml"],
                                assurance_fields=assurance_fields)
                result.update(lint=True, native_input_tests=True)
        except (ValueError, subprocess.SubprocessError) as error:
            parser.exit(1, f"Cannot select CI checks: {error}.\n")
        reason = "complete candidate diff"
    else:
        parser.exit(1, f"Cannot select CI checks: unsupported event {args.event!r}.\n")
    native_paths = [path for path in paths if is_native_input(path)]
    workflow_checks, changed_dependencies = {}, None
    if args.native_paths:
        try:
            native_paths, workflow_checks, changed_dependencies = classify_native_inputs(paths, args.base, args.head, args.event)
        except ValueError as error:
            parser.exit(1, f"Cannot select native checks: {error}.\n")
    if args.native_paths:
        args.native_paths.write_text("".join(f"{path}\n" for path in native_paths),
                                     encoding="utf-8", errors="surrogateescape")
    with args.output.open("a", encoding="utf-8") as output:
        for name, enabled in result.items():
            output.write(f"{name}={str(enabled).lower()}\n")
    print(json.dumps({"reason": reason, "changed_paths": len(paths),
                      "assurance_snapshot_fields": assurance_fields,
                      "native_paths": len(native_paths), "checks": result,
                      "native_workflow_changed": ".github/workflows/proxy-rust.yml" in paths,
                      "ci_workflow_changed": ".github/workflows/ci.yml" in paths,
                      "proxy_dependency_comparison": {"base": args.base, "head": args.head,
                                                      "changed_packages": changed_dependencies},
                      "runtime_test_targets": runtime_integration_targets(paths),
                      "native_workflow_checks": workflow_checks}, sort_keys=True))


if __name__ == "__main__":
    main()
