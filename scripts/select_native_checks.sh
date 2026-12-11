#!/usr/bin/env bash
# Select native consumers from a complete, classified candidate diff.
set -e

full_selection() {
  for check in rust guest macos linux executor policy_tests coord_tests project_tests project_launch_tests; do echo "$check=true" >> "$GITHUB_OUTPUT"; done
}
fail_selection() {
  echo "Cannot select native checks: $*" >&2
  exit 1
}
if [ -z "$BASE" ] || [ "$BASE" = "0000000000000000000000000000000000000000" ]; then
  fail_selection 'missing comparison base for a change-triggered run'
fi
revisions=("$BASE" HEAD)
if [ "$EVENT" = pull_request ]; then revisions=("$BASE...HEAD"); fi
# --no-renames retains both old and new consumers for a moved file.
if ! git diff --no-renames --name-only "${revisions[@]}" > "$RUNNER_TEMP/changed-paths"; then
  fail_selection 'cannot read the complete candidate diff'
fi
if [ ! -s "$RUNNER_TEMP/changed-paths" ]; then exit 0; fi
# Validate every path before setting producer outputs. A known shared input
# cannot clear an unclassified input elsewhere in the same diff.
while IFS= read -r path; do
  case "$path" in
    .cargo/*|rust-toolchain|rust-toolchain.toml|proxy/rust-toolchain.toml|scripts/rust_build_identity.rs|scripts/cargo_with_space.sh|scripts/select_ci_checks.py|scripts/select_native_checks.sh|scripts/select_blackbox_artifacts.py|tools/review_evidence.py|.github/workflows/ci.yml|.github/workflows/proxy-rust.yml|.github/workflows/guest-test-inputs.yml) ;;
    .github/workflows/codeql.yml|.github/codeql/codeql-config.yml|.github/codeql/local-bundle.json|scripts/select_codeql_checks.py|scripts/check_codeql.py|tests/test_codeql_selection.py|tests/test_check_codeql.py) ;;
    proxy/*|host-executor/*|guest/command/*|jobs/*|vm/*|site/*|website/*|docs/*|README.md|SECURITY.md|AGENTS.md|LICENSE|cli/tests/*|tests/proxy_contracts/*|tests/blackbox/*|tests/reference/safeyolo/*|tests/test_*|cli/src/safeyolo/agent_context/skills/safeyolo/scripts/host-operation.py|scripts/build_host_executor.py|scripts/build_host_packages.py|scripts/build_hyperlight_jobs.py|scripts/build_guest_command.sh|scripts/install_native*|scripts/rust_cache_command.sh|scripts/prune_ci_cargo_cache.py|scripts/cargo_cache_source_times.py|.github/workflows/dispatch-publication.yml|.github/workflows/pages.yml) ;;
    cli/src/safeyolo/agent_context/skills/safeyolo/references/graph/accept-safeyolo.yaml) ;;
    # These inputs belong to the Python checks and contain no native source.
    pyproject.toml|uv.lock|ruff.toml|.pre-commit-config.yaml) ;;
    *) fail_selection "unclassified native input '$path'; identify its consumers before retrying" ;;
  esac
done < "$RUNNER_TEMP/changed-paths"
if [ -n "$path" ]; then fail_selection 'incomplete changed-path records'; fi
policy_only=true
coord_only=true
project_only=true
project_source=false
storage_components_only=true
storage_callers=false
native_paths=false
while IFS= read -r path; do
  case "$path" in
    */Cargo.toml|*/Cargo.lock|.cargo/*|rust-toolchain*|proxy/rust-toolchain.toml|scripts/rust_build_identity.rs|scripts/cargo_with_space.sh|scripts/select_ci_checks.py|scripts/select_native_checks.sh|scripts/select_blackbox_artifacts.py|tools/review_evidence.py|.github/workflows/ci.yml|.github/workflows/proxy-rust.yml|.github/workflows/guest-test-inputs.yml)
      full_selection; exit 0 ;;
  esac
  # Site and CodeQL inputs have separate consumers. The general CI
  # selector remains a shared input and keeps the full fallback.
  case "$path" in
    website/*|site/*) continue ;;
    .github/workflows/codeql.yml|.github/codeql/codeql-config.yml|.github/codeql/local-bundle.json|scripts/select_codeql_checks.py|scripts/check_codeql.py|tests/test_codeql_selection.py|tests/test_check_codeql.py) continue ;;
    pyproject.toml|uv.lock|ruff.toml|.pre-commit-config.yaml) continue ;;
  esac
  native_paths=true
  case "$path" in
    proxy/src/policy/budgets.rs|tests/proxy_contracts/test_agent_api_budgets.py|tests/proxy_contracts/test_connect_budgets.py|tests/proxy_contracts/test_operator_budgets.py) ;;
    *) policy_only=false ;;
  esac
  case "$path" in
    proxy/coord-client/*|proxy/coord/*|cli/tests/test_coord_mcp_adapter.py|tests/proxy_contracts/test_work_timeline.py) ;;
    *) coord_only=false ;;
  esac
  case "$path" in
    proxy/src/project/reconciliation.rs) project_source=true ;;
    tests/proxy_contracts/test_native_project_cli.py|tests/proxy_contracts/test_project_reconciliation.py|tests/proxy_contracts/test_project_launch.py) ;;
    *) project_only=false ;;
  esac
  case "$path" in
    proxy/src/flow_store/*|proxy/src/trace/*) storage_callers=true ;;
    proxy/component-tests/flow-store/*|proxy/component-tests/request-trace/*) ;;
    *) storage_components_only=false ;;
  esac
done < "$RUNNER_TEMP/changed-paths"
if [ "$native_paths" = false ]; then exit 0; fi
# A shared edit can broaden compilation without removing affected tests.
if grep -Eq '^(proxy/src/policy/budgets.rs$|tests/proxy_contracts/test_(agent_api_budgets|connect_budgets|operator_budgets).py$)' "$RUNNER_TEMP/changed-paths"; then
  echo 'policy_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
if grep -Eq '^(proxy/coord(-client)?/|cli/tests/test_coord_mcp_adapter.py$|tests/proxy_contracts/test_work_timeline.py$)' "$RUNNER_TEMP/changed-paths"; then
  echo 'coord_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
if grep -Eq '^(proxy/(src/project|project)/|tests/proxy_contracts/test_(native_project_cli|project_reconciliation).py$)' "$RUNNER_TEMP/changed-paths"; then
  echo 'project_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
if grep -Eq '^(proxy/(src/project|project)/|tests/proxy_contracts/test_project_launch.py$)' "$RUNNER_TEMP/changed-paths"; then
  echo 'project_launch_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
if [ "$policy_only" = true ]; then echo 'policy=true' >> "$GITHUB_OUTPUT"; exit 0; fi
if [ "$coord_only" = true ]; then echo 'coord=true' >> "$GITHUB_OUTPUT"; exit 0; fi
if [ "$project_only" = true ]; then
  echo 'project=true' >> "$GITHUB_OUTPUT"
  echo "project_source=$project_source" >> "$GITHUB_OUTPUT"
  exit 0
fi
if [ "$storage_components_only" = true ]; then
  echo 'storage_components_only=true' >> "$GITHUB_OUTPUT"
  echo "storage_callers=$storage_callers" >> "$GITHUB_OUTPUT"
  exit 0
fi
# Include the archive's embedded files and its shared build helpers.
if grep -Eq '^(host-executor/|proxy/tests/fixtures/host_execution/|scripts/(build_host_executor\.py|build_host_packages\.py|rust_build_identity\.rs|cargo_with_space\.sh|rust_cache_command\.sh|prune_ci_cargo_cache\.py|cargo_cache_source_times\.py)$|proxy/rust-toolchain\.toml$|cli/src/safeyolo/agent_context/skills/safeyolo/scripts/host-operation\.py$|docs/host-operations\.md$|tests/test_host_executor_archive\.py$|LICENSE$|\.cargo/|rust-toolchain(\.toml)?$|\.github/workflows/(proxy-rust|guest-test-inputs|ci)\.yml$)' "$RUNNER_TEMP/changed-paths"; then
  echo 'executor=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
if grep -Eq '^(tests/blackbox/(installed_guest_proxy_relay\.py|fixtures/relay_h2_client\.go)$|proxy/|host-executor/|jobs/|scripts/build_hyperlight_jobs\.py$|tests/proxy_contracts/|tests/test_proxy_rust_coord_fixture\.py$|scripts/((cargo_with_space|rust_cache_command)\.sh|prune_ci_cargo_cache\.py|cargo_cache_source_times\.py)$|\.github/workflows/(proxy-rust|guest-test-inputs|ci)\.yml$)' "$RUNNER_TEMP/changed-paths"; then
  echo 'rust=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
if grep -Eq '^(tests/blackbox/(installed_guest_proxy_relay\.py|fixtures/relay_h2_client\.go)$|guest/command/|proxy/src/(guest_commands|host_lifecycle)|scripts/(build_guest_command|install_native)|cli/src/safeyolo/(guest-|vm\.py|agent_command_supervisor)|cli/tests/test_(agent_command_supervisor|guest_command_observation|vm_recovery_recipe))' "$RUNNER_TEMP/changed-paths"; then
  echo 'guest=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
if grep -Eq '^(proxy/coord(-client)?/|cli/tests/test_coord_mcp_adapter.py$|tests/proxy_contracts/test_work_timeline.py$|host-executor/|jobs/|scripts/(rust_cache_command\.sh|prune_ci_cargo_cache\.py|cargo_cache_source_times\.py)$|\.github/workflows/(proxy-rust|guest-test-inputs|ci)\.yml$|vm/|proxy/src/(jobs|host_platform|host_boot/|desktop_|provider_stream)|tests/reference/safeyolo/(vm|runtime_identity|platform/(darwin|__init__))|cli/tests/test_vm_(control|diagnostics))' "$RUNNER_TEMP/changed-paths"; then
  echo 'macos=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
if grep -Eq '^(proxy/src/(host_platform|host_boot/|desktop_|provider_stream)|tests/reference/safeyolo/(vm|runtime_identity|platform/(linux|__init__)))' "$RUNNER_TEMP/changed-paths"; then
  echo 'linux=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
