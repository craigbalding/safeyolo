#!/usr/bin/env bash
# Select native consumers from a complete, classified candidate diff.
set -e

full_selection() {
  python3 -c 'from scripts.select_ci_checks import FULL_NATIVE_CHECKS; print("".join(f"{name}=true\n" for name in FULL_NATIVE_CHECKS), end="")' >> "$GITHUB_OUTPUT"
}
fail_selection() {
  echo "Cannot select native checks: $*" >&2
  exit 1
}
if [ "$EVENT" = workflow_dispatch ]; then
  if [ "$POLICY_PROXY_ONLY" != true ] || [ "$PACKAGES_ONLY" = true ]; then
    fail_selection 'select policy_proxy_only without packages_only for a scoped proxy build'
  fi
  if [ "$GITHUB_REF" != "refs/heads/$DEFAULT_BRANCH" ]; then
    fail_selection 'policy_proxy_only requires the default branch'
  fi
  if [[ ! "$SOURCE_REVISION" =~ ^[0-9a-f]{40}$ || "$SOURCE_REVISION" != "$GITHUB_SHA" ]]; then
    fail_selection 'source_revision must be the full SHA of the dispatched default-branch head'
  fi
  printf 'policy=true\npolicy_tests=true\n' >> "$GITHUB_OUTPUT"
  exit 0
fi
if [ -z "$BASE" ] || [ "$BASE" = "0000000000000000000000000000000000000000" ]; then
  fail_selection 'missing comparison base for a change-triggered run'
fi
# Share complete-diff validation and explicit ownership with general CI.
# No producer output is written until every changed path is classified.
native_paths="$RUNNER_TEMP/changed-paths"
if ! projection=$(python3 scripts/select_ci_checks.py --event "$EVENT" --base "$BASE" --head HEAD \
    --output /dev/null --native-paths "$native_paths"); then
  fail_selection 'cannot determine complete, classified native inputs'
fi
# Publish flags only after every matcher succeeds. Keep their existing order
# when workflow flags and changed source select the same consumer.
native_output=$GITHUB_OUTPUT
native_output_buffer="$RUNNER_TEMP/native-selection-$$"
: > "$native_output_buffer"
export GITHUB_OUTPUT=$native_output_buffer
finish_native_selection() {
  python3 - "$1" "$native_output_buffer" "$native_output" <<'PY'
import sys
from pathlib import Path

status = int(sys.argv[1])
buffer = Path(sys.argv[2])
try:
    if status == 0:
        with Path(sys.argv[3]).open("a") as output:
            output.write(buffer.read_text())
finally:
    buffer.unlink()
sys.exit(status)
PY
}
trap 'finish_native_selection "$?"' EXIT
python3 -c 'import json, sys; scope=json.load(sys.stdin); print("".join(f"{key}={str(value).lower()}\n" for key,value in scope["native_workflow_checks"].items()), end=""); print("runtime_test_targets=" + json.dumps(scope["runtime_test_targets"])) if scope["runtime_test_targets"] else None' <<< "$projection" >> "$GITHUB_OUTPUT"
if [ ! -s "$native_paths" ]; then
  recheck_workflow=.github/workflows/native-validation-recheck.yml
  if [ "$EVENT" = push ] && [ -f "$recheck_workflow" ]; then
    changed=$(git diff --no-renames --name-only "$BASE" HEAD) || fail_selection 'cannot compare queued validation controls'
    if [ "$changed" = "$recheck_workflow" ]; then echo 'recheck_only_merge=true' >> "$GITHUB_OUTPUT"; fi
  fi
  exit 0
fi
# Credential adapters use the real PTY, gateway and host process contracts.
# The entrypoint, shared dispatcher and launcher retain their broader proof.
process_selected=false
process_requires_macos=false
credential_command_sources='^proxy/src/bin/safeyolo/credential_(commands|guidance)[.]rs$'
if grep -Eq "$credential_command_sources" "$native_paths"; then
  printf '%s\n' 'cli_tests=true' 'host_tests=true' >> "$GITHUB_OUTPUT"
  process_selected=true; process_requires_macos=true
  if grep -Ev "$credential_command_sources" "$native_paths" > "$RUNNER_TEMP/native-without-credential-commands"; then
    native_paths="$RUNNER_TEMP/native-without-credential-commands"
  elif [ "$?" -eq 1 ]; then
    exit 0
  else
    echo 'ERROR: changed-path matcher failed' >&2; exit 2
  fi
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
# Human rendering uses the public CLI and component contracts.
operator_cli_sources='^proxy/operator-output/src/.*[.]rs$'
if grep -Eq "$operator_cli_sources" "$native_paths"; then
  printf '%s\n' 'cli_tests=true' 'operator_cli_component_tests=true' >> "$GITHUB_OUTPUT"
  process_selected=true; process_requires_macos=true
  if grep -Ev "$operator_cli_sources" "$native_paths" > "$RUNNER_TEMP/native-without-cli"; then
    native_paths="$RUNNER_TEMP/native-without-cli"
  elif [ "$?" -eq 1 ]; then
    exit 0
  else
    echo 'ERROR: changed-path matcher failed' >&2; exit 2
  fi
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
# Direct tests of the operator CLI component do not change production inputs.
# Retain the component's ordinary feature and no-default-feature checks.
operator_cli_fixtures='^(proxy/component-tests/operator_cli_(contract|terminal)[.]rs|proxy/src/operator_cli/tests/.*[.]rs|proxy/operator-output/tests/.*[.]rs)$'
if fixture_count=$(grep -Ec "$operator_cli_fixtures" "$native_paths"); then
  printf '%s\n' 'operator_cli_component_tests=true' 'operator_cli_no_default_tests=true' >> "$GITHUB_OUTPUT"
  if grep -Ev "$operator_cli_fixtures" "$native_paths" > "$RUNNER_TEMP/native-without-cli-fixtures"; then
    native_paths="$RUNNER_TEMP/native-without-cli-fixtures"
  elif [ "$?" -eq 1 ]; then
    if [ "$EVENT" = push ] &&
      python3 -c 'import json, sys; sys.exit(json.load(sys.stdin)["changed_paths"] != int(sys.argv[1]))' \
        "$fixture_count" <<< "$projection"; then
      echo 'operator_cli_fixture_only_merge=true' >> "$GITHUB_OUTPUT"
    fi
    exit 0
  else
    echo 'ERROR: changed-path matcher failed' >&2; exit 2
  fi
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
# Public process journeys consume qualified runtime executables. Their changed
# assertions must run again; an old test result cannot qualify the candidate.
while IFS= read -r path; do
  case "$path" in
    tests/proxy_contracts/test_native_oauth_refresh.py)
      echo 'gateway_refresh_tests=true' >> "$GITHUB_OUTPUT"; process_selected=true ;;
    tests/proxy_contracts/test_native_human_cli.py|tests/proxy_contracts/test_native_help.py)
      echo 'cli_tests=true' >> "$GITHUB_OUTPUT"; process_selected=true; process_requires_macos=true ;;
    tests/proxy_contracts/test_native_host_cli.py|tests/proxy_contracts/test_offline_recovery.py)
      echo 'host_tests=true' >> "$GITHUB_OUTPUT"; process_selected=true; process_requires_macos=true ;;
    tests/proxy_contracts/test_native_host_journeys.py)
      echo 'host_journey_tests=true' >> "$GITHUB_OUTPUT"; process_selected=true; process_requires_macos=true ;;
    tests/proxy_contracts/test_native_desktop.py|tests/proxy_contracts/test_native_desktop_approvals.py|tests/proxy_contracts/test_native_desktop_delegation.py|tests/proxy_contracts/test_native_desktop_optional.py|tests/proxy_contracts/test_native_web_publication.py|tests/proxy_contracts/test_native_agent_lifecycle.py|tests/fixtures/agent-lifecycle-runsc.sh|tests/proxy_contracts/desktop_transport.py|tests/proxy_contracts/desktop.py|tests/fixtures/desktop-runsc.sh)
      echo 'desktop_tests=true' >> "$GITHUB_OUTPUT"; process_selected=true ;;
  esac
done < "$native_paths"
if [ "$process_selected" = true ]; then
  if grep -Ev '^tests/proxy_contracts/(test_native_(human_cli|help|host_cli|host_journeys|desktop|desktop_approvals|desktop_delegation|desktop_optional|web_publication|agent_lifecycle|oauth_refresh)|test_offline_recovery|desktop_transport|desktop)[.]py$|^tests/fixtures/(desktop-runsc|agent-lifecycle-runsc)[.]sh$' "$native_paths" > "$RUNNER_TEMP/native-without-process-tests"; then
    native_paths="$RUNNER_TEMP/native-without-process-tests"
  elif [ "$?" -eq 1 ]; then
    if [ "$EVENT" = push ] && [ "$fixture_count" = 0 ] &&
      python3 -c 'import json, sys; scope = json.load(sys.stdin); sys.exit(scope["changed_paths"] != scope["native_paths"])' <<< "$projection"; then
      if [ "$process_requires_macos" = true ]; then
        echo 'process_only_merge=linux-macos' >> "$GITHUB_OUTPUT"
      else
        echo 'process_only_merge=linux' >> "$GITHUB_OUTPUT"
      fi
    fi
    exit 0
  else
    echo 'ERROR: changed-path matcher failed' >&2; exit 2
  fi
fi
# The guest command tests compile their own Cargo project. Host artifact and
# integration selections still use the separate guest and rust outputs.
if grep -Eq '^(guest/command/|[.]cargo/|rust-toolchain([.]toml)?$|proxy/rust-toolchain[.]toml$|scripts/(cargo_with_space[.]sh|rust_build_identity[.]rs)$)' "$native_paths"; then
  echo 'guest_command_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
# These files are reachable only through the Linux gateway's cfg(test) module.
if gateway_tests=$(grep -Ec '^proxy/src/host_execution/gateway/(tests|task_action_tests)[.]rs$' "$native_paths"); then
  echo 'gateway_tests=true' >> "$GITHUB_OUTPUT"
  if [ "$gateway_tests" = "$(grep -c '^' "$native_paths")" ]; then
    if [ "$EVENT" = push ] &&
      python3 -c 'import json, sys; sys.exit(json.load(sys.stdin)["changed_paths"] != int(sys.argv[1]))' \
        "$gateway_tests" <<< "$projection"; then
      echo 'gateway_tests_only_merge=true' >> "$GITHUB_OUTPUT"
    fi
    exit 0
  fi
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
# This example verifies local OCI archives. It is not part of an installed guest.
guest_verifier=false
if grep -Fxq 'proxy/examples/verify_guest_oci.rs' "$native_paths"; then
  echo 'guest_verifier=true' >> "$GITHUB_OUTPUT"
  guest_verifier=true
  if [ "$EVENT" = push ] &&
    python3 -c 'import json, sys; sys.exit(json.load(sys.stdin)["changed_paths"] != 1)' <<< "$projection"; then
    echo 'guest_verifier_only_merge=true' >> "$GITHUB_OUTPUT"
  fi
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
# The adapter owns a standalone Cargo graph. Check both platform backends
# when its source, job protocol, bundle recipe or shared build inputs change.
hyperlight_inputs='^(jobs/|proxy/src/(jobs([.]rs$|/)|host_package[.]rs$)|'
hyperlight_inputs+='scripts/(build_hyperlight_jobs[.]py|build_host_packages[.]sh|cargo_with_space[.]sh|native_package[.]sh)$|'
hyperlight_inputs+='[.]cargo/|rust-toolchain([.]toml)?$|proxy/rust-toolchain[.]toml$|'
hyperlight_inputs+='[.]github/workflows/(hyperlight-adapter|guest-test-inputs)[.]yml$)'
hyperlight=false
if grep -Eq "$hyperlight_inputs" "$native_paths"; then
  echo 'hyperlight=true' >> "$GITHUB_OUTPUT"
  hyperlight=true
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
# The adapter and verifier each have their own checks. Route the other
# changes through their existing native consumers.
if grep -Ev '^jobs/hyperlight-host/|^[.]github/workflows/hyperlight-adapter[.]yml$|^proxy/examples/verify_guest_oci[.]rs$' "$native_paths" > "$RUNNER_TEMP/native-callers"; then
  native_paths="$RUNNER_TEMP/native-callers"
elif [ "$?" -eq 1 ]; then
  exit 0
else
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
# Include the archive's embedded files and its shared build helpers.
if grep -Eq '^(host-executor/|proxy/tests/fixtures/host_execution/|scripts/(build_host_executor\.py|build_host_packages\.py|native_package\.sh|rust_build_identity\.rs|cargo_with_space\.sh|rust_cache_command\.sh|prune_ci_cargo_cache\.py|cargo_cache_source_times\.py)$|proxy/rust-toolchain\.toml$|cli/src/safeyolo/agent_context/skills/safeyolo/scripts/host-operation\.py$|docs/host-operations\.md$|tests/test_host_executor_archive\.py$|LICENSE$|\.cargo/|rust-toolchain(\.toml)?$|\.github/workflows/host-executor\.yml$)' "$native_paths"; then
  echo 'executor=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
# Circuit witnesses also run when a known shared change selects the full build.
circuit_paths='proxy/src/circuits/|proxy/src/policy/circuit_settings\.rs$|tests/proxy_contracts/test_(circuit_(bypass|completion|failure_recovery|reload)|operator_circuits)\.py$'
circuit_unit_paths='proxy/src/circuits/|proxy/component-tests/circuits/|proxy/tests/circuit_nonfinite_source\.json$'
if grep -Eq "^($circuit_paths)" "$native_paths"; then
  echo 'circuit_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
if grep -Eq "^($circuit_unit_paths)" "$native_paths"; then
  echo 'circuit_unit_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
# Match test fixtures that use the same host CLI and proxy.
# Reconciliation also needs the existing scoped Coord inputs.
matching_fixtures='tests/proxy_contracts/test_(native_network_policy|gateway_scope)[.]py'
project_fixtures='tests/proxy_contracts/test_(native_project_cli|project_reconciliation|project_adoption|project_lifecycle)[.]py'
if grep -Eq "^($matching_fixtures)$" "$native_paths"; then
  echo 'policy_matching_tests=true' >> "$GITHUB_OUTPUT"
  if grep -Eqv "^($matching_fixtures|$project_fixtures)$" "$native_paths"; then
    : # Keep the existing rules for product changes and other consumers.
  elif [ "$?" -eq 1 ]; then
    if grep -Eq "^($project_fixtures)$" "$native_paths"; then
      printf '%s\n' 'project=true' 'project_source=false' 'project_tests=true' >> "$GITHUB_OUTPUT"
      if grep -Fxq 'tests/proxy_contracts/test_project_reconciliation.py' "$native_paths"; then echo 'project_coord_tests=true' >> "$GITHUB_OUTPUT"; fi
    elif [ "$?" -eq 1 ]; then
      echo 'policy=true' >> "$GITHUB_OUTPUT"
    else
      fail_selection 'cannot classify project test inputs'
    fi
    exit 0
  else
    fail_selection 'cannot classify policy test inputs'
  fi
elif [ "$?" -ne 1 ]; then
  fail_selection 'cannot classify policy test inputs'
fi
policy_paths='proxy/src/policy/(budgets|evaluation|error|matching|values)\.rs$|proxy/src/policy\.rs$|tests/proxy_contracts/test_(agent_api_budgets|connect_budgets|operator_budgets)\.py$'
policy_unit_paths='proxy/src/policy/(budgets|contracts|evaluation|error|matching|values|tests)\.rs$'
coord_source_paths='proxy/coord(-client)?/'
coord_paths="$coord_source_paths|cli/tests/test_coord_mcp_adapter\.py$|tests/proxy_contracts/test_work_timeline\.py$"
# The timeline suite runs on Linux. A workflow change can select other
# witnesses even when the timeline file is the only native source input.
if [[ $(<"$native_paths") == 'tests/proxy_contracts/test_work_timeline.py' ]] &&
  python3 -c 'import json, sys; sys.exit(bool(json.load(sys.stdin)["native_workflow_checks"]))' <<< "$projection"; then
  echo 'coord_timeline_only=true' >> "$GITHUB_OUTPUT"
fi
if grep -Eq '^(proxy/(src/project|project)/|tests/proxy_contracts/test_project_reconciliation[.]py$)' "$native_paths"; then
  echo 'project_coord_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
focused_controls=true
policy_selected=false
policy_source=false
coord_selected=false
coord_source=false
project_only=true
project_source=false
storage_components_only=true
storage_callers=false
if grep -Eq '^(proxy/src/policy/matching[.]rs|tests/proxy_contracts/test_(native_network_policy|gateway_scope)[.]py)$' "$native_paths"; then
  echo 'policy_matching_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
while IFS= read -r path; do
  case "$path" in
    .github/workflows/host-executor.yml) continue ;;
    proxy/coord/Cargo.toml) ;;
    */Cargo.toml|*/Cargo.lock|.cargo/*|rust-toolchain*|proxy/rust-toolchain.toml|scripts/rust_build_identity.rs|scripts/cargo_with_space.sh|scripts/native_package.sh|.github/workflows/proxy-rust.yml|.github/workflows/guest-test-inputs.yml)
      full_selection; exit 0 ;;
  esac
  if [[ "$path" =~ ^($policy_paths|$policy_unit_paths|$circuit_paths|$circuit_unit_paths|$matching_fixtures$) ]]; then
    policy_selected=true
  elif [[ "$path" =~ ^($coord_paths) ]]; then
    coord_selected=true
    if [[ "$path" =~ ^$coord_source_paths ]]; then coord_source=true; fi
  else
    focused_controls=false
  fi
  case "$path" in
    proxy/src/policy/contracts.rs|proxy/src/policy/error.rs|proxy/src/policy/values.rs) focused_controls=false ;;
  esac
  case "$path" in
    proxy/src/policy/budgets.rs|proxy/src/policy/evaluation.rs|proxy/src/policy/matching.rs|proxy/src/policy/circuit_settings.rs|proxy/src/circuits/*) policy_source=true ;;
  esac
  case "$path" in
    proxy/src/project/reconciliation.rs|proxy/src/project/contributions.rs|proxy/project/src/*) project_source=true ;;
    tests/proxy_contracts/test_native_project_cli.py|tests/proxy_contracts/test_project_reconciliation.py|tests/proxy_contracts/test_project_launch.py|tests/proxy_contracts/test_project_adoption.py|tests/proxy_contracts/test_project_lifecycle.py) ;;
    *) project_only=false ;;
  esac
  case "$path" in
    proxy/src/flow_store/*|proxy/src/trace/*|tests/proxy_contracts/test_native_flow_lookup.py) storage_callers=true ;;
    proxy/component-tests/flow-store/*|proxy/component-tests/request-trace/*) ;;
    *) storage_components_only=false ;;
  esac
done < "$native_paths"
# A shared edit can broaden compilation without removing affected tests.
if grep -Eq "^($policy_unit_paths)" "$native_paths"; then
  echo 'policy_unit_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
if grep -Eq "^($policy_paths)" "$native_paths"; then
  echo 'policy_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
if grep -Eq "^($coord_paths)" "$native_paths"; then
  echo 'coord_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
if grep -Eq '^(proxy/(src/project|project)/|tests/proxy_contracts/test_(native_project_cli|project_reconciliation|project_adoption|project_lifecycle).py$)' "$native_paths"; then
  echo 'project_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
if grep -Eq '^(proxy/(src/project|project)/|tests/proxy_contracts/test_project_launch.py$)' "$native_paths"; then
  echo 'project_launch_tests=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2; exit 2
fi
if [ "$focused_controls" = true ]; then
  if [ "$policy_selected" = true ]; then echo 'policy=true' >> "$GITHUB_OUTPUT"; fi
  if [ "$policy_source" = true ] && [ "$coord_selected" = false ]; then
    echo 'policy_source=true' >> "$GITHUB_OUTPUT"
  fi
  if [ "$coord_selected" = true ]; then echo 'coord=true' >> "$GITHUB_OUTPUT"; fi
  if [ "$coord_source" = true ]; then echo 'coord_source=true' >> "$GITHUB_OUTPUT"; fi
  # A non-native caller or workflow can need the installed merge smoke even
  # when the native projection selects only the focused policy job.
  if [ "$EVENT" = push ] && [ "$policy_selected" = true ] && [ "$coord_selected" = false ] &&
    [ "$hyperlight" = false ] && [ "$guest_verifier" = false ] && [ "$fixture_count" = 0 ] && [ "$process_selected" = false ] &&
    python3 -c 'import json, sys; scope = json.load(sys.stdin); sys.exit(scope["changed_paths"] != scope["native_paths"])' <<< "$projection"; then
    echo 'policy_only_merge=true' >> "$GITHUB_OUTPUT"
  fi
  exit 0
fi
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
if grep -Eq '^(install\.sh$|contrib/(codex-command|safeyolo-coord-mcp-launcher)\.sh$|tests/blackbox/(installed_guest_proxy_relay\.py|fixtures/relay_h2_client\.go)$|proxy/|host-executor/|jobs/|scripts/build_hyperlight_jobs\.py$|tests/proxy_contracts/|tests/test_proxy_rust_coord_fixture\.py$|scripts/((cargo_with_space|rust_cache_command|build_host_packages)\.sh|prune_ci_cargo_cache\.py|cargo_cache_source_times\.py|(acquire_runsc|build_runsc|qualify_runsc_host_uds|qualify_runsc_nofollow)\.sh|(check_runsc_sentry|probe_runsc_nofollow)\.py)$|scripts/gvisor/(portforward|host-uds-paths)\.patch$|\.github/workflows/(proxy-rust|guest-test-inputs)\.yml$)' "$native_paths"; then
  echo 'rust=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
if grep -Eq '^(tests/blackbox/(installed_guest_proxy_relay\.py|fixtures/relay_h2_client\.go)$|guest/command/|proxy/src/(host_platform/guest_commands|host_lifecycle)|scripts/(build_guest_command|install_native)|cli/src/safeyolo/(guest-|vm\.py|agent_command_supervisor)|cli/tests/test_(agent_command_supervisor|guest_command_observation|vm_recovery_recipe))' "$native_paths"; then
  echo 'guest=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
if grep -Eq '^(proxy/coord(-client)?/|cli/tests/test_coord_mcp_adapter.py$|tests/proxy_contracts/test_work_timeline.py$|host-executor/|jobs/|scripts/((rust_cache_command|build_host_packages)\.sh|prune_ci_cargo_cache\.py|cargo_cache_source_times\.py)$|\.github/workflows/(proxy-rust|guest-test-inputs)\.yml$|vm/|proxy/src/(jobs|host_platform|host_boot/|desktop_|provider_stream)|tests/reference/safeyolo/(vm|runtime_identity|platform/(darwin|__init__))|cli/tests/test_vm_(control|diagnostics))' "$native_paths"; then
  echo 'macos=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
if grep -Eq '^(proxy/src/(host_platform|host_boot/|desktop_|provider_stream)|tests/reference/safeyolo/(vm|runtime_identity|platform/(linux|__init__)))' "$native_paths"; then
  echo 'linux=true' >> "$GITHUB_OUTPUT"
elif [ "$?" -ne 1 ]; then
  echo 'ERROR: changed-path matcher failed' >&2
  exit 2
fi
