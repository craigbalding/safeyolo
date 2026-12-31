"""Install explicit accounting hooks in a disposable proxy source checkout.

The normal source and production executables do not contain these hooks. File
opens are also observed independently with policy_file_observer.c on Linux.
"""

from __future__ import annotations

import argparse
import re
import shutil
import textwrap
from pathlib import Path

# These migrated functions use an activated policy or live operational state.
# Offline loaders, persistence, watcher and explicit diagnostics have separate
# entry points. Check functions, rather than exempting their parent directories.
AUTHORIZATION_FUNCTIONS = {
    "agent_api/coord.rs": ("principal_id", "bound_current"),
    "agent_api/coord/inventory.rs": ("configured_agents", "read_current"),
    "agent_api/coord/work.rs": ("respond",),
    "agent_api/coord/signals.rs": ("respond",),
    "agent_api/coord/operational.rs": ("reconcile",),
    "agent_api/coord/diagnostics.rs": ("diagnostic_room",),
    "agent_watch.rs": ("recipient_cursor",),
    "policy/delegation.rs": ("active_with_expiry",),
    "grants.rs": ("check_grant_matching",),
    "approvals/pending.rs": ("check_active",),
    "peer_support/authority.rs": ("local_current",),
    "host_agents.rs": ("from_active",),
}
SOURCE_READ = re.compile(
    r"\b(?:Policy|Self)\s*::\s*(?:from_(?:native_)?path\w*|parse\w*|load_\w+)\b"
    r"|\b(?:fs\s*::\s*(?:read\w*|File\s*::\s*open)|File\s*::\s*open)\s*\("
    r"|\.\s*read_to_(?:string|end)\s*\("
    r"|\b(?:parse_toml\w*|parse_document)\s*\("
    r"|\b(?:toml|toml_edit)\s*::\s*(?:from_str|from_slice|de\s*::\s*from_str)\s*\("
    r"|\bDocumentMut\s*::\s*from_str\s*\("
    r"|\.\s*parse\s*::\s*<\s*(?:toml_edit\s*::\s*)?DocumentMut\s*>"
    r"|\bhost_agents\s*::\s*(?:list|list_from|read_document|refresh)\s*\("
    r"|\bmembership\s*::\s*effective\s*\("
)
ACCOUNTING_SOURCES = (
    "lib.rs", "policy.rs", "policy/native.rs", "policy/delegation.rs", "agent_watch.rs",
    "policy/watch.rs", "agent_api/coord.rs", "coord_rooms/inventory.rs",
    "agent_api/coord/inventory.rs", "host_agents.rs", "grants.rs",
    "peer_support/authority.rs", "jobs/scheduled.rs", "peer_support.rs",
    "host_execution.rs", "policy_runtime.rs", "approvals.rs", "approvals/pending.rs",
    "coord_rooms/membership.rs", "coord_rooms/collaboration.rs",
    "approvals/pending/delegation.rs", "agent_api/route_challenges.rs",
    "operator_actions.rs", "agent_api/coord/work.rs", "agent_api/coord/signals.rs",
    "desktop_preview.rs", "operator_actions/host_inspect.rs",
    "agent_api/coord/operational.rs", "agent_api/coord/approval_results.rs",
    "agent_api/coord/diagnostics.rs",
    "agent_api/coord/outbox.rs", "agent_api/coord/federation.rs",
    "coord_rooms/work/automatic.rs", "factory/work.rs",
)

COORD_ASYNC_SCOPES = {
    "agent_api/coord/operational.rs": {"reconcile": "operational_reconcile"},
    "agent_api/coord/diagnostics.rs": {"diagnostic_room": "diagnostic_room"},
    "agent_api/coord/approval_results.rs": {
        "reconcile": "approval_reconcile", "canonical": "approval_canonical",
    },
    "agent_api/coord/outbox.rs": {
        "drain_destination": "outbox_reconcile", "deliver": "outbox_deliver",
    },
    "agent_api/coord.rs": {"send_factory_direction": "factory_direction"},
}


def function_source(source: str, function: str) -> str:
    """Select one rustfmt function; fail if its declaration or boundary moves."""
    entries = list(re.finditer(rf"(?m)^([ \t]*)(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn {function}\b[^{{]*\{{", source))
    assert len(entries) == 1, f"expected one function {function}"
    entry = entries[0]
    end = re.search(rf"(?m)^{entry[1]}\}}", source[entry.end():])
    assert end is not None, f"missing function end: {function}"
    return source[entry.start():entry.end() + end.end()]


def check_authorization_sources(root: Path) -> None:
    """Reject direct loaders in the selected migrated authorization functions."""
    for relative, functions in AUTHORIZATION_FUNCTIONS.items():
        source = (root / "proxy/src" / relative).read_text()
        for function in functions:
            body = function_source(source, function)
            # Comments are guidance, not executable reads. This is a focused
            # spelling check, not a Rust parser or a transitive call graph.
            body = re.sub(r"//[^\n]*", "", body)
            assert not SOURCE_READ.search(body), f"saved-policy loader or direct read in {relative}::{function}"


def instrument(root: Path, *, scheduler: bool = False) -> dict[str, int]:
    """Change only observation points; refuse an already instrumented tree."""
    check_authorization_sources(root)
    library = root / "proxy/src/lib.rs"
    source = library.read_text()
    assert "mod policy_accounting;" not in source, "accounting already installed"
    updates = {library: source.replace("pub mod policy;", "pub mod policy;\npub mod policy_accounting;", 1)}
    assert updates[library] != source, "policy module declaration moved"
    counts = {}
    # These are the saved-policy readers reached by the selected workload,
    # including identity inventory and issued-access validation. The independent
    # file observer detects a new reader even when it has no hook here.
    readers = ACCOUNTING_SOURCES
    if scheduler:
        readers += ("host_lifecycle.rs", "host_lifecycle/scheduled.rs",
                    "host_lifecycle/scheduled/broker.rs", "host_lifecycle/scheduled/completion.rs",
                    "agent_api/lifecycle.rs")
    for relative in readers:
        path = root / "proxy/src" / relative
        source = updates.get(path, path.read_text())
        updated, reads = re.subn(r"\bstd::fs::read_to_string\(",
                                "crate::policy_accounting::read_to_string(", source)
        updated, byte_reads = re.subn(r"\bstd::fs::read\(", "crate::policy_accounting::read(", updated)
        reads += byte_reads
        if relative == "policy/watch.rs":
            entry = "pub fn baseline_files_changed(&self) -> Result<bool> {"
            assert updated.count(entry) == 1, "idle watcher entry moved"
            updated = updated.replace(entry, entry + '\n'
                '        let _scope = crate::policy_accounting::watcher_scope();\n'
                '        crate::policy_accounting::event("watcher_check", "enter");', 1)
            updated, alias_reads = re.subn(r"\bfs::read_to_string\(",
                                          "crate::policy_accounting::read_to_string(", updated)
            reads += alias_reads
            updated = updated.replace("fn source_list_files(path: &Path, source: &str) -> Result<ListFileTimes> {",
                                      "fn source_list_files(path: &Path, source: &str) -> Result<ListFileTimes> {\n"
                                      "    let _scope = crate::policy_accounting::watcher_scope();\n"
                                      '    crate::policy_accounting::event("parse", "source_list_files");')
        updated, parses = re.subn(r"\b(source)\s*\.parse::<toml_edit::DocumentMut>\(\)",
                                 r"crate::policy_accounting::parse_document(&\1)", updated)
        if relative == "host_agents.rs":
            updated = updated.replace("DocumentMut::from_str(&source)",
                                      "crate::policy_accounting::parse_document(&source)")
            updated = updated.replace("let document: DocumentMut = source.parse()?;",
                                      "let document = crate::policy_accounting::parse_document(source)?;")
        if relative == "grants.rs":
            updated, gateway_checks = re.subn(r"(pub\(crate\) fn check_grant_matching\([^{]+\{)",
                r"\1\n        let _scope = crate::policy_accounting::gateway_scope();", updated, count=1)
            assert gateway_checks == 1, "gateway reservation moved"
            updated = updated.replace("std::fs::File::open(&self.path)?",
                                      "{ crate::policy_accounting::read_event(&self.path, file!()); "
                                      "std::fs::File::open(&self.path)? }")
        if relative == "peer_support/authority.rs":
            updated = updated.replace("std::fs::File::open(path)?",
                                      "{ crate::policy_accounting::read_event(path, file!()); "
                                      "std::fs::File::open(path)? }")
        if relative == "approvals.rs":
            updated, saves = re.subn(r"(pub\(crate\) fn save_policy_with_metadata\([^{]+\{)",
                r'\1\n    crate::policy_accounting::event("policy_save", "save_policy_with_metadata");', updated, count=1)
            assert saves == 1, "durable policy writer moved"
        updates[path] = updated
        counts[relative] = reads + parses
    delegation = root / "proxy/src/policy/delegation.rs"
    source = updates[delegation]
    decode = ".and_then(|value| serde_json::from_str(value).ok())"
    assert source.count(decode) == 1, "issued-grant decoder moved"
    source = source.replace(decode, ".and_then(|value| crate::policy_accounting::deserialize_grant(value).ok())")
    validation = "fn active_with_expiry(&self, policy: &Policy, expiry: Option<&str>) -> bool {"
    assert source.count(validation) == 1, "issued-access validation moved"
    updates[delegation] = source.replace(validation, validation + '\n'
        '        let _scope = crate::policy_accounting::issued_scope();\n'
        '        crate::policy_accounting::event("issued_validation", self.action["kind"].as_str().unwrap_or("invalid"));')
    policy = root / "proxy/src/policy.rs"
    source = updates[policy]
    for function in ("parse_toml_document", "parse_toml_with_timestamps",
                     "parse_toml_document_with_context", "parse_toml_for_edit"):
        pattern = rf"(pub(?:\(crate\))? fn {function}\([^{{]+\{{)"
        # The same TOML helper reads config.toml for live room checks. Keep
        # those checks and identify their caller separately from policy input.
        source, count = re.subn(pattern, rf'''#[track_caller]
\1
    crate::policy_accounting::event(
        if std::panic::Location::caller().file().ends_with("/native_config.rs") {{ "config_parse" }} else {{ "parse" }},
        "{function}");''', source, count=1)
        assert count == 1, function
    pattern = r"(fn from_document_inputs\([^{]+\{)"
    source, count = re.subn(pattern, r'\1\n    crate::policy_accounting::event("compile", "from_document_inputs");', source, count=1)
    assert count == 1, "compiler entry point moved"
    updates[policy] = source
    # Synchronous runtime acquisition and shared room projections keep their
    # accounting scope on the executing thread, including blocking workers.
    # This separates authorization from the central watcher's source reads.
    for relative, functions in {
        "agent_api/coord.rs": ("current_policy", "room_members", "read_attention_feed"),
        "agent_api/coord/inventory.rs": ("configured_agents", "read_inventory", "retain_active_grants"),
        "coord_rooms/membership.rs": ("effective_with_sources",),
        "coord_rooms/collaboration.rs": ("members_with_policy",),
    }.items():
        path = root / "proxy/src" / relative
        source = updates[path]
        for function in functions:
            source, count = re.subn(rf"(fn {function}\([^{{]+\{{)",
                                    r"\1\n    let _scope = crate::policy_accounting::coord_scope();",
                                    source, count=1)
            # The unchanged #2098 comparison predates runtime acquisition.
            assert count == 1 or function == "current_policy", function
        updates[path] = source
    # Keep the scope alive across the synchronous caller recheck and projection
    # on the actual blocking worker. current_policy's scope ends at its return.
    for relative, handler, anchor in (
        ("agent_api/coord/work.rs", "work", "let result = tokio::task::spawn_blocking(move || {\n        caller"),
        ("agent_api/coord/signals.rs", "signals", "let result = tokio::task::spawn_blocking(move || {\n        caller"),
        ("agent_api/coord/inventory.rs", "room_state", "tokio::task::spawn_blocking(move || {\n        read_inventory("),
    ):
        path = root / "proxy/src" / relative
        source = updates[path]
        assert source.count(anchor) == 1, f"{handler} blocking projection moved"
        declaration, body = anchor.split("\n", 1)
        updates[path] = source.replace(anchor, declaration + '\n'
            '        let _handler_scope = crate::policy_accounting::coord_scope();\n'
            f'        crate::policy_accounting::event("coord_handler", "{handler}");\n'
            f'        crate::policy_accounting::coord_regression("{handler}");\n' + body, 1)
    coord = root / "proxy/src/agent_api/coord.rs"
    entry = "fn bound_current(&self) -> Result<(), CoordError> {"
    assert updates[coord].count(entry) == 1, "live caller recheck moved"
    updates[coord] = updates[coord].replace(entry, entry + '\n'
        '        let _run_scope = crate::policy_accounting::coord_scope();\n'
        '        crate::policy_accounting::coord_regression("run_check");', 1)
    for relative, functions in COORD_ASYNC_SCOPES.items():
        path = root / "proxy/src" / relative
        source = updates[path]
        for function, site in functions.items():
            body = function_source(source, function)
            declaration, statements = body.split("{", 1)
            indentation = re.match(r"[ \t]*", body)[0]
            statement = "" if function == "drain_destination" else "let result = "
            outcome = ""
            if statement:
                outcome = (';\n' + indentation + '    let _scope = crate::policy_accounting::coord_scope();\n'
                    + indentation + f'    crate::policy_accounting::event(if result.is_ok() {{ "coord_cycle_ok" }} else {{ "coord_cycle_failed" }}, "{site}");\n'
                    + indentation + '    result')
            source = source.replace(body, declaration + '{\n'
                + indentation + f'    {statement}crate::policy_accounting::coord_future("{site}", async {{'
                + textwrap.indent(statements[:-1].rstrip(), "    ")
                + '\n' + indentation + '    }).await' + outcome + '\n' + indentation + '}', 1)
        updates[path] = source
    operational = root / "proxy/src/agent_api/coord/operational.rs"
    target_loop = "for agent in &agents[*after..end] {"
    assert updates[operational].count(target_loop) == 1, "operational target observation moved"
    updates[operational] = updates[operational].replace(target_loop, target_loop + '\n'
        '                crate::policy_accounting::event("coord_handler", "operational_target");', 1)
    # These closures execute on different threads from their parent futures.
    # Cover canonical privacy checks and pending-result scans on those workers.
    results = root / "proxy/src/agent_api/coord/approval_results.rs"
    for call, site in (
        ("store.result(&reference, &policy, outcomes.as_ref())", "approval_result"),
        ("store.result_page(&page_policy, after, outcomes.as_ref())", "approval_page"),
    ):
        pattern = re.compile(rf"move \|\| \{{\s*{re.escape(call)}\s*\}}")
        assert len(pattern.findall(updates[results])) == 1, f"{site} worker moved"
        updates[results] = pattern.sub(
            'move || {\n'
            '                let _scope = crate::policy_accounting::coord_scope();\n'
            f'                crate::policy_accounting::event("coord_handler", "{site}");\n'
            f'                {call}\n            }}',
            updates[results],
            count=1,
        )
    for relative, functions in {
        "agent_api/coord/outbox.rs": {"remote_hint_allowed": "remote_hint"},
        "coord_rooms/work/automatic.rs": {"current": "automatic_current", "runtime": "automatic_runtime"},
        "factory/work.rs": {"resolve": "factory_work"},
    }.items():
        path = root / "proxy/src" / relative
        for function, site in functions.items():
            body = function_source(updates[path], function)
            updates[path] = updates[path].replace(body, body.replace("{", '{\n'
                '    let _scope = crate::policy_accounting::coord_scope();\n'
                f'    crate::policy_accounting::event("coord_handler", "{site}");', 1), 1)
    automatic = root / "proxy/src/coord_rooms/work/automatic.rs"
    anchor = "let policy = if let Some(prepared) = prepared {"
    assert updates[automatic].count(anchor) == 1, "online/offline work configuration moved"
    updates[automatic] = updates[automatic].replace(anchor, anchor + '\n'
        '        let _scope = crate::policy_accounting::coord_scope();\n'
        '        crate::policy_accounting::event("coord_handler", "automatic_configuration");', 1)
    federation = root / "proxy/src/agent_api/coord/federation.rs"
    anchor = 'tokio::task::spawn_blocking(move || {\n            trust::authorize('
    assert updates[federation].count(anchor) == 1, "federated disclosure recheck moved"
    updates[federation] = updates[federation].replace(anchor,
        'tokio::task::spawn_blocking(move || {\n'
        '            let _scope = crate::policy_accounting::coord_scope();\n'
        '            crate::policy_accounting::event("coord_handler", "federation_recheck");\n'
        '            trust::authorize(', 1)
    anchor = 'tokio::task::spawn_blocking(move || {\n                    read_access_as(&db, &room, "operator", "operator", Some(&policy))'
    assert updates[coord].count(anchor) == 1, "direction access worker moved"
    updates[coord] = updates[coord].replace(anchor,
        'tokio::task::spawn_blocking(move || {\n'
        '                    let _scope = crate::policy_accounting::coord_scope();\n'
        '                    crate::policy_accounting::event("coord_handler", "direction_access");\n'
        '                    read_access_as(&db, &room, "operator", "operator", Some(&policy))', 1)
    outbox = root / "proxy/src/agent_api/coord/outbox.rs"
    body = function_source(updates[outbox], "deliver")
    anchor = 'connection.flush().await?;'
    assert body.count(anchor) == 1, "attention notification flush moved"
    updates[outbox] = updates[outbox].replace(body, body.replace(anchor, anchor + '\n'
        '            crate::policy_accounting::event("coord_delivery", destination);', 1), 1)
    # These synchronous functions run on the blocking worker that performs
    # approval reads and authorization. Deliberate policy writes remain outside
    # this scope, as do the central watcher's background reads.
    for relative, functions in {
        "approvals/pending.rs": ("current_view", "check_active"),
        "approvals/pending/delegation.rs": ("authorize", "list", "view"),
    }.items():
        path = root / "proxy/src" / relative
        source = updates[path]
        for function in functions:
            source, count = re.subn(rf"(fn {function}\([^{{]+\{{)",
                                    r"\1\n    let _scope = crate::policy_accounting::approval_scope();",
                                    source, count=1)
            assert count == 1, function
        updates[path] = source
    # These checks are synchronous, including the two identity resolutions
    # around asynchronous sandbox observation. Never carry a thread-local
    # scope across that await.
    for relative, functions in {
        "desktop_preview.rs": {
            "check_target": "preview_target", "is_running": "preview_running",
            "expiring_access": "preview_expiry", "extend_expiring_access": "preview_extend",
            "active": "preview_authority",
        },
        "operator_actions.rs": {"configuration_current": "configuration_current"},
    }.items():
        path = root / "proxy/src" / relative
        source = updates.get(path, path.read_text())
        for function, scope in functions.items():
            source, count = re.subn(rf"(fn {function}\([^{{]+\{{)",
                                    rf'\1\n    let _scope = crate::policy_accounting::desktop_scope("{scope}");',
                                    source, count=1)
            assert count == 1, function
        updates[path] = source
    inspection = root / "proxy/src/operator_actions/host_inspect.rs"
    source = updates[inspection]
    before = '''                let policy =
                    crate::active_policy(state).map_err(|_| "Agent registry unavailable")?;
                let agent = policy
                    .agent_name(&agent_id)
                    .and_then(|name| policy.agent_metadata(name).ok().flatten())
                    .ok_or("Approved sandbox identity unavailable")?;'''
    after = '''                let policy =
                    crate::active_policy(state).map_err(|_| "Agent registry unavailable")?;
                let current = policy
                    .agent_name(&agent_id)
                    .and_then(|name| policy.agent_metadata(name).ok().flatten());'''
    assert source.count(before) == source.count(after) == 1, "sandbox identity resolution moved"
    source = source.replace(before, '''                let agent = {
                    let _scope = crate::policy_accounting::desktop_scope("inspection_before_observe");
                    let policy = crate::active_policy(state).map_err(|_| "Agent registry unavailable")?;
                    policy.agent_name(&agent_id)
                        .and_then(|name| policy.agent_metadata(name).ok().flatten())
                        .ok_or("Approved sandbox identity unavailable")?
                };''', 1)
    updates[inspection] = source.replace(after, '''                let current = {
                    let _scope = crate::policy_accounting::desktop_scope("inspection_after_observe");
                    let policy = crate::active_policy(state).map_err(|_| "Agent registry unavailable")?;
                    policy.agent_name(&agent_id)
                        .and_then(|name| policy.agent_metadata(name).ok().flatten())
                };''', 1)
    if scheduler:
        # Task-local scopes follow these futures across waits. Spawned broker
        # consumers and explicit setup/activation keep their own scopes. Box
        # each measured body so these wrappers do not multiply its stack size
        # in the private unoptimized test executable.
        for relative, function, indent, scope in (
            ("jobs/scheduled.rs", "poll", "    ", "jobs_poll"),
            ("jobs/scheduled.rs", "execute", "", "job_execution"),
            ("host_lifecycle/scheduled/broker.rs", "poll", "    ", "lifecycle_poll"),
            ("host_lifecycle/scheduled.rs", "activate", "", "lifecycle_activation"),
            ("host_lifecycle/scheduled.rs", "mandatory_stop", "", "lifecycle_cutoff"),
        ):
            path = root / "proxy/src" / relative
            source = updates.get(path, path.read_text())
            pattern = rf"(^{indent}(?:pub(?:\(crate\))? )?async fn {function}\([^{{]+\{{)(.*?)(^{indent}\}})"
            source, count = re.subn(
                pattern,
                lambda match: (
                    match[1] + f'\n{indent}    crate::policy_accounting::scheduler_scope("{scope}", Box::pin(async {{'
                    + match[2] + f"{indent}    }})).await\n" + match[3]
                ),
                source, count=1, flags=re.MULTILINE | re.DOTALL,
            )
            assert count == 1, f"scheduler boundary moved: {relative}:{function}"
            updates[path] = source
        lifecycle = root / "proxy/src/host_lifecycle/scheduled.rs"
        source = updates[lifecycle]
        entry = "    let agent = source.agent(agent)?;\n    check()?;\n    let config ="
        assert source.count(entry) == 1, "activation after-wait check moved"
        source = source.replace(entry, '    crate::policy_accounting::event("scheduler_guard", "activation_after_wait");\n' + entry, 1)
        entry = "    let guard = || {\n        let run ="
        assert source.count(entry) == 1, "cutoff exact-run guard moved"
        updates[lifecycle] = source.replace(entry, '    let guard = || {\n        crate::policy_accounting::event("scheduler_guard", "cutoff_current_run");\n        let run =', 1)
        jobs = root / "proxy/src/jobs/scheduled.rs"
        source = updates[jobs]
        entry = '    let mut run = json!({"name":name,"occurrence":occurrence,"state":"running"'
        assert source.count(entry) == 1, "admitted job boundary moved"
        updates[jobs] = source.replace(entry, '    crate::policy_accounting::event("scheduler_guard", "job_admitted");\n' + entry, 1)
    for path, updated in updates.items():
        path.write_text(updated)
    shutil.copyfile(Path(__file__).with_suffix(".rs"), root / "proxy/src/policy_accounting.rs")
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="disposable checkout to instrument")
    parser.add_argument("--scheduler", action="store_true", help="scope the existing scheduler runtime witnesses")
    arguments = parser.parse_args()
    print(instrument(arguments.source.resolve(), scheduler=arguments.scheduler))
