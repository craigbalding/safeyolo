"""Resolve authored BB control metadata against maintained source and selectors.

Discovery establishes names, locations and selection only. It does not judge
assertion semantics, control sufficiency or whether a deployment passed.
"""

from __future__ import annotations

import ast
import fnmatch
import re
import shlex
import tomllib
from pathlib import Path

import yaml

if __package__:
    from .execution_receipt import phase_functions, python_tests
    from .selections import (
        BOUNDARY_SECTIONS,
        HOST_EXCLUSIONS,
        HOST_EXECUTION_AUTHORITY,
        NATIVE_AUTHORITY,
        NATIVE_PHASES,
        OPTIONAL_CASES,
        OPTIONAL_SECTIONS,
        PROCEDURES,
        PYTEST_PHASES,
        SECTIONS,
    )
else:
    from execution_receipt import phase_functions, python_tests
    from selections import (
        BOUNDARY_SECTIONS,
        HOST_EXCLUSIONS,
        HOST_EXECUTION_AUTHORITY,
        NATIVE_AUTHORITY,
        NATIVE_PHASES,
        OPTIONAL_CASES,
        OPTIONAL_SECTIONS,
        PROCEDURES,
        PYTEST_PHASES,
        SECTIONS,
    )

ROOT = Path(__file__).resolve().parents[2]
METADATA = "tests/blackbox/controls.toml"
WATCHED = ("tests/blackbox/host", "tests/blackbox/isolation", "tests/proxy_contracts")
EXTERNAL_FAMILIES = ("tests/test_guest_*.py", "tests/test_hyperlight_*.py", "tests/test_job_*.py",
                     "proxy/tests/native_coord/**/*.rs", "proxy/tests/credential_http/*.rs")
RUST_TEST = re.compile(
    r"(?P<attrs>(?:\s*#\[[^\]]+\]\s*)+)\s*(?:async\s+)?fn\s+(?P<name>\w+)\s*\(", re.MULTILINE)


def cargo_target_source(witness: dict, root: Path) -> Path:
    """Resolve the current package and its explicit or discovered Cargo target."""
    crate = root / Path(witness.get("manifest", "proxy/Cargo.toml")).parent
    manifest = tomllib.loads((crate / "Cargo.toml").read_text())
    if (package := witness.get("package")) and manifest.get("package", {}).get("name") != package:
        crate = next(crate / member for member in manifest["workspace"]["members"]
                     if tomllib.loads((crate / member / "Cargo.toml").read_text())["package"]["name"] == package)
        manifest = tomllib.loads((crate / "Cargo.toml").read_text())
    if witness["target"] == "lib":
        return (crate / manifest.get("lib", {}).get("path", "src/lib.rs")).resolve()
    target = next((row for row in manifest.get("test", []) if row["name"] == witness["target"]), {})
    if not target and manifest.get("package", {}).get("autotests") is False:
        raise ValueError(f"unregistered Cargo target: {witness['target']}")
    return (crate / target.get("path", "tests/" + witness["target"] + ".rs")).resolve()


def workflows(root: Path) -> list[dict]:
    """Read executable YAML run steps, with their actual job conditions."""
    commands = []
    for path in sorted((root / ".github/workflows").glob("*.yml")):
        data = yaml.load(path.read_text(), Loader=yaml.BaseLoader)
        triggers = data.get("on", {})
        scheduled = isinstance(triggers, dict) and bool(triggers.get("schedule"))
        for name, job in data.get("jobs", {}).items():
            condition = job.get("if", "")
            recurring = scheduled and (not condition or "github.event_name == 'schedule'" in condition
                                        or condition == "github.event_name != 'workflow_run'")
            for step in job.get("steps", []):
                step_condition = step.get("if", "")
                platform_step = re.fullmatch(r"matrix\.os\s*==\s*'[^']+'", step_condition)
                for line in step.get("run", "").replace("\\\n", " ").splitlines():
                    # Ignore prose comments and preserve quoted shell operands.
                    try:
                        tokens = shlex.split(line, comments=True)
                    except ValueError:
                        continue  # An embedded script line is not a shell selector.
                    if ("pytest" in tokens or any(token.endswith("cargo_with_space.sh") for token in tokens)
                            or any(token.endswith(("retained_inputs.py", "tests.blackbox.native_authority")) for token in tokens)):
                        commands.append({"path": path.relative_to(root).as_posix(), "job": name,
                                         "tokens": tokens, "condition": condition +
                                         (f"; step {step_condition}" if step_condition else ""),
                                         "cadence": "scheduled/manual" if recurring and (not step_condition or platform_step) else "conditional CI"})
    return commands


def shell_commands(root: Path) -> list[dict]:
    """Resolve literal pytest selectors in the maintained shell runners."""
    commands = []
    for path in sorted((root / "tests/blackbox").rglob("*.sh")):
        for line in path.read_text().replace("\\\n", " ").splitlines():
            try:
                tokens = shlex.split(line, comments=True)
            except ValueError:
                continue
            if "pytest" in tokens:
                tokens = [token.replace("$REPO_ROOT/", "") for token in tokens]
                commands.append({"path": path.relative_to(root).as_posix(), "job": "shell runner",
                                 "tokens": tokens, "condition": "explicit invocation", "cadence": "manual"})
    return commands


def pytest_path_options(command: dict) -> dict[str, list[str]]:
    """Separate maintained collection exclusions from positive path operands."""
    options = {name: [] for name in ("selectors", "--ignore", "--ignore-glob", "--deselect")}
    tokens = command["tokens"]
    if "pytest" not in tokens:
        return options
    arguments = iter(tokens[tokens.index("pytest") + 1:])
    for token in arguments:
        name, separator, value = token.partition("=")
        if name in options and name != "selectors":
            options[name].append(value if separator else next(arguments, ""))
        elif token.startswith(("tests/", "cli/tests/")):
            options["selectors"].append(token)
    return options


def selects(selector: str, node: str) -> bool:
    path = node.split("::", 1)[0]
    return node == selector or node.startswith(selector + "::") or path.startswith(selector.rstrip("/") + "/")


def pytest_selected(command: dict, node: str) -> bool:
    """Apply collection exclusions and deselection to a source test identity."""
    options = pytest_path_options(command)
    paths = [Path(selector.split("::", 1)[0]) for selector in options["selectors"] if selects(selector, node)]
    if not paths or any(node.startswith(prefix) for prefix in options["--deselect"]):
        return False
    # Pytest applies ignores while traversing directories, not to a sole
    # explicit starting file. A broader starting directory still applies them.
    start = min(paths, key=lambda path: len(path.parts))
    path = Path(node.split("::", 1)[0])
    traversed = [entry for entry in (path, *path.parents) if start in entry.parents]
    return not any(entry == Path(ignored) for entry in traversed for ignored in options["--ignore"]) and not any(
        fnmatch.fnmatchcase(entry.as_posix(), pattern) for entry in traversed for pattern in options["--ignore-glob"])


def resolve(witness: dict, reference: str, root: Path) -> list[dict]:
    relative, _, suffix = reference.partition("::")
    path = root / relative
    if not path.is_file():
        raise ValueError(f"unresolved witness file: {relative}")
    kind = witness["kind"]
    if kind == "pytest":
        nodes = python_tests(path, root)
        result = [{"node": node, "line": line, "ignored": False} for node, line in nodes.items()
                  if not suffix or selects(reference, node)]
    elif kind == "procedure":
        tree = ast.parse(path.read_text())
        result = [{"node": reference, "line": node.lineno, "ignored": False}
                  for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == suffix]
    elif kind == "cargo":
        source = path.read_text()
        start, end = 0, len(source)
        if relative == witness["owner"]:
            # An owner file can contain several sibling inline test modules.
            # Keep each module's identities separate; native execution must
            # still confirm every discovered name against the compiled tests.
            leaf = witness["module"].split("::")[-1]
            inline = re.search(r"(?m)^(?P<indent>[ \t]*)mod\s+" + re.escape(leaf) + r"\s*\{", source)
            if inline:
                start = inline.end()
                closing = re.search(r"(?m)^" + inline["indent"] + r"\}", source[start:])
                if closing:
                    end = start + closing.start()
        constraint_sources = [source, (root / witness["owner"]).read_text()]
        if witness["target"] != "lib":
            target = cargo_target_source(witness, root)
            constraint_sources.append(target.read_text())
        file_constraints = "\n".join(dict.fromkeys(
            constraint for content in constraint_sources for constraint in re.findall(r"#!\[cfg[^\]]*\]", content)))
        result = [{"node": "::".join(filter(None, (witness["module"], match["name"]))),
                   "line": source[:match.start()].count("\n") + 1,
                   "ignored": "#[ignore" in match["attrs"], "cfg": file_constraints + "\n" + match["attrs"].strip()}
                  for match in RUST_TEST.finditer(source, start, end) if re.search(r"#\[(?:tokio::)?test\b", match["attrs"])]
    else:
        raise ValueError(f"unknown witness kind: {kind}")
    if not result:
        raise ValueError(f"unresolved witness identity: {reference}")
    return result


def cargo_selected(witness: dict, node: dict, command: dict) -> bool:
    if any(token.endswith("tests.blackbox.native_authority") for token in command["tokens"]):
        if "host-execution" in command["tokens"]:
            return witness.get("manifest") == "host-executor/Cargo.toml" and node["node"] in {
                case for cases in HOST_EXECUTION_AUTHORITY.values() for case in cases}
        return witness["target"] == "native_coord" and node["node"] in {
            case for cases in NATIVE_AUTHORITY.values() for case in cases}
    tokens = command["tokens"]
    if "test" not in tokens or "--no-run" in tokens:
        return False
    if not any(token.endswith("cargo_with_space.sh") for token in tokens):
        return False
    if "--manifest-path" in tokens and tokens[tokens.index("--manifest-path") + 1] != witness.get("manifest", "proxy/Cargo.toml"):
        return False
    packages = [tokens[index + 1] for index, value in enumerate(tokens[:-1]) if value in {"-p", "--package"}]
    if witness.get("package") and packages and witness["package"] not in packages:
        return False
    if "--lib" in tokens and witness["target"] != "lib":
        return False
    targets = [tokens[index + 1] for index, value in enumerate(tokens[:-1]) if value == "--test"]
    if targets and witness["target"] not in targets:
        return False
    if node["ignored"] and not ({"--ignored", "--include-ignored"} & set(tokens)):
        return False
    if "--ignored" in tokens and not node["ignored"]:
        return False
    # Maintained filtered Cargo commands place the filter after --lib or the
    # target. Flags and their arguments are not test names.
    options = tokens[tokens.index("test") + 1:]
    positional = []
    skip = False
    for token in options:
        if skip:
            skip = False
        elif token in {"--manifest-path", "--test", "--bin", "--package", "-p"}:
            skip = True
        elif token == "--":
            break
        elif not token.startswith("-"):
            positional.append(token)
    return not positional or any((node["node"] == value if "--exact" in tokens else value in node["node"])
                                 for value in positional)


def selection(witness: dict, reference: str, node: dict, commands: list[dict], phases: dict) -> list[str]:
    selected = []
    if witness["kind"] == "pytest":
        for optional_node, variable, value, reason in OPTIONAL_CASES:
            if node["node"] == optional_node:
                selected.append(f"optional: select `{variable}`" + (f" = `{value}`" if value else " explicitly") + f" ({reason})")
        for phase, functions in phases.items():
            if any(selects(function, node["node"]) for function in functions):
                selected.append(f"phase `{phase}` ({PYTEST_PHASES[phase][0]})")
        matches = [command for command in commands if pytest_selected(command, node["node"])]
    elif witness["kind"] == "cargo":
        if node["node"] in witness.get("helpers", {}):
            return ["child helper: " + witness["helpers"][node["node"]]]
        matches = [command for command in commands if cargo_selected(witness, node, command)]
        for phase, groups in NATIVE_PHASES.items():
            if any(witness["target"] == target and (not prefix or node["node"].startswith(prefix + "::"))
                   for target, prefix in groups):
                selected.append(f"manual native phase `{phase}` (named execution receipt; ignored cases remain incomplete)")
        if witness.get("manifest") == "host-executor/Cargo.toml" and node["node"] in {
                case for cases in HOST_EXECUTION_AUTHORITY.values() for case in cases}:
            selected.append("manual `native-authority --suite host-execution` (prepared installed executor, probe and owned service)")
        if node["ignored"]:
            selected.append("ignored by default")
    else:
        matches = []
        filename = reference.split("::", 1)[0]
        for phase, (driver, _checkpoints) in PROCEDURES.items():
            if (ROOT / filename).resolve() != (ROOT / "tests/blackbox" / driver).resolve():
                continue
            if phase == "shared-approvals" and not reference.endswith("::deterministic_exchange"):
                continue
            section = "ingress" if phase == "ingress-pair" else phase
            for lane, sections in SECTIONS.items():
                applicable = (lane == "systrap") if phase == "ingress-pair" else (lane != "systrap" if phase == "ingress" else True)
                if section in sections and applicable:
                    selected.append(f"default `{lane}` section `{section}`")
                    for command in commands:
                        tokens = command["tokens"]
                        if ("--lane" in tokens and tokens[tokens.index("--lane") + 1] == lane
                                and "--section" not in tokens
                                and any(token.endswith("retained_inputs.py") for token in tokens)):
                            selected.append(f"[{command['job']}]({link(command['path'])}) ({command['cadence']}; default `{lane}` sections)")
                elif section in OPTIONAL_SECTIONS[lane] and applicable:
                    selected.append(f"optional `{lane}` section `{section}`")
        matches = [command for command in commands if any(
            token.endswith(filename) or token == filename.removesuffix(".py").replace("/", ".")
            for token in command["tokens"])]
    selected += [f"[{command['job']}]({link(command['path'])}) ({command['cadence']})"
                 for command in matches]
    return list(dict.fromkeys(selected)) or ["manual; no recurring selector resolved"]


def selector_problems(root: Path = ROOT) -> list[str]:
    """Reject unwired shared phases, renamed YAML tests and procedure steps."""
    problems = []
    shell = (root / "tests/blackbox/run-tests.sh").read_text()
    wired = set(re.findall(r"(?:run_pytest_phase|--pytest-phase|--phase)\s+([a-z][a-z-]+)", shell))
    required = {"native", "security", "identity", "guest-agent", "guest-root", "host-lifecycle", "listener-restart", "proxy"}
    if not required <= wired:
        problems.append(f"unwired pytest phases: {sorted(required - wired)}")
    commands = [*workflows(root), *shell_commands(root)]
    commands += [{"path": f"shared phase {phase}", "tokens": ["pytest", *operands]}
                 for phase, (_identity, operands) in PYTEST_PHASES.items()]
    for command in commands:
        options = pytest_path_options(command)
        for selector in [*options["selectors"], *options["--ignore"], *options["--deselect"]]:
            relative, _, _suffix = selector.partition("::")
            path = root / relative
            if not path.exists():
                problems.append(f"{command['path']}: unresolved pytest selector {selector}")
            elif "::" in selector and (not path.is_file() or not any(selects(selector, node) for node in python_tests(path, root))):
                problems.append(f"{command['path']}: unresolved pytest identity {selector}")
    for section, (filename, checkpoints) in PROCEDURES.items():
        path = root / "tests/blackbox" / filename
        tree = ast.parse(path.read_text())
        actual = [node.args[0].value for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and node.func.attr == "checkpoint" and node.args and isinstance(node.args[0], ast.Constant)]
        if sorted(actual) != sorted(checkpoints):
            problems.append(f"{filename}: stale/missing procedure checkpoints for {section}")
        installed = (root / "tests/blackbox/installed_sections.py").read_text()
        drivers = shell + installed
        wrapper = root / "tests/blackbox/installed_authority.py"
        if wrapper.is_file():
            drivers += wrapper.read_text()
        drivers += "\n".join(" ".join(command["tokens"]) for command in commands)
        focused = root / "tests/blackbox/run-controls.sh"
        if focused.is_file():
            drivers += focused.read_text()
        boundary = root / "tests/blackbox/installed_boundaries.py"
        boundary_wired = (section in BOUNDARY_SECTIONS and "installed_boundaries.py" in installed
                          and boundary.is_file() and Path(filename).stem in boundary.read_text())
        if (filename not in drivers and "tests.blackbox." + filename.removesuffix(".py") not in drivers
                and not boundary_wired):
            problems.append(f"unwired installed procedure: {filename}")
    explicit = [node for node, _variable, _value, _reason in OPTIONAL_CASES]
    explicit += [node for _system, node, _reason in HOST_EXCLUSIONS if "*" not in node]
    for node in explicit:
        path = root / node.split("::", 1)[0]
        if path.is_file() and node not in python_tests(path, root):
            problems.append(f"stale optional/platform reference: {node}")
    return problems


def validate_controls(controls: list[dict], root: Path) -> set[str]:
    ids = [control["id"] for control in controls]
    expected = [f"BB-{number:02}" for number in range(1, 44)]
    if sorted(ids) != expected:
        raise ValueError("control IDs must contain BB-01–BB-43 exactly once")
    fields = {"id", "control", "source", "what", "existing", "conformance", "effort", "comments", "owner", "decisions"}
    decisions = {item["id"] for item in tomllib.loads((root / "docs/assurance-map.toml").read_text())["decisions"]}
    for control in controls:
        if set(control) != fields or any(not control[key] for key in fields - {"decisions"}):
            raise ValueError(f"{control['id']}: incomplete control metadata")
        if set(control["decisions"]) - decisions:
            raise ValueError(f"{control['id']}: unresolved assurance decision")
    return set(ids)


def _mask_rust_non_code(source: str) -> str:
    """Replace Rust comments, char literals, and string/raw-string literals with spaces, preserving indices."""
    out = list(source)
    i, n = 0, len(source)
    while i < n:
        ch = source[i]
        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                out[i] = " "
                i += 1
            continue
        # Nested block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            out[i] = out[i + 1] = " "
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    out[i] = out[i + 1] = " "
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    out[i] = out[i + 1] = " "
                    i += 2
                else:
                    if source[i] != "\n":
                        out[i] = " "
                    i += 1
            continue
        # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        raw_start = None
        if ch == "r":
            raw_start = i
        elif ch in ("b", "c") and i + 1 < n and source[i + 1] == "r":
            raw_start = i + 1
        if raw_start is not None and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")):
            j = raw_start + 1
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                hashes = j - (raw_start + 1)
                closing = '"' + "#" * hashes
                for k in range(i, j + 1):
                    out[k] = " "
                i = j + 1
                end = source.find(closing, i)
                stop = n if end == -1 else end + len(closing)
                while i < stop:
                    if source[i] != "\n":
                        out[i] = " "
                    i += 1
                continue
        # Standard string literal: "...", b"...", c"..."
        if ch == '"':
            out[i] = " "
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    out[i] = " "
                    if source[i + 1] != "\n":
                        out[i + 1] = " "
                    i += 2
                    continue
                end_quote = source[i] == '"'
                if source[i] != "\n":
                    out[i] = " "
                i += 1
                if end_quote:
                    break
            continue
        # Char literal (avoid lifetimes like 'a or 'static)
        if ch == "'":
            if i + 3 < n and source[i + 1] == "\\" and source[i + 2] != "\n":
                j = i + 3
                while j < n and source[j] not in ("'", "\n"):
                    j += 1
                if j < n and source[j] == "'":
                    for k in range(i, j + 1):
                        out[k] = " "
                    i = j + 1
                    continue
            elif i + 2 < n and source[i + 1] not in ("\\", "\n") and source[i + 2] == "'":
                out[i] = out[i + 1] = out[i + 2] = " "
                i += 3
                continue
        i += 1
    return "".join(out)


def _inline_module_body(source: str, masked: str, open_brace: int) -> str:
    depth = 0
    for index in range(open_brace, len(masked)):
        if masked[index] == "{":
            depth += 1
        elif masked[index] == "}":
            depth -= 1
            if depth == 0:
                return source[open_brace + 1 : index]
    raise ValueError("unbalanced braces in inline Rust module")


def _mask_nested_blocks(masked: str) -> str:
    """Replace characters inside `{ ... }` blocks with spaces so searches match depth-0 items only."""
    out = list(masked)
    depth = 0
    for index, ch in enumerate(masked):
        if ch == "{":
            if depth > 0:
                out[index] = " "
            depth += 1
        elif ch == "}":
            if depth == 0:
                raise ValueError("unbalanced braces in inline Rust module")
            depth -= 1
            if depth > 0:
                out[index] = " "
        elif depth > 0 and ch != "\n":
            out[index] = " "
    return "".join(out)


def _resolve_rust_module(
    file: Path,
    name: str,
    *,
    crate_root: bool,
    target_kind: str,
    source: str | None = None,
) -> tuple[Path, str | None] | None:
    text = file.read_text() if source is None else source
    masked = _mask_rust_non_code(text)
    top_level = _mask_nested_blocks(masked)
    module = re.search(r"\bmod\s+" + re.escape(name) + r"\s*([;{])", top_level)
    if not module:
        return None
    if module[1] == "{":
        return (file, _inline_module_body(text, masked, module.end() - 1))
    prefix = top_level[: module.start()]
    attrs_match = re.search(r"((?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?$", prefix)
    if attrs_match:
        span_start, span_end = attrs_match.start(1), attrs_match.end(1)
        for attr in re.finditer(r"#\[[^\]]*\]", top_level[span_start:span_end]):
            if re.fullmatch(r"#\[\s*path\s*=\s*\]", attr.group(0)):
                raw_attr = text[span_start + attr.start() : span_start + attr.end()]
                explicit = re.search(r'"([^"]+)"', raw_attr)
                if explicit:
                    return ((file.parent / explicit[1]).resolve(), None)
    directory = file.parent if (crate_root and target_kind == "lib") or file.name == "mod.rs" else file.parent / file.stem
    candidate = directory / f"{name}.rs"
    if candidate.is_file():
        return (candidate.resolve(), None)
    mod_rs = directory / name / "mod.rs"
    return (mod_rs.resolve() if mod_rs.is_file() else candidate.resolve(), None)


def validate_cargo_source(witness: dict, root: Path) -> None:
    owner = root / witness["owner"]
    target = cargo_target_source(witness, root)
    if not witness["module"] and witness["target"] != "lib":
        included = {target, *((owner.parent / path).resolve() for path in
                              re.findall(r'include!\("([^\"]+)"\)', owner.read_text()))}
        if owner.resolve() != target or any((root / path).resolve() not in included for path in witness["paths"]):
            raise ValueError(f"unwired Cargo root target: {witness['paths']}")
        return
    segments = witness["module"].split("::")
    leaf = segments[-1]
    current = target
    scope = None
    for segment in segments[:-1]:
        resolved_parent = _resolve_rust_module(
            current,
            segment,
            crate_root=(current.resolve() == target),
            target_kind=witness["target"],
            source=scope,
        )
        if resolved_parent is None or not resolved_parent[0].is_file():
            raise ValueError(f"unresolved Cargo module identity: {witness['module']}")
        current, scope = resolved_parent
    if current.resolve() != owner.resolve():
        raise ValueError(f"unresolved Cargo module identity: {witness['module']}")
    resolved = _resolve_rust_module(
        owner,
        leaf,
        crate_root=(owner.resolve() == target),
        target_kind=witness["target"],
        source=scope,
    )
    if resolved is None:
        raise ValueError(f"unwired Cargo module: {witness['paths']}")
    if any(resolved[0].resolve() != (root / path).resolve() for path in witness["paths"]):
        raise ValueError(f"unwired Cargo source: {witness['paths']}")


def load(root: Path = ROOT) -> tuple[list[dict], list[dict], list[dict]]:
    metadata = tomllib.loads((root / METADATA).read_text())
    controls, witnesses = metadata["controls"], metadata["witnesses"]
    ids = validate_controls(controls, root)
    classified = set()
    for witness in witnesses:
        if not witness["controls"] or set(witness["controls"]) - set(ids) or not witness["scope"] or not witness["adapter"]:
            raise ValueError("incomplete witness classification")
        witness["resolved"] = []
        for reference in witness["paths"]:
            nodes = resolve(witness, reference, root)
            witness["resolved"].append((reference, nodes))
            classified.add(reference.split("::", 1)[0])
        if witness["kind"] == "cargo":
            validate_cargo_source(witness, root)
    for group in metadata.get("out_of_scope", []):
        if not group["reason"]:
            raise ValueError("out-of-scope classification needs a reason")
        for path in group["paths"]:
            if not (root / path).is_file():
                raise ValueError(f"stale out-of-scope reference: {path}")
            classified.add(path)
    discovered = {path.relative_to(root).as_posix() for directory in WATCHED
                  for path in (root / directory).rglob("test_*.py")}
    discovered.update(path.relative_to(root).as_posix() for pattern in EXTERNAL_FAMILIES for path in root.glob(pattern))
    if discovered - classified:
        raise ValueError(f"assurance tests need control mapping or out-of-scope classification: {sorted(discovered - classified)}")
    problems = selector_problems(root)
    if problems:
        raise ValueError("; ".join(problems))
    return controls, witnesses, metadata.get("out_of_scope", [])


def link(path: str) -> str:
    return "../" + path


def render_control_rows(controls: list[dict], witnesses: list[dict], commands: list[dict], phases: dict) -> list[str]:
    lines = []
    for control in controls:
        matching = [witness for witness in witnesses if control["id"] in witness["controls"]]
        lines += [f"### {control['id']} — {control['control']}", "",
                  f"**What and why:** {control['what']}", "",
                  f"**Audit coverage:** {control['existing']}", "",
                  f"**Conformance / action:** {control['conformance']}", "",
                  f"**Effort:** {control['effort']}. **Comments:** {control['comments']}", "",
                  f"**Owner / remaining work:** [{control['owner']}](https://github.com/craigbalding/safeyolo/issues/{control['owner'][1:]}). "
                  f"[Audit source / evidence context]({control['source']}).", ""]
        if control["decisions"]:
            lines += ["**Assurance decisions:** " + ", ".join(f"`{name}`" for name in control["decisions"]) + ".", ""]
        lines += ["**Current existence:** " + ("resolved witnesses listed below; no current run inferred." if matching else
                  "no maintained witness resolved. The owner above retains the missing control."), ""]
        for witness in matching:
            for reference, nodes in witness["resolved"]:
                lines += [f"- [{reference}]({link(reference.split('::', 1)[0])}) — "
                          f"{witness['scope']}. Evidence: {witness['adapter']}."]
                if witness["kind"] == "procedure":
                    lines += ["  Selection: " + "; ".join(selection(witness, reference, nodes[0], commands, phases)) + "."]
                else:
                    lines += [f"  Exact identities: [source inventory](#{witness_anchor(witness, reference)})."]
        lines.append("")
    return lines


def render_witness_identities(witnesses: list[dict], commands: list[dict], phases: dict) -> list[str]:
    lines = []
    for witness in witnesses:
        for reference, nodes in witness["resolved"]:
            if witness["kind"] == "procedure":
                continue
            lines += [f'<a id="{witness_anchor(witness, reference)}"></a>', f"### [`{reference}`]({link(reference)})", ""]
            last_selection = None
            for node in nodes:
                selected = selection(witness, reference, node, commands, phases)
                if selected != last_selection:
                    lines += ["Selection: " + "; ".join(selected) + ".", ""]
                    last_selection = selected
                identity = node["node"]
                if witness["kind"] == "cargo":
                    target = "--lib" if witness["target"] == "lib" else "--test " + witness["target"]
                    manifest = witness.get("manifest", "proxy/Cargo.toml")
                    if package := witness.get("package"):
                        manifest += " -p " + package
                    identity = f"cargo test --manifest-path {manifest} {target} {identity} -- --exact" + (" --ignored" if node["ignored"] else "")
                lines += [f"- [`{identity}`]({link(reference.split('::', 1)[0])})"]
                if witness["kind"] == "cargo":
                    constraints = re.findall(r"#!?\[(?:ignore|cfg)[^\]]*\]", node["cfg"])
                    if constraints:
                        lines[-1] += " — " + "; ".join(f"`{constraint}`" for constraint in constraints)
            lines.append("")
    return lines


def render(root: Path = ROOT) -> str:
    controls, witnesses, outside = load(root)
    commands = [*workflows(root), *shell_commands(root)]
    phases = {phase: phase_functions(phase, root) for phase in PYTEST_PHASES}
    lines = ["## Complete control catalogue", "",
             "The authored meaning and dispositions preserve [all 37 agreed controls](https://github.com/craigbalding/safeyolo/issues/1557); BB-38 onward were added later under their named owners. "
             "The audit baseline is 13 November 2026. Current existence and exact identities below come from source. "
             "Conformance is an authored boundary judgment, not a fresh passing result. Planned repairs remain with their named owners.", "",
             "Metadata lives in [`controls.toml`](../tests/blackbox/controls.toml). "
             "The [assurance map](assurance-map.toml) retains the implementation decision IDs. "
             "Controlled adapters, host-only tests and real-guest procedures have different evidence levels. "
             "AST/attribute discovery does not prove assertion semantics.", ""]
    lines += render_control_rows(controls, witnesses, commands, phases)
    lines += ["## Exact witness identities and maintained selection", "",
              "Python identities name pytest functions/methods; a phase receipt expands parameter IDs and records each case. "
              "Cargo identities name the target and exact Rust test name. Ignore and cfg attributes remain source constraints. "
              "CI selectors describe maintained execution, not a passing receipt on every host. "
              "No hardware deployment or installed result is inferred from these files.", ""]
    recurring_lanes = sorted({command["tokens"][command["tokens"].index("--lane") + 1]
                             for command in commands if command["path"] == ".github/workflows/blackbox.yml"
                             and command["cadence"] == "scheduled/manual" and "--lane" in command["tokens"]})
    lines += ["**Scheduled installed lanes resolved from automation:** " + ", ".join(f"`{lane}`" for lane in recurring_lanes) + ". "
              "Unlisted KVM/VZ venues remain with [#889](https://github.com/craigbalding/safeyolo/issues/889). "
              "A workflow selector describes intended cadence; it is not proof that a host deployment ran.", ""]
    lines += render_witness_identities(witnesses, commands, phases)
    lines += ["## Explicitly outside this control catalogue", ""]
    for group in outside:
        lines += [group["reason"], "", *(f"- [`{path}`]({link(path)})" for path in group["paths"]), ""]
    return "\n".join(lines)


def anchor(reference: str) -> str:
    return "witness-" + re.sub(r"[^a-z0-9]+", "-", reference.lower()).strip("-")


def witness_anchor(witness: dict, reference: str) -> str:
    # Sibling inline Rust modules share a file but have distinct inventories.
    suffix = "::" + witness["module"] if witness["kind"] == "cargo" and reference == witness["owner"] else ""
    return anchor(reference + suffix)
