#!/usr/bin/env python3
"""Fail when a user-facing doc mentions a `safeyolo` command or flag that
does not exist in the current CLI surface.

Complements ``check_skill_markers.py``: markers guard against changes to
code without doc updates; this check guards against docs referencing
things the code no longer provides (or never provided).

How it works
------------

1. Read the native CLI contract. Build a command/flag
   map without importing the retired Python CLI or building Rust.
2. Walk every fenced code block and inline code span in the user-facing doc
   allowlist.
3. For each invocation starting with ``safeyolo ``, resolve the command path
   greedily, then validate its option operands and constraints from the contract.
4. Treat placeholders as operands. Inline bare paths can name commands;
   fenced examples must supply their required operands and options.
   Stop at shell operators and preserve arguments after a literal ``--``.
5. Guard the README's two-command public entry, supported launch options and
   150-word required-prose budget. Human review checks the complete reader
   path, including prerequisites and decisions outside that section.

Exit codes
----------

    0  -- documented safeyolo commands/flags and the README quick start match.
    1  -- a documented invocation or the README quick start has drifted.
    2  -- environment problem (cannot read the native contract, etc.).
"""

from __future__ import annotations

import json
import re
import shlex
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Load the shared shipped-docs allowlist (user-facing docs plus
# agent-facing skill files). Both tiers can contain `safeyolo` invocations
# that must resolve against the current native surface. Defined once in
# scripts/doc_allowlist.toml.
sys.path.insert(0, str(REPO_ROOT / "scripts"))
from _doc_config import ALL_SHIPPED_DOCS  # noqa: E402

FENCE_RE = re.compile(r"^\s*```")
SAFEYOLO_LINE_RE = re.compile(r"^\s*safeyolo(?:\s|$)")
INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")

# Placeholders can name operands or an unspecified command in prose.
_PLACEHOLDER_RE = re.compile(r"^(?:[A-Z_][A-Z0-9_]*|<[^>]+>|\$\w+|\{[^}]+\})$")

QUICK_START_INSTALLER_URL = (
    "https://github.com/craigbalding/safeyolo/releases/latest/download/install-safeyolo.sh"
)


def _check_quick_start_commands(commands: list[str], surface: dict[str, dict]) -> list[str]:
    """Check the public interface, not qualification fixture identities."""
    if len(commands) != 2:
        return ["#1053: Quick start needs two setup commands; review added setup"]
    try:
        download, launch = [shlex.split(line) for line in commands]
    except ValueError as exc:
        return [f"#1053: invalid quick-start shell quoting: {exc}"]
    problems = []
    if re.search(r"[;&|`<>]|\$\(", "\n".join(commands)):
        problems.append("#1053: Quick start commands must run individually, without shell control flow")
    # Accept grouped/individual short options and their long spellings.
    curl_options = set()
    for option in download[1:-1]:
        option = {"--fail": "f", "--location": "L", "--remote-name": "O"}.get(option, option)
        if option.startswith("-"):
            curl_options.update(option[1:])
        else:
            curl_options.add(option)
    if (
        download[:1] != ["curl"]
        or download[-1:] != [QUICK_START_INSTALLER_URL]
        or curl_options != {"f", "L", "O"}
    ):
        problems.append("#1053: download the official public installer with curl's fail, location and remote-name options")
    if launch[:3] != ["bash", "install-safeyolo.sh", "--launch"]:
        problems.append("#1053: run the downloaded installer with --launch")
    else:
        error = _validate_line("safeyolo agent launch " + shlex.join(launch[3:]), surface)
        if error:
            problems.append(f"#1053: installer launch arguments: {error}")
    return problems


def _check_readme_quick_start(surface: dict[str, dict]) -> list[str]:
    """Catch command/prose drift; this does not prove a runtime journey."""
    readme = (REPO_ROOT / "README.md").read_text()
    match = re.search(r"^## Quick start\n(.*?)(?=^## |\Z)", readme, re.M | re.S)
    if match is None:
        return ["#1053: README Quick start section is missing"]
    commands: list[str] = []
    prose: list[str] = []
    in_fence = False
    for line in match.group(0).splitlines():
        if FENCE_RE.match(line):
            in_fence = not in_fence
        elif in_fence:
            if line.strip():
                commands.append(line.strip())
        elif not line.startswith(">"):
            prose.append(line)
    problems = _check_quick_start_commands(commands, surface)
    # Task/expected-output blockquotes are excluded. Count all other context,
    # headings and instructions, with Markdown links rendered as their labels.
    rendered = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", "\n".join(prose))
    words = len(rendered.replace("#", "").replace("`", "").split())
    if words > 150:
        problems.append(f"#1053: Quick start required prose has {words} words (limit 150)")
    return problems


def _native_cli_surface() -> dict[str, dict]:
    """Read the contract used by the compiled CLI."""
    specification = json.loads((REPO_ROOT / "proxy/operator-cli.json").read_text())
    surface = {"": {"global_options": specification["global_options"]}}
    for group in specification["bare_groups"]:
        surface.setdefault(group, {})
    for command in specification["commands"]:
        for path in [command["path"], *command["aliases"]]:
            words = path.split()
            for length in range(1, len(words)):
                surface.setdefault(" ".join(words[:length]), {})
            surface[path] = command
    return surface


def _load_cli_surface() -> dict[str, dict]:
    """Return the native commands and flags used by shipped guidance."""
    return _native_cli_surface()


def _extract_safeyolo_invocations(doc_path: Path) -> list[tuple[int, str, bool]]:
    """Return each fenced or inline-code SafeYolo invocation."""  # DOC: docs/technical-writing.md
    # The final field distinguishes complete examples from inline command references.
    invocations: list[tuple[int, str, bool]] = []
    in_fence = False
    continued = ""
    first_line = 0
    for i, raw in enumerate(doc_path.read_text().splitlines(), start=1):
        if FENCE_RE.match(raw):
            if continued:
                invocations.append((first_line, continued.strip(), True))
                continued = ""
            in_fence = not in_fence
            continue
        if not in_fence:
            for match in INLINE_CODE_RE.finditer(raw):
                inline = match.group(1).strip()
                if inline.startswith("safeyolo "):
                    invocations.append((i, inline, False))
            continue
        if continued or SAFEYOLO_LINE_RE.match(raw):
            line = raw.split("#", 1)[0].rstrip()
            if not continued:
                first_line = i
            continued += line.rstrip(" \\").strip() + " "
            if not line.endswith("\\"):
                invocations.append((first_line, continued.strip(), True))
                continued = ""
    if continued:
        invocations.append((first_line, continued.strip(), True))
    return invocations


def _validate_option_rules(command: dict, seen: set[str]) -> str | None:
    if "--json" in seen and not command.get("json", False):
        return f"unknown flag `--json` for `safeyolo {command['path']}`"
    for option in command.get("options", []):
        if len(option) > 3 and option[3].get("required", False) and option[0][0] not in seen:
            return f"missing required option `{option[0][0]}`"
    for group in command.get("one_of", []):
        if len(seen.intersection(group)) != 1:
            return f"choose exactly one of {', '.join(group)}"
    for group in command.get("conflicts", []):
        if len(seen.intersection(group)) > 1:
            return f"choose at most one of {', '.join(group)}"
    for flag, required in command.get("requires", []):
        if flag in seen and required not in seen:
            return f"option `{flag}` requires `{required}`"
    return None


def _validate_arguments(tokens: list[str], command: dict, json_requested: bool) -> str | None:
    """Use the same option metadata as Command.parse in the native CLI."""
    options = {form: option for option in command.get("options", []) for form in option[0]}
    seen = {"--json"} if json_requested else set()
    positional = 0
    arguments = iter(tokens)
    for token in arguments:
        if token == "--":
            if not command.get("passthrough", False):
                positional += len(list(arguments))
            break
        if token in ("|", "&&", "||", "\\", ";", ">", ">>", "<", "2>&1"):
            break
        if not token.startswith("-") or token == "-":
            positional += 1
            continue
        flag, separator, _ = token.partition("=")
        if flag == "--json" and not separator:
            seen.add(flag)
            continue
        option = options.get(flag)
        if option is None:
            return f"unknown flag `{flag}` for `safeyolo {command['path']}`"
        canonical = option[0][0]
        settings = option[3] if len(option) > 3 else {}
        if canonical in seen and not settings.get("repeatable", False):
            return f"duplicate option `{canonical}`"
        seen.add(canonical)
        if option[1] is not None:
            if not separator and next(arguments, None) is None:
                return f"option `{flag}` requires a value"
        elif separator:
            return f"option `{flag}` does not take a value"
    error = _validate_option_rules(command, seen)
    if not error and "positionals" in command:
        minimum, maximum = command["positionals"]
        if not minimum <= positional <= maximum:
            error = f"wrong number of operands for `safeyolo {command['path']}`"
    return error


def _validate_line(
    line: str, surface: dict[str, dict], *, allow_command_reference: bool = False,
) -> str | None:
    """Return an error message if the invocation is invalid, else None.

    Command resolution is greedy: keep extending the command path as long
    as the next token is a known subcommand. Then treat remaining tokens as
    flags (with values interleaved) or positional placeholders.
    """
    try:
        tokens = shlex.split(line)
    except ValueError as exc:
        return f"invalid shell quoting: {exc}"
    if not tokens or tokens[0] != "safeyolo":
        return None  # not a safeyolo invocation; defensive

    # Resolve the longest known command path. A known group followed by an
    # unknown bare token is an invalid subcommand, not a positional argument.
    path: list[str] = []
    i = 1
    # Native instance selection precedes the command. Resolve the command
    # after its path value so its own flags still receive the normal check.
    global_flags = surface[""]["global_options"]
    json_requested = False
    help_requested = False
    while i < len(tokens) and tokens[i] in global_flags:
        option = tokens[i]
        i += 1
        if global_flags[option] is not None:
            if i == len(tokens):
                return f"missing path for global flag: `{option}`"
            i += 1
        elif option == "--json":
            json_requested = True
        elif option in ("--help", "-h"):
            help_requested = True
    help_prefix = tokens[i:i + 1] == ["help"]
    i += int(help_prefix)
    while i < len(tokens):
        candidate = " ".join(path + [tokens[i]])
        if candidate in surface:
            path.append(tokens[i])
            i += 1
        else:
            break

    key = " ".join(path)
    if "path" not in surface[key] and i < len(tokens):
        token = tokens[i]
        if (
            not token.startswith("-")
            and not _PLACEHOLDER_RE.match(token)
            and token not in ("|", "&&", "||", "\\", ";", ">", ">>", "<")
        ):
            attempted = " ".join(path + [token])
            return f"unknown command: `safeyolo {attempted}` — no such command"

    # A bare path can name a command in prose. Help also precedes native parsing.
    arguments = tokens[i:]
    if help_prefix and arguments:
        return f"unknown help path: `{' '.join(tokens[i:])}`"
    if help_requested or help_prefix:
        return None
    if not arguments and (allow_command_reference or "path" not in surface[key]):
        if json_requested and key and not surface[key].get("json", False):
            return f"unknown flag `--json` for `safeyolo {key}`"
        return None
    before_forwarding = arguments[:arguments.index("--")] if "--" in arguments else arguments
    if any(token in ("--help", "-h") for token in before_forwarding):
        return None
    command = surface[key]
    if "path" not in command:
        if all(_PLACEHOLDER_RE.match(token) for token in arguments):
            return None
        return f"unknown command: `{line}` — no executable action"
    return _validate_arguments(arguments, command, json_requested)


def main() -> int:
    try:
        surface = _load_cli_surface()
    except Exception as exc:  # noqa: BLE001
        print(f"check-doc-cli-flags: cannot introspect CLI: {exc}", file=sys.stderr)
        return 2

    problems: list[tuple[Path, int, str, str]] = []
    for doc_rel in sorted(ALL_SHIPPED_DOCS):
        doc_path = REPO_ROOT / doc_rel
        if not doc_path.exists():
            continue
        for lineno, line, fenced in _extract_safeyolo_invocations(doc_path):
            err = _validate_line(line, surface, allow_command_reference=not fenced)
            if err:
                problems.append((Path(doc_rel), lineno, line, err))

    for err in _check_readme_quick_start(surface):
        problems.append((Path("README.md"), 1, "## Quick start", err))

    if problems:
        print(
            "check-doc-cli-flags: documented commands or the README quick start "
            "have drifted:",
            file=sys.stderr,
        )
        for doc, lineno, line, err in problems:
            print(f"  {doc}:{lineno}: {err}", file=sys.stderr)
            print(f"    → {line}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
