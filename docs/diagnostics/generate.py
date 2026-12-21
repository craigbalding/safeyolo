"""Generate the Doctor reference from the declarations compiled into SafeYOLO."""

import argparse
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
HOST = "proxy/src/host_doctor.rs"
RECOVERY = "proxy/src/host_doctor/recovery.rs"
AUDIT = "proxy/src/audit/diagnostic.rs"
TRACE = "proxy/src/request_trace/triage.rs"
PROGRESS = "proxy/src/audit/diagnostic/progress.json"
SERVER = "proxy/src/audit/diagnostic/server.json"
ACCESS = "proxy/src/audit/diagnostic/access.json"
HTTP429 = "proxy/src/audit/diagnostic/http429.json"


def block(source, pattern):
    matches = re.findall(pattern, source, re.M | re.S)
    if len(matches) != 1 or not matches[0].strip():
        raise ValueError(f"Expected one nonempty declaration matching {pattern}")
    return matches[0].strip().splitlines()


def declarations(path, name, field):
    source = (ROOT / path).read_text()
    rows = block(source, rf"^{name}! \{{\n(.*?)^\}}$")
    items = {}
    for row in rows:
        match = re.fullmatch(r'\s*\w+ => \("([a-z_]+)", ("[^"\\]+")\),', row)
        if not match or match[1] in items:
            raise ValueError(f"Invalid or duplicate declaration in {path} line {row}")
        items[match[1]] = json.loads(match[2])
    return [{"id": key, field: value} for key, value in items.items()]


def recovery_rules():
    source = (ROOT / RECOVERY).read_text()
    rows = block(source, r"^    let gate = match \(owned, failure\?, responsive\) \{\n(.*?)^    \};$")
    if rows.pop().strip() != "_ => return None," or not rows:
        raise ValueError("Expected an explicit no-action default")
    seen = set()
    for row in rows:
        match = re.fullmatch(r"\s*\((true|false), (\w+), (None|Some\(false\))\) => Offer::(Start|Restart),", row)
        if not match or match.groups()[:3] in seen:
            raise ValueError(f"Invalid or ambiguous recovery rule {row}")
        seen.add(match.groups()[:3])
        owned, failure, responsive, action = match.groups()
        yield {"owned": owned == "true", "admin_failure": re.sub(r"(?<!^)[A-Z]", r"_\g<0>", failure).lower(),
               "listener_responsive": None if responsive == "None" else False, "offer": action.lower()}


def inventory():
    nodes = sorted(set(re.findall(r'"(cls\.\w+)"', (ROOT / TRACE).read_text())))
    if not nodes:
        raise ValueError("No trace classifications found")
    return {
        "host": {"source": HOST, "scope": "selected instance at observed_at",
                 "checks": declarations(HOST, "checks", "label")},
        "recovery": {"source": RECOVERY, "scope": "live review and recheck", "default": None,
                     "offers": list(recovery_rules())},
        "request": {"source": AUDIT, "scope": ["instance_id", "runtime_id", "request_id"],
                    "optional_scope": ["agent", "sandbox_run_id"], "time": "ts", "provenance": "source",
                    "findings": declarations(AUDIT, "findings", "next"),
                    "progress": {"source": PROGRESS, "rules": json.loads((ROOT / PROGRESS).read_text())},
                    "server": {"source": SERVER, "rules": json.loads((ROOT / SERVER).read_text())},
                    "access": {"source": ACCESS, "rules": json.loads((ROOT / ACCESS).read_text())},
                    "http_429": {"source": HTTP429, "rules": json.loads((ROOT / HTTP429).read_text())}},
        "trace": {"source": TRACE, "scope": "single request trace", "nodes": nodes},
    }


def render(data):
    lines = [
        "# Doctor decisions and request evidence", "",
        "<!-- Generated with python3 docs/diagnostics/generate.py -->", "",
        "## Service offers", "",
        "Doctor checks configuration, policy, trust, tokens, audit storage and proxy ownership first.",
        "The [live decision](../../" + RECOVERY + ") runs again after approval.",
        "If graceful shutdown times out, Doctor asks separately before a forced restart.",
        "Approval repeats the live checks for the same proxy. NATS and sandboxes stay running.",
        "A listener timeout means every configured socket timed out. An inaccessible socket leaves the result unknown.",
        "For a verified absence the listener check is inapplicable. Any unmatched combination withholds the offer.", "",
        "```mermaid", "flowchart LR",
    ]
    for rule in data["recovery"]["offers"]:
        owner = "Owned proxy" if rule["owned"] else "Proxy absent"
        response = " and all listeners timed out" if rule["listener_responsive"] is False else ""
        lines.append(f'    {rule["admin_failure"]}["Admin {rule["admin_failure"].replace("_", " ")}"]'
                     f' -->|{owner}{response}| {rule["offer"]}["Review {rule["offer"]}"]')
    lines += ["```", "", "## Request observations", "",
              "Each [observation](../../" + AUDIT + ") describes one recorded event. Match instance, runtime,",
              "request and any agent and sandbox identifiers. Check the timestamp and collection gaps.",
              "A missing record leaves the cause unknown. Historical records never authorize a service action.", "",
              "| Finding | Next check |", "|---|---|"]
    lines += [f'| `{row["id"]}` | {row["next"]} |' for row in data["request"]["findings"]]
    lines += ["", "## Access decisions", "",
              "Doctor, logs request and agent explain share these [rules](../../" + ACCESS + ").",
              "Use the diagnosis for the exact request. An approval requirement alone cannot establish",
              "whether the request is still pending. A parent CONNECT refusal can precede a client 502.", "",
              "| Result | Meaning | Next check |", "|---|---|---|"]
    for name, row in data["request"]["access"]["rules"].items():
        lines.append(f'| `{name}` | {row["conclusion"]} | {row["next"]} |')
    lines += ["", "## Server and transport failures", "",
              "The [server rules](../../" + SERVER + ") use recorded decisions and the first failure stage.",
              "The access rules above handle credential injection, response scanning and parent authentication.",
              "A recorded circuit state can change. Check the current state before acting.", "",
              "| Result | Meaning | Next check |", "|---|---|---|"]
    for name, row in data["request"]["server"]["rules"].items():
        lines.append(f'| `{name}` | {row["conclusion"]} | {row["next"]} |')
    lines += ["", "## Request and response progress", "",
              "Use [recorded progress](../../" + PROGRESS + ") with the client’s completion signal.",
              "A previous observation cannot establish that the request is still waiting.", "",
              "| Result | Meaning | Next check |", "|---|---|---|"]
    for name, row in data["request"]["progress"]["rules"].items():
        lines.append(f'| `{name}` | {row["conclusion"]} | {row["next"]} |')
    rules = data["request"]["http_429"]["rules"]
    lines += ["", "## HTTP 429", "",
              "Doctor and agent explain use the same [rules](../../" + HTTP429 + ").",
              "Match instance, runtime, request, agent and sandbox run. A guard can enforce several limits.",
              "The table lists recorded decisions. None authorizes a restart.", "",
              "| Result | Meaning |", "|---|---|"]
    for row in [*rules["guards"].values(), rules["upstream"], rules["unresolved"], rules["conflict"]]:
        lines.append(f'| `{row["id"]}` | {row["conclusion"]} |')
    lines += ["", "| Budget | Scope | Next check |", "|---|---|---|"]
    for kind, scopes in rules["budgets"].items():
        for scope, row in scopes.items():
            lines.append(f'| `{kind}` | `{scope}` | {row["next"]} |')
    lines += ["", "## Live checks", "", "| Check ID | Operator label |", "|---|---|"]
    lines += [f'| `{row["id"]}` | {row["label"]} |' for row in data["host"]["checks"]]
    lines += ["", "## Trace classifications", "",
              "The [trace classifier](../../" + TRACE + ") supplies these node IDs to Doctor and the agent skill.", ""]
    lines += [f"- `{node}`" for node in data["trace"]["nodes"]]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = inventory()
    files = {"facts.json": json.dumps(data, indent=2) + "\n", "graph.md": render(data)}
    stale = []
    for name, content in files.items():
        path = HERE / name
        if not args.check:
            path.write_text(content)
        elif not path.exists() or path.read_bytes() != content.encode():
            stale.append(name)
    if stale:
        raise SystemExit(f"Stale {', '.join(stale)}. Run python3 docs/diagnostics/generate.py")


if __name__ == "__main__":
    main()
