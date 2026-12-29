# SafeYOLO Contrib

Example integrations. Copy and adapt for your own use.

## Available Examples

| Entry | Description |
|-------|-------------|
| [macOS Seatbelt SSH account](macos-seatbelt-agent/README.md) | login entry, developer policy, tmux, and validation for a dedicated non-admin macOS account |
| `HOST_SCRIPT_GUIDE.md` | How to write host setup scripts for `safeyolo agent configure NAME --host-script FILE` |
| `ROOTFS_SCRIPT_GUIDE.md` | How to prepare custom platform assets for a installation |
| `../docs/AGENTS.md` | Compact always-on agent baseline (environment, guest tools, Agent API health check, security boundaries) |
| `../cli/src/safeyolo/agent_context/skills/safeyolo/` | Shared Codex/Claude skill for guest tool installation, Agent API, flows, service gateway, approved collaboration, block responses, and troubleshooting |
| `../cli/src/safeyolo/agent_context/skills/safeyolo-lab-controller/` | Codex skill and helper scripts for persistent, operator-visible tmux labs |
| `../cli/src/safeyolo/agent_context/skills/safeyolo-factory/` | Codex operator skill for designing, cross-reviewing, proving, and troubleshooting supervised factories |
| `claude-host-setup.sh` | Host setup for Claude Code -- stages auth/extensions and the default coord MCP server, injects the baseline, links `/safeyolo`, and installs the native release on first run |
| `codex-host-setup.sh` | Host setup for OpenAI Codex CLI -- stages agent-local settings and the default coord MCP server, injects the baseline, links `$safeyolo`, `$safeyolo-lab-controller`, and `$safeyolo-factory`, installs the `safeyolo-lab` guest command, and installs the complete native Codex release on first run |
| `pi-host-setup.sh` | Host setup for Pi coding agent -- defaults to reviewed `@earendil-works/pi-coding-agent@1.10.0` with integrity and Node checks, stages the baseline/shared skill and `repo-map`, and writes an install-on-first-run foreground command |
| `pi-coord-host-setup.sh` | `@pi-coord` factory setup; stages Pi's Coord `send` tool and runs bounded JSON turns under the common supervisor |
| [`pi-clear-images.ts`](#limit-images-in-pi) | Optional Pi extension that keeps recent images in model requests and shows the counts in the footer |
| `pi-coord-extension.ts` | Minimal native Pi adapter for canonical Coord sends using the agent's transport identity |
| `codex-coord-host-setup.sh` | `@codex-coord` setup for a long-lived factory worker; uses the normal Codex setup and runs bounded non-interactive turns under the common supervisor |
| `../proxy/src/bin/safeyolo-coord.rs` | Coord client, Model Context Protocol (MCP) adapter, bounded Codex/Pi supervision and checkpoint recovery |
| `codex-coord-supervisor-fake-codex.sh` | Observable no-model Codex substitute for nested supervisor labs |
| `coord-mcp-bootstrap.sh` | Shared idempotent coord MCP staging/registration helper used by the bundled Claude and Codex setup scripts |
| `safeyolo-coord-mcp-launcher.sh` | SafeYOLO-owned launcher that restores the current proxy/TLS environment before starting the coord adapter |
| `cargo-build-service.py` / `cargo-build-service.yaml` / `cargo-managed.sh` | Standalone single-slot Linux Cargo build service (cgroup v2, bubblewrap, artifact reuse), Service Gateway template, and worker wrapper |
| `mise-shell-host-setup.sh` | Minimal BYOA -- drops into an interactive shell with mise ready; install whatever tools you want with `mise use -g ...` |
| `lib/stage-safeyolo-context.sh` | Shared idempotent baseline/skill staging used by the bundled host scripts |
| `lib/stage-coord-native.sh` | Stages the checked Linux Coord executable and invokes role/context setup |
| `alpine-minimal/build-alpine-rootfs.sh` | Minimal custom rootfs example -- Alpine Linux via skopeo+umoci+apk |
| `kali-pentest/build-kali-rootfs.sh` | Kali Linux pentest toolkit rootfs (nuclei, httpx, ffuf, sqlmap, ...) |
| `kali-pentest/pentest-tools.md` | Tool reference for the Kali rootfs -- usage, proxy integration notes |

For Codex, Claude Code and Pi, use the [harness version commands](HOST_SCRIPT_GUIDE.md#inspect-and-change-a-harness-version) to inspect, select, upgrade, roll back or restore the reviewed default for one agent. Launch reuses the saved choice and does not check upstream for updates.

The supervisor owns the bounded Coord attention wait and launches the selected
harness only after actionable canonical work is checkpointed. Codex uses its
Coord MCP adapter for canonical sends; Pi uses its native extension. The
supervisor wait is direct Agent API traffic in both cases.

For ordinary use on an installed host, run `safeyolo agent launch` in the project
directory and choose Claude Code, Codex or Pi. For example,
`safeyolo agent launch --harness pi --name qwen` selects Pi directly. Return by
the saved name with `safeyolo agent launch --name qwen`.
Setup shows stages and elapsed waiting time. A staged command or verified
installation does not establish login or provider readiness.

The normal `@codex` and `@pi` host-script selectors stay interactive. Factory snapshots select
the matching `@codex-coord` or `@pi-coord` setup per role. The standalone Codex
form is also available:

Use an installed product with its matching Linux guest assets. The worker
must have its own adopted Codex login, or explicit external-provider settings.
See [login and role setup](../docs/factories.md#fresh-setup-check-approve-and-run).
Run from a trusted checkout outside the worker's writable shares. Stop the
existing worker before applying the host setup:

```bash
safeyolo agent stop worker
SAFEYOLO_CODEX_COORD_ROOMS=backlog \
SAFEYOLO_CODEX_COORDINATORS=relay \
  safeyolo agent configure worker --host-script "$PWD/contrib/codex-coord-host-setup.sh"
safeyolo agent start worker
```

See [the supervised worker contract](../docs/codex-coord-supervisor.md) before
you enable this mode.

## Limit images in Pi

This optional [Pi 1.10.0 extension](pi-clear-images.ts) keeps the five newest
images in each model request by default. It preserves the original images and
text in Pi's saved history. The normal SafeYOLO Pi launcher does not install it.

From the SafeYOLO repository root, run these commands as the user who runs Pi.
For a guest session, run them inside the guest. The copy replaces any existing
`clear-images.ts` in that user's extensions directory.

```bash
mkdir -p ~/.pi/agent/extensions
cp contrib/pi-clear-images.ts ~/.pi/agent/extensions/clear-images.ts
```

Start Pi or run `/reload` in an open chat. In the footer, `Images 5/5 · 16 filtered`
means Pi kept five images out of a limit of five and omitted 16 from the request.

- `/clear-images 3` keeps the newest three images across sessions for this user.
  Pi saves the limit in `~/.pi/agent/clear-images.json`. Set it to `0` to hide all images.
- `/clear-images` hides earlier images on the current branch. `/clear-images undo`
  reverses that action while keeping the global limit.
- `/clear-images status` shows the current counts and limit.

If the saved limit is invalid or unreadable, the extension warns and hides all
images from requests. Run `/clear-images 5` to save a valid limit. If saving
fails, Pi reports `Limit not saved` and keeps the previous setting.

## Agent launchers and explicit supervision

Ordinary `safeyolo agent start NAME` starts the interactive coding agent
in a persistent host tmux session. `--sandbox-only` boots without a harness.
Factories and `@codex-coord` / `@pi-coord` explicitly select the existing
guest-PID-1-owned supervisor; an executable guest entrypoint no longer implies
supervision.

See [agent launchers](../docs/agent-launchers.md) for defaults, per-agent
overrides and attach. Use [the host launcher template](agent-launcher-template.sh)
only when the built-in presets do not cover your workflow. The
[configuration prompt](agent-launcher-prompt.md) helps an operator work with
a coding agent without writing one script per agent.

## Operator evidence and notifications

Use the `safeyolo logs`, `safeyolo traffic` and `safeyolo approvals`
commands for operator evidence and decisions. The retained
[Mattermost adapter](../docs/coord-mattermost.md) provides Coord notifications
and scoped actions. [Dispatch](../docs/dispatch-generation.md) generates
public output from the approved manifest.

The former Python ntfy notification/action and log-monitor examples are
retired. They are optional examples, with no reached installer or
launcher consumer. Their ntfy push buttons and custom log summaries are no
longer provided. Evidence/approval commands and the retained adapters
keep their separate authorities; a network allowance does not grant credential
permission.

## Contributing

Add your integration in a new directory with a README. Keep it simple.
