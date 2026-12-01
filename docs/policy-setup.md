# Choose network and content policy

On the host, use the account that owns the instance. A fresh interactive
`safeyolo agent launch` offers network choice, content checks and a review before
creating the first agent. Installation and `init` do not ask these questions.
An existing agent or a supplied/customised policy is retained.

To review or change the same choices later:

```sh
safeyolo policy setup
```

The review identifies the instance. Choices change instance-wide defaults;
existing specific host rules and agent policy keep their normal precedence.
The two `first_use_*` host-list rules belong to these choices. Setup replaces
those rules when changing the network choice. Other custom rules, credentials,
budgets, source definitions and settings remain. Use **Details** to inspect the
exact candidate before applying. **Preview only**, `q` and end-of-input do not
apply policy. A selected feed is downloaded only on Apply.

## Network choices

- **Recommended:** internet access with the existing HaGeZi threat-oriented
  TIF Mini feed. Members and their subdomains are denied. An unlisted site is
  not necessarily safe. Source terms, freshness and failure policy are in
  [maintained policy lists](policy-feeds.md#source-choices).
- **Only approved destinations:** the SafeYOLO development starter, version
  2026-12-01, permits exact coding-service and package-registry hostnames. The
  [tracked list](../proxy/config/first-use-packages.txt) is the authoritative
  starter. It is a SafeYOLO-maintained example, not an imported OpenAI preset
  or a package-trust assessment. Other destinations are denied unless an
  existing, more specific policy permits them.
- **Unrestricted destinations:** explicitly remove the setup destination
  exclusions. Other existing controls and custom restrictions still apply.

For starter hosts with a credential-only rule, setup supplies the missing
network permission. An explicit host denial remains a denial.

StevenBlack is an alternative adware/malware list; it is not the threat-only
default. To use it, supply `--feed stevenblack`. For custom endpoints, configure
a private source file through `policy feeds configure FILE`, then use
`--feed NAME`. Its format, matching scope, freshness and failure policy belong
to that source. Review those settings before choosing it. No provider endpoint
or key needs to appear in command arguments.

Protective DNS is not selected by this command. Current connections use the
host resolver, or the configured parent proxy's resolution path. Supporting a
specific resolver requires routing and failure/degradation checks in those
owners; see the bounded DNS follow-up in [#1778](https://github.com/craigbalding/safeyolo/issues/1778).
Saving a resolver preference would not establish filtering. Setup changes no
host-wide DNS settings and offers no inactive DNS toggle.

## Content choices

Content checks are separate from credential-header protection. The existing
`secrets` rules block selected key and private-key formats; some secret-like
patterns are log-only. The existing `pii` set logs email, card-number and
US-SSN-shaped matches. PII detection does not block disclosure.

The scanner checks supported HTTP and WebSocket text in both directions.
Individual rules select bodies, URLs and/or headers. PII and literal keywords
check bodies. Streamed or unsupported text is not a clean scan. Patterns have
limited coverage and can produce false positives. Selecting blocking checks
enables directional enforcement, including existing custom blocking rules.
Selecting no additional built-in patterns preserves existing custom rules.

For a custom list, keep a private TOML file on the host. An agent may prepare
the file and example matches/non-matches for review. Private examples do not
need to be sent to a model. Literal keywords are escaped before compilation:

```toml
keywords = ["internal-project[42]"]
# Matches: internal-project[42]. Does not match: internal-project442.

[[scan_patterns]]
name = "internal-ticket"
pattern = '\bPRIVATE-[0-9]+\b'
target = "request"
scope = ["body"]
action = "block"
# Matches: PRIVATE-123. Does not match: PUBLIC-123.
```

Choose **Review a custom keyword/pattern file** and enter its path. Setup
validates the patterns with the shared scanner and shows expressions, scopes,
directions and actions before applying. Matching values are not added to new
setup diagnostics. A conflicting existing rule name must be reviewed through
the ordinary `policy check/apply` path or given a distinct name.

## Automation and activation

For an already initialised instance, this explicit command selects and applies
the recommended network and secret checks without waiting for input:

```sh
safeyolo policy setup --network recommended --content secrets --apply --json
```

Use `--preview` instead of `--apply` for a read-only candidate. Automation must
supply both choices. Use the same command with `--instance-dir PATH` to select
another instance. Unattended `agent create/start` callers must select their
policy explicitly before starting traffic; setup does not impose a new policy
on existing supplied/adopted configurations.

With a reachable proxy, setup uses the existing policy activation transaction
and rechecks the reviewed saved policy and selected feed configuration under
its lock. With the proxy stopped,
setup saves a validated policy and reports live activation as unverified. After
starting that instance, use `policy show` to inspect saved/active agreement.
A first interactive launch checks activation before starting its new agent.

If no accepted snapshot satisfies the selected failure policy, failed
acquisition retains source configuration and retry state without applying the
policy choices. It does not label missing/stale data protected. Inspect
`policy feeds status`, then retry the selected source with `policy feeds refresh
NAME`, or change the choices with `policy setup`. Accepted usable snapshots
remain available under the source's existing failure policy. If activation is
uncertain, inspect `policy show` before another apply; setup does not replay a
possibly completed activation automatically.
An explicit stale-retain source can retain its last accepted members; setup
labels that state as stale, rather than fresh threat protection.
