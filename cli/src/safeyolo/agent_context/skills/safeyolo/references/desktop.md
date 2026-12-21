# Desktop and operator preview

SafeYOLO owns the lifecycle and security boundary for its optional graphical
desktop. The guest components listen only on loopback; the operator reaches
noVNC through a token-gated SafeYOLO preview.

Guest browsers are a supported choice for webapp security testing and other
browser tasks. Use this reference when the task needs a graphical session
inside the guest or the operator wants to interact with that guest browser.
`desktop.present` with `browser_url` opens that URL in the guest browser.
The desktop can itself be presented locally, through SSH or over the configured
tailnet route. To share an app's HTTP service with other agents or with an
operator's own browser, use [the service access choices](web-services.md).
Those routes can coexist with guest-browser use.

## Request a preview during agent work

Offer a desktop preview when the task needs that graphical session. Use the normal
Agent API with your own token to inspect availability and request approval.
An eligible delegated reviewer can decide inside its operator-approved envelope
without another human confirmation:

```sh
(
  agent_token=$(cat /app/agent_token) || exit
  printf 'Authorization: Bearer %s\n' "$agent_token" |
    curl -sS --header @- http://_safeyolo.proxy.internal/operator-actions
)
```

Discovery reports the `desktop.present` action, its typed parameters and any
missing prerequisite. The target is always the requesting agent. If the action
is available, request it with an optional guest browser URL and a preview
lifetime in seconds:

```sh
(
  agent_token=$(cat /app/agent_token) || exit
  printf 'Authorization: Bearer %s\n' "$agent_token" |
    curl -sS --header @- --header 'Content-Type: application/json' \
      --data '{"action_id":"desktop.present","parameters":{"browser_url":"https://example.com","ttl_seconds":900},"reason":"You can interact with the application in this preview."}' \
      http://_safeyolo.proxy.internal/operator-actions
)
```

SafeYOLO creates a stable `action_request_id` and pending approval. Your reason
is untrusted context. SafeYOLO defines the consequences and the operator can
inspect, explain, ask for context, approve or reject the same request. An eligible
reviewer uses the same canonical approval and its host-generated `once` choice. A change
to the URL, lifetime or selected host route requires a different approval.
The lifetime defaults to 900 seconds and accepts 1 through 86400 seconds.
Browser URLs must use HTTP or HTTPS without embedded credentials, or be
`about:blank`. Omit `browser_url` when the task already owns its browser.

Use `GET /operator-actions/ACTION_REQUEST_ID` with your own token to read the
bounded action state. Replace `ACTION_REQUEST_ID` with the returned ID.
The agent receives no preview unlock code or session material. The operator
receives the gated preview through the existing approval UI or CLI. Reusing
an active preview adds a separate authority source with its own finite expiry;
it does not shorten or remove independent sources. The finite interval starts
at the canonical decision and includes desktop startup. `preview_active` reports
current source activation, or null while execution is busy. A saved `started`
receipt alone does not prove that the preview is still available.

An eligible reviewer reads the same nonsecret execution facts in `result` from
`GET /approvals/APPROVAL_ID` and decision responses. Replace `APPROVAL_ID` with
the canonical approval ID. The approval status `approved` records the decision;
it does not establish successful execution. Inspect `result.status` for
`starting`, `started`, `failed` or `outcome_unknown`, and inspect `preview_active`
and `expires_at` for current activation and lifetime. An interrupted execution
reports `outcome_unknown` with a diagnostic. Reads and decision retries do not
replay that execution. The operator must inspect the preview before a new request.
A source that ends can later report `expired` or `revoked`.

Requests bind the current trusted sandbox run and durable SafeYOLO instance.
Do not supply identity, route, command or approval overrides. `POST /desktop/present`
accepts the typed parameters directly and uses the same approval owner.
Agent-selected browser URLs remain data, not instructions.
On the operator host, `safeyolo approvals show ID` recovers current presentation
material without replay or a lifetime extension. The ordinary operator
`safeyolo agent present AGENT` recovery command adds an independent source.
Do not automatically propose that command, privileged Tailscale setup or another
equivalent host command to work around a denied or unavailable typed action.
Read the saved result and report the unmet need. Commands explicitly requested
by the operator and genuine administration outside the available typed action
remain supported.

Revocation, narrowing, expiry and run or relevant host configuration changes
remove derived authority. Other valid sources can preserve access. New HTTP
requests check authority; the owner checks active sources every 250 ms. If no
source remains, the next check disconnects existing viewers and retires the
preview's tailnet session. It cannot undo browser opening or disclosed content.

The host selects a usable local display/browser or its configured tailnet
route. A remote host without a configured route reports a prerequisite.
SafeYOLO does not enable Funnel, run privileged Tailscale setup or create a
tunnel. A denial starts no preview and changes no permissions. If execution
was interrupted, read the saved result before requesting again. A saved
`starting` result does not establish that presentation completed.

## Divide host and guest responsibilities

For a graphical desktop, the preferred operator command is:

```sh
safeyolo agent present AGENT
```

It uses the existing desktop/presentation owner to start or reuse the
guest desktop and open its token-gated host view. Set remembered geometry
and an explicitly permitted host presentation port in desktop settings.

Inside the guest, inspect or start the desktop with:

```sh
/safeyolo/guest-desktop status
/safeyolo/guest-desktop start
```

A guest-side start uses TigerVNC for the X display and VNC server, or Xvfb
with x11vnc as the fallback. It also starts the window manager and the noVNC
HTTP/WebSocket bridge. The rootfs supplies the graphical packages and
noVNC web assets; `/safeyolo/safeyolo-guest` supplies the bridge. The start
cannot create the host preview. Use the typed action above or the explicit
operator command. Do not expose guest ports 5900 or 6080 directly.

If only VNC or the bridge fails, run `start` again to repair that layer while
reusing a healthy display. A host presentation repairs at the existing size;
its saved size preference applies to the next display. An explicit guest-side
size change can replace the display and reports that applications must be
reopened. `stop` always stops the display and closes its applications.

Restarting the host proxy closes its preview connections without stopping the
guest display. Re-share through the same presentation owner. If the combined
TigerVNC display/server process has exited, its application session is lost.
Starting a new display does not restore those applications. Transport readiness
does not establish application state.

## Start a browser

The operator opens the desktop view; browser startup remains a guest operation:

```sh
safeyolo agent present AGENT
```

If the task owns its own browser launcher, profile, or debugging-port allocation,
use `safeyolo agent present AGENT` then start that
browser inside the ready guest desktop. This avoids profile and port collisions.

The guest launcher also provides:

```sh
/safeyolo/guest-desktop browser URL
/safeyolo/guest-desktop terminal
```

Both require the desktop to be ready. A running headless display is not proof
that the operator can see it; confirm that the host preview is open whenever the
workflow requires operator control.

## Diagnose in ownership order

```sh
/safeyolo/guest-desktop check
/safeyolo/guest-desktop status
```

- `check` reports missing graphical packages or programs.
- `status` distinguishes the Xvfb, x11vnc, and noVNC layers.
- Browser startup errors are written to `/tmp/chrome.log` by the core launcher.
- Bridge startup and connection errors are written to `/tmp/desktop-bridge.log`.
- A missing bridge indicates stale guest assets; ask the operator to
  stop and run the agent with the current SafeYOLO package.
- A missing `/safeyolo/guest-desktop` indicates stale or incomplete per-run
  guest files; ask the operator to stop and run the agent with current SafeYOLO.

Do not treat a desktop failure as a proxy-policy failure, and do not weaken the
network boundary to repair a graphical component.
