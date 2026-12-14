# Native state continuity

The installed continuity procedure uses the native CLI and proxy. Supply the
selected executable with `--native-cli` or `SAFEYOLO_NATIVE_CLI`. Use synthetic
credentials and owned state for these checks.

The current installed native continuity procedure is
[`installed_state_transition.py`](../tests/blackbox/installed_state_transition.py).
It checks four authenticated native process lifetimes through restart,
replacement, revocation and deliberate recovery. It retains flow bodies/tags/audit,
circuit reset and non-resurrection, catalogue/grants, Coord attention and external
lease ownership, OAuth refresh/use, process-local task
reset, trusted TLS, private file modes and owned cleanup. This is installed host
composition; it does not establish guest or hardware isolation.

The independent Linux replacement receipt is
[the installed continuity disposition](https://github.com/craigbalding/safeyolo/issues/320#issuecomment-5953726186).
The independent macOS replacement receipt is
[the current package/HTTPS/native-continuity disposition](https://github.com/craigbalding/safeyolo/issues/320#issuecomment-5959049462).
It records installed host observations on Bristol at
`d96be08333e8a44d3ee7d534f3c90ee0fcda6e3f`.
The separate [physical VZ replacement assessment](https://github.com/craigbalding/safeyolo/issues/320#issuecomment-5961923767)
records isolation at `a94285c9`, two-live-guest access at `356fcd5e`, and
lifecycle's five default-guest-trust TLS cases, mixed drain and three subject
cycles with a separate live owner at `1deaaee7`. Five platform-specific
isolation assertions were skipped and remain unproved by those runs.
The maintained runner selects continuity on Linux and hosted macOS, but
selection alone is not a passing observation.
The native CA import fixture in `proxy/component-tests/runtime/tls.rs` accepts both supported RSA
PEM key encodings, preserves the supplied bytes on reload and rejects a missing
root without creating a replacement. Current circuit reload/restart controls
remain in `tests/proxy_contracts/test_circuit_reload.py`.

Current native declaration coverage lives in
`proxy/tests/native_coord/inventory.rs`. Its named restart test checks complete
declaration-set replacement and retained declarations through proxy and NATS
restarts, using authenticated clients and current native bootstrap and grants.
`proxy/tests/coord_fixture.py` uses the native CLI to prepare the owned NATS
runtime and shutdown room for both `coord_wait_shutdown` tests. Those tests check
subscription and consumer reclamation, exact audit deltas, listener cleanup and
absence of fabricated replies for initial and restarted owners. Active waits and
provider-owned leases remain under their owners; the proxy does not persist
their live state.
