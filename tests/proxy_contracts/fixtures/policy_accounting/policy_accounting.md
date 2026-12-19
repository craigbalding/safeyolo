# Policy file accounting

This contract test sends Hypertext Transfer Protocol (HTTP) requests to an owned
origin and uses the pinned NATS message service. It uses the existing native
instance and current-run identity fixtures. The identity fixture does not boot
a guest or prove isolation.
The saved policy contains synthetic names and credentials. It does not contain
the factory policy.

The small policy has one current-run credential grant. The large policy adds
64 unrelated credential grants and unrelated network rules until the document
reaches approximately 317,000 bytes. Both cases require the same request results
and upstream deliveries. Fixture installation, approvals, policy activation and
NATS setup are outside measured intervals.

Each result records the workload, proxy version, platform, central processing
unit (CPU) time, duration, request latency, policy identity and observed file
operations. CPU time comes
from the proxy process, at the resolution reported by `/proc`. Idle observation
lasts 4.01 seconds. The unchanged-source baseline records descriptive counts and
timings. It does not assert the current number of unnecessary reads or a timing
threshold. The migration checks below require zero authorization reads and
compilations.

## Run the unchanged source

Use a Linux checkout and the trusted dependency lockfiles. Build the assigned
source revision with `SAFEYOLO_BUILD_REVISION` set to its full commit identifier.
Use `scripts/cargo_with_space.sh` and retain the configured storage reserve.
Build only the proxy and host command-line interface (CLI) in a compatible warm
Cargo target. Select the matching `safeyolo-coord` executable already required
by the native fixture.
The test needs a C compiler and the locked Python development dependencies.

Before running the command, set `SAFEYOLO_NATIVE_ARTIFACTS` to the directory
containing those three executables. Set `SAFEYOLO_RUST_PROXY` and
`SAFEYOLO_NATIVE_CLI` to the corresponding absolute executable paths. Set
`SAFEYOLO_BUILD_PROFILE=debug` for a development build. An optional
`SAFEYOLO_COORD_NATS_BINARY` selects an existing supplier; the product verifies
its platform pin. Otherwise the product obtains pinned NATS through the configured
proxy. Keep the proxy and certificate authority environment.

From the checkout, run:

```sh
uv run --frozen python -m pytest -q -s tests/proxy_contracts/fixtures/policy_accounting/test_policy_accounting.py \
  --basetemp "$PWD/policy-baseline-results"
```

Expected result: both cases pass. Each case prints its `policy-accounting.json`
path. Retain the result and normal test output. The file observer uses
`LD_PRELOAD` only in fixture children. It records successful policy opens,
positive read calls and writes, without recording file contents. The normal
proxy has no source accounting hooks, so parse and compilation fields are null.

## Count parses and compilations

Use a separate disposable checkout of the same assigned revision. Run
`policy_accounting.py` from this test directory with that checkout's absolute
path as its argument. The script installs observation hooks in that checkout;
it refuses a second installation. Inspect and retain its source diff as the
test-only accounting delta. Do not apply a policy repair to this source.

Build that checkout's proxy with the same toolchain, profile and source identity.
Reuse compatible warm inputs. Keep its output separate from any binary still
used by the unchanged-source run. Point `SAFEYOLO_NATIVE_ARTIFACTS` at a directory
that contains the instrumented proxy, matching host CLI and `safeyolo-coord`.
Select those same paths with `SAFEYOLO_RUST_PROXY` and `SAFEYOLO_NATIVE_CLI`, and
set `SAFEYOLO_POLICY_ACCOUNTING_EXPECT=1`. The host CLI can remain the
unchanged-source binary. Both runs must use the same test version.

Expected result: the known startup/activation load produces read, parse and
compile events. `policy-hooks.tsv` records only the proxy's call sites and
counts. The independent file observer also detects the known read. Results
exclude events from setup CLI children by process identifier.

The compiler counter means entry to `Policy::from_document_inputs`, which builds
the evaluated policy. The policy uses Tom's Obvious, Minimal Language (TOML).
Parse counters cover the policy parser entry points and direct TOML document
reads used by Coord identity and inventory. Calls from `native_config.rs` parse
`config.toml` through the same helper. They use the separate `config_parse`
counter and remain part of live room checks.
Read hooks include issued-access validation, bounded grant metadata reads,
host-agent lookup, gateway source hashing, scheduled jobs, peer support,
host catalogue reconciliation and watcher list discovery.
Synchronous watcher checks and list discovery mark their nested hooks as
`watcher`. Each instrumented idle window must record a `watcher_check` event
before zero read, parse and compilation counts can pass. Other hook sites
remain visible; an idle phase contains background work without request traffic.
Compare hook reads with independent file opens to find an indirect reader that
needs a hook. The observer follows replacement of the selected policy path.
The test also checks the inode, size, modification time and digest before and
after each measured phase to detect actual policy changes.

These are instrumented measurements. File interposition and hook logging add
overhead. Keep them separate from measurements of the unchanged source, and
report the actual build mode. The Linux guest result does not establish native
host performance or macOS behavior. The live nested proxy needs its own bounded
before-deployment observation through its existing access owner. Do not restart
that proxy or edit its policy to run this fixture.

Migration owners can reuse the fixture and accounting with their changed paths.
Their zero-read and zero-compilation assertions must cover their real request
boundary. Do not turn the baseline's bad counts into expected product behavior.

Run `test_coord_policy.py` with the instrumented proxy for local Coord
authorization. It sends 100 messages through a real delegated room grant.
It also checks reads, receive, waits, attention, the populated six-call Work
refresh, invalid saved policy and successful activation. The `coord` hook scope
covers synchronous policy acquisition and shared room projections on their
executing threads. Each measured phase requires zero authorization reads,
parses and compilations. Background source work remains separate in the report.
The independent file observer retains total file activity.
The wait control observes a pending NATS pull before activation and live
revocation. It preserves admitted messages and checks that none are replayed.

Run `test_policy_accounting.py::test_issued_access_uses_active_policy_and_matches_scope_before_validation`
with the instrumented proxy to check issued access.
It repeats each network and credential case 100 times, including unrelated
destinations, ports, methods, CONNECT and credential fingerprints. It requires
zero policy reads, parses and compilations during synchronous issued-access
validation. Other background work remains separate. Total read hooks must match
the independent file observer. The known startup load
must still trigger both observers. Validation counts show that unrelated scopes
do not reach live validation. The test records the number and elapsed
nanoseconds of grant JSON decoding separately from validation and log output;
these measurements do not impose a timing threshold or select a grant cache.

## Measure the Work page

With the same binary selection, run `test_work_page.py` in this directory through
the same pytest command. It runs three separate native instances: small,
same-size comment-padded, and structured with 5,000 unrelated agents. Initial
readiness completes policy activation before fixture setup and measurement.
No policy change overlaps the controls.
The test allows 120 seconds for startup because native discovery checks saved-agent
paths for all 5,000 entries. Startup stage timings remain in `installed/process.log`,
outside the request measurements. This setup deadline is not a product timing
requirement.

Each instance has 40 open Work items, two claimed items, two completed items,
two cancelled items, five current signals and two named workers. The fixture
checks full and paginated lists, all four state filters, current signals, and
the worker labels. Each route has three samples. The fixed refresh launches
four filtered Work lists concurrently with page limit 100. It then reads
current signals, followed by room state. Each batch also has three samples.

`work-page-accounting.json` contains per-route counters, proxy CPU, client
connection setup, request time, JavaScript Object Notation (JSON) decoding,
and end-to-end batch times. Decoding occurs in the persistent Python driver.
There is no per-call executable startup. Four client threads start
before measurement. The reported scheduling and validation cost is batch wall
time minus the longest of the four list calls and the two serial calls. It
includes the driver's result assertions. Application rendering is excluded.
Keep this six-call workload fixed for the proxy comparison. An unfiltered list
is measured separately; it does not replace that refresh.

Run `test_policy_accounting.py::test_gateway_grant_hits_and_misses_use_active_state`
with the same instrumented proxy to check gateway grants. It sends 100 requests for each risky and missing-route hit and miss,
with zero and 64 unrelated grants. The synchronous `gateway` hook scope must
contain zero policy reads, parses and compilations. The report retains total
file activity and background work separately. A successful once response is a
separate durable-write phase. Its policy identity must change, and the next
request must fail to reuse the consumed grant. The `policy_save` counter counts
writer calls; the changed policy and observed response establish persistence.
Atomic replacement writes a temporary file, so the existing file observer does
not count those temporary-file bytes as writes to the selected policy path.

## Check approval reads and reviewer authorization

With the same binary selection, run `test_approval_policy.py` through the pytest
command above. It uses two controlled current-run identities, a real pending
network request, local reviewer and operator reads, deferral and rejection.
No request reaches the origin. This fixture does not boot guests or prove a
model wake.

The instrumented build records synchronous approval views and reviewer checks
under the `approval` scope. Each measured path must enter that scope and perform
zero policy reads, parses and compilations. The ordinary file observer retains
all policy I/O, including background work outside that scope. Setup, explicit
saved/active assessments, deliberate permission writes and receipt recovery
remain separate. `approval-policy-accounting.json` retains the binary identity,
measurements and observed file operations.

For scheduler policy source or counter-fixture changes, the native selector
enables scheduler accounting. Only that selection adds `--scheduler` hooks and
builds the existing library witnesses from disposable source. It reuses the shared Cargo target
and the ordinary release profile with runtime optimisation disabled. Four
existing witnesses count policy reads, parses and compilations within job and
lifecycle polls, job execution, activation after a setup-lock wait and mandatory
cutoff. Task-local scopes follow asynchronous waits without including another
task's setup or activation. Known setup reads, parses and compilations provide
positive controls outside those scopes.

The admitted-job witness validates the adopted artifact and claims one current
occurrence. Its fixture has no installed boot inputs. It records that runner
setup error and refuses a duplicate occurrence. The cutoff witness retains both
receipt shapes, the owned host command and replacement-run refusal. Neither
witness boots a guest. The `scheduler-policy-accounting-<revision>` artifact
retains the executable, hook delta, compiler/profile, digest, measured counts,
reached guards and test output for independent review.
