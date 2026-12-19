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
operations. Linux CPU time comes from the proxy process at the resolution
reported by `/proc`. macOS uses libproc CPU ticks converted with the host's
Mach timebase. The tick unit does not establish accounting update resolution;
the macOS report leaves that resolution unknown. Idle observation
lasts 4.01 seconds. The unchanged-source baseline records descriptive counts and
timings. It does not assert the current number of unnecessary reads or a timing
threshold. The migration checks below require zero authorization reads and
compilations.

## Run the unchanged source

Use a Linux or macOS checkout and the trusted dependency lockfiles. Build the assigned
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

On a confined macOS account, select four distinct permitted loopback ports
with `SAFEYOLO_POLICY_ACCOUNTING_PORTS`, in this order: origin, Admin, NATS
client and NATS monitor. For the serialized Bristol fixture, the assigned
slots can be `46370,46371,46372,46373`. Recheck availability before the run;
this setting does not reserve the ports or change host confinement. Work uses
only the last three ports. Supply pinned Darwin NATS and the locked Python
dependencies through the existing offline route. Keep the host's required
compiler environment, including `DEVELOPER_DIR` on Bristol.

From the checkout, run:

```sh
uv run --frozen python -m pytest -q -s tests/proxy_contracts/fixtures/policy_accounting/test_policy_accounting.py \
  --basetemp "$PWD/policy-baseline-results"
```

Expected result: both cases pass. Each case prints its `policy-accounting.json`
path. Retain the result and normal test output. The file observer uses
`LD_PRELOAD` on Linux and `DYLD_INSERT_LIBRARIES` on macOS, only in fixture
children. It records successful policy opens,
positive read calls and writes, without recording file contents. The normal
proxy has no source accounting hooks, so parse and compilation fields are null.
On Linux, `file_observer` counts descriptors that match the current policy's
device and inode at observation time. `file_stale_observer` counts known policy
descriptors that no longer match. `file_unresolved_observer` records an exact
path match whose identity cannot be confirmed; these events do not prove zero
policy I/O. Open records include the supplied flags, exact-path match, opened
device and inode, current policy identity and initial policy identity.
`file_open_identities` groups equal open records and retains their counts.
The report keeps the proxy process ID and monotonic window boundaries. The
Linux `policy-file.tsv` has time, process ID, event kind and a JSON observation
in its four columns. Native hook rows keep their separate call-site format.
The Linux observer holds an unlogged `O_PATH` descriptor for the initial file
until process exit, so an unrelated file cannot reuse that inode. Current-file
aliases still count after replacement. Reads through an already open descriptor
are checked against the current identity again. An `O_PATH` open is recorded
as an open, not as a content read. The supplied flags apply to open events;
read and write events use `-1` for that field. The macOS observer and its
unclassified file counts are unchanged by this Linux correction.
macOS event windows use explicit `CLOCK_MONOTONIC`, matching the C and Rust
observers. macOS executable checks use the process birth, canonical path,
file metadata and digest before and after each measurement. The fixture keeps
private read-only executable copies. These checks do not provide Linux's
running-image handle. The controlled macOS waiting child supplies managed
identity only; it proves no VM or sandbox isolation.

Neither observer covers arbitrary direct syscalls, memory mapping or `pread`
calls. The Linux current-identity check is a separate metadata lookup after
the observed operation, so a concurrent replacement can leave an unresolved
identity. Opens of an untracked older replacement through another alias also
remain outside the Linux observation. Require the
known-load controls on the exact proxy. Unavailable observation is unknown,
never zero. A helper probe does not establish real-proxy platform qualification.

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
executing threads. Work and signal handlers keep the scope alive inside their
blocking closures, across the caller recheck and list projection. Room state
keeps the scope around each blocking inventory read. Synchronous live caller and
service-grant rechecks also keep their own scopes on their executing threads.
No thread-local scope crosses an asynchronous wait. Each measured phase requires zero authorization reads,
parses and compilations. Background source work remains separate in the report.
The independent file observer retains total file activity.
Reconciliation uses the same scope on each executing future poll. The scope
ends before the task suspends. Approval-result scans and canonical result
checks keep separate scopes on their blocking workers. The idle phase requires
completed approval, operational and outbox cycles. A separate populated window
surrounds the existing 100 sends and waits for outbox completion and a successful
attention notification flush. The original send latency, duration and CPU measurement
ends before that wait. Both background windows retain independent file-open
and read totals. Zero scoped authorization counts do not explain unattributed
opens. The strict Work-route observation check remains separate.
Named scopes also cover direction access, remote disclosure rechecks, automatic
Work authority and factory selection. A hook alone does not establish that its
path ran; those cases need reached measurements in their existing behavior tests.
The wait control observes a pending NATS pull before activation and live
revocation. It preserves admitted messages and checks that none are replayed.
Work reads use delegated room access. They cover filtered and unfiltered pages,
pagination, derived review and acceptance state, and current linked signals.
The fixture checks Work and signal refusals after a controlled run change and
delegation revocation. An invalid saved policy must leave the active reads usable.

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

Each instrumented route requires its own reached handler marker. The fixed
refresh requires markers for four Work lists, one signal list and both room-state
inventory reads. A marker from `current_policy` alone cannot satisfy that check.
Each route requires zero scoped reads, parses and compilations. Total hooked
reads must match independent policy-file opens. Background watcher reads stay
outside the authorization counts and remain visible in the total counts.
The Work entry point requires known startup reads, parses and compilations,
plus independent file opens and reads. Its negative control removes only
compiler rows from the collected reader and requires known-load rejection.

## Guard migrated authorization paths

The existing accounting installer checks selected migrated functions before it
changes source. `AUTHORIZATION_FUNCTIONS` in `policy_accounting.py` selects those
functions. The check rejects direct policy loaders, filesystem readers and TOML
parsers there. The selection includes principal lookup, configured inventory,
the online inventory caller, Work and signal handlers, issued access, gateway
matching, approval checks, support checks, operational notification targets,
diagnostic room projections, recipient cursor lookup and activated host-agent conversion.
Add a migrated consumer at its real enforcement function. Do not exempt its
parent directory or allow a current runtime deviation.

`test_accounting_guards.py` checks clean source and inserts direct-read or loader
regressions into the real selected functions. It also checks the placement of
blocking-handler scopes. The existing hosted accounting build runs these controls
before compilation. The new Coord consumer reuses that producer's retained
instrumented proxy and snapshots matching CLI and Coord commands into the same
directory. The native fixture selects that directory through
`SAFEYOLO_NATIVE_ARTIFACTS`; `SAFEYOLO_RUST_PROXY` alone does not select its proxy.
The Coord artifact retains the observation patch, build identity and results.
Each Coord result records all three consumed executable identities and verifies
the running proxy with the platform's process and executable observations.
The new Coord run and its retention require the `coord_policy_tests` selection.
The complete diff selects that consumer for affected authorization source and
accounting fixtures. Unrelated Rust, evaluator-only, standalone Coord, desktop,
lifecycle and documentation edits keep their existing consumers. They do not
select the new Coord run. Existing gateway and approval conditions and inputs
stay the same. The new Coord consumer uses the retained instrumented proxy
instead of the main target path, which later Cargo commands can replace.
An approval-only fixture edit keeps its existing producer without selecting the
Coord run. Shared accounting helpers and actual Coord fixtures select that run.

`test_work_route_guard_rejects_policy_regressions` sends a real Work-list request
for each test-only regression. One case reads the saved file in the blocking
handler. The other reconstructs a policy indirectly during its live caller
recheck. Both cases must reach the handler, record actual policy reads and make
the zero-count assertion fail. The indirect case must also record parsing and
compilation. The test treats that expected refusal as success and retains the
counts in `work-regression-accounting.json`. These controls exist only in the
disposable instrumented build. Normal product builds have no regression switch.

Keep these boundaries distinct:

| Boundary | Source reads |
|---|---|
| Ordinary authorization in the selected migrated paths | Zero reads, parses and compilations. |
| Central watcher | Separate `watcher` scope; its observations remain visible. |
| Deliberate persistence and activation | Separate setup or write phase; no authorization allowance. |
| Explicit offline tools | May load saved policy when no activated runtime exists. |
| Explicit saved-versus-active diagnostics | May inspect source; does not establish runtime authority. |

The source check recognizes common spellings in selected rustfmt functions. It
does not parse Rust or follow arbitrary helpers, aliases, macros or new threads.
Behavioral counts complement that check only on exercised routes and inputs.
Missing markers fail; an unexecuted route has unknown coverage. File interposition
does not observe direct system calls or memory-mapped reads. Total file activity
does not identify the authorization thread. The scoped hooks provide that
distinction; unmatched file opens fail rather than prove zero authorization I/O.
The Linux observer does not establish macOS or installed-factory behavior.
Record missing migrated handlers or executable inputs as limits. Do not infer
their results from another executable, shared helper or source-only check.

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
