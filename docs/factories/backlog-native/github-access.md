# Select GitHub access for a native backlog instance

Use this optional example when a factory needs GitHub evidence or writes.
A disposable trial needs matching native host binaries from this source;
loading the YAML alone does not establish support for its variable evidence IDs.
A factory that uses only Coord can skip service setup. The native
[backlog role contract](../backlog-native-adoption.md) still owns assignment,
publication, independent acceptance and integration. Service access does not
activate a Factory or grant any native Work authority.

## Select effects and discover access

On the owning host, recover the selected CLI, instance root, configured operator
service directory and current policy from the existing instance configuration.
Inspect `status`, `policy show`, `services list` and `services show github` with
that same CLI and root. Keep token-bearing results private. In each designated
guest, read its own `/gateway/services` privately; retain only the service,
capability, host and approved binding identities. A saved policy, valid definition
or host-side `gh` response does not establish effective guest access.

The shipped [GitHub definition](../../../cli/src/safeyolo/services/github.yaml)
offers these independent choices. The
[policy fragment](github-policy.example.toml) shows bindings for the existing
factory callers at `api.github.com`. `ci-analyst` is an ordinary designated guest,
outside the three supervised backlog roles.

| Caller and effect | Capability | Provider permission and limit |
|---|---|---|
| Existing metadata reader | `read_work`, unchanged | Individual issue and PR metadata. No Actions routes or writes are added to this grant. |
| `ci-analyst` reads retained evidence | `read_actions` | Fine-grained Actions read for the selected repository. GET the run, attempt, attempt jobs, job/steps, job logs, attempt logs, run artifacts, artifact metadata and ZIP redirect. No dispatch, rerun, cancel or deletion. |
| Owner `forge` publishes a pushed candidate | `publish_candidate` | Pull requests write. POST a PR with title, head and base; optional body and draft. This can cause configured PR event workflows to run. |
| Reviewer `lens` records evidence | `record_evidence` | Issues write or pull requests write, according to the comment target. POST an issue or PR comment. This does not answer a native check or decide acceptance. Comment event workflows may run. |
| A separately selected caller manages issues | `manage_issues` | Fine-grained **Issues: Read and write** for one approved repository. List, read, comment on, create, update and close issues through the six REST operations below. GitHub's shared issue/PR namespace also permits issue-field edits and closure of PRs, subject to provider permissions. |
| Coordinator `relay` integrates | `integrate_candidate` | Contents write. PUT a PR merge with the accepted head SHA in `sha`. Branch rules and required checks still apply. A merge can trigger configured workflows and deployments. |
| A separately selected caller retries failed CI jobs | `rerun_failed_actions` | Fine-grained **Actions: Read and write** for one approved repository. POST `actions/runs/{run_id}/rerun-failed-jobs` only (optional `enable_debug_logging`). No full-run rerun, workflow dispatch, cancellation or artifact deletion. |

Use the provider's [Actions run](https://docs.github.com/en/rest/actions/workflow-runs),
[job](https://docs.github.com/en/rest/actions/workflow-jobs),
[artifact](https://docs.github.com/en/rest/actions/artifacts),
[PR](https://docs.github.com/en/rest/pulls/pulls) and
[issue and comment](https://docs.github.com/en/rest/issues) documentation to check
the actual credential's permissions and repository selection. Organization
approval, token expiry, SSO requirements, rate limits and artifact retention can
still prevent access. A missing or expired log/artifact is unavailable evidence.
Do not dispatch or rerun a workflow to make historical reads work. The default
factory roles above offer neither effect; retrying failed CI jobs requires
selecting `rerun_failed_actions` separately. This definition also offers no
release publication. The issue capability's PR effects are described below.

Keep credentials in the selected host's existing credential owner. The example's
four credential names are references, not supplied secrets. Provider scopes can
be broader than a gateway capability; inspect both before adoption. Keep Git
fetch/push on [github-git](../../../cli/src/safeyolo/services/github-git.yaml)
and the existing [Git transport](../../credentials.md#github-git-https-access).
Opening a PR does not push a branch. Native Lens acceptance remains separate
from both GitHub evidence comments and merge permission.

Each caller has one selected GitHub capability. If one guest needs a different
combination, first inspect existing access and reuse a sufficient contract.
Prepare only a missing combination through the existing service and policy
owners; do not silently widen `read_work` or copy another caller's token.

## Manage repository issues

Select `manage_issues` separately for a caller that needs the issue lifecycle.
Its contract template is `github.manage_issues.v1`. The operator binds `owner`
and `repository` to one approved repository. Grant only the needed operations
through the existing binding controls. The policy fragment does not grant this
capability to any factory role. `read_work` remains read-only, and
`record_evidence` remains comment-only.

In these REST paths, `owner` and `repository` are the approved bindings, and
`issue_number` selects the issue within that repository.

| Operation | REST request |
|---|---|
| `list_issues` | `GET /repos/{owner}/{repository}/issues` |
| `read_issue` | `GET /repos/{owner}/{repository}/issues/{issue_number}` |
| `list_issue_comments` | `GET /repos/{owner}/{repository}/issues/{issue_number}/comments` |
| `create_issue` | `POST /repos/{owner}/{repository}/issues` |
| `update_issue` | `PATCH /repos/{owner}/{repository}/issues/{issue_number}` |
| `comment_issue` | `POST /repos/{owner}/{repository}/issues/{issue_number}/comments` |

Use a fine-grained token with **Issues: Read and write** and access to the
selected repository. Use REST requests, such as `gh api` with an explicit
method. `gh issue create` and `gh issue close` use `/graphql`, which this
capability refuses. It also refuses DELETE, PR merge, workflow, branch/ref,
check-run and release routes. Unknown query and JSON body fields are refused.
The shipped definition contains the allowed fields and their constraints.

GitHub treats every pull request as an issue with the same number. Issue lists
can therefore include PRs. `PATCH /issues/{issue_number}` can edit issue fields
or close a PR when the token's provider permissions allow it. This capability
does not guarantee issue-only writes. It cannot push code or merge a PR.
Issue and comment changes can trigger configured GitHub workflows. After a lost
write reply, read the target's current state before any retry.

## Prepare and explicitly adopt

Reuse the [factory service-selection workflow](../../../cli/src/safeyolo/agent_context/skills/safeyolo-factory/references/design.md#select-service-access)
and [commissioning discovery](../../../cli/src/safeyolo/agent_context/skills/safeyolo-commission/references/discovery.md).
Before a disposable trial, inspect its current guests, resource use and effective
access. Preserve other instances and running work. Select an existing retained
run/attempt, job and artifact for the repository; select controlled PR and comment
targets for writes. Preparing this example authorizes no activation, credential
creation or provider effect.

On the owning host, set `selected_cli`, `selected_root`, `selected_checkout`,
`operator_services` and `candidate_policy` from that selected setup. The last
variable names the complete private candidate policy, not the fragment. The
following checks read files and activate nothing:

```sh
"$selected_cli" --version
"$selected_cli" --instance-dir "$selected_root" status
"$selected_cli" services check "$selected_checkout/cli/src/safeyolo/services/github.yaml"
"$selected_cli" --instance-dir "$selected_root" policy check "$candidate_policy"
```

Replace both repository placeholders and the credential references in the
fragment. Replace `download.example.test` and `/EXAMPLE-ARTIFACT-PATH` with the
already-selected redirect host and path. Keep signed query values private and
outside the policy. Merge only the selected callers/effects into the instance's authored
policy through its existing [policy authority](../../../cli/src/safeyolo/agent_context/skills/policy-authoring/SKILL.md).
The `hosts` form uses `hosts."api.github.com".rules` for the network rules;
top-level IAM `permissions` are not compiled alongside `hosts`. The fragment
adds no host-wide network allow. Its analyst-specific API denial permits the
selected repository's more specific GET rule with a permissive network default,
while refusing plain API reads outside that selection. Inspect other effective network rules before
claiming cross-repository refusal. Broader operator-authorized access remains
an operator choice and prevents that confinement claim.

HTTPS first sends an authority-form `CONNECT host:443`, which has no repository
path. The analyst's explicit CONNECT rules admit that transport at the API and
selected download host. The proxy then inspects and evaluates the enclosed
request separately. Keep TLS inspection enabled and keep both hosts outside
passthrough or ignored-host selections. The API GET and gateway operation rules
still enforce the repository and method; the download GET rule enforces the
selected path. A CONNECT allow does not grant those application requests or
credential use. Check both CONNECT authorities as well as the GET/refusal
cases before activating a changed policy.

After the existing authority owner selects adoption for this disposable root,
copy the reviewed definition into its configured operator service directory:

```sh
install -m 0644 "$selected_checkout/cli/src/safeyolo/services/github.yaml" "$operator_services/github.yaml"
"$selected_cli" --instance-dir "$selected_root" services show github
"$selected_cli" --instance-dir "$selected_root" policy apply "$candidate_policy"
"$selected_cli" --instance-dir "$selected_root" policy show --json
```

Check that the accepted catalogue contains the selected capabilities and that
`saved_matches_active` is true. Loading or saving does not establish activation.
Existing [service authorization, binding and credential controls](../../credentials.md#authorization-binding-and-risk-approval)
also support preparing a missing grant with `services authorize` and
`services bind`; do not repeat already-applied grants. Resolve only an actual
pending canonical approval through its current owner, then read effective
access before retrying. Do not copy host Admin credentials into a guest.

## Read from the designated analyst guest

In the adopted `ci-analyst` guest, use its existing proxy/CA environment and a
private disk-backed working directory. Python 3 and curl are needed for this
example. Set the six variables below to the selected repository and retained
evidence IDs. These requests read historical data and write local files only.
The script obtains the guest's own token privately and passes headers on curl's
standard input, outside process arguments. It does not print tokens or signed URLs.

```sh
python3 - "$owner" "$repository" "$run_id" "$attempt" "$job_id" "$artifact_id" <<'PY'
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

owner, repository, run_id, attempt, job_id, artifact_id = sys.argv[1:]
api = "http://_safeyolo.proxy.internal"
request = urllib.request.Request(api + "/gateway/services", headers={
    "Authorization": "Bearer " + Path("/app/agent_token").read_text().strip(),
})
with urllib.request.urlopen(request, timeout=15) as response:
    access = json.load(response)["authorized"]["github"]
assert access["host"] == "api.github.com" and access["capability"] == "read_actions"
headers = "Authorization: Bearer " + access["token"] + "\nAccept: application/vnd.github+json\n"
base = f"https://api.github.com/repos/{owner}/{repository}/actions"
paths = {
    "run.json": f"runs/{run_id}",
    "attempt.json": f"runs/{run_id}/attempts/{attempt}",
    "jobs.json": f"runs/{run_id}/attempts/{attempt}/jobs?per_page=100&page=1",
    "job.json": f"jobs/{job_id}",
    "artifacts.json": f"runs/{run_id}/artifacts?per_page=100&page=1",
    "artifact.json": f"artifacts/{artifact_id}",
    "artifact.zip": f"artifacts/{artifact_id}/zip",
}
for filename, path in paths.items():
    subprocess.run([
        "curl", "--fail", "--silent", "--show-error", "--location",
        "--proto", "=https", "--proto-redir", "=https",
        "--header", "@-", "--output", filename, base + "/" + path,
    ], input=headers, text=True, check=True)
read = lambda name: json.loads(Path(name).read_text())
assert read("run.json")["id"] == int(run_id)
assert read("attempt.json")["run_attempt"] == int(attempt)
assert read("job.json")["run_id"] == int(run_id)
assert read("artifact.json")["workflow_run"]["id"] == int(run_id)
print("Selected historical run, attempt, job steps and artifact retrieved")
PY
```

The contract binds the repository, not a run-specific response relationship.
Verify the returned head/attempt/job and artifact's workflow link before using
the evidence. Page further when `total_count` exceeds the returned list. Job
steps are in `job.json`; job logs use `jobs/JOB_ID/logs`, and attempt logs use
`runs/RUN_ID/attempts/ATTEMPT/logs`. Select the retained log or JUnit artifact
needed by the investigation; successful metadata reads alone are insufficient.

GitHub returns a redirect for artifact/log downloads. Curl's ordinary
cross-host redirect handling drops Authorization. Keep `--location-trusted`
off and do not reapply the gateway token at the destination. The host-held
GitHub credential must reach only `api.github.com`. Inspect the actual redirect
privately and authorize its download host through the existing network owner
when needed. Include the same analyst/443 CONNECT admission and a separate GET
rule for its selected path, as shown in the fragment. Do not map the download
host to the GitHub service. A signed download URL is
temporary authority and must remain private. A network refusal holds that
download, not the completed metadata reads.

## Verify the selected effects

From the analyst's own guest, verify refusal of another owner/repository with
and without a gateway token, POST rerun, POST PR/comment and PUT merge. Do not
send an allowed write to production as a negative control. Use a disposable
controlled repository and the designated caller's own binding for each offered
write. The owner posts `/repos/OWNER/REPOSITORY/pulls`, the reviewer posts
`/repos/OWNER/REPOSITORY/issues/NUMBER/comments`, and the coordinator puts
`/repos/OWNER/REPOSITORY/pulls/NUMBER/merge` with the exact accepted `sha`.
Use the same private token retrieval/header-input pattern and the JSON fields
documented in the capability. Check the actual PR/comment/merge result before
any retry. A lost write reply requires target inspection, not another POST.

The coordinator must still read native acceptance, verify the unchanged PR head
and satisfy merge requirements. The gateway does not infer a native acceptance
decision from a GitHub comment or validate that the supplied SHA was accepted.

The focused control is `tests/proxy_contracts/test_github_factory_access.py`.
It loads the shipped definition and policy fragment, runs a real native proxy against owned HTTP
targets, observes all read paths, every offered write, repository and role
refusals, unchanged metadata-only access and redirect credential custody. It changes only the fixture origin and HTTP auth
transport. This is controlled protocol evidence, not proof of disposable
sandbox adoption, live GitHub access, actual provider mutations or media import.
Retain those reached guest/provider results and missing inputs separately in
the existing Work result. The [media walkthrough](../../../cli/src/safeyolo/agent_context/skills/safeyolo-commission/recipes/media-ingestion/v1/recipe.md#verify-the-selected-worker-through-service-gateway)
requires no GitHub role, credential or Coord change.
