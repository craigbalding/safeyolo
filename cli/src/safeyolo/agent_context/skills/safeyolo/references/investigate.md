# Investigate a running SafeYOLO instance

Start from the operator’s symptom. “I can’t list SafeYOLO approvals” is enough.
On the first report, check for the executable `/safeyolo/investigate` in your
own guest shell. If present, run it directly. It needs no Python or Admin API.
Check again on relevant follow-ups. The operator may have opened a session
since your last reply without telling you.

If the helper is absent or reports no open session and you need host evidence,
read your agent name from `/safeyolo/agent-name`. Give the operator one host
command using that name and their selected SafeYOLO executable and instance.
For example, for an agent named adviser on the default instance:

> I can check whether SafeYOLO can read the approval store. Run
> `safeyolo troubleshoot adviser` on the host and leave it open while I
> check. This shares instance-wide operational metadata with adviser until
> you press Ctrl-C.

If the main CLI itself won’t start, use the same-package
`safeyolo-troubleshoot adviser` entry point with the same instance selection.
If a session times out, report the unanswered read. Ask the operator for a
specific missing detail only when your available evidence can’t settle it.

The first call returns fresh proxy and sandbox observations and available
references. For a failed approvals list, run
`/safeyolo/investigate read approvals` and distinguish a successful empty
read from an unavailable store. A file error alone does not identify which
file failed. For other symptoms follow relevant references and continuations
with `/safeyolo/investigate read REFERENCE`. Use `/safeyolo/investigate list`
to rediscover sources. For an approval timeout, a recorded submission alone
leaves the effective change unknown. Report what you observed, when, what
remains unknown, and the action the evidence supports.
