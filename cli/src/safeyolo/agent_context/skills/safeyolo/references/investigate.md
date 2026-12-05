# Investigate a running SafeYOLO instance

When the operator asks you to investigate or troubleshoot this instance, start
in your own guest shell with `python3 /safeyolo/investigate`. The host opens
the session for the sandbox the operator selected. You can discover it yourself,
including while Admin or ordinary approvals are down.

The first call returns fresh observations of the proxy and your sandbox along
with the references this installation supports. Read the ones that bear on the
reported symptom using `python3 /safeyolo/investigate read REFERENCE`. Follow
the references in the replies, including a continuation when present. For
example, after an approval timeout, inspect the recorded approval if available,
then check what the relevant policy or runtime source actually observed. A
record of submission alone leaves the effective change unknown.

Continue the investigation yourself. Tell the operator what you observed, when,
what remains unknown, and which action the evidence supports. A successful empty
read and an unavailable source have different meanings. If the session has
closed, report that and ask the operator to reopen it for you only if another
read is needed. Use `python3 /safeyolo/investigate list` for fresh discovery.
