---
name: human-acceptance
description: Use before designing, revising, or handing off any SafeYOLO acceptance test that a person will perform, including the human steps of a mixed test. Preserve the real operator workflow, prepare the fixture, and check the instructions before asking someone to run them.
---

# Human acceptance tests

## Choose what the person will experience

- Identify the outcome, exact candidate, intended account and environment, and what the person must observe or decide. Include the normal entry point and any recovery path in scope.
- Let the person operate the product directly and make the relevant decisions. Keep every action under test visible, including setup when setup itself is being accepted.

## Prepare for a short, real test

- Prepare unrelated fixture setup ahead of time. Verify the fixture, credentials, permissions, and ordinary entry points in the intended environment. A neutral smoke test can prove readiness without performing the human acceptance steps.
- Use the shortest supported product commands. Show exact commands and identify the shell or UI for each step. Supply ready fixture values and group steps by terminal only when needed.
- Treat long product commands, repeated typing, and unnecessary context switches as usability findings. Keep the actual product steps visible. A new wrapper, alias, or script that drives the interaction can hide the problem the person is there to experience.

## Keep the operator's session exclusive

- Run any interactive preflight in an agent-owned terminal and harness session. Keep its conversation, queued input, and output separate from the operator's. Use a disposable fixture if separate sessions can still receive each other's input.
- Before handoff, verify that your preflight harness has exited and any helpers that could feed input have stopped. Check for pending preflight input that could reach the operator. Supply a clean starting session if you cannot verify isolation.
- After handoff, send input or change the in-use fixture only at the operator's explicit request or with their permission. This includes keystrokes, prompts, queued messages, and notifications that start a harness turn. Use read-only logs and status to diagnose a reported problem while the operator controls the session.
- If an unexpected prompt or unrelated reply appears, record the affected step as unverified. Let the operator decide whether to investigate or repeat it.

## Make the test easy to resume

Assume the operator is busy and may return after doing other work. Give them a handoff they can use without reconstructing the conversation.

- If the test moves, put a prominent pointer at the old entry point where you can safely edit it. Keep an in-use session in place until the operator exits or authorizes stopping it.
- Before handing over a replacement, retain the previous observations and stop the retired fixture using its own instance controls. Verify its launchers, guest agents, proxies, and listeners have stopped. If it is still running, tell the operator which fixture is active and resolve the overlap before calling the replacement ready.
- Lead any change notice with what moved or changed, including the directory, fixture, candidate, or command. For a move, print both the previous and current absolute paths. Print the full current path as visible text or inline code, even when you include a link. Name the shell or machine and show the next command in a copyable block.
- When the operator returns, identify the current test and the next manual step. Explain which earlier observations still apply and any step that must be repeated because of the change.

## Start a SafeYOLO coding agent

From the operator shell for the selected instance, enter the configured guest:

```sh
safeyolo agent shell AGENT
```

Replace `AGENT` with the configured name. In the guest shell, run the launcher SafeYOLO generated:

```sh
~/.safeyolo-command
```

Use `~/.safeyolo-interactive-command` if it is the configured entry point for that guest. In the separate preflight session, verify the exact launcher can start the intended harness and run a neutral command as the same user. The launcher supplies the harness environment and authentication. Fix missing fixture inputs or report what blocks the standard launch. Keep credentials out of instructions.

## Check the handoff

Before asking the person to run the test, review the instructions against these points:

- The starting state, first action, shell or UI, and expected visible results are clear.
- The person drives the actions and decisions under test. Explain which fixture setup is already complete and which steps they will perform.
- Include the stopping point and any restoration needed after a test action, including after a failure.
- Keep preflight and prior automated results separate from the person's observations. Record human acceptance only after the person reports what they experienced.
