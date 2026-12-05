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

## Start a SafeYOLO coding agent

From the operator shell for the selected instance, enter the configured guest:

```sh
safeyolo agent shell AGENT
```

Replace `AGENT` with the configured name. In the guest shell, run the launcher SafeYOLO generated:

```sh
~/.safeyolo-command
```

Use `~/.safeyolo-interactive-command` if it is the configured entry point for that guest. Verify the exact launcher can start the intended harness and run a neutral command as the same user. The launcher supplies the harness environment and authentication. Fix missing fixture inputs or report what blocks the standard launch. Keep credentials out of instructions.

## Check the handoff

Before asking the person to run the test, review the instructions against these points:

- The starting state, first action, shell or UI, and expected visible results are clear.
- The person drives the actions and decisions under test. Explain which fixture setup is already complete and which steps they will perform.
- Include the stopping point and any restoration needed after a test action, including after a failure.
- Keep preflight and prior automated results separate from the person's observations. Record human acceptance only after the person reports what they experienced.
