# Coordinator-crash and reboot/recovery test protocol

## Status

Design plus a bounded, successful independent-guardian coordinator-crash PoC on an ephemeral GitHub-hosted Ubuntu runner. The evidence is limited to the exact lab commit `1b34fbfa632088fab5d5601260751b0a496799c5`; it is not a reboot/recovery test or production containment proof.

The inspected workflow artifact is `independent-guardian-coordinator-crash-evidence` (artifact ID `15929317549`). Its ZIP SHA-256 was independently recomputed as:

`50f0956afcee7f8bfd4f9a3a9f20fac8f06ce08a44becf368456e86014a05fe2`

The JSON inside the ZIP records `coordinator_returncode=-9`, `exit_observation=PIDFD_CONFIRMED_COORDINATOR_EXIT`, `events_after_kill.populated=0`, and `remaining_pids=[]`, with the guardian and coordinator in the expected sibling/child cgroup arrangement. The reported result is `PASS_GUARDIAN_REAPED_TREE_AFTER_COORDINATOR_SIGKILL`. This proves only the bounded scenario exercised by that run on that ephemeral runner/kernel.

Exact-head workflow evidence on `1b34fbfa632088fab5d5601260751b0a496799c5`:
- Independent guardian coordinator-crash PoC: run [47511772210](https://github.com/HVA09/ai-chat-app-containment-lab/actions/runs/47511772210) — success.
- Hold lifecycle contract model: run [47511772327](https://github.com/HVA09/ai-chat-app-containment-lab/actions/runs/47511772327) — success.
- Disposable PostgreSQL hold lifecycle contract: run [47511772166](https://github.com/HVA09/ai-chat-app-containment-lab/actions/runs/47511772166) — success.

## Required separation of roles

A valid coordinator-crash test must have three independently supervised roles:

1. **Workflow harness**: remains alive outside the coordinator process and records the run nonce, boot ID, and exact child-cgroup identity.
2. **Guardian**: started by the workflow harness (not by the coordinator), remains outside the target child cgroup, and receives a one-time target identity over a private pipe. It must not trust a caller-provided path without validating that the target is a direct child of the expected delegated parent and matches the run nonce.
3. **Coordinator**: owns the disposable worker tree and is the process deliberately terminated by the harness.

The guardian must be alive, confirm its expected sibling-cgroup membership, and publish a startup-ready marker before the harness opens the coordinator start gate. Only then may the coordinator create or populate the target child cgroup. The coordinator must atomically publish the target identity only after creating the uniquely named child and before moving any worker or opening the fixture source.

## Coordinator-crash scenario

1. Start the guardian as a sibling of the coordinator under the workflow harness.
2. Verify and record that guardian membership is outside the target child cgroup and remains under the same delegated parent.
3. Start the coordinator with a fresh random nonce. The coordinator creates exactly one uniquely named child cgroup under its own delegated parent.
4. Coordinator atomically publishes `{nonce, boot_id, parent_cgroup, child_cgroup}` in a run-private manifest. Guardian validates all fields against `/proc`, the current boot ID, and the direct-child relationship; it rejects path traversal, symlinks, stale nonce, and any target outside the one permitted child. The harness does not open the coordinator start gate until the guardian startup-ready marker is present.
5. Coordinator places the worker, helper, and descendant in the child cgroup and verifies every PID's membership before the fixture source is opened.
6. Harness waits for a deterministic `READY_TO_CRASH` handshake emitted only after the membership and source-open-order checks are recorded.
7. Harness sends SIGKILL to the coordinator PID (not to the guardian or workflow harness).
8. Guardian detects coordinator death using pidfd where supported, otherwise a bounded `/proc` identity check that also guards against PID reuse. It must not infer termination from a pipe EOF alone unless the protocol proves the writer set is exclusive and all inherited descriptors are closed.
9. Guardian issues `cgroup.kill` only against the validated, uniquely owned child cgroup. It polls `cgroup.events` until `populated=0`, with a strict timeout.
10. Harness independently checks guardian exit status, exact target identity, empty population, absence of remaining PIDs, and successful child-cgroup removal.
11. Missing guardian, stale boot ID, PID identity ambiguity, permission loss, timeout, malformed handshake, or any evidence mismatch must produce `INCONCLUSIVE`; no `released_verified` equivalent or PASS may be emitted.

## Negative cases required

- Kill coordinator before it publishes a target: guardian must not guess a path or kill anything.
- Kill coordinator after publication but before worker placement: only the validated empty child may be removed.
- Kill coordinator after helper/descendant placement and after source-open marker: guardian must empty the child and prove `populated=0`.
- Kill guardian before coordinator: coordinator/harness must remain fail-closed; no PASS and no release proof.
- Revoke or simulate loss of guardian permission: result must be INCONCLUSIVE; never broaden cleanup to parent or sibling cgroups.
- Replay a stale nonce or prior-run child path: guardian must reject it.
- Simulate PID reuse/identity ambiguity and a boot-ID mismatch: reject the proof.
- Leave a descendant in the child past the deadline: preserve INCONCLUSIVE evidence and do not claim cleanup success.

## Reboot and recovery boundary

A GitHub-hosted Actions runner is ephemeral and is destroyed after the job. A workflow cannot reboot that same runner and then truthfully claim it observed recovery of the same host and cgroup state. Therefore:

- Do not label a second Actions job or a new runner as a reboot test.
- Unit-test the recovery decision function with changed boot IDs, stale host identity, missing cgroup, stale generation, and absent verifier evidence; all must retain the hold and fail closed.
- A real reboot/recovery PoC requires a disposable Linux VM whose identity and evidence can be observed across a controlled reboot by an independent external controller. The controller must not be the VM under test. If no free, disposable VM with that capability is available, record the reboot gate as BLOCKED rather than substituting a simulation.
- No hosted migrations, production host changes, secrets, workers, schedulers, dispatchers, reconcilers, or cleanup activation are permitted.

## Evidence contract

Retain raw JSON containing run nonce, host identity, boot ID, kernel, parent and child cgroup identities, guardian/coordinator PIDs and cgroup memberships, all handshake states, kill request, pre/post `cgroup.events`, remaining PIDs, exit statuses, timestamps, and cleanup outcome. Hash the artifact. Bind every claim to the exact workflow commit SHA and run ID.

A workflow may report success only when the test's expected fault outcome and every assertion are satisfied. The evidence itself must still say `INCONCLUSIVE` for any run in which a required proof is missing. A green workflow is not the same as a containment PASS.

## Current gate

- Basic descendant termination and parent-control write-open denial: demonstrated on the recorded ephemeral GitHub-hosted runner only.
- Observer-loss injection: demonstrated; INCONCLUSIVE was preserved and the uniquely owned child was cleaned by the still-live coordinator.
- Independent guardian after coordinator SIGKILL: demonstrated on the ephemeral runner for exact commit `1b34fbfa632088fab5d5601260751b0a496799c5`; see the artifact and three workflow runs recorded above.
- Real reboot/recovery on the same disposable host: BLOCKED; GitHub-hosted runner lifecycle does not support this proof.
- Production/Render host delegation: NOT TESTED.
- Application SQLAlchemy/Alembic integration, worker integration, cryptographic verifier authenticity, guardian restart, comprehensive escape resistance, and production-host equivalence: NOT ESTABLISHED.
