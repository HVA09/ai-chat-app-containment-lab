# Disposable cgroup-v2 containment lab

This private repository contains a narrowly scoped, manually triggered Linux containment probe. It is separate from the application repository and does not deploy or modify the application.

## Run

1. For the normal bounded descendant-kill check, open **Actions → Disposable cgroup-v2 containment PoC** and run it with the default input.
2. For observer-loss fault injection, open **Actions → Observer-loss fail-closed fault injection** and select **Run workflow** on `main`. This dedicated workflow always injects observer loss; there is no checkbox to miss.
3. Wait for the job to finish. Its probe command must return nonzero, while the workflow validates the `INCONCLUSIVE` result and owned-child cleanup before reporting success.
4. Inspect the job log and download the `observer-loss-fault-injection-evidence` artifact.

The workflow is manual-only, runs on an ephemeral GitHub-hosted Ubuntu 24.04 runner, has a five-minute job timeout, and requests only `contents: read`.

## Interpretation

- `PASS_BASIC_DESCENDANT_KILL_AND_PARENT_CONTROL_WRITE_DENIAL`: this runner/kernel demonstrated the limited normal sequence recorded in the JSON evidence. This is not release-grade proof and does not establish behavior on any production host.
- `INCONCLUSIVE`: a required capability, permission, membership check, or observation was unavailable. Treat it as a failure for any activation decision.
- Injected observer loss must record `observer.status = INCONCLUSIVE_INJECTED_OBSERVER_EXIT`, record `observer_failed_closed_no_release_proof`, never emit a PASS status, and record failure-path cleanup of only the uniquely owned child cgroup. The dedicated workflow treats this expected nonzero probe exit as a passing test only after checking all evidence markers.
- A failed workflow is expected when the runner does not expose a writable delegated cgroup subtree.

## Safety boundary

The probe creates one uniquely named child beneath its own current cgroup. It never writes to the parent cgroup, siblings, or system-wide cgroup controls; it moves only its own blocked supervisor process and its descendants. It uses a disposable fixture file. Failure cleanup targets only that child cgroup. The hosted runner is ephemeral.

Do not add application credentials, secrets, production data, or external services to this lab. Do not use the result to justify enabling upload workers, parser holds, migrations, schedulers, or cleanup jobs.

## Known limitations

This PoC covers placement-before-source-open, an unprivileged worker's denied write-open attempts against the parent cgroup controls (`cgroup.procs`, `cgroup.subtree_control`, and `cgroup.kill`), and cgroup-wide descendant termination after abrupt supervisor loss. The write-denial check opens controls without writing; if any write-open unexpectedly succeeds, the probe closes the descriptor without writing and fails closed. It does not prove comprehensive escape resistance (for example, privileged/capability-bearing parser behavior, delegated subtree manipulation, or every migration path), independent observer survival across its own failure, host reboot/recovery, kernel compromise resistance, durable-hold database race safety, or any hosted production environment behavior. The permission check is a narrow discretionary-access-control test, not a general cgroup sandbox certification.

## Next proof gates

The coordinator-crash and reboot/recovery requirements are specified in [the coordinator-crash and reboot/recovery protocol](docs/coordinator-crash-and-reboot-recovery-protocol.md). That document is design only; no coordinator-crash test has run. A valid crash test requires a guardian started by the workflow harness as a sibling of the coordinator, not a child launched by the coordinator. A real reboot/recovery test is blocked on obtaining a disposable VM and an independent external controller; a second GitHub Actions job is not a reboot test. Keep both gates open and do not use the current PoC to authorize runtime activation.
