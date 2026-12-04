# Disposable cgroup-v2 containment lab

This private repository contains a narrowly scoped, manually triggered Linux containment probe. It is separate from the application repository and does not deploy or modify the application.

## Run

1. Open **Actions → Disposable cgroup-v2 containment PoC**.
2. Select **Run workflow** on `main`.
3. For the normal bounded descendant-kill check, leave `inject_observer_loss` set to `false`.
4. To test the observer-loss failure path, set `inject_observer_loss` to `true`; this deliberately exits the observer before it reads or changes the target cgroup.
5. Wait for the job to finish. The injected-loss run is expected to have a failing probe step because the result must be `INCONCLUSIVE`, not `PASS`.
6. Inspect the job log and download the `cgroup-v2-containment-evidence` artifact (the upload step runs even when the probe fails).

The workflow is manual-only, runs on an ephemeral GitHub-hosted Ubuntu 24.04 runner, has a five-minute job timeout, and requests only `contents: read`.

## Interpretation

- `PASS_BASIC_DESCENDANT_KILL_AND_PARENT_CONTROL_WRITE_DENIAL`: this runner/kernel demonstrated the limited normal sequence recorded in the JSON evidence. This is not release-grade proof and does not establish behavior on any production host.
- `INCONCLUSIVE`: a required capability, permission, membership check, or observation was unavailable. Treat it as a failure for any activation decision.
- Injected observer loss must record `observer.status = INCONCLUSIVE_INJECTED_OBSERVER_EXIT`, record `observer_failed_closed_no_release_proof`, never emit a PASS status, and record failure-path cleanup of only the uniquely owned child cgroup. The injected workflow run itself is expected to fail because the probe correctly returns nonzero.
- A failed workflow is expected when the runner does not expose a writable delegated cgroup subtree.

## Safety boundary

The probe creates one uniquely named child beneath its own current cgroup. It never writes to the parent cgroup, siblings, or system-wide cgroup controls; it moves only its own blocked supervisor process and its descendants. It uses a disposable fixture file. Failure cleanup targets only that child cgroup. The hosted runner is ephemeral.

Do not add application credentials, secrets, production data, or external services to this lab. Do not use the result to justify enabling upload workers, parser holds, migrations, schedulers, or cleanup jobs.

## Known limitations

This PoC covers placement-before-source-open, an unprivileged worker's denied write-open attempts against the parent cgroup controls (`cgroup.procs`, `cgroup.subtree_control`, and `cgroup.kill`), and cgroup-wide descendant termination after abrupt supervisor loss. The write-denial check opens controls without writing; if any write-open unexpectedly succeeds, the probe closes the descriptor without writing and fails closed. It does not prove comprehensive escape resistance (for example, privileged/capability-bearing parser behavior, delegated subtree manipulation, or every migration path), independent observer survival across its own failure, host reboot/recovery, kernel compromise resistance, durable-hold database race safety, or any hosted production environment behavior. The permission check is a narrow discretionary-access-control test, not a general cgroup sandbox certification.
