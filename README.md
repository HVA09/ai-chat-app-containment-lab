# Disposable cgroup-v2 containment lab

This private repository contains a narrowly scoped, manually triggered Linux containment probe. It is separate from the application repository and does not deploy or modify the application.

## Run

1. Open **Actions → Disposable cgroup-v2 containment PoC**.
2. Select **Run workflow** on `main`.
3. Wait for the job to finish.
4. Inspect the job log and download the `cgroup-v2-containment-evidence` artifact.

The workflow is manual-only, runs on an ephemeral GitHub-hosted Ubuntu 24.04 runner, has a five-minute job timeout, and requests only `contents: read`.

## Interpretation

- `PASS_BASIC_DESCENDANT_KILL_ONLY`: this runner/kernel demonstrated the limited sequence recorded in the JSON evidence. This is not release-grade proof and does not establish behavior on any production host.
- `INCONCLUSIVE`: a required capability, permission, membership check, or observation was unavailable. Treat it as a failure for any activation decision.
- A failed workflow is expected when the runner does not expose a writable delegated cgroup subtree.

## Safety boundary

The probe creates one uniquely named child beneath its own current cgroup. It never writes to the parent cgroup, siblings, or system-wide cgroup controls; it moves only its own blocked supervisor process and its descendants. It uses a disposable fixture file. Failure cleanup targets only that child cgroup. The hosted runner is ephemeral.

Do not add application credentials, secrets, production data, or external services to this lab. Do not use the result to justify enabling upload workers, parser holds, migrations, schedulers, or cleanup jobs.

## Known limitations

This first PoC covers basic placement-before-source-open and cgroup-wide descendant termination after abrupt supervisor loss. It does not yet prove escape resistance, independent observer survival across its own failure, host reboot/recovery, kernel compromise resistance, durable-hold database race safety, or any hosted production environment behavior.
