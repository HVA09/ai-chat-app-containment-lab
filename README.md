# Disposable cgroup-v2 containment lab

This private repository hosts isolated Linux containment experiments and lifecycle contract tests. It is separate from the application repository. It does not deploy, migrate, or modify the application.

## Completed evidence

- **Basic cgroup-v2 containment:** the ephemeral GitHub-hosted Ubuntu runner demonstrated placement-before-source-open, descendant termination with `cgroup.kill`, kernel-confirmed `populated=0`, and a narrow unprivileged parent-control write-open denial check. This remains a basic runner-specific PoC, not release-grade proof.
- **Observer-loss injection:** a dedicated fault-injection workflow returned `INCONCLUSIVE`, failed closed, and cleaned only its uniquely owned child cgroup.
- **Independent coordinator crash:** the Draft lab PR [#1](https://github.com/HVA09/ai-chat-app-containment-lab/pull/1) contains the independent sibling-guardian PoC. Exact-head PR run [47353639820](https://github.com/HVA09/ai-chat-app-containment-lab/actions/runs/47353639820) succeeded. The harness confirmed coordinator `SIGKILL`; the guardian observed exit, killed the nonce-bound worker tree, verified `cgroup.events populated=0` and empty `cgroup.procs`, then removed the child cgroup.
- **In-memory hold lifecycle model:** exact-head PR run [47353639925](https://github.com/HVA09/ai-chat-app-containment-lab/actions/runs/47353639925) passed 13 tests covering state transitions, source-access gating, identity binding, fail-closed release, and concurrent compare-and-swap.
- **Disposable PostgreSQL contract:** exact-head PR run [47353639872](https://github.com/HVA09/ai-chat-app-containment-lab/actions/runs/47353639872) passed 7 tests against a temporary PostgreSQL 16 service, including SQL state transitions, a release CHECK constraint, evidence persistence, and a two-connection race with one winner.

These results are confined to the exact ephemeral GitHub-hosted runner/kernel and disposable database used by each run. They are not evidence about any production host.

## Workflows

On `main`, the **Disposable cgroup-v2 containment PoC** and **Observer-loss fail-closed fault injection** workflows are manually triggered. The independent-guardian and hold-lifecycle workflows are currently in Draft PR #1; they are not yet part of the default branch.

## Safety boundary

- No application runtime, worker, scheduler, dispatcher, reconciler, or cleanup job is enabled.
- No application database, migration, storage service, production secret, or external service is used.
- The cgroup experiments touch only a uniquely named child beneath the workflow's own current cgroup and use disposable fixtures.
- The PostgreSQL contract workflow uses an ephemeral service container and test-only table; it does not connect to the application database.
- The hold-lifecycle code is a specification/test prototype, not the application's SQLAlchemy/Alembic implementation or a deployed cryptographic verifier.

Do not use these results to authorize upload-worker activation, parser-hold release in production, migrations, deployment, or cleanup execution.

## Remaining proof gates

1. **Real reboot/recovery:** still blocked. It requires a disposable VM plus an independent external controller. A second GitHub Actions job is not a reboot test.
2. **Target-host delegation:** Render/production cgroup-v2 delegation has not been tested.
3. **Escape resistance:** privileged/capability-bearing parser behavior, delegated subtree manipulation, and all migration/escape paths remain unproven.
4. **Application integration:** no application DB transaction/locking proof, cryptographic verifier implementation, worker integration, or migration graph validation has been completed.

Keep all runtime and production gates closed until these proofs and independent review are complete.
