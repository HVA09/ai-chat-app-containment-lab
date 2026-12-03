# Containment Lab — Host and Runner Specification

Status: design only. No runner registered, no workflow added, no host provisioned, and no production changes made.

## 1. Purpose and boundary

Prove, on a disposable Linux host, that a parser process and all descendants remain inside a delegated cgroup v2 subtree; that the supervisor can terminate the entire subtree after normal failure or supervisor loss; and that the kernel reports the subtree empty before any source-file hold can be released.

This lab is not production infrastructure. A passing lab result does not establish that Render or any production host has equivalent cgroup delegation or behavior.

## 2. Host acceptance requirements

A candidate host is acceptable only when all of the following are demonstrated:

- Native Linux host or disposable Linux VM with cgroup v2 mounted as the unified hierarchy.
- Readable `/sys/fs/cgroup/cgroup.controllers` and `cgroup.subtree_control` at the delegated parent.
- A dedicated, non-root service identity receives a specifically delegated subtree; it can create and manage descendants only within that subtree.
- Required controllers and operations are available in that subtree, including process placement, `cgroup.kill`, and observation of `cgroup.events` until `populated 0`.
- The runner account cannot write to the host cgroup root, escape its delegated subtree, access the Docker/container runtime socket, use unrestricted sudo, or read unrelated host credentials.
- The host can be reset to a clean image/snapshot after each test run.
- No production secrets, SSH keys, cloud credentials, personal files, or production network access are present.

Reject Android/Termux based on the observed diagnostics: cgroup root listing returned Permission denied, the filesystem was not writable, controller files were unavailable, and the process ran as an untrusted Android application.

## 3. Runner security model

- Keep this repository private and dedicated to the lab.
- Never attach this self-hosted runner to the public application repository.
- Use a dedicated disposable VM/host, not a daily-use computer or phone.
- Use a dedicated low-privilege OS account for the GitHub runner.
- Do not store GitHub PATs, deploy keys, production credentials, or application secrets on the host.
- Set workflow token permissions to the minimum required; for the proof workflow, use read-only repository contents.
- Permit only a reviewed, protected default-branch workflow to target the runner. Do not run fork PR code or arbitrary branch workflows on it.
- Run one job at a time. Prefer an ephemeral/one-job runner and destroy/reset the VM after the job.
- Restrict outbound network access to the minimum required for runner registration/job transport and explicitly required package retrieval. No access to production services or cloud metadata endpoints.
- Pin third-party actions to full commit SHAs; avoid unreviewed actions.
- Keep runner logs and raw test evidence, but scrub tokens, environment values, and personal data.
- If compromise is suspected, stop the runner, revoke its registration, destroy/reset the host, and rotate any credential that may have been exposed.

A private repository reduces exposure but does not make a persistent self-hosted runner inherently safe. Any person able to change and execute workflows with access to the runner can potentially execute arbitrary code on its host.

## 4. Required architecture

Separate the GitHub runner from the privileged containment controller:

1. GitHub runner process runs as an unprivileged account and has no general root access.
2. A narrowly scoped host supervisor owns the delegated cgroup parent and exposes only the specific operations required by the test harness.
3. Each test gets a fresh child cgroup beneath the delegated parent.
4. The test harness places the parser/helper and every descendant into that cgroup before any source bytes are opened or materialized.
5. The supervisor kills the whole test cgroup on timeout, parser failure, cancellation, and supervisor-loss recovery.
6. The test waits for kernel-confirmed `cgroup.events: populated 0`; direct-child exit/reap alone is insufficient.
7. Only after the empty state is observed and evidence is bound to the test identity may the test report containment success.
8. If cgroup control, identity, event observation, or cleanup is uncertain, fail closed and retain the source/hold in the application design.

Do not grant workflow code unrestricted root, privileged containers, host PID namespace, host filesystem mounts, or access to the runner service's credentials.

## 5. Proof matrix

| Case | Required evidence | Pass condition |
|---|---|---|
| Baseline | kernel release, cgroup mount, controllers, delegated path, boot ID | cgroup v2 and delegation verified |
| Placement-before-access | ordered event log with monotonic timestamps | all parser processes placed before source open |
| Descendant creation | parent/child/grandchild PIDs and cgroup paths | every descendant remains in the test subtree |
| Normal completion | exit statuses and cgroup.events | subtree reaches populated 0 |
| Parser crash | fault injection and supervisor log | all descendants killed; populated 0 |
| Supervisor crash | restart/recovery evidence | orphaned test subtree is detected and killed; no false success |
| Timeout/cancel | controller and kernel evidence | whole subtree killed and reaped |
| Permission loss | injected denial | fail closed; no source release |
| Escape attempt | attempted migration outside subtree | denied; no process escapes |
| Stale/reused identity | changed boot ID or test generation | evidence rejected |
| Reboot/recovery | pre/post boot IDs and stale state | prior evidence never authorizes release after reboot |
| Repeated runs | independent raw logs | no residual processes or stale cgroups |

Every run must preserve: source commit SHA, host image identifier, kernel version, boot ID, cgroup mount/delegation details, test generation, process tree, cgroup paths, event logs, exit statuses, and final `populated 0` observation. Evidence must not contain secrets.

## 6. Hold-lifecycle gate (later phase; not implemented here)

Only after the containment proof passes should a separate change implement token- and generation-bound lifecycle transitions:

`preparing → active → unresolved → released_verified`

Release must require trusted, fresh, host/boot/test-identity-bound evidence proving the entire containment subtree is empty. Caller-provided labels, timestamps, or direct-child exit are not proof. Any missing, stale, mismatched, or uncertain evidence leaves the hold unresolved and the source retained.

The current application guard that disables unverified release must remain in place until an independently reviewed verifier contract and negative tests exist.

## 7. Application integration gate (later phase; inactive proposal only)

- Do not activate workers, schedulers, dispatchers, reconcilers, consumers, or cleanup jobs.
- Do not run hosted migrations or change Render, Supabase, Upstash, secrets, or production configuration.
- Do not modify the protected files `ai-backend/app/routers/files.py` or `ai-backend/tests/test_files.py`.
- Any future worker proposal must create/commit the job and durable hold before materializing source bytes, retain the hold throughout parser lifetime, and fail closed on uncertain termination.
- Require concurrency, crash-window, stale-token, recovery, cleanup-race, and negative tests.
- Require independent review and exact-commit CI (backend, Playwright, CodeQL, migration graph) before any activation decision.

## 8. Current decision

**Not ready to register a runner or execute the containment proof.** First identify a candidate disposable Linux host and verify the host acceptance requirements without installing/registering the runner. Termux is rejected. No runner token should be pasted into chat or committed to this repository.
