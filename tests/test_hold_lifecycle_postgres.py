"""Disposable PostgreSQL contract tests for durable parser-hold transitions.

Uses a private ephemeral PostgreSQL service in GitHub Actions. It is not an
application migration or production implementation.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import os
import threading
import unittest

import psycopg


DATABASE_URL = os.environ["DATABASE_URL"]
TRUSTED_VERIFIERS = frozenset({"guardian-A"})


class LifecycleError(Exception):
    pass


class StaleVersion(LifecycleError):
    pass


@dataclass(frozen=True)
class Identity:
    hold_id: str = "hold-pg-1"
    job_id: str = "job-pg-1"
    claim_token: str = "claim-pg-A"
    generation: int = 3
    host_id: str = "host-pg-1"
    boot_id: str = "boot-pg-A"
    cgroup_id: str = "/delegated/hold-pg-1"
    nonce: str = "nonce-pg-1"


@dataclass(frozen=True)
class PlacementProof:
    identity: Identity
    all_processes_placed: bool = True
    hold_committed_before_source_open: bool = True


@dataclass(frozen=True)
class VerifierProof:
    identity: Identity
    verifier_id: str = "guardian-A"
    authenticated_envelope_valid: bool = True
    verifier_independent: bool = True
    verifier_outside_target_cgroup: bool = True
    coordinator_exit_observed: bool = True
    pidfd_or_equivalent_used: bool = True
    cgroup_populated: int = 0
    cgroup_procs_empty: bool = True
    evidence_id: str = "pg-evidence-1"


class PostgresHoldStore:
    """SQL compare-and-swap transitions; trusted verifier IDs are server config."""

    def __init__(self, connect, trusted_verifiers=TRUSTED_VERIFIERS):
        self.connect = connect
        self._trusted_verifiers = frozenset(trusted_verifiers)

    def create_schema(self):
        ddl = """
        CREATE TABLE IF NOT EXISTS parser_hold_contract_test (
            hold_id TEXT PRIMARY KEY,
            job_id TEXT NOT NULL,
            claim_token TEXT NOT NULL,
            generation BIGINT NOT NULL,
            host_id TEXT NOT NULL,
            boot_id TEXT NOT NULL,
            cgroup_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            state TEXT NOT NULL CHECK (state IN
                ('preparing','active','unresolved','released_verified')),
            version BIGINT NOT NULL DEFAULT 0 CHECK (version >= 0),
            source_retained BOOLEAN NOT NULL DEFAULT TRUE,
            verifier_id TEXT,
            evidence_id TEXT,
            authenticated_envelope_valid BOOLEAN NOT NULL DEFAULT FALSE,
            verifier_independent BOOLEAN NOT NULL DEFAULT FALSE,
            verifier_outside_target_cgroup BOOLEAN NOT NULL DEFAULT FALSE,
            coordinator_exit_observed BOOLEAN NOT NULL DEFAULT FALSE,
            pidfd_or_equivalent_used BOOLEAN NOT NULL DEFAULT FALSE,
            cgroup_populated INTEGER,
            cgroup_procs_empty BOOLEAN NOT NULL DEFAULT FALSE,
            UNIQUE(job_id, claim_token, generation),
            CHECK (
              (state <> 'released_verified' AND source_retained = TRUE)
              OR
              (state = 'released_verified'
               AND source_retained = FALSE
               AND verifier_id IS NOT NULL
               AND evidence_id IS NOT NULL
               AND authenticated_envelope_valid = TRUE
               AND verifier_independent = TRUE
               AND verifier_outside_target_cgroup = TRUE
               AND coordinator_exit_observed = TRUE
               AND pidfd_or_equivalent_used = TRUE
               AND cgroup_populated = 0
               AND cgroup_procs_empty = TRUE)
            )
        )
        """
        with self.connect() as conn:
            conn.execute(ddl)

    def reset(self):
        with self.connect() as conn:
            conn.execute("TRUNCATE TABLE parser_hold_contract_test")

    def create_hold(self, identity: Identity):
        with self.connect() as conn:
            conn.execute(
                """INSERT INTO parser_hold_contract_test
                   (hold_id,job_id,claim_token,generation,host_id,boot_id,cgroup_id,nonce,state)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'preparing')""",
                (identity.hold_id, identity.job_id, identity.claim_token,
                 identity.generation, identity.host_id, identity.boot_id,
                 identity.cgroup_id, identity.nonce),
            )

    @staticmethod
    def _identity_params(identity: Identity):
        return (identity.hold_id, identity.job_id, identity.claim_token,
                identity.generation, identity.host_id, identity.boot_id,
                identity.cgroup_id, identity.nonce)

    def activate(self, identity: Identity, expected_version: int, proof: PlacementProof):
        if proof.identity != identity or not proof.all_processes_placed:
            raise LifecycleError("placement identity or process membership proof failed")
        if not proof.hold_committed_before_source_open:
            raise LifecycleError("hold was not committed before source access")
        with self.connect() as conn:
            row = conn.execute(
                """UPDATE parser_hold_contract_test
                   SET state='active', version=version+1
                   WHERE hold_id=%s AND job_id=%s AND claim_token=%s AND generation=%s
                     AND host_id=%s AND boot_id=%s AND cgroup_id=%s AND nonce=%s
                     AND state='preparing' AND version=%s AND source_retained=TRUE
                   RETURNING version""",
                (*self._identity_params(identity), expected_version),
            ).fetchone()
        if row is None:
            raise StaleVersion("activation compare-and-swap rejected")
        return row[0]

    def authorize_source_open(self, hold_id: str):
        with self.connect() as conn:
            row = conn.execute(
                "SELECT state,source_retained FROM parser_hold_contract_test WHERE hold_id=%s",
                (hold_id,),
            ).fetchone()
        if row != ("active", True):
            raise LifecycleError("source access is allowed only while the hold is active")
        return True

    def mark_unresolved(self, identity: Identity, expected_version: int):
        with self.connect() as conn:
            row = conn.execute(
                """UPDATE parser_hold_contract_test
                   SET state='unresolved',version=version+1,source_retained=TRUE
                   WHERE hold_id=%s AND job_id=%s AND claim_token=%s AND generation=%s
                     AND host_id=%s AND boot_id=%s AND cgroup_id=%s AND nonce=%s
                     AND state IN ('preparing','active') AND version=%s
                   RETURNING version""",
                (*self._identity_params(identity), expected_version),
            ).fetchone()
        if row is None:
            raise StaleVersion("unresolved compare-and-swap rejected")
        return row[0]

    def release_verified(self, identity: Identity, expected_version: int,
                         claim_token: str, generation: int, proof: VerifierProof):
        if claim_token != identity.claim_token or generation != identity.generation:
            raise LifecycleError("claim token or generation mismatch")
        if proof.identity != identity:
            raise LifecycleError("verifier proof identity mismatch")
        if proof.verifier_id not in self._trusted_verifiers:
            raise LifecycleError("verifier is not trusted by the service")
        if not proof.authenticated_envelope_valid:
            raise LifecycleError("verifier envelope authentication failed")
        if not proof.verifier_independent or not proof.verifier_outside_target_cgroup:
            raise LifecycleError("verifier is not independent/outside target cgroup")
        if not proof.coordinator_exit_observed or not proof.pidfd_or_equivalent_used:
            raise LifecycleError("coordinator exit is not independently established")
        if proof.cgroup_populated != 0 or not proof.cgroup_procs_empty:
            raise LifecycleError("kernel has not confirmed an empty cgroup")
        if not proof.evidence_id.strip():
            raise LifecycleError("durable evidence ID is required")
        with self.connect() as conn:
            row = conn.execute(
                """UPDATE parser_hold_contract_test
                   SET state='released_verified',version=version+1,source_retained=FALSE,
                       verifier_id=%s,evidence_id=%s,authenticated_envelope_valid=%s,
                       verifier_independent=%s,verifier_outside_target_cgroup=%s,
                       coordinator_exit_observed=%s,pidfd_or_equivalent_used=%s,
                       cgroup_populated=%s,cgroup_procs_empty=%s
                   WHERE hold_id=%s AND job_id=%s AND claim_token=%s AND generation=%s
                     AND host_id=%s AND boot_id=%s AND cgroup_id=%s AND nonce=%s
                     AND state='unresolved' AND version=%s AND source_retained=TRUE
                   RETURNING version""",
                (proof.verifier_id, proof.evidence_id, proof.authenticated_envelope_valid,
                 proof.verifier_independent, proof.verifier_outside_target_cgroup,
                 proof.coordinator_exit_observed, proof.pidfd_or_equivalent_used,
                 proof.cgroup_populated, proof.cgroup_procs_empty,
                 *self._identity_params(identity), expected_version),
            ).fetchone()
        if row is None:
            raise StaleVersion("release compare-and-swap rejected")
        return row[0]

    def snapshot(self, hold_id: str):
        with self.connect() as conn:
            return conn.execute(
                """SELECT state,version,source_retained,verifier_id,evidence_id,
                          cgroup_populated,cgroup_procs_empty
                   FROM parser_hold_contract_test WHERE hold_id=%s""",
                (hold_id,),
            ).fetchone()


class PostgresHoldLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.store = PostgresHoldStore(lambda: psycopg.connect(DATABASE_URL))
        cls.store.create_schema()

    def setUp(self):
        self.store.reset()
        self.identity = Identity()
        self.store.create_hold(self.identity)

    def test_hold_must_be_active_before_source_open(self):
        with self.assertRaises(LifecycleError):
            self.store.authorize_source_open(self.identity.hold_id)
        self.store.activate(self.identity, 0, PlacementProof(self.identity))
        self.assertTrue(self.store.authorize_source_open(self.identity.hold_id))
        self.store.mark_unresolved(self.identity, 1)
        with self.assertRaises(LifecycleError):
            self.store.authorize_source_open(self.identity.hold_id)

    def test_stale_claim_generation_and_identity_are_rejected(self):
        self.store.mark_unresolved(self.identity, 0)
        with self.assertRaises(LifecycleError):
            self.store.release_verified(self.identity, 1, "old-token", 3,
                                        VerifierProof(self.identity))
        with self.assertRaises(LifecycleError):
            self.store.release_verified(self.identity, 1, self.identity.claim_token, 2,
                                        VerifierProof(self.identity))
        with self.assertRaises(LifecycleError):
            self.store.release_verified(self.identity, 1, self.identity.claim_token, 3,
                                        VerifierProof(Identity(boot_id="new-boot")))
        self.assertEqual(self.store.snapshot(self.identity.hold_id)[:3],
                         ("unresolved", 1, True))

    def test_untrusted_or_non_independent_verifier_is_rejected(self):
        self.store.mark_unresolved(self.identity, 0)
        for proof in (
            VerifierProof(self.identity, verifier_id="unknown"),
            VerifierProof(self.identity, verifier_independent=False),
            VerifierProof(self.identity, verifier_outside_target_cgroup=False),
            VerifierProof(self.identity, authenticated_envelope_valid=False),
        ):
            with self.subTest(proof=proof):
                with self.assertRaises(LifecycleError):
                    self.store.release_verified(self.identity, 1, self.identity.claim_token,
                                                self.identity.generation, proof)
        self.assertTrue(self.store.snapshot(self.identity.hold_id)[2])

    def test_incomplete_kernel_or_coordinator_evidence_is_rejected(self):
        self.store.mark_unresolved(self.identity, 0)
        for proof in (
            VerifierProof(self.identity, coordinator_exit_observed=False),
            VerifierProof(self.identity, pidfd_or_equivalent_used=False),
            VerifierProof(self.identity, cgroup_populated=1),
            VerifierProof(self.identity, cgroup_procs_empty=False),
            VerifierProof(self.identity, evidence_id=""),
        ):
            with self.subTest(proof=proof):
                with self.assertRaises(LifecycleError):
                    self.store.release_verified(self.identity, 1, self.identity.claim_token,
                                                self.identity.generation, proof)
        self.assertTrue(self.store.snapshot(self.identity.hold_id)[2])

    def test_database_constraint_blocks_unverified_release_state(self):
        with self.assertRaises(psycopg.errors.CheckViolation):
            with self.store.connect() as conn:
                conn.execute(
                    """UPDATE parser_hold_contract_test
                       SET state='released_verified',source_retained=FALSE
                       WHERE hold_id=%s""",
                    (self.identity.hold_id,),
                )
        self.assertEqual(self.store.snapshot(self.identity.hold_id)[:3],
                         ("preparing", 0, True))

    def test_verified_release_persists_evidence_and_source_release(self):
        self.store.mark_unresolved(self.identity, 0)
        version = self.store.release_verified(
            self.identity, 1, self.identity.claim_token,
            self.identity.generation, VerifierProof(self.identity),
        )
        self.assertEqual(version, 2)
        self.assertEqual(self.store.snapshot(self.identity.hold_id),
                         ("released_verified", 2, False, "guardian-A",
                          "pg-evidence-1", 0, True))

    def test_two_concurrent_release_attempts_have_one_winner(self):
        self.store.mark_unresolved(self.identity, 0)
        barrier = threading.Barrier(2)
        def contender():
            barrier.wait()
            try:
                self.store.release_verified(
                    self.identity, 1, self.identity.claim_token,
                    self.identity.generation, VerifierProof(self.identity),
                )
                return "released"
            except StaleVersion:
                return "stale"
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(lambda _: contender(), range(2)))
        self.assertCountEqual(outcomes, ["released", "stale"])
        self.assertEqual(self.store.snapshot(self.identity.hold_id)[0:3],
                         ("released_verified", 2, False))


if __name__ == "__main__":
    unittest.main(verbosity=2)
