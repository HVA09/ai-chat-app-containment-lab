"""Pure in-memory contract tests for durable parser-hold lifecycle.

This is a specification model only. It does not implement or authorize any
application, database, migration, worker, scheduler, or cleanup runtime.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import threading
import unittest


class LifecycleError(Exception):
    pass


class StaleVersion(LifecycleError):
    pass


class InvalidTransition(LifecycleError):
    pass


class BindingMismatch(LifecycleError):
    pass


@dataclass(frozen=True)
class Identity:
    hold_id: str
    job_id: str
    claim_token: str
    generation: int
    host_id: str
    boot_id: str
    cgroup_id: str
    nonce: str


@dataclass(frozen=True)
class PlacementProof:
    identity: Identity
    all_processes_placed: bool
    hold_committed_before_source_open: bool


@dataclass(frozen=True)
class VerifierProof:
    identity: Identity
    verifier_id: str
    verifier_is_trusted: bool
    verifier_is_independent: bool
    verifier_outside_target_cgroup: bool
    authenticated_envelope_valid: bool
    coordinator_exit_observed: bool
    pidfd_or_equivalent_used: bool
    cgroup_populated: int
    cgroup_procs_empty: bool
    evidence_id: str


@dataclass
class HoldRecord:
    identity: Identity
    state: str = "preparing"
    version: int = 0
    source_retained: bool = True
    trusted_verifiers: frozenset[str] = field(default_factory=lambda: frozenset({"guardian-A"}), repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def _check_cas(self, expected_version: int) -> None:
        if self.version != expected_version:
            raise StaleVersion(
                f"expected version {expected_version}, current version {self.version}"
            )

    def _check_identity(self, supplied: Identity) -> None:
        if supplied != self.identity:
            raise BindingMismatch("hold/job/claim/generation/host/boot/cgroup/nonce mismatch")

    def activate(self, *, expected_version: int, claim_token: str,
                 proof: PlacementProof) -> int:
        with self._lock:
            self._check_cas(expected_version)
            if self.state != "preparing":
                raise InvalidTransition("only preparing holds can become active")
            if claim_token != self.identity.claim_token:
                raise BindingMismatch("stale or incorrect claim token")
            if not isinstance(proof, PlacementProof):
                raise TypeError("typed placement proof required")
            self._check_identity(proof.identity)
            if not proof.all_processes_placed or not proof.hold_committed_before_source_open:
                raise LifecycleError("hold commit/placement proof incomplete")
            self.state = "active"
            self.version += 1
            return self.version

    def authorize_source_open(self) -> bool:
        with self._lock:
            if self.state != "active" or not self.source_retained:
                raise InvalidTransition("source access is allowed only while the hold is active")
            return True

    def mark_unresolved(self, *, expected_version: int, claim_token: str,
                        generation: int) -> int:
        with self._lock:
            self._check_cas(expected_version)
            if self.state not in {"preparing", "active"}:
                raise InvalidTransition("only preparing/active holds can become unresolved")
            if claim_token != self.identity.claim_token or generation != self.identity.generation:
                raise BindingMismatch("claim token or generation mismatch")
            self.state = "unresolved"
            self.source_retained = True
            self.version += 1
            return self.version

    def release_verified(self, *, expected_version: int, claim_token: str,
                         generation: int, proof: VerifierProof) -> int:
        with self._lock:
            self._check_cas(expected_version)
            if self.state != "unresolved":
                raise InvalidTransition("only unresolved holds may be released")
            if claim_token != self.identity.claim_token or generation != self.identity.generation:
                raise BindingMismatch("claim token or generation mismatch")
            if not isinstance(proof, VerifierProof):
                raise TypeError("authenticated verifier proof required; labels/timestamps are not proof")
            self._check_identity(proof.identity)
            if not proof.verifier_id or proof.verifier_id not in self.trusted_verifiers:
                raise LifecycleError("verifier is not in the trusted verifier set")
            if not proof.verifier_is_trusted or not proof.authenticated_envelope_valid:
                raise LifecycleError("verifier evidence authentication failed")
            if not proof.verifier_is_independent or not proof.verifier_outside_target_cgroup:
                raise LifecycleError("verifier must be independent and outside target cgroup")
            if not proof.coordinator_exit_observed or not proof.pidfd_or_equivalent_used:
                raise LifecycleError("coordinator exit was not independently established")
            if proof.cgroup_populated != 0 or not proof.cgroup_procs_empty:
                raise LifecycleError("kernel has not confirmed an empty target cgroup")
            if not proof.evidence_id.strip():
                raise LifecycleError("durable evidence identifier is required")
            self.state = "released_verified"
            self.source_retained = False
            self.version += 1
            return self.version


def sample_identity(**overrides) -> Identity:
    values = dict(
        hold_id="hold-001", job_id="job-001", claim_token="claim-A",
        generation=7, host_id="host-01", boot_id="boot-abc",
        cgroup_id="/delegated/hold-001", nonce="nonce-001",
    )
    values.update(overrides)
    return Identity(**values)


def placement(identity: Identity | None = None, **overrides) -> PlacementProof:
    values = dict(all_processes_placed=True, hold_committed_before_source_open=True)
    values.update(overrides)
    return PlacementProof(identity or sample_identity(), **values)


def verifier(identity: Identity | None = None, **overrides) -> VerifierProof:
    values = dict(
        verifier_id="guardian-A", verifier_is_trusted=True,
        verifier_is_independent=True, verifier_outside_target_cgroup=True,
        authenticated_envelope_valid=True, coordinator_exit_observed=True,
        pidfd_or_equivalent_used=True, cgroup_populated=0,
        cgroup_procs_empty=True, evidence_id="evidence-001",
    )
    values.update(overrides)
    return VerifierProof(identity or sample_identity(), **values)


class HoldLifecycleModelTests(unittest.TestCase):
    def setUp(self):
        self.identity = sample_identity()
        self.hold = HoldRecord(self.identity)

    def make_unresolved(self):
        return self.hold.mark_unresolved(
            expected_version=self.hold.version,
            claim_token=self.identity.claim_token,
            generation=self.identity.generation,
        )

    def release(self, proof=None, **kwargs):
        return self.hold.release_verified(
            expected_version=self.hold.version,
            claim_token=self.identity.claim_token,
            generation=self.identity.generation,
            proof=proof or verifier(self.identity, **kwargs),
        )

    def test_preparing_to_active_requires_ordered_placement_proof(self):
        version = self.hold.activate(
            expected_version=0, claim_token="claim-A", proof=placement(self.identity)
        )
        self.assertEqual((self.hold.state, version), ("active", 1))
        self.assertTrue(self.hold.source_retained)

    def test_source_access_is_allowed_only_after_activation(self):
        with self.assertRaises(InvalidTransition):
            self.hold.authorize_source_open()
        self.hold.activate(expected_version=0, claim_token="claim-A", proof=placement(self.identity))
        self.assertTrue(self.hold.authorize_source_open())
        self.hold.mark_unresolved(expected_version=1, claim_token="claim-A", generation=7)
        with self.assertRaises(InvalidTransition):
            self.hold.authorize_source_open()
        self.hold.release_verified(expected_version=2, claim_token="claim-A", generation=7, proof=verifier(self.identity))
        with self.assertRaises(InvalidTransition):
            self.hold.authorize_source_open()

    def test_incomplete_placement_never_activates(self):
        with self.assertRaises(LifecycleError):
            self.hold.activate(
                expected_version=0, claim_token="claim-A",
                proof=placement(self.identity, all_processes_placed=False),
            )
        self.assertEqual(self.hold.state, "preparing")
        self.assertTrue(self.hold.source_retained)

    def test_uncertain_preparing_or_active_hold_becomes_unresolved_and_retains_source(self):
        self.make_unresolved()
        self.assertEqual(self.hold.state, "unresolved")
        self.assertTrue(self.hold.source_retained)

        other = HoldRecord(self.identity)
        other.activate(expected_version=0, claim_token="claim-A", proof=placement(self.identity))
        other.mark_unresolved(expected_version=1, claim_token="claim-A", generation=7)
        self.assertEqual(other.state, "unresolved")
        self.assertTrue(other.source_retained)

    def test_release_requires_unresolved_state(self):
        with self.assertRaises(InvalidTransition):
            self.release()
        self.assertTrue(self.hold.source_retained)

    def test_caller_label_or_timestamp_is_not_release_proof(self):
        self.make_unresolved()
        with self.assertRaises(TypeError):
            self.release(proof="released_verified")
        self.assertEqual(self.hold.state, "unresolved")
        self.assertTrue(self.hold.source_retained)

    def test_valid_independent_kernel_empty_proof_releases_once(self):
        self.make_unresolved()
        version = self.release()
        self.assertEqual((self.hold.state, version), ("released_verified", 2))
        self.assertFalse(self.hold.source_retained)

    def test_wrong_claim_token_or_generation_fails_closed(self):
        self.make_unresolved()
        with self.assertRaises(BindingMismatch):
            self.hold.release_verified(
                expected_version=1, claim_token="stale-claim", generation=7,
                proof=verifier(self.identity),
            )
        with self.assertRaises(BindingMismatch):
            self.hold.release_verified(
                expected_version=1, claim_token="claim-A", generation=6,
                proof=verifier(self.identity), trusted_verifiers=self.trusted,
            )
        self.assertTrue(self.hold.source_retained)

    def test_wrong_host_boot_cgroup_or_nonce_fails_closed(self):
        self.make_unresolved()
        for changed in (
            {"host_id": "other-host"}, {"boot_id": "new-boot"},
            {"cgroup_id": "/other/target"}, {"nonce": "stale-nonce"},
            {"job_id": "other-job"}, {"hold_id": "other-hold"},
        ):
            with self.subTest(changed=changed):
                with self.assertRaises(BindingMismatch):
                    self.release(proof=verifier(sample_identity(**changed)))
                self.assertEqual(self.hold.state, "unresolved")
                self.assertTrue(self.hold.source_retained)

    def test_same_cgroup_or_untrusted_verifier_cannot_release(self):
        self.make_unresolved()
        invalid = (
            {"verifier_is_independent": False},
            {"verifier_outside_target_cgroup": False},
            {"verifier_id": "unknown"},
            {"verifier_is_trusted": False},
            {"authenticated_envelope_valid": False},
        )
        for values in invalid:
            with self.subTest(values=values):
                with self.assertRaises(LifecycleError):
                    self.release(**values)
                self.assertTrue(self.hold.source_retained)

    def test_no_release_without_coordinator_exit_and_kernel_empty_evidence(self):
        self.make_unresolved()
        invalid = (
            {"coordinator_exit_observed": False},
            {"pidfd_or_equivalent_used": False},
            {"cgroup_populated": 1},
            {"cgroup_procs_empty": False},
            {"evidence_id": ""},
        )
        for values in invalid:
            with self.subTest(values=values):
                with self.assertRaises(LifecycleError):
                    self.release(**values)
                self.assertTrue(self.hold.source_retained)

    def test_compare_and_swap_allows_only_one_concurrent_release(self):
        self.make_unresolved()
        barrier = threading.Barrier(2)
        outcomes = []
        def contender():
            barrier.wait()
            try:
                self.hold.release_verified(
                    expected_version=1, claim_token="claim-A", generation=7,
                    proof=verifier(self.identity),
                )
                outcomes.append("released")
            except StaleVersion:
                outcomes.append("stale")
        threads = [threading.Thread(target=contender) for _ in range(2)]
        for thread in threads: thread.start()
        for thread in threads: thread.join(timeout=3)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertCountEqual(outcomes, ["released", "stale"])
        self.assertEqual(self.hold.state, "released_verified")
        self.assertFalse(self.hold.source_retained)

    def test_stale_version_and_duplicate_release_are_rejected(self):
        self.make_unresolved()
        self.release()
        with self.assertRaises(StaleVersion):
            self.hold.release_verified(
                expected_version=1, claim_token="claim-A", generation=7,
                proof=verifier(self.identity), trusted_verifiers=self.trusted,
            )
        self.assertFalse(self.hold.source_retained)


if __name__ == "__main__":
    unittest.main(verbosity=2)
