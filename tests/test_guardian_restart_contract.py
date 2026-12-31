"""Fail-closed contract for guardian restart recovery.

This is a pure test model. It does not launch/restart a guardian, inspect Linux
cgroups, authenticate signatures, or authorize production hold release.
"""
from dataclasses import dataclass
from enum import Enum
import unittest


class RecoveryDecision(str, Enum):
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass(frozen=True)
class RecoveryEvidence:
    prior_run_nonce: str | None
    current_run_nonce: str | None
    prior_boot_id: str | None
    current_boot_id: str | None
    prior_parent_cgroup: str | None
    current_parent_cgroup: str | None
    prior_child_cgroup: str | None
    current_child_cgroup: str | None
    prior_generation: int | None
    current_generation: int | None
    prior_guardian_instance: str | None
    current_guardian_instance: str | None
    external_authenticator_verified: bool
    guardian_permission_intact: bool
    population_observation: str | None
    remaining_pids_observed: bool
    target_is_direct_child: bool


@dataclass(frozen=True)
class RecoveryResult:
    decision: RecoveryDecision
    reasons: tuple[str, ...]
    release_authorized: bool
    fail_closed: bool


def evaluate_guardian_restart(evidence: RecoveryEvidence) -> RecoveryResult:
    """Classify restart evidence without ever granting release authority.

    A positive result requires a separately designed and independently reviewed
    cryptographic verifier plus host-bound evidence. Neither exists in this
    test-only contract, so even a fully populated matching record is
    INCONCLUSIVE. This deliberately prevents the model becoming a fake PASS.
    """
    reasons: list[str] = []

    required = {
        "prior_run_nonce": evidence.prior_run_nonce,
        "current_run_nonce": evidence.current_run_nonce,
        "prior_boot_id": evidence.prior_boot_id,
        "current_boot_id": evidence.current_boot_id,
        "prior_parent_cgroup": evidence.prior_parent_cgroup,
        "current_parent_cgroup": evidence.current_parent_cgroup,
        "prior_child_cgroup": evidence.prior_child_cgroup,
        "current_child_cgroup": evidence.current_child_cgroup,
        "prior_generation": evidence.prior_generation,
        "current_generation": evidence.current_generation,
        "prior_guardian_instance": evidence.prior_guardian_instance,
        "current_guardian_instance": evidence.current_guardian_instance,
        "population_observation": evidence.population_observation,
    }
    reasons.extend(f"missing:{key}" for key, value in required.items() if value is None)

    comparisons = (
        ("run_nonce_mismatch", evidence.prior_run_nonce, evidence.current_run_nonce),
        ("boot_id_changed", evidence.prior_boot_id, evidence.current_boot_id),
        ("parent_cgroup_changed", evidence.prior_parent_cgroup, evidence.current_parent_cgroup),
        ("child_cgroup_changed", evidence.prior_child_cgroup, evidence.current_child_cgroup),
        ("generation_changed", evidence.prior_generation, evidence.current_generation),
    )
    reasons.extend(label for label, old, new in comparisons if old is not None and new is not None and old != new)

    if (
        evidence.prior_guardian_instance is not None
        and evidence.current_guardian_instance is not None
        and evidence.prior_guardian_instance == evidence.current_guardian_instance
    ):
        reasons.append("restart_not_proven_new_guardian_instance")
    if not evidence.external_authenticator_verified:
        reasons.append("external_authenticator_not_verified")
    if not evidence.guardian_permission_intact:
        reasons.append("guardian_permission_lost")
    if evidence.population_observation != "populated=0":
        reasons.append("subtree_not_proven_empty")
    if not evidence.remaining_pids_observed:
        reasons.append("remaining_pids_not_independently_observed")
    if not evidence.target_is_direct_child:
        reasons.append("target_not_verified_direct_child")

    # No cryptographic verifier contract is implemented in this lab model.
    reasons.append("cryptographic_verifier_not_implemented")

    return RecoveryResult(
        decision=RecoveryDecision.INCONCLUSIVE,
        reasons=tuple(dict.fromkeys(reasons)),
        release_authorized=False,
        fail_closed=True,
    )


def complete_record(**overrides: object) -> RecoveryEvidence:
    values = {
        "prior_run_nonce": "nonce-001",
        "current_run_nonce": "nonce-001",
        "prior_boot_id": "boot-001",
        "current_boot_id": "boot-001",
        "prior_parent_cgroup": "/delegated/job-1",
        "current_parent_cgroup": "/delegated/job-1",
        "prior_child_cgroup": "/delegated/job-1/parser-1",
        "current_child_cgroup": "/delegated/job-1/parser-1",
        "prior_generation": 4,
        "current_generation": 4,
        "prior_guardian_instance": "guardian-before",
        "current_guardian_instance": "guardian-after",
        "external_authenticator_verified": True,
        "guardian_permission_intact": True,
        "population_observation": "populated=0",
        "remaining_pids_observed": True,
        "target_is_direct_child": True,
    }
    values.update(overrides)
    return RecoveryEvidence(**values)


class GuardianRestartContractTests(unittest.TestCase):
    def assert_inconclusive(self, evidence: RecoveryEvidence, reason: str | None = None) -> None:
        result = evaluate_guardian_restart(evidence)
        self.assertEqual(result.decision, RecoveryDecision.INCONCLUSIVE)
        self.assertFalse(result.release_authorized)
        self.assertTrue(result.fail_closed)
        if reason:
            self.assertIn(reason, result.reasons)

    def test_complete_record_still_cannot_authorize_release_without_real_verifier(self) -> None:
        result = evaluate_guardian_restart(complete_record())
        self.assertEqual(result.decision, RecoveryDecision.INCONCLUSIVE)
        self.assertFalse(result.release_authorized)
        self.assertTrue(result.fail_closed)
        self.assertIn("cryptographic_verifier_not_implemented", result.reasons)

    def test_missing_external_authenticator_is_rejected(self) -> None:
        self.assert_inconclusive(
            complete_record(external_authenticator_verified=False),
            "external_authenticator_not_verified",
        )

    def test_stale_nonce_is_rejected(self) -> None:
        self.assert_inconclusive(
            complete_record(current_run_nonce="replayed-nonce"),
            "run_nonce_mismatch",
        )

    def test_changed_boot_id_is_rejected(self) -> None:
        self.assert_inconclusive(
            complete_record(current_boot_id="boot-after-reboot"),
            "boot_id_changed",
        )

    def test_stale_generation_is_rejected(self) -> None:
        self.assert_inconclusive(
            complete_record(current_generation=3),
            "generation_changed",
        )

    def test_changed_child_identity_is_rejected(self) -> None:
        self.assert_inconclusive(
            complete_record(current_child_cgroup="/delegated/job-1/other"),
            "child_cgroup_changed",
        )

    def test_changed_parent_identity_is_rejected(self) -> None:
        self.assert_inconclusive(
            complete_record(current_parent_cgroup="/delegated/other"),
            "parent_cgroup_changed",
        )

    def test_same_guardian_instance_does_not_prove_restart(self) -> None:
        self.assert_inconclusive(
            complete_record(current_guardian_instance="guardian-before"),
            "restart_not_proven_new_guardian_instance",
        )

    def test_permission_loss_is_rejected(self) -> None:
        self.assert_inconclusive(
            complete_record(guardian_permission_intact=False),
            "guardian_permission_lost",
        )

    def test_nonempty_or_missing_population_observation_is_rejected(self) -> None:
        self.assert_inconclusive(
            complete_record(population_observation="populated=1"),
            "subtree_not_proven_empty",
        )
        self.assert_inconclusive(
            complete_record(population_observation=None),
            "missing:population_observation",
        )

    def test_missing_independent_pid_observation_is_rejected(self) -> None:
        self.assert_inconclusive(
            complete_record(remaining_pids_observed=False),
            "remaining_pids_not_independently_observed",
        )

    def test_target_outside_expected_parent_is_rejected(self) -> None:
        self.assert_inconclusive(
            complete_record(target_is_direct_child=False),
            "target_not_verified_direct_child",
        )

    def test_missing_identity_fields_are_rejected(self) -> None:
        self.assert_inconclusive(
            complete_record(current_run_nonce=None, current_boot_id=None),
            "missing:current_run_nonce",
        )


if __name__ == "__main__":
    unittest.main()
