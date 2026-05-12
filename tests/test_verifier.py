from __future__ import annotations

from proofsift.models import Claim, ClaimType, FindingState
from proofsift.planner import Planner
from proofsift.verifier import Verifier, proof_rule_matrix_markdown

from conftest import copy_fixture


def test_unsupported_confirmed_claim_is_rejected():
    decision = Verifier().verify_claim(
        Claim(
            id="unsupported",
            claim_type=ClaimType.PERSISTENCE,
            statement="Persistence is confirmed because the model says so.",
            subject="C:\\Temp\\fake.exe",
            requested_state=FindingState.CONFIRMED,
        )
    )

    assert decision.final_state == FindingState.REJECTED
    assert decision.missing
    assert decision.follow_up_tools


def test_planner_confirms_evidence_backed_claims_and_keeps_rejections(tmp_path):
    case_root = copy_fixture(tmp_path)
    result = Planner().run(case_root, judge=True)
    states = {finding.claim.id: finding.decision.final_state for finding in result.findings}

    assert states["finding-execution-001"] == FindingState.CONFIRMED
    assert states["finding-persistence-001"] == FindingState.CONFIRMED
    assert states["finding-yara-001"] == FindingState.CONFIRMED
    assert states["weak-001"] == FindingState.REJECTED
    assert any(step.chosen_tools for step in result.steps)


def test_proof_rule_matrix_is_explicit():
    matrix = proof_rule_matrix_markdown()
    assert "execution" in matrix
    assert "persistence" in matrix
    assert "malware_yara" in matrix
