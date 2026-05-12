from __future__ import annotations

from proofsift.audit import verify_audit_log
from proofsift.case import ProofSiftCase
from proofsift.cli import cmd_bypass_test
from proofsift.planner import Planner
from proofsift.policy import PolicyError
from proofsift.report import verify_evidence_hashes

from conftest import copy_fixture


class Args:
    def __init__(self, case):
        self.case = str(case)


def test_audit_chain_and_evidence_hashes_verify(tmp_path):
    case_root = copy_fixture(tmp_path)
    result = Planner().run(case_root, judge=True)

    audit_ok, audit_errors = verify_audit_log(result.case.paths.logs_dir / "audit.jsonl")
    evidence_ok, evidence_errors = verify_evidence_hashes(result.case.paths.analysis_dir / "evidence_registry.json")

    assert audit_ok, audit_errors
    assert evidence_ok, evidence_errors


def test_policy_blocks_write_traversal_and_unsupported_flag(tmp_path):
    case_root = copy_fixture(tmp_path)
    case = ProofSiftCase(case_root)
    case.inventory()

    for operation in [
        lambda: case.policy.check_output_path(case.paths.evidence_dir / "blocked.txt"),
        lambda: case.policy.check_no_traversal("../evidence/blocked.txt"),
        lambda: case.policy.check_argv("parse_evtx", ["parse_evtx", "--output", "/tmp/unsafe"]),
    ]:
        try:
            operation()
        except PolicyError:
            pass
        else:
            raise AssertionError("policy operation was not denied")


def test_bypass_command_passes(tmp_path):
    case_root = copy_fixture(tmp_path)
    assert cmd_bypass_test(Args(case_root)) == 0
