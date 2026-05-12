from __future__ import annotations

from pathlib import Path

from proofsift.cli import main

from conftest import copy_fixture


def test_cli_demo_explain_audit_and_benchmark(tmp_path):
    case_root = copy_fixture(tmp_path)

    assert main(["demo", str(case_root), "--judge"]) == 0
    assert (case_root / "reports" / "proofsift-report.md").exists()
    assert (case_root / "reports" / "accuracy-report.md").exists()
    assert (case_root / "analysis" / "proofsift" / "evidence_graph.json").exists()
    assert (case_root / "logs" / "audit.jsonl").exists()

    assert main(["explain", "finding-yara-001", "--case", str(case_root)]) == 0
    assert main(["audit", "verify", "--case", str(case_root)]) == 0
    assert main(["benchmark", "--case", str(case_root)]) == 0
