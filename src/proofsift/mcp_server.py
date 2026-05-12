from __future__ import annotations

import json
from pathlib import Path

from .case import ProofSiftCase
from .planner import Planner
from .report import render_accuracy_report, render_report


def serve_mcp(case_root: Path | None = None) -> int:
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError:
        print("ProofSIFT MCP support requires the optional dependency: pip install -e '.[mcp]'", flush=True)
        return 2

    mcp = FastMCP("ProofSIFT")
    state: dict[str, Path] = {"case_root": case_root} if case_root else {}

    @mcp.tool()
    def register_case(case_path: str) -> dict:
        root = Path(case_path).resolve()
        ProofSiftCase(root).inventory()
        state["case_root"] = root
        return {"case_root": str(root), "status": "registered"}

    @mcp.tool()
    def inventory_artifacts() -> dict:
        case = _case_from_state(state)
        artifacts = case.inventory()
        return {"artifacts": [artifact.__dict__ for artifact in artifacts.values()]}

    @mcp.tool()
    def run_judge_demo() -> dict:
        root = _case_root_from_state(state)
        result = Planner().run(root, judge=True)
        report_path = result.case.paths.reports_dir / "proofsift-report.md"
        accuracy_path = result.case.paths.reports_dir / "accuracy-report.md"
        render_report(result.case.paths.case_root, result.findings, result.steps, report_path)
        render_accuracy_report(accuracy_path, result.baseline_findings, result.findings)
        return {
            "report": str(report_path),
            "accuracy": str(accuracy_path),
            "findings": json.loads((result.case.paths.analysis_dir / "findings.json").read_text(encoding="utf-8")),
        }

    @mcp.tool()
    def explain_finding(finding_id: str) -> dict:
        root = _case_root_from_state(state)
        result = Planner().run(root, judge=True)
        for finding in result.findings:
            if finding.claim.id == finding_id:
                return {"finding": finding.claim.id, "state": finding.decision.final_state.value, "reasons": finding.decision.reasons}
        return {"error": f"finding not found: {finding_id}"}

    mcp.run()
    return 0


def _case_root_from_state(state: dict[str, Path]) -> Path:
    if "case_root" not in state:
        raise RuntimeError("case not registered; call register_case first or start with --case")
    return state["case_root"]


def _case_from_state(state: dict[str, Path]) -> ProofSiftCase:
    return ProofSiftCase(_case_root_from_state(state))
