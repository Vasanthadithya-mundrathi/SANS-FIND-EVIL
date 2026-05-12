from __future__ import annotations

from pathlib import Path

from ._shared import AdapterOutput, read_csv
from ..case import ProofSiftCase, evidence_ref
from ..models import EvidenceKind


def volatility_processes(case: ProofSiftCase) -> AdapterOutput:
    artifacts = case.find_artifacts("volatility")
    records: list[dict[str, str]] = []
    refs = []
    artifact_ids = []
    for artifact in artifacts:
        artifact_ids.append(artifact.id)
        rows = read_csv(case.policy.check_read_path(Path(artifact.path)))
        for idx, row in enumerate(rows, start=1):
            row.setdefault("locator", f"{Path(artifact.path).name}:row:{idx}:pid:{row.get('pid', 'unknown')}")
            records.append(row)
    tool_run = case.record_tool_run("volatility_processes", artifact_ids, ["volatility_processes", "--format", "csv"], records)
    for artifact in artifacts:
        for row in [r for r in records if Path(artifact.path).name in str(r.get("locator", ""))]:
            summary = f"Volatility process pid={row.get('pid', 'unknown')} path={row.get('path', row.get('name', 'unknown'))}"
            refs.append(evidence_ref(artifact, EvidenceKind.VOLATILITY_PROCESS, row, tool_run, summary))
    return AdapterOutput(tool_run=tool_run, evidence_refs=refs)
