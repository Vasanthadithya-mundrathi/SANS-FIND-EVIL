from __future__ import annotations

from pathlib import Path

from ._shared import AdapterOutput, read_json_or_jsonl
from ..case import ProofSiftCase, evidence_ref
from ..models import EvidenceKind


def yara_scan(case: ProofSiftCase) -> AdapterOutput:
    artifacts = case.find_artifacts("yara")
    records: list[dict[str, str]] = []
    refs = []
    artifact_ids = []
    for artifact in artifacts:
        artifact_ids.append(artifact.id)
        rows = read_json_or_jsonl(case.policy.check_read_path(Path(artifact.path)))
        for idx, row in enumerate(rows, start=1):
            row.setdefault("locator", f"{Path(artifact.path).name}:row:{idx}:rule:{row.get('rule', 'unknown')}")
            records.append(row)
    tool_run = case.record_tool_run("yara_scan", artifact_ids, ["yara_scan", "--format", "json"], records)
    for artifact in artifacts:
        for row in [r for r in records if Path(artifact.path).name in str(r.get("locator", ""))]:
            summary = f"YARA {row.get('rule', 'unknown')} matched {row.get('file_path', 'unknown')}"
            refs.append(evidence_ref(artifact, EvidenceKind.YARA, row, tool_run, summary))
    return AdapterOutput(tool_run=tool_run, evidence_refs=refs)
