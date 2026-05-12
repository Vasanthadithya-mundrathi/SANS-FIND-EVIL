from __future__ import annotations

from pathlib import Path

from ._shared import AdapterOutput, read_json_or_jsonl
from ..case import ProofSiftCase, evidence_ref
from ..models import EvidenceKind


def parse_registry(case: ProofSiftCase) -> AdapterOutput:
    artifacts = case.find_artifacts("registry")
    records: list[dict[str, str]] = []
    refs = []
    artifact_ids = []
    for artifact in artifacts:
        artifact_ids.append(artifact.id)
        rows = read_json_or_jsonl(case.policy.check_read_path(Path(artifact.path)))
        for idx, row in enumerate(rows, start=1):
            key = row.get("key", "unknown")
            row.setdefault("locator", f"{Path(artifact.path).name}:row:{idx}:key:{key}")
            records.append(row)
    tool_run = case.record_tool_run("parse_registry", artifact_ids, ["parse_registry", "--format", "json"], records)
    for artifact in artifacts:
        for row in [r for r in records if Path(artifact.path).name in str(r.get("locator", ""))]:
            summary = f"Registry {row.get('key', 'unknown')} {row.get('value_name', '')}={row.get('data', '')}"
            refs.append(evidence_ref(artifact, EvidenceKind.REGISTRY, row, tool_run, summary))
    return AdapterOutput(tool_run=tool_run, evidence_refs=refs)
