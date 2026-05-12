from __future__ import annotations

from pathlib import Path

from ._shared import AdapterOutput, read_json_or_jsonl
from ..case import ProofSiftCase, evidence_ref
from ..models import EvidenceKind


def _kind_for_event(row: dict[str, str]) -> EvidenceKind:
    event_id = str(row.get("event_id", ""))
    if event_id == "4688":
        return EvidenceKind.EVTX_PROCESS
    if event_id == "7045":
        return EvidenceKind.EVTX_SERVICE
    if event_id in {"4624", "4648", "4672"}:
        return EvidenceKind.EVTX_LOGON
    return EvidenceKind.UNKNOWN


def parse_evtx(case: ProofSiftCase) -> AdapterOutput:
    artifacts = case.find_artifacts("evtx")
    records: list[dict[str, str]] = []
    refs = []
    artifact_ids = []
    for artifact in artifacts:
        artifact_ids.append(artifact.id)
        path = case.policy.check_read_path(Path(artifact.path))
        rows = read_json_or_jsonl(path)
        for idx, row in enumerate(rows, start=1):
            row.setdefault("locator", f"{Path(artifact.path).name}:line:{idx}:event:{row.get('event_id', 'unknown')}")
            records.append(row)
    tool_run = case.record_tool_run("parse_evtx", artifact_ids, ["parse_evtx", "--format", "jsonl"], records)
    for artifact in artifacts:
        for row in [r for r in records if Path(artifact.path).name in str(r.get("locator", ""))]:
            image = row.get("image") or row.get("service_file") or row.get("target_user") or row.get("message", "")
            summary = f"EVTX {row.get('event_id', 'unknown')} {image}".strip()
            refs.append(evidence_ref(artifact, _kind_for_event(row), row, tool_run, summary))
    return AdapterOutput(tool_run=tool_run, evidence_refs=refs)
