from __future__ import annotations

from pathlib import Path

from ._shared import AdapterOutput, read_csv
from ..case import ProofSiftCase, evidence_ref
from ..models import EvidenceKind


def _normalize_row(row: dict[str, str]) -> dict[str, str]:
    normalized = {key.strip().lower().replace(" ", "_"): value for key, value in row.items()}
    aliases = {
        "localaddr": "local_addr",
        "localport": "local_port",
        "foreignaddr": "foreign_addr",
        "foreignport": "foreign_port",
    }
    for source, target in aliases.items():
        if source in normalized:
            normalized.setdefault(target, normalized[source])
    if "imagefilename" in normalized:
        normalized.setdefault("name", normalized["imagefilename"])
        normalized.setdefault("image", normalized["imagefilename"])
    if "process" in normalized:
        normalized.setdefault("name", normalized["process"])
    if "owner" in normalized:
        normalized.setdefault("name", normalized["owner"])
    if "createtime" in normalized:
        normalized.setdefault("start_time", normalized["createtime"])
    if "offset(v)" in normalized:
        normalized.setdefault("offset", normalized["offset(v)"])
    return normalized


def _evidence_kind(row: dict[str, str]) -> EvidenceKind:
    if row.get("foreign_addr") or row.get("local_addr"):
        return EvidenceKind.VOLATILITY_NETWORK
    return EvidenceKind.VOLATILITY_PROCESS


def volatility_processes(case: ProofSiftCase) -> AdapterOutput:
    artifacts = case.find_artifacts("volatility")
    records: list[dict[str, str]] = []
    refs = []
    artifact_ids = []
    for artifact in artifacts:
        artifact_ids.append(artifact.id)
        rows = read_csv(case.policy.check_read_path(Path(artifact.path)))
        for idx, row in enumerate(rows, start=1):
            row = _normalize_row(row)
            row.setdefault("locator", f"{Path(artifact.path).name}:row:{idx}:pid:{row.get('pid', 'unknown')}")
            records.append(row)
    tool_run = case.record_tool_run("volatility_processes", artifact_ids, ["volatility_processes", "--format", "csv"], records)
    for artifact in artifacts:
        for row in [r for r in records if Path(artifact.path).name in str(r.get("locator", ""))]:
            if _evidence_kind(row) == EvidenceKind.VOLATILITY_NETWORK:
                summary = (
                    f"Volatility network pid={row.get('pid', 'unknown')} owner={row.get('name', 'unknown')} "
                    f"{row.get('local_addr', '?')}:{row.get('local_port', '?')} -> "
                    f"{row.get('foreign_addr', '?')}:{row.get('foreign_port', '?')}"
                )
            else:
                summary = f"Volatility process pid={row.get('pid', 'unknown')} path={row.get('path', row.get('name', 'unknown'))}"
            refs.append(evidence_ref(artifact, _evidence_kind(row), row, tool_run, summary))
    return AdapterOutput(tool_run=tool_run, evidence_refs=refs)
