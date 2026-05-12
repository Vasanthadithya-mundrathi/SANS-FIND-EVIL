from __future__ import annotations

from ._shared import AdapterOutput
from ..case import ProofSiftCase
from ..models import EvidenceKind


def hash_evidence(case: ProofSiftCase) -> AdapterOutput:
    artifacts = case.inventory()
    records = [
        {
            "artifact_id": artifact.id,
            "path": artifact.path,
            "sha256": artifact.sha256,
            "size": artifact.size,
            "kind": artifact.kind,
            "locator": f"sha256:{artifact.sha256}",
        }
        for artifact in artifacts.values()
    ]
    tool_run = case.record_tool_run(
        "hash_evidence",
        list(artifacts.keys()),
        ["proofsift", "hash_evidence", "--case", str(case.paths.case_root)],
        records,
    )
    refs = []
    for artifact in artifacts.values():
        refs.append(
            {
                "artifact_id": artifact.id,
                "kind": EvidenceKind.HASH,
                "tool_run_id": tool_run.id,
            }
        )
    return AdapterOutput(tool_run=tool_run, evidence_refs=[])
