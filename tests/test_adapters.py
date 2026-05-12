from __future__ import annotations

from proofsift.adapters import parse_evtx, parse_prefetch, parse_registry, yara_scan
from proofsift.case import ProofSiftCase
from proofsift.models import EvidenceKind

from conftest import copy_fixture


def test_adapters_create_tainted_evidence_refs(tmp_path):
    case_root = copy_fixture(tmp_path)
    case = ProofSiftCase(case_root)
    case.inventory()

    evtx = parse_evtx(case)
    prefetch = parse_prefetch(case)
    registry = parse_registry(case)
    yara = yara_scan(case)

    assert any(ref.kind == EvidenceKind.EVTX_PROCESS for ref in evtx.evidence_refs)
    assert any("message" in ref.tainted_fields for ref in evtx.evidence_refs)
    assert any(ref.kind == EvidenceKind.PREFETCH for ref in prefetch.evidence_refs)
    assert any(ref.kind == EvidenceKind.REGISTRY for ref in registry.evidence_refs)
    assert any(ref.kind == EvidenceKind.YARA for ref in yara.evidence_refs)
    assert evtx.tool_run.command_hash
    assert evtx.tool_run.output_hash
