from __future__ import annotations

from pathlib import Path

from proofsift.adapters import parse_evtx, parse_prefetch, parse_registry, volatility_processes, yara_scan
from proofsift.case import ProofSiftCase, infer_artifact_kind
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


def test_raw_forensic_artifacts_are_inventoried_not_parsed():
    raw_names = [
        "base-file-memory.7z",
        "base-file-memory.img",
        "rocba-cdrive.e01",
        "Security.evtx",
        "SVCHOST.EXE-12345678.pf",
        "SYSTEM",
        "NTUSER.DAT",
    ]
    for name in raw_names:
        assert infer_artifact_kind(Path(name)) == "unknown"

    assert infer_artifact_kind(Path("evtx_process.jsonl")) == "evtx"
    assert infer_artifact_kind(Path("prefetch.csv")) == "prefetch"
    assert infer_artifact_kind(Path("mft_timeline.csv")) == "mft"
    assert infer_artifact_kind(Path("registry.json")) == "registry"
    assert infer_artifact_kind(Path("volatility_processes.csv")) == "volatility"
    assert infer_artifact_kind(Path("yara_hits.json")) == "yara"


def test_volatility_adapter_normalizes_volatility3_csv(tmp_path):
    case_root = tmp_path / "case"
    evidence = case_root / "evidence"
    evidence.mkdir(parents=True)
    (evidence / "volatility_processes.csv").write_text(
        "TreeDepth,PID,PPID,ImageFileName,Offset(V),CreateTime\n"
        "0,6160,536,subject_srv.ex,0x3adf6080,2018-09-06 19:25:36.000000 UTC\n",
        encoding="utf-8",
    )

    case = ProofSiftCase(case_root)
    case.inventory()
    output = volatility_processes(case)

    assert output.evidence_refs
    row = output.evidence_refs[0].row
    assert row["pid"] == "6160"
    assert row["name"] == "subject_srv.ex"
    assert row["start_time"] == "2018-09-06 19:25:36.000000 UTC"
    assert "pid:6160" in output.evidence_refs[0].locator

    (evidence / "volatility_network.csv").write_text(
        "TreeDepth,Offset,Proto,LocalAddr,LocalPort,ForeignAddr,ForeignPort,State,PID,Owner,Created\n"
        "0,0x7bb0ed10,TCPv4,172.16.4.5,3262,172.16.5.50,44262,ESTABLISHED,6160,subject_srv.ex,N/A\n",
        encoding="utf-8",
    )
    case = ProofSiftCase(case_root)
    case.inventory()
    output = volatility_processes(case)

    assert any(ref.kind == EvidenceKind.VOLATILITY_NETWORK for ref in output.evidence_refs)
