from __future__ import annotations

from dataclasses import asdict, dataclass, field, is_dataclass
from enum import Enum
from pathlib import Path
from typing import Any


class FindingState(str, Enum):
    CONFIRMED = "Confirmed"
    LIKELY = "Likely"
    INFERENCE = "Inference"
    CONTRADICTED = "Contradicted"
    REJECTED = "Rejected"
    NEEDS_ANALYST_REVIEW = "Needs Analyst Review"


class ClaimType(str, Enum):
    EXECUTION = "execution"
    PERSISTENCE = "persistence"
    SUSPICIOUS_PROCESS = "suspicious_process"
    CREDENTIAL_LATERAL = "credential_lateral_movement"
    MALWARE_YARA = "malware_yara"
    OTHER = "other"


class EvidenceKind(str, Enum):
    EVTX_PROCESS = "evtx_process"
    EVTX_SERVICE = "evtx_service"
    EVTX_LOGON = "evtx_logon"
    PREFETCH = "prefetch"
    MFT = "mft"
    REGISTRY = "registry"
    VOLATILITY_PROCESS = "volatility_process"
    VOLATILITY_NETWORK = "volatility_network"
    YARA = "yara"
    HASH = "hash"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Artifact:
    id: str
    path: str
    sha256: str
    size: int
    kind: str


@dataclass(frozen=True)
class ToolRun:
    id: str
    tool_name: str
    adapter_version: str
    parser_version: str
    command_argv: list[str]
    command_hash: str
    artifact_ids: list[str]
    output_path: str
    output_hash: str
    started_at: str
    ended_at: str
    exit_code: int
    status: str
    message: str
    parsed_count: int = 0


@dataclass(frozen=True)
class EvidenceRef:
    artifact_id: str
    artifact_path: str
    artifact_sha256: str
    kind: EvidenceKind
    locator: str
    tool_run_id: str
    timestamp: str | None
    summary: str
    row: dict[str, Any]
    tainted_fields: list[str] = field(default_factory=list)


@dataclass
class Claim:
    id: str
    claim_type: ClaimType
    statement: str
    subject: str
    requested_state: FindingState = FindingState.INFERENCE
    evidence_refs: list[EvidenceRef] = field(default_factory=list)
    contradictions: list[str] = field(default_factory=list)
    rationale: str = ""
    source: str = "agent"


@dataclass(frozen=True)
class VerifierDecision:
    claim_id: str
    final_state: FindingState
    reasons: list[str]
    missing: list[str]
    contradictions: list[str]
    follow_up_tools: list[str]


@dataclass(frozen=True)
class Finding:
    claim: Claim
    decision: VerifierDecision


@dataclass(frozen=True)
class PlannerStep:
    iteration: int
    phase: str
    observation: str
    hypothesis: str
    chosen_tools: list[str]
    reason: str
    result: str


@dataclass(frozen=True)
class CasePaths:
    case_root: Path
    evidence_dir: Path
    analysis_dir: Path
    reports_dir: Path
    exports_dir: Path
    logs_dir: Path


def to_jsonable(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    if is_dataclass(value):
        return {k: to_jsonable(v) for k, v in asdict(value).items()}
    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]
    return value
