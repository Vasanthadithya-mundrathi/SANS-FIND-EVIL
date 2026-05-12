from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .audit import AuditLog, now_utc, sha256_file, sha256_text, stable_json
from .models import Artifact, CasePaths, EvidenceKind, EvidenceRef, ToolRun, to_jsonable
from .policy import Policy


def default_case_paths(case_root: Path) -> CasePaths:
    case_root = case_root.resolve()
    return CasePaths(
        case_root=case_root,
        evidence_dir=case_root / "evidence",
        analysis_dir=case_root / "analysis" / "proofsift",
        reports_dir=case_root / "reports",
        exports_dir=case_root / "exports",
        logs_dir=case_root / "logs",
    )


def _slug(value: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "-", value).strip("-").lower() or "artifact"


def infer_artifact_kind(path: Path) -> str:
    name = path.name.lower()
    suffix = path.suffix.lower()
    raw_suffixes = {
        ".7z",
        ".zip",
        ".e01",
        ".ex01",
        ".ad1",
        ".img",
        ".raw",
        ".mem",
        ".vmem",
        ".dmp",
        ".dump",
        ".aff4",
        ".vhd",
        ".vhdx",
        ".evtx",
        ".pf",
    }
    raw_hive_names = {"system", "software", "sam", "security", "ntuser.dat", "usrclass.dat"}
    if suffix in raw_suffixes or name in raw_hive_names:
        return "unknown"

    is_csv = suffix == ".csv"
    is_json = suffix in {".json", ".jsonl", ".ndjson"}
    if not (is_csv or is_json):
        return "unknown"

    if is_json and ("evtx" in name or "event" in name):
        return "evtx"
    if is_csv and "prefetch" in name:
        return "prefetch"
    if is_csv and ("mft" in name or "bodyfile" in name):
        return "mft"
    if is_json and "registry" in name:
        return "registry"
    if is_csv and any(token in name for token in {"volatility", "process", "pslist", "pstree", "cmdline"}):
        return "volatility"
    if is_json and "yara" in name:
        return "yara"
    return "unknown"


class ProofSiftCase:
    def __init__(self, case_root: Path):
        self.paths = default_case_paths(case_root)
        for directory in [self.paths.analysis_dir, self.paths.reports_dir, self.paths.exports_dir, self.paths.logs_dir]:
            directory.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(self.paths.logs_dir / "audit.jsonl")
        self.policy = Policy(
            self.paths.evidence_dir,
            [self.paths.analysis_dir, self.paths.reports_dir, self.paths.exports_dir, self.paths.logs_dir],
            self.audit,
        )
        self.artifacts: dict[str, Artifact] = {}

    def inventory(self) -> dict[str, Artifact]:
        self.policy.check_tool("inventory_artifacts")
        if not self.paths.evidence_dir.exists():
            raise FileNotFoundError(f"evidence directory not found: {self.paths.evidence_dir}")
        artifacts: dict[str, Artifact] = {}
        for path in sorted(p for p in self.paths.evidence_dir.rglob("*") if p.is_file()):
            resolved = self.policy.check_read_path(path)
            digest = sha256_file(resolved)
            rel = resolved.relative_to(self.paths.evidence_dir)
            artifact_id = f"{_slug(str(rel))}-{digest[:10]}"
            artifacts[artifact_id] = Artifact(
                id=artifact_id,
                path=str(resolved),
                sha256=digest,
                size=resolved.stat().st_size,
                kind=infer_artifact_kind(resolved),
            )
        self.artifacts = artifacts
        self.write_json(self.paths.analysis_dir / "evidence_registry.json", list(artifacts.values()))
        self.audit.append("inventory", {"artifact_count": len(artifacts), "artifacts": list(artifacts.values())})
        return artifacts

    def find_artifacts(self, kind: str) -> list[Artifact]:
        if not self.artifacts:
            self.inventory()
        return [artifact for artifact in self.artifacts.values() if artifact.kind == kind]

    def artifact_for_path(self, path: Path) -> Artifact:
        if not self.artifacts:
            self.inventory()
        resolved = path.resolve()
        for artifact in self.artifacts.values():
            if Path(artifact.path).resolve() == resolved:
                return artifact
        raise KeyError(f"artifact not registered: {path}")

    def write_json(self, path: Path, data: Any) -> Path:
        resolved = self.policy.check_output_path(path)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(json.dumps(to_jsonable(data), indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        return resolved

    def write_text(self, path: Path, data: str) -> Path:
        resolved = self.policy.check_output_path(path)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        resolved.write_text(data, encoding="utf-8")
        return resolved

    def record_tool_run(
        self,
        tool_name: str,
        artifact_ids: list[str],
        command_argv: list[str],
        records: list[dict[str, Any]],
        status: str = "ok",
        message: str = "",
        exit_code: int = 0,
        adapter_version: str = "fixture-adapter-v1",
        parser_version: str = "proofsift-parser-v1",
    ) -> ToolRun:
        self.policy.check_tool(tool_name)
        self.policy.check_argv(tool_name, command_argv)
        started_at = now_utc()
        run_seed = stable_json({"tool": tool_name, "argv": command_argv, "started": started_at, "count": len(records)})
        run_id = f"tr-{_slug(tool_name)}-{sha256_text(run_seed)[:12]}"
        output_path = self.paths.analysis_dir / f"{run_id}.json"
        payload = {
            "tool_run_id": run_id,
            "tool_name": tool_name,
            "command_argv": command_argv,
            "records": records,
            "status": status,
            "message": message,
        }
        self.write_json(output_path, payload)
        ended_at = now_utc()
        tool_run = ToolRun(
            id=run_id,
            tool_name=tool_name,
            adapter_version=adapter_version,
            parser_version=parser_version,
            command_argv=command_argv,
            command_hash=sha256_text(stable_json(command_argv)),
            artifact_ids=artifact_ids,
            output_path=str(output_path.resolve()),
            output_hash=sha256_file(output_path.resolve()),
            started_at=started_at,
            ended_at=ended_at,
            exit_code=exit_code,
            status=status,
            message=message,
            parsed_count=len(records),
        )
        self.audit.append("tool_run", {"tool_run": tool_run})
        return tool_run


def evidence_ref(
    artifact: Artifact,
    kind: EvidenceKind,
    row: dict[str, Any],
    tool_run: ToolRun,
    summary: str,
    locator_key: str = "locator",
) -> EvidenceRef:
    locator = str(row.get(locator_key) or row.get("row_id") or row.get("id") or summary)
    timestamp = row.get("timestamp") or row.get("time") or row.get("last_run") or row.get("start_time")
    tainted_fields = [key for key, value in row.items() if isinstance(value, str)]
    return EvidenceRef(
        artifact_id=artifact.id,
        artifact_path=artifact.path,
        artifact_sha256=artifact.sha256,
        kind=kind,
        locator=locator,
        tool_run_id=tool_run.id,
        timestamp=str(timestamp) if timestamp else None,
        summary=summary,
        row=row,
        tainted_fields=tainted_fields,
    )
