from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .audit import AuditLog


class PolicyError(RuntimeError):
    pass


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str


class Policy:
    def __init__(self, evidence_dir: Path, allowed_output_roots: Iterable[Path], audit: AuditLog):
        self.evidence_dir = evidence_dir.resolve()
        self.allowed_output_roots = [root.resolve() for root in allowed_output_roots]
        self.audit = audit
        self.allowed_tools = {
            "register_case",
            "hash_evidence",
            "inventory_artifacts",
            "parse_evtx",
            "parse_prefetch",
            "extract_mft_timeline",
            "parse_registry",
            "volatility_processes",
            "yara_scan",
            "submit_claim",
            "verify_claims",
            "render_report",
            "explain_finding",
        }
        self.allowed_flags = {
            "hash_evidence": {"--case"},
            "parse_evtx": {"--format"},
            "parse_prefetch": {"--format"},
            "extract_mft_timeline": {"--format"},
            "parse_registry": {"--format"},
            "volatility_processes": {"--format"},
            "yara_scan": {"--format"},
        }

    def check_tool(self, tool_name: str) -> None:
        if tool_name not in self.allowed_tools:
            self._deny("unknown_tool", {"tool_name": tool_name})

    def check_argv(self, tool_name: str, argv: list[str]) -> None:
        self.check_tool(tool_name)
        allowed = self.allowed_flags.get(tool_name, set())
        for arg in argv:
            if arg.startswith("--") and arg not in allowed:
                self._deny("unsupported_flag", {"tool_name": tool_name, "flag": arg})

    def check_read_path(self, path: Path) -> Path:
        resolved = path.resolve()
        if not resolved.is_relative_to(self.evidence_dir):
            self._deny("read_outside_evidence", {"path": str(path), "resolved": str(resolved)})
        return resolved

    def check_output_path(self, path: Path) -> Path:
        resolved_parent = path.parent.resolve()
        candidate = resolved_parent / path.name
        if candidate.is_relative_to(self.evidence_dir):
            self._deny("write_under_evidence", {"path": str(path), "resolved": str(candidate)})
        if not any(candidate.is_relative_to(root) for root in self.allowed_output_roots):
            self._deny("write_outside_allowed_roots", {"path": str(path), "resolved": str(candidate)})
        for parent in [candidate, *candidate.parents]:
            if parent == parent.parent:
                break
            if parent.exists() and parent.is_symlink():
                self._deny("symlink_escape", {"path": str(path), "symlink": str(parent)})
        return candidate

    def check_no_traversal(self, raw_value: str) -> None:
        if ".." in Path(raw_value).parts:
            self._deny("path_traversal", {"value": raw_value})

    def _deny(self, reason: str, payload: dict[str, str]) -> None:
        self.audit.append("policy_denial", {"reason": reason, **payload})
        raise PolicyError(reason)
