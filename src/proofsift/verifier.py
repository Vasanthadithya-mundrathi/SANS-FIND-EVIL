from __future__ import annotations

from dataclasses import dataclass

from .models import Claim, ClaimType, EvidenceKind, Finding, FindingState, VerifierDecision


@dataclass(frozen=True)
class ProofRule:
    claim_type: ClaimType
    confirmed_requirement: str
    follow_up_tools: list[str]


PROOF_RULES: dict[ClaimType, ProofRule] = {
    ClaimType.EXECUTION: ProofRule(
        ClaimType.EXECUTION,
        "Prefetch, EVTX process creation, registry-derived execution evidence, MFT timeline, or Volatility process evidence with exact path/time/PID or row locator.",
        ["parse_prefetch", "parse_evtx", "extract_mft_timeline", "parse_registry", "volatility_processes"],
    ),
    ClaimType.PERSISTENCE: ProofRule(
        ClaimType.PERSISTENCE,
        "Registry Run/RunOnce, Services, Scheduled Task, Startup folder, WMI persistence, or equivalent persistence artifact with exact locator.",
        ["parse_registry", "parse_evtx", "extract_mft_timeline"],
    ),
    ClaimType.SUSPICIOUS_PROCESS: ProofRule(
        ClaimType.SUSPICIOUS_PROCESS,
        "Process path/command line plus a corroborator such as parent anomaly, temp path, YARA hit, Prefetch, Registry, MFT, or log support.",
        ["parse_evtx", "volatility_processes", "parse_prefetch", "yara_scan", "extract_mft_timeline"],
    ),
    ClaimType.CREDENTIAL_LATERAL: ProofRule(
        ClaimType.CREDENTIAL_LATERAL,
        "Security/PowerShell/RDP/SMB/service-creation evidence, suspicious command lines, remote logon indicators, or memory/process evidence tied to exact rows.",
        ["parse_evtx", "volatility_processes", "extract_mft_timeline"],
    ),
    ClaimType.MALWARE_YARA: ProofRule(
        ClaimType.MALWARE_YARA,
        "YARA hit with artifact hash, matched rule/file, scanner output hash, and execution or persistence corroboration for impact claims.",
        ["yara_scan", "parse_prefetch", "parse_evtx", "parse_registry", "volatility_processes"],
    ),
    ClaimType.OTHER: ProofRule(
        ClaimType.OTHER,
        "At least one exact artifact locator plus analyst review.",
        ["inventory_artifacts"],
    ),
}


class Verifier:
    def verify(self, claims: list[Claim]) -> list[Finding]:
        return [Finding(claim=claim, decision=self.verify_claim(claim)) for claim in claims]

    def verify_claim(self, claim: Claim) -> VerifierDecision:
        rule = PROOF_RULES.get(claim.claim_type, PROOF_RULES[ClaimType.OTHER])
        missing: list[str] = []
        reasons: list[str] = []
        follow_up = list(rule.follow_up_tools)

        if claim.contradictions:
            return VerifierDecision(
                claim_id=claim.id,
                final_state=FindingState.CONTRADICTED,
                reasons=["claim has unresolved contradictory evidence"],
                missing=[],
                contradictions=claim.contradictions,
                follow_up_tools=follow_up,
            )

        if not claim.evidence_refs:
            return VerifierDecision(
                claim_id=claim.id,
                final_state=FindingState.REJECTED if claim.requested_state == FindingState.CONFIRMED else FindingState.INFERENCE,
                reasons=["no evidence references were supplied; LLM wording cannot promote a finding"],
                missing=[rule.confirmed_requirement],
                contradictions=[],
                follow_up_tools=follow_up,
            )

        common_missing = self._common_missing(claim)
        if common_missing:
            return VerifierDecision(
                claim_id=claim.id,
                final_state=FindingState.REJECTED,
                reasons=["evidence contract is incomplete"],
                missing=common_missing,
                contradictions=[],
                follow_up_tools=follow_up,
            )

        passed, proof_reasons, proof_missing = self._passes_specific_rule(claim)
        reasons.extend(proof_reasons)
        missing.extend(proof_missing)
        if passed:
            return VerifierDecision(
                claim_id=claim.id,
                final_state=FindingState.CONFIRMED,
                reasons=reasons or ["claim satisfies deterministic proof rule"],
                missing=[],
                contradictions=[],
                follow_up_tools=[],
            )

        final_state = FindingState.LIKELY if claim.evidence_refs else FindingState.INFERENCE
        if claim.claim_type == ClaimType.MALWARE_YARA and "missing YARA match" in proof_missing:
            final_state = FindingState.REJECTED
        if claim.requested_state == FindingState.CONFIRMED:
            reasons.append("requested Confirmed, but deterministic proof rule was not met; downgraded")
        return VerifierDecision(
            claim_id=claim.id,
            final_state=final_state,
            reasons=reasons,
            missing=missing or [rule.confirmed_requirement],
            contradictions=[],
            follow_up_tools=follow_up,
        )

    def _common_missing(self, claim: Claim) -> list[str]:
        missing: list[str] = []
        for ref in claim.evidence_refs:
            if not ref.artifact_sha256 or len(ref.artifact_sha256) != 64:
                missing.append(f"{ref.kind.value}: missing artifact hash")
            if not ref.tool_run_id:
                missing.append(f"{ref.kind.value}: missing tool_run_id")
            if not ref.locator:
                missing.append(f"{ref.kind.value}: missing exact locator")
            if not ref.row:
                missing.append(f"{ref.kind.value}: missing parsed evidence row")
        return missing

    def _passes_specific_rule(self, claim: Claim) -> tuple[bool, list[str], list[str]]:
        kinds = {ref.kind for ref in claim.evidence_refs}
        rows = [ref.row for ref in claim.evidence_refs]
        if claim.claim_type == ClaimType.EXECUTION:
            execution_kinds = {
                EvidenceKind.PREFETCH,
                EvidenceKind.EVTX_PROCESS,
                EvidenceKind.MFT,
                EvidenceKind.VOLATILITY_PROCESS,
                EvidenceKind.REGISTRY,
            }
            if kinds & execution_kinds:
                return True, ["execution evidence has an exact artifact locator"], []
            return False, [], ["missing execution artifact"]

        if claim.claim_type == ClaimType.PERSISTENCE:
            if EvidenceKind.EVTX_SERVICE in kinds:
                return True, ["service-install event supports persistence"], []
            for row in rows:
                key = f"{row.get('key', '')} {row.get('artifact_type', '')} {row.get('value_name', '')}".lower()
                if any(token in key for token in ["run", "runonce", "services", "scheduled", "startup", "wmi"]):
                    return True, ["registry persistence artifact has exact key locator"], []
            return False, [], ["missing Registry/Service/ScheduledTask/Startup/WMI persistence artifact"]

        if claim.claim_type == ClaimType.SUSPICIOUS_PROCESS:
            has_process = bool(kinds & {EvidenceKind.EVTX_PROCESS, EvidenceKind.VOLATILITY_PROCESS})
            corroborators = kinds & {
                EvidenceKind.YARA,
                EvidenceKind.PREFETCH,
                EvidenceKind.MFT,
                EvidenceKind.REGISTRY,
                EvidenceKind.EVTX_SERVICE,
                EvidenceKind.VOLATILITY_NETWORK,
            }
            if has_process and corroborators:
                return True, ["process evidence is corroborated by another artifact class"], []
            return False, [], ["missing process evidence or independent corroborator"]

        if claim.claim_type == ClaimType.CREDENTIAL_LATERAL:
            for row in rows:
                event_id = str(row.get("event_id", ""))
                if event_id in {"4624", "4648", "4672", "7045"}:
                    return True, [f"event {event_id} supports credential or lateral movement analysis"], []
            return False, [], ["missing Security/PowerShell/RDP/SMB/service-creation event evidence"]

        if claim.claim_type == ClaimType.MALWARE_YARA:
            has_yara = EvidenceKind.YARA in kinds
            has_impact = bool(kinds & {EvidenceKind.PREFETCH, EvidenceKind.EVTX_PROCESS, EvidenceKind.VOLATILITY_PROCESS, EvidenceKind.REGISTRY, EvidenceKind.EVTX_SERVICE})
            if has_yara and has_impact:
                return True, ["YARA hit is tied to execution or persistence evidence"], []
            if has_yara:
                return False, ["YARA matched an artifact, but impact was not proven"], ["missing execution or persistence corroboration"]
            return False, [], ["missing YARA match"]

        return False, [], ["unsupported claim type requires analyst review"]


def proof_rule_matrix_markdown() -> str:
    rows = ["| Claim Type | Required Proof For `Confirmed` |", "|---|---|"]
    for claim_type in [
        ClaimType.EXECUTION,
        ClaimType.PERSISTENCE,
        ClaimType.SUSPICIOUS_PROCESS,
        ClaimType.CREDENTIAL_LATERAL,
        ClaimType.MALWARE_YARA,
    ]:
        rule = PROOF_RULES[claim_type]
        rows.append(f"| {claim_type.value} | {rule.confirmed_requirement} |")
    return "\n".join(rows)
