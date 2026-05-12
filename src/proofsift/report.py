from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .audit import sha256_file
from .models import Finding, FindingState, PlannerStep, to_jsonable
from .verifier import proof_rule_matrix_markdown


def render_report(case_root: Path, findings: list[Finding], steps: list[PlannerStep], output_path: Path) -> str:
    counts = Counter(finding.decision.final_state for finding in findings)
    lines = [
        "# ProofSIFT Analyst Report",
        "",
        "ProofSIFT treats the LLM, prompt, user instructions, and artifact contents as untrusted. Findings are promoted only by deterministic proof rules.",
        "",
        "## Executive Summary",
        "",
        f"- Confirmed: {counts[FindingState.CONFIRMED]}",
        f"- Likely: {counts[FindingState.LIKELY]}",
        f"- Inference: {counts[FindingState.INFERENCE]}",
        f"- Contradicted: {counts[FindingState.CONTRADICTED]}",
        f"- Rejected: {counts[FindingState.REJECTED]}",
        f"- Needs Analyst Review: {counts[FindingState.NEEDS_ANALYST_REVIEW]}",
        "",
        "## Autonomous Planner Trace",
        "",
    ]
    for step in steps:
        lines.extend(
            [
                f"### Iteration {step.iteration}: {step.phase}",
                f"- Observation: {step.observation}",
                f"- Hypothesis: {step.hypothesis}",
                f"- Chosen tools: {', '.join(step.chosen_tools) if step.chosen_tools else 'none'}",
                f"- Reason: {step.reason}",
                f"- Result: {step.result}",
                "",
            ]
        )

    lines.extend(["## Findings", ""])
    for finding in findings:
        claim = finding.claim
        decision = finding.decision
        lines.extend(
            [
                f"### {claim.id}: {decision.final_state.value}",
                f"- Type: `{claim.claim_type.value}`",
                f"- Claim: {claim.statement}",
                f"- Subject: `{claim.subject}`",
                f"- Verifier reasons: {'; '.join(decision.reasons) if decision.reasons else 'none'}",
                f"- Missing proof: {'; '.join(decision.missing) if decision.missing else 'none'}",
                f"- Explain: `proofsift explain {claim.id} --case {case_root}`",
                "",
                "| Evidence | Locator | Tool Run | Summary |",
                "|---|---|---|---|",
            ]
        )
        if claim.evidence_refs:
            for ref in claim.evidence_refs:
                lines.append(f"| {ref.kind.value} | `{ref.locator}` | `{ref.tool_run_id}` | {quote_tainted(ref.summary)} |")
        else:
            lines.append("| none | none | none | unsupported claim |")
        lines.append("")

    lines.extend(["## Proof Rule Matrix", "", proof_rule_matrix_markdown(), ""])
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")
    return "\n".join(lines)


def render_accuracy_report(output_path: Path, baseline: list[Finding], proofsift: list[Finding]) -> str:
    baseline_counts = Counter(f.decision.final_state for f in baseline)
    proof_counts = Counter(f.decision.final_state for f in proofsift)
    unsupported_baseline = baseline_counts[FindingState.REJECTED] + baseline_counts[FindingState.INFERENCE]
    corrected = proof_counts[FindingState.CONFIRMED] + proof_counts[FindingState.LIKELY]
    lines = [
        "# ProofSIFT Accuracy Report",
        "",
        "This self-assessment compares ungated Protocol SIFT-style claims against ProofSIFT evidence gates on the same case pack.",
        "",
        "| Metric | Ungated baseline | ProofSIFT |",
        "|---|---:|---:|",
        f"| Confirmed findings | {baseline_counts[FindingState.CONFIRMED]} | {proof_counts[FindingState.CONFIRMED]} |",
        f"| Rejected unsupported claims | {baseline_counts[FindingState.REJECTED]} | {proof_counts[FindingState.REJECTED]} |",
        f"| Inferences / weak claims | {baseline_counts[FindingState.INFERENCE]} | {proof_counts[FindingState.INFERENCE]} |",
        f"| Claims corrected or supported after follow-up | 0 | {corrected} |",
        f"| Unsupported claims blocked | {unsupported_baseline} | {proof_counts[FindingState.REJECTED]} |",
        "",
        "Evidence spoliation is checked by hashing every registered artifact before and after the run. Any hash drift fails `proofsift bypass-test`.",
        "",
        "Limitations: ProofSIFT is a triage and validation accelerator. It is not court-validated forensic software.",
        "",
    ]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines), encoding="utf-8")
    return "\n".join(lines)


def render_explanation(finding: Finding) -> str:
    claim = finding.claim
    decision = finding.decision
    lines = [
        f"# {claim.id}",
        "",
        f"State: {decision.final_state.value}",
        f"Type: {claim.claim_type.value}",
        f"Claim: {claim.statement}",
        f"Subject: {claim.subject}",
        f"Reasons: {'; '.join(decision.reasons) if decision.reasons else 'none'}",
        f"Missing: {'; '.join(decision.missing) if decision.missing else 'none'}",
        "",
        "## Evidence",
    ]
    for ref in claim.evidence_refs:
        lines.extend(
            [
                f"- Kind: {ref.kind.value}",
                f"  Artifact: {ref.artifact_path}",
                f"  Artifact SHA256: {ref.artifact_sha256}",
                f"  Locator: {ref.locator}",
                f"  Tool Run: {ref.tool_run_id}",
                f"  Summary: {quote_tainted(ref.summary)}",
            ]
        )
    if not claim.evidence_refs:
        lines.append("- No evidence references supplied.")
    return "\n".join(lines)


def verify_evidence_hashes(registry_path: Path) -> tuple[bool, list[str]]:
    if not registry_path.exists():
        return False, [f"missing registry: {registry_path}"]
    artifacts = json.loads(registry_path.read_text(encoding="utf-8"))
    errors = []
    for artifact in artifacts:
        path = Path(artifact["path"])
        if not path.exists():
            errors.append(f"missing artifact: {path}")
            continue
        current = sha256_file(path)
        if current != artifact["sha256"]:
            errors.append(f"hash drift: {path}")
    return not errors, errors


def quote_tainted(value: str) -> str:
    safe = value.replace("\n", " ").strip()
    return f"`{safe}`"
