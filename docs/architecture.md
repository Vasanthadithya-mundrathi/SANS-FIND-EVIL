# ProofSIFT Architecture

## Trust Boundaries

```mermaid
flowchart LR
  A["Untrusted LLM agent"] --> B["Typed MCP tools"]
  U["Untrusted user prompt"] --> A
  E["Untrusted artifact text<br/>filenames, EVTX messages, command lines"] --> C["Parser adapters"]
  B --> P["Policy engine<br/>canonical paths, allowlisted tools, fixed argv"]
  P --> C
  C --> V["Deterministic verifier<br/>proof-rule matrix"]
  V --> R["Reports and findings"]
  C --> G["Evidence graph JSON"]
  P --> L["Hash-chained audit log"]
  E0["Read-only evidence/"] --> C
```

## Enforcement Model

- The model is not trusted to obey forensic rules.
- Artifact contents are tainted and rendered as quoted evidence, not instructions.
- MCP tools expose artifact operations, not arbitrary shell execution.
- The policy engine blocks writes under `evidence/`, path traversal, symlink escape, unknown tools, and output paths outside approved directories.
- The verifier is deterministic. LLM text cannot promote a claim to `Confirmed`.

## Output Artifacts

- Analyst report: `reports/proofsift-report.md`
- Accuracy report: `reports/accuracy-report.md`
- Evidence graph: `analysis/proofsift/evidence_graph.json`
- Findings: `analysis/proofsift/findings.json`
- Audit chain: `logs/audit.jsonl`
