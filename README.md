# ProofSIFT

**ProofSIFT is an evidence-gated autonomous DFIR engine for SANS Find Evil.**

Pitch: **The model is untrusted. ProofSIFT makes forensic proof rules unskippable.**

ProofSIFT is not another prompt pack. It is a deterministic enforcement layer around an agentic Windows intrusion triage workflow. The agent may propose hypotheses, but only ProofSIFT's verifier can promote a finding to `Confirmed`, and every promoted finding must link to exact artifacts, tool runs, hashes, locators, and parsed evidence rows.

## Why This Wins

- **Autonomous self-correction:** the planner observes weak claims, chooses follow-up tools, revises findings, and preserves rejected claims.
- **IR accuracy:** claim-type proof rules block unsupported conclusions from becoming confirmed findings.
- **Architectural guardrails:** no generic shell execution, fixed adapter commands, path canonicalization, evidence write denial, traversal denial, symlink escape checks, and evidence hash-before/hash-after checks.
- **Auditability:** every tool run records command hash, output hash, parser version, artifact hash, exact locator, and a hash-chained audit event.
- **Judge-ready UX:** `proofsift demo --judge` runs without SIFT or paid API using the included fixture.

## Quick Start

```bash
uv run proofsift demo --judge
uv run proofsift explain finding-yara-001
uv run proofsift audit verify
uv run proofsift bypass-test
uv run pytest
```

Generated outputs:

- `fixtures/mini_intrusion/reports/proofsift-report.md`
- `fixtures/mini_intrusion/reports/accuracy-report.md`
- `fixtures/mini_intrusion/analysis/proofsift/evidence_graph.json`
- `fixtures/mini_intrusion/analysis/proofsift/findings.json`
- `fixtures/mini_intrusion/logs/audit.jsonl`

## Commands

```bash
proofsift demo --judge                  # full local judge demo
proofsift run <case_dir>                # run on a case with evidence/
proofsift explain <finding_id>          # show artifact-level proof
proofsift audit verify                  # verify audit chain and evidence hashes
proofsift benchmark                     # baseline-vs-ProofSIFT accuracy table
proofsift bypass-test                   # run architectural bypass tests
proofsift mcp --case <case_dir>         # optional MCP server, requires .[mcp]
```

## Case Layout

```text
case/
  evidence/                 # read-only evidence inputs
  weak_claims.json           # optional ungated baseline claims
  ground_truth.json          # optional accuracy fixture
  analysis/proofsift/        # generated evidence graph and tool outputs
  reports/                   # generated analyst and accuracy reports
  exports/                   # generated timeline/JSON exports
  logs/                      # generated hash-chained audit log
```

## Proof Rules

| Claim Type | Required Proof For `Confirmed` |
|---|---|
| Execution | Prefetch, EVTX process creation, Registry-derived execution evidence, MFT timeline, or Volatility process evidence with exact path/time/PID or row locator. |
| Persistence | Registry Run/RunOnce, Services, Scheduled Task, Startup folder, WMI persistence, or equivalent persistence artifact with exact key/path/task/service locator. |
| Suspicious Process | Process path/command line plus at least one corroborator: parent/child anomaly, unsigned/temp path, YARA hit, Prefetch, Registry, MFT, or log support. |
| Credential/Lateral Movement | Security/PowerShell/RDP/SMB/service-creation events, suspicious command lines, remote logon indicators, or memory/process evidence tied to exact event IDs or rows. |
| Malware/YARA | YARA rule hit with artifact hash, matched rule, matched file/path, scanner version, output hash, and supporting execution or persistence evidence for impact claims. |

Finding states: `Confirmed`, `Likely`, `Inference`, `Contradicted`, `Rejected`, and `Needs Analyst Review`.

## SIFT / MCP Integration

The deterministic fixture adapters are intentionally dependency-light for judging. On SIFT, adapters can be extended to call native tools while preserving the same proof contract and audit shape. The optional MCP server exposes typed tools instead of generic command execution:

```bash
uv run pip install -e '.[mcp]'
proofsift mcp --case fixtures/mini_intrusion
```

For zero-install agent clients, use:

```bash
uv run --with mcp python -m proofsift.cli mcp --case fixtures/mini_intrusion
```

Project-local MCP configs are included for Kilo Code, Gemini CLI, and Qwen Code:

- `.kilo/kilo.jsonc`
- `.gemini/settings.json`
- `.qwen/settings.json`

See `docs/agent-cli-validation.md` for the exact prompts and validation flow.

## Limitations

ProofSIFT is a triage and validation accelerator. It is not court-validated forensic software. Memory evidence is treated as optional corroboration, not authoritative truth.
