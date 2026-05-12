# Accuracy Report Template

The generated report at `fixtures/mini_intrusion/reports/accuracy-report.md` compares ungated baseline claims against ProofSIFT.

Tracked metrics:

- Confirmed findings.
- Rejected unsupported claims.
- Weak claims downgraded to inference or likely.
- Corrected findings after autonomous follow-up.
- Evidence hash preservation.
- Artifact-level traceability.

Use:

```bash
uv run proofsift benchmark
```
