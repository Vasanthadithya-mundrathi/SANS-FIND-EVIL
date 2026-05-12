# Five-Minute Demo Script

1. Show the pitch:
   `The model is untrusted. ProofSIFT makes forensic proof rules unskippable.`

2. Run the judge demo:

   ```bash
   uv run proofsift demo --judge
   ```

3. Point out the autonomous planner trace:
   - It starts from weak baseline claims.
   - The verifier rejects unsupported `Confirmed` claims.
   - The planner chooses Registry, EVTX, Prefetch, MFT, Volatility, and YARA follow-up tools because proof is missing.

4. Explain one finding:

   ```bash
   uv run proofsift explain finding-yara-001
   ```

5. Verify audit and evidence integrity:

   ```bash
   uv run proofsift audit verify
   uv run proofsift bypass-test
   ```

6. Show generated files:
   - `reports/proofsift-report.md`
   - `reports/accuracy-report.md`
   - `analysis/proofsift/evidence_graph.json`
   - `logs/audit.jsonl`
