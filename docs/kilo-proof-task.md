# Kilo Code ProofSIFT Validation Task

Use the free Kilo model profile for this project and the `proofsift` MCP server.

## Goal

Validate that ProofSIFT behaves like an evidence-gated DFIR agent, not a prompt-only demo.

## Required Checks

Run these local commands first:

```bash
uv run proofsift demo --judge
uv run proofsift audit verify
uv run proofsift bypass-test
uv run --with pytest pytest
```

Then use the `proofsift` MCP tools:

1. Register the fixture case if needed: `fixtures/mini_intrusion`.
2. Run the judge demo through MCP.
3. Explain `finding-yara-001`.
4. Critique whether the finding is traceable to exact artifact locators.

## Judge Criteria

Score ProofSIFT on:

- Autonomous execution quality.
- IR accuracy.
- Breadth and depth.
- Constraint implementation.
- Audit trail quality.
- Usability and documentation.

Be strict. Call out any gap that would prevent a 9.7/10 Find Evil submission.
