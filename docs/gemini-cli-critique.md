# Gemini CLI MCP Critique

Gemini CLI successfully used the project-local ProofSIFT MCP server and ran the judge demo against `fixtures/mini_intrusion`.

Command used:

```bash
gemini --skip-trust --allowed-mcp-server-names proofsift -p "Use the proofsift MCP server. Run the judge demo, then explain finding-yara-001. In 5 bullets, critique whether this is ready for SANS Find Evil judging."
```

Gemini's summarized critique:

- **Forensic rigor and traceability:** ProofSIFT provides exact locators such as EVTX line references and MFT record references for each claim.
- **Deterministic integrity:** The hash-chained audit log and verifier block LLM-only assertions such as `weak-001`.
- **Cross-artifact correlation:** `finding-yara-001` links static, memory, disk, Registry, EVTX, Prefetch, and MFT evidence.
- **Noise reduction:** Unsupported and weak claims are rejected instead of hidden.
- **Narrative gap:** The engine is strong, but the final submission needs a cohesive attacker story/timeline to feel like a complete incident narrative.

Practical takeaway: ProofSIFT's MCP path is working for Gemini CLI. The biggest demo improvement is not more proof plumbing; it is turning verified atomic findings into a judge-friendly attack narrative.
