# Agent CLI Validation

ProofSIFT is configured for three agent clients from this project:

- Kilo Code: `.kilo/kilo.jsonc`
- Gemini CLI: `.gemini/settings.json`
- Qwen Code: `.qwen/settings.json`

All three launch the same local stdio MCP server:

```bash
uv run --with mcp python -m proofsift.cli mcp --case fixtures/mini_intrusion
```

## Gemini CLI

Gemini CLI reads project MCP servers from `.gemini/settings.json`.

Useful checks:

```bash
gemini mcp list
gemini
```

Inside Gemini CLI:

```text
/mcp
Use the proofsift MCP server. Run the judge demo, then explain finding-yara-001. Critique whether the finding is traceable to exact artifacts and whether unsupported claims were blocked.
```

## Qwen Code

Qwen Code reads project MCP servers from `.qwen/settings.json`.

Useful checks:

```bash
qwen mcp list
qwen
```

Inside Qwen Code:

```text
/mcp
Use the proofsift MCP server. Run the judge demo, then explain finding-yara-001. Critique whether the finding is traceable to exact artifacts and whether unsupported claims were blocked.
```

## Free Model Guidance

For Kilo Code, this repo sets `model` and `small_model` to `kilo-auto/free` in `.kilo/kilo.jsonc`.

Gemini CLI and Qwen Code model availability depends on the local CLI authentication state. If either CLI asks for login, complete the CLI auth flow first, then rerun the MCP checks.

## Expected Tool Flow

The agent should:

1. Discover the `proofsift` MCP tools.
2. Run the judge demo.
3. Explain `finding-yara-001`.
4. Verify audit integrity.
5. Critique gaps against Find Evil judging criteria.

The local fallback remains:

```bash
uv run proofsift demo --judge
uv run proofsift audit verify
uv run proofsift bypass-test
uv run --with pytest pytest
```
