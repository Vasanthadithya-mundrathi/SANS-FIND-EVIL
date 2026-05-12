# Real Data Validation Plan

## Primary Dataset

Use the official Find Evil starter case data from the Devpost resources page:

- Source: https://findevil.devpost.com/resources
- Dataset link: https://sansorg.egnyte.com/fl/HhH7crTYT4JK
- Folder title observed from Egnyte metadata: `HACKATHON-2026`
- Data class described by Devpost: sample disk images and memory captures.

This is the best validation target because it is the official dataset judges expect, and Devpost requires the demo to show live terminal execution against real case data.

## Recommended Selection

Use **Standard Forensic Case** first:

| Folder | File | Size | Why it matters |
|---|---:|---:|---|
| `Standard Forensic Case` | `ROCBA-BACKGROUND.pptx` | 38.3 MB | Case narrative/background for accuracy scoring. |
| `Standard Forensic Case` | `rocba-cdrive.e01` | 22.1 GB | Primary Windows disk image for execution, persistence, registry, MFT, Prefetch, and EVTX validation. |
| `Standard Forensic Case` | `Rocba-Memory.zip` | 5.3 GB | Optional memory corroboration for process/cmdline findings. |

This is the best first real validation target because it is a single coherent forensic case with both disk and memory, plus a background deck. It is much more judge-friendly than starting with the larger multi-host APT scenarios.

Use the APT scenarios after the standard case passes:

| Folder | Useful target | Size | Use |
|---|---:|---:|---|
| `SRL-2018-Compromised Enterprise Network/SRL-2018` | `base-file-memory.7z` | 303.5 MB | Smallest memory-only smoke test. |
| `SRL-2018-Compromised Enterprise Network` | `base-file-cdrive.E01` | 15.3 GB | Pair with `base-file-memory.7z` for host-level disk+memory validation. |
| `SRL-2015-Compromised Enterprise Network` | `win7-64-nfury-10.3.58.6.zip` | 13.3 GB | Later Windows workstation scenario. |

For any other case, pick the smallest Windows host case pack that contains at least two of these:

- Disk image or mounted Windows filesystem.
- Memory capture.
- Windows Event Logs.
- Registry hives.
- Prefetch.
- Timeline/bodyfile export.

ProofSIFT is strongest when it can validate execution, persistence, process evidence, and YARA/malware claims across multiple artifact classes.

## Intake Layout

Download or mount the selected case into:

```text
cases/sans-starter/<case-name>/
  evidence/
```

Keep raw evidence read-only when possible. Generated files should stay outside `evidence/`:

```text
cases/sans-starter/<case-name>/analysis/proofsift/
cases/sans-starter/<case-name>/reports/
cases/sans-starter/<case-name>/exports/
cases/sans-starter/<case-name>/logs/
```

## Current Adapter Reality

The current ProofSIFT implementation accepts parsed CSV/JSON exports:

- EVTX as JSONL.
- Prefetch as CSV.
- MFT/bodyfile timeline as CSV.
- Registry findings as JSON.
- Volatility process/cmdline output as CSV.
- YARA hits as JSON.

For a real SANS case, either export artifacts into those formats first or implement raw parsers as the next milestone.

## SIFT Export Commands To Add Next

The next winning increment is to add SIFT-backed export adapters for:

- EVTX: `evtx_dump`, `chainsaw`, or `python-evtx` output normalized into JSONL.
- Registry: `regripper` or `reglookup` output normalized into JSON.
- Prefetch: SIFT-compatible Prefetch parser output normalized into CSV.
- MFT: `mactime`/bodyfile or `fls` timeline normalized into CSV.
- Memory: `vol.py`/`vol` process and command-line plugins normalized into CSV.
- YARA: `yara -r` output normalized into JSON.

## Acceptance Criteria

Real-data validation is complete when:

```bash
uv run proofsift run cases/sans-starter/<case-name>
uv run proofsift audit verify --case cases/sans-starter/<case-name>
uv run proofsift benchmark --case cases/sans-starter/<case-name>
```

and the generated report includes:

- At least one rejected or downgraded unsupported baseline claim.
- At least one confirmed finding with exact artifact locators.
- Evidence hash preservation.
- A written note on false positives, misses, and unsupported claims.

## Current Status

As of the current implementation, ProofSIFT has not downloaded or processed the SANS data locally. The repo is ready for the first real-data pass once the Standard Forensic Case files are downloaded or mounted.
