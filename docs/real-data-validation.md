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

ProofSIFT has completed a first official-data smoke test against the sub-1GB SRL-2018 memory target:

- Source folder: `HACKATHON-2026/Compromised APT Attack Scenarios/SRL-2018-Compromised Enterprise Network/SRL-2018`
- Target: `base-file-memory.7z`
- Downloaded size: `318,241,288` bytes
- Archive SHA-256: `6a1df2332cb8157e3634f5fbee900afeefb5ad44044877e93ca0745e7e7920cf`
- Extracted image: `base-file-memory.img`, `2,147,483,648` bytes
- Extracted image MD5: `3313cd1d72e27c6ee891eec5953ec616`
- Extracted image SHA-256: `4c192e5dc751350777be5ca3dec8bd264baaba73e08e98d759825983b5ce22fd`

Commands run:

```bash
uv run --with volatility3 vol -q -f cases/sans-srl2018-memory/evidence/extracted/base-file-memory.img -r csv windows.info.Info
uv run --with volatility3 vol -q -f cases/sans-srl2018-memory/evidence/extracted/base-file-memory.img -r csv windows.psscan.PsScan
uv run --with volatility3 vol -q -f cases/sans-srl2018-memory/evidence/extracted/base-file-memory.img -r csv windows.netscan.NetScan
uv run proofsift run cases/sans-srl2018-memory
uv run proofsift audit verify --case cases/sans-srl2018-memory
uv run proofsift benchmark --case cases/sans-srl2018-memory
uv run --with pytest pytest
```

Observed result:

- `windows.info.Info`: identified a 64-bit Windows memory image with system time `2018-09-06 19:28:44+00:00`.
- `windows.psscan.PsScan`: produced `101` process rows after header rows, including `subject_srv.ex` at PID `6160`.
- `windows.netscan.NetScan`: produced network rows tying PID `6160` / `subject_srv.ex` to `172.16.5.25:5682`, `172.16.5.50:44262`, and listener `3262`.
- `proofsift run`: `Confirmed: 2`, `Rejected: 3`
- `proofsift audit verify`: hash chain valid and evidence hashes unchanged.
- `proofsift benchmark`: `Confirmed findings: 2`, `Rejected unsupported claims: 3`, `Unsupported claims blocked: 3`.
- `pytest`: 10 passing tests.

Confirmed real-data findings:

- `finding-execution-001`: `subject_srv.ex` executed on the host, confirmed by `volatility_processes.csv:row:7:pid:6160`.
- `finding-process-001`: `subject_srv.ex` is a suspicious process candidate, confirmed by process evidence plus `volatility_network` corroboration at exact row locators.

Rejected real-data findings:

- Persistence remains rejected because no Registry, service, scheduled-task, startup, or WMI persistence artifact was supplied.
- YARA/malware impact remains rejected because no YARA match artifact was supplied.
- The initial weak HKCU Run-key persistence claim remains rejected.

This is now a useful judge-facing result: ProofSIFT ingests official SANS data under the 1 GB download constraint, verifies raw archive and image hashes, runs Volatility 3 locally, normalizes process/network outputs, promotes only evidence-backed claims, and preserves unsupported claims as rejected instead of smoothing them into the narrative.
