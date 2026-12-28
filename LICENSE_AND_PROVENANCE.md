# License and Provenance Statement

## Task Identification

| Field | Value |
| --- | --- |
| Task ID | `knet-skb-secpatch-22848` |
| Track / Category | `B6 Security Patching, operating system kernel, expert` |
| Repository | `knet-skb-secpatch-harbor-22848` |
| Delivery Date (UTC) | `2026-12-28` |
| Contributor | `ChrisAgentSolver` |

## Originality and Provenance

All task specifications, starting workspace scaffolds, reference solutions, verifiers, rubrics, blocking criteria, milestone graphs, synthetic datasets, and audit scripts in this repository were authored clean-room by the contributor specifically for this task delivery.

This delivery was not created by stripping implementations from an existing third-party repository or re-packaging confidential employer, client, or proprietary source code. All sample records, identifiers, logs, and fixture data are synthetic and generated solely for deterministic testing and evaluation.

## License Grant and AI Training / Evaluation Rights

All original materials in this repository are licensed under the MIT License (full text below).

In addition to the permissions in the MIT License, the contributor grants the commissioning party, the platform, and their designated licensees a perpetual, irrevocable, worldwide, non-exclusive, royalty-free, transferable, and sublicensable license to use, copy, store, distribute, publicly display, modify, adapt, translate, reformat, and create derivative works from all original materials in this repository for:

- Training, pre-training, post-training, fine-tuning, reinforcement learning, and distillation of artificial intelligence and machine learning models.
- Automated and human benchmark evaluation, scoring, calibration, and safety or anti-cheat auditing.
- Redaction, re-packaging, synthetic augmentation, and incorporation into internal or commercial benchmark datasets.

## Data Hygiene and Compliance Attestation

Before delivery, the repository was scanned with automated license, secret, and PII checks. The contributor attests that this repository contains:

- No real production data, customer records, or internal corporate logs.
- No live credentials, API tokens, cloud access keys, GitHub personal access tokens, or private cryptographic keys.
- No real personal identifying information (including real phone numbers, national ID numbers, physical addresses, or private emails).
- No unauthorized third-party proprietary code, paid assets without redistribution rights, or copyleft dependencies (GPL, AGPL, SSPL, or unknown copyleft).

## Third-Party Dependencies and Assets

All external packages and open-source assets used in this repository are permissive and documented below. See `audit/spdx_inventory.json` for the machine-readable inventory.

| Component | Version | Ecosystem | SPDX License | Source URL | Usage Scope |
| --- | --- | --- | --- | --- | --- |
| rust toolchain | 1.82.0 | toolchain | MIT OR Apache-2.0 | https://rust-lang.org | build only |
| pytest | 8.3.4 | python | MIT | https://pytest.org | grading only |
| PyYAML | 6.0.2 | python | MIT | https://pyyaml.org | grading only |
| ruff | 0.8.4 | python | MIT | https://docs.astral.sh/ruff | grading only |

## Verification Artifacts

- `compliance_scan.txt`: automated license policy, secret regex, and PII scan summary.
- `audit/spdx_inventory.json`: structured SPDX dependency inventory across detected ecosystems.
- `audit/SHA256SUMS`: deterministic SHA-256 integrity manifest covering repository files.
- `audit/rubric_report.json`: deterministic rubric and blocking criteria evaluation output (when applicable).
- `milestones/DAG.json` and `milestones/trace.jsonl`: milestone dependency graph and execution telemetry (when applicable).

## MIT License

Copyright (c) 2026 ChrisAgentSolver contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

| Component | Version | License |
| --- | --- | --- |
| Rust toolchain (build only) | 1.82.0 | MIT OR Apache-2.0 |
| Python (grading only) | 3.11+ | PSF-2.0 |
| pytest (grading only) | 8.3.4 | MIT |
| PyYAML (grading only) | 6.0.2 | MIT |
| ruff (grading only) | 0.8.4 | MIT |
| This repository (all original code) | 0.1.0 | MIT |

The Rust workspace has zero external crate dependencies (std only).
No copyleft dependency of any strength is used anywhere. The rubric
engine and audit tools under `rubric/rubric_engine.py` and
`audit/tools/` are the platform harbor kit utilities supplied for
this delivery, included verbatim for reproducibility.
