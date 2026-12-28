# knet-skb-secpatch-harbor-22848

Expert B6 Security Patching benchmark task: patch four coupled
vulnerabilities in a clean-room Rust 1.82 model of an operating
system kernel networking packet-buffer subsystem (about 1,100 lines
of source, std only, zero external crates, seed 2284804).

The four flaws:

1. Packet-filter offset bounds bypass (CWE-125) in
   `environment/workspace/src/pkt_filter.rs`: a 64-bit register is
   narrowed to 32 bits and the shift masked to 5 bits before the
   bounds check, so large registers alias small in-packet offsets.
2. Ring-buffer wraparound overflow (CWE-190) in
   `environment/workspace/src/ring_buf.rs`: wrapping 32-bit
   projection grants huge reservations, and batch pushes without a
   free-space check overwrite queued frame headers.
3. Header option length underflow (CWE-191/125) in
   `environment/workspace/src/skb_parse.rs`: IPv4 IHL or TCP data
   offset below 5, and option lengths of 0 or 1, underflow the
   remaining length and reinterpret payload as header options.
4. Socket-buffer refcount detach race (CWE-362/416) in
   `environment/workspace/src/sock_ref.rs`: detach ignores in-flight
   readers, invalidates live guards, and underflows the refcount.

## Layout

- `task.yaml`, `task.toml`, `instruction.md`: task metadata and the
  solver-facing brief (difficulty expert, edit scope
  `environment/workspace/src/*.rs` only).
- `Dockerfile`, `environment/Dockerfile`, `docker-compose.yml`:
  pinned `rust:1.82.0-bookworm` image, pytest 8.3.4, PyYAML 6.0.2,
  ruff 0.8.4, no network at run time, 2 vCPU and 4 GB.
- `environment/workspace/`: vulnerable baseline crate plus PoC suite
  (17 tests) and functional regression suite (12 tests).
- `solution/solve.sh`, `solution/reference.patch`,
  `solution/alt_impl.patch`: two distinct valid fixes. The reference
  uses checked arithmetic and explicit length validation; the alt
  implementation widens offsets to 128 bits, projects ring occupancy
  in 64 bits, validates option areas in a separate first pass, and
  claims detach before counting readers with rollback on busy.
- `rubric/rubric.yaml`, `rubric/blocking_criteria.yaml`,
  `rubric/grade_rubric.py`: executable 100-point rubric across code
  quality (30), test quality (30), edit scope (20), and code style
  (20), with blocking criteria that force 0.0.
- `tests/test_outputs.py`: pytest grading harness (5 tests).
- `audit/`: measured verification artifacts (see below).
- `trial/`: strong-model trial record.
- `LICENSE`, `LICENSE_AND_PROVENANCE.md`: MIT plus the AI training,
  evaluation, and derivative-modification grant and SPDX inventory.

## Measured before and after (local, no Docker daemon available)

All numbers below were measured by running the commands in this
repository; raw outputs live under `audit/`.

- Nop baseline: PoC suite 1 passed and 16 failed of 17; functional
  suite 12 passed of 12. The baseline compiles clippy-clean under
  pedantic lints, so style alone cannot distinguish it.
- Reference oracle: 17 of 17 PoC, 12 of 12 functional, 1 of 1 unit,
  30 of 30 total; `cargo fmt --check` clean; clippy with
  `-D warnings` zero warnings; pytest harness 5 of 5.
- Alt-impl oracle: identical 30 of 30 and zero warnings, proving the
  suites grade behavior rather than one specific patch text.
- Rubric calibration (`audit/rubric_calibration.json`): oracle
  100.0, alt-impl 100.0, nop below the 80 pass threshold, and three
  negative controls (build failure, feature-disabling stub,
  out-of-scope test edit) each forced to 0.0 by blocking criteria.
- Cold build plus full test suite on the reference tree: 2.18
  seconds wall clock, well inside the 2 vCPU and 4 GB budget.
- License scan (`audit/compliance_scan.txt`,
  `audit/spdx_inventory.json`): zero blocked licenses, zero
  weak-copyleft, zero unknown, zero secret or PII hits.

## Reproduce

    bash audit/verify_all.sh

This runs the nop failure, both oracles, fmt, clippy, the pytest
harness, the license scan, and SHA256SUMS verification. It uses the
network for nothing. If a Docker daemon is present it also builds
the image with `--network=none`; in the authoring environment no
Docker daemon was available, so the image build is declared for CI
and was not claimed as locally executed.

Grade any candidate tree (a copy of this repo with a baseline git
commit and the candidate diff uncommitted) with:

    python3 rubric/grade_rubric.py /path/to/candidate

Access: zero live clusters, cloud credentials, KVM, or buyer data.
Every fixture is synthetic and generated from seed 2284804.
