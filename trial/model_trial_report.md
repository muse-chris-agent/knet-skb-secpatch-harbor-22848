# Strong-Model Trial Report

## Setup

- Solver: Muse Spark agent session, isolated workspace containing
  only `instruction.md`, `Cargo.toml`, `Cargo.lock`, and `src/`.
  The PoC tests, functional tests, rubric, blocking criteria, and
  both shipped patches were not present in the trial workspace.
- Network: none used. Seed and invariants came from the instruction
  brief alone.
- Edit scope respected: only the four `src/*.rs` modules changed
  (4 files, 135 insertions, 67 deletions; full diff in
  `trial/model_trial.diff`).

## What the solver did

1. Packet filter: removed the 32-bit register mask and 5-bit shift
   mask; shift at or above 64 returns ShiftTooLarge, a shift that
   would discard non-zero register bits returns OffsetOverflow, and
   the full 64-bit offset is bounds-checked. Jump program-counter
   arithmetic was also hardened with checked addition.
2. Ring buffer: reservation compares the request directly against
   free slots; batch push validates the whole batch before writing
   (atomic); single push respects reserved slots; commit refuses to
   write past capacity.
3. Header parser: IHL below 5 and TCP data offset below 5 rejected;
   declared header length beyond the packet rejected; IPv4 total
   length validated against header and packet bounds; options are
   sliced strictly inside the declared header; option length 0 or 1
   and overrunning options rejected with no clamping.
4. Socket buffer: a state mutex serializes acquire against detach;
   detach with live readers returns Busy and leaves guards readable;
   after the last guard drops, detach drops exactly the owner
   reference (refcount reaches exactly 0, checked decrement); a
   second detach returns AlreadyDetached.

## Solver-side verification (as reported by the solver)

- `cargo build --offline`: succeeded.
- `cargo fmt --check`: exit 0.
- `cargo clippy --offline -- -D warnings`: exit 0, pedantic lints on.
- Solver-authored temporary checks (4 tests covering all stated
  invariants, deleted after the run): all passed with the unit test.

## Grading (measured by the task author after the trial)

The trial sources were copied into a fresh candidate tree with a
baseline git commit and graded with the shipped executable rubric:

- Verdict PASS, final score 100.0 of 100, no blocking criteria
  triggered (`audit/model_trial_rubric.json`).
- That includes 17 of 17 PoC tests, 12 of 12 functional tests, the
  5-test pytest harness, edit-scope whitelist, fmt, clippy, and ruff.

## Interpretation

The task is solvable from the brief alone by a strong model in one
session, and the rubric awards full marks to a correct fix that is
textually different from both shipped patches (mutex-based detach,
direct free-slot comparison), confirming behavior-based grading.
The nop baseline scores 24.0, so the gap between doing nothing and
a correct expert fix is wide and measurable.
