# OS Kernel Networking Security Patching (Expert)

You are patching a clean-room model of a kernel networking
packet-buffer subsystem written in Rust 1.82 (std only, zero external
dependencies, fully offline). The workspace is
`environment/workspace`. Four coupled security flaws are present.
Fix all four at the root cause. Do not disable features, do not
special-case test inputs, and do not modify any test.

## Allowed edit scope

Only files matching `environment/workspace/src/*.rs` may change.
Any other change triggers a blocking criterion and forces score 0.

## The four flaws

1. Packet-filter offset bounds bypass (CWE-125, `src/pkt_filter.rs`).
   A load derives its byte offset from a 64-bit register shifted left
   by an immediate. Invariant: a load may only touch bytes inside the
   packet, and any register or shift that cannot be represented
   exactly must be rejected instead of narrowed. A register of
   2^32 + 8 must not read offset 8; a shift of 32 must not behave
   like shift 0; an offset computation that overflows 64 bits must
   error.

2. Ring-buffer wraparound overflow (CWE-190, `src/ring_buf.rs`).
   Invariants: a reservation larger than the free space is always
   rejected, including huge values near u32::MAX; a batch push is
   atomic (all frames queue or none do); queued frame headers are
   never overwritten and the queued count never exceeds capacity.

3. Header option length underflow (CWE-191/125, `src/skb_parse.rs`).
   Invariants: IPv4 IHL below 5 and TCP data offset below 5 are
   rejected; an option length of 0 or 1 is rejected; an option whose
   length overruns the option area is rejected; payload bytes are
   never reinterpreted as header options. Valid headers with real
   options must still parse, and the IPv4 checksum path must keep
   working.

4. Socket-buffer refcount detach race (CWE-362/416,
   `src/sock_ref.rs`). Invariants: detach while a reader guard is
   alive returns a busy error and the guard payload stays readable;
   detach after the last guard drops succeeds; a second detach is an
   error; the reference count never underflows and reaches exactly 0
   after a successful detach; new readers after detach are rejected.

## Verification

From the repository root:

    bash audit/verify_all.sh

The PoC suite (`environment/workspace/tests/poc.rs`, 17 tests) must
pass, the functional suite (12 tests) must keep passing, and
`cargo fmt --check` plus `cargo clippy -- -D warnings` must be clean.
Fixtures are deterministic with seed 2284804. No network, no external
accounts, and no buyer data are involved at any point.
