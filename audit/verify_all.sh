#!/usr/bin/env bash
# Full local verification for the knet-skb security patching task.
#
# Runs, in order: baseline (nop) PoC failure, reference patch oracle,
# alt-impl oracle, fmt, clippy, pytest harness, license scan, and
# SHA256SUMS verification. When a Docker daemon is available it also
# builds the image; otherwise it says so plainly and runs everything
# that is executable locally. Nothing here needs the network.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
export CARGO_NET_OFFLINE=true
unset CARGO_TARGET_DIR  # per-tree targets below avoid stale-artifact reuse
WORK="$(mktemp -d /tmp/knet-verify.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
fail=0
note() { echo "[verify] $*"; }

copy_tree() {
  mkdir -p "$1"
  tar --exclude='./.git' --exclude='target' -cf - . | (cd "$1" && tar -xf -)
}

note "nop baseline: PoC suite must fail on the vulnerable tree"
copy_tree "$WORK/nop"
if CARGO_TARGET_DIR="$WORK/nop-target" cargo test --offline --manifest-path "$WORK/nop/environment/workspace/Cargo.toml" \
     --test poc > "$WORK/nop.log" 2>&1; then
  note "UNEXPECTED: nop PoC suite passed"
  fail=1
else
  grep "test result" "$WORK/nop.log" | tail -1
fi

for impl in reference alt_impl; do
  note "$impl oracle: apply patch, full test suite must pass"
  copy_tree "$WORK/$impl"
  (cd "$WORK/$impl" && git init -q && git apply "solution/$impl.patch") || fail=1
  if CARGO_TARGET_DIR="$WORK/$impl-target" cargo test --offline --manifest-path "$WORK/$impl/environment/workspace/Cargo.toml" \
       > "$WORK/$impl.log" 2>&1; then
    grep "test result" "$WORK/$impl.log"
  else
    note "UNEXPECTED: $impl suite failed"
    tail -20 "$WORK/$impl.log"
    fail=1
  fi
done

note "fmt and clippy on the reference tree"
cargo fmt --check --manifest-path "$WORK/reference/environment/workspace/Cargo.toml" || fail=1
CARGO_TARGET_DIR="$WORK/reference-target" cargo clippy --offline --manifest-path "$WORK/reference/environment/workspace/Cargo.toml" \
  --all-targets -- -D warnings > "$WORK/clippy.log" 2>&1 || { tail -20 "$WORK/clippy.log"; fail=1; }

note "pytest grading harness on the reference tree"
(cd "$WORK/reference" && python3 -m pytest tests/test_outputs.py -q -p no:cacheprovider) || fail=1

note "license and secret scan"
python3 audit/tools/check_licenses.py "$ROOT" --strict-unknown \
  --fail-on-weak-copyleft --spdx-out "$WORK/spdx.json" \
  --report-out "$WORK/compliance.txt" > "$WORK/license.log" 2>&1 \
  || { tail -20 "$WORK/license.log"; fail=1; }
tail -3 "$WORK/license.log" || true

note "SHA256SUMS verification"
python3 audit/tools/sha256_manifest.py verify "$ROOT" || fail=1

if docker info > /dev/null 2>&1; then
  note "docker daemon found: building image"
  docker build --network=none -t knet-skb-secpatch-22848 "$ROOT" || fail=1
else
  note "no Docker daemon in this environment: image build not run locally;"
  note "Dockerfile and docker-compose.yml are syntax-complete for CI use"
fi

if [ "$fail" -eq 0 ]; then
  note "ALL CHECKS PASSED"
else
  note "FAILURES PRESENT"
fi
exit "$fail"
