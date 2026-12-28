#!/usr/bin/env bash
# Apply the reference patch to the vulnerable baseline workspace.
set -euo pipefail
cd "$(dirname "$0")/.."
if git apply --check solution/reference.patch 2>/dev/null; then
  git apply solution/reference.patch
  echo "reference patch applied"
else
  echo "reference patch does not apply cleanly (already applied?)" >&2
  exit 1
fi
