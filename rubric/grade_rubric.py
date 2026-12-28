#!/usr/bin/env python3
"""Grade a candidate tree with the executable rubric.

Usage: python3 rubric/grade_rubric.py [candidate_repo_root]
Defaults to the repository containing this script. Prints the rubric
engine JSON report and exits 0 only on a passing verdict.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rubric_engine import evaluate_rubric  # noqa: E402


def main() -> int:
    root = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parents[1]
    report = evaluate_rubric(
        root,
        root / "rubric" / "rubric.yaml",
        root / "rubric" / "blocking_criteria.yaml",
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
