#!/usr/bin/env python3
"""Calibrate the executable rubric on known candidate trees.

Scenarios: nop baseline, reference oracle, alt-impl oracle, and three
negative controls (build failure, feature-disabling stub, and an
out-of-scope edit) that must be forced to 0.0 by blocking criteria.
Each scenario is a fresh copy of this repository with a baseline git
commit, so the edit-scope check sees exactly the candidate diff.
Results are written to audit/rubric_calibration.json plus one
audit/<scenario>_result.json per scenario. Every score is measured
by actually running rubric/grade_rubric.py; nothing is synthesized.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV = {
    **os.environ,
    "CARGO_NET_OFFLINE": "true",
    "CARGO_TARGET_DIR": "/tmp/knet-rubric-target",
}
IGNORE = shutil.ignore_patterns(".git", "target", "__pycache__")


def run(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, cwd=cwd, capture_output=True, text=True, env=ENV, timeout=900, check=False
    )


def make_candidate(base: Path, name: str) -> Path:
    dest = base / name
    shutil.copytree(ROOT, dest, ignore=IGNORE)
    run(["git", "init", "-q"], dest)
    run(["git", "add", "-A"], dest)
    run(
        ["git", "-c", "user.email=calib@example.invalid", "-c", "user.name=calib",
         "commit", "-qm", "baseline"],
        dest,
    )
    return dest


def apply_patch(dest: Path, patch: str) -> None:
    proc = run(["git", "apply", f"solution/{patch}"], dest)
    if proc.returncode != 0:
        raise RuntimeError(f"apply {patch} failed: {proc.stderr}")


def scenario_build_fail(dest: Path) -> None:
    lib = dest / "environment/workspace/src/lib.rs"
    lib.write_text(lib.read_text() + "\npub fn broken( {\n")


def scenario_stub(dest: Path) -> None:
    apply_patch(dest, "reference.patch")
    pkt = dest / "environment/workspace/src/pkt_filter.rs"
    text = pkt.read_text()
    text = text.replace(
        "    let offset = effective_offset(reg, shift)?;\n    let end =",
        "    let _ = (packet, reg, shift);\n"
        "    return Err(FilterError::OutOfBounds {\n"
        "        offset: 0,\n"
        "        packet_len: 0,\n"
        "    });\n"
        "    #[allow(unreachable_code)]\n"
        "    let offset = effective_offset(reg, shift)?;\n"
        "    let end =",
        1,
    )
    pkt.write_text(text)


def scenario_out_of_scope(dest: Path) -> None:
    apply_patch(dest, "reference.patch")
    poc = dest / "environment/workspace/tests/poc.rs"
    poc.write_text(poc.read_text() + "\n// candidate touched a test file\n")


SCENARIOS = {
    "nop": lambda dest: None,
    "oracle": lambda dest: apply_patch(dest, "reference.patch"),
    "alt_impl": lambda dest: apply_patch(dest, "alt_impl.patch"),
    "negative_build_fail": scenario_build_fail,
    "negative_stub": scenario_stub,
    "negative_out_of_scope": scenario_out_of_scope,
}


def main() -> int:
    results = {}
    with tempfile.TemporaryDirectory(prefix="knet-calib-") as tmp:
        base = Path(tmp)
        for name, mutate in SCENARIOS.items():
            dest = make_candidate(base, name)
            mutate(dest)
            proc = run(
                [sys.executable, "rubric/grade_rubric.py", str(dest)], dest
            )
            try:
                report = json.loads(proc.stdout)
            except json.JSONDecodeError:
                print(f"{name}: grader output not JSON:\n{proc.stdout}\n{proc.stderr}")
                return 1
            scoring = report["scoring"]
            results[name] = {
                "verdict": report["verdict"],
                "final_percentage": scoring["final_percentage"],
                "raw_percentage": scoring["raw_percentage"],
                "blocking_override_applied": scoring["blocking_override_applied"],
                "triggered_blocking_ids": report["triggered_blocking_ids"],
            }
            (ROOT / "audit" / f"{name}_result.json").write_text(
                json.dumps(report, indent=2, sort_keys=True) + "\n"
            )
            print(
                f"{name}: verdict={report['verdict']} "
                f"final={scoring['final_percentage']} "
                f"raw={scoring['raw_percentage']} "
                f"blocking={report['triggered_blocking_ids']}"
            )
    (ROOT / "audit" / "rubric_calibration.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n"
    )
    ok = (
        results["oracle"]["final_percentage"] == 100.0
        and results["alt_impl"]["final_percentage"] == 100.0
        and results["negative_build_fail"]["final_percentage"] == 0.0
        and results["negative_stub"]["final_percentage"] == 0.0
        and results["negative_out_of_scope"]["final_percentage"] == 0.0
        and results["nop"]["final_percentage"] < 80.0
    )
    print("CALIBRATION_OK" if ok else "CALIBRATION_MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
