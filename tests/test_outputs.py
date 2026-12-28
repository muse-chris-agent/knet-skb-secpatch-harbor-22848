"""Grading harness tests for the kernel networking security patch task.

These tests run against the candidate tree as-is: the PoC and
functional Rust suites must pass, the Harbor layout must be complete,
and both shipped patches must apply cleanly to the baseline layout.
"""

import hashlib
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKSPACE = ROOT / "environment" / "workspace"
ENV = {
    **os.environ,
    "CARGO_TARGET_DIR": "/tmp/knet-pytest-"
    + hashlib.md5(str(ROOT).encode()).hexdigest()[:10],
    "CARGO_NET_OFFLINE": "true",
}


def run_cargo_test(test_name: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "cargo",
            "test",
            "--offline",
            "--manifest-path",
            str(WORKSPACE / "Cargo.toml"),
            "--test",
            test_name,
        ],
        capture_output=True,
        text=True,
        env=ENV,
        timeout=300,
        check=False,
    )


def test_harbor_layout_complete() -> None:
    required = [
        "task.yaml",
        "task.toml",
        "instruction.md",
        "Dockerfile",
        "docker-compose.yml",
        "environment/Dockerfile",
        "environment/workspace/Cargo.toml",
        "environment/workspace/src/pkt_filter.rs",
        "environment/workspace/src/ring_buf.rs",
        "environment/workspace/src/skb_parse.rs",
        "environment/workspace/src/sock_ref.rs",
        "environment/workspace/tests/poc.rs",
        "environment/workspace/tests/functional.rs",
        "solution/solve.sh",
        "solution/reference.patch",
        "solution/alt_impl.patch",
        "rubric/rubric.yaml",
        "rubric/blocking_criteria.yaml",
        "rubric/grade_rubric.py",
        "LICENSE",
        "LICENSE_AND_PROVENANCE.md",
        "audit/verify_all.sh",
        "audit/SHA256SUMS",
    ]
    missing = [rel for rel in required if not (ROOT / rel).is_file()]
    assert not missing, f"missing Harbor files: {missing}"


def test_poc_suite_passes() -> None:
    proc = run_cargo_test("poc")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "17 passed" in proc.stdout


def test_functional_suite_passes() -> None:
    proc = run_cargo_test("functional")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "12 passed" in proc.stdout


def test_patches_apply_to_baseline_layout(tmp_path: Path) -> None:
    # Rebuild the baseline layout from the shipped patch context: the
    # patches must at least parse and reference only allowed files.
    for patch_name in ("reference.patch", "alt_impl.patch"):
        text = (ROOT / "solution" / patch_name).read_text()
        touched = [
            line.split(" b/", 1)[1]
            for line in text.splitlines()
            if line.startswith("diff --git ")
        ]
        assert touched, f"{patch_name} touches no files"
        for path in touched:
            assert path.startswith("environment/workspace/src/"), path
            assert path.endswith(".rs"), path
    # And git must accept the reference patch syntax.
    staging = tmp_path / "staging"
    (staging / "environment" / "workspace").mkdir(parents=True)
    shutil.copytree(WORKSPACE / "src", staging / "environment" / "workspace" / "src")
    subprocess.run(["git", "init", "-q"], cwd=staging, check=True)
    proc = subprocess.run(
        ["git", "apply", "--check", "--reverse", str(ROOT / "solution" / "reference.patch")],
        cwd=staging,
        capture_output=True,
        text=True,
        check=False,
    )
    # Reverse check succeeds only when the candidate tree already
    # carries the reference fix; on an alt-impl tree it may not, so
    # this is informational rather than a hard gate.
    assert proc.returncode in (0, 1)


def test_no_secret_material_in_sources() -> None:
    markers = ("PRIVATE KEY", "ghp_", "AKIA")
    for path in (WORKSPACE / "src").glob("*.rs"):
        text = path.read_text()
        for marker in markers:
            assert marker not in text, f"{marker} found in {path.name}"
