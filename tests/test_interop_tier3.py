"""The tier 3 test cases in interop/ must rebuild byte for byte from their inputs."""

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_tier3_records_rebuild_identically() -> None:
    d = REPO / "interop" / "tier3-completeness"
    env = {"PYTHONPATH": str(REPO / "src"), "PATH": "/usr/bin:/bin"}
    p = subprocess.run([sys.executable, str(d / "make.py"), "--check"], capture_output=True, text=True, env=env)
    assert p.returncode == 0, p.stdout + p.stderr
    assert "unchanged" in p.stdout
