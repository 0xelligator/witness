"""What we published has to keep giving the same answer. The evidence never changes, so the code has to follow it."""

import subprocess
import sys
from pathlib import Path

import pytest

EVIDENCE = Path(__file__).parents[1] / "evidence"


@pytest.mark.parametrize("name", [
    "2026-12-12-amd-sev-snp", "2026-12-13-amd-sev-snp-cage-wallet", "2026-12-14-x402-base-sepolia", "2026-12-22-arc-testnet",
    "2026-12-23-closure-public-networks", "2026-12-29-base-32-payments"])
def test_published_evidence_still_checks(name):
    done = subprocess.run([sys.executable, str(EVIDENCE / name / "check.py")], capture_output=True, text=True, timeout=300)
    assert done.returncode == 0, done.stdout[-500:] + done.stderr[-500:]
