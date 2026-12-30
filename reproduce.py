"""Run every public check of this repository in one command, offline. Needs `pip install -e .` first.

    python reproduce.py

Each group says what kind of evidence it rests on. Nothing here contacts a network or moves money.
"""
import subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
GROUPS = [
    ("Example bundle verifies", "signed receipts, pinned key",
     [[sys.executable, "verify.py", "examples/bundle/", "--expect-key", (ROOT / "examples/KEY_FINGERPRINT").read_text().strip()]],
     [0]),
    ("Tampered and forged bundles are refused", "signed receipts, pinned key",
     [[sys.executable, "verify.py", "examples/bundle-tampered/", "--expect-key", (ROOT / "examples/KEY_FINGERPRINT").read_text().strip()],
      [sys.executable, "verify.py", "examples/bundle-forged/", "--expect-key", (ROOT / "examples/KEY_FINGERPRINT").read_text().strip()]],
     [1, 1]),
    ("AMD SEV-SNP evidence of 2026-12-12", "genuine reports; host firmware below AMD minimum",
     [[sys.executable, "evidence/2026-12-12-amd-sev-snp/check.py"]], [0]),
    ("AMD SEV-SNP run of 2026-12-13: cage and wallet", "genuine report, firmware below AMD minimum; settlement simulated",
     [[sys.executable, "evidence/2026-12-13-amd-sev-snp-cage-wallet/check.py"]], [0]),
    ("x402 payment of 2026-12-14 on Base Sepolia", "real test-network settlement; no hardware attestation",
     [[sys.executable, "evidence/2026-12-14-x402-base-sepolia/check.py"]], [0]),
    ("Same payment against a recorded chain read", "recorded chain logs with nonce matching",
     [[sys.executable, "evidence/2026-12-14-x402-base-sepolia/check_onchain.py"]], [0]),
    ("Closing payments: used, expired, open", "recorded state reads on two public test networks",
     [[sys.executable, "evidence/2026-12-23-closure-public-networks/check.py"]], [0]),
    ("USDC run of 2026-12-22 on Arc testnet", "real test-network settlements",
     [[sys.executable, "evidence/2026-12-22-arc-testnet/check.py"]], [0]),
    ("32 payments on Base, none without a receipt", "real public payments; receipts made for the test",
     [[sys.executable, "evidence/2026-12-29-base-32-payments/check.py"]], [0]),
    ("Full verdict on an emulated launch", "real emulated run; AMD signature and settlement simulated",
     [[sys.executable, "launcher/test_launch.py"]], [0]),
    ("Checkpoints, Merkle proofs, SDK", "unit and property tests",
     [[sys.executable, "-m", "pytest", "-q", "tests"]], [0]),
]

failed = 0
print(f"{'group':48} {'result':8} {'time':>6}  evidence")
for name, kind, commands, expected in GROUPS:
    t0 = time.time()
    codes = [subprocess.run(c, cwd=ROOT, capture_output=True).returncode for c in commands]
    ok = codes == expected
    failed += not ok
    print(f"{name:48} {'ok' if ok else 'FAILED':8} {time.time() - t0:5.1f}s  {kind}")
print("\nall groups passed" if not failed else f"\n{failed} group(s) failed: rerun the command of that group to see why")
sys.exit(1 if failed else 0)
