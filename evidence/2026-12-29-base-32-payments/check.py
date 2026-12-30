"""Which payment has no receipt? Checked offline from payments.witness.

    python check.py                  compare the 32 receipts with the 32 payments
    python check.py --hide 21        hide receipt 21 first, then ask
    python check.py --from-ethereum  start from Ethereum's validators, not from a Base block hash (needs py_ecc, takes a few seconds)
"""
import argparse
import gzip
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from runtime_witness import evidence

HERE = Path(__file__).resolve().parent
args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
args.add_argument("--hide", type=int, action="append", default=[], metavar="N", help="hide receipt N (1 to 32), can be repeated")
args.add_argument("--from-ethereum", action="store_true")
args = args.parse_args()

file = evidence.load((HERE / "payments.witness").read_bytes())
trust = json.loads((HERE / "trust.json").read_text())
trust["agent_key"] = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust["agent_key"][2:]))
if args.from_ethereum:
    path = json.loads(gzip.decompress((HERE / "ethereum.json.gz").read_bytes()))
    root = path.pop("root")
    try:
        found = evidence.base_block_hash(path, trust["last"], root)
    except ModuleNotFoundError as exc:
        raise SystemExit(f"--from-ethereum needs {exc.name}. In the root of the clone: python -m pip install \".[finality]\"")
    print(f"Ethereum leads to Base block {trust['last']}: {found}")
    if found != trust["last_hash"]:
        raise SystemExit("This is not the hash in trust.json.")

file["agent_receipts"] = [r for i, r in enumerate(file["agent_receipts"], 1) if i not in args.hide]
out = evidence.check(file, trust)
print(f"{out['blocks']} blocks, {out['opened']} opened, {out['payments']} payments, {out['receipts']} receipts")
for m in out["missing"]:
    when = datetime.fromtimestamp(m["timestamp"], timezone.utc).strftime("%d %B %Y, %H:%M:%S UTC")
    print(f"No receipt: {m['value'] / 1e6:.3f} USDC to {m['to']}, {when}, block {m['number']}")
for name in ("changed", "repeated", "invented", "unsigned"):
    for item in out[name]:
        print(f"{name}: {item}")
print(out["result"])
raise SystemExit(out["result"] != "every_payment_has_a_receipt")
