"""Which payments of an account belong to one signed mandate? Checked offline.

    python check.py
    python check.py --without-block 2   take the receipts of the second block out of the file first

The mandate names its purchases. Each one has a single payment number, computed from the mandate, and the payer signs it as
the EIP-3009 nonce. So anyone who holds the mandate can recompute the numbers and find them in the blocks.
"""
import argparse
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from runtime_witness import evidence
from runtime_witness.envelope import AuthorityEnvelope
from runtime_witness.pay_once import payment_numbers

HERE = Path(__file__).resolve().parent
args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
args.add_argument("--without-block", type=int, metavar="N", help="1 for the first block of the file")
args = args.parse_args()

trust = json.loads((HERE / "trust.json").read_text())
user_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trust.pop("user_key")[2:]))
mandate = AuthorityEnvelope.load(HERE / "mandate.json", user_key)  # refused unless the user signed it
rule = mandate.scopes[0]["constraints"]
if rule["payer"] != trust["account"]:
    raise SystemExit("This mandate is for another account.")
numbers = payment_numbers(mandate.root_authority_ref(), rule["payer"], rule["networks"][0], rule["assets"][0], rule["purchases"])

file = evidence.load((HERE / "payments.witness").read_bytes())
if args.without_block:
    file["receipts"].pop(str(trust["first"] + args.without_block - 1), None)
# No agent receipt is given, so every payment that left the account comes back as missing: the whole list, from the blocks.
try:
    found = evidence.check(file, {**trust, "agent_key": user_key})
except ValueError as exc:
    raise SystemExit(f"No answer: {exc}")

mine = other = 0
for p in found["missing"]:
    purchase = numbers.get(p["nonce"])
    mine, other = (mine + p["value"], other) if purchase else (mine, other + p["value"])
    print(f"block {p['number']}  {p['value'] / 1e6:.2f} USDC  {f'{purchase[0]}, {purchase[1]}' if purchase else 'not a purchase of this mandate'}")
print(f"{found['payments']} payments left the account, {(mine + other) / 1e6:.2f} USDC")
print(f"{mine / 1e6:.2f} of {mandate.budget['max_total']:.2f} USDC belong to the mandate, {other / 1e6:.2f} do not")
