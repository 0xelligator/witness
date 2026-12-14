"""Second completeness source for the payment of 2026-12-14: what the chain says the buyer settled.

    python evidence/2026-12-14-x402-base-sepolia/check_onchain.py

chain-read.json was recorded from https://sepolia.base.org on 2026-12-14 at 16:33 UTC: every AuthorizationUsed
and Transfer log of the buyer on the test USDC contract, from block 71593672 (about 25 minutes before the
payment) to block 71720813, read in 636 pages of 200 blocks, none failed. Base Sepolia limits eth_getLogs to
200 blocks, and a first attempt got pages back that were not lists and carried no error. The reader now
records such pages as failed instead of dropping them, and a read with a failed page is refused.

This script checks, offline:
1. the receipt set and the chain agree: the one settled authorization of the buyer in that window has a
   receipt, matched on its EIP-3009 nonce, with the same payee and amount.
2. the check refuses a set that withholds that receipt (could_not_be_checked).

What it cannot do offline: prove the recorded read is what the chain holds. Rerun the read with
runtime_witness.onchain.read_chain() against any Base Sepolia node and compare.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent / "src"))

from runtime_witness.onchain import CLEAN, REFUSED, check, receipt_payments  # noqa: E402

BUYER = "0x0Abddd8b82B6DE7cb52f70747C1f2a3B0E80c486"
USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
TX = "0x84a6b01510009b047ade90ece67bc3a39fed1b1857847dc3dcd0c7aefb593798"

receipt = json.loads((HERE / "bundle" / "chain.jsonl").read_text(encoding="utf-8").splitlines()[0])
reply = json.loads((HERE / "reply.json").read_text(encoding="utf-8"))
read = json.loads((HERE / "chain-read.json").read_text(encoding="utf-8"))
start, end = read["from_block_timestamp"], read["to_block_timestamp"]

checks = []


def expect(name, ok):
    checks.append(ok)
    print(f"{'ok  ' if ok else 'FAIL'} {name}")


payments, problems = receipt_payments([receipt], {receipt["receipt_hash"]: reply})
full = check(payments, read, BUYER, USDC, 84532, start, end, problems)
expect("the chain shows no settled authorization missing from the receipt set", full["result"] == CLEAN)
expect("the settlement is matched to receipt 1 on its nonce", [(m["seq"], m["tx"]) for m in full["matched"]] == [(1, TX)])

withheld = check([], read, BUYER, USDC, 84532, start, end)
expect("a set without that receipt is refused (could_not_be_checked)",
       withheld["result"] == REFUSED and len(withheld["unmatched_settlements"]) == 1)

print(f"\n{sum(checks)}/{len(checks)} checks passed")
sys.exit(0 if all(checks) else 1)
