"""Offline check of the x402 payment of 2026-12-14 on Base Sepolia (test network, test USDC, no real money).

    python evidence/2026-12-14-x402-base-sepolia/check.py      # needs runtime-witness[x402]

The buyer's agent went through a WITNESS boundary (tool x402:pay); a local seller used the public x402
facilitator, which settled on chain. This script checks, without any network:

1. the receipt ledger verifies against the pinned boundary key;
2. the receipt's result_hash is the hash of the reply the boundary returned (reply.json);
3. the EIP-3009 authorization in that reply is signed by the buyer, for the amount, payee and token the
   receipt's intent names;
4. the settlement transaction in the reply is the one listed below, and the seller's log reports the same.

What it cannot check offline: that the transaction is on chain. Look it up:
https://sepolia.basescan.org/tx/0x84a6b01510009b047ade90ece67bc3a39fed1b1857847dc3dcd0c7aefb593798
It should show a 0.01 USDC transfer from the buyer to the seller below, on the USDC contract below.

This run is separate from the AMD SEV-SNP runs: here the boundary and the wallet ran on an ordinary
Windows machine, with no hardware attestation.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / "src"))

from runtime_witness import canonical_json, verify_bundle  # noqa: E402
from runtime_witness.verifier import sha256_prefixed  # noqa: E402

TX = "0x84a6b01510009b047ade90ece67bc3a39fed1b1857847dc3dcd0c7aefb593798"
BOUNDARY = "sha256:3c3841c96477c8174637dd8ab113b910698d4dcddcda699b9aa8f2d82dca0111"
BUYER = "0x0Abddd8b82B6DE7cb52f70747C1f2a3B0E80c486"
SELLER = "0x148a0A64380AB63708E3480B2388D91AF33Ae2Bf"
USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
CHAIN_ID = 84532

checks = []


def check(name, ok):
    checks.append(ok)
    print(f"{'ok  ' if ok else 'FAIL'} {name}")


code, msg = verify_bundle(HERE / "bundle", expect_key=BOUNDARY)
check(f"ledger verifies against the pinned boundary key ({msg})", code == 0)

receipt = json.loads((HERE / "bundle" / "chain.jsonl").read_text(encoding="utf-8").splitlines()[0])
reply = json.loads((HERE / "reply.json").read_text(encoding="utf-8"))
check("receipt is an allowed x402:pay of 0.01",
      receipt["decision"] == "allowed" and receipt["intent"]["tool"] == "x402:pay" and receipt["amount_eur"] == 0.01)
check("result_hash commits to the returned reply", sha256_prefixed(canonical_json(reply["output"])) == receipt["result_hash"])

out = reply["output"]["output"]
params = receipt["intent"]["params"]
auth = out["authorization"]["authorization"]
check("intent names this seller, token and network",
      params["to"].lower() == SELLER.lower() and params["asset"].lower() == USDC.lower()
      and params["network"] == f"eip155:{CHAIN_ID}")
check("authorization: buyer pays 10000 units (0.01 USDC) to the seller",
      auth["from"].lower() == BUYER.lower() and auth["to"].lower() == SELLER.lower() and auth["value"] == "10000")

try:
    from x402.mechanisms.evm.eip712 import hash_eip3009_authorization
    from x402.mechanisms.evm.types import ExactEIP3009Authorization
    from x402.mechanisms.evm.verify import verify_eoa_signature
except ImportError:
    check("EIP-3009 signature (needs: pip install 'runtime-witness[x402]')", False)
else:
    a = ExactEIP3009Authorization(from_address=auth["from"], to=auth["to"], value=auth["value"],
                                  valid_after=auth["validAfter"], valid_before=auth["validBefore"], nonce=auth["nonce"])
    digest = hash_eip3009_authorization(a, CHAIN_ID, USDC, "USDC", "2")
    sig = bytes.fromhex(out["authorization"]["signature"].removeprefix("0x"))
    check("EIP-3009 authorization is signed by the buyer", verify_eoa_signature(digest, sig, BUYER))

check("settlement in the receipt is the transaction above", out["paid"] and out["settlement"]["transaction"] == TX)
seller_log = json.loads((HERE / "seller-log.json").read_text(encoding="utf-8"))
settle = next(s["response"] for s in seller_log if s["step"] == "settle")
check("the seller's log reports the same settlement", settle["success"] and settle["transaction"] == TX)

print(f"\n{sum(checks)}/{len(checks)} checks passed")
sys.exit(0 if all(checks) else 1)
