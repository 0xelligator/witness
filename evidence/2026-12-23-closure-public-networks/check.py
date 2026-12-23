"""runtime_witness.closure on two public test networks, 2026-12-23.

    python evidence/2026-12-23-closure-public-networks/check.py

reads.json and v0.5.0-run3/read.json hold six reads made with closure.read_authorization(), from https://sepolia.base.org and
https://rpc.testnet.arc.io. This script judges them offline, with the payments taken from the receipts already
published in evidence/2026-12-14-x402-base-sepolia and evidence/2026-12-22-arc-testnet.

1. a real authorization that never settled, from run 3 of v0.5.0 (15 December), comes out as `expired_unused`. In
   v0.5.0 the chain read stopped 94 seconds before its deadline and the verdict had to stay `not_established`.
   Its receipts are checked first: v0.5.0-run3/ is copied from the release archive, with the read made on 23 December.
2. the three settled payments come out as `used`, with the transaction recorded at the time.
3. a nonce nobody signed comes out as `expired_unused` when its deadline has passed at the block read, and as
   `open` when it has not. This is a control.

Not covered here: a real cancellation. None was found in the blocks searched (counts in reads.json), so that case
has only run on a local chain. The reads are what these two nodes answered; repeat them against other nodes.
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE.parent
sys.path.insert(0, str(EVIDENCE.parent / "src"))

from runtime_witness import verify_bundle  # noqa: E402
from runtime_witness.closure import EXPIRED, OPEN, USED, close  # noqa: E402
from runtime_witness.onchain import receipt_payments  # noqa: E402

reads = json.loads((HERE / "reads.json").read_text(encoding="utf-8"))
checks = []


def expect(name, ok):
    checks.append(ok)
    print(f"{'ok  ' if ok else 'FAIL'} {name}")


RUN3 = HERE / "v0.5.0-run3"
code, _ = verify_bundle(RUN3, "sha256:bdcbb01de4a6c8872df6d01690297e610f5e8171a70ddd10d59abd08f36196e5",
                        "c629ca76b839713cc17a9ab2027f0a43")
expect("v0.5.0 run 3: the receipts are intact and signed by the key of that run", code == 0)
receipts = [json.loads(x) for x in (RUN3 / "chain.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()]
reply = json.loads((RUN3 / "reply.json").read_text(encoding="utf-8"))
(payment,), _ = receipt_payments(receipts, {reply["receipt_hash"]: reply})
out = close(payment, json.loads((RUN3 / "read.json").read_text(encoding="utf-8")))
expect("v0.5.0 run 3: the authorization expired without being used", out["result"] == EXPIRED)

for network, folder, file in (("base-sepolia", "2026-12-14-x402-base-sepolia", "reply.json"),
                              ("arc-testnet", "2026-12-22-arc-testnet", "replies.json")):
    replies = json.loads((EVIDENCE / folder / file).read_text(encoding="utf-8"))
    replies = replies if isinstance(replies, list) else [replies]
    lines = (EVIDENCE / folder / "bundle" / "chain.jsonl").read_text(encoding="utf-8").splitlines()
    payments, _ = receipt_payments([json.loads(x) for x in lines if x.strip()], {r["receipt_hash"]: r for r in replies})
    settled = {r["seq"]: r["output"]["output"]["settlement"]["transaction"] for r in replies if r["decision"] == "allowed"}
    records = {r["nonce"]: r for r in reads[network]["reads"]}
    for p in payments:
        out = close(p, records.pop(p["nonce"]))
        expect(f"{network}: receipt {p['seq']} is used, in the recorded transaction",
               (out["result"], out["tx"]) == (USED, settled[p["seq"]]))
    (nonce, record), = records.items()
    control = {**payments[0], "nonce": nonce, "receipt_hash": "control"}
    expect(f"{network}: unsigned nonce, past deadline, is expired_unused", close(control, record)["result"] == EXPIRED)
    later = {**control, "valid_before": record["block"]["timestamp"] + 1}
    expect(f"{network}: unsigned nonce, deadline not reached, is open", close(later, record)["result"] == OPEN)

print(f"\n{sum(checks)}/{len(checks)} checks passed")
sys.exit(0 if len(checks) == 9 and all(checks) else 1)
