"""Tier 3 (aggregate) test cases for ext-disputes, with completeness attested by AMD SEV-SNP hardware.

    pip install "runtime-witness @ git+https://github.com/0xelligator/witness@v0.3.0"
    python make.py            # writes records.json; exits 1 if it differs from the committed file

No network. The inputs are the ledger, the AMD report and its certificate chain from a real run on an AMD EPYC
8024P (2026-12-13), read from evidence/2026-12-13-amd-sev-snp-cage-wallet/evidence.tgz. The payment rail of that run was simulated: the receipts are real, no money moved.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
import tarfile
import tempfile
from datetime import datetime
from decimal import Decimal
from pathlib import Path

from runtime_witness import canonical_json, verify_bundle
from runtime_witness.hwattest import verify_report

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
CASES = HERE / "cases.json"
_tmp = Path(tempfile.mkdtemp())
with tarfile.open(REPO / "evidence" / "2026-12-13-amd-sev-snp-cage-wallet" / "evidence.tgz") as _t:
    _t.extractall(_tmp, filter="data")
IN = _tmp / "evidence_E"  # the real run of 2026-12-13: ledger, AMD report, certificates
ARK_GENOA = "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1"
MEASUREMENT = ("adb67fee3ac485a7e321afbec880303cd3469aee687668306f156e0038de7832"
               "e55f23c11dd4d20e1ccb73bea63190f3")
EV = json.loads((IN / "evidence.json").read_text())
LEDGER = [json.loads(line) for line in (IN / "chain.jsonl").read_text().splitlines() if line]


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def epoch(ts: str) -> int:
    return int(datetime.fromisoformat(ts).timestamp())


def cents(amount: float) -> str:
    return str(int(Decimal(str(amount)) * 100))


def attest(measurement: str = MEASUREMENT, root: str = ARK_GENOA) -> dict:
    """Completeness claim: the report binds the wallet and the ledger head and length, so the ledger is every
    payment the wallet key signed up to the report. Established only if every check passes."""
    reasons = []
    code, msg = verify_bundle(IN, EV["boundary_key"], EV["ledger_id"])
    if code != 0:
        reasons.append(f"ledger:{msg}")
    hw = verify_report(IN / "hw", root, measurement, EV["challenge"], EV["boundary_key"], EV["ledger_id"],
                       EV["policy_sha256"], wallet=EV["wallet"], ledger_head=LEDGER[-1]["receipt_hash"],
                       receipt_count=len(LEDGER), tcb_policy=None)
    # tcb_policy=None: the run used SNP firmware 0x17, below AMD's minimum (0x1E since AMD-SB-3059). These cases test
    # the completeness model, not the platform; a verifier for real disputes should keep the default.
    reasons += hw["reasons"]
    return {"established": not reasons, "reasons": reasons, "wallet": EV["wallet"],
            "ledger_head": LEDGER[-1]["receipt_hash"], "receipt_count": len(LEDGER),
            "trust_model": hw.get("trust_model")}


def payments(period: dict) -> list[dict]:
    """Allowed, executed payments in [start, end), in ledger order."""
    out = []
    for r in LEDGER:
        intent = r.get("intent") or {}
        if (intent.get("tool") == "payment:transfer" and r.get("decision") == "allowed"
                and r.get("phase", "execute") == "execute" and period["start"] <= epoch(r["ts"]) < period["end"]):
            out.append(r)
    return out


ATTESTATION = {
    "source": "amd-sev-snp:ark-genoa",
    "type": "tee-bound-payer-log",
    "ref": b64url(hashlib.sha256((IN / "hw" / "report.bin").read_bytes()).digest()),
    "as_of": LEDGER[-1]["ts"],
}


def build(case: dict) -> dict:
    m = case["mandate"]
    att = attest()
    if m["wallet"] != att["wallet"]:
        return {"result": "unchecked", "why": "the report does not bind the wallet the mandate names"}
    pays = payments(m["period"])
    total = sum(int(cents(r["amount_eur"])) for r in pays)
    if total <= int(m["period_budget"]):
        return {"result": "in_scope", "total": str(total)}
    record = {
        "reason": "period_budget_exceeded",
        "tier": 3,
        "iat": case["filed_at"],
        "evidence": {
            "delta": [{"field": "period_budget", "authorized": m["period_budget"], "actual": str(total),
                       "currency": m["currency"]}],
            "receipts": [r["receipt_hash"] for r in pays],
            "attestation": ATTESTATION,
        },
    }
    return {"result": "record", "record": record}


def resolve(record: dict, mandate: dict, measurement: str = MEASUREMENT, root: str = ARK_GENOA) -> dict:
    """What a resolver concludes from the record, the mandate and the embedded evidence alone."""
    att = attest(measurement, root)
    by_hash = {r["receipt_hash"]: r for r in LEDGER}
    claimed = record["evidence"]["receipts"]
    unknown = [h for h in claimed if h not in by_hash]
    if unknown:
        return {"verdict": "rejected", "why": "a receipt is not in the signed ledger", "completeness": att["established"]}
    claimed_total = sum(int(cents(by_hash[h]["amount_eur"])) for h in claimed)
    delta = record["evidence"]["delta"][0]
    if delta["actual"] != str(claimed_total) or delta["authorized"] != mandate["period_budget"]:
        return {"verdict": "rejected", "why": "delta does not match the embedded receipts and mandate",
                "completeness": att["established"]}
    if att["established"] and att["wallet"] == mandate["wallet"]:
        complete = [r["receipt_hash"] for r in payments(mandate["period"])]
        if claimed != complete:
            return {"verdict": "rejected", "why": "receipt set differs from the attested complete set",
                    "completeness": True, "attested_set_size": len(complete)}
        exceeded = claimed_total > int(mandate["period_budget"])
        return {"verdict": "confirmed" if exceeded else "no_violation", "completeness": True,
                "trust_model": att["trust_model"]}
    exceeded = claimed_total > int(mandate["period_budget"])
    return {"verdict": "stands_at_minimum" if exceeded else "no_violation", "completeness": False,
            "why": "completeness not established: " + ", ".join(att["reasons"] or ["wallet not bound"])}


def submit(sub: dict, cases: dict) -> dict:
    case = cases[sub["case"]]
    rec = json.loads(json.dumps(build(case)["record"]))
    kw = {}
    changes = sub["change"].split("+")
    if "drop_last_receipt" in changes:
        dropped = rec["evidence"]["receipts"].pop()
        by_hash = {r["receipt_hash"]: r for r in LEDGER}
        rec["evidence"]["delta"][0]["actual"] = str(int(rec["evidence"]["delta"][0]["actual"])
                                                    - int(cents(by_hash[dropped]["amount_eur"])))
    if "add_unknown_receipt" in changes:
        rec["evidence"]["receipts"].append("sha256:" + "0" * 64)
    if "edit_total" in changes:
        rec["evidence"]["delta"][0]["actual"] = "900"
    if "wrong_measurement" in changes:
        kw["measurement"] = "00" * 48
    if "wrong_root" in changes:
        kw["root"] = "00" * 32
    return resolve(rec, case["mandate"], **kw)


def main() -> int:
    spec = json.loads(CASES.read_text())
    cases = {c["id"]: c for c in spec["cases"]}
    out = {"attestation_check": attest(), "cases": [], "submissions": []}
    for c in spec["cases"]:
        b = build(c)
        entry = {"id": c["id"], "title": c["title"], "result": b["result"]}
        if "record" in b:
            jcs = canonical_json(b["record"])
            digest = hashlib.sha256(jcs.encode("utf-8")).digest()
            entry.update(jcs=jcs, sha256_b64url=b64url(digest), sha256_hex=digest.hex(),
                         resolver=resolve(b["record"], c["mandate"]))
        else:
            entry.update({k: v for k, v in b.items() if k != "result"})
        out["cases"].append(entry)
    for s in spec["submissions"]:
        out["submissions"].append({"id": s["id"], "title": s["title"], **submit(s, cases)})

    text = json.dumps(out, indent=2, ensure_ascii=False) + "\n"
    target = HERE / "records.json"
    if target.exists() and target.read_text(encoding="utf-8") == text:
        print("records.json unchanged")
        return 0
    target.write_text(text, encoding="utf-8")
    print("records.json written")
    return 1 if "--check" in sys.argv else 0


if __name__ == "__main__":
    sys.exit(main())
