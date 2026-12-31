"""Third-party offline check of one launch-E run: launch, receipts, cage, and money, in one verdict.
Usage: verify_launch.py <evidence_dir> <challenge> <expected_measurement_hex> <pinned_amd_root_sha256> <certs_dir|-> <chain.json> <agent_sha256> [--tcb-policy=none]
By default a report from SNP firmware below AMD's published minimum is refused; --tcb-policy=none replays older evidence.
The wallet address and the receipt key are accepted only if the hardware report binds them."""
import base64, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from runtime_witness import verify_bundle, judge_phases
from runtime_witness.confinement import judge_completeness
from runtime_witness.hwattest import verify_report
from reconcile import reconcile

d, challenge, expected, root_fp, certs, chain_path, agent_sha = sys.argv[1:8]
tcb_policy = None if "--tcb-policy=none" in sys.argv[8:] else "amd-advisory"
d = Path(d)
ev = json.loads((d / "evidence.json").read_text())
out = {"challenge_matches": ev["challenge"] == challenge}

# 1. launch
if ev["hw"].get("status") != "report" or certs == "-":
    out["launch"] = {"hw_verdict": "not_attested", "reasons": [f"no_hardware_report:{ev['hw'].get('status')}"]}
else:
    c = Path(certs); c.mkdir(exist_ok=True)
    (c / "report.bin").write_bytes(base64.b64decode(ev["hw"]["report_b64"]))
    rec_lines = [l for l in (d / "chain.jsonl").read_text(encoding="utf-8").split("\n") if l]
    head = json.loads(rec_lines[-1])["receipt_hash"] if rec_lines else None
    out["launch"] = verify_report(c, root_fp, expected, challenge, ev["boundary_key"], ev["ledger_id"],
                                  ev["policy_sha256"], wallet=ev["wallet"], ledger_head=head, receipt_count=len(rec_lines),
                                  tcb_policy=tcb_policy)
attested = out["launch"]["hw_verdict"] == "launch_attested" and out["challenge_matches"]

# 2. receipts
code, msg = verify_bundle(d, ev["boundary_key"], ev["ledger_id"])
out["receipts"] = {"code": code, "message": msg, "phases": judge_phases(d, ev["boundary_key"])["phases"]}

# 3. cage
cage = judge_completeness(d, ev["boundary_key"], ev["ledger_id"], expect_agent_sha256=agent_sha)
out["cage"] = {k: cage[k] for k in ("completeness", "reasons", "measurements") if k in cage}

# 4. money: only transfers signed by the bound wallet key count as the agent's money
pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(ev["wallet_pub_b64"]))
import hashlib
from cryptography.hazmat.primitives import serialization as ser
wallet_ok = "w:" + hashlib.sha256(pub.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)).hexdigest()[:24] == ev["wallet"]
log = json.loads(Path(chain_path).read_text())
chain, observed_at = log["transfers"], log["observed_at"]
valid, forged = [], 0
for t in chain:
    body = {k: t[k] for k in ("from", "to", "amount", "memo", "nonce", "valid_before")}
    try:
        pub.verify(base64.b64decode(t["sig"]), json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
        valid.append(t)
    except (InvalidSignature, KeyError, ValueError):
        forged += t.get("from") == ev["wallet"]
class C: pass
cv = C(); cv.txs = valid
money = reconcile(cv, ev["wallet"], d / "chain.jsonl")
# Deadlines: an authorization counts only if its hash is the one its execute receipt signed.
from runtime_witness.verifier import canonical_json, sha256_prefixed
receipts = [json.loads(l) for l in (d / "chain.jsonl").read_text(encoding="utf-8").split("\n") if l]
signed_results = {r["intent"]["params"].get("ref"): r["result_hash"] for r in receipts
                  if r.get("phase") == "execute" and r.get("intent", {}).get("tool") == "payment:transfer"}
deadline = {}
for a in ev.get("authorizations", []):
    if signed_results.get(a["memo"]) == sha256_prefixed(canonical_json({"ok": True, "output": {"authorization": a}})):
        deadline[a["memo"]] = a["valid_before"]
for item in money["items"]:
    if item["verdict"] == "ALERT_receipt_claims_payment_not_on_chain" and item["ref"] in deadline:
        item["verdict"] = ("pending_until_deadline" if observed_at < deadline[item["ref"]]
                           else "expired_unpaid_no_money_moved")
money["alerts"] = sum(1 for i in money["items"] if i["verdict"].startswith("ALERT"))
pending = sum(1 for i in money["items"] if i["verdict"] == "pending_until_deadline")
money["pending"] = pending
if money["alerts"]:
    money["verdict"] = "not_established"
elif pending:
    money["verdict"] = "receipted_with_pending_payments"
else:
    money["verdict"] = "every_wallet_euro_is_receipted"
spent = sum(t["amount"] for t in valid if t["from"] == ev["wallet"])
out["money"] = {"wallet_matches_key": wallet_ok, "spent": spent, "forged_entries_ignored": forged, **money}

ok = (attested and code == 0 and cage["completeness"] == "complete_relative_to_measured_cage"
      and money["verdict"] == "every_wallet_euro_is_receipted" and wallet_ok)
pending_only = (attested and code == 0 and cage["completeness"] == "complete_relative_to_measured_cage"
                and money["verdict"] == "receipted_with_pending_payments" and wallet_ok)
out["verdict"] = ("agent_spending_fully_accounted" if ok else
                  "accounted_except_payments_pending_until_their_deadline" if pending_only else
                  "accounted_but_launch_not_hardware_bound" if not attested and code == 0 and money["alerts"] == 0
                  and cage["completeness"] == "complete_relative_to_measured_cage" and wallet_ok
                  else "not_established")
out["assurance"] = (out["launch"].get("trust_model", "none") if attested else "operator_asserted")
print(json.dumps(out, indent=1))
