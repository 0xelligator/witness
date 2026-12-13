"""Third-party offline check of one measured-launch run.
Usage: verify_launch.py <evidence_dir> <challenge_you_issued> <expected_measurement_hex> <pinned_amd_root_sha256> <evidence_certs_dir>
The boundary key is NOT taken on trust: it is accepted only if the hardware report binds it."""
import base64, json, sys
from pathlib import Path
from runtime_witness import verify_bundle, judge_phases
from runtime_witness.hwattest import verify_report

d, challenge, expected, root_fp = Path(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
certs = Path(sys.argv[5]) if len(sys.argv) > 5 else d / "hw"
ev = json.loads((d / "evidence.json").read_text())
out = {"challenge_matches": ev["challenge"] == challenge}
if ev["hw"].get("status") != "report":
    out["hw_verdict"] = "not_attested"; out["reasons"] = [f"no_hardware_report:{ev['hw'].get('status')}"]
else:
    certs.mkdir(exist_ok=True)
    (certs / "report.bin").write_bytes(base64.b64decode(ev["hw"]["report_b64"]))
    out.update(verify_report(certs, root_fp, expected, challenge, ev["boundary_key"], ev["ledger_id"], ev["policy_sha256"]))
attested = out.get("hw_verdict") == "launch_attested" and out["challenge_matches"]
code, msg = verify_bundle(d, ev["boundary_key"], ev["ledger_id"])
out["bundle"] = msg
out["phases"] = judge_phases(d, ev["boundary_key"])["phases"]
out["verdict"] = ("receipts_signed_by_a_key_born_in_the_attested_launcher" if attested and code == 0
                  else "receipts_valid_but_signer_not_hardware_bound" if code == 0 else "receipts_invalid")
print(json.dumps(out, indent=1))
