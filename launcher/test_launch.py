"""End-to-end checks on a real emulated run of the launch image (fixtures/emulated_run, QEMU without SEV-SNP).
The AMD signing authority is SIMULATED (tests/sim_snp.py) because emulation has no hardware report;
everything else is that run's real output. Run from this folder: python test_launch.py"""
import base64, copy, hashlib, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "src"), str(HERE.parent / "tests"), str(HERE)]
from sim_snp import Authority
from cryptography.hazmat.primitives import serialization
from runtime_witness.hwattest import binding_bytes, root_fingerprint

os.chdir(HERE)
ENV = {**os.environ, "PYTHONPATH": os.pathsep.join([str(HERE.parent / "src"), str(HERE), os.environ.get("PYTHONPATH", "")])}
AG = hashlib.sha256(Path("agent.py").read_bytes()).hexdigest()
MEAS = bytes(range(48))
auth = Authority()
ROOT = root_fingerprint(auth.root.public_bytes(serialization.Encoding.PEM))
EV = json.loads(Path("fixtures/emulated_run/evidence.json").read_text())
DEADLINE = EV["authorizations"][0]["valid_before"]
lines = [l for l in Path("fixtures/emulated_run/chain.jsonl").read_text().splitlines() if l]
HEAD, COUNT = json.loads(lines[-1])["receipt_hash"], len(lines)
res = []


def settle(now, only=None):
    t = Path(tempfile.mkdtemp()) / "log.json"
    args = [sys.executable, "settle.py", "fixtures/emulated_run", str(t), str(now)] + ([only] if only else [])
    subprocess.run(args, check=True, capture_output=True, env=ENV)
    return json.loads(t.read_text())


def run(log, ev_dir="fixtures/emulated_run", challenge=None, wallet=None, meas=MEAS, vmpl=0, head=HEAD, count=COUNT, edit=None):
    t = Path(tempfile.mkdtemp())
    e = t / "ev"; shutil.copytree(ev_dir, e)
    ev = json.loads((e / "evidence.json").read_text())
    raw = auth.report(binding_bytes(ev["challenge"], ev["boundary_key"], ev["ledger_id"], ev["policy_sha256"],
                                    wallet or ev["wallet"], head, count), meas, vmpl=vmpl)
    ev["hw"] = {"status": "report", "report_b64": base64.b64encode(raw).decode()}
    if edit:
        edit(ev, e)
    (e / "evidence.json").write_text(json.dumps(ev))
    certs = t / "certs"; auth.write(certs, raw)
    (t / "log.json").write_text(json.dumps(log))
    p = subprocess.run([sys.executable, "verify_launch.py", str(e), challenge or ev["challenge"], MEAS.hex(), ROOT, str(certs),
                        str(t / "log.json"), AG], capture_output=True, text=True, env=ENV)
    if not p.stdout:
        print(p.stderr)
    return json.loads(p.stdout)


def check(name, cond, o=None):
    res.append(cond)
    extra = "" if cond or o is None else f"  -> {o.get('verdict')} {o.get('launch', {}).get('reasons')} {o.get('money', {}).get('items')}"
    print(("PASS " if cond else "FAIL ") + name + extra)


both = settle(DEADLINE - 100)
o = run(both)
check("both payments settled: agent spending fully accounted", o["verdict"] == "agent_spending_fully_accounted", o)
check("spent 4 of 5; over-budget, forbidden payee and oversize never signed", o["money"]["spent"] == 4.0, o)

one_early = settle(DEADLINE - 100, "order-1")
o = run(one_early)
check("one payment not yet settled, before its deadline: pending, not an alert",
      o["verdict"] == "accounted_except_payments_pending_until_their_deadline" and o["money"]["pending"] == 1, o)

one_late = settle(DEADLINE - 100, "order-1"); one_late["observed_at"] = DEADLINE + 5
o = run(one_late)
check("deadline passed and still unpaid: expired, no money moved, fully accounted",
      o["verdict"] == "agent_spending_fully_accounted" and any(i["verdict"] == "expired_unpaid_no_money_moved" for i in o["money"]["items"]), o)

late = settle(DEADLINE + 1)
check("facilitator refuses to settle after the deadline", late["transfers"] == [])


def swap_deadline(ev, e):
    ev["authorizations"][1]["valid_before"] = DEADLINE + 10_000
o = run(one_late, edit=swap_deadline)
check("deadline edited in the evidence does not match the signed receipt: alert",
      o["verdict"] == "not_established" and any(i["verdict"].startswith("ALERT") for i in o["money"]["items"]), o)


def cut_tail(ev, e):
    ls = (e / "chain.jsonl").read_text().splitlines()
    (e / "chain.jsonl").write_text("\n".join(ls[:-2]) + "\n")
o = run(both, edit=cut_tail)
check("tail of the receipt chain cut off: the hardware report no longer matches",
      "binding_mismatch" in o["launch"]["reasons"] and o["verdict"] != "agent_spending_fully_accounted", o)

o = run(both, wallet="w:000000000000000000000000")
check("wallet not the one bound in the report: refused", "binding_mismatch" in o["launch"]["reasons"], o)
o = run(both, challenge="stale")
check("stale challenge: refused", o["verdict"] != "agent_spending_fully_accounted", o)
o = run(both, meas=bytes(48))
check("other image: refused", "unexpected_launch_measurement" in o["launch"]["reasons"], o)
o = run(both, vmpl=1)
check("report requested from another VMPL: refused", "unexpected_vmpl" in o["launch"]["reasons"], o)
bad = copy.deepcopy(both); bad["transfers"].append({**both["transfers"][0], "memo": "sneaky", "nonce": "ff", "hash": "x"})
o = run(bad)
check("transfer with an invalid wallet signature is ignored", o["money"]["forged_entries_ignored"] == 1
      and o["verdict"] == "agent_spending_fully_accounted", o)
print(f"\n{sum(res)}/{len(res)} checks passed")
