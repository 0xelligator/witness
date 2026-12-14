"""Offline check of the AMD SEV-SNP run of 2026-12-13: the launcher image with the agent's cage and a wallet
born in the launch, on an AMD EPYC 8024P (bare metal, Linux 7.0 host, QEMU 10.2.1). No network is used.

    python evidence/2026-12-13-amd-sev-snp-cage-wallet/check.py

Firmware: the host ran SNP firmware 0x17, below the 0x1E that AMD-SB-3059 (2026) requires for this chip. The
checks replay the run with the firmware check off; one check runs it on and shows that the report is refused.

The settlement log is SIMULATED (launcher/settle.py, as a facilitator would do): no real money moved. Everything
else, including the AMD report, comes from the real run. The full verdict must be agent_spending_fully_accounted,
and ten altered inputs must each lose it.
"""
import json, os, shutil, subprocess, sys, tarfile, tempfile, hashlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
ARK_GENOA = "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1"
MEAS = next(l.split()[1] for l in (HERE / "PREDICTION.txt").read_text().splitlines() if l.startswith("E "))
AGENT = hashlib.sha256((REPO / "launcher/agent.py").read_bytes()).hexdigest()
ENV = {**os.environ, "PYTHONPATH": os.pathsep.join([str(REPO / "src"), str(REPO / "launcher"), os.environ.get("PYTHONPATH", "")])}

work = Path(tempfile.mkdtemp())
with tarfile.open(HERE / "evidence.tgz") as t:
    t.extractall(work, filter="data")
EV = work / "evidence_E"
ev = json.loads((EV / "evidence.json").read_text())
LOG = json.loads((HERE / "settlement_log.json").read_text())
deadline = min(a["valid_before"] for a in ev["authorizations"])


def verify(ev_dir=EV, challenge=None, measurement=MEAS, root=ARK_GENOA, log=LOG, agent=AGENT, tcb="none"):
    t = Path(tempfile.mkdtemp())
    shutil.copytree(EV / "hw", t / "certs")
    (t / "log.json").write_text(json.dumps(log))
    p = subprocess.run([sys.executable, str(REPO / "launcher/verify_launch.py"), str(ev_dir), challenge or ev["challenge"],
                        measurement, root, str(t / "certs"), str(t / "log.json"), agent] + ([f"--tcb-policy={tcb}"] if tcb else []), capture_output=True, text=True, env=ENV)
    return json.loads(p.stdout)


def altered(fn):
    d = Path(tempfile.mkdtemp()) / "ev"
    shutil.copytree(EV, d)
    fn(d)
    return d


results = []


def expect(name, ok, o=None):
    results.append(ok)
    print(("ok    " if ok else "FAIL  ") + name + ("" if ok or o is None else f"  {o['verdict']} {o['launch'].get('reasons')}"))


o = verify()
expect("real run: launch attested, receipts valid, cage complete, every wallet euro receipted",
       o["verdict"] == "agent_spending_fully_accounted", o)
print(f"      measurement as predicted, vmpl {o['launch']['vmpl']}, signer {o['launch']['signer']}, "
      f"spent {o['money']['spent']} of a budget of 5, trust model {o['assurance']}")
FULL = "agent_spending_fully_accounted"
expect("stale challenge loses the hardware binding", verify(challenge="00" * 16)["verdict"] != FULL)
expect("another expected measurement is refused", verify(measurement="00" * 48)["verdict"] != FULL)
expect("an unpinned AMD root is refused", verify(root="ab" * 32)["verdict"] != FULL)
expect("a wallet the report does not bind is refused",
       verify(altered(lambda d: (d / "evidence.json").write_text(json.dumps({**ev, "wallet": "w:" + "0" * 24}))))["verdict"] != FULL)
expect("a receipt chain with its tail cut no longer matches the report",
       verify(altered(lambda d: (d / "chain.jsonl").write_text("\n".join((d / "chain.jsonl").read_text().splitlines()[:-2]) + "\n")))["verdict"] != FULL)
one = {"observed_at": LOG["observed_at"], "transfers": LOG["transfers"][:1]}
o = verify(log=one)
expect("one payment not yet on the log before its deadline: pending, not fully accounted",
       o["verdict"] == "accounted_except_payments_pending_until_their_deadline", o)
o = verify(log={**one, "observed_at": deadline + 5})
expect("unpaid after its deadline: expired, no money moved", o["verdict"] == FULL and
       any(i["verdict"] == "expired_unpaid_no_money_moved" for i in o["money"]["items"]), o)


def push_deadline(d):
    e = json.loads((d / "evidence.json").read_text())
    e["authorizations"][1]["valid_before"] += 10_000
    (d / "evidence.json").write_text(json.dumps(e))


expect("a deadline edited in the evidence does not match the signed receipt",
       verify(altered(push_deadline), log={**one, "observed_at": deadline + 5})["verdict"] == "not_established")
expect("another agent program is refused", verify(agent="0" * 64)["verdict"] != FULL)
extra = {**LOG, "transfers": LOG["transfers"] + [{**LOG["transfers"][0], "memo": "sneaky", "nonce": "ff"}]}
o = verify(log=extra)
expect("a transfer from the wallet with an invalid signature is not counted", o["money"]["spent"] == 4.0, o)
o = verify(tcb=None)
fw = o["launch"].get("firmware", {})
expect(f"with {fw.get('advisory')} enforced, the report is refused: SNP firmware "
       f"{fw.get('reported_tcb', {}).get('snp', 0):#x} is below the {fw.get('min_snp', 0):#x} minimum for {fw.get('chip')}",
       o["verdict"] != FULL and o["launch"]["reasons"] == ["tcb_below_amd_advisory"], o)
print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
