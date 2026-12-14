"""Offline check of the AMD SEV-SNP run of 2026-12-12 (AMD EPYC 8024P, Scaleway EM-I120E, Linux 7.0 host,
QEMU 10.2.1). No network is used. Run from the repository root after `pip install -e .`:

    python evidence/2026-12-12-amd-sev-snp/check.py

What it checks, for image A and image B:
- the report is signed by a VCEK that chains to AMD's ARK-Genoa, pinned below by the SHA-256 of its DER
  encoding. The same certificate is published by google/go-sev-guest in verify/trust/ask_ark_genoa.pem;
- the launch measurement equals the one predicted before the run (PREDICTION.txt);
- REPORT_DATA binds the challenge, the receipt key, the ledger id and the policy hash;
- the receipt bundle verifies against that key.
Then four attempts that must fail: B judged against A's measurement, a stale challenge, a wrong AMD root,
and B's receipts presented with A's report.

Firmware: the host ran SNP firmware 0x17, below the 0x1E that AMD-SB-3059 (2026) requires for this chip.
The reports are genuine, but a platform without AMD's 2025 and 2026 SEV fixes is weaker than the claim
needs. The checks above replay the evidence with the firmware check off; the last check runs it on and
shows the refusal.
"""
import json, shutil, sys, tarfile, tempfile
from pathlib import Path
from runtime_witness import judge_phases, verify_bundle
from runtime_witness.hwattest import verify_report

HERE = Path(__file__).resolve().parent
ARK_GENOA = "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1"
PRED = {l.split()[0]: l.split()[1] for l in (HERE / "PREDICTION.txt").read_text().splitlines() if l[:2] in ("A ", "B ")}

work = Path(tempfile.mkdtemp())
with tarfile.open(HERE / "evidence.tgz") as t:
    t.extractall(work, filter="data")
A, B = work / "evidence_A", work / "evidence_B"
certs = A / "hw"   # the VCEK and chain fetched once from AMD KDS after the run; B ran on the same chip


def judge(run: Path, measurement: str, challenge: str | None = None, root: str = ARK_GENOA, report_from: Path | None = None,
          tcb_policy: str | None = None):
    ev = json.loads((run / "evidence.json").read_text())
    src = json.loads(((report_from or run) / "evidence.json").read_text())
    c = Path(tempfile.mkdtemp())
    for f in ("root.pem", "intermediate.pem", "leaf.pem"):
        shutil.copy(certs / f, c / f)
    import base64
    (c / "report.bin").write_bytes(base64.b64decode(src["hw"]["report_b64"]))
    hw = verify_report(c, root, measurement, challenge or ev["challenge"], ev["boundary_key"], ev["ledger_id"], ev["policy_sha256"],
                       tcb_policy=tcb_policy)
    code, _ = verify_bundle(run, ev["boundary_key"], ev["ledger_id"])
    return hw, code, judge_phases(run, ev["boundary_key"])["phases"]


results = []


def expect(name, ok, detail):
    results.append(ok)
    print(("ok    " if ok else "FAIL  ") + name + ("" if ok else f"  {detail}"))


for label, run in (("A", A), ("B", B)):
    hw, code, phases = judge(run, PRED[label])
    expect(f"image {label}: report genuine, measurement as predicted, key bound, receipts valid",
           hw["hw_verdict"] == "launch_attested" and code == 0, hw.get("reasons"))
    print(f"      measurement {hw['measurement'][:16]}..., vmpl {hw['vmpl']}, signer {hw['signer']}, phases {phases}")
    fw = hw["firmware"]
    print(f"      firmware: SNP {fw['reported_tcb']['snp']:#x}, {fw['advisory']} minimum {fw['min_snp']:#x} for {fw['chip']}: {fw['status']}")

hw, _, _ = judge(B, PRED["A"])
expect("image B judged against A's measurement is refused", "unexpected_launch_measurement" in hw["reasons"], hw["reasons"])
hw, _, _ = judge(A, PRED["A"], challenge="00" * 16)
expect("stale challenge is refused", "binding_mismatch" in hw["reasons"], hw["reasons"])
hw, _, _ = judge(A, PRED["A"], root="ab" * 32)
expect("unpinned AMD root is refused", hw["hw_verdict"] == "not_attested", hw["reasons"])
hw, _, _ = judge(B, PRED["A"], report_from=A)
expect("B's receipts presented with A's report are refused", "binding_mismatch" in hw["reasons"], hw["reasons"])
hw, _, _ = judge(A, PRED["A"], tcb_policy="amd-advisory")
expect("with AMD's minimum enforced, this report is refused: the host ran SNP firmware below the minimum",
       hw["reasons"] == ["tcb_below_amd_advisory"], hw["reasons"])
print(f"\n{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
