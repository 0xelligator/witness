"""Two-phase pairing check. Reads only fields the boundary signs itself (phase, op_id, prepares).

It never judges the business outcome and never claims freshness."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .bundle import verify_bundle

OK_CODES = (0, 3)  # verified, or consistent but signer not pinned (reported as integrity)


def judge_phases(folder: str | Path, expect_key: str | None = None, expect_ledger: str | None = None) -> dict[str, Any]:
    code, message = verify_bundle(folder, expect_key, expect_ledger)
    out: dict[str, Any] = {"integrity_code": code, "integrity_message": message,
                           "phases": "not_evaluated", "business_outcome": "never_asserted",
                           "freshness": "not_established"}
    if code not in OK_CODES:
        return out
    chain = [json.loads(l) for l in (Path(folder) / "chain.jsonl").read_text(encoding="utf-8").splitlines() if l]
    by_hash = {r["receipt_hash"]: (i, r) for i, r in enumerate(chain)}
    ops: dict[str, dict[str, list]] = {}
    for i, r in enumerate(chain):
        if "phase" not in r:
            continue
        d = ops.setdefault(str(r.get("op_id")), {"prepare": [], "execute": [], "recover": [], "unknown": []})
        d[r["phase"] if r["phase"] in ("prepare", "execute", "recover") else "unknown"].append((i, r))
    verdict: dict[str, str] = {}
    for op, d in ops.items():
        if d["unknown"]:
            verdict[op] = "unknown_phase_rejected"
        elif len(d["execute"]) > 1:
            verdict[op] = "duplicate_execute_alert"
        elif len(d["recover"]) > 1:
            verdict[op] = "multiple_recover_alert"
        elif len(d["prepare"]) > 1:
            verdict[op] = "multiple_prepare_alert"
        elif d["recover"] and d["execute"]:
            verdict[op] = "recover_after_execute_alert"
        elif not d["prepare"]:
            verdict[op] = "execute_without_prepare" if d["execute"] else "recover_without_prepare"
        elif d["recover"]:
            (pi, pr), (ri, rr) = d["prepare"][0], d["recover"][0]
            link = by_hash.get(rr.get("prepares"))
            same = pr.get("intent") == rr.get("intent") and pr.get("authority_ref") == rr.get("authority_ref")
            if link is None or link[0] != pi or ri < pi or not same or rr.get("asserted_by") != "operator" \
                    or rr.get("resolution") not in ("released", "charged"):
                verdict[op] = "invalid_prepare_link"
            else:
                verdict[op] = f"recovered_{rr['resolution']}_operator_asserted"
        elif not d["execute"]:
            verdict[op] = "prepared_not_executed_undetermined"
        else:
            (pi, pr), (ei, er) = d["prepare"][0], d["execute"][0]
            link = by_hash.get(er.get("prepares"))
            same_intent = pr.get("intent") == er.get("intent") and pr.get("authority_ref") == er.get("authority_ref")
            if link is None or link[0] != pi or ei < pi or not same_intent:
                verdict[op] = "invalid_prepare_link"
            else:
                verdict[op] = "paired"
    out["phases"] = verdict
    return out
