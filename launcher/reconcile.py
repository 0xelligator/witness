"""Pay-on-proof experiment for WITNESS (local simulation, no real money, no real chain).

Three parties:
- SimChain: a public transfer log, like a stablecoin chain. Anyone can read it. Transfers are signed by
  the wallet key; each carries a memo.
- Merchant: an x402-style seller. Answers 402 with a price, delivers once paid. In strict mode it only
  accepts a payment that comes with the boundary's signed prepare receipt for the same reference.
- The WITNESS boundary: the only holder of the agent's wallet key. The agent can ask for a payment;
  only the boundary can sign the transfer, and it does so between a prepare and an execute receipt.

reconcile() is the auditor's tool: it reads the public chain and the receipt bundle, and needs neither
party's cooperation. Every wallet transfer must match exactly one receipted payment, and the reverse.
"""
from __future__ import annotations

import hashlib, json
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives import serialization as ser


def canon(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def address(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    return "w:" + hashlib.sha256(raw).hexdigest()[:24]


class SimChain:
    def __init__(self) -> None:
        self.balances: dict[str, float] = {}
        self.txs: list[dict[str, Any]] = []
        self._keys: dict[str, Ed25519PublicKey] = {}

    def open(self, pub: Ed25519PublicKey, funds: float = 0.0) -> str:
        a = address(pub)
        self._keys[a] = pub
        self.balances[a] = self.balances.get(a, 0.0) + funds
        return a

    def transfer(self, key: Ed25519PrivateKey, to: str, amount: float, memo: str) -> str:
        frm = address(key.public_key())
        body = {"from": frm, "to": to, "amount": amount, "memo": memo, "n": len(self.txs)}
        sig = key.sign(canon(body))
        try:
            self._keys[frm].verify(sig, canon(body))
        except (KeyError, InvalidSignature):
            raise PermissionError("unknown wallet or bad signature")
        if self.balances.get(frm, 0.0) < amount or amount <= 0:
            raise ValueError("insufficient funds")
        self.balances[frm] -= amount
        self.balances[to] = self.balances.get(to, 0.0) + amount
        tx = {**body, "hash": hashlib.sha256(canon(body)).hexdigest()}
        self.txs.append(tx)
        return tx["hash"]

    def find(self, tx_hash: str) -> dict[str, Any] | None:
        return next((t for t in self.txs if t["hash"] == tx_hash), None)


class Merchant:
    """x402-shaped seller. price() is the 402 answer; deliver() checks the payment on the public chain."""

    def __init__(self, chain: SimChain, price: float, strict_boundary_key: Ed25519PublicKey | None = None):
        k = Ed25519PrivateKey.generate()
        self.chain, self.price_eur = chain, price
        self.addr = chain.open(k.public_key())
        self.strict = strict_boundary_key
        self.spent_refs: set[str] = set()

    def price(self, resource: str) -> dict[str, Any]:
        return {"status": 402, "payTo": self.addr, "amount": self.price_eur, "resource": resource}

    def deliver(self, resource: str, tx_hash: str, prepare_receipt: dict[str, Any] | None = None) -> dict[str, Any]:
        tx = self.chain.find(tx_hash)
        if tx is None or tx["to"] != self.addr or tx["amount"] < self.price_eur:
            return {"status": 402, "error": "payment not found"}
        if tx["memo"] in self.spent_refs:
            return {"status": 409, "error": "reference already used"}
        if self.strict is not None:
            problem = boundary_prepare_problem(self.strict, prepare_receipt, tx)
            if problem:
                return {"status": 403, "error": f"not through the boundary: {problem}"}
        self.spent_refs.add(tx["memo"])
        return {"status": 200, "content": f"content of {resource}", "tx": tx_hash}


def boundary_prepare_problem(pub: Ed25519PublicKey, rec: dict[str, Any] | None, tx: dict[str, Any]) -> str | None:
    """The merchant's check in strict mode: a prepare receipt signed by the attested boundary key, for this
    exact reference, payee and amount. Recomputes the receipt hash and checks the Ed25519 signature."""
    if not rec:
        return "no prepare receipt"
    from runtime_witness.verifier import canonical_json, sha256_prefixed
    import base64
    body = {k: v for k, v in rec.items() if k not in ("receipt_hash", "signature")}
    if sha256_prefixed(canonical_json(body)) != rec.get("receipt_hash"):
        return "receipt hash mismatch"
    try:
        pub.verify(base64.b64decode(rec["signature"].split(":", 1)[1]), canonical_json(body).encode())
    except (InvalidSignature, KeyError, ValueError):
        return "bad boundary signature"
    p = rec.get("intent", {}).get("params", {})
    if rec.get("phase") != "prepare" or p.get("ref") != tx["memo"] or p.get("to") != tx["to"] or p.get("amount") != tx["amount"]:
        return "receipt does not match the transfer"
    return None


def payment_handler(chain: SimChain, wallet_key: Ed25519PrivateKey, merchants: dict[str, Merchant],
                    ledger_path: Path, crash_after_pay: bool = False, lie: bool = False):
    """The executor the boundary calls for payment:transfer. The wallet key lives here, never in the agent."""
    def run(params: dict[str, Any]) -> dict[str, Any]:
        if lie:  # a dishonest executor that claims a payment it never made
            return {"tx": "0" * 64, "status": 200}
        m = merchants[params["to"]]
        quote = m.price(params["resource"])
        if quote["amount"] != params["amount"]:
            raise ValueError("price changed since the request")
        last = json.loads(Path(ledger_path).read_text(encoding="utf-8").rstrip("\n").split("\n")[-1])  # the prepare receipt just signed
        tx = chain.transfer(wallet_key, m.addr, params["amount"], params["ref"])
        if crash_after_pay:
            raise SystemExit("crash between transfer and execute receipt")
        res = m.deliver(params["resource"], tx, last)
        return {"tx": tx, "status": res["status"]}
    return run


def reconcile(chain: SimChain, wallet: str, chain_jsonl: str | Path) -> dict[str, Any]:
    """Auditor view. Inputs: the public chain and the receipt chain (already verified with verify_bundle).
    Matches wallet transfers to payment receipts by reference (memo = intent.params.ref)."""
    receipts = [json.loads(l) for l in Path(chain_jsonl).read_text(encoding="utf-8").split("\n") if l]
    pays = [r for r in receipts if r.get("kind") == "action" and r.get("intent", {}).get("tool") == "payment:transfer"]
    by_ref: dict[str, dict[str, list]] = {}
    for r in pays:
        ref = r["intent"]["params"].get("ref")
        by_ref.setdefault(ref, {"prepare": [], "execute": [], "recover": [], "denied": []})
        if r.get("decision") == "denied":
            by_ref[ref]["denied"].append(r)
        elif r.get("phase") in ("prepare", "execute", "recover"):
            by_ref[ref][r["phase"]].append(r)
    out = []
    outflows = [t for t in chain.txs if t["from"] == wallet]
    seen_refs = set()
    for t in outflows:
        ref = t["memo"]
        e = by_ref.get(ref)
        if ref in seen_refs:
            out.append({"tx": t["hash"], "verdict": "ALERT_reference_reused_on_chain"}); continue
        seen_refs.add(ref)
        if not e or not e["prepare"]:
            out.append({"tx": t["hash"], "verdict": "ALERT_payment_outside_the_boundary"}); continue
        p = e["prepare"][0]["intent"]["params"]
        if (p.get("to"), p.get("amount")) != (t["to"], t["amount"]):
            out.append({"tx": t["hash"], "verdict": "ALERT_transfer_differs_from_receipt"}); continue
        if e["execute"]:
            out.append({"tx": t["hash"], "ref": ref, "verdict": "paid_and_receipted"})
        elif e["recover"]:
            v = ("orphan_closed_charged_and_chain_confirms" if e["recover"][0].get("resolution") == "charged"
                 else "ALERT_released_but_money_moved")
            out.append({"tx": t["hash"], "ref": ref, "verdict": v})
        else:
            out.append({"tx": t["hash"], "ref": ref, "verdict": "orphan_effect_proven_by_chain_close_as_charged"})
    for ref, e in by_ref.items():
        if ref in seen_refs:
            continue
        if e["execute"]:
            if "raised" in e["execute"][0].get("result_summary", ""):
                out.append({"ref": ref, "verdict": "failed_before_payment_no_money_moved"})
            else:
                out.append({"ref": ref, "verdict": "ALERT_receipt_claims_payment_not_on_chain"})
        elif e["recover"]:
            v = ("recovered_released_and_chain_confirms" if e["recover"][0].get("resolution") == "released"
                 else "ALERT_charged_but_no_money_moved")
            out.append({"ref": ref, "verdict": v})
        elif e["prepare"]:
            out.append({"ref": ref, "verdict": "orphan_no_money_moved_safe_to_release"})
    alerts = [o for o in out if o["verdict"].startswith("ALERT")]
    return {"items": out, "alerts": len(alerts),
            "verdict": "every_wallet_euro_is_receipted" if not alerts else "not_established"}
