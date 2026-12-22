"""x402 payments through the boundary, against an in-process seller that checks signatures like a facilitator.

No network: the seller is a requests-like object. The real test-network run is in docs/X402.md.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("x402")
pytest.importorskip("eth_account")

from eth_account import Account  # noqa: E402
from x402.http.utils import (  # noqa: E402
    decode_payment_signature_header,
    encode_payment_required_header,
    encode_payment_response_header,
)
from x402.mechanisms.evm.eip712 import hash_eip3009_authorization  # noqa: E402
from x402.mechanisms.evm.types import ExactEIP3009Authorization  # noqa: E402
from x402.mechanisms.evm.verify import verify_eoa_signature  # noqa: E402
from x402.schemas import PaymentRequired, PaymentRequirements, SettleResponse  # noqa: E402

from runtime_witness import verify_bundle  # noqa: E402
from runtime_witness.mcp_server import WitnessTools, init_home  # noqa: E402
from runtime_witness.x402_rail import X402Rail, atomic  # noqa: E402

NET = "eip155:84532"
USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
SHOP = Account.create().address
URL = "https://shop.example/report"


class Resp:
    def __init__(self, status: int, headers: dict[str, str] | None = None, body: bytes = b"") -> None:
        self.status_code = status
        self.headers = {k.upper(): v for k, v in (headers or {}).items()}
        self.headers = _CI(self.headers)
        self.content = body

    def json(self) -> object:
        return json.loads(self.content or b"null")


class _CI(dict):
    def get(self, key: str, default: object = None) -> object:  # type: ignore[override]
        return super().get(key.upper(), default)


class Seller:
    """Asks `price` USDC to `pay_to`; on retry checks the EIP-3009 signature and the terms, then 'settles'."""

    def __init__(self, price: str = "0.01", pay_to: str = SHOP) -> None:
        self.req = PaymentRequirements(scheme="exact", network=NET, asset=USDC, amount=atomic(float(price)),
                                       pay_to=pay_to, max_timeout_seconds=60,
                                       extra={"name": "USDC", "version": "2"})
        self.settled: list[dict] = []
        self.calls = 0

    def get(self, url: str, headers: dict[str, str], timeout: float, allow_redirects: bool) -> Resp:
        self.calls += 1
        sig = headers.get("PAYMENT-SIGNATURE")
        if not sig:
            pr = PaymentRequired(x402_version=2, accepts=[self.req])
            return Resp(402, {"PAYMENT-REQUIRED": encode_payment_required_header(pr)})
        payload = decode_payment_signature_header(sig)
        a = payload.payload["authorization"]
        auth = ExactEIP3009Authorization(from_address=a["from"], to=a["to"], value=a["value"],
                                         valid_after=a["validAfter"], valid_before=a["validBefore"], nonce=a["nonce"])
        h = hash_eip3009_authorization(auth, 84532, USDC, "USDC", "2")
        ok = (verify_eoa_signature(h, bytes.fromhex(payload.payload["signature"].removeprefix("0x")), a["from"])
              and a["to"].lower() == self.req.pay_to.lower() and a["value"] == self.req.amount)
        if not ok:
            return Resp(402, {}, b"bad payment")
        tx = "0x" + "ab" * 32
        self.settled.append({"from": a["from"], "to": a["to"], "value": a["value"], "tx": tx})
        sr = SettleResponse(success=True, transaction=tx, network=NET, payer=a["from"])
        return Resp(200, {"PAYMENT-RESPONSE": encode_payment_response_header(sr)}, b"the report")


POLICY = {
    "agent_id": "buyer",
    "purpose": "buy reports",
    "currency": "USDC",
    "max_per_action": 0.02,
    "max_total": 0.03,
    "scopes": [{"tool": "x402:pay", "constraints": {"allowed_destinations": [SHOP], "max_amount": 0.02,
                                                     "networks": [NET], "assets": [USDC],
                                                     "allowed_hosts": ["shop.example"]}}],
}


def _tools(tmp_path: Path, seller: Seller) -> WitnessTools:
    home = tmp_path / "w"
    home.mkdir()
    (home / "policy.json").write_text(json.dumps(POLICY), encoding="utf-8")
    init_home(home)
    rail = X402Rail(Account.create(), session=seller)
    return WitnessTools(home, x402_rail=rail)


def _pay(tools: WitnessTools, amount: float = 0.01, to: str = SHOP, url: str = URL) -> dict:
    return json.loads(tools.pay_x402(url, to, amount, NET, USDC))


def test_payment_is_signed_settled_and_receipted(tmp_path: Path) -> None:
    seller = Seller()
    tools = _tools(tmp_path, seller)
    reply = _pay(tools)
    assert reply["decision"] == "allowed"
    out = reply["output"]["output"]
    assert out["paid"] is True and out["settlement"]["transaction"] == "0x" + "ab" * 32
    assert seller.settled and seller.settled[0]["value"] == "10000"
    bundle = json.loads(tools.export_bundle())["bundle"]
    assert verify_bundle(bundle, expect_key=tools.fingerprint)[0] == 0


def test_envelope_rules_apply_before_anything_is_signed(tmp_path: Path) -> None:
    seller = Seller()
    tools = _tools(tmp_path, seller)
    assert _pay(tools, to=Account.create().address)["decision"] == "denied"      # payee not allowed
    assert _pay(tools, amount=0.05)["decision"] == "denied"                      # above max_amount
    assert _pay(tools, url="https://evil.example/x")["decision"] == "denied"     # host not allowed
    assert _pay(tools, url="http://shop.example/report")["decision"] == "denied"  # not https
    assert seller.calls == 0 and not seller.settled


def test_offer_drift_stops_before_signing_and_costs_nothing(tmp_path: Path) -> None:
    seller = Seller(price="0.02")  # the seller now asks more than the agent was told
    tools = _tools(tmp_path, seller)
    reply = _pay(tools, amount=0.01)
    assert reply["decision"] == "denied" and "live offer differs" in reply["reason"]
    assert not seller.settled and seller.calls == 1
    assert json.loads(tools.budget())["spent"] == 0


def test_total_budget_holds_across_payments(tmp_path: Path) -> None:
    seller = Seller()
    tools = _tools(tmp_path, seller)
    assert [_pay(tools)["decision"] for _ in range(4)] == ["allowed", "allowed", "allowed", "denied"]
    assert len(seller.settled) == 3
