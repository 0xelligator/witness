"""The signed budget names the money it counts, and a payment in another unit is refused."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from runtime_witness import Witness, WitnessDeniedError
from runtime_witness.envelope import AuthorityAmplificationError, AuthorityEnvelope, EnvelopeError
from runtime_witness.mcp_server import init_home
from runtime_witness.x402_rail import TOOL, USDC_CONTRACTS, validate

ARC, SHOP = "eip155:5042002", "0x" + "b2" * 20
PAY = {"tool": TOOL, "constraints": {"networks": [ARC], "assets": [USDC_CONTRACTS[ARC]]}}
CALL = {"url": "https://shop.example/x", "to": SHOP, "amount": 0.01, "network": ARC, "asset": USDC_CONTRACTS[ARC]}


def issue(key, currency=None, parent=None, limit=0.02):
    return AuthorityEnvelope.issue(key, "a", "o", "t", [PAY], limit, limit, currency=currency, parent=parent)


def boundary(tmp_path, key, envelope):
    paid = []
    w = Witness(envelope=envelope, signing_key=key, ledger_path=tmp_path / "l" / "chain.jsonl",
                sandbox_dir=tmp_path / "s", tool_handlers={TOOL: lambda p: paid.append(p) or {"paid": True}},
                tool_validators={TOOL: validate})
    return w, paid


def policy(home: Path, **fields) -> dict:
    home.mkdir()
    (home / "policy.json").write_text(json.dumps({"agent_id": "a", "purpose": "t", **fields}), encoding="utf-8")
    init_home(home)
    return json.loads((home / "state" / "authority.json").read_text(encoding="utf-8"))[0]["budget"]


def test_usdc_budget_is_signed_and_pays(tmp_path):
    pytest.importorskip("eth_account")
    budget = policy(tmp_path / "h", currency="USDC", max_per_action=0.01, max_total=0.02, scopes=[PAY])
    assert budget == {"currency": "USDC", "max_per_action": 0.01, "max_total": 0.02}
    key = Ed25519PrivateKey.generate()
    w, paid = boundary(tmp_path, key, issue(key, "USDC"))
    w.execute(TOOL, CALL, amount_eur=0.01)
    assert len(paid) == 1 and w.budget_status()["currency"] == "USDC"


def test_euro_envelope_cannot_pay_in_usdc(tmp_path):
    key = Ed25519PrivateKey.generate()
    w, paid = boundary(tmp_path, key, issue(key, "EUR"))
    with pytest.raises(WitnessDeniedError, match="signed budget is in EUR, this payment is in USDC"):
        w.execute(TOOL, CALL, amount_eur=0.01)
    assert not paid


@pytest.mark.parametrize("change", [{"asset": "0x" + "99" * 20}, {"network": "eip155:1"},
                                    {"network": "eip155:84532"}])
def test_another_token_cannot_pass_as_usdc(tmp_path, change):
    key = Ed25519PrivateKey.generate()
    envelope = AuthorityEnvelope.issue(key, "a", "o", "t", [{"tool": TOOL}], 1, 1, currency="USDC")
    w, paid = boundary(tmp_path, key, envelope)
    with pytest.raises(WitnessDeniedError, match="not a known USDC contract"):
        w.execute(TOOL, {**CALL, **change}, amount_eur=0.01)
    assert not paid


@pytest.mark.parametrize("fields, message", [
    ({"max_per_action_eur": 1, "max_total_eur": 1, "scopes": [PAY]}, "spends USDC"),
    ({"max_per_action": 1, "max_total": 1, "scopes": [PAY]}, "spends USDC"),
    ({"currency": "USDC", "max_total_eur": 1, "scopes": [PAY]}, "mixes"),
    ({"currency": "USDC", "max_total": 1, "scopes": [PAY, {"tool": "payment:transfer"}]}, "separate policy"),
    ({"currency": "", "max_total": 1, "scopes": [{"tool": "bash"}]}, "currency"),
])
def test_ambiguous_policy_is_refused_before_signing(tmp_path, fields, message):
    with pytest.raises(ValueError, match=message):
        policy(tmp_path / "h", **fields)
    assert not (tmp_path / "h" / "state" / "authority.json").exists()


def test_older_euro_policy_still_works(tmp_path):
    budget = policy(tmp_path / "h", max_per_action_eur=2, max_total_eur=5, scopes=[{"tool": "payment:transfer"}])
    assert budget == {"currency": "EUR", "max_per_action": 2.0, "max_total": 5.0}


def test_delegation_keeps_the_currency():
    key = Ed25519PrivateKey.generate()
    root = issue(key, "USDC")
    assert issue(key, parent=root, limit=0.01).budget["currency"] == "USDC"
    with pytest.raises(AuthorityAmplificationError, match="parent in 'USDC'"):
        issue(key, "EUR", parent=root, limit=0.01)


def test_loaded_chain_with_two_currencies_is_refused(monkeypatch):
    import runtime_witness.envelope as module

    key = Ed25519PrivateKey.generate()
    root = issue(key, "USDC")
    with monkeypatch.context() as m:
        m.setattr(module, "_check_same_currency", lambda *a: None)
        child = issue(key, "EUR", parent=root, limit=0.01)
    with pytest.raises(EnvelopeError, match="parent in 'USDC'"):
        AuthorityEnvelope.from_chain([e.to_dict() for e in child.chain()], key.public_key())
