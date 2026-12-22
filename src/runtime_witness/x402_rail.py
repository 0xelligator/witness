"""Pay x402 endpoints through the boundary (extra `[x402]`).

Tool `x402:pay`, params {"url", "to", "amount", "network", "asset"}. `amount` is in token units (USDC), and must
equal the receipt's amount, so the envelope's budget is counted in the same units.

Order of events for one call:
1. the boundary checks the params against the signed envelope (validator below): payee, amount, network,
   asset, host;
2. the rail fetches the resource and reads the seller's live payment requirements;
3. if the live offer differs from what was authorized (another payee, another price, another asset), the rail
   stops before signing anything;
4. only then the wallet key signs the EIP-3009 authorization, and the rail sends it;
5. the receipt commits to the signed authorization, the settlement response (transaction hash) and the
   SHA-256 of the body that was delivered.

The wallet key is created by `runtime-witness-mcp init` next to the boundary key, outside the sandbox.
"""

from __future__ import annotations

import hashlib
import os
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from .boundary import ActionNotExecuted

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
TOOL = "x402:pay"
CURRENCY = "USDC"
# The budget is signed in USDC, so only these contracts may be paid with. From Circle's list:
# https://developers.circle.com/facilitator-service/supported-networks
USDC_CONTRACTS = {
    "eip155:8453": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",      # Base
    "eip155:84532": "0x036cbd53842c5426634e7929541ec2318f3dcf7e",     # Base Sepolia
    "eip155:5042": "0x3600000000000000000000000000000000000000",      # Arc
    "eip155:5042002": "0x3600000000000000000000000000000000000000",   # Arc testnet
}
ALLOWED_CONSTRAINTS = {"allowed_destinations", "max_amount", "networks", "assets", "allowed_hosts"}


def _url_problem(url: Any, hosts: list[str] | None) -> str | None:
    if not isinstance(url, str):
        return "url must be a string"
    p = urlparse(url)
    if p.username or p.password or "\\" in url:
        return "url with userinfo or backslash"
    local = p.hostname in LOCAL_HOSTS
    if p.scheme != "https" and not (p.scheme == "http" and local):
        return "url must be https (plain http only for a local test seller)"
    if hosts is not None and p.hostname not in hosts:
        return f"host {p.hostname!r} not allowed"
    return None


def validate(params: dict[str, Any], constraints: dict[str, Any], amount: float) -> None:
    """The envelope's rules for x402:pay. Raises ValueError, which the boundary turns into a signed denial."""
    unknown = set(constraints) - ALLOWED_CONSTRAINTS
    if unknown:
        raise ValueError(f"no check for constraints {sorted(unknown)}")
    moved = params.get("amount")
    if isinstance(moved, bool) or not isinstance(moved, (int, float)) or moved != amount or amount <= 0:
        raise ValueError("params.amount must be positive and equal the receipt amount")
    to = params.get("to")
    if not isinstance(to, str):
        raise ValueError("params.to must be an address")
    if "allowed_destinations" in constraints and to.lower() not in {a.lower() for a in constraints["allowed_destinations"]}:
        raise ValueError(f"payee {to!r} not allowed")
    if "max_amount" in constraints and amount > constraints["max_amount"]:
        raise ValueError("amount above max_amount")
    if "networks" in constraints and params.get("network") not in constraints["networks"]:
        raise ValueError(f"network {params.get('network')!r} not allowed")
    if "assets" in constraints and str(params.get("asset", "")).lower() not in {a.lower() for a in constraints["assets"]}:
        raise ValueError(f"asset {params.get('asset')!r} not allowed")
    if USDC_CONTRACTS.get(params.get("network")) != str(params.get("asset", "")).lower():
        raise ValueError(f"asset {params.get('asset')!r} is not a known USDC contract on {params.get('network')!r}")
    why = _url_problem(params.get("url"), constraints.get("allowed_hosts"))
    if why:
        raise ValueError(why)


validate.budget_currency = lambda constraints: CURRENCY  # the boundary refuses any other signed currency


def atomic(amount: float, decimals: int = 6) -> str:
    try:
        value = Decimal(str(amount)) * (Decimal(10) ** decimals)
    except InvalidOperation as exc:
        raise ValueError("bad amount") from exc
    if value != value.to_integral_value():
        raise ValueError(f"amount has more than {decimals} decimals")
    return str(int(value))


class OfferMismatch(ActionNotExecuted):
    """The seller asked for something other than what was authorized. Nothing was signed."""


def load_or_create_wallet(path: Path) -> Any:
    from eth_account import Account

    if path.exists():
        return Account.from_key(path.read_text(encoding="utf-8").strip())
    acct = Account.create()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(acct.key.hex())
    return acct


class X402Rail:
    """Handler for `x402:pay`. `session` is a requests-like object (tests pass their own)."""

    def __init__(self, account: Any, session: Any = None, timeout: float = 30.0) -> None:
        from x402 import x402ClientSync
        from x402.http.x402_http_client import x402HTTPClientSync
        from x402.mechanisms.evm.exact.client import ExactEvmScheme
        from x402.mechanisms.evm.signers import EthAccountSigner

        if session is None:
            import requests

            session = requests.Session()
            session.max_redirects = 0
        self.session = session
        self.timeout = timeout
        self.address = account.address
        client = x402ClientSync()
        client.register("eip155:*", ExactEvmScheme(signer=EthAccountSigner(account)))
        self.http = x402HTTPClientSync(client)

    def _get(self, url: str, headers: dict[str, str] | None = None) -> Any:
        return self.session.get(url, headers=headers or {}, timeout=self.timeout, allow_redirects=False)

    def __call__(self, params: dict[str, Any]) -> dict[str, Any]:
        from x402.schemas import PaymentRequired

        url = params["url"]
        first = self._get(url)
        if first.status_code != 402:
            return {"paid": False, "status": first.status_code, "reason": "no payment required",
                    "body_sha256": "sha256:" + hashlib.sha256(first.content).hexdigest()}

        def header(resp: Any) -> Callable[[str], str | None]:
            return lambda name: resp.headers.get(name)

        required = self.http.get_payment_required_response(header(first), _json_or_none(first))
        want_amount = atomic(params["amount"])
        match = [r for r in required.accepts
                 if r.scheme == "exact" and r.network == params["network"]
                 and r.pay_to.lower() == params["to"].lower() and r.asset.lower() == params["asset"].lower()
                 and r.amount == want_amount]
        if not match:
            offered = [{"network": r.network, "pay_to": r.pay_to, "asset": r.asset, "amount": r.amount}
                       for r in required.accepts]
            raise OfferMismatch(f"live offer differs from the authorized payment: {offered}")

        narrowed = PaymentRequired(x402_version=required.x402_version, resource=required.resource,
                                   accepts=[match[0]], extensions=required.extensions)
        payload = self.http.create_payment_payload(narrowed)
        second = self._get(url, self.http.encode_payment_signature_header(payload))
        try:
            settle = self.http.get_payment_settle_response(header(second))
            settlement = {"success": settle.success, "transaction": settle.transaction, "network": settle.network,
                          "payer": settle.payer, "error_reason": settle.error_reason}
        except ValueError:
            settlement = None
        return {
            "paid": second.status_code == 200 and bool(settlement and settlement["success"]),
            "status": second.status_code,
            "payer": self.address,
            "requirement": match[0].model_dump(by_alias=True),
            "authorization": payload.payload,
            "settlement": settlement,
            "body_sha256": "sha256:" + hashlib.sha256(second.content).hexdigest(),
        }


def _json_or_none(resp: Any) -> Any:
    try:
        return resp.json()
    except Exception:
        return None
