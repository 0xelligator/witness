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

When the envelope names its purchases, `purchase` and `copy` are required and the payment number is computed from them:
the same purchase can then be paid only once, whatever is lost on the way. See pay_once.py.

The wallet key is created by `runtime-witness-mcp init` next to the boundary key, outside the sandbox.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import time
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .boundary import ActionNotExecuted
from .onchain import read_reply
from .pay_once import CANCELLED, OPEN, SETTLED, USED, Journal, TokenReader, check_payment, check_purchases, payment_number

_BAD_URL = re.compile(r"[\\\s\x00-\x1f\x7f]")
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{40}")
LONGEST = 3600  # seconds a signed payment may stay valid, whatever the seller asks for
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
ALLOWED_CONSTRAINTS = {"allowed_destinations", "max_amount", "networks", "assets", "allowed_hosts", "purchases", "payer"}


def _url_problem(url: Any, hosts: list[str] | None) -> str | None:
    if not isinstance(url, str):
        return "url must be a string"
    if _BAD_URL.search(url):
        return "url with a backslash, a space or a control character"
    try:
        p = urlparse(url)
        if p.port == 0 or not p.hostname:  # reading the port raises when it is not a number
            return "url without a host, or with port 0"
    except ValueError as exc:
        return f"url cannot be read: {exc}"
    if p.username or p.password:
        return "url with userinfo"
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
    if not isinstance(to, str) or not _ADDRESS.fullmatch(to):
        raise ValueError("params.to must be an address")
    atomic(amount)  # USDC has six decimals: a smaller amount can never be paid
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
    if "purchases" in constraints:
        # Another chain, token or wallet has its own numbers, so a purchase could be paid there a second time.
        if any(len({str(v).lower() for v in constraints.get(k) or []}) != 1 for k in ("networks", "assets")) or not constraints.get("payer"):
            raise ValueError("an envelope that names purchases must fix one network, one asset and the payer")
        if str(params.get("payer", "")).lower() != str(constraints["payer"]).lower():
            raise ValueError(f"payer {params.get('payer')!r} is not the envelope's")
        copies = check_purchases(constraints["purchases"]).get(params.get("purchase"))
        copy = params.get("copy", 1)
        if copies is None:
            raise ValueError(f"purchase {params.get('purchase')!r} is not in the envelope")
        if type(copy) is not int or not 1 <= copy <= copies:
            raise ValueError(f"copy {copy!r} of {params['purchase']!r}: the envelope allows {copies}")
    elif "purchase" in params or "copy" in params:
        raise ValueError("the envelope names no purchases")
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
        if os.name == "posix" and stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise ValueError(f"{path} is readable by other users; chmod 600 it")
        return Account.from_key(path.read_text(encoding="utf-8").strip())
    acct = Account.create()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(acct.key.hex())
    return acct


class X402Rail:
    """Handler for `x402:pay`. `session` is a requests-like object (tests pass their own).

    For envelopes that name their purchases: `mandate` is the reference of the root envelope, `journal` a folder outside
    the sandbox, `chain` an optional TokenReader. Only `mandate` protects the money. The other two help the agent get what
    it paid for."""

    def __init__(self, account: Any, session: Any = None, timeout: float = 30.0, mandate: str | None = None,
                 journal: Path | None = None, chain: TokenReader | None = None, attempts: int = 3, pause: float = 1.0) -> None:
        from x402 import x402ClientSync
        from x402.http.x402_http_client import x402HTTPClientSync
        from x402.mechanisms.evm.exact.client import ExactEvmScheme
        from x402.mechanisms.evm.signers import EthAccountSigner

        if session is None:
            import requests

            session = requests.Session()
            session.max_redirects = 0
            session.stream = True  # so that _get() decides how much is read
        self.session = session
        self.timeout = timeout
        self.address = account.address
        self.account, self.mandate, self.chain, self.attempts, self.pause = account, mandate, chain, attempts, pause
        self.journal = Journal(journal) if journal is not None else None
        client = x402ClientSync()
        client.register("eip155:*", ExactEvmScheme(signer=EthAccountSigner(account)))
        self.http = x402HTTPClientSync(client)

    def _get(self, url: str, headers: dict[str, str] | None = None) -> Any:
        reply = self.session.get(url, headers=headers or {}, timeout=self.timeout, allow_redirects=False)
        if getattr(reply, "_content_consumed", True) is False:  # a requests reply that is still on its way
            try:
                reply._content = read_reply(lambda: reply.raw.read1(65536, decode_content=True))
                reply._content_consumed = True
            except OSError:
                raise
            except Exception as exc:  # urllib3's own errors are not OSErrors, and a cut reply after a payment must be one
                raise ConnectionError(f"the reply was cut: {type(exc).__name__}") from exc
            finally:
                reply.close()
        return reply

    def _offer(self, first: Any, params: dict[str, Any], paid: bool = False) -> Any:
        """The seller's live offer, narrowed to what was authorized. Raises before anything is signed when it differs.

        `paid`: these exact terms were settled already. The price may have moved since, and the offer is put back to what
        was paid. Nothing is signed for it. The payee, the token and the network still have to be the same."""
        from x402.schemas import PaymentRequired

        try:
            required = self.http.get_payment_required_response(first.headers.get, _json_or_none(first))
        except Exception as exc:  # whatever the seller wrote, nothing is signed yet
            raise OfferMismatch(f"the seller's offer cannot be read: {type(exc).__name__}") from exc
        want_amount = atomic(params["amount"])
        match = [r for r in required.accepts
                 if r.scheme == "exact" and r.network == params["network"]
                 and r.pay_to.lower() == params["to"].lower() and r.asset.lower() == params["asset"].lower()
                 and (paid or r.amount == want_amount)]
        if not match:
            offered = [{"network": r.network, "pay_to": r.pay_to, "asset": r.asset, "amount": r.amount}
                       for r in required.accepts]
            raise OfferMismatch(f"live offer differs from the authorized payment: {offered}")
        chosen = next((r for r in match if r.amount == want_amount), None)
        if chosen is None:  # back to what was paid. Whatever else the new offer says was never agreed to, so only the token's name stays
            chosen = match[0].model_copy(update={"amount": want_amount, "extra": {k: v for k, v in (match[0].extra or {}).items() if k in ("name", "version")}})
        return PaymentRequired(x402_version=required.x402_version, resource=required.resource,
                               accepts=[chosen], extensions=required.extensions)

    def _reply(self, second: Any, requirement: dict[str, Any], payment: dict[str, Any]) -> dict[str, Any]:
        try:
            settle = self.http.get_payment_settle_response(second.headers.get)
            settlement = {"success": settle.success, "transaction": settle.transaction, "network": settle.network,
                          "payer": settle.payer, "error_reason": settle.error_reason}
        except ValueError:
            settlement = None
        return {
            "paid": second.status_code == 200 and bool(settlement and settlement["success"]),
            "status": second.status_code,
            "payer": self.address,
            "requirement": requirement,
            "authorization": payment,
            "settlement": settlement,
            "body_sha256": "sha256:" + hashlib.sha256(second.content).hexdigest(),
        }

    def __call__(self, params: dict[str, Any]) -> dict[str, Any]:
        if "purchase" in params:
            return self._once(params)
        url = params["url"]
        try:
            first = self._get(url)
            if first.status_code != 402:
                raise ActionNotExecuted(f"the seller asked for no payment (HTTP {first.status_code}), nothing was signed")
            offer = self._offer(first, params)
            asked = offer.accepts[0]
            brief = asked.model_copy(update={"max_timeout_seconds": min(asked.max_timeout_seconds or LONGEST, LONGEST)})
            payload = self.http.create_payment_payload(offer.model_copy(update={"accepts": [brief]}))
            payload = payload.model_copy(update={"accepted": asked})  # the seller finds its own offer again
            header = self.http.encode_payment_signature_header(payload)
        except ActionNotExecuted:
            raise
        except Exception as exc:  # the payment had not left: a denial, and the budget is untouched
            raise ActionNotExecuted(f"nothing was sent: {type(exc).__name__}: {exc}") from exc
        second = self._get(url, header)
        return self._reply(second, offer.accepts[0].model_dump(by_alias=True), payload.payload)

    @staticmethod
    def _free(first: Any) -> dict[str, Any]:
        return {"paid": False, "status": first.status_code, "reason": "no payment required",
                "body_sha256": "sha256:" + hashlib.sha256(first.content).hexdigest()}

    def _once(self, params: dict[str, Any]) -> dict[str, Any]:
        """Pay for one named purchase, or claim it if it is paid already. `answer` says what became of the goods, `paid` what
        became of the money: True, False, or None when nobody shows it.

        delivered               the seller handed the goods over, and the money left, or nobody shows if it did
        delivered_not_settled   the seller handed the goods over, and the money has not left so far
        paid_not_delivered      the money left, the goods did not come
        not_settled             no goods, and the money has not left so far
        used_or_cancelled       no goods, and the number is used up: paid or withdrawn, the node does not show which
        unknown                 no goods, and no node says anything
        already_paid            paid earlier on other terms, or the signed payment cannot be found again. When `earlier` is
                                there, asking again for that payee and that amount claims the goods and pays nothing
        cancelled               the wallet's key withdrew this number, nothing can be bought with it any more
        free                    the seller asked for nothing, and no payment of ours can settle any more

        `open_until` is there when a payment we signed can still settle, up to that time. `paid_according_to` says whose word
        `paid` is: the chain's, or only the seller's. In every case the call can be repeated: the number is the same, so the
        money leaves once at most. When nothing was signed or sent, ActionNotExecuted is raised instead."""
        if self.mandate is None:
            raise ActionNotExecuted("this rail was not given the envelope's reference")
        if str(params.get("payer", "")).lower() != self.address.lower():
            raise ActionNotExecuted(f"this rail pays from {self.address}, not from the wallet the envelope names")

        def number_of(copy: int) -> str:
            return payment_number(self.mandate, self.address, params["network"], params["asset"], params["purchase"], copy)

        copy, url = params.get("copy", 1), params["url"]
        number, terms = number_of(copy), (params["to"].lower(), int(atomic(params["amount"])))
        about = {"purchase": params["purchase"], "copy": copy, "number": number, "payer": self.address}
        if copy > 1 and not (self.journal and self.journal.delivered(number_of(copy - 1))):
            # An agent that lost an answer may ask for "another one". It has to claim the first one before.
            raise ActionNotExecuted(f"no sign that copy {copy - 1} was paid and delivered: ask for it again, it cannot be paid twice")

        payment, offer = (self.journal.read(self.address, number) if self.journal else None) or (None, None)
        kept, problem, sent = payment is not None, None, False
        state, real = self._state(number)

        def look() -> None:
            """Used, settled and cancelled are for good, so a node that falls silent does not undo them. Open is not."""
            nonlocal state, real
            now, found = self._state(number)
            if now in (OPEN, SETTLED, CANCELLED) or state in (OPEN, None):
                state, real = now, found

        def live() -> int | None:
            """Until when a payment we signed can still settle."""
            until = check_payment(payment, self.address, number)["valid_before"] if payment else 0
            return until if state in (OPEN, None) and until > time.time() else None

        def answer(name: str, paid: bool | None, **more: Any) -> dict[str, Any]:
            until = live() if paid is not True else None
            return {**about, "answer": name, "paid": paid, **({"open_until": until} if until else {}), **more}

        def goods(more: dict[str, Any], seller: bool | None) -> dict[str, Any]:
            """The seller handed something over. The chain says if it was paid. The seller's word only counts when no node speaks."""
            for attempt in range(self.attempts):
                look()
                if state != OPEN or not seller:
                    break
                time.sleep(self.pause)  # the node may be a few blocks behind the seller
            paid = {SETTLED: True, CANCELLED: False, OPEN: False}.get(state, True if seller else None)
            if self.journal and paid:
                self.journal.set_delivered(number)
            by = {"paid_according_to": "chain" if state in (SETTLED, CANCELLED, OPEN) else "seller"} if paid is not None else {}
            return {**more, **answer("delivered_not_settled" if paid is False else "delivered", paid, **by)}

        for attempt in range(self.attempts + 1):
            if state == CANCELLED:
                if not sent:
                    raise ActionNotExecuted("cancelled: the wallet's key withdrew this number, nothing can be bought with it")
                return answer("cancelled", False)
            if state == SETTLED:
                # What really settled: another copy of this agent, or an earlier try on other terms, may have come first.
                real = real or payment
                was = check_payment(real, self.address, number) if real else None
                if was is None or (was["to"], was["value"]) != terms:
                    return answer("already_paid", True, earlier=was, paid_according_to="chain")
                if payment is None or check_payment(payment, self.address, number) != was:
                    # Same payment, and the same text too: some sellers recognize it by its bytes.
                    payment = {**real, "authorization": {**real["authorization"], "from": self.address, "to": params["to"]}}
            elif payment is not None:
                was = check_payment(payment, self.address, number)
                if state != USED and ((was["to"], was["value"]) != terms or was["valid_before"] <= time.time() + 5):
                    payment = offer = None  # signing again is safe, whatever became of the other one: same number
            if state == USED and payment is None:
                return answer("used_or_cancelled", None)
            if attempt == self.attempts:
                break
            if attempt:
                time.sleep(self.pause)
            try:
                if payment is None or offer is None:
                    first = self._get(url)
                    if first.status_code == 200:
                        if state in (SETTLED, USED) or live() or state is None and (kept or sent):
                            return goods(self._free(first), None)
                        if not kept and not sent:
                            raise ActionNotExecuted("free: the seller asked for no payment, nothing was signed")
                        return answer("free", False, **{k: v for k, v in self._free(first).items() if k != "paid"})
                    if first.status_code != 402:
                        problem = f"HTTP {first.status_code}"
                        continue
                    offer = self._offer(first, params, paid=state == SETTLED and payment is not None).model_dump(by_alias=True, mode="json")
                    if payment is not None:  # _sign() writes the payee as the offer does, so the text is the same as the first time
                        payment = {**payment, "authorization": {**payment["authorization"], "to": offer["accepts"][0]["payTo"]}}
                if payment is None:
                    signed = self._sign(offer["accepts"][0], number)
                    if self.journal:  # only what was signed here: a node's word never replaces it
                        try:
                            self.journal.write(number, signed, offer)  # before it is sent, never after
                        except OSError as exc:
                            raise ActionNotExecuted(f"the journal cannot be written{'' if sent else ', nothing was sent'}: {exc}") from exc
                    payment = signed
                header = self._header(offer, payment, number)
                sent = True
                second = self._get(url, header)
                reply = self._reply(second, offer["accepts"][0], payment)
                said = reply["settlement"]["success"] if reply["settlement"] else None
                if second.status_code == 200 and said is not False:
                    return goods(reply, said)
                problem = f"HTTP {second.status_code}" + (", the seller says it did not settle" if said is False else "")
            except OfferMismatch as exc:
                if not sent and state not in (SETTLED, USED):
                    raise
                problem = str(exc)
            except OSError as exc:  # requests' own errors are OSErrors: the connection was cut, or nothing came in time
                problem = type(exc).__name__
            except ActionNotExecuted as exc:
                if sent:
                    problem = str(exc)  # an earlier try may have been paid: a denial would give its budget back
                else:
                    raise
            except Exception as exc:
                if sent:
                    raise  # the payment may have left: the boundary records it and counts it
                if state not in (SETTLED, USED):
                    raise ActionNotExecuted(f"nothing was sent: {type(exc).__name__}") from exc
                problem = type(exc).__name__
            look()
        if not sent and state not in (SETTLED, USED):
            raise ActionNotExecuted(f"nothing was sent: {problem}")
        name, paid = {SETTLED: ("paid_not_delivered", True), USED: ("used_or_cancelled", None), OPEN: ("not_settled", False)}.get(state, ("unknown", None))
        return answer(name, paid, authorization=payment, reason=problem, **({"paid_according_to": "chain"} if paid is not None else {}))

    def _state(self, number: str) -> tuple[str | None, dict[str, Any] | None]:
        return self.chain.state(self.address, number) if self.chain else (None, None)

    def _sign(self, req: dict[str, Any], number: str) -> dict[str, Any]:
        extra = req.get("extra") or {}
        if extra.get("assetTransferMethod", "eip3009") != "eip3009":
            raise OfferMismatch("the seller wants another transfer method, whose numbers this token does not check")
        if not isinstance(extra.get("name"), str) or not isinstance(extra.get("version"), str):
            raise OfferMismatch("the seller does not name the token to sign for")
        now = int(time.time())
        a = {"from": self.address, "to": req["payTo"], "value": req["amount"], "validAfter": "0",
             "validBefore": str(now + min(max(int(req.get("maxTimeoutSeconds") or 60), 30), LONGEST)), "nonce": number}
        kinds = [("from", "address"), ("to", "address"), ("value", "uint256"), ("validAfter", "uint256"), ("validBefore", "uint256"), ("nonce", "bytes32")]
        signed = self.account.sign_typed_data(
            {"name": extra.get("name"), "version": extra.get("version"), "chainId": int(req["network"].split(":")[1]), "verifyingContract": req["asset"]},
            {"TransferWithAuthorization": [{"name": n, "type": t} for n, t in kinds]},
            {**a, **{k: int(a[k]) for k in ("value", "validAfter", "validBefore")}})
        return {"authorization": a, "signature": "0x" + bytes(signed.signature).hex()}

    def _header(self, offer: dict[str, Any], payment: dict[str, Any], number: str) -> dict[str, str]:
        from x402.extensions.payment_identifier import append_payment_identifier_to_extensions
        from x402.schemas import PaymentPayload

        extensions = dict(offer.get("extensions") or {})
        append_payment_identifier_to_extensions(extensions, "pay_" + number[2:])  # only when the seller asks for one
        return self.http.encode_payment_signature_header(PaymentPayload.model_validate(
            {"x402Version": offer["x402Version"], "payload": payment, "accepted": offer["accepts"][0],
             "resource": offer.get("resource"), "extensions": extensions or None}))


def _json_or_none(resp: Any) -> Any:
    try:
        return resp.json()
    except Exception:
        return None
