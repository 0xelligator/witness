"""One purchase, one payment, even when the answer is lost, the agent restarts, or its disk is gone.

An x402 client draws a random number for each payment. When an answer is lost it signs again with another number, the
token sees two unrelated payments, and both settle. Here the number is not drawn. It is computed from the purchase the
mandate names, so every attempt at one purchase carries the same number, and the token contract refuses the second one.

The guarantee needs no memory, no clock and no node. Whoever holds the mandate computes the same number again:

    number = sha256(mandate, payer, network, token, name of the purchase, copy)

The journal and the node only make the answer better: they let the agent send the very same payment again to claim what it
paid for, and say whether the money left.

What the number does not depend on, on purpose: the price, the payee, the address of the shop. An agent that turns to
another seller after a cut still pays once.

What is not covered:
- a new mandate names new purchases, so it can pay again. Restart an agent with the mandate it had;
- another wallet, token or chain has its own numbers. That is why a mandate with purchases fixes all three;
- a seller that took the money and does not deliver. The payment is proved, the goods are not obtained;
- a settled payment is public, its signature included. Showing it proves that the purchase was paid, not who is asking. A
  seller that hands the goods to whoever shows the payment also serves someone who copied it from the chain;
- a delegate that claims what another delegate of the same mandate paid. The claim moves no money, but nothing at that
  point shows it, so it counts in that delegate's own budget;
- an agent that holds the key and lies. It can sign outside the mandate. That payment then carries the number of no purchase.

Computing the number instead of drawing it is not new: Anchor computes it from a payment reference kept in its own ledger.
Here it comes from the signed mandate, so an agent that lost everything finds it again, and a third party can match payments
to purchases."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from .canonical import canonical_json, sha256_prefixed
from .keccak import keccak256
from .onchain import AUTHORIZATION_USED, _hex_field, _int, _quantity, _rpc_post, _topic_addr

ORDER_SCHEMA = "runtime-witness.order.v1"
MAX_COPIES = 10_000
_LOST = (OSError, ValueError, KeyError, TypeError, AttributeError)
OPEN, SETTLED, CANCELLED, USED = "open", "settled", "cancelled", "used"
_AUTHORIZATION_CANCELED = "0x1cdd46ff242716cdaa72d159d339a485b3438398348d68f09d7c8c0a59353d81"
_DOMAIN_CALL = "0x3644e515"  # DOMAIN_SEPARATOR()
_TRANSFER_TYPE = bytes.fromhex("7c7c6cdb67a18743f49ec6fa9b35f50d52ed05cbed4cc592e13b44501c1a2267")  # keccak of TransferWithAuthorization(...)
_STATE_CALL = "0xe94a0102"  # authorizationState(address,bytes32)
# The name and version of USDC's signing domain, read on each chain on 31 December 2026. A node is not asked for what it could lie about.
_DOMAINS = {(8453, "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"): ("USD Coin", "2"),
            (84532, "0x036cbd53842c5426634e7929541ec2318f3dcf7e"): ("USDC", "2"),
            (5042002, "0x3600000000000000000000000000000000000000"): ("USDC", "2")}
_BY_VRS = bytes.fromhex("e3ee160e")  # transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)
_BY_BYTES = bytes.fromhex("cf092995")  # the same, with one bytes signature


def check_purchases(purchases: Any) -> dict[str, int]:
    """`purchases` as a mandate states them: a name, and how many copies may be bought."""
    if not isinstance(purchases, Mapping) or not purchases:
        raise ValueError("purchases must name at least one purchase")
    for name, copies in purchases.items():
        if not isinstance(name, str) or not name.strip() or name != name.strip() or len(name) > 200:
            raise ValueError(f"invalid purchase name {name!r}")
        if type(copies) is not int or not 1 <= copies <= MAX_COPIES:
            raise ValueError(f"purchase {name!r}: copies must be between 1 and {MAX_COPIES}")
    return dict(purchases)


def payment_number(mandate: str, payer: str, network: str, asset: str, purchase: str, copy: int = 1) -> str:
    """The EIP-3009 nonce of this purchase. `mandate` is the reference of the signed envelope at the root of the chain."""
    if not isinstance(mandate, str) or not mandate or not isinstance(network, str) or not isinstance(purchase, str) \
            or type(copy) is not int or copy < 1:
        raise ValueError("invalid order")
    order = {"schema": ORDER_SCHEMA, "mandate": mandate, "payer": _hex_field(payer, 40), "network": network,
             "asset": _hex_field(asset, 40), "purchase": purchase, "copy": copy}
    return "0x" + sha256_prefixed(canonical_json(order)).removeprefix("sha256:")


def payment_numbers(mandate: str, payer: str, network: str, asset: str, purchases: Mapping[str, int]) -> dict[str, tuple[str, int]]:
    """Every number this mandate can ever use. A payment with another number is not one of its purchases."""
    return {payment_number(mandate, payer, network, asset, name, copy): (name, copy)
            for name, copies in check_purchases(purchases).items() for copy in range(1, copies + 1)}


def _word(value: Any) -> int:
    if type(value) is str and value.isascii() and value.isdigit():
        value = int(value)
    if type(value) is not int or not 0 <= value < 2**256:
        raise ValueError("invalid number")
    return value


def check_payment(payment: Any, payer: str, number: str) -> dict[str, Any]:
    """The part of a signed payment that this module relies on. Raises when it is not this payer's payment of this number."""
    a = payment["authorization"]
    if _hex_field(a["from"], 40) != _hex_field(payer, 40) or _hex_field(a["nonce"], 64) != number or not isinstance(payment["signature"], str):
        raise ValueError("not the payment of this purchase")
    _word(a["validAfter"])
    return {"to": _hex_field(a["to"], 40), "value": _word(a["value"]), "valid_before": _word(a["validBefore"])}


class Journal:
    """What was signed, for which offer, and what was delivered. Each file is flushed to disk before anything is sent.

    A missing or damaged file is a lost memory, not an error: the number still protects the money."""

    def __init__(self, folder: str | Path) -> None:
        self.folder = Path(folder)

    def _file(self, number: str, kind: str) -> Path:
        return self.folder / f"{_hex_field(number, 64)[2:]}.{kind}"

    def read(self, payer: str, number: str) -> tuple[dict[str, Any], Any] | None:
        """The signed payment and the offer it answers."""
        try:
            kept = json.loads(self._file(number, "json").read_text(encoding="utf-8"))
            check_payment(kept["payment"], payer, number)
            return kept["payment"], kept["offer"]
        except _LOST:
            return None

    def write(self, number: str, payment: dict[str, Any], offer: Any) -> None:
        self._save(self._file(number, "json"), json.dumps({"payment": payment, "offer": offer}))

    def delivered(self, number: str) -> bool:
        return self._file(number, "delivered").exists()

    def set_delivered(self, number: str) -> None:
        self._save(self._file(number, "delivered"), "")

    def _save(self, path: Path, text: str) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(dir=self.folder, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(name, path)
        except BaseException:
            Path(name).unlink(missing_ok=True)
            raise
        if os.name == "posix":
            folder = os.open(self.folder, os.O_RDONLY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)


class TokenReader:
    """What one node says about a number. Used to answer better, never to decide whether paying again is safe."""

    def __init__(self, rpc_url: str, token: str, chain_id: int, from_block: int = 0, window: int = 10_000,
                 post: Callable[[str, list[Any]], Any] | None = None) -> None:
        if type(chain_id) is not int or chain_id <= 0:
            raise ValueError("chain_id must be a positive whole number, such as 8453")
        self.token, self.chain_id, self.from_block, self.window = _hex_field(token, 40), chain_id, from_block, window
        self._post = post or _rpc_post(rpc_url)

    def _call(self, method: str, params: list[Any]) -> Any:
        answer = self._post(method, params)
        if not isinstance(answer, dict) or answer.get("error") or answer.get("result") is None:
            raise LookupError(f"{method}: {str(answer)[:200]}")
        return answer["result"]

    def state(self, payer: str, number: str) -> tuple[str | None, dict[str, Any] | None]:
        """What became of a number, and the signed payment when it settled and can be read back:

        open       not used so far
        settled    the token moved the money
        cancelled  the payer's key withdrew the number
        used       one of the two, and this node does not show which
        None       the node does not say, or serves another chain"""
        try:
            if _quantity(self._call("eth_chainId", [])) != self.chain_id:  # USDC has one address on Arc and on its test network
                return None, None
            word = int(_hex_field(self._call("eth_call", [{"to": self.token, "data": _STATE_CALL + "0" * 24 + _hex_field(payer, 40)[2:]
                                                           + _hex_field(number, 64)[2:]}, "latest"]), 64), 16)
        except Exception:  # whatever went wrong, the node did not say
            return None, None
        if word not in (0, 1):
            return None, None
        if not word:
            return OPEN, None
        try:
            log = self._event(payer, number)
        except Exception:
            log = None
        if log is None:
            return USED, None
        if log["topics"][0].lower() == _AUTHORIZATION_CANCELED:
            return CANCELLED, None
        try:
            tx = self._call("eth_getTransactionByHash", [log["transactionHash"]])
            domain = signing_domain(self.chain_id, self.token) \
                or bytes.fromhex(_hex_field(self._call("eth_call", [{"to": self.token, "data": _DOMAIN_CALL}, "latest"]), 64)[2:])
            # Whoever submitted the transaction chose its input, so a copy of our payment in it counts only if we signed it.
            return SETTLED, next((p for p in payments_in(bytes.fromhex(tx["input"][2:]), payer, number) if _signed(p, payer, domain)), None)
        except Exception:
            return SETTLED, None

    def _event(self, payer: str, number: str) -> dict[str, Any] | None:
        top = _int(self._call("eth_blockNumber", []))
        while top >= self.from_block:
            low = max(self.from_block, top - self.window + 1)
            for log in self._call("eth_getLogs", [{"address": self.token, "fromBlock": hex(low), "toBlock": hex(top),
                                                   "topics": [[AUTHORIZATION_USED, _AUTHORIZATION_CANCELED], _topic_addr(payer), number]}]):
                if log["topics"][0].lower() in (AUTHORIZATION_USED, _AUTHORIZATION_CANCELED):
                    return log
            top = low - 1
        return None


def signing_domain(chain_id: int, token: str) -> bytes | None:
    """The EIP-712 domain separator of a USDC contract this module knows, computed here."""
    known = _DOMAINS.get((chain_id, token))
    if known is None:
        return None
    kind = keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
    return keccak256(kind + b"".join(keccak256(t.encode()) for t in known) + chain_id.to_bytes(32, "big") + bytes(12) + bytes.fromhex(token[2:]))


def _signed(payment: dict[str, Any], payer: str, domain: bytes) -> bool:
    """Did the payer's key sign this TransferWithAuthorization for the token with this domain?"""
    from eth_keys import keys

    a, signature = payment["authorization"], bytes.fromhex(payment["signature"][2:])
    if len(signature) != 65 or signature[64] not in (0, 1, 27, 28):
        return False
    words = [bytes(12) + bytes.fromhex(a[k][2:]) for k in ("from", "to")] + [int(a[k]).to_bytes(32, "big") for k in ("value", "validAfter", "validBefore")]
    digest = keccak256(b"\x19\x01" + domain + keccak256(_TRANSFER_TYPE + b"".join(words) + bytes.fromhex(a["nonce"][2:])))
    try:
        key = keys.Signature(signature[:64] + bytes([signature[64] % 27])).recover_public_key_from_msg_hash(digest)
    except Exception:  # not a signature at all
        return False
    return key.to_address() == _hex_field(payer, 40)


def payments_in(data: bytes, payer: str, number: str) -> Iterator[dict[str, Any]]:
    """What looks like this payment in a transaction's input, also when the settling call sits inside another one.
    transferWithAuthorization only: a payment signed for it cannot settle through receiveWithAuthorization."""
    head = bytes(12) + bytes.fromhex(_hex_field(payer, 40)[2:])
    for selector in (_BY_VRS, _BY_BYTES):
        at = -1
        while (at := data.find(selector + head, at + 1)) >= 0:
            args = data[at + 4:]
            words = [args[i:i + 32] for i in range(0, 288, 32)]
            if len(args) < 224 or "0x" + words[5].hex() != number or any(words[1][:12]):
                continue
            if selector == _BY_VRS:
                signature = words[7] + words[8] + words[6][31:]
            else:
                offset = int.from_bytes(words[6], "big")
                size = int.from_bytes(args[offset:offset + 32], "big") if offset < len(args) else 0
                signature = args[offset + 32:offset + 32 + size] if size <= 4096 else b""
                if len(signature) != size or not size:
                    continue
            if selector == _BY_VRS and len(signature) != 65:
                continue
            yield {"signature": "0x" + signature.hex(),
                   "authorization": {"from": "0x" + words[0][12:].hex(), "to": "0x" + words[1][12:].hex(),
                                     "value": str(int.from_bytes(words[2], "big")), "validAfter": str(int.from_bytes(words[3], "big")),
                                     "validBefore": str(int.from_bytes(words[4], "big")), "nonce": number}}
