"""When can an x402 `exact` payment signed for Permit2 be closed?

Same question as closure.py, with other rules. Permit2 keeps one bit per (owner, nonce) and accepts a transfer
while block.timestamp <= deadline, so an unset bit closes the entry only at a finalized block strictly after it.

A set bit is weaker than USDC's authorizationState. It is shared by every token and spender, a cancellation sets
it too, and a transfer emits no event that carries the nonce. The transaction that set it has to be named by the
caller and is compared field by field with the permit.

- read_permit2() talks to a JSON-RPC node and records what it saw.
- close_permit2() works offline on that record and on the permit the payer signed.

Limits: one node's answer. Only direct calls to x402ExactPermit2Proxy or to Permit2 are explained; a call wrapped
in another contract stays `nonce_spent`. `cancelled` relies on the token emitting ERC-20 Transfer events.

Boundary and shared bit raised by XFuel-Lab on x402-foundation/wg-tax#10.
"""

from __future__ import annotations

import re
from typing import Any, Callable

from .closure import CANCELLED, EXPIRED, OPEN, USED
from .onchain import REFUSED, TRANSFER, _hex_field, _int, _quantity, _hidden, _kind, _rpc_post, _topic_addr, node_address

PERMIT2 = "0x000000000022d473030f116ddee9f6b43ac78ba3"
EXACT_PROXY = "0x402085c248eea27d92e8b30b2c58ed07f9e20001"

SPENT = "nonce_spent"                        # something used the nonce and the record does not say what
SPENT_BY_OTHER = "nonce_spent_by_other_permit"  # another permit did, so this one can never settle

_NONCE_BITMAP = "0x4fe02b44"  # nonceBitmap(address,uint256)
_INVALIDATE = "0x3ff9dcb1"    # invalidateUnorderedNonces(uint256,uint256)
_SETTLE = {"0x13cd3b53": 0, "0xfa340378": 5}  # settle, settleWithPermit: words before the permit


def _word(value: int) -> str:
    return f"{value:064x}"


def _uint(value: Any) -> int:
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,78}", value):
        value = int(value)
    if type(value) is not int or not 0 <= value < 2**256:
        raise ValueError("invalid unsigned integer")
    return value


def read_permit2(rpc_url: str, chain_id: int, owner: str, nonce: str | int, token: str, tx: str | None = None,
                 permit2: str = PERMIT2, post: Callable[[str, list[Any]], Any] | None = None,
                 retries: int = 4) -> dict[str, Any]:
    """Record the owner's nonce word at the node's latest finalized block, and the transaction `tx` if one is given."""
    owner, token, permit2, nonce = _hex_field(owner, 40), _hex_field(token, 40), _hex_field(permit2, 40), _uint(nonce)
    post = post or _rpc_post(rpc_url)
    record: dict[str, Any] = {"method": "permit2", "rpc": node_address(rpc_url), "chain_id": chain_id, "permit2": permit2,
                              "owner": owner, "nonce": str(nonce), "token": token, "finality": "finalized",
                              "block": None, "word": None, "tx": None, "errors": []}

    def call(method: str, params: list[Any]) -> Any:
        last = None
        for _ in range(retries):
            try:
                answer = post(method, params)
            except Exception as exc:  # network trouble is recorded, not raised
                last = _kind(exc)
                continue
            if isinstance(answer, dict) and answer.get("result") is not None and not answer.get("error"):
                return answer["result"]
            last = _hidden(str(answer), rpc_url)[:200]
        raise LookupError(f"{method}: {last}")

    def block(tag: str) -> dict[str, Any]:
        got = call("eth_getBlockByNumber", [tag, False])
        return {"number": _quantity(got["number"]), "hash": _hex_field(got["hash"], 64),
                "timestamp": _quantity(got["timestamp"])}

    def word(height: int) -> str:
        data = _NONCE_BITMAP + _topic_addr(owner)[2:] + _word(nonce >> 8)
        return call("eth_call", [{"to": permit2, "data": data}, hex(height)])

    try:
        if _int(call("eth_chainId", [])) != chain_id:
            raise ValueError("node is on another chain")
        at = block("finalized")
        state = word(at["number"])
        if tx is not None:
            tx = _hex_field(tx, 64)
            sent, receipt = call("eth_getTransactionByHash", [tx]), call("eth_getTransactionReceipt", [tx])
            height = _quantity(receipt["blockNumber"])
            seen = {"hash": tx, "from": sent["from"], "to": sent["to"], "input": sent["input"], "status": receipt["status"],
                    "block_number": height, "block_hash": receipt["blockHash"], "word_before": None, "transfers": None}
            if height <= at["number"] and block(hex(height))["hash"] != _hex_field(receipt["blockHash"], 64):
                raise ValueError("transaction is not in the block the node now reports")
            if _hex_field(sent["to"], 40) == permit2 and sent["input"].lower().startswith(_INVALIDATE):
                seen["word_before"] = word(height - 1)
                logs = call("eth_getLogs", [{"address": token, "fromBlock": hex(height), "toBlock": hex(height),
                                             "topics": [TRANSFER, _topic_addr(owner)]}])
                if not isinstance(logs, list):
                    raise ValueError("logs: result is not a list")
                seen["transfers"] = len(logs)
            record["tx"] = seen
        if block(hex(at["number"])) != at:
            raise ValueError("block changed during the read")
        record["block"], record["word"] = at, state
    except (LookupError, ValueError, KeyError, TypeError, AttributeError) as exc:
        record["errors"].append(str(exc))
    return record


def _permit(auth: dict[str, Any]) -> dict[str, Any]:
    """The signed fields of a permit2Authorization, as the proxy receives them."""
    return {"token": _hex_field(auth["permitted"]["token"], 40), "amount": _uint(auth["permitted"]["amount"]),
            "nonce": _uint(auth["nonce"]), "deadline": _uint(auth["deadline"]), "owner": _hex_field(auth["from"], 40),
            "to": _hex_field(auth["witness"]["to"], 40), "valid_after": _uint(auth["witness"]["validAfter"])}


def _bit(word: Any, nonce: int) -> bool:
    if not isinstance(word, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", word):  # "0x" means no such contract
        raise ValueError("Permit2 did not return a nonce word")
    return bool(int(word, 16) >> (nonce & 255) & 1)


def _words(data: str, skip: int, count: int) -> list[int]:
    body = data[10 + 64 * skip:]
    if not re.fullmatch(r"[0-9a-fA-F]*", body) or len(body) < 64 * count:
        raise ValueError("unreadable transaction input")
    return [int(body[64 * i:64 * (i + 1)], 16) for i in range(count)]


def _explain(permit: dict[str, Any], record: dict[str, Any]) -> str:
    """What the named transaction shows about a set bit."""
    tx = record["tx"]
    if tx is None:
        return SPENT
    if _quantity(tx["block_number"]) > record["block"]["number"]:
        raise ValueError("transaction is later than the finalized block")
    _hex_field(tx["hash"], 64)
    if (_hex_field(tx["block_hash"], 64) == record["block"]["hash"].lower()) != (_quantity(tx["block_number"]) == record["block"]["number"]):
        raise ValueError("transaction is not in the block it names")
    if _quantity(tx["status"]) != 1:
        raise ValueError("transaction failed, so it set no bit")
    target, data = _hex_field(tx["to"], 40), tx["input"].lower()
    if target == EXACT_PROXY and data[:10] in _SETTLE:
        got = _words(data, _SETTLE[data[:10]], 7)
        paid = dict(zip(("token", "amount", "nonce", "deadline", "owner", "to", "valid_after"), got))
        for key in ("token", "owner", "to"):
            if paid[key] >= 2**160:
                raise ValueError("invalid address in transaction input")
            paid[key] = f"0x{paid[key]:040x}"
        if (paid["owner"], paid["nonce"]) != (permit["owner"], permit["nonce"]):
            raise ValueError("transaction settled another owner or nonce")
        return USED if paid == permit else SPENT_BY_OTHER  # a nonce is spent once, so a success is the only one
    if target == record["permit2"] and data[:10] == _INVALIDATE and _hex_field(tx["from"], 40) == permit["owner"]:
        position, mask = _words(data, 0, 2)
        if position != permit["nonce"] >> 8 or not mask >> (permit["nonce"] & 255) & 1:
            raise ValueError("transaction cancelled other nonces")
        # Cancelling a spent nonce also succeeds. Unset just before, and no token moved in that block: not a payment.
        if not _bit(tx["word_before"], permit["nonce"]) and type(tx["transfers"]) is int and tx["transfers"] == 0:
            return CANCELLED
    return SPENT


def close_permit2(auth: dict[str, Any], network: str, record: dict[str, Any]) -> dict[str, Any]:
    """Say what the record supports for one `permit2Authorization` signed by the payer.

    Take `auth` from the signed payload: a deadline typed in by hand proves nothing.
    `expired_unused`, `cancelled` and `nonce_spent_by_other_permit` support releasing the commitment. `open` can
    still settle, and `nonce_spent` may be a payment."""
    out: dict[str, Any] = {"method": "permit2", "comparison": "block.timestamp > deadline", "result": REFUSED,
                           "reason": None, "tx": None, "block": None, "deadline": None}
    try:
        permit = _permit(auth)
        if _hex_field(auth["spender"], 40) != EXACT_PROXY:
            raise ValueError("spender is not x402ExactPermit2Proxy")
        if (record["method"] != "permit2" or record["owner"] != permit["owner"] or record["nonce"] != str(permit["nonce"])
                or record["token"] != permit["token"] or type(record["chain_id"]) is not int
                or network != f"eip155:{record['chain_id']}" or record["permit2"] != PERMIT2):
            raise ValueError("record is for another permit, contract or chain")
        if record["errors"]:
            raise ValueError("the read failed: " + "; ".join(record["errors"]))
        if record["finality"] != "finalized":
            raise ValueError("the block read is not finalized")
        at = record["block"]
        _hex_field(at["hash"], 64)
        if any(type(at[k]) is not int or at[k] < 0 for k in ("number", "timestamp")):
            raise ValueError("invalid block")
        if not _bit(record["word"], permit["nonce"]):
            out["result"] = EXPIRED if at["timestamp"] > permit["deadline"] else OPEN
        else:
            out["result"] = _explain(permit, record)
            out["tx"] = record["tx"] and record["tx"]["hash"]
        out["block"], out["deadline"] = dict(at), permit["deadline"]
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        out["result"], out["reason"], out["tx"] = REFUSED, str(exc) or "invalid input", None
    return out
