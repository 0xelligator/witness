"""When can an EIP-3009 authorization that shows no settlement be closed?

"No transfer found" is not one state. Before validBefore the authorization can still settle. After it, a read
of the token at a finalized block can support closing the entry.

authorizationState(authorizer, nonce) is false while an authorization is neither used nor cancelled. USDC sets
it to true in both cases, and refuses a use once block.timestamp reaches validBefore. So "false" at a finalized
block whose timestamp is at or after validBefore supports "expired, never used" without a full log scan. "True"
does not say which of the two happened: the AuthorizationUsed or AuthorizationCanceled event does.

- read_authorization() talks to a JSON-RPC node and records what it saw, with the block it read at.
- close() works offline on that record and on a payment taken from a verified receipt. It never turns a
  missing answer into a verdict.

Limits: the record is what one node answered. It says nothing about a token whose contract does not follow
these USDC rules, and "used" does not check payee or amount (onchain.check() does).

The three conditions (whole window, finalized end block, cancellation kept apart) were raised by minikwave on
x402-foundation/wg-tax#10.
"""

from __future__ import annotations

from typing import Any, Callable

from .onchain import AUTHORIZATION_USED, REFUSED, _deadline, _hex_field, _int, _quantity, _hidden, _kind, _rpc_post, _topic_addr, node_address

AUTHORIZATION_CANCELED = "0x1cdd46ff242716cdaa72d159d339a485b3438398348d68f09d7c8c0a59353d81"
AUTHORIZATION_STATE = "0xe94a0102"  # authorizationState(address,bytes32)

OPEN = "open"
EXPIRED = "expired_unused"
CANCELLED = "cancelled"
USED = "used"

_ZERO, _ONE = "0x" + "0" * 64, "0x" + "0" * 63 + "1"


def read_authorization(rpc_url: str, chain_id: int, token: str, payer: str, nonce: str, from_block: int | None = None,
                       page_size: int = 200, post: Callable[[str, list[Any]], Any] | None = None,
                       retries: int = 4) -> dict[str, Any]:
    """Record the state of one authorization at the node's latest finalized block.

    `from_block` is only used when the state is true: the events are then read from there to name what happened.
    It should be at or before the block in which the authorization could first be used. Reading stops at the first
    page that carries an event, because the token sets the state only once."""
    token, payer, nonce = _hex_field(token, 40), _hex_field(payer, 40), _hex_field(nonce, 64)
    post = post or _rpc_post(rpc_url)
    record: dict[str, Any] = {"rpc": node_address(rpc_url), "chain_id": chain_id, "token": token, "payer": payer, "nonce": nonce,
                              "finality": "finalized", "block": None, "state": None, "events": None, "errors": []}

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

    try:
        if _int(call("eth_chainId", [])) != chain_id:
            raise ValueError("node is on another chain")
        at = block("finalized")
        height = hex(at["number"])
        data = AUTHORIZATION_STATE + _topic_addr(payer)[2:] + nonce[2:]
        state = call("eth_call", [{"to": token, "data": data}, height])
        if block(height) != at:
            raise ValueError("block changed during the read")
        record["block"], record["state"] = at, state
        if state == _ONE and from_block is not None:
            logs: list[Any] = []
            topics = [[AUTHORIZATION_USED, AUTHORIZATION_CANCELED], _topic_addr(payer), nonce]
            for a in range(from_block, at["number"] + 1, page_size):
                b = min(a + page_size - 1, at["number"])
                got = call("eth_getLogs", [{"address": token, "fromBlock": hex(a), "toBlock": hex(b), "topics": topics}])
                if not isinstance(got, list):
                    raise ValueError(f"logs {a} to {b}: result is not a list")
                logs.extend(got)
                if any(log.get("removed") is not True for log in got):  # the token sets the state once, so nothing later can explain it
                    break
            record["events"] = [{k: log.get(k) for k in ("address", "topics", "blockNumber", "blockHash",
                                                         "transactionHash", "logIndex", "removed")} for log in logs]
    except (LookupError, ValueError, KeyError, TypeError, AttributeError) as exc:
        record["errors"].append(str(exc))
    return record


def _event(record: dict[str, Any]) -> tuple[str, str]:
    """The one event that explains a true state, as (verdict, transaction)."""
    seen = set()
    for log in record["events"] or []:
        if log.get("removed") is True:
            continue
        kind, owner, nonce = [_hex_field(t, 64) for t in log["topics"]]
        if (_hex_field(log["address"], 40) != record["token"] or owner != _topic_addr(record["payer"])
                or nonce != record["nonce"] or _quantity(log["blockNumber"]) > record["block"]["number"]):
            raise ValueError("event is for another authorization or block range")
        if (_hex_field(log["blockHash"], 64) == record["block"]["hash"].lower()) != (_quantity(log["blockNumber"]) == record["block"]["number"]):
            raise ValueError("event is not in the block it names")
        if kind not in (AUTHORIZATION_USED, AUTHORIZATION_CANCELED):
            raise ValueError("unexpected event")
        seen.add((USED if kind == AUTHORIZATION_USED else CANCELLED, _hex_field(log["transactionHash"], 64)))
    if len(seen) != 1:
        raise ValueError("state is true but the read does not show exactly one use or cancellation")
    return seen.pop()


def close(payment: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
    """Say what the record supports for one payment returned by onchain.receipt_payments().

    The deadline decides between `open` and `expired_unused`, so it has to be the signed one. receipt_payments()
    takes it from the reply the receipt committed to. A deadline typed in by hand proves nothing.
    Only `expired_unused` and `cancelled` support releasing the commitment. `open` can still settle."""
    out: dict[str, Any] = {"source": "onchain-eip3009-state", "method": "eip3009",
                           "comparison": "block.timestamp >= valid_before", "result": REFUSED, "reason": None, "tx": None, "block": None,
                           "receipt_hash": None, "valid_before": None}
    try:
        deadline = _deadline(payment["valid_before"])
        if (record["payer"] != _hex_field(payment["from"], 40) or record["nonce"] != _hex_field(payment["nonce"], 64)
                or record["token"] != _hex_field(payment["asset"], 40)
                or type(record["chain_id"]) is not int or payment["network"] != f"eip155:{record['chain_id']}"):
            raise ValueError("record is for another authorization, token or chain")
        if record["errors"]:
            raise ValueError("the read failed: " + "; ".join(record["errors"]))
        if record["finality"] != "finalized":
            raise ValueError("the block read is not finalized")
        at = record["block"]
        _hex_field(at["hash"], 64)
        if any(type(at[k]) is not int or at[k] < 0 for k in ("number", "timestamp")):
            raise ValueError("invalid block")
        if record["state"] == _ZERO:
            out["result"] = EXPIRED if at["timestamp"] >= deadline else OPEN
        elif record["state"] == _ONE:
            out["result"], out["tx"] = _event(record)
        else:  # "0x" is what a node answers when there is no such contract or method
            raise ValueError("the token did not return an authorization state")
        out["block"], out["valid_before"], out["receipt_hash"] = dict(at), deadline, payment["receipt_hash"]
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        out["result"], out["reason"] = REFUSED, str(exc) or "invalid input"
    return out
