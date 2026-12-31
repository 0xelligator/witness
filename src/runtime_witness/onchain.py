"""A second completeness source for x402 `exact` payments on EVM chains (EIP-3009): the chain itself.

The attested log (hwattest) says which payments the payer key signed. This module asks the token contract
which authorizations of that payer actually settled. For the declared payer and token, every
AuthorizationUsed(authorizer, nonce) emitted during the disputed period must match a receipt in the set shown
to the resolver. Matching is on the EIP-3009 nonce: two authorizations in one period can share amount and
payee, never a nonce.

A transfer that left the payer any other way (plain transfer, Permit2) has no EIP-3009 receipt and is refused too.

This source can only refuse. A clean result covers only the logs the node returned.
It does not mean the set is complete: a signature that never settled, a payment on another chain or token,
and what the seller delivered are all outside its view. Use it beside the attested log, not instead of it.

Two parts:
- read_chain() talks to a JSON-RPC node and records what it saw, page by page. A page that did not come back
  as a list is recorded as failed, never skipped.
- check() works offline on that record and on the receipts with their replies.

Idea raised by XFuel-Lab on x402-foundation/x402#3500.
"""

from __future__ import annotations

import json
import re
import time
import urllib.request
from decimal import Decimal
from typing import Any, Callable, Iterable
from urllib.parse import urlsplit

from .canonical import canonical_json
from .verifier import sha256_prefixed

AUTHORIZATION_USED = "0x98de503528ee59b575ef0c0a2576a82497bfc029a5685b209e9ec333479b10a5"
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"

# Arc logs every USDC movement a second time from a system address (EIP-7708). That log can sit between
# AuthorizationUsed and the token's own Transfer, and read_chain() does not fetch it.
SYSTEM_LOG_CHAINS = {5042, 5042002}

# Some public nodes answer 403 to the default Python user agent.
USER_AGENT = "runtime-witness (+https://github.com/0xelligator/witness)"

MAX_REPLY = 64 * 1024 * 1024  # bytes, whatever the other side sends
REPLY_TIME = 120.0            # seconds for a whole reply. A timeout alone only limits the wait for the next bytes

CLEAN = "no_missing_settlement"
REFUSED = "could_not_be_checked"


def _addr(value: str) -> str:
    return "0x" + value.lower().removeprefix("0x")[-40:]


def _topic_addr(address: str) -> str:
    return "0x" + "0" * 24 + _addr(address)[2:]


def _int(value: str | int) -> int:
    return value if isinstance(value, int) else int(value, 16)


# reading the chain (network)

def node_address(url: str) -> str:
    """What a record keeps of a node's address. The rest often holds a private key, and records are made to be shared."""
    try:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.hostname}" + (f":{parts.port}" if parts.port else "") if parts.scheme and parts.hostname else "node"
    except ValueError:
        return "node"


def _hidden(text: str, url: str) -> str:
    """What a node answered, without the parts of its address that can be a key."""
    shown = node_address(url)
    for part in sorted({url, *re.split(r"[/?#&=@:]+", url)}, key=len, reverse=True):
        if len(part) > 5 and part not in shown:
            text = text.replace(part, "...")
    return text


def _kind(exc: Exception) -> str:
    """What a record keeps of an error. Its text is left out, because it may quote the address, or a part of it."""
    code, reason = getattr(exc, "code", None), getattr(exc, "reason", None)
    return type(exc).__name__ + (f" {code}" if isinstance(code, int) else f" ({type(reason).__name__})" if isinstance(reason, Exception) else "")


def read_reply(more: Callable[[], bytes], limit: int = MAX_REPLY, seconds: float = REPLY_TIME, cut: bool = False) -> bytes:
    """A reply read piece by piece, `more` giving the next one and b"" at the end. Too long or too slow raises OSError. With `cut`,
    what goes over the limit is left out instead."""
    whole, end = bytearray(), time.monotonic() + seconds
    while part := more():
        whole += part
        if cut and len(whole) >= limit:
            return bytes(whole[:limit])
        if len(whole) > limit:
            raise OSError(f"the reply is over {limit} bytes")
        if time.monotonic() > end:
            raise TimeoutError(f"the reply took over {seconds:.0f} seconds")
    return bytes(whole)


def _rpc_post(url: str, timeout: float = 30.0) -> Callable[[str, list[Any]], Any]:
    def post(method: str, params: list[Any]) -> Any:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request(url, data=body, headers={"content-type": "application/json", "user-agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(read_reply(lambda: resp.read1(65536)))
    return post


def read_chain(rpc_url: str, chain_id: int, token: str, payer: str, from_block: int, to_block: int | None = None,
               page_size: int = 200, post: Callable[[str, list[Any]], Any] | None = None,
               retries: int = 4) -> dict[str, Any]:
    """Record every AuthorizationUsed and Transfer log of `payer` on `token` between two blocks.

    Public nodes cap eth_getLogs ranges and sometimes answer with something that is not a list and carries no
    error. Such a page is retried, then listed in failed_pages, and check() refuses a read with failed pages."""
    post = post or _rpc_post(rpc_url)

    def call(method: str, params: list[Any]) -> Any:
        last = None
        for _ in range(retries):
            try:
                answer = post(method, params)
            except Exception as exc:  # network trouble is recorded, not raised
                last = _kind(exc)
                continue
            if isinstance(answer, dict) and "result" in answer and not answer.get("error"):
                return answer["result"]
            last = _hidden(json.dumps(answer), rpc_url)[:200]
        raise LookupError(last)

    if _quantity(call("eth_chainId", [])) != chain_id:
        raise ValueError("node is on another chain")
    head = call("eth_getBlockByNumber", ["latest" if to_block is None else hex(to_block), False])
    start = call("eth_getBlockByNumber", [hex(from_block), False])
    to_block = _int(head["number"])
    topics = [[AUTHORIZATION_USED, TRANSFER], _topic_addr(payer)]
    logs: list[dict[str, Any]] = []
    failed: list[list[Any]] = []
    pages = 0
    for a in range(from_block, to_block + 1, page_size):
        b = min(a + page_size - 1, to_block)
        pages += 1
        try:
            got = call("eth_getLogs", [{"address": token, "fromBlock": hex(a), "toBlock": hex(b), "topics": topics}])
        except LookupError as exc:
            failed.append([a, b, str(exc)])
            continue
        if not isinstance(got, list):
            failed.append([a, b, "result is not a list"])
            continue
        logs.extend(got)
    return {
        "rpc": node_address(rpc_url), "chain_id": chain_id, "token": _addr(token), "payer": _addr(payer),
        "from_block": from_block, "from_block_hash": start["hash"], "from_block_timestamp": _int(start["timestamp"]),
        "to_block": to_block, "to_block_hash": head["hash"], "to_block_timestamp": _int(head["timestamp"]),
        "page_size": page_size, "pages": pages, "failed_pages": failed,
        "logs": [{k: log.get(k) for k in ("address", "topics", "data", "blockNumber", "blockHash", "blockTimestamp",
                                         "transactionHash", "logIndex", "removed")} for log in logs],
    }


# checking offline

def receipt_payments(receipts: Iterable[dict[str, Any]], replies: dict[str, dict[str, Any]],
                     decimals: int = 6) -> tuple[list[dict[str, Any]], list[str]]:
    """The EIP-3009 authorizations behind the allowed x402:pay receipts.

    `replies` maps receipt_hash to the reply the boundary returned. A reply counts only if it hashes to the
    receipt's result_hash, so the nonce read from it is the one the receipt committed to.

    `decimals` are the token's own. Receipts state whole units, authorizations the smallest one. USDC has 6."""
    payments, problems = [], []
    for r in receipts:
        if r.get("kind") != "action" or r.get("decision") != "allowed" or r.get("intent", {}).get("tool") != "x402:pay":
            continue
        reply = replies.get(r["receipt_hash"])
        if reply is None:
            problems.append(f"receipt {r['seq']}: no reply, nonce unknown")
            continue
        if sha256_prefixed(canonical_json(reply["output"])) != r["result_hash"]:
            problems.append(f"receipt {r['seq']}: reply does not match result_hash")
            continue
        out = reply["output"].get("output") or {}
        auth = (out.get("authorization") or {}).get("authorization") or {}
        if not auth.get("nonce"):
            problems.append(f"receipt {r['seq']}: reply carries no EIP-3009 authorization")
            continue
        try:
            params = r["intent"]["params"]
            value = auth["value"]
            if type(value) is str and re.fullmatch(r"[0-9]{1,78}", value):
                value = int(value)
            if type(value) is not int or not 0 <= value < 2**256:
                raise ValueError("invalid amount")
            recipient = _hex_field(auth["to"], 40)
            if _hex_field(params["to"], 40) != recipient:
                raise ValueError("recipient mismatch")
            if type(params["amount"]) not in (int, float) or Decimal(str(params["amount"])) * 10**decimals != value:
                raise ValueError("amount mismatch")  # the receipt states whole units, the authorization the smallest one
            payments.append({"seq": r["seq"], "receipt_hash": r["receipt_hash"],
                             "nonce": _hex_field(auth["nonce"], 64),
                             "from": _hex_field(auth["from"], 40), "to": recipient, "value": value,
                             "network": params["network"], "asset": _hex_field(params["asset"], 40),
                             "valid_before": auth.get("validBefore"), "order": params.get("order")})
        except (ValueError, KeyError, TypeError):
            problems.append(f"receipt {r['seq']}: invalid authorization or payment context")
    return payments, problems


def _hex_field(value, size):
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]{%d}" % size, value):
        raise ValueError("invalid hex field")
    return value.lower()


def _quantity(value):
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,64}", value):
        return int(value, 16)
    raise ValueError("invalid quantity")


def _deadline(value):
    if isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,77}", value):
        value = int(value)
    if type(value) is not int or not 0 <= value < 2**256:
        raise ValueError("invalid valid_before")
    return value


def _unique_logs(read):
    """Deduplicate identical RPC records. Never choose between conflicting observations."""
    token = _hex_field(read["token"], 40)
    payer = _topic_addr(_hex_field(read["payer"], 40))
    records, blocks, heights, timestamps, transactions, positions = {}, {}, {}, {}, {}, {}
    for edge in ("from", "to"):
        height = read[edge + "_block"]
        block = _hex_field(read[edge + "_block_hash"], 64)
        timestamp = read[edge + "_block_timestamp"]
        if (blocks.setdefault(height, block) != block or heights.setdefault(block, height) != height
                or timestamps.setdefault(block, timestamp) != timestamp):
            raise ValueError("inconsistent read endpoints")
    if not isinstance(read["logs"], list):
        raise ValueError("missing logs")
    for log in read["logs"]:
        if log.get("removed") is True:
            continue
        if log.get("removed") is not None and log["removed"] is not False:
            raise ValueError("invalid removal flag")
        height = _quantity(log["blockNumber"])
        block = _hex_field(log["blockHash"], 64)
        tx = _hex_field(log["transactionHash"], 64)
        index = _quantity(log["logIndex"])
        if not read["from_block"] <= height <= read["to_block"]:
            raise ValueError("log outside read range")
        if _hex_field(log["address"], 40) != token:
            raise ValueError("unexpected token")
        topics = log["topics"]
        if not isinstance(topics, list) or len(topics) != 3:
            raise ValueError("invalid topics")
        kind, owner, target = [_hex_field(x, 64) for x in topics]
        if owner != payer or kind not in (AUTHORIZATION_USED, TRANSFER):
            raise ValueError("unexpected event")
        if kind == TRANSFER:
            if not target.startswith("0x" + "0"*24):
                raise ValueError("invalid transfer recipient")
            _quantity(log["data"])
        elif log["data"] != "0x":
            raise ValueError("invalid authorization data")
        for table, key, value in ((blocks, height, block), (heights, block, height),
                                  (transactions, tx, block), (positions, (block, index), tx)):
            if table.setdefault(key, value) != value:
                raise ValueError("inconsistent chain context")
        if log.get("blockTimestamp") is not None:
            timestamp = _quantity(log["blockTimestamp"])
            if not read["from_block_timestamp"] <= timestamp <= read["to_block_timestamp"]:
                raise ValueError("timestamp outside read")
            if timestamps.setdefault(block, timestamp) != timestamp:
                raise ValueError("inconsistent block timestamp")
        key = (tx, index)
        normalized = dict(log, topics=[kind, owner, target], transactionHash=tx, logIndex=index)
        if records.setdefault(key, normalized) != normalized:
            raise ValueError("conflicting log identity")
    return [records[k] for k in sorted(records)]


def settlements(read: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """One authorization, one adjacent transfer in the same transaction and block.

    On SYSTEM_LOG_CHAINS one unseen log may separate the two, never another authorization of this payer."""
    problems: list[str] = []
    payer = _addr(read["payer"])
    try:
        live = _unique_logs(read)
    except (ValueError, KeyError, TypeError, AttributeError):
        return [], ["invalid or conflicting chain logs"]
    if any(log.get("removed") is True for log in read["logs"]):
        problems.append("the read holds logs the node marked as removed")  # eth_getLogs has no reason to return one
    nonces = set()
    transfers = {(log["transactionHash"].lower(), _int(log["logIndex"])): log for log in live if log["topics"][0] == TRANSFER}
    used = {(log["transactionHash"].lower(), _int(log["logIndex"])) for log in live if log["topics"][0] == AUTHORIZATION_USED}
    found = []
    for log in live:
        if log["topics"][0] != AUTHORIZATION_USED or _addr(log["topics"][1]) != payer:
            continue
        nonce = log["topics"][2].lower()
        if nonce in nonces:
            return [], ["repeated authorization in chain read"]
        nonces.add(nonce)
        tx = log["transactionHash"].lower()
        at = _int(log["logIndex"])
        moved = transfers.get((tx, at + 1))
        if moved is None and read["chain_id"] in SYSTEM_LOG_CHAINS and (tx, at + 1) not in used:
            moved = transfers.get((tx, at + 2))
        if moved is None or _addr(moved["topics"][1]) != payer:
            problems.append(f"authorization {nonce} has no matching Transfer in {tx}")
            continue
        found.append({"nonce": nonce, "tx": tx, "index": _int(moved["logIndex"]), "block": _int(log["blockNumber"]),
                      "time": _int(log["blockTimestamp"]) if log.get("blockTimestamp") is not None else None,
                      "to": _addr(moved["topics"][2]), "value": _quantity(moved["data"])})
    return found, problems


def _outflows(read: dict[str, Any]) -> list[dict[str, Any]]:
    """Every transfer from the payer to someone else, whatever moved it: EIP-3009, Permit2 or a plain transfer."""
    payer, out = _addr(read["payer"]), []
    for log in _unique_logs(read):
        if log["topics"][0] == TRANSFER and _addr(log["topics"][2]) != payer:
            out.append({"tx": log["transactionHash"].lower(), "index": _int(log["logIndex"]), "to": _addr(log["topics"][2]),
                        "value": _quantity(log["data"]),
                        "time": _int(log["blockTimestamp"]) if log.get("blockTimestamp") is not None else None})
    return out


def _one_spelling(payments: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """The same payments with their addresses in lower case. An address can also be written with capitals."""
    lower = lambda v: v.lower() if isinstance(v, str) else v  # noqa: E731
    return [{**p, "from": lower(p["from"]), "to": lower(p["to"]), "asset": lower(p.get("asset"))} for p in payments]


def _check(payments: list[dict[str, Any]], read: dict[str, Any], payer: str, token: str, chain_id: int,
          period_start: int, period_end: int, receipt_problems: Iterable[str] = ()) -> dict[str, Any]:
    """Refuse the receipt set if the chain shows a settled authorization it lacks. Times are Unix seconds.

    Settlements whose block time is unknown are treated as inside the period, so a missing timestamp can
    only make the check stricter."""
    reasons = list(receipt_problems)
    payments = _one_spelling(payments)
    if _addr(read["payer"]) != _addr(payer) or _addr(read["token"]) != _addr(token) or read["chain_id"] != chain_id:
        # what this read shows is not about the payer, so nothing in it may be held against them
        return {"source": "onchain-eip3009", "result": REFUSED, "reasons": reasons + ["chain read is for another payer, token or chain"],
                "matched": [], "unmatched_settlements": [], "receipts_not_settled_in_read": [],
                "read": {"from_block": read["from_block"], "to_block": read["to_block"], "to_block_hash": read["to_block_hash"]}}
    if read["from_block_timestamp"] > period_start:
        reasons.append("chain read starts after the period start")
    if read["to_block_timestamp"] < period_end:
        reasons.append("chain read stops before the period end")
    span = read["to_block"] - read["from_block"] + 1
    if read["failed_pages"] or read["pages"] != -(-span // read["page_size"]):
        reasons.append("chain read has missing pages")

    settled, problems = settlements(read)
    reasons += problems
    in_period = [s for s in settled if s["time"] is None or period_start <= s["time"] <= period_end]

    # Money can also leave by a plain transfer or by Permit2. No EIP-3009 receipt covers that.
    paired = {(s["tx"], s["index"]) for s in settled}
    other = [t for t in (_outflows(read) if not problems or settled else [])
             if (t["tx"], t["index"]) not in paired and (t["time"] is None or period_start <= t["time"] <= period_end)]
    reasons += [f"transfer of {t['value']} in tx {t['tx']} left the payer outside EIP-3009" for t in other]

    by_nonce: dict[str, dict[str, Any]] = {}
    for p in payments:
        if (_hex_field(p["nonce"], 64) != p["nonce"] or type(p["value"]) is not int
                or not 0 <= p["value"] < 2**256):
            reasons.append("invalid payment fields")
        if p.get("network") != f"eip155:{chain_id}" or p.get("asset") != token.lower():
            reasons.append("payment network or token mismatch")
        if p["from"] != _addr(payer):
            reasons.append(f"receipt {p['seq']}: authorization from another payer")
        if p["nonce"] in by_nonce:
            reasons.append(f"receipt {p['seq']}: nonce already used by receipt {by_nonce[p['nonce']]['seq']}")
        by_nonce[p["nonce"]] = p

    matched, unmatched = [], []
    for s in in_period:
        p = by_nonce.get(s["nonce"])
        if p is None:
            unmatched.append(s)
            reasons.append(f"settled authorization {s['nonce']} (tx {s['tx']}) has no receipt")
        elif (p["to"], p["value"]) != (s["to"], s["value"]):
            reasons.append(f"receipt {p['seq']}: settlement {s['tx']} moved a different amount or payee")
        else:
            matched.append({"seq": p["seq"], "nonce": s["nonce"], "tx": s["tx"]})
    seen = {s["nonce"] for s in settled}
    return {
        "source": "onchain-eip3009",
        "result": REFUSED if reasons else CLEAN,
        "reasons": reasons,
        "matched": [] if reasons else matched,
        "unmatched_settlements": unmatched,
        "receipts_not_settled_in_read": [] if reasons else [p["seq"] for p in payments if p["nonce"] not in seen],
        "read": {"from_block": read["from_block"], "to_block": read["to_block"], "to_block_hash": read["to_block_hash"]},
        **({"other_transfers": other} if other else {}),  # only when there are some: published results keep their shape
    }


def check(payments: list[dict[str, Any]], read: dict[str, Any], payer: str, token: str, chain_id: int,
          period_start: int, period_end: int, receipt_problems: Iterable[str] = ()) -> dict[str, Any]:
    """Only expose matches from a consistent, correctly scoped read."""
    try:
        _hex_field(payer, 40)
        _hex_field(token, 40)
        if (type(chain_id) is not int or chain_id <= 0 or type(read["chain_id"]) is not int
                or type(period_start) is not int or type(period_end) is not int or period_start > period_end
                or any(type(read[k]) is not int or read[k] < 0 for k in
                       ("from_block", "to_block", "from_block_timestamp", "to_block_timestamp", "pages", "page_size"))
                or not read["page_size"] or read["from_block"] > read["to_block"]
                or not isinstance(read["failed_pages"], list)):
            raise ValueError("invalid read interval")
        return _check(payments, read, payer, token, chain_id, period_start, period_end, receipt_problems)
    except (ValueError, TypeError, KeyError, AttributeError, IndexError):
        return {"source": "onchain-eip3009", "result": REFUSED, "reasons": ["invalid reconciliation input"],
                "matched": [], "unmatched_settlements": [], "receipts_not_settled_in_read": [], "read": {}}


def combine(attested: str, onchain: dict[str, Any]) -> str:
    """period_budget result with both sources: the attested verdict stands only if the chain refuses nothing."""
    return attested if onchain["result"] == CLEAN else REFUSED


EXCEEDED = "budget_exceeded"
WITHIN = "within_budget_in_this_read"


def judge_budget(payments: list[dict[str, Any]], reads: list[dict[str, Any]], payer: str, token: str, chain_id: int,
                 period_start: int, period_end: int, cap: int, receipt_problems: Iterable[str] = ()) -> dict[str, Any]:
    """Compare what left the account with a cap, in the token's smallest unit.

    combine() refuses as soon as a payment is missing. On its own that lets a payer hide a breach by leaving one
    receipt out. A gap can only add to a total, so it blocks `within`, never `exceeded`:
    - `exceeded` needs only the transfers that every read shows, with a known block time inside the period;
    - `within` needs a clean check() against every read, transfers without a block time counted against it, and room
      left for signed authorizations that can still settle after the read;
    - a read for another payer, token or chain, or with logs that contradict each other, supports neither.
    What is wrong with the evidence is listed in `also`, whatever the result.

    Every transfer out counts, EIP-3009 or not. Transfers back to the payer are not subtracted, and transfers from the
    payer to itself are not counted as spent. The logs are what the nodes returned. They are not proved, so a node that
    leaves one out can still turn `exceeded` into something weaker. balances.judge_spending() does not have that limit.
    `urls` counts different addresses, not independent operators."""
    out: dict[str, Any] = {"source": "onchain-eip3009", "result": REFUSED, "cap": None, "proven_spent": None,
                           "transactions": [], "can_still_settle": None, "urls": 0, "also": []}
    try:
        if type(cap) is not int or cap < 0 or not isinstance(reads, list) or not reads:
            raise ValueError("invalid cap or no read")
        payments, receipt_problems = _one_spelling(payments), list(receipt_problems)
        checks = [check(payments, r, payer, token, chain_id, period_start, period_end, receipt_problems) for r in reads]
        also = list(dict.fromkeys(reason for c in checks for reason in c["reasons"]))
        views, possible, waiting = [], 0, 0
        for r, c in zip(reads, checks):
            if not c["read"] or _addr(r["payer"]) != _addr(payer) or _addr(r["token"]) != _addr(token) or r["chain_id"] != chain_id:
                raise ValueError("a read is invalid or for another payer, token or chain")
            settled, problems = settlements(r)
            if not settled and problems and problems[0] in ("invalid or conflicting chain logs", "repeated authorization in chain read"):
                raise ValueError(problems[0])
            left = _outflows(r)
            dated = [t for t in left if t["time"] is not None and period_start <= t["time"] <= period_end]
            views.append({(t["tx"], t["index"]): t for t in dated})
            possible = max(possible, sum(t["value"] for t in dated + [t for t in left if t["time"] is None]))
            nonces = {s["nonce"] for s in settled}
            waiting = max(waiting, sum(p["value"] for p in payments if p["nonce"] not in nonces and p["to"] != _addr(payer)
                                       and _open_at(p.get("valid_before"), r["to_block_timestamp"])))
        shared = [t for k, t in views[0].items() if all(v.get(k) == t for v in views)]
        if any(len(v) != len(shared) for v in views):
            also.append("the reads disagree on at least one transfer")
        total = sum(t["value"] for t in shared)
        out.update(cap=cap, proven_spent=total, transactions=[t["tx"] for t in shared], can_still_settle=waiting, also=also,
                   urls=len({r.get("rpc") for r in reads}))
        if total > cap:
            out["result"] = EXCEEDED
        elif possible > cap:
            also.append("transfers without a block time would pass the cap if they fall in the period")
        elif possible + waiting > cap:
            also.append("signed authorizations that can still settle would pass the cap")
        elif not also and all(c["result"] == CLEAN for c in checks):
            out["result"] = WITHIN
    except (ValueError, TypeError, KeyError, AttributeError, IndexError) as exc:
        out["also"] = [str(exc) or "invalid input"]
    return out


def _open_at(valid_before: Any, timestamp: int) -> bool:
    try:
        return _deadline(valid_before) > timestamp
    except ValueError:
        return True  # an unreadable deadline is treated as still open
