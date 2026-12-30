"""Money that left without a receipt, shown by two proved balances of the token contract.

Between two blocks an account's balance moves by what came in minus what went out. If the balance fell by more than the
receipts explain, the difference left some other way. This needs no witness, and no node has to be believed: each
balance is proved against a block hash with eth_getProof.

    hidden out - hidden in  =  (balance before - balance after) + proved in - proved out

Hidden income cannot be negative, so the right-hand side, when positive, is a minimum for the money that left unseen.

What two balances can show: that a budget was exceeded, that receipts are missing, and at least how much, even if no
receipt at all is handed over. What they cannot show: that nothing is missing. A hidden payment matched by a hidden
deposit of the same total leaves both balances as they were.

judge_all_spending() closes that gap. Each block header commits to every receipt in the block and to a filter of the
addresses in its logs. With the headers between the two balances, every transfer of the account is found, or the check
refuses. It costs more: a block whose filter may hold the account has to be opened in full.

Other tokens, other accounts and other chains stay outside its view.

Finding every log this way is not new: Colibri specifies it as a "Logs Completeness Proof", and it was proposed for Helios in
a pull request that was closed (a16z/helios#830). This is a separate implementation, joined to proved balances and to an agent's signed receipts.

Comparing a wallet with its receipts is ordinary bookkeeping, and tools do it by asking a node. Here the comparison
stands on proofs that can be replayed offline.
"""

from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping

from .evmproof import (_HEADER, _HEADER_LATER, _bytes, _decode, _encode, _word, header_hash, mapping_slot, may_hold,
                       token_storage, trie_root, trie_value)
from .finality import earlier_blocks
from .keccak import keccak256
from .onchain import (AUTHORIZATION_USED, REFUSED, SYSTEM_LOG_CHAINS, TRANSFER, _deadline, _hex_field, _int, _quantity,
                      _rpc_post)

PROVED = "balance_proved"
UNDISCLOSED = "money_left_without_a_receipt"
ADDS_UP = "balances_add_up"
UNPROVED_RECEIPTS = "gap_covered_only_by_unproved_receipts"
UNSEEN_INCOME = "income_not_shown"
ALL_COVERED = "every_transfer_out_has_a_receipt"
LOGS_INCOMPLETE = "logs_leave_out_a_movement"
LOGS_NET = "only_the_total_adds_up"
LOGS_INVENTED = "logs_add_a_movement"
LOGS_MATCH = "logs_match_the_blocks"

# FiatTokenV2_2 keeps the balance in the low 255 bits and the blacklist flag in the top one.
_BALANCE_MASK = 2**255 - 1
_DEPOSIT = 0x7E  # OP Stack deposit receipts carry two more fields


def balance_slot(owner: str, slot: int) -> bytes:
    return keccak256(bytes(12) + bytes.fromhex(_hex_field(owner, 40)[2:]) + mapping_slot(slot).to_bytes(32, "big"))


def read_balance(rpc_url: str, profile: dict[str, Any], owner: str, tag: str = "latest",
                 post: Callable[[str, list[Any]], Any] | None = None) -> dict[str, Any]:
    """Fetch the proofs from a node. Take one when the period opens and one when it closes: most nodes refuse old blocks."""
    post = post or _rpc_post(rpc_url)

    def call(method: str, params: list[Any]) -> Any:
        answer = post(method, params)
        if not isinstance(answer, dict) or answer.get("error") or answer.get("result") is None:
            raise LookupError(f"{method}: {str(answer)[:200]}")
        return answer["result"]

    if _int(call("eth_chainId", [])) != profile["chain_id"]:
        raise ValueError("node is on another chain")
    block = call("eth_getBlockByNumber", [tag, False])
    height = hex(_quantity(block["number"]))
    slots = ["0x" + balance_slot(owner, profile["balances_slot"]).hex()]
    proxied = profile.get("implementation") is not None
    token = call("eth_getProof", [profile["token"], slots + ([profile["implementation_slot"]] if proxied else []), height])
    out = {"header": {k: block[k] for k, _ in _HEADER + _HEADER_LATER if block.get(k) is not None},
           "token_proof": token["accountProof"], "balance_proof": token["storageProof"][0]["proof"]}
    if proxied:
        out["implementation_slot_proof"] = token["storageProof"][1]["proof"]
        out["implementation_proof"] = call("eth_getProof", [profile["implementation"], [], height])["accountProof"]
    return out


def check_balance(owner: str, proof: dict[str, Any], profile: dict[str, Any], block_hash: str) -> dict[str, Any]:
    """Offline. The balance of `owner` after the block with this hash."""
    out: dict[str, Any] = {"result": REFUSED, "reason": None, "owner": None, "token": None, "chain_id": None,
                           "balance": None, "block": None}
    try:
        if type(profile["chain_id"]) is not int:
            raise ValueError("invalid profile")
        storage, at = token_storage(proof, profile, block_hash)
        word = _word(storage, balance_slot(owner, profile["balances_slot"]), proof["balance_proof"])
        out.update(result=PROVED, owner=_hex_field(owner, 40), token=_hex_field(profile["token"], 40),
                   chain_id=profile["chain_id"], balance=word & _BALANCE_MASK, block=at)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError) as exc:
        out["reason"] = str(exc) or "invalid input"
    return out


def _comparable(start: dict[str, Any], end: dict[str, Any]) -> None:
    if start["result"] != PROVED or end["result"] != PROVED:
        raise ValueError("both balances must be proved")
    if _hex_field(start["owner"], 40) != _hex_field(end["owner"], 40) or any(start[k] != end[k] for k in ("token", "chain_id")):
        raise ValueError("the two balances are not of the same account and token")
    if not start["block"]["number"] < end["block"]["number"]:
        raise ValueError("the second balance must be taken after the first")


def _index_key(index: int) -> bytes:
    return _encode(index.to_bytes((index.bit_length() + 7) // 8, "big"))


def _transfers(raw: bytes, token: str, at: dict[str, Any], chain_id: int | None) -> tuple[list[dict[str, Any]], int]:
    """The token's transfers in one receipt, and how many logs the receipt holds."""
    kind = raw[0] if raw[0] < 0x80 else None
    receipt = _decode(raw[1:] if kind is not None else raw)
    if not isinstance(receipt, list) or not (len(receipt) == 4 or kind == _DEPOSIT and 4 <= len(receipt) <= 6):
        raise ValueError("bad receipt")
    status, _, _, logs = receipt[:4]
    if status not in (b"", b"\x01"):
        raise ValueError("bad receipt status")
    contract, found, used = bytes.fromhex(token[2:]), [], None
    for local, log in enumerate(logs if status else []):
        address, topics, data = log
        if any(len(t) != 32 for t in topics):
            raise ValueError("bad log")
        words = ["0x" + t.hex() for t in topics]
        if address == contract and len(words) == 3 and words[0] == TRANSFER:
            if len(data) != 32 or any(not w.startswith("0x" + "0" * 24) for w in words[1:]):
                raise ValueError("bad Transfer")
            sender = "0x" + words[1][-40:]
            near = used and used[1] == sender and local - used[0] in ((1, 2) if chain_id in SYSTEM_LOG_CHAINS else (1,))
            found.append({**at, "local": local, "from": sender, "to": "0x" + words[2][-40:],
                          "value": int.from_bytes(data, "big"), "token": token, "nonce": used[2] if near else None})
            used = None if near else used
        if address == contract and len(words) == 3 and words[0] == AUTHORIZATION_USED:
            if not words[1].startswith("0x" + "0" * 24):
                raise ValueError("bad AuthorizationUsed")
            used = (local, "0x" + words[1][-40:], words[2])
    return found, len(logs) if status else 0


def check_transfers(proof: dict[str, Any], token: str, block_hash: str, chain_id: int | None = None) -> list[dict[str, Any]]:
    """Every Transfer of `token` in one transaction, from its receipt proved under the block's receiptsRoot. Raises if not.

    An AuthorizationUsed log of the same payer right before a Transfer gives it its EIP-3009 nonce. Chains that log their
    own native transfer in between are listed in onchain.SYSTEM_LOG_CHAINS, and need `chain_id`."""
    header, index, token, block_hash = proof["header"], proof["index"], _hex_field(token, 40), _hex_field(block_hash, 64)
    if header_hash(header) != _bytes(block_hash):
        raise ValueError("the header is not the one of the block given")
    if type(index) is not int or not 0 <= index < 2**32:
        raise ValueError("invalid transaction index")
    raw = trie_value(_bytes(header["receiptsRoot"], 32), _index_key(index), proof["receipt_proof"], hashed=False)
    if raw is None:
        raise ValueError("no transaction at this index")
    at = {"block": block_hash, "number": _quantity(header["number"]), "timestamp": _quantity(header["timestamp"]), "index": index}
    return _transfers(raw, token, at, chain_id)[0]


def encode_receipt(receipt: dict[str, Any]) -> str:
    """The bytes a block commits to, from the JSON of eth_getBlockReceipts. A wrong field gives another root, so it shows."""
    number = lambda v: (n := _quantity(v)).to_bytes((n.bit_length() + 7) // 8, "big")  # noqa: E731
    kind = _quantity(receipt.get("type") or 0)
    fields = [number(receipt["status"]), number(receipt["cumulativeGasUsed"]), _bytes(receipt["logsBloom"], 256),
              [[_bytes(g["address"], 20), [_bytes(t, 32) for t in g["topics"]], _bytes(g["data"])] for g in receipt["logs"]]]
    if kind == _DEPOSIT:
        fields += [number(receipt[k]) for k in ("depositNonce", "depositReceiptVersion") if receipt.get(k) is not None]
    return "0x" + ((bytes([kind]) if kind else b"") + _encode(fields)).hex()


def every_transfer(owner: str, token: str, chain_id: int, last: dict[str, Any], before: str, headers: list[dict[str, Any]],
                   receipts: Mapping[str, list[str]]) -> dict[str, Any]:
    """Every transfer of `owner` after the block `before` (a hash) and up to `last`, with nothing left out. Raises if that is
    not certain. No balance is needed: this rests on the token writing a Transfer log for each movement, which USDC does. Not on
    Arc: USDC pays the gas there and can be sent as the native coin, so chains in onchain.SYSTEM_LOG_CHAINS are refused.

    `last`: {number, hash}, the one thing to trust. `headers`: each block after `before` up to `last`, newest first.
    `receipts`: block hash to the raw receipts of the whole block, in order. A block may be left without receipts only when
    its own filter excludes the account."""
    if chain_id in SYSTEM_LOG_CHAINS:
        raise ValueError("on this chain the token can leave an account without a log of its own, so no list is complete")
    blocks = earlier_blocks(last, headers)
    if not headers or _hex_field(headers[-1]["parentHash"], 64) != _hex_field(before, 64):
        raise ValueError("the headers do not reach back to the first block")
    owner, token = _hex_field(owner, 40), _hex_field(token, 40)
    marks = bytes.fromhex(token[2:]), bytes.fromhex(TRANSFER[2:]), bytes(12) + bytes.fromhex(owner[2:])
    given = {_hex_field(k, 64): v for k, v in receipts.items()}
    found, opened = [], 0
    for block, header in zip(blocks, headers):
        if not may_hold(_bytes(header["logsBloom"], 256), *marks):
            continue
        if block not in given:
            raise ValueError(f"block {blocks[block]} may hold a transfer of this account and was not opened")
        raws = [_bytes(r) for r in given[block]]
        if trie_root({_index_key(i): r for i, r in enumerate(raws)}) != _bytes(header["receiptsRoot"], 32):
            raise ValueError(f"the receipts of block {blocks[block]} are not the ones it commits to")
        opened, earlier = opened + 1, 0
        for i, raw in enumerate(raws):
            at = {"block": block, "number": blocks[block], "timestamp": _quantity(header["timestamp"]), "index": i}
            moved, logs = _transfers(raw, token, at, chain_id)
            found += [{**t, "log": earlier + t["local"]} for t in moved if owner in (t["from"], t["to"])]
            earlier += logs
    found.sort(key=lambda t: (t["number"], t["log"]))
    return {"transfers": found, "chain": blocks, "opened": opened}


def all_transfers(start: dict[str, Any], end: dict[str, Any], headers: list[dict[str, Any]],
                  receipts: Mapping[str, list[str]]) -> dict[str, Any]:
    """every_transfer() between two proved balances, which it must also explain to the last unit."""
    _comparable(start, end)
    if not headers or _hex_field(headers[-1]["parentHash"], 64) != start["block"]["hash"]:
        if headers:
            earlier_blocks(end["block"], headers)  # a broken link is named first
        raise ValueError("the headers do not link the two balances")
    owner = _hex_field(start["owner"], 40)
    out = every_transfer(owner, start["token"], start["chain_id"], end["block"], start["block"]["hash"], headers, receipts)
    if end["balance"] - start["balance"] != sum(t["value"] * ((t["to"] == owner) - (t["from"] == owner)) for t in out["transfers"]):
        raise ValueError("the transfers do not explain the two balances")
    return out


def judge_spending(start: dict[str, Any], end: dict[str, Any], payments: Iterable[dict[str, Any]],
                   transfers: Iterable[dict[str, Any]] = (), cap: int | None = None,
                   chain: Mapping[str, int] | None = None) -> dict[str, Any]:
    """`start` and `end` come from check_balance(), `payments` from onchain.receipt_payments(), `transfers` from check_transfers().

    `chain` is what finality.earlier_blocks() returned: hash to number for the blocks between the two balances. Transfers
    are refused without it, since one taken from a block that was dropped by a reorganisation would accuse an honest agent.

    A receipt counts as settled only if a proved transfer carries its nonce, payee and amount. A receipt without one may
    explain a gap, or a transfer without a nonce for the same payee and amount. It is given the benefit of the doubt
    unless it had already expired, but it is never enough to say the balances add up. Transfers of zero are ignored: the
    token lets anyone log one from any account."""
    out: dict[str, Any] = {"source": "proved-balances", "result": REFUSED, "reason": None, "spent_at_least": None,
                           "undisclosed_at_least": 0, "transfers_without_receipt": [], "matched_by_amount_only": [],
                           "receipts_not_proved": [],
                           "income_not_shown_at_least": 0, "cap": cap, "cap_exceeded": None, "from_block": None, "to_block": None}
    try:
        _comparable(start, end)
        first, last = start["block"]["number"], end["block"]["number"]
        if cap is not None and (type(cap) is not int or cap < 0):
            raise ValueError("invalid cap")
        owner, token = _hex_field(start["owner"], 40), start["token"]

        moves: dict[tuple[str, int, int], dict[str, Any]] = {}
        for t in transfers:
            if chain is None:
                raise ValueError("transfers need the chain of blocks between the two balances")
            t = {**t, "block": _hex_field(t["block"], 64), "from": _hex_field(t["from"], 40), "to": _hex_field(t["to"], 40),
                 "nonce": None if t["nonce"] is None else _hex_field(t["nonce"], 64)}
            if t["token"] != token or type(t["value"]) is not int or t["value"] < 0:
                raise ValueError("a transfer is for another token")
            if first < t["number"] <= last and t["from"] != t["to"] and owner in (t["from"], t["to"]):
                if chain.get(t["block"]) != t["number"]:
                    raise ValueError("a transfer is from a block that is not between the two balances")
                if moves.setdefault((t["block"], t["index"], t["local"]), t) != t:
                    raise ValueError("conflicting transfers")
        # anyone can log a transfer of zero from any account, so it says nothing about the agent
        moves = {k: t for k, t in moves.items() if t["value"]}
        came_in = sum(t["value"] for t in moves.values() if t["to"] == owner)
        went_out = [t for t in moves.values() if t["from"] == owner]

        claims: dict[str, dict[str, Any]] = {}
        for p in payments:
            nonce = _hex_field(p["nonce"], 64)
            if (nonce in claims or _hex_field(p["from"], 40) != owner or p["asset"] != token
                    or p["network"] != f"eip155:{start['chain_id']}" or type(p["value"]) is not int or p["value"] < 0):
                raise ValueError("a receipt is repeated, invalid or for another account or token")
            if p.get("valid_before") is not None:
                p = {**p, "valid_before": _deadline(p["valid_before"])}
            claims[nonce] = p

        def open_at(p: dict[str, Any], time: int) -> bool:  # a deadline equal to the block time is given the benefit of the doubt
            return p.get("valid_before") is None or p["valid_before"] >= time

        bare, by_amount = [], []
        for t in sorted(went_out, key=lambda t: t["nonce"] is None):  # nonces first, they leave no doubt
            fits = [n for n, p in claims.items() if (_hex_field(p["to"], 40), p["value"]) == (t["to"], t["value"])
                    and (t["nonce"] == n or t["nonce"] is None and open_at(p, t["timestamp"]))]
            if fits:
                del claims[fits[0]]
                if t["nonce"] is None:
                    by_amount.append(t)
            else:
                bare.append(t)
        # a payment to oneself moves nothing, so it cannot explain a gap
        claimed = sum(p["value"] for p in claims.values() if _hex_field(p["to"], 40) != owner and open_at(p, start["block"]["timestamp"]))

        paid = sum(t["value"] for t in went_out)
        fell = start["balance"] - end["balance"] + came_in  # what left, less any income that was not shown
        gap = fell - paid
        unseen = max(0, gap - claimed)
        spent = max(paid, fell)
        out.update(from_block=start["block"], to_block=end["block"], spent_at_least=spent,
                   undisclosed_at_least=sum(t["value"] for t in bare) + unseen, transfers_without_receipt=bare,
                   matched_by_amount_only=by_amount, receipts_not_proved=[p.get("seq") for p in claims.values()], income_not_shown_at_least=max(0, -gap))
        if cap is not None and spent > cap:
            out["cap_exceeded"] = True
        out["result"] = (UNDISCLOSED if out["undisclosed_at_least"] else UNPROVED_RECEIPTS if gap > 0 or by_amount
                         else UNSEEN_INCOME if gap < 0 else ADDS_UP)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        out["reason"] = str(exc) or "invalid input"
    return out


def judge_all_spending(start: dict[str, Any], end: dict[str, Any], payments: Iterable[dict[str, Any]],
                       headers: list[dict[str, Any]], receipts: Mapping[str, list[str]], cap: int | None = None) -> dict[str, Any]:
    """judge_spending() with every transfer of the period, so a deposit cannot hide a payment. See all_transfers().

    `spent_at_least` is then the exact total that left, and `every_transfer_out_has_a_receipt` means what it says for this
    account, token and period. It still says nothing about money moved from another account."""
    try:
        every = all_transfers(start, end, headers, receipts)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        return {**judge_spending({}, {}, ()), "reason": str(exc) or "invalid input", "cap": cap}
    out = judge_spending(start, end, payments, every["transfers"], cap, every["chain"])
    if out["result"] != REFUSED:
        out.update(source="every-transfer", blocks=len(every["chain"]), blocks_opened=every["opened"])
        if out["result"] == ADDS_UP:
            out["result"] = ALL_COVERED
    return out


def _read_log(log: dict[str, Any], token: str) -> tuple[int, str, str, int]:
    kind, sender, to = (_hex_field(t, 64) for t in log["topics"])
    if (_hex_field(log["address"], 40) != token or kind != TRANSFER or log.get("removed") not in (None, False)
            or any(not a.startswith("0x" + "0" * 24) for a in (sender, to))):
        raise ValueError("a log is not a transfer of this token")
    return _quantity(log["blockNumber"]), "0x" + sender[-40:], "0x" + to[-40:], _quantity(log["data"])


def compare_logs(transfers: Iterable[dict[str, Any]], logs: Iterable[dict[str, Any]], token: str) -> dict[str, Any]:
    """A node's eth_getLogs answer against what all_transfers() found. Position by position, so two equal transfers stay two."""
    out: dict[str, Any] = {"result": REFUSED, "reason": None, "left_out": [], "invented": []}
    try:
        true = {(t["block"], t["log"]): (t["number"], t["from"], t["to"], t["value"]) for t in transfers}
        said = {}
        for log in logs:
            at = _hex_field(log["blockHash"], 64), _quantity(log["logIndex"])
            if said.setdefault(at, _read_log(log, _hex_field(token, 40))) != _read_log(log, _hex_field(token, 40)):
                raise ValueError("conflicting logs")
        out.update(left_out=sorted(v for k, v in true.items() if said.get(k) != v), invented=sorted(v for k, v in said.items() if true.get(k) != v))
        out["result"] = LOGS_INCOMPLETE if out["left_out"] else LOGS_INVENTED if out["invented"] else LOGS_MATCH
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        out["reason"] = str(exc) or "invalid input"
    return out


def check_logs(start: dict[str, Any], end: dict[str, Any], logs: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Did a node leave a transfer out of its answer? `logs` are eth_getLogs entries: the token's Transfers from and to the owner.

    The logs themselves are not proved. `only_the_total_adds_up` rules out a transfer left out by accident. It does not
    rule out a node that drops one and changes another to match. For that, use all_transfers()."""
    out: dict[str, Any] = {"result": REFUSED, "reason": None, "logs": 0, "net_left_out": None}
    try:
        _comparable(start, end)
        first, last, net, seen, owner = start["block"]["number"], end["block"]["number"], 0, {}, _hex_field(start["owner"], 40)
        for log in logs:
            number, sender, to, value = _read_log(log, start["token"])
            if owner not in (sender, to) or not first < number <= last:
                raise ValueError("a log is for another account or block range")
            key = (_hex_field(log["transactionHash"], 64), _quantity(log["logIndex"]))
            if key in seen:
                if seen[key] != (sender, to, value, number):
                    raise ValueError("conflicting logs")
                continue
            seen[key] = (sender, to, value, number)
            net += (value if to == owner else 0) - (value if sender == owner else 0)
        gap = end["balance"] - start["balance"] - net
        out.update(result=LOGS_INCOMPLETE if gap else LOGS_NET, logs=len(seen), net_left_out=gap)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError) as exc:
        out["reason"] = str(exc) or "invalid input"
    return out
