"""One file: what an agent says it paid, and the blocks that show what it paid. Checked offline. Draft format.

A signature shows who wrote a receipt. It says nothing about the receipts nobody shows. Here the agent's signed receipts are
put next to every USDC transfer its account made between two blocks, found in the blocks themselves (balances.every_transfer).
A receipt that is left out, changed, repeated or made up has nowhere to hide, whoever holds the signing key.

The reader brings the trust, never the file: the account, the token, the first and last block, the hash of the last block and
the key of the agent. Finding that hash is the reader's own work: ask several nodes, or an explorer. For Base blocks that are a
few days old, a file may carry the way there from Ethereum. The reader then brings `ethereum_root` instead, one finalized beacon
block hash, and base_finality.py says what that rests on.

What this does not show: other accounts, tokens and chains; why money moved; whether what was bought was any good."""

from __future__ import annotations

import json
import re
import zlib
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .balances import every_transfer
from .canonical import canonical_json, sign_ed25519, verify_ed25519
from .evmproof import _HEADER, _HEADER_LATER, _bytes, _decode, header_hash
from .finality import earlier_blocks, finalized_block
from .onchain import _hex_field

FORMAT = "witness-evidence-draft-1"
PAYMENT_SCHEMA = "runtime-witness.payment.v1"
MATCH = "every_payment_has_a_receipt"
DIFFER = "the_receipts_do_not_match"
MAX_BYTES = 64 * 1024 * 1024
MAX_RECEIPTS = 1000
MAX_DEPTH = 64
CLOCK = 3600  # a receipt states its time by the agent's clock, the block by its own: an hour apart at most


def sign_payment(key: Ed25519PrivateKey, *, network: str, asset: str, payer: str, to: str, nonce: str, value: int, paid_at: int) -> dict[str, Any]:
    core = {"schema": PAYMENT_SCHEMA, "network": network, "asset": asset, "from": payer, "to": to, "nonce": nonce, "value": value, "paid_at": paid_at}
    return {**core, "signature": sign_ed25519(key, canonical_json(core))}


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("the file states the same thing twice")
    return out


def _whole(text: str) -> int:
    if len(text) > 17 or abs(int(text)) >= 2**53:
        raise ValueError("a number is too large to be read the same way everywhere")
    return int(text)


def _refuse(text: str) -> Any:
    raise ValueError(f"{text[:20]} is not a whole number")


_MARKS = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"?|[\[\]{}]', re.DOTALL)  # texts whole, closed or not, so no bracket inside one counts


def _shallow(text: str) -> None:
    """Refuse containers inside containers without end, before the reader meets them: some versions of Python crash on it."""
    depth = 0
    for mark in _MARKS.finditer(text):
        c = mark.group()[0]
        depth += (c in "[{") - (c in "]}")
        if depth > MAX_DEPTH + 1:  # the file itself is the first
            raise ValueError("the file is nested too deep")


def _characters(file: Any) -> None:
    """Refuse text that holds half a character: other programs cannot sign it or write it back."""
    level = [file]
    while level:
        inside: list[Any] = []
        for item in level:
            if isinstance(item, str):
                item.encode("utf-8")  # raises UnicodeEncodeError, a ValueError, on half a character
            elif isinstance(item, dict):
                inside += [*item, *item.values()]
            elif isinstance(item, list):
                inside += item
        level = inside


def load(raw: bytes) -> dict[str, Any]:
    """A file, compressed or not. What two programs could read in two ways is refused."""
    if raw[:2] == b"\x1f\x8b":
        unzip = zlib.decompressobj(31)
        try:
            raw = unzip.decompress(raw, MAX_BYTES + 1)
        except zlib.error as exc:
            raise ValueError("the file is damaged") from exc
        if len(raw) <= MAX_BYTES and (not unzip.eof or unzip.unused_data):
            raise ValueError("the file is damaged")
    if len(raw) > MAX_BYTES:
        raise ValueError("the file is too large")
    text = raw.decode("utf-8")
    _shallow(text)
    file = json.loads(text, object_pairs_hook=_once, parse_int=_whole, parse_float=_refuse, parse_constant=_refuse)
    _characters(file)
    if not isinstance(file, dict) or file.get("format") != FORMAT or not isinstance(file.get("headers"), list) \
            or not isinstance(file.get("receipts"), dict) or not isinstance(file.get("agent_receipts"), list) or len(file["agent_receipts"]) > MAX_RECEIPTS:
        raise ValueError("not a witness evidence file")
    return file


def _header(raw: Any) -> dict[str, Any]:
    fields = _decode(_bytes(raw))
    names = _HEADER + _HEADER_LATER
    if not isinstance(fields, list) or not len(_HEADER) <= len(fields) <= len(names) or any(isinstance(f, list) for f in fields):
        raise ValueError("bad block header")
    return {name: "0x" + (f.hex() or "0") if size == 0 else "0x" + f.hex() for (name, size), f in zip(names, fields)}


def base_block_hash(path: Mapping[str, Any], number: int, ethereum_root: str) -> str:
    """The hash of a Base block, from a finalized beacon block of Ethereum. `path`: bootstrap, update, proof (without its Base
    block) and headers, the Base blocks from the one in the checkpoint down to `number` + 1, newest first."""
    from .base_finality import settled

    headers = [_header(h) for h in path["headers"]]
    if not headers:
        raise ValueError("the way from the checkpoint is missing")
    top = settled(finalized_block(ethereum_root, path["bootstrap"], path["update"]), {**path["proof"], "block": headers[0]})
    if top["number"] - len(headers) != number:
        raise ValueError("the checkpoint does not lead to the last block")
    earlier_blocks(top, headers)
    return headers[-1]["parentHash"]


def check(file: Mapping[str, Any], trust: Mapping[str, Any]) -> dict[str, Any]:
    """`file` comes from load(). `trust`: account, token, chain_id, first and last (block numbers), agent_key
    (Ed25519PublicKey), and last_hash or, on Base, ethereum_root. Raises ValueError when the blocks do not settle the question, so a result is never drawn from part of them."""
    try:
        return _check(file, trust)
    except (TypeError, KeyError, AttributeError, IndexError) as exc:
        raise ValueError("the file is not built as it should be") from exc


def _check(file: Mapping[str, Any], trust: Mapping[str, Any]) -> dict[str, Any]:
    # A wrong question must stop here. Further down it would look like the agent's fault.
    if type(trust["chain_id"]) is not int or trust["chain_id"] <= 0:
        raise ValueError("chain_id must be a positive whole number, such as 8453")
    if not isinstance(file["agent_receipts"], list):
        raise ValueError("agent_receipts must be a list")
    account, token, network = _hex_field(trust["account"], 40), _hex_field(trust["token"], 40), f"eip155:{trust['chain_id']}"
    key = trust["agent_key"]
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("agent_key must be an Ed25519PublicKey")
    if ("last_hash" in trust) == ("ethereum_root" in trust) or "ethereum_root" in trust and trust["chain_id"] != 8453:
        raise ValueError("give last_hash, or for Base ethereum_root, and not both")
    last_hash = trust["last_hash"] if "last_hash" in trust else base_block_hash(file["from_ethereum"], trust["last"], trust["ethereum_root"])
    headers = [_header(h) for h in file["headers"]]
    if len(headers) != trust["last"] - trust["first"] + 1:
        raise ValueError("a block is missing")
    inside = {str(n) for n in range(trust["first"], trust["last"] + 1)}  # written one way only, other keys are ignored
    receipts = {"0x" + header_hash(headers[trust["last"] - int(n)]).hex(): r for n, r in file["receipts"].items()
                if n in inside}
    found = every_transfer(account, token, trust["chain_id"], {"number": trust["last"], "hash": _hex_field(last_hash, 64)},
                           headers[-1]["parentHash"], headers, receipts)
    paid = [t for t in found["transfers"] if t["from"] == account != t["to"] and t["value"]]
    out: dict[str, Any] = {"result": None, "payments": len(paid), "receipts": len(file["agent_receipts"]), "blocks": len(headers), "opened": found["opened"],
                           "missing": [], "changed": [], "repeated": [], "invented": [], "unsigned": []}
    said: dict[str, dict[str, Any]] = {}
    by_nonce = {t["nonce"]: t for t in paid if t["nonce"]}
    for i, r in enumerate(file["agent_receipts"]):
        try:
            core = {k: v for k, v in r.items() if k != "signature"}
            if core["schema"] != PAYMENT_SCHEMA or not verify_ed25519(key, canonical_json(core), r["signature"]):
                raise ValueError("not signed by this agent")
            nonce, to = _hex_field(core["nonce"], 64), _hex_field(core["to"], 40)
            if (_hex_field(core["from"], 40), _hex_field(core["asset"], 40), core["network"]) != (account, token, network) \
                    or type(core["value"]) is not int or type(core["paid_at"]) is not int:
                raise ValueError("it is about another account, token or chain")
        except (ValueError, KeyError, TypeError, AttributeError):
            out["unsigned"].append(i)
            continue
        if nonce in said:
            out["repeated"].append(nonce)
            continue
        said[nonce] = core
        real = by_nonce.get(nonce)
        if real is None:
            out["invented"].append(nonce)
        elif (real["value"], real["to"]) != (core["value"], to) or abs(core["paid_at"] - real["timestamp"]) > CLOCK:
            out["changed"].append({"nonce": nonce, "said": {"value": core["value"], "to": to, "at": core["paid_at"]},
                                   "paid": {"value": real["value"], "to": real["to"], "at": real["timestamp"]}, "block": real["number"]})
    out["missing"] = [{k: t[k] for k in ("nonce", "to", "value", "number", "timestamp")} for t in paid if t["nonce"] not in said]
    out["result"] = DIFFER if any(out[k] for k in ("missing", "changed", "repeated", "invented", "unsigned")) else MATCH
    return out
