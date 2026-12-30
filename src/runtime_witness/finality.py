"""Which block is final? Asked to Ethereum's validators, not to a node.

evmproof.py proves a value under a block hash. This module gets that hash from the signatures of the sync committee,
512 validators drawn by Ethereum that sign what they see as the head and the last finalized block (a light client).
The files come from any beacon node (light_client/bootstrap and light_client/finality_update) and are checked offline.

What the caller still has to trust:
- `root`, the hash of one finalized beacon block, obtained from a source of its own choosing;
- that at least a third of that committee is honest. Two thirds must have signed. Committee members are not slashed
  for signing a false header.

Limits: one committee period (about 27 hours), Electra and Fulu headers, no committee hand-over, no freshness.
BLS signatures are not post-quantum. Needs py_ecc, the [finality] extra.
"""

from __future__ import annotations

import hashlib
from typing import Any

from .evmproof import _account, _bytes, _HEADER, _HEADER_LATER, _word, header_hash
from .onchain import _hex_field, _quantity

MAINNET = "4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95"  # genesis validators root
FORKS = {"electra": "05000000", "fulu": "06000000"}
_COMMITTEE, _FINALIZED, _EXECUTION = 86, 169, 25  # positions in the SSZ trees since Electra
_PERIOD = 8192  # slots

HISTORY = "0x0000f90827f1c53a10cb7a02335b175320002935"  # EIP-2935: the chain keeps its last 8191 block hashes in state
_WINDOW = 8191


# SSZ, only what these three trees need

def _h(raw: bytes) -> bytes:
    return hashlib.sha256(raw).digest()


def _uint(value: Any, size: int = 8) -> bytes:
    if isinstance(value, str) and value.isascii() and value.isdigit():
        value = int(value)
    if type(value) is not int or value < 0:
        raise ValueError("invalid number")
    return value.to_bytes(size, "little").ljust(32, b"\0")


def _root(leaves: list[bytes]) -> bytes:
    row = leaves + [bytes(32)] * ((1 << (len(leaves) - 1).bit_length()) - len(leaves))
    while len(row) > 1:
        row = [_h(a + b) for a, b in zip(row[::2], row[1::2])]
    return row[0]


def _vector(raw: bytes) -> bytes:
    return _root([raw[i:i + 32].ljust(32, b"\0") for i in range(0, len(raw), 32)])


def _beacon(b: dict[str, Any]) -> bytes:
    return _root([_uint(b["slot"]), _uint(b["proposer_index"])] + [_bytes(b[k], 32) for k in ("parent_root", "state_root", "body_root")])


def _payload(e: dict[str, Any]) -> bytes:
    extra = _bytes(e["extra_data"])
    if len(extra) > 32:
        raise ValueError("extra_data too long")
    return _root([_bytes(e["parent_hash"], 32), _vector(_bytes(e["fee_recipient"], 20)), _bytes(e["state_root"], 32),
                  _bytes(e["receipts_root"], 32), _vector(_bytes(e["logs_bloom"], 256)), _bytes(e["prev_randao"], 32)]
                 + [_uint(e[k]) for k in ("block_number", "gas_limit", "gas_used", "timestamp")]
                 + [_h(extra.ljust(32, b"\0") + _uint(len(extra))), _uint(e["base_fee_per_gas"], 32), _bytes(e["block_hash"], 32),
                    _bytes(e["transactions_root"], 32), _bytes(e["withdrawals_root"], 32), _uint(e["blob_gas_used"]),
                    _uint(e["excess_blob_gas"])])


def _under(leaf: bytes, path: Any, position: int, root: bytes, what: str) -> None:
    if not isinstance(path, list) or len(path) != position.bit_length() - 1:
        raise ValueError(what + " proof has the wrong length")
    for sibling in path:
        leaf = _h(_bytes(sibling, 32) + leaf if position & 1 else leaf + _bytes(sibling, 32))
        position >>= 1
    if leaf != root:
        raise ValueError(what + " is not proved")


def finalized_block(root: str, bootstrap: dict[str, Any], update: dict[str, Any], fork: str = "fulu",
                    genesis_validators_root: str = MAINNET) -> dict[str, Any]:
    """The last finalized execution block that the committee signed, or an error. `root` is the caller's own checkpoint."""
    from py_ecc.bls import G2ProofOfPossession as BLS

    start = bootstrap["header"]["beacon"]
    if _beacon(start) != _bytes(_hex_field(root, 64)):
        raise ValueError("the bootstrap is not for the checkpoint given")
    committee = bootstrap["current_sync_committee"]
    keys = [_bytes(k, 48) for k in committee["pubkeys"]]
    if len(keys) != 512:
        raise ValueError("a sync committee has 512 members")
    _under(_h(_root([_vector(k) for k in keys]) + _vector(_bytes(committee["aggregate_pubkey"], 48))),
           bootstrap["current_sync_committee_branch"], _COMMITTEE, _bytes(start["state_root"], 32), "the committee")

    signed, final = update["attested_header"]["beacon"], update["finalized_header"]["beacon"]
    slots = (start["slot"], final["slot"], signed["slot"], update["signature_slot"])
    first, last, seen, when = (int.from_bytes(_uint(s)[:8], "little") for s in slots)  # signature_slot itself is not signed
    if not first <= last <= seen < when or when // _PERIOD != first // _PERIOD:
        raise ValueError("the update is out of order or from another committee period")
    _under(_beacon(final), update["finality_branch"], _FINALIZED, _bytes(signed["state_root"], 32), "the finalized header")
    block = update["finalized_header"]["execution"]
    _under(_payload(block), update["finalized_header"]["execution_branch"], _EXECUTION, _bytes(final["body_root"], 32), "the block")

    aggregate = update["sync_aggregate"]
    bits = int.from_bytes(_bytes(aggregate["sync_committee_bits"], 64), "little")
    voters = [k for i, k in enumerate(keys) if bits >> i & 1]
    if 3 * len(voters) < 2 * len(keys):
        raise ValueError("less than two thirds of the committee signed")
    domain = bytes.fromhex("07000000") + _h(bytes.fromhex(FORKS[fork]) + bytes(28) + bytes.fromhex(genesis_validators_root))[:28]
    if not BLS.FastAggregateVerify(voters, _h(_beacon(signed) + domain), _bytes(aggregate["sync_committee_signature"], 96)):
        raise ValueError("the committee's signature does not verify")
    return {"hash": _hex_field(block["block_hash"], 64), "number": int(block["block_number"]), "signers": len(voters)}


def _fields(header: dict[str, Any]) -> dict[str, Any]:
    return {k: header[k] for k, _ in _HEADER + _HEADER_LATER if header.get(k) is not None}


def earlier_blocks(final: dict[str, Any], headers: list[dict[str, Any]]) -> dict[str, int]:
    """{hash: number} for the final block and each parent, from headers given newest first."""
    want, number, out = final["hash"], final["number"], {}
    for header in headers:
        if "0x" + header_hash(_fields(header)).hex() != want or _quantity(header["number"]) != number:
            raise ValueError("a header does not link to the final block")
        out[want] = number
        want, number = _hex_field(header["parentHash"], 64), number - 1
    return out


def hash_from_history(header: dict[str, Any], block_hash: str, number: int, account_proof: list[Any], slot_proof: list[Any]) -> str:
    """The hash of an earlier block, read from the state of a trusted later one (EIP-2935). Reaches 8191 blocks back."""
    if header_hash(_fields(header)) != _bytes(_hex_field(block_hash, 64)):
        raise ValueError("the header is not the one of the block given")
    at = _quantity(header["number"])
    if type(number) is not int or not max(0, at - _WINDOW) <= number < at:
        raise ValueError("that block is outside the history kept on chain")
    storage, _ = _account(_bytes(header["stateRoot"], 32), HISTORY, account_proof)
    word = _word(storage, (number % _WINDOW).to_bytes(32, "big"), slot_proof)
    if not word:
        raise ValueError("no hash kept for that block")
    return "0x" + word.to_bytes(32, "big").hex()
