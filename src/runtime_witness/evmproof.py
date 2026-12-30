"""Merkle proofs of Ethereum state (EIP-1186, eth_getProof), checked offline with the standard library only.

Everything here answers one question: is this value in the state, or in the receipts, of the block with this hash?
Which block hash to trust is the caller's business. finality.py can derive one from Ethereum's own validators.
A check that fails raises. Nothing returns a value that was not proved."""

from __future__ import annotations

from typing import Any

from .keccak import keccak256
from .onchain import _hex_field, _quantity

_HEADER = [("parentHash", 32), ("sha3Uncles", 32), ("miner", 20), ("stateRoot", 32), ("transactionsRoot", 32),
           ("receiptsRoot", 32), ("logsBloom", 256), ("difficulty", 0), ("number", 0), ("gasLimit", 0),
           ("gasUsed", 0), ("timestamp", 0), ("extraData", None), ("mixHash", 32), ("nonce", 8)]
# Added by later forks, always in this order. A block with a field this list does not know hashes to something else, so
# it is refused. An extra JSON field that is not part of the block is ignored.
_HEADER_LATER = [("baseFeePerGas", 0), ("withdrawalsRoot", 32), ("blobGasUsed", 0), ("excessBlobGas", 0),
                 ("parentBeaconBlockRoot", 32), ("requestsHash", 32)]


# RLP

def _bytes(value: Any, size: int | None = None) -> bytes:
    if not isinstance(value, str) or not value.startswith("0x") or len(value) % 2:
        raise ValueError("not a hex byte string")
    raw = bytes.fromhex(value[2:])
    if len(raw) * 2 != len(value) - 2 or size is not None and len(raw) != size:
        raise ValueError("hex value has the wrong length")
    return raw


def _encode(item: bytes | list[Any]) -> bytes:
    if isinstance(item, bytes):
        if len(item) == 1 and item[0] < 0x80:
            return item
        body, base = item, 0x80
    else:
        body, base = b"".join(_encode(i) for i in item), 0xC0
    if len(body) < 56:
        return bytes([base + len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(size)]) + size + body


def _decode_at(raw: bytes, at: int, depth: int = 0) -> tuple[Any, int]:
    if at >= len(raw) or depth > 20:
        raise ValueError("bad RLP")
    first = raw[at]
    if first < 0x80:
        return raw[at:at + 1], at + 1
    base = 0x80 if first < 0xC0 else 0xC0
    size, at = first - base, at + 1
    if size > 55:
        width = size - 55
        size, at = int.from_bytes(raw[at:at + width], "big"), at + width
    end = at + size
    if end > len(raw):
        raise ValueError("bad RLP")
    if base == 0x80:
        return raw[at:end], end
    items = []
    while at < end:
        item, at = _decode_at(raw, at, depth + 1)
        items.append(item)
    if at != end:
        raise ValueError("bad RLP")
    return items, end


def _decode(raw: bytes) -> Any:
    item, end = _decode_at(raw, 0)
    # one value has one encoding: re-encoding also refuses non-minimal lengths and trailing bytes
    if end != len(raw) or _encode(item) != raw:
        raise ValueError("bad RLP")
    return item


# Merkle Patricia trie

EMPTY_ROOT = keccak256(b"\x80")


def _path(encoded: Any) -> tuple[list[int], bool]:
    if not isinstance(encoded, bytes) or not encoded:
        raise ValueError("bad trie path")
    nibbles = [n for b in encoded for n in (b >> 4, b & 15)]
    flag = nibbles[0]
    if flag > 3 or not flag & 1 and nibbles[1]:
        raise ValueError("bad trie path")
    return nibbles[1 if flag & 1 else 2:], bool(flag & 2)


def trie_value(root: bytes, key: bytes, proof: list[Any], hashed: bool = True) -> bytes | None:
    """The value under `key`, or None when the proof shows there is none. Anything short of that raises.

    State and storage tries hash their keys. Transaction and receipt tries do not (`hashed=False`)."""
    if not isinstance(proof, list):
        raise ValueError("proof is not a list")
    nodes = [_bytes(n) for n in proof]
    if root == EMPTY_ROOT:
        if nodes not in ([], [b"\x80"]):
            raise ValueError("nodes given for an empty trie")
        return None
    nibbles = [n for b in (keccak256(key) if hashed else key) for n in (b >> 4, b & 15)]
    ref: Any = root
    while True:
        if isinstance(ref, bytes):
            if len(ref) != 32 or not nodes or keccak256(nodes[0]) != ref:
                raise ValueError("a trie node does not hash to its parent's reference")
            node = _decode(nodes.pop(0))
        else:
            node = ref  # nodes under 32 bytes sit inside their parent
        if not isinstance(node, list) or len(node) not in (2, 17):
            raise ValueError("bad trie node")
        if len(node) == 17:
            if not nibbles:
                if hashed:
                    raise ValueError("bad trie depth")
                value = node[16] if isinstance(node[16], bytes) and node[16] else None
                break
            ref = node[nibbles.pop(0)]
            if ref == b"":
                value = None
                break
            continue
        path, leaf = _path(node[0])
        if leaf:
            value = node[1] if path == nibbles else None
            if value is not None and (not isinstance(value, bytes) or not value):
                raise ValueError("bad trie value")
            break
        if not path or nibbles[:len(path)] != path:
            if not path:
                raise ValueError("bad trie path")
            value = None
            break
        nibbles, ref = nibbles[len(path):], node[1]
    if nodes:
        raise ValueError("unused trie nodes")
    return value


def trie_root(items: dict[bytes, bytes]) -> bytes:
    """The root of the trie that holds exactly these keys and values. Keys are used as they are, as in a receipts trie."""
    def node(left: list[tuple[list[int], bytes]], depth: int) -> Any:
        if len(left) == 1:
            return [_pack(left[0][0][depth:], True), left[0][1]]
        first, last = left[0][0], left[-1][0]
        same = depth
        while same < min(len(first), len(last)) and first[same] == last[same]:
            same += 1  # sorted, so what the first and the last share, all of them share
        if same > depth:
            return [_pack(first[depth:same], False), ref(left, same)]
        value = left.pop(0)[1] if len(first) == depth else b""
        return [ref([i for i in left if i[0][depth] == n], depth + 1) for n in range(16)] + [value]

    def ref(left: list[tuple[list[int], bytes]], depth: int) -> Any:
        if not left:
            return b""
        built = node(left, depth)
        raw = _encode(built)
        return built if len(raw) < 32 else keccak256(raw)

    if not items:
        return EMPTY_ROOT
    return keccak256(_encode(node(sorted(([n for b in k for n in (b >> 4, b & 15)], v) for k, v in items.items()), 0)))


def _pack(nibbles: list[int], leaf: bool) -> bytes:
    odd = len(nibbles) & 1
    whole = [2 * leaf + odd] + ([] if odd else [0]) + nibbles
    return bytes(whole[i] << 4 | whole[i + 1] for i in range(0, len(whole), 2))


def may_hold(bloom: bytes, *items: bytes) -> bool:
    """False means none of the block's logs holds all of these addresses and topics. True only means one might."""
    if len(bloom) != 256:
        raise ValueError("a logs filter has 256 bytes")
    bits = int.from_bytes(bloom, "big")
    return all(bits >> (int.from_bytes(h[i:i + 2], "big") & 2047) & 1 for h in map(keccak256, items) for i in (0, 2, 4))


# headers, accounts, storage

def header_hash(header: dict[str, Any]) -> bytes:
    fields: list[Any] = []
    later = [f for f in _HEADER_LATER if header.get(f[0]) is not None]
    if later != _HEADER_LATER[:len(later)]:
        raise ValueError("header fields are not from one fork")
    for name, size in _HEADER + later:
        if size == 0:
            n = _quantity(header[name])
            fields.append(n.to_bytes((n.bit_length() + 7) // 8, "big"))
        else:
            fields.append(_bytes(header[name], size))
    return keccak256(_encode(fields))


def _account(state_root: bytes, address: str, proof: Any) -> tuple[bytes, bytes]:
    """(storage root, code hash) of an account, proved under the state root."""
    raw = trie_value(state_root, bytes.fromhex(address[2:]), proof)
    if raw is None:
        raise ValueError("no such account in this state")
    account = _decode(raw)
    if not isinstance(account, list) or len(account) != 4 or len(account[2]) != 32 or len(account[3]) != 32:
        raise ValueError("bad account")
    return account[2], account[3]


def _word(storage_root: bytes, slot: bytes, proof: Any) -> int:
    raw = trie_value(storage_root, slot, proof)
    if raw is None:
        return 0
    value = _decode(raw)
    if not isinstance(value, bytes) or not 0 < len(value) <= 32 or value[0] == 0:
        raise ValueError("bad storage value")
    return int.from_bytes(value, "big")


def token_storage(proof: dict[str, Any], profile: dict[str, Any], block_hash: str) -> tuple[bytes, dict[str, Any]]:
    """The token's storage root in the block with this hash, once its code is the code named in the profile."""
    token = _hex_field(profile["token"], 40)
    header = proof["header"]
    if header_hash(header) != _bytes(_hex_field(block_hash, 64)):
        raise ValueError("the header is not the one of the final block given")
    state_root = _bytes(header["stateRoot"], 32)
    storage, code = _account(state_root, token, proof["token_proof"])
    if code != _bytes(profile["token_code_hash"], 32):
        raise ValueError("the token runs other code than the profile")
    if profile.get("implementation") is not None:
        implementation = _hex_field(profile["implementation"], 40)
        slot = _bytes(profile["implementation_slot"], 32)
        if _word(storage, slot, proof["implementation_slot_proof"]) != int(implementation, 16):
            raise ValueError("the proxy points at another implementation than the profile")
        if _account(state_root, implementation, proof["implementation_proof"])[1] != _bytes(profile["implementation_code_hash"], 32):
            raise ValueError("the implementation runs other code than the profile")
    return storage, {"number": _quantity(header["number"]), "hash": _hex_field(block_hash, 64),
                     "timestamp": _quantity(header["timestamp"])}


def mapping_slot(slot: Any) -> int:
    if type(slot) is not int or not 0 <= slot < 2**256:
        raise ValueError("invalid storage slot in the profile")
    return slot
