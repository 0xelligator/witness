"""Which Base block is settled? Read from Ethereum, not asked to a Base node.

Base writes checkpoints on Ethereum. Each one is a small contract, made by Base's factory, whose own code holds the output
roots of 20 Base blocks. An output root commits to a Base block hash. So one Ethereum block hash, which finality.py gets from
the validators' signatures, leads to a Base block hash, and the parent links lead from there to any earlier block.

What the caller still has to trust, on top of the Ethereum block:
- Base's own proof system. A checkpoint counts once Base's contracts settled it as valid. In December 2026 one proof from
  secure hardware is enough when nobody disproves it for five days. This module does not run the Base chain again;
- the profile: the addresses and the code of Base's contracts. After an upgrade by Base the profile no longer matches and
  the answer is a refusal, until someone reads the new code. Base can also pause its bridge for a while, which this does not read.

Limits: a block is only covered days after it was made. Before that, its hash rests on the nodes that give it.
"""

from __future__ import annotations

from typing import Any

from .evmproof import _account, _bytes, _word, header_hash
from .finality import _fields
from .keccak import keccak256
from .onchain import _hex_field, _quantity

# Read on 29 December 2026. Addresses from docs.base.org, storage layout from github.com/base/contracts (snapshots/storageLayout).
BASE_MAINNET = {
    "factory": "0x43edb88c4b80fdd2adff2412a7bebf9df42cb40e",
    "factory_implementation": "0x94eab8f73fd83407d26c006d159923760d483029",
    "registry": "0x909f6cf47ed12f010a796527f562bfc26c7f4e72",
    "registry_implementation": "0x4483f964f6711cb55f633820ed174e780369b99d",
    "proxy_code_hash": "0xfa8c9db6c6cab7108dea276f4cd09d575674eb0852c0fa3187e59e98ef977998",
    "game_type": 621,
    "finality_delay": 0,  # seconds after a checkpoint is settled, fixed in the registry's code
    "game_code_size": 876,
    # What a checkpoint's code starts with: a clone that hands every call to AggregateVerifier at 0xc08b8ffa...5a70.
    "game_code": "0x36602c57343d527f9e4ac34f21c619cefc926c8bd93b54bf5a39c7ab2127a895af1cc0691d7e3dff593da1005b363d3d373d3d3d3d61030a8060"
                 "62363936013d73c08b8ffaf04abb1d7013b74a0e57eccbd7fa5a705af43d3d93803e606057fd5bf3",
}
IMPLEMENTATION = 0x360894A13BA1A3210667C828492DB98DCA3E2076CC3735A920A3CA505D382BBC  # EIP-1967
_GAMES, _BLACKLIST = 103, 5  # mappings: DisputeGameFactory._disputeGames, AnchorStateRegistry.disputeGameBlacklist
_FACTORY, _RULES = 1, 6  # AnchorStateRegistry: the factory, then the retirement time next to the type accepted for new checkpoints
_VALID = 2  # GameStatus.DEFENDER_WINS


def _slot(n: int) -> bytes:
    return n.to_bytes(32, "big")


def _entry(key: bytes, mapping: int) -> bytes:
    return keccak256(key.rjust(32, b"\0") + _slot(mapping))


def game_slots(game: str, code: str, profile: dict[str, Any] = BASE_MAINNET) -> dict[str, list[str]]:
    """The storage slots to ask a node for: {"factory": [...], "registry": [...], "game": [...]}, in the order `settled` reads."""
    where = _bytes(_hex_field(game, 40))
    return {name: ["0x" + s.hex() for s in slots] for name, slots in {
        "factory": [_slot(IMPLEMENTATION), _entry(_read(code, profile)["id"], _GAMES)],
        "registry": [_slot(IMPLEMENTATION), _slot(_FACTORY), _slot(_RULES), _entry(where, _BLACKLIST)],
        "game": [_slot(0)]}.items()}


def _read(code: Any, profile: dict[str, Any]) -> dict[str, Any]:
    """The parts of a checkpoint that are written in its own code."""
    raw, start = _bytes(code), _bytes(profile["game_code"])
    rest = raw[len(start):-2]  # creator, root, Ethereum block, then the extra data. The last two bytes count them all
    extra = rest[84:]
    if len(raw) != profile["game_code_size"] or raw[:len(start)] != start or raw[-2:] != (len(rest) + 2).to_bytes(2, "big"):
        raise ValueError("this is not the code of a Base checkpoint")
    root, roots = rest[20:52], [extra[i:i + 32] for i in range(52, len(extra), 32)]
    packed = _slot(profile["game_type"]) + root + _slot(96) + _slot(len(extra)) + extra + bytes(-len(extra) % 32)
    return {"id": keccak256(packed), "roots": roots, "number": int.from_bytes(extra[:32], "big")}


def settled(ethereum: dict[str, Any], proof: dict[str, Any], profile: dict[str, Any] = BASE_MAINNET) -> dict[str, Any]:
    """The Base block that Ethereum vouches for: {hash, number, checkpoint, settled_at}. Raises ValueError when anything is missing.

    `ethereum`: {hash, number} of a final Ethereum block, from finality.finalized_block(). `proof`: `header` (that block),
    `game` (address, code, account_proof, slot_proofs), `factory` and `registry` (account_proof, slot_proofs in the order of
    game_slots()), and `block`, the header of a Base block whose output root is in the checkpoint."""
    try:
        return _settled(ethereum, proof, profile)
    except (TypeError, KeyError, AttributeError, IndexError, OverflowError) as exc:
        raise ValueError("the proof is not built as it should be") from exc


def _settled(ethereum: dict[str, Any], proof: dict[str, Any], profile: dict[str, Any]) -> dict[str, Any]:
    header = _fields(proof["header"])
    if header_hash(header) != _bytes(_hex_field(ethereum["hash"], 64)) or _quantity(header["number"]) != ethereum["number"]:
        raise ValueError("the header is not the one of the Ethereum block given")
    state = _bytes(header["stateRoot"], 32)
    game, code = _hex_field(proof["game"]["address"], 40), proof["game"]["code"]
    made, slots = _read(code, profile), game_slots(game, code, profile)

    def words(name: str, address: str, code_hash: bytes) -> list[int]:
        storage, runs = _account(state, address, proof[name]["account_proof"])
        if runs != code_hash:
            raise ValueError(f"the {name} runs other code than expected")
        if len(proof[name]["slot_proofs"]) != len(slots[name]):
            raise ValueError(f"the {name} proof does not cover every slot")
        return [_word(storage, _bytes(s, 32), p) for s, p in zip(slots[name], proof[name]["slot_proofs"])]

    proxy, factory = _bytes(profile["proxy_code_hash"], 32), _hex_field(profile["factory"], 40)
    runs, entry = words("factory", factory, proxy)
    rules_run, asks, rules, banned = words("registry", _hex_field(profile["registry"], 40), proxy)
    state_of_game, = words("game", game, keccak256(_bytes(code)))
    if (runs, rules_run) != (int(profile["factory_implementation"], 16), int(profile["registry_implementation"], 16)):
        raise ValueError("Base changed its contracts since this profile was read")
    if asks != int(factory, 16):
        raise ValueError("Base's registry follows another factory")
    created, resolved, status = (state_of_game >> at & 2**64 - 1 for at in (0, 64, 128))
    if entry != profile["game_type"] << 224 | created << 160 | int(game, 16):
        raise ValueError("Base's factory did not make this checkpoint")
    status, respected = status & 255, state_of_game >> 144 & 255
    if status != _VALID or not created <= resolved < _quantity(header["timestamp"]) - profile["finality_delay"]:
        raise ValueError("this checkpoint is not settled as valid")
    if banned or not respected or created <= rules >> 32 & 2**64 - 1:
        raise ValueError("Base withdrew this checkpoint")

    block = _fields(proof["block"])
    found = header_hash(block)
    if keccak256(bytes(32) + _bytes(block["stateRoot"], 32) + _bytes(block["withdrawalsRoot"], 32) + found) not in made["roots"]:
        raise ValueError("this Base block is not in the checkpoint")
    return {"hash": "0x" + found.hex(), "number": _quantity(block["number"]), "checkpoint": game, "settled_at": resolved}
