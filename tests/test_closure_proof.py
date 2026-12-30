"""Storage proofs for EIP-3009: replayed offline from the real token code, then attacked."""

import copy
import json
import random
from pathlib import Path

import pytest

from runtime_witness.closure import EXPIRED, OPEN
from runtime_witness.closure_proof import (EMPTY_ROOT, SET, _decode, _encode, check_proof, header_hash, trie_value)
from runtime_witness.keccak import keccak256
from runtime_witness.onchain import REFUSED

DATA = json.loads((Path(__file__).parent / "data" / "eip3009_storage_proofs.json").read_text())
PROFILE = DATA["profile"]
CASES = {c["name"]: c for c in DATA["cases"]}
EXPIRED_CASE, SETTLED = CASES["never sent, after the deadline"], CASES["settled"]
PROOFS = ["token_proof", "state_proof", "implementation_slot_proof", "implementation_proof"]


def run(case, proof=None, profile=None, payment=None, block=None):
    return check_proof(payment or case["payment"], proof or case["proof"], profile or PROFILE, block or case["final_block_hash"])


def test_keccak_known_answers():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    ref = pytest.importorskip("Crypto.Hash.keccak")
    for n in range(300):
        assert keccak256(b"\xa5" * n) == ref.new(digest_bits=256, data=b"\xa5" * n).digest()


def test_header_hash_of_the_ethereum_genesis_block():
    zero = "0x" + "00" * 32
    genesis = {"parentHash": zero, "sha3Uncles": "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347",
               "miner": "0x" + "00" * 20, "stateRoot": "0xd7f8974fb5ac78d9ac099b9ad5018bedc2ce0a72dad1827a1709da30580f0544",
               "transactionsRoot": "0x" + EMPTY_ROOT.hex(), "receiptsRoot": "0x" + EMPTY_ROOT.hex(), "logsBloom": "0x" + "00" * 256,
               "difficulty": "0x400000000", "number": "0x0", "gasLimit": "0x1388", "gasUsed": "0x0", "timestamp": "0x0",
               "extraData": "0x11bbe8db4e347b4e8c937c1c8370e4b5ed33adb3db69cbdb7a38e1e50b1b82fa", "mixHash": zero,
               "nonce": "0x0000000000000042"}
    assert header_hash(genesis).hex() == "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"


@pytest.mark.parametrize("name", list(CASES))
def test_every_recorded_state(name):
    assert run(CASES[name])["result"] == CASES[name]["want"]


@pytest.mark.parametrize("shift,expected", [(-1, EXPIRED), (0, EXPIRED), (1, OPEN)])
def test_deadline_is_exact_against_the_proved_block_time(shift, expected):
    at = int(EXPIRED_CASE["proof"]["header"]["timestamp"], 16)
    assert run(EXPIRED_CASE, payment={**EXPIRED_CASE["payment"], "valid_before": str(at + shift)})["result"] == expected


def test_a_lying_node_cannot_turn_a_settled_payment_into_an_unpaid_one():
    """The case closure.close() cannot catch: the node hides the use behind another nonce's empty word."""
    lie = copy.deepcopy(SETTLED["proof"])
    lie["state_proof"] = CASES["never sent, before the deadline"]["proof"]["state_proof"]
    assert run(SETTLED, lie)["result"] == REFUSED
    for cut in range(len(SETTLED["proof"]["state_proof"])):
        lie["state_proof"] = SETTLED["proof"]["state_proof"][:cut]
        assert run(SETTLED, lie)["result"] == REFUSED
    lie["state_proof"] = ["0x80"]
    assert run(SETTLED, lie)["result"] == REFUSED


def test_an_older_block_cannot_be_passed_off_as_the_final_one():
    assert run(SETTLED, CASES["never sent, before the deadline"]["proof"])["result"] == REFUSED


@pytest.mark.parametrize("case", [EXPIRED_CASE, SETTLED], ids=["expired", "settled"])
def test_changing_a_byte_of_any_proof_is_refused(case):
    for part in PROOFS:
        for i, node in enumerate(case["proof"][part]):
            for at in range(2 + 2 * (i % 5), len(node), 10):  # one byte in five, to keep the suite quick
                bad = copy.copy(case["proof"])
                flipped = f"{int(node[at:at + 2], 16) ^ 1:02x}"
                bad[part] = [*case["proof"][part][:i], node[:at] + flipped + node[at + 2:], *case["proof"][part][i + 1:]]
                assert run(case, bad)["result"] == REFUSED, (part, i, at)


def test_no_header_field_can_change_go_missing_or_be_added():
    header = SETTLED["proof"]["header"]
    for name, value in header.items():
        for changed in (value[:-1] + ("1" if value[-1] != "1" else "2"), None):
            bad = {k: v for k, v in {**header, name: changed}.items() if v is not None}
            assert run(SETTLED, {**SETTLED["proof"], "header": bad})["result"] == REFUSED, name
    assert run(SETTLED, {**SETTLED["proof"], "header": {**header, "blobGasUsed": "0x0"}})["result"] == REFUSED


def test_extra_or_reordered_nodes_are_refused():
    for part in PROOFS:
        nodes = SETTLED["proof"][part]
        assert run(SETTLED, {**SETTLED["proof"], part: nodes + nodes[-1:]})["result"] == REFUSED
        if len(nodes) > 1:
            assert run(SETTLED, {**SETTLED["proof"], part: nodes[::-1]})["result"] == REFUSED


@pytest.mark.parametrize("field,value", [
    ("token_code_hash", "0x" + "00" * 32), ("implementation_code_hash", "0x" + "00" * 32), ("implementation", "0x" + "11" * 20),
    ("chain_id", 1), ("token", "0x" + "22" * 20), ("states_slot", -1), ("states_slot", True), ("states_slot", None)])
def test_a_profile_that_does_not_match_is_refused(field, value):
    assert run(EXPIRED_CASE, profile={**PROFILE, field: value})["result"] == REFUSED


@pytest.mark.parametrize("field,value", [
    ("from", "0x" + "33" * 20), ("nonce", "0x" + "44" * 32), ("asset", "0x" + "55" * 20), ("network", "eip155:1"),
    ("valid_before", "-1"), ("valid_before", None), ("valid_before", True)])
def test_a_proof_for_another_payment_is_refused(field, value):
    assert run(EXPIRED_CASE, payment={**EXPIRED_CASE["payment"], field: value})["result"] == REFUSED


@pytest.mark.parametrize("junk", [None, [], {}, "", 7, {"header": None}, {"header": {}}])
def test_junk_never_raises(junk):
    assert check_proof(EXPIRED_CASE["payment"], junk, PROFILE, EXPIRED_CASE["final_block_hash"])["result"] == REFUSED
    for part in PROOFS:
        assert run(EXPIRED_CASE, {**EXPIRED_CASE["proof"], part: junk})["result"] == REFUSED


@pytest.mark.parametrize("raw", ["8101", "b800", "b90001ff", "c101ff", "f800", "83aabb", "", "bf" + "ff" * 8])
def test_rlp_has_one_encoding_per_value(raw):
    with pytest.raises(ValueError):
        _decode(bytes.fromhex(raw))


def _prove(pairs, key):
    """A small independent trie writer. Returns (reference to the node, nodes on the path of `key`)."""
    def pack(nibbles, leaf):
        head = (2 if leaf else 0) + len(nibbles) % 2
        full = [head, *nibbles] if len(nibbles) % 2 else [head, 0, *nibbles]
        return bytes(a << 4 | b for a, b in zip(full[::2], full[1::2]))

    path: list = []
    if len(pairs) == 1:
        node = [pack(pairs[0][0], True), pairs[0][1]]
    else:
        common = 0
        while len({k[common] for k, _ in pairs}) == 1:
            common += 1
        if common:
            on_path = key is not None and key[:common] == pairs[0][0][:common]
            ref, path = _prove([(k[common:], v) for k, v in pairs], key[common:] if on_path else None)
            node = [pack(pairs[0][0][:common], False), ref]
        else:
            node = [b""] * 17
            for n in {k[0] for k, _ in pairs}:
                on_path = key is not None and key[0] == n
                node[n], below = _prove([(k[1:], v) for k, v in pairs if k[0] == n], key[1:] if on_path else None)
                path = below if on_path else path
    raw = _encode(node)
    if len(raw) < 32:
        return node, path
    return keccak256(raw), ([raw, *path] if key is not None else [])


def test_random_tries_present_and_absent():
    rnd = random.Random(20261228)
    nibbles = lambda k: [n for b in keccak256(k) for n in (b >> 4, b & 15)]  # noqa: E731
    checked = 0
    for size in (1, 2, 3, 17, 60, 400):
        plain = {rnd.randbytes(32): _encode(rnd.randbytes(rnd.choice([1, 2, 32]))) for _ in range(size)}
        pairs = [(nibbles(k), v) for k, v in plain.items()]
        for key in [*list(plain)[:40], *(rnd.randbytes(32) for _ in range(40))]:
            root, path = _prove(pairs, nibbles(key))
            proof = ["0x" + raw.hex() for raw in path]
            assert trie_value(root, key, proof) == plain.get(key)
            for cut in range(len(proof)):
                with pytest.raises(ValueError):
                    trie_value(root, key, proof[:cut])
            checked += 1
    assert checked == 1 + 2 + 3 + 17 + 40 + 40 + 6 * 40


def test_known_limit_a_wrong_slot_in_the_profile_reads_as_unpaid():
    """Kept as a warning, not as a feature. The payment below settled. A profile that points one slot away still
    gives a valid proof, of a word nobody ever wrote. This is why a profile has to be measured, never guessed."""
    case = DATA["wrong_slot"]
    assert run(case, profile={**PROFILE, "states_slot": case["states_slot"]})["result"] == EXPIRED
    assert run(case)["result"] == REFUSED


def test_without_the_signed_deadline_unused_is_not_expired():
    """A missing deadline read as zero turned an authorization that could still settle into an expired one."""
    alive = CASES["never sent, before the deadline"]
    assert run(alive, payment={**alive["payment"], "valid_before": None})["result"] == REFUSED
    assert run(SETTLED, payment={**SETTLED["payment"], "valid_before": None})["result"] == SET
    for bad in ("00", "", "0x0", True, -1):
        assert run(alive, payment={**alive["payment"], "valid_before": bad})["result"] == REFUSED
