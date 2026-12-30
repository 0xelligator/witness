"""32 real payments on Base, 571 real blocks, demo receipts. Whatever a holder of the signing key does to the receipts shows."""

import copy
import gzip
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import runtime_witness.evidence as evidence
from runtime_witness.evidence import DIFFER, MATCH, check, load, sign_payment

DATA = Path(__file__).parent / "data"
PAID_ON_BASE = Path(__file__).parents[1] / "evidence" / "2026-12-29-base-32-payments"
FILE = load((PAID_ON_BASE / "payments.witness").read_bytes())
TRUST = json.loads((PAID_ON_BASE / "trust.json").read_text())
KEY = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(TRUST["demo_secret"][2:]))
TRUST["agent_key"] = KEY.public_key()
PAID = FILE["agent_receipts"]


def again(r, **change):
    r = {**r, **change}
    return sign_payment(KEY, network=r["network"], asset=r["asset"], payer=r["from"], to=r["to"], nonce=r["nonce"], value=r["value"], paid_at=r["paid_at"])


@pytest.fixture(scope="module")
def told():
    """Other receipts for the same blocks. The blocks are read in full once, by the code under test."""
    real, seen = evidence.every_transfer, []

    def once(*args):
        if not seen:
            seen.append(real(*args))
        return seen[0]

    def tell(receipts):
        evidence.every_transfer = once
        try:
            return check({**FILE, "agent_receipts": receipts}, TRUST)
        finally:
            evidence.every_transfer = real

    return tell


def test_the_real_payments_and_their_receipts_match():
    out = check(FILE, TRUST)
    assert (out["result"], out["payments"], out["blocks"], out["opened"]) == (MATCH, 32, 571, 33) and sum(r["value"] for r in PAID) == 56000


def test_each_receipt_that_disappears_is_named(told):
    for i in range(32):
        out = told(PAID[:i] + PAID[i + 1:])
        assert out["result"] == DIFFER and [m["nonce"] for m in out["missing"]] == [PAID[i]["nonce"]]
    out = told([])
    assert len(out["missing"]) == 32 and sum(m["value"] for m in out["missing"]) == 56000


def test_signed_lies_are_named(told):
    r = PAID[5]
    rest = PAID[:5] + PAID[6:]
    out = told([*rest, again(r, value=500)])
    paid = out["changed"][0]["paid"]
    assert (paid["value"], paid["to"]) == (1000, r["to"]) and not out["missing"]
    assert told([*rest, again(r, to="0x" + "11" * 20)])["changed"][0]["said"]["to"] == "0x" + "11" * 20
    assert told([*PAID, r])["repeated"] == [r["nonce"]]
    out = told([*rest, again(r, nonce="0x" + "77" * 32)])
    assert out["invented"] == ["0x" + "77" * 32] and len(out["missing"]) == 1
    for bad in ({**r, "value": 1}, again(r, **{"from": r["to"]}), None, {}, {**r, "signature": 5}):
        out = told([*rest, bad])
        assert out["unsigned"] == [31] and len(out["missing"]) == 1


def test_a_file_that_hides_a_block_gets_no_answer():
    first = next(iter(FILE["receipts"]))
    for change in ({"receipts": {k: v for k, v in FILE["receipts"].items() if k != first}}, {"headers": FILE["headers"][1:]}, {"headers": FILE["headers"][:-1]},
                   {"headers": [FILE["headers"][0], *FILE["headers"][:-1]]}, {"receipts": {**FILE["receipts"], first: FILE["receipts"][first][:-1]}},
                   {"receipts": {**FILE["receipts"], first: FILE["receipts"][first][::-1]}}):
        with pytest.raises(ValueError):
            check({**FILE, **change}, TRUST)
    header = copy.copy(FILE["headers"][300])
    with pytest.raises(ValueError):
        check({**FILE, "headers": [*FILE["headers"][:300], header[:-1] + ("0" if header[-1] != "0" else "1"), *FILE["headers"][301:]]}, TRUST)
    with pytest.raises(ValueError):
        check(FILE, {**TRUST, "last_hash": "0x" + "00" * 32})
    with pytest.raises(ValueError):
        load(b'{"format": "other"}')


def test_a_receipt_that_moves_a_payment_in_time_is_named(told):
    r, rest = PAID[5], PAID[:5] + PAID[6:]
    block_time = told([*rest, again(r, paid_at=0)])["changed"][0]["paid"]["at"]
    for at, wrong in ((block_time - 3601, 1), (block_time - 3600, 0), (block_time + 3600, 0), (block_time + 3601, 1), (4102444800, 1)):
        out = told([*rest, again(r, paid_at=at)])
        assert len(out["changed"]) == wrong and not out["missing"]
    for at in ("x", None, True):
        assert told([*rest, again(r, paid_at=at)])["unsigned"] == [31]


TEXT = gzip.decompress((PAID_ON_BASE / "payments.witness").read_bytes()).decode()
SIGNED = PAID[0]["signature"]


@pytest.mark.parametrize("old,new", [
    ('"value":1000,', '"value":1000.0,'), ('"value":1000,', '"value":1e3,'), ('"value":1000,', '"value":NaN,'),
    ('"value":1000,', '"value":9007199254740993,'), ('"value":1000,', '"value":1,"value":1000,'), ('"format":', '"format":"x","format":'),
    ('"agent_receipts":[', '"agent_receipts":[' + "{}," * 970), ('"headers":[', '"headers":' + "[" * 200000 + ","),
])
def test_what_two_programs_could_read_in_two_ways_is_refused(old, new):
    assert old in TEXT
    with pytest.raises(ValueError):
        load(TEXT.replace(old, new, 1).encode())


def test_a_file_is_read_compressed_or_not_and_never_past_the_limit():
    assert load(TEXT.encode()) == FILE
    packed = gzip.compress(TEXT.encode())
    for bad in (packed[:-9], packed + b"x", packed + gzip.compress(b" "), gzip.compress(b" " * (evidence.MAX_BYTES + 1)), b" " * (evidence.MAX_BYTES + 1), b"\xff{}", b"[]"):
        with pytest.raises(ValueError):
            load(bad)


def test_a_signature_and_a_block_number_are_written_one_way_only(told):
    for text in (SIGNED.rstrip("="), SIGNED[:16] + " " + SIGNED[16:], SIGNED[:-3] + chr(ord(SIGNED[-3]) + 1) + "=="):
        assert told([{**PAID[0], "signature": text}, *PAID[1:]])["unsigned"] == [0]
    n, held = next(iter(FILE["receipts"].items()))
    others = {k: v for k, v in FILE["receipts"].items() if k != n}
    with pytest.raises(ValueError):
        check({**FILE, "receipts": {**others, "0" + n: held}}, TRUST)


@pytest.mark.parametrize("part", [{"headers": [None]}, {"headers": {}}, {"receipts": []}, {"agent_receipts": 5}])
def test_a_file_built_wrong_gets_a_refusal_and_not_a_crash(part):
    with pytest.raises(ValueError):
        check({**FILE, **part}, TRUST)


def _raw(header):
    from runtime_witness.evmproof import _HEADER, _HEADER_LATER, _bytes, _encode

    fields = []
    for name, size in _HEADER + _HEADER_LATER:
        if name in header:
            n = 0 if size else int(header[name], 16)
            fields.append(_bytes(header[name], size) if size else n.to_bytes((n.bit_length() + 7) // 8, "big"))
    return "0x" + _encode(fields).hex()


def test_the_same_file_from_ethereum_alone():
    pytest.importorskip("py_ecc")
    d = json.loads(gzip.decompress((DATA / "base_finality.json.gz").read_bytes()))
    path = {"bootstrap": d["bootstrap"], "update": d["update"], "proof": {k: v for k, v in d["proof"].items() if k != "block"},
            "headers": [_raw(h) for h in d["headers"]]}
    trust = {**{k: v for k, v in TRUST.items() if k != "last_hash"}, "ethereum_root": d["root"]}
    file = load(json.dumps({**FILE, "from_ethereum": path}).encode())  # nothing in it is a number two programs could read apart
    assert check(file, trust) == check(FILE, TRUST) and evidence.base_block_hash(path, TRUST["last"], d["root"]) == TRUST["last_hash"]
    short = {**path, "headers": path["headers"][:-1]}
    swapped = {**path, "headers": [path["headers"][0], *path["headers"][2:], path["headers"][1]]}
    for bad_path, bad_root in (({**path, "headers": []}, d["root"]), (short, d["root"]), (swapped, d["root"]), (path, "0x" + "11" * 32)):
        with pytest.raises(ValueError):
            evidence.base_block_hash(bad_path, TRUST["last"], bad_root)


def test_the_reader_gives_one_starting_point():
    for change in ({"ethereum_root": "0x" + "11" * 32}, {"last_hash": None}):
        with pytest.raises(ValueError):
            check(FILE, {**TRUST, **change})
    bare = {k: v for k, v in TRUST.items() if k != "last_hash"}
    for change in ({}, {"ethereum_root": "0x" + "11" * 32}, {"ethereum_root": "0x" + "11" * 32, "chain_id": 1}):
        with pytest.raises(ValueError):
            check(FILE, {**bare, **change})


def test_long_keys_deep_boxes_and_half_characters():
    add = lambda text: load(TEXT.replace('"format":', text + ',"format":', 1).encode())  # noqa: E731
    assert add(f'"{"a" * 201}":1,"{"b" * 201}":2')["agent_receipts"] == PAID
    for bad in (f'"{"a" * 201}":1,"{"a" * 201}":2', '"x":' + "[" * 65 + "]" * 65, '"x":"\\ud800"', '"\\ud800":1'):
        with pytest.raises(ValueError):
            add(bad)
    assert add('"x":' + "[" * 64 + "]" * 64)["format"] == evidence.FORMAT and add('"x":"\\ud83d\\ude00"')["x"]


def test_a_hostile_file_is_refused_quickly():
    import time

    for bad in ("[" * 5_000_000, '{"a":' * 1_000_000, '"' + '\\"' * 5_000_000, '["' + "\\" * 9_999_999, "[[]," * 1_000_000):
        began = time.perf_counter()
        with pytest.raises(ValueError):
            load(bad.encode())
        assert time.perf_counter() - began < 10


def test_a_key_of_the_wrong_kind_is_refused_and_never_blames_the_agent():
    raw = KEY.public_key().public_bytes_raw()
    for key in ("0x" + raw.hex(), raw, None, KEY):
        with pytest.raises(ValueError, match="agent_key"):
            check(FILE, {**TRUST, "agent_key": key})


def test_a_wrong_question_is_refused_and_never_blames_the_agent():
    for chain in ("eip155:8453", "8453", None, True, 0, -1, 8453.0):
        with pytest.raises(ValueError, match="chain_id"):
            check(FILE, {**TRUST, "chain_id": chain})
    for receipts in ("abc", {}, {"a": 1}, (), None):
        with pytest.raises(ValueError):
            check({**FILE, "agent_receipts": receipts}, TRUST)


@pytest.mark.parametrize("chain", [5042, 5042002])
def test_arc_gets_no_answer_because_money_can_leave_there_without_a_log(chain):
    with pytest.raises(ValueError, match="no list is complete"):
        check(FILE, {**TRUST, "chain_id": chain})
