"""A real Base checkpoint read from Ethereum, for the blocks that hold our 32 payments. Then every way we found to bend it."""

import copy
import gzip
import json
from pathlib import Path

import pytest

import runtime_witness.base_finality as base
from runtime_witness.base_finality import BASE_MAINNET, game_slots, settled
from runtime_witness.finality import earlier_blocks, finalized_block

DATA = Path(__file__).parent / "data"
PAID_ON_BASE = Path(__file__).parents[1] / "evidence" / "2026-12-29-base-32-payments"
D = json.loads(gzip.decompress((DATA / "base_finality.json.gz").read_bytes()))
ETHEREUM = {"hash": "0x52e35285601eab2216a8471fbee0ebc71685bfc842bc2f744881ec179462f77f", "number": 26736629}
TRUST = json.loads((PAID_ON_BASE / "trust.json").read_text())
PROOF = D["proof"]
GAME = PROOF["game"]["address"]


def bent(change):
    proof = copy.deepcopy(PROOF)
    change(proof)
    return proof


def test_from_the_validators_of_ethereum_to_the_block_of_the_32_payments():
    pytest.importorskip("py_ecc")
    final = finalized_block(D["root"], D["bootstrap"], D["update"])
    assert final == {**ETHEREUM, "signers": 505}
    top = settled(final, PROOF)
    assert (top["number"], top["checkpoint"], top["settled_at"]) == (61662660, GAME, 1795958819)
    chain = earlier_blocks(top, D["headers"])
    assert len(chain) == 120 and D["headers"][-1]["parentHash"] == TRUST["last_hash"]
    assert min(chain.values()) == TRUST["last"] + 1


@pytest.mark.parametrize("change,why", [
    (lambda p: p["header"].update(stateRoot="0x" + "11" * 32), "not the one of the Ethereum block"),
    (lambda p: p["block"].update(stateRoot="0x" + "11" * 32), "not in the checkpoint"),
    (lambda p: p["block"].update(number="0x1"), "not in the checkpoint"),
    (lambda p: p.update(block=D["headers"][1]), "not in the checkpoint"),
    (lambda p: p["game"].update(address="0x" + "11" * 20), None),
    (lambda p: p["game"].update(code=p["game"]["code"][:700] + "0000" + p["game"]["code"][704:]), None),
    (lambda p: p["game"].update(code="0x" + "00" * 876), "not the code of a Base checkpoint"),
    (lambda p: p["game"].update(code=p["game"]["code"][:-4] + "030b"), "not the code of a Base checkpoint"),
    (lambda p: p["game"].update(slot_proofs=[]), "every slot"),
    (lambda p: p["registry"].update(slot_proofs=p["registry"]["slot_proofs"][:3]), "every slot"),
    (lambda p: p["registry"].update(account_proof=p["factory"]["account_proof"]), None),
    (lambda p: p["registry"]["slot_proofs"].reverse(), None),
    (lambda p: p["factory"]["slot_proofs"].__setitem__(1, []), None),
    (lambda p: p.pop("factory"), "not built as it should"),
    (lambda p: p.update(game=5), "not built as it should"),
    (lambda p: p["block"].pop("withdrawalsRoot"), None),
])
def test_a_bent_proof_is_refused(change, why):
    with pytest.raises(ValueError, match=why):
        settled(ETHEREUM, bent(change))


@pytest.mark.parametrize("change", [
    {"factory_implementation": "0x" + "11" * 20}, {"registry_implementation": "0x" + "11" * 20}, {"proxy_code_hash": "0x" + "11" * 32},
    {"game_type": 620}, {"factory": BASE_MAINNET["registry"]}, {"game_code": BASE_MAINNET["game_code"][:-2] + "f4"}])
def test_a_contract_that_is_not_the_expected_one_is_refused(change):
    with pytest.raises(ValueError):
        settled(ETHEREUM, PROOF, {**BASE_MAINNET, **change})


def test_another_ethereum_block_is_refused():
    for change in ({"hash": "0x" + "11" * 32}, {"number": 26736630}):
        with pytest.raises(ValueError, match="Ethereum block"):
            settled({**ETHEREUM, **change}, PROOF)


STATE = 0x10102000000006B0C2823000000006B058F53
RULES = 0x6A15FBBF0000026D
ENTRY = 0x26D000000006B058F538CC3AE0C3C81DA302C6849491BF1631E51D337F0


@pytest.mark.parametrize("name,index,value,why", [
    ("game", 0, STATE - (1 << 128), "not settled"), ("game", 0, STATE - (2 << 128), "not settled"), ("game", 0, STATE + (1 << 128), "not settled"),
    ("game", 0, STATE - (0x6B0C2823 << 64), "not settled"), ("game", 0, STATE - (1 << 144), "withdrew"), ("game", 0, 0, "did not make"),
    ("game", 0, STATE + ((1798555223 - 0x6B0C2823) << 64), "not settled"), ("game", 0, STATE + ((1798555222 - 0x6B0C2823) << 64), None),
    ("game", 0, STATE - ((0x6B0C2823 - 0x6B058F52) << 64), "not settled"), ("factory", 1, ENTRY + (1 << 160), "did not make"),
    ("registry", 3, 1, "withdrew"), ("registry", 2, (0x6B058F53 << 32) + 621, "withdrew"), ("registry", 2, (0x6B058F52 << 32) + 621, None),
    ("registry", 1, 5, "another factory"), ("registry", 0, 5, "changed its contracts"), ("factory", 0, 5, "changed its contracts"),
    ("factory", 1, 0, "did not make"), ("factory", 1, ENTRY + 1, "did not make"), ("factory", 1, ENTRY + (1 << 224), "did not make"),
])
def test_what_base_wrote_on_ethereum_decides(monkeypatch, name, index, value, why):
    """The same proof with one stored value changed, as if Ethereum held it."""
    real, target = base._word, bytes.fromhex(game_slots(GAME, PROOF["game"]["code"])[name][index][2:])
    owner = PROOF[name]["slot_proofs"][index]
    monkeypatch.setattr(base, "_word", lambda storage, slot, proof: value if slot == target and proof == owner else real(storage, slot, proof))
    if why is None:
        assert settled(ETHEREUM, PROOF)["number"] == 61662660
        return
    with pytest.raises(ValueError, match=why):
        settled(ETHEREUM, PROOF)


def test_the_slots_are_the_ones_base_publishes():
    slots = game_slots(GAME, PROOF["game"]["code"])
    assert slots["factory"][1] == "0x8b29113b6dc2bc32cfe621b5455b9dcb67852ce04e8d0511669e75a4b9a45894"
    assert slots["registry"][3] == "0x4006eb15f6a600832796bab5df8ab9d50b773911d02bc28d5da0313f03442849"
    assert len(base._read(PROOF["game"]["code"], BASE_MAINNET)["roots"]) == 20


def test_a_code_of_another_length_is_not_a_checkpoint():
    code = PROOF["game"]["code"]
    for bad in (code[:-4] + "00" * 32 + "032a", code[:98 * 2 + 2] + "00" * 104 + "006a", code[:-2]):
        with pytest.raises(ValueError, match="not the code"):
            game_slots(GAME, bad)
