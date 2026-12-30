"""A real Ethereum block, final by its validators' signatures, down to two USDC authorizations. Then attacked."""

import copy
import json
from pathlib import Path

import pytest

from runtime_witness.closure_proof import check_proof
from runtime_witness.finality import earlier_blocks, finalized_block
from runtime_witness.onchain import REFUSED

pytest.importorskip("py_ecc")
D = json.loads((Path(__file__).parent / "data" / "ethereum_finality.json").read_text())


@pytest.fixture(scope="module")
def final():
    return finalized_block(D["root"], D["bootstrap"], D["update"])


def test_from_the_committee_to_the_two_payments(final):
    assert (final["number"], final["signers"]) == (26731576, 506)
    known = earlier_blocks(final, D["headers"])
    assert D["block_hash"] in known
    for case in D["cases"]:
        proof = {**D["proof"], "state_proof": case["state_proof"]}
        assert check_proof(case["payment"], proof, D["profile"], D["block_hash"])["result"] == case["want"]
    a, b = D["cases"]
    assert check_proof(a["payment"], {**D["proof"], "state_proof": b["state_proof"]}, D["profile"], D["block_hash"])["result"] == REFUSED


def put(target, path, value):
    *way, last = path
    for step in way:
        target = target[step]
    target[last] = value(target[last]) if callable(value) else value


FLIP = lambda s: s[:-1] + ("0" if s[-1] != "0" else "1")  # noqa: E731
NEXT = lambda s: str(int(s) + 1)  # noqa: E731


@pytest.mark.parametrize("which,path,value,why", [
    ("bootstrap", ("header", "beacon", "state_root"), FLIP, "checkpoint"),
    ("bootstrap", ("header", "beacon", "slot"), NEXT, "checkpoint"),
    ("bootstrap", ("current_sync_committee", "pubkeys", 7), FLIP, "committee"),
    ("bootstrap", ("current_sync_committee", "aggregate_pubkey"), FLIP, "committee"),
    ("bootstrap", ("current_sync_committee", "pubkeys"), lambda k: k[:-1], "512"),
    ("bootstrap", ("current_sync_committee_branch", 2), FLIP, "committee"),
    ("bootstrap", ("current_sync_committee_branch",), lambda b: b[:-1], "length"),
    ("update", ("finality_branch", 0), FLIP, "finalized header"),
    ("update", ("finalized_header", "beacon", "body_root"), FLIP, "finalized header"),
    ("update", ("finalized_header", "execution", "state_root"), FLIP, "block"),
    ("update", ("finalized_header", "execution", "block_hash"), FLIP, "block"),
    ("update", ("finalized_header", "execution", "timestamp"), NEXT, "block"),
    ("update", ("finalized_header", "execution_branch", 1), FLIP, "block"),
    ("update", ("attested_header", "beacon", "parent_root"), FLIP, "signature"),
    ("update", ("sync_aggregate", "sync_committee_bits"), "0x" + "ff" * 42 + "00" * 22, "two thirds"),
    ("update", ("sync_aggregate", "sync_committee_bits"), "0x" + "ff" * 64, "signature"),
    ("update", ("sync_aggregate", "sync_committee_signature"), "0xc0" + "00" * 95, "signature"),
    ("update", ("signature_slot",), lambda s: str(int(s) + 8192), "period"),
    ("update", ("signature_slot",), D["update"]["attested_header"]["beacon"]["slot"], "order"),
])
def test_every_link_is_needed(which, path, value, why):
    evidence = {"bootstrap": copy.deepcopy(D["bootstrap"]), "update": copy.deepcopy(D["update"])}
    put(evidence[which], path, value)
    with pytest.raises(ValueError, match=why):
        finalized_block(D["root"], **evidence)


def test_another_checkpoint_fork_or_network_is_refused():
    with pytest.raises(ValueError, match="checkpoint"):
        finalized_block("0x" + "11" * 32, D["bootstrap"], D["update"])
    with pytest.raises(ValueError, match="signature"):
        finalized_block(D["root"], D["bootstrap"], D["update"], fork="electra")
    with pytest.raises(ValueError, match="signature"):
        finalized_block(D["root"], D["bootstrap"], D["update"], genesis_validators_root="00" * 32)


def test_headers_must_link_one_by_one(final):
    headers = D["headers"]
    assert len(earlier_blocks(final, headers)) == len(headers)
    with pytest.raises(ValueError):
        earlier_blocks({**final, "number": final["number"] + 1}, headers)
    for bad in (headers[1:], [headers[0], *headers[2:]], [headers[0], {**headers[1], "timestamp": "0x1"}], [headers[1], headers[0]]):
        with pytest.raises(ValueError):
            earlier_blocks(final, bad)
