"""Closing a Permit2 payment. The recorded cases come from a local chain running the real Permit2 and x402 proxy."""

import copy
import json
from pathlib import Path

import pytest

from runtime_witness.closure import CANCELLED, EXPIRED, OPEN, USED
from runtime_witness.closure_permit2 import (EXACT_PROXY, PERMIT2, SPENT, SPENT_BY_OTHER, close_permit2, read_permit2)
from runtime_witness.onchain import REFUSED

CASES = json.loads((Path(__file__).parent / "data" / "permit2_closure.json").read_text(encoding="utf-8"))
NET = "eip155:1337"


def case(name):
    return copy.deepcopy(CASES[name]["auth"]), copy.deepcopy(CASES[name]["record"])


@pytest.mark.parametrize("name", CASES)
def test_recorded_cases(name):
    auth, record = case(name)
    assert close_permit2(auth, NET, record)["result"] == CASES[name]["result"]


def test_every_result_is_covered():
    assert {c["result"] for c in CASES.values()} == {OPEN, EXPIRED, USED, CANCELLED, SPENT, SPENT_BY_OTHER, REFUSED}


def test_the_deadline_is_inclusive():
    auth, record = case("one second after")
    deadline = int(auth["deadline"])
    for timestamp, expected in ((deadline - 1, OPEN), (deadline, OPEN), (deadline + 1, EXPIRED)):
        record["block"]["timestamp"] = timestamp
        assert close_permit2(auth, NET, record)["result"] == expected


@pytest.mark.parametrize("path,value", [(("permitted", "amount"), "10001"), (("deadline",), "1"),
                                        (("witness", "to"), "0x" + "11" * 20), (("witness", "validAfter"), "1")])
def test_used_needs_every_signed_field_to_match(path, value):
    auth, record = case("settled at the deadline, tx named")
    target = auth
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    assert close_permit2(auth, NET, record)["result"] == SPENT_BY_OTHER


def test_a_neighbouring_bit_does_not_count():
    auth, record = case("one second after")
    bit = int(auth["nonce"]) & 255
    record["word"] = f"0x{(2**256 - 1) ^ (1 << bit):064x}"
    assert close_permit2(auth, NET, record)["result"] == EXPIRED
    record["word"] = f"0x{1 << bit:064x}"
    assert close_permit2(auth, NET, record)["result"] == SPENT


@pytest.mark.parametrize("change,expected", [
    ({"status": "0x0"}, REFUSED), ({"status": None}, REFUSED), ({"input": "0x13cd3b53"}, REFUSED),
    ({"input": "0x13cd3b53" + "ff" * 224}, REFUSED), ({"block_number": 10**9}, REFUSED),
    ({"to": "0x" + "99" * 20}, SPENT), ({"input": "0xdeadbeef" + "00" * 224}, SPENT)])
def test_a_transaction_that_does_not_explain_the_bit_never_reads_as_used(change, expected):
    auth, record = case("settled at the deadline, tx named")
    record["tx"].update(change)
    assert close_permit2(auth, NET, record)["result"] == expected


def test_a_settlement_of_another_nonce_is_refused():
    auth, record = case("settled at the deadline, tx named")
    record["tx"]["input"] = case("other token used the nonce")[1]["tx"]["input"]
    assert close_permit2(auth, NET, record)["result"] == REFUSED


@pytest.mark.parametrize("change,expected", [
    ({"transfers": 1}, SPENT), ({"transfers": None}, SPENT), ({"transfers": False}, SPENT), ({"word_before": "0x" + "f" * 64}, SPENT),
    ({"word_before": None}, REFUSED), ({"from": "0x" + "22" * 20}, SPENT)])
def test_a_cancellation_must_show_the_nonce_was_unspent(change, expected):
    auth, record = case("cancelled after the deadline")
    record["tx"].update(change)
    assert close_permit2(auth, NET, record)["result"] == expected


def test_a_record_is_bound_to_owner_nonce_token_contract_and_chain():
    auth, record = case("one second after")
    for key, value in (("owner", "0x" + "22" * 20), ("nonce", "1"), ("token", "0x" + "33" * 20), ("permit2", "0x" + "44" * 20),
                       ("chain_id", 1), ("chain_id", True), ("method", "eip3009"), ("finality", "latest"), ("errors", ["x"]),
                       ("word", "0x"), ("block", None)):
        assert close_permit2(auth, NET, {**record, key: value})["result"] == REFUSED, key
    assert close_permit2(auth, "eip155:1", record)["result"] == REFUSED
    assert close_permit2({**auth, "spender": "0x" + "55" * 20}, NET, record)["result"] == REFUSED
    for key in record:
        bad = {k: v for k, v in record.items() if k != key}
        assert close_permit2(auth, NET, bad)["result"] == (EXPIRED if key in ("rpc", "tx") else REFUSED), key


@pytest.mark.parametrize("deadline", [None, "", "-1", "1e3", True, -1, 1.5, 2**256, "\u0661"])
def test_unreadable_deadline_is_refused(deadline):
    auth, record = case("one second after")
    assert close_permit2({**auth, "deadline": deadline}, NET, record)["result"] == REFUSED


def test_a_failed_or_moving_read_never_closes():
    auth, good = case("one second after")
    block = {"number": "0x5", "hash": "0x" + "aa" * 32, "timestamp": hex(int(auth["deadline"]) + 1)}

    def node(broken=None, moved=False, chain=1337):
        def post(method, params):
            if method == broken:
                raise OSError("down")
            return {"result": {"eth_chainId": hex(chain), "eth_call": "0x" + "0" * 64, "eth_getBlockByNumber":
                               {**block, "hash": "0x" + "bb" * 32} if moved and params[:1] != ["finalized"] else block}[method]}
        return post

    def run(post):
        record = read_permit2("test", 1337, auth["from"], auth["nonce"], auth["permitted"]["token"], post=post)
        return close_permit2(auth, NET, record)["result"]

    assert run(node()) == EXPIRED
    for method in ("eth_chainId", "eth_call", "eth_getBlockByNumber"):
        assert run(node(broken=method)) == REFUSED
    assert run(node(moved=True)) == REFUSED and run(node(chain=1)) == REFUSED


def test_addresses_are_the_canonical_ones():
    assert PERMIT2 == "0x000000000022D473030F116dDEE9F6B43aC78BA3".lower()
    assert EXACT_PROXY == "0x402085c248EeA27D92E8b30b2C58ed07f9E20001".lower()
