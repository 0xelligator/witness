"""Closing an EIP-3009 authorization that shows no settlement: every state, and every way a read can fall short."""

import copy
import json
from pathlib import Path

import pytest

from runtime_witness.closure import (AUTHORIZATION_CANCELED, CANCELLED, EXPIRED, OPEN, USED, close, read_authorization)
from runtime_witness.onchain import AUTHORIZATION_USED, REFUSED, receipt_payments

PAYER = "0x" + "a1" * 20
TOKEN = "0x" + "c0" * 20
NONCE = "0x" + "5e" * 32
CHAIN = 84532
DEADLINE = 1_000
AUTH = {"from": PAYER, "nonce": NONCE, "valid_before": str(DEADLINE), "asset": TOKEN, "network": f"eip155:{CHAIN}",
        "receipt_hash": "sha256:" + "0f" * 32}
NO, YES = "0x" + "0" * 64, "0x" + "0" * 63 + "1"
TOPIC = "0x" + "0" * 24 + PAYER[2:]


class Node:
    def __init__(self, timestamp, state=NO, events=(), chain=CHAIN, finalized=500):
        self.timestamp, self.state, self.events, self.chain, self.finalized = timestamp, state, list(events), chain, finalized
        self.tags, self.break_method, self.reorg = [], None, False

    def __call__(self, method, params):
        if method == self.break_method:
            return {"error": {"message": "no"}}
        if method == "eth_chainId":
            return {"result": hex(self.chain)}
        if method == "eth_getBlockByNumber":
            self.tags.append(params[0])
            marker = "bb" if self.reorg and params[0] != "finalized" else "aa"
            return {"result": {"number": hex(self.finalized), "hash": "0x" + marker * 32, "timestamp": hex(self.timestamp)}}
        if method == "eth_call":
            assert params[1] == hex(self.finalized)
            assert params[0]["data"] == "0xe94a0102" + "0" * 24 + PAYER[2:] + NONCE[2:]
            return {"result": self.state}
        lo, hi = int(params[0]["fromBlock"], 16), int(params[0]["toBlock"], 16)
        return {"result": [e for e in self.events if lo <= int(e["blockNumber"], 16) <= hi]}


def event(kind, block=450, nonce=NONCE, tx="ab"):
    return {"address": TOKEN, "topics": [kind, TOPIC, nonce], "data": "0x", "blockNumber": hex(block), "blockHash": "0x" + ("aa" if block == 500 else "0d") * 32,
            "transactionHash": "0x" + tx * 32, "logIndex": "0x1", "removed": False}


def run(node, auth=AUTH, from_block=1, **kw):
    return close(auth, read_authorization("test", CHAIN, TOKEN, PAYER, NONCE, from_block, post=node, **kw))


@pytest.mark.parametrize("timestamp,expected", [(DEADLINE - 1, OPEN), (DEADLINE, EXPIRED), (DEADLINE + 1, EXPIRED)])
def test_deadline_is_exact_and_against_block_time(timestamp, expected):
    out = run(Node(timestamp))
    assert out["result"] == expected
    assert out["block"] == {"number": 500, "hash": "0x" + "aa" * 32, "timestamp": timestamp}


def test_the_block_read_is_the_finalized_one_not_the_head():
    node = Node(DEADLINE)
    run(node)
    assert node.tags == ["finalized", hex(500)]


@pytest.mark.parametrize("kind,expected", [(AUTHORIZATION_USED, USED), (AUTHORIZATION_CANCELED, CANCELLED)])
def test_true_state_is_named_by_its_event(kind, expected):
    out = run(Node(DEADLINE + 5, YES, [event(kind)]))
    assert (out["result"], out["tx"]) == (expected, "0x" + "ab" * 32)


def test_true_state_without_its_event_is_not_guessed():
    assert run(Node(DEADLINE + 5, YES))["result"] == REFUSED
    assert run(Node(DEADLINE + 5, YES, [event(AUTHORIZATION_USED)]), from_block=None)["result"] == REFUSED
    assert run(Node(DEADLINE + 5, YES, [event(AUTHORIZATION_USED)]), from_block=460)["result"] == REFUSED


def test_two_explanations_are_refused():
    both = [event(AUTHORIZATION_USED), event(AUTHORIZATION_CANCELED, tx="cd")]
    assert run(Node(DEADLINE + 5, YES, both))["result"] == REFUSED


@pytest.mark.parametrize("method", ["eth_chainId", "eth_getBlockByNumber", "eth_call"])
def test_a_failed_call_never_closes(method):
    node = Node(DEADLINE + 5)
    node.break_method = method
    out = run(node)
    assert out["result"] == REFUSED and method in out["reason"] and out["block"] is None


def test_a_failed_log_page_never_names_a_cause():
    node = Node(DEADLINE + 5, YES, [event(AUTHORIZATION_USED)])
    node.break_method = "eth_getLogs"
    assert run(node)["result"] == REFUSED


@pytest.mark.parametrize("state", ["0x", "0x0", "0x" + "0" * 63 + "2", "0x" + "0" * 128, None, 0, False])
def test_only_a_strict_boolean_counts(state):
    assert run(Node(DEADLINE + 5, state))["result"] == REFUSED


def test_wrong_chain_and_changed_block_are_refused():
    assert run(Node(DEADLINE + 5, chain=1))["result"] == REFUSED
    node = Node(DEADLINE + 5)
    node.reorg = True
    assert "changed" in run(node)["reason"]


def test_a_record_cannot_be_used_for_another_authorization():
    record = read_authorization("test", CHAIN, TOKEN, PAYER, NONCE, post=Node(DEADLINE + 5))
    assert close(AUTH, record)["result"] == EXPIRED
    for change in ({"nonce": "0x" + "11" * 32}, {"from": "0x" + "22" * 20}):
        assert close({**AUTH, **change}, record)["result"] == REFUSED
    assert close({**AUTH, "asset": "0x" + "33" * 20}, record)["result"] == REFUSED
    assert close({**AUTH, "network": "eip155:1"}, record)["result"] == REFUSED


@pytest.mark.parametrize("deadline", [None, "", "-1", "1e3", True, -1, 1.5, 2**256, "\u0661"])
def test_unreadable_deadline_is_refused(deadline):
    record = read_authorization("test", CHAIN, TOKEN, PAYER, NONCE, post=Node(DEADLINE + 5))
    assert close({**AUTH, "valid_before": deadline}, record)["result"] == REFUSED


def test_edited_or_incomplete_records_fail_closed():
    good = read_authorization("test", CHAIN, TOKEN, PAYER, NONCE, post=Node(DEADLINE + 5))
    for key in good:
        bad = copy.deepcopy(good)
        del bad[key]
        assert close(AUTH, bad)["result"] == (EXPIRED if key in ("rpc", "events") else REFUSED), key
    assert close(AUTH, {**good, "finality": "latest"})["result"] == REFUSED
    assert close(AUTH, {**good, "block": {**good["block"], "timestamp": None}})["result"] == REFUSED


def test_event_of_another_nonce_is_refused():
    record = read_authorization("test", CHAIN, TOKEN, PAYER, NONCE, 1,
                                post=Node(DEADLINE + 5, YES, [event(AUTHORIZATION_USED, nonce="0x" + "77" * 32)]))
    assert close(AUTH, record)["result"] == REFUSED


def test_deadline_comes_from_the_reply_the_receipt_committed_to():
    ev = Path(__file__).resolve().parent.parent / "evidence" / "2026-12-14-x402-base-sepolia"
    receipt = json.loads((ev / "bundle" / "chain.jsonl").read_text(encoding="utf-8").splitlines()[0])
    reply = json.loads((ev / "reply.json").read_text(encoding="utf-8"))
    [payment], problems = receipt_payments([receipt], {receipt["receipt_hash"]: reply})
    auth = reply["output"]["output"]["authorization"]["authorization"]
    assert not problems and payment["valid_before"] == auth["validBefore"]

    auth["validBefore"] = str(int(auth["validBefore"]) - 60)  # a shorter deadline would close an open payment too early
    payments, problems = receipt_payments([receipt], {receipt["receipt_hash"]: reply})
    assert payments == [] and "does not match result_hash" in problems[0]


def test_result_names_the_receipt_and_the_deadline_and_survives_json():
    record = json.loads(json.dumps(read_authorization("test", CHAIN, TOKEN, PAYER, NONCE, post=Node(DEADLINE))))
    out = close(AUTH, record)
    assert (out["result"], out["valid_before"], out["receipt_hash"]) == (EXPIRED, DEADLINE, AUTH["receipt_hash"])


def test_logs_are_read_page_by_page_up_to_the_finalized_block():
    for block in (1, 200, 201, 499, 500):
        assert run(Node(DEADLINE, YES, [event(AUTHORIZATION_USED, block=block)]))["result"] == USED, block
    assert run(Node(DEADLINE, YES, [event(AUTHORIZATION_USED, block=501)]))["result"] == REFUSED


def test_removed_or_foreign_events_do_not_explain_a_state():
    gone = {**event(AUTHORIZATION_USED), "removed": True}
    assert run(Node(DEADLINE, YES, [gone]))["result"] == REFUSED
    for change in ({"address": "0x" + "99" * 20}, {"topics": [AUTHORIZATION_USED, "0x" + "0" * 64, NONCE]},
                   {"topics": ["0x" + "12" * 32, TOPIC, NONCE]}, {"topics": None}, {"transactionHash": None}):
        assert run(Node(DEADLINE, YES, [{**event(AUTHORIZATION_USED), **change}]))["result"] == REFUSED, change


def test_altered_records_are_refused_one_field_at_a_time():
    good = read_authorization("test", CHAIN, TOKEN, PAYER, NONCE, 1, post=Node(DEADLINE, YES, [event(AUTHORIZATION_USED)]))
    assert close(AUTH, good)["result"] == USED
    assert close(AUTH, {**good, "events": [event(AUTHORIZATION_USED, block=501)]})["result"] == REFUSED
    assert close(AUTH, {**good, "state": "0x" + "0" * 63 + "2"})["result"] == REFUSED
    assert close(AUTH, {**good, "block": {**good["block"], "hash": "0xaa"}})["result"] == REFUSED


def test_a_log_page_that_is_not_a_list_is_a_failed_read():
    node = Node(DEADLINE, YES, [event(AUTHORIZATION_USED)])
    out = run(lambda method, params: {"result": {}} if method == "eth_getLogs" else node(method, params))
    assert out["result"] == REFUSED and "not a list" in out["reason"]


def test_reading_stops_at_the_page_that_explains_the_state():
    pages = []

    class Counting(Node):
        def __call__(self, method, params):
            if method == "eth_getLogs":
                pages.append(int(params[0]["fromBlock"], 16))
            return super().__call__(method, params)

    assert run(Counting(DEADLINE + 5, YES, [event(AUTHORIZATION_USED, block=150)]), page_size=100)["result"] == USED
    assert pages == [1, 101]
    pages.clear()
    dropped = {**event(AUTHORIZATION_USED, block=50), "removed": True}
    assert run(Counting(DEADLINE + 5, YES, [dropped, event(AUTHORIZATION_CANCELED, block=250)]), page_size=100)["result"] == CANCELLED
    assert pages == [1, 101, 201]


def test_an_event_must_be_in_the_block_it_names():
    for block, marker in ((500, "0d"), (450, "aa"), (450, None)):
        odd = {**event(AUTHORIZATION_USED, block=block), "blockHash": marker and "0x" + marker * 32}
        assert run(Node(DEADLINE, YES, [odd]))["result"] == REFUSED


def test_a_deadline_is_a_plain_decimal_number():
    for bad in ("00", "007", " 1", "+1", "1e3", "", "0x10", True, -1, 1.0, "1" * 79, None):
        assert close({**AUTH, "valid_before": bad}, read_authorization("test", CHAIN, TOKEN, PAYER, NONCE, post=Node(DEADLINE)))["result"] == REFUSED
