"""On-chain completeness check, on the real Base Sepolia payment of 2026-12-14 and on variants of it."""

import copy
import json
from pathlib import Path

from runtime_witness import canonical_json
from runtime_witness.onchain import (AUTHORIZATION_USED, CLEAN, EXCEEDED, REFUSED, TRANSFER, WITHIN, check, combine, judge_budget,
                                     read_chain, receipt_payments)
from runtime_witness.verifier import sha256_prefixed

EV = Path(__file__).resolve().parent.parent / "evidence" / "2026-12-14-x402-base-sepolia"
PAYER = "0x0Abddd8b82B6DE7cb52f70747C1f2a3B0E80c486"
SELLER = "0x148a0a64380ab63708e3480b2388d91af33ae2bf"
USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
CHAIN = 84532
START, END = 1797240603, 1797266031  # the period covered by the recorded read


def load():
    receipt = json.loads((EV / "bundle" / "chain.jsonl").read_text(encoding="utf-8").splitlines()[0])
    reply = json.loads((EV / "reply.json").read_text(encoding="utf-8"))
    read = json.loads((EV / "chain-read.json").read_text(encoding="utf-8"))
    return receipt, reply, read


def run(receipts, replies, read, start=START, end=END):
    payments, problems = receipt_payments(receipts, replies)
    return check(payments, read, PAYER, USDC, CHAIN, start, end, problems)


def extra_settlement(read, nonce, to=SELLER, value=10000, tx="0x" + "ab" * 32):
    pad = lambda a: "0x" + "0" * 24 + a.lower().removeprefix("0x")
    base = {"address": read["token"], "blockNumber": read["logs"][0]["blockNumber"], "blockHash": read["logs"][0]["blockHash"],
            "blockTimestamp": read["logs"][0]["blockTimestamp"], "transactionHash": tx, "removed": False}
    read["logs"] += [
        {**base, "topics": [AUTHORIZATION_USED, pad(PAYER), nonce], "data": "0x", "logIndex": "0x1"},
        {**base, "topics": [TRANSFER, pad(PAYER), pad(to)], "data": hex(value), "logIndex": "0x2"},
    ]


def test_real_payment_matches_the_chain():
    receipt, reply, read = load()
    out = run([receipt], {receipt["receipt_hash"]: reply}, read)
    assert out["result"] == CLEAN, out["reasons"]
    assert [m["tx"] for m in out["matched"]] == ["0x84a6b01510009b047ade90ece67bc3a39fed1b1857847dc3dcd0c7aefb593798"]
    assert combine("within_budget", out) == "within_budget"


def test_withheld_receipt_is_caught():
    _, _, read = load()
    out = run([], {}, read)
    assert out["result"] == REFUSED
    assert len(out["unmatched_settlements"]) == 1
    assert combine("within_budget", out) == REFUSED


def test_match_is_on_nonce_not_amount_and_payee():
    receipt, reply, read = load()
    extra_settlement(read, "0x" + "11" * 32)  # same amount, same payee, another nonce
    out = run([receipt], {receipt["receipt_hash"]: reply}, read)
    assert out["result"] == REFUSED
    assert any("has no receipt" in r for r in out["reasons"])


def test_settlement_with_other_amount_is_refused():
    receipt, reply, read = load()
    read["logs"][1]["data"] = hex(20000)
    out = run([receipt], {receipt["receipt_hash"]: reply}, read)
    assert out["result"] == REFUSED


def test_read_short_of_period_end_is_refused():
    receipt, reply, read = load()
    out = run([receipt], {receipt["receipt_hash"]: reply}, read, end=END + 1)
    assert out["result"] == REFUSED and "chain read stops before the period end" in out["reasons"]


def test_read_starting_late_is_refused():
    receipt, reply, read = load()
    out = run([receipt], {receipt["receipt_hash"]: reply}, read, start=START - 1)
    assert out["result"] == REFUSED


def test_missing_page_is_refused():
    receipt, reply, read = load()
    read["failed_pages"] = [[71600000, 71600199, "result is not a list"]]
    assert run([receipt], {receipt["receipt_hash"]: reply}, read)["result"] == REFUSED
    read["failed_pages"], read["pages"] = [], read["pages"] - 1
    assert run([receipt], {receipt["receipt_hash"]: reply}, read)["result"] == REFUSED


def test_reply_must_match_result_hash():
    receipt, reply, read = load()
    forged = copy.deepcopy(reply)
    forged["output"]["output"]["authorization"]["authorization"]["nonce"] = "0x" + "22" * 32
    out = run([receipt], {receipt["receipt_hash"]: forged}, read)
    assert out["result"] == REFUSED
    assert any("does not match result_hash" in r for r in out["reasons"])


def test_unsettled_receipt_is_listed_not_refused():
    receipt, reply, read = load()
    second = copy.deepcopy(receipt)
    second_reply = copy.deepcopy(reply)
    second_reply["output"]["output"]["authorization"]["authorization"]["nonce"] = "0x" + "33" * 32
    second.update(seq=2, receipt_hash="sha256:" + "0" * 64, result_hash=sha256_prefixed(canonical_json(second_reply["output"])))
    out = run([receipt, second], {receipt["receipt_hash"]: reply, second["receipt_hash"]: second_reply}, read)
    assert out["result"] == CLEAN and out["receipts_not_settled_in_read"] == [2]


def test_reorged_log_does_not_count_and_is_not_waved_through():
    """A node can mark a settlement as removed to hide it. It is not counted, and the read is no longer clean."""
    receipt, reply, read = load()
    for log in read["logs"]:
        log["removed"] = True
    out = run([], {}, read)
    assert out["result"] == REFUSED and out["unmatched_settlements"] == []
    assert judge([receipt], {receipt["receipt_hash"]: reply}, [read], 10**6)["result"] == REFUSED


def test_reader_records_a_page_that_is_not_a_list():
    calls = {"n": 0}

    def post(method, params):
        if method == "eth_chainId":
            return {"result": hex(CHAIN)}
        if method == "eth_getBlockByNumber":
            n = 1000 if params[0] == "latest" else int(params[0], 16)
            return {"result": {"number": hex(n), "hash": "0x" + "00" * 32, "timestamp": hex(1_000_000 + n)}}
        calls["n"] += 1
        a = int(params[0]["fromBlock"], 16)
        return {"jsonrpc": "2.0", "id": 1, "result": {"unexpected": True}} if a == 800 else {"result": []}

    read = read_chain("http://node.invalid", CHAIN, USDC, PAYER, 600, None, page_size=200, post=post, retries=2)
    assert read["pages"] == 3 and len(read["failed_pages"]) == 1 and read["failed_pages"][0][0] == 800
    payments, _ = receipt_payments([], {})
    out = check(payments, read, PAYER, USDC, CHAIN, 1_000_600, 1_001_000)
    assert out["result"] == REFUSED

def test_duplicate_read_is_idempotent():
    r, h, d = load()
    d["logs"] *= 3
    out = run([r], {r["receipt_hash"]: h}, d)
    assert out["result"] == CLEAN and len(out["matched"]) == 1

def test_conflicting_transfer_is_rejected_in_both_orders():
    r, h, d = load()
    a, t = d["logs"]
    conflict = dict(t, data=hex(20000))
    for logs in ([a, conflict, t], [a, t, conflict]):
        out = run([r], {r["receipt_hash"]: h}, dict(d, logs=logs))
        assert out["result"] == REFUSED and not out["matched"]

def test_no_cross_block_match():
    r, h, d = load()
    a, t = d["logs"]
    for field, value in (("blockHash", "0x"+"99"*32), ("blockNumber", hex(int(a["blockNumber"],16)+1)),
                         ("blockTimestamp", hex(int(a["blockTimestamp"],16)+1))):
        out = run([r], {r["receipt_hash"]: h}, dict(d, logs=[a,dict(t, **{field:value})]))
        assert out["result"] == REFUSED and not out["matched"]

def test_read_nonce_is_unique_across_transactions():
    r, h, d = load()
    extra_settlement(d, d["logs"][0]["topics"][2])
    out = run([r], {r["receipt_hash"]: h}, d)
    assert out["result"] == REFUSED and not out["matched"]

def test_payment_context_must_match():
    r, h, d = load()
    payments, _ = receipt_payments([r], {r["receipt_hash"]: h})
    for change in (dict(network="eip155:1"), dict(asset="0x"+"22"*20), dict(network=None)):
        out = check([dict(payments[0], **change)], d, PAYER, USDC, CHAIN, START, END)
        assert out["result"] == REFUSED and not out["matched"]

def test_duplicate_receipt_never_counts():
    r, h, d = load()
    out = run([r,r], {r["receipt_hash"]:h}, d)
    assert out["result"] == REFUSED and not out["matched"]

def test_missing_log_identity_fails_closed():
    r,h,d = load()
    for field in ("blockHash","transactionHash","logIndex","topics"):
        bad = copy.deepcopy(d)
        del bad["logs"][0][field]
        out = run([r], {r["receipt_hash"]:h}, bad)
        assert out["result"] == REFUSED and not out["matched"]


def test_invalid_read_cannot_imply_non_settlement():
    r, h, d = load()
    d["logs"] = []
    d["to_block_hash"] = d["from_block_hash"]
    out = run([r], {r["receipt_hash"]: h}, d)
    assert out["result"] == REFUSED
    assert not out["matched"] and not out["receipts_not_settled_in_read"]


def test_authorisation_must_pay_intended_recipient():
    r, h, d = load()
    r["intent"]["params"]["to"] = "0x" + "77" * 20
    out = run([r], {r["receipt_hash"]: h}, d)
    assert out["result"] == REFUSED and not out["matched"]


# a gap in the evidence must not hide what the rest already proves (raised by TruceHQ on x402-foundation/x402#3500)

def judge(receipts, replies, reads, cap, start=START, end=END, **kw):
    payments, problems = receipt_payments(receipts, replies)
    return judge_budget(payments, reads, kw.get("payer", PAYER), kw.get("token", USDC), kw.get("chain", CHAIN), start, end, cap, problems)


def test_budget_at_the_cap_and_one_unit_over():
    receipt, reply, read = load()
    replies = {receipt["receipt_hash"]: reply}
    assert judge([receipt], replies, [read], 10000)["result"] == WITHIN
    out = judge([receipt], replies, [read], 9999)
    assert (out["result"], out["proven_spent"], out["also"]) == (EXCEEDED, 10000, [])


def test_hiding_a_payment_does_not_hide_the_breach():
    receipt, reply, read = load()
    replies = {receipt["receipt_hash"]: reply}
    extra_settlement(read, "0x" + "11" * 32, value=5000)
    out = judge([receipt], replies, [read], 12000)
    assert (out["result"], out["proven_spent"]) == (EXCEEDED, 15000)
    assert any("has no receipt" in a for a in out["also"])
    assert judge([], {}, [read], 12000)["result"] == EXCEEDED  # nothing shown at all
    assert judge([receipt], replies, [read], 15000)["result"] == REFUSED  # under the cap, the gap still blocks "within"


def test_an_incomplete_read_can_prove_a_breach_but_never_respect():
    receipt, reply, read = load()
    replies = {receipt["receipt_hash"]: reply}
    read["failed_pages"] = [[1, 2, "no"]]
    assert judge([receipt], replies, [read], 9999)["result"] == EXCEEDED
    assert judge([receipt], replies, [read], 10000)["result"] == REFUSED


def test_nodes_that_disagree_count_only_what_all_of_them_show():
    receipt, reply, one = load()
    replies = {receipt["receipt_hash"]: reply}
    two = copy.deepcopy(one)
    two["rpc"] = "https://another.example"
    extra_settlement(two, "0x" + "11" * 32, value=5000)
    for reads in ([one, two], [two, one]):
        assert judge([receipt], replies, reads, 9999)["result"] == EXCEEDED
        out = judge([receipt], replies, reads, 12000)  # over the cap only with the disputed debit
        assert (out["result"], out["proven_spent"], out["urls"]) == (REFUSED, 10000, 2)
        assert "the reads disagree on at least one transfer" in out["also"]


def test_only_dated_spending_inside_the_period_proves_a_breach():
    receipt, reply, read = load()
    replies = {receipt["receipt_hash"]: reply}
    undated = copy.deepcopy(read)
    for log in undated["logs"]:
        log.pop("blockTimestamp")
    assert judge([receipt], replies, [undated], 9999)["result"] == REFUSED
    assert judge([receipt], replies, [read], 0, start=END, end=END)["result"] != EXCEEDED
    extra_settlement(read, "0x" + "11" * 32, to=PAYER, value=5000)  # moved to itself: nothing left the account
    assert judge([receipt], replies, [read], 12000)["proven_spent"] == 10000


def test_a_read_that_does_not_belong_supports_no_verdict():
    receipt, reply, read = load()
    replies = {receipt["receipt_hash"]: reply}
    assert judge([receipt], replies, [read], 0, payer=SELLER)["result"] == REFUSED
    assert judge([receipt], replies, [read], 0, chain=1)["result"] == REFUSED
    assert judge([receipt], replies, [read], 0, token="0x" + "11" * 20)["result"] == REFUSED
    bad = copy.deepcopy(read)
    bad["logs"].append({**bad["logs"][1], "data": hex(7)})  # same position, other content
    assert judge([receipt], replies, [bad], 0)["result"] == REFUSED
    for reads, cap in (([], 0), (None, 0), ([read], -1), ([read], True), ([read], "1"), ([None], 0)):
        assert judge([receipt], replies, reads, cap)["result"] == REFUSED



def direct_transfer(read, value, time=None):
    first = read["logs"][0]
    read["logs"].append({**first, "transactionHash": "0x" + "cc" * 32, "logIndex": "0x9", "data": hex(value),
                         "topics": [TRANSFER, "0x" + "0" * 24 + PAYER[2:].lower(), "0x" + "0" * 24 + "5e" * 20],
                         **({} if time is None else {"blockTimestamp": time})})


def test_money_that_leaves_outside_eip3009_counts_against_the_budget():
    receipt, reply, read = load()
    replies = {receipt["receipt_hash"]: reply}
    direct_transfer(read, 500000)
    out = judge([receipt], replies, [read], 12000)
    assert (out["result"], out["proven_spent"]) == (EXCEEDED, 510000)
    assert judge([receipt], replies, [read], 10**6)["result"] == REFUSED  # under the cap, but no receipt covers it
    seen = run([receipt], replies, read)
    assert seen["result"] == REFUSED and [t["value"] for t in seen.get("other_transfers", [])] == [500000]


def test_the_amount_signed_must_be_the_amount_of_the_receipt():
    receipt, reply, _ = load()
    reply = copy.deepcopy(reply)
    reply["output"]["output"]["authorization"]["authorization"]["value"] = "1000000"
    receipt = {**receipt, "result_hash": sha256_prefixed(canonical_json(reply["output"]))}
    payments, problems = receipt_payments([receipt], {receipt["receipt_hash"]: reply})
    assert payments == [] and "invalid authorization" in problems[0]


def test_a_block_time_of_zero_is_a_time():
    receipt, reply, read = load()
    direct_transfer(read, 5000, time=0)
    read["from_block_timestamp"] = 0
    read["logs"][-1].update(blockNumber=hex(read["from_block"]), blockHash=read["from_block_hash"])
    assert judge([receipt], {receipt["receipt_hash"]: reply}, [read], 12000)["result"] == WITHIN


def test_a_signed_authorization_that_can_still_settle_uses_up_the_budget():
    receipt, reply, read = load()
    payments, _ = receipt_payments([receipt], {receipt["receipt_hash"]: reply})
    for deadline, expected in ((read["to_block_timestamp"], WITHIN), (read["to_block_timestamp"] + 1, REFUSED), ("soon", REFUSED), (None, REFUSED)):
        waiting = {**payments[0], "seq": 2, "nonce": "0x" + "2" * 64, "valid_before": deadline}
        out = judge_budget([*payments, waiting], [read], PAYER, payments[0]["asset"], read["chain_id"], START, END, 10000)
        assert out["result"] == expected, deadline
        assert out["can_still_settle"] == (0 if expected == WITHIN else 10000)


def test_a_read_about_someone_else_names_no_missing_receipt():
    receipt, reply, read = load()
    payments, _ = receipt_payments([receipt], {receipt["receipt_hash"]: reply})
    for payer, token, chain in (("0x" + "11" * 20, USDC, CHAIN), (PAYER, "0x" + "22" * 20, CHAIN), (PAYER, USDC, 1)):
        out = check(payments, read, payer, token, chain, START, END)
        assert out["result"] == REFUSED and out["reasons"] == ["chain read is for another payer, token or chain"]
        assert not out["unmatched_settlements"] and not out["matched"] and "other_transfers" not in out
        assert check([], read, payer, token, chain, START, END) == out


def test_the_case_of_an_address_changes_nothing():
    receipt, reply, read = load()
    payments, _ = receipt_payments([receipt], {receipt["receipt_hash"]: reply})
    loud = [{**p, **{k: "0x" + p[k][2:].upper() for k in ("from", "to", "asset")}} for p in payments]
    assert check(loud, read, PAYER, USDC, CHAIN, START, END) == check(payments, read, PAYER, USDC, CHAIN, START, END)
    assert check(loud, read, PAYER, USDC, CHAIN, START, END)["result"] == CLEAN


def test_the_case_of_an_address_changes_no_budget():
    receipt, reply, read = load()
    payments, _ = receipt_payments([receipt], {receipt["receipt_hash"]: reply})
    to_itself = {**payments[0], "seq": 99, "nonce": "0x" + "33" * 32, "to": PAYER.lower(), "value": 5000, "valid_before": str(END + 10**6)}
    loud = {**to_itself, "to": "0x" + PAYER[2:].upper()}
    quiet, noisy = (judge_budget(payments + [p], [read], PAYER, USDC, CHAIN, START, END, 10_000) for p in (to_itself, loud))
    assert quiet == noisy and quiet["result"] == WITHIN and quiet["can_still_settle"] == 0


def test_a_node_of_another_chain_is_not_read():
    import pytest

    with pytest.raises(ValueError, match="another chain"):
        read_chain("http://node.invalid", CHAIN, USDC, PAYER, 600, post=lambda m, p: {"result": "0x1"} if m == "eth_chainId" else {})
