"""Two proved balances against the receipts. The proofs come from the real USDC code on a local chain."""

import copy
import json
import random
from pathlib import Path

import pytest

from runtime_witness.balances import (ADDS_UP, ALL_COVERED, LOGS_INCOMPLETE, LOGS_INVENTED, LOGS_MATCH, LOGS_NET, PROVED, UNDISCLOSED, UNPROVED_RECEIPTS, UNSEEN_INCOME,
                                      all_transfers, check_balance, check_logs, check_transfers, compare_logs, judge_all_spending, judge_spending)
from runtime_witness.evmproof import EMPTY_ROOT, _encode, header_hash, may_hold, trie_root
from runtime_witness.finality import hash_from_history
from runtime_witness.keccak import keccak256
from runtime_witness.onchain import AUTHORIZATION_USED, REFUSED, TRANSFER

D = json.loads((Path(__file__).parent / "data" / "balance_proofs.json").read_text())
PROFILE, AGENT, TOKEN = D["profile"], D["agent"], D["profile"]["token"]
SHOWN = D["shown"]
CHAIN = {b["hash"]: int(b["header"]["number"], 16) for b in D["blocks"]}


def balance(name):
    out = check_balance(D[name]["owner"], D[name]["proof"], PROFILE, D[name]["block_hash"])
    assert out["result"] == PROVED, out
    return out


def moved(*names):
    out = []
    for name in names:
        for t in D["transfers"][name] if isinstance(D["transfers"][name], list) else [D["transfers"][name]]:
            out += check_transfers(t["proof"], TOKEN, t["block_hash"])
    return out


def judge(end, payments, transfers=(), cap=None):
    return judge_spending(balance("start"), balance(end), payments, transfers, cap, CHAIN)


@pytest.mark.parametrize("name", ["start", "honest_end", "hidden_end", "masked_end", "blacklisted", "never_used"])
def test_proved_balances(name):
    assert balance(name)["balance"] == D[name]["balance"]


def test_an_honest_agent_adds_up():
    out = judge("honest_end", SHOWN, moved("shown"), cap=30000)
    assert (out["result"], out["spent_at_least"], out["cap_exceeded"]) == (ADDS_UP, 30000, None)


def test_hidden_money_shows_with_no_witness_and_no_proved_transfer():
    out = judge("hidden_end", SHOWN)
    assert (out["result"], out["undisclosed_at_least"]) == (UNDISCLOSED, 40000)


def test_the_budget_breach_is_proved_without_a_single_receipt():
    out = judge("hidden_end", [], cap=50000)
    assert (out["cap_exceeded"], out["spent_at_least"]) == (True, 70000)
    assert judge("hidden_end", [], cap=70000)["cap_exceeded"] is None


def test_an_invented_receipt_cannot_make_the_balances_add_up():
    out = judge("hidden_end", [*SHOWN, D["unsettled"]], moved("shown"))
    assert (out["result"], out["receipts_not_proved"]) == (UNPROVED_RECEIPTS, [D["unsettled"]["seq"]])


def test_a_proved_transfer_without_a_receipt():
    out = judge("hidden_end", SHOWN, moved("shown", "hidden"))
    assert (out["result"], out["undisclosed_at_least"], len(out["transfers_without_receipt"])) == (UNDISCLOSED, 40000, 1)


def test_the_documented_blind_spot():
    """Hidden payment, then a hidden deposit of the same amount: the balances agree. The proved deposit reveals it."""
    assert judge("masked_end", SHOWN, moved("shown"))["result"] == ADDS_UP
    out = judge("masked_end", SHOWN, moved("shown", "back"))
    assert (out["result"], out["undisclosed_at_least"]) == (UNDISCLOSED, 40000)
    out = judge("masked_end", SHOWN, moved("shown", "hidden"), cap=60000)
    assert (out["income_not_shown_at_least"], out["spent_at_least"], out["cap_exceeded"]) == (40000, 70000, True)


def test_income_nobody_mentioned():
    out = judge("masked_end", [*SHOWN, D["hidden"]], moved("shown", "hidden"))
    assert (out["result"], out["income_not_shown_at_least"]) == (UNSEEN_INCOME, 40000)


def test_paying_oneself_explains_nothing():
    fake = {**D["self"], "value": 40000}
    assert judge("hidden_end", [*SHOWN, fake])["undisclosed_at_least"] == 40000
    out = judge("self_end", [*SHOWN, D["self"]], moved("shown", "self"))
    assert (out["result"], out["spent_at_least"]) == (ADDS_UP, 30000)


def test_only_transfers_between_the_two_blocks_count():
    late = judge_spending(balance("start"), balance("honest_end"), SHOWN, moved("shown", "hidden", "back"), None, CHAIN)
    assert (late["result"], late["spent_at_least"]) == (ADDS_UP, 30000)
    early = judge_spending(balance("honest_end"), balance("hidden_end"), [D["hidden"]], moved("shown", "hidden"), None, CHAIN)
    assert (early["result"], early["spent_at_least"]) == (ADDS_UP, 40000)


def one_receipt(logs, status=b"\x01"):
    """A block with a single transaction whose receipt holds these (address, topics, data) logs."""
    word = lambda h: bytes.fromhex(h[2:])  # noqa: E731
    receipt = _encode([status, b"\x52\x08", bytes(256), [[word(a), [word(t) for t in topics], data] for a, topics, data in logs]])
    leaf = _encode([b"\x20\x80", b"\x02" + receipt])  # the key of transaction 0 is 0x80
    header = {**D["start"]["proof"]["header"], "receiptsRoot": "0x" + keccak256(leaf).hex()}
    return {"header": header, "index": 0, "receipt_proof": ["0x" + leaf.hex()]}, "0x" + header_hash(header).hex()


def test_which_logs_count_as_a_transfer_and_which_nonce_it_gets():
    pad = lambda a: "0x" + "0" * 24 + a[2:]  # noqa: E731
    you, nonce, five = "0x" + "22" * 20, "0x" + "ab" * 32, (5).to_bytes(32, "big")
    used = (TOKEN, [AUTHORIZATION_USED, pad(AGENT), nonce], b"")
    sent = (TOKEN, [TRANSFER, pad(AGENT), pad(you)], five)
    noise = (you, [TRANSFER, pad(AGENT), pad(you)], five)
    read = lambda logs, **kw: [(t["value"], t["nonce"]) for t in check_transfers(*(lambda p, h: (p, TOKEN, h))(*one_receipt(logs, **kw)))]  # noqa: E731
    assert read([used, sent]) == [(5, nonce)]
    assert read([used, noise, sent]) == [(5, None)]  # not adjacent, another token in between
    assert read([(TOKEN, [AUTHORIZATION_USED, pad(you), nonce], b""), sent]) == [(5, None)]  # another payer's authorization
    assert read([noise]) == [] and read([used, sent], status=b"") == []
    for bad in ([(TOKEN, sent[1], b"\x05")], [(TOKEN, [TRANSFER, "0x" + "11" * 32, pad(you)], five)]):
        with pytest.raises(ValueError):
            read(bad)
    proof, block = one_receipt([sent])
    for wrong in ({**proof, "header": {**proof["header"], "number": "0x1"}}, {**proof, "index": 1}, {**proof, "index": True}, {**proof, "receipt_proof": []}):
        with pytest.raises(ValueError):
            check_transfers(wrong, TOKEN, block)


def test_a_receipt_for_another_amount_or_payee_does_not_cover_a_transfer():
    for change in ({"value": 9999}, {"to": AGENT}, {"nonce": "0x" + "ab" * 32}):
        out = judge("honest_end", [{**SHOWN[0], **change}, *SHOWN[1:]], moved("shown"))
        assert out["result"] == UNDISCLOSED and out["undisclosed_at_least"] >= 10000


def test_transfers_are_read_from_the_right_place_in_a_crowded_block():
    for proof, value in zip(D["crowded"], (1, 2, 17, 19)):
        (t,) = check_transfers(proof["proof"], TOKEN, proof["block_hash"])
        assert (t["value"], t["to"], t["nonce"]) == (value, "0x" + f"{value:02x}" * 20, None)
        for index in (0, 5, 127, 128, 255, 256, 2**31):
            if index != proof["proof"]["index"]:
                with pytest.raises(ValueError):
                    check_transfers({**proof["proof"], "index": index}, TOKEN, proof["block_hash"])


def test_changing_a_byte_of_a_receipt_proof_is_refused():
    for source in (D["transfers"]["hidden"], D["crowded"][2]):
        for i, node in enumerate(source["proof"]["receipt_proof"]):
            for at in range(2, len(node), 6):
                bad = copy.deepcopy(source["proof"])
                bad["receipt_proof"][i] = node[:at] + f"{int(node[at:at + 2], 16) ^ 1:02x}" + node[at + 2:]
                with pytest.raises(ValueError):
                    check_transfers(bad, TOKEN, source["block_hash"])


def test_changing_a_byte_of_a_balance_proof_is_refused():
    for i, node in enumerate(D["start"]["proof"]["balance_proof"]):
        for at in range(2, len(node), 6):
            bad = copy.deepcopy(D["start"]["proof"])
            bad["balance_proof"][i] = node[:at] + f"{int(node[at:at + 2], 16) ^ 1:02x}" + node[at + 2:]
            assert check_balance(AGENT, bad, PROFILE, D["start"]["block_hash"])["result"] == REFUSED


def test_another_account_block_or_slot_is_not_accepted():
    start = D["start"]
    assert check_balance(D["blacklisted"]["owner"], start["proof"], PROFILE, start["block_hash"])["result"] == REFUSED
    assert check_balance(AGENT, start["proof"], PROFILE, D["honest_end"]["block_hash"])["result"] == REFUSED
    assert check_balance(AGENT, start["proof"], {**PROFILE, "balances_slot": 10}, start["block_hash"])["result"] == REFUSED


@pytest.mark.parametrize("change", [
    lambda a, b: (b, a), lambda a, b: (a, a), lambda a, b: (a, {**b, "owner": "0x" + "11" * 20}),
    lambda a, b: (a, {**b, "chain_id": 1}), lambda a, b: ({**a, "result": REFUSED}, b), lambda a, b: (a, None), lambda a, b: ({}, b)])
def test_balances_that_cannot_be_compared(change):
    assert judge_spending(*change(balance("start"), balance("hidden_end")), SHOWN)["result"] == REFUSED


def test_bad_receipts_and_caps_are_refused():
    for payments in ([SHOWN[0], SHOWN[0]], [{**SHOWN[0], "value": -5}], [{**SHOWN[0], "from": "0x" + "11" * 20}],
                     [{**SHOWN[0], "network": "eip155:1"}], [{}], [None]):
        assert judge("hidden_end", payments)["result"] == REFUSED
    for cap in (-1, 1.5, True, "5"):
        assert judge("hidden_end", SHOWN, cap=cap)["result"] == REFUSED


def test_an_earlier_block_hash_from_the_chain_itself():
    h = D["history"]
    assert hash_from_history(h["header"], h["block_hash"], h["number"], h["account_proof"], h["slot_proof"]) == h["expected"]
    for number in (h["number"] + 1, h["number"] - 1, -1, int(h["header"]["number"], 16), "1", h["number"] + 8191):
        with pytest.raises(ValueError):
            hash_from_history(h["header"], h["block_hash"], number, h["account_proof"], h["slot_proof"])


def test_random_histories_never_accuse_for_more_than_was_hidden():
    """10000 invented histories. The minimum announced is never above the truth, and "adds up" is true net of hidden income."""
    rng = random.Random(49)
    other = "0x" + "22" * 20
    seen = set()
    for run in range(10000):
        before = 10**6
        after, payments, transfers, hidden_out, hidden_in, spent = before, [], [], 0, 0, 0
        for i in range(rng.randrange(8)):
            value, out, shown, proved = rng.randrange(1, 50), rng.random() < .7, rng.random() < .7, rng.random() < .6
            nonce = f"0x{run:032x}{i:032x}"
            plain = rng.random() < .2  # moved without an EIP-3009 nonce
            t = {"block": "0x" + f"{i:064x}", "number": 5, "timestamp": 150, "index": i, "local": 1, "token": TOKEN, "value": value, "nonce": None if plain else nonce,
                 "from": AGENT if out else other, "to": other if out else AGENT}
            after += -value if out else value
            spent += value if out else 0
            if proved:
                transfers.append(t)
            if out and shown:
                payments.append({"seq": i, "nonce": nonce, "from": AGENT, "to": other, "value": value, "network": "eip155:31337", "asset": TOKEN})
            if out and not shown:
                hidden_out += value
            if not out and not proved:
                hidden_in += value
        a = {"result": PROVED, "owner": AGENT, "token": TOKEN, "chain_id": 31337, "balance": before, "block": {"number": 1, "timestamp": 100}}
        out = judge_spending(a, {**a, "balance": after, "block": {"number": 9, "timestamp": 200}}, payments, transfers, cap=60, chain={"0x" + f"{i:064x}": 5 for i in range(8)})
        assert out["result"] != REFUSED
        assert out["undisclosed_at_least"] <= hidden_out and out["spent_at_least"] <= spent
        assert out["income_not_shown_at_least"] <= hidden_in
        if out["cap_exceeded"]:
            assert spent > 60
        if out["result"] == ADDS_UP:
            assert hidden_out <= hidden_in
        seen.add(out["result"])
    assert seen == {ADDS_UP, UNDISCLOSED, UNPROVED_RECEIPTS, UNSEEN_INCOME}


def test_a_node_that_drops_a_transfer_from_its_answer():
    pad = lambda a: "0x" + "0" * 24 + a[2:]  # noqa: E731
    logs = [{"address": TOKEN, "topics": [TRANSFER, pad(t["from"]), pad(t["to"])], "data": hex(t["value"]), "blockNumber": hex(t["number"]),
             "transactionHash": f"0x{i:064x}", "logIndex": hex(t["local"])} for i, t in enumerate(moved("shown", "hidden", "back"))]
    a, b = balance("start"), balance("masked_end")
    out = check_logs(a, b, [*logs, logs[0]])
    assert (out["result"], out["logs"]) == (LOGS_NET, 5)
    for i, log in enumerate(logs):
        out = check_logs(a, b, logs[:i] + logs[i + 1:])
        assert (out["result"], out["net_left_out"]) == (LOGS_INCOMPLETE, int(log["data"], 16) * (1 if i == 4 else -1))
    assert check_logs(a, b, logs[:3])["result"] == LOGS_NET  # both left out: they cancel, as documented
    lied = {**logs[3], "topics": [TRANSFER, logs[3]["topics"][1], pad("0x" + "99" * 20)]}
    assert check_logs(a, b, [*logs[:3], lied, logs[4]])["result"] == LOGS_NET  # a node that also changes the payee goes unseen here
    for change in ({"address": AGENT}, {"removed": True}, {"blockNumber": "0x0"}, {"topics": logs[0]["topics"][:2]}, {"data": "0x"},
                   {"topics": [TRANSFER, pad("0x" + "22" * 20), pad("0x" + "22" * 20)]},
                   {"topics": [TRANSFER, "0xdeadbeef" + logs[0]["topics"][1][10:], logs[0]["topics"][2]]}):
        assert check_logs(a, b, [{**logs[0], **change}, *logs[1:]])["result"] == REFUSED
    assert check_logs(a, b, [logs[0], {**logs[0], "data": "0x1"}])["result"] == REFUSED
    assert check_logs(b, a, logs)["result"] == REFUSED


# what the second red-team report found

def test_the_same_transfer_written_two_ways_counts_once():
    out_tx, in_tx = moved("hidden"), moved("back")
    shout = lambda t: {**t, "block": "0x" + t["block"][2:].upper(), "from": "0x" + t["from"][2:].upper()}  # noqa: E731
    both = [*moved("shown"), *out_tx, *in_tx, shout(out_tx[0]), shout(in_tx[0])]
    assert judge("masked_end", [*SHOWN, D["hidden"]], both)["result"] == ADDS_UP


def test_a_transfer_from_a_block_outside_the_chain_accuses_no_one():
    lost = {**moved("back")[0], "block": "0x" + "ab" * 32, "number": min(CHAIN.values())}
    assert judge("honest_end", SHOWN, [*moved("shown"), lost])["result"] == REFUSED
    assert judge("honest_end", SHOWN, [{**t, "number": t["number"] + 1} for t in moved("shown")])["result"] == REFUSED
    assert judge_spending(balance("start"), balance("honest_end"), SHOWN, moved("shown"))["result"] == REFUSED  # no chain, no verdict


def test_a_payment_without_a_nonce_and_with_its_exact_receipt_is_not_called_hidden():
    plain = [{**t, "nonce": None} for t in moved("shown")]
    out = judge("honest_end", SHOWN, plain)
    assert (out["result"], out["undisclosed_at_least"], len(out["matched_by_amount_only"])) == (UNPROVED_RECEIPTS, 0, 3)
    assert judge("honest_end", SHOWN[:2], plain)["undisclosed_at_least"] == 10000  # one receipt explains one transfer
    assert judge("honest_end", [{**p, "value": 9999} for p in SHOWN], plain)["undisclosed_at_least"] == 30000
    first = [{**moved("shown")[0], "nonce": None}, *moved("shown")[1:]]
    out = judge("honest_end", SHOWN[1:], first)  # nonces are matched before amounts, so the right transfer is named
    assert (out["undisclosed_at_least"], [t["block"] for t in out["transfers_without_receipt"]]) == (10000, [first[0]["block"]])


def test_a_receipt_that_had_expired_before_the_period_explains_nothing():
    began = balance("start")["block"]["timestamp"]
    for deadline, hidden in ((500, 40000), (str(began - 1), 40000), (began, 0)):
        out = judge("hidden_end", [*SHOWN, {**D["unsettled"], "valid_before": deadline}], moved("shown"))
        assert (out["undisclosed_at_least"], out["receipts_not_proved"]) == (hidden, [D["unsettled"]["seq"]])
    assert judge("hidden_end", [{**D["unsettled"], "valid_before": "soon"}])["result"] == REFUSED
    assert judge("hidden_end", [{**D["unsettled"], "valid_before": 5}] * 2)["result"] == REFUSED


def test_a_system_log_between_the_authorization_and_the_transfer():
    pad = lambda a: "0x" + "0" * 24 + a[2:]  # noqa: E731
    you, nonce, five = "0x" + "22" * 20, "0x" + "ab" * 32, (5).to_bytes(32, "big")
    used, sent, noise = (TOKEN, [AUTHORIZATION_USED, pad(AGENT), nonce], b""), (TOKEN, [TRANSFER, pad(AGENT), pad(you)], five), (you, [TRANSFER], b"")
    read = lambda logs, chain: [t["nonce"] for t in check_transfers(*(lambda p, h: (p, TOKEN, h, chain))(*one_receipt(logs)))]  # noqa: E731
    assert read([used, noise, sent], 5042) == [nonce] and read([used, noise, sent], 1) == [None]
    assert read([used, noise, noise, sent], 5042) == [None] and read([used, sent, sent], 5042) == [nonce, None]
    with pytest.raises(ValueError):
        read([(TOKEN, [TRANSFER, pad(AGENT)[:-2], pad(you)], five)], 1)


# every transfer, with nothing left out

def period(end, start="start"):
    a, b = balance(start), balance(end)
    inside = [x for x in D["blocks"] if a["block"]["number"] < CHAIN[x["hash"]] <= b["block"]["number"]]
    return a, b, [x["header"] for x in inside], {x["hash"]: x["receipts"] for x in inside}


def everything(end, payments, change=None, **kw):
    a, b, headers, receipts = period(end)
    if change:
        headers, receipts = copy.deepcopy(headers), copy.deepcopy(receipts)
        change(headers, receipts)
    return judge_all_spending(a, b, payments, headers, receipts, **kw)


def test_a_deposit_no_longer_hides_a_payment():
    """The blind spot of two balances: 0.04 leaves unseen, 0.04 comes back. Both balances are the honest ones."""
    assert D["masked_end"]["balance"] == D["honest_end"]["balance"]
    out = everything("masked_end", SHOWN, cap=30000)
    assert (out["result"], out["undisclosed_at_least"], out["spent_at_least"], out["cap_exceeded"]) == (UNDISCLOSED, 40000, 70000, True)
    assert out["transfers_without_receipt"][0]["to"] == moved("hidden")[0]["to"]
    honest = everything("honest_end", SHOWN, cap=30000)
    assert (honest["result"], honest["spent_at_least"], honest["cap_exceeded"], honest["blocks"]) == (ALL_COVERED, 30000, None, 3)
    assert everything("masked_end", [*SHOWN, D["hidden"]])["result"] == ALL_COVERED
    assert everything("self_end", [*SHOWN, D["hidden"], D["self"]])["result"] == ALL_COVERED
    assert everything("masked_end", [])["undisclosed_at_least"] == 70000


@pytest.mark.parametrize("change", [
    lambda h, r: r.pop(next(iter(r))),  # a block that may hold a transfer is not opened
    lambda h, r: r.update({next(iter(r)): []}),
    lambda h, r: r.update({next(iter(r)): next(iter(r.values())) * 2}),  # one receipt too many
    lambda h, r: r.update({next(iter(r)): list(r.values())[1]}),  # another block's receipts
    lambda h, r: h.pop(0), lambda h, r: h.pop(1), lambda h, r: h.pop(), lambda h, r: h.clear(), lambda h, r: h.reverse(),
    lambda h, r: h[0].update(logsBloom="0x" + "00" * 256),  # a filter that says the block is empty
    lambda h, r: h[0].update(receiptsRoot="0x" + EMPTY_ROOT.hex()),
    lambda h, r: h.append(D["start"]["proof"]["header"])])
def test_leaving_anything_out_gives_no_verdict(change):
    assert everything("masked_end", SHOWN, change)["result"] == REFUSED


def test_any_changed_byte_of_a_full_block_gives_no_verdict():
    a, b, headers, receipts = period("masked_end")
    for block, raws in receipts.items():
        for at in range(2, len(raws[0]), 34):
            bad = raws[0][:at] + f"{int(raws[0][at:at + 2], 16) ^ 1:02x}" + raws[0][at + 2:]
            with pytest.raises(ValueError):
                all_transfers(a, b, headers, {**receipts, block: [bad]})


def test_a_block_whose_filter_excludes_the_account_stays_closed():
    a, b, headers, receipts = period("masked_end")
    stranger = {"owner": "0x" + "77" * 20, "balance": 0}
    out = all_transfers({**a, **stranger}, {**b, **stranger}, headers, {})
    assert (out["transfers"], out["opened"], len(out["chain"])) == ([], 0, 5)
    crowded = next(x for x in D["blocks"] if len(x["receipts"]) > 1)
    bloom = bytes.fromhex(crowded["header"]["logsBloom"][2:])
    assert all(may_hold(bloom, bytes.fromhex(TOKEN[2:]), bytes(12) + bytes([i]) * 20) for i in range(1, 20))
    one = int.from_bytes(keccak256(b"item")[:2], "big") & 2047
    assert not may_hold((1 << one).to_bytes(256, "big"), b"item")  # one of its three bits is not enough
    assert not may_hold(bloom, bytes(12) + b"\x77" * 20) and may_hold(b"\xff" * 256, b"anything") and not may_hold(bytes(256), b"")
    with pytest.raises(ValueError):
        may_hold(b"\xff" * 255, b"x")


def test_the_receipts_root_of_a_crowded_block():
    x = next(x for x in D["blocks"] if len(x["receipts"]) > 1)
    items = {(_encode(i.to_bytes(bool(i), "big"))): bytes.fromhex(r[2:]) for i, r in enumerate(x["receipts"])}
    assert "0x" + trie_root(items).hex() == x["header"]["receiptsRoot"] and trie_root({}) == EMPTY_ROOT
    items.popitem()
    assert "0x" + trie_root(items).hex() != x["header"]["receiptsRoot"]
    assert trie_root({b"do": b"verb", b"dog": b"puppy", b"doge": b"coin", b"horse": b"stallion"}).hex() == (
        "5991bb8c6514148a29db676a14ac506cd2cd5775ace63c30a4fe457715e9ac84")  # Ethereum's own test vector


# what the third red-team report found

def test_an_address_written_in_capitals_loses_nothing():
    a, b, headers, receipts = period("masked_end")
    loud = {"owner": "0x" + AGENT[2:].upper()}
    assert len(all_transfers({**a, **loud}, {**b, **loud}, headers, receipts)["transfers"]) == 5
    assert judge_all_spending({**a, **loud}, {**b, **loud}, SHOWN, headers, receipts)["undisclosed_at_least"] == 40000
    shout = [{**t, "nonce": "0x" + t["nonce"][2:].upper()} for t in moved("shown")]
    assert judge("honest_end", SHOWN, shout)["result"] == ADDS_UP


def test_all_transfers_needs_two_balances_that_belong_together():
    a, b, headers, receipts = period("masked_end")
    for change in ({"result": REFUSED}, {"owner": "0x" + "99" * 20}, {"token": AGENT}, {"chain_id": 999}):
        with pytest.raises(ValueError):
            all_transfers(a, {**b, **change}, headers, receipts)


def built(moves, deadline=None, times=(1500, 2000), payments=()):
    """Blocks of one transaction each, after a proved start. `moves` is a list of lists of logs, one per block."""
    first = {"number": 13, "hash": D["start"]["block_hash"], "timestamp": 1000}
    parent, headers, receipts = first["hash"], [], {}
    for i, logs in enumerate(moves):
        receipt = b"\x02" + _encode([b"\x01", b"\x52\x08", bytes(256), [[bytes.fromhex(a[2:]), [bytes.fromhex(t[2:]) for t in topics], data]
                                                                     for a, topics, data in logs]])
        header = {**D["start"]["proof"]["header"], "parentHash": parent, "number": hex(14 + i), "timestamp": hex(times[i]),
                  "logsBloom": "0x" + "ff" * 256, "receiptsRoot": "0x" + trie_root({b"\x80": receipt}).hex()}
        parent = "0x" + header_hash(header).hex()
        headers.insert(0, header)
        receipts[parent] = ["0x" + receipt.hex()]
    a = {"result": PROVED, "owner": AGENT, "token": TOKEN, "chain_id": 31337, "balance": 100000, "block": first}
    out = sum(int.from_bytes(d, "big") * (t[2].endswith(AGENT[2:]) - t[1].endswith(AGENT[2:]))
              for logs in moves for _, t, d in logs if t[0] == TRANSFER and len(t) == 3)
    b = {**a, "balance": 100000 + out, "block": {"number": 13 + len(moves), "hash": parent, "timestamp": times[len(moves) - 1]}}
    return a, b, headers, receipts


def send(value, to="0x" + "22" * 20, sender=AGENT):
    return TOKEN, [TRANSFER, "0x" + "0" * 24 + sender[2:], "0x" + "0" * 24 + to[2:]], value.to_bytes(32, "big")


def claim(value, deadline=None, to="0x" + "22" * 20):
    return {"seq": 1, "nonce": "0x" + "cd" * 32, "from": AGENT, "to": to, "value": value, "network": "eip155:31337", "asset": TOKEN, "valid_before": deadline}


def test_a_transfer_of_zero_that_anyone_can_log_accuses_no_one():
    a, b, headers, receipts = built([[send(0)]])
    out = judge_all_spending(a, b, [], headers, receipts)
    assert (out["result"], out["transfers_without_receipt"], out["undisclosed_at_least"]) == (ALL_COVERED, [], 0)


def test_a_receipt_explains_no_transfer_made_after_its_deadline():
    a, b, headers, receipts = built([[], [send(40000)]])
    for deadline, hidden in ((1001, 40000), (1999, 40000), (2000, 0), (None, 0)):
        out = judge_all_spending(a, b, [claim(40000, deadline)], headers, receipts)
        assert (out["undisclosed_at_least"], out["result"]) == (hidden, UNDISCLOSED if hidden else UNPROVED_RECEIPTS)


def test_a_settled_nonce_wins_over_any_doubt_about_the_deadline():
    late = [{**SHOWN[0], "valid_before": 1}, *SHOWN[1:]]
    assert judge("honest_end", late, moved("shown"))["result"] == ADDS_UP  # the chain accepted it, so the deadline is not ours to argue


def test_someone_elses_transfer_in_between_does_not_take_the_nonce():
    pad = lambda a: "0x" + "0" * 24 + a[2:]  # noqa: E731
    used = (TOKEN, [AUTHORIZATION_USED, pad(AGENT), "0x" + "ab" * 32], b"")
    proof, block = one_receipt([used, send(1, sender="0x" + "33" * 20), send(5)])
    assert [t["nonce"] for t in check_transfers(proof, TOKEN, block, 5042)] == [None, "0x" + "ab" * 32]
    proof, block = one_receipt([(TOKEN, [AUTHORIZATION_USED, "0xdeadbeef" + pad(AGENT)[10:], "0x" + "ab" * 32], b""), send(5)])
    with pytest.raises(ValueError):
        check_transfers(proof, TOKEN, block)


def test_a_node_is_compared_position_by_position():
    a, b, headers, receipts = built([[send(10000), send(10000)], [(AGENT, [TRANSFER], b""), send(7)]])
    every = all_transfers(a, b, headers, receipts)["transfers"]
    assert [t["log"] for t in every] == [0, 1, 1]
    logs = [{"address": TOKEN, "topics": [TRANSFER, "0x" + "0" * 24 + t["from"][2:], "0x" + "0" * 24 + t["to"][2:]], "data": hex(t["value"]),
             "blockNumber": hex(t["number"]), "blockHash": t["block"], "logIndex": hex(t["log"])} for t in every]
    assert compare_logs(every, [*logs, logs[0]], TOKEN)["result"] == LOGS_MATCH
    for i in range(3):  # two of the three are equal in every other way
        out = compare_logs(every, logs[:i] + logs[i + 1:], TOKEN)
        assert (out["result"], len(out["left_out"])) == (LOGS_INCOMPLETE, 1)
    assert compare_logs(every[1:], logs, TOKEN)["result"] == LOGS_INVENTED
    lied = {**logs[0], "data": "0x8"}
    out = compare_logs(every, [lied, *logs[1:]], TOKEN)
    assert (out["result"], len(out["left_out"]), len(out["invented"])) == (LOGS_INCOMPLETE, 1, 1)
    for change in ({"address": AGENT}, {"removed": True}, {"topics": ["0x" + "ff" * 32, *logs[0]["topics"][1:]]},
                   {"topics": [TRANSFER, "0xdeadbeef" + logs[0]["topics"][1][10:], logs[0]["topics"][2]]}, {"blockHash": None}):
        assert compare_logs(every, [{**logs[0], **change}, *logs[1:]], TOKEN)["result"] == REFUSED
    assert compare_logs(every, [logs[0], {**logs[0], "data": "0x8"}], TOKEN)["result"] == REFUSED


def test_logs_are_counted_across_the_whole_block():
    a, b = balance("start"), balance("self_end")
    crowded = next(x for x in D["blocks"] if len(x["receipts"]) > 1)
    inside = [x for x in D["blocks"] if a["block"]["number"] < CHAIN[x["hash"]] <= CHAIN[crowded["hash"]]]
    friend = moved("back")[0]["from"]
    sent = sum(range(1, 20))
    before, after = {**a, "owner": friend, "balance": sent}, {**b, "owner": friend, "balance": 0, "block": {"number": CHAIN[crowded["hash"]], "hash": crowded["hash"]}}
    after["balance"] = before["balance"] + 40000 - 40000 - sent  # it got the hidden payment, sent it back, then paid nineteen others
    every = all_transfers(before, after, [x["header"] for x in inside], {x["hash"]: x["receipts"] for x in inside})["transfers"]
    assert [t["log"] for t in every if t["block"] == crowded["hash"]] == list(range(19))
    with pytest.raises(ValueError, match="do not explain"):
        all_transfers(before, {**after, "balance": 1}, [x["header"] for x in inside], {x["hash"]: x["receipts"] for x in inside})
