"""One purchase, one payment. The seller cuts the line, the agent loses its memory, the node lies: the money leaves once."""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

pytest.importorskip("x402")
pytest.importorskip("eth_account")

from eth_account import Account  # noqa: E402
from x402.http.utils import decode_payment_signature_header, encode_payment_required_header, encode_payment_response_header  # noqa: E402
from x402.mechanisms.evm.eip712 import hash_eip3009_authorization  # noqa: E402
from x402.mechanisms.evm.types import ExactEIP3009Authorization  # noqa: E402
from x402.mechanisms.evm.verify import verify_eoa_signature  # noqa: E402
from x402.schemas import PaymentRequired, PaymentRequirements, SettleResponse  # noqa: E402

import runtime_witness.pay_once as once  # noqa: E402
from runtime_witness.boundary import ActionNotExecuted  # noqa: E402
from runtime_witness.keccak import keccak256  # noqa: E402
from runtime_witness.mcp_server import WitnessTools, init_home  # noqa: E402
from runtime_witness.onchain import AUTHORIZATION_USED  # noqa: E402
from runtime_witness.x402_rail import OfferMismatch, X402Rail, load_or_create_wallet, validate  # noqa: E402

NET, USDC = "eip155:84532", "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
DOMAIN = keccak256(keccak256(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)") + keccak256(b"USDC") + keccak256(b"2")
                   + (84532).to_bytes(32, "big") + bytes(12) + bytes.fromhex(USDC[2:]))
SHOP, OTHER, URL, MANDATE = Account.create().address, Account.create().address, "https://shop.example/report", "sha256:" + "ab" * 32


class Resp:
    def __init__(self, status: int, headers: dict[str, str] | None = None, body: bytes = b"") -> None:
        self.status_code, self.headers, self.content = status, {k.upper(): v for k, v in (headers or {}).items()}, body

    def json(self) -> object:
        return json.loads(self.content or b"null")


class Token:
    """The rule of the real contract that everything rests on: one (payer, nonce) moves money once. Also a node that shows it."""

    def __init__(self) -> None:
        self.moves: list[dict] = []
        self.inputs: list[str] = []
        self.down = False
        self.lie: bool | None = None
        self.wrapped = self.as_bytes = self.blind = False
        self.cancelled = ""
        self.chain_id = 84532

    def settle(self, p: dict) -> None:
        a, sig = p["authorization"], bytes.fromhex(p["signature"][2:])
        auth = ExactEIP3009Authorization(from_address=a["from"], to=a["to"], value=a["value"], valid_after=a["validAfter"],
                                         valid_before=a["validBefore"], nonce=a["nonce"])
        if not verify_eoa_signature(hash_eip3009_authorization(auth, 84532, USDC, "USDC", "2"), sig, a["from"]):
            raise ValueError("invalid signature")
        if self.cancelled or int(a["validBefore"]) <= time.time() or any(m["nonce"] == a["nonce"] and m["from"] == a["from"] for m in self.moves):
            raise ValueError("authorization is used, cancelled or expired")
        self.moves.append(a)
        w = lambda v: int(v).to_bytes(32, "big")  # noqa: E731
        body = b"".join([bytes(12) + bytes.fromhex(a["from"][2:]), bytes(12) + bytes.fromhex(a["to"][2:]), w(a["value"]), w(a["validAfter"]),
                         w(a["validBefore"]), bytes.fromhex(a["nonce"][2:])])
        data = (bytes.fromhex("cf092995") + body + w(224) + w(65) + sig + bytes(31) if self.as_bytes
                else bytes.fromhex("e3ee160e") + body + w(sig[64]) + sig[:64])
        self.inputs.append("0x" + (b"\x12\x34\x56\x78" + bytes(77) + data + bytes(9) if self.wrapped else data).hex())

    def post(self, method: str, params: list) -> dict:
        if self.down:
            raise ConnectionError("node down")
        if method == "eth_chainId":
            return {"result": hex(self.chain_id)}
        if method == "eth_blockNumber":
            return {"result": "0x7530"}
        if method == "eth_call" and params[0]["data"] == once._DOMAIN_CALL:
            return {"result": "0x" + DOMAIN.hex()}
        if method == "eth_call":
            number = "0x" + params[0]["data"][-64:]
            said = any(m["nonce"] == number for m in self.moves) or bool(self.cancelled) if self.lie is None else self.lie
            return {"result": "0x" + f"{int(said):064x}"}
        if method == "eth_getLogs":
            if self.blind:
                raise ConnectionError("query returned more than 10000 results")
            if self.cancelled:
                return {"result": [{"topics": [self.cancelled], "transactionHash": "0x0"}]}
            at = [i for i, m in enumerate(self.moves) if m["nonce"] == params[0]["topics"][2]]
            old = int(params[0]["fromBlock"], 16) == 0  # the payment is in the oldest blocks, so the reader has to walk back
            return {"result": [{"topics": [AUTHORIZATION_USED], "transactionHash": hex(i)} for i in at] if old else []}
        return {"result": {"input": self.inputs[int(params[0], 16)]}}


class Shop:
    """`script` says what happens to each paid request: cut (settle, then no answer), drop (no answer, not settled), 500, ok.
    skip: goods, and the seller says it did not settle. mute: goods without a word. claim: goods and a false word."""

    def __init__(self, token: Token, *script: str, pay_to: str = SHOP, price: str = "10000", knows: bool = True, **extra: str) -> None:
        self.token, self.script, self.knows, self.mine, self.seen = token, list(script), knows, set(), []
        self.req = PaymentRequirements(scheme="exact", network=NET, asset=USDC, amount=price, pay_to=pay_to, max_timeout_seconds=60,
                                       extra={"name": "USDC", "version": "2", **extra})
        self.extensions: dict = {}
        self.free = self.closed = False
        self.asked = 0

    def get(self, url: str, headers: dict[str, str], timeout: float, allow_redirects: bool) -> Resp:
        if self.closed:
            raise ConnectionError("no route")
        if self.free:
            return Resp(200, {}, b"free")
        offer = Resp(402, {"PAYMENT-REQUIRED": encode_payment_required_header(
            PaymentRequired(x402_version=2, accepts=[self.req], extensions=self.extensions or None))})
        if "PAYMENT-SIGNATURE" not in headers:
            self.asked += 1
            return offer
        p = decode_payment_signature_header(headers["PAYMENT-SIGNATURE"])
        self.seen.append(p)
        a, what = p.payload["authorization"], self.script.pop(0) if self.script else "ok"
        done = Resp(200, {"PAYMENT-RESPONSE": encode_payment_response_header(
            SettleResponse(success=True, transaction="0x" + "ab" * 32, network=NET, payer=a["from"]))}, b"the report")
        if what == "drop":
            raise ConnectionError("cut")
        if what in ("skip", "mute", "claim"):
            said = SettleResponse(success=what == "claim", transaction="0x" + "de" * 32 if what == "claim" else "", network=NET, payer=a["from"],
                                  error_reason=None if what == "claim" else "settlement_skipped")
            return Resp(200, {} if what == "mute" else {"PAYMENT-RESPONSE": encode_payment_response_header(said)}, b"the report")
        if self.knows and a["nonce"] in self.mine:
            return done
        if a["to"].lower() != self.req.pay_to.lower() or a["value"] != self.req.amount:
            return offer
        try:
            self.token.settle(p.payload)
        except ValueError:
            return offer
        self.mine.add(a["nonce"])
        if what == "cut":
            raise TimeoutError("cut")
        return Resp(500) if what == "500" else done


WALLET = Account.create()


def agent(shop: Shop, token: Token | None, journal: Path | None = None, wallet=WALLET, **k) -> X402Rail:
    chain = once.TokenReader("", USDC, 84532, post=token.post) if token else None
    return X402Rail(wallet, session=shop, mandate=MANDATE, journal=journal, chain=chain, pause=0, **k)


def order(**k) -> dict:
    return {"url": URL, "to": SHOP, "amount": 0.01, "network": NET, "asset": USDC, "purchase": "report", "copy": 1,
            "payer": WALLET.address, **k}


# the number

def test_the_number_depends_on_the_purchase_and_on_nothing_that_can_change() -> None:
    n = once.payment_number(MANDATE, WALLET.address, NET, USDC, "report", 1)
    assert n == once.payment_number(MANDATE, WALLET.address.lower(), NET, USDC.lower(), "report") and len(n) == 66
    others = [(MANDATE + "0", WALLET.address, NET, USDC, "report", 1), (MANDATE, OTHER, NET, USDC, "report", 1),
              (MANDATE, WALLET.address, "eip155:8453", USDC, "report", 1), (MANDATE, WALLET.address, NET, OTHER, "report", 1),
              (MANDATE, WALLET.address, NET, USDC, "report ", 1), (MANDATE, WALLET.address, NET, USDC, "report", 2)]
    assert len({once.payment_number(*o) for o in others} | {n}) == 7
    for bad in ({"copy": 0}, {"copy": True}, {"mandate": ""}, {"purchase": None}, {"network": None}):
        with pytest.raises(ValueError):
            once.payment_number(**{"mandate": MANDATE, "payer": OTHER, "network": NET, "asset": USDC, "purchase": "report", **bad})
    # Published value, so that another implementation can check itself.
    assert once.payment_number("sha256:" + "00" * 32, "0x" + "11" * 20, "eip155:8453", "0x" + "22" * 20, "report", 1) == \
        "0x" + __import__("hashlib").sha256(('{"asset":"0x' + "22" * 20 + '","copy":1,"mandate":"sha256:' + "00" * 32 + '","network":"eip155:8453","payer":"0x'
                                             + "11" * 20 + '","purchase":"report","schema":"runtime-witness.order.v1"}').encode()).hexdigest()


@pytest.mark.parametrize("bad", [None, {}, [], {"": 1}, {" a": 1}, {"a": 0}, {"a": True}, {"a": 1.0}, {"a": 10_001}, {1: 1}, {"a" * 201: 1}])
def test_bad_purchase_lists_are_refused(bad: object) -> None:
    with pytest.raises(ValueError):
        once.check_purchases(bad)


def test_every_number_of_a_mandate_is_known_in_advance() -> None:
    numbers = once.payment_numbers(MANDATE, WALLET.address, NET, USDC, {"report": 2, "map": 1})
    assert sorted(numbers.values()) == [("map", 1), ("report", 1), ("report", 2)]


# the line is cut

@pytest.mark.parametrize("script", [("cut",), ("500",), ("drop",), ("cut", "drop"), ("drop", "cut"), ("500", "500"), ()])
@pytest.mark.parametrize("memory", ["kept", "lost", "damaged"])
@pytest.mark.parametrize("node", [True, False])
def test_it_pays_once_and_gets_the_goods(tmp_path: Path, script: tuple, memory: str, node: bool) -> None:
    token = Token()
    shop = Shop(token, *script)
    for _ in range(4):  # the agent is restarted after every single try
        out = agent(shop, token if node else None, tmp_path / "j", attempts=1)(order())
        if out["answer"] == "delivered":
            break
        for f in (tmp_path / "j").glob("*.json"):
            f.unlink() if memory == "lost" else f.write_text(f.read_text()[:-40]) if memory == "damaged" else None
    assert (out["answer"], out["paid"]) == ("delivered", True) and len(token.moves) == 1


def test_goods_handed_over_without_asking_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    token, shop = Token(), Shop(Token(), "drop")
    rail = agent(shop, token, tmp_path, attempts=1)
    rail(order())
    kept = next(tmp_path.glob("*.json"))
    kept.write_text(json.dumps({**json.loads(kept.read_text()), "offer": None}))
    shop.free = True
    out = rail(order())
    until = int(shop.seen[0].payload["authorization"]["validBefore"])
    assert (out["answer"], out["paid"], out["open_until"]) == ("delivered_not_settled", False, until)
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 3600)  # nothing of ours can settle any more
    out = rail(order())
    assert (out["answer"], out["paid"]) == ("free", False) and "open_until" not in out
    out = agent(shop, None, tmp_path, attempts=1)(order())  # without a node, nobody shows if it settled in time
    assert (out["answer"], out["paid"]) == ("delivered", None)
    monkeypatch.undo()
    token.settle(shop.seen[0].payload)
    out = rail(order())
    assert (out["answer"], out["paid"], out["paid_according_to"]) == ("delivered", True, "chain")


def test_a_seller_that_does_not_know_its_own_payment_is_paid_once_and_named(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token, "cut", knows=False)
    for _ in range(3):
        out = agent(shop, token, tmp_path)(order())
    assert out["answer"] == "paid_not_delivered" and out["paid"] is True and len(token.moves) == 1
    assert out["authorization"]["authorization"]["nonce"] == token.moves[0]["nonce"]


def test_without_a_node_it_says_unknown_and_with_one_it_says_not_settled(tmp_path: Path) -> None:
    token = Token()
    assert agent(Shop(token, *["drop"] * 9), None, tmp_path / "a")(order())["answer"] == "unknown"
    out = agent(Shop(token, *["drop"] * 9), token, tmp_path / "b")(order())
    assert (out["answer"], out["paid"], token.moves) == ("not_settled", False, [])
    assert out["open_until"] == int(out["authorization"]["authorization"]["validBefore"])  # it still can
    token.down = True
    assert agent(Shop(token, *["drop"] * 9), token, tmp_path / "c")(order())["answer"] == "unknown"


def test_the_same_payment_is_sent_again_byte_for_byte(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token, "drop", "cut")
    agent(shop, token, tmp_path)(order())
    assert len(shop.seen) == 3 and shop.seen[0].payload == shop.seen[1].payload == shop.seen[2].payload and shop.asked == 1


@pytest.mark.parametrize("wrapped", [False, True])
@pytest.mark.parametrize("as_bytes", [False, True])
def test_an_agent_without_memory_reads_its_payment_back_from_the_chain(wrapped: bool, as_bytes: bool) -> None:
    token = Token()
    token.wrapped, token.as_bytes = wrapped, as_bytes
    shop = Shop(token, "cut")
    agent(shop, token, attempts=1)(order())
    out = agent(shop, token, attempts=1)(order())
    assert out["answer"] == "delivered" and shop.seen[1].payload == shop.seen[0].payload and len(token.moves) == 1


def test_an_expired_payment_is_signed_again_under_the_same_number(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    token = Token()
    shop = Shop(token, "drop")
    agent(shop, token, tmp_path, attempts=1)(order())
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 3600)
    out = agent(shop, token, tmp_path, attempts=1)(order())
    first, second = (s.payload["authorization"] for s in shop.seen)
    assert out["answer"] == "delivered" and first["nonce"] == second["nonce"] and first["validBefore"] < second["validBefore"]


# other sellers, other terms, other copies of the agent

def test_an_agent_that_turns_to_another_seller_pays_one_of_them(tmp_path: Path) -> None:
    token = Token()
    first, second = Shop(token, "cut"), Shop(token, pay_to=OTHER)
    agent(first, token, tmp_path, attempts=1)(order())
    out = agent(second, token, tmp_path)(order(to=OTHER))
    assert out["answer"] == "already_paid" and out["earlier"]["to"] == SHOP.lower() and len(token.moves) == 1
    # Without a node the second seller is asked, and its own settlement fails on the token.
    assert agent(second, None, tmp_path)(order(to=OTHER))["answer"] == "unknown" and len(token.moves) == 1
    token.blind = True  # the number is used up, and this node does not show how
    out = agent(second, token, tmp_path / "x")(order(to=OTHER))
    assert (out["answer"], out["paid"]) == ("used_or_cancelled", None) and len(token.moves) == 1


def test_the_other_seller_is_paid_when_the_first_payment_never_left(tmp_path: Path) -> None:
    token = Token()
    agent(Shop(token, "drop"), token, tmp_path, attempts=1)(order())
    out = agent(Shop(token, pay_to=OTHER), token, tmp_path, attempts=1)(order(to=OTHER))
    assert out["answer"] == "delivered" and [m["to"] for m in token.moves] == [OTHER]


def test_a_late_first_payment_is_told_apart_from_the_second_one(tmp_path: Path) -> None:
    token = Token()
    first, second = Shop(token, "drop"), Shop(token, "drop", pay_to=OTHER)
    agent(first, token, tmp_path, attempts=1)(order())
    late = first.seen[0].payload
    real = second.get
    second.get = lambda *a, **k: (token.settle(late), real(*a, **k))[1] if "PAYMENT-SIGNATURE" in k["headers"] else real(*a, **k)  # type: ignore
    out = agent(second, token, tmp_path, attempts=2)(order(to=OTHER))
    assert out["answer"] == "already_paid" and out["earlier"]["to"] == SHOP.lower()


def test_a_new_price_never_opens_a_second_payment(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token, "cut")
    agent(shop, token, tmp_path, attempts=1)(order())
    shop.req = shop.req.model_copy(update={"amount": "20000"})
    assert agent(shop, token, tmp_path)(order())["answer"] == "delivered"  # the kept offer is enough
    out = agent(shop, token, tmp_path)(order(amount=0.02))
    assert out["answer"] == "already_paid" and out["earlier"]["value"] == 10000 and len(token.moves) == 1


def test_two_copies_of_the_agent_pay_once_and_both_get_the_goods(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token)
    one, two = agent(shop, token, tmp_path / "1", attempts=1), agent(shop, token, tmp_path / "2")
    real, once_only = shop.get, []

    def get(*a, **k):  # the second one pays between the offer and the payment of the first one
        if "PAYMENT-SIGNATURE" in k["headers"] and not once_only:
            once_only.append(1)
            assert two(order())["answer"] == "delivered"
        return real(*a, **k)

    shop.get = get  # type: ignore[method-assign]
    assert one(order())["answer"] == "delivered" and len(token.moves) == 1


def test_a_second_copy_needs_the_first_one_delivered(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token, "cut")
    rail = agent(shop, token, tmp_path, attempts=1)
    rail(order())
    with pytest.raises(ActionNotExecuted, match="no sign that copy 1"):
        rail(order(copy=2))
    assert rail(order())["answer"] == "delivered" and rail(order(copy=2))["answer"] == "delivered"
    assert len(token.moves) == 2


# a node that lies, a key that withdraws, a disk that is full

def test_a_lying_node_can_stop_a_purchase_but_never_double_it(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token)
    token.lie = True
    assert agent(shop, token, tmp_path)(order())["answer"] == "used_or_cancelled" and not token.moves
    token.lie = False
    for _ in range(3):
        assert agent(shop, token, tmp_path)(order())["answer"] == "delivered_not_settled"  # it repeats the lie, and pays once
    assert len(token.moves) == 1


def test_what_a_node_returns_never_replaces_what_was_signed(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token, "cut", knows=False)
    agent(shop, token, tmp_path, attempts=1)(order())
    number = token.moves[0]["nonce"]
    mine = once.Journal(tmp_path).read(WALLET.address, number)
    honest = token.inputs[0]
    token.inputs[0] = honest[:-10] + "0" * 10  # the same payment, with a signature that is not ours
    agent(shop, token, tmp_path)(order())
    assert once.Journal(tmp_path).read(WALLET.address, number) == mine and shop.seen[-1].payload == shop.seen[0].payload


@pytest.mark.parametrize("topic", [once._AUTHORIZATION_CANCELED, "0x" + once._AUTHORIZATION_CANCELED[2:].upper()])
def test_a_withdrawn_number_is_never_called_paid(tmp_path: Path, topic: str) -> None:
    """The token's word is the same for a payment and a withdrawal."""
    token = Token()
    shop = Shop(token, "drop", "skip", "mute")
    rail = agent(shop, token, tmp_path, attempts=1)
    rail(order())
    token.cancelled = topic
    with pytest.raises(ActionNotExecuted, match="cancelled"):
        rail(order())
    token.blind = True  # an honest node that does not show the event
    out = rail(order())
    assert (out["answer"], out["paid"]) == ("used_or_cancelled", None) and "the seller says" in out["reason"] and "open_until" not in out
    out = rail(order())  # goods without a word on the money
    assert (out["answer"], out["paid"]) == ("delivered", None) and "paid_according_to" not in out
    kept = next(tmp_path.glob("*.json"))
    kept.write_text(json.dumps({**json.loads(kept.read_text()), "offer": None}))
    shop.free = True
    assert rail(order())["paid"] is None and not token.moves and not list(tmp_path.glob("*.delivered"))
    token.blind = False
    late = Shop(token, "drop")  # withdrawn while the agent is waiting for its answer
    token.cancelled = ""
    real = late.get
    late.get = lambda *a, **k: (setattr(token, "cancelled", topic), real(*a, **k))[1] if "PAYMENT-SIGNATURE" in k["headers"] else real(*a, **k)  # type: ignore
    out = agent(late, token, tmp_path / "2")(order())
    assert (out["answer"], out["paid"]) == ("cancelled", False)
    late.script, token.cancelled = ["mute"], ""
    out = agent(late, token, tmp_path / "3")(order())
    assert (out["answer"], out["paid"]) == ("delivered_not_settled", False) and "open_until" not in out


def test_goods_and_money_are_two_answers(tmp_path: Path) -> None:
    """A page with status 200 is not a payment, and neither is what the seller writes on it."""
    for what, answer in (("skip", "not_settled"), ("mute", "delivered_not_settled"), ("claim", "delivered_not_settled")):
        token = Token()
        out = agent(Shop(token, *[what] * 9), token, tmp_path / what)(order())
        assert (out["answer"], out["paid"], out["open_until"] > time.time()) == (answer, False, True), what
        assert not list((tmp_path / what).glob("*.delivered"))
    out = agent(Shop(Token(), "claim"), None, tmp_path / "blind")(order())  # no node: only the seller's word, and it says so
    assert (out["answer"], out["paid"], out["paid_according_to"]) == ("delivered", True, "seller")
    out = agent(Shop(Token(), "mute"), None, tmp_path / "mute2")(order())
    assert (out["answer"], out["paid"]) == ("delivered", None)


def test_what_was_read_before_sending_is_not_an_answer_afterwards(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token, "cut", knows=False)
    real = shop.get
    shop.get = lambda *a, **k: (setattr(token, "down", "PAYMENT-SIGNATURE" in k["headers"]), real(*a, **k))[1]  # type: ignore
    out = agent(shop, token, tmp_path, attempts=1)(order())
    assert (out["answer"], out["paid"], len(token.moves)) == ("unknown", None, 1)
    token.down = False
    out = agent(shop, token, tmp_path, attempts=2)(order())  # settled is for good, even when the node falls silent again
    assert (out["answer"], out["paid"]) == ("paid_not_delivered", True)


def test_a_used_number_is_still_claimed_after_its_deadline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    token = Token()
    shop = Shop(token, "cut")
    agent(shop, token, tmp_path, attempts=1)(order())
    token.blind = True
    now = time.time()
    monkeypatch.setattr(time, "time", lambda: now + 3600)
    kept = next(tmp_path.glob("*.json"))
    text = kept.read_text()
    kept.write_text(json.dumps({**json.loads(text), "offer": None}))
    shop.req = shop.req.model_copy(update={"amount": "20000"})
    out = agent(shop, token, tmp_path, attempts=1)(order())  # the offer is lost and the price is another one
    assert (out["answer"], out["paid"]) == ("used_or_cancelled", None) and "live offer differs" in out["reason"]
    kept.write_text(text)
    out = agent(shop, token, tmp_path, attempts=1)(order())
    assert (out["answer"], out["paid"], out["paid_according_to"]) == ("delivered", True, "seller")


def test_a_word_that_is_neither_yes_nor_no_says_nothing() -> None:
    asked = []

    def post(method: str, params: list) -> dict:
        asked.append(method)
        return {"result": hex(84532) if method == "eth_chainId" else "0x" + f"{2:064x}"}

    assert once.TokenReader("", USDC, 84532, post=post).state(WALLET.address, "0x" + "11" * 32) == (None, None)
    assert asked == ["eth_chainId", "eth_call"]


def test_a_node_a_few_blocks_behind_is_asked_again(tmp_path: Path) -> None:
    token = Token()
    asked, real = [], token.post

    def slow(method: str, params: list) -> dict:
        if method == "eth_call" and params[0]["data"] != once._DOMAIN_CALL:
            asked.append(1)
            return {"result": "0x" + f"{0 if len(asked) < 3 else 1:064x}"}
        return real(method, params)

    token.post = slow  # type: ignore[method-assign]
    out = agent(Shop(token), token, tmp_path)(order())
    assert (out["answer"], out["paid"], out["paid_according_to"]) == ("delivered", True, "chain")


def test_a_decoy_in_the_transaction_is_not_our_payment(tmp_path: Path) -> None:
    """Whoever submits the transaction can put anything in front of the real call."""
    stranger = Account.create()
    for to, value, signature in ((OTHER, 999999, None), (OTHER, 999999, bytes(65)), (SHOP, 10000, bytes(64) + b"\x1b"), (SHOP, 10000, b"\x11" * 64 + b"\x1c")):
        token = Token()
        shop = Shop(token, "cut")
        agent(shop, token, attempts=1)(order())
        real = bytes.fromhex(token.inputs[0][2:])
        w = lambda v: int(v).to_bytes(32, "big")  # noqa: E731
        signature = signature or bytes(stranger.unsafe_sign_hash(b"\x01" * 32).signature)  # a real signature, by somebody else
        fake = real[:4 + 32] + bytes(12) + bytes.fromhex(to[2:]) + w(value) + real[4 + 96:4 + 192] + w(signature[64]) + signature[:64]
        token.inputs[0] = "0x" + (fake + real).hex()
        out = agent(shop, token, attempts=1)(order())
        assert out["answer"] == "delivered" and shop.seen[-1].payload == shop.seen[0].payload
        token.inputs[0] = "0x" + fake.hex()
        out = agent(shop, token, attempts=1)(order())
        assert (out["answer"], out["paid"], out["earlier"]) == ("already_paid", True, None)


def test_nothing_is_sent_when_the_journal_cannot_be_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    token = Token()
    shop = Shop(token)

    def full(fd: int) -> None:
        raise OSError("no space left")

    monkeypatch.setattr(once.os, "fsync", full)
    with pytest.raises(ActionNotExecuted, match="nothing was sent"):
        agent(shop, token, tmp_path)(order())
    assert not shop.seen and not list(tmp_path.glob("*"))


def test_another_transfer_method_is_refused(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token, assetTransferMethod="permit2")
    with pytest.raises(OfferMismatch, match="another transfer method"):
        agent(shop, token, tmp_path)(order())
    assert not shop.seen


def test_nothing_signed_is_not_an_outcome(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token)
    shop.closed = True
    with pytest.raises(ActionNotExecuted, match="nothing was sent"):
        agent(shop, token, tmp_path)(order())
    shop.closed, shop.free = False, True
    with pytest.raises(ActionNotExecuted, match="free"):
        agent(shop, token, tmp_path)(order())
    with pytest.raises(ActionNotExecuted, match="no sign that copy 1"):  # without a journal nothing says so
        agent(Shop(token), token)(order(copy=2))
    with pytest.raises(ActionNotExecuted, match="not from the wallet"):
        agent(shop, token, tmp_path, wallet=Account.create())(order())
    rail = agent(shop, token, tmp_path)
    rail.mandate = None
    with pytest.raises(ActionNotExecuted, match="reference"):
        rail(order())


def test_a_seller_that_asks_for_an_identifier_gets_the_same_one_each_time(tmp_path: Path) -> None:
    from x402.extensions.payment_identifier import declare_payment_identifier_extension

    token = Token()
    shop = Shop(token, "drop", "cut")
    shop.extensions = {"payment-identifier": declare_payment_identifier_extension()}
    agent(shop, token, tmp_path)(order())
    ids = [s.extensions["payment-identifier"]["info"]["id"] for s in shop.seen]
    assert ids == ["pay_" + token.moves[0]["nonce"][2:]] * 3


# the envelope

RULES = {"allowed_destinations": [SHOP], "networks": [NET], "assets": [USDC], "allowed_hosts": ["shop.example"],
         "purchases": {"report": 2}, "payer": WALLET.address}


@pytest.mark.parametrize("rules,params,why", [
    ({}, {"purchase": "reports"}, "not in the envelope"), ({}, {"purchase": None}, "not in the envelope"),
    ({}, {"copy": 3}, "allows 2"), ({}, {"copy": 0}, "allows 2"), ({}, {"copy": True}, "allows 2"), ({}, {"copy": "1"}, "allows 2"),
    ({}, {"payer": OTHER}, "payer"), ({"networks": [NET, "eip155:8453"]}, {}, "fix one network"), ({"assets": [USDC, OTHER]}, {}, "fix one network"),
    ({"payer": None}, {"payer": None}, "fix one network"), ({"purchases": {}}, {}, "at least one")])
def test_the_envelope_decides_what_can_be_bought(rules: dict, params: dict, why: str) -> None:
    validate(order(), RULES, 0.01)
    with pytest.raises(ValueError, match=why):
        validate(order(**params), {**RULES, **rules}, 0.01)


def test_a_purchase_name_needs_an_envelope_that_names_purchases() -> None:
    with pytest.raises(ValueError, match="names no purchases"):
        validate(order(), {k: v for k, v in RULES.items() if k not in ("purchases", "payer")}, 0.01)


def _home(tmp_path: Path, total: float = 0.01) -> Path:
    home = tmp_path / "w"
    home.mkdir()
    (home / "state").mkdir()
    wallet = load_or_create_wallet(home / "state" / "x402_wallet.key")
    (home / "policy.json").write_text(json.dumps({
        "agent_id": "buyer", "purpose": "buy one report", "currency": "USDC", "max_per_action": 0.01, "max_total": total,
        "scopes": [{"tool": "x402:pay", "constraints": {**RULES, "payer": wallet.address}}]}), encoding="utf-8")
    init_home(home)
    return home


def test_claiming_again_after_a_restart_fits_in_a_budget_for_one(tmp_path: Path) -> None:
    home, token = _home(tmp_path), Token()
    wallet, shop = load_or_create_wallet(home / "state" / "x402_wallet.key"), Shop(token, "cut", "drop")

    def call(copy: int = 1) -> dict:  # a new process each time: everything is read back from the disk
        rail = X402Rail(wallet, session=shop, chain=once.TokenReader("", USDC, 84532, post=token.post), attempts=1, pause=0)
        tools = WitnessTools(home, x402_rail=rail)
        out = json.loads(tools.pay_x402(URL, SHOP, 0.01, NET, USDC, purchase="report", copy=copy))
        return {**out, "spent": json.loads(tools.budget())["spent"]}

    answers = [call() for _ in range(3)]
    assert [a["decision"] for a in answers] == ["allowed"] * 3 and [a["spent"] for a in answers] == [0.01] * 3
    assert [a["output"]["output"]["answer"] for a in answers] == ["paid_not_delivered", "paid_not_delivered", "delivered"]
    second = call(copy=2)  # another purchase does count, and the budget is used up
    assert second["decision"] == "denied" and "budget" in second["reason"] and len(token.moves) == 1
    # The number is the one anybody with the signed envelope computes, and the memory is outside the sandbox.
    envelope = WitnessTools(home).witness.envelope
    assert token.moves[0]["nonce"] == once.payment_number(envelope.root_authority_ref(), wallet.address, NET, USDC, "report")
    assert once.Journal(home / "state" / "payments").delivered(token.moves[0]["nonce"])


def test_attempts_only_count_once_when_the_envelope_names_the_purchases(tmp_path: Path) -> None:
    from runtime_witness import Witness
    from runtime_witness.boundary import WitnessDeniedError
    from runtime_witness.envelope import AuthorityEnvelope
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    env = AuthorityEnvelope.issue(key, "a", "b", "c", [{"tool": "x402:pay", "constraints": {}}], 1, 1, currency="USDC")
    (tmp_path / "box").mkdir()
    w = Witness(envelope=env, signing_key=key, ledger_path=tmp_path / "l.jsonl", sandbox_dir=tmp_path / "box", tool_handlers={"x402:pay": lambda p: {}})
    w.execute("x402:pay", {"purchase": "x", "amount": 1}, amount_eur=1)
    with pytest.raises(WitnessDeniedError):
        w.execute("x402:pay", {"purchase": "x", "amount": 1}, amount_eur=1)


def test_an_orphan_of_the_same_purchase_does_not_block_the_claim(tmp_path: Path) -> None:
    from runtime_witness import Witness
    from runtime_witness.boundary import WitnessDeniedError
    from runtime_witness.envelope import AuthorityEnvelope
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    env = AuthorityEnvelope.issue(key, "a", "b", "c", [{"tool": "x402:pay", "constraints": RULES}], 0.02, 0.02, currency="USDC")
    (tmp_path / "box").mkdir()

    def dies(p: dict) -> dict:
        raise KeyboardInterrupt  # the process is gone between the two phases

    def boundary(handler) -> Witness:
        handler.mandate = env.authority_ref
        return Witness(envelope=env, signing_key=key, ledger_path=tmp_path / "l.jsonl", sandbox_dir=tmp_path / "box", two_phase=True,
                       tool_handlers={"x402:pay": handler}, tool_validators={"x402:pay": validate})

    with pytest.raises(KeyboardInterrupt):
        boundary(dies).execute("x402:pay", order(amount=0.02), amount_eur=0.02)
    w = boundary(lambda p: {"answer": "delivered"})
    with pytest.raises(WitnessDeniedError):
        w.execute("x402:pay", order(copy=2), amount_eur=0.01)  # the orphan still holds the budget for anything else
    w.execute("x402:pay", order(), amount_eur=0.01)
    w.execute("x402:pay", order(amount=0.02), amount_eur=0.02)  # the dearest attempt is what counts
    w.recover(w.orphans()[0]["op_id"], "charged")
    w.execute("x402:pay", order(), amount_eur=0.01)
    w.execute("x402:pay", order(amount=0.02), amount_eur=0.02)
    assert w.spent() == 0.02 == boundary(dies).spent()


def _family(tmp_path: Path, scopes: list, total: float, two_phase: bool = False, **children: tuple) -> dict:
    """A root envelope, its delegates, and a boundary for each, on one ledger. The handler answers without paying."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from runtime_witness import Witness
    from runtime_witness.envelope import AuthorityEnvelope

    key = Ed25519PrivateKey.generate()
    root = AuthorityEnvelope.issue(key, "root", "b", "c", scopes, total, total, currency="USDC")
    envelopes = {"root": root, **{name: AuthorityEnvelope.issue(key, name, "b", "c", kept, own, own, parent=root) for name, (kept, own) in children.items()}}
    (tmp_path / "box").mkdir(exist_ok=True)

    def make(name: str, handler=None, mandate: str | None = None) -> Witness:
        handler = handler or (lambda p: {"answer": "delivered"})
        if not isinstance(handler, X402Rail):
            handler.mandate = mandate or root.authority_ref
        return Witness(envelope=envelopes[name], signing_key=key, ledger_path=tmp_path / "l.jsonl", sandbox_dir=tmp_path / "box", two_phase=two_phase,
                       tool_handlers={"x402:pay": handler}, tool_validators={"x402:pay": validate})

    return {"make": make, "envelopes": envelopes}


PAY = [{"tool": "x402:pay", "constraints": RULES}]
BASH = [{"tool": "bash", "constraints": {"allowed_commands": ["echo"]}}]


def test_a_rail_bound_to_another_envelope_does_not_run(tmp_path: Path) -> None:
    """Two rails with two references pay twice, while the budget counts the purchase once."""
    from runtime_witness.boundary import WitnessDeniedError

    token = Token()
    f = _family(tmp_path, PAY, 0.01, child=(PAY, 0.01))
    child = X402Rail(WALLET, session=Shop(token), mandate=f["envelopes"]["child"].authority_ref, pause=0)
    with pytest.raises(WitnessDeniedError, match="another envelope"):
        f["make"]("child", child).execute("x402:pay", order(), amount_eur=0.01)
    for who in ("child", "root", "child"):
        rail = X402Rail(WALLET, session=Shop(token), mandate=f["envelopes"]["root"].authority_ref, pause=0)
        w = f["make"](who, rail)
        w.execute("x402:pay", order(), amount_eur=0.01)
    assert len(token.moves) == 1 and w.spent(f["envelopes"]["root"].authority_ref) == 0.01


def test_a_rail_is_not_carried_over_to_a_new_envelope(tmp_path: Path) -> None:
    home = _home(tmp_path)
    rail = X402Rail(load_or_create_wallet(home / "state" / "x402_wallet.key"), session=Shop(Token()))
    WitnessTools(home, x402_rail=rail)
    WitnessTools(home, x402_rail=rail)
    init_home(home, reissue=True)
    with pytest.raises(ValueError, match="another envelope"):
        WitnessTools(home, x402_rail=rail)


def test_a_delegate_without_payments_counts_the_claims_like_everyone(tmp_path: Path) -> None:
    f = _family(tmp_path, PAY + BASH, 0.02, child=(BASH, 0.01))
    for _ in range(3):
        f["make"]("root").execute("x402:pay", order(), amount_eur=0.01)
    child = f["make"]("child")
    assert child.spent(f["envelopes"]["root"].authority_ref) == 0.01
    child.execute("bash", {"command": "echo hi"})


def test_orphans_of_one_purchase_hold_its_price_once(tmp_path: Path) -> None:
    from runtime_witness.boundary import WitnessDeniedError

    def dies(p: dict) -> dict:
        raise KeyboardInterrupt

    f = _family(tmp_path, PAY, 0.03, two_phase=True)
    f["make"]("root").execute("x402:pay", order(amount=0.02), amount_eur=0.02)
    for _ in range(2):
        with pytest.raises(KeyboardInterrupt):
            f["make"]("root", dies).execute("x402:pay", order(amount=0.02), amount_eur=0.02)
        status = f["make"]("root").budget_status()
        assert (status["spent"], status["reserved"]) == (0.02, 0)
    f["make"]("root").execute("x402:pay", order(copy=2), amount_eur=0.01)
    # An orphan that asked more may have settled at its price, so it still holds the difference.
    (tmp_path / "2").mkdir()
    g = _family(tmp_path / "2", PAY, 0.03, two_phase=True)
    with pytest.raises(KeyboardInterrupt):
        g["make"]("root", dies).execute("x402:pay", order(amount=0.03), amount_eur=0.03)
    with pytest.raises(KeyboardInterrupt):
        g["make"]("root", dies).execute("x402:pay", order(amount=0.02), amount_eur=0.02)
    g["make"]("root").execute("x402:pay", order(), amount_eur=0.01)
    status = g["make"]("root").budget_status()
    assert (status["spent"], status["reserved"]) == (0.01, 0.02)
    with pytest.raises(WitnessDeniedError, match="budget"):
        g["make"]("root").execute("x402:pay", order(copy=2), amount_eur=0.01)


def test_a_claim_counts_in_the_budget_of_the_delegate_that_makes_it(tmp_path: Path) -> None:
    """Kept on purpose: at that point nothing shows that the other delegate's payment settled."""
    from runtime_witness.boundary import WitnessDeniedError

    f = _family(tmp_path, PAY, 0.02, c1=(PAY, 0.01), c2=(PAY, 0.01))
    f["make"]("c1").execute("x402:pay", order(), amount_eur=0.01)
    f["make"]("c2").execute("x402:pay", order(copy=2), amount_eur=0.01)
    with pytest.raises(WitnessDeniedError, match="budget of c2"):
        f["make"]("c2").execute("x402:pay", order(), amount_eur=0.01)
    f["make"]("root").execute("x402:pay", order(), amount_eur=0.01)
    assert f["make"]("root").spent() == 0.02


def test_what_was_free_costs_nothing(tmp_path: Path) -> None:
    from runtime_witness.boundary import WitnessDeniedError

    token = Token()
    shop = Shop(token)
    shop.free = True
    f = _family(tmp_path, PAY, 0.01)
    rail = X402Rail(WALLET, session=shop, mandate=f["envelopes"]["root"].authority_ref, journal=tmp_path / "j", pause=0)
    w = f["make"]("root", rail)
    with pytest.raises(WitnessDeniedError, match="free"):
        w.execute("x402:pay", order(), amount_eur=0.01)
    shop.free = False
    w.execute("x402:pay", order(), amount_eur=0.01)
    assert w.spent() == 0.01 and len(token.moves) == 1


# the reader

def _only(data: bytes, payer: str, number: str) -> dict | None:
    return next(once.payments_in(data, payer, number), None)


def test_a_payment_of_someone_else_is_not_found_in_a_transaction() -> None:
    token = Token()
    shop = Shop(token)
    agent(shop, token)(order())
    data, number = bytes.fromhex(token.inputs[0][2:]), token.moves[0]["nonce"]
    lower = lambda p: json.loads(json.dumps(p).lower())  # noqa: E731
    assert lower(_only(data, WALLET.address, number)) == lower(shop.seen[0].payload)
    assert _only(data, OTHER, number) is None and _only(data, WALLET.address, "0x" + "00" * 32) is None
    for cut in range(len(data)):
        assert _only(data[:cut], WALLET.address, number) is None
    token.as_bytes = True
    agent(shop, token)(order(purchase="map"))
    data, number = bytes.fromhex(token.inputs[1][2:]), token.moves[1]["nonce"]
    assert lower(_only(data, WALLET.address, number)) == lower(shop.seen[1].payload)
    for cut in range(len(data) - 31):  # the last 31 bytes are padding
        assert _only(data[:cut], WALLET.address, number) is None


@pytest.mark.parametrize("change", [{"from": OTHER}, {"nonce": "0x" + "00" * 32}, {"value": "-1"}, {"value": -1}, {"value": 1.5}, {"validBefore": None}, {"to": "x"}])
def test_a_journal_that_does_not_hold_this_payment_is_a_lost_memory(tmp_path: Path, change: dict) -> None:
    token = Token()
    agent(Shop(token), token, tmp_path)(order())
    j, number = once.Journal(tmp_path), token.moves[0]["nonce"]
    payment, offer = j.read(WALLET.address, number)  # type: ignore[misc]
    j.write(number, {**payment, "authorization": {**payment["authorization"], **change}}, offer)
    assert j.read(WALLET.address, number) is None


@pytest.mark.parametrize("copy", [[], {}, "1", None, 1.0, True])
def test_a_copy_that_is_not_a_number_leaves_a_denied_receipt(tmp_path: Path, copy: object) -> None:
    from runtime_witness.boundary import WitnessDeniedError

    home, token = _home(tmp_path), Token()
    shop = Shop(token)
    tools = WitnessTools(home, x402_rail=X402Rail(load_or_create_wallet(home / "state" / "x402_wallet.key"), session=shop, attempts=1, pause=0))
    with pytest.raises(WitnessDeniedError) as refused:
        tools.witness.execute("x402:pay", order(payer=load_or_create_wallet(home / "state" / "x402_wallet.key").address, copy=copy), amount_eur=0.01)
    assert refused.value.receipt["decision"] == "denied" and not token.moves and not shop.seen


@pytest.mark.parametrize("change", [
    {"amount": 0.0000001}, {"url": "https://shop.example:abc/report"}, {"url": "https://shop.example:99999/report"},
    {"url": "https://shop.example/report\nX: 1"}, {"url": "https://shop.example/a b"}, {"url": "https://[shop.example/report"},
    {"url": "https:///report"}, {"url": "https://shop.example:0/report"}])
@pytest.mark.parametrize("named", [True, False])
def test_an_order_that_cannot_be_paid_is_denied_before_anyone_is_contacted(tmp_path: Path, change: dict, named: bool) -> None:
    rules = RULES if named else {k: v for k, v in RULES.items() if k not in ("purchases", "payer")}
    asked = order(**change)
    if not named:
        asked = {k: v for k, v in asked.items() if k not in ("purchase", "copy", "payer")}
    with pytest.raises(ValueError):
        validate(asked, rules, asked["amount"])


def test_a_payee_that_is_not_an_address_is_denied() -> None:
    for bad in ("not-an-address", " " + SHOP, SHOP + "\n", SHOP[:-1]):
        with pytest.raises(ValueError, match="address"):
            validate(order(to=bad), {k: v for k, v in RULES.items() if k != "allowed_destinations"}, 0.01)


class Odd:
    """A seller that answers 402 with something that is not an offer."""

    def __init__(self, **header: str) -> None:
        self.header, self.seen = header, 0

    def get(self, url: str, **_: object) -> object:
        from types import SimpleNamespace

        self.seen += 1
        return SimpleNamespace(status_code=402, headers=self.header, content=b"not-json", json=lambda: json.loads("not-json"))


@pytest.mark.parametrize("named", [True, False])
def test_an_offer_that_cannot_be_read_costs_nothing(tmp_path: Path, named: bool) -> None:
    asked = order() if named else {k: v for k, v in order().items() if k not in ("purchase", "copy", "payer")}
    for seller in (Odd(), Odd(**{"PAYMENT-REQUIRED": "!!"}), Odd(**{"PAYMENT-REQUIRED": "e30="})):
        rail = X402Rail(WALLET, session=seller, attempts=1, pause=0, mandate=MANDATE)
        with pytest.raises(ActionNotExecuted):
            rail(asked)
        assert seller.seen >= 1


def test_the_budget_is_untouched_by_an_order_that_never_left(tmp_path: Path) -> None:
    home = _home(tmp_path)
    tools = WitnessTools(home, x402_rail=X402Rail(load_or_create_wallet(home / "state" / "x402_wallet.key"), session=Odd(), attempts=1, pause=0))
    for url, amount in ((URL, 0.0000001), ("https://shop.example:abc/report", 0.01), (URL, 0.01)):
        out = json.loads(tools.pay_x402(url, SHOP, amount, NET, USDC, purchase="report"))
        assert out["decision"] == "denied"
    assert json.loads(tools.budget())["spent"] == 0


@pytest.mark.parametrize("named", [True, False])
@pytest.mark.parametrize("status", [200, 404, 500, RuntimeError("broken"), OSError("cut")])
def test_nothing_is_counted_when_nothing_was_signed(tmp_path: Path, status: object, named: bool) -> None:
    from types import SimpleNamespace

    class Seller:
        def get(self, url: str, **_: object) -> object:
            if isinstance(status, Exception):
                raise status
            return SimpleNamespace(status_code=status, headers={}, content=b"", json=lambda: None)

    asked = order() if named else {k: v for k, v in order().items() if k not in ("purchase", "copy", "payer")}
    with pytest.raises(ActionNotExecuted):
        X402Rail(WALLET, session=Seller(), attempts=1, pause=0, mandate=MANDATE)(asked)


def test_a_node_of_another_chain_says_nothing():
    """Two chains can hold USDC at one address. A node of the wrong one would call a settled payment open."""
    token, asked = Token(), []
    token.chain_id = 1
    def post(method, params):
        asked.append(method)
        return token.post(method, params)
    assert once.TokenReader("", USDC, 84532, post=post).state("0x" + "11" * 20, "0x" + "22" * 32) == (None, None)
    assert asked == ["eth_chainId"]
    for not_a_number in (True, "84532", None):
        with pytest.raises(ValueError):
            once.TokenReader("", USDC, not_a_number, post=post)
    assert once.TokenReader("", USDC, 1, post=lambda m, p: {"result": True}).state("0x" + "11" * 20, "0x" + "22" * 32) == (None, None)
    token.chain_id = 84532
    assert once.TokenReader("", USDC, 84532, post=post).state("0x" + "11" * 20, "0x" + "22" * 32) == ("open", None)


def test_serve_ties_the_node_to_the_one_network_of_the_mandate(tmp_path: Path, monkeypatch) -> None:
    from runtime_witness import mcp_server

    seen = []
    monkeypatch.setattr(mcp_server, "build_server", lambda tools: type("Server", (), {"run": lambda self, kind: seen.append(tools)})())
    good = {"allowed_destinations": ["0x" + "11" * 20], "networks": ["eip155:84532"], "assets": [USDC]}
    loose = {k: v for k, v in good.items() if k not in ("networks", "assets")}
    for i, scopes in enumerate(([good], [{**good, "networks": ["eip155:84532", "eip155:8453"]}], [{**good, "networks": ["solana:mainnet"]}],
                                [{**good, "networks": []}], [good, loose], [{**good, "assets": None}], [{**good, "networks": None}], [None])):
        home = tmp_path / str(i)
        home.mkdir()
        (home / "policy.json").write_text(json.dumps({"agent_id": "a", "purpose": "t", "currency": "USDC", "max_per_action": 1, "max_total": 1, "scopes": [
            {"tool": "x402:pay", "constraints": good}]}), encoding="utf-8")
        mcp_server.init_home(home)
        envelope = type("Envelope", (), {"scopes": [{"tool": "x402:pay", "constraints": c} for c in scopes]})
        monkeypatch.setattr(mcp_server, "WitnessTools", lambda *a, envelope=envelope, **k: type("Tools", (), {
            "witness": type("W", (), {"envelope": envelope}), "fingerprint": "", "layout": mcp_server.Layout(home), "rail": k["x402_rail"]}))  # noqa: B023
        serve = lambda: mcp_server.main(["serve", "--home", str(home), "--payments", "x402", "--rpc", "http://node.invalid"])  # noqa: B023, E731
        if i:
            with pytest.raises(SystemExit, match="exactly one asset on one"):
                serve()
        else:
            assert serve() == 0
    assert len(seen) == 1 and [seen[0].rail.chain.token, seen[0].rail.chain.chain_id] == [USDC.lower(), 84532]


# the money left, the answer is lost, and the seller has changed its price since

def test_what_was_paid_is_claimed_after_a_new_price(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    token = Token()
    shop = Shop(token, "cut")
    agent(shop, token, attempts=1)(order())
    shop.req = shop.req.model_copy(update={"amount": "20000"})
    monkeypatch.setattr(X402Rail, "_sign", lambda *a: pytest.fail("nothing has to be signed to claim what was paid"))
    out = agent(shop, token, tmp_path, attempts=1)(order(amount=0.02))  # the agent only knows the new price
    assert out["answer"] == "already_paid" and len(shop.seen) == 1
    known = out["earlier"]
    out = agent(shop, token, tmp_path, attempts=1)(order(to=known["to"], amount=known["value"] / 10**6))
    assert (out["answer"], out["paid"], len(token.moves)) == ("delivered", True, 1)
    assert shop.seen[-1].payload == shop.seen[0].payload  # the very payment that settled
    assert out["requirement"]["amount"] == "10000" == out["authorization"]["authorization"]["value"]


def test_the_new_terms_are_not_claimed_with_the_old_payment(tmp_path: Path) -> None:
    """The plan or the method of a new offer went back to the seller under the amount already paid."""
    token = Token()
    shop = Shop(token, "cut")
    agent(shop, token, attempts=1)(order())
    shop.req = shop.req.model_copy(update={"amount": "20000", "extra": {**shop.req.extra, "plan": "gold", "assetTransferMethod": "permit2"}})
    out = agent(shop, token, tmp_path, attempts=1)(order())
    assert (out["answer"], len(token.moves), out["requirement"]["amount"]) == ("delivered", 1, "10000")
    assert out["requirement"]["extra"] == shop.seen[-1].accepted.extra == {"name": "USDC", "version": "2"}


def test_a_new_price_is_not_accepted_while_nothing_has_left(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token)
    shop.req = shop.req.model_copy(update={"amount": "20000"})
    for node in (token, None):
        with pytest.raises(ActionNotExecuted, match="differs"):
            agent(shop, node, tmp_path, attempts=1)(order())
    assert not shop.seen and not token.moves


def test_a_payment_is_never_shown_to_another_payee(tmp_path: Path) -> None:
    token = Token()
    shop = Shop(token, "cut")
    agent(shop, token, attempts=1)(order())
    shop.req = shop.req.model_copy(update={"amount": "20000", "pay_to": OTHER})
    out = agent(shop, token, tmp_path, attempts=1)(order())
    assert (out["answer"], out["paid"]) == ("paid_not_delivered", True) and len(shop.seen) == 1


def test_the_offer_with_the_paid_price_is_taken_first(tmp_path: Path) -> None:
    """A seller may list several prices. The one that was paid is taken as it is, whatever its place in the list."""
    token = Token()
    shop = Shop(token, "cut")
    agent(shop, token, attempts=1)(order())
    dear = shop.req.model_copy(update={"amount": "20000", "extra": {"name": "USDC", "version": "2", "plan": "gold"}})
    plain, real = shop.req, shop.get
    offers = Resp(402, {"PAYMENT-REQUIRED": encode_payment_required_header(PaymentRequired(x402_version=2, accepts=[dear, plain]))})
    shop.get = lambda url, headers, **k: real(url, headers, **k) if "PAYMENT-SIGNATURE" in headers else offers  # type: ignore
    out = agent(shop, token, tmp_path, attempts=1)(order())
    assert out["answer"] == "delivered" and "plan" not in out["requirement"]["extra"] and len(token.moves) == 1


def test_a_failed_retry_does_not_give_the_budget_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The first try was paid and its answer lost. The payment ran out, and signing it again failed. That was recorded as a
    denial, "nothing was sent", and the budget was free again although the money had left."""
    from types import SimpleNamespace

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from runtime_witness import x402_rail
    from runtime_witness.boundary import Witness, WitnessDeniedError
    from runtime_witness.envelope import AuthorityEnvelope

    now, late = time.time, [0]
    monkeypatch.setattr(x402_rail, "time", SimpleNamespace(time=lambda: now() + late[0], sleep=lambda s: None))
    user, box = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    rule = {"networks": [NET], "assets": [USDC], "payer": WALLET.address, "purchases": {"report": 1, "other": 1}}
    env = AuthorityEnvelope.issue(user, "a", "u", "p", [{"tool": "x402:pay", "constraints": rule}], 0.01, 0.01, currency="USDC")
    (tmp_path / "env.json").write_text(json.dumps(env.to_dict()))
    token = Token()
    shop = Shop(token, "cut")
    rail = X402Rail(WALLET, session=shop, mandate=env.authority_ref, journal=tmp_path / "j", attempts=2, pause=0)
    real = shop.get

    def full(*a: object) -> None:
        raise OSError("disk full")

    def get(url: str, headers: dict[str, str], **k: object) -> Resp:
        try:
            return real(url, headers, **k)  # type: ignore[arg-type]
        except TimeoutError:
            late[0] = 4000
            rail.journal.write = full  # type: ignore[union-attr, method-assign]
            raise

    shop.get = get  # type: ignore[method-assign]
    witness = Witness(envelope_path=tmp_path / "env.json", issuer_key=user.public_key(), signing_key=box, ledger_path=tmp_path / "chain.jsonl",
                      sandbox_dir=tmp_path / "sb", tool_handlers={"x402:pay": rail}, tool_validators={"x402:pay": validate})
    _, out = witness.execute_with_output("x402:pay", order(), amount_eur=0.01)
    assert (out["output"]["answer"], out["output"]["paid"], len(token.moves)) == ("unknown", None, 1)
    with pytest.raises(WitnessDeniedError, match="budget"):
        witness.execute_with_output("x402:pay", order(purchase="other"), amount_eur=0.01)
    assert len(token.moves) == 1


@pytest.mark.parametrize("trouble", ["stopped", "disk"])
def test_a_payment_that_left_before_a_crash_stays_counted(trouble: str, tmp_path: Path) -> None:
    """The program stopped, or the receipt could not be written, right after the money left. After a restart the budget was free again."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from runtime_witness.boundary import Witness, WitnessDeniedError
    from runtime_witness.envelope import AuthorityEnvelope

    user, box = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    rule = {"networks": [NET], "assets": [USDC], "payer": WALLET.address, "purchases": {"report": 1, "other": 1}}
    env = AuthorityEnvelope.issue(user, "a", "u", "p", [{"tool": "x402:pay", "constraints": rule}], 0.01, 0.01, currency="USDC")
    (tmp_path / "env.json").write_text(json.dumps(env.to_dict()))
    token = Token()
    shop = Shop(token)
    rail = X402Rail(WALLET, session=shop, mandate=env.authority_ref, journal=tmp_path / "j", attempts=1, pause=0)

    def start() -> Witness:
        return Witness(envelope_path=tmp_path / "env.json", issuer_key=user.public_key(), signing_key=box, ledger_path=tmp_path / "chain.jsonl",
                       sandbox_dir=tmp_path / "sb", tool_handlers={"x402:pay": rail}, tool_validators={"x402:pay": validate})

    first, real = start(), shop.get
    if trouble == "stopped":
        def get(url: str, headers: dict[str, str], **k: object) -> Resp:
            reply = real(url, headers, **k)  # type: ignore[arg-type]
            if "PAYMENT-SIGNATURE" in headers:
                raise KeyboardInterrupt
            return reply

        shop.get = get  # type: ignore[method-assign]
    else:
        keep = first._append

        def append(row: dict) -> dict:
            if row.get("decision") == "allowed":
                raise OSError("disk full")
            return keep(row)

        first._append = append  # type: ignore[method-assign]
    with pytest.raises((KeyboardInterrupt, OSError)):
        first.execute("x402:pay", order(), amount_eur=0.01)
    shop.get = real  # type: ignore[method-assign]
    again = start()
    with pytest.raises(WitnessDeniedError, match="budget"):
        again.execute("x402:pay", order(purchase="other"), amount_eur=0.01)
    _, out = again.execute_with_output("x402:pay", order(), amount_eur=0.01)  # the same purchase can still be claimed
    assert out["output"]["answer"] == "delivered" and len(token.moves) == 1
