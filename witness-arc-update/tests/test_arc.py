"""Arc: the same x402 rail and the same chain check, on Circle's network.

No network here. The seller checks the EIP-3009 signature against Arc's USDC domain. The chain logs are built by
hand in both orders; docs/ARC.md has the order seen in a real run.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from runtime_witness.onchain import AUTHORIZATION_USED, CLEAN, REFUSED, TRANSFER, check

ARC = 5042002
USDC = "0x3600000000000000000000000000000000000000"
PAYER, SHOP_ADDR = "0x" + "a1" * 20, "0x" + "b2" * 20
BLOCK, TX = "0x" + "cc" * 32, "0x" + "dd" * 32


def pad(a: str) -> str:
    return "0x" + "0" * 24 + a[2:]


def nonce(n: int) -> str:
    return "0x" + f"{n:064x}"


def log(kind: str, index: int, last: str, data: str = "0x") -> dict:
    return {"address": USDC, "topics": [kind, pad(PAYER), last], "data": data, "blockNumber": "0x5",
            "blockHash": BLOCK, "blockTimestamp": "0x64", "transactionHash": TX, "logIndex": hex(index),
            "removed": False}


def used(index: int, n: int) -> dict:
    return log(AUTHORIZATION_USED, index, nonce(n))


def moved(index: int, value: int = 10000) -> dict:
    return log(TRANSFER, index, pad(SHOP_ADDR), hex(value))


def run(logs: list[dict], payments: list[int], chain: int = ARC) -> dict:
    read = {"chain_id": chain, "token": USDC, "payer": PAYER, "from_block": 1, "to_block": 10,
            "from_block_hash": "0x" + "01" * 32, "to_block_hash": "0x" + "0a" * 32, "from_block_timestamp": 50,
            "to_block_timestamp": 200, "page_size": 200, "pages": 1, "failed_pages": [], "logs": logs}
    paid = [{"seq": i, "receipt_hash": str(i), "nonce": nonce(n), "from": PAYER, "to": SHOP_ADDR, "value": 10000,
             "network": f"eip155:{chain}", "asset": USDC} for i, n in enumerate(payments)]
    return check(paid, read, PAYER, USDC, chain, 60, 150)


def test_system_log_first_or_between_both_match():
    assert run([used(1, 1), moved(2)], [1])["result"] == CLEAN   # system log before the pair
    assert run([used(0, 1), moved(2)], [1])["result"] == CLEAN   # system log between the two


def test_batch_pairs_each_authorization_with_its_own_transfer():
    logs = [used(0, 1), moved(2), used(3, 2), moved(5)]
    out = run(logs, [1, 2])
    assert out["result"] == CLEAN and len(out["matched"]) == 2


def test_payment_without_receipt_is_still_caught():
    out = run([used(0, 1), moved(2), used(3, 2), moved(5)], [1])
    assert out["result"] == REFUSED and out["unmatched_settlements"][0]["nonce"] == nonce(2)


def test_authorization_never_takes_the_next_ones_transfer():
    assert run([used(0, 1), used(1, 2), moved(2)], [1, 2])["result"] == REFUSED


def test_wrong_amount_or_wider_gap_is_refused():
    assert run([used(0, 1), moved(2, 20000)], [1])["result"] == REFUSED
    assert run([used(0, 1), moved(3)], [1])["result"] == REFUSED


def test_other_chains_keep_the_strict_rule():
    assert run([used(0, 1), moved(1)], [1], chain=84532)["result"] == CLEAN
    assert run([used(0, 1), moved(2)], [1], chain=84532)["result"] == REFUSED


@pytest.fixture
def shop(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    pytest.importorskip("x402")
    pytest.importorskip("mcp")
    import test_x402_rail as base

    seen = {}
    real = base.hash_eip3009_authorization

    def hash_on_arc(auth, _chain, _token, name, version):
        seen["domain"] = (ARC, USDC, name, version)
        return real(auth, ARC, USDC, name, version)

    monkeypatch.setattr(base, "NET", f"eip155:{ARC}")
    monkeypatch.setattr(base, "USDC", USDC)
    monkeypatch.setattr(base, "hash_eip3009_authorization", hash_on_arc)
    scope = {**base.POLICY["scopes"][0]["constraints"], "networks": [f"eip155:{ARC}"], "assets": [USDC]}
    monkeypatch.setitem(base.POLICY, "scopes", [{"tool": "x402:pay", "constraints": scope}])
    seller = base.Seller()
    return base, seller, base._tools(tmp_path, seller), seen


def test_rail_signs_for_arc_and_stops_at_the_budget(shop):
    base, seller, tools, seen = shop
    decisions = [base._pay(tools)["decision"] for _ in range(5)]
    assert decisions == ["allowed"] * 3 + ["denied"] * 2   # 0.03 USDC budget, 0.01 each
    assert len(seller.settled) == 3 and seen["domain"] == (ARC, USDC, "USDC", "2")
    bundle = json.loads(tools.export_bundle())["bundle"]
    assert base.verify_bundle(bundle, expect_key=tools.fingerprint)[0] == 0


def test_same_envelope_refuses_another_network(shop):
    base, seller, tools, _ = shop
    reply = json.loads(tools.pay_x402(base.URL, base.SHOP, 0.01, "eip155:5042", USDC))
    assert reply["decision"] == "denied" and not seller.settled


class FakeArc:
    """Stands in for Circle's settle endpoint and an Arc node, and checks both signatures it receives."""

    def __init__(self) -> None:
        self.logs: list[dict] = []
        self.block, self.balance = 100, 20_000_000

    def post(self, url: str, body: bytes, headers: dict[str, str]):
        import base64

        from eth_account import Account
        from eth_account.messages import encode_typed_data
        from eth_utils import keccak
        from x402.mechanisms.evm.eip712 import hash_eip3009_authorization
        from x402.mechanisms.evm.types import ExactEIP3009Authorization
        from x402.mechanisms.evm.verify import verify_eoa_signature

        raw = headers["facilitator-seller-proof"]
        proof = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        types = {"SellerRequest": [{"name": n, "type": t} for n, t in (
            ("purpose", "string"), ("method", "string"), ("bodyHash", "bytes32"), ("network", "string"),
            ("payTo", "address"), ("nonce", "bytes32"), ("issuedAt", "uint64"), ("expiresAt", "uint64"))]}
        message = {"purpose": "settle", "method": "POST", "bodyHash": keccak(body), "network": proof["network"],
                   "payTo": proof["payTo"], "nonce": bytes.fromhex(proof["nonce"][2:]),
                   "issuedAt": proof["issuedAt"], "expiresAt": proof["expiresAt"]}
        domain = {"name": "Circle Facilitator Seller Request", "version": "1", "chainId": ARC}
        signer = Account.recover_message(encode_typed_data(domain, types, message), signature=proof["signature"])
        sent = json.loads(body)
        a = sent["paymentPayload"]["payload"]["authorization"]
        auth = ExactEIP3009Authorization(from_address=a["from"], to=a["to"], value=a["value"],
                                         valid_after=a["validAfter"], valid_before=a["validBefore"], nonce=a["nonce"])
        digest = hash_eip3009_authorization(auth, ARC, USDC, "USDC", "2")
        signature = bytes.fromhex(sent["paymentPayload"]["payload"]["signature"].removeprefix("0x"))
        assert signer == proof["payTo"] == sent["paymentRequirements"]["payTo"]
        assert verify_eoa_signature(digest, signature, a["from"])
        self.block += 1
        tx = "0x" + f"{self.block:064x}"
        where = {"address": USDC, "blockNumber": hex(self.block), "blockHash": self._hash(self.block),
                 "blockTimestamp": hex(self.block), "transactionHash": tx, "removed": False}
        payer = pad(a["from"].lower())
        self.logs += [{**where, "topics": [AUTHORIZATION_USED, payer, a["nonce"]], "data": "0x", "logIndex": "0x0"},
                      {**where, "topics": [TRANSFER, payer, pad(a["to"].lower())], "data": hex(int(a["value"])),
                       "logIndex": "0x2"}]
        return 200, {"success": True, "transaction": tx, "payer": a["from"], "network": sent["paymentRequirements"]["network"]}

    def _hash(self, n: int) -> str:
        return "0x" + f"{n + 10**6:064x}"

    def rpc(self, method: str, params: list):
        if method == "eth_getBlockByNumber":
            n = self.block if params[0] == "latest" else int(params[0], 16)
            result = {"number": hex(n), "hash": self._hash(n), "timestamp": hex(n)}
        else:
            result = {"eth_chainId": hex(ARC), "eth_call": hex(self.balance), "eth_getLogs": self.logs}[method]
        return {"result": result}


@pytest.fixture
def demo():
    pytest.importorskip("x402")
    pytest.importorskip("mcp")
    import importlib.util

    path = Path(__file__).resolve().parent.parent / "examples" / "arc_testnet_payment.py"
    spec = importlib.util.spec_from_file_location("arc_demo", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_demo_pays_twice_refuses_the_third_and_reconciles(demo, tmp_path, capsys):
    arc = FakeArc()
    assert demo.run(tmp_path / "d", post=arc.post, rpc=arc.rpc) == 0
    text = capsys.readouterr().out
    assert text.count("PAID  ") == 2 and "REFUSED" in text and "2 of 2 payments matched" in text


def test_demo_fails_when_the_chain_has_a_payment_without_receipt(demo, tmp_path, capsys):
    arc = FakeArc()

    def post_and_leak(url, body, headers):
        answer = arc.post(url, body, headers)
        extra = [dict(x, transactionHash="0x" + "ee" * 32, logIndex=hex(5 + 2 * i))
                 for i, x in enumerate(arc.logs[:2])]
        extra[0]["topics"] = [AUTHORIZATION_USED, extra[0]["topics"][1], nonce(7)]
        arc.logs = [x for x in arc.logs if x["transactionHash"] != "0x" + "ee" * 32] + extra
        return answer

    assert demo.run(tmp_path / "d", post=post_and_leak, rpc=arc.rpc) == 1
    text = capsys.readouterr().out
    assert "has no receipt" in text, text


def test_demo_waits_for_test_funds(demo, tmp_path):
    arc = FakeArc()
    arc.balance = 0
    assert demo.run(tmp_path / "d", post=arc.post, rpc=arc.rpc) == 2 and not arc.logs


def test_node_that_refuses_the_default_python_agent_is_reachable():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    from runtime_witness.onchain import _rpc_post

    class Node(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            blocked = self.headers.get("user-agent", "").startswith("Python-urllib")
            body = b"no" if blocked else b'{"result": "0x4cef52"}'
            self.send_response(403 if blocked else 200)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Node)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert int(_rpc_post(f"http://127.0.0.1:{server.server_port}")("eth_chainId", [])["result"], 16) == ARC
    finally:
        server.shutdown()
