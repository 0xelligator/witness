"""Three purchases on Arc testnet through WITNESS, with a budget for two.

    python examples/arc_testnet_payment.py

First run: it creates a test wallet and prints its address. Send it test USDC from https://faucet.circle.com
(network: Arc Testnet), then run it again. The seller runs inside this script and settles through Circle's
Facilitator Service. Test network only: never send real funds to this wallet.

The result goes to arc-demo/result-<time>/: signed records, replies, and the chain read used for the check.
"""

from __future__ import annotations

import base64
import json
import secrets
import sys
import time
import urllib.error
from pathlib import Path

from runtime_witness import onchain, verify_bundle
from runtime_witness.mcp_server import WitnessTools, init_home
from runtime_witness.x402_rail import X402Rail, atomic, load_or_create_wallet

CHAIN = 5042002
NET = f"eip155:{CHAIN}"
USDC = "0x3600000000000000000000000000000000000000"
RPC = "https://rpc.testnet.arc.io"
SETTLE = "https://api.circle.com/v1/facilitator/x402/settle"
URL = "http://127.0.0.1/report"
PRICE, BUDGET, TRIES = 0.01, 0.02, 3


def seller_proof(account, body: bytes, now: int | None = None) -> str:
    """The seller's signature over one exact request, as Circle's quickstart describes it."""
    from eth_utils import keccak

    now = int(time.time()) if now is None else now
    nonce = secrets.token_bytes(32)
    fields = [("purpose", "string"), ("method", "string"), ("bodyHash", "bytes32"), ("network", "string"),
              ("payTo", "address"), ("nonce", "bytes32"), ("issuedAt", "uint64"), ("expiresAt", "uint64")]
    signed = account.sign_typed_data(
        {"name": "Circle Facilitator Seller Request", "version": "1", "chainId": CHAIN},
        {"SellerRequest": [{"name": n, "type": t} for n, t in fields]},
        {"purpose": "settle", "method": "POST", "bodyHash": keccak(body), "network": NET, "payTo": account.address,
         "nonce": nonce, "issuedAt": now, "expiresAt": now + 300})
    envelope = {"version": 1, "signature": "0x" + bytes(signed.signature).hex(), "network": NET,
                "payTo": account.address, "nonce": "0x" + nonce.hex(), "issuedAt": now, "expiresAt": now + 300}
    return base64.urlsafe_b64encode(json.dumps(envelope).encode()).rstrip(b"=").decode()


class Answer:
    def __init__(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.status_code, self.content = status, body
        self._h = {k.lower(): v for k, v in headers.items()}
        self.headers = self

    def get(self, name: str, default=None):
        return self._h.get(name.lower(), default)

    def json(self):
        return json.loads(self.content or b"null")


class Seller:
    """A paid report. It delivers only after Circle says the payment settled."""

    def __init__(self, account, post) -> None:
        from x402.schemas import PaymentRequirements

        self.account, self.post, self.settled = account, post, []
        self.terms = PaymentRequirements(scheme="exact", network=NET, asset=USDC, amount=atomic(PRICE),
                                         pay_to=account.address, max_timeout_seconds=60,
                                         extra={"name": "USDC", "version": "2"})

    def get(self, url, headers, timeout, allow_redirects):
        from x402.http.utils import (decode_payment_signature_header, encode_payment_required_header,
                                     encode_payment_response_header)
        from x402.schemas import PaymentRequired, ResourceInfo, SettleResponse

        signature = headers.get("PAYMENT-SIGNATURE")
        if not signature:
            offer = PaymentRequired(x402_version=2, accepts=[self.terms],
                                    resource=ResourceInfo(url=URL, description="Demo report", mime_type="text/plain"))
            return Answer(402, {"PAYMENT-REQUIRED": encode_payment_required_header(offer)}, b"")
        payload = decode_payment_signature_header(signature)
        body = json.dumps({"x402Version": 2,
                           "paymentPayload": payload.model_dump(by_alias=True, exclude_none=True, mode="json"),
                           "paymentRequirements": self.terms.model_dump(by_alias=True, exclude_none=True, mode="json")},
                          separators=(",", ":")).encode()
        status, answer = self.post(SETTLE, body, {"content-type": "application/json",
                                                  "facilitator-seller-proof": seller_proof(self.account, body)})
        if status != 200 or answer.get("success") is not True:
            print("   Circle did not settle:", status, json.dumps(answer)[:400])
            return Answer(402, {}, b"not settled")
        self.settled.append(answer["transaction"])
        done = SettleResponse(success=True, transaction=answer["transaction"], network=NET, payer=answer.get("payer"))
        return Answer(200, {"PAYMENT-RESPONSE": encode_payment_response_header(done)}, b"the report")


def http_post(url: str, body: bytes, headers: dict[str, str]):
    import requests

    r = requests.post(url, data=body, headers={**headers, "user-agent": onchain.USER_AGENT}, timeout=60)
    try:
        return r.status_code, r.json()
    except ValueError:
        return r.status_code, {"body": r.text[:300]}


def run(home: Path, post=http_post, rpc=None) -> int:
    rpc = rpc or onchain._rpc_post(RPC)
    home.mkdir(parents=True, exist_ok=True)
    buyer, shop = (load_or_create_wallet(home / f"{n}.key") for n in ("buyer", "seller"))
    if int(rpc("eth_chainId", [])["result"], 16) != CHAIN:
        sys.exit("this node is not Arc testnet")
    call = {"to": USDC, "data": "0x70a08231" + "0" * 24 + buyer.address[2:].lower()}
    balance = int(rpc("eth_call", [call, "latest"])["result"], 16)
    print(f"Test wallet: {buyer.address}\nTest USDC:   {balance / 1e6:.2f}")
    if balance < int(atomic(BUDGET)):
        print("\nSend it test USDC from https://faucet.circle.com (Arc Testnet), then run this again.")
        return 2

    out = home / f"result-{int(time.time())}"
    out.mkdir()
    (out / "policy.json").write_text(json.dumps({
        "agent_id": "buyer", "purpose": "buy reports", "currency": "USDC", "max_per_action": PRICE, "max_total": BUDGET,
        "scopes": [{"tool": "x402:pay", "constraints": {
            "allowed_destinations": [shop.address], "max_amount": PRICE, "networks": [NET], "assets": [USDC],
            "allowed_hosts": ["127.0.0.1"]}}]}), encoding="utf-8")
    init_home(out)
    seller = Seller(shop, post)
    tools = WitnessTools(out, x402_rail=X402Rail(buyer, session=seller))
    first = int(rpc("eth_getBlockByNumber", ["latest", False])["result"]["number"], 16)

    print(f"\nBudget {BUDGET} USDC. The agent tries to buy {TRIES} reports at {PRICE} USDC.")
    replies = []
    for i in range(TRIES):
        reply = json.loads(tools.pay_x402(URL, shop.address, PRICE, NET, USDC))
        replies.append(reply)
        paid = reply["decision"] == "allowed" and reply["output"]["output"]["paid"]
        print(f"  {i + 1}. " + (f"PAID     {reply['output']['output']['settlement']['transaction']}" if paid
                               else f"{'REFUSED' if reply['decision'] == 'denied' else 'NOT PAID'}  {reply.get('reason', '')}"))

    exported = json.loads(tools.export_bundle())["bundle"]
    signed_ok = verify_bundle(exported, expect_key=tools.fingerprint)[0] == 0
    chain_file = next(Path(exported).rglob("chain.jsonl"))
    receipts = [json.loads(x) for x in chain_file.read_text(encoding="utf-8").splitlines()]
    read = onchain.read_chain(RPC, CHAIN, USDC, buyer.address, first, post=rpc)
    payments, problems = onchain.receipt_payments(receipts, {r["receipt_hash"]: r for r in replies})
    result = onchain.check(payments, read, buyer.address, USDC, CHAIN, read["from_block_timestamp"],
                           read["to_block_timestamp"], problems)
    for name, data in (("replies", replies), ("chain-read", read), ("check", result)):
        (out / f"{name}.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    expected = int(BUDGET / PRICE + 0.5)
    ok = signed_ok and result["result"] == onchain.CLEAN and len(result["matched"]) == len(seller.settled) == expected
    print(f"\nSigned records:     {'valid' if signed_ok else 'INVALID'}")
    print(f"Against the chain:  {len(result['matched'])} of {len(seller.settled)} payments matched")
    for reason in result["reasons"]:
        print("  -", reason)
    print(f"Result:             {'PASS' if ok else 'FAIL'}\nSaved in {out}")
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(run(Path("arc-demo")))
    except urllib.error.HTTPError as exc:
        shown = {k: v for k, v in exc.headers.items() if k.lower() in ("server", "cf-ray", "content-type", "via")}
        sys.exit(f"{exc.url} answered {exc.code}\n{shown}\n{exc.read(500).decode(errors='replace')}")
    except urllib.error.URLError as exc:
        sys.exit(f"cannot reach the Arc node: {exc.reason}")
