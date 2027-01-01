"""What our own audit of 31 December 2026 found. Each test fails on 0.5.3 in at least one case."""

from __future__ import annotations

import base64
import gzip
import http.server
import json
import os
import threading
import time
import urllib.error
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from runtime_witness import Witness, WitnessDeniedError, judge_phases, verify_bundle
from runtime_witness.canonical import canonical_json, sha256_prefixed, sign_ed25519
from runtime_witness.closure import read_authorization
from runtime_witness.closure_permit2 import read_permit2
from runtime_witness.confinement import judge_completeness
from runtime_witness.envelope import AuthorityEnvelope, EnvelopeError
from runtime_witness.onchain import _hidden, _kind, node_address, read_chain

PAY = [{"tool": "payment:transfer", "constraints": {}}]


def issue(key, scopes, total=1.0, parent=None):
    return AuthorityEnvelope.issue(key, "a", "u", "test", scopes, 1.0, total, currency="EUR", parent=parent)


def boundary(tmp: Path, key, env):
    (tmp / "s").mkdir(exist_ok=True)
    return Witness(envelope=env, signing_key=key, ledger_path=tmp / "l" / "chain.jsonl", sandbox_dir=tmp / "s",
                   tool_handlers={"payment:transfer": lambda p: {"ok": True}})


# a limit written as a text

LIMITS = [("x402:pay", "networks", "eip155:84532"), ("x402:pay", "allowed_hosts", "api.shop.example"),
          ("x402:pay", "assets", "0x036cbd53842c5426634e7929541ec2318f3dcf7e"), ("x402:pay", "allowed_destinations", "0x" + "1" * 40),
          ("http_request", "allowed_hosts", "api.shop.example"), ("http_request", "methods", "GET"),
          ("bash", "allowed_commands", "cat"), ("payment:transfer", "allowed_destinations", "DE89370400440532013000")]


@pytest.mark.parametrize("tool,name,text", LIMITS)
def test_a_limit_must_be_a_list(tool, name, text):
    """ "eip155:8453" is a part of "eip155:84532": a mandate for the test network would have paid with real money."""
    key = Ed25519PrivateKey.generate()
    for wrong in (text, [text, ""], [text, 5], [[text]], {text: 1}, None, 5):
        with pytest.raises(ValueError, match="must be a list of texts"):
            issue(key, [{"tool": tool, "constraints": {name: wrong}}])
    for fine in ([text], (text,), []):
        issue(key, [{"tool": tool, "constraints": {name: fine}}])


@pytest.mark.parametrize("scopes", [None, "bash", {"tool": "bash"}, ["bash"], [{"tool": "bash", "constraints": None}], [{"tool": "bash", "constraints": ["ls"]}]])
def test_scopes_have_one_shape(scopes):
    with pytest.raises(ValueError):
        issue(Ed25519PrivateKey.generate(), scopes)


def test_an_envelope_signed_before_with_a_text_is_refused(tmp_path):
    key = Ed25519PrivateKey.generate()
    core = {**issue(key, [{"tool": "http_request", "constraints": {"allowed_hosts": ["api.shop.example"]}}]).core()}
    core["scopes"] = [{"tool": "http_request", "constraints": {"allowed_hosts": "api.shop.example"}}]
    ref = sha256_prefixed(canonical_json(core))
    old = {**core, "authority_ref": ref, "signature": sign_ed25519(key, canonical_json({**core, "authority_ref": ref}))}
    (tmp_path / "e.json").write_text(json.dumps([old]))
    with pytest.raises(EnvelopeError, match="allowed_hosts .* must be a list"):
        AuthorityEnvelope.load(tmp_path / "e.json", key.public_key())


# the ledger the budget is counted from

def test_an_edited_ledger_stops_the_boundary(tmp_path):
    key = Ed25519PrivateKey.generate()
    env = issue(key, PAY)
    boundary(tmp_path, key, env).execute("payment:transfer", {"to": "x", "amount": 1.0}, amount_eur=1.0)
    with pytest.raises(WitnessDeniedError):
        boundary(tmp_path, key, env).execute("payment:transfer", {"to": "x", "amount": 1.0}, amount_eur=1.0)
    path = tmp_path / "l" / "chain.jsonl"
    whole = path.read_text(encoding="utf-8")
    first, rest = whole.split("\n", 1)
    line = json.loads(first)
    other = Ed25519PrivateKey.generate()
    body = {k: v for k, v in line.items() if k not in ("receipt_hash", "signature")}
    free = {**body, "amount_eur": 0}
    cases = {
        "a smaller amount": {**line, "amount_eur": 0},
        "no signature": {k: v for k, v in line.items() if k != "signature"},
        "another key": {**line, "signature": sign_ed25519(other, canonical_json(body))},
        "a hash of something else": {**line, "receipt_hash": "sha256:" + "0" * 64},
        "a new hash": {**free, "receipt_hash": sha256_prefixed(canonical_json(free)), "signature": line["signature"]},
    }
    for name, changed in cases.items():
        path.write_text(json.dumps(changed) + "\n", encoding="utf-8")
        with pytest.raises(RuntimeError, match="refusing to continue"):
            boundary(tmp_path, key, env)
    for twice in (first[:-1] + ', "amount_eur": 0}', '{"amount_eur": 0, ' + first[1:]):  # `verify` refuses both
        path.write_text(twice + "\n", encoding="utf-8")
        with pytest.raises(RuntimeError, match="refusing to continue"):
            boundary(tmp_path, key, env)
    path.write_text(whole, encoding="utf-8")
    assert boundary(tmp_path, key, env).spent() == 1.0


def test_a_line_changed_while_the_boundary_runs_is_seen(tmp_path):
    key = Ed25519PrivateKey.generate()
    env = issue(key, PAY, total=5.0)
    one, two = boundary(tmp_path, key, env), boundary(tmp_path, key, env)
    one.execute("payment:transfer", {"to": "x", "amount": 1.0}, amount_eur=1.0)
    path = tmp_path / "l" / "chain.jsonl"
    path.write_text(path.read_text(encoding="utf-8").replace('"amount_eur": 1.0', '"amount_eur": 0.0'), encoding="utf-8")
    with pytest.raises(RuntimeError, match="refusing to continue"):
        two.execute("payment:transfer", {"to": "x", "amount": 1.0}, amount_eur=1.0)


# text that some programs take for the end of a line

@pytest.mark.parametrize("mark", ["\u2028", "\u2029", "\x85", "\x1c", "\x0b", "\x0c"])
def test_an_agent_cannot_break_the_verdicts_with_a_line_mark(tmp_path, mark):
    key = Ed25519PrivateKey.generate()
    w = boundary(tmp_path, key, issue(key, PAY))
    w.execute("payment:transfer", {"to": "x", "amount": 1.0}, amount_eur=1.0, reason=f"a{mark}b")
    out = w.export_bundle(tmp_path / "bundle")
    assert verify_bundle(out)[0] == 3
    assert judge_phases(out)["phases"] == {}
    assert judge_completeness(out)["completeness"] == "no_confinement_evidence"


# the key inside a node's address

def test_a_record_never_holds_the_key_of_a_node():
    url, who = "https://user:pass@node.example:8443/v2/SECRET?key=SECRET", "0x" + "1" * 40

    def dead(method, params):
        raise ValueError(f"cannot reach {url}")

    def alive(method, params):
        return {"result": "0x1" if method == "eth_chainId" else {"number": "0x1", "hash": "0x" + "a" * 64, "timestamp": "0x1"}} \
            if method != "eth_getLogs" else dead(method, params)

    records = [read_authorization(url, 1, who, who, "0x" + "2" * 64, post=dead, retries=1), read_permit2(url, 1, who, 5, who, post=dead, retries=1),
               read_chain(url, 1, who, who, 1, 1, post=alive, retries=1)]
    for record in records:
        text = json.dumps(record)
        assert record["rpc"] == "https://node.example:8443" and "SECRET" not in text and "pass" not in text
    assert records[0]["errors"] and records[1]["errors"] and records[2]["failed_pages"]


@pytest.mark.parametrize("url", ["https://node.example/v2/MYSECRETKEY", "https://node.example/rpc?token=MYSECRETKEY", "https://user:MYSECRETKEY@node.example/rpc",
                                 "https://node.example?key=MYSECRETKEY", "https://node.example/MYSECRETKEY/", "node.example/MYSECRETKEY", "https://[::MYSECRETKEY"])
def test_an_error_does_not_quote_the_key(url):
    said = ["no route", url, "POST /v2/MYSECRETKEY", "token=MYSECRETKEY", "user:MYSECRETKEY@node.example/rpc", "bad key MYSECRETKEY"]
    for text in said:
        assert "MYSECRET" not in _hidden(text, url)
    assert _hidden("no route to node.example", "https://node.example/v2/MYSECRETKEY") == "no route to node.example"
    assert all(_hidden(text, u) == text for text in said for u in ("", "https://node.example", "https://other.example/"))
    error = urllib.error.HTTPError(url, 429, "MYSECRETKEY", None, None)
    lost = urllib.error.URLError(TimeoutError("MYSECRETKEY"))
    assert (_kind(error), _kind(lost), _kind(ValueError(url[:-3]))) == ("HTTPError 429", "URLError (TimeoutError)", "ValueError")

    def refused(method, params):
        return {"error": {"message": f"unknown key: {url}, MYSECRETKEY"}}

    def cut(method, params):
        raise error

    for post in (refused, cut):
        texts = json.dumps([read_authorization(url, 8453, "0x" + "11" * 20, "0x" + "22" * 20, "0x" + "33" * 32, post=post),
                            read_permit2(url, 8453, "0x" + "11" * 20, 1, "0x" + "22" * 20, post=post)])
        with pytest.raises(LookupError) as failed:
            read_chain(url, 8453, "0x" + "11" * 20, "0x" + "22" * 20, 1, 2, post=post)
        assert "MYSECRET" not in texts + str(failed.value), texts


@pytest.mark.parametrize("url,shown", [("https://sepolia.base.org", "https://sepolia.base.org"), ("https://base-mainnet.example/v2/KEY", "https://base-mainnet.example"),
                                       ("http://127.0.0.1:8545/", "http://127.0.0.1:8545"), ("node.example/KEY", "node"), ("https://[::KEY", "node"), ("", "node")])
def test_what_is_kept_of_an_address(url, shown):
    assert node_address(url) == shown


# the wallet, and how long a payment lives

@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_a_wallet_key_that_others_can_read_is_refused(tmp_path):
    pytest.importorskip("eth_account")
    from runtime_witness.x402_rail import load_or_create_wallet

    path = tmp_path / "w.key"
    address = load_or_create_wallet(path).address
    assert load_or_create_wallet(path).address == address
    for mode in (0o644, 0o640, 0o604):
        path.chmod(mode)
        with pytest.raises(ValueError, match="readable by other users"):
            load_or_create_wallet(path)


@pytest.mark.parametrize("asked,longest", [(60, 60), (3600, 3600), (3601, 3600), (10**9, 3600)])
def test_a_seller_cannot_keep_a_payment_valid_for_years(asked, longest):
    pytest.importorskip("x402")
    from eth_account import Account
    from x402.http.utils import decode_payment_signature_header, encode_payment_required_header
    from x402.schemas import PaymentRequired, PaymentRequirements
    from runtime_witness.x402_rail import USDC_CONTRACTS, X402Rail

    net, shop = "eip155:84532", "0x" + "1" * 40
    offer = PaymentRequirements(scheme="exact", network=net, asset=USDC_CONTRACTS[net], amount="10000", pay_to=shop, max_timeout_seconds=asked,
                                extra={"name": "USDC", "version": "2"})
    seen = []

    def get(url, headers, **kw):
        if headers:
            seen.append(decode_payment_signature_header(headers["PAYMENT-SIGNATURE"]))
            return SimpleNamespace(status_code=500, headers={}, content=b"")
        return SimpleNamespace(status_code=402, content=b"", json=lambda: None,
                               headers={"PAYMENT-REQUIRED": encode_payment_required_header(PaymentRequired(x402_version=2, accepts=[offer]))})

    rail = X402Rail(Account.create(), session=SimpleNamespace(get=get))
    out = rail({"url": "https://shop.example/a", "to": shop, "amount": 0.01, "network": net, "asset": USDC_CONTRACTS[net]})
    until = int(out["authorization"]["authorization"]["validBefore"])
    assert abs(until - time.time() - longest) < 30
    assert seen[0].accepted == offer and seen[0].payload == out["authorization"]  # the seller still finds its own offer


# a hardware report too old to say which chip it is from

def test_an_old_report_does_not_skip_the_firmware_check(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from runtime_witness.hwattest import binding_bytes, root_fingerprint, verify_report
    from sim_snp import Authority

    auth, meas = Authority(), bytes(range(48))
    bound = {"challenge": "c", "boundary_key_fingerprint": "sha256:aa", "ledger_id": "L", "policy_sha256": "p"}
    root = root_fingerprint(auth.root.public_bytes(serialization.Encoding.PEM))
    for version, refused in ((2, True), (3, False), (5, False)):
        raw = auth.report(binding_bytes(**bound), meas, version=version)
        where = auth.write(tmp_path / str(version), raw)
        found = verify_report(where, root, meas.hex(), **bound)
        assert ("tcb_cannot_be_checked" in found["reasons"]) == refused, found
        assert "tcb_cannot_be_checked" not in verify_report(where, root, meas.hex(), **bound, tcb_policy=None)["reasons"]


# a seller or a node that never stops talking, or cuts the line

class _Line(http.server.BaseHTTPRequestHandler):
    """The first path part says how the server behaves."""

    def do_GET(self) -> None:
        kind = self.path.strip("/")
        body = b"x" * 5000
        if kind == "gzip":
            body = gzip.compress(body)
        self.send_response(200)
        if kind == "gzip":
            self.send_header("Content-Encoding", "gzip")
        if kind == "bomb":
            self.send_header("Content-Encoding", "gzip")
            body = gzip.compress(bytes(3_000_000))
        if kind in ("chunked", "cut-chunked", "long", "slow"):
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(body) + (10 if kind == "cut" else 0) if kind != "empty" else 0))
        self.end_headers()
        try:
            if kind == "chunked":
                self.wfile.write(b"1388\r\n" + body + b"\r\n0\r\n\r\n")
            elif kind == "cut-chunked":
                self.wfile.write(b"2000\r\n" + body)
            elif kind in ("long", "slow"):
                for _ in range(10_000):
                    self.wfile.write(b"1\r\nx\r\n" if kind == "slow" else b"1000\r\n" + b"x" * 4096 + b"\r\n")
                    if kind == "slow":
                        time.sleep(0.02)
            elif kind != "empty":
                self.wfile.write(body)
        except OSError:
            pass
        self.close_connection = True

    do_POST = do_GET

    def log_message(self, *a) -> None:
        pass


@pytest.fixture
def line():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Line)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}/"
    server.shutdown()
    server.server_close()


@pytest.fixture
def short(monkeypatch):
    """The same limits, small enough for a test."""
    from runtime_witness import onchain

    monkeypatch.setattr(onchain.read_reply, "__defaults__", (1_000_000, 0.5, False))


def test_a_seller_cannot_send_without_end(line, short):
    pytest.importorskip("x402")
    from eth_account import Account
    from runtime_witness.x402_rail import X402Rail

    rail = X402Rail(Account.create(), timeout=5)
    for kind, body in (("plain", b"x" * 5000), ("gzip", b"x" * 5000), ("chunked", b"x" * 5000), ("empty", b"")):
        reply = rail._get(line + kind)
        assert (reply.status_code, reply.content, reply.text) == (200, body, body.decode()), kind
    for kind in ("long", "slow", "bomb", "cut", "cut-chunked"):
        began = time.monotonic()
        with pytest.raises(OSError):  # what the payment code expects of a line that fails, so that a payment sent is never lost from sight
            rail._get(line + kind)
        assert time.monotonic() - began < 4, kind


def test_a_node_cannot_send_without_end(line, short):
    from runtime_witness.onchain import _rpc_post

    for kind in ("long", "slow"):
        began = time.monotonic()
        with pytest.raises(OSError):
            _rpc_post(line + kind)("eth_chainId", [])
        assert time.monotonic() - began < 4, kind


def test_the_limits_in_force():
    from runtime_witness import boundary, onchain

    assert onchain.read_reply.__defaults__ == (64 * 1024 * 1024, 120.0, False)
    pieces = iter([b"a" * 600, b"b" * 600, b"c"])
    assert onchain.read_reply(lambda: next(pieces, b""), 1000, 5, cut=True) == b"a" * 600 + b"b" * 400
    with pytest.raises(OSError):
        onchain.read_reply(iter([b"a" * 600, b"b" * 600, b""]).__next__, 1000, 5)
    assert onchain.read_reply(iter([b"a" * 600, b"b" * 400, b""]).__next__, 1000, 5) == b"a" * 600 + b"b" * 400
    assert boundary.HTTP_TOTAL_S == 60


# a node that lies about the token

def test_the_signing_domain_of_known_tokens_is_not_asked_of_the_node():
    from runtime_witness.pay_once import _DOMAINS, TokenReader, signing_domain

    read_on_chain = {8453: "02fa7265e7c5d81118673727957699e4d68f74cd74b7db77da710fe8a2c7834f",
                     84532: "71f17a3b2ff373b803d70a5a07c046c1a2bc8e89c09ef722fcb047abe94c9818",
                     5042002: "361191522483d32a83e70ae7183b4b9629442c13a78bc9921d6f707911c8c6b0"}
    assert {chain: signing_domain(chain, token).hex() for chain, token in _DOMAINS} == read_on_chain
    assert signing_domain(8453, "0x" + "11" * 20) is None and signing_domain(1, next(iter(_DOMAINS))[1]) is None
    assert TokenReader("", "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 8453).token in {token for _, token in _DOMAINS}


def test_a_node_cannot_pass_off_a_payment_signed_for_another_token(monkeypatch):
    pytest.importorskip("eth_account")
    from eth_account import Account
    from runtime_witness.onchain import AUTHORIZATION_USED
    from runtime_witness.pay_once import _DOMAINS, SETTLED, TokenReader

    payer, shop, number, (chain, token) = Account.create(), "0x" + "22" * 20, "0x" + "33" * 32, next(iter(_DOMAINS))
    kinds = [("from", "address"), ("to", "address"), ("value", "uint256"), ("validAfter", "uint256"), ("validBefore", "uint256"), ("nonce", "bytes32")]
    order = {"from": payer.address, "to": shop, "value": 5, "validAfter": 0, "validBefore": 2_000_000_000, "nonce": number}

    def read(name, claimed):
        """The payment in the block is signed for the token called `name`, and the node answers with `claimed` as the token's domain."""
        signed = payer.sign_typed_data({"name": name, "version": "2", "chainId": chain, "verifyingContract": token},
                                       {"TransferWithAuthorization": [{"name": n, "type": t} for n, t in kinds]}, order)
        words = [int(order[k], 16) if isinstance(order[k], str) else order[k] for k, _ in kinds] + [signed.v, signed.r, signed.s]
        tx = "0xe3ee160e" + b"".join(w.to_bytes(32, "big") for w in words).hex()

        def post(method, params):
            if method == "eth_call":
                return {"result": claimed if params[0]["data"] == "0x3644e515" else "0x" + "0" * 63 + "1"}
            return {"result": {"eth_chainId": hex(chain), "eth_blockNumber": "0x10", "eth_getTransactionByHash": {"input": tx},
                               "eth_getLogs": [{"topics": [AUTHORIZATION_USED], "transactionHash": "0x" + "44" * 32}]}[method]}

        return TokenReader("", token, chain, post=post).state(payer.address, number)

    from eth_account.messages import encode_typed_data
    other = "0x" + encode_typed_data({"name": "Another", "version": "2", "chainId": chain, "verifyingContract": token},
                                     {"TransferWithAuthorization": [{"name": n, "type": t} for n, t in kinds]}, order).header.hex()
    good, bad = read("USD Coin", other), read("Another", other)
    assert good[0] == bad[0] == SETTLED
    assert good[1]["authorization"]["value"] == "5" and bad[1] is None


def test_the_boundary_does_not_wait_for_ever(line, monkeypatch):
    from runtime_witness import boundary

    monkeypatch.setattr(boundary, "HTTP_TOTAL_S", 0.5)
    began = time.monotonic()
    with pytest.raises(OSError):
        boundary._default_http("GET", line + "slow")
    assert time.monotonic() - began < 4
    monkeypatch.setattr(boundary, "HTTP_MAX_BYTES", 3000)
    assert boundary._default_http("GET", line + "plain") == (200, b"x" * 3000) == boundary._default_http("GET", line + "long")


def test_a_reply_cut_after_the_payment_left_is_not_lost_from_sight(line, short, monkeypatch):
    pytest.importorskip("x402")
    from eth_account import Account
    from runtime_witness.x402_rail import USDC_CONTRACTS, X402Rail

    net, shop = "eip155:84532", Account.create().address
    rail, sent = X402Rail(Account.create(), attempts=1, pause=0, mandate="sha256:" + "ab" * 32), []
    real = rail._get
    offer = {"x402Version": 2, "accepts": [{"scheme": "exact", "network": net, "asset": USDC_CONTRACTS[net], "amount": "10000", "payTo": shop,
                                           "maxTimeoutSeconds": 60, "extra": {"name": "USDC", "version": "2"}}]}
    header = base64.b64encode(json.dumps(offer).encode()).decode()

    def get(url, headers=None):
        if headers is None:
            return SimpleNamespace(status_code=402, content=b"", json=lambda: None, headers={"PAYMENT-REQUIRED": header})
        sent.append(headers)
        return real(line + "cut", headers)

    monkeypatch.setattr(rail, "_get", get)
    out = rail({"url": "https://shop.example/a", "to": shop, "amount": 0.01, "network": net, "asset": USDC_CONTRACTS[net], "purchase": "report",
                "payer": rail.address})
    assert len(sent) == 1 and out["answer"] == "unknown" and out["paid"] is None and out["open_until"] > time.time(), out


def test_a_payment_that_cannot_be_written_down_is_a_denial(monkeypatch, tmp_path):
    """Without jsonschema the header could not be made. Nothing had left, but the budget was charged."""
    pytest.importorskip("x402")
    from eth_account import Account
    from runtime_witness.boundary import ActionNotExecuted
    from runtime_witness.x402_rail import USDC_CONTRACTS, X402Rail

    net, shop, asked = "eip155:84532", Account.create().address, []
    offer = {"x402Version": 2, "accepts": [{"scheme": "exact", "network": net, "asset": USDC_CONTRACTS[net], "amount": "10000", "payTo": shop,
                                           "maxTimeoutSeconds": 60, "extra": {"name": "USDC", "version": "2"}}]}
    header = base64.b64encode(json.dumps(offer).encode()).decode()

    def get(url, headers, **kw):
        asked.append(headers)
        return SimpleNamespace(status_code=402, content=b"", json=lambda: None, headers={"PAYMENT-REQUIRED": header})

    def missing(*a):
        raise ImportError("jsonschema")

    rail = X402Rail(Account.create(), session=SimpleNamespace(get=get), attempts=1, pause=0, mandate="sha256:" + "ab" * 32, journal=tmp_path)
    monkeypatch.setattr(rail, "_header", missing)
    with pytest.raises(ActionNotExecuted, match="nothing was sent: ImportError"):
        rail({"url": "https://shop.example/a", "to": shop, "amount": 0.01, "network": net, "asset": USDC_CONTRACTS[net], "purchase": "report", "payer": rail.address})
    assert asked == [{}]


@pytest.mark.parametrize("written", ["nothing", "half", "all"])
def test_a_failed_write_leaves_a_ledger_that_goes_on(written, tmp_path, monkeypatch):
    """The count of lines went up before the line was written. After a full disk the next receipt skipped a number, and the
    ledger was refused by `verify` and by the boundary itself."""
    from runtime_witness.verifier import key_fingerprint

    user, box = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    env = AuthorityEnvelope.issue(user, "a", "u", "p", [{"tool": "pay", "constraints": {}}], 10, 10)
    (tmp_path / "env.json").write_text(json.dumps(env.to_dict()))

    def start():
        return Witness(envelope_path=tmp_path / "env.json", issuer_key=user.public_key(), signing_key=box, two_phase=True,
                       ledger_path=tmp_path / "chain.jsonl", sandbox_dir=tmp_path / "sb", tool_handlers={"pay": lambda p: {"ok": True}},
                       tool_validators={"pay": lambda p, limits, amount: None})

    witness, real, lines = start(), Path.open, []

    def full(self, mode="r", *a, **k):
        fh = real(self, mode, *a, **k)
        if self.name != "chain.jsonl" or mode != "ab":
            return fh
        lines.append(1)
        if len(lines) != 2:  # the receipt of the first action
            return fh
        write = fh.write

        class Full:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                fh.close()

            def write(self, line):
                write(line[:{"nothing": 0, "half": len(line) // 2, "all": len(line)}[written]])
                fh.flush()
                raise OSError("disk full")

        return Full()

    monkeypatch.setattr(Path, "open", full)
    with pytest.raises(OSError, match="disk full"):
        witness.execute("pay", {}, amount_eur=6)
    with pytest.raises(WitnessDeniedError, match="budget"):
        witness.execute("pay", {}, amount_eur=6)
    witness.execute("pay", {}, amount_eur=4)
    seqs = [json.loads(line)["seq"] for line in (tmp_path / "chain.jsonl").read_text().splitlines()]
    assert seqs == list(range(1, 6 if written == "all" else 5))
    assert start().spent() in (4, 10)  # the first action is held, or counted when its line was whole
    with pytest.raises(WitnessDeniedError, match="budget"):
        start().execute("pay", {}, amount_eur=1)
    witness.export_bundle(tmp_path / "bundle")
    code, why = verify_bundle(tmp_path / "bundle", key_fingerprint(box.public_key()))
    assert code == 0, why
