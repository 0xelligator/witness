"""Property and adversarial tests for WITNESS (runtime-witness).

Tests named test_sec_XXX_* reproduce a finding of the first security audit and
must keep failing to reproduce it.
"""

from __future__ import annotations

import json
import os
import shutil
import threading
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat
from hypothesis import given, settings, strategies as st

from runtime_witness import (
    AuthorityAmplificationError,
    AuthorityEnvelope,
    Witness,
    WitnessDeniedError,
    key_fingerprint,
    verify_bundle,
)
from runtime_witness.canonical import canonical_json, sha256_prefixed, sign_ed25519
from runtime_witness.envelope import EnvelopeError

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = REPO_ROOT / "examples"
EXAMPLE_FP = (EXAMPLES / "KEY_FINGERPRINT").read_text(encoding="utf-8").strip()


# ---------------------------------------------------------------- helpers

def envelope(key, scopes, max_per_action=50, max_total=100, parent=None, agent="did:key:A") -> AuthorityEnvelope:
    return AuthorityEnvelope.issue(key, agent, "did:key:owner", "test", scopes, max_per_action, max_total, parent=parent)


class Rig:
    """A boundary with its sandbox and ledger in separate folders."""

    def __init__(self, tmp: Path, scopes=None, key=None, env=None, **kw):
        self.tmp = tmp
        self.key = key or Ed25519PrivateKey.generate()
        self.sandbox = tmp / "sandbox"
        self.sandbox.mkdir(exist_ok=True)
        (self.sandbox / "a.txt").write_text("hello\n", encoding="utf-8")
        self.ledger = tmp / "state" / "chain.jsonl"
        self.calls: list[dict] = []
        self.env = env or envelope(self.key, scopes or [{"tool": "bash", "constraints": {"allowed_commands": ["ls", "cat"]}}],
                                   **{k: kw.pop(k) for k in ("max_per_action", "max_total") if k in kw})
        handlers = {"noop": lambda p: self.calls.append(p) or "done",
                    "payment:transfer": lambda p: self.calls.append(p) or {"tx": "tx_1"}}
        self.kw = {"tool_handlers": handlers, **kw}
        self.w = self.make()

    def make(self, env=None) -> Witness:
        return Witness(envelope=env or self.env, signing_key=self.key, ledger_path=self.ledger,
                       sandbox_dir=self.sandbox, **self.kw)

    @property
    def fp(self) -> str:
        return key_fingerprint(self.key.public_key())

    def lines(self) -> list[dict]:
        if not self.ledger.exists():
            return []
        return [json.loads(l) for l in self.ledger.read_text(encoding="utf-8").split("\n")[:-1]]

    def verify(self) -> tuple[int, str]:
        out = self.tmp / f"bundle-{time.monotonic_ns()}"
        self.w.export_bundle(out)
        return verify_bundle(out, self.fp)


def copy_bundle(tmp: Path, name: str = "bundle") -> Path:
    dst = tmp / name
    shutil.copytree(EXAMPLES / name, dst)
    return dst


# ---------------------------------------------------------------- committed examples

def test_committed_bundle_valid_when_pinned() -> None:
    code, msg = verify_bundle(EXAMPLES / "bundle", EXAMPLE_FP)
    assert code == 0, msg


def test_unpinned_verification_never_returns_ok() -> None:
    assert verify_bundle(EXAMPLES / "bundle")[0] == 3


def test_committed_tampered_and_forged_bundles_rejected() -> None:
    assert verify_bundle(EXAMPLES / "bundle-tampered", EXAMPLE_FP)[0] == 1
    code, msg = verify_bundle(EXAMPLES / "bundle-forged", EXAMPLE_FP)
    assert code == 1 and "Signer key mismatch" in msg


def test_root_verify_py_is_identical_to_package_verifier() -> None:
    assert (REPO_ROOT / "verify.py").read_bytes() == (REPO_ROOT / "src" / "runtime_witness" / "verifier.py").read_bytes()


# ---------------------------------------------------------------- bundle attacks

def test_truncating_or_reordering_is_detected(tmp_path: Path) -> None:
    for mutate in (lambda ls: ls[:-1], lambda ls: [ls[1], ls[0], *ls[2:]]):
        b = copy_bundle(tmp_path, "bundle")
        lines = (b / "chain.jsonl").read_text(encoding="utf-8").split("\n")[:-1]
        (b / "chain.jsonl").write_text("\n".join(mutate(lines)) + "\n", encoding="utf-8")
        assert verify_bundle(b, EXAMPLE_FP)[0] == 1
        shutil.rmtree(b)


def test_swapping_public_key_breaks_pinning(tmp_path: Path) -> None:
    b = copy_bundle(tmp_path)
    other = Ed25519PrivateKey.generate().public_key()
    (b / "public_key.pem").write_bytes(other.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    assert verify_bundle(b, EXAMPLE_FP)[0] == 1


@settings(max_examples=40, deadline=None)
@given(index=st.integers(min_value=0, max_value=6), text=st.text(min_size=1, max_size=20))
def test_any_field_edit_fails(index: int, text: str, tmp_path_factory: pytest.TempPathFactory) -> None:
    b = copy_bundle(tmp_path_factory.mktemp("edit"))
    lines = (b / "chain.jsonl").read_text(encoding="utf-8").split("\n")[:-1]
    r = json.loads(lines[index])
    if r.get("result_summary") == text:
        return
    r["result_summary"] = text
    lines[index] = json.dumps(r, ensure_ascii=False)
    (b / "chain.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert verify_bundle(b, EXAMPLE_FP)[0] == 1


def test_sec_007_duplicate_keys_rejected(tmp_path: Path) -> None:
    b = copy_bundle(tmp_path)
    lines = (b / "chain.jsonl").read_text(encoding="utf-8").split("\n")[:-1]
    lines[1] = lines[1].replace('{"version"', '{"decision": "allowed", "version"', 1)
    (b / "chain.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert verify_bundle(b, EXAMPLE_FP)[0] == 1  # caught by chain_sha256 before parsing


def test_sec_007_duplicate_keys_rejected_by_parser() -> None:
    from runtime_witness.verifier import _loads

    with pytest.raises(ValueError):
        _loads('{"decision": "denied", "decision": "allowed"}')


def test_sec_007_non_canonical_base64_rejected(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    receipt = r.w.execute("bash", {"command": "ls"})
    sig = receipt["signature"]
    assert sig.endswith("==")
    flipped = sig[:-3] + chr(ord(sig[-3]) ^ 1) + "=="  # changes only padding bits
    from runtime_witness.verifier import _check_sig

    core = {k: v for k, v in receipt.items() if k not in ("receipt_hash", "signature")}
    assert _check_sig(r.key.public_key(), canonical_json(core), sig)
    assert not _check_sig(r.key.public_key(), canonical_json(core), flipped)


# ---------------------------------------------------------------- SEC-001: no action without a receipt

@pytest.mark.parametrize("amount", [float("nan"), float("inf"), -1, True, "10", None])
def test_sec_001_bad_amount_denied_with_receipt(tmp_path: Path, amount) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "noop", "constraints": {}}])
    with pytest.raises(WitnessDeniedError) as exc:
        r.w.execute("noop", {}, amount_eur=amount)
    assert r.calls == []
    assert exc.value.receipt["intent"].get("unsignable_intent_sha256")
    assert r.verify()[0] == 0


@pytest.mark.parametrize("params", [{"memo": "\ud800"}, {"n": 2**60}, {"x": float("nan")}, {"b": b"bytes"}, {1: "x"}])
def test_sec_001_unsignable_params_never_execute(tmp_path: Path, params) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "noop", "constraints": {}}])
    with pytest.raises(WitnessDeniedError):
        r.w.execute("noop", params, amount_eur=1)
    assert r.calls == []
    assert len(r.lines()) == 1 and r.lines()[0]["decision"] == "denied"
    assert r.verify()[0] == 0


def test_sec_001_budget_still_enforced_after_bad_amount(tmp_path: Path) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "noop", "constraints": {}}], max_per_action=10, max_total=100)
    with pytest.raises(WitnessDeniedError):
        r.w.execute("noop", {}, amount_eur=float("nan"))
    allowed = 0
    for _ in range(20):
        try:
            r.w.execute("noop", {}, amount_eur=10)
            allowed += 1
        except WitnessDeniedError:
            pass
    assert allowed == 10


def test_sec_001_unserializable_handler_output_still_signed(tmp_path: Path) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "weird", "constraints": {}}], tool_handlers={"weird": lambda p: {1, 2}})
    receipt = r.w.execute("weird", {})
    assert receipt["decision"] == "allowed" and receipt["result_summary"] == "weird: ok"
    assert r.verify()[0] == 0


def test_sec_001_handler_exception_with_surrogate_still_signed(tmp_path: Path) -> None:
    def boom(p):
        raise RuntimeError("bad \ud800")

    r = Rig(tmp_path, scopes=[{"tool": "boom", "constraints": {}}], tool_handlers={"boom": boom})
    receipt = r.w.execute("boom", {})
    assert "raised RuntimeError" in receipt["result_summary"]
    assert r.verify()[0] == 0


# ---------------------------------------------------------------- execution is real

def test_result_hash_is_hash_of_real_output(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    receipt = r.w.execute("bash", {"command": "cat a.txt"})
    assert receipt["result_hash"] == sha256_prefixed(canonical_json({"exit_code": 0, "stdout": "hello\n", "stderr": ""}))


def test_failing_command_is_recorded_as_failure(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    assert r.w.execute("bash", {"command": "cat missing.txt"})["result_summary"] != "cat: exit 0"


def test_tool_without_executor_is_denied(tmp_path: Path) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "deploy", "constraints": {}}])
    with pytest.raises(WitnessDeniedError) as exc:
        r.w.execute("deploy", {})
    assert "no executor" in exc.value.reason


@pytest.mark.parametrize("cmd", [
    "rm -rf /", "ls; rm -rf /", "ls && whoami", "ls | sh", "ls $(whoami)", "ls `id`",
    "cat ../../etc/passwd", "cat /etc/passwd", "ls > out.txt", "cat -- /etc/passwd",
])
def test_dangerous_commands_denied_and_recorded(tmp_path: Path, cmd: str) -> None:
    r = Rig(tmp_path)
    with pytest.raises(WitnessDeniedError):
        r.w.execute("bash", {"command": cmd})
    assert r.verify()[0] == 0


@pytest.mark.parametrize("cmd", ["sort -o/tmp/witness-escape a.txt", "sort --output=/tmp/witness-escape a.txt",
                                 "grep -f/etc/passwd a.txt"])
def test_sec_009_option_values_cannot_leave_sandbox(tmp_path: Path, cmd: str) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "bash", "constraints": {"allowed_commands": ["sort", "grep"]}}])
    with pytest.raises(WitnessDeniedError) as exc:
        r.w.execute("bash", {"command": cmd})
    assert exc.value.receipt["denial_reason"]
    assert not Path("/tmp/witness-escape").exists()


def test_sec_009_flags_inside_sandbox_still_work(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    assert r.w.execute("bash", {"command": "ls -la"})["result_summary"] == "ls: exit 0"


# ---------------------------------------------------------------- SEC-002: constraints are enforced

def test_sec_002_payment_destination_enforced(tmp_path: Path) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "payment:transfer", "constraints": {"allowed_destinations": ["FR76-SUPPLIER"]}}])
    with pytest.raises(WitnessDeniedError):
        r.w.execute("payment:transfer", {"to": "ATTACKER-IBAN", "amount": 5}, amount_eur=5)
    r.w.execute("payment:transfer", {"to": "FR76-SUPPLIER", "amount": 5}, amount_eur=5)
    assert r.calls == [{"to": "FR76-SUPPLIER", "amount": 5}]


def test_sec_002_unknown_constraints_fail_closed(tmp_path: Path) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "noop", "constraints": {"region": "eu"}}])
    with pytest.raises(WitnessDeniedError) as exc:
        r.w.execute("noop", {"region": "us"})
    assert "no validator" in exc.value.reason and r.calls == []


def test_sec_002_custom_validator(tmp_path: Path) -> None:
    def region(params, constraints, amount):
        if params.get("region") != constraints["region"]:
            raise ValueError("wrong region")

    r = Rig(tmp_path, scopes=[{"tool": "noop", "constraints": {"region": "eu"}}], tool_validators={"noop": region})
    with pytest.raises(WitnessDeniedError):
        r.w.execute("noop", {"region": "us"})
    r.w.execute("noop", {"region": "eu"})
    assert r.calls == [{"region": "eu"}]


# ---------------------------------------------------------------- SEC-003 / 004 / 006: state and budgets

def test_sec_003_revocation_survives_restart(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    r.w.execute("bash", {"command": "ls"})
    r.w.revoke()
    restarted = r.make()
    with pytest.raises(WitnessDeniedError) as exc:
        restarted.execute("bash", {"command": "ls"})
    assert "revoked" in exc.value.reason


def test_sec_003_spend_survives_restart(tmp_path: Path) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "noop", "constraints": {}}], max_per_action=50, max_total=60)
    r.w.execute("noop", {}, amount_eur=50)
    with pytest.raises(WitnessDeniedError):
        r.make().execute("noop", {}, amount_eur=50)


def test_sec_003_revocation_in_ledger_is_checked_offline(tmp_path: Path) -> None:
    """A compromised boundary that keeps executing after a revocation is caught offline."""
    r = Rig(tmp_path)
    r.w.revoke()
    r.w._revoked.clear()  # simulate a boundary that ignores its own ledger
    r.w.execute("bash", {"command": "ls"})
    code, msg = r.verify()
    assert code == 1 and "Post-revocation" in msg


def test_sec_004_siblings_share_the_parent_budget(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    a = envelope(key, [{"tool": "noop", "constraints": {}}], 50, 100)
    b = envelope(key, a.scopes, 50, 100, parent=a, agent="B")
    c = envelope(key, a.scopes, 50, 100, parent=a, agent="C")
    r = Rig(tmp_path, key=key, env=b)
    wc = r.make(c)
    spent = 0
    for w in (r.w, wc, r.w, wc):
        try:
            w.execute("noop", {}, amount_eur=50)
            spent += 50
        except WitnessDeniedError:
            pass
    assert spent == 100 and r.w.spent(a.authority_ref) == 100


def test_sec_006_concurrent_calls_cannot_overspend(tmp_path: Path) -> None:
    def slow(p):
        time.sleep(0.05)
        return "ok"

    r = Rig(tmp_path, scopes=[{"tool": "slow", "constraints": {}}], max_per_action=10, max_total=20,
            tool_handlers={"slow": slow})
    ok: list[int] = []

    def go() -> None:
        try:
            r.w.execute("slow", {}, amount_eur=10)
            ok.append(1)
        except WitnessDeniedError:
            pass

    threads = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(ok) == 2
    assert r.verify()[0] == 0


def test_two_processes_style_instances_share_one_ledger(tmp_path: Path) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "noop", "constraints": {}}], max_per_action=10, max_total=20)
    other = r.make()
    r.w.execute("noop", {}, amount_eur=10)
    other.execute("noop", {}, amount_eur=10)
    with pytest.raises(WitnessDeniedError):
        r.w.execute("noop", {}, amount_eur=10)
    assert r.verify()[0] == 0


# ---------------------------------------------------------------- SEC-005: envelopes are verified

def test_sec_005_edited_envelope_file_rejected(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    path = tmp_path / "authority.json"
    r.env.save(path)
    data = json.loads(path.read_text())
    data[0]["scopes"].append({"tool": "noop", "constraints": {}})
    path.write_text(json.dumps(data))
    with pytest.raises(EnvelopeError):
        Witness(envelope_path=path, signing_key=r.key, ledger_path=r.ledger, sandbox_dir=r.sandbox)


def test_sec_005_envelope_signed_by_other_key_rejected(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    stranger = envelope(Ed25519PrivateKey.generate(), [{"tool": "noop", "constraints": {}}])
    with pytest.raises(EnvelopeError):
        r.make(stranger)


def test_sec_005_ancestry_survives_file_and_middle_revocation_enforced(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    a = envelope(key, [{"tool": "bash", "constraints": {"allowed_commands": ["ls"]}}])
    b = envelope(key, a.scopes, 10, 50, parent=a, agent="B")
    c = envelope(key, a.scopes, 10, 50, parent=b, agent="C")
    path = tmp_path / "authority.json"
    c.save(path)
    r = Rig(tmp_path, key=key, env=a)
    wc = Witness(envelope_path=path, signing_key=key, ledger_path=r.ledger, sandbox_dir=r.sandbox)
    assert wc.envelope.authority_chain() == [a.authority_ref, b.authority_ref, c.authority_ref]
    wc.execute("bash", {"command": "ls"})
    wc.revoke(b)
    with pytest.raises(WitnessDeniedError):
        wc.execute("bash", {"command": "ls"})
    wc._revoked.clear()  # compromised boundary
    wc.execute("bash", {"command": "ls"})
    code, msg = Rig.verify(type("R", (), {"tmp": tmp_path, "w": wc, "fp": key_fingerprint(key.public_key())})())
    assert code == 1 and b.authority_ref in msg


# ---------------------------------------------------------------- SEC-008 / 010 / 011 / 013

def test_sec_008_ledger_and_keys_must_stay_outside_sandbox(tmp_path: Path) -> None:
    key = Ed25519PrivateKey.generate()
    env = envelope(key, [{"tool": "bash", "constraints": {"allowed_commands": ["rm"]}}])
    with pytest.raises(ValueError):
        Witness(envelope=env, signing_key=key, ledger_path=tmp_path / "chain.jsonl", sandbox_dir=tmp_path)
    with pytest.raises(ValueError):
        Witness(envelope=env, signing_key=key, ledger_path=tmp_path / "x.jsonl")


def test_sec_010_lineage_comes_from_the_envelope(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    first = r.w.execute("bash", {"command": "ls"})
    assert first["hop_count"] == 0
    with pytest.raises(WitnessDeniedError):
        r.w.execute("bash", {"command": "ls"}, parent_receipt_hash="sha256:" + "ab" * 32)
    second = r.w.execute("bash", {"command": "ls"}, parent_receipt_hash=first["receipt_hash"])
    assert second["parent_receipt_hash"] == first["receipt_hash"]


@pytest.mark.parametrize("url", [
    "https://api.other.com/x", "http://api.example.com/x", "https://api.example.com.evil.io/x",
    "https://evil.com\\@api.example.com/x", "https://evil.com/@api.example.com/x",
    "https://user@api.example.com/x", "https://evil.com:443@api.example.com/", "https://api.example.com:22/",
    "https://api.example.com/x y",
])
def test_sec_011_hostile_urls_denied_without_calling_out(tmp_path: Path, url: str) -> None:
    calls: list[str] = []
    r = Rig(tmp_path, scopes=[{"tool": "http_request", "constraints": {"allowed_hosts": ["api.example.com"]}}],
            http_handler=lambda m, u: (calls.append(u), (200, b"{}"))[1])
    with pytest.raises(WitnessDeniedError):
        r.w.execute("http_request", {"method": "GET", "url": url})
    assert calls == []


def test_http_allowed_url_is_rebuilt(tmp_path: Path) -> None:
    calls: list[str] = []
    r = Rig(tmp_path, scopes=[{"tool": "http_request", "constraints": {"allowed_hosts": ["api.example.com"]}}],
            http_handler=lambda m, u: (calls.append(u), (200, b"{}"))[1])
    r.w.execute("http_request", {"url": "https://API.example.com/x?q=1#frag"})
    assert calls == ["https://api.example.com/x?q=1"]


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX")
def test_sec_013_world_readable_key_refused(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    key_path = tmp_path / "state" / "boundary_key.pem"
    key_path.write_bytes(r.key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    key_path.chmod(0o644)
    with pytest.raises(ValueError):
        Witness(envelope=r.env, signing_key_path=key_path, ledger_path=r.ledger, sandbox_dir=r.sandbox)
    key_path.chmod(0o600)
    Witness(envelope=r.env, signing_key_path=key_path, ledger_path=r.ledger, sandbox_dir=r.sandbox)


def test_sec_012_bundle_names_its_ledger(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    r.w.execute("bash", {"command": "ls"})
    out = r.w.export_bundle(tmp_path / "b")
    manifest = json.loads((out / "manifest.json").read_text())
    assert manifest["ledger_id"] == r.lines()[0]["ledger_id"]


# ---------------------------------------------------------------- delegation rules

def test_multihop_amplification_blocked() -> None:
    key = Ed25519PrivateKey.generate()
    a = envelope(key, [{"tool": "http_request", "constraints": {"allowed_hosts": ["api.example.com", "httpbin.org"]}}], 50, 500)
    b = envelope(key, [{"tool": "http_request", "constraints": {"allowed_hosts": ["api.example.com"]}}], 20, 100, parent=a)
    with pytest.raises(AuthorityAmplificationError):
        envelope(key, [{"tool": "http_request", "constraints": {"allowed_hosts": ["api.other.com"]}}], 10, 50, parent=b)
    with pytest.raises(AuthorityAmplificationError):
        envelope(key, b.scopes, 30, 50, parent=b)


def test_payment_destinations_cannot_be_dropped_by_child() -> None:
    key = Ed25519PrivateKey.generate()
    a = envelope(key, [{"tool": "payment:transfer", "constraints": {"allowed_destinations": ["X"]}}])
    with pytest.raises(AuthorityAmplificationError):
        envelope(key, [{"tool": "payment:transfer", "constraints": {}}], 10, 50, parent=a)


def test_duplicate_tool_scopes_rejected() -> None:
    key = Ed25519PrivateKey.generate()
    a = envelope(key, [{"tool": "bash", "constraints": {"allowed_commands": ["ls"]}},
                       {"tool": "bash", "constraints": {"allowed_commands": ["rm"]}}])
    with pytest.raises(AuthorityAmplificationError):
        envelope(key, [{"tool": "bash", "constraints": {"allowed_commands": ["rm"]}}], 10, 50, parent=a)


# ---------------------------------------------------------------- RFC 8785

@pytest.mark.parametrize("value, expected", [
    (0.0, "0"), (-0.0, "0"), (1.0, "1"), (4.5, "4.5"), (0.002, "0.002"), (1e-7, "1e-7"),
    (1e21, "1e+21"), (1e20, "100000000000000000000"), (333333333.3333333, "333333333.3333333"), (5e-324, "5e-324"),
])
def test_jcs_number_serialization(value: float, expected: str) -> None:
    assert canonical_json(value) == expected


def test_jcs_key_order_uses_utf16_code_units() -> None:
    assert canonical_json({"דּ": 1, "\U00010000": 2}) == '{"\U00010000":2,"דּ":1}'


def test_manifest_signature_uses_canonical_form(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    r.w.execute("bash", {"command": "ls"})
    b = r.w.export_bundle(tmp_path / "bundle")
    manifest = json.loads((b / "manifest.json").read_text(encoding="utf-8"))
    core = {k: v for k, v in manifest.items() if k != "signature"}
    assert manifest["signature"] == sign_ed25519(r.key, canonical_json(core))


# ---------------------------------------------------------------- re-verification round (R2)

@pytest.mark.parametrize("sep", [" ", " ", "\x85", "\x0b", "\x0c", "\x1c"])
def test_r2_line_separators_do_not_poison_the_ledger(tmp_path: Path, sep: str) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "noop", "constraints": {}}])
    with pytest.raises(WitnessDeniedError):
        r.w.execute("nope", {}, reason=f"x{sep}y")
    r.w.execute("noop", {"memo": f"a{sep}b"})
    assert r.verify()[0] == 0
    assert r.make().execute("noop", {})["decision"] == "allowed"


@pytest.mark.parametrize("cmd", [
    "sort -uoOUT/b a.txt", "dd if=a.txt of=/tmp/witness-escape", "cp -vt/tmp a.txt", "cp a.txt ../escape",
    "tar -C.. -cf x.tar a.txt", "cat ~/.bashrc", "sort --output=../x a.txt",
])
def test_r2_paths_hidden_in_arguments_refused(tmp_path: Path, cmd: str) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "bash", "constraints": {"allowed_commands": ["sort", "dd", "cp", "tar", "cat"]}}])
    with pytest.raises(WitnessDeniedError):
        r.w.execute("bash", {"command": cmd})
    assert not Path("/tmp/witness-escape").exists()


def test_r2_symlink_out_of_sandbox_blocks_bash(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    (r.sandbox / "link").symlink_to("/etc")
    with pytest.raises(WitnessDeniedError) as exc:
        r.w.execute("bash", {"command": "ls"})
    assert "links pointing outside" in exc.value.reason


def test_r2_truncated_ledger_stops_the_boundary(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    r.w.execute("bash", {"command": "ls"})
    r.w.execute("bash", {"command": "ls"})
    r.ledger.write_bytes(b"")
    with pytest.raises(RuntimeError):
        r.w.execute("bash", {"command": "ls"})


@pytest.mark.parametrize("kw", [{"amount_eur": 10**400}, {"parent_receipt_hash": ["x"]}, {"params": "deep"}])
def test_r2_odd_intents_still_leave_a_denial(tmp_path: Path, kw: dict) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "noop", "constraints": {}}])
    if kw.get("params") == "deep":
        deep: dict = {}
        cur = deep
        for _ in range(5000):
            cur["x"] = {}
            cur = cur["x"]
        kw = {"params": deep}
    params = kw.pop("params", {})
    with pytest.raises(WitnessDeniedError):
        r.w.execute("noop", params, **kw)
    assert r.calls == [] and len(r.lines()) == 1
    assert r.verify()[0] == 0


def test_r2_parent_must_be_an_allowed_action(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    with pytest.raises(WitnessDeniedError) as exc:
        r.w.execute("bash", {"command": "rm x"})
    with pytest.raises(WitnessDeniedError):
        r.w.execute("bash", {"command": "ls"}, parent_receipt_hash=exc.value.receipt_hash)


def test_r2_requested_ledger_id_must_match(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    r.w.execute("bash", {"command": "ls"})
    with pytest.raises(ValueError):
        Witness(envelope=r.env, signing_key=r.key, ledger_path=r.ledger, sandbox_dir=r.sandbox, ledger_id="other")


def test_r2_verifier_can_pin_the_ledger(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    r.w.execute("bash", {"command": "ls"})
    out = r.w.export_bundle(tmp_path / "b")
    lid = r.lines()[0]["ledger_id"]
    assert verify_bundle(out, r.fp, lid)[0] == 0
    assert verify_bundle(out, r.fp, "someone-else")[0] == 1


def test_r2_revocation_order_beats_clock(tmp_path: Path) -> None:
    r = Rig(tmp_path)
    r.w.revoke()
    r.w._revoked.clear()
    from datetime import datetime, timezone as tz
    import runtime_witness.boundary as b

    class Past(datetime):
        @classmethod
        def now(cls, tzinfo=None):
            return datetime(2000, 1, 1, tzinfo=tz.utc)

    original = b.datetime
    b.datetime = Past  # a boundary with a clock far behind
    try:
        r.w.envelope.valid_from = "1999-01-01T00:00:00+00:00"
        r.w.execute("bash", {"command": "ls"})
    finally:
        b.datetime = original
    code, msg = r.verify()
    assert code == 1 and "Post-revocation" in msg


# ---------------------------------------------------------------- re-verification round (R3)

def _nested(depth: int) -> list:
    v: list = []
    for _ in range(depth):
        v = [v]
    return v


@pytest.mark.parametrize("depth", [31, 33, 200, 495, 900])
def test_r3_nesting_never_runs_unreceipted(tmp_path: Path, depth: int) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "noop", "constraints": {}}])
    try:
        receipt = r.w.execute("noop", {"pad": _nested(depth)})
        assert receipt["decision"] == "allowed"
    except WitnessDeniedError:
        assert r.calls == []
    r.w.execute("noop", {})
    assert r.verify()[0] == 0
    assert r.make().execute("noop", {})["decision"] == "allowed"


def test_r3_deep_handler_output_is_hashed_not_embedded(tmp_path: Path) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "echo", "constraints": {}}], tool_handlers={"echo": lambda p: _nested(990)})
    assert r.w.execute("echo", {})["decision"] == "allowed"
    assert r.verify()[0] == 0


def test_r3_payment_amount_must_match_budgeted_amount(tmp_path: Path) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "payment:transfer", "constraints": {"allowed_destinations": ["acct_1"]}}])
    for params, amount in (({"to": "acct_1", "amount": 1_000_000}, 0), ({"to": "acct_1"}, 5), ({"to": "acct_1", "amount": "5"}, 5)):
        with pytest.raises(WitnessDeniedError):
            r.w.execute("payment:transfer", params, amount_eur=amount)
    assert r.calls == []


def test_r3_scan_failure_is_a_denial_not_an_allowed_receipt(tmp_path: Path, monkeypatch) -> None:
    import runtime_witness.boundary as b

    def broken(_):
        raise OSError("File name too long")

    r = Rig(tmp_path)
    monkeypatch.setattr(b, "_escaping_links", broken)
    with pytest.raises(WitnessDeniedError) as exc:
        r.w.execute("bash", {"command": "ls"}, amount_eur=1)
    assert exc.value.receipt["decision"] == "denied" and r.w.spent() == 0


def test_r3_commands_cannot_read_boundary_stdin(tmp_path: Path) -> None:
    r = Rig(tmp_path, scopes=[{"tool": "bash", "constraints": {"allowed_commands": ["cat"]}}])
    receipt = r.w.execute("bash", {"command": "cat"})
    assert receipt["result_hash"] == sha256_prefixed(canonical_json({"exit_code": 0, "stdout": "", "stderr": ""}))


def test_r3_path_entries_inside_sandbox_or_relative_are_dropped(tmp_path: Path, monkeypatch) -> None:
    r = Rig(tmp_path)
    monkeypatch.setenv("PATH", f".:{r.sandbox}::/usr/bin:/bin")
    assert r.w._safe_path() == "/usr/bin:/bin"
