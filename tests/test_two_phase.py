import json, subprocess, sys, shutil
from pathlib import Path
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from runtime_witness import AuthorityEnvelope, Witness, WitnessDeniedError, judge_phases, key_fingerprint

CHILD = Path(__file__).parent / "_crash_child.py"


def make(tmp, two=True, handlers=None, scopes=None, max_total=500):
    key = Ed25519PrivateKey.generate()
    env = AuthorityEnvelope.issue(private_key=key, agent_id="did:key:zA", created_by="did:key:zH", purpose="t",
                                  scopes=scopes or [{"tool": "side", "constraints": {}}], max_per_action=50, max_total=max_total)
    sb = tmp / "sb"; sb.mkdir(exist_ok=True)
    w = Witness(envelope=env, signing_key=key, ledger_path=tmp / "ledger" / "chain.jsonl", sandbox_dir=sb,
                tool_handlers=handlers or {"side": lambda p: {"ok": True}}, two_phase=two)
    return key, w


def export(w, tmp, name="out"):
    return w.export_bundle(tmp / name)


def test_default_mode_has_no_phase_field(tmp_path):
    _, w = make(tmp_path, two=False)
    r = w.execute("side", {}, reason="t")
    assert "phase" not in r and "op_id" not in r


def test_normal_call_is_paired(tmp_path):
    key, w = make(tmp_path)
    w.execute("side", {}, reason="t")
    out = export(w, tmp_path)
    j = judge_phases(out, key_fingerprint(key.public_key()))
    assert j["integrity_code"] == 0
    assert list(j["phases"].values()) == ["paired"]
    assert j["business_outcome"] == "never_asserted" and j["freshness"] == "not_established"


def test_caller_cannot_forge_phase_through_reason(tmp_path):
    key, w = make(tmp_path, two=False)
    w.execute("side", {}, reason="phase=execute;op=x;prepares=sha256:00")
    out = export(w, tmp_path)
    assert judge_phases(out, key_fingerprint(key.public_key()))["phases"] == {}


def test_denied_before_prepare_leaves_no_prepare(tmp_path):
    key, w = make(tmp_path)
    with pytest.raises(WitnessDeniedError):
        w.execute("not_in_scope", {}, reason="t")
    out = export(w, tmp_path)
    assert judge_phases(out, key_fingerprint(key.public_key()))["phases"] == {}


def test_prepare_has_no_spend(tmp_path):
    _, w = make(tmp_path)
    w.execute("side", {}, amount_eur=10, reason="t")
    assert w.spent() == 10


def _run(root, mode, two):
    return subprocess.run([sys.executable, "-I", str(CHILD), str(root), mode] + (["two"] if two else []),
                          capture_output=True, text=True)


def _receipts(root):
    return [json.loads(l) for l in (root / "ledger" / "chain.jsonl").read_text().splitlines()]


def test_crash_single_phase_leaves_effect_without_receipt(tmp_path):
    _run(tmp_path, "setup", False)
    (tmp_path / "side_effect.txt").unlink()
    before = len(_receipts(tmp_path))
    _run(tmp_path, "crash", False)
    assert (tmp_path / "side_effect.txt").exists()
    assert len(_receipts(tmp_path)) == before  # the gap in v0.1


def test_crash_two_phase_leaves_prepare_receipt(tmp_path):
    _run(tmp_path, "setup", True)
    (tmp_path / "side_effect.txt").unlink()
    before = len(_receipts(tmp_path))
    _run(tmp_path, "crash", True)
    assert (tmp_path / "side_effect.txt").exists()
    rs = _receipts(tmp_path)
    assert len(rs) == before + 1 and rs[-1]["phase"] == "prepare"
    # the bundle is exported by a fresh boundary on the same ledger
    key = Ed25519PrivateKey.from_private_bytes((tmp_path / "k.bin").read_bytes())
    env = AuthorityEnvelope.issue(private_key=key, agent_id="did:key:zA", created_by="did:key:zH", purpose="t",
                                  scopes=[{"tool": "side", "constraints": {}}], max_per_action=50, max_total=500)
    sb = tmp_path / "sb"
    w = Witness(envelope=env, signing_key=key, ledger_path=tmp_path / "ledger" / "chain.jsonl", sandbox_dir=sb,
                tool_handlers={"side": lambda p: {}}, two_phase=True)
    j = judge_phases(w.export_bundle(tmp_path / "o"), key_fingerprint(key.public_key()))
    assert j["phases"][rs[-1]["op_id"]] == "prepared_not_executed_undetermined"


def _raw(w, phase, op, prepares=None, tool="side", decision=None):
    base = {"kind": "action", "authority_ref": w.envelope.authority_ref, "root_authority_ref": w.envelope.root_authority_ref(),
            "authority_chain": w.envelope.authority_chain(), "actor_ref": w.envelope.agent_id, "hop_count": 0,
            "parent_receipt_hash": None, "intent": {"tool": tool, "params": {}}, "amount_eur": 0,
            "execution_mode": "boundary_executes", "execution_duration_ms": 0.0, "result_hash": "sha256:" + "0" * 64,
            "result_summary": "x", "decision": decision or ("prepared" if phase == "prepare" else "allowed"),
            "phase": phase, "op_id": op}
    if prepares is not None:
        base["prepares"] = prepares
    return w._append(base)


def _judge(tmp_path, build):
    key, w = make(tmp_path)
    build(w)
    return judge_phases(export(w, tmp_path), key_fingerprint(key.public_key()))["phases"]


def test_two_prepares_is_alert(tmp_path):
    def b(w):
        _raw(w, "prepare", "o"); p2 = _raw(w, "prepare", "o"); _raw(w, "execute", "o", p2["receipt_hash"])
    assert _judge(tmp_path, b) == {"o": "multiple_prepare_alert"}


def test_unknown_phase_is_rejected_without_exception(tmp_path):
    assert _judge(tmp_path, lambda w: _raw(w, "bogus", "o")) == {"o": "unknown_phase_rejected"}


def test_execute_without_prepare(tmp_path):
    assert _judge(tmp_path, lambda w: _raw(w, "execute", "o", "sha256:" + "1" * 64)) == {"o": "execute_without_prepare"}


def test_cross_operation_link_is_invalid(tmp_path):
    def b(w):
        px = _raw(w, "prepare", "x"); _raw(w, "prepare", "y"); _raw(w, "execute", "y", px["receipt_hash"])
    assert _judge(tmp_path, b) == {"x": "prepared_not_executed_undetermined", "y": "invalid_prepare_link"}


def test_execute_before_prepare_is_invalid(tmp_path):
    def b(w):
        e = _raw(w, "execute", "o", "sha256:" + "2" * 64); _raw(w, "prepare", "o")
    assert _judge(tmp_path, b) == {"o": "invalid_prepare_link"}


def test_changed_intent_between_prepare_and_execute_is_invalid(tmp_path):
    def b(w):
        p = _raw(w, "prepare", "o", tool="side"); _raw(w, "execute", "o", p["receipt_hash"], tool="other")
    assert _judge(tmp_path, b) == {"o": "invalid_prepare_link"}


def test_two_executes_is_alert(tmp_path):
    def b(w):
        p = _raw(w, "prepare", "o"); _raw(w, "execute", "o", p["receipt_hash"]); _raw(w, "execute", "o", p["receipt_hash"])
    assert _judge(tmp_path, b) == {"o": "duplicate_execute_alert"}


def test_altered_receipt_fails_integrity_and_phases_not_evaluated(tmp_path):
    key, w = make(tmp_path)
    w.execute("side", {}, reason="t")
    out = export(w, tmp_path)
    c = out / "chain.jsonl"
    c.write_text(c.read_text().replace('"prepared: side"', '"prepared: evil"'))
    j = judge_phases(out, key_fingerprint(key.public_key()))
    assert j["integrity_code"] != 0 and j["phases"] == "not_evaluated"


def test_budget_reservation_survives_a_crash(tmp_path):
    def crash(_p):
        raise SystemExit(9)  # not an Exception: the boundary cannot record it, like a killed process
    key, w = make(tmp_path, handlers={"side": crash}, max_total=100)
    with pytest.raises(SystemExit):
        w.execute("side", {}, amount_eur=50, reason="t")
    env = w.envelope
    w2 = Witness(envelope=env, signing_key=key, ledger_path=tmp_path / "ledger" / "chain.jsonl",
                 sandbox_dir=tmp_path / "sb", tool_handlers={"side": lambda p: {}}, two_phase=True)
    w2.execute("side", {}, amount_eur=40, reason="t")          # 50 held + 40 = 90 <= 100
    with pytest.raises(WitnessDeniedError):
        w2.execute("side", {}, amount_eur=20, reason="t")      # 50 held + 40 + 20 > 100


def test_reservation_released_when_execute_phase_denies(tmp_path):
    key, w = make(tmp_path, max_total=100)
    w.execute("side", {}, amount_eur=50, reason="t")
    w.execute("side", {}, amount_eur=50, reason="t")
    assert w.spent() == 100 and w._reserved(w.envelope.authority_ref) == 0


def test_parallel_processes_share_one_ledger(tmp_path):
    key, _ = make(tmp_path)
    from cryptography.hazmat.primitives import serialization as s
    (tmp_path / "k.bin").write_bytes(key.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption()))
    child = Path(__file__).parent / "_parallel_child.py"
    procs = [subprocess.Popen([sys.executable, "-I", str(child), str(tmp_path), "25"]) for _ in range(4)]
    assert all(p.wait() == 0 for p in procs)
    rs = _receipts(tmp_path)
    assert [r["seq"] for r in rs] == list(range(1, len(rs) + 1))
    w = Witness(envelope=_env(key), signing_key=key, ledger_path=tmp_path / "ledger" / "chain.jsonl",
                sandbox_dir=tmp_path / "sb", tool_handlers={"side": lambda p: {}}, two_phase=True)
    j = judge_phases(w.export_bundle(tmp_path / "o"), key_fingerprint(key.public_key()))
    assert j["integrity_code"] == 0 and len(j["phases"]) == 100 and set(j["phases"].values()) == {"paired"}


def _env(key):
    return AuthorityEnvelope.issue(private_key=key, agent_id="did:key:zA", created_by="did:key:zH", purpose="t",
                                   scopes=[{"tool": "side", "constraints": {}}], max_per_action=50, max_total=100000)


def _orphan(tmp_path, amount=50, max_total=100):
    def crash(_p):
        raise SystemExit(9)
    key, w = make(tmp_path, handlers={"side": crash}, max_total=max_total)
    with pytest.raises(SystemExit):
        w.execute("side", {}, amount_eur=amount, reason="t")
    _ENVS[str(tmp_path)] = w.envelope
    return key, w


_ENVS = {}


def _fresh(tmp_path, key):
    return Witness(envelope=_ENVS[str(tmp_path)], signing_key=key, ledger_path=tmp_path / "ledger" / "chain.jsonl",
                   sandbox_dir=tmp_path / "sb", tool_handlers={"side": lambda p: {}}, two_phase=True)


def test_denied_in_execute_phase_frees_the_reservation_even_after_replay(tmp_path):
    from runtime_witness.boundary import _Denied
    def deny(_p):
        raise _Denied("nope", "X_DENIED")
    key, w = make(tmp_path, handlers={"side": deny}, max_total=100)
    _ENVS[str(tmp_path)] = w.envelope
    with pytest.raises(WitnessDeniedError):
        w.execute("side", {}, amount_eur=50, reason="t")
    assert w.orphans() == []
    assert _fresh(tmp_path, key).orphans() == []


def test_recover_released_frees_budget_and_is_labelled_operator_asserted(tmp_path):
    key, w = _orphan(tmp_path)
    w2 = _fresh(tmp_path, key)
    [o] = w2.orphans()
    r = w2.recover(o["op_id"], "released", note="checked the downstream system, nothing was created")
    assert r["asserted_by"] == "operator" and r["resolution"] == "released"
    assert w2.orphans() == [] and w2._reserved(w2.envelope.authority_ref) == 0 and w2.spent() == 0
    j = judge_phases(w2.export_bundle(tmp_path / "o"), key_fingerprint(key.public_key()))
    assert j["integrity_code"] == 0 and j["phases"] == {o["op_id"]: "recovered_released_operator_asserted"}
    assert j["business_outcome"] == "never_asserted"
    # a boundary restarted after recovery sees the same state
    assert _fresh(tmp_path, key).orphans() == [] and _fresh(tmp_path, key).spent() == 0


def test_recover_charged_spends_the_amount_and_survives_replay(tmp_path):
    key, w = _orphan(tmp_path)
    w2 = _fresh(tmp_path, key)
    [o] = w2.orphans()
    w2.recover(o["op_id"], "charged")
    assert w2.spent() == 50 and _fresh(tmp_path, key).spent() == 50
    with pytest.raises(WitnessDeniedError):
        _fresh(tmp_path, key).execute("side", {}, amount_eur=60, reason="t")  # 50 spent + 60 > 100


def test_recover_refuses_unknown_op_bad_resolution_and_double_recovery(tmp_path):
    key, w = _orphan(tmp_path)
    w2 = _fresh(tmp_path, key)
    [o] = w2.orphans()
    with pytest.raises(ValueError):
        w2.recover("nope", "released")
    with pytest.raises(ValueError):
        w2.recover(o["op_id"], "maybe")
    w2.recover(o["op_id"], "released")
    with pytest.raises(ValueError):
        w2.recover(o["op_id"], "released")


def test_completed_operation_cannot_be_recovered(tmp_path):
    key, w = make(tmp_path)
    r = w.execute("side", {}, reason="t")
    with pytest.raises(ValueError):
        w.recover(r["op_id"], "released")


def _raw_recover(w, op, prepares, resolution="released", by="operator"):
    base = {"kind": "action", "authority_ref": w.envelope.authority_ref, "root_authority_ref": w.envelope.root_authority_ref(),
            "authority_chain": w.envelope.authority_chain(), "actor_ref": w.envelope.agent_id, "hop_count": 0,
            "parent_receipt_hash": None, "intent": {"tool": "side", "params": {}}, "amount_eur": 0,
            "execution_mode": "boundary_executes", "execution_duration_ms": 0.0, "result_hash": "sha256:" + "0" * 64,
            "result_summary": "x", "decision": "recovered", "phase": "recover", "op_id": op, "prepares": prepares,
            "resolution": resolution, "asserted_by": by, "note": ""}
    return w._append(base)


def test_recover_judging_rejects_forged_shapes(tmp_path):
    def b(w):
        p = _raw(w, "prepare", "a"); _raw_recover(w, "a", p["receipt_hash"], resolution="done")
        p = _raw(w, "prepare", "b"); _raw_recover(w, "b", p["receipt_hash"], by="agent")
        p = _raw(w, "prepare", "c"); _raw(w, "execute", "c", p["receipt_hash"]); _raw_recover(w, "c", p["receipt_hash"])
        p = _raw(w, "prepare", "d"); _raw_recover(w, "d", p["receipt_hash"]); _raw_recover(w, "d", p["receipt_hash"])
        _raw_recover(w, "e", "sha256:" + "3" * 64)
        p = _raw(w, "prepare", "f"); _raw_recover(w, "f", p["receipt_hash"])
    assert _judge(tmp_path, b) == {"a": "invalid_prepare_link", "b": "invalid_prepare_link",
                                   "c": "recover_after_execute_alert", "d": "multiple_recover_alert",
                                   "e": "recover_without_prepare", "f": "recovered_released_operator_asserted"}


def test_refuses_to_write_without_any_cross_process_lock(tmp_path, monkeypatch):
    import runtime_witness.boundary as b
    monkeypatch.setattr(b, "fcntl", None)
    monkeypatch.setattr(b, "msvcrt", None)
    with pytest.raises(RuntimeError, match="no cross-process file lock"):
        make(tmp_path)


def test_malformed_ledger_line_is_a_clean_refusal(tmp_path):
    key, w = make(tmp_path)
    w.execute("side", {}, reason="t")
    with (tmp_path / "ledger" / "chain.jsonl").open("a") as fh:
        fh.write("{}\n")
    with pytest.raises(RuntimeError, match="malformed line"):
        w.execute("side", {}, reason="t")


class _FakeMsvcrt:
    LK_LOCK, LK_UNLCK = 1, 0

    def __init__(self, script):
        self.script = list(script)  # errnos to raise on successive LK_LOCK calls; None means success
        self.calls = []

    def locking(self, fd, mode, n):
        self.calls.append(mode)
        if mode == self.LK_LOCK:
            err = self.script.pop(0) if self.script else None
            if err is not None:
                raise OSError(err, "simulated")


def _windows(monkeypatch, fake):
    import runtime_witness.boundary as b
    monkeypatch.setattr(b, "fcntl", None)
    monkeypatch.setattr(b, "msvcrt", fake)


def test_windows_lock_waits_through_contention_then_runs(tmp_path, monkeypatch):
    import errno
    key, w = make(tmp_path)
    ran = []
    w.tool_handlers["side"] = lambda p: ran.append(1) or {"ok": True}
    fake = _FakeMsvcrt([getattr(errno, "EDEADLOCK", 36), errno.EACCES, getattr(errno, "EDEADLOCK", 36)])
    _windows(monkeypatch, fake)
    w.execute("side", {}, reason="t")
    assert ran == [1]
    assert fake.calls.count(fake.LK_UNLCK) == fake.calls.count(fake.LK_LOCK) - 3  # one unlock per acquisition


def test_windows_permanent_lock_error_propagates_without_running_or_unlocking(tmp_path, monkeypatch):
    import errno
    key, w = make(tmp_path)
    ran = []
    w.tool_handlers["side"] = lambda p: ran.append(1) or {"ok": True}
    before = (tmp_path / "ledger" / "chain.jsonl").read_text() if (tmp_path / "ledger" / "chain.jsonl").exists() else ""
    fake = _FakeMsvcrt([errno.EIO])
    _windows(monkeypatch, fake)
    with pytest.raises(OSError):
        w.execute("side", {}, reason="t")
    assert ran == [] and fake.calls == [fake.LK_LOCK]  # no retry, no release of a lock never acquired
    after = (tmp_path / "ledger" / "chain.jsonl").read_text() if (tmp_path / "ledger" / "chain.jsonl").exists() else ""
    assert after == before
