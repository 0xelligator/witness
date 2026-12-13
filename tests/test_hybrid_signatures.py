"""Hybrid Ed25519 + ML-DSA-65 receipts: both signatures checked, and no way to strip the post-quantum one."""
import json, shutil
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
from runtime_witness import AuthorityEnvelope, Witness, key_fingerprint, verify_bundle
from runtime_witness.verifier import _pq_fingerprint


def _run(tmp_path, pq=True, name="b"):
    key = Ed25519PrivateKey.generate()
    pq_key = mldsa.MLDSA65PrivateKey.generate() if pq else None
    env = AuthorityEnvelope.issue(key, "agent", "owner", "pq tests", [{"tool": "demo", "constraints": {}}], 0, 0)
    w = Witness(envelope=env, signing_key=key, ledger_path=tmp_path / f"{name}.jsonl", sandbox_dir=tmp_path / f"sb_{name}",
                tool_handlers={"demo": lambda p: p}, two_phase=True, pq_signing_key=pq_key)
    w.execute("demo", {"n": 1})
    w.execute("demo", {"n": 2})
    out = w.export_bundle(tmp_path / f"bundle_{name}")
    return out, key, pq_key


def _edit_chain(bundle, fn):
    lines = (bundle / "chain.jsonl").read_text().splitlines()
    recs = [json.loads(l) for l in lines]
    fn(recs)
    (bundle / "chain.jsonl").write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs))


def test_hybrid_bundle_verifies_with_both_keys_pinned(tmp_path):
    b, key, pq = _run(tmp_path)
    assert verify_bundle(b, key_fingerprint(key.public_key()), None, _pq_fingerprint(pq.public_key()))[0] == 0
    assert all("pq_signature" in json.loads(l) for l in (b / "chain.jsonl").read_text().splitlines())


def test_stripping_post_quantum_signatures_is_detected(tmp_path):
    b, key, pq = _run(tmp_path)
    fp = key_fingerprint(key.public_key())
    (b / "public_key_mldsa65.pem").unlink()
    m = json.loads((b / "manifest.json").read_text()); m.pop("pq_signature")
    (b / "manifest.json").write_text(json.dumps(m))
    _edit_chain(b, lambda recs: [r.pop("pq_signature") for r in recs])
    code, msg = verify_bundle(b, fp)
    assert code == 1 and "post-quantum key" in msg


def test_one_receipt_without_its_pq_signature_is_refused(tmp_path):
    b, key, pq = _run(tmp_path)
    _edit_chain(b, lambda recs: recs[1].pop("pq_signature"))
    assert verify_bundle(b, key_fingerprint(key.public_key()))[0] == 1


def _resign_with_ed25519_only(b, key, edit, keep_pq_file=True):
    """What an attacker who broke (or stole) only the Ed25519 key can do: rewrite and re-sign everything with it."""
    from runtime_witness import canonical_json, sha256_prefixed
    from runtime_witness.canonical import sign_ed25519
    recs = [json.loads(l) for l in (b / "chain.jsonl").read_text().splitlines()]
    edit(recs)
    prev = recs[0]["prev_hash"]
    for r in recs:
        r["prev_hash"] = prev
        core = {k: v for k, v in r.items() if k not in ("receipt_hash", "signature", "pq_signature")}
        c = canonical_json(core)
        r["receipt_hash"], r["signature"] = sha256_prefixed(c), sign_ed25519(key, c)
        prev = r["receipt_hash"]
    raw = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs).encode()
    (b / "chain.jsonl").write_bytes(raw)
    m = json.loads((b / "manifest.json").read_text())
    m.update(head_hash=prev, chain_sha256=sha256_prefixed(raw), receipt_count=len(recs))
    if not keep_pq_file:
        (b / "public_key_mldsa65.pem").unlink(); m.pop("pq_key", None)
    m.pop("pq_signature", None) if not keep_pq_file else None
    core = {k: v for k, v in m.items() if k not in ("signature", "pq_signature")}
    m["signature"] = sign_ed25519(key, canonical_json(core))
    (b / "manifest.json").write_text(json.dumps(m))


def test_ed25519_only_forger_cannot_edit_a_hybrid_bundle(tmp_path):
    b, key, pq = _run(tmp_path)
    def edit(recs):
        recs[1]["intent"]["params"]["n"] = 99
    _resign_with_ed25519_only(b, key, edit)
    code, msg = verify_bundle(b, key_fingerprint(key.public_key()))
    assert code == 1 and "ML-DSA-65" in msg


def test_ed25519_only_forger_downgrading_to_classic_is_caught_by_the_pq_pin(tmp_path):
    b, key, pq = _run(tmp_path)
    def strip(recs):
        for r in recs:
            r.pop("pq_signature", None); r.pop("pq_key", None)
        recs[1]["intent"]["params"]["n"] = 99
    _resign_with_ed25519_only(b, key, strip, keep_pq_file=False)
    fp = key_fingerprint(key.public_key())
    assert verify_bundle(b, fp)[0] == 0  # without the PQ pin, a downgraded bundle looks classic: pin it
    assert verify_bundle(b, fp, None, _pq_fingerprint(pq.public_key()))[0] == 1


def test_forged_pq_signature_is_refused(tmp_path):
    b, key, pq = _run(tmp_path)
    other = mldsa.MLDSA65PrivateKey.generate()
    import base64
    def forge(recs):
        body = {k: v for k, v in recs[0].items() if k not in ("receipt_hash", "signature", "pq_signature")}
        from runtime_witness import canonical_json
        recs[0]["pq_signature"] = "ml-dsa-65:" + base64.b64encode(other.sign(canonical_json(body).encode())).decode()
    _edit_chain(b, forge)
    assert verify_bundle(b, key_fingerprint(key.public_key()))[0] == 1


def test_swapped_pq_key_file_is_refused(tmp_path):
    b, key, pq = _run(tmp_path)
    b2, _, _ = _run(tmp_path, name="other")
    shutil.copy(b2 / "public_key_mldsa65.pem", b / "public_key_mldsa65.pem")
    code, msg = verify_bundle(b, key_fingerprint(key.public_key()))
    assert code == 1 and "Manifest post-quantum key" in msg


def test_classic_bundle_fails_when_hybrid_is_required(tmp_path):
    b, key, _ = _run(tmp_path, pq=False)
    assert verify_bundle(b, key_fingerprint(key.public_key()))[0] == 0
    other = mldsa.MLDSA65PrivateKey.generate()
    assert verify_bundle(b, key_fingerprint(key.public_key()), None, _pq_fingerprint(other.public_key()))[0] == 1


def test_hybrid_bundle_is_accepted_by_independent_observers(tmp_path):
    import secrets
    from runtime_witness.checkpoints import Observer, verify_quorum
    b, key, pq = _run(tmp_path)
    obs = Ed25519PrivateKey.generate()
    o = Observer(tmp_path / "obs.db", obs, key_fingerprint(key.public_key()), json.loads((b / "manifest.json").read_text())["ledger_id"])
    ch = secrets.token_hex(32)
    att = o.observe(b, ch)
    v = verify_quorum(b, key_fingerprint(key.public_key()), att["body"]["ledger"], ch, [att], {o.identity: obs.public_key()}, 1)
    assert v["verdict"] == "quorum_attested"
