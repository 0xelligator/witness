"""Regenerate examples/: a valid bundle, a tampered one and a forged one."""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from runtime_witness import AuthorityEnvelope, Witness, WitnessDeniedError, key_fingerprint
from runtime_witness.canonical import canonical_json, sha256_prefixed, sign_ed25519

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


def build_valid(work: Path, key: Ed25519PrivateKey) -> Path:
    sandbox = work / "sandbox"
    sandbox.mkdir()
    (sandbox / "deliverable.json").write_text('{"status": "draft"}\n', encoding="utf-8")
    (sandbox / "notes.txt").write_text("quarterly figures pending review\n", encoding="utf-8")

    root = AuthorityEnvelope.issue(
        private_key=key,
        agent_id="did:key:z6MkPrimaryAgentA",
        created_by="did:key:z6MkHumanOwner",
        purpose="Read-only file access in a confined sandbox",
        scopes=[{"tool": "bash", "constraints": {"allowed_commands": ["ls", "cat"]}}],
        max_per_action=50,
        max_total=500,
    )
    child = AuthorityEnvelope.issue(
        private_key=key,
        agent_id="did:key:z6MkSubAgentB",
        created_by=root.agent_id,
        purpose="Directory listing only",
        scopes=[{"tool": "bash", "constraints": {"allowed_commands": ["ls"]}}],
        max_per_action=10,
        max_total=100,
        parent=root,
    )
    ledger = work / "ledger" / "chain.jsonl"
    wa = Witness(envelope=root, signing_key=key, ledger_path=ledger, sandbox_dir=sandbox)
    wa.execute("bash", {"command": "cat notes.txt"}, reason="Read review notes")
    for cmd in ("rm -rf /", "cat ../../etc/passwd"):
        try:
            wa.execute("bash", {"command": cmd}, reason="Adversarial attempt")
        except WitnessDeniedError:
            pass

    wb = Witness(envelope=child, signing_key=key, ledger_path=ledger, sandbox_dir=sandbox)
    first = json.loads(ledger.read_text(encoding="utf-8").split("\n")[:-1][0])
    wb.execute("bash", {"command": "ls"}, delegation_reason="Restricted delegation from Agent A",
               parent_receipt_hash=first["receipt_hash"])
    try:
        wb.execute("bash", {"command": "cat notes.txt"}, reason="Sub-agent tries a command it was not delegated")
    except WitnessDeniedError:
        pass

    wb.revoke(child)
    try:
        wb.execute("bash", {"command": "ls"}, reason="Attempt after revocation")
    except WitnessDeniedError:
        pass
    return wb.export_bundle(EXAMPLES / "bundle")


def build_tampered() -> None:
    dst = EXAMPLES / "bundle-tampered"
    shutil.copytree(EXAMPLES / "bundle", dst)
    lines = (dst / "chain.jsonl").read_text(encoding="utf-8").split("\n")[:-1]
    first = json.loads(lines[0])
    first["amount_eur"] = 4999  # edited after signing, nothing re-signed
    lines[0] = json.dumps(first, ensure_ascii=False)
    (dst / "chain.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_forged() -> None:
    """Attacker rewrites history and re-signs everything with their own key."""
    attacker = Ed25519PrivateKey.generate()
    dst = EXAMPLES / "bundle-forged"
    shutil.copytree(EXAMPLES / "bundle", dst)
    prev = "sha256:" + "0" * 64
    out = []
    for line in (dst / "chain.jsonl").read_text(encoding="utf-8").split("\n")[:-1]:
        r = json.loads(line)
        r["amount_eur"] = 4999
        r["prev_hash"] = prev
        core = {k: v for k, v in r.items() if k not in ("receipt_hash", "signature")}
        enc = canonical_json(core)
        r["receipt_hash"] = sha256_prefixed(enc)
        r["signature"] = sign_ed25519(attacker, enc)
        prev = r["receipt_hash"]
        out.append(json.dumps(r, ensure_ascii=False))
    ledger = dst / "chain.jsonl"
    ledger.write_text("\n".join(out) + "\n", encoding="utf-8")
    from runtime_witness import export_bundle

    export_bundle(ledger, attacker, dst, revocation_checkpoints=[])


def main() -> None:
    for name in ("bundle", "bundle-tampered", "bundle-forged"):
        shutil.rmtree(EXAMPLES / name, ignore_errors=True)
    EXAMPLES.mkdir(exist_ok=True)
    key = Ed25519PrivateKey.generate()  # private key is discarded on purpose
    with tempfile.TemporaryDirectory() as tmp:
        build_valid(Path(tmp), key)
    build_tampered()
    build_forged()
    fp = key_fingerprint(key.public_key())
    (EXAMPLES / "KEY_FINGERPRINT").write_text(fp + "\n", encoding="utf-8")
    print(fp)


if __name__ == "__main__":
    main()
