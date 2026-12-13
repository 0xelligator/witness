"""Evidence bundle export. Verification lives in verifier.py."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .canonical import canonical_json, key_fingerprint, sha256_prefixed, sign_ed25519
from .verifier import BUNDLE_SCHEMA, verify_bundle

__all__ = ["export_bundle", "verify_bundle"]


def export_bundle(
    ledger_path: str | Path,
    signing_key: Ed25519PrivateKey,
    output_dir: str | Path,
    revocation_checkpoints: list[dict[str, Any]] | None = None,
    pq_signing_key: Any = None,
) -> Path:
    # The manifest commits to the receipt count, the chain head and every
    # revocation, so none of them can be dropped without breaking its signature.
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    chain_bytes = Path(ledger_path).read_bytes()
    # Split on \n only: str.splitlines() would also split on U+2028 inside a string.
    lines = chain_bytes.decode("utf-8").split("\n")[:-1]
    if not lines or not chain_bytes.endswith(b"\n"):
        raise ValueError("ledger is empty")
    last = json.loads(lines[-1])
    head_hash, ledger_id = last["receipt_hash"], last["ledger_id"]
    public_key = signing_key.public_key()

    manifest_core = {
        "schema": BUNDLE_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "execution_mode": "boundary_executes",
        "ledger_id": ledger_id,
        "key_fingerprint": key_fingerprint(public_key),
        "receipt_count": len(lines),
        "head_hash": head_hash,
        "chain_sha256": sha256_prefixed(chain_bytes),
        "revocation_checkpoints": list(revocation_checkpoints or []),
    }
    if pq_signing_key is not None:
        from .verifier import PQ_ALG, _pq_fingerprint
        manifest_core["pq_key"] = _pq_fingerprint(pq_signing_key.public_key())
    manifest = {**manifest_core, "signature": sign_ed25519(signing_key, canonical_json(manifest_core))}
    if pq_signing_key is not None:
        import base64
        manifest["pq_signature"] = PQ_ALG + ":" + base64.b64encode(
            pq_signing_key.sign(canonical_json(manifest_core).encode("utf-8"))).decode("ascii")

    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out / "chain.jsonl").write_bytes(chain_bytes)
    (out / "public_key.pem").write_bytes(
        public_key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )
    pq_file = out / "public_key_mldsa65.pem"
    if pq_signing_key is not None:
        pq_file.write_bytes(pq_signing_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    elif pq_file.exists():
        pq_file.unlink()
    return out
