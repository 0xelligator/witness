"""RFC 8785 canonical JSON and Ed25519 helpers (shared with the standalone verifier)."""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .verifier import _check_sig, canonical_json, key_fingerprint, sha256_prefixed

__all__ = [
    "canonical_json",
    "key_fingerprint",
    "sha256_prefixed",
    "sign_ed25519",
    "verify_ed25519",
]


def sign_ed25519(private_key: Ed25519PrivateKey, canonical_payload: str) -> str:
    sig = private_key.sign(canonical_payload.encode("utf-8"))
    return "ed25519:" + base64.b64encode(sig).decode("ascii")


def verify_ed25519(public_key: Ed25519PublicKey, canonical_payload: str, signature_prefixed: str) -> bool:
    return _check_sig(public_key, canonical_payload, signature_prefixed)
