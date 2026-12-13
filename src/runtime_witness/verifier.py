#!/usr/bin/env python3
"""
WITNESS offline Evidence Bundle verifier.

Standalone: depends only on the Python standard library and `cryptography`.
The repository root ships an identical copy as `verify.py` so it can be read,
audited and run without installing the package.

Usage:
    python verify.py <bundle_dir> --expect-key sha256:<fingerprint>

Exit codes:
    0  bundle is intact AND signed by the expected key
    1  tampering, forgery, broken chain, bad signature or post-revocation action
    2  malformed bundle or unsupported schema version
    3  bundle is internally consistent but the signer key was NOT pinned
       (anyone can produce such a bundle with their own key)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import sys
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)

RECEIPT_VERSION = "rwr-1"
BUNDLE_SCHEMA = "runtime-witness.bundle.v2"
GENESIS_HASH = "sha256:" + "0" * 64

EXIT_OK = 0
EXIT_INVALID = 1
EXIT_MALFORMED = 2
EXIT_UNPINNED = 3


# RFC 8785 (JSON Canonicalization Scheme)

def _jcs_number(x: float | int) -> str:
    """Serialize a number the way ECMAScript Number.prototype.toString does."""
    if isinstance(x, int):
        if abs(x) > 2**53:
            raise ValueError(f"integer {x} is outside the IEEE 754 safe range")
        return str(x)
    if not math.isfinite(x):
        raise ValueError("NaN and Infinity are not valid JSON")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    _, digit_tuple, exp = Decimal(repr(abs(x))).as_tuple()
    digits = "".join(map(str, digit_tuple)).rstrip("0") or "0"
    exp += len("".join(map(str, digit_tuple))) - len(digits)
    k = len(digits)
    n = k + exp
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
        out = f"{mantissa}e{'+' if e >= 0 else '-'}{abs(e)}"
    return sign + out


def _jcs_string(s: str) -> str:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:  # lone surrogates are not valid I-JSON
        raise ValueError("string is not valid Unicode") from exc
    return json.dumps(s, ensure_ascii=False)


def canonical_json(obj: Any) -> str:
    """RFC 8785 canonical form: sorted keys (UTF-16 order), no whitespace, ES numbers."""
    if obj is None:
        return "null"
    if obj is True:
        return "true"
    if obj is False:
        return "false"
    if isinstance(obj, (int, float)):
        return _jcs_number(obj)
    if isinstance(obj, str):
        return _jcs_string(obj)
    if isinstance(obj, (list, tuple)):
        return "[" + ",".join(canonical_json(v) for v in obj) + "]"
    if isinstance(obj, dict):
        for key in obj:
            if not isinstance(key, str):
                raise TypeError(f"JSON object keys must be strings, got {key!r}")
        keys = sorted(obj, key=lambda s: s.encode("utf-16-be"))
        return "{" + ",".join(
            _jcs_string(k) + ":" + canonical_json(obj[k]) for k in keys
        ) + "}"
    raise TypeError(f"Unsupported type for canonical JSON: {type(obj).__name__}")


def sha256_prefixed(payload: str | bytes) -> str:
    data = payload.encode("utf-8") if isinstance(payload, str) else payload
    return "sha256:" + hashlib.sha256(data).hexdigest()


def key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """sha256 over the raw 32-byte Ed25519 public key."""
    raw = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return sha256_prefixed(raw)


def _check_sig(public_key: Ed25519PublicKey, payload: str, signature: Any) -> bool:
    if not isinstance(signature, str) or not signature.startswith("ed25519:"):
        return False
    encoded = signature.removeprefix("ed25519:")
    try:
        raw = base64.b64decode(encoded, validate=True)
        if base64.b64encode(raw).decode("ascii") != encoded:
            return False  # non-canonical base64 would let the same signature be written many ways
        public_key.verify(raw, payload.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError):
        return False


PQ_ALG = "ml-dsa-65"
PQ_KEY_FILE = "public_key_mldsa65.pem"


def _load_pq_key(bdir: Path) -> Any:
    """ML-DSA-65 public key of a hybrid bundle, or None if the bundle has none. Needs cryptography >= 46."""
    path = bdir / PQ_KEY_FILE
    if not path.exists():
        return None
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
    key = load_pem_public_key(path.read_bytes())
    if not isinstance(key, MLDSA65PublicKey):
        raise ValueError(f"{PQ_KEY_FILE} is not an ML-DSA-65 key")
    return key


def _pq_fingerprint(public_key: Any) -> str:
    return sha256_prefixed(public_key.public_bytes(Encoding.Raw, PublicFormat.Raw))


def _check_pq_sig(public_key: Any, payload: str, signature: Any) -> bool:
    if public_key is None or not isinstance(signature, str) or not signature.startswith(PQ_ALG + ":"):
        return False
    encoded = signature.removeprefix(PQ_ALG + ":")
    try:
        raw = base64.b64decode(encoded, validate=True)
        if base64.b64encode(raw).decode("ascii") != encoded:
            return False
        public_key.verify(raw, payload.encode("utf-8"))
        return True
    except (InvalidSignature, ValueError):
        return False


def _strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _loads(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_strict_object)


def _parse_ts(value: Any) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"timestamp must be a string, got {value!r}")
    ts = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if ts.tzinfo is None:
        raise ValueError(f"timestamp without timezone: {value}")
    return ts.astimezone(timezone.utc)


# Bundle verification

def verify_bundle(
    bundle_dir: str | Path, expect_key: str | None = None, expect_ledger: str | None = None,
    expect_pq_key: str | None = None,
) -> tuple[int, str]:
    bdir = Path(bundle_dir)

    try:
        public_key = load_pem_public_key((bdir / "public_key.pem").read_bytes())
        manifest = _loads((bdir / "manifest.json").read_text(encoding="utf-8"))
        chain_bytes = (bdir / "chain.jsonl").read_bytes()
        lines = chain_bytes.decode("utf-8").split("\n")
    except (OSError, ValueError) as exc:
        return EXIT_MALFORMED, f"Malformed bundle: {exc}"

    if not isinstance(public_key, Ed25519PublicKey):
        return EXIT_MALFORMED, "public_key.pem is not an Ed25519 key"
    try:
        pq_key = _load_pq_key(bdir)
    except (OSError, ValueError, ImportError) as exc:
        return EXIT_MALFORMED, f"Post-quantum key unusable: {exc}"
    pq_fingerprint = _pq_fingerprint(pq_key) if pq_key is not None else None
    # A hybrid bundle states its ML-DSA key inside every signed body, so removing the post-quantum
    # signatures (a downgrade to Ed25519 only) breaks the Ed25519 signatures too.
    if expect_pq_key is not None and pq_fingerprint != expect_pq_key:
        return EXIT_INVALID, f"Post-quantum key mismatch: bundle has {pq_fingerprint}, expected {expect_pq_key}"
    fingerprint = key_fingerprint(public_key)

    # Key first: a forged bundle is always internally consistent, so nothing
    # else means anything until we know who signed it.
    if expect_key is not None and fingerprint != expect_key:
        return EXIT_INVALID, (
            f"Signer key mismatch: bundle is signed by {fingerprint}, "
            f"expected {expect_key}"
        )

    if not isinstance(manifest, dict):
        return EXIT_MALFORMED, "manifest.json must be a JSON object"
    if manifest.get("schema") != BUNDLE_SCHEMA:
        return EXIT_MALFORMED, f"Unsupported bundle schema: {manifest.get('schema')!r}"
    manifest_core = {k: v for k, v in manifest.items() if k not in ("signature", "pq_signature")}
    try:
        manifest_payload = canonical_json(manifest_core)
    except (TypeError, ValueError) as exc:
        return EXIT_MALFORMED, f"Manifest cannot be canonicalized: {exc}"
    if not _check_sig(public_key, manifest_payload, manifest.get("signature")):
        return EXIT_INVALID, "Invalid manifest signature (manifest was edited or re-signed)"
    if manifest.get("pq_key") != pq_fingerprint:
        return EXIT_INVALID, "Manifest post-quantum key does not match the bundle (stripped or swapped)"
    if pq_key is not None and not _check_pq_sig(pq_key, manifest_payload, manifest.get("pq_signature")):
        return EXIT_INVALID, "Invalid ML-DSA-65 manifest signature"
    if pq_key is None and "pq_signature" in manifest:
        return EXIT_INVALID, "Post-quantum signature without a post-quantum key"
    if manifest.get("key_fingerprint") != fingerprint:
        return EXIT_INVALID, "Manifest key_fingerprint does not match public_key.pem"
    # The manifest signs the exact bytes of the chain, so no byte can change.
    if sha256_prefixed(chain_bytes) != manifest.get("chain_sha256"):
        return EXIT_INVALID, "chain.jsonl bytes differ from the signed chain_sha256"
    ledger_id = manifest.get("ledger_id")
    if expect_ledger is not None and ledger_id != expect_ledger:
        return EXIT_INVALID, f"Bundle is from ledger {ledger_id}, expected {expect_ledger}"

    revoked: dict[str, datetime] = {}
    revoked_earlier_in_chain: set[str] = set()  # order in the chain wins over clocks

    def add_revocation(ref: Any, when: Any) -> None:
        ts = _parse_ts(when)
        revoked[ref] = min(ts, revoked.get(ref, ts))

    for cp in manifest.get("revocation_checkpoints", []):
        try:
            cp_core = {k: cp[k] for k in ("authority_ref", "agent_id", "revoked_at")}
            if not _check_sig(public_key, canonical_json(cp_core), cp.get("signature")):
                return EXIT_INVALID, f"Invalid revocation checkpoint signature for {cp_core['authority_ref']}"
            add_revocation(cp_core["authority_ref"], cp["revoked_at"])
        except (KeyError, TypeError, ValueError) as exc:
            return EXIT_MALFORMED, f"Malformed revocation checkpoint: {exc}"

    if lines[-1] != "" or len(lines) < 2:
        return EXIT_MALFORMED, "chain.jsonl must be non-empty and end with a newline"
    lines = lines[:-1]
    if manifest.get("receipt_count") != len(lines):
        return EXIT_INVALID, (
            f"Receipt count mismatch: manifest says {manifest.get('receipt_count')}, "
            f"chain has {len(lines)} (receipts added or removed)"
        )

    expected_prev = GENESIS_HASH
    for idx, line in enumerate(lines, start=1):
        try:
            receipt = _loads(line)
        except ValueError as exc:
            return EXIT_MALFORMED, f"Line {idx} of chain.jsonl is not valid JSON: {exc}"
        if not isinstance(receipt, dict):
            return EXIT_MALFORMED, f"Line {idx} of chain.jsonl is not a JSON object"
        if receipt.get("version") != RECEIPT_VERSION:
            return EXIT_MALFORMED, f"Unsupported receipt version at line {idx}: {receipt.get('version')!r}"

        seq = receipt.get("seq")
        if type(seq) is not int or seq != idx:
            return EXIT_INVALID, f"Sequence gap at line {idx}: got seq {seq!r}"
        if receipt.get("prev_hash") != expected_prev:
            return EXIT_INVALID, f"Broken chain at seq {seq}: prev_hash does not match previous receipt"
        if receipt.get("ledger_id") != ledger_id:
            return EXIT_INVALID, f"Receipt seq {seq} belongs to another ledger"

        core = {k: v for k, v in receipt.items() if k not in ("receipt_hash", "signature", "pq_signature")}
        try:
            encoded = canonical_json(core)
        except (TypeError, ValueError) as exc:
            return EXIT_MALFORMED, f"Receipt seq {seq} cannot be canonicalized: {exc}"
        if sha256_prefixed(encoded) != receipt.get("receipt_hash"):
            return EXIT_INVALID, f"Tampering detected at seq {seq}: receipt content does not match receipt_hash"
        if not _check_sig(public_key, encoded, receipt.get("signature")):
            return EXIT_INVALID, f"Invalid Ed25519 signature at seq {seq}"
        if receipt.get("pq_key") != pq_fingerprint:
            return EXIT_INVALID, f"Receipt seq {seq} post-quantum key does not match the bundle (stripped or swapped)"
        if pq_key is not None and not _check_pq_sig(pq_key, encoded, receipt.get("pq_signature")):
            return EXIT_INVALID, f"Invalid ML-DSA-65 signature at seq {seq}"
        if pq_key is None and "pq_signature" in receipt:
            return EXIT_INVALID, f"Receipt seq {seq} has a post-quantum signature but the bundle has no post-quantum key"

        try:
            if receipt.get("kind") == "revocation":
                add_revocation(receipt["revoked_authority_ref"], receipt["ts"])
                revoked_earlier_in_chain.add(receipt["revoked_authority_ref"])
            elif receipt.get("decision") == "allowed":
                ts = _parse_ts(receipt.get("ts"))
                chain = receipt.get("authority_chain")
                if not isinstance(chain, list) or not chain or chain[-1] != receipt.get("authority_ref"):
                    return EXIT_MALFORMED, f"Receipt seq {seq} has no valid authority_chain"
                for ref in chain:
                    if ref in revoked_earlier_in_chain or (ref in revoked and ts >= revoked[ref]):
                        return EXIT_INVALID, f"Post-revocation action detected at seq {seq} ({ref})"
        except (KeyError, TypeError, ValueError) as exc:
            return EXIT_MALFORMED, f"Receipt seq {seq} is malformed: {exc}"

        expected_prev = receipt["receipt_hash"]

    if manifest.get("head_hash") != expected_prev:
        return EXIT_INVALID, "Chain head does not match manifest head_hash (receipts truncated or replaced)"

    summary = f"{len(lines)} receipts, ledger {ledger_id}, signer {fingerprint}"
    if expect_key is None:
        return EXIT_UNPINNED, (
            f"Chain is internally consistent ({summary}), but the signer was NOT pinned. "
            "Anyone can produce a consistent bundle with their own key. "
            "Re-run with --expect-key <fingerprint obtained out of band>."
        )
    return EXIT_OK, f"OK: {summary} (pinned)."


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a WITNESS evidence bundle offline.")
    parser.add_argument("bundle_dir", type=Path)
    parser.add_argument(
        "--expect-key",
        metavar="FINGERPRINT",
        help="sha256:<hex> fingerprint of the boundary public key, obtained out of band",
    )
    parser.add_argument("--expect-ledger", metavar="LEDGER_ID", help="refuse a bundle from any other ledger")
    parser.add_argument("--expect-pq-key", metavar="FINGERPRINT",
                        help="require hybrid signatures under this ML-DSA-65 key (sha256:<hex>), obtained out of band")
    args = parser.parse_args(argv)
    code, message = verify_bundle(args.bundle_dir, args.expect_key, args.expect_ledger, args.expect_pq_key)
    print(message, file=sys.stdout if code == EXIT_OK else sys.stderr)
    return code


if __name__ == "__main__":
    sys.exit(main())
