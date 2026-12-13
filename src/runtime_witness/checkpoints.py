"""Independent checkpoints (experimental).

Observers keep the last state of a ledger they accepted, refuse a shorter or diverging history, and sign
checkpoints bound to a challenge chosen by the verifier. A quorum of distinct pinned observers attests one
history. Compact checkpoints add the RFC 9162 Merkle root of the exact receipt lines, so a later checkpoint
can be shown to extend an earlier one with a short consistency proof, without the receipts.

The ledger signer, the ledger id and the observer keys are pinned by the verifier. An observer's database is
trusted durable local state. See docs/CHECKPOINTS.md.
"""
from contextlib import closing
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
import tempfile


from cryptography.exceptions import InvalidSignature
from .bundle import verify_bundle
from .canonical import canonical_json, key_fingerprint, sha256_prefixed


EMPTY = sha256(b"").digest()


def leaf_hash(line):
    return sha256(b"\x00" + line).digest()


def node_hash(left, right):
    return sha256(b"\x01" + left + right).digest()


def split(count):
    return 1 << ((count - 1).bit_length() - 1)


class MerkleTree:
    """A local tree constructed from an already verified immutable ledger."""
    def __init__(self, raw):
        if raw and not raw.endswith(b"\n"):
            raise ValueError("incomplete ledger line")
        self.leaves = tuple(leaf_hash(line + b"\n") for line in raw.split(b"\n")[:-1])
        self._subtree = lru_cache(maxsize=None)(self._hash)

    def _hash(self, start, count):
        if count == 0:
            return EMPTY
        if count == 1:
            return self.leaves[start]
        k = split(count)
        return node_hash(self._subtree(start, k), self._subtree(start + k, count - k))

    def root(self):
        return self._subtree(0, len(self.leaves))

    def consistency(self, previous_count):
        n = len(self.leaves)
        if type(previous_count) is not int or not 0 <= previous_count <= n:
            raise ValueError("invalid previous count")
        if previous_count in (0, n):
            return []

        def path(m, start, count, complete):
            if m == count:
                return [] if complete else [self._subtree(start, count)]
            k = split(count)
            if m <= k:
                return path(m, start, k, complete) + [self._subtree(start + k, count - k)]
            return path(m - k, start + k, count - k, False) + [self._subtree(start, k)]

        return path(previous_count, 0, n, True)


def verify_consistency(previous_count, count, previous_root, root, proof):
    """Reconstruct both roots from a compact consistency path."""
    if (type(previous_count) is not int or type(count) is not int or
            not 0 <= previous_count <= count < 2**53 or
            any(not isinstance(x, bytes) or len(x) != 32 for x in (previous_root, root)) or
            not isinstance(proof, (tuple, list)) or len(proof) > count.bit_length() + 1 or
            any(not isinstance(x, bytes) or len(x) != 32 for x in proof)):
        return False
    if previous_count == count:
        return not proof and previous_root == root and (count != 0 or root == EMPTY)
    if previous_count == 0:
        return not proof and previous_root == EMPTY
    nodes = iter(proof)

    def reconstruct(m, n, complete):
        if m == n:
            digest = previous_root if complete else next(nodes)
            return digest, digest
        k = split(n)
        if m <= k:
            old_left, left = reconstruct(m, k, complete)
            return old_left, node_hash(left, next(nodes))
        old_right, right = reconstruct(m - k, n - k, False)
        left = next(nodes)
        return node_hash(left, old_right), node_hash(left, right)

    try:
        old, new = reconstruct(previous_count, count, True)
        return old == previous_root and new == root and next(nodes, None) is None
    except StopIteration:
        return False


FILES = ("public_key.pem", "manifest.json", "chain.jsonl")
OPTIONAL_FILES = ("public_key_mldsa65.pem",)
SCHEMA = "witness-checkpoint-v1"
COMPACT_SCHEMA = "witness-checkpoint-v2"


def checked_snapshot(bundle, signer, ledger):
    """Verify immutable copies, then return the exact bytes that were checked."""
    if not signer or not ledger:
        raise ValueError("missing trusted identity")
    with tempfile.TemporaryDirectory() as directory:
        copy = Path(directory)
        for name in FILES + OPTIONAL_FILES:
            if name in OPTIONAL_FILES and not (Path(bundle) / name).exists():
                continue
            (copy / name).write_bytes((Path(bundle) / name).read_bytes())
        code, message = verify_bundle(copy, signer, ledger)
        if code != 0:
            raise ValueError("bundle rejected: " + message)
        raw = (copy / "chain.jsonl").read_bytes()
        manifest_bytes = (copy / "manifest.json").read_bytes()
        manifest = json.loads(manifest_bytes)
        if manifest.get("revocation_checkpoints", []):
            raise ValueError("external revocation checkpoints require a separate monotonic policy")
        return raw, {
            "schema": SCHEMA,
            "signer": signer,
            "ledger": ledger,
            "count": manifest["receipt_count"],
            "head": manifest["head_hash"],
            "chain_sha256": sha256_prefixed(raw),
            "manifest_sha256": sha256_prefixed(manifest_bytes),
        }


def challenge_valid(value):
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError("expected 32-byte hexadecimal challenge")
    if bytes.fromhex(value).hex() != value:
        raise ValueError("noncanonical challenge")


class Observer:
    """Single-ledger observer with transactional append-only state."""
    def __init__(self, database, key, signer, ledger):
        self.database, self.key = Path(database), key
        self.signer, self.ledger = signer, ledger
        self.identity = key_fingerprint(key.public_key())

    def observe(self, bundle, challenge):
        challenge_valid(challenge)
        raw, checkpoint = checked_snapshot(bundle, self.signer, self.ledger)
        self._record(raw, checkpoint)
        return self._sign(checkpoint, challenge)

    def observe_compact(self, bundle, challenge):
        challenge_valid(challenge)
        raw, checkpoint = checked_snapshot(bundle, self.signer, self.ledger)
        tree = MerkleTree(raw)
        checkpoint.update(schema=COMPACT_SCHEMA, merkle_root=tree.root().hex())
        self._record(raw, checkpoint)
        return self._sign(checkpoint, challenge)

    def _record(self, raw, checkpoint):
        with closing(sqlite3.connect(self.database, timeout=10, isolation_level=None)) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS checkpoint (slot INTEGER PRIMARY KEY CHECK(slot=1), "
                       "observer TEXT NOT NULL, signer TEXT NOT NULL, ledger TEXT NOT NULL, "
                       "count INTEGER NOT NULL, head TEXT NOT NULL, chain_sha256 TEXT NOT NULL)")
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT observer, signer, ledger, count, head, chain_sha256 FROM checkpoint WHERE slot=1").fetchone()
            if old:
                if old[:3] != (self.identity, self.signer, self.ledger):
                    raise ValueError("observer database identity mismatch")
                previous_count, previous_head, previous_hash = old[3:]
                if checkpoint["count"] < previous_count:
                    raise ValueError("checkpoint rollback")
                prefix = b"\n".join(raw.split(b"\n")[:previous_count]) + b"\n"
                if sha256_prefixed(prefix) != previous_hash:
                    raise ValueError("checkpoint conflicts with accepted history")
                if checkpoint["count"] == previous_count and checkpoint["head"] != previous_head:
                    raise ValueError("checkpoint head mismatch")
            db.execute("INSERT INTO checkpoint VALUES (1, ?, ?, ?, ?, ?, ?) "
                       "ON CONFLICT(slot) DO UPDATE SET count=excluded.count, head=excluded.head, "
                       "chain_sha256=excluded.chain_sha256", (self.identity, self.signer, self.ledger,
                       checkpoint["count"], checkpoint["head"], checkpoint["chain_sha256"]))
            db.execute("COMMIT")

    def _sign(self, checkpoint, challenge):
        body = {**checkpoint, "challenge": challenge}
        return {"observer": self.identity, "body": body,
                "signature": self.key.sign(canonical_json(body).encode("utf-8")).hex()}


def verify_quorum(bundle, signer, ledger, challenge, attestations, trusted_keys, threshold):
    """Verify the same snapshot under distinct independently pinned observer keys."""
    challenge_valid(challenge)
    _, checkpoint = checked_snapshot(bundle, signer, ledger)
    return _quorum(checkpoint, challenge, attestations, trusted_keys, threshold)


def _quorum(checkpoint, challenge, attestations, trusted_keys, threshold):
    if type(threshold) is not int or not 1 <= threshold <= len(trusted_keys):
        raise ValueError("invalid threshold")
    if any(key_fingerprint(key) != identity for identity, key in trusted_keys.items()):
        raise ValueError("bad observer key pin")
    body = {**checkpoint, "challenge": challenge}
    observed = set()
    for attestation in attestations:
        try:
            identity = attestation["observer"]
            if identity not in trusted_keys or attestation["body"] != body:
                continue
            trusted_keys[identity].verify(bytes.fromhex(attestation["signature"]),
                                          canonical_json(body).encode("utf-8"))
        except (InvalidSignature, ValueError, KeyError, TypeError):
            continue
        observed.add(identity)
    return {"verdict": "quorum_attested" if len(observed) >= threshold else "quorum_not_established",
            "valid_observers": len(observed), "threshold": threshold, "checkpoint": checkpoint}


def _validate_compact_checkpoint(body, signer, ledger):
    fields = {"schema", "signer", "ledger", "count", "head", "chain_sha256", "manifest_sha256", "merkle_root"}
    if (not isinstance(body, dict) or set(body) != fields or body["schema"] != COMPACT_SCHEMA or
            body["signer"] != signer or body["ledger"] != ledger or
            type(body["count"]) is not int or not 0 < body["count"] < 2**53):
        raise ValueError("checkpoint scope or format")
    root = body["merkle_root"]
    if not isinstance(root, str) or len(root) != 64 or bytes.fromhex(root).hex() != root:
        raise ValueError("checkpoint root")
    for field in ("head", "chain_sha256", "manifest_sha256"):
        value = body[field]
        if (not isinstance(value, str) or not value.startswith("sha256:") or
                len(value) != 71 or bytes.fromhex(value[7:]).hex() != value[7:]):
            raise ValueError("invalid digest: " + field)


def verify_compact_checkpoint(checkpoint, signer, ledger, challenge, attestations, trusted_keys, threshold):
    """Verify an observed checkpoint without receiving the underlying bundle."""
    challenge_valid(challenge)
    _validate_compact_checkpoint(checkpoint, signer, ledger)
    return _quorum(checkpoint, challenge, attestations, trusted_keys, threshold)


def verify_compact_successor(previous, checkpoint, proof, signer, ledger, challenge,
                             attestations, trusted_keys, threshold):
    """Verify signatures and extension from a previously trusted v2 checkpoint."""
    _validate_compact_checkpoint(previous, signer, ledger)
    _validate_compact_checkpoint(checkpoint, signer, ledger)
    if previous["count"] == checkpoint["count"] and (
            previous["head"] != checkpoint["head"] or previous["chain_sha256"] != checkpoint["chain_sha256"]):
        raise ValueError("conflicting checkpoint at same count")
    if not verify_consistency(previous["count"], checkpoint["count"], bytes.fromhex(previous["merkle_root"]),
                              bytes.fromhex(checkpoint["merkle_root"]), proof):
        raise ValueError("invalid consistency proof")
    return verify_compact_checkpoint(checkpoint, signer, ledger, challenge, attestations, trusted_keys, threshold)
