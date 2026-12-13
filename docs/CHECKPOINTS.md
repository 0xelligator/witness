# Checkpoint profile (experimental)

This profile defines checkpoint statements for WITNESS. It uses WITNESS
v0.2.0 and the Merkle tree construction in RFC 9162 section 2.1, with
SHA-256. It is experimental, pending independent review and cross-language
test vectors. It is not the Certificate Transparency protocol.

## Trust inputs

The relying party independently pins the boundary signing-key fingerprint,
ledger identifier, observer public keys, quorum threshold and a previously
verified checkpoint. Observer identities are WITNESS key fingerprints. A
quorum must contain distinct pinned identities. For (n) observers and at most
(f) faulty observers, fork exclusion from an agreed prefix requires
(2q > n+f), durable honest observer state and the same membership and ledger.
For example, three of four with at most one faulty observer. Availability
requires enough responsive observers. No Byzantine consensus/liveness
protocol is defined here.

## Tree

Each leaf is one exact, nonempty receipt line, including its terminating LF,
from a fully verified chain.jsonl. The leaf hash is SHA-256 of 0x00 followed
by the line bytes. A parent is SHA-256 of 0x01 followed by its left and right
32-byte hashes. For a non-power-of-two tree, the left subtree contains the
largest power of two strictly smaller than the number of leaves. The empty
tree root is SHA-256 of the empty byte string. No leaf duplication occurs.

The observer verifies the complete bundle using the pinned boundary key and
ledger. The tree count equals the receipt count in that verified bundle.
The receipt chain, its head and the manifest remain separately committed.

## Statement

The signed body uses WITNESS canonical JSON (UTF-8). Fields:

| Field | Wire representation |
|---|---|
| schema | literal witness-checkpoint-v2 |
| signer | pinned boundary fingerprint |
| ledger | pinned ledger identifier |
| count | positive integer, at most 2^53 - 1 (the range every JSON implementation represents exactly) |
| head | sha256-prefixed hash of final receipt |
| chain_sha256 | sha256-prefixed hash of exact chain.jsonl |
| manifest_sha256 | sha256-prefixed hash of exact manifest.json |
| merkle_root | lowercase hexadecimal SHA-256, 64 characters |
| challenge | fresh verifier-chosen 32-byte value in lowercase hexadecimal |

The envelope contains observer (fingerprint), body and signature (Ed25519
signature in hexadecimal). The observer ID must resolve to an independently
pinned public key. The verifier counts signatures for the identical body.
Different challenges and schemas have different signed statements.

## Persistence and append-only rule

The observer checks the candidate ledger bytes before accessing its database.
The local SQLite transaction compares the old count and the hash of the
corresponding candidate prefix. Shorter and incompatible histories are refused.
Equivalent snapshots or exact extensions can advance the stored count.
The transaction commits before the observer emits a signature. The v1 and
v2 observation methods share one persistent state. The signing key is supplied
by the trusted operator; this profile does not define key provisioning, protection
or rotation. Restore of stale state with the same key can invalidate fork
exclusion. External revocation checkpoints in the bundle manifest are outside
this profile. Revocation receipts inside the ledger are covered.

## Verification

For an initial v2 checkpoint, verify the quorum against the independent trust
inputs and save the checkpoint. This establishes a quorum-observed starting
point. For a successor, verify another pinned quorum for a new challenge and
the consistency path between the trusted previous root/count and the new
root/count. Paths are ordered SHA-256 nodes (32 binary bytes per node, or
lowercase hexadecimal strings in a JSON envelope). The Python API takes a
list of 32-byte values. Reject excess/missing nodes, invalid bounds or either
reconstructed root mismatch. At equal count the head and chain digest must
also match. The verifier can now keep the successor as its new checkpoint.

The compact verifier establishes consistency of Merkle roots and the
signatures of the trusted quorum. It delegates the full receipt validation
to those observers. It does not establish that an unobserved entry was never
created, that an external action occurred, or that a checkpoint is the
latest globally. Independent fresh challenges and a pinned prior checkpoint
are necessary. A proof that both candidate branches extend an earlier
common prefix does not distinguish their later histories. The quorum policy
and observer state determine which branch has enough attestations.

References: https://www.rfc-editor.org/rfc/rfc9162.html (section 2.1).
