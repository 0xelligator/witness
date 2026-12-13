"""Independent checkpoints: fictitious ledgers, no external systems."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import secrets
import shutil
import tempfile
import threading
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from runtime_witness import AuthorityEnvelope, Witness, key_fingerprint, verify_bundle
from runtime_witness.checkpoints import Observer, verify_quorum


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.key = Ed25519PrivateKey.generate()
        self.signer = key_fingerprint(self.key.public_key())
        self.ledger = "synthetic-ledger"
        self.env = AuthorityEnvelope.issue(self.key, "synthetic-agent", "owner", "tests",
                                           [{"tool": "demo", "constraints": {}}], 0, 0)
        self.w = self.boundary("original")
        self.w.execute("demo", {"value": "first"})
        self.first = self.w.export_bundle(self.root / "first")
        self.fork = self.root / "fork" / "log.jsonl"
        self.fork.parent.mkdir()
        shutil.copyfile(self.first / "chain.jsonl", self.fork)
        self.w.execute("demo", {"value": "second"})
        self.second = self.w.export_bundle(self.root / "second")
        sibling = self.boundary("fork")
        sibling.execute("demo", {"value": "sibling"})
        self.sibling = sibling.export_bundle(self.root / "sibling")
        self.challenge = secrets.token_hex(32)
        self.observer_key = Ed25519PrivateKey.generate()

    def boundary(self, name):
        folder = self.root / name
        return Witness(envelope=self.env, signing_key=self.key, ledger_path=folder / "log.jsonl",
                       sandbox_dir=folder / "sandbox", ledger_id=self.ledger,
                       two_phase=True, tool_handlers={"demo": lambda params: params})

    def observer(self, name="observer.db", key=None):
        return Observer(self.root / name, key or self.observer_key, self.signer, self.ledger)

    def test_append_rollback_and_fork(self):
        observer = self.observer()
        for item in (self.first, self.second, self.sibling):
            self.assertEqual(verify_bundle(item, self.signer, self.ledger)[0], 0)
        observer.observe(self.first, self.challenge)
        observer.observe(self.second, self.challenge)
        with self.assertRaisesRegex(ValueError, "rollback"):
            observer.observe(self.first, self.challenge)
        with self.assertRaisesRegex(ValueError, "conflicts"):
            observer.observe(self.sibling, self.challenge)
        self.assertEqual(observer.observe(self.second, self.challenge)["body"]["count"], 4)

    def test_persistence_and_identity(self):
        self.observer().observe(self.second, self.challenge)
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.observer().observe(self.first, secrets.token_hex(32))
        with self.assertRaisesRegex(ValueError, "identity"):
            self.observer(key=Ed25519PrivateKey.generate()).observe(self.second, self.challenge)

    def test_invalid_bundle_does_not_advance(self):
        observer = self.observer()
        observer.observe(self.first, self.challenge)
        bad = self.root / "bad"
        shutil.copytree(self.second, bad)
        (bad / "chain.jsonl").write_bytes((self.first / "chain.jsonl").read_bytes())
        with self.assertRaisesRegex(ValueError, "bundle rejected"):
            observer.observe(bad, self.challenge)
        self.assertEqual(observer.observe(self.first, self.challenge)["body"]["count"], 2)

    def test_parallel_conflicting_observations(self):
        self.observer().observe(self.first, self.challenge)
        barrier = threading.Barrier(2)
        def attempt(item):
            barrier.wait(timeout=5)
            try:
                self.observer().observe(item, self.challenge)
                return "accepted"
            except ValueError as exc:
                return "conflict" if "conflicts" in str(exc) else str(exc)
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, [self.second, self.sibling]))
        self.assertCountEqual(outcomes, ["accepted", "conflict"])

    def test_quorum_pins_challenge_and_count(self):
        keys = [Ed25519PrivateKey.generate() for _ in range(4)]
        observers = [self.observer(f"observer-{i}.db", key) for i, key in enumerate(keys)]
        pinned = {key_fingerprint(key.public_key()): key.public_key() for key in keys}
        proofs = [observer.observe(self.second, self.challenge) for observer in observers[:3]]
        def judge(bundle, attestations, challenge=None):
            return verify_quorum(bundle, self.signer, self.ledger, challenge or self.challenge,
                                 attestations, pinned, 3)["verdict"]
        self.assertEqual(judge(self.second, proofs), "quorum_attested")
        self.assertEqual(judge(self.second, [proofs[0]] * 3), "quorum_not_established")
        self.assertEqual(judge(self.first, proofs), "quorum_not_established")
        self.assertEqual(judge(self.sibling, proofs), "quorum_not_established")
        self.assertEqual(judge(self.second, proofs, secrets.token_hex(32)), "quorum_not_established")
        forged = {**proofs[2], "signature": "00" * 64}
        self.assertEqual(judge(self.second, proofs[:2] + [forged]), "quorum_not_established")

    def test_fork_quorums_with_one_faulty_observer(self):
        # Four distinct test identities; three store durable state correctly.
        # A fixture signer represents a faulty fourth observer.
        from runtime_witness import canonical_json
        from runtime_witness.checkpoints import checked_snapshot
        keys = [Ed25519PrivateKey.generate() for _ in range(4)]
        pinned = {key_fingerprint(key.public_key()): key.public_key() for key in keys}
        honest = [self.observer(f"honest-{i}.db", key) for i, key in enumerate(keys[:3])]
        for observer in honest:
            observer.observe(self.first, self.challenge)
        a = [observer.observe(self.second, self.challenge) for observer in honest[:2]]
        b = [honest[2].observe(self.sibling, self.challenge)]
        for observer in honest[:2]:
            with self.assertRaisesRegex(ValueError, "conflicts"):
                observer.observe(self.sibling, self.challenge)
        with self.assertRaisesRegex(ValueError, "conflicts"):
            honest[2].observe(self.second, self.challenge)
        for bundle, proofs in ((self.second, a), (self.sibling, b)):
            _, snapshot = checked_snapshot(bundle, self.signer, self.ledger)
            body = {**snapshot, "challenge": self.challenge}
            proofs.append({"observer": key_fingerprint(keys[3].public_key()), "body": body,
                           "signature": keys[3].sign(canonical_json(body).encode("utf-8")).hex()})
        self.assertEqual(verify_quorum(self.second, self.signer, self.ledger, self.challenge, a,
                                      pinned, 3)["verdict"], "quorum_attested")
        self.assertEqual(verify_quorum(self.sibling, self.signer, self.ledger, self.challenge, b,
                                      pinned, 3)["verdict"], "quorum_not_established")

    def test_compact_successor(self):
        from runtime_witness.checkpoints import verify_compact_checkpoint, verify_compact_successor
        from runtime_witness.checkpoints import MerkleTree
        keys = [Ed25519PrivateKey.generate() for _ in range(3)]
        pinned = {key_fingerprint(k.public_key()): k.public_key() for k in keys}
        observers = [self.observer(f"compact-{i}.db", key) for i, key in enumerate(keys)]
        originals = [observer.observe_compact(self.first, self.challenge) for observer in observers]
        previous = {k: v for k, v in originals[0]["body"].items() if k != "challenge"}
        # The previous checkpoint is known through separately pinned witness signatures.
        self.assertEqual(verify_compact_checkpoint(previous, self.signer, self.ledger, self.challenge,
                                                  originals, pinned, 3)["verdict"], "quorum_attested")
        challenge = secrets.token_hex(32)
        successors = [observer.observe_compact(self.second, challenge) for observer in observers]
        checkpoint = {k: v for k, v in successors[0]["body"].items() if k != "challenge"}
        tree = MerkleTree((self.second / "chain.jsonl").read_bytes())
        proof = tree.consistency(previous["count"])
        def judge(candidate, path, signatures, nonce=challenge):
            return verify_compact_successor(previous, candidate, path, self.signer, self.ledger,
                                            nonce, signatures, pinned, 3)["verdict"]
        self.assertEqual(judge(checkpoint, proof, successors), "quorum_attested")
        self.assertEqual(judge(checkpoint, proof, successors[:2]), "quorum_not_established")
        self.assertEqual(judge(checkpoint, proof, successors, secrets.token_hex(32)), "quorum_not_established")
        with self.assertRaisesRegex(ValueError, "consistency"):
            judge(checkpoint, [], successors)
        fork = MerkleTree((self.sibling / "chain.jsonl").read_bytes())
        # Both branches extend the old prefix. The quorum selects the observed
        # branch; a consistency proof alone cannot distinguish these futures.
        self.assertEqual(judge({**checkpoint, "merkle_root": fork.root().hex()},
                               fork.consistency(previous["count"]), successors), "quorum_not_established")
        # The existing v1 state and v2 state share the same transaction.
        for observer in observers:
            with self.assertRaisesRegex(ValueError, "conflicts"):
                observer.observe(self.sibling, challenge)


if __name__ == "__main__":
    unittest.main(verbosity=2)


def test_count_bound_is_the_json_safe_integer_range():
    from runtime_witness.checkpoints import verify_consistency, EMPTY
    assert not verify_consistency(1, 2**53, EMPTY, EMPTY, [EMPTY])
