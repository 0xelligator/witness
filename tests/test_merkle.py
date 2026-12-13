import unittest
from runtime_witness.checkpoints import EMPTY, MerkleTree, leaf_hash, node_hash, verify_consistency


class MerkleTests(unittest.TestCase):
    def test_known_structure(self):
        a, b, c = map(leaf_hash, (b"a\n", b"b\n", b"c\n"))
        self.assertEqual(MerkleTree(b"").root(), EMPTY)
        self.assertEqual(MerkleTree(b"a\nb\nc\n").root(), node_hash(node_hash(a, b), c))

    def test_all_prefixes_through_128(self):
        lines = [f"synthetic receipt {n}\n".encode() for n in range(128)]
        trees = [MerkleTree(b"".join(lines[:n])) for n in range(129)]
        roots = [tree.root() for tree in trees]
        for n, tree in enumerate(trees):
            for m in range(n + 1):
                proof = tree.consistency(m)
                self.assertTrue(verify_consistency(m, n, roots[m], roots[n], proof), (m, n))
                if proof:
                    corrupted = list(proof)
                    corrupted[-1] = bytes([proof[-1][0] ^ 1]) + proof[-1][1:]
                    self.assertFalse(verify_consistency(m, n, roots[m], roots[n], corrupted), (m, n))
                    self.assertFalse(verify_consistency(m, n, roots[m], roots[n], proof[:-1]), (m, n))
                    self.assertFalse(verify_consistency(m, n, roots[m], roots[n], proof + [EMPTY]), (m, n))

    def test_fork_and_sizes(self):
        first = MerkleTree(b"one\ntwo\n")
        fork = MerkleTree(b"one\nother\nthree\n")
        self.assertFalse(verify_consistency(2, 3, first.root(), fork.root(), fork.consistency(2)))
        for m, n in ((-1, 3), (4, 3), (True, 3)):
            self.assertFalse(verify_consistency(m, n, first.root(), fork.root(), []))


if __name__ == "__main__":
    unittest.main(verbosity=2)


def _mth(lines):
    """Independent reference: RFC 9162 section 2.1.1, written separately from the module under test."""
    import hashlib
    if not lines:
        return hashlib.sha256(b"").digest()
    if len(lines) == 1:
        return hashlib.sha256(b"\x00" + lines[0]).digest()
    k = 1
    while k * 2 < len(lines):
        k *= 2
    return hashlib.sha256(b"\x01" + _mth(lines[:k]) + _mth(lines[k:])).digest()


def _subproof(m, lines, complete=True):
    """RFC 9162 section 2.1.4.1 SUBPROOF."""
    n = len(lines)
    if m == n:
        return [] if complete else [_mth(lines)]
    k = 1
    while k * 2 < n:
        k *= 2
    if m <= k:
        return _subproof(m, lines[:k], complete) + [_mth(lines[k:])]
    return _subproof(m - k, lines[k:], False) + [_mth(lines[:k])]


def test_matches_independent_rfc9162_reference():
    for n in range(70):
        lines = [f'{{"seq":{i}}}\n'.encode() for i in range(n)]
        tree = MerkleTree(b"".join(lines))
        assert tree.root() == _mth(lines)
        for m in range(1, n):
            assert list(tree.consistency(m)) == _subproof(m, lines)
