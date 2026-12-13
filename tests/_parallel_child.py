import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from runtime_witness import AuthorityEnvelope, Witness
root = Path(sys.argv[1]); n = int(sys.argv[2])
key = Ed25519PrivateKey.from_private_bytes((root / "k.bin").read_bytes())
env = AuthorityEnvelope.issue(private_key=key, agent_id="did:key:zA", created_by="did:key:zH", purpose="t",
    scopes=[{"tool": "side", "constraints": {}}], max_per_action=50, max_total=100000)
sb = root / "sb"; sb.mkdir(exist_ok=True)
w = Witness(envelope=env, signing_key=key, ledger_path=root / "ledger" / "chain.jsonl", sandbox_dir=sb,
            tool_handlers={"side": lambda p: {"ok": True}}, two_phase=True)
for _ in range(n):
    w.execute("side", {}, reason="t")
