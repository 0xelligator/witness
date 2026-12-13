import os, sys, json
sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parent.parent / "src"))
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from runtime_witness import AuthorityEnvelope, Witness
root = Path(sys.argv[1]); mode = sys.argv[2]; two = len(sys.argv) > 3 and sys.argv[3] == "two"
key_path = root / "k.bin"
from cryptography.hazmat.primitives import serialization as s
if mode == "setup":
    key = Ed25519PrivateKey.generate()
    key_path.write_bytes(key.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption()))
else:
    key = Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
side = root / "side_effect.txt"
def handler(params):
    side.write_text("EXECUTED\n")      # the real-world effect
    if mode == "crash":
        os._exit(9)                    # process dies before the receipt is written
    return {"done": True}
env = AuthorityEnvelope.issue(private_key=key, agent_id="did:key:zA", created_by="did:key:zH",
    purpose="t", scopes=[{"tool": "side", "constraints": {}}], max_per_action=50, max_total=500)
sb = root / "sb"; sb.mkdir(exist_ok=True)
w = Witness(envelope=env, signing_key=key, ledger_path=root / "ledger" / "chain.jsonl",
            sandbox_dir=sb, tool_handlers={"side": handler}, two_phase=two)
try:
    w.execute("side", {}, reason="t")
    print("receipt written")
except Exception as e:
    print("exception:", type(e).__name__, e)
