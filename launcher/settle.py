"""Facilitator side (outside the guest): settle the signed transfer authorizations on the public log.
Usage: settle.py <evidence_dir> <chain.json> <now_unix> [only_refs,comma]. Appends settled transfers; refuses bad
signatures, replays and authorizations past valid_before. The log records the time it was observed at."""
import base64, hashlib, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

ev_dir, chain_path, now = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
only = set(sys.argv[4].split(",")) if len(sys.argv) > 4 else None
ev = json.loads((ev_dir / "evidence.json").read_text())
pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(ev["wallet_pub_b64"]))
log = json.loads(chain_path.read_text()) if chain_path.exists() else {"observed_at": 0, "transfers": []}
chain = log["transfers"]
for a in ev["authorizations"]:
    if only is not None and a["memo"] not in only:
        continue
    body = {k: a[k] for k in ("from", "to", "amount", "memo", "nonce", "valid_before")}
    if now >= a["valid_before"]:
        print("refused: authorization expired", a["memo"]); continue
    try:
        pub.verify(base64.b64decode(a["sig"]), json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    except InvalidSignature:
        print("refused: bad signature", a["memo"]); continue
    if any(t["nonce"] == a["nonce"] for t in chain):
        print("refused: replayed authorization", a["memo"]); continue
    chain.append({**body, "sig": a["sig"], "hash": hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()})
log["observed_at"] = now
chain_path.write_text(json.dumps(log, indent=1))
print(f"{len(chain)} transfers on the public log")
