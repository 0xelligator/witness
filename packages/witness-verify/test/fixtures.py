"""Generate ephemeral signed examples using the reference implementation."""
import json
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path.cwd()))
from verify import canonical_json, sha256_prefixed, key_fingerprint, GENESIS_HASH
from base64 import b64encode

secret = Ed25519PrivateKey.generate()
public = secret.public_key()
pin = key_fingerprint(public)
print(pin)

def sign(body):
    return "ed25519:" + b64encode(secret.sign(canonical_json(body).encode())).decode()

def authorize(parent, limit, currency="EUR"):
    body = dict(version="rwe-1", agent_id="sample", created_by="test", purpose="example",
                parent_authority_ref=parent, delegation_depth=int(parent is not None),
                valid_from="2026-01-01T00:00:00Z", valid_until="2027-01-01T00:00:00Z",
                scopes=[dict(tool="bash", constraints=dict(allowed_commands=["ls"]))],
                budget=dict(max_per_action=limit,max_total=limit,currency=currency), revocation_endpoint=None)
    body["authority_ref"] = sha256_prefixed(canonical_json(body))
    return dict(body,signature=sign(body))

for name in ["clean","revoked","checkpoint","invalid","narrow","wide","mixed","external"]:
    path = Path(sys.argv[1]) / name
    path.mkdir()
    root = authorize(None,10)
    child = authorize(root["authority_ref"],11 if name=="wide" else 5, "USDC" if name=="mixed" else "EUR")
    ref = child["authority_ref"]
    if name in ["narrow","wide","mixed"]:
        (path/"envelope.json").write_text(json.dumps([root,child]))
    at = "2026-05-01T00:00:00.000001Z"
    cp = dict(authority_ref=ref,agent_id="sample",revoked_at=at)
    cp["signature"] = sign(cp)
    if name=="external":
        (path/"revocations.json").write_text(json.dumps([cp]))
    rows = []
    if name=="revoked":
        rows.append(dict(kind="revocation",revoked_authority_ref=ref,ts="2026-06-01T00:00:00Z"))
    rows.append(dict(kind="action",decision="allowed",ts=at,authority_ref=ref,
                     authority_chain=[root["authority_ref"],ref],amount_eur=0.25,
                     settlement={"custom":"e\u0301"}))
    chain = ""
    previous = GENESIS_HASH
    for i, row in enumerate(rows,1):
        row.update(seq=i,ledger_id="demo",prev_hash=previous,version="rwr-1")
        previous = sha256_prefixed(canonical_json(row))
        signature = sign({} if name=="invalid" else row)
        chain += json.dumps(dict(row,receipt_hash=previous,signature=signature))+"\n"
    body = dict(schema="runtime-witness.bundle.v2", ledger_id="demo",receipt_count=len(rows),
                key_fingerprint=pin,head_hash=previous,chain_sha256=sha256_prefixed(chain),
                revocation_checkpoints=[cp] if name=="checkpoint" else [])
    (path/"manifest.json").write_text(json.dumps(dict(body,signature=sign(body))))
    (path/"public_key.pem").write_bytes(public.public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo))
    (path/"chain.jsonl").write_bytes(chain.encode())
