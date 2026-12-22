"""Offline check using the corrected Arc version of runtime_witness."""
import json
from pathlib import Path
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from runtime_witness import AuthorityEnvelope,verify_bundle,onchain
if not __debug__: raise RuntimeError("Run without -O")
root=Path(__file__).resolve().parent
def read(n):return json.loads((root/n).read_bytes())
b=root/'bundle'
pin='sha256:113b05934135ec776e1940f271860105995f3abd8482b82c77a59d047a5b0b40'
code,msg=verify_bundle(b,pin,'ac5cc1a92c3d2f7880f3d4a376d68355')
assert code==0,msg
print(msg)
env=AuthorityEnvelope.from_chain(read('authority.json'),load_pem_public_key((b/'public_key.pem').read_bytes()))
rows=[json.loads(line) for line in (b/'chain.jsonl').read_bytes().splitlines()]
assert [r['decision'] for r in rows]==['allowed','allowed','denied']
assert all(r['authority_ref']==env.authority_ref for r in rows)
print('Signed budget:',env.budget,'Refusal:',rows[2]['denial_reason'])
d=read('chain-read.json')
pay,errors=onchain.receipt_payments(rows,{r['receipt_hash']:r for r in read('replies.json')})
assert not errors and len(pay)==2 and all(p['value']==10000 for p in pay)
out=onchain.check(pay,d,'0xb5764A583E663C73e688b27d89fDFBF2637197DC','0x3600000000000000000000000000000000000000',5042002,d['from_block_timestamp'],d['to_block_timestamp'],errors)
assert out==read('check.json') and out['result']==onchain.CLEAN and len(out['matched'])==2
assert env.budget==dict(currency="USDC",max_per_action=0.01,max_total=0.02)
print("Two matches",out["matched"])
