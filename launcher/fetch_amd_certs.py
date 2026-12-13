"""Fetch, once, the AMD certificate chain and the chip key certificate for the report in <dir>/evidence.json,
from AMD's Key Distribution Service, so that the evidence can later be checked fully offline.
Milan and Genoa share this layout of REPORTED_TCB (Siena too); product given as 2nd argument: bootloader byte 0, TEE byte 1, SNP byte 6, microcode byte 7."""
import base64, json, struct, sys, urllib.request
from pathlib import Path
d = Path(sys.argv[1]); P = sys.argv[2] if len(sys.argv) > 2 else "Genoa"; ev = json.loads((d / "evidence.json").read_text())
if ev["hw"].get("status") != "report":
    print("no hardware report:", ev["hw"]); sys.exit(0)
raw = base64.b64decode(ev["hw"]["report_b64"])
(d / "hw").mkdir(exist_ok=True); (d / "hw" / "report.bin").write_bytes(raw)
signer = (struct.unpack_from("<I", raw, 0x48)[0] >> 2) & 7
tcb = raw[0x180:0x188]; chip = raw[0x1A0:0x1E0].hex()
base = "https://kdsintf.amd.com"
if signer == 0:
    url = f"{base}/vcek/v1/{P}/{chip}?blSPL={tcb[0]}&teeSPL={tcb[1]}&snpSPL={tcb[6]}&ucodeSPL={tcb[7]}"
    der = urllib.request.urlopen(url, timeout=30).read()
    from subprocess import run
    leaf = run(["openssl", "x509", "-inform", "DER", "-outform", "PEM"], input=der, capture_output=True).stdout
    (d / "hw" / "leaf.pem").write_bytes(leaf)
    chain = urllib.request.urlopen(f"{base}/vcek/v1/{P}/cert_chain", timeout=30).read().decode()
else:
    print("VLEK signer: take the leaf certificate from auxblob"); chain = urllib.request.urlopen(f"{base}/vlek/v1/{P}/cert_chain", timeout=30).read().decode()
certs = [c + "-----END CERTIFICATE-----\n" for c in chain.split("-----END CERTIFICATE-----") if "BEGIN" in c]
(d / "hw" / "intermediate.pem").write_text(certs[0].lstrip()); (d / "hw" / "root.pem").write_text(certs[1].lstrip())
print("AMD certificates saved in", d / "hw", "signer", signer)
