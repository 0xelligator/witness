"""SIMULATED AMD authority and SEV-SNP guest, for tests only. Nothing here is AMD's: the root is a
throwaway key named SIMULATED. A real run swaps in AMD's published root and a real report."""
import datetime, struct
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from runtime_witness.hwattest import REPORT_SIZE, SIGNATURE_OFFSET, binding_bytes

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)


def _cert(subject, pub, issuer_name, issuer_key, ca):
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)])).public_key(pub)
         .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return b.sign(issuer_key, hashes.SHA384(), rsa_padding=PSS if isinstance(issuer_key, rsa.RSAPrivateKey) else None)


class Authority:
    def __init__(self, tag="SIMULATED"):
        self.ark = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ask = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.vcek = ec.generate_private_key(ec.SECP384R1())
        self.root = _cert(f"{tag}-ARK-not-AMD", self.ark.public_key(), f"{tag}-ARK-not-AMD", self.ark, True)
        self.inter = _cert(f"{tag}-ASK-not-AMD", self.ask.public_key(), f"{tag}-ARK-not-AMD", self.ark, True)
        self.leaf = _cert(f"{tag}-VCEK-not-AMD", self.vcek.public_key(), f"{tag}-ASK-not-AMD", self.ask, False)

    def report(self, report_data: bytes, measurement: bytes, policy=0x30000, version=3, signer=0, tcb=0x1F << 48 | 7, vmpl=0, chip=(0x19, 0x01)):
        raw = bytearray(REPORT_SIZE)
        struct.pack_into("<I", raw, 0x00, version); struct.pack_into("<Q", raw, 0x08, policy)
        struct.pack_into("<I", raw, 0x30, vmpl); struct.pack_into("<I", raw, 0x34, 1); struct.pack_into("<I", raw, 0x48, signer << 2)
        raw[0x50:0x90] = report_data; raw[0x90:0xC0] = measurement; struct.pack_into("<Q", raw, 0x180, tcb)
        if version >= 3:
            raw[0x188:0x18A] = bytes(chip)  # family and model: a Milan by default
        r, s = decode_dss_signature(self.vcek.sign(bytes(raw[:SIGNATURE_OFFSET]), ec.ECDSA(hashes.SHA384())))
        raw[SIGNATURE_OFFSET:SIGNATURE_OFFSET + 0x48] = r.to_bytes(0x48, "little")
        raw[SIGNATURE_OFFSET + 0x48:SIGNATURE_OFFSET + 0x90] = s.to_bytes(0x48, "little")
        return bytes(raw)

    def write(self, d: Path, raw: bytes, root=None, inter=None, leaf=None):
        d.mkdir(parents=True, exist_ok=True)
        (d / "report.bin").write_bytes(raw)
        for name, c in (("root", root or self.root), ("intermediate", inter or self.inter), ("leaf", leaf or self.leaf)):
            (d / f"{name}.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))
        return d
