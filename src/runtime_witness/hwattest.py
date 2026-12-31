"""Offline check of an AMD SEV-SNP attestation report bound to a WITNESS boundary.

The guest asks the hardware for a report whose REPORT_DATA is SHA-512 of a canonical binding
{challenge, boundary key fingerprint, ledger id, policy digest}. A verifier who issued the challenge,
pinned the AMD root out of band and knows the expected launch measurement can then check, offline,
that the boundary key was created inside a VM whose launch image matches that measurement.

What it does NOT show: that the cage stayed closed after launch, or what the image does. The
measurement only says which image was launched; trusting that image is a separate decision.

Firmware. A genuine report can come from a platform whose SEV firmware predates AMD's fixes. By default
the reported TCB is compared with the minimum SNP firmware level that AMD's SEV bulletins (latest:
AMD-SB-3059, 2026) set for that chip family, and a lower level is refused. So is a report whose chip this table does not know
(Zen 5 for now), or that is too old to name its chip: nothing says if its firmware is safe. Physical or
boot-firmware attacks on the host (for example BadRAM, CVE-2024-21944) are outside what a report can rule out once they succeed."""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .canonical import canonical_json

REPORT_SIZE = 0x4A0
SIGNATURE_OFFSET = 0x2A0
POLICY_DEBUG_BIT = 19
SIGNER_NAMES = {0: "vcek", 1: "vlek"}

# Minimum TCB[SNP] by CPUID family and model range: the highest value required by AMD's SEV bulletins up to
# AMD-SB-3059 (2026-11-10), which raised AMD-SB-3037's levels. Update this table when AMD publishes a new one.
# Zen 3 and Zen 4 parts only: their TCB layout is bootloader, tee, 4 reserved bytes, snp, microcode.
# Zen 5 (family 0x1A) differs.
AMD_ADVISORY = "AMD-SB-3059"
AMD_MIN_SNP = (
    (0x19, range(0x00, 0x10), "Milan", 0x1F),
    (0x19, range(0x10, 0x20), "Genoa", 0x1E),
    (0x19, range(0xA0, 0xB0), "Bergamo/Siena", 0x1E),
)


def decode_tcb(value: int) -> dict[str, int]:
    b = value.to_bytes(8, "little")
    return {"bootloader": b[0], "tee": b[1], "snp": b[6], "microcode": b[7]}


def firmware_status(rep: dict[str, Any]) -> dict[str, Any]:
    tcb = decode_tcb(rep["reported_tcb"])
    out = {"reported_tcb": tcb, "advisory": AMD_ADVISORY}
    if rep["version"] < 3:
        return {**out, "status": "not_checked_report_has_no_cpuid"}
    for fam, models, name, minimum in AMD_MIN_SNP:
        if rep["cpuid_fam"] == fam and rep["cpuid_mod"] in models:
            ok = tcb["snp"] >= minimum
            return {**out, "chip": name, "min_snp": minimum,
                    "status": "meets_advisory_minimum" if ok else "below_advisory_minimum"}
    return {**out, "status": "not_checked_unknown_chip"}


def binding_bytes(challenge: str, boundary_key_fingerprint: str, ledger_id: str, policy_sha256: str,
                  wallet: str | None = None, ledger_head: str | None = None, receipt_count: int | None = None) -> bytes:
    """Schema 1 binds the receipt key. Schema 2 also binds the wallet address born in the same launch,
    so a verifier knows the only holder of the wallet key is the attested image. Schema 3 also binds the
    head of the receipt chain and its length at the moment of the report: a bundle with its tail cut off,
    or with receipts added after the report, no longer matches."""
    body = {"challenge": challenge, "boundary_key": boundary_key_fingerprint, "ledger_id": ledger_id,
            "policy_sha256": policy_sha256, "schema": "witness-hw-binding-1"}
    if wallet is not None:
        body.update(wallet=wallet, schema="witness-hw-binding-2")
    if ledger_head is not None or receipt_count is not None:
        body.update(ledger_head=ledger_head, receipt_count=receipt_count, schema="witness-hw-binding-3")
    return hashlib.sha512(canonical_json(body).encode("utf-8")).digest()  # exactly 64 bytes


def parse_report(raw: bytes) -> dict[str, Any]:
    if len(raw) != REPORT_SIZE:
        raise ValueError(f"report is {len(raw)} bytes, expected {REPORT_SIZE}")
    u32 = lambda o: struct.unpack_from("<I", raw, o)[0]
    u64 = lambda o: struct.unpack_from("<Q", raw, o)[0]
    return {"version": u32(0x00), "guest_svn": u32(0x04), "policy": u64(0x08), "vmpl": u32(0x30),
            "signature_algo": u32(0x34), "current_tcb": u64(0x38), "signer": (u32(0x48) >> 2) & 7,
            "report_data": raw[0x50:0x90], "measurement": raw[0x90:0xC0], "reported_tcb": u64(0x180),
            "cpuid_fam": raw[0x188], "cpuid_mod": raw[0x189], "chip_id": raw[0x1A0:0x1E0]}


def _check_cert_signature(cert: x509.Certificate, issuer: x509.Certificate) -> None:
    pub = issuer.public_key()
    params = cert.signature_algorithm_parameters
    if isinstance(pub, rsa.RSAPublicKey):
        pad = params if isinstance(params, padding.PSS) else padding.PKCS1v15()
        pub.verify(cert.signature, cert.tbs_certificate_bytes, pad, cert.signature_hash_algorithm)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    else:
        raise InvalidSignature("unsupported issuer key type")


def verify_report(evidence_dir: str | Path, pinned_root_sha256: str, expected_measurement_hex: str,
                  challenge: str, boundary_key_fingerprint: str, ledger_id: str, policy_sha256: str,
                  min_reported_tcb: int = 0, expected_vmpl: int = 0, wallet: str | None = None,
                  ledger_head: str | None = None, receipt_count: int | None = None,
                  tcb_policy: str | None = "amd-advisory") -> dict[str, Any]:
    """evidence_dir holds report.bin, root.pem, intermediate.pem, leaf.pem. Returns reasons, never raises.
    tcb_policy="amd-advisory" refuses firmware below AMD's published minimum, or that cannot be compared with it; None skips that check and
    only reports the firmware level (use it to replay evidence recorded before the advisory)."""
    d = Path(evidence_dir)
    reasons: list[str] = []
    try:
        raw = (d / "report.bin").read_bytes()
        rep = parse_report(raw)
        certs = {n: x509.load_pem_x509_certificate((d / f"{n}.pem").read_bytes()) for n in ("root", "intermediate", "leaf")}
    except (OSError, ValueError) as exc:
        return {"hw_verdict": "evidence_unreadable", "reasons": [f"unreadable:{type(exc).__name__}:{exc}"]}

    root_fp = hashlib.sha256(certs["root"].public_bytes(serialization.Encoding.DER)).hexdigest()  # = openssl -fingerprint -sha256
    if root_fp != pinned_root_sha256:
        reasons.append("root_not_pinned")
    for child, parent in (("root", "root"), ("intermediate", "root"), ("leaf", "intermediate")):
        try:
            _check_cert_signature(certs[child], certs[parent])
        except (InvalidSignature, ValueError, TypeError):
            reasons.append(f"bad_cert_signature:{child}")

    if rep["signature_algo"] != 1:
        reasons.append("unsupported_signature_algo")
    else:
        sig = raw[SIGNATURE_OFFSET:SIGNATURE_OFFSET + 0x90]
        r = int.from_bytes(sig[0x00:0x48], "little")
        s = int.from_bytes(sig[0x48:0x90], "little")
        leaf_pub = certs["leaf"].public_key()
        try:
            if not isinstance(leaf_pub, ec.EllipticCurvePublicKey):
                raise InvalidSignature("leaf is not EC")
            leaf_pub.verify(encode_dss_signature(r, s), raw[:SIGNATURE_OFFSET], ec.ECDSA(hashes.SHA384()))
        except InvalidSignature:
            reasons.append("bad_report_signature")
    if rep["version"] < 2:
        reasons.append("report_version_too_old")
    if rep["policy"] & (1 << POLICY_DEBUG_BIT):
        reasons.append("debug_policy_enabled")
    if rep["signer"] not in SIGNER_NAMES:
        reasons.append("unknown_signing_key_type")
    if any(got < least for got, least in zip(rep["reported_tcb"].to_bytes(8, "little"), min_reported_tcb.to_bytes(8, "little"))):  # part by part
        reasons.append("tcb_below_minimum")
    fw = firmware_status(rep)
    if tcb_policy == "amd-advisory" and fw["status"] == "below_advisory_minimum":
        reasons.append("tcb_below_amd_advisory")
    elif tcb_policy == "amd-advisory" and fw["status"] != "meets_advisory_minimum":
        reasons.append("tcb_cannot_be_checked")  # a report too old to name its chip, or a chip AMD_MIN_SNP does not list
    elif tcb_policy not in (None, "amd-advisory"):
        reasons.append("unknown_tcb_policy")
    if rep["measurement"].hex() != expected_measurement_hex.lower():
        reasons.append("unexpected_launch_measurement")
    if rep["vmpl"] != expected_vmpl:
        reasons.append("unexpected_vmpl")  # the privilege level that requested the report is not the expected one
    if rep["report_data"] != binding_bytes(challenge, boundary_key_fingerprint, ledger_id, policy_sha256, wallet,
                                            ledger_head, receipt_count):
        reasons.append("binding_mismatch")  # stale challenge, other key, other ledger or other policy
    return {"hw_verdict": "launch_attested" if not reasons else "not_attested", "reasons": reasons,
            "signer": SIGNER_NAMES.get(rep["signer"], "unknown"), "measurement": rep["measurement"].hex(),
            "vmpl": rep["vmpl"], "firmware": {**fw, "policy": tcb_policy},
            "trust_model": ("guest_kernel_in_tcb" if rep["vmpl"] == 0 else "requested_below_vmpl0"),
            "limits": "launch image only; at VMPL0 the guest kernel holds the key, so a kernel exploit by the agent "
                      "is outside this guarantee; physical access to the host is outside it too"}


def root_fingerprint(root_pem: bytes) -> str:
    c = x509.load_pem_x509_certificate(root_pem)
    return hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()


def write_binding(path: str | Path, **kw: str) -> None:
    Path(path).write_text(json.dumps(kw, sort_keys=True, indent=1))
