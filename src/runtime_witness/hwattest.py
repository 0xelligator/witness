"""Offline check of an AMD SEV-SNP attestation report bound to a WITNESS boundary.

The guest asks the hardware for a report whose REPORT_DATA is SHA-512 of a canonical binding
{challenge, boundary key fingerprint, ledger id, policy digest}. A verifier who issued the challenge,
pinned the AMD root out of band and knows the expected launch measurement can then check, offline,
that the boundary key was created inside a VM whose launch image matches that measurement.

What it does NOT show: that the cage stayed closed after launch, or what the image does. The
measurement only says which image was launched; trusting that image is a separate decision."""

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
            "chip_id": raw[0x1A0:0x1E0]}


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
                  ledger_head: str | None = None, receipt_count: int | None = None) -> dict[str, Any]:
    """evidence_dir holds report.bin, root.pem, intermediate.pem, leaf.pem. Returns reasons, never raises."""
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
    if rep["reported_tcb"] < min_reported_tcb:
        reasons.append("tcb_below_minimum")
    if rep["measurement"].hex() != expected_measurement_hex.lower():
        reasons.append("unexpected_launch_measurement")
    if rep["vmpl"] != expected_vmpl:
        reasons.append("unexpected_vmpl")  # the privilege level that requested the report is not the expected one
    if rep["report_data"] != binding_bytes(challenge, boundary_key_fingerprint, ledger_id, policy_sha256, wallet,
                                            ledger_head, receipt_count):
        reasons.append("binding_mismatch")  # stale challenge, other key, other ledger or other policy
    return {"hw_verdict": "launch_attested" if not reasons else "not_attested", "reasons": reasons,
            "signer": SIGNER_NAMES.get(rep["signer"], "unknown"), "measurement": rep["measurement"].hex(),
            "vmpl": rep["vmpl"],
            "trust_model": ("guest_kernel_in_tcb" if rep["vmpl"] == 0 else "requested_below_vmpl0"),
            "limits": "launch image only; at VMPL0 the guest kernel holds the key, so a kernel exploit by the agent "
                      "is outside this guarantee"}


def root_fingerprint(root_pem: bytes) -> str:
    c = x509.load_pem_x509_certificate(root_pem)
    return hashlib.sha256(c.public_bytes(serialization.Encoding.DER)).hexdigest()


def write_binding(path: str | Path, **kw: str) -> None:
    Path(path).write_text(json.dumps(kw, sort_keys=True, indent=1))
