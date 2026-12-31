"""Every case uses a SIMULATED authority (tests/sim_snp.py); nothing here is signed by AMD."""
import pytest
from cryptography.hazmat.primitives import serialization
from runtime_witness.hwattest import binding_bytes, root_fingerprint, verify_report
from sim_snp import Authority

MEAS = bytes(range(48))
B = dict(challenge="c-1f2e", boundary_key_fingerprint="sha256:aa", ledger_id="L1", policy_sha256="p0")


@pytest.fixture(scope="module")
def auth():
    return Authority()


def check(auth, d, raw, **over):
    args = dict(pinned_root_sha256=root_fingerprint(auth.root.public_bytes(serialization.Encoding.PEM)),
                expected_measurement_hex=MEAS.hex(), **B)
    args.update(over)
    return verify_report(auth.write(d, raw), **args)


def good(auth, **kw):
    return auth.report(binding_bytes(**B), MEAS, **kw)


def test_valid_evidence_is_launch_attested(auth, tmp_path):
    v = check(auth, tmp_path, good(auth))
    assert v["hw_verdict"] == "launch_attested" and v["reasons"] == [] and v["trust_model"] == "guest_kernel_in_tcb"


@pytest.mark.parametrize("override,reason", [
    ({"challenge": "c-old"}, "binding_mismatch"),
    ({"boundary_key_fingerprint": "sha256:bb"}, "binding_mismatch"),
    ({"ledger_id": "L2"}, "binding_mismatch"),
    ({"expected_measurement_hex": bytes(48).hex()}, "unexpected_launch_measurement"),
    ({"min_reported_tcb": 0x1F << 48 | 8}, "tcb_below_minimum"),
    ({"min_reported_tcb": 0x1E << 48 | 8}, "tcb_below_minimum"),
    ({"pinned_root_sha256": "0" * 64}, "root_not_pinned"),
])
def test_verifier_side_mismatches(auth, tmp_path, override, reason):
    v = check(auth, tmp_path, good(auth), **override)
    assert v["hw_verdict"] == "not_attested" and reason in v["reasons"]


def test_debug_policy_rejected(auth, tmp_path):
    assert "debug_policy_enabled" in check(auth, tmp_path, good(auth, policy=0x30000 | (1 << 19)))["reasons"]


def test_one_flipped_byte_breaks_the_signature(auth, tmp_path):
    raw = bytearray(good(auth)); raw[0x95] ^= 1
    v = check(auth, tmp_path, bytes(raw), expected_measurement_hex=bytes(raw[0x90:0xC0]).hex())
    assert v["reasons"] == ["bad_report_signature"]


def test_attacker_with_own_root_is_rejected(auth, tmp_path):
    evil = Authority("ATTACKER")
    raw = evil.report(binding_bytes(**B), MEAS)
    v = verify_report(evil.write(tmp_path, raw), pinned_root_sha256=root_fingerprint(auth.root.public_bytes(serialization.Encoding.PEM)),
                      expected_measurement_hex=MEAS.hex(), **B)
    assert "root_not_pinned" in v["reasons"]


def test_swapped_intermediate_breaks_the_chain(auth, tmp_path):
    evil = Authority("ATTACKER")
    v = verify_report(
        auth.write(tmp_path, good(auth), inter=evil.inter),
        pinned_root_sha256=root_fingerprint(auth.root.public_bytes(serialization.Encoding.PEM)), expected_measurement_hex=MEAS.hex(), **B)
    assert "bad_cert_signature:intermediate" in v["reasons"] and "bad_cert_signature:leaf" in v["reasons"]


def test_missing_file_is_unreadable_not_a_crash(auth, tmp_path):
    d = auth.write(tmp_path, good(auth)); (d / "intermediate.pem").unlink()
    assert verify_report(d, "x", MEAS.hex(), **B)["hw_verdict"] == "evidence_unreadable"


def test_report_from_another_vmpl_is_refused(auth, tmp_path):
    v = check(auth, tmp_path, good(auth, vmpl=1))
    assert v["hw_verdict"] == "not_attested" and "unexpected_vmpl" in v["reasons"]


def test_vmpl_is_checked_after_signature_and_reported(auth, tmp_path):
    v = check(auth, tmp_path, good(auth, vmpl=1), expected_vmpl=1)
    assert v["hw_verdict"] == "launch_attested" and v["vmpl"] == 1 and v["trust_model"] == "requested_below_vmpl0"


def test_wallet_bound_in_schema_2(auth, tmp_path):
    raw = auth.report(binding_bytes(**B, wallet="w:abc"), MEAS)
    assert check(auth, tmp_path / "a", raw, wallet="w:abc")["hw_verdict"] == "launch_attested"
    assert "binding_mismatch" in check(auth, tmp_path / "b", raw, wallet="w:other")["reasons"]
    assert "binding_mismatch" in check(auth, tmp_path / "c", raw)["reasons"]  # schema 1 view of a schema 2 report


def test_schema_1_report_does_not_vouch_for_a_wallet(auth, tmp_path):
    assert "binding_mismatch" in check(auth, tmp_path, good(auth), wallet="w:abc")["reasons"]


def test_ledger_head_bound_in_schema_3(auth, tmp_path):
    raw = auth.report(binding_bytes(**B, wallet="w:abc", ledger_head="sha256:h7", receipt_count=7), MEAS)
    ok = dict(wallet="w:abc", ledger_head="sha256:h7", receipt_count=7)
    assert check(auth, tmp_path / "a", raw, **ok)["hw_verdict"] == "launch_attested"
    assert "binding_mismatch" in check(auth, tmp_path / "b", raw, **{**ok, "ledger_head": "sha256:h5", "receipt_count": 5})["reasons"]
    assert "binding_mismatch" in check(auth, tmp_path / "c", raw, **{**ok, "receipt_count": 8})["reasons"]
    assert "binding_mismatch" in check(auth, tmp_path / "d", raw, wallet="w:abc")["reasons"]


@pytest.mark.parametrize("fam,mod,snp,policy,status,refused", [
    (0x19, 0xA0, 0x17, "amd-advisory", "below_advisory_minimum", True),
    (0x19, 0xA0, 0x1D, "amd-advisory", "below_advisory_minimum", True),
    (0x19, 0xA0, 0x1E, "amd-advisory", "meets_advisory_minimum", False),
    (0x19, 0x11, 0x1C, "amd-advisory", "below_advisory_minimum", True),
    (0x19, 0x01, 0x1E, "amd-advisory", "below_advisory_minimum", True),
    (0x19, 0x01, 0x1F, "amd-advisory", "meets_advisory_minimum", False),
    (0x19, 0xA0, 0x17, None, "below_advisory_minimum", False),
    (0x1A, 0x02, 0x01, "amd-advisory", "not_checked_unknown_chip", True),
    (0x1A, 0x02, 0xFF, "amd-advisory", "not_checked_unknown_chip", True),
    (0x19, 0x90, 0xFF, "amd-advisory", "not_checked_unknown_chip", True),
    (0x1A, 0x02, 0x01, None, "not_checked_unknown_chip", False),
])
def test_firmware_level_against_amd_advisory(auth, tmp_path, fam, mod, snp, policy, status, refused):
    import struct
    from runtime_witness.hwattest import verify_report
    tcb = struct.unpack("<Q", bytes([9, 0, 0, 0, 0, 0, snp, 0x15]))[0]
    raw = auth.report(binding_bytes(**B), MEAS, tcb=tcb, chip=(fam, mod))
    root = root_fingerprint(auth.root.public_bytes(serialization.Encoding.PEM))
    v = verify_report(auth.write(tmp_path, raw), root, MEAS.hex(), **B, tcb_policy=policy)
    assert v["firmware"]["status"] == status and v["firmware"]["reported_tcb"]["snp"] == snp
    why = "tcb_below_amd_advisory" if status == "below_advisory_minimum" else "tcb_cannot_be_checked"
    assert v["reasons"] == ([why] if refused else [])


def test_unknown_tcb_policy_is_refused(auth, tmp_path):
    from runtime_witness.hwattest import verify_report
    raw = auth.report(binding_bytes(**B), MEAS)
    root = root_fingerprint(auth.root.public_bytes(serialization.Encoding.PEM))
    assert "unknown_tcb_policy" in verify_report(auth.write(tmp_path, raw), root, MEAS.hex(), **B, tcb_policy="lax")["reasons"]
