import json, shutil, subprocess, time
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from runtime_witness import AuthorityEnvelope, Witness, judge_completeness, key_fingerprint
from runtime_witness.confinement import descendants

def _userns_ok() -> bool:
    """Some hosts (e.g. Ubuntu 24.04 with AppArmor's userns restriction) forbid unprivileged user namespaces."""
    if shutil.which("unshare") is None:
        return False
    import subprocess
    try:
        return subprocess.run(["unshare", "--user", "--map-root-user", "true"], capture_output=True, timeout=10).returncode == 0
    except Exception:
        return False


pytestmark = pytest.mark.skipif(not _userns_ok(), reason="needs unprivileged Linux user namespaces")
CAGE_SCRIPT = """set -e
R=$(mktemp -d)
mount -t tmpfs none $R
for d in usr lib lib64 bin; do if [ -e /$d ]; then mkdir -p $R/$d; mount --rbind /$d $R/$d; mount -o remount,bind,ro $R/$d; fi; done
mkdir -p $R/proc; mount -t proc proc $R/proc
cd $R; mkdir old; pivot_root . old; umount -l /old; rmdir /old
exec sleep 30
"""
CAGE = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--ipc", "--uts", "--fork", "sh", "-c", CAGE_SCRIPT]
NAMESPACES_ONLY = ["unshare", "--user", "--map-root-user", "--net", "--mount", "--pid", "--ipc", "--uts", "--fork", "sleep", "30"]


def rig(tmp_path):
    key = Ed25519PrivateKey.generate()
    env = AuthorityEnvelope.issue(private_key=key, agent_id="did:key:zA", created_by="did:key:zH", purpose="t",
                                  scopes=[{"tool": "side", "constraints": {}}], max_per_action=50, max_total=500)
    (tmp_path / "sb").mkdir()
    w = Witness(envelope=env, signing_key=key, ledger_path=tmp_path / "ledger" / "chain.jsonl", sandbox_dir=tmp_path / "sb",
                tool_handlers={"side": lambda p: {"ok": True}}, two_phase=True)
    return key, w


def cage(argv=CAGE):
    p = subprocess.Popen(argv, start_new_session=True)
    for _ in range(100):
        d = descendants(p.pid)
        if d and open(f"/proc/{d[-1]}/comm").read().strip() == "sleep":
            return p, d[-1]
        time.sleep(0.05)
    raise RuntimeError("cage did not start")


def judge(tmp_path, key, w, name="o"):
    return judge_completeness(w.export_bundle(tmp_path / name), key_fingerprint(key.public_key()))


def test_measured_cage_around_actions_is_complete(tmp_path):
    key, w = rig(tmp_path); p, pid = cage()
    try:
        w.record_confinement(pid); w.execute("side", {}, reason="t"); w.record_confinement(pid)
    finally:
        p.kill()
    j = judge(tmp_path, key, w)
    assert j["completeness"] == "complete_relative_to_measured_cage" and j["reasons"] == []
    assert j["assurance"] == "operator_asserted_not_hardware_attested"


def test_no_measurement_is_never_complete(tmp_path):
    key, w = rig(tmp_path); w.execute("side", {}, reason="t")
    assert judge(tmp_path, key, w)["completeness"] == "no_confinement_evidence"


def test_uncaged_process_fails_with_named_reasons(tmp_path):
    key, w = rig(tmp_path)
    p = subprocess.Popen(["sleep", "30"])
    try:
        w.record_confinement(p.pid); w.execute("side", {}, reason="t"); w.record_confinement(p.pid)
    finally:
        p.kill()
    r = judge(tmp_path, key, w)["reasons"]
    assert any("shared_net_namespace" in x for x in r) and any("network_interfaces" in x for x in r)
    assert any("shared_process_group_or_session" in x for x in r)


def test_actions_outside_the_measured_window(tmp_path):
    key, w = rig(tmp_path); p, pid = cage()
    try:
        w.execute("side", {}, reason="before"); w.record_confinement(pid); w.record_confinement(pid)
        w.execute("side", {}, reason="after")
    finally:
        p.kill()
    r = judge(tmp_path, key, w)["reasons"]
    assert "actions_before_first_measurement" in r and "actions_after_last_measurement" in r


def test_cage_swapped_between_measurements(tmp_path):
    key, w = rig(tmp_path); p1, a = cage(); p2, b = cage()
    try:
        w.record_confinement(a); w.execute("side", {}, reason="t"); w.record_confinement(b)
    finally:
        p1.kill(); p2.kill()
    assert any("cage_changed_between_measurements" in x for x in judge(tmp_path, key, w)["reasons"])


def test_edited_measurement_breaks_integrity(tmp_path):
    key, w = rig(tmp_path)
    p = subprocess.Popen(["sleep", "30"])
    try:
        w.record_confinement(p.pid); w.execute("side", {}, reason="t"); w.record_confinement(p.pid)
    finally:
        p.kill()
    out = w.export_bundle(tmp_path / "o")
    c = out / "chain.jsonl"
    lines = c.read_text().splitlines()
    r = json.loads(lines[0]); r["facts"]["interfaces"] = ["lo"]; r["facts"]["namespaces"]["net"] = "net:[forged]"
    lines[0] = json.dumps(r); c.write_text("\n".join(lines) + "\n")
    j = judge_completeness(out, key_fingerprint(key.public_key()))
    assert j["integrity_code"] != 0 and j["completeness"] == "not_evaluated"


def test_unexpected_agent_program(tmp_path):
    key, w = rig(tmp_path); p, pid = cage()
    try:
        w.record_confinement(pid, "/usr/bin/sleep"); w.execute("side", {}, reason="t"); w.record_confinement(pid, "/usr/bin/sleep")
    finally:
        p.kill()
    j = judge_completeness(w.export_bundle(tmp_path / "o"), key_fingerprint(key.public_key()), expect_agent_sha256="0" * 64)
    assert any("unexpected_agent_program" in x for x in j["reasons"])


def test_namespaces_without_a_private_root_are_not_complete(tmp_path):
    key, w = rig(tmp_path); p, pid = cage(NAMESPACES_ONLY)
    try:
        w.record_confinement(pid); w.execute("side", {}, reason="t"); w.record_confinement(pid)
    finally:
        p.kill()
    r = judge(tmp_path, key, w)["reasons"]
    assert any("writable_host_mount:/" in x for x in r) and not any("namespace" in x for x in r)
