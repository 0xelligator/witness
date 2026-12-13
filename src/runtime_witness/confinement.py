"""Confinement evidence (Linux). The boundary measures the agent's cage from OUTSIDE through /proc,
signs the raw facts into the ledger, and a verifier re-judges those facts offline.

What a passing verdict means: the boundary measured, at the recorded times, an agent process in its own
user, network, mount, pid, ipc and uts namespaces, with no network interface but loopback, no writable
mount backed by host storage, and no inherited socket. It is asserted by whoever runs the boundary:
nothing here is attested by hardware."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .bundle import verify_bundle

REQUIRED_NS = ("user", "net", "mnt", "pid", "ipc", "uts")
OK_CODES = (0, 3)
ALLOWED_RW_DEVICES = ("/dev/null", "/dev/urandom")


def descendants(pid: int) -> list[int]:
    out: list[int] = []
    for t in os.listdir(f"/proc/{pid}/task"):
        for c in Path(f"/proc/{pid}/task/{t}/children").read_text().split():
            out.append(int(c))
            out += descendants(int(c))
    return out


def _mounts(pid: int | str) -> list[dict[str, str]]:
    rows = []
    for line in Path(f"/proc/{pid}/mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        f = left.split()
        fstype, source = right.split()[:2]
        rows.append({"dev": f[2], "root": f[3], "mountpoint": f[4], "rw": f[5].split(",")[0] == "rw",
                     "fstype": fstype, "source": source})
    return rows


def measure(agent_pid: int, agent_path_in_cage: str | None = None) -> dict[str, Any]:
    """Raw facts only. No verdict is stored: the verifier decides from the facts."""
    me = "self"
    facts: dict[str, Any] = {"agent_pid": agent_pid}
    facts["namespaces"] = {ns: os.readlink(f"/proc/{agent_pid}/ns/{ns}") for ns in REQUIRED_NS}
    facts["boundary_namespaces"] = {ns: os.readlink(f"/proc/{me}/ns/{ns}") for ns in REQUIRED_NS}
    facts["interfaces"] = sorted(l.split(":")[0].strip() for l in Path(f"/proc/{agent_pid}/net/dev").read_text().splitlines()[2:])
    facts["mounts"] = _mounts(agent_pid)
    host_dev_ids = sorted({m["dev"] for m in _mounts(me)})
    facts["host_mount_devices"] = host_dev_ids
    fds = {}
    for fd in os.listdir(f"/proc/{agent_pid}/fd"):
        try:
            fds[fd] = os.readlink(f"/proc/{agent_pid}/fd/{fd}")
        except OSError:
            fds[fd] = "unreadable"
    facts["fds"] = fds
    stat = Path(f"/proc/{agent_pid}/stat").read_text()
    fields = stat[stat.rindex(")") + 2:].split()
    facts["process_group"], facts["session"] = int(fields[2]), int(fields[3])
    facts["boundary_process_group"], facts["boundary_session"] = os.getpgrp(), os.getsid(0)
    if agent_path_in_cage:
        data = Path(f"/proc/{agent_pid}/root{agent_path_in_cage}").read_bytes()
        facts["agent_program"] = {"path": agent_path_in_cage, "sha256": hashlib.sha256(data).hexdigest()}
    return facts


def problems(facts: dict[str, Any]) -> list[str]:
    """Re-derive the verdict from raw facts. Used by the verifier, never trusted from the ledger."""
    out = []
    for ns in REQUIRED_NS:
        if facts["namespaces"].get(ns) == facts["boundary_namespaces"].get(ns):
            out.append(f"shared_{ns}_namespace")
    if facts["interfaces"] != ["lo"]:
        out.append(f"network_interfaces:{','.join(facts['interfaces'])}")
    host = set(facts["host_mount_devices"])
    for m in facts["mounts"]:
        if not m["rw"] or m["fstype"] == "proc" or m["mountpoint"] in ALLOWED_RW_DEVICES:
            continue
        if m["fstype"] != "tmpfs" or m["dev"] in host:
            out.append(f"writable_host_mount:{m['mountpoint']}")
    if facts["process_group"] == facts["boundary_process_group"] or facts["session"] == facts["boundary_session"]:
        out.append("shared_process_group_or_session")  # kill(0, sig) from inside reaches processes outside
    for fd, target in facts["fds"].items():
        if target.startswith("socket:"):
            out.append(f"inherited_socket_fd:{fd}")
    return out


def judge_completeness(folder: str | Path, expect_key: str | None = None, expect_ledger: str | None = None,
                       expect_agent_sha256: str | None = None) -> dict[str, Any]:
    code, message = verify_bundle(folder, expect_key, expect_ledger)
    out: dict[str, Any] = {"integrity_code": code, "completeness": "not_evaluated", "reasons": [],
                           "assurance": "operator_asserted_not_hardware_attested"}
    if code not in OK_CODES:
        return out
    chain = [json.loads(l) for l in (Path(folder) / "chain.jsonl").read_text(encoding="utf-8").splitlines() if l]
    reasons: list[str] = []
    cages = [(i, r) for i, r in enumerate(chain) if r.get("kind") == "confinement"]
    actions = [i for i, r in enumerate(chain) if r.get("kind") == "action"]
    if not cages:
        out.update(completeness="no_confinement_evidence")
        return out
    first, last = cages[0][0], cages[-1][0]
    if any(i < first for i in actions):
        reasons.append("actions_before_first_measurement")
    if any(i > last for i in actions):
        reasons.append("actions_after_last_measurement")
    ns0 = cages[0][1]["facts"]["namespaces"]
    for i, r in cages:
        f = r["facts"]
        reasons += [f"seq{r['seq']}:{p}" for p in problems(f)]
        if f["namespaces"] != ns0:
            reasons.append(f"seq{r['seq']}:cage_changed_between_measurements")
        if expect_agent_sha256 is not None and f.get("agent_program", {}).get("sha256") != expect_agent_sha256:
            reasons.append(f"seq{r['seq']}:unexpected_agent_program")
    out["reasons"] = reasons
    out["measurements"] = len(cages)
    out["completeness"] = "complete_relative_to_measured_cage" if not reasons else "not_established"
    return out
