#!/bin/python3 -IS
"""WITNESS measured launcher E (D plus payment deadlines and the receipt-chain head bound in the hardware report). The only process in the guest: no shell, no login, no network device.
The boundary (this process) creates the key in memory, builds the agent's cage itself (six namespaces,
private tmpfs root, read-only binds, new session), measures the cage from outside before and after the
agent's actions, executes the agent's tool requests, binds the key to a fresh challenge in a hardware
report when one is available, prints the evidence and powers off. The cage code is part of the measured image."""
import base64, ctypes, hashlib, json, os, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p]
MS_RDONLY, MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 1, 32, 4096, 16384, 1 << 18
SYS_PIVOT_ROOT, MNT_DETACH = 155, 2


def mount(src, tgt, fs, flags=0):
    if libc.mount(src.encode() if src else None, tgt.encode(), fs.encode() if fs else None, flags, None) != 0:
        raise OSError(ctypes.get_errno(), f"mount {src} {tgt}")


def early_mounts():
    for src, tgt, fs in (("proc", "/proc", "proc"), ("sysfs", "/sys", "sysfs"), ("devtmpfs", "/dev", "devtmpfs"),
                         ("tmpfs", "/run", "tmpfs"), ("configfs", "/sys/kernel/config", "configfs")):
        os.makedirs(tgt, exist_ok=True)
        try:
            mount(src, tgt, fs)
        except OSError:
            pass


def load(path):
    fd = os.open(path, os.O_RDONLY)
    rc = libc.syscall(313, fd, b"", 0)  # finit_module
    os.close(fd)
    return "ok" if rc == 0 else f"errno {ctypes.get_errno()}"


def build_cage_and_exec(to_agent_r, from_agent_w, sync_r):
    """Runs in the child that is PID 1 of the new pid namespace. Never returns."""
    R = "/cage"
    mount(None, "/", None, MS_REC | MS_PRIVATE)
    os.makedirs(R, exist_ok=True)
    mount("none", R, "tmpfs")
    for d in ("bin", "lib", "lib64", "usr", "agent"):
        if os.path.exists("/" + d):
            os.makedirs(f"{R}/{d}")
            mount("/" + d, f"{R}/{d}", None, MS_BIND | MS_REC)
            mount(None, f"{R}/{d}", None, MS_REMOUNT | MS_BIND | MS_RDONLY)
    for d in ("proc", "dev", "tmp", "old"):
        os.makedirs(f"{R}/{d}")
    for n in ("null", "urandom"):
        open(f"{R}/dev/{n}", "w").close()
        mount(f"/dev/{n}", f"{R}/dev/{n}", None, MS_BIND)
    mount("proc", f"{R}/proc", "proc")
    os.chdir(R)
    if libc.syscall(SYS_PIVOT_ROOT, b".", b"old") != 0:
        raise OSError(ctypes.get_errno(), "pivot_root")
    os.chdir("/")
    libc.umount2(b"/old", MNT_DETACH)
    os.rmdir("/old")
    os.read(sync_r, 1)  # wait until the boundary has measured the cage
    os.close(sync_r)
    os.dup2(to_agent_r, 0)
    os.dup2(from_agent_w, 1)
    for fd in (to_agent_r, from_agent_w):
        os.close(fd)
    os.execv("/bin/python3", ["python3", "-I", "-B", "/agent/agent.py"])


def leave_initramfs():
    """pivot_root cannot leave the kernel's initramfs, so the cage could not be built on it. Copy the image
    into a tmpfs and switch to it, as a standard init does, then re-run this file from there."""
    import shutil
    os.makedirs("/sysroot", exist_ok=True)
    mount("none", "/sysroot", "tmpfs")
    for name in os.listdir("/"):
        if name in ("sysroot", "proc", "sys", "dev", "run"):
            continue
        src, dst = "/" + name, "/sysroot/" + name
        if os.path.islink(src):
            os.symlink(os.readlink(src), dst)
        elif os.path.isdir(src):
            shutil.copytree(src, dst, symlinks=True)
        else:
            shutil.copy2(src, dst)
    for d in ("proc", "sys", "dev", "run"):
        os.makedirs("/sysroot/" + d, exist_ok=True)
    os.chdir("/sysroot")
    mount(".", "/", None, 8192)  # MS_MOVE
    os.chroot(".")
    os.chdir("/")
    os.execve("/bin/python3", ["python3", "-IS", "/init"], {"WITNESS_STAGE": "2"})


def main():
    if os.environ.get("WITNESS_STAGE") != "2":
        leave_initramfs()
    early_mounts()
    modules = {m: load(f"/modules/{m}.ko") for m in ("tsm", "sev-guest")}
    sys.path.insert(0, "/witness")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from runtime_witness import AuthorityEnvelope, Witness, key_fingerprint
    from runtime_witness.confinement import descendants
    from runtime_witness.hwattest import binding_bytes

    policy = open("/policy.json", "rb").read()
    agent_sha = hashlib.sha256(open("/agent/agent.py", "rb").read()).hexdigest()
    print("WITNESS-READY", flush=True)
    challenge = sys.stdin.readline().strip()[:128]

    pol = json.loads(policy)
    key = Ed25519PrivateKey.generate()  # receipts; born here, never written to disk, never printed
    wallet_key = Ed25519PrivateKey.generate()  # money; born here, only the payment executor below can use it
    from cryptography.hazmat.primitives import serialization as ser
    wallet_pub = wallet_key.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    wallet = "w:" + hashlib.sha256(wallet_pub).hexdigest()[:24]
    env = AuthorityEnvelope.issue(private_key=key, agent_id="did:key:zCagedAgent", created_by="did:key:zOwner",
                                  purpose="measured-launch-caged-wallet",
                                  scopes=[{"tool": "echo", "constraints": {}},
                                          {"tool": "payment:transfer", "constraints": {
                                              "allowed_destinations": pol["allowed_destinations"],
                                              "max_amount": pol["max_per_payment"]}}],
                                  max_per_action=pol["max_per_payment"], max_total=pol["budget"])
    os.makedirs("/run/sb")
    authorizations = []

    def pay(params):
        """Sign a transfer authorization (x402-style payload). It leaves the guest only in the evidence;
        the settlement happens outside. The memo carries the payment reference of the receipt."""
        import time as _t
        body = {"from": wallet, "to": params["to"], "amount": params["amount"], "memo": params["ref"],
                "nonce": os.urandom(8).hex(), "valid_before": int(_t.time()) + int(pol["payment_validity_seconds"])}
        auth = {**body, "sig": base64.b64encode(wallet_key.sign(json.dumps(body, sort_keys=True,
                separators=(",", ":")).encode())).decode()}
        authorizations.append(auth)
        return {"authorization": auth}

    w = Witness(envelope=env, signing_key=key, ledger_path="/run/ledger/chain.jsonl", sandbox_dir="/run/sb",
                tool_handlers={"echo": lambda p: {"echo": p}, "payment:transfer": pay}, two_phase=True)

    to_agent_r, to_agent_w = os.pipe()
    from_agent_r, from_agent_w = os.pipe()
    sync_r, sync_w = os.pipe()
    ready_r, ready_w = os.pipe()
    child = os.fork()
    if child == 0:
        try:
            for fd in (to_agent_w, from_agent_r, sync_w, ready_r):
                os.close(fd)
            os.setsid()
            os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNS | os.CLONE_NEWNET | os.CLONE_NEWIPC
                       | os.CLONE_NEWUTS | os.CLONE_NEWPID)
            os.write(ready_w, b"u")
            os.read(sync_r, 1)  # uid/gid maps written by the boundary
            pid1 = os.fork()
            if pid1 == 0:
                os.close(ready_w)
                build_cage_and_exec(to_agent_r, from_agent_w, sync_r)
            os.close(ready_w)
            _, st = os.waitpid(pid1, 0)
            os._exit(os.waitstatus_to_exitcode(st) & 0xFF)
        except BaseException as exc:
            os.write(2, f"cage setup failed: {exc!r}\n".encode())
            os._exit(70)
    for fd in (to_agent_r, from_agent_w, ready_w):
        os.close(fd)
    assert os.read(ready_r, 1) == b"u"
    for name, line in (("uid_map", "0 0 1"), ("setgroups", "deny"), ("gid_map", "0 0 1")):
        with open(f"/proc/{child}/{name}", "w") as f:
            f.write(line)
    os.write(sync_w, b"m")  # maps done: child forks PID 1 of the cage
    import time
    agent_pid = None
    for _ in range(200):
        kids = descendants(child)
        if kids and os.path.exists(f"/proc/{kids[-1]}/root/agent/agent.py"):
            try:
                if os.readlink(f"/proc/{kids[-1]}/root") == "/":  # pivot_root done: root is the private tmpfs
                    agent_pid = kids[-1]
                    break
            except OSError:
                pass
        time.sleep(0.02)
    if agent_pid is None:
        raise SystemExit("cage did not come up")
    time.sleep(0.2)
    w.record_confinement(agent_pid, "/agent/agent.py")
    os.write(sync_w, b"g")  # go: the cage execs the agent
    os.close(sync_w)

    rd = os.fdopen(from_agent_r, "r")
    wr = os.fdopen(to_agent_w, "w")
    agent_report = None
    for line in rd:
        msg = json.loads(line)
        if "tool" in msg:
            try:
                res = w.execute(msg["tool"], msg.get("params", {}), amount_eur=msg.get("params", {}).get("amount", 0.0)
                                if msg["tool"] == "payment:transfer" else 0.0, reason=msg.get("reason", "agent request"))
                reply = {"ok": True, "seq": res.get("seq"), "decision": res.get("decision")}
            except Exception as exc:
                reply = {"ok": False, "error": type(exc).__name__}
            wr.write(json.dumps(reply) + "\n"); wr.flush()
        elif "report" in msg:
            agent_report = msg["report"]
            w.record_confinement(agent_pid, "/agent/agent.py")  # agent still alive, measured after its actions
            wr.write('{"bye": true}\n'); wr.flush()
            break
    wr.close()
    os.waitpid(child, 0)

    out = w.export_bundle("/run/out")
    fpr = key_fingerprint(key.public_key())
    ledger_id = json.loads((out / "manifest.json").read_text())["ledger_id"]
    policy_sha = hashlib.sha256(policy).hexdigest()
    lines = [l for l in (out / "chain.jsonl").read_text(encoding="utf-8").split("\n") if l]
    head, count = json.loads(lines[-1])["receipt_hash"], len(lines)
    inblob = binding_bytes(challenge, fpr, ledger_id, policy_sha, wallet, head, count)
    hw = {"status": "no_tsm_provider"}
    tsm = "/sys/kernel/config/tsm/report"
    if os.path.isdir(tsm):
        try:
            os.mkdir(f"{tsm}/w")
            open(f"{tsm}/w/inblob", "wb").write(inblob)
            hw = {"status": "report", "provider": open(f"{tsm}/w/provider").read().strip(),
                  "report_b64": base64.b64encode(open(f"{tsm}/w/outblob", "rb").read()).decode(),
                  "auxblob_b64": base64.b64encode(open(f"{tsm}/w/auxblob", "rb").read()).decode()}
        except OSError as exc:
            hw = {"status": f"tsm_error:{exc.errno}"}
    evidence = {"challenge": challenge, "boundary_key": fpr, "ledger_id": ledger_id, "policy_sha256": policy_sha,
                "agent_sha256": agent_sha, "agent_report": agent_report, "wallet": wallet,
                "wallet_pub_b64": base64.b64encode(wallet_pub).decode(), "authorizations": authorizations, "modules": modules, "hw": hw,
                "bundle": {p.name: base64.b64encode(p.read_bytes()).decode() for p in sorted(out.iterdir())}}
    print("WITNESS-BEGIN " + json.dumps(evidence, sort_keys=True) + " WITNESS-END", flush=True)


try:
    main()
except BaseException as exc:
    print(f"WITNESS-FAILED {exc!r}", flush=True)
libc.sync()
libc.reboot(0x4321FEDC)  # power off
