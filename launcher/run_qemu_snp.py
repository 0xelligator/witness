import json, subprocess, sys, time, secrets, base64, select
from pathlib import Path
QEMU, kernel, initrd, OVMF, outdir = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], Path(sys.argv[5])
challenge = sys.argv[6] if len(sys.argv) > 6 else secrets.token_hex(16)
p = subprocess.Popen([QEMU, "-enable-kvm", "-cpu", "EPYC-v4", "-machine", "q35,confidential-guest-support=sev0,memory-backend=ram1", "-object", "memory-backend-memfd,id=ram1,size=1024M,share=true,prealloc=false", "-object", "sev-snp-guest,id=sev0,cbitpos=51,reduced-phys-bits=1,kernel-hashes=on", "-bios", OVMF, "-smp", "1", "-m", "1024", "-nographic", "-no-reboot", "-kernel", kernel, "-initrd", initrd,
                      "-append", "console=ttyS0 quiet panic=-1"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
buf, sent, t0 = b"", False, time.time()
while time.time() - t0 < 600:
    r, _, _ = select.select([p.stdout], [], [], 1)
    if r:
        chunk = p.stdout.read1(65536)
        if not chunk: break
        buf += chunk
    if not sent and b"WITNESS-READY" in buf:
        p.stdin.write((challenge + "\n").encode()); p.stdin.flush(); sent = True
    if b"WITNESS-END" in buf: break
p.wait(timeout=60) if p.poll() is None and b"WITNESS-END" in buf else None
if p.poll() is None: p.kill()
txt = buf.decode(errors="replace")
print(f"boot+run {time.time()-t0:.0f}s, challenge sent: {sent}")
if "WITNESS-BEGIN" not in txt:
    print(txt[-3000:]); sys.exit(1)
ev = json.loads(txt.split("WITNESS-BEGIN ", 1)[1].split(" WITNESS-END", 1)[0])
outdir.mkdir(parents=True, exist_ok=True)
for name, b64 in ev.pop("bundle").items(): (outdir / name).write_bytes(base64.b64decode(b64))
(outdir / "evidence.json").write_text(json.dumps(ev, indent=1, sort_keys=True))
print(json.dumps({k: ev[k] for k in ("challenge", "boundary_key", "ledger_id", "modules", "hw")}, indent=1))
