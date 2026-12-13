"""Rebuild the measured launcher image from public, pinned inputs only, then predict its SEV-SNP measurement.

Usage: python3 build_image.py <launcher_dir> <sdk_src_dir> <out_dir>
  launcher_dir holds init.py, agent.py, policy.json ; sdk_src_dir holds runtime_witness/.
Inputs are Ubuntu packages pinned by SHA-256 in pins.json (taken from the archive's signed Packages
indexes). If a version has left archive.ubuntu.com, fetch the same file from snapshot.ubuntu.com:
the SHA-256 is what matters. Nothing else is downloaded. Two runs give the same bytes.
Needs: zstd, curl, and sev-snp-measure (pip) for the prediction step."""
import hashlib, io, json, lzma, os, shutil, subprocess, sys, tarfile
from pathlib import Path


def extract_deb(deb: Path, dest: Path) -> None:
    """Unpack a .deb with the standard library only (ar archive, then data.tar.{xz,zst}), links kept."""
    raw = deb.read_bytes()
    assert raw[:8] == b"!<arch>\n", f"{deb} is not a .deb"
    off = 8
    while off < len(raw):
        name, size = raw[off:off + 16].decode().strip().rstrip("/"), int(raw[off + 48:off + 58])
        body = raw[off + 60:off + 60 + size]
        off += 60 + size + (size & 1)
        if name.startswith("data.tar"):
            if name.endswith(".xz"):
                body = lzma.decompress(body)
            elif name.endswith(".zst"):
                body = subprocess.run(["zstd", "-q", "-d", "-c"], input=body, capture_output=True, check=True).stdout
            with tarfile.open(fileobj=io.BytesIO(body)) as t:
                t.extractall(dest, filter="tar")
            return
    raise ValueError(f"no data member in {deb}")

HERE = Path(__file__).resolve().parent
ARCHIVE = "http://archive.ubuntu.com/ubuntu/"
LIBS = ["libc.so.6", "libm.so.6", "libssl.so.3", "libcrypto.so.3", "libffi.so.8", "libz.so.1", "libexpat.so.1",
        "libbz2.so.1.0", "liblzma.so.5", "libuuid.so.1", "libzstd.so.1", "libgcc_s.so.1"]
STDLIB_DROP = {"test", "idlelib", "tkinter", "turtledemo", "ensurepip", "lib2to3", "pydoc_data", "unittest",
               "venv", "config-3.12-x86_64-linux-gnu", "distutils"}
MODULES = {"tsm": "kernel/drivers/virt/coco/tsm.ko.zst", "sev-guest": "kernel/drivers/virt/coco/sev-guest/sev-guest.ko.zst"}


def fetch(pins, name, cache):
    f = pins[name]
    path = cache / f["Filename"].split("/")[-1]
    if not path.exists():
        subprocess.run(["curl", "-sf", "--max-time", "300", "-o", str(path), ARCHIVE + f["Filename"]], check=True)
    if hashlib.sha256(path.read_bytes()).hexdigest() != f["SHA256"]:
        sys.exit(f"hash mismatch for {name}: refusing to build")
    return path


def main():
    launcher, sdk, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    pins = json.loads((HERE / "pins.json").read_text())
    cache = out / "debs"; cache.mkdir(parents=True, exist_ok=True)
    stage = out / "stage"; shutil.rmtree(stage, ignore_errors=True); stage.mkdir()
    for name in pins:
        extract_deb(fetch(pins, name, cache), stage)
    root = out / "rootfs"; shutil.rmtree(root, ignore_errors=True)
    for d in ("bin", "usr/bin", "usr/lib", "lib/x86_64-linux-gnu", "lib64", "modules", "witness", "agent"):
        (root / d).mkdir(parents=True)
    shutil.copy2(stage / "usr/bin/python3.12", root / "usr/bin/python3.12")
    os.symlink("/usr/bin/python3.12", root / "bin/python3")  # Python finds its stdlib from the real path (/usr)
    shutil.copy2(stage / "usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", root / "lib64/ld-linux-x86-64.so.2")
    for lib in LIBS:
        src = (stage / "usr/lib/x86_64-linux-gnu" / lib).resolve()
        shutil.copy2(src, root / "lib/x86_64-linux-gnu" / lib)
    ossl = root / "usr/lib/x86_64-linux-gnu/ossl-modules"; ossl.mkdir(parents=True)
    shutil.copy2(stage / "usr/lib/x86_64-linux-gnu/ossl-modules/legacy.so", ossl / "legacy.so")  # cryptography loads it
    std = stage / "usr/lib/python3.12"
    shutil.copytree(std, root / "usr/lib/python3.12", symlinks=False,
                    ignore=lambda d, names: [n for n in names if n in STDLIB_DROP or n == "__pycache__"
                                             or (Path(d) == std and n in ("dist-packages", "site-packages"))])
    dist = stage / "usr/lib/python3/dist-packages"
    shutil.copytree(dist / "cryptography", root / "witness/cryptography",
                    ignore=shutil.ignore_patterns("__pycache__"))
    for so in sorted(dist.glob("_cffi_backend*.so")):
        shutil.copy2(so, root / "witness" / so.name)
    shutil.copytree(sdk / "runtime_witness", root / "witness/runtime_witness", ignore=shutil.ignore_patterns("__pycache__"))
    for name, rel in MODULES.items():
        src = next(p for base in ("lib", "usr/lib") for p in [stage / base / "modules/6.8.0-31-generic" / rel] if p.exists())
        subprocess.run(["zstd", "-q", "-d", "-f", str(src), "-o", str(root / "modules" / f"{name}.ko")], check=True)
    shutil.copy2(launcher / "init.py", root / "init"); os.chmod(root / "init", 0o755)
    shutil.copy2(launcher / "policy.json", root / "policy.json")
    shutil.copy2(launcher / "agent.py", root / "agent/agent.py")
    shutil.copy2(stage / "boot/vmlinuz-6.8.0-31-generic", out / "vmlinuz")
    shutil.copy2(stage / "usr/share/ovmf/OVMF.amdsev.fd", out / "OVMF.amdsev.fd")
    img = out / "initrd.img"
    subprocess.run([sys.executable, str(HERE / "build_initrd.py"), str(root), str(img)], check=True, capture_output=True)
    sums = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (out / "vmlinuz", out / "OVMF.amdsev.fd", img)}
    try:
        meas = subprocess.run(["sev-snp-measure", "--mode", "snp", "--vcpus", "1", "--vcpu-type", "EPYC-v4", "--vmm-type", "QEMU",
                               "--ovmf", str(out / "OVMF.amdsev.fd"), "--kernel", str(out / "vmlinuz"), "--initrd", str(img),
                               "--append", "console=ttyS0 quiet panic=-1", "--output-format", "hex"],
                              check=True, capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        meas = "sev-snp-measure not available"
    report = {"sha256": sums, "expected_measurement": meas, "pins": {k: v["SHA256"] for k, v in sorted(pins.items())}}
    (out / "build_report.json").write_text(json.dumps(report, indent=1, sort_keys=True))
    print(json.dumps({"initrd": sums["initrd.img"], "measurement": meas}, indent=1))


main()
