"""Deterministic initramfs: sorted paths, fixed mtime, uid, gid and inode numbers, no bytecode caches."""
import os, stat, subprocess, sys
from pathlib import Path

def collect_root(root: Path):
    entries = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(dirnames + filenames):
            p = Path(dirpath) / name
            if p.name == "__pycache__":
                continue
            entries.append(p)
    return sorted(entries, key=lambda p: str(p.relative_to(root)))

def entry(name, data, mode, ino, rdev=(0, 0)):
    n = name.encode() + b"\0"
    fields = (ino, mode, 0, 0, 1, 0, len(data), 0, 0, rdev[0], rdev[1], len(n), 0)
    out = ("070701" + "".join(f"{v:08X}" for v in fields)).encode() + n
    out += b"\0" * ((4 - len(out) % 4) % 4) + data
    return out + b"\0" * ((4 - len(out) % 4) % 4)

root, dst = Path(sys.argv[1]), Path(sys.argv[2])
blob, ino = [entry("dev", b"", 0o40755, 1), entry("dev/console", b"", 0o20600, 2, (5, 1))], 3
for p in collect_root(root):
    rel = str(p.relative_to(root))
    st = p.lstat()
    if stat.S_ISLNK(st.st_mode):
        blob.append(entry(rel, os.readlink(p).encode(), 0o120777, ino))
    elif stat.S_ISDIR(st.st_mode):
        blob.append(entry(rel, b"", 0o40755, ino))
    else:
        mode = 0o100755 if st.st_mode & 0o111 else 0o100644
        blob.append(entry(rel, p.read_bytes(), mode, ino))
    ino += 1
blob.append(entry("TRAILER!!!", b"", 0, 0))
data = b"".join(blob)
data += b"\0" * ((512 - len(data) % 512) % 512)
dst.write_bytes(data)
print(dst, len(data))
