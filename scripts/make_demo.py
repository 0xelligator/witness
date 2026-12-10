"""Build assets/demo.svg: an animated terminal replaying verify.py on the example bundles.

The text comes from real runs. Long hashes are shortened with an ellipsis.
Usage: python scripts/make_demo.py path/to/IBMPlexMono-Regular.woff2
"""

from __future__ import annotations

import base64
import html
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FP = (ROOT / "examples" / "KEY_FINGERPRINT").read_text().strip()

RUNS = [
    ("examples/bundle/", True),
    ("examples/bundle-tampered/", True),
    ("examples/bundle-forged/", True),
    ("examples/bundle-forged/", False),
]


def short(text: str) -> str:
    text = re.sub(r"sha256:([0-9a-f]{6})[0-9a-f]{52}([0-9a-f]{6})", r"sha256:\1…\2", text)
    return re.sub(r"\b([0-9a-f]{6})[0-9a-f]{20}([0-9a-f]{6})\b", r"\1…\2", text)


def wrap(text: str, width: int = 86) -> list[str]:
    out, line = [], ""
    for word in text.split(" "):
        if line and len(line) + 1 + len(word) > width:
            out.append(line)
            line = "  " + word
        else:
            line = f"{line} {word}" if line else word
    return out + [line]


def main(font_path: str) -> None:
    lines: list[tuple[str, str]] = [("cmd", f"FP={short(FP)}")]
    for bundle, pinned in RUNS:
        args = [sys.executable, "verify.py", bundle] + (["--expect-key", FP] if pinned else [])
        proc = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
        out = short((proc.stdout + proc.stderr).strip())
        lines.append(("blank", ""))
        lines.append(("cmd", f"python verify.py {bundle}" + (" --expect-key $FP" if pinned else "")))
        kind = "ok" if proc.returncode == 0 else "bad"
        lines += [(kind, piece) for piece in wrap(out)]
        lines.append(("exit", f"exit {proc.returncode}"))

    font = base64.b64encode(Path(font_path).read_bytes()).decode()
    lh, top, left, width = 21, 58, 28, 900
    height = top + lh * len(lines) + 30
    rows, t = [], 0.6
    for i, (kind, text) in enumerate(lines):
        y = top + i * lh
        t += 0.9 if kind == "cmd" else 0.12
        if kind == "cmd":
            rows.append(f'<text class="p" x="{left}" y="{y}" style="animation-delay:{t:.2f}s">$</text>')
            rows.append(f'<text class="c" x="{left + 18}" y="{y}" style="animation-delay:{t:.2f}s">{html.escape(text)}</text>')
        elif kind != "blank":
            rows.append(f'<text class="{kind}" x="{left}" y="{y}" style="animation-delay:{t:.2f}s">{html.escape(text)}</text>')
    total = t + 4
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" height="{height}">
<style>
@font-face {{ font-family: Plex; src: url(data:font/woff2;base64,{font}) format("woff2"); }}
text {{ font-family: Plex, ui-monospace, monospace; font-size: 13.5px; fill: #e8e8e8; opacity: 0;
       animation: show {total:.1f}s steps(1) infinite; }}
.p, .exit {{ fill: #8a8a8a; }} .c {{ fill: #ffffff; }} .bad {{ fill: #b8b8b8; }} .ok {{ fill: #e5484d; }}
.title {{ font-family: Plex, monospace; font-size: 12px; fill: #8a8a8a; opacity: 1; animation: none; letter-spacing: .08em; }}
@keyframes show {{ 0% {{ opacity: 0; }} 1% {{ opacity: 1; }} 100% {{ opacity: 1; }} }}
</style>
<rect width="{width}" height="{height}" fill="#000"/>
<line x1="0" y1="34" x2="{width}" y2="34" stroke="#333"/>
<text class="title" x="{left}" y="22">WITNESS · verify.py · offline</text>
{chr(10).join(rows)}
</svg>
"""
    # Every animated line shares one loop, so each needs its delay folded into the keyframes instead.
    svg = re.sub(
        r'style="animation-delay:([0-9.]+)s"',
        lambda m: f'style="animation-name:s{m.group(1).replace(".", "_")}"',
        svg,
    )
    frames = sorted(set(re.findall(r"animation-name:s([0-9_]+)", svg)))
    keyframes = "\n".join(
        f"@keyframes s{f} {{ 0% {{ opacity: 0; }} {float(f.replace('_', '.')) / total * 100:.2f}% {{ opacity: 0; }} "
        f"{float(f.replace('_', '.')) / total * 100 + 0.01:.2f}% {{ opacity: 1; }} 100% {{ opacity: 1; }} }}"
        for f in frames
    )
    svg = svg.replace("</style>", keyframes + "\n</style>")
    (ROOT / "assets").mkdir(exist_ok=True)
    (ROOT / "assets" / "demo.svg").write_text(svg, encoding="utf-8")
    print(f"assets/demo.svg: {len(lines)} lines, loop {total:.1f}s")


if __name__ == "__main__":
    main(sys.argv[1])
