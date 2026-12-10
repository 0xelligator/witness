"""CLI entrypoint: `runtime-witness verify <bundle_dir> --expect-key sha256:...`."""

from __future__ import annotations

import sys

from .verifier import main as verify_main


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "verify":
        return verify_main(args[1:])
    print("Usage: runtime-witness verify <bundle_dir> --expect-key sha256:<fingerprint>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
