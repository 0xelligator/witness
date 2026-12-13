#!/bin/bash
# Ubuntu 26.04 on the bare-metal host. Installs only what the trial needs.
set -euo pipefail
sudo apt-get update -q
sudo apt-get install -y -q qemu-system-x86 amd64-microcode zstd python3 curl
qemu-system-x86_64 --version | head -1
if qemu-system-x86_64 -object help | grep -q sev-snp-guest; then echo "QEMU supports sev-snp-guest"; else echo "QEMU lacks sev-snp-guest: install QEMU 9.1 or later"; exit 1; fi
