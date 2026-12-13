#!/bin/bash
# Hardware trial of image E (cage, wallet born in the launch, payment deadlines, chain head bound in the report).
# Inputs come from build_image.py (pinned public Ubuntu packages). Run check_snp.sh and prepare_host.sh first.
set -euo pipefail
cd "$(dirname "$0")"
command -v zstd >/dev/null || sudo apt-get install -y -q zstd
zstd -q -d -f initrd.img.zst -o initrd.img
echo "ef18dac2cda5b3054046b9064f78ce183da8aba2820745037bb7a10ccdd74d29  initrd.img" | sha256sum -c
echo "2d8ebdf48f7f3832462642052ef0dccf5c846b98ba523dc122679f527bd7b83c  OVMF.amdsev.fd" | sha256sum -c
echo "cee36e261749483e951c8229eb1aeeb768af6c28f493421a52b3916885ce913f  vmlinuz" | sha256sum -c
Q="$(command -v qemu-system-x86_64)"
sudo python3 run_qemu_snp.py "$Q" vmlinuz initrd.img OVMF.amdsev.fd evidence
P=$(grep -m1 "model name" /proc/cpuinfo | grep -q " 7[0-9][0-9]3" && echo Milan || echo Genoa); echo "AMD product: $P"
sudo python3 fetch_amd_certs.py evidence $P
sudo chown -R "$USER" evidence
tar czf "$HOME/evidence.tgz" evidence
echo "evidence ready: ~/evidence.tgz"
