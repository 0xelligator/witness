#!/bin/bash
# Stop here (and destroy the server) if any check fails: the trial cannot work on this host.
set -u
fail=0
echo "kernel: $(uname -r)"
[ "$(cat /sys/module/kvm_amd/parameters/sev_snp 2>/dev/null)" = "Y" ] && echo "OK kvm_amd sev_snp=Y" || { echo "FAIL kvm_amd sev_snp is not Y"; fail=1; }
sudo journalctl -k -b | grep -iE 'SEV-SNP enabled|SNP initialized|IOMMU SNP support' || { echo "FAIL no SNP line in kernel log"; fail=1; }
grep -m1 -i microcode /proc/cpuinfo
grep -m1 "model name" /proc/cpuinfo
exit $fail
