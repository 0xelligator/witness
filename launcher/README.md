# Measured launcher

The boot image whose only process is the WITNESS boundary. See the main README, sections on hardware attestation and agent wallets.

| File | Role |
|------|------|
| `init.py` | PID 1 of the guest: key and wallet born in memory, cage, receipts, SEV-SNP report |
| `agent.py` | Test agent run in the cage: tool requests, payments, escape attempts |
| `policy.json` | Measured policy: tools, cage, payee, per-payment cap, budget, payment validity |
| `build_image.py`, `build_initrd.py`, `pins.json` | Reproducible build from pinned Ubuntu packages; prints the expected measurement |
| `run_qemu.py` | Emulated run (no SEV-SNP) for development |
| `check_snp.sh`, `prepare_host.sh`, `run_qemu_snp.py`, `run_trial.sh`, `fetch_amd_certs.py` | Hardware run on a bare-metal AMD EPYC host |
| `settle.py` | Simulated facilitator: settles signed authorizations before their deadline |
| `verify_launch.py`, `reconcile.py` | Offline verdict over launch, receipts, cage and money |
| `test_launch.py`, `fixtures/emulated_run` | Checks on a real emulated run, with a simulated AMD signature |

```bash
python build_image.py . ../src out/      # needs zstd, curl; sev-snp-measure for the prediction
python run_qemu.py out/vmlinuz out/initrd.img run/
python test_launch.py
```

The image contains the SDK sources from `../src`, so the expected measurement changes with any change to them. `run_trial.sh` pins the image built from the v0.2.0 sources (initrd SHA-256 `ef18dac2…`, measurement `adb67fee…`). Rebuild and record a new prediction before a hardware run of any other version.
