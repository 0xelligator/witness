# Changelog

## 0.2.0

- Two-phase receipts (`two_phase=True`): a signed `prepare` before the tool runs, an `execute` after, linked by an `op_id` chosen by the boundary. Budget reserved while an operation is open. `orphans()`, `recover()` with `asserted_by: operator`, and `judge_phases()`, which flags orphans anywhere in the chain.
- Measured confinement: `record_confinement()` signs raw facts about the agent's cage measured from outside; `judge_completeness()` recomputes the verdict.
- `hwattest`: offline AMD SEV-SNP report verification (VCEK chain to a pinned AMD root, measurement, debug policy, VMPL, binding of challenge, receipt key, ledger, policy, wallet and chain head).
- `launcher/`: measured boot image with the cage built inside it, reproducible from pinned Ubuntu packages, and a full verifier over launch, receipts, cage and money.
- `evidence/2026-12-12-amd-sev-snp/`: two runs on real AMD hardware, measurements predicted before the run.
- Ledger lock: Windows support through `msvcrt` (retries only on contention, raises any other error, releases only after a successful lock). A malformed ledger line is now a clean refusal.
- Agent wallets, experimental.

## 0.1.0

First release.
