# Changelog

## 0.4.0 (2026-12-14)

- MCP server (`runtime-witness-mcp`, extra `[mcp]`): any MCP client acts through a boundary. `init` creates the key, a policy, the signed envelope and the sandbox; `serve` exposes `run_command`, `fetch_url` and `pay` only when the envelope allows them, plus `budget` and `export_bundle`. No rules of its own; spending survives restarts. Works with mcp 1.x and 2.x. See `docs/MCP.md`.
- x402 payments (extra `[x402]`, tool `x402:pay`, MCP tool `pay_x402`): envelope checks before anything reaches the seller, the live offer must match what was authorized or nothing is signed, and the receipt commits to the EIP-3009 authorization, the settlement transaction and the delivered body. See `docs/X402.md`.
- `evidence/2026-12-14-x402-base-sepolia/`: a real x402 payment of 0.01 test USDC through the boundary, settled on Base Sepolia by the public facilitator; offline check of the receipt, the buyer's EIP-3009 signature and the settlement transaction. No hardware attestation in that run.
- `ActionNotExecuted`: a tool handler can say the action did not happen; the boundary signs a denial and counts nothing.
- Budgets are added as decimals: 0.01 + 0.01 + 0.01 is exactly 0.03, so micro-payments do not run out early.
- `Witness.execute_with_output()` returns what the action produced along with the receipt, and `Witness.budget_status()` reports spent, reserved and remaining budget from the ledger.
- `interop/tier3-completeness/`: test cases for aggregate (tier 3) disputes in the format of the x402 dispute-evidence work, with completeness attested by the AMD SEV-SNP report of 2026-12-13.

## 0.3.0 (2026-12-13)

- `runtime_witness.checkpoints`, experimental: observers with durable append-only state that refuse rollback and diverging histories, checkpoints signed over a verifier challenge, quorum verification over distinct pinned observers, and compact checkpoints with RFC 9162 Merkle roots and consistency proofs. Format in `docs/CHECKPOINTS.md`.
- Tests: the Merkle tree is checked against an independent RFC 9162 reference.
- Hybrid signatures, experimental: Ed25519 + ML-DSA-65 on every receipt and on the manifest, downgrade-proof when the ML-DSA key is pinned (`--expect-pq-key`). Bundles without a post-quantum key are unchanged.
- `evidence/2026-12-13-amd-sev-snp-cage-wallet/`: run of the launcher with cage and wallet on real AMD hardware; measurement predicted before the run and matched; full verdict on the genuine report (settlement log simulated).
- `reproduce.py`: every public check in one offline command.
- README: claims narrowed to what the tests show (tool output hashing, two-phase preparations, launch attestation scope, simulated settlement).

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
