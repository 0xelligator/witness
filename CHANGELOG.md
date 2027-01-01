# Changelog

## 0.5.5 (2027-01-01)

Two fixes to the budget of `x402:pay`. In both cases a mandate could spend more than its total. Neither one paid a named purchase twice.

- **A payment made just before a crash was not counted after the restart,** unless `two_phase=True` was set. The MCP server did not set it. The same happened when the receipt could not be written. Every `x402:pay` call is now written down before it runs, and its amount stays reserved until the outcome is recorded. After a crash, asking for the same named purchase again claims it. A purchase without a name stays reserved until `recover()` is called.
- **A payment that had left could be recorded as not sent, and its budget given back.** The first try of a named purchase was paid and its answer lost, the payment then ran out, and signing it again in the same call failed because the journal could not be written. The amount now stays counted.

Also fixed:

- After a receipt could not be written, on a full disk for instance, the next one skipped a number. The boundary and `verify` then refused the ledger. The budget was not affected. The start of a line left by such a write is now removed.
- Named purchases need `jsonschema`, which `[x402]` alone did not install. Each one failed after the budget was charged, with nothing sent. `[mcp,x402]`, as the documentation says, was not affected. The extra now installs it, and a payment that cannot be written down is a denial.

## 0.5.4 (2026-12-31)

Security fixes, found in an audit we ran ourselves:

- **A limit written as a text instead of a list let too much through.** `"networks": "eip155:84532"` was compared as text, and `eip155:8453` is a part of it, so a mandate meant for Base Sepolia also allowed payments on Base with real USDC, unless `assets` ruled them out. The same went for `allowed_hosts`, `allowed_commands`, and `allowed_destinations` of `payment:transfer`. Such an envelope is now refused, when it is signed and when it is loaded. Limits written as lists were not affected.
- **The boundary checks its ledger when it reads it.** Every line has to carry the boundary's own signature. Before, someone who could write to the ledger file could lower an amount and spend it again after a restart. `verify` already refused such a ledger. The boundary did not.
- **A payment for a purchase without a name stays valid for an hour at most.** The seller's `maxTimeoutSeconds` was signed as it came, so a seller could hold a payment that stayed valid for years. Named purchases already had the limit.
- **Recorded reads keep only the host of the node.** `read_chain()`, `read_authorization()` and `read_permit2()` wrote the whole address into a record made to be shared, with the API key when the address held one. If you published such a record, change that key.
- **A reply has a size and a time limit.** A seller or a node could send without end, and the agent waited or filled its memory. The body of a reply is now limited to 64 MiB and two minutes. `http:get` keeps its limit of one million bytes, and gets one of a minute.
- **The token's name is not asked of the node any more.** To tell if we signed a payment found on chain, the reader of `x402:pay` took USDC's signing domain from the node it was checking. The domain is now computed for USDC on Base, Base Sepolia and Arc testnet. For any other token the node is still asked.
- A SEV-SNP report whose chip is not in our table, Zen 5 for now, or that is too old to name its chip, skipped the check of the firmware level. It is now refused with `tcb_cannot_be_checked`, unless `tcb_policy=None`.
- `min_reported_tcb` was compared as one number, so a recent microcode could hide an old firmware. Each part is now compared.
- A wallet key file that other users can read is refused, as the boundary key already was.
- A line separator such as U+2028 inside an agent's text made `judge_phases()`, `judge_completeness()` and the launch verifier fail. They now read the ledger line by line as the verifier does.
- The test workflow could not fail when `verify.py` accepted the tampered bundle. It can now.

Also in this version:

- **What was paid can be claimed after a new price.** The payment settled, the answer was lost and the seller has since changed its price: 0.5.3 paid once but could not ask for the goods again. Asking on the terms in `earlier` now shows the seller the payment that already settled. Nothing new is signed. A seller that does not recognize the payment still delivers nothing.
- Corrected in `docs/EVIDENCE.md`: a file holds under three hours of Base for a quiet account and minutes for a very busy one, not about a day. Base went from one block every two seconds to five a second on 5 November 2026.
- Stated in `docs/X402.md`: asking for the same purchase at another price, while an earlier payment can still settle, leaves the seller with two signed payments. Only one can settle, and the seller picks.
- Stated in `evidence/2026-12-30-named-purchases/`: its blocks start one minute after the mandate, as Roberto Locatelli pointed out on x402-foundation/x402#3500. The mandate's total cannot change because of it.

## 0.5.3 (2026-12-30)

- **Fixed: Arc is now refused by the check for missing receipts.** On Arc, USDC is also the native coin and can leave an account without a log at the token. `evidence.check()` in 0.5.2 accepted Arc and Arc testnet, and could answer `every_payment_has_a_receipt` when a native transfer had no receipt. It now raises `ValueError`, and so does `balances.all_transfers()`. We found this ourselves, on blocks we built. The 32 payments we published are on Base and are not affected. `x402:pay` and `onchain.check()` still work on Arc, within the limits stated in `docs/ARC.md`.

## 0.5.2 (2026-12-30)

- **Payments with no receipt.** `runtime_witness.evidence` compares an agent's signed receipts with every USDC transfer its account made between two blocks, offline, and names what is missing, changed, repeated or invented. It refuses to answer when a block that may hold a payment is not there. See `docs/EVIDENCE.md`. Finding every log from the block filters was specified by Colibri, and proposed for Helios in a pull request that was closed (a16z/helios#830). This is a separate implementation.
- `evidence/2026-12-29-base-32-payments/`: 32 real payments on Base, reported by twzrd-sol on x402-foundation/x402#4367, with receipts we made. `docs/make-it-disappear.html` checks the same file in a browser with a second verifier, written in JavaScript. The site opens on it. The checker for sample bundles moved to `docs/check.html`.
- **A Base block hash from Ethereum.** `runtime_witness.base_finality` follows a Base checkpoint from a final Ethereum block to a Base block hash. `runtime_witness.finality` gets that Ethereum block from the sync committee's signatures. Extra `[finality]`.
- **One purchase, one payment.** An envelope can name its purchases. The EIP-3009 nonce is then computed from the purchase, and the token refuses a second payment. See `docs/X402.md`.
- `runtime_witness.balances` shows money that left without a receipt from two proved balances. `runtime_witness.closure_proof` closes an authorization from a storage proof instead of a node's answer, as Roberto Locatelli suggested on x402-foundation/wg-tax#10.
- `x402:pay`: an amount with more than six decimals, an impossible port, a space in the URL or a malformed payee is denied before anyone is contacted. An offer that cannot be read costs nothing. Before, some of these were recorded as allowed and counted against the budget, although no payment had left.
- `onchain.check()` also refuses a receipt set when USDC left the payer by a plain transfer or by Permit2, and when the amount in a receipt differs from the one signed. `onchain.judge_budget()` compares what left the account with a cap. A chain read about another payer, token or chain is refused without naming payments, the case of an address no longer matters, and `onchain.read_chain()` refuses a node of another chain.
- `runtime_witness.closure_permit2` closes x402 `exact` payments signed for Permit2. The deadline is inclusive, and a set nonce bit is never read as a payment: another permit or a cancellation can set it. The boundary was raised by XFuel-Lab on [x402-foundation/wg-tax#10](https://github.com/x402-foundation/wg-tax/issues/10). Local chain only so far.
- `closure.close()` names its method and the comparison it applied.
- `runtime_witness.closure` says when an EIP-3009 authorization with no settlement can be closed. It reads `authorizationState` at the node's finalized block and returns `open`, `expired_unused`, `cancelled`, `used` or `could_not_be_checked`. A failed or partial read never closes an entry. The conditions were raised by minikwave on [x402-foundation/wg-tax#10](https://github.com/x402-foundation/wg-tax/issues/10). Checked on a local chain against the source of `FiatTokenV2_2`, then on Base Sepolia and Arc testnet: `evidence/2026-12-23-closure-public-networks/`. The authorization left unsettled in run 3 of v0.5.0 is now `expired_unused`. A real cancellation has only been checked locally.
- USDC on Arc and Arc testnet: `x402:pay` accepts both networks, and `onchain.check()` handles the system log Arc adds between the two token logs. See `docs/ARC.md`.
- `examples/arc_testnet_payment.py` settles through Circle's Facilitator Service: a budget for two purchases, three attempts, then a check of the signed records against the chain.
- `evidence/2026-12-22-arc-testnet/`: two settled payments of 0.01 test USDC and one refusal, checked offline. The seller is simulated.
- The boundary refuses a payment whose currency differs from the signed budget. `x402:pay` now needs a policy with `"currency": "USDC"`, `max_per_action` and `max_total`. The older `max_*_eur` names still mean EUR.

## 0.5.1 and 0.5.0 (2026-12-15)

Evidence releases. The package stayed at 0.4.2.

- 0.5.0: three x402 runs on Base Sepolia, each launched under AMD SEV-SNP. Two settled. Settlement of the third was withheld on purpose.
- 0.5.1: a fourth run, bound to a challenge from an external developer.

## 0.4.2 (2026-12-14)

- Check x402 `exact` receipts against settlement logs. `runtime_witness.onchain` matches each reported settlement by EIP-3009 nonce and checks the payee and amount. A missing receipt or a gap in the read returns `could_not_be_checked`. A match covers only the logs the node returned. [XFuel-Lab proposed this check](https://github.com/x402-foundation/x402/issues/3500#issuecomment-7701519022).
- Replay the Base Sepolia example offline with and without the receipt. The recorded read covers 636 pages with no reported failures. The payment had no hardware attestation.
- Apply the SNP firmware thresholds in [AMD-SB-3059](https://www.amd.com/en/resources/product-security/bulletin/AMD-SB-3059.html). The minimum is `0x1E` for Genoa, Bergamo and Siena and `0x1F` for Milan.

## 0.4.1 (2026-12-14)

- `hwattest.verify_report()` checks the platform firmware: the reported SNP firmware level is compared with the minimum that AMD-SB-3037 (2026) sets for the chip family read from the report (Milan, Genoa, Bergamo, Siena), and a lower level is refused with `tcb_below_amd_advisory`. Other chips are reported as not checked. `tcb_policy=None` replays older evidence and still reports the level. The result has a new `firmware` field.
- `launcher/verify_launch.py` takes `--tcb-policy=none` for the same purpose.
- The SEV-SNP evidence of 2026-12-12 and 2026-12-13 was produced on SNP firmware 0x17, below the 0x1D minimum for that chip. Its checks now say so and show that the reports are refused once the minimum is enforced. The reports are genuine; the platform was out of date.
- README: threat model for attested runs (physical access, unfixed flaws and AMD key compromise are outside it), and a plain statement that no third party has reproduced the hardware evidence yet, with a first step that needs no hardware.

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
