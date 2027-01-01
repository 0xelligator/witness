![Elligator, Exhibit 001, WITNESS. Check a signed receipt.](assets/witness-banner.jpg)

# WITNESS

**Find the payment your AI agent didn't report.**

An agent signs a receipt for each thing it buys. A signature shows who wrote a receipt. It cannot show the one nobody handed over.

WITNESS compares those receipts with every USDC transfer the account made, read from the blocks themselves. A receipt that is missing, changed or made up gets named. It runs offline.

**[Hide a receipt and see](https://0xelligator.github.io/witness/)** · [How it works](docs/EVIDENCE.md) · [Check a sample bundle](https://0xelligator.github.io/witness/check.html) · [MCP quickstart](#mcp-quickstart) · [Contact](#contact--security)

```sh
git clone https://github.com/0xelligator/witness
cd witness
python -m pip install ".[finality]"
python evidence/2026-12-29-base-32-payments/check.py --hide 21
```

```
571 blocks, 33 opened, 32 payments, 31 receipts
No receipt: 0.005 USDC to 0x589a2314a2e05f45e40c4823da3ba58d421db3d8, 24 November 2026, 12:20:54 UTC, block 61662395
the_receipts_do_not_match
```

The 32 payments are real and public. We made the receipts for this test.

## New in 0.5.2

- **Every payment, or no answer.** If a block that may hold a payment is not in the file, the check refuses.
- **No Base node to believe.** For blocks a few days old, `--from-ethereum` works out the Base block hash from the signatures of Ethereum's validators. [What that rests on](docs/EVIDENCE.md#base-blocks-from-ethereum).
- **One purchase, one payment.** Name the purchases in the signed budget, and an agent that lost an answer cannot pay for the same thing twice. [How](docs/X402.md#one-purchase-one-payment).

It covers one account, one token and one chain at a time. It cannot show whether what was bought was delivered.

A contributor replayed our Base Sepolia evidence and [confirmed the transfer of 0.01 test USDC](https://github.com/x402-foundation/x402/issues/3500#issuecomment-7760901930) through their own RPC endpoint. Independent reproduction of the hardware setup remains open.

Experimental and unaudited. [Read the limits](#limits).

## USDC on Arc testnet

On 2026-12-22 an agent with a signed budget of 0.02 USDC tried three purchases of 0.01 USDC on Arc testnet.

| Attempt | Decision | Settlement |
|---|---|---|
| 1 | allowed | [`0x6b33020d…39a4`](https://explorer.testnet.arc.io/tx/0x6b33020dc97c46844eebd2eb21995f318b72446474730289a03d46b59cbd39a4) |
| 2 | allowed | [`0x6046df5e…4fa2`](https://explorer.testnet.arc.io/tx/0x6046df5ea1a346899099e8534dbed7fd4be0bb141ad479e5d2df1b8cf9754fa2) |
| 3 | refused, total budget exceeded | none |

Both payments settled through Circle's Facilitator Service. All three decisions are in signed receipts, and both
settlements match a receipt by payment nonce. Check the recorded evidence offline, without a wallet:

```sh
git clone https://github.com/0xelligator/witness
cd witness
python -m pip install .
python evidence/2026-12-22-arc-testnet/check.py
```

To make your own payments with test USDC, follow [the Arc guide](docs/ARC.md). The seller in this run is a local
simulation, the maintainer ran it, and Arc mainnet is untested.

## MCP quickstart

With Python 3.10 or later and Git installed, run this in a fresh virtual environment.

```sh
python -m pip install "runtime-witness[mcp] @ git+https://github.com/0xelligator/witness"
runtime-witness-mcp init
```

For clients that use `mcpServers`, add this entry. Use the full path to the executable if the client runs outside your environment.

```json
{"mcpServers":{"witness":{"command":"runtime-witness-mcp","args":["serve"]}}}
```

Ask the agent to call `budget` first. Review `~/.witness/policy.json` before allowing commands or payments. Keep the signing key out of the agent's reach. See [MCP setup and isolation](docs/MCP.md) and [x402 payments](docs/X402.md).

## Check a receipt

The [browser verifier](https://0xelligator.github.io/witness/check.html) includes two copies of a seven-receipt bundle. One amount changed after signing. Try both, then replay an external challenge. Files stay in your browser. To work offline, save [check.html](docs/check.html) using GitHub's raw download button and open it locally.

## x402 payment evidence

A signed payment authorization can exist before money moves. To check settlement, WITNESS looks for matching token events in the recorded blocks.

### Replay three x402 runs

[Download the v0.5.0 replay](https://github.com/0xelligator/witness/releases/download/v0.5.0/WITNESS-v0.5.0-replay.zip). Extract it and open WITNESS-replay. With Python 3.13 and cryptography installed (setup in requirements.txt), verify all three runs offline in one command.

```sh
python -B check.py
```

Two AMD SEV-SNP launches each produced a signed receipt matching a 0.01 test USDC settlement on Base Sepolia. The third launch also verified, but receipt 3 had no match in blocks 72099604 to 72099958. The snapshot ended 94 seconds before expiry. The verdict was `not_established`. At that cutoff the authorization was `unsettled_pending_expiry`. Later settlement was possible. All six swapped challenges failed. Rechecked on 23 December 2026, that authorization had [expired without being used](evidence/2026-12-23-closure-public-networks/).

One host, one operator, local seller. The verifier checks launch and recorded RPC data. It trusts the guest kernel and cannot establish RPC completeness, delivery or independent reproduction. The first three challenges came from the operator. See pins.json for transaction hashes and the archive README for the full limits.

ZIP SHA-256 `1e7ee1d0eccc54b64c0b628953a307977f977155103620ca7c29d97caf703d21`

### External challenge (v0.5.1)

A fourth run used a public 32-byte challenge supplied by an external developer. [imokokok replayed the bundle and independently confirmed the settlement](https://github.com/x402-foundation/x402/issues/3500#issuecomment-7760901930) through their own Base Sepolia RPC. The SEV-SNP run itself has yet to be reproduced independently.

[Challenge](https://github.com/x402-foundation/x402/issues/3500#issuecomment-7742902699) / [Published evidence](https://github.com/x402-foundation/x402/issues/3500#issuecomment-7744565015) / [v0.5.1 ZIP and SHA-256](https://github.com/0xelligator/witness/releases/tag/v0.5.1)

## How it works

The agent sends a request to a separate process called the boundary. The boundary checks the signed policy and records its decision. If it runs a tool, it hashes the output it receives. Each signed receipt links to the previous one.

<p align="center"><img src="assets/architecture.svg" alt="Agent sends an intent to the boundary, which checks it, runs the tool, signs the result into the ledger; bundles are verified offline" width="100%"></p>

### What a receipt proves

Each `rwr-1` receipt says which envelope authorized the action, what was requested, whether the boundary allowed or denied it, and `result_hash = sha256(actual_output)`. The boundary computes that hash after running the tool. The agent never supplies it.

Denials are receipts too. An agent that tries `rm -rf /` leaves a signed record of the attempt.

If the boundary has no way to execute a tool, it refuses. It never signs an action it did not run, and it never runs an action it cannot sign: the whole intent is checked and canonicalized before anything executes.

### Try to break this

Clone the repo and run the verifier on the three bundles in `examples/`. No network needed.

<p align="center"><img src="assets/demo.svg" alt="verify.py accepts the valid bundle and rejects the tampered and forged ones" width="100%"></p>

The example boundary key has this fingerprint:

```
sha256:afecf7f90ce95f92e73a02d2bd02efbd5da7c3068269f7573b482ce3ec41bbe5
```

In real use you get the fingerprint out of band (a signed release, a DNS record, a contract). A bundle cannot vouch for its own key, which is why the verifier refuses to say OK without one.

```bash
python -m venv .venv && source .venv/bin/activate
pip install cryptography

FP=sha256:afecf7f90ce95f92e73a02d2bd02efbd5da7c3068269f7573b482ce3ec41bbe5

python verify.py examples/bundle/ --expect-key $FP
# exit 0, seven receipts: four denials and a revocation

python verify.py examples/bundle-tampered/ --expect-key $FP
# exit 1, one amount edited after signing

python verify.py examples/bundle-forged/ --expect-key $FP
# exit 1, history rewritten and re-signed with another key

python verify.py examples/bundle-forged/
# exit 3, without a pinned key a forgery looks consistent
```

Open an issue if you manage any of these.

1. Produce a bundle that exits 0 against the fingerprint above and contains a receipt the boundary never signed.
2. Remove, reorder, replay or truncate receipts, or drop a revocation, and still exit 0.
3. Delegate A to B to C so that C ends up with a host, command or budget that B doesn't hold.
4. Get the boundary to sign `decision: "allowed"` for an action it didn't run, or with a `result_hash` that isn't the hash of the real output.

### Reproduce everything

```bash
pip install -e ".[dev]"
python reproduce.py
```

One command runs the in-repository checks offline: the example bundles, the AMD SEV-SNP evidence, the x402 test-network payment, the full verdict on an emulated launch, and the test suite. Each line says what kind of evidence it rests on (real hardware, emulation with a simulated AMD signature, or unit tests).

### Two-phase receipts

With `two_phase=True` the boundary signs a `prepare` receipt before the tool runs and an `execute` receipt after, linked by an `op_id` the boundary chooses. A crash in between leaves a signed preparation with no result instead of a silent gap. The preparation is not proof that the effect occurred: a crash can leave an unresolved operation even when an external effect happened. While an operation is open its amount stays reserved, so a restart cannot spend it twice. Payments through `x402:pay` always work this way.

`orphans()` lists open operations. `recover(op_id, "released" | "charged", note)` closes one with a receipt marked `asserted_by: operator`: the verifier reports it as the operator's word, not as proof. `judge_phases()` re-derives every pairing from signed fields only and flags an execute without a prepare, a duplicate execute, a recovery after an execute, and an orphan in the middle of the chain, not only at its end.

### Measured confinement

A receipt proves what went through the boundary. It does not prove that nothing went around it. `record_confinement()` measures the agent's cage from outside, through `/proc`: its namespaces (user, net, mount, pid, ipc, uts), network interfaces, mounts and their devices, open descriptors, process group and session, and the hash of the agent program. Only raw facts are signed. `judge_completeness()` recomputes the verdict, `complete_relative_to_measured_cage`, and names what failed otherwise (a shared network namespace, a host device mounted writable, a shared session through which signals reach the boundary).

On its own this is still the operator's measurement. The next section removes that.

### Hardware attestation (AMD SEV-SNP)

`launcher/` builds a small boot image whose initial process is the boundary; it launches the confined agent itself. It has no shell, no login and no network device. At start it creates the receipt key in memory, builds the agent's cage itself, measures it before and after the agent's actions, then asks the AMD Secure Processor for a report whose `REPORT_DATA` binds a challenge chosen by the verifier, the receipt key, the ledger id, the policy hash, and the head and length of the receipt chain.

The image is booted with measured direct boot, so the launch measurement covers the firmware, the kernel, the command line and the image. `launcher/build_image.py` rebuilds the image from Ubuntu packages pinned by SHA-256 (`launcher/pins.json`) and prints the expected measurement. Two builds give the same bytes. Anyone can compute the measurement without trusting us or the host.

`hwattest.verify_report()` checks, offline: the report signature against a VCEK chained to an AMD root pinned by fingerprint, the measurement, debug disabled, the requesting VMPL, the binding, and the platform firmware. A genuine report can come from a host that lacks AMD's SEV fixes, so by default a reported SNP firmware level below the minimum in AMD-SB-3059 for that chip family is refused (`tcb_below_amd_advisory`). So is a report whose chip that table does not list, Zen 5 for now, or that is too old to name its chip (`tcb_cannot_be_checked`). `tcb_policy=None` skips this check. The verifier needs no network and accepts the receipt key only if the report binds it. The report binds the launch and the stated evidence, not every instruction executed afterwards.

### Evidence from real hardware

`evidence/2026-12-12-amd-sev-snp/` holds two runs on an AMD EPYC 8024P (bare metal, Linux 7.0 host, QEMU 10.2.1). The measurements were predicted from files before the run. Both matched to the byte.

```bash
pip install -e .
python evidence/2026-12-12-amd-sev-snp/check.py
# 7/7: both reports genuine and as predicted; image B judged as A refused,
# stale challenge refused, unpinned AMD root refused, B's receipts with A's report refused,
# and both reports refused once the AMD firmware minimum is enforced (see below)
```

`evidence/2026-12-13-amd-sev-snp-cage-wallet/` holds a run of the current launcher image on the same chip model: the agent in its cage, the wallet born in the launch, payment deadlines, and the receipt chain head bound in the report. The image was rebuilt from pinned public packages and its measurement predicted before the run; they matched to the byte.

```bash
python evidence/2026-12-13-amd-sev-snp-cage-wallet/check.py
# 12/12: full verdict agent_spending_fully_accounted on the real report (4 of 5 spent; over-budget,
# forbidden payee and oversize payments never signed; six escape attempts blocked), ten altered inputs refused,
# and the report refused once the AMD firmware minimum is enforced
```

The settlement log of that run is simulated: no real money moved. The pinned root is AMD's ARK-Genoa. The same certificate is published by google/go-sev-guest (`verify/trust/ask_ark_genoa.pem`). These two runs predate the reproducible build: their images cannot be rebuilt from this repository, only verified against the measurements recorded before the run.

All three reports record SNP firmware `0x17`. The default check rejects them because [AMD-SB-3059](https://www.amd.com/en/resources/product-security/bulletin/AMD-SB-3059.html) sets the threshold at `0x1E` for this chip family. The examples also replay the reports with that check disabled. The SNP firmware level alone cannot establish that the host has all BIOS fixes.

`evidence/2026-12-14-x402-base-sepolia/` is a real payment on a test network: an agent bought a resource for 0.01 test USDC through the boundary (`x402:pay`), and the public x402 facilitator settled it on Base Sepolia ([transaction](https://sepolia.basescan.org/tx/0x84a6b01510009b047ade90ece67bc3a39fed1b1857847dc3dcd0c7aefb593798)). The receipt commits to the buyer's signed EIP-3009 authorization and to the settlement transaction.

```bash
python evidence/2026-12-14-x402-base-sepolia/check.py
python evidence/2026-12-14-x402-base-sepolia/check_onchain.py
# 8/8 offline; then look the transaction up on the explorer
```

The second check matches the payment to its receipt in the [recorded logs](docs/X402.md#checking-a-receipt-set-against-the-chain). It repeats the check without the receipt and expects `could_not_be_checked`.

That run used an ordinary Windows machine, with no hardware attestation. On 2026-12-15 the maintainer combined SEV-SNP launch attestation with two x402 payments on Base Sepolia and a third run with settlement withheld. See [results and limits](#replay-three-x402-runs).

### Agent wallets (experimental)

The launcher can also create a wallet key inside the attested image. Only the boundary's payment executor can use it, and the report binds the wallet address. Each payment is signed between a `prepare` and an `execute` receipt, carries its receipt reference in the memo and a `valid_before` deadline, and leaves the image only as a signed authorization for a facilitator to settle.

`launcher/verify_launch.py` then gives one verdict over four things: the launch, the receipts, the cage, and the money. Every transfer out of the wallet on the public log must match a receipt, and every receipted payment must be on the log, still pending before its deadline, or expired with no money moved. A ledger with its tail cut off no longer matches the report.

```bash
python launcher/test_launch.py
# 12/12 on a real emulated run; the AMD signature is simulated there, see Limits
```

The same verdict on real hardware is in the evidence above.

The settlement log here is a local simulation. For that log and the declared wallet, the verifier reconciles the recorded transfers with the receipts; it does not establish the completeness of an arbitrary external payment rail. A plain reconciliation between a ledger and receipts gives the same money verdicts; what WITNESS adds is that the key, the cage and the receipts are bound to one attested launch.

### Independent checkpoints (experimental)

A bundle cannot prove it is the latest export of its ledger, and an operator who controls the only copy can cut its tail or keep two histories. `runtime_witness.checkpoints` adds observers. Each observer verifies the full bundle against the pinned boundary key and ledger id, keeps the last state it accepted in a durable SQLite transaction, refuses a shorter or diverging history, and only then signs a checkpoint bound to a challenge chosen by the verifier.

`verify_quorum()` counts valid signatures from distinct pinned observers on the same checkpoint. With four observers and at most one faulty, two quorums of three overlap on an honest observer, so two incompatible histories cannot both reach the threshold from an agreed prefix.

Compact checkpoints add the RFC 9162 Merkle root of the exact receipt lines. `verify_compact_successor()` checks that a later checkpoint extends a trusted earlier one with a consistency proof of a few hashes (416 bytes from 7,500 to 10,000 receipts), without the receipts. The tests check the tree against an independent implementation of RFC 9162 for every size up to 69 and every prefix up to 128.

Cosigned checkpoints and Merkle consistency proofs are not new; certificate transparency logs use both. What this adds is the binding to WITNESS ledgers. The format is in `docs/CHECKPOINTS.md`. Observers run by one administrator prove nothing about that administrator.

### Post-quantum hybrid signatures (experimental)

Receipts are meant to serve as evidence for years. Ed25519 will not survive a large quantum computer, and the timeline remains uncertain. With `pq_signing_key=MLDSA65PrivateKey.generate()` (cryptography 48 or later), the boundary signs every receipt and the manifest twice: Ed25519 and ML-DSA-65 (FIPS 204). The ML-DSA key fingerprint is written inside every signed body, so stripping the post-quantum signatures also breaks the Ed25519 ones, and an attacker who holds only the Ed25519 key cannot edit a hybrid bundle.

```bash
python verify.py bundle/ --expect-key sha256:<ed25519> --expect-pq-key sha256:<ml-dsa-65>
```

Pin the ML-DSA key too: an attacker with the Ed25519 key alone could rewrite the bundle as a classic, Ed25519-only one, and only the `--expect-pq-key` pin refuses that downgrade. ML-DSA signatures add about 4.4 KB per receipt. ML-DSA rests on lattices; a hash-based SLH-DSA variant, with a wider safety margin and larger signatures, is planned. The AMD report signature (ECDSA P-384) is AMD's choice and out of our hands.

## Limits

### Threat model

The agent is untrusted and controls every field of its intent. Anyone can edit a bundle after export. The boundary host and its signing key are trusted.

The boundary holds the signing key, so it has to run as a separate process under its own OS user, in a container or on another host. `chmod 0600` on the key file is not enough if the agent runs under the same user, because then it can read the key and sign whatever it wants. The boundary refuses a key file that other users can read, and refuses to start if its ledger, key or envelope file sits inside the sandbox.

Envelopes are checked when the boundary loads them: signature, `authority_ref`, every delegation link and every narrowing rule. An edited envelope file is rejected.

Delegation can only narrow. For A to B to C, the scopes of C must be a subset of B's and B's a subset of A's, and the same goes for budgets. Every spend is charged to the whole ancestry, so two children of A can't spend more than A together. For tools whose constraints WITNESS doesn't understand, a child must copy the parent's constraints exactly, and the boundary refuses to run a tool whose constraints nothing can check.

State lives in the signed ledger, not in memory. Revocations are receipts, and spend is recomputed from allowed receipts, so a restart changes nothing and several boundaries can share one ledger behind a file lock. Each receipt lists its full authority chain, and the verifier fails any allowed receipt dated after the revocation of any envelope in that chain.

The manifest is signed and commits to the exact bytes of `chain.jsonl`, the receipt count, the chain head and the ledger id. Duplicate JSON keys and non-canonical base64 are rejected.

Hashing uses RFC 8785 canonical JSON, so another implementation in another language gets the same bytes.

Under SEV-SNP, the hardware root of trust replaces trust in the host. The guarantee holds against the agent and against a host operator acting through software, on a platform whose firmware meets AMD's current minimum. It does not hold against someone with physical access to the server or control of its boot firmware (BadRAM, CVE-2024-21944, works through the memory modules' metadata; AMD's fix is a firmware update), against flaws AMD has not fixed yet, or against a compromise of AMD's signing keys. The security of an attested run is capped by SEV-SNP and by the guest kernel.

### Operational limits

WITNESS records what passes through the boundary. It is not a sandbox. Allowing `python` in an envelope allows arbitrary code with the boundary's privileges. Commands run with the boundary's own privileges. Arguments may be plain words, options, or whole relative paths inside the sandbox; any path hidden inside a larger argument (`-o/x`, `of=/x`, `--out=../x`) is refused, and so is a sandbox containing symlinks that point outside. A command that interprets its arguments in other ways (a script, a query language) is outside that check, so prefer read-only commands, and run the boundary in a container if you allow writes.

If an allowed command can create symlinks (`ln`, `cp -s`, `tar`), an agent can plant one that points outside the sandbox. The boundary then refuses every bash call until an operator removes it: safe, but a denial of service. Options that read a list of paths from a file (`--files0-from`, `tar -T`) and `host:path` arguments are not inspected either.

`payment:transfer` requires `params.amount` to equal `amount_eur`, so the budget counts what the handler really moves. A custom tool that moves money needs a validator that ties its parameters to `amount_eur` in the same way.

Intents and handler outputs are limited to 32 levels of nesting and 64 KB, so that anything accepted can always be signed.

A receipt proves the boundary saw a given output. It can't prove the outside world behaved honestly, for example that a remote API told the truth.

A bundle can't prove it is the latest export of its ledger. If freshness matters, publish the head hash somewhere you control. Inside an attested launch, the report binds the head at the time of the report; an agent that runs for a long time needs a report per checkpoint.

SEV-SNP limits. At VMPL0 the guest kernel holds the keys: an agent that exploits a kernel bug escapes the cage and the guarantee. The report attests the launch, not every instruction afterwards. Side channels and physical attacks on SEV-SNP are out of scope. SEV-SNP has a record of published vulnerabilities; the firmware check only covers the ones AMD has fixed and listed in the bulletin pinned in `hwattest.py`, which has to be updated when AMD publishes a new one. Many rented EPYC servers have SEV disabled in firmware; check `launcher/check_snp.sh` before anything else.

The emulated wallet test uses a simulated AMD signature. The hardware run of 2026-12-13 uses a genuine report, but its settlement log is simulated. The x402 run of 2026-12-14 settled for real on a test network, without hardware attestation. The earlier hardware demonstration was below the SNP minimum used in the December 15 tests. Independent reproduction remains open. Until someone else does, these are demonstrations produced by the maintainer, not independent evidence. The cheapest independent step needs no AMD hardware: check out commit `daf478d` (v0.2.0), rebuild the image with `launcher/build_image.py` from the pinned packages, and compare the initrd hash and the predicted measurement with `evidence/2026-12-13-amd-sev-snp-cage-wallet/PREDICTION.txt`. Reports from other hosts are welcome as issues.

One ledger should serve one root authority. Budgets are only shared between boundaries writing to the same ledger.

If the boundary key leaks, everything it signed afterwards is worthless. Rotate it and pin the new fingerprint.

<p align="center">
<a href="LICENSE"><img alt="license" src="https://img.shields.io/badge/license-Apache%202.0-000?style=flat-square"></a>
<img alt="python" src="https://img.shields.io/badge/python-3.10%2B-000?style=flat-square">
<a href="https://github.com/0xelligator/witness/actions/workflows/tests.yml"><img alt="tests" src="https://img.shields.io/github/actions/workflow/status/0xelligator/witness/tests.yml?style=flat-square&label=tests&color=000"></a>
<img alt="dependencies" src="https://img.shields.io/badge/dependencies-1-000?style=flat-square">
</p>

## Reference

### SDK

```bash
pip install -e ".[dev]"
pytest
```

```python
from runtime_witness import Witness, WitnessDeniedError

witness = Witness(
    envelope_path="/etc/witness/authority.json",        # written by AuthorityEnvelope.save()
    signing_key_path="/etc/witness/boundary_key.pem",   # chmod 600, witness user only
    issuer_key=principal_public_key,                    # who signs envelopes (defaults to the boundary key)
    ledger_path="/var/lib/witness/chain.jsonl",
    sandbox_dir="/srv/witness/sandbox",
    tool_handlers={"payment:transfer": send_payment},   # anything that isn't bash or http
    tool_validators={"deploy": check_deploy_target},    # enforce your own constraint keys
)

try:
    receipt = witness.execute(tool="bash", params={"command": "ls -la"})
except WitnessDeniedError as exc:
    print("denied, receipt", exc.receipt_hash)

witness.export_bundle("bundle/")
```

`bash` runs real commands with `subprocess`, no shell, inside `sandbox_dir`. `http_request` makes real HTTPS calls to allowed hosts on port 443, never follows redirects, and refuses URLs with userinfo or backslashes. Any other tool needs a handler, and whatever the handler returns (or the exception it raises) is what gets hashed. `payment:transfer` has a built-in check for `allowed_destinations` and `max_amount`, and requires `params.amount == amount_eur`. Commands get no stdin and a `PATH` stripped of relative entries and of anything inside the sandbox.

### Verifier exit codes

`runtime-witness verify <bundle_dir> --expect-key <fingerprint>` and `python verify.py` behave the same.

| Code | Meaning |
|------|---------|
| 0 | Intact, every signature valid, signed by the expected key, nothing allowed after a revocation |
| 1 | Tampering, forgery, reordering, truncation, bad signature, wrong key or post-revocation action |
| 2 | Malformed bundle or unsupported version |
| 3 | Consistent, but no key was pinned. Treat it as unverified |

Add `--expect-ledger <id>` to refuse a bundle exported from any other ledger.

`verify.py` at the root is a byte-for-byte copy of `src/runtime_witness/verifier.py` (a test enforces it), so you can read the whole verifier in one sitting before trusting it.

### Roadmap

**v0.2.** Two-phase receipts with reservations and orphan detection. Measured confinement. Offline SEV-SNP verification. A reproducible measured launcher with the cage inside the attested image. Evidence from real hardware. Agent wallets, experimental.

**v0.3.** Independent checkpoints: observer cosignatures, quorums, compact Merkle consistency proofs. Hybrid Ed25519 + ML-DSA-65 signatures. One-command reproduction. A hardware run of the launcher with cage and wallet.

**v0.4.** An MCP server, so any MCP agent goes through a boundary without code changes. Payments to x402 sellers, with a real settlement on Base Sepolia. Tier 3 dispute test cases with hardware-attested completeness.

**v0.5.** x402 payments from an attested launch, one of them bound to an external developer's challenge. USDC on Arc testnet. Closing an authorization that never settled. Payments with no receipt, found from the blocks. One purchase, one payment.

**Next, not implemented.** A reproduction by a third party. The boundary above the guest kernel, at VMPL0 through an SVSM, so a kernel exploit cannot reach the keys. Reports at checkpoints for long runs. Observers run by independent parties. An SLH-DSA variant of the hybrid signatures. `SPEC.md` with test vectors.

**v1.0.** Proof of bounded agency: a bundle that shows not only what the agent did but that it could not have done anything else. v0.2 is a first version of it, relative to a measured cage and with the guest kernel trusted.

### Colophon

WITNESS is exhibit 001 of a series. The square on the banner is not a drawing: it is the 256 bits of `sha256("0xelligator/witness")` laid out on a 16 by 16 grid, one black cell per 1. Recompute it if you like.

`assets/demo.svg` is generated from real runs of `verify.py` by `scripts/make_demo.py`.

### License

Copyright 2026 witness-protocol contributors

[Apache License 2.0](LICENSE)

## Contact & Security

For integration questions or a fresh challenge, email [mr.elligator@proton.me](mailto:mr.elligator@proton.me). Use 32 random bytes encoded as 64 hexadecimal characters. Send only a public challenge. Never send keys or credentials.

For security reports, follow [SECURITY.md](SECURITY.md).
