# Payments with no receipt

An agent signs a receipt for each payment. Whoever holds its key can also leave one out, and every receipt that remains still verifies. `runtime_witness.evidence` compares the receipts with every USDC transfer the account made between two blocks, and names what does not match. It needs no network.

```python
from runtime_witness import evidence
file = evidence.load(open("payments.witness", "rb").read())
evidence.check(file, trust)
```

| In the result | Meaning |
|---|---|
| `missing` | a payment left the account and no receipt mentions it |
| `changed` | the amount or the payee differs, or the receipt is more than an hour from the block |
| `repeated` | the same receipt is there twice |
| `invented` | a signed receipt matches no payment |
| `unsigned` | not signed by this agent, or about another account, token or chain |

`payments` is how many payments left the account. Zero often means the wrong account or token was given.

If a block is missing, altered, or may hold a payment and was not opened, `check()` raises `ValueError`. It never answers from part of the blocks.

Try it on [32 real payments](../evidence/2026-12-29-base-32-payments/) or [in a browser](https://0xelligator.github.io/witness/make-it-disappear.html).

## How nothing gets skipped

Each block header names the one before it, so no block can be left out between the first and the last. Each header also carries a filter of the addresses in its logs, and a commitment to all its receipts. A block whose filter excludes the account stays closed. Any other block has to be opened in full, and its receipts have to match the commitment. Then every USDC `Transfer` of the account is read.

Finding every log this way is not ours. [Colibri](https://corpus-core.gitbook.io/specification-colibri-stateless/specifications/ethereum/proofs/logs-proof) specifies it as a Logs Completeness Proof, and it was proposed for [Helios](https://github.com/a16z/helios/pull/830), which closed it as outside its threat model and too slow. This is a separate implementation, set against an agent's signed receipts.

## What the reader brings

The file never vouches for itself. `trust` comes from you:

- `account`, `token`, `chain_id`, `first` and `last`, the question;
- `agent_key`, the key that signs the receipts, as an `Ed25519PublicKey`;
- `last_hash`, the hash of the last block. Ask several nodes, or an explorer.

On Base, `ethereum_root` can take the place of `last_hash`.

## Base blocks, from Ethereum

Base writes checkpoints on Ethereum. `runtime_witness.base_finality` reads one from a final Ethereum block and follows it to a Base block hash:

1. the validators' signatures give a final Ethereum block (`runtime_witness.finality`);
2. in its state, Base's factory lists the checkpoint, and the checkpoint is settled as valid, not blacklisted and not retired;
3. the checkpoint's code holds the output roots of 20 Base blocks, and an output root commits to a block hash;
4. parent links lead from there to the last block of the file.

What you still trust is a finalized beacon block hash of your choosing, two thirds of the sync committee, and Base's proof system. In December 2026 Base accepts one proof from secure hardware when nobody disproves it for five days. So a payment made today is not covered yet. Base can also pause its bridge. The check does not read that pause, so it can accept a checkpoint while Base has everything on hold.

The contract addresses and code are pinned in `BASE_MAINNET`. When Base upgrades them, the check refuses until the profile is read again.

Needs `py_ecc`: `python -m pip install ".[finality]"` in a clone of this repository.

## Limits

- One account, one token, one chain. A payment from another wallet stays out of sight.
- A file holds 64 MB unpacked and 1,000 receipts at most. Since November 2026 Base makes five blocks a second, so a file holds under three hours of it for a quiet account, and minutes for a very busy one.
- It relies on USDC writing a log for each transfer, which its public code does. On Arc, USDC is also the native coin, and a native transfer or a gas fee leaves no log at the token. No list of payments is complete there, so Arc is refused. Version 0.5.2 accepted it by mistake.
- A receipt's time only has to be within an hour of its block.
- It says nothing about delivery, or why the money moved.
- The format is a draft (`witness-evidence-draft-1`) and may change.

`tests/test_evidence.py` and `tests/test_base_finality.py` hold the attacks we tried. Send others as issues.
