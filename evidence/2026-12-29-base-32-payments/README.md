# 32 payments on Base, and the one with no receipt

On 24 November 2026 an account made 32 USDC payments on Base in under two minutes, 0.056 USDC in total. Their author, twzrd-sol, listed the transactions on [x402-foundation/x402#4367](https://github.com/x402-foundation/x402/issues/4367#issuecomment-7144909920). We had no part in them.

`payments.witness` holds the 571 Base blocks around those payments and one signed receipt for each. **The payments are real. We made the receipts**, with a demo key published in `trust.json`, because the originals are not ours to have. The check finds the payments in the blocks alone.

```sh
python -m pip install "runtime-witness[finality] @ git+https://github.com/0xelligator/witness"
python check.py
python check.py --hide 21
python check.py --from-ethereum
```

The second command hides a receipt and gets it named:

```
571 blocks, 33 opened, 32 payments, 31 receipts
No receipt: 0.005 USDC to 0x589a2314a2e05f45e40c4823da3ba58d421db3d8, 24 November 2026, 12:20:54 UTC, block 61662395
the_receipts_do_not_match
```

The [page](https://0xelligator.github.io/witness/make-it-disappear.html) does the same in a browser, with a verifier written separately in JavaScript.

## What you have to trust

By default, one line: the hash of Base block 61662540 in `trust.json`. Ask any node or explorer for it.

With `--from-ethereum`, that hash is worked out. 505 of the 512 validators in Ethereum's sync committee signed a final block on 29 December 2026. That block holds a Base checkpoint, settled as valid by Base's own contracts, which leads to our block. What is left to trust is the Ethereum starting point (`root` in `ethereum.json.gz`), two thirds of that committee, and Base's proof system. For this checkpoint, that was one proof from secure hardware that nobody disproved in five days. See [docs/EVIDENCE.md](../../docs/EVIDENCE.md).

## What it does not show

Payments from another account, in another token or on another chain. Why the money moved. Whether what was bought was any good.
