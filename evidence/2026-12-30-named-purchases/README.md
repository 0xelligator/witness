# Which payments belong to this mandate?

One account made five payments. A signed mandate names three purchases, with a cap of 0.10 USDC. Nothing tells the reader which payment was for what.

```sh
python -m pip install "runtime-witness @ git+https://github.com/0xelligator/witness"
python check.py
```

```
block 11  0.03 USDC  map tile, 1
block 12  0.05 USDC  not a purchase of this mandate
block 13  0.03 USDC  map tile, 2
block 15  0.02 USDC  not a purchase of this mandate
block 16  0.03 USDC  weekly report, 1
5 payments left the account, 0.16 USDC
0.09 of 0.10 USDC belong to the mandate, 0.07 do not
```

The account spent more than the cap. The mandate did not.

## How it works

Each purchase has one payment number, `sha256` of the mandate, the payer, the network, the token, the purchase and the copy. The payer signs it as the EIP-3009 nonce, and USDC writes it in a log when the payment settles. Whoever holds the mandate computes the same numbers and looks for them in the blocks. See [One purchase, one payment](../../docs/X402.md#one-purchase-one-payment).

In block 14 the second map tile was signed and sent again, with a later deadline. The token refused it.

The list of payments comes from the blocks alone, starting from `last_hash` in `trust.json`. `python check.py --without-block 2` takes the receipts of block 12 out of the file, and there is no answer.

The mandate is valid from 13:42:28 UTC, and the first block in the file is at 13:43:28, as Roberto Locatelli [pointed out](https://github.com/x402-foundation/x402/issues/3500#issuecomment-8252265529). All three of its payment numbers are used in this file, and USDC takes each number once, so an earlier block cannot add to the 0.09. It could add to the 0.07.

## What it does not show

- Why the other 0.07 left. It can be something unrelated, or an agent that went around its mandate.
- Anything about payments whose number was drawn at random.
- Delivery, other tokens, other accounts.

The chain was local and ran Circle's `FiatTokenV2_2`. We made the payments. For the same listing on real ones, see [32 payments on Base](../2026-12-29-base-32-payments/).

Computing the nonce from the purchase is not ours. Others do it to stop double payments, among them [Anchor](https://github.com/withanchor/anchor) and the clients discussed on [x402-foundation/x402#4198](https://github.com/x402-foundation/x402/issues/4198).
