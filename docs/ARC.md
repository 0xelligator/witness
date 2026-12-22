# Paying in USDC on Arc

Arc is Circle's network. Its USDC accepts the same signed authorization (EIP-3009) as Base, with the domain
`USDC` / `2`, so `x402:pay` works there without a new rail. The scope names the network and the token:

| | Arc testnet |
|---|---|
| network | `eip155:5042002` |
| asset | `0x3600000000000000000000000000000000000000` |

## The chain check

Arc logs each USDC movement twice: once at the token, once from a system address (EIP-7708).
[Its reference](https://docs.arc.io/arc/references/usdc-system-events) does not give the order for a signed
authorization. `onchain.check()` therefore accepts, on Arc only, one unseen log between
`AuthorizationUsed` and the token's `Transfer`. If that log is another authorization of the same payer, the pair is
refused. Other networks keep the strict rule. The check reads the token's own logs, so native USDC sends are
outside its view.

## Try it

```bash
pip install -e ".[mcp,x402]"
python examples/arc_testnet_payment.py
```

The first run prints a wallet address to fund with test USDC. The second run tries three purchases with a budget for
two, settles them through Circle's Facilitator Service, then compares the signed records with the chain.

## Status

On 2026-12-22 the example ran twice on Arc testnet through Circle's Facilitator Service, without an API key. Each time
two payments of 0.01 USDC settled, the third was refused by the budget, and both payments matched their receipts.

The first run signed its budget as EUR, the default at the time, although it counted USDC. The limit held, but the
signed authority named the wrong currency. The boundary now refuses that combination, and the second run signs USDC.

The second run used a build made just before the policy file dropped its old `max_*_eur` key names. Its signed
authority reads USDC, and its files are in [evidence](../evidence/2026-12-22-arc-testnet). `python check.py` there
verifies the records and both matches offline.

In these payments the system log sits between the two token logs. Arc mainnet is untested, and the seller is a local
simulation.
