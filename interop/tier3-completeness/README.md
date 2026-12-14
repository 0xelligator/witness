# Tier 3 test cases: completeness attested by AMD SEV-SNP

Test cases for the aggregate class of ext-disputes (`period_budget_exceeded`, tier 3), in the format of the tier 1 sets for Solana and Base. The open question they address is the one in `edge-cases.md`: a resolver can check that N receipts exceed a period budget, but not that it holds all of them, and the code is blocked on a completeness attestation model.

This set uses a completeness source that does not depend on the chain or on the facilitator: the payer key cannot sign outside a log.

```
pip install "runtime-witness @ git+https://github.com/0xelligator/witness@v0.3.0"
python make.py
```

No network. `make.py` rebuilds `records.json` from `cases.json` and the evidence archive of 2026-12-13 and says whether it changed.

## The completeness claim

The inputs come from one run on an AMD EPYC 8024P on 2026-12-13 (bare metal, Linux 7.0 host, QEMU 10.2.1):

- the wallet key was generated inside a measured SEV-SNP launch and never left it;
- the boundary in that launch signs a payment only after appending a reservation and an execute receipt to a hash-chained ledger;
- the SEV-SNP report binds, in `REPORT_DATA`, the wallet address, the receipt signing key, the policy, the ledger head and the receipt count;
- the report chains to AMD's ARK-Genoa root, pinned by SHA-256, and the launch measurement equals one predicted from public packages before the run.

A resolver that verifies the report offline knows that the ledger is every payment the wallet key signed up to that report. Omitting a receipt or adding one changes the head or the count. That is the completeness claim. The resolver verifies it from the report and the ledger.

Limits, stated plainly:

- the payment rail of that run was simulated: the receipts and the report are real, no money moved;
- the report covers the launch and binds the ledger once, at the end; payments after it are not covered;
- at VMPL0 the guest kernel holds the key, so a kernel exploit by the agent defeats the claim (`trust_model: guest_kernel_in_tcb`);
- one run, one chip.

## The record

Same rules as the tier 1 sets: JCS (RFC 8785), amounts as strings (EUR cents here), times as numbers, SHA-256 in base64url without padding, and hex in `records.json`. `iat` is an explicit filing time. `field` is a path relative to the mandate root.

Tier 3 needs two things the tier 1 field set does not have. They are proposals, not settled names:

- `evidence.receipts`: the receipt hashes the total is computed from, in ledger order;
- `evidence.attestation`: the §5.5 attestation object, with `type: "tee-bound-payer-log"` and `ref` set to the SHA-256 of the raw report.

```json
{"evidence":{"attestation":{"as_of":"2026-12-13T19:36:01.410323+00:00","ref":"9RCTmVMrrzLzmL7rj0-bxyHTgWbJ9-Bg5Rb1trz7zl0","source":"amd-sev-snp:ark-genoa","type":"tee-bound-payer-log"},"delta":[{"actual":"400","authorized":"300","currency":"EUR","field":"period_budget"}],"receipts":["sha256:4b2156938d337f50dcdd4ddb50388f236cb0a4f4fd685bf04bf6f9bd268a8840","sha256:0ded4cdfe472e026ebebc2788afda5d2db49bed6df5404d30d76f2001d556030"]},"iat":1797200000,"reason":"period_budget_exceeded","tier":3}
```

## Cases

The mandates in `cases.json` are test documents. The payments are the two 2.00 EUR payments of the run; each is under the 2.00 cap.

| id | case | result |
|---|---|---|
| T1 | total 4.00 against a 5.00 period budget | in scope, no record |
| T2 | total 4.00 against a 3.00 period budget | record `mPizmE3sH11Z…`, confirmed with completeness |
| T3 | the period ends before the payments | in scope, no record |
| T4 | the mandate names a wallet the report does not bind | unchecked |

## What a resolver does with a submitted record

| id | submission | verdict |
|---|---|---|
| S1 | the T2 record as built | confirmed, completeness established |
| S2 | one receipt left out, total adjusted to match | rejected: differs from the attested complete set |
| S3 | a receipt hash that is not in the ledger | rejected |
| S4 | total edited | rejected: delta does not match the receipts |
| S5 | expected launch measurement differs | stands at minimum, completeness not established |
| S6 | AMD root not pinned | stands at minimum, completeness not established |
| S7 | S2 and S6 together | no violation found: the omission goes unnoticed |

S2 against S7 is the point of the set: the same omission is caught when completeness is attested and missed when it is not. S5 and S6 follow the rule from the thread: without completeness, the submitted receipts can still show that at least that much was spent.

## Open questions

1. Should `evidence.receipts` hold receipt hashes, as here, or the receipts themselves, as `evidence.receipt` does at tier 1?
2. Is a report that binds the ledger once, at the end, enough, or should the attestation carry a report per period?
3. `source` names a hardware root rather than a party. Does §5.5 allow that, or does it need its own field?
