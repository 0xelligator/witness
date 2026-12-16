# @0xelligator/witness-verify

Verify signed WITNESS v2 exports offline. The library uses Web Crypto and has no runtime dependencies. Use Node 20+ or an environment with Ed25519 support.

```sh
npm install @0xelligator/witness-verify
```

Obtain the expected signer fingerprint through a trusted channel separate from the bundle. Keep the original chain bytes, including the final newline.

```js
import { verifyBundle } from "@0xelligator/witness-verify";
import { readFileSync as read } from "node:fs";
const bundle = { publicKey: read("public_key.pem", "utf8"), manifest: read("manifest.json"), chain: read("chain.jsonl") };
const result = await verifyBundle(bundle, { expectKey: process.env.WITNESS_PIN });
console.log(result.verdict, result.receiptCount, result.signerFingerprint);
```

The signer fingerprint is `sha256:` followed by the lowercase digest of the 32 raw Ed25519 key bytes. The API also accepts a public key as hexadecimal, canonical base64 or SPKI PEM text. Pass raw or SPKI bytes as `publicKey`. Set `expectLedger` to require a specific ledger.

```sh
npx @0xelligator/witness-verify ./examples/bundle --expect-key "$WITNESS_PIN"
```

| Exit | Meaning |
| --- | --- |
| 0 | Verified against the expected signer |
| 1 | Invalid evidence or unexpected signer |
| 2 | Malformed input or unsupported profile |
| 3 | Consistent chain with no trusted signer supplied |

Only code 0 sets `ok` to true. The CLI writes diagnostics to stderr on other exits.

Optional `envelope.json` and `revocations.json` correspond to API fields `envelope` and `revocations`. Supply JSON text or UTF-8 bytes. The envelope covers one root-to-leaf delegation path signed by the bundle signer. All action receipts must belong to that path. Revocations are an array of signed checkpoints. These additional checks extend the standalone Python CLI.

Experimental. Use Python for hybrid ML-DSA bundles. This verifier checks recorded signatures, ordering and revocations. It cannot establish freshness, completeness, actual settlement or hardware attestation. Use ISO timestamps with a timezone and up to six fractional digits.

Apache-2.0
