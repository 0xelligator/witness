<p align="center"><img src="assets/banner.png" alt="WITNESS, exhibit 001: signed receipts for what an AI agent actually did" width="100%"></p>

<p align="center">
<a href="LICENSE"><img alt="license" src="https://img.shields.io/badge/license-Apache%202.0-000?style=flat-square"></a>
<img alt="python" src="https://img.shields.io/badge/python-3.10%2B-000?style=flat-square">
<a href="https://github.com/0xelligator/witness/actions/workflows/tests.yml"><img alt="tests" src="https://img.shields.io/github/actions/workflow/status/0xelligator/witness/tests.yml?style=flat-square&label=tests&color=000"></a>
<img alt="dependencies" src="https://img.shields.io/badge/dependencies-1-000?style=flat-square">
</p>

# WITNESS

Signed, offline-verifiable receipts for what an AI agent actually did.

<p align="center"><a href="#try-to-break-this">Try to break it</a> · <a href="#threat-model">Threat model</a> · <a href="#limits">Limits</a> · <a href="#sdk">SDK</a> · <a href="#roadmap">Roadmap</a> · <a href="SECURITY.md">Security</a></p>

Agent logs record what the agent says happened. They don't prove the agent was allowed to do it, and they don't prove it happened at all. WITNESS puts a boundary process between the agent and its tools. The agent sends an intent, and the boundary checks it against a signed authority envelope, runs the tool itself, hashes the real output and appends an Ed25519-signed receipt to a hash chain. Anyone can check the chain later with one Python file and no network.

It is not another audit log. The boundary runs the tool itself, so there is nothing for the agent to misreport.

<p align="center"><img src="assets/architecture.svg" alt="Agent sends an intent to the boundary, which checks it, runs the tool, signs the result into the ledger; bundles are verified offline" width="100%"></p>

## What a receipt proves

Each `rwr-1` receipt says which envelope authorized the action, what was requested, whether the boundary allowed or denied it, and `result_hash = sha256(actual_output)`. The boundary computes that hash after running the tool. The agent never supplies it.

Denials are receipts too. An agent that tries `rm -rf /` leaves a signed record of the attempt.

If the boundary has no way to execute a tool, it refuses. It never signs an action it did not run, and it never runs an action it cannot sign: the whole intent is checked and canonicalized before anything executes.

## Try to break this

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

## Threat model

The agent is untrusted and controls every field of its intent. Anyone can edit a bundle after export. The boundary host and its signing key are trusted.

The boundary holds the signing key, so it has to run as a separate process under its own OS user, in a container or on another host. `chmod 0600` on the key file is not enough if the agent runs under the same user, because then it can read the key and sign whatever it wants. The boundary refuses a key file that other users can read, and refuses to start if its ledger, key or envelope file sits inside the sandbox.

Envelopes are checked when the boundary loads them: signature, `authority_ref`, every delegation link and every narrowing rule. An edited envelope file is rejected.

Delegation can only narrow. For A to B to C, the scopes of C must be a subset of B's and B's a subset of A's, and the same goes for budgets. Every spend is charged to the whole ancestry, so two children of A can't spend more than A together. For tools whose constraints WITNESS doesn't understand, a child must copy the parent's constraints exactly, and the boundary refuses to run a tool whose constraints nothing can check.

State lives in the signed ledger, not in memory. Revocations are receipts, and spend is recomputed from allowed receipts, so a restart changes nothing and several boundaries can share one ledger behind a file lock. Each receipt lists its full authority chain, and the verifier fails any allowed receipt dated after the revocation of any envelope in that chain.

The manifest is signed and commits to the exact bytes of `chain.jsonl`, the receipt count, the chain head and the ledger id. Duplicate JSON keys and non-canonical base64 are rejected.

Hashing uses RFC 8785 canonical JSON, so another implementation in another language gets the same bytes.

## Limits

WITNESS proves what happened. It is not a sandbox. Allowing `python` in an envelope allows arbitrary code with the boundary's privileges. Commands run with the boundary's own privileges. Arguments may be plain words, options, or whole relative paths inside the sandbox; any path hidden inside a larger argument (`-o/x`, `of=/x`, `--out=../x`) is refused, and so is a sandbox containing symlinks that point outside. A command that interprets its arguments in other ways (a script, a query language) is outside that check, so prefer read-only commands, and run the boundary in a container if you allow writes.

If an allowed command can create symlinks (`ln`, `cp -s`, `tar`), an agent can plant one that points outside the sandbox. The boundary then refuses every bash call until an operator removes it: safe, but a denial of service. Options that read a list of paths from a file (`--files0-from`, `tar -T`) and `host:path` arguments are not inspected either.

`payment:transfer` requires `params.amount` to equal `amount_eur`, so the budget counts what the handler really moves. A custom tool that moves money needs a validator that ties its parameters to `amount_eur` in the same way.

Intents and handler outputs are limited to 32 levels of nesting and 64 KB, so that anything accepted can always be signed.

A receipt proves the boundary saw a given output. It can't prove the outside world behaved honestly, for example that a remote API told the truth.

A bundle can't prove it is the latest export of its ledger. If freshness matters, publish the head hash somewhere you control.

One ledger should serve one root authority. Budgets are only shared between boundaries writing to the same ledger.

If the boundary key leaks, everything it signed afterwards is worthless. Rotate it and pin the new fingerprint.

## SDK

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

## Verifier exit codes

`runtime-witness verify <bundle_dir> --expect-key <fingerprint>` and `python verify.py` behave the same.

| Code | Meaning |
|------|---------|
| 0 | Intact, every signature valid, signed by the expected key, nothing allowed after a revocation |
| 1 | Tampering, forgery, reordering, truncation, bad signature, wrong key or post-revocation action |
| 2 | Malformed bundle or unsupported version |
| 3 | Consistent, but no key was pinned. Treat it as unverified |

Add `--expect-ledger <id>` to refuse a bundle exported from any other ledger.

`verify.py` at the root is a byte-for-byte copy of `src/runtime_witness/verifier.py` (a test enforces it), so you can read the whole verifier in one sitting before trusting it.

## Roadmap

Nothing below is implemented yet. It is the order things will land in.

**v0.2.** Two-phase receipts: a signed `pending` receipt before the tool runs and a result receipt after, so a crash in between leaves evidence instead of a gap, and a restart reconciles it. `anchor()`: publish the Merkle root of the ledger somewhere public, which answers the freshness problem above. `SPEC.md` with test vectors, so the format can be implemented without reading this code. Receipts that can carry several signatures, each naming its algorithm.

**v0.3.** An MCP server, so any MCP agent can go through a boundary without code changes. Optional hybrid signatures, Ed25519 plus SLH-DSA, for receipts that have to hold for years. SLH-DSA rests on hash functions only, and WITNESS picks the wider safety margin.

**v0.4.** Several independent witnesses co-signing the same receipt. A verifier that runs in the browser.

**v1.0.** Proof of bounded agency: a signed manifest of the whole perimeter (isolated environment, network egress only through the boundary), so a bundle shows not only what the agent did but that it could not have done anything else.

## Colophon

WITNESS is exhibit 001 of a series. The square on the banner is not a drawing: it is the 256 bits of `sha256("0xelligator/witness")` laid out on a 16 by 16 grid, one black cell per 1. Recompute it if you like.

`assets/demo.svg` is generated from real runs of `verify.py` by `scripts/make_demo.py`.

## License

Apache 2.0
