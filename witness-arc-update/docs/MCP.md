# MCP server

`runtime-witness-mcp` puts a WITNESS boundary between an MCP client and the tools it calls. The server is a thin layer over `Witness.execute()`: it has no budget, payee or command rules of its own, so there is nothing in it that could disagree with the signed envelope.

## Setup

```bash
pip install "runtime-witness[mcp] @ git+https://github.com/0xelligator/witness"
runtime-witness-mcp init --home ~/.witness
```

`init` creates:

| path | what |
|---|---|
| `state/boundary_key.pem` | Ed25519 key, mode 600 |
| `state/authority.json` | envelope signed by that key |
| `state/chain.jsonl` | the receipt ledger (created on first call) |
| `policy.json` | what the envelope allows; you edit this |
| `sandbox/` | the only directory commands can touch |
| `bundles/` | exported bundles, outside the sandbox |

It prints the key fingerprint. Keep it somewhere the agent cannot write: it is what you pass to `--expect-key` when you verify.

Running `init` again changes nothing. After editing `policy.json`, run `init --reissue`. That signs a new envelope with a fresh budget; the ledger keeps every earlier receipt, and the new receipts point to the new envelope.

## Policy

```json
{
  "agent_id": "buyer",
  "purpose": "fetch prices, pay the shop",
  "ttl_hours": 168,
  "currency": "EUR",
  "max_per_action": 2,
  "max_total": 5,
  "scopes": [
    {"tool": "bash", "constraints": {"allowed_commands": ["ls", "cat", "grep"]}},
    {"tool": "http_request", "constraints": {"allowed_hosts": ["api.example.com"], "methods": ["GET"]}},
    {"tool": "payment:transfer", "constraints": {"allowed_destinations": ["shop"], "max_amount": 2}}
  ]
}
```

The default policy allows a few read-only commands and no spending.

## Client configuration

```json
{ "mcpServers": { "witness": { "command": "runtime-witness-mcp", "args": ["serve", "--home", "~/.witness"] } } }
```

Tools the agent sees:

| tool | present when | returns |
|---|---|---|
| `run_command` | `bash` is in scope | exit code, stdout, stderr, receipt hash |
| `fetch_url` | `http_request` is in scope | status and body; the receipt holds the body's SHA-256 |
| `pay` | `payment:transfer` is in scope and a payment rail is configured | the rail's output and the receipt hash |
| `budget` | always | spent, reserved, remaining, receipt count, key fingerprint |
| `export_bundle` | always | bundle path and the command to verify it |

A denied call returns `"decision": "denied"`, the reason, and the hash of the signed denial receipt.

Payments: `serve --payments simulated` registers a rail that moves no money and returns `"simulated": true`, which the receipt commits to. Without it, `pay` is not offered at all, even if the envelope allows payments, because the boundary refuses to sign an action it cannot run.

## What it protects and what it does not

The receipts are only as independent as the key. The MCP server runs as whatever user the client starts it as. If the same client also gives the agent a filesystem or shell tool running as that user, the agent can read the key and rewrite the ledger, and the receipts prove nothing. Give the agent no other tools, or start the server under a separate account that owns `~/.witness`, for example on Linux or macOS:

```json
{ "mcpServers": { "witness": { "command": "sudo",
  "args": ["-n", "-u", "witness", "/home/witness/.local/bin/runtime-witness-mcp", "serve", "--home", "/home/witness/.witness"] } } }
```

with a sudoers rule that lets your user run exactly that command as `witness` without a password.

Everything in the Limits section of the README applies: command filtering is not a sandbox, and the key is protected by the operating system, not by hardware, unless the server runs inside the measured launcher.

On Windows, `run_command` executes programs directly, without a shell, so commands such as `dir` that only exist inside `cmd.exe` are not available. Use WSL for the usual Unix tools.
