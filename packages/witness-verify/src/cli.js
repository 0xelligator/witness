#!/usr/bin/env node
import { parseArgs } from "node:util";
import { readFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { verifyBundle } from "./index.js";

const usage = "Usage: witness-verify <dir> [--expect-key sha256:<hex>] [--expect-ledger <id>]";
if (process.argv.length === 3 && ["--help", "-h"].includes(process.argv[2])) {
  console.log(usage);
} else try {
  const { values, positionals } = parseArgs({
    options: { "expect-key": {type:"string"}, "expect-ledger": {type:"string"} },
    allowPositionals:true
  });
  if (positionals.length !== 1) throw new Error(usage);
  const path = name => join(positionals[0],name);
  const optional = name => existsSync(path(name)) ? readFileSync(path(name)) : undefined;
  if (existsSync(path("public_key_mldsa65.pem"))) throw new Error("Use verify.py for ML-DSA-65");
  const result = await verifyBundle({
    publicKey:readFileSync(path("public_key.pem"),"utf8"),
    manifest:readFileSync(path("manifest.json")),
    chain:readFileSync(path("chain.jsonl")),
    envelope:optional("envelope.json"),
    revocations:optional("revocations.json")
  },{expectKey:values["expect-key"],expectLedger:values["expect-ledger"]});
  (result.ok ? console.log : console.error)(result.reason);
  process.exitCode = result.exitCode;
} catch (error) {
  console.error("Malformed bundle: " + error.message);
  process.exitCode = 2;
}
