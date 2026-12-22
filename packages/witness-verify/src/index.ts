export interface VerifyOptions {
  expectKey?: string;
  expectLedger?: string;
}
export interface WitnessBundleInput {
  publicKey: string | Uint8Array;
  manifest: string | Uint8Array;
  chain: string | Uint8Array;
  envelope?: string | Uint8Array;
  revocations?: string | Uint8Array;
}
export interface VerifyResult {
  ok: boolean;
  exitCode: 0 | 1 | 2 | 3;
  verdict: string;
  reason?: string;
  receiptCount: number;
  signerFingerprint?: string;
}
type RecordValue = Record<string, any>;
const utf8 = new TextEncoder();
const decode = (x: string | Uint8Array) => typeof x === "string" ? x :
  new TextDecoder("utf-8", {fatal:true, ignoreBOM:true}).decode(x);
class Invalid extends Error {}
function valid(condition: unknown, reason: string): asserts condition {
  if (!condition) throw new Invalid(reason);
}
function object(x: unknown): x is RecordValue {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

// Keep the original integer lexemes. JSON.parse alone rounds 9007199254740993.
const floatSequences = new WeakSet<object>();
export function parseJSON(text: string): any {
  const tokens = text.match(/"(?:\\.|[^"\\])*"|[{}\[\]:,]|[^\s{}\[\]:,"]+/gs) ?? [];
  const root = JSON.parse(text);
  let cursor = 0;
  function walk(value: any, parent?: object, field?: string): void {
    const token = tokens[cursor++];
    if (token === "{") {
      const keys = new Set<string>();
      while (tokens[cursor] !== "}") {
        const name = JSON.parse(tokens[cursor++]);
        if (keys.has(name)) throw new Error("duplicate key '" + name + "'");
        keys.add(name);
        cursor++;
        walk(value[name], value, name);
        if (tokens[cursor] === ",") cursor++;
      }
      cursor++;
    } else if (token === "[") {
      for (const item of value) {
        walk(item);
        if (tokens[cursor] === ",") cursor++;
      }
      cursor++;
    } else if (typeof value === "number") {
      if (/^[+-]?\d+$/.test(token)) {
        if (Math.abs(value) >= 2 ** 53 && !/^-?9007199254740992$/.test(token))
          throw new Error("Integer outside the WITNESS range");
      } else if (field === "seq" && parent) floatSequences.add(parent);
    }
  }
  walk(root);
  return root;
}

export function canonical(value: any): string {
  if (typeof value === "number" && !Number.isFinite(value)) throw new Error("Nonfinite number");
  if (typeof value === "string" && /[\ud800-\udfff]/u.test(value)) throw new Error("Invalid Unicode");
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (object(value)) {
    const fields = Object.keys(value).sort().map(k => canonical(k) + ":" + canonical(value[k]));
    return "{" + fields.join(",") + "}";
  }
  if (value === undefined) throw new Error("Missing field");
  return JSON.stringify(value);
}
async function hash(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? utf8.encode(data) : new Uint8Array(data);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return "sha256:" + Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2,"0")).join("");
}
function base64(value: string) {
  const binary = atob(value);
  if (btoa(binary) !== value) throw new Error("Noncanonical base64");
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
function rawKey(value: string | Uint8Array) {
  let bytes: Uint8Array;
  if (typeof value !== "string") bytes = value;
  else if (/^[a-f0-9]{64}$/i.test(value)) bytes = Uint8Array.from(value.match(/../g)!, s => parseInt(s,16));
  else {
    const pem = /^-----BEGIN PUBLIC KEY-----\s+([\s\S]+?)\s+-----END PUBLIC KEY-----$/.exec(value.trim());
    bytes = base64(pem ? pem[1].replace(/\s/g,"") : value);
    if (pem && bytes.length !== 44) throw new Error("Invalid SPKI");
  }
  if (bytes.length === 32) return new Uint8Array(bytes);
  const prefix = [48,42,48,5,6,3,43,101,112,3,33,0];
  if (bytes.length !== 44 || !prefix.every((b,i) => bytes[i]===b)) throw new Error("Invalid Ed25519 key");
  return new Uint8Array(bytes.slice(12));
}
async function signed(key: CryptoKey, payload: string, signature: unknown) {
  if (typeof signature !== "string" || !signature.startsWith("ed25519:")) return false;
  let bytes;
  try { bytes = base64(signature.slice(8)); } catch { return false; }
  return bytes.length === 64 && globalThis.crypto.subtle.verify("Ed25519",key,bytes,utf8.encode(payload));
}

// Preserve microseconds across timezone conversions for revocation comparisons.
function instant(value: string): bigint {
  const parts = typeof value === "string" && /^(\d{4})-?(\d\d)-?(\d\d)[T ](\d\d):?(\d\d)(?::?(\d\d))?(?:[.,](\d+))?(Z|[+-]\d\d:?\d\d)$/.exec(value);
  if (!parts) throw new Error("Expected ISO timestamp with timezone");
  const [,y,m,d,h,min,sec="00",fraction="",zone] = parts;
  const day = y+"-"+m+"-"+d;
  const ms = Date.parse(day+"T"+h+":"+min+":"+sec+zone);
  if (+y===0 || +h>23 || !Number.isFinite(ms) || new Date(day).toISOString().slice(0,10)!==day)
    throw new Error("Invalid timestamp");
  return BigInt(ms)*1000n + BigInt(fraction.padEnd(6,"0").slice(0,6));
}
function scopes(env: RecordValue) {
  const result = new Map<string, RecordValue>();
  for (const scope of env.scopes) {
    if (typeof scope.tool !== "string" || result.has(scope.tool) || !object(scope.constraints ?? {}))
      throw new Error("Invalid scope");
    result.set(scope.tool,scope.constraints ?? {});
  }
  return result;
}
function narrow(parent: RecordValue, child: RecordValue) {
  valid((child.budget.currency ?? "EUR") === (parent.budget.currency ?? "EUR"),"Delegated budget in another currency");
  for (const field of ["max_per_action","max_total"])
    valid(child.budget[field] <= parent.budget[field],"Delegated budget exceeds parent");
  const permitted = scopes(parent);
  for (const [tool,c] of scopes(child)) {
    const p = permitted.get(tool);
    valid(p,"Tool outside parent scope");
    function subset(field: string, fallback: string[] = []) {
      const allowed = p![field] ?? fallback;
      const requested = c[field] ?? fallback;
      valid(Array.isArray(allowed) && Array.isArray(requested) &&
        requested.every(x => allowed.includes(x)), "Expanded " + field);
    }
    if (tool === "http_request") {
      subset("allowed_hosts");
      subset("methods",["GET"]);
    } else if (tool === "bash") subset("allowed_commands");
    else if (tool === "payment:transfer") {
      subset("allowed_destinations");
      const {allowed_destinations, max_amount, ...other} = p;
      const {allowed_destinations: targets, max_amount: limit, ...rest} = c;
      valid(allowed_destinations === undefined || Array.isArray(targets),"Missing destination limit");
      valid(max_amount === undefined || (typeof limit === "number" && limit <= max_amount),"Expanded payment limit");
      valid(canonical(other)===canonical(rest),"Changed payment constraints");
    } else valid(canonical(p)===canonical(c),"Changed custom constraints");
  }
}
async function delegation(input: any, key: CryptoKey) {
  const items = Array.isArray(input) ? input : [input];
  const refs: string[] = [];
  if (!items.length) throw new Error("Empty envelope");
  for (const [i,item] of items.entries()) {
    const fields = ["version","agent_id","created_by","purpose","parent_authority_ref","delegation_depth",
      "valid_from","valid_until","scopes","budget","revocation_endpoint"];
    const body = Object.fromEntries(fields.map(k => [k,item[k]]));
    const ref = await hash(canonical(body));
    valid(item.version==="rwe-1" && ref===item.authority_ref && await signed(key,
      canonical({...body,authority_ref:ref}),item.signature),"Invalid authority envelope");
    valid(item.delegation_depth===i && item.parent_authority_ref===(refs.at(-1) ?? null),"Broken delegation link");
    for (const amount of [item.budget.max_per_action,item.budget.max_total])
      valid(typeof amount==="number" && amount>=0,"Invalid budget");
    scopes(item);
    if (i) {
      const parent = items[i-1];
      valid(item.valid_from===parent.valid_from && item.valid_until===parent.valid_until,"Changed validity window");
      narrow(parent,item);
    }
    refs.push(ref);
  }
  return refs;
}
export async function verifyBundle(bundle: WitnessBundleInput, options: VerifyOptions = {}): Promise<VerifyResult> {
  let signerFingerprint: string | undefined;
  let receiptCount = 0;
  const expectedKey = options.expectKey;
  function result(exitCode: VerifyResult["exitCode"], reason: string): VerifyResult {
    const verdict = ["verified","invalid","malformed","unpinned"][exitCode];
    return {ok:exitCode===0, exitCode, verdict, reason, receiptCount, signerFingerprint};
  }
  try {
    const raw = rawKey(bundle.publicKey);
    const manifest = parseJSON(decode(bundle.manifest));
    const text = decode(bundle.chain);
    const extra = bundle.revocations === undefined ? [] : parseJSON(decode(bundle.revocations));
    const envelope = bundle.envelope === undefined ? undefined : parseJSON(decode(bundle.envelope));
    signerFingerprint = await hash(raw);
    if (expectedKey !== undefined) {
      let expected = expectedKey;
      if (!expected.startsWith("sha256:")) {
        try { expected = await hash(rawKey(expected)); } catch { throw new Invalid("Signer key mismatch: invalid expected key"); }
      }
      valid(expected === signerFingerprint, "Signer key mismatch: bundle is signed by " + signerFingerprint + ", expected " + expected);
    }
    const key = await globalThis.crypto.subtle.importKey("raw",raw,"Ed25519",false,["verify"]);
    if (!object(manifest)) throw new Error("manifest.json must be a JSON object");
    if (manifest.schema !== "runtime-witness.bundle.v2") throw new Error("Unsupported bundle schema: '" + manifest.schema + "'");
    const {signature,pq_signature,...body} = manifest;
    valid(await signed(key,canonical(body),signature),"Invalid manifest signature (manifest was edited or re-signed)");
    valid(body.pq_key == null,"Manifest post-quantum key does not match the bundle (stripped or swapped)");
    valid(pq_signature === undefined,"Post-quantum signature without a post-quantum key");
    valid(body.key_fingerprint === signerFingerprint,"Manifest key_fingerprint does not match public_key.pem");
    valid(await hash(text) === body.chain_sha256,"chain.jsonl bytes differ from the signed chain_sha256");
    const ledger = body.ledger_id;
    if (options.expectLedger !== undefined)
      valid(ledger === options.expectLedger,"Bundle is from ledger " + ledger + ", expected " + options.expectLedger);
    const refs = envelope === undefined ? undefined : await delegation(envelope,key);
    const revoked = new Map<string,bigint>();
    const earlier = new Set<string>();
    function revoke(ref: string, time: string) {
      if (typeof ref !== "string") throw new Error("Missing revocation reference");
      const at = instant(time);
      if (at < (revoked.get(ref) ?? at+1n)) revoked.set(ref,at);
    }
    const checkpoints = body.revocation_checkpoints === undefined ? [] : body.revocation_checkpoints;
    if (!Array.isArray(checkpoints) || !Array.isArray(extra)) throw new Error("Malformed revocation checkpoints");
    for (const cp of [...checkpoints,...extra]) {
      const {authority_ref,agent_id,revoked_at} = cp;
      valid(await signed(key,canonical({authority_ref,agent_id,revoked_at}),cp.signature),
        "Invalid revocation checkpoint signature for " + authority_ref);
      revoke(authority_ref,revoked_at);
    }
    const lines = text.split("\n");
    if (lines.pop() !== "" || lines.length === 0) throw new Error("chain.jsonl must be non-empty and end with a newline");
    valid(body.receipt_count === lines.length,"Receipt count mismatch: manifest says " + body.receipt_count +
      ", chain has " + lines.length + " (receipts added or removed)");
    let previous = "sha256:" + "0".repeat(64);
    let linked = false;
    for (const line of lines) {
      const n = receiptCount + 1;
      const row = parseJSON(line);
      if (!object(row)) throw new Error("Line " + n + " of chain.jsonl is not a JSON object");
      if (row.version !== "rwr-1") throw new Error("Unsupported receipt version at line " + n);
      valid(row.seq === n && !floatSequences.has(row),"Sequence gap at line " + n + ": got seq " + row.seq);
      valid(row.prev_hash === previous,"Broken chain at seq " + n + ": prev_hash does not match previous receipt");
      valid(row.ledger_id === ledger,"Receipt seq " + n + " belongs to another ledger");
      const {signature,receipt_hash,pq_signature,...core} = row;
      const payload = canonical(core);
      valid(await hash(payload) === receipt_hash,"Tampering detected at seq " + n + ": receipt content does not match receipt_hash");
      valid(await signed(key,payload,signature),"Invalid Ed25519 signature at seq " + n);
      valid(row.pq_key == null && pq_signature === undefined,"Unsupported hybrid receipt");
      if (row.kind === "revocation") {
        revoke(row.revoked_authority_ref,row.ts);
        earlier.add(row.revoked_authority_ref);
      } else if (row.decision === "allowed") {
        const at = instant(row.ts);
        const chain = row.authority_chain;
        if (!Array.isArray(chain) || !chain.length || chain.at(-1) !== row.authority_ref)
          throw new Error("Receipt seq " + n + " has no valid authority_chain");
        for (const ref of chain) {
          const cutoff = revoked.get(ref);
          valid(!earlier.has(ref) && (cutoff===undefined || at<cutoff),
            "Post-revocation action detected at seq " + n + " (" + ref + ")");
        }
      }
      if (refs && row.kind !== "revocation") {
        const depth = refs.indexOf(row.authority_ref);
        valid(depth >= 0 && canonical(row.authority_chain) === canonical(refs.slice(0,depth+1)), "Receipt outside supplied delegation");
        linked ||= depth === refs.length-1;
      }
      previous = receipt_hash;
      receiptCount++;
    }
    valid(!refs || linked,"Envelope is unrelated to receipts");
    valid(previous === body.head_hash,"Chain head does not match manifest head_hash (receipts truncated or replaced)");
    const summary = receiptCount + " receipts, ledger " + ledger + ", signer " + signerFingerprint;
    if (expectedKey === undefined)
      return result(3,"Chain is internally consistent (" + summary + "), but the signer was NOT pinned. " +
        "Anyone can produce a consistent bundle with their own key. Re-run with --expect-key <fingerprint obtained out of band>.");
    return result(0,"OK: " + summary + " (pinned).");
  } catch (error) {
    return result(error instanceof Invalid ? 1 : 2,error instanceof Error ? error.message : "Malformed bundle");
  }
}
