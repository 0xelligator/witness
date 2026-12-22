import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, mkdtempSync, rmSync, cpSync, writeFileSync } from "node:fs";
import { resolve, join } from "node:path";
import { tmpdir } from "node:os";
import { canonical, parseJSON, verifyBundle } from "../dist/index.js";

const root = resolve(process.env.WITNESS_ROOT ?? (existsSync("../../verify.py") ? "../.." : "../../witness-v0.4.2"));
const python = process.env.PYTHON || (process.platform === "win32" ? "python" : "python3");
const cli = resolve("dist/cli.js");
const samples = join(root,"examples");
const pin = readFileSync(join(samples,"KEY_FINGERPRINT"),"utf8").trim();
const pinned = ["--expect-key",pin];
function run(cmd,args,input) {
  const result = spawnSync(cmd,args,{cwd:root,encoding:"utf8",input,env:{...process.env,PYTHONUTF8:"1"}});
  if (result.error) throw result.error;
  assert.ok(result.status !== null && !result.stderr.includes("Traceback"),result.stderr);
  return {code:result.status,output:(result.stdout+result.stderr).trim()};
}
const source = readFileSync(cli, "utf8");
assert.ok(source.startsWith("#!/usr/bin/env node\n") && !source.includes("\r"));
for (const flag of ["--help", "-h"]) {
  const help = run(process.execPath, [cli, flag]);
  assert.equal(help.code, 0);
  assert.match(help.output, /^Usage: witness-verify /);
}
let cases=0;
function compare(folder,args,expected) {
  const ref = run(python,["-B","verify.py",folder,...args]);
  const actual = run(process.execPath,[cli,folder,...args]);
  assert.equal(ref.code,expected,ref.output);
  assert.deepEqual(actual,ref);
  cases++;
}
const good = join(samples,"bundle");
compare(good,pinned,0);
compare(good,[],3);
compare(good,["--expect-key","sha256:"+"0".repeat(64)],1);
compare(join(samples,"bundle-tampered"),pinned,1);
compare(join(samples,"bundle-forged"),pinned,1);
compare(join(samples,"bundle-forged"),[],3);
compare(good,[...pinned,"--expect-ledger","other"],1);
const scratch=mkdtempSync(join(tmpdir(),"witness-"));
try {
  cpSync(good,scratch,{recursive:true});
  writeFileSync(join(scratch,"manifest.json"),"[]");
  compare(scratch,pinned,2);
  const fixture = run(python,["-B",resolve("test/fixtures.py"),scratch]);
  assert.equal(fixture.code,0,fixture.output);
  const generated = ["--expect-key",fixture.output];
  for (const [name,code] of [["clean",0],["revoked",1],["checkpoint",1],["invalid",1]]) {
    compare(join(scratch,name),generated,code);
  }
  for (const [name,code] of [["narrow",0],["wide",1],["mixed",1],["external",1]]) {
    const actual=run(process.execPath,[cli,join(scratch,name),...generated]);
    assert.equal(actual.code,code,actual.output);
  }
} finally {
  rmSync(scratch,{recursive:true,force:true});
}
const vectors = [
  '{"\\ue000":1,"\\ud83d\\ude00":2,"\\r":3,"é":"e\\u0301"}',
  '{"b":1,"a":"\\n\\t\\\\\\""}','{"a":"\\n\\t\\\\\\"","b":1}',
  '[1e-7,1e-6,1e21,1e20,-0,0.01,9007199254740992,5e-324]',
  '{"10":true,"2":false,"arr":[null,{"z":3,"a":4}]}'
];
for(const input of vectors) {
  const ref=run(python,["-B","-c","import sys,verify; print(verify.sha256_prefixed(verify.canonical_json(verify._loads(sys.stdin.read()))))"],input);
  assert.equal(ref.code,0,ref.output);
  assert.equal("sha256:"+createHash("sha256").update(canonical(parseJSON(input))).digest("hex"),ref.output);
}
assert.throws(()=>parseJSON('{"a":1,"\\u0061":2}'));
assert.throws(()=>parseJSON("9007199254740993"));
const bytes = file => readFileSync(join(good,file));
const data = {manifest:bytes("manifest.json"), chain:bytes("chain.jsonl"), publicKey:bytes("public_key.pem").toString()};
const key=Buffer.from(data.publicKey.split("-----")[2],"base64").subarray(-32);
for (const expectKey of [key.toString("hex"),key.toString("base64"),data.publicKey,pin])
  assert.equal((await verifyBundle(data,{expectKey})).exitCode,0);
console.log(cases+" matching CLI results, "+vectors.length+" JCS hashes, 3 extension checks, 4 key forms, 2 parser checks.");
