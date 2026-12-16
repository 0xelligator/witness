import { stripTypeScriptTypes } from "node:module";
import { readFileSync, writeFileSync, mkdirSync, chmodSync } from "node:fs";

const source = readFileSync("src/index.ts","utf8");
const api = source.slice(0,source.indexOf("type RecordValue"));
const declaration = "export declare function verifyBundle(bundle: WitnessBundleInput, options?: VerifyOptions): Promise<VerifyResult>;\n";
mkdirSync("dist",{recursive:true});
writeFileSync("dist/index.js",stripTypeScriptTypes(source).replace(/ +$/gm,""));
writeFileSync("dist/index.d.ts",api + declaration);
const cli = readFileSync("src/cli.js", "utf8").replace(/\r\n?/g, "\n");
if (!cli.startsWith("#!/usr/bin/env node\n")) throw new Error("Invalid CLI shebang");
writeFileSync("dist/cli.js", cli);
chmodSync("dist/cli.js", 0o755);
