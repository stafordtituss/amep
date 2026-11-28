#!/usr/bin/env node
// Runs the exporter on ALEX bundles with deterministic TEST keys (not ALEX's), then verifies each packet with AMEP.
// It shows the mapping and what an auditor's run returns. It is not ALEX's attestation: only ALEX can sign with
// ALEX's keys (export.mjs --evidence-key).
//   node interop/alex-proof/demo.mjs BUNDLE.json [...] [--json results.json]
import { readFileSync, writeFileSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { basename } from "node:path";
import { digest, evaluate, verdict, Key, sigOk } from "../../packages/js/src/index.mjs";
import { checkBundle, toPacket, MAPPING } from "./export.mjs";

const testKey = (kid, roles) => {
  const seed = createHash("sha256").update(`amep-test-vector-key-v1:${kid}`).digest();
  return new Key(kid, roles, createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" }));
};
const args = process.argv.slice(2), j = args.indexOf("--json");
const files = args.filter((a, i) => !a.startsWith("--") && (j < 0 || i !== j + 1));
const evidence = testKey("alex-evidence-test", ["issuer", "host", "observer"]), approval = testKey("alex-approval-test", ["approver"]);
const keys = Object.fromEntries([evidence, approval].map(k => [k.kid, { ...k.publicEntry(), operator: "op:alex-proof" }]));
const rows = [];
for (const f of files) {
  const bytes = readFileSync(f), b = JSON.parse(bytes.toString("utf8"));
  const problems = checkBundle(b);
  if (problems.length) { rows.push({ bundle: basename(f), refused: problems }); console.log(`${basename(f)}: refused: ${problems.join("; ")}`); continue; }
  const packet = toPacket(b, { evidence, approval });
  const res = evaluate(packet, keys, sigOk), v = verdict(res);
  rows.push({ bundle: basename(f), bundle_sha256: createHash("sha256").update(bytes).digest("hex"), packet_sha256: digest(packet),
    verdict: { outcome: v.outcome, invariant: v.invariant, reason: v.reason, blame: v.blame ?? null, gaps: v.gaps ?? [] },
    results: res.map(r => ({ id: r.id, outcome: r.outcome, invariant: r.invariant, reason: r.reason })), packet });
  console.log(`${basename(f).padEnd(40)} ${(v.outcome + " " + v.invariant).padEnd(15)} ${v.reason}`);
  for (const r of res) console.log(`   ${r.id.padEnd(16)} ${r.outcome} ${r.invariant}  ${r.reason}`);
}
if (j >= 0) writeFileSync(args[j + 1], JSON.stringify({ mapping: MAPPING, test_keys: true, keys, bundles: rows }, null, 1) + "\n");
