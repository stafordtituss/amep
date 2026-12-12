#!/usr/bin/env node
// Regression cases from Mikhail Sergeev's resource-attribution inputs (WEXP-dev/wexp-interop@008fcb8,
// docs/reviews/amep-resource-attribution-001/inputs): three alternative single-receipt Agent Receipts histories with one
// receipt id, signed with the public obsigna fixture key, whose signed source names no target, `host:commands`, or
// `host:batch`. The question: can a recipient of the importer's AMEP effect tell a resource the issuer named from one
// the importer's tool map supplied?
//
//   node interop/agent-receipts/resource-attribution/run.mjs      (from the repository root, or anywhere)
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { importRecord } from "../../../packages/conformance/src/import.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const read = p => JSON.parse(readFileSync(p, "utf8"));
const map = read(join(HERE, "..", "toolmap.json"));
const { publicKey } = read(join(HERE, "..", "..", "..", "packages", "conformance", "test", "fixtures", "agent-receipts", "v040.json"));
const expected = read(join(HERE, "expected.json"));

let bad = 0;
for (const name of ["no-target", "host-commands", "host-batch"]) {
  const r = importRecord(read(join(HERE, "inputs", `${name}.json`)), { profile: "agent-receipts", map, publicKey });
  const x = r.effect?.["x-agent-receipts"];
  const got = r.effect
    ? { imported: true, integrity: r.integrity.verdict, resource: r.effect.executed.resource, resource_from: x?.resource_from, source_sha256: x?.source_sha256 }
    : { imported: false, integrity: r.integrity.verdict, not_imported: r.not_imported };
  const want = expected[name];
  const ok = got.imported === want.imported && got.integrity === want.integrity && (want.imported
    ? got.resource === want.resource && got.resource_from === want.resource_from && got.source_sha256 === want.source_sha256
    : (got.not_imported ?? "").includes(want.not_imported_contains));
  bad += !ok;
  console.log(`${ok ? "ok  " : "FAIL"} ${name.padEnd(14)} ${JSON.stringify(got)}`);
}
console.log(`${3 - bad}/3 as expected (fixed map)`);

// Second set: one map entry changed per case (expected-templates.json, committed before this code ran).
const second = read(join(HERE, "expected-templates.json")).cases;
let bad2 = 0;
for (const c of second) {
  const m = structuredClone(map);
  m.tools["system.command.execute"].resource = c.resource;
  const r = importRecord(read(join(HERE, "inputs", `${c.input}.json`)), { profile: "agent-receipts", map: m, publicKey });
  const x = r.effect?.["x-agent-receipts"];
  const got = r.effect
    ? { imported: true, integrity: r.integrity.verdict, resource: r.effect.executed.resource, resource_from: x?.resource_from, resource_fields: x?.resource_fields }
    : { imported: false, integrity: r.integrity.verdict, not_imported: r.not_imported };
  const w = c.want;
  const ok = got.imported === w.imported && got.integrity === w.integrity && (w.imported
    ? got.resource === w.resource && got.resource_from === w.resource_from && JSON.stringify(got.resource_fields) === JSON.stringify(w.resource_fields)
    : (got.not_imported ?? "").includes(w.not_imported_contains));
  bad2 += !ok;
  console.log(`${ok ? "ok  " : "FAIL"} ${c.name.padEnd(30)} ${JSON.stringify(got)}`);
}
console.log(`${second.length - bad2}/${second.length} as expected (templates)`);
process.exit(bad || bad2 ? 1 : 0);
