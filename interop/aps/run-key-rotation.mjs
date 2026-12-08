#!/usr/bin/env node
// The APS key-rotation-historical family (Agent-Authority-Conformance/aps-conformance-suite, fixtures/
// key-rotation-historical), run with AMEP's code, Mode B. Reads the corpus's JSON only; runs none of its code.
//   node interop/aps/run-key-rotation.mjs <path to an aps-conformance-suite checkout>
// Layer 1, bytes and key selection: draft-pidlisnyi-aps-04 section 3.4 (the -03 section 2.4 the fixture cites), from the
// text alone: the key is the one authorized at the record's issued_at; before the rotation boundary, the claim needs the
// profile's boundary evidence, without which the result is indeterminate. delegation_id and signature as in section 4.1.
// Layer 2, AMEP: what AMEP 0.3 can say about each case. Its grants carry no issuance time (spec 12.4: an object with no
// time of its own can be checked for revocation only), so key-at-issuance is outside what AMEP checks today.
import { readFileSync, writeFileSync } from "node:fs";
import { createHash, createPublicKey, verify } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const here = dirname(fileURLToPath(import.meta.url));
const { canon } = await import(join(here, "../../packages/js/src/index.mjs"));
const corpus = process.argv[2];
const pin = execFileSync("git", ["-C", corpus, "rev-parse", "HEAD"]).toString().trim();
const dir = join(corpus, "fixtures/key-rotation-historical");
const fx = JSON.parse(readFileSync(join(dir, "delegations.json"), "utf8"));
const vs = JSON.parse(readFileSync(join(dir, "vectors.json"), "utf8"));
const tagged = (tag, o) => Buffer.concat([Buffer.from(tag, "ascii"), Buffer.from([0]), Buffer.from(canon(o), "utf8")]);
const without = (o, ...ks) => Object.fromEntries(Object.entries(o).filter(([k]) => !ks.includes(k)));
const rawPub = h => createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(h, "hex")]), format: "der", type: "spki" });
const t = s => Date.parse(s);

function layer1(rec) {
  const idOk = "sha256:" + createHash("sha256").update(tagged("APS-AUTHORITY-DELEGATION-ID-V1", without(rec, "delegation_id", "signature"))).digest("hex") === rec.delegation_id;
  const before = t(rec.issued_at) < t(fx.rotation_boundary);
  const key = before ? "K1" : "K2";
  const sigOk = verify(null, tagged("APS-AUTHORITY-DELEGATION-SIGNATURE-V1", without(rec, "signature")), rawPub(fx.keys[key]), Buffer.from(rec.signature, "hex"));
  if (!idOk) return { state: "invalid", failure_code: "DELEGATION_ID_MISMATCH", key };
  if (!sigOk) return { state: "invalid", failure_code: "SIGNATURE_INVALID", key };
  const ev = fx.boundary_evidence?.[rec.issued_at];
  if (before && !(ev && ev.attests_before_boundary === true)) return { state: "indeterminate", failure_code: "KEY_AMBIGUOUS", key };
  return { state: "valid", failure_code: null, key };
}
// Layer 2: AMEP 0.3 places a signed object in its key's validity interval by the object's own time (t, or executed.t);
// a mandate or delegation has none, so a rotation boundary can't be applied to a grant.
const AMEP = { valid: { amep: "preserved (the grant is carried as in the chain families)", relation: "match" },
  invalid: { amep: "not expressible: AMEP grants carry no issuance time to select a key by (spec 12.4)", relation: "not covered by AMEP 0.3" },
  indeterminate: { amep: "not expressible: no rule for a claimed issuance time without timestamp evidence", relation: "not covered by AMEP 0.3" } };
const results = { corpus: "Agent-Authority-Conformance/aps-conformance-suite", family: "key-rotation-historical", pin, mode: "B", cases: [] };
for (const c of vs.cases) {
  const rec = fx.records[c.record];
  const got = layer1(rec);
  const agrees = got.state === c.expected.state && got.failure_code === c.expected.failure_code;
  results.cases.push({ id: c.id, expected: c.expected, layer1: got, layer1_agrees: agrees, amep: AMEP[c.expected.state].amep, amep_relation: AMEP[c.expected.state].relation });
  console.log(`${agrees ? "agree " : "DIFFER"} ${c.id}: expected ${c.expected.state}/${c.expected.failure_code}, layer 1 ${got.state}/${got.failure_code} (key ${got.key}); AMEP: ${AMEP[c.expected.state].relation}`);
}
writeFileSync(join(here, "results-key-rotation.json"), JSON.stringify(results, null, 1) + "\n");
console.log(`${results.cases.filter(c => c.layer1_agrees).length}/${results.cases.length} agree at layer 1; corpus pin ${pin}`);
