#!/usr/bin/env node
// The APS key-rotation-historical family (Agent-Authority-Conformance/aps-conformance-suite) as AMEP evidence, with AMEP's
// issuance-time rules (spec 12.4 and 12.4.1, suite v0.3.22, stafordtituss/amep#125). Reads the corpus's JSON only.
//   node interop/aps-key-rotation/run.mjs
// Inputs: fixtures/key-rotation-historical/delegations.json and vectors.json at corpus commit a282797, vendored unchanged.
// Each APS record becomes an AMEP mandate with the same issued_at, signed by the same key: K1 and K2 are derived from the
// fixture's published labels (mint.py), and checked against the fixture's public keys. In the AMEP key set, K1's interval
// ends at the rotation boundary and K2's starts there. The fixture's boundary evidence, which its test profile accepts as
// proof of signing time, is carried as K1's retirement manifest: the grants the key set says K1 signed before it retired.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const { Key, keyset, sdk, verifyPacket, digest } = await import(join(here, "../../packages/js/src/index.mjs"));
const pin = "a282797975a39a8479f0313b4538310eba030c28";
const dir = join(here, "vendor");
const fx = JSON.parse(readFileSync(join(dir, "delegations.json"), "utf8"));
const vs = JSON.parse(readFileSync(join(dir, "vectors.json"), "utf8"));
const seedKey = hexSeed => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(hexSeed, "hex")]), format: "der", type: "pkcs8" });
const apsSeed = label => createHash("sha256").update(`aps-conformance-suite:krh:${label}`).digest("hex");
const pkcs8 = l => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), createHash("sha256").update(`amep-aps-krh-v1:${l}`).digest()]), format: "der", type: "pkcs8" });
const K = { K1: new Key("krh-key-1", ["issuer"], seedKey(apsSeed("key-1:v1"))), K2: new Key("krh-key-2", ["issuer"], seedKey(apsSeed("key-2:v1"))) };
const HOST = new Key("krh-agent-host", ["host"], pkcs8("host")), OBS = new Key("krh-observer", ["observer"], pkcs8("observer"));
const KEYS = keyset(K.K1, K.K2, HOST, OBS);
for (const n of ["K1", "K2"]) if (KEYS[K[n].kid].x !== fx.keys[n]) throw new Error(`${n} derived from the published label does not match the fixture's key`);
KEYS[K.K1.kid] = { ...KEYS[K.K1.kid], operator: "op:krh-principal.example", clock_skew: 1, exp: fx.rotation_boundary };
KEYS[K.K2.kid] = { ...KEYS[K.K2.kid], operator: "op:krh-principal.example", clock_skew: 1, nbf: fx.rotation_boundary };
KEYS[HOST.kid] = { ...KEYS[HOST.kid], operator: "op:agent-host.example", clock_skew: 1 };
KEYS[OBS.kid] = { ...KEYS[OBS.kid], operator: "op:observer.example", clock_skew: 1 };
const sign = (k, o) => k.sign(o, { v: 2 });

const mandateFor = (rec, signer) => sign(K[signer], { ...sdk.mandate("m-1", rec.issuer, sdk.claims(rec.authority.scope.grants, ["aps:resource/*"], "write_shared",
  rec.authority.time.not_after, { nbf: rec.authority.time.not_before, depth: rec.authority.depth.remaining }), { subjectAgent: rec.subject }),
  issued_at: rec.issued_at, "x-aps": { delegation_id: rec.delegation_id } });
const AS = { valid: "preserved", invalid: "unresolved (signature, key_status)", indeterminate: "unresolved (proof_of_existence)" };
const out = { corpus: "Agent-Authority-Conformance/aps-conformance-suite", family: "key-rotation-historical", pin, cases: [] };
const manifest = [];
const built = vs.cases.map(c => {
  const rec = fx.records[c.record], m = mandateFor(rec, c.signed_with);
  if (c.signed_with === "K1" && fx.boundary_evidence?.[rec.issued_at]?.attests_before_boundary === true) manifest.push(digest(m));
  return [c, rec, m];
});
KEYS[K.K1.kid].retirement = { grants: manifest.sort() };
mkdirSync(join(here, "packets"), { recursive: true });
for (const [c, rec, m] of built) {
  const now = fx.now;
  const objs = [m, sign(HOST, sdk.interpretation("a-1", "aps:action", "aps-04", { source: "curated" })),
    sign(HOST, sdk.invocation("i-1", "m-1", "a-1", now, rec.authority.scope.grants[0], "aps:resource/r-1", "write_shared", { actor: rec.subject })),
    sign(OBS, sdk.effect("e-1", "i-1", "krh-observer", "L2", sdk.effectBody(rec.authority.scope.grants[0], "aps:resource/r-1", "write_shared", now)))];
  const packet = sdk.packet(objs, { amepVersion: "0.3" });
  writeFileSync(join(here, "packets", `${c.id}.json`), JSON.stringify(packet, null, 1) + "\n");
  const { verdict, results } = verifyPacket(packet, KEYS);
  const r = results.find(x => x.outcome !== "preserved") ?? {};
  const got = verdict.outcome === "preserved" ? "preserved" : `${verdict.outcome} (${r.gaps?.[0]?.need ?? ""}${r.gaps?.[0]?.cause ? ", " + r.gaps[0].cause : ""})`;
  const expectedAmep = AS[c.expected.state];
  out.cases.push({ id: c.id, aps_expected: c.expected, amep: got, amep_expected_from_mapping: expectedAmep, agrees: got === expectedAmep });
  console.log(`${got === expectedAmep ? "ok  " : "FAIL"} ${c.id}: APS ${c.expected.state}${c.expected.failure_code ? "/" + c.expected.failure_code : ""}; AMEP ${got}`);
}
writeFileSync(join(here, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
writeFileSync(join(here, "results.json"), JSON.stringify(out, null, 1) + "\n");
console.log(`${out.cases.filter(c => c.agrees).length}/${out.cases.length} as mapped; corpus pin ${pin}`);
