#!/usr/bin/env node
// An independent run of the Agent Passport System conformance corpus (Agent-Authority-Conformance/aps-conformance-suite,
// an LF Decentralized Trust lab) with AMEP's code, Mode B in the corpus's own terms (docs/RUN-REPORT.md): nothing from
// the APS SDKs or the corpus's runners is used. Two layers per case:
//   1. bytes: each AuthorityDelegationV1's delegation_id and Ed25519 signature recomputed from draft-pidlisnyi-aps-04
//      section 4.1 alone, with AMEP's own RFC 8785 canonicalizer;
//   2. verdict: the same chain as AMEP evidence, with the case's revocation-resolver answers as signed status records,
//      evaluated by AMEP's verifier, and AMEP's outcome compared with the case's expected state:
//      valid -> preserved, invalid -> violated, indeterminate -> unresolved; the failing member's index -> AMEP's ref.
//   node interop/aps/run.mjs <path to an aps-conformance-suite checkout>
// Reads the corpus's JSON only; runs none of its code. Writes keys.json, results.json and packets/ next to this file.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, verify } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const here = dirname(fileURLToPath(import.meta.url));
const { Key, keyset, sdk, verifyPacket, canon } = await import(join(here, "../../packages/js/src/index.mjs"));
const corpus = process.argv[2];
if (!corpus) { console.error("usage: node interop/aps/run.mjs <aps-conformance-suite checkout>"); process.exit(2); }
const pin = execFileSync("git", ["-C", corpus, "rev-parse", "HEAD"]).toString().trim();
const read = p => JSON.parse(readFileSync(join(corpus, p), "utf8"));

// ---- Layer 1: draft-pidlisnyi-aps-04 section 4.1, from the text alone.
const tagged = (tag, o) => Buffer.concat([Buffer.from(tag, "ascii"), Buffer.from([0]), Buffer.from(canon(o), "utf8")]);
const without = (o, ...ks) => Object.fromEntries(Object.entries(o).filter(([k]) => !ks.includes(k)));
const rawPub = hex => createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(hex, "hex")]), format: "der", type: "spki" });
function checkBytes(d, keys) {
  const id = "sha256:" + createHash("sha256").update(tagged("APS-AUTHORITY-DELEGATION-ID-V1", without(d, "delegation_id", "signature"))).digest("hex");
  const pub = keys[d.verification_method];
  const sig = pub ? verify(null, tagged("APS-AUTHORITY-DELEGATION-SIGNATURE-V1", without(d, "signature")), rawPub(pub), Buffer.from(d.signature, "hex")) : false;
  return { delegation_id: id === d.delegation_id ? "match" : `diverge (recomputed ${id})`, signature: sig ? "match" : "diverge" };
}

// ---- Layer 2: the chain as AMEP evidence. The corpus's records are signed by APS keys AMEP doesn't hold as AMEP
// keys, so this adapter carries each verified record over under its own import key, keeping the APS delegation_id in
// x-aps. The chain fixtures test chain verification alone and carry no action, so the adapter supplies one: the leaf
// acting within its grant at the fixture's `now`, recorded by an observer run by a separate operator. The AMEP verdict
// is then a verdict on the chain.
const pkcs8 = kid => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`amep-aps-interop-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });
const IMPORT = new Key("aps-import", ["issuer"], pkcs8("aps-import"));
const HOST = new Key("aps-adapter-host", ["host"], pkcs8("aps-adapter-host"));
const OBSERVER = new Key("aps-adapter-observer", ["observer"], pkcs8("aps-adapter-observer"));
const KEYS = keyset(IMPORT, HOST, OBSERVER);
// In APS one enforcement boundary queries the revocation resolver and dispatches the action (draft -04 sections 2.5
// and 4.3), so the status and the call come from one clock: one operator for the import and host keys. The effect is
// recorded by an observer of another operator, as AMEP requires for a write the agent's side doesn't vouch for (I10).
KEYS[IMPORT.kid].operator = KEYS[HOST.kid].operator = "op:aps-boundary.example";
KEYS[OBSERVER.kid].operator = "op:aps-observer.example";
const sign = (k, o) => k.sign(o, { v: 2 });
const RESOURCE = "aps:resource/r-1";

// The draft's resolver answers: only the exact strings "active" and "revoked" are recognized (section 4.3); anything
// else, or no answer, is not established, which in AMEP is a missing revocation status.
const answerFor = (resolver, i) => {
  if (resolver.mode === "throw") return { thrown: true };
  const v = resolver.mode === "constant" ? resolver.value : resolver.values[i];
  return { value: v };
};
function packetFor(chain, now, resolver) {
  const objs = [], ids = chain.map((_, i) => (i === 0 ? "m-root" : `d-${i}`));
  chain.forEach((d, i) => {
    const a = d.authority, claimSet = sdk.claims(a.scope.grants, [`aps:resource/*`], "write_shared", a.time.not_after,
      { nbf: a.time.not_before, depth: a.depth.remaining });
    const xaps = { "x-aps": { delegation_id: d.delegation_id, issuer: d.issuer, subject: d.subject } };
    objs.push(sign(IMPORT, i === 0
      ? { ...sdk.mandate(ids[0], d.issuer, claimSet, { subjectAgent: d.subject, statusRef: `aps:status/${d.delegation_id}` }), ...xaps }
      : { ...sdk.delegation(ids[i], ids[i - 1], claimSet, { delegate: d.subject }), revocation: { status_ref: `aps:status/${d.delegation_id}` }, ...xaps }));
    const ans = answerFor(resolver, i);
    if (ans.value === "active") objs.push(sign(IMPORT, { kind: "status", target: ids[i], as_of: now }));
    else if (ans.value === "revoked") objs.push(sign(IMPORT, { kind: "status", target: ids[i], as_of: now, revoked_at: now }));
  });
  const leaf = chain.at(-1);
  objs.push(sign(HOST, sdk.interpretation("a-1", "aps:action", "aps-04", { source: "curated" })));
  objs.push(sign(HOST, sdk.invocation("i-1", ids.at(-1), "a-1", now, leaf.authority.scope.grants[0], RESOURCE, "write_shared", { actor: leaf.subject })));
  objs.push(sign(OBSERVER, sdk.effect("e-1", "i-1", "aps-boundary", "L2", sdk.effectBody(leaf.authority.scope.grants[0], RESOURCE, "write_shared", now))));
  return { packet: sdk.packet(objs, { amepVersion: "0.3" }), ids };
}
const AS = { valid: "preserved", invalid: "violated", indeterminate: "unresolved" };

const families = [
  { name: "ancestor-revocation-chain", chain: "fixtures/ancestor-revocation-chain/chain.json", vectors: "fixtures/ancestor-revocation-chain/vectors.json" },
  { name: "revocation-resolution-forward-compat", chain: "fixtures/revocation-resolution-forward-compat/chain.json", vectors: "fixtures/revocation-resolution-forward-compat/vectors.json" },
];
mkdirSync(join(here, "packets"), { recursive: true });
const results = { corpus: "Agent-Authority-Conformance/aps-conformance-suite", pin, mode: "B", families: {} };
let n = 0, agree = 0;
for (const f of families) {
  const fx = read(f.chain), vs = read(f.vectors);
  const bytes = fx.chain.map(d => checkBytes(d, fx.verification_keys));
  const out = results.families[f.name] = { chain_sha256: createHash("sha256").update(readFileSync(join(corpus, f.chain))).digest("hex"), bytes, cases: [] };
  for (const c of vs.cases) {
    const { packet, ids } = packetFor(fx.chain, fx.now, c.resolver);
    writeFileSync(join(here, "packets", `${c.id}.json`), JSON.stringify(packet, null, 1) + "\n");
    const { verdict, results: rs } = verifyPacket(packet, KEYS);
    const r = rs.find(x => x.outcome === verdict.outcome && x.outcome !== "preserved") ?? {};
    // The member AMEP names: an unresolved result's gap ref. A violated I6 result names no member (its reason says
    // only "ancestor revoked"), so there the location is "not reported", a difference in what AMEP reports, kept
    // apart from the outcome.
    const ref = r.gaps?.[0]?.ref ?? null;
    const expectRef = c.expected.failure_index === null ? null : ids[c.expected.failure_index];
    const ok = verdict.outcome === AS[c.expected.state];
    const location = expectRef === null ? "n/a" : ref === null ? "not reported" : ref === expectRef ? "match" : `diverge (AMEP names ${ref})`;
    n++; if (ok) agree++;
    out.cases.push({ id: c.id, expected: c.expected, amep: { outcome: verdict.outcome, invariant: r.invariant ?? null, ref, gaps: r.gaps ?? [], reason: r.reason ?? null }, outcome_agrees: ok, location });
  }
}
writeFileSync(join(here, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
writeFileSync(join(here, "results.json"), JSON.stringify(results, null, 1) + "\n");
for (const [k, f] of Object.entries(results.families)) {
  console.log(`${k}: bytes ${f.bytes.every(b => b.delegation_id === "match" && b.signature === "match") ? "all match" : JSON.stringify(f.bytes)}`);
  for (const c of f.cases) console.log(`  ${c.outcome_agrees ? "agree " : "DIFFER"} ${c.id}: expected ${c.expected.state}@${c.expected.failure_index}, AMEP ${c.amep.outcome} ${c.amep.invariant ?? ""}; location ${c.location}`);
}
const loc = Object.values(results.families).flatMap(f => f.cases.map(c => c.location));
console.log(`${agree}/${n} outcomes agree; location: ${["match", "not reported"].map(k => `${loc.filter(l => l === k).length} ${k}`).join(", ")}, ${loc.filter(l => l.startsWith("diverge")).length} diverge; corpus pin ${pin}`);
