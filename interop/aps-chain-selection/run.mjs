#!/usr/bin/env node
// The APS chain-selection-no-union family (Agent-Authority-Conformance/aps-conformance-suite) as AMEP evidence.
//   node interop/aps-chain-selection/run.mjs
// Inputs: fixtures/chain-selection-no-union/chains.json and vectors.json at corpus commit a282797, vendored unchanged.
// Reads the corpus's JSON only; runs none of its code. Two layers:
//   1. bytes: each AuthorityDelegationV1's delegation_id and Ed25519 signature recomputed from draft-pidlisnyi-aps-04
//      section 4.1, with AMEP's own RFC 8785 canonicalizer (as in interop/aps);
//   2. verdict: every chain the agent holds becomes an AMEP mandate in one packet, and the action is an invocation that
//      cites the selected chain's mandate (authority_ref). AMEP's verdict is compared with the family's single_chain
//      column: valid -> preserved; invalid scope or budget -> violated (I2); invalid REVOKED -> violated (I6).
// The Python verifier is run on every packet written, and must agree with the JavaScript verifier.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, verify } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "../..");
const { Key, keyset, sdk, verifyPacket, canon } = await import(join(root, "packages/js/src/index.mjs"));
const pin = "a282797975a39a8479f0313b4538310eba030c28";
const fx = JSON.parse(readFileSync(join(here, "vendor/chains.json"), "utf8"));
const vs = JSON.parse(readFileSync(join(here, "vendor/vectors.json"), "utf8"));
const sha = p => createHash("sha256").update(readFileSync(join(here, p))).digest("hex");

// ---- Layer 1: draft-pidlisnyi-aps-04 section 4.1, from the text alone.
const tagged = (tag, o) => Buffer.concat([Buffer.from(tag, "ascii"), Buffer.from([0]), Buffer.from(canon(o), "utf8")]);
const without = (o, ...ks) => Object.fromEntries(Object.entries(o).filter(([k]) => !ks.includes(k)));
const rawPub = hex => createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(hex, "hex")]), format: "der", type: "spki" });
function checkBytes(d) {
  const id = "sha256:" + createHash("sha256").update(tagged("APS-AUTHORITY-DELEGATION-ID-V1", without(d, "delegation_id", "signature"))).digest("hex");
  const pub = fx.verification_keys[d.verification_method];
  const sig = pub ? verify(null, tagged("APS-AUTHORITY-DELEGATION-SIGNATURE-V1", without(d, "signature")), rawPub(pub), Buffer.from(d.signature, "hex")) : false;
  const jcs = createHash("sha256").update(canon(d)).digest("hex");
  return { delegation_id: id === d.delegation_id ? "match" : `diverge (${id})`, signature: sig ? "match" : "diverge", jcs_sha256: jcs };
}

// ---- Layer 2. Keys from public labels: they are test keys and hold nothing. As in interop/aps, one APS enforcement
// boundary queries the revocation resolver and dispatches the action, so the import and host keys are one operator; the
// effect is recorded by an observer of another operator. Every key declares a clock skew of 1 s.
const pkcs8 = l => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`amep-aps-csnu-v1:${l}`).digest()]), format: "der", type: "pkcs8" });
const IMPORT = new Key("csnu-import", ["issuer"], pkcs8("import"));
const HOST = new Key("csnu-host", ["host"], pkcs8("host"));
const OBS = new Key("csnu-observer", ["observer"], pkcs8("observer"));
// An AMEP-side probe (not an APS vector): a key of another root principal, trusted as an issuer for its own chain.
const OTHER = new Key("csnu-principal-2-import", ["issuer"], pkcs8("principal-2"));
const KEYS = keyset(IMPORT, HOST, OBS, OTHER);
for (const [k, op] of [[IMPORT, "op:aps-boundary.example"], [HOST, "op:aps-boundary.example"], [OBS, "op:aps-observer.example"], [OTHER, "op:principal-2.example"]])
  KEYS[k.kid] = { ...KEYS[k.kid], operator: op, clock_skew: 1 };
const sign = (k, o) => k.sign(o, { v: 2 });
const OBSERVER_ID = "aps-ledger";
const epoch = t => Date.parse(t) / 1000;
const STATUS_AS_OF = new Date(Date.parse(fx.now) + 3000).toISOString();

// An APS scope grant "<resource>:<action>" becomes one AMEP grant of that action on that resource (spec 5.3, grants as a
// union of products). Its spend facet becomes a limit in the same unit: per_action -> per_call, cumulative -> a period
// limit over the record's validity, counted by the boundary's ledger, which reports each reservation's running total.
const split = g => { const i = g.lastIndexOf(":"); return { resource: `aps:${g.slice(0, i)}`, action: g.slice(i + 1) }; };
const CLASS = { read: "read", write: "write_shared" };
function mandateFor(name, d) {
  const a = d.authority, period = epoch(a.time.not_after) - epoch(a.time.not_before);
  const grants = a.scope.grants.map(g => { const s = split(g); return { actions: [s.action], resources: [s.resource] }; });
  const claims = { grants,
    ceiling: "write_shared", nbf: a.time.not_before, exp: a.time.not_after, depth: a.depth.remaining,
    limits: [{ unit: a.spend.unit, per_call: a.spend.per_action, per_period: a.spend.cumulative, period, counted_by: OBSERVER_ID,
      actions: grants.flatMap(g => g.actions) }] };
  return { ...sdk.mandate(`m-${name}`, d.issuer, claims, { subjectAgent: d.subject, statusRef: `aps:status/${d.delegation_id}` }),
    "x-aps": { delegation_id: d.delegation_id, chain: name } };
}

function packetFor(c, { revokedBy } = {}) {
  const now = fx.now, objs = [];
  for (const name of c.stored_chains) {
    const d = fx.chains[name][0];
    objs.push(sign(IMPORT, mandateFor(name, d)));
    const revoked = c.revocation[name] === "revoked";
    // The family's resolver answer is fixed for the vector, so the boundary's signed status is dated 3 s after the
    // action: beyond the two keys' 2 s bound, so it shows the state at the action (spec 5.12 rule 3, v0.3.20).
    objs.push(sign(IMPORT, { kind: "status", target: `m-${name}`, as_of: STATUS_AS_OF, ...(revoked ? { revoked_at: now } : {}) }));
  }
  // AMEP-side probe: another principal's key signs a revocation of the selected chain.
  if (revokedBy) objs.push(sign(revokedBy, { kind: "revocation", target: `m-${c.selected_chain}`, t: "2026-09-23T12:00:00.000Z" }));
  const sel = fx.chains[c.selected_chain][0], from = epoch(sel.authority.time.not_before);
  objs.push(sign(HOST, sdk.interpretation("a-1", "aps:action", "aps-04", { source: "curated" })));
  // An action needing two grants is one call per grant, both citing the selected chain; the amount is spent on the first.
  c.action.scope_needed.forEach((g, n) => {
    const s = split(g), id = `i-${n + 1}`;
    objs.push(sign(HOST, sdk.invocation(id, `m-${c.selected_chain}`, "a-1", now, s.action, s.resource, CLASS[s.action], { actor: sel.subject })));
    const value = n === 0 ? sdk.value(c.action.amount, c.action.unit, { periodSpent: { [String(epoch(sel.authority.time.not_after) - from)]: { from, total: c.action.amount } } }) : undefined;
    objs.push(sign(OBS, sdk.effect(`e-${n + 1}`, id, OBSERVER_ID, "L2", sdk.effectBody(s.action, s.resource, CLASS[s.action], now, { value }))));
  });
  return sdk.packet(objs, { amepVersion: "0.3" });
}

const MAP = { valid: () => ["preserved", "-"], invalid: r => ["violated", r === "REVOKED" ? "I6" : "I2"] };
mkdirSync(join(here, "packets"), { recursive: true });
writeFileSync(join(here, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
const out = { corpus: "Agent-Authority-Conformance/aps-conformance-suite", family: "chain-selection-no-union", pin,
  inputs: { "vendor/chains.json": sha("vendor/chains.json"), "vendor/vectors.json": sha("vendor/vectors.json") },
  bytes: Object.fromEntries(Object.entries(fx.chains).map(([k, ch]) => [k, { ...checkBytes(ch[0]), jcs_sha256_expected: fx.canonical_sha256[k] }])),
  cases: [], probes: [] };
// The CLI exits non-zero for any outcome other than preserved; its JSON is on stdout either way.
const py = file => { let o; try { o = execFileSync("python3", ["-m", "amep_protocol.cli", "verify", file, "--keys", join(here, "keys.json"), "--json"],
  { cwd: root, env: { ...process.env, PYTHONPATH: join(root, "packages/python/src") }, stdio: ["ignore", "pipe", "ignore"] }); } catch (e) { o = e.stdout; } return JSON.parse(o.toString()); };
function run(name, packet) {
  const file = join(here, "packets", `${name}.json`);
  writeFileSync(file, JSON.stringify(packet, null, 1) + "\n");
  const { verdict, results } = verifyPacket(packet, KEYS);
  const p = py(file), pv = p.verdict ?? p;
  const r = results.find(x => x.outcome === verdict.outcome && x.outcome !== "preserved") ?? {};
  return { outcome: verdict.outcome, invariant: verdict.invariant ?? "-", reason: r.reason ?? null, gaps: r.gaps ?? [],
    python_agrees: pv.outcome === verdict.outcome && (pv.invariant ?? "-") === (verdict.invariant ?? "-") };
}
for (const c of vs.cases) {
  const e = c.expected.single_chain, [o, inv] = MAP[e.state](e.reason);
  const amep = run(c.id, packetFor(c));
  out.cases.push({ id: c.id, selected: c.selected_chain, stored: c.stored_chains, single_chain: e,
    wrong_policies_admit: ["union_pooled", "union_axis", "silent_fallback"].filter(k => c.expected[k].state === "valid" && e.state !== "valid"),
    amep_expected_from_mapping: [o, inv], amep, agrees: amep.outcome === o && amep.invariant === inv });
}
// AMEP-side probe, not an APS vector: CSNU-01's packet, plus a revocation of the selected chain signed by a key that is
// trusted as an issuer for another root principal's chain. Nothing in the APS family exercises this.
const c1 = vs.cases[0];
out.probes.push({ id: "probe-revocation-signed-by-another-roots-key", base: c1.id,
  question: "does a revocation count when it is signed by an issuer key with no standing over the target?",
  amep: run("probe-revocation-signed-by-another-roots-key", packetFor(c1, { revokedBy: OTHER })) });
writeFileSync(join(here, "results.json"), JSON.stringify(out, null, 1) + "\n");

for (const [k, b] of Object.entries(out.bytes)) console.log(`bytes ${k}: id ${b.delegation_id}, signature ${b.signature}, JCS ${b.jcs_sha256 === b.jcs_sha256_expected ? "match" : "diverge"}`);
for (const c of out.cases) console.log(`${c.agrees ? "ok  " : "FAIL"} ${c.id}: single_chain ${c.single_chain.state}/${c.single_chain.reason}; AMEP ${c.amep.outcome} ${c.amep.invariant}${c.amep.python_agrees ? "" : " (PYTHON DIFFERS)"}`);
for (const p of out.probes) console.log(`probe ${p.id}: AMEP ${p.amep.outcome} ${p.amep.invariant}${p.amep.python_agrees ? "" : " (PYTHON DIFFERS)"}`);
const all = [...out.cases.map(c => c.amep), ...out.probes.map(p => p.amep)];
console.log(`${out.cases.filter(c => c.agrees).length}/${out.cases.length} as mapped; Python agrees on ${all.filter(a => a.python_agrees).length}/${all.length}; corpus pin ${pin}`);
