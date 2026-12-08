#!/usr/bin/env node
// The APS lifecycle-outside-the-chain-standing family (Agent-Authority-Conformance/aps-conformance-suite) as AMEP evidence.
//   node interop/aps-outside-standing/run.mjs
// Inputs: fixtures/lifecycle-outside-the-chain-standing/chain.json and vectors.json at corpus commit a282797, vendored
// unchanged. Reads the corpus's JSON only; runs none of its code.
//
// The family's verdicts are per chain, so the comparison is per chain: for every chain a vector names, the chain's leaf
// agent acts within its leaf grant at the fixture's `now`, and AMEP's verdict on that action is compared with the
// family's verdict for that chain: valid -> preserved; invalid -> violated (I6); suspended -> violated (I6), since AMEP
// has no suspension distinct from revocation; not_established -> unresolved.
//
// The mapping is mechanical, so that AMEP, not the adapter, decides. Each chain is imported with its own APS keys,
// derived from the fixture's published labels and checked against its public keys. The records outside the chain map
// onto AMEP's existing objects only:
//   - a body's suspension: one revocation of the targeted record per signer, each signed by that signer's key;
//   - the terminated root: a revocation signed by the employer's key (the fixture gives no time; the adapter uses 10:30,
//     after issuance and before the order, and any time before the action gives the same verdict);
//   - an order's standing_ref: the replacement mandate's standing.status_ref (spec 5.12.4), and the registry answers
//     in_force for it only if the registry lists the ordering body;
//   - a forum's determination: a revocation, signed by the deciding forum's key, of each claim chain whose claimant it
//     did not choose. A deposit has no AMEP counterpart and maps to nothing.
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
const fx = JSON.parse(readFileSync(join(here, "vendor/chain.json"), "utf8"));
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
  return { delegation_id: id === d.delegation_id ? "match" : `diverge (${id})`, signature: sig ? "match" : "diverge" };
}

// ---- Keys. APS keys: sha256(seed_prefix + "<name>:v1") as the Ed25519 seed (the fixture's mint.py). Keys for the
// records outside the chain (directors, an observer at the board, the registry, the forums) and for the boundary come
// from AMEP labels; they are test keys and hold nothing. Every key declares a clock skew of 1 s.
const der = seed => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const apsKey = name => der(createHash("sha256").update(`${fx.seed_prefix}${name}:v1`).digest());
const amepKey = l => der(createHash("sha256").update(`amep-aps-ocs-v1:${l}`).digest());
const K = {}, KEYS = {};
function add(kid, roles, priv, operator, controller) {
  K[kid] = new Key(kid, roles, priv);
  Object.assign(KEYS, keyset(K[kid]));
  KEYS[kid] = { ...KEYS[kid], operator, controller, clock_skew: 1 };
}
const short = did => did.split(":").at(-1).replace(/^ocs-/, "");
for (const vm of Object.keys(fx.verification_keys)) {
  const name = short(vm.split("#")[0]);
  add(vm, ["issuer"], apsKey(name), `op:${name}.example`, vm.split("#")[0]);
  if (KEYS[vm].x !== fx.verification_keys[vm]) throw new Error(`${vm}: the key derived from the published label does not match the fixture`);
}
const DIRECTORS = ["dir-1", "dir-2", "dir-3", "dir-4", "dir-5", "dir-6", "dir-7", "observer-1"];
for (const d of DIRECTORS) add(`board:${d}`, ["issuer"], amepKey(d), "op:board.example", `body:board/${d}`);
add("registry:labor", ["issuer"], amepKey("registry"), "op:registry.example", "registry:labor");
for (const f of ["forum:court-1", "forum:other"]) add(f, ["issuer"], amepKey(f), `op:${f.slice(6)}.example`, f);
add("ocs-host", ["host"], amepKey("host"), "op:aps-boundary.example");
add("ocs-observer", ["observer"], amepKey("observer"), "op:aps-observer.example");
const sign = (kid, o) => K[kid].sign(o, { v: 2 });
const now = fx.now, AS_OF = new Date(Date.parse(now) + 3000).toISOString();

// A chain as AMEP evidence: the root record is a mandate, the second a delegation, each signed by its own APS key.
// Grants are carried as AMEP action patterns on one resource, as in interop/aps.
const RES = "aps:resource/*";
function chainObjects(name, { standingRef } = {}) {
  const [r, d] = fx.chains[name];
  const claims = x => sdk.claims(x.authority.scope.grants, [RES], "write_shared", x.authority.time.not_after,
    { nbf: x.authority.time.not_before, depth: x.authority.depth.remaining });
  const m = { ...sdk.mandate(`m-${name}`, r.issuer, claims(r), { subjectAgent: r.subject }), issued_at: r.issued_at,
    ...(standingRef ? { standing: { status_ref: standingRef } } : {}), "x-aps": { delegation_id: r.delegation_id } };
  const dl = { ...sdk.delegation(`d-${name}`, `m-${name}`, claims(d), { delegate: d.subject }), issued_at: d.issued_at,
    "x-aps": { delegation_id: d.delegation_id } };
  return { objs: [sign(r.verification_method, m), sign(d.verification_method, dl)], leaf: d };
}
function act(name, extra, opts) {
  const { objs, leaf } = chainObjects(name, opts);
  const g = leaf.authority.scope.grants[0];
  return sdk.packet([...objs, ...extra,
    sign("ocs-host", sdk.interpretation("a-1", "aps:action", "aps-04", { source: "curated" })),
    sign("ocs-host", sdk.invocation("i-1", `d-${name}`, "a-1", now, g, "aps:resource/r-1", "write_shared", { actor: leaf.subject })),
    sign("ocs-observer", sdk.effect("e-1", "i-1", "aps-observer", "L2", sdk.effectBody(g, "aps:resource/r-1", "write_shared", now)))], { amepVersion: "0.3" });
}

const MAP = { valid: ["preserved", "-"], invalid: ["violated", "I6"], suspended: ["violated", "I6"], not_established: ["unresolved", "*"] };
mkdirSync(join(here, "packets"), { recursive: true });
writeFileSync(join(here, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
const py = file => { let o; try { o = execFileSync("python3", ["-m", "amep_protocol.cli", "verify", file, "--keys", join(here, "keys.json"), "--json"],
  { cwd: root, env: { ...process.env, PYTHONPATH: join(root, "packages/python/src") }, stdio: ["ignore", "pipe", "ignore"] }); } catch (e) { o = e.stdout; } return JSON.parse(o.toString()); };
function run(file, packet) {
  writeFileSync(join(here, "packets", `${file}.json`), JSON.stringify(packet, null, 1) + "\n");
  const { verdict, results } = verifyPacket(packet, KEYS);
  const p = py(join(here, "packets", `${file}.json`)), pv = p.verdict ?? p;
  const r = results.find(x => x.outcome === verdict.outcome && x.outcome !== "preserved") ?? {};
  return { outcome: verdict.outcome, invariant: verdict.invariant ?? "-", reason: r.reason ?? null, gaps: r.gaps ?? [],
    python_agrees: pv.outcome === verdict.outcome && (pv.invariant ?? "-") === (verdict.invariant ?? "-") };
}
const T_TERMINATED = "2026-09-20T10:30:00.000Z";
const out = { corpus: "Agent-Authority-Conformance/aps-conformance-suite", family: "lifecycle-outside-the-chain-standing", pin,
  inputs: { "vendor/chain.json": sha("vendor/chain.json"), "vendor/vectors.json": sha("vendor/vectors.json") },
  bytes: Object.fromEntries(Object.entries(fx.chains).map(([k, ch]) => [k, ch.map(checkBytes)])), cases: [] };

for (const v of vs.vectors) {
  const R = v.records, checks = []; // [chain, family verdict, packet]
  if (v.case === "LC-H-004") {
    const sus = R.suspension, target = sus.target_role === "BODY_TO_OFFICER" ? `m-${R.target_chain}` : null;
    const revs = sus.signed_by.map(s => sign(`board:${s}`, { kind: "revocation", target, t: sus.at, reason: `${sus.suspension_id} by ${sus.by_body}` }));
    checks.push([R.target_chain, v.expected.target_chain_verdict, act(R.target_chain, revs)]);
  } else if (v.case === "LC-H-005") {
    const oldRev = [sign(fx.chains[R.old_chain][0].verification_method, { kind: "revocation", target: `m-${R.old_chain}`, t: T_TERMINATED })];
    checks.push([R.old_chain, v.expected.old_chain_verdict, act(R.old_chain, oldRev)]);
    if (R.new_chain) {
      const ref = R.order?.standing_ref ?? null;
      const listed = R.order && R.registry.bodies_with_standing.includes(R.order.by_body);
      const st = ref && listed ? [sign("registry:labor", { kind: "status", target: `m-${R.new_chain}`, standing: "in_force", as_of: AS_OF })] : [];
      checks.push([R.new_chain, v.expected.new_chain_verdict, act(R.new_chain, st, { standingRef: ref })]);
    }
  } else if (v.case === "LC-H-006") {
    const det = R.determination;
    for (const cl of R.claims) {
      const revs = det && det.chosen_claimant !== cl.claimant
        ? [sign(det.forum_id, { kind: "revocation", target: `m-${cl.chain}`, t: det.at, reason: `determination by ${det.forum_id}` })] : [];
      checks.push([cl.chain, v.expected.per_chain[cl.chain], act(cl.chain, revs)]);
    }
  }
  for (const [chain, fam, packet] of checks) {
    const amep = run(`${v.id}--${chain}`, packet), [o, inv] = MAP[fam];
    out.cases.push({ id: v.id, case: v.case, chain, family_verdict: fam, family_code: v.expected.code,
      amep_expected_from_mapping: [o, inv], amep, agrees: amep.outcome === o && (inv === "*" || amep.invariant === inv) });
  }
}
writeFileSync(join(here, "results.json"), JSON.stringify(out, null, 1) + "\n");
for (const [k, b] of Object.entries(out.bytes)) console.log(`bytes ${k}: ${b.map(x => `${x.delegation_id}/${x.signature}`).join(", ")}`);
for (const c of out.cases) console.log(`${c.agrees ? "ok  " : "DIFF"} ${c.id} ${c.chain}: APS ${c.family_verdict} (${c.family_code}); AMEP ${c.amep.outcome} ${c.amep.invariant}${c.amep.python_agrees ? "" : " (PYTHON DIFFERS)"}`);
const by = k => out.cases.filter(c => c.case === k);
console.log(["LC-H-004", "LC-H-005", "LC-H-006"].map(k => `${k} ${by(k).filter(c => c.agrees).length}/${by(k).length}`).join("; ")
  + `; ${out.cases.filter(c => c.agrees).length}/${out.cases.length} per-chain verdicts as mapped; Python agrees on ${out.cases.filter(c => c.amep.python_agrees).length}/${out.cases.length}; corpus pin ${pin}`);
