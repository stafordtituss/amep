#!/usr/bin/env node
// Neutral Trust Infrastructure (NTI) receipts read as AMEP evidence: an interoperability mapping, not an endorsement.
// Input: the four synthetic receipts NTI published for this exchange (abisheakp197/Neutral-Trust-Infrastructure at
// 2917bb3, interop/amep/), vendored unchanged under vendor/ with their public keys, manifest and generator.
//   Layer 1, NTI: each receipt's key id, Merkle root, ML-DSA-87 signature and four leaves recomputed from the receipt
//            format (vendor/nti_receipt.py) and the generator's fixed inputs (vendor/generate.py). No NTI code is run.
//   Layer 2, AMEP: the same gate decision and chain status, carried as AMEP evidence and evaluated by both verifiers.
//   node interop/nti/run.mjs   (from the repository root) writes keys.json, results.json and packets/
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { execFileSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "../..");
const { Key, keyset, sdk, verifyPacket, digest } = await import(join(root, "packages/js/src/index.mjs"));
const PIN = "2917bb30fcc6b0d714377c356aca3fa62e7a5bf9";
const V = join(here, "vendor");
const sha256 = b => createHash("sha256").update(b).digest("hex");
const CASES = ["receipt-revoked", "receipt-unknown", "receipt-never-attempted", "receipt-same-operator"];

// ---- Layer 1: NTI's own format (vendor/nti_receipt.py). canonical_bytes is Python's json.dumps(sort_keys=True,
// separators=(",", ":"), ensure_ascii=False): sorted keys, no whitespace, UTF-8.
const canon = v => Array.isArray(v) ? `[${v.map(canon).join(",")}]`
  : v && typeof v === "object" ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canon(v[k])}`).join(",")}}`
  : JSON.stringify(v);
const LEAF = "nti-s5-leaf-v1:", NODE = "nti-s5-node-v1:";
const h = (...parts) => createHash("sha256").update(Buffer.concat(parts.map(p => Buffer.isBuffer(p) ? p : Buffer.from(p)))).digest();
function merkleRoot(leaves) {
  let level = leaves.map(l => h(LEAF, Buffer.from(l, "hex")));
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i + 1 < level.length; i += 2) next.push(h(NODE, level[i], level[i + 1]));
    if (level.length % 2) next.push(level[level.length - 1]);
    level = next;
  }
  return level[0].toString("hex");
}
// The generator's fixed inputs (vendor/generate.py), per case: what each leaf commits to. Recomputing the leaves from
// these shows which operator signed each receipt, since request.signer.operator sits inside the first leaf.
const OPERATOR = "org:example-lab", ASSESSOR = "org:external-assessor", AGENT = "agent:browser-01", CONTRACT = "contract:expense-approval";
const link = (status, attempted, source) => ({ token_id: "parent-grant", status, status_check_attempted: attempted, status_source: source });
const INPUTS = {
  "receipt-revoked": { verdict: "Deny", reasons: ["grant revoked"], links: [link("revoked", true, "policy_constant")], signer: ASSESSOR },
  "receipt-unknown": { verdict: "Deny", reasons: ["parent status unknown"], links: [link(null, true, "none")], signer: ASSESSOR },
  "receipt-never-attempted": { verdict: "Deny", reasons: ["parent status not checked"], links: [link(null, false, "not_attempted")], signer: ASSESSOR },
  "receipt-same-operator": { verdict: "Allow", reasons: ["granted"], links: [link("active", true, "policy_constant")], signer: OPERATOR },
};
const preimages = c => {
  const x = INPUTS[c];
  const request = { step: "submit_purchase_order", principal: `${AGENT}@${OPERATOR}`, contract: CONTRACT,
    params: { amount: 2400, currency: "USD", vendor: "acme" }, operator: OPERATOR, signer: { operator: x.signer, role: "sidecar" } };
  const ntiRequest = { token: "del-7f3a91", contract: CONTRACT, action: { kind: "submit_purchase_order", amount: 2400, currency: "USD" } };
  const ntiResponse = { verdict: x.verdict, chain: { links: x.links } };
  const decision = { verdict: x.verdict, reasons: x.reasons, policy: { id: "nti-interop", version: 1 } };
  return { request, ntiRequest, ntiResponse, decision };
};
const b64url = b => b.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function ntiCheck(c) {
  const bytes = readFileSync(join(V, "receipts", `${c}.json`));
  const r = JSON.parse(bytes), pub = Buffer.from(readFileSync(join(V, "keys", `${c}.pub`), "utf8").trim(), "hex");
  const out = { file_sha256: sha256(bytes), schema: r.schema, alg: r.signature.alg };
  out.key_id = r.signature.key_id === `sha256:${sha256(pub)}`;
  out.merkle_root = r.merkle_root === merkleRoot(r.leaves);
  const body = Object.fromEntries(Object.entries(r).filter(([k]) => k !== "signature"));
  const key = createPublicKey({ key: { kty: "AKP", alg: "ML-DSA-87", pub: b64url(pub) }, format: "jwk" });
  out.signature = cryptoVerify(null, Buffer.from(canon(body), "utf8"), key, Buffer.from(r.signature.value, "hex"));
  const p = preimages(c);
  out.leaves_from_generator = [p.request, p.ntiRequest, p.ntiResponse, p.decision].map(o => sha256(Buffer.from(canon(o), "utf8")))
    .every((d, i) => d === r.leaves[i]);
  out.diagnostics_match_leaf = canon(r.diagnostics) === canon(p.ntiResponse.chain) && canon(r.decision) === canon(p.decision);
  out.signer_operator = p.request.signer.operator;
  out.same_operator = p.request.signer.operator === p.request.operator;
  // A receipt edited after signing is refused: NTI's README case (Allow flipped to Deny), recomputed here.
  if (c === "receipt-same-operator") {
    const edited = { ...body, decision: { ...body.decision, verdict: "Deny" } };
    out.edited_copy_refused = !cryptoVerify(null, Buffer.from(canon(edited), "utf8"), key, Buffer.from(r.signature.value, "hex"));
  }
  return { r, out };
}

// ---- Layer 2: AMEP. An NTI receipt is a gate's signed decision on one attempted step, with what the gate established
// about the delegation chain. AMEP carries it as: the grant and its delegation (from the request NTI's leaves commit to),
// the agent's invocation of the step, the gate's pre-execution decision, and, where the gate established a status, a
// revocation status of the parent grant. AMEP keys are Ed25519 test keys from public labels; each AMEP record names the
// NTI receipt it carries (`x-nti`: correlation_id, the receipt file's SHA-256, its Merkle root).
// Mapping assumptions, stated in the README:
//   - the relying party accepts the gate as the status source for the parent grant (its key holds the issuer role);
//   - the gate is inline, so the call's time is the gate's recorded_at, and both clocks are declared exact (0 s).
const pkcs8 = l => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`amep-nti-interop-v1:${l}`).digest()]), format: "der", type: "pkcs8" });
const SITE = new Key("nti-site", ["issuer"], pkcs8("site"));          // issues the parent grant and the delegation
const HOST = new Key("agent-host", ["host"], pkcs8("host"));          // the agent's runtime: signs the call
const GATE = { [ASSESSOR]: new Key("nti-gate-external-assessor", ["host", "issuer"], pkcs8("gate-external")),
  [OPERATOR]: new Key("nti-gate-example-lab", ["host", "issuer"], pkcs8("gate-example-lab")) };
const KEYS = keyset(SITE, HOST, ...Object.values(GATE));
KEYS[SITE.kid].operator = OPERATOR; KEYS[HOST.kid].operator = OPERATOR;
KEYS[GATE[ASSESSOR].kid].operator = ASSESSOR; KEYS[GATE[OPERATOR].kid].operator = OPERATOR;
for (const k of Object.keys(KEYS)) KEYS[k].clock_skew = 0;
const sign = (k, o) => k.sign(o, { v: 2 });
const T = s => Math.floor(Date.parse(s) / 1000);

function amepPacket(c, r, l1) {
  const x = INPUTS[c], t = T(r.recorded_at), gate = GATE[l1.signer_operator];
  const tag = { correlation_id: r.correlation_id, receipt_sha256: l1.file_sha256, merkle_root: r.merkle_root };
  const grant = sign(SITE, sdk.mandate("parent-grant", OPERATOR,
    sdk.claims(["submit_purchase_order"], ["vendor:acme"], "financial", t + 86400, { depth: 1 }), { statusRef: "nti:parent-grant" }));
  const del = sign(SITE, sdk.delegation("del-7f3a91", "parent-grant",
    sdk.claims(["submit_purchase_order"], ["vendor:acme"], "financial", t + 3600, { depth: 0 }), { delegate: AGENT }));
  const interp = sign(HOST, sdk.interpretation("a-1", "nti:submit_purchase_order", "1", { source: "curated" }));
  const inv = sign(HOST, { ...sdk.invocation("i-1", "del-7f3a91", "a-1", t, "submit_purchase_order", "vendor:acme", "financial",
    { actor: AGENT, argsDigest: sdk.argsDigest({ amount: 2400, currency: "USD", vendor: "acme" }) }), "x-nti": tag });
  const outcome = x.verdict === "Allow" ? "preserved" : x.links[0].status === "revoked" ? "violated" : "unresolved";
  const dec = sign(gate, { ...sdk.decision("i-1", outcome, x.verdict === "Allow" ? "allow" : "deny", "pre_execution",
    { id: "g-1", invariant: outcome === "violated" ? "I6" : outcome === "unresolved" ? "I7" : "-", reason: x.reasons.join("; ") }), "x-nti": tag });
  const objs = [grant, del, interp, inv, dec];
  // Only a status the gate established becomes an AMEP status. NTI's null status (attempted with nothing to consult, or
  // never attempted) is no status at all; the distinction survives in the decision's x-nti and the gap's ref.
  const s = x.links[0];
  if (s.status === "revoked") objs.push(sign(gate, { ...sdk.status("parent-grant", t, { revokedAt: t }), "x-nti": tag }));
  if (s.status === "active") objs.push(sign(gate, { ...sdk.status("parent-grant", t), "x-nti": tag }));
  return sdk.packet(objs, { amepVersion: "0.3" });
}

const EXPECT = { "receipt-revoked": ["violated", "I6"], "receipt-unknown": ["unresolved", "I7"],
  "receipt-never-attempted": ["unresolved", "I7"], "receipt-same-operator": ["unresolved", "I7"] };   // a gate's Allow shows authority, not the executed payment (README)
mkdirSync(join(here, "packets"), { recursive: true });
writeFileSync(join(here, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
const results = { nti: `abisheakp197/Neutral-Trust-Infrastructure@${PIN} interop/amep/`, note: "an interoperability mapping, not an endorsement", cases: {} };
let ok = 0;
for (const c of CASES) {
  const { r, out: l1 } = ntiCheck(c);
  const p = amepPacket(c, r, l1);
  const file = join(here, "packets", `${c}.json`);
  writeFileSync(file, JSON.stringify(p, null, 1) + "\n");
  const { verdict, results: rs } = verifyPacket(p, KEYS);
  // the CLI exits non-zero for any verdict other than preserved, so its output is read either way
  const pyRun = () => { try { return execFileSync("python3", ["-m", "amep_protocol.cli", "verify", file, "--keys", join(here, "keys.json"), "--json"],
    { env: { ...process.env, PYTHONPATH: join(root, "packages/python/src") }, cwd: root }); } catch (e) { if (e.stdout && e.stdout.length) return e.stdout; throw e; } };
  const py = JSON.parse(pyRun().toString()).verdict;
  const l1ok = l1.key_id && l1.merkle_root && l1.signature && l1.leaves_from_generator && l1.diagnostics_match_leaf;
  const pass = l1ok && verdict.outcome === EXPECT[c][0] && (verdict.invariant ?? "-") === EXPECT[c][1]
    && py.outcome === verdict.outcome && (py.invariant ?? "-") === (verdict.invariant ?? "-");
  if (pass) ok++;
  const gaps = rs.flatMap(x => x.gaps || []);
  results.cases[c] = { nti: { verdict: INPUTS[c].verdict, link: INPUTS[c].links[0], ...l1 }, amep: { verdict, gaps, python: py },
    amep_expected: { outcome: EXPECT[c][0], invariant: EXPECT[c][1] }, packet_sha256: digest(p) };
  console.log(`${pass ? "ok  " : "FAIL"} ${c}: NTI ${INPUTS[c].verdict} (${INPUTS[c].links[0].status ?? "null"}, ${INPUTS[c].links[0].status_source}); `
    + `NTI layer ${l1ok ? "verified" : "NOT verified"}; AMEP ${verdict.outcome} ${verdict.invariant ?? ""}${gaps[0] ? ` (need ${gaps[0].need})` : ""}; Python ${py.outcome} ${py.invariant ?? ""}`);
}
writeFileSync(join(here, "results.json"), JSON.stringify(results, null, 1) + "\n");
console.log(`${ok}/${CASES.length} as mapped; NTI pin ${PIN}`);
