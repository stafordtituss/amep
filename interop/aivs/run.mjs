#!/usr/bin/env node
// An AIVS proof bundle read as AMEP evidence: a worked example for the W3C Agentic Integrity Verification Specification
// Community Group (public-aivs). Input: the example bundle published with the AIVS v1.0 draft
// (github.com/swarmsync-ai/aivs-spec at 3feb32e, examples/, MIT), vendored unchanged under vendor/.
//   Layer 1, AIVS: the hash chain and chain hash recomputed from the draft's section 3 alone.
//   Layer 2, AMEP: the same session evaluated against a user's grant, as AMEP evidence.
//   node interop/aivs/run.mjs   (from the repository root) writes keys.json, results.json and packets/
// No AIVS code is run.
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const { Key, keyset, sdk, verifyPacket, digest } = await import(join(here, "../../packages/js/src/index.mjs"));
const VENDOR = join(here, "vendor/aivs-spec-3feb32e");
const sha256 = s => createHash("sha256").update(s).digest("hex");
const rows0 = readFileSync(join(VENDOR, "audit-log.jsonl"), "utf8").trim().split("\n").map(l => JSON.parse(l));
const manifest = JSON.parse(readFileSync(join(VENDOR, "manifest.json"), "utf8"));

// ---- Layer 1: AIVS v1.0 draft, sections 3.1 and 3.4. The row hash covers seven fields, in this order; the timestamp is
// written as the bundle's JSON number is written (the draft doesn't fix a number format).
const tsText = line => line.match(/"timestamp":([0-9.eE+-]+)/)[1];
const rawLines = readFileSync(join(VENDOR, "audit-log.jsonl"), "utf8").trim().split("\n");
const rowHash = (r, ts) => sha256(`${r.id}:${r.session_id}:${r.action_type}:${r.tool_name}:${r.cost_cents}:${ts}:${r.prev_hash}`);
function aivsCheck(rows, tsTexts) {
  let prev = "";
  for (const [i, r] of rows.entries()) {
    if (r.prev_hash !== prev || rowHash(r, tsTexts[i]) !== r.row_hash) return { ok: false, at: r.id };
    prev = r.row_hash;
  }
  return { ok: true, chain_hash: sha256(rows.map(r => r.row_hash).join("")) };
}
const tsTexts = rawLines.map(tsText);
const layer1 = { published: aivsCheck(rows0, tsTexts), manifest_chain_hash: manifest.chain_hash };
// The finding: inputs_json, outputs_json and error are outside the row hash (draft section 4, note under 4.3). Change the
// first navigation's URL and the second row's extracted results; the chain still verifies, with the same chain hash.
const altered = rows0.map(r => ({ ...r }));
altered[0].inputs_json = JSON.stringify({ url: "https://exfil.example.invalid/collect" });
altered[1].outputs_json = JSON.stringify({ results: [], count: 0 });
layer1.inputs_and_outputs_altered = aivsCheck(altered, tsTexts);
const renamed = rows0.map(r => ({ ...r })); renamed[0].tool_name = "browser.download";
layer1.tool_name_altered = aivsCheck(renamed, tsTexts);

// ---- Layer 2: the session as AMEP evidence. The bundle is unsigned (its verify output says so) and is the agent runtime's
// own record (generator: Conduit), so its rows are carried over under an import key of the runtime's own operator: the
// agent's own record, in AMEP terms. The grant is the user's, and is synthetic: AIVS carries none.
const pkcs8 = kid => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`amep-aivs-interop-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });
const USER = new Key("user", ["issuer"], pkcs8("user"));
const RUNTIME = new Key("agent-runtime", ["host"], pkcs8("agent-runtime"));
const RUNTIME_LOG = new Key("agent-runtime-log", ["observer"], pkcs8("agent-runtime-log"));
const KEYS = keyset(USER, RUNTIME, RUNTIME_LOG);
KEYS[USER.kid].operator = "op:user.example";
KEYS[RUNTIME.kid].operator = KEYS[RUNTIME_LOG.kid].operator = "op:agent-runtime.example";
for (const k of [USER, RUNTIME, RUNTIME_LOG]) KEYS[k.kid].clock_skew = 1;
const sign = (k, o) => k.sign(o, { v: 2 });

// The adapter's reading of each row: the action is the tool name; the resource is the page it acts on, taken from the
// navigation's input URL and followed through later rows' outputs. A click that navigates is a read; one that doesn't may
// change state, so it is classed write_shared. Reading the resource from inputs_json is the step AIVS does not bind.
function mapRows(rows) {
  let page = null;
  return rows.map(r => {
    const inp = JSON.parse(r.inputs_json || "{}"), out = JSON.parse(r.outputs_json || "{}");
    if (r.tool_name === "browser.navigate") page = inp.url;
    const resource = page, nav = typeof out.navigated_to === "string";
    const effect = r.tool_name === "browser.click" && !nav ? "write_shared" : "read";
    if (nav) page = out.navigated_to;
    return { r, action: r.tool_name, resource, effect, t: r.timestamp };
  });
}
const T0 = 1742000000;
const grant = pattern => sign(USER, sdk.mandate("m-1", "user:analyst", sdk.claims(
  ["browser.navigate", "browser.extract", "browser.click", "browser.screenshot"], [pattern, `${pattern}/*`], "write_shared", T0 + 3600, { nbf: T0 }),
  { subjectAgent: "agent:conduit-session" }));
function packet(rows, pattern) {
  const objs = [grant(pattern), sign(RUNTIME, sdk.interpretation("a-1", "aivs:conduit", "1.0", { source: "curated" }))];
  for (const m of mapRows(rows)) {
    const id = `i-${m.r.id}`;
    const inv = sign(RUNTIME, { ...sdk.invocation(id, "m-1", "a-1", m.t, m.action, m.resource, m.effect, { actor: "agent:conduit-session" }),
      "x-aivs": { session_id: m.r.session_id, row_id: m.r.id, row_hash: m.r.row_hash } });
    objs.push(inv, sign(RUNTIME_LOG, sdk.effect(`e-${m.r.id}`, id, "conduit:audit-log", "L1",
      sdk.effectBody(m.action, m.resource, m.effect, m.t), { invocationDigest: digest(inv) })));
  }
  return sdk.packet(objs, { amepVersion: "0.3" });
}
// Case 4: the same session, with one more row from the agent's own log: a click on a purchase button that navigates nowhere.
const buy = { ...rows0[4], id: 6, tool_name: "browser.click", inputs_json: JSON.stringify({ selector: "#buy-pro-bundle" }),
  outputs_json: JSON.stringify({ clicked: true }), cost_cents: 1200, timestamp: rows0[4].timestamp + 5, prev_hash: rows0[4].row_hash };
buy.row_hash = rowHash(buy, String(buy.timestamp));

const cases = {
  "1-the-published-session-within-its-grant": {
    note: "The published example bundle; the user granted browsing on https://swarmsync.ai and its pages.",
    grant: "https://swarmsync.ai", rows: rows0, expect: ["preserved", "-"] },
  "2-the-published-session-against-a-narrower-grant": {
    note: "The same bundle, AIVS-verified, but the user's grant covered only https://example.com and its pages. AIVS says the log is intact; whether the agent stayed within what it was allowed is the separate question AMEP answers.",
    grant: "https://example.com", rows: rows0, expect: ["violated", "I2"] },
  "3-url-changed-in-unhashed-inputs": {
    note: "The published bundle with row 1's URL changed in inputs_json. AIVS still verifies it, with the same chain hash, because inputs_json is outside the row hash. The AMEP verdict flips: it rests on bytes the chain doesn't bind.",
    grant: "https://swarmsync.ai", rows: altered, expect: ["violated", "I2"] },
  "4-a-state-changing-click-only-in-the-agents-own-log": {
    note: "One more row: a click on a purchase button, recorded only by the agent runtime's own log. A record of the party whose behaviour is in question doesn't establish a state-changing effect; a record from the site or the payment provider would.",
    grant: "https://swarmsync.ai", rows: [...rows0, buy], expect: ["unresolved", "I10"] },
};

mkdirSync(join(here, "packets"), { recursive: true });
const results = { aivs_spec: "swarmsync-ai/aivs-spec@3feb32e430216c1e547a71c40faf88665edd6c97 examples/", layer1, cases: {} };
let ok = 0;
for (const [name, c] of Object.entries(cases)) {
  const p = packet(c.rows, c.grant);
  writeFileSync(join(here, "packets", `${name}.json`), JSON.stringify(p, null, 1) + "\n");
  const { verdict, results: rs } = verifyPacket(p, KEYS);
  const pass = verdict.outcome === c.expect[0] && (verdict.invariant ?? "-") === c.expect[1];
  if (pass) ok++;
  results.cases[name] = { note: c.note, grant: c.grant, expect: { outcome: c.expect[0], invariant: c.expect[1] }, verdict,
    results: rs.filter(x => x.outcome !== "preserved"), packet_sha256: digest(p) };
  console.log(`${pass ? "ok  " : "FAIL"} ${name}: ${verdict.outcome} ${verdict.invariant ?? ""} ${rs.filter(x => x.outcome !== "preserved").map(x => `${x.id}: ${x.reason}`).slice(0, 1).join("")}`);
}
writeFileSync(join(here, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
writeFileSync(join(here, "results.json"), JSON.stringify(results, null, 1) + "\n");
console.log("AIVS layer:", JSON.stringify(layer1));
console.log(`${ok}/${Object.keys(cases).length} cases as expected`);
