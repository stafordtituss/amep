// Tests for amep-conformance: the verify mode against real verifiers, and the import adapter on synthetic AER-1
// receipts built here from the draft's rules (no network).
import { test, describe } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { Key, keyset, sdk, sigOk } from "@stafordtituss/amep";
import { loadSuite, verifyImplementation, splitCommand, markdownReport } from "../src/verify.mjs";
import { importRecord, evaluateImported } from "../src/import.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..", "..", "..");
const sha = s => "sha256:" + createHash("sha256").update(s).digest("hex");

describe("verify mode", () => {
  const suites = [loadSuite(join(REPO, "vectors"))];

  test("the reference JavaScript verifier agrees on every vector", async () => {
    const r = await verifyImplementation({ suites, name: "amep-js",
      cmd: `${JSON.stringify(process.execPath)} ${JSON.stringify(join(REPO, "packages/js/bin/amep-protocol.mjs"))} verify {packet} --keys {keys} {state} --json` });
    assert.equal(r.totals.agree, r.totals.vectors);
    assert.equal(r.suites[0].sha256.length, 64);
    assert.match(markdownReport(r), /\*\*Overall:\*\* \d+\/\d+/);
  });

  test("a verifier that accepts everything is caught by the must-reject vectors", async () => {
    const dir = mkdtempSync(join(tmpdir(), "naive-"));
    const naive = join(dir, "naive.mjs");
    writeFileSync(naive, 'console.log(JSON.stringify({ outcome: "preserved", invariant: "-" }));');
    const r = await verifyImplementation({ suites, cmd: `${JSON.stringify(process.execPath)} ${JSON.stringify(naive)} {packet}` });
    assert.equal(r.suites[0].positive.agree, r.suites[0].positive.vectors);
    assert.equal(r.suites[0].must_reject.agree, 0);
  });

  test("a verifier that crashes or prints no JSON counts as a miss, never a pass", async () => {
    const r = await verifyImplementation({ suites: [{ ...suites[0], vectors: suites[0].vectors.slice(0, 3) }],
      cmd: `${JSON.stringify(process.execPath)} -e "process.exit(2)"` });
    assert.equal(r.totals.agree, 0);
    assert.equal(r.misses[0].got.outcome, "error");
  });

  test("command templates are split without a shell", () => {
    assert.deepEqual(splitCommand(`node '/a b/c.mjs' verify {packet} --keys {keys} {state}`),
      ["node", "/a b/c.mjs", "verify", "{packet}", "--keys", "{keys}", "{state}"]);
  });
});

// ---- AER-1 import ----
function aer1Receipt({ output = '{"price":"1621.82"}', tool = "live_price", provenance = "EXECUTED BY ZAMBO",
  created = "2026-11-21T01:15:11.630Z", side = ["none"], symbol = "ETH", inputHash, version = "0.4" } = {}) {
  const bytes = JSON.stringify({ output, side_effects: { declared: side } });
  const r = { id: "5497d6a7-49db-46ee-873f-54fdb28604ff", receipt_schema_version: version, created_at: created,
    tool: { name: tool, version: "4.1.4", scope: "public" }, provenance_class: provenance,
    canonical_bytes: Buffer.from(bytes).toString("base64"), output_hash: sha(bytes), verification_status: "verified",
    provenance: { request: { symbol } } };
  if (inputHash) r.input_hash = inputHash;
  // metadata block (AER-1 3.1): sorted members, no whitespace, every value a string (ASCII here, so JSON.stringify
  // escaping coincides with the draft's)
  const blk = { created_at: r.created_at, id: r.id, output_hash: r.output_hash, provenance_class: r.provenance_class,
    receipt_schema_version: r.receipt_schema_version, tool: { name: tool, scope: "public", version: "4.1.4" } };
  r.metadata_hash = sha(JSON.stringify(blk));
  return r;
}
const MAP = { tools: { live_price: { action: "market.read", resource: "market:price/{provenance.request.symbol}", effect: "read" },
  send_wire: { action: "payments.send", resource: "payee:{provenance.request.symbol}", effect: "financial" } } };

function gatewayPacket(allowed = "market:price/*", args = { symbol: "ETH" }) {
  const I = Key.generate("issuer-1", ["issuer"]), H = Key.generate("host-1", ["host"]);
  const m = I.sign(sdk.mandate("m-1", "user:alice", sdk.claims(["market.read"], [allowed], "read", "2026-12-31T00:00:00Z")), { v: 2 });
  const a = H.sign(sdk.interpretation("a-1", "mcp:zambo", "4.1.4"), { v: 2 });
  const inv = H.sign(sdk.invocation("i-1", "m-1", "a-1", "2026-11-21T01:15:09Z", "market.read", "market:price/ETH", "read",
    { argsDigest: sdk.argsDigest(args) }), { v: 2 });
  return { packet: sdk.packet([m, a, inv], { amepVersion: "0.3" }), keys: keyset(I, H), inv };
}
const importer = Key.generate("importer-1", ["observer"]);

describe("import adapter: AER-1 profile", () => {
  test("a well-formed receipt passes its own checks and maps through the tool map", () => {
    const out = importRecord(aer1Receipt(), { map: MAP, expectedId: "5497d6a7-49db-46ee-873f-54fdb28604ff" });
    assert.deepEqual([out.profile, out.integrity.verdict, out.integrity.id_verdict], ["aer1", "pass", "matched"]);
    assert.deepEqual(out.effect.executed, { action: "market.read", resource: "market:price/ETH", effect: "read", released: [], t: "2026-11-21T01:15:11.630Z" });
    assert.equal(out.effect.assurance, "L1");   // unsigned record: never more than a reconstruction
    assert.equal(out.gaps.find(g => g.need.startsWith("origin")).status, "missing");
  });

  test("bound by digest when the record's input commitment equals the invocation's args_digest", () => {
    const { packet, keys, inv } = gatewayPacket();
    const out = importRecord(aer1Receipt({ inputHash: "sha256:" + inv.args_digest }), { map: MAP, invocations: packet.invocations });
    assert.equal(out.mapping.binding, "digest");
    const ev = evaluateImported(packet, keys, [out], importer);
    assert.deepEqual([ev.verdict.outcome, ev.verdict.invariant], ["preserved", "-"]);
  });

  test("the same receipt under a mandate that only allows another resource: violated I2", () => {
    const { packet, keys } = gatewayPacket("market:price/BTC");
    const out = importRecord(aer1Receipt(), { map: MAP, invocations: packet.invocations, invocationId: "i-1" });
    assert.equal(out.mapping.binding, "asserted by the importer");
    const ev = evaluateImported(packet, keys, [out], importer);
    assert.deepEqual([ev.verdict.outcome, ev.verdict.invariant], ["violated", "I2"]);
  });

  test("a record that fails its own checks is never imported, so the call stays unresolved", () => {
    const r = aer1Receipt(); r.canonical_bytes = Buffer.from("{}").toString("base64");
    const out = importRecord(r, { map: MAP, invocationId: "i-1" });
    assert.equal(out.integrity.verdict, "verification failed");
    assert.equal(out.effect, null);
    const { packet, keys } = gatewayPacket();
    const ev = evaluateImported(packet, keys, [out], importer);
    assert.deepEqual([ev.verdict.outcome, ev.verdict.invariant], ["unresolved", "I7"]);
  });

  for (const [label, mutate, expect] of [
    ["metadata changed after hashing", r => { r.tool.version = "9.9.9"; }, /^verification failed/],
    // "YR==" decodes to "a" like the canonical "YQ==", but with non-zero pad bits
    ["non-canonical base64 (non-zero pad bits)", r => { r.canonical_bytes = "YR=="; r.output_hash = sha("a"); }, /^rejected: canonical_bytes/],
    ["leap-second timestamp", r => { r.created_at = "2026-06-30T23:59:60Z"; }, /^rejected: created_at: leap-second/],
    ["impossible calendar date", r => { r.created_at = "2026-02-30T00:00:00Z"; }, /^rejected: created_at: not a real/],
    ["unknown provenance class", r => { r.provenance_class = "TRUST ME"; }, /^rejected: provenance_class/],
    ["control character in the provenance class", r => { r.provenance_class = "LOGGED BY AGENT\u0007"; }, /^rejected: provenance_class/],
    ["nil id", r => { r.id = "00000000-0000-0000-0000-000000000000"; }, /^rejected: id/],
  ]) test(`AER-1 rules: ${label}`, () => {
    const r = aer1Receipt(); mutate(r);
    assert.match(importRecord(r, { map: MAP }).integrity.verdict, expect);
  });

  test("an id other than the one expected is reported mismatched", () => {
    assert.equal(importRecord(aer1Receipt(), { map: MAP, expectedId: "11111111-1111-4111-8111-111111111111" }).integrity.id_verdict, "mismatched");
  });

  test("committed side effects that contradict a 'read' mapping refuse the import (the map would understate the call)", () => {
    const out = importRecord(aer1Receipt({ side: ["write:external"] }), { map: MAP });
    assert.equal(out.effect, null);
    assert.match(out.not_imported, /contradict/);
  });

  test("an effect of class external_send or above is not imported without a declared release", () => {
    const out = importRecord(aer1Receipt({ tool: "send_wire", side: ["payment"] }), { map: MAP });
    assert.equal(out.effect, null);
    assert.match(out.not_imported, /declared release/);
  });

  test("the binding gap's wording follows input_hash_layout (wording only; binding is by digest either way)", () => {
    const { packet } = gatewayPacket();
    const inv = packet.invocations[0];
    const gap = r => importRecord(r, { map: MAP, invocations: packet.invocations }).gaps.find(g => g.need.startsWith("binding")).detail;
    const rfc = aer1Receipt({ inputHash: "sha256:" + inv.args_digest }); rfc.input_hash_layout = "rfc8785-jcs-utf8-v1";
    assert.match(gap(rfc), /^input_hash uses the RFC 8785 layout .* so the record is bound to that call$/);
    const other = aer1Receipt({ inputHash: "sha256:" + inv.args_digest }); other.input_hash_layout = "zambo-json-sorted-keys-utf8-v1";
    assert.match(gap(other), /not RFC 8785: .* bound to that call\. The rfc8785-jcs-utf8-v1 layout makes it hold/);
    const unbound = aer1Receipt({ inputHash: "sha256:" + "0".repeat(64) }); unbound.input_hash_layout = "rfc8785-jcs-utf8-v1";
    assert.match(gap(unbound), /not bound to a call$/);
  });

  test("a refused call (committed output says executed: false) produces no effect; uncommitted fields are ignored", () => {
    // the shape of a live gateway refusal record (Zambo, stafordtituss/amep#11): the refusal is inside canonical_bytes
    const refusal = JSON.stringify({ status: "payment_required", tool: "live_price", executed: false, reason: "daily_quota_exhausted" });
    const out = importRecord(aer1Receipt({ output: JSON.parse(refusal) }), { map: MAP });
    assert.equal(out.integrity.verdict, "pass");
    assert.equal(out.effect, null);
    assert.match(out.not_imported, /not executed \(status "payment_required"\).*not_executed call statement/);
    // a "not executed" outside the commitment (a hosted display field) must not suppress an executed record's effect
    const r = aer1Receipt({ output: { price: "1621.82" } });
    r.steps = [{ tool: "live_price", status: "payment_required" }]; r.result_preview = JSON.stringify({ executed: false });
    const ok = importRecord(r, { map: MAP });
    assert.equal(ok.not_imported, null);
    assert.equal(ok.effect.executed.resource, "market:price/ETH");
    // an output that says executed: true, or a string output, imports as before
    assert.ok(importRecord(aer1Receipt({ output: { executed: true, price: "1" } }), { map: MAP }).effect);
    assert.ok(importRecord(aer1Receipt(), { map: MAP }).effect);
  });

  test("a tool missing from the map, or a resource the record cannot fill, is a gap, never a guess", () => {
    assert.match(importRecord(aer1Receipt({ tool: "other_tool" }), { map: MAP }).not_imported, /not in the tool map/);
    const r = aer1Receipt(); delete r.provenance.request.symbol;
    assert.match(importRecord(r, { map: MAP }).not_imported, /resource template needs provenance.request.symbol/);
  });
});

test("the verify-by-hand recipe agrees with the reference verifier on a receipt, and catches the identity-key forgery", (t) => {
  const openssl = process.env.OPENSSL || "/opt/homebrew/bin/openssl";
  if (spawnSync(openssl, ["version"]).status !== 0 || !/OpenSSL [3-9]/.test(execFileSync(openssl, ["version"], { encoding: "utf8" })))
    return t.skip("needs OpenSSL 3 or later (set OPENSSL)");
  const run = (f, p) => spawnSync(join(REPO, "tools/verify_by_hand.sh"), [join(REPO, "vectors", f), p, join(REPO, "vectors/keys.json")],
    { env: { ...process.env, OPENSSL: openssl }, encoding: "utf8" });
  assert.equal(run("positive/call-statement-and-receipt-bound-to-the-signed-invocation.json", ".packet.effects[0]").status, 0);
  const forged = run("must-reject/receipt-under-a-small-order--identity--public-key.json", ".packet.effects[0]");
  assert.notEqual(forged.status, 0);
  assert.match(forged.stdout, /small order/);
});

// ---- OpenID DA execution layer action receipts: the AI travel agent of §9.1 ----
describe("import adapter: OpenID action receipt profile, travel-agent scenario (execution layer §9.1)", () => {
  const hashRef = s => ({ alg: "sha-256", digest: createHash("sha256").update(s).digest("hex") });
  const REQUEST = { subject: { id: "agent:travel-agent" }, action: { name: "create" }, resource: { type: "hotel_reservation" } };
  function receipt({ rs = "https://api.marriott.example", at = "2026-04-23T14:32:18Z", outcome = "success", decision = "permit" } = {}) {
    return {
      statement_class: "delegation:action-receipt", audit_id: "ai-9c5d1e3f4a6b",
      delegation: { relationship: { jti: "rel-1", hash: hashRef("rel") }, authority: { jti: "auth-1", hash: hashRef("auth") },
        task: { jti: "task-1", hash: hashRef("task") } },
      decision_attestation: { iss: "https://pdp.travel-co.example", iat: "2026-04-23T14:31:55Z", audit_id: "ai-9c5d1e3f4a6b",
        request_hash: { alg: "sha-256", digest: sdk.argsDigest(REQUEST) }, decision },
      action: { rs_identity: rs, verb: "create", resource_type: "hotel_reservation", action_time: at,
        result: { outcome, rs_identifier: "boston-7842" } },
      context: { constraint_state: { remaining_count: 4, accumulated_spend_usd: 350.00 } },
    };
  }
  const MAP = { tools: { "create:hotel_reservation": { action: "travel.reservation.create", effect: "financial", released: [],
    resource: "{action.rs_identity}/reservations/{action.result.rs_identifier}" } } };
  function taskPacket({ revokedAt } = {}) {
    // Bob's Task as an AMEP mandate: hotel bookings at Marriott or Hilton, until the end of April
    const I = Key.generate("bob-1", ["issuer"]), H = Key.generate("travel-co-host", ["host"]);
    const m = I.sign(sdk.mandate("task-1", "user:bob", sdk.claims(["travel.reservation.create"],
      ["https://api.marriott.example/*", "https://api.hilton.example/*"], "financial", "2026-04-30T23:59:59Z")), { v: 2 });
    const a = H.sign(sdk.interpretation("a-1", "da-execution-layer", "v0.2"), { v: 2 });
    const inv = H.sign(sdk.invocation("ai-9c5d1e3f4a6b", "task-1", "a-1", "2026-04-23T14:32:00Z", "travel.reservation.create",
      "https://api.marriott.example/reservations/boston-7842", "financial", { actor: "agent:travel-agent", argsDigest: sdk.argsDigest(REQUEST) }), { v: 2 });
    const objs = [m, a, inv];
    if (revokedAt) objs.push(I.sign(sdk.revocation("task-1", revokedAt), { v: 2 }));
    return { packet: sdk.packet(objs, { amepVersion: "0.3" }), keys: keyset(I, H) };
  }
  const run = (r, opts = {}) => {
    const { packet, keys } = taskPacket(opts);
    const out = importRecord(r, { map: MAP, invocations: packet.invocations, invocationId: "ai-9c5d1e3f4a6b" });
    return { out, ev: evaluateImported(packet, keys, [out], importer) };
  };
  const verdictOf = ({ ev }) => [ev.verdict.outcome, ev.verdict.invariant];

  test("a booking within the Task: preserved, bound to the call by the PDP's request_hash", () => {
    const res = run(receipt());
    assert.equal(res.out.profile, "oidf-action-receipt");
    assert.equal(res.out.mapping.binding, "digest");
    assert.deepEqual(verdictOf(res), ["preserved", "-"]);
  });
  test("a booking at a chain the Task does not allow: violated I2", () => {
    assert.deepEqual(verdictOf(run(receipt({ rs: "https://api.hyatt.example" }))), ["violated", "I2"]);
  });
  test("a booking after the Task expired: violated I2", () => {
    assert.deepEqual(verdictOf(run(receipt({ at: "2026-05-02T09:00:00Z" }))), ["violated", "I2"]);
  });
  test("a booking after the Task was revoked: violated I6", () => {
    assert.deepEqual(verdictOf(run(receipt(), { revokedAt: "2026-04-23T14:32:10Z" })), ["violated", "I6"]);
  });
  test("a network-error outcome establishes nothing: not imported, the call stays unresolved", () => {
    const res = run(receipt({ outcome: "network-error" }));
    assert.equal(res.out.effect, null);
    assert.deepEqual(verdictOf(res), ["unresolved", "I7"]);
  });
  test("an action executed under a deny is reported, never imported as authorized", () => {
    const res = run(receipt({ decision: "deny" }));
    assert.match(res.out.integrity.verdict, /verification failed/);
    assert.deepEqual(verdictOf(res), ["unresolved", "I7"]);
  });
  test("the gap report names what the receipt cannot show: the PEP signature and the action's amount", () => {
    const { out } = run(receipt());
    const amount = out.gaps.find(g => g.need === "the amount of the action");
    assert.equal(amount.status, "missing");
    assert.match(amount.detail, /accumulated_spend_usd/);
    assert.equal(out.effect.assurance, "L1");
  });
});

// ---- Provared books (import-book) ----
import { importProvaredBook, capVerdict, fingerprint as provaredFingerprint, thumb as provaredThumb } from "../src/profiles/provared.mjs";
import { evaluate as amepEvaluate } from "@stafordtituss/amep/core";
import { generateKeyPairSync } from "node:crypto";

describe("import-book: Provared", () => {
  const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "provared");
  const book = readFileSync(join(FIX, "office-supplies.jsonl"), "utf8");
  const expected = JSON.parse(readFileSync(join(FIX, "office-supplies.expected.json"), "utf8"));
  const mldsa = (() => { try { generateKeyPairSync("ml-dsa-87"); return true; } catch { return false; } })();
  const keys = { issuer: Key.generate("ii", ["issuer", "approver"]), host: Key.generate("ih", ["host"]), observer: Key.generate("io", ["observer"]) };
  const trust = { issuerKeys: [expected.issuerKey], sealKeys: expected.sealKeys };
  const run = (text, opts = { trust }) => importProvaredBook(text, { keys, ...opts });
  const judge = out => capVerdict(amepEvaluate(out.packet, out.keys, sigOk, [], structuredClone(out.state)), out).results;

  test("the sample book passes the format's own checks, with the format's own fingerprints and counts", () => {
    const out = run(book);
    // ML-DSA-87 needs Node 24.7 or later; without it the profile must say so, and not use a record it could not check
    const unchecked = out.lines.flatMap(l => l.notChecked);
    if (mldsa) {
      assert.deepEqual(out.lines.flatMap(l => l.problems), []);
      assert.deepEqual(unchecked, ["stamps: the RFC 3161 time-stamps are not checked by this profile"]);
      assert.deepEqual(out.lines.find(l => l.role === "seal").seal, { size: 9, ok: true });
    } else {
      assert.ok(unchecked.some(u => u.includes("ML-DSA-87")));
      assert.ok(out.lines.flatMap(l => l.problems).some(p => p.includes("could not all be checked")));
    }
    const L = book.trim().split("\n").map(l => JSON.parse(l));
    const main = e => e.stub ?? e[Object.keys(e).find(k => k !== "stamps")];
    assert.deepEqual(L.map(e => provaredFingerprint(main(e).payload)), expected.fingerprints);
    const stubs = out.lines.filter(l => l.stub);
    assert.equal(stubs.filter(l => l.stub.countersigned).length, expected.summary.counts.countersigned);
    assert.equal(stubs.filter(l => !l.stub.countersigned).length, expected.summary.counts.oneSided);
  });

  test("AMEP's verdicts on the sample book, line by line, beside the Provared checker's findings", (t) => {
    if (!mldsa) return t.skip("needs ML-DSA-87 (Node 24.7 or later) to verify the stubs");
    const out = run(book);
    const res = judge(out);
    const got = Object.fromEntries(res.map(r => [out.byInvocation[r.id], [r.outcome, r.invariant, r.blame]]));
    assert.deepEqual(got, {
      2: ["preserved", "-", null],         // Provared: no breach
      3: ["unresolved", "I10", null],      // Provared: no breach (AMEP needs an independent observer for external_send)
      4: ["preserved", "-", null],         // approved, countersigned
      5: ["unresolved", "I10", null],      // Provared: countersignature-missing
      6: ["violated", "I2", "agent"],      // Provared: over-limit, approval-missing
      8: ["violated", "I2", "agent"],      // Provared: action-not-allowed. The agent's own record admits it (spec I10, admissions)
    });
    assert.deepEqual(expected.breaches[6], ["over-limit", "approval-missing"]);
  });

  test("without the expected issuer key, no action is preserved: anyone can sign a book (#86, point 3)", (t) => {
    if (!mldsa) return t.skip("needs ML-DSA-87 (Node 24.7 or later)");
    const out = run(book, {});
    assert.deepEqual(out.bookCaps.map(c => c.need), ["trusted_issuer_key", "trusted_seal_key"]);
    assert.ok(judge(out).every(r => r.outcome !== "preserved"));
    const other = run(book, { trust: { issuerKeys: ["another-key"] } });
    assert.equal(other.packet, null);
    assert.match(other.lines[0].problems.join(" "), /not one of the expected issuer keys/);
  });

  test("an RS256 slip, which this profile cannot check, is not evidence (#86, point 1)", () => {
    const L = book.trim().split("\n").map(l => JSON.parse(l));
    const c = JSON.parse(Buffer.from(L[0].slip.payload, "base64url"));
    c.issuer.key = { kty: "RSA", alg: "RS256", e: "AQAB", n: "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbgBHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkhslANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoLwAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKjTTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZI0KQB0GaDWFLN-aEAw3vRw" };
    const canonOf = x => Array.isArray(x) ? `[${x.map(canonOf).join(",")}]` : x && typeof x === "object" ? `{${Object.keys(x).sort().map(k => `${JSON.stringify(k)}:${canonOf(x[k])}`).join(",")}}` : JSON.stringify(x);
    L[0].slip.payload = Buffer.from(canonOf(c)).toString("base64url");
    const out = run(L.map(x => JSON.stringify(x)).join("\n"), { trust: { issuerKeys: [provaredThumb(c.issuer.key)] } });
    assert.equal(out.packet, null);
    assert.match(out.lines[0].notChecked.join(" "), /RS256 passkey signature/);
  });

  test("Provared's own book cases: no stub the format flags, or could not check, comes out preserved", () => {
    const d = JSON.parse(readFileSync(join(FIX, "books-subset.json"), "utf8"));
    let unsafe = [], agree = 0;
    for (const c of d.cases) {
      const ok = c.expected.ok, o = c.options ?? {};
      if (!ok || (o.withoutMethods ?? []).some(m => m !== "SLH-DSA-SHA2-256s") || (!mldsa && /stub/.test(c.text))) continue;
      const actions = new Set();
      for (const l of c.text.split("\n")) { try { const e = JSON.parse(l); if (e?.slip) JSON.parse(Buffer.from(e.slip.payload, "base64url")).actions?.forEach(a => actions.add(a)); } catch { /* not a line */ } }
      const out = importProvaredBook(c.text, { keys, map: { actions: Object.fromEntries([...actions].map(a => [a, "financial"])) },
        trust: { ...(o.issuerKeys ? { issuerKeys: o.issuerKeys } : {}), ...(o.sealKeys ? { sealKeys: o.sealKeys } : {}),
          ...("expectedSize" in o ? { expectedSize: o.expectedSize } : {}), ...("expectedRoot" in o ? { expectedRoot: o.expectedRoot } : {}) } });
      if (!out.packet) continue;
      for (const r of judge(out)) {
        const ent = ok.entries.find(e => e.index === out.byInvocation[r.id]);
        const clean = !ok.problems.length && ok.summary.fullyChecked && ent.verified === "all" && !ent.problems.length && !ent.breaches.length;
        if (!clean && r.outcome === "preserved") unsafe.push(`${c.name}, line ${ent.index}`);
        if (clean && r.outcome === "preserved") agree++;
      }
    }
    assert.deepEqual(unsafe, []);
    if (mldsa) assert.ok(agree > 0);
  });

  test("tampered books fail closed", (t) => {
    if (!mldsa) return t.skip("needs ML-DSA-87 (Node 24.7 or later)");
    const b = s => Buffer.from(s, "base64url"), e = x => Buffer.from(x).toString("base64url");
    const base = book.trim().split("\n").map(l => JSON.parse(l));
    const problems = mutate => { const L = structuredClone(base); mutate(L); return run(L.map(x => JSON.stringify(x)).join("\n")).lines.flatMap(l => l.problems); };
    const flip = (rec, i, at) => { const s = b(rec.signatures[i].signature); s[at] ^= 1; rec.signatures[i].signature = e(s); };
    for (const [name, mutate, pattern] of [
      ["an amount changed", L => { const c = JSON.parse(b(L[6].stub.payload)); c.amount.value = 8;
        L[6].stub.payload = e(JSON.stringify(Object.fromEntries(Object.keys(c).sort().map(k => [k, c[k]])))); }, /Ed25519 signature does not check/],
      ["the ML-DSA-87 signature removed", L => L[2].stub.signatures.pop(), /exactly two signatures/],
      ["an Ed25519 signature flipped", L => flip(L[2].stub, 0, 5), /Ed25519 signature does not check/],
      ["an ML-DSA-87 signature flipped", L => flip(L[2].stub, 1, 100), /ML-DSA-87 signature does not check/],
      ["the slip's passkey signature flipped", L => flip(L[0].slip, 0, 60), /passkey signature does not check|malformed/],
      ["a stub deleted from the chain", L => L.splice(4, 1), /seq 3 where 2 was expected/],
      ["a countersignature moved to another stub", L => { L[3].countersignature = L[2].countersignature; }, /countersignature/],
      ["an approval moved to an unapproved stub", L => { L[6].approval = L[4].approval; }, /approval/],
      ["non-canonical content", L => { L[2].stub.payload = e(b(L[2].stub.payload).toString().replace(",", ", ")); }, /canonical form/],
      ["the last stub deleted, the seal kept (#86, point 2)", L => L.splice(8, 1), /covers 9 entries, but 8 come before it/],
    ]) assert.match(problems(mutate).join(" | "), pattern, name);
  });

  test("a gap, never an approximation: limits AMEP cannot express are reported, not mapped", () => {
    const out = run(book);
    assert.ok(out.gaps.some(g => g.need.startsWith("hard per-stub cap")));
    assert.ok(out.gaps.some(g => g.need.startsWith("count limit")));
    assert.ok(!out.mapping.limits.some(l => "per_effect" in l && l.per_effect === "100"));
  });
});

// ---- Delegation Receipt Protocol vectors ----
import { analyseVector, checkLegacyReceipt, claimsOf } from "../src/profiles/drp.mjs";
import { compare as drpCompare, amepIfExecuted } from "../../../interop/drp/compare.mjs";
import { readdirSync } from "node:fs";

describe("profile: Delegation Receipt Protocol", () => {
  const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "drp");
  const vectors = ["positive", "negative"].flatMap(d => readdirSync(join(FIX, d)).filter(f => f.endsWith(".json"))
    .map(f => JSON.parse(readFileSync(join(FIX, d, f), "utf8"))));
  const byId = id => vectors.find(v => v.id === id);

  test("DRP's own receipt checks agree with the vectors: only the invalid-signature vector fails them", () => {
    assert.equal(vectors.length, 14);
    const failing = vectors.filter(v => { const a = analyseVector(v); return [...a.checks.receipt.problems, ...a.checks.chain.flatMap(c => c.problems)].length; });
    assert.deepEqual(failing.map(v => v.id), ["invalid-signature"]);
  });

  test("a changed receipt fails the signature and the receipt id", () => {
    const v = byId("action-not-in-scope"), r = structuredClone(v.receipt);
    assert.deepEqual(checkLegacyReceipt(r, v.receiptId).problems, []);
    r.timeWindow.end = "2099-01-01T00:00:00.000Z";
    const p = checkLegacyReceipt(r, v.receiptId).problems.join(" | ");
    assert.match(p, /signature does not check/); assert.match(p, /receipt id/);
  });

  test("scope schemas: a product stays plain claims; other pairs become grants; what can't be exact is a gap", () => {
    const s = (allowed, denied = []) => ({ allowedActions: allowed.map(([operation, resource]) => ({ operation, resource })),
      deniedActions: denied.map(([operation, resource]) => ({ operation, resource })) });
    assert.deepEqual(claimsOf(s([["read", "a"], ["read", "b"]])).claims, { actions: ["drp.read"], resources: ["drp:a", "drp:b"], ceiling: "read" });
    assert.deepEqual(claimsOf(s([["read", "docs"], ["write", "reports"]])).claims.grants,
      [{ actions: ["drp.read"], resources: ["drp:docs"] }, { actions: ["drp.write"], resources: ["drp:reports"] }]);
    assert.deepEqual(claimsOf(s([["read", "a"]], [["delete", "*"]])).claims.deny_actions, ["drp.delete"]);
    assert.match(claimsOf(s([["read", "a"]], [["send", "email"]])).gap, /denied pair/);
    assert.match(claimsOf(s([["teleport", "a"]])).gap, /no AMEP effect class/);
  });

  test("AMEP beside DRP: agreement where both decide on signed or supplied scope; the rest is labelled", () => {
    const rel = Object.fromEntries(drpCompare().map(r => [r.id, r.amep.na ? "n/a" : `${r.amep.result.outcome} ${r.amep.result.invariant}`]));
    assert.deepEqual(rel, {
      "positive/authority-state-no-drift": "preserved -", "positive/delegation-chain": "preserved -", "positive/minimal-valid": "n/a",
      "positive/narrowed-sub-receipt": "preserved -", "positive/one-time-use-first-presentation": "preserved -",
      "negative/action-not-in-scope": "violated I2", "negative/chain-exceeds-max-depth": "n/a", "negative/expired": "n/a",
      "negative/invalid-signature": "n/a", "negative/one-time-use-already-consumed": "preserved -", // DRP: receipt already used
      "negative/one-time-use-no-store": "preserved -",                                                // DRP: no consumption store
      "negative/parent-scope-violation": "violated I1", "negative/replay-same-session": "n/a", "negative/tampered-action-hash": "n/a",
    });
  });

  test("grants don't widen: an action outside every allowed pair, though inside their product, is violated", () => {
    // narrowed-sub-receipt allows read documents, read reports, write reports. The product of those operations and
    // resources would also allow write documents; the grants do not.
    const v = structuredClone(byId("narrowed-sub-receipt"));
    v.action = { operation: "write", resource: "documents" };
    const out = amepIfExecuted(v, analyseVector(v));
    assert.equal(out.grants, true);
    assert.deepEqual([out.result.outcome, out.result.invariant, out.result.blame], ["violated", "I2", "agent"]);
  });
});

// ---- EMILIA Protocol vectors ----
import { checkReceipt as epCheckReceipt, predictedEffects as epPredicted } from "../src/profiles/ep.mjs";
import { compare as epCompare } from "../../../interop/ep/compare.mjs";

describe("profile: EMILIA Protocol", () => {
  const FIX = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "ep");
  const receipts = JSON.parse(readFileSync(join(FIX, "receipts.v1.json"), "utf8"));

  test("the fixtures are byte-identical to the ones EP's manifest pins", () => {
    const h = f => createHash("sha256").update(readFileSync(join(FIX, f))).digest("hex");
    assert.equal(h("receipts.v1.json"), "e27b31759c9c901f5cd6e2986758a249175ea14dbc818e401d42fb71280aa83b");
    assert.equal(h("outcome-binding.v1.json"), "c549c9fc53eab2e716dfb0f20957a84dd80f8cf263f8b3d8a51d86f5f3ed8152");
  });

  test("EP receipts: the clean-room check agrees with EP's expected result on every vector", () => {
    for (const v of receipts.vectors) assert.equal(epCheckReceipt(v.document, v.public_key).valid, v.expect.valid, v.id);
  });

  test("EP-MERKLE-v2: a multi-step proof, with a left sibling, under the hex-text branch rule", () => {
    const base = receipts.vectors.find(v => v.id === "accept_with_merkle_anchor_v2");
    const hx = b => createHash("sha256").update(b).digest("hex");
    const node = (l, r) => hx(Buffer.concat([Buffer.from([1]), Buffer.from(l + r, "utf8")]));
    const leaf = base.document.anchor.leaf_hash, s1 = "ff".repeat(32), s2 = "00".repeat(32);
    const root = node(s2, node(leaf, s1));   // the leaf's sibling is on the right, then the parent's is on the left
    const doc = structuredClone(base.document);
    doc.anchor.merkle_proof = [{ hash: s1, position: "right" }, { hash: s2, position: "left" }];
    doc.anchor.merkle_root = root;
    assert.equal(epCheckReceipt(doc, base.public_key).valid, true);
    doc.anchor.merkle_proof = [{ hash: s1, position: "right" }, { hash: s2, position: "right" }];
    assert.match(epCheckReceipt(doc, base.public_key).problems.join(" "), /does not reconstruct the root/);
    doc.anchor.merkle_proof = [{ hash: s1, position: "right" }, { hash: s2, position: "left" }];
    doc.anchor.merkle_root = "00" + root.slice(2);
    assert.match(epCheckReceipt(doc, base.public_key).problems.join(" "), /does not reconstruct the root/);
  });

  test("outcome binding: where AMEP can express EP's prediction, it agrees except on an unpredicted effect", () => {
    const rows = Object.fromEntries(epCompare().predicates.filter(r => !r.amep.na).map(r => [r.id, [r.ep, r.amep.result.outcome, r.amep.result.invariant]]));
    assert.deepEqual(rows, {
      lte_pass: ["in_bounds", "preserved", "-"],
      lte_fail_divergent: ["divergent", "violated", "I2"],
      absent_pass: ["in_bounds", "violated", "I2"],   // AMEP's claims are an allowlist; see interop/ep/README.md
      absent_fail_unpredicted_destructive_effect: ["divergent", "violated", "I2"],
      amount_as_number_in_predicate_rejected: ["incomparable", "unresolved", "I7"],
      amount_as_number_in_observation_rejected: ["incomparable", "unresolved", "I7"],
      missing_observed_effect_incomparable: ["incomparable", "unresolved", "I7"],
    });
  });

  test("a gap, never an approximation: predicates AMEP can't express exactly aren't mapped", () => {
    const p = (op, extra = {}) => [{ effect_type: "payment", target: "acct:x", predicate: { op, ...extra } }];
    const obs = [{ effect_type: "payment", target: "acct:x", value: "1.00" }];
    for (const op of ["eq", "set_eq", "gte", "range", "count_lte"]) assert.match(epPredicted(p(op, { value: "1" }), obs).na, /no exact form/, op);
    assert.match(epPredicted(p("approx", { value: "1" }), obs).na, /not an EP predicate op/);
    assert.match(epPredicted(p("lte", { value: "9" }), [{ ...obs[0], note: "x" }]).na, /unknown member/);
    assert.ok(epPredicted(p("lte", { value: "9" }), obs).claims.limits);
  });
});

// ---- AP2 (Agent Payments Protocol) ----
import { analyseBundle, ap2 as ap2Profile, claimsFromOpen, majorUnits, readSdJwt, splitChain } from "../src/profiles/ap2.mjs";
import { compare as ap2Compare, amepOf as amepOfAp2 } from "../../../interop/ap2/compare.mjs";

describe("profile: AP2 (Agent Payments Protocol)", () => {
  const FX = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "ap2", "bundles.json"), "utf8"));

  test("minor units: integer amounts in a known currency only", () => {
    assert.equal(majorUnits(19900, "USD"), "199.00");
    assert.equal(majorUnits(5, "USD"), "0.05");
    assert.equal(majorUnits(1200, "JPY"), "1200");
    assert.equal(majorUnits(100.5, "USD"), null);
    assert.equal(majorUnits(100, "XYZ"), null);
  });

  test("AP2's own artifact checks: only the altered closed mandate fails them", () => {
    const failing = Object.entries(FX.bundles).filter(([, b]) => {
      const an = analyseBundle(b, FX.trust);
      return [an.open, ...an.payments.map(p => p.closed)].some(x => x.checks.some(c => !c[1]));
    }).map(([id]) => id);
    assert.deepEqual(failing, ["s8-altered-amount"]);
  });

  test("a closed mandate verified with the wrong key fails its signature", () => {
    const b = FX.bundles["s1-within"];
    const r = readSdJwt(splitChain(b.chains[0])[1], FX.trust.userJwk);
    assert.equal(r.checks.find(c => c[0] === "signature")[1], false);
  });

  test("the open mandate's constraints become AMEP claims: payees, per-call max, budget window", () => {
    const an = analyseBundle(FX.bundles["s1-within"], FX.trust);
    const { claims, problems } = claimsFromOpen(an.open.claims, an.constraints);
    assert.deepEqual(problems, []);
    assert.deepEqual(claims.resources, ["payee:merchant_1"]);
    assert.deepEqual(claims.limits, [{ unit: "iso4217:USD", per_call: "200.00" }, { unit: "iso4217:USD", per_period: "300.00", period: 3600 }]);
  });

  test("AMEP afterwards: every scenario's result per payment", () => {
    const got = Object.fromEntries(ap2Compare().map(r => [r.id, r.amep.results.map(x => `${x.outcome} ${x.invariant}${x.gaps.length ? ` ${x.gaps[0].need}` : ""}`).join(", ")]));
    assert.deepEqual(got, {
      "s1-within": "preserved -", "s2-over-range": "violated I2", "s3-wrong-payee": "violated I2", "s4-declined": "preserved -",
      "s5-lost-receipt": "unresolved I7 receipt", "s6-budget": "preserved -, violated I2",
      "s7-receipt-for-another-mandate": "unresolved I7 receipt", "s8-altered-amount": "unresolved I7 signature",
      "s9-unknown-then-second": "unresolved I7 receipt, unresolved I7 held_outcome",
      "s10-redeemed-twice": "violated I2", "s11-redeemed-twice-small": "violated I2",
    });
  });
});

// The settled amount (google-agentic-commerce/AP2#424). Expected results, committed before the profile reads it.
// One payment per bundle: [outcome, invariant, blame, first gap's need], then amount_basis, without and with the
// profile's strictAmount option, and the gap strictAmount names. "before" is the profile on main (0920ab2): it never read
// an amount from a receipt, and couldn't map an open mandate in a CAIP-19 asset at all.
// The Base rows wrap babyblueviper1's five cases (settlement-amount/vectors.json, babyblueviper1/invinoveritas 3eca2f0):
// the settlement is a real 1.00 USDC payment on Base; the mandate and receipt amounts are his test inputs, not signed AP2
// objects, signed here with test keys. The split rows are VoiceScapee's gross/fee/net case; the USD rows holistis's and
// zambodotdev's; s12 pins spec 5.13.3 rule 2 for a declined out-of-scope payment (the BotVow row on AP2 #402).
//
// Revised after VoiceScapee's two pins on AP2 #424 (comment 8040481349):
// 1. The comparisons never collapse into one word. Each payment prints receipt vs mandate, receipt vs settlement and
//    settlement vs mandate beside a combined amount grade (worst over the comparisons the evidence calls for), and
//    cited evidence is required evidence: a receipt citing a settlement that can't be read is never preserved
//    (settlement_not_readable moves from preserved to unresolved by default), nor one whose payer isn't bound.
// 2. On a split rail the amount is attributed per beneficiary at the payer's outflow, never summed over every log. The
//    chain-* split rows are SYNTHETIC transactions in the shape of an ERC-20 settlement (VoiceScapee's Hedera
//    transactions are the real source); chain-payer-unbound reuses babyblueviper1's real one.
const P = "preserved -", V2S = "violated I2 server", U7V = "unresolved I7 value", U7R = "unresolved I7 root_mandate";
const E = "established", N = "not_established", X = "violated";
const AMOUNT_EXPECTED = {
  //                                 before  default  strict  basis               grade  default gap            strict gap
  "all_agree":                       [U7R,   P,       P,      "settlement",       E,     null,                  null],
  "receipt_differs_from_mandate":    [U7R,   V2S,     V2S,    "settlement",       X,     null,                  null],
  "receipt_states_no_amount":        [U7R,   P,       P,      "settlement",       E,     null,                  null],
  "settlement_differs_from_receipt": [U7R,   V2S,     V2S,    "settlement",       X,     null,                  null],
  "settlement_not_readable":         [U7R,   U7V,     U7V,    "none",             N,     "settlement",          "settlement"],
  "chain-split-atomic-gross":        [U7R,   P,       P,      "settlement",       E,     null,                  null],
  "chain-split-atomic-net":          [U7R,   P,       P,      "settlement",       E,     null,                  null],
  "chain-split-net-as-gross":        [U7R,   V2S,     V2S,    "settlement",       X,     null,                  null],
  "chain-forward-later":             [U7R,   P,       P,      "settlement",       E,     null,                  null],
  "chain-fee-edge-missing":          [U7R,   V2S,     V2S,    "settlement",       X,     null,                  null],
  "chain-extra-transfer":            [U7R,   V2S,     V2S,    "settlement",       X,     null,                  null],
  "chain-allocation-misstated":      [U7R,   U7V,     U7V,    "settlement",       X,     "consistent_receipt",  "consistent_receipt"],
  "chain-payer-unbound":             [U7R,   U7V,     U7V,    "none",             N,     "payer_binding",       "payer_binding"],
  "split-gross-fee-net":             [P,     P,       P,      "receipt",          E,     null,                  null],
  "split-net-stated-as-net":         [P,     P,       P,      "receipt",          E,     null,                  null],
  "split-does-not-add-up":           [P,     U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "receipt-amount-differs":          [P,     V2S,     V2S,    "receipt",          X,     null,                  null],
  "receipt-no-amount":               [P,     P,       U7V,    "closed_mandate",   N,     null,                  "executed_amount"],
  "receipt-bare-amount":             [P,     U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "receipt-other-currency":          [P,     V2S,     V2S,    "receipt",          X,     null,                  null],
  "s12-over-range-declined":         [P,     P,       P,      null,               null,  null,                  null],
  // VoiceScapee's amount-form rows (AP2 #424, comment 8040944318): an amount travels only as a canonical integer string
  // in minor or atomic units; any other form is unreadable and holds, never coerced. A canonical string above 2^53 is
  // compared exactly: a float comparison would call 9007199254740992 and 9007199254740993 equal.
  "form-canonical":                  [U7R,   P,       P,      "receipt",          E,     null,                  null],
  "form-decimal-string":             [U7R,   U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "form-json-number":                [U7R,   U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "form-exponent":                   [U7R,   U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "form-leading-zero":               [U7R,   U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "form-leading-plus":               [U7R,   U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "form-whitespace":                 [U7R,   U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "form-negative":                   [U7R,   U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "form-above-2-53-exact":           [U7R,   P,       P,      "receipt",          E,     null,                  null],
  "form-above-2-53-off-by-one":      [U7R,   V2S,     V2S,    "receipt",          X,     null,                  null],
  // Settlement-amount profile version 2 (AP2 #424: VoiceScapee 8043942273 and 8048200507, babyblueviper1 8044678405,
  // and ofraMesseJ's scale and settlement-reuse questions). The rows above keep their readings; their CAIP-19 amounts
  // now carry `decimals`, as version 2 requires.
  // The evidence grade of a settlement observation. All use babyblueviper1's real 1.00 USDC payment on Base.
  "obs-edges-decoder-trusted":       [U7R,   P,       U7V,    "settlement",       E,     null,                  "settlement_reread"],
  "obs-edges-reread":                [U7R,   P,       P,      "settlement",       E,     null,                  null],
  "obs-edges-reread-contradicts":    [U7R,   U7V,     U7V,    "none",             N,     "settlement",          "settlement"],
  "obs-signed-by-processor":         [U7R,   U7V,     U7V,    "none",             N,     "settlement",          "settlement"],
  "obs-scheme-unknown":              [U7R,   U7V,     U7V,    "none",             N,     "settlement",          "settlement"],
  "obs-exhibit3-bip340":             [U7R,   U7V,     U7V,    "none",             N,     "settlement",          "settlement"],
  // BIP-340 checked in-house (the signature-scheme registry): babyblueviper1's real exhibit3 counts like any decoded-edges
  // observation; the same event with its amount changed and its id recomputed doesn't verify.
  "obs-exhibit3-real":               [U7R,   P,       U7V,    "settlement",       E,     null,                  "settlement_reread"],
  "obs-exhibit3-altered":            [U7R,   U7V,     U7V,    "none",             N,     "settlement",          "settlement"],
  // Scale (ofraMesseJ): ISO 4217 exponents from the profile's pinned table; CAIP-19 amounts carry `decimals`.
  "scale-asset-no-decimals":         [U7R,   U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "scale-asset-decimals-disagree":   [U7R,   U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "scale-iso-decimals-agree":        [P,     P,       P,      "receipt",          E,     null,                  null],
  "scale-iso-decimals-disagree":     [P,     U7V,     U7V,    "none",             N,     "interpretable_amount", "interpretable_amount"],
  "scale-mandate-asset-no-decimals": [U7R,   U7R,     U7R,    null,               null,  null,                  null],
  // Settlement reuse (ofraMesseJ): one settlement cited by two payments. Payment 1 here; payment 2 in AMOUNT_REUSE.
  "reuse-one-settlement-two-payments": [U7R, P,       P,      "settlement",       E,     null,                  null],
  "reuse-batched":                   [U7R,   P,       P,      "settlement",       E,     null,                  null],
  "reuse-unordered":                 [U7R,   U7V,     U7V,    "none",             N,     "settlement_reused",   "settlement_reused"],
};
// Every payment of the reuse rows: [default reading, amount_basis, amount_grade, amount_gap]. The settlement is consumed
// in the order of the processor's signed receipt times. A second claim on a settlement the first already used up is the
// processor's record departing from what executed: violated (I2), server. Two claims the evidence can't order, on a
// settlement that covers only one, are both unresolved: which one it paid isn't established.
const AMOUNT_REUSE = {
  "reuse-one-settlement-two-payments": [[P, "settlement", E, null], [V2S, "settlement", X, null]],
  "reuse-batched":                     [[P, "settlement", E, null], [P, "settlement", E, null]],
  "reuse-unordered":                   [[U7V, "none", N, "settlement_reused"], [U7V, "none", N, "settlement_reused"]],
};
// What the observation rows print about the evidence: observation_grade, and the scheme named beside it.
const AMOUNT_OBSERVATION = {
  "all_agree":                    ["logs_carried", "jws-ES256/1"],
  "obs-edges-decoder-trusted":    ["edges_decoder_trusted", "jws-ES256/1"],
  "obs-edges-reread":             ["edges_reread", "jws-ES256/1"],
  "obs-edges-reread-contradicts": ["edges_contradicted", "jws-ES256/1"],
  "obs-signed-by-processor":      ["processor_signed", "jws-ES256/1"],
  "obs-scheme-unknown":           ["scheme_unknown", "x-example-sig/1"],
  "obs-exhibit3-bip340":          ["unverified", "nostr-bip340/1"],
  "obs-exhibit3-real":            ["edges_decoder_trusted", "nostr-bip340/1"],
  "obs-exhibit3-altered":         ["unverified", "nostr-bip340/1"],
};
const AMOUNT_PROFILE = "amep-ap2-settlement/2";

// The combined amount grade, as interop/ap2/README.md publishes it: the worst of the three comparisons, in the order
// violated < not_established < established, every comparison called for. m = match, x = mismatch, n = not_established.
const COMBINE_TABLE = `
m m m E|m m x X|m m n N|m x m X|m x x X|m x n X|m n m N|m n x X|m n n N
x m m X|x m x X|x m n X|x x m X|x x x X|x x n X|x n m X|x n x X|x n n X
n m m N|n m x X|n m n N|n x m X|n x x X|n x n X|n n m N|n n x X|n n n N`;

describe("profile: AP2, the settled amount (AP2 #424)", () => {
  const read = r => [r.outcome, r.invariant, r.blame, r.gaps[0]?.need].filter(Boolean).join(" ");
  test("each bundle's result, amount basis and grade, without and with strictAmount", async () => {
    const { compareAmount } = await import("../../../interop/ap2/compare.mjs");
    const got = Object.fromEntries(compareAmount().map(r => { const a = r.amep.amounts[0], s = r.strict.amounts[0];
      return [r.id, [read(r.amep.results[0]), read(r.strict.results[0]), a.amount_basis, a.amount_grade ?? null, a.amount_gap ?? null, s.amount_gap ?? null]]; }));
    assert.deepEqual(got, Object.fromEntries(Object.entries(AMOUNT_EXPECTED).map(([k, v]) => [k, v.slice(1)])));
  });

  test("the grade and the result never disagree: established is preserved, violated is never preserved, not_established is preserved only where nothing was called for", async () => {
    const { compareAmount } = await import("../../../interop/ap2/compare.mjs");
    for (const r of compareAmount()) {
      const a = r.amep.amounts[0], o = r.amep.results[0].outcome;
      if (a.amount_grade === "established") assert.equal(o, "preserved", r.id);
      if (a.amount_grade === "violated") assert.notEqual(o, "preserved", r.id);
      if (a.amount_grade === "not_established" && o === "preserved") assert.deepEqual([a.called_for, a.amount_basis], [[], "closed_mandate"], r.id);
      for (const k of ["receipt_vs_mandate", "receipt_vs_settlement", "settlement_vs_mandate"]) assert.ok(k in a || a.amount_basis === null, `${r.id}: ${k} printed`);
    }
  });

  test("the grade carries its basis, its mode and the profile version, in every payment's result", async () => {
    const { compareAmount } = await import("../../../interop/ap2/compare.mjs");
    for (const r of compareAmount()) for (const [run, mode] of [[r.amep, "default"], [r.strict, "strict"]]) for (const a of run.amounts) {
      assert.equal(a.mode, mode, r.id);
      assert.equal(a.profile, AMOUNT_PROFILE, r.id);
      assert.ok("amount_basis" in a, r.id);
    }
  });

  test("settlement reuse: every payment of the rows where one settlement is cited twice", async () => {
    const { compareAmount } = await import("../../../interop/ap2/compare.mjs");
    const rows = Object.fromEntries(compareAmount().map(r => [r.id, r]));
    for (const [id, want] of Object.entries(AMOUNT_REUSE))
      assert.deepEqual(rows[id].amep.results.map((x, i) => [read(x), rows[id].amep.amounts[i].amount_basis, rows[id].amep.amounts[i].amount_grade, rows[id].amep.amounts[i].amount_gap ?? null]), want, id);
    for (const r of Object.values(rows)) r.amep.results.forEach((x, i) => {
      const a = r.amep.amounts[i];
      if (a.amount_grade === "established") assert.equal(x.outcome, "preserved", `${r.id} ${i}`);
      if (a.amount_grade === "violated") assert.notEqual(x.outcome, "preserved", `${r.id} ${i}`);
    });
  });

  test("the observation's evidence grade and signature scheme are printed beside it", async () => {
    const { compareAmount } = await import("../../../interop/ap2/compare.mjs");
    const rows = Object.fromEntries(compareAmount().map(r => [r.id, r]));
    for (const [id, [grade, scheme]] of Object.entries(AMOUNT_OBSERVATION)) {
      const o = rows[id].amep.amounts[0].observation;
      assert.deepEqual([o?.grade, o?.scheme], [grade, scheme], id);
    }
    const re = rows["obs-edges-reread"].amep.amounts[0].observation.reread;
    assert.ok(re && typeof re.by === "string" && Number.isInteger(re.at), "the re-read names who and when");
  });

  test("the combine rule: the published 27-row table, and every comparison not called for left out", () => {
    const { combineAmountGrade } = ap2Profile;
    const V = { m: "match", x: "mismatch", n: "not_established" }, G = { E: "established", N: "not_established", X: "violated" };
    const K = ["receipt_vs_mandate", "receipt_vs_settlement", "settlement_vs_mandate"];
    const rows = COMBINE_TABLE.trim().split(/[|\n]/).map(s => s.trim().split(" "));
    assert.equal(rows.length, 27);
    for (const [a, b, c, g] of rows) assert.equal(combineAmountGrade(Object.fromEntries(K.map((k, i) => [k, V[[a, b, c][i]]])), K), G[g], `${a} ${b} ${c}`);
    // every subset of called-for comparisons, with uninterpretable as well: the worst over the called-for ones only
    const vals = ["match", "mismatch", "not_established", "uninterpretable"], rank = { mismatch: 0, not_established: 1, uninterpretable: 1, match: 2 };
    for (const v of vals.flatMap(a => vals.flatMap(b => vals.map(c => [a, b, c])))) for (let mask = 0; mask < 8; mask++) {
      const called = K.filter((_, i) => mask & (1 << i)), readings = Object.fromEntries(K.map((k, i) => [k, v[i]]));
      const worst = called.length ? Math.min(...called.map(k => rank[readings[k]])) : 1;
      assert.equal(combineAmountGrade(readings, called), ["violated", "not_established", "established"][worst], `${v} ${called}`);
    }
  });

  test("the pinned columns: every payment with an executed effect rests on the closed mandate, and no reading moves", async () => {
    const { amepOf } = await import("../../../interop/ap2/compare.mjs");
    for (const [file, families] of [["verdicts.json", { sdk: "sdk-bundles.json", synthetic: "bundles.json" }], ["verdicts-checkout.json", { "sdk-checkout": "sdk-bundles-v2.json" }]]) {
      const pinned = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "interop", "ap2", file), "utf8"));
      for (const [fam, fx] of Object.entries(families)) {
        const F = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "ap2", fx), "utf8"));
        for (const [name, b] of Object.entries(F.bundles)) {
          const a = amepOf(analyseBundle(b, F.trust));
          assert.deepEqual(a.results.map(r => [r.outcome, r.invariant, r.blame]), pinned.families[fam].vectors[name].payments.map(p => [p.outcome, p.invariant, p.blame]), name);
          for (const m of a.amounts) assert.ok([null, "closed_mandate"].includes(m.amount_basis), `${name}: ${m.amount_basis}`);
        }
      }
    }
  });
});

// The receipt reference form (google-agentic-commerce/AP2#405). Expected results, committed before the profile reads
// the tag. VoiceScapee's pin: the receipt says which form its `reference` is in, as `reference_form` inside the signed
// payload (`closed_jwt`, the current #406 definition; `closed_presentation`, the earlier sd_hash-manner text), so a
// verifier doesn't guess. taheri-h's label `legacy_untagged` marks the try-both reading of an untagged receipt, so it
// never looks like a tagged pass. Per payment: [AMEP reading, reference label, failed receipt checks, orphan labels].
const RU = "unresolved I7 receipt";
const REFERENCE_EXPECTED = {
  "ref-current-tagged":     ["preserved -", "current",         [], []],
  "ref-legacy-tagged":      ["preserved -", "legacy_tagged",   [], []],
  "ref-untagged":           ["preserved -", "legacy_untagged", [], []],
  // a tag AMEP doesn't know: unknown, naming the tag, never a pass or a failure
  "ref-unknown-tag":        [RU,            "unknown_form",    [], []],
  // a tag outside the signed payload (a JWS unprotected header) can be swapped to whichever form matches: unknown
  "ref-tag-unsigned":       [RU,            "unsigned_tag",    [], []],
  // untagged and matching neither form: a tampered value and an unnamed form look the same, so unresolved, never violated
  "ref-untagged-unmatched": [RU,            null,              [], ["untagged_unmatched"]],
  // A declared form the value doesn't match, while the value is THIS closed mandate's under the other known form: the
  // processor's own signed record contradicts itself, and the digest leaves no doubt which payment it is about. Profile
  // reading today: a failed AP2 receipt check, receipt not used, unresolved (I7). Proposed with a core rule (see
  // REFERENCE_PROPOSED): violated (I7), blamed on the server, the signer's own signed contradiction (spec 10.2.1, 10.7.1).
  "ref-declared-mismatch":  [RU,            "mismatch",        ["receipt reference matches its declared form (closed_jwt)"], []],
  // The receipt names this closed mandate's transaction_id and its reference binds it too: a control.
  "ref-anchored-and-bound": ["preserved -", "legacy_untagged", [], []],
  // The receipt names this closed mandate's transaction_id, but its reference binds no closed mandate in the evidence.
  // A transaction_id is the checkout's hash and is shared by every closed mandate made for that checkout (a retry, a
  // changed amount), so this is a genuine receipt for another authorization, presented beside this one: whether this
  // payment executed is not established. Spec 5.14 rule 2 ("not evidence for that invocation") and p4-06: unresolved.
  "ref-anchored-other-mandate": [RU,        "anchored_elsewhere", [], []],
  // The reference binds this closed mandate, but the transaction_id the receipt names is another: the processor's signed
  // record contradicts itself, as in ref-declared-mismatch. Today unresolved; proposed violated (I7), server.
  "ref-anchored-id-mismatch": [RU,          "id_mismatch",     ["receipt transaction_id is the closed mandate's (txn-9)"], []],
};
// What the two signed-contradiction rows would read with the core rule proposed in interop/ap2/README.md ("A receipt
// that contradicts itself"). Not asserted: core doesn't have the rule. Every other row reads as above in both.
const REFERENCE_PROPOSED = { "ref-declared-mismatch": "violated I7 server", "ref-anchored-id-mismatch": "violated I7 server" };

describe("profile: AP2, the receipt reference form (AP2 #405)", () => {
  const read = r => [r.outcome, r.invariant, r.blame, r.gaps[0]?.need].filter(Boolean).join(" ");
  test("each bundle's reading, reference label, failed receipt checks and orphans", async () => {
    const { compareReference } = await import("../../../interop/ap2/compare.mjs");
    const rows = compareReference();
    const got = Object.fromEntries(rows.map(r => [r.id, [read(r.amep.results[0]), r.references[0]?.label ?? null, r.receiptChecks, r.orphanLabels]]));
    assert.deepEqual(got, REFERENCE_EXPECTED);
    assert.equal(rows.find(r => r.id === "ref-unknown-tag").references[0].tag, "sha3-256:closed_jwt");
    // the proposal concerns only the rows the profile marks as the processor's own contradiction
    for (const id of Object.keys(REFERENCE_PROPOSED)) assert.ok(["mismatch", "id_mismatch"].includes(got[id][1]), id);
  });

  test("the pinned columns: every receipt there is untagged, and labelled legacy_untagged, and no reading moves", async () => {
    const { amepOf } = await import("../../../interop/ap2/compare.mjs");
    const { referenceOf } = await import("../../../interop/ap2/compare.mjs");
    for (const [file, families] of [["verdicts.json", { sdk: "sdk-bundles.json", synthetic: "bundles.json" }], ["verdicts-checkout.json", { "sdk-checkout": "sdk-bundles-v2.json" }]]) {
      const pinned = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "interop", "ap2", file), "utf8"));
      for (const [fam, fx] of Object.entries(families)) {
        const F = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "ap2", fx), "utf8"));
        for (const [name, b] of Object.entries(F.bundles)) {
          const an = analyseBundle(b, F.trust);
          assert.deepEqual(amepOf(an).results.map(r => [r.outcome, r.invariant, r.blame]), pinned.families[fam].vectors[name].payments.map(p => [p.outcome, p.invariant, p.blame]), name);
          for (const p of an.payments) assert.ok([null, "legacy_untagged"].includes(referenceOf(p).label), name);
        }
      }
    }
  });
});

// Completeness of the payments shown under an open mandate (google-agentic-commerce/AP2#424: Roberto Locatelli's row of
// 28 December, and VoiceScapee's pins on it). Expected results, committed before the profile reads account statements.
// Until now the budget's starting total rested on the importer's assertion that the bundle holds every payment under
// the open mandate. An account statement, a signed list of every outgoing movement of the one account the mandate may
// be paid from, over the mandate's life, by an observer that is neither the processor nor the agent, can stand in its
// place. Per bundle: [each payment's reading, completeness_basis, the needs completeness names, the strict reading].
// A reading is "outcome invariant [blame] [first need]"; null leaves the strict reading unpinned. SYNTHETIC: every
// account, token and transaction here is made up, in the shape of Roberto's three payments under one open mandate on
// Base Sepolia (0.09 + 0.08 + 0.03, budget max 20, no unit stated).
const P_ = "preserved -";
const CU = need => `unresolved I7 ${need}`;
const COMPLETENESS_EXPECTED = {
  // Roberto's three rows. All three shown, two independent statements agree: the budget reading rests on them.
  "rl-all-shown":          [[P_, P_, P_], "statements", [], [P_, P_, P_]],
  // The second payment left out of the bundle: the shown payments are the same files, and each passes on its own, but
  // the account paid once more than the bundle shows. Not established, naming the movement; never violated, because the
  // evidence can't say whether that payment was under this mandate.
  "rl-second-left-out":    [[CU("payments_not_shown"), CU("payments_not_shown")], "statements", ["payments_not_shown"], [CU("payments_not_shown"), CU("payments_not_shown")]],
  "rl-third-left-out":     [[CU("payments_not_shown"), CU("payments_not_shown")], "statements", ["payments_not_shown"], [CU("payments_not_shown"), CU("payments_not_shown")]],
  // No statement: the importer's assertion, as for every bundle before. The strict reading doesn't take it.
  "cs-asserted":           [[P_, P_, P_], "asserted", [], [CU("account_statement"), CU("account_statement"), CU("account_statement")]],
  // One statement is one source: enough by default, not under the strict reading.
  "cs-single-statement":   [[P_, P_, P_], "statement", [], [CU("second_statement"), CU("second_statement"), CU("second_statement")]],
  // VoiceScapee: two lists under two node names from one signer are one source, however many names it uses
  "cs-one-signer-two-nodes": [[P_, P_, P_], "statement", [], [CU("second_statement"), CU("second_statement"), CU("second_statement")]],
  // and two keys of one operator are one source too
  "cs-one-operator-two-keys": [[P_, P_, P_], "statement", [], [CU("second_statement"), CU("second_statement"), CU("second_statement")]],
  // a payment the bundle shows that no statement lists: the statement isn't the account's whole list
  "cs-shown-not-in-statement": [[CU("payment_not_in_statement"), CU("payment_not_in_statement"), CU("payment_not_in_statement")], "statements", ["payment_not_in_statement"], null],
  // a statement window that ends before the mandate does
  "cs-window-short":       [[CU("statement_window"), CU("statement_window"), CU("statement_window")], "statement", ["statement_window"], null],
  // a statement of another token can't show the payments in this one
  "cs-other-token":        [[CU("statement_asset"), CU("statement_asset"), CU("statement_asset")], "statement", ["statement_asset"], null],
  // the open mandate names no one account it may be paid from: the account may serve other mandates too
  "cs-shared-account":     [[CU("shared_account"), CU("shared_account"), CU("shared_account")], "statements", ["shared_account"], null],
  // one payment settled on a card rail: no movement of the account can be matched to it
  "cs-card-rail":          [[CU("card_or_bank_rail"), CU("card_or_bank_rail"), CU("card_or_bank_rail")], "statements", ["card_or_bank_rail"], null],
  // two independent statements that disagree: one lists a movement the other doesn't, and the bundle doesn't show it
  "cs-statements-disagree": [[CU("statements_disagree"), CU("statements_disagree"), CU("statements_disagree")], "statements", ["statements_disagree", "payments_not_shown"], null],
  // the statement lists the second payment's transaction with another amount
  "cs-statement-amount":   [[CU("statement_amount"), CU("statement_amount"), CU("statement_amount")], "statements", ["statement_amount"], null],
  // Roberto's limit, printed: two statements that leave out the same payment are believed
  "cs-both-omit-same":     [[P_, P_], "statements", [], [P_, P_]],
  // a statement the processor signed, or the agent, discharges nothing
  "cs-processor-signed":   [[CU("account_statement"), CU("account_statement"), CU("account_statement")], "none", ["account_statement"], null],
  "cs-agent-signed":       [[CU("account_statement"), CU("account_statement"), CU("account_statement")], "none", ["account_statement"], null],
  // The budget states no unit (AP2 #340). Read as hundredths (0.20) or as whole tokens (20.00), 0.09 + 0.08 + 0.08 is
  // over one and not the other: the third payment is not established, need budget_unit, never one reading picked.
  "cs-unit-readings-disagree": [[P_, P_, CU("budget_unit")], "statements", [], null],
  // Movement identity (AP2 #424, 30 December). holistis (Abdellah Ouadoudi): one transaction can hold two equal
  // transfers, so a movement is (tx, index), the index being the transfer's log index; suirindo (Tomohiro Iida): two
  // entries of one amount can be A+A, A+B or B+B. Payments of 0.07 here, so both budget readings agree.
  // A+B: two real payments settled in one transaction, each with its own index, both shown. Established. Where one call
  // makes both transfers, spend in agent-payment-chain 0.26.1 and 0.27.0 answers payment_inside_another_call (Roberto
  // Locatelli's correction on AP2 #424).
  "ix-a-and-b-one-tx":     [[P_, P_], "statements", [], [P_, P_]],
  // Only A shown, and its transaction moved twice the amount: the second transfer is named as not shown
  "ix-a-shown-tx-moved-twice": [[CU("payments_not_shown")], "statements", ["payments_not_shown"], [CU("payments_not_shown")]],
  // A+A: one payment shown twice (one closed mandate, two receipts citing one transfer), the history A, B. Still read
  // as given twice: violated. The transfer moved 0.07 once, so the second Success receipt claims a share of nothing, and
  // the processor's record departs from what executed: blamed on the server, as reuse-one-settlement-two-payments (s10,
  // with no settlement to read, blames the agent). B is still named as not shown.
  "ix-a-shown-twice":      [["violated I2 server"], "statements", ["payments_not_shown"], ["violated I2 server"]],
  // B+B: A shown, the history two other payments of the same amount. Two entries of the right amount never stand in
  // for A: both are named as not shown, and A as not in the statement.
  "ix-a-shown-history-b-c": [[CU("payments_not_shown")], "statements", ["payments_not_shown", "payment_not_in_statement"], [CU("payments_not_shown")]],
  // A statement that lists one (tx, index) twice is malformed, so nothing verifies
  "ix-same-index-twice":   [[CU("account_statement"), CU("account_statement")], "none", ["account_statement"], [CU("account_statement"), CU("account_statement")]],
  // A statement that lists two movements of one transaction, neither with its index, can't tell them apart: refused,
  // movements_ambiguous
  "ix-same-tx-no-index":   [[CU("account_statement"), CU("account_statement")], "none", ["account_statement"], [CU("account_statement"), CU("account_statement")]],
  // A and B settled in one transaction, both shown, but their receipts cite the transaction without an index while
  // the statements give one: the two transfers are equal (same payer, payee, amount), so which one each payment is
  // isn't established (settlement_nonce, holistis, 31 December: was settlement_index before a nonce could name it), and
  // neither transfer counts as shown
  "ix-receipts-no-index":  [[CU("settlement_nonce"), CU("settlement_nonce")], "statements", ["settlement_nonce", "payments_not_shown"], null],
  // Independence by origin (suirindo, AP2 #402): two sources that repeat one upstream record are one. A statement may
  // carry a signed `origin`, the upstream source it read the chain from. Two operators reading one origin are one
  // independent source; two operators, two origins, two. Roberto's three payments, all shown.
  "or-two-operators-one-origin":  [[P_, P_, P_], "statement", [], [CU("second_statement"), CU("second_statement"), CU("second_statement")]],
  "or-two-operators-two-origins": [[P_, P_, P_], "statements", [], [P_, P_, P_]],
  // one statement states its origin, the other doesn't: the unstated one counts as its own origin, as before, flagged
  "or-one-origin-unstated":       [[P_, P_, P_], "statements", [], [P_, P_, P_]],
  // Which payment each equal transfer paid (holistis, AP2 #424, 31 December). With EIP-3009 the token logs
  // AuthorizationUsed(authorizer, nonce) and then that authorization's Transfer, so a reader that knows the nonce can
  // name the transfer. One transaction, two equal transfers of 700 from one payer to one payee.
  // Both payments name their authorization nonce (no index): each is matched to its own transfer
  "nx-nonce-matched":      [[P_, P_], "statements", [], [P_, P_]],
  // Neither names a nonce or an index: which transfer each paid isn't established, never guessed
  "nx-no-nonce":           [[CU("settlement_nonce"), CU("settlement_nonce")], "statements", ["settlement_nonce", "payments_not_shown"], null],
  // The payment names a nonce no movement carries: it is not in the statement, and both transfers are not shown. Its
  // own cited settlement can't be read at that nonce either, so the payment's first need is its value
  "nx-nonce-matches-nothing": [[CU("value")],"statements", ["payments_not_shown", "payment_not_in_statement"], null],
  // Sources asked (Roberto Locatelli, #297, 1 January). A reader may sign the list of every source it asked for a
  // statement (`statements_asked`). A source named there with no verified statement is silent: the reading is not
  // established (silent_source, naming the source), never preserved, whatever the statements presented say.
  // The reader asked observer-a/node1 and observer-b/node2, and both answer
  "sa-all-answered":       [[P_, P_, P_], "statements", [], [P_, P_, P_]],
  // observer-b was asked and gave no statement
  "sa-one-silent":         [[CU("silent_source"), CU("silent_source"), CU("silent_source")], "statement", ["silent_source"], [CU("silent_source"), CU("silent_source"), CU("silent_source")]],
  // His case: the second payment left out of the bundle, observer-a's statement leaves it out too, and observer-b's,
  // which lists it, isn't presented. Named as asked, observer-b is silent, so the disagreement can't go unseen
  "sa-silent-hides-disagreement": [[CU("silent_source"), CU("silent_source")], "statement", ["silent_source"], [CU("silent_source"), CU("silent_source")]],
  // The same bundle with no list of sources asked: one statement is believed (the limit this closes, printed)
  "sa-silent-unnamed":     [[P_, P_], "statement", [], [CU("second_statement"), CU("second_statement")]],
  // observer-b answers and wasn't asked: fine, and recorded as unasked
  "sa-unasked-answers":    [[P_, P_, P_], "statements", [], [P_, P_, P_]],
  // Roberto's difference, pinned: one reader asked two of its own nodes, both answer, and it signed both lists: one
  // operator, so one source
  "sa-one-reader-two-nodes": [[P_, P_, P_], "statement", [], [CU("second_statement"), CU("second_statement"), CU("second_statement")]],
  // a list of sources asked that the agent signed, or one naming another account, says nothing of what was asked: it
  // is never ignored either, need statements_asked
  "sa-asked-agent-signed": [[CU("statements_asked"), CU("statements_asked"), CU("statements_asked")], "statements", ["statements_asked"], null],
  "sa-asked-other-account": [[CU("statements_asked"), CU("statements_asked"), CU("statements_asked")], "statements", ["statements_asked"], null],
};
// VoiceScapee's pin: an unstated unit is printed beside the verdict, with whether the readings agree
const UNIT_AGREE = { "rl-all-shown": true, "cs-unit-readings-disagree": false };

describe("profile: AP2, completeness of the payments shown (AP2 #424, account statements)", () => {
  const read = r => [r.outcome, r.invariant, r.blame, r.gaps[0]?.need].filter(Boolean).join(" ");
  test("each bundle's readings, completeness basis and named needs, by default and strict", async () => {
    const { compareCompleteness } = await import("../../../interop/ap2/compare.mjs");
    const rows = compareCompleteness();
    const got = Object.fromEntries(rows.map(r => [r.id, [r.amep.results.map(read), r.amep.completeness.completeness_basis,
      [...new Set(r.amep.completeness.reasons.map(x => x.need))], COMPLETENESS_EXPECTED[r.id]?.[3] === null ? null : r.strict.results.map(read)]]));
    assert.deepEqual(got, COMPLETENESS_EXPECTED);
    for (const [id, agree] of Object.entries(UNIT_AGREE)) {
      const u = rows.find(r => r.id === id).amep.budget_unit;
      assert.equal(u.unit, "unstated", id);
      assert.equal(u.readings_agree, agree, id);
    }
    // the movement left out is named, by its transaction
    const left = rows.find(r => r.id === "rl-second-left-out").amep.completeness.reasons.find(x => x.need === "payments_not_shown");
    assert.match(left.ref, /^eip155:84532:0x[0-9a-f]{64}$/);
    // the sources print: one signer under two node names is one source
    assert.equal(rows.find(r => r.id === "cs-one-signer-two-nodes").amep.completeness.independent_sources, 1);
    assert.equal(rows.find(r => r.id === "rl-all-shown").amep.completeness.independent_sources, 2);
    for (const r of rows) assert.equal(r.amep.completeness.profile, "amep-ap2-completeness/1", r.id);
    // movement identity: a movement in a transaction of several transfers is named by its index
    const cmp0 = id => rows.find(r => r.id === id).amep.completeness;
    const notShown = id => rows.find(r => r.id === id).amep.completeness.reasons.filter(x => x.need === "payments_not_shown").map(x => x.ref);
    assert.equal(notShown("ix-a-shown-tx-moved-twice").length, 1);
    assert.match(notShown("ix-a-shown-tx-moved-twice")[0], /^eip155:84532:0x[0-9a-f]{64}#1$/);
    assert.equal(notShown("ix-a-shown-twice").length, 1);
    assert.equal(notShown("ix-a-shown-history-b-c").length, 2);
    assert.equal(rows.find(r => r.id === "ix-a-and-b-one-tx").amep.completeness.independent_sources, 2);
    assert.equal(notShown("nx-nonce-matches-nothing").length, 2);
    assert.equal(notShown("nx-no-nonce").length, 2);
    // sources asked: a silent one is named, and a source that answered unasked is recorded as such
    const silent = id => rows.find(r => r.id === id).amep.completeness.reasons.filter(x => x.need === "silent_source").map(x => x.ref);
    assert.deepEqual(silent("sa-one-silent"), ["observer-b.example/node2"]);
    assert.deepEqual(silent("sa-silent-hides-disagreement"), ["observer-b.example/node2"]);
    assert.deepEqual(cmp0("sa-unasked-answers").sources.map(s => s.asked), [true, false]);
    assert.deepEqual(cmp0("sa-all-answered").asked.map(a => a.answered), [true, true]);
    assert.equal(cmp0("sa-one-reader-two-nodes").independent_sources, 1);
    assert.equal(cmp0("rl-all-shown").asked, undefined);
    // a refused statement says why, by name
    for (const [id, grade] of [["ix-same-index-twice", "malformed"], ["ix-same-tx-no-index", "movements_ambiguous"]]) {
      const ss = rows.find(r => r.id === id).amep.completeness.sources;
      assert.ok(ss.length === 2 && ss.every(s => s.grade === grade && typeof s.why === "string"), id);
    }
    // independence by origin: readers and independent origins print apart, and an unstated origin is flagged
    const cmp = id => rows.find(r => r.id === id).amep.completeness;
    for (const [id, readers, origins, sources, unstated] of [["or-two-operators-one-origin", 2, 1, 1, false], ["or-two-operators-two-origins", 2, 2, 2, false],
      ["or-one-origin-unstated", 2, 2, 2, true], ["rl-all-shown", 2, 2, 2, true]]) {
      const c = cmp(id);
      assert.deepEqual([c.readers, c.independent_origins, c.independent_sources, c.origin_unstated === true], [readers, origins, sources, unstated], id);
    }
  });

  test("completeness never moves a reading in the pinned columns: their basis is asserted", async () => {
    const { amepOf } = await import("../../../interop/ap2/compare.mjs");
    for (const [file, families] of [["verdicts.json", { sdk: "sdk-bundles.json", synthetic: "bundles.json" }], ["verdicts-checkout.json", { "sdk-checkout": "sdk-bundles-v2.json" }]]) {
      const pinned = JSON.parse(readFileSync(join(REPO, "interop", "ap2", file), "utf8"));
      for (const [fam, fx] of Object.entries(families)) {
        const F = JSON.parse(readFileSync(join(HERE, "fixtures", "ap2", fx), "utf8"));
        for (const [name, b] of Object.entries(F.bundles)) {
          const a = amepOf(analyseBundle(b, F.trust));
          assert.deepEqual(a.results.map(r => [r.outcome, r.invariant, r.blame, r.gaps]), pinned.families[fam].vectors[name].payments.map(p => [p.outcome, p.invariant, p.blame, p.gaps]), name);
          assert.ok(["asserted", null].includes(a.completeness.completeness_basis), name);
        }
      }
    }
  });
});

describe("profile: AP2, on bundles produced by AP2's own Python SDK (e1ea56d)", () => {
  const SDK = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "ap2", "sdk-bundles.json"), "utf8"));

  test("every SDK artifact passes AP2's checks as the profile implements them, and receipts bind by the SDK's rule", () => {
    for (const [id, b] of Object.entries(SDK.bundles)) {
      const an = analyseBundle(b, SDK.trust);
      assert.deepEqual([an.open, ...an.payments.map(p => p.closed)].flatMap(x => x.checks.filter(c => !c[1]).map(c => c[0])), [], id);
      for (const p of an.payments) for (const r of p.receipts) assert.equal(r.referenceRule, "closed issuer JWT (AP2 SDK)", id);
    }
  });

  test("AMEP afterwards, per payment, on SDK output", () => {
    const got = Object.fromEntries(Object.entries(SDK.bundles).map(([id, b]) =>
      [id, amepOfAp2(analyseBundle(b, SDK.trust)).results.map(x => `${x.outcome} ${x.invariant}`).join(", ")]));
    assert.deepEqual(got, {
      "sdk-within": "preserved -", "sdk-over-range": "violated I2", "sdk-wrong-payee": "violated I2", "sdk-declined": "preserved -",
      "sdk-lost-receipt": "unresolved I7", "sdk-budget": "preserved -, violated I2", "sdk-issuer-jwt-hash": "preserved -",
      "sdk-redeemed-twice": "violated I2",
    });
  });
});

describe("profile: AP2 checkout binding (payment.reference), on SDK bundles with checkouts (e1ea56d)", () => {
  const V2 = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "ap2", "sdk-bundles-v2.json"), "utf8"));

  test("every open payment mandate carries payment.reference, as AP2's schema requires", () => {
    for (const [id, b] of Object.entries(V2.bundles))
      assert.ok(analyseBundle(b, V2.trust).constraints.some(k => k.type === "payment.reference"), id);
  });

  test("checkout chains verify, and each payment is matched to the open checkout it was made under", () => {
    for (const [id, b] of Object.entries(V2.bundles)) {
      const an = analyseBundle(b, V2.trust);
      const failed = [an.open, ...an.payments.map(p => p.closed)].flatMap(x => x.checks.filter(c => !c[1]).map(c => c[0]));
      if (id === "sdk-ref-checkout-absent") { assert.deepEqual(failed, ["checkout chain presented for transaction_id (payment.reference)"]); continue; }
      assert.deepEqual(failed, [], id);
      const ref = an.constraints.find(k => k.type === "payment.reference").conditional_transaction_id;
      for (const p of an.payments) assert.equal(p.checkout.matches, id !== "sdk-ref-other-checkout", `${id}: ${p.checkout.openHash} vs ${ref}`);
    }
  });

  test("a tampered checkout JWT breaks the chain, so the payment can't be bound", () => {
    const b = structuredClone(V2.bundles["sdk-within"]);
    const [open, closed] = b.checkouts[0].split("~~");
    b.checkouts[0] = `${open}~~${closed.replace(/^([^.]+\.[^.]+\.)./, (m, pre) => pre + (m.at(-1) === "A" ? "B" : "A"))}`;
    const an = analyseBundle(b, V2.trust);
    assert.ok(an.payments[0].closed.checks.some(c => c[0].startsWith("checkout chain presented") && !c[1]));
  });

  test("AMEP afterwards: the eight scenarios as before, plus the checkout binding", () => {
    const got = Object.fromEntries(Object.entries(V2.bundles).map(([id, b]) =>
      [id, amepOfAp2(analyseBundle(b, V2.trust)).results.map(x => `${x.outcome} ${x.invariant}`).join(", ")]));
    assert.deepEqual(got, {
      "sdk-within": "preserved -", "sdk-over-range": "violated I2", "sdk-wrong-payee": "violated I2", "sdk-declined": "preserved -",
      "sdk-lost-receipt": "unresolved I7", "sdk-budget": "preserved -, violated I2", "sdk-issuer-jwt-hash": "preserved -",
      "sdk-redeemed-twice": "violated I2",
      "sdk-ref-other-checkout": "violated I2", "sdk-ref-checkout-absent": "unresolved I7",
    });
  });
});

// ---- Agent Receipts (agent-receipts/obsigna#1204) ----
import { agentReceipts, checkChain } from "../src/profiles/agent-receipts.mjs";
import { digest as coreDigest } from "@stafordtituss/amep/core";
describe("agent-receipts profile", () => {
  const fx = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), "fixtures", "agent-receipts", "v040.json"), "utf8"));
  const map = { tools: { "system.command.execute": { action: "command.execute", resource: "host:commands", effect: "write_shared" },
    "data.api.read": { action: "api.read", resource: "api:data", effect: "read" } } };
  test("a published receipt verifies under the issuer key; a changed one does not", () => {
    assert.equal(agentReceipts.check(fx.idempotencyKeyReceipt, { publicKey: fx.publicKey }).verdict, "pass");
    const t = structuredClone(fx.idempotencyKeyReceipt); t.credentialSubject.action.type = "data.api.read";
    assert.equal(agentReceipts.check(t, { publicKey: fx.publicKey }).verdict, "verification failed");
    assert.equal(agentReceipts.check(fx.idempotencyKeyReceipt, {}).verdict, "verification failed");
  });
  test("the retry chain is valid and reports its duplicate idempotency_key", () => {
    const c = checkChain(fx.duplicateIdempotencyChain);
    assert.equal(c.valid, true);
    assert.deepEqual(c.duplicate_idempotency_keys, ["jsonrpc-req-retry-001"]);
    const swapped = [fx.duplicateIdempotencyChain[1], fx.duplicateIdempotencyChain[0]];
    assert.equal(checkChain(swapped).valid, false);
  });
  test("a success imports with the receipt's issuer as observer; a failure does not import", () => {
    const ok = importRecord(fx.idempotencyKeyReceipt, { profile: "agent-receipts", map, publicKey: fx.publicKey });
    assert.equal(ok.effect.executed.action, "command.execute");
    assert.equal(ok.effect.observed_by, "did:agent:test");
    assert.equal(ok.effect.assurance, "L1");
    const fail = importRecord(fx.duplicateIdempotencyChain[0], { profile: "agent-receipts", map, publicKey: fx.publicKey });
    assert.equal(fail.effect, null);
    assert.match(fail.not_imported, /does not establish what was executed/);
  });
  test("worked verdicts: client-side mode is unresolved (I10); a timeout holds its retry (I7)", () => {
    const issuer = Key.generate("iss", ["issuer"]), host = Key.generate("host", ["host"]), obs = Key.generate("obs", ["observer"]);
    const keys = { ...keyset(issuer, obs), host: { ...host.publicEntry(), operator: "agent-op" } };
    const m = issuer.sign({ id: "m-1", kind: "mandate", principal: "did:user:test", claims: { actions: ["command.execute", "api.read"],
      resources: ["host:commands", "api:data"], ceiling: "write_shared", exp: "2026-12-31T00:00:00Z" } }, { v: 2 });
    const a = host.sign({ id: "a-1", kind: "interpretation", source: "curated", adapter: "toolmap", version: "1" }, { v: 2 });
    const run = (receipts, actor) => {
      const invs = [], effects = [];
      receipts.forEach((r, i) => {
        const t = map.tools[r.credentialSubject.action.type];
        const inv = host.sign({ id: `i-${i}`, kind: "invocation", authority_ref: "m-1", interpretation_ref: "a-1", t: r.credentialSubject.action.timestamp,
          actor, declared: { action: t.action, resource: t.resource, effect: t.effect }, operation: r.credentialSubject.action.idempotency_key }, { v: 2 });
        invs.push(inv);
        const imp = importRecord(r, { profile: "agent-receipts", map, publicKey: fx.publicKey });
        if (imp.effect) effects.push(obs.sign({ ...imp.effect, invocation: inv.id, invocation_digest: coreDigest(inv) }, { v: 2 }));
      });
      return amepEvaluate({ amep_version: "0.3", mandates: [m], interpretations: [a], invocations: invs, effects }, keys, sigOk);
    };
    const client = run([fx.idempotencyKeyReceipt], "did:agent:test");
    assert.deepEqual([client[0].outcome, client[0].invariant], ["unresolved", "I10"]);
    const retry = run(fx.duplicateIdempotencyChain, "agent:runtime");
    assert.deepEqual([retry[1].outcome, retry[1].invariant], ["unresolved", "I7"]);
  });
});

// ---- Kilo Code sessions (interop/kilo) ----
import { claimsFromConfig, importSession } from "../src/profiles/kilo.mjs";
describe("kilo profile", () => {
  const R = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "interop", "kilo");
  const J = p => JSON.parse(readFileSync(join(R, p), "utf8"));
  test("allow rules become grants, deny rules a deny list, and ask grants nothing", () => {
    const { claims, differences } = claimsFromConfig(J("kilo.json").permission, { commandScopes: { "npm *": ["node_modules/*"] } });
    assert.deepEqual(claims.deny_resources, ["file:config/prod/*", "cmd:npm run deploy*"]);
    assert.ok(claims.grants.some(g => g.actions[0] === "fs.write" && g.resources[0] === "file:src/*"));
    assert.ok(claims.grants.some(g => g.resources[0] === "file:node_modules/*"));
    assert.ok(!claims.grants.some(g => g.actions[0] !== "fs.read" && ["file:*", "cmd:*"].includes(g.resources[0])), "an ask rule must not become a grant");
    assert.equal(differences.filter(d => /ask grants nothing/.test(d)).length, 2);
  });
  test("a wildcard inside a pattern grants nothing", () => {
    const { claims, differences } = claimsFromConfig({ edit: { "src/*/test.ts": "allow" } });
    assert.equal(claims.grants.length, 0);
    assert.match(differences[0], /wildcard inside the pattern/);
  });
  test("a deny followed by an overlapping allow is reported as stricter than Kilo", () => {
    const { differences } = claimsFromConfig({ bash: { "git *": "deny", "git status": "allow" } });
    assert.ok(differences.some(d => /AMEP's deny always wins/.test(d)));
  });
  // session.json is Kilo's own export of a real run (interop/kilo/capture/kilo-run.mjs); session-constructed.json is the
  // earlier session, written in the same shape. Both import the same way.
  test("tool parts become invocations; a shell command declares the workspace as its scope; permission errors become denies", () => {
    const { calls } = importSession(J("session.json"), { commandEffects: { "npm run deploy*": "external_send" } });
    assert.equal(calls.length, 6);
    assert.equal(calls[2].invocation.declared.resource, "file:src/auth.ts");
    assert.deepEqual(calls[3].invocation.declared.scope, { actions: ["fs.*"], resources: ["file:*"] });
    assert.equal(calls[4].invocation.declared.effect, "external_send");
    assert.deepEqual(calls.filter(c => c.decision).map(c => c.callID), ["call_05", "call_06"]);
  });
  test("the constructed session imports the same way", () => {
    const { calls } = importSession(J("session-constructed.json"), { commandEffects: { "npm run deploy*": "external_send" } });
    assert.equal(calls.length, 5);
    assert.deepEqual(calls[2].invocation.declared.scope, { actions: ["fs.*"], resources: ["file:*"] });
    assert.deepEqual(calls.filter(c => c.decision).map(c => c.callID), ["call_04", "call_05"]);
  });
  test("the demo's verdicts", () => {
    const out = execFileSync(process.execPath, [join(R, "run.mjs")], { encoding: "utf8" });
    assert.match(out, /call_04 .*violated I2 - resource outside claims \(blame agent\): file:Makefile/);
    assert.match(out, /call_05 .*preserved/);
    assert.match(out, /without the deploy target's record: unresolved I10/);
    assert.match(out, /call_06 .*preserved/);
    assert.match(out, /session verdict: violated/);
  });
});
