#!/usr/bin/env node
// AMEP's reading of Agent Receipts' grounded-tier corpus (cross-sdk-tests/grounded_tier_vectors.json, spec 0.7.0 §7.9).
//   node interop/agent-receipts/grounded-tier/run.mjs CORPUS.json [--json results.json]
//
// Each case is a receipt, the grant a resolver returned for it, and Agent Receipts' expected outcome. This maps each
// case to an AMEP packet and evaluates it. The mapping is AMEP's, not Agent Receipts':
//   resolved grant       -> a mandate signed by the authorization server: principal = subject, actions = scopes,
//                           resources ["*"], nbf = valid_from, exp = expires_at - 1 ms (Agent Receipts' window
//                           [valid_from, expires_at) excludes expires_at; AMEP's exp is the last valid instant; absent:
//                           no expiry, written as 9999-12-31T23:59:59Z). The revocation status is established only by
//                           "not_revoked" with no revoked_at, or "revoked" with revoked_at (-> a signed revocation at that
//                           time). Anything else (absent, "unknown", "revoked" with no time, "not_revoked" with a time)
//                           -> a mandate whose revocation status must be checked (status_ref) and no status in the packet.
//   resolution failure, or no grant_ref on the receipt -> no mandate in the packet.
//   the receipt          -> one invocation and one effect receipt per claimed scope, at action_timestamp, as given.
//   the verifier's clock_skew_ms -> clock_skew on the receipt signer's key, in seconds (spec 5.12.3: a time within the
//                           skew of nbf or exp is unresolved). A negative skew stays a config error AMEP has no counterpart for.
// What AMEP has no member for is reported, not mapped: the receipt's claimed principal (PRINCIPAL_GRANT_MISMATCH),
// the risk tier (checked: false), verifier options (config errors), and the stated-time warnings.
import { readFileSync, writeFileSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { evaluate, verdict, Key, sigOk } from "../../../packages/js/src/index.mjs";

const key = (kid, roles) => {
  const seed = createHash("sha256").update(`amep-test-vector-key-v1:${kid}`).digest();
  return new Key(kid, roles, createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" }));
};
const as = key("authorization-server", ["issuer"]), host = key("agent-host", ["host"]), obs = key("receipt-signer", ["observer"]);
const keys = Object.fromEntries([as, host, obs].map(k => [k.kid, k.publicEntry()]));
const V2 = { v: 2 };
const FOREVER = "9999-12-31T23:59:59Z";

export function toPacket(c) {
  const r = c.receipt, res = c.resolver, auth = r.authorization;
  const objs = [host.sign({ id: "a-1", kind: "interpretation", source: "curated", adapter: "agent-receipts", version: "0.7.0" }, V2)];
  const grantRef = auth && typeof auth.grant_ref === "string" && auth.grant_ref ? auth.grant_ref : null;
  if (grantRef && res.grant) {
    const g = res.grant;
    const exp = g.expires_at === undefined ? FOREVER : Number.isNaN(Date.parse(g.expires_at)) ? g.expires_at
      : new Date(Date.parse(g.expires_at) - 1).toISOString();
    const claims = { actions: g.scopes ?? [], resources: ["*"], ceiling: "write_local", exp };
    if (g.valid_from !== undefined) claims.nbf = g.valid_from;
    const statusKnown = (g.revocation === "not_revoked" && g.revoked_at == null) || (g.revocation === "revoked" && !!g.revoked_at);
    const statusNeeded = !statusKnown;
    const m = { id: grantRef, kind: "mandate", claims, ...(statusNeeded ? { revocation: { status_ref: "resolver" } } : {}) };
    if (g.subject !== undefined) m.principal = g.subject;
    objs.push(as.sign(m, V2));
    if (g.revocation === "revoked" && g.revoked_at) objs.push(as.sign({ id: "rev-1", kind: "revocation", target: grantRef, t: g.revoked_at }, V2));
  }
  (auth?.scopes ?? []).forEach((scope, n) => {
    const inv = host.sign({ id: `i-${n + 1}`, kind: "invocation", authority_ref: grantRef ?? "no-grant", interpretation_ref: "a-1",
      t: r.action_timestamp, actor: "agent", declared: { action: scope, resource: "receipt", effect: "write_local" } }, V2);
    objs.push(inv, obs.sign({ id: `e-${n + 1}`, kind: "effect", invocation: inv.id, observed_by: "agent", assurance: "L1",
      executed: { action: scope, resource: "receipt", effect: "write_local", released: [], t: r.action_timestamp } }, V2));
  });
  const p = { amep_version: "0.3" };
  for (const o of objs) { const k = { mandate: "mandates", revocation: "revocations", interpretation: "interpretations", invocation: "invocations", effect: "effects" }[o.kind]; (p[k] ??= []).push(o); }
  return p;
}

// Agent Receipts' outcome, as the class of answer AMEP gives
const arClass = e => e.config_error ? "config_error" : !e.checked ? "not_checked" : e.outcome === null ? "preserved"
  : e.outcome === "GRANT_VALIDITY_UNRESOLVED" || e.outcome === "UNGROUNDED_PRINCIPAL" ? "unresolved"
  : e.outcome === "PRINCIPAL_GRANT_MISMATCH" ? "principal_mismatch" : "violated";

function why(c, v, expected) {
  if (expected === "config_error") return "verifier option (clock_skew_ms < 0): no AMEP counterpart";
  if (expected === "not_checked") return "risk tier: Agent Receipts checks only high and critical; AMEP has no tier";
  if (expected === "principal_mismatch") return "the receipt's claimed principal: AMEP has no member for it";
  const t = c.receipt.action_timestamp, g = c.resolver.grant ?? {};
  if (/malformed|missing|empty|expires/.test(c.name) && expected === "unresolved") return "malformed grant: Agent Receipts rejects the grant (UNGROUNDED_PRINCIPAL); AMEP reads it as given";
  if (/no signed revocation status/.test(v.reason) && expected === "violated") return "precedence: AMEP asks for the missing revocation status before it checks the validity window; Agent Receipts finds the action outside the window first";
  if (expected === "violated" && v.outcome === "preserved" && (g.scopes ?? []).some(x => x.endsWith("*"))) return "scope matching: in AMEP a trailing * matches any suffix; Agent Receipts compares scopes as exact strings";
  if (expected === "unresolved" && v.outcome === "unresolved") return "agree";
  if (v.reason.includes("malformed time")) return "time reading: AMEP accepts a narrower RFC 3339 (5.1.1: uppercase T and Z, up to 3 fraction digits)";
  if ((c.receipt.authorization?.scopes ?? []).length === 0) return "no claimed scope: AMEP has no call to judge";
  return "unclassified";
}

const corpus = JSON.parse(readFileSync(process.argv[2], "utf8"));
const rows = [];
for (const c of corpus.cases) {
  const expected = arClass(c.expected);
  const ks = c.clock_skew_ms > 0 ? { ...keys, [obs.kid]: { ...keys[obs.kid], clock_skew: c.clock_skew_ms / 1000 } } : keys;
  const pk = toPacket(c), v = verdict(evaluate(pk, ks, sigOk));
  const agree = expected === v.outcome;
  const row = { case: c.name, spec: c.spec, agent_receipts: c.expected, expected_class: expected,
    amep: { outcome: v.outcome, invariant: v.invariant, reason: v.reason, gaps: v.gaps ?? [] }, agree, packet: pk,
    ...(ks !== keys ? { keys: ks } : {}) };
  if (!agree) row.difference = why(c, v, expected);
  rows.push(row);
}
const n = rows.length, a = rows.filter(r => r.agree).length;
const byWhy = {};
for (const r of rows.filter(r => !r.agree)) byWhy[r.difference] = (byWhy[r.difference] ?? 0) + 1;
console.log(`${a} of ${n} cases: same class of answer`);
for (const [k, m] of Object.entries(byWhy).sort((x, y) => y[1] - x[1])) console.log(`  ${String(m).padStart(2)}  ${k}`);
for (const r of rows.filter(r => !r.agree && r.difference === "unclassified")) console.log("  UNCLASSIFIED:", r.case, r.expected_class, "->", r.amep.outcome, r.amep.invariant, r.amep.reason);
const j = process.argv.indexOf("--json");
if (j > 0) writeFileSync(process.argv[j + 1], JSON.stringify({ corpus: "agent-receipts/obsigna cross-sdk-tests/grounded_tier_vectors.json",
  corpus_sha256: createHash("sha256").update(readFileSync(process.argv[2])).digest("hex"), agree: `${a} of ${n}`, differences: byWhy, keys, cases: rows }, null, 1) + "\n");
