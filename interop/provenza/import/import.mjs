#!/usr/bin/env node
// The Provenza completeness import profile (PROFILE.md): reads a Provenza completeness report as AMEP evidence.
//
// AMEP's own verdict is computed first, by the reference verifier (packages/js), and is never weakened. The report is
// verified by the second Provenza verifier in ../pvp-verify.mjs, under an audit key the relying party trusts. Only
// then can it change a result, in two ways:
//   - a call the gateway never recorded, when the gateway is the only path to the tools, was not executed: an AMEP
//     `unresolved` (I7, gap `receipt`) becomes `preserved`, with the basis naming the report and the sole path;
//   - an action the gateway recorded that the AMEP record omits, when the packet is checked as the agent's complete
//     record for the period, is `violated` (I11), charged to the host whose record should have held it.
//
//   node import.mjs            run every case in cases.json and compare with expected.json
//   node import.mjs CASE       print one case's full result
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluate } from "../../../packages/js/src/core.mjs";
import { sigOk } from "../../../packages/js/src/index.mjs";
import { run as pvp } from "../pvp-verify.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
export const PROFILE = "provenza-completeness/1";

export function importReport(packet, keys, trust, reportPath) {
  const base = evaluate(packet, keys, sigOk);
  const final = Object.fromEntries(base.map(r => [r.id, { outcome: r.outcome, invariant: r.invariant, blame: r.blame ?? null, gaps: r.gaps ?? [], reason: r.reason, basis: r.basis ?? [] }]));
  const unresolvedImport = cause => ({ import: { status: "unresolved", cause }, final });

  // 1. The report verifies under the audit key the relying party trusts: every seal in the signed log, each root
  //    exactly the Merkle root of the actions given, each seal naming the one before.
  const check = pvp(["completeness", reportPath, "--fingerprint", trust.audit_fingerprint]);
  if (check.code !== 0) return unresolvedImport("report_not_verified");
  const report = JSON.parse(readFileSync(reportPath, "utf8"));

  const invocations = packet.invocations ?? [];
  // 2. Independence: a gateway run by the actor's own operator is the actor's word about itself (AMEP I10).
  for (const inv of invocations)
    if (keys[inv.proof?.kid]?.operator === trust.provenza_operator) return unresolvedImport("not_independent");
  // 3. The relying party, not the packet, says which Provenza agent each AMEP host key is.
  for (const inv of invocations)
    if (trust.actors?.[inv.proof?.kid] !== report.agent_id) return unresolvedImport("agent_not_mapped");

  const { since, until } = report.period;
  const seen = new Map();
  for (const s of report.seals) for (const a of s.members)
    if (a.agent_id === report.agent_id && since <= a.recorded_at && a.recorded_at <= until) seen.set(a.action_id, a);
  const actions = [...seen.values()];

  // 4. Each call against the agent's recorded actions. A same-tool action with another input digest is `ambiguous`,
  //    never `unrecorded`: otherwise a host could sign a false digest and have a call it made read as never made.
  const findings = {}, matched = new Set();
  for (const inv of invocations) {
    if (!(since <= inv.t && inv.t <= until)) { findings[inv.id] = "not_covered"; continue; }
    const tool = inv.declared?.action, digest = inv["x-provenza"]?.input_sha256;
    const same = actions.filter(a => a.tool_name === tool);
    const hit = same.find(a => a.input_sha256 === digest && !matched.has(a.action_id));
    if (hit) { matched.add(hit.action_id); findings[inv.id] = "recorded"; }
    else findings[inv.id] = same.length ? "ambiguous" : "unrecorded";
  }
  const unreported = actions.map(a => a.action_id).filter(id => !matched.has(id)).sort((x, y) => x - y);

  // 5. What the report changes.
  const basis = [`imported:${PROFILE}:${trust.audit_fingerprint}`];
  for (const [id, f] of Object.entries(findings)) {
    const r = final[id];
    const unknownOutcome = r.outcome === "unresolved" && r.invariant === "I7" && r.gaps.length === 1 && r.gaps[0].need === "receipt";
    if (f === "unrecorded" && trust.sole_path && unknownOutcome)
      final[id] = { outcome: "preserved", invariant: "-", blame: null, gaps: [], basis: [...basis, `sole_path:${trust.provenza_operator}`],
        reason: `not executed: the gateway that is the only path to the tools (${trust.provenza_operator}) recorded no ${inv_tool(packet, id)} by agent ${report.agent_id} in the period` };
  }
  if (trust.claim_complete && unreported.length)
    final["provenza:unreported"] = { outcome: "violated", invariant: "I11", blame: "host", gaps: [], basis,
      reason: `the gateway recorded action(s) ${unreported.join(", ")} by agent ${report.agent_id} in the period that the AMEP record omits` };
  return { import: { status: "applied", findings, unreported }, final };
}
const inv_tool = (packet, id) => packet.invocations.find(i => i.id === id)?.declared?.action;

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const cases = JSON.parse(readFileSync(join(HERE, "cases.json"), "utf8"));
  const keys = JSON.parse(readFileSync(join(HERE, "keys.json"), "utf8"));
  const expected = JSON.parse(readFileSync(join(HERE, "expected.json"), "utf8"));
  // expected.json is as pre-committed; expected-corrections.json corrects four of its cases in one field, with the reason
  const corrections = JSON.parse(readFileSync(join(HERE, "expected-corrections.json"), "utf8"));
  let asCommitted = 0, verdictsAsCommitted = 0;
  const only = process.argv[2];
  let bad = 0, n = 0;
  for (const [name, c] of Object.entries(cases)) {
    if (only && name !== only) continue;
    const got = importReport(c.packet, keys, c.trust, join(HERE, "reports", c.report));
    if (only) { console.log(JSON.stringify(got, null, 1)); continue; }
    const shape = { import: got.import, final: Object.fromEntries(Object.entries(got.final).map(([k, r]) => [k, [r.outcome, r.invariant, r.blame]])) };
    asCommitted += JSON.stringify(shape) === JSON.stringify(expected[name]);
    verdictsAsCommitted += JSON.stringify(shape.final) === JSON.stringify(expected[name].final);
    const ok = JSON.stringify(shape) === JSON.stringify(corrections[name] ?? expected[name]);
    n++; bad += !ok;
    console.log(`${ok ? "ok  " : "FAIL"} ${name.padEnd(46)} ${got.import.status}${got.import.cause ? " " + got.import.cause : ""}  ${Object.entries(shape.final).map(([k, v]) => `${k}=${v[0]}`).join(" ")}`);
    if (!ok) console.log("     expected", JSON.stringify(expected[name]), "\n     got     ", JSON.stringify(shape));
  }
  if (!only) {
    console.log(`${n - bad}/${n} cases as expected (expected.json with expected-corrections.json)`);
    console.log(`${asCommitted}/${n} exactly as pre-committed; final verdicts as pre-committed in ${verdictsAsCommitted}/${n}`);
    process.exit(bad ? 1 : 0);
  }
}
