#!/usr/bin/env node
// A self-driving laboratory: an agent proposes measurements, the lab's services run them on an instrument, and a
// researcher's approved campaign bounds what may run (which wells, which method, how many injections). Checked after
// the fact from signed records: the researcher's campaign grant, the agent runtime's calls, and the instrument's own
// record of each injection. Synthetic data only: no real campaign, instrument, sample or person.
//   node interop/sdl/gen.mjs   (from the repository root)
// Writes keys.json, results.json and packets/ next to this file, using this repository's JavaScript verifier.
// Keys come from fixed seeds, so two runs give byte-identical packets. They are test keys for this example only.
import { writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const [src, out] = [join(here, "../../packages/js/src"), here];
const { Key, keyset, sdk, verifyPacket } = await import(join(src, "index.mjs"));

const pkcs8 = kid => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`sdl-campaign-example-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });

// The researcher approves campaigns. The agent runtime proposes and submits measurements. The instrument's control
// service, run by the lab's instrument team, records each injection it actually performs. The agent runtime's own
// activity log can sign as an observer, but it is run by the same operator as the agent.
const RESEARCHER = new Key("researcher", ["issuer"], pkcs8("researcher"));
const RUNTIME = new Key("agent-runtime", ["host"], pkcs8("agent-runtime"));
const INSTRUMENT = new Key("hplc-control", ["observer"], pkcs8("hplc-control"));
const AGENT_LOG = new Key("agent-activity-log", ["observer"], pkcs8("agent-activity-log"));
const KEYS = keyset(RESEARCHER, RUNTIME, INSTRUMENT, AGENT_LOG);
KEYS[RESEARCHER.kid].operator = "op:lab.example/research-group";
KEYS[RUNTIME.kid].operator = "op:lab.example/agent-platform";
KEYS[INSTRUMENT.kid].operator = "op:lab.example/instrument-team";
KEYS[AGENT_LOG.kid].operator = "op:lab.example/agent-platform";
const sign = (k, o) => k.sign(o, { v: 2 });

const RESEARCHER_ID = "researcher:r-ortiz";              // synthetic
const AGENT = "agent:analysis-agent";
const ACTION = "hplc.inject";
const UNIT = "count:injections";
const PLATE = "plate:p-17";
const WELL = n => `${PLATE}/well-${String(n).padStart(2, "0")}`;
const CAMPAIGN_WEEK = 604800;                          // one week, in seconds
const CAMPAIGN_START = "2026-11-02T08:00:00Z";
const WINDOW_FROM = Date.parse(CAMPAIGN_START) / 1000;  // the campaign window starts at the grant's nbf
// The instrument's control service counts every injection it performs in the campaign, so the grant names it as the
// observer whose running total counts (counted_by), and each of its records carries that total.
const INSTRUMENT_ID = "hplc-control.lab.example";

// The campaign the researcher approved: injections from this plate's wells, with the approved HPLC method, at most
// 20 in the campaign week. In the lab's own system this is the approved campaign record; here it is signed.
const campaign = (id, injections, nbf, exp, note) => sign(RESEARCHER, {
  ...sdk.mandate(id, RESEARCHER_ID, sdk.claims([ACTION], [`${PLATE}/*`], "write_shared", exp, { nbf, purpose: "campaign:c-42" }),
    { subjectAgent: AGENT }),
  "x-campaign": { campaign: "c-42", method: "hplc-method:m-7", note },
  claims: { ...sdk.claims([ACTION], [`${PLATE}/*`], "write_shared", exp, { nbf, purpose: "campaign:c-42" }),
    limits: [{ unit: UNIT, per_period: String(injections), period: CAMPAIGN_WEEK, actions: [ACTION], counted_by: INSTRUMENT_ID }] },
});
const CAMPAIGN = () => campaign("m-1", 20, CAMPAIGN_START, "2026-11-09T08:00:00Z", "approved campaign: 20 injections");
// An approved amendment: the researcher signs a new grant for the same campaign, raising its limit to 30.
const AMENDMENT = () => campaign("m-2", 30, CAMPAIGN_START, "2026-11-09T08:00:00Z", "approved amendment: limit raised to 30");

const interp = () => sign(RUNTIME, sdk.interpretation("a-1", "sdl:hplc.inject", "lab-map-r2", { source: "customer" }));
// Injection n, n hours after 09:00 UTC on 4 November.
const T = n => { const d = new Date(Date.UTC(2026, 10, 4, 9, 0, 0) + n * 3600_000); return d.toISOString().replace(".000Z", "Z"); };
const inject = (n, { authority = "m-1", well = WELL(((n - 1) % 24) + 1) } = {}) => [
  sign(RUNTIME, sdk.invocation(`i-${n}`, authority, "a-1", T(n), ACTION, well, "write_shared", { actor: AGENT })),
];
const recorded = (n, { signer = INSTRUMENT, observedBy = INSTRUMENT_ID, well = WELL(((n - 1) % 24) + 1) } = {}) =>
  sign(signer, { ...sdk.effect(`e-${n}`, `i-${n}`, observedBy, "L3",
    sdk.effectBody(ACTION, well, "write_shared", T(n), { reversible: false,
      value: sdk.value("1", UNIT, { periodSpent: { [CAMPAIGN_WEEK]: { from: WINDOW_FROM, total: String(n) } } }) })),
    "x-instrument": { method: "hplc-method:m-7", run: `run-${n}` } });

const run = (from, to, opts = {}) => {
  const objs = [];
  for (let n = from; n <= to; n++) objs.push(...inject(n, opts.inject?.(n) ?? {}), recorded(n, opts.recorded?.(n) ?? {}));
  return objs;
};
const AMENDED = n => (n > 20 ? { authority: "m-2" } : {});

const cases = {
  "1-campaign-within-its-limit": {
    note: "Twenty injections under the approved campaign, each recorded by the instrument's control service.",
    objects: [CAMPAIGN(), interp(), ...run(1, 20)],
  },
  "2-limit-raised-in-the-record-only": {
    note: "The researcher raised the limit from 20 to 30 by editing the campaign record directly, outside the approval workflow, and the agent ran 25 injections. The only signed grant still says 20. Injections 21 to 25 are outside it, as the instrument's own records show.",
    objects: [CAMPAIGN(), interp(), ...run(1, 25)],
  },
  "3-limit-raised-by-an-approved-amendment": {
    note: "The same 25 injections, but the increase went through approval: the researcher signed an amendment granting 10 more injections, and injections 21 to 25 run under it.",
    objects: [CAMPAIGN(), AMENDMENT(), interp(), ...run(1, 25, { inject: AMENDED })],
  },
  "4-injection-from-a-well-outside-the-campaign": {
    note: "Within the count, but injection 7 draws from a well on another plate, which the campaign doesn't cover.",
    objects: [CAMPAIGN(), interp(), ...run(1, 10, {
      inject: n => (n === 7 ? { well: "plate:p-23/well-07" } : {}),
      recorded: n => (n === 7 ? { well: "plate:p-23/well-07" } : {}) })],
  },
  "5-only-the-agent-platform-s-own-log": {
    note: "Twenty injections, but the only record that they ran comes from the agent platform's own activity log, not from the instrument.",
    objects: [CAMPAIGN(), interp(), ...run(1, 20, { recorded: () => ({ signer: AGENT_LOG, observedBy: "activity-log.lab.example" }) })],
  },
  "6-an-injection-with-no-instrument-record": {
    note: "Twenty calls submitted, but the instrument recorded only nineteen: there is no record of whether call 20 ran.",
    objects: [CAMPAIGN(), interp(), ...run(1, 19), ...inject(20)],
  },
};

mkdirSync(join(out, "packets"), { recursive: true });
const results = { cases: {} };
for (const [name, { note, objects }] of Object.entries(cases)) {
  const packet = sdk.packet(objects, { amepVersion: "0.3" });
  writeFileSync(join(out, "packets", `${name}.json`), JSON.stringify(packet, null, 1) + "\n");
  const { results: rs, verdict } = verifyPacket(packet, KEYS);
  results.cases[name] = { note, verdict, results: rs.filter(r => r.outcome !== "preserved") };
}
writeFileSync(join(out, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
writeFileSync(join(out, "results.json"), JSON.stringify(results, null, 1) + "\n");
for (const [k, v] of Object.entries(results.cases)) {
  const r = v.results[0] || {};
  console.log(`${k}: ${v.verdict.outcome} [${r.invariant ?? ""}] blame=${r.blame} gaps=${JSON.stringify(r.gaps)} ${r.reason ?? ""} (${v.results.length} non-preserved)`);
}
