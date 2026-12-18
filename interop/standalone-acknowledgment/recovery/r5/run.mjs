#!/usr/bin/env node
// The JavaScript reference verifier (packages/js) on r5's packets.
// Single cases are evaluated alone; each sequence in expected.json is evaluated in order by one verifier that carries
// its state from step to step (spec 10.2.1). Prints {name: {verdict, results}} as JSON, the shape check.py builds.
// Run from the repo root:  node interop/standalone-acknowledgment/recovery/r5/run.mjs [DIR]
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateText, verdict } from "../../../../packages/js/src/core.mjs";
import { sigOk } from "../../../../packages/js/src/index.mjs";

const dir = process.argv[2] || dirname(fileURLToPath(import.meta.url));
const keys = JSON.parse(readFileSync(join(dir, "keys.json"), "utf8"));
const expected = JSON.parse(readFileSync(join(dir, "expected.json"), "utf8"));
const run = (name, state) => {
  const res = evaluateText(readFileSync(join(dir, "packets", name + ".json"), "utf8"), keys, sigOk, [], state);
  const v = verdict(res);
  return {
    verdict: { outcome: v.outcome, invariant: v.invariant },
    results: res.map(r => ({ id: r.id, outcome: r.outcome, invariant: r.invariant, blame: r.blame ?? null,
                             gaps: (r.gaps ?? []).map(g => ({ need: g.need, ref: g.ref })),
                             ignored: (r.ignored ?? []).map(i => ({ ref: i.ref, cause: i.cause })) })),
  };
};
const out = {};
for (const name of Object.keys(expected.cases)) out[name] = run(name, {});
for (const seq of Object.values(expected.sequences)) {
  const state = {};
  for (const step of seq.steps) out[step.packet] = run(step.packet, state);
}
process.stdout.write(JSON.stringify(out));
