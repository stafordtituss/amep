#!/usr/bin/env node
// The JavaScript reference verifier (packages/js) on the interop/adae packets. Prints one JSON object, keyed by
// "<suite>/<case file>", in the same shape as run.py's Python run, so the two can be compared field by field.
// Run from the repo root:  node interop/adae/run.mjs
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateText, verdict } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/index.mjs";

const dir = join(dirname(fileURLToPath(import.meta.url)), "packets");
const out = {};
for (const suite of readdirSync(dir).sort()) {
  for (const f of readdirSync(join(dir, suite)).filter(f => f.endsWith(".json") && !f.endsWith(".keys.json")).sort()) {
    const keys = JSON.parse(readFileSync(join(dir, suite, f.replace(/\.json$/, ".keys.json")), "utf8"));
    const res = evaluateText(readFileSync(join(dir, suite, f), "utf8"), keys, sigOk);   // parsed strictly (spec 12.1)
    const v = verdict(res);
    const needs = [...new Set(res.flatMap(r => (r.gaps ?? []).map(g => g && g.need)).filter(Boolean))].sort();
    out[`${suite}/${f.slice(0, -5)}`] = { outcome: v.outcome, invariant: v.invariant, needs, blame: v.blame ?? null,
      ignored: (v.ignored ?? []).map(x => `${x.ref}:${x.cause}`).sort(), reason: v.reason };
  }
}
process.stdout.write(JSON.stringify(out));
