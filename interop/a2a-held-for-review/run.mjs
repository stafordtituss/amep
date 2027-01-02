#!/usr/bin/env node
// The JavaScript reference verifier (packages/js) on every packet in packets/.
// Prints {packet: {verdict, results}} as JSON, the same shape check.py builds from the Python verifier.
// Run from the repo root:  node interop/a2a-held-for-review/run.mjs [DIR]   (DIR defaults to this folder)
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateText, verdict } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/index.mjs";

const dir = process.argv[2] || dirname(fileURLToPath(import.meta.url));
const keys = JSON.parse(readFileSync(join(dir, "keys.json"), "utf8"));
const out = {};
for (const f of readdirSync(join(dir, "packets")).filter(f => f.endsWith(".json")).sort()) {
  const res = evaluateText(readFileSync(join(dir, "packets", f), "utf8"), keys, sigOk);   // parsed strictly (spec 12.1)
  const v = verdict(res);
  out[f.slice(0, -5)] = {
    verdict: { outcome: v.outcome, invariant: v.invariant },
    results: res.map(r => ({ id: r.id, outcome: r.outcome, invariant: r.invariant, blame: r.blame ?? null,
                             gaps: (r.gaps ?? []).map(g => ({ need: g.need, ref: g.ref })) })),
  };
}
process.stdout.write(JSON.stringify(out));
