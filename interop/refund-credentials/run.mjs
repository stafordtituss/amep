#!/usr/bin/env node
// The JavaScript reference package (packages/js) on every packet of this folder, in the shape gen.py builds from the Python one.
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateText } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/index.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const keys = JSON.parse(readFileSync(join(here, "keys.json"), "utf8"));
const out = {};
for (const name of readdirSync(join(here, "packets")).filter(f => f.endsWith(".json")).sort()) {
  const res = evaluateText(readFileSync(join(here, "packets", name), "utf8"), keys, sigOk);
  const rs = res.map(r => ({ id: r.id, outcome: r.outcome, invariant: r.invariant, blame: r.blame ?? null, gaps: r.gaps ?? [], credential_use: r.credential_use ?? null }));
  const v = ["violated", "unresolved"].map(o => rs.find(r => r.outcome === o)).find(Boolean) ?? rs[0];
  out[name.replace(/\.json$/, "")] = { verdict: { outcome: v.outcome, invariant: v.invariant, blame: v.blame, gaps: v.gaps }, results: rs };
}
process.stdout.write(JSON.stringify(out));
