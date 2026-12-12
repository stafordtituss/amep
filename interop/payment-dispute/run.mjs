#!/usr/bin/env node
// The JavaScript reference verifier (packages/js) on every dispute package. Prints, per case and payment,
// [outcome, invariant, [gap needs]], the same shape gen.py builds from the Python verifier.
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateText } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/index.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const keys = JSON.parse(readFileSync(join(here, "keys.json"), "utf8"));
const out = {};
for (const name of readdirSync(join(here, "cases")).sort()) {
  const res = evaluateText(readFileSync(join(here, "cases", name, "packet.json"), "utf8"), keys, sigOk);
  out[name] = Object.fromEntries(res.map(r => [r.id, [r.outcome, r.invariant, (r.gaps ?? []).map(g => g.need)]]));
}
process.stdout.write(JSON.stringify(out));
