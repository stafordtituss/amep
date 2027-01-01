#!/usr/bin/env node
// The JavaScript reference verifier (packages/js) on every packet. Prints, per case and call,
// [outcome, invariant, [gap needs], blame]: the same shape gen.py builds from the Python verifier.
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateText } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/index.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const keys = JSON.parse(readFileSync(join(here, "keys.json"), "utf8"));
const out = {};
for (const f of readdirSync(join(here, "packets")).sort()) {
  const res = evaluateText(readFileSync(join(here, "packets", f), "utf8"), keys, sigOk, [], {});
  out[f.replace(/\.json$/, "")] = Object.fromEntries(res.map(r => [r.id, [r.outcome, r.invariant, (r.gaps ?? []).map(g => g.need), r.blame ?? null]]));
}
process.stdout.write(JSON.stringify(out));
