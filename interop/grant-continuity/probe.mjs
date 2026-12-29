// The JavaScript reference package's verdict (packages/js) on each grant-continuity vector, as JSON.
// Usage: node interop/grant-continuity/probe.mjs KEYS VECTOR [VECTOR ...]   (probe.py runs it)
import { readFileSync } from "node:fs";
import { evaluate, verdict } from "../../packages/js/src/core.mjs";
import { sigOk } from "../../packages/js/src/node.mjs";

const [keysPath, ...files] = process.argv.slice(2);
const keys = JSON.parse(readFileSync(keysPath, "utf8"));
const out = {};
for (const f of files) {
  const v = JSON.parse(readFileSync(f, "utf8"));
  const results = evaluate(v.packet, keys, sigOk, [], v.state ? structuredClone(v.state) : {});
  const r = verdict(results);
  out[v.id] = { outcome: r.outcome, invariant: r.invariant, blame: r.blame ?? null, gaps: (r.gaps ?? []).map(g => ({ need: g.need, ref: g.ref })),
                with_notice: r.with_notice ?? null, ignored: r.ignored ?? null, basis: r.basis ?? null, reason: r.reason ?? null };
}
console.log(JSON.stringify(out));
