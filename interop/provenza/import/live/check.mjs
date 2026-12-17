#!/usr/bin/env node
// Laziz Kironov's live cases (provenza#249, agent 293) against expected results committed before each change or run.
// Build live.json with his gen_live.py (AMEP=<this checkout> python3 -I gen_live.py), then:
//   node check.mjs <path/to/live.json> <path/to/completeness-agent-293.json> [path/to/synthetic.json]
// synthetic.json holds S01-S03, our own calls on the same report: python3 -I gen_synthetic.py <report> <synthetic.json>
// His approved repeat R01-R07 is on a second report, kept beside this file:
//   python3 -I gen_approved.py completeness-agent-293-approved.json <path/to/approved.json>
//   node check.mjs <path/to/approved.json> completeness-agent-293-approved.json
// The expected file is the one pinning the report's SHA-256: expected-live.json or expected-approved.json.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { importReport } from "../import.mjs";
const HERE = dirname(fileURLToPath(import.meta.url));
const [livePath, reportPath, synPath] = process.argv.slice(2);
const sha = createHash("sha256").update(readFileSync(reportPath)).digest("hex");
const expected = ["expected-live.json", "expected-approved.json"].map(f => JSON.parse(readFileSync(join(HERE, f), "utf8")))
  .find(e => e._source.report_sha256 === sha);
if (!expected) { console.log(`report sha256 ${sha} is not a pinned one`); process.exit(2); }
const L = JSON.parse(readFileSync(livePath, "utf8"));
const S = synPath ? JSON.parse(readFileSync(synPath, "utf8")) : { cases: {} };
const all = [...Object.entries(L.cases).map(([k, c]) => [k, c, L.keys]), ...Object.entries(S.cases).map(([k, c]) => [k, c, S.keys])];
let bad = 0, n = 0;
for (const [name, c, keys] of all) {
  const got = importReport(c.packet, keys, c.trust, reportPath);
  const shape = { import: got.import, final: Object.fromEntries(Object.entries(got.final).map(([k, r]) => [k, [r.outcome, r.invariant, r.blame]])) };
  const ok = JSON.stringify(shape) === JSON.stringify(expected[name]);
  n++; bad += !ok;
  console.log(`${ok ? "ok  " : "FAIL"} ${name.slice(0, 70)}`);
  if (!ok) console.log("     expected", JSON.stringify(expected[name]), "\n     got     ", JSON.stringify(shape));
}
const notRun = Object.keys(expected).filter(k => k !== "_source" && !all.some(([name]) => name === k));
console.log(`${n - bad}/${n} live cases as pre-committed${notRun.length ? `; not run: ${notRun.map(k => k.slice(0, 3)).join(", ")}` : ""}`);
process.exit(bad ? 1 : 0);
