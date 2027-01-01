// Line-oriented shim for tools/diff_fuzz.py: reads one JSON request per line on stdin,
// {"keys": "path/to/keys.json", "packet": {...} | "packet_text": "...", "state": {...} | null},
// and writes one line per request with the JavaScript reference verifier's full results (as tools/js_results.mjs does).
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { createPublicKey, verify as edVerify } from "node:crypto";
import { evaluate, evaluateText, signingInput } from "../packages/js/src/core.mjs";

function sigOk(obj, key) {
  const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(key.x, "hex")]);
  return edVerify(null, Buffer.from(signingInput(obj), "utf8"), createPublicKey({ key: der, format: "der", type: "spki" }), Buffer.from(obj.proof.sig, "hex"));
}
const keyCache = new Map();
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  let out;
  try {
    const req = JSON.parse(line);
    if (!keyCache.has(req.keys)) keyCache.set(req.keys, JSON.parse(readFileSync(req.keys, "utf8")));
    const keys = keyCache.get(req.keys);
    const st = req.state ? structuredClone(req.state) : {};
    const res = req.packet_text !== undefined ? evaluateText(req.packet_text, keys, sigOk, [], st) : evaluate(req.packet, keys, sigOk, [], st);
    out = { results: res.map(r => ({ id: r.id, outcome: r.outcome, invariant: r.invariant, blame: r.blame ?? null, gaps: r.gaps ?? [],
      within_window: r.within_window ?? null, ignored: r.ignored ?? null, basis: r.basis ?? null, with_notice: r.with_notice ?? null,
      blame_ref: r.blame_ref ?? null, reliance: r.reliance ?? null, contradiction: r.contradiction ?? null })) };
  } catch (e) {
    out = { crash: `${e.name}: ${e.message}` };
  }
  process.stdout.write(JSON.stringify(out) + "\n");
}
