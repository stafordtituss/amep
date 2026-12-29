// For tools/evidence_invariants.py (state-continuity): replays each sequence of a sequences file in the JavaScript reference
// verifier, carrying state (spec 10.7), and prints, per sequence and step, the lasting members of the state after it, each
// entry as its sorted-key JSON, so the Python side can compare them with its own.
//   node tools/sequence_states.mjs vectors/sequences/operation-state.json
import { readFileSync } from "node:fs";
import { createPublicKey, verify as edVerify } from "node:crypto";
import { evaluate, signingInput } from "../packages/js/src/core.mjs";

const LASTING = ["approvals_used", "approvals_withdrawn", "operations_done", "spent"];
const sortKeys = x => Array.isArray(x) ? x.map(sortKeys) : x && typeof x === "object"
  ? Object.fromEntries(Object.keys(x).sort().map(k => [k, sortKeys(x[k])])) : x;
// Python's json.dumps(sort_keys=True) spacing: ", " and ": "
const pyJson = x => JSON.stringify(sortKeys(x)).replace(/("(?:[^"\\]|\\.)*")|([,:])/g, (m, str, p) => str ?? (p === "," ? ", " : ": "));
function sigOk(obj, key) {
  const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(key.x, "hex")]);
  return edVerify(null, Buffer.from(signingInput(obj), "utf8"), createPublicKey({ key: der, format: "der", type: "spki" }), Buffer.from(obj.proof.sig, "hex"));
}
const doc = JSON.parse(readFileSync(process.argv[2], "utf8"));
const out = doc.sequences.map(q => {
  const state = {};
  return q.steps.map(step => {
    evaluate(step.packet, doc.keys, sigOk, [], state);
    return Object.fromEntries(LASTING.map(m => [m, Object.fromEntries(Object.entries(state[m] ?? {}).map(([a, b]) => [a, pyJson(b)]))]));
  });
});
console.log(JSON.stringify(out));
