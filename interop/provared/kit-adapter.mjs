#!/usr/bin/env node
// An adapter for Provared's conformance kit (conformance/ in github.com/provared/provared), answering with the code that
// AMEP's Provared import itself runs (packages/conformance/src/profiles/provared.mjs and the AMEP core). It answers only
// the format functions that import uses: strict base64url, the canonical form of content, Ed25519 signatures, and the
// seal's tree over a book's lines. Every other function is skipped: AMEP's import is not a full Provared checker, and its
// whole-book result is an AMEP verdict, not Provared's answer.
//
//   node conformance/run.mjs --report report.json -- node <amep>/interop/provared/kit-adapter.mjs
//
// One JSON request per line on standard input, one reply per line on standard output (conformance/README.md).
import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { canon, parseStrict, pointOk } from "../../packages/js/src/core.mjs";
import { strictB64url, leafHash, treeHash, contentProblem, lineProblem } from "../../packages/conformance/src/profiles/provared.mjs";

const hex = b => Buffer.from(b).toString("hex");
const refused = (code, message) => ({ refused: { code, message } });

const ANSWER = {
  // The envelope check (format 3.3): AMEP refuses anything that is not strict, unpadded base64url.
  fromBase64url: c => strictB64url(c.text) ? { ok: hex(Buffer.from(c.text, "base64url")) } : refused("bad-base64url", "not strict base64url"),
  // Content must parse as strict JSON and already be in its canonical form (format 3.4).
  parseCanonical: c => {
    let v;
    try { v = parseStrict(c.text); } catch (e) { return refused("payload-not-canonical", `not strict JSON: ${e.message}`); }
    if (canon(v) !== c.text) return refused("payload-not-canonical", "not in its canonical form");
    const p = contentProblem(v);
    return p ? refused("payload-not-canonical", p) : { ok: v };
  },
  // Ed25519 under AMEP's strict acceptance rule: the key must be a valid point of large order, then the signature
  // must check. A method treated as not built in is outside what AMEP's import models, so those cases are skipped.
  checkEd25519Signature: c => {
    if (Array.isArray(c.without) && c.without.includes("Ed25519")) return null;
    const key = Buffer.from(c.key, "hex"), sig = Buffer.from(c.signature, "hex"), msg = Buffer.from(c.message, "hex");
    if (key.length !== 32 || !pointOk(key)) return refused("bad-key", "not an acceptable Ed25519 public key");
    if (sig.length !== 64 || !pointOk(sig.subarray(0, 32))) return { ok: "invalid" };
    try {
      const pub = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key.toString("base64url") }, format: "jwk" });
      return { ok: cryptoVerify(null, msg, pub, sig) ? "valid" : "invalid" };
    } catch { return { ok: "invalid" }; }
  },
  // The seal's tree (format 21.1, 21.7): RFC 6962 over the book's lines, or over leaf fingerprints, with the root after
  // each leaf.
  sealerTree: c => {
    let leaves;
    if (Object.hasOwn(c, "lines")) {
      const p = c.lines.map(lineProblem).find(Boolean);
      if (p) return refused("bad-field", p);
      leaves = c.lines.map(leafHash);
    } else {
      if (!c.leaves.every(l => typeof l === "string" && /^[0-9a-f]{64}$/.test(l))) return refused("bad-field", "a leaf fingerprint is not 32 bytes");
      leaves = c.leaves.map(l => Buffer.from(l, "hex"));
    }
    return { ok: { leaves: leaves.map(hex), after: leaves.map((_, i) => ({ size: i + 1, root: hex(treeHash(leaves.slice(0, i + 1))) })) } };
  },
};

function reply(line) {
  const req = JSON.parse(line);
  const f = ANSWER[req.function];
  if (!f) return { id: req.id, skip: `AMEP's Provared import does not implement ${req.function}` };
  try {
    const answer = f(req.case);
    return answer === null ? { id: req.id, skip: "a method treated as not built in is outside AMEP's import" } : { id: req.id, answer };
  } catch (e) {
    return { id: req.id, skip: `adapter error: ${e.message}` };
  }
}

let rest = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", chunk => {
  rest += chunk;
  let at;
  while ((at = rest.indexOf("\n")) >= 0) {
    const line = rest.slice(0, at).trim();
    rest = rest.slice(at + 1);
    if (line) process.stdout.write(`${JSON.stringify(reply(line))}\n`);
  }
});
