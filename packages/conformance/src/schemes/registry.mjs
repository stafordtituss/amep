// The signature-scheme registry, with an entry exam.
//
// A scheme has a versioned name (nostr-bip340/1, later ml-dsa-65/1, ...), a verify function over public inputs
// ({ publicKey, message, signature }, all bytes, returning true or false), and an exam: its official test vectors. A
// scheme counts only once its verifier passes every one of them. If any vector fails, or the vector file isn't the one
// its digest pins, the scheme reads `scheme_unsupported`: never passed, never treated as fine.
//
// Two ways in, one exam:
//   - schemes AMEP ships (by "amep"): BIP-340, in-house, no dependency (bip340.mjs), examined against the BIP's own
//     vectors (vectors/bip340/test-vectors.csv, pinned by SHA-256);
//   - plug-ins (by "plug-in"): a caller brings a verifier for a scheme AMEP doesn't ship, with that scheme's official
//     vectors, and registers it on its own registry: registry.register({ name, verifier: { name, version }, verify,
//     vectors }). AMEP runs the same exam on registration. Nothing is loaded from the network, and no plug-in is active
//     unless the caller registers it. This is how ML-DSA-65 would arrive: bring a verifier, pass the NIST ACVP
//     (FIPS 204) vectors.
// Every result that a scheme checked carries the exam record (`checked_by`): which verifier build checked it, by whom,
// the vector file's source and SHA-256, and how many vectors it passed. So a reader can tell a signature checked by AMEP
// itself from one checked by a certified plug-in.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { verify as bip340Verify } from "./bip340.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const sha256hex = b => createHash("sha256").update(b).digest("hex");

/**
 * A vector set: { source, sha256, bytes, parse }. `bytes` are the vector file exactly as published; `sha256` is the
 * digest the registrant pins for it; `parse(bytes)` returns the cases [{ id, input: { publicKey, message, signature },
 * expect: true | false }]. vectorsFromFile reads a local file (never a URL).
 */
export function vectorsFromFile(path, { source, sha256, parse }) {
  return { source, sha256, bytes: readFileSync(path), parse };
}

// BIP-340's official vectors: github.com/bitcoin/bips, bip-0340/test-vectors.csv (see vectors/bip340/SOURCE.md)
export const BIP340_VECTORS = {
  source: "https://github.com/bitcoin/bips/blob/79c931ea252c154f3afee2e2ca2c174f329e97cc/bip-0340/test-vectors.csv",
  sha256: "34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d",
  path: join(HERE, "vectors", "bip340", "test-vectors.csv"),
};
/** The BIP's CSV: index, secret key, public key, aux_rand, message, signature, verification result, comment. */
export function parseBip340Csv(bytes) {
  const lines = Buffer.from(bytes).toString("utf8").split(/\r?\n/).filter(Boolean);
  if (lines[0] !== "index,secret key,public key,aux_rand,message,signature,verification result,comment") throw new Error("not the BIP-340 vector header");
  return lines.slice(1).map(l => {
    const c = l.split(",");
    if (c.length < 7 || !["TRUE", "FALSE"].includes(c[6])) throw new Error(`vector ${c[0]}: unreadable row`);
    return { id: c[0], input: { publicKey: Buffer.from(c[2], "hex"), message: Buffer.from(c[4], "hex"), signature: Buffer.from(c[5], "hex") }, expect: c[6] === "TRUE" };
  });
}
export const bip340Vectors = () => vectorsFromFile(BIP340_VECTORS.path, { source: BIP340_VECTORS.source, sha256: BIP340_VECTORS.sha256, parse: parseBip340Csv });
export const BIP340_VERIFIER = { name: "amep-bip340-js", version: "1" };
export const bip340Scheme = () => ({ name: "nostr-bip340/1", verifier: BIP340_VERIFIER,
  verify: ({ publicKey, message, signature }) => bip340Verify(publicKey, message, signature), vectors: bip340Vectors() });

/**
 * The entry exam. Returns the exam record:
 *   { scheme, status: "certified" | "failed", by, verifier: { name, version },
 *     vectors: { source, sha256, count, positive, negative }, passed, failed: [{ id, expect, got }], why? }
 * Rules: the vector file's SHA-256 must equal the pinned one; the set must hold at least one valid and one invalid
 * signature (an exam of only one kind can't tell a verifier from a constant); every case must return exactly its
 * expected boolean. A verifier that throws on a case returns "threw" for it, which is never a pass.
 */
export function runExam({ name, verifier, verify, vectors }, by) {
  const rec = { scheme: name, status: "failed", by, verifier: { name: String(verifier?.name ?? "(unnamed)"), version: String(verifier?.version ?? "(none)") } };
  const fail = (why, extra = {}) => ({ ...rec, ...extra, passed: extra.passed ?? 0, failed: extra.failed ?? [], why });
  if (typeof verify !== "function") return fail("no verify function");
  if (!vectors?.bytes || typeof vectors.parse !== "function") return fail("no vector file");
  const sha256 = sha256hex(vectors.bytes);
  const vrec = { source: String(vectors.source ?? "(none)"), sha256 };
  if (!/^[0-9a-f]{64}$/.test(String(vectors.sha256)) || sha256 !== vectors.sha256)
    return fail(`the vector file's SHA-256 ${sha256} is not the pinned ${vectors.sha256}`, { vectors: vrec });
  let cases;
  try { cases = vectors.parse(vectors.bytes); } catch (e) { return fail(`the vector file doesn't parse: ${e.message}`, { vectors: vrec }); }
  const positive = cases.filter(c => c.expect === true).length, negative = cases.filter(c => c.expect === false).length;
  const vs = { ...vrec, count: cases.length, positive, negative };
  if (!positive || !negative || positive + negative !== cases.length) return fail("an exam needs valid and invalid signatures, each case expecting true or false", { vectors: vs });
  const failed = [];
  for (const c of cases) {
    let got;
    try { got = verify(c.input); } catch { got = "threw"; }
    if (got !== c.expect) failed.push({ id: c.id, expect: c.expect, got });
  }
  const out = { ...rec, vectors: vs, passed: cases.length - failed.length, failed };
  return failed.length ? { ...out, why: `${failed.length} of ${cases.length} official vectors failed` } : { ...out, status: "certified" };
}

/**
 * A registry. createRegistry() holds the schemes AMEP ships, examined at creation; createRegistry({ builtins: false })
 * starts empty. register(def) adds a plug-in and returns its exam record; a plug-in can't take the name of a scheme
 * AMEP ships on the same registry (so "checked by AMEP" keeps one meaning).
 */
export function createRegistry({ builtins = true } = {}) {
  const schemes = new Map();
  const add = (def, by) => {
    if (typeof def?.name !== "string" || !/^[a-z0-9][a-z0-9.-]*\/[0-9]+$/i.test(def.name)) throw new Error("a scheme needs a versioned name, such as ml-dsa-65/1");
    if (schemes.get(def.name)?.exam.by === "amep") throw new Error(`${def.name} is shipped by AMEP on this registry; register a plug-in on createRegistry({ builtins: false })`);
    const exam = runExam(def, by);
    schemes.set(def.name, { verify: def.verify, exam });
    return exam;
  };
  if (builtins) add(bip340Scheme(), "amep");
  return {
    register: def => add(def, "plug-in"),
    /** "checked" (certified), "unsupported" (registered, failed its exam), or undefined (unknown) */
    status: name => (schemes.has(name) ? (schemes.get(name).exam.status === "certified" ? "checked" : "unsupported") : undefined),
    exam: name => schemes.get(name)?.exam,
    /** verify with a certified scheme only; anything else is false */
    verify(name, input) {
      const s = schemes.get(name);
      if (s?.exam.status !== "certified") return false;
      try { return s.verify(input) === true; } catch { return false; }
    },
    names: () => [...schemes.keys()],
  };
}

/** The exam record as printed beside a result: who checked, with what, against which vectors. */
export const checkedBy = exam => ({ by: exam.by, verifier: exam.verifier, vectors: { source: exam.vectors.source, sha256: exam.vectors.sha256, count: exam.vectors.count }, passed: exam.passed });

let DEFAULT;
/** The default registry: the schemes AMEP ships, and no plug-ins. Examined once, on first use. */
export const defaultRegistry = () => (DEFAULT ??= createRegistry());
