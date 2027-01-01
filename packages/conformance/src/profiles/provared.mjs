// Import profile for Provared books (draft-izmaylov-agent-permission-receipts; the format of github.com/provared/provared,
// "The Provared format, draft version 0"). A book is a file of JSON lines: a slip (the person's permission, signed with a
// passkey), the agent's stubs (one per action, each signed by the agent's hybrid Ed25519 + ML-DSA-87 key set), the
// service's countersignatures, approvals, refusals, terms and seals.
//
// The profile does three things, in this order:
//  1. It checks every record by the format's own rules (sections 3 to 7 and 17 to 21 of the format): the envelope, the
//     protected-header labels, the canonical form, every signature, the passkey signature, fingerprints, the chain, the
//     service's terms and the seals. A record that fails its own checks is not used. A record none of whose signatures
//     could be checked is not used either (format 3.9): "not checked" never counts as checked.
//  2. It re-expresses what the verified records say as AMEP evidence, signed by the importer: the slip as a mandate, each
//     stub as an invocation, each stub as an effect (observed by the service if it countersigned, by the agent if not),
//     and each approval as an AMEP approval. AMEP then gives its verdict.
//  3. It caps that verdict. Whatever the book says that AMEP cannot express, or that the profile could not establish,
//     is a cap on the stubs it concerns: such a stub is never `preserved`. Caps are carried in the packet
//     (`x-provared-caps` on each invocation) and applied by capVerdict(); a definite violation found by AMEP stands.
// Re-expression is reported, never hidden: the importer's keys sign the AMEP objects, and reconstructed receipts are
// capped at assurance L1 (spec 5.14, minting). Anything AMEP cannot express faithfully is a gap, not an approximation.
// From the review by Provared's author (stafordtituss/amep#86): RS256 passkeys, seals, the issuer key, and gaps that
// did not reach the verdict.
import { createHash, createPublicKey, verify as cryptoVerify } from "node:crypto";
import { CEILING, approvalDigest, canon, ed25519StrictOk, parseStrict, verdict as amepVerdict } from "@stafordtituss/amep/core";

const b64 = s => Buffer.from(s, "base64url");
const B64URL = /^[A-Za-z0-9_-]*$/;
export const strictB64url = s => typeof s === "string" && B64URL.test(s) && s.length % 4 !== 1 && b64(s).toString("base64url") === s;
export const fingerprint = payload => createHash("sha256").update(b64(payload)).digest("base64url");

const LABEL = (typ, alg) => `{"typ":"vnd.provared.${typ}.v0+json","alg":"${alg}"}`;
const PASSKEY = "prova.red/webauthn/v0";
const SEAL_ALGS = ["Ed25519", "ML-DSA-87", "SLH-DSA-SHA2-256s"];
const HYBRID_KINDS = new Set(["stub", "countersignature", "refusal", "terms"]);
const PASSKEY_KINDS = new Set(["slip", "approval"]);
const HANDLED = new Set([...HYBRID_KINDS, ...PASSKEY_KINDS, "seal", "stamps"]);

// Section 16: the shared actions' kinds, and the AMEP effect class each kind corresponds to. Kinds with no AMEP class
// (grants, runs, enters) are not guessed: their stubs are not imported unless the caller's map gives a class.
export const KIND_OF = {
  "provared.data.read": "reads", "provared.data.search": "reads", "provared.data.create": "changes",
  "provared.data.change": "changes", "provared.data.delete": "destroys", "provared.data.export": "sends",
  "provared.message.read": "reads", "provared.message.draft": "changes", "provared.message.send": "sends",
  "provared.post.publish": "sends", "provared.calendar.read": "reads", "provared.calendar.change": "changes",
  "provared.booking.make": "commits", "provared.booking.cancel": "commits", "provared.order.place": "commits",
  "provared.order.cancel": "commits", "provared.terms.accept": "commits", "provared.form.submit": "commits",
  "provared.account.create": "commits", "provared.account.sign-in": "enters", "provared.access.grant": "grants",
  "provared.access.remove": "changes", "provared.key.create": "grants", "provared.code.read": "reads",
  "provared.code.change": "changes", "provared.code.run": "runs", "provared.code.release": "runs",
  "provared.system.configure": "changes", "provared.web.read": "reads", "provared.agent.instruct": "sends",
};
export const CLASS_OF_KIND = { reads: "read", changes: "write_shared", destroys: "destructive", sends: "external_send", commits: "financial" };

const amepUnit = u => (/^[A-Z]{3}$/.test(u) ? `iso4217:${u}` : `provared:${u}`);
/** RFC 7638 thumbprint of a JWK: names the slip's issuer key (as the format's expected results do) and parties in AMEP ids. */
export const thumb = jwk => {
  const req = jwk.kty === "EC" ? ["crv", "kty", "x", "y"] : jwk.kty === "OKP" ? ["crv", "kty", "x"] : jwk.kty === "RSA" ? ["e", "kty", "n"] : ["alg", "kty", "pub"];
  return createHash("sha256").update(JSON.stringify(Object.fromEntries(req.map(k => [k, jwk[k]])))).digest("base64url");
};
/** A seal's key set, named as the format's expected results name it: SHA-256 of its canonical JSON. */
export const keySetId = keys => createHash("sha256").update(canon(keys)).digest("base64url");

const sha256 = b => createHash("sha256").update(b).digest();
/** RFC 6962 leaf hash of one line of a book (format 21.1). */
export const leafHash = line => sha256(Buffer.concat([Buffer.from([0]), Buffer.from(line, "utf8")]));
/** RFC 6962 Merkle tree hash over leaf hashes. */
export function treeHash(leaves) {
  if (leaves.length === 0) return sha256(Buffer.alloc(0));
  if (leaves.length === 1) return leaves[0];
  let k = 1; while (k * 2 < leaves.length) k *= 2;
  return sha256(Buffer.concat([Buffer.from([1]), treeHash(leaves.slice(0, k)), treeHash(leaves.slice(k))]));
}
/** RFC 6962 Merkle tree hash over the book's lines, as a seal's root is computed (format 21.1). */
export const treeRoot = lines => treeHash(lines.map(leafHash)).toString("base64url");

/** The narrowed content of a record (section 3.4): objects, lists, strings and whole numbers from 0 to 2^53 - 1 only,
 *  well-formed Unicode, nested no deeper than 8 levels. Returns a problem, or null. Found by running Provared's
 *  conformance kit against this profile (interop/provared/kit-adapter.mjs). */
export function contentProblem(v, depth = 0) {
  if (typeof v === "string") return v.isWellFormed() ? null : "a string is not well-formed Unicode";
  if (typeof v === "number") return Number.isSafeInteger(v) && v >= 0 ? null : "a number must be a whole number from 0 to 9,007,199,254,740,991";
  if (v === null || typeof v !== "object") return "only objects, lists, strings and whole numbers are allowed";
  if (depth >= 8) return "the content nests too deeply";
  for (const [k, x] of Array.isArray(v) ? v.entries() : Object.entries(v)) {
    if (typeof k === "string" && !k.isWellFormed()) return "a member name is not well-formed Unicode";
    const p = contentProblem(x, depth + 1);
    if (p) return p;
  }
  return null;
}
/** A line of a book (section 9): text, not empty, no line feed, well-formed Unicode, at most 131,072 bytes. */
export function lineProblem(l) {
  if (typeof l !== "string") return "the line is not text";
  if (l === "") return "an empty line";
  if (l.includes("\n")) return "a line feed inside the line";
  if (!l.isWellFormed()) return "the line is not well-formed Unicode";
  if (Buffer.byteLength(l, "utf8") > 131072) return "the line is longer than 131,072 bytes";
  return null;
}

/** Envelope, label and canonical-form checks (sections 3.1 to 3.4). Returns { content, problems }. */
function envelope(rec, kind) {
  const problems = [];
  if (!rec || typeof rec !== "object" || Object.keys(rec).sort().join() !== "payload,signatures") return { problems: ["envelope must hold exactly payload and signatures"] };
  if (!strictB64url(rec.payload)) return { problems: ["payload is not strict base64url"] };
  const text = b64(rec.payload).toString("utf8");
  let content;
  try { content = parseStrict(text); } catch (e) { return { problems: [`content is not strict JSON: ${e.message}`] }; }
  if (canon(content) !== text) problems.push("content is not in its canonical form (section 3.4)");
  const narrowed = contentProblem(content);
  if (narrowed) problems.push(`content is outside what the format allows (section 3.4): ${narrowed}`);
  if (content?.type !== `provared.${kind}.v0`) problems.push(`content type ${JSON.stringify(content?.type)} does not match a ${kind}`);
  return { content, problems };
}

/** Signatures over `protected.payload`, one per algorithm in order, each under the key at the same position. */
function multiSig(rec, kind, keys, algs) {
  const problems = [], notChecked = [];
  const sigs = rec.signatures;
  if (!Array.isArray(sigs) || sigs.length !== algs.length) return { problems: [algs.length === 2 ? "a hybrid record carries exactly two signatures" : `a ${kind} carries exactly ${algs.length} signatures`], notChecked };
  if (!Array.isArray(keys) || keys.length !== algs.length || keys.some((k, i) => k?.alg !== algs[i]))
    return { problems: [`the key set is not ${algs.join(", then ")} (section 3.9)`], notChecked };
  sigs.forEach((s, i) => {
    const alg = algs[i];
    if (!s || Object.keys(s).sort().join() !== "protected,signature" || !strictB64url(s.protected) || !strictB64url(s.signature)) { problems.push(`${alg} signature entry is malformed`); return; }
    if (b64(s.protected).toString("utf8") !== LABEL(kind, alg)) { problems.push(`${alg} protected header is not the ${kind} label`); return; }
    const sig = b64(s.signature), input = Buffer.from(`${s.protected}.${rec.payload}`, "ascii");
    if (alg === "Ed25519" && (sig.length !== 64 || !ed25519StrictOk(b64(keys[0].x).toString("hex"), sig.toString("hex")))) { problems.push("Ed25519 key or signature fails the strict acceptance rule"); return; }
    if (alg === "ML-DSA-87" && sig.length !== 4627) { problems.push("ML-DSA-87 signature has the wrong length"); return; }
    if (alg === "SLH-DSA-SHA2-256s" && sig.length !== 29792) { problems.push("SLH-DSA-SHA2-256s signature has the wrong length"); return; }
    let pub;
    try { pub = createPublicKey({ key: keys[i], format: "jwk" }); } catch { notChecked.push(`${alg} (this runtime cannot load the key)`); return; }
    if (!cryptoVerify(null, input, pub, sig)) problems.push(`${alg} signature does not check`);
  });
  return { problems, notChecked };
}
const hybrid = (rec, kind, keys) => multiSig(rec, kind, keys, ["Ed25519", "ML-DSA-87"]);

/** A passkey signature on a slip or an approval (section 4.4, steps 2 to 7), against the slip's issuer. */
function passkey(rec, kind, issuer) {
  const problems = [], notChecked = [];
  const s = rec.signatures?.[0];
  if (rec.signatures?.length !== 1 || !s?.header || Object.keys(s).sort().join() !== "header,protected,signature") return { problems: ["a passkey record carries exactly one signature with a header"], notChecked };
  if (b64(s.protected).toString("utf8") !== LABEL(kind, PASSKEY)) return { problems: [`protected header is not the ${kind} label`], notChecked };
  let cd;
  try { cd = JSON.parse(b64(s.header.clientDataJSON).toString("utf8")); } catch { return { problems: ["client data is not JSON"], notChecked }; }
  const input = Buffer.from(`${s.protected}.${rec.payload}`, "ascii");
  if (cd.type !== "webauthn.get") problems.push("client data type is not webauthn.get");
  if (cd.challenge !== createHash("sha256").update(input).digest("base64url")) problems.push("challenge is not the hash of the signing input");
  if (cd.origin !== issuer.origin || cd.crossOrigin === true) problems.push("client data origin does not match the slip's origin");
  const ad = b64(s.header.authenticatorData);
  if (ad.length < 37 || !ad.subarray(0, 32).equals(createHash("sha256").update(issuer.rpId).digest())) problems.push("authenticator data does not name the slip's rpId");
  const flags = ad[32];
  if (!(flags & 1) || !(flags & 4) || (flags & 64) || (!(flags & 128) && ad.length !== 37)) problems.push("authenticator flags: user present and verified are required, attested data is not allowed");
  // The format allows RS256 passkeys (3.8); this profile cannot check them. Such a record is not evidence (3.9).
  if (issuer.key?.alg === "RS256") { notChecked.push("RS256 passkey signature (not supported by this profile), so the record is not used"); return { problems, notChecked }; }
  try {
    const pub = createPublicKey({ key: issuer.key, format: "jwk" });
    const signed = Buffer.concat([ad, createHash("sha256").update(b64(s.header.clientDataJSON)).digest()]);
    if (!cryptoVerify(issuer.key.alg === "ES256" ? "sha256" : null, signed, pub, b64(s.signature))) problems.push("passkey signature does not check");
  } catch (e) { problems.push(`passkey key or signature is malformed: ${e.message}`); }
  return { problems, notChecked };
}

/**
 * Check a Provared book and re-express it as AMEP evidence.
 * keys: { issuer, host, observer } AMEP Key objects of the importer (roles issuer+approver, host, observer).
 * map: optional { actions: { "<action name>": "<AMEP effect class>" } } for action names outside the shared list.
 * trust: optional { issuerKeys: [RFC 7638 thumbprints], sealKeys: [key-set ids] }, the keys the caller expects (format
 *   4.4). Without them the book can be checked, but no stub of it can be preserved: anyone can sign a book.
 * Returns { lines, packet, keys, state, mapping, gaps, caps, bookCaps }.
 */
export function importProvaredBook(text, { keys, map = { actions: {} }, trust = {} } = {}) {
  const lines = [];
  const gaps = new Map();
  const gap = (need, detail) => { if (!gaps.has(need)) gaps.set(need, detail); };
  // Section 17: one JSON object per line, each ended by a line feed (the last may lack it). An empty line, a carriage
  // return, a byte order mark or a space around a line is a fault of the book, not something to skip.
  const all = String(text).split("\n");
  const raw = all.length > 1 && all[all.length - 1] === "" ? all.slice(0, -1) : all;
  const entries = raw.map((l, i) => {
    const lp = lineProblem(l);
    if (lp) return { __bad: lp, __line: i };
    if (l !== l.trim() || l.includes("\r") || l.charCodeAt(0) === 0xfeff) return { __bad: "a space, carriage return or byte order mark around the line", __line: i };
    let v;
    try { v = parseStrict(l); } catch (e) { return { __bad: e.message, __line: i }; }
    return v && typeof v === "object" && !Array.isArray(v) ? v : { __bad: "the line is not a JSON object", __line: i };
  });
  // the slip comes first: every other record is checked against it
  let slip = null, slipFp = null;
  const ids = new Set();
  const chain = [];
  let chainBroken = false;   // after a broken link, no later stub of the agent is used (section 7)
  const terms = new Map();   // fingerprint -> { content, ok, fromService }
  entries.forEach((e, n) => {
    const line = { line: n, kinds: Object.keys(e).filter(k => !k.startsWith("__")), problems: [], notChecked: [], notHandled: [] };
    lines.push(line);
    if (e.__bad) { line.problems.push(`line is not strict JSON: ${e.__bad}`); return; }
    for (const k of line.kinds) if (!HANDLED.has(k)) line.notHandled.push(k);
    const take = (kind, checkSig) => {
      if (!(kind in e)) return null;
      const env = envelope(e[kind], kind);
      line.problems.push(...env.problems.map(p => `${kind}: ${p}`));
      if (!env.content) return null;
      const sig = checkSig(e[kind], env.content);
      line.problems.push(...sig.problems.map(p => `${kind}: ${p}`));
      line.notChecked.push(...sig.notChecked.map(p => `${kind}: ${p}`));
      if (env.content.id) { if (ids.has(env.content.id)) line.problems.push(`${kind}: duplicate id`); ids.add(env.content.id); }
      return { content: env.content, fp: fingerprint(e[kind].payload), unchecked: sig.notChecked.length > 0,
        ok: env.problems.length === 0 && sig.problems.length === 0 && sig.notChecked.length === 0 };
    };
    if ("slip" in e) {
      line.role = "slip";
      const s = take("slip", (rec, c) => passkey(rec, "slip", c.issuer ?? {}));
      if (!s) return;
      const key = s.content.issuer?.key;
      if (key && typeof key === "object") {
        const tp = thumb(key);
        if (trust.issuerKeys) {
          if (!trust.issuerKeys.includes(tp)) line.problems.push(`slip: the issuer key ${tp} is not one of the expected issuer keys (section 4.4)`);
        } else line.notChecked.push(`slip: the issuer key ${tp} was not compared with a known key (section 4.4), so no stub can be preserved`);
      }
      if (!line.problems.length && !s.unchecked) { slip = s.content; slipFp = s.fp; }
      return;
    }
    if (!slip) { line.problems.push("no verified slip before this record"); return; }
    const service = id => (slip.with ?? []).find(w => w.id === id);
    if ("terms" in e) {
      line.role = "terms";
      const t = take("terms", (rec, c) => hybrid(rec, "terms", c.by?.keys));
      if (t) terms.set(t.fp, { content: t.content, ok: t.ok,
        fromService: (slip.with ?? []).some(w => w.keys && canon(w.keys) === canon(t.content.by?.keys)) });
    }
    if ("refusal" in e) {
      const r = take("refusal", (rec, c) => hybrid(rec, "refusal", c.by?.keys));
      line.role = "refusal";
      if (r) line.refusal = { action: r.content.action, reason: r.content.reason, by_slip_service: (slip.with ?? []).some(w => w.keys && canon(w.keys) === canon(r.content.by?.keys)) };
    }
    if ("seal" in e) {
      // Section 21.1: a seal covers every line before it. Its size is their number and its root the RFC 6962 tree hash
      // over them, so removing any line before it, the last included, breaks the seal.
      line.role = "seal";
      const sl = take("seal", (rec, c) => multiSig(rec, "seal", c.by?.keys, SEAL_ALGS));
      if (sl) {
        if (sl.content.size !== n) line.problems.push(`seal: covers ${sl.content.size} entries, but ${n} come before it (seal-mismatch, section 21.1)`);
        else if (sl.content.root !== treeRoot(raw.slice(0, n))) line.problems.push("seal: the tree root does not match the entries before it (section 21.1)");
        const id = keySetId(sl.content.by?.keys ?? null);
        if (trust.sealKeys) { if (!trust.sealKeys.includes(id)) line.problems.push(`seal: the sealing key set ${id} is not one of the expected ones`); }
        else line.notChecked.push(`seal: the sealing key set ${id} was not compared with a known one`);
        // a seal whose signatures could not all be checked (sl.ok false) is not used: anyone could have made it
        line.seal = { size: sl.content.size, ok: sl.ok && !line.problems.some(p => p.startsWith("seal")) };
      }
      if ("stamps" in e) line.notChecked.push("stamps: the RFC 3161 time-stamps are not checked by this profile");
    }
    if ("stub" in e) {
      line.role = "stub";
      const st = take("stub", (rec) => hybrid(rec, "stub", slip.agent?.keys));
      if (!st) return;
      const c = st.content;
      if (c.slip !== slipFp) line.problems.push("stub: names a different slip");
      if (st.unchecked) line.problems.push("stub: its signatures could not all be checked, so it is not used (section 3.9)");
      if (c.pass) line.notHandled.push("stub under a pass (helper agent, section 25)");
      // the chain (section 7), for the slip's own agent
      const prev = chain[chain.length - 1];
      if (!c.pass && chainBroken) line.problems.push("stub: comes after a break in the chain, so it is not used");
      if (!c.pass) {
        if (c.seq !== chain.length) line.problems.push(`stub: seq ${c.seq} where ${chain.length} was expected`);
        if (chain.length ? c.previous !== prev.fp : "previous" in c) line.problems.push("stub: previous does not name the stub before");
        if (prev && c.when < prev.content.when) line.problems.push("stub: when goes backwards");
      }
      const out = { content: c, fp: st.fp, line: n, countersigned: false, approval: null, approvalUnchecked: null };
      if ("countersignature" in e) {
        const svc = service(c.with);
        const cs = take("countersignature", (rec) => svc?.keys ? hybrid(rec, "countersignature", svc.keys) : { problems: ["the stub's service has no keys in the slip"], notChecked: [] });
        if (cs && cs.content.stub !== st.fp) line.problems.push("countersignature: names another stub");
        out.countersigned = !!cs && cs.ok && !line.problems.some(p => p.startsWith("countersignature"));
        out.countersignedAt = cs?.content.when;
      }
      if ("approval" in e) {
        const ap = take("approval", (rec) => passkey(rec, "approval", slip.issuer));
        if (ap) {
          if (c.approval !== ap.fp) line.problems.push("approval: the stub names another approval");
          for (const k of ["action", "amount", "with", "details"]) if (canon(ap.content[k] ?? null) !== canon(c[k] ?? null)) line.problems.push(`approval: ${k} differs from the stub's`);
          if (ap.content.slip !== slipFp) line.problems.push("approval: names a different slip");
          if (Date.parse(ap.content.when) > Date.parse(c.when) + 300000) line.problems.push("approval: dated more than 300 seconds after the stub");
          if (!line.problems.some(p => p.startsWith("approval"))) {
            // An approval whose signature could not be checked is not evidence (3.9): it is carried, unsigned, so AMEP
            // sees an approval it cannot accept, and never one that lifts a limit.
            if (ap.unchecked) out.approvalUnchecked = ap.content; else out.approval = ap.content;
          }
        }
      } else if (c.approval) line.problems.push("stub: names an approval that is not with it");
      line.stub = { seq: c.seq, action: c.action, countersigned: out.countersigned, approved: !!out.approval };
      if (!line.problems.some(p => p.startsWith("stub"))) chain.push(out);
      else if (!c.pass) chainBroken = true;
    }
  });
  if (!slip) return { lines, packet: null, caps: {}, bookCaps: [], gaps: [...gaps].map(([need, detail]) => ({ need, detail })), mapping: {} };

  // ---- what the book says that the profile could not establish: caps ----
  const bookCaps = [];
  const caps = new Map();   // seq -> [{ need, detail }]
  const cap = (s, need, detail) => { const k = s.content.seq; if (!caps.has(k)) caps.set(k, []); if (!caps.get(k).some(x => x.need === need)) caps.get(k).push({ need, detail }); };
  if (!trust.issuerKeys) bookCaps.push({ need: "trusted_issuer_key", detail: "the slip's issuer key was not compared with a key the caller expects (section 4.4): a book anyone made up imports the same way" });
  // The caller may know the book's expected size and top fingerprint (section 21), as a seal held elsewhere would give.
  if ("expectedSize" in trust && trust.expectedSize !== raw.length) bookCaps.push({ need: "intact_book", detail: `the book has ${raw.length} lines, not the ${trust.expectedSize} expected` });
  if ("expectedRoot" in trust && trust.expectedRoot !== treeRoot(raw)) bookCaps.push({ need: "intact_book", detail: "the book's tree root is not the one expected" });
  if (lines.some(l => l.problems.length)) bookCaps.push({ need: "intact_book", detail: "a line of the book fails its own checks (see the lines), so what was left out or changed cannot be ruled out" });
  const seals = lines.filter(l => l.role === "seal");
  if (seals.some(l => l.problems.length) && !bookCaps.some(c => c.need === "intact_book")) bookCaps.push({ need: "intact_book", detail: "a seal does not match the lines before it: lines were changed or removed" });
  else if (seals.length && !trust.sealKeys) bookCaps.push({ need: "trusted_seal_key", detail: "the sealing key set was not compared with one the caller expects" });
  if (!seals.length) gap("seal", "the book carries no seal: a stub removed from its end cannot be detected (section 21)");
  else if (seals.every(l => !l.problems.length && l.seal && !l.seal.ok)) gap("seal", "the seal's signatures could not all be checked in this runtime, so it is not used: a stub removed from the end cannot be detected (section 21)");
  const firstUnhandled = lines.find(l => l.notHandled.length);
  const amountOf = (c, unit) => (c.amount && c.amount.unit === unit ? Number(c.amount.value) : null);
  for (const s of chain) {
    const c = s.content, t = Date.parse(c.when);
    if (s.approvalUnchecked) cap(s, "approval_signature", "the approval's passkey signature could not be checked (RS256), so it is not evidence (section 3.9)");
    // A record the profile does not handle, a cancellation above all, can change what any stub was allowed: a stub
    // before a cancellation in the file is only shown to predate it by an outside time-stamp (section 22).
    if (firstUnhandled)
      cap(s, "record_not_handled", `line ${firstUnhandled.line} carries a record this profile does not handle (${firstUnhandled.notHandled.join(", ")}), such as a cancellation, which can change what the stubs were allowed`);
    if ("cancellations" in trust)
      cap(s, "cancellation", "the caller holds the person's copies of cancellations, which this profile does not evaluate");
    if (c.terms) {
      const tm = terms.get(c.terms);
      if (!tm) cap(s, "service_terms", "the stub names terms that are not in the book");
      else if (!tm.ok) cap(s, "service_terms", "the terms the stub names did not pass their own checks");
      else if (!tm.fromService) cap(s, "service_terms", "the terms the stub names are not signed by the stub's service in the slip");
      else if (!(tm.content.accepts ?? []).includes(c.action)) cap(s, "service_terms", `the service's terms do not accept ${c.action} (section 19)`);
      else if (t < Date.parse(tm.content.validFrom) || t >= Date.parse(tm.content.validUntil)) cap(s, "service_terms", "the stub falls outside the validity of the service's terms (section 19)");
    }
  }
  // Limits AMEP cannot express are evaluated here, from the verified stubs, by the format's own rules. A stub over one,
  // or one the profile cannot compare, is capped: AMEP's verdict on it cannot be `preserved`.
  const ofAction = a => chain.filter(s => !a || s.content.action === a);
  for (const l of slip.limits ?? []) {
    if ("each" in l) {
      gap(`hard per-stub cap (${l.action} each ${l.each} ${l.unit})`, "AMEP limits can all be lifted by an approval that passed I8; a Provared `each` cap cannot. Not mapped into the packet: the importer checks it, and a stub over it is capped (never preserved)");
      for (const s of ofAction(l.action)) {
        const v = amountOf(s.content, l.unit);
        if (v === null) cap(s, "each_cap", `the stub's amount is not in ${l.unit}, so the ${l.each} ${l.unit} cap cannot be checked`);
        else if (v > l.each) cap(s, "each_cap", `${v} ${l.unit} is over the slip's cap of ${l.each} ${l.unit} per stub, which no approval lifts (over-each-limit)`);
      }
    } else if ("count" in l) {
      gap(`count limit (${l.action} count ${l.count}${l.per ? ` per ${l.per} s` : ""})`, "AMEP limits cap amounts in a unit, not numbers of actions. Not mapped into the packet: the importer counts, and a stub over it is capped (never preserved)");
      const ss = ofAction(l.action);
      ss.forEach((s, i) => {
        const t = Date.parse(s.content.when);
        const inWindow = ss.slice(0, i + 1).filter(x => !l.per || Date.parse(x.content.when) > t - l.per * 1000).length;
        if (inWindow > l.count) cap(s, "count_limit", `${inWindow} ${l.action} stubs ${l.per ? `in ${l.per} s` : "under the slip"}, over the count of ${l.count} (over-count-limit)`);
      });
    } else if ("per" in l) {
      gap(`max per sliding period (${l.action} max ${l.max} ${l.unit} per ${l.per} s)`, "Provared counts this period backwards from each stub; AMEP periods are fixed windows from the mandate's nbf. Not mapped into the packet: the importer sums each window, and a stub over it is capped (never preserved)");
      const ss = ofAction(l.action);
      ss.forEach((s, i) => {
        const t = Date.parse(s.content.when);
        const win = ss.slice(0, i + 1).filter(x => Date.parse(x.content.when) > t - l.per * 1000);
        if (win.some(x => amountOf(x.content, l.unit) === null)) cap(s, "period_limit", `a stub in the window has no amount in ${l.unit}, so the sliding limit cannot be checked`);
        else { const sum = win.reduce((a, x) => a + amountOf(x.content, l.unit), 0);
          if (sum > l.max) cap(s, "period_limit", `${sum} ${l.unit} in ${l.per} s, over the slip's ${l.max} (over-period-limit)`); }
      });
    }
  }
  for (const r of slip.requires ?? []) {
    if (r.need === "approval" && !("above" in r)) {
      gap(`approval for every ${r.action ?? "action"}`, "AMEP requires an approval only above an amount or budget. Not mapped into the packet: a stub without a verified approval is capped (never preserved)");
      for (const s of ofAction(r.action)) if (!s.approval) cap(s, "approval_required", "the slip requires the person's approval for this action, and none was verified");
    }
  }

  // ---- re-express as AMEP evidence ----
  const classOf = a => map.actions?.[a] ?? CLASS_OF_KIND[KIND_OF[a]];
  for (const a of slip.actions) if (!classOf(a)) gap(`effect class for ${a}`, `${a} has no AMEP effect class (its kind ${KIND_OF[a] ?? "is not on the shared list"}); its stubs are not imported unless the map gives one`);
  const allowed = slip.actions.filter(classOf);
  const agentId = `provared-agent:${thumb(slip.agent.keys[0])}`;
  const issuerId = `provared-issuer:${thumb(slip.issuer.key)}`;
  const resOf = c => (c.with ? `provared:service/${c.with}` : "provared:no-service");
  const ceiling = allowed.reduce((m, a) => (CEILING.indexOf(classOf(a)) > CEILING.indexOf(m) ? classOf(a) : m), "read");
  const validity = (Date.parse(slip.validUntil) - Date.parse(slip.validFrom)) / 1000;
  const limits = [], seeded = {};
  for (const l of slip.limits ?? []) {
    if ("each" in l || "count" in l || "per" in l) continue;   // evaluated above, as caps
    // max over the slip's whole life: one AMEP window covering the validity period
    const unit = amepUnit(l.unit);
    limits.push({ unit, per_period: String(l.max), period: validity, actions: [l.action] });
    // The chain starts at seq 0 and every stub names the one before, so no earlier spending under this slip can
    // have been left out: the importer seeds the window's running total at zero (spec 7.6 rule 5, 10.7).
    seeded[`m-1|${unit}|${validity}|0|${l.action}`] = "0";
  }
  for (const r of slip.requires ?? []) {
    if (r.need === "approval" && "above" in r) limits.push({ unit: amepUnit(r.unit), per_effect: String(r.above), actions: [r.action] });
    else if (r.need === "countersignature") {
      const low = (r.action ? [r.action] : allowed).filter(a => CEILING.indexOf(classOf(a)) < CEILING.indexOf("write_shared"));
      if (low.length) gap(`countersignature for ${low.join(", ")}`, "AMEP requires an independent observer (I10) for effects of class write_shared and above only; for lower classes a missing countersignature is not a finding in AMEP");
    }
  }
  if (slip.never?.length) gap("rules of conduct", `never: ${slip.never.join(", ")}. Kinds of action are enforced by the mapped actions list; rules of conduct cannot be checked from records (Provared says so too, section 13)`);
  gap("origin of the AMEP objects", "AMEP objects are signed by the importer's keys after the profile verified the Provared signatures (passkey, Ed25519 and ML-DSA-87). AMEP cannot yet verify passkey or ML-DSA signatures itself, so the mandate, invocations and approvals are re-expressions and receipts are capped at L1");
  const mandate = keys.issuer.sign({ id: "m-1", kind: "mandate", principal: issuerId, claims: {
    actions: allowed, resources: [...(slip.with ?? []).map(w => `provared:service/${w.id}`), "provared:no-service"],
    ceiling, nbf: slip.validFrom, exp: slip.validUntil, ...(limits.length ? { limits } : {}) } }, { v: 2 });
  const interp = keys.host.sign({ id: "a-1", kind: "interpretation", source: "curated", adapter: "provared-format", version: "v0" }, { v: 2 });
  const invocations = [], effects = [], approvals = [], byInvocation = {}, capsOut = {};
  for (const s of chain) {
    const c = s.content, cls = classOf(c.action), id = `i-${c.seq}`;
    byInvocation[id] = s.line;
    if (!cls) { lines[s.line].notImported = `${c.action} has no AMEP effect class`; continue; }
    const executed = { action: c.action, resource: resOf(c), effect: cls, released: [], t: c.when,
      ...(c.amount ? { value: { amount: String(c.amount.value), unit: amepUnit(c.amount.unit) } } : {}),
      "x-provared": { stub: s.fp } };
    let approvalRef;
    if (s.approval) {
      approvals.push(keys.issuer.sign({ id: `ap-${c.seq}`, kind: "approval", effect_digest: approvalDigest(executed),
        presence: "webauthn", approver: issuerId }, { v: 2 }));
      approvalRef = `ap-${c.seq}`;
    } else if (s.approvalUnchecked) {
      // carried without the importer's signature: AMEP cannot accept it (I7), and it lifts nothing
      approvals.push({ id: `ap-${c.seq}`, kind: "approval", effect_digest: approvalDigest(executed), presence: "webauthn",
        approver: issuerId, "x-provared-not-checked": "RS256 passkey signature" });
      approvalRef = `ap-${c.seq}`;
    }
    const mine = [...bookCaps, ...(caps.get(c.seq) ?? [])];
    if (mine.length) capsOut[id] = mine;
    invocations.push(keys.host.sign({ id, kind: "invocation", authority_ref: "m-1", interpretation_ref: "a-1", actor: agentId,
      t: c.when, declared: { action: c.action, resource: resOf(c), effect: cls }, ...(approvalRef ? { approval_ref: approvalRef } : {}),
      ...(mine.length ? { "x-provared-caps": mine.map(x => x.need) } : {}) }, { v: 2 }));
    effects.push(keys.observer.sign({ id: `e-${c.seq}`, kind: "effect", invocation: id,
      observed_by: s.countersigned ? `provared-service:${c.with}` : agentId, assurance: s.countersigned ? "L1" : "L0", executed }, { v: 2 }));
  }
  const packet = { amep_version: "0.3", mandates: [mandate], delegations: [], interpretations: [interp], invocations, effects,
    ...(approvals.length ? { approvals } : {}) };
  const amepKeys = Object.fromEntries([keys.issuer, keys.host, keys.observer].map(k => [k.kid, k.publicEntry()]));
  return { lines, packet, keys: amepKeys, state: { period_totals: seeded }, byInvocation, caps: capsOut, bookCaps,
    gaps: [...gaps].map(([need, detail]) => ({ need, detail })),
    mapping: { agent: agentId, issuer: issuerId, ceiling, limits, actions: allowed } };
}

/**
 * Apply the import's caps to AMEP's results. A capped invocation that AMEP found `preserved` becomes `unresolved` (I7),
 * with a gap for each cap: the book says something AMEP could not establish. A definite violation, or an unresolved
 * result, stands as AMEP gave it. Returns { results, verdict }.
 */
export function capVerdict(results, imported) {
  const out = results.map(r => {
    const cs = imported.caps?.[r.id];
    if (!cs?.length || r.outcome !== "preserved") return r;
    return { ...r, outcome: "unresolved", invariant: "I7", blame: null,
      reason: `preserved by AMEP, but the book has what the import could not establish: ${cs.map(c => c.detail).join("; ")}`,
      gaps: cs.map(c => ({ need: c.need, ref: r.id })) };
  });
  return { results: out, verdict: amepVerdict(out) };
}
