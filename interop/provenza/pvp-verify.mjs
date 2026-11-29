#!/usr/bin/env node
// A second verifier for Provenza's Proof of Authority, receipts and completeness reports (pvp/1, Provenza v0.6.0),
// written from Provenza's published documents: docs/pvp/spec.md (sections 1-3), docs/proof-of-authority.md,
// docs/audit-proofs.md and docs/pvp/edge.md. It shares no code with Provenza and needs only Node.js 24 or newer
// (Ed25519, ML-DSA-65 and ECDSA from node:crypto).
//
//   node pvp-verify.mjs authority FILE --fingerprint SHA256:... [--passkey SHA256:...] [--agent-fingerprint SHA256:...] [--require-full]
//   node pvp-verify.mjs receipt FILE --fingerprint SHA256:... [--agent-fingerprint ...] [--proxy-fingerprint ...] [--approver-passkey ...]
//   node pvp-verify.mjs completeness FILE --fingerprint SHA256:... [--require-full]
//
// The command line is the one tools/audit_vectors.py --exec expects. Exit status: 0 = verified, 1 = not verified,
// 2 = usage error. A link that is absent rather than broken is reported as "not proven"; --require-full makes it a failure.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { createHash, createPublicKey, verify as cverify, generateKeyPairSync } from "node:crypto";

// ---- canonical form (spec section 2): Python's json.dumps(v, sort_keys=True, separators=(",", ":")) -------------
// Numbers keep their source text, so a float is written as Python writes it (1.0 stays 1.0, 1e16 becomes 1e+16).
class PyFloat { constructor(x) { this.x = x; } }
export const parse = text => JSON.parse(text, (k, v, ctx) => {
  if (typeof v !== "number") return v;
  const src = ctx?.source ?? String(v);
  if (/[.eE]/.test(src)) return new PyFloat(v);
  return Number.isSafeInteger(v) ? v : BigInt(src);
});
const pyFloat = x => {
  if (!Number.isFinite(x)) throw new Error("NaN or Infinity in hashed data");
  if (x === 0) return Object.is(x, -0) ? "-0.0" : "0.0";
  const [m, e] = x.toExponential().split("e"), exp = Number(e), digits = m.replace("-", "").replace(".", ""), sign = x < 0 ? "-" : "";
  if (exp < -4 || exp >= 16) return sign + digits[0] + (digits.length > 1 ? "." + digits.slice(1) : "") + "e" + (exp < 0 ? "-" : "+") + String(Math.abs(exp)).padStart(2, "0");
  if (exp < 0) return sign + "0." + "0".repeat(-exp - 1) + digits;
  const int = digits.slice(0, exp + 1).padEnd(exp + 1, "0"), frac = digits.slice(exp + 1);
  return sign + int + "." + (frac || "0");
};
const escStr = (s, ascii) => {
  let out = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (ch === '"') out += '\\"'; else if (ch === "\\") out += "\\\\"; else if (ch === "\n") out += "\\n"; else if (ch === "\r") out += "\\r";
    else if (ch === "\t") out += "\\t"; else if (ch === "\b") out += "\\b"; else if (ch === "\f") out += "\\f";
    else if (c < 0x20) out += "\\u" + c.toString(16).padStart(4, "0");
    else if (c < 0x80 || !ascii) out += ch;
    else if (c > 0xffff) { const v = c - 0x10000; out += "\\u" + (0xd800 + (v >> 10)).toString(16) + "\\u" + (0xdc00 + (v & 0x3ff)).toString(16); }
    else out += "\\u" + c.toString(16).padStart(4, "0");
  }
  return out + '"';
};
const byCodePoint = (a, b) => { const x = [...a], y = [...b]; for (let i = 0; i < Math.min(x.length, y.length); i++) { const d = x[i].codePointAt(0) - y[i].codePointAt(0); if (d) return d; } return x.length - y.length; };
export const canonical = (v, ascii = true) => {
  if (v === null) return "null";
  if (v instanceof PyFloat) return pyFloat(v.x);
  if (typeof v === "bigint") return v.toString();
  if (typeof v === "number") return String(v);
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "string") return escStr(v, ascii);
  if (Array.isArray(v)) return "[" + v.map(x => canonical(x, ascii)).join(",") + "]";
  return "{" + Object.keys(v).sort(byCodePoint).map(k => escStr(k, ascii) + ":" + canonical(v[k], ascii)).join(",") + "}";
};
const sha = b => createHash("sha256").update(b).digest();
const shaHex = v => sha(Buffer.from(canonical(v), "utf8")).toString("hex");
const b64 = s => Buffer.from(s, "base64");
const fingerprint = (...raws) => "SHA256:" + sha(Buffer.concat(raws)).toString("base64").replace(/=+$/, "");
const same = (a, b) => canonical(a) === canonical(b);

// ---- signatures ---------------------------------------------------------------------------------------------------
const ED_SPKI = Buffer.from("302a300506032b6570032100", "hex");
const MLDSA_SPKI = generateKeyPairSync("ml-dsa-65").publicKey.export({ format: "der", type: "spki" }).subarray(0, 22);
const edKey = raw => createPublicKey({ key: Buffer.concat([ED_SPKI, raw]), format: "der", type: "spki" });
const edOk = (raw, msg, sig) => { try { return raw.length === 32 && cverify(null, msg, edKey(raw), sig); } catch { return false; } };
const mldsaOk = (raw, msg, sig) => { try { return cverify(null, msg, createPublicKey({ key: Buffer.concat([MLDSA_SPKI, raw]), format: "der", type: "spki" }), sig); } catch { return false; } };

class Fail extends Error {}
const fail = msg => { throw new Fail(msg); };

// A PVPSignature (spec section 2): ed25519, or ed25519+ml-dsa-65 where both must verify. Returns the key's fingerprint.
function pvpSignature(s, payload, what) {
  if (!s || typeof s !== "object") fail(`${what}: no signature`);
  const msg = Buffer.from(canonical(payload), "utf8"), ed = b64(s.public_key ?? "");
  if (s.scheme === "ed25519") {
    if (s.pq_public_key != null || s.pq_signature != null) fail(`${what}: an ed25519 signature carries an ML-DSA part`);
    if (!edOk(ed, msg, b64(s.signature ?? ""))) fail(`${what}: Ed25519 signature does not verify`);
    return fingerprint(ed);
  }
  if (s.scheme === "ed25519+ml-dsa-65") {
    const pq = b64(s.pq_public_key ?? "");
    if (!edOk(ed, msg, b64(s.signature ?? ""))) fail(`${what}: Ed25519 signature does not verify`);
    if (!mldsaOk(pq, msg, b64(s.pq_signature ?? ""))) fail(`${what}: ML-DSA-65 signature does not verify`);
    return fingerprint(ed, pq);
  }
  fail(`${what}: unknown signature scheme ${JSON.stringify(s.scheme)}`);
}

// A WebAuthn assertion of a passkey over a statement (edge.md section 3: the challenge is SHA-256 of the canonical
// statement). Checks the type, the challenge, user presence and user verification, and the signature.
function passkeyFingerprint(pk) { return fingerprint(b64(pk.public_key)); }
function webauthn(passkey, assertion, statement, what) {
  if (!passkey || !assertion) fail(`${what}: no passkey assertion`);
  let cdRaw, cd, ad;
  try { cdRaw = Buffer.from(assertion.client_data_json, "base64url"); cd = JSON.parse(cdRaw); ad = Buffer.from(assertion.authenticator_data, "base64url"); }
  catch { fail(`${what}: the passkey assertion is malformed`); }
  if (cd.type !== "webauthn.get") fail(`${what}: the passkey assertion is not of type webauthn.get`);
  if (cd.challenge !== sha(Buffer.from(canonical(statement), "utf8")).toString("base64url")) fail(`${what}: the passkey signed another statement`);
  if (ad.length < 37) fail(`${what}: authenticator data too short`);
  if (!(ad[32] & 0x01)) fail(`${what}: user presence not asserted`);
  if (!(ad[32] & 0x04)) fail(`${what}: the person was not verified (no PIN or biometric)`);
  const signed = Buffer.concat([ad, sha(cdRaw)]), sig = Buffer.from(assertion.signature, "base64url");
  let key; try { key = createPublicKey({ key: b64(passkey.public_key), format: "der", type: "spki" }); } catch { fail(`${what}: the passkey's key does not parse`); }
  const alg = passkey.alg;
  let ok = false;
  try {
    if (alg === -7) ok = cverify("sha256", signed, { key, dsaEncoding: "der" }, sig);
    else if (alg === -8) ok = cverify(null, signed, key, sig);
    else if (alg === -257) ok = cverify("sha256", signed, key, sig);
    else fail(`${what}: passkey algorithm ${alg} is not ES256, EdDSA or RS256`);
  } catch (e) { if (e instanceof Fail) throw e; ok = false; }
  if (!ok) fail(`${what}: the passkey's signature does not verify`);
  return passkeyFingerprint(passkey);
}

// The relying party (spec section 2): an assertion's rpIdHash is SHA-256 of the rp_id its governing manifest names.
// A manifest signed before rp_id existed names none: that is a gap, not a failure.
function relyingParty(manifest, assertion, what, gaps) {
  const rp = manifest?.rp_id;
  const GAP = "passkeys: the signed manifest names no relying party (rp_id), so which site the passkeys signed for is not checked";
  if (rp == null) { if (gaps && !gaps.includes(GAP)) gaps.push(GAP); return; }
  let ad; try { ad = Buffer.from(assertion.authenticator_data, "base64url"); } catch { fail(`${what}: the passkey assertion is malformed`); }
  if (ad.length < 32 || !ad.subarray(0, 32).equals(sha(Buffer.from(rp, "ascii")))) fail(`${what}: the passkey signed for another relying party than ${rp}`);
}

// A statement signed by a session key that a passkey certified (edge.md section 2.2): the session key signs the
// canonical statement with Ed25519, and the certificate is a WebAuthn assertion over provenza.session.certificate.
function sessionSigned(block, statement, what) {
  const cert = block.certificate?.statement;
  if (!cert || cert.type !== "provenza.session.certificate") fail(`${what}: no session certificate`);
  if (block.session_public_key !== cert.public_key) fail(`${what}: the session key is not the certified one`);
  if (cert.user_id !== statement.user_id || cert.session_id !== statement.session_id || cert.org_id !== statement.org_id)
    fail(`${what}: the session certificate is for another person, session or organization`);
  if (!edOk(b64(cert.public_key), Buffer.from(canonical(statement), "utf8"), b64(block.signature ?? ""))) fail(`${what}: the session key's signature does not verify`);
  if (!(cert.not_before <= statement.issued_at && statement.issued_at <= cert.not_after)) fail(`${what}: signed outside the session certificate's validity`);
  const fp = webauthn(block.passkey, block.certificate.assertion, cert, `${what} (session certificate)`);
  return { fp, user: statement.user_id, credential: block.certificate.credential_id, assertion: block.certificate.assertion };
}

// ---- Merkle trees (RFC 9162) ----------------------------------------------------------------------------------------
const leafHash = b => sha(Buffer.concat([Buffer.from([0]), b]));
const nodeHash = (l, r) => sha(Buffer.concat([Buffer.from([1]), l, r]));
function inclusionOk(index, size, leaf, path, root) {
  if (!(Number.isInteger(index) && Number.isInteger(size) && 0 <= index && index < size)) return false;
  let fn = index, sn = size - 1, r = leaf;
  for (const p of path.map(h => Buffer.from(h, "hex"))) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) { r = nodeHash(p, r); if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn >>= 1; sn >>= 1; } }
    else r = nodeHash(r, p);
    fn >>= 1; sn >>= 1;
  }
  return sn === 0 && r.toString("hex") === root;
}
function merkleRoot(leaves) {
  if (leaves.length === 0) return sha(Buffer.alloc(0));
  if (leaves.length === 1) return leaves[0];
  let k = 1; while (k * 2 < leaves.length) k *= 2;
  return nodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

// ---- the audit log: checkpoint and inclusion proof (audit-proofs.md) -----------------------------------------------
const CHECKPOINT_MEMBERS = ["algorithm", "issued_at", "key_fingerprint", "org_id", "root_hash", "tree_size", "type", "v"];
function checkpoint(cp, trusted) {
  let st; try { st = parse(cp.statement); } catch { fail("the checkpoint's statement is not JSON"); }
  if (canonical(st) !== cp.statement) fail("the checkpoint's statement is not canonical");
  if (Object.keys(st).sort().join() !== CHECKPOINT_MEMBERS.join() || st.type !== "provenza.audit.checkpoint" || st.v !== 1) fail("the checkpoint's statement has other members");
  for (const k of ["algorithm", "issued_at", "key_fingerprint", "org_id", "root_hash", "tree_size"]) if (!same(st[k], cp[k])) fail(`the checkpoint states another ${k} than it signs`);
  const msg = Buffer.from(cp.statement, "utf8"), ed = b64(cp.public_key ?? "");
  let fp;
  if (st.algorithm === "ed25519") { if (!edOk(ed, msg, b64(cp.signature ?? ""))) fail("the checkpoint's Ed25519 signature does not verify"); fp = fingerprint(ed); }
  else if (st.algorithm === "ed25519+ml-dsa-65") {
    const pq = b64(cp.pq_public_key ?? "");
    if (!edOk(ed, msg, b64(cp.signature ?? ""))) fail("the checkpoint's Ed25519 signature does not verify");
    if (!mldsaOk(pq, msg, b64(cp.pq_signature ?? ""))) fail("the checkpoint's ML-DSA-65 signature does not verify");
    fp = fingerprint(ed, pq);
  } else fail(`the checkpoint's algorithm ${JSON.stringify(st.algorithm)} is unknown`);
  if (fp !== cp.key_fingerprint) fail("the checkpoint names another key than the one that signed it");
  if (!trusted.includes(fp)) fail(`the checkpoint is signed by ${fp}, which you do not trust`);
  return st;
}
function auditProof(p, trusted) {
  if (p?.format !== "provenza.audit.proof/1") fail("no audit proof");
  if ((p.key_handovers ?? []).length) fail("the audit key changed (key handovers): not supported by this verifier");
  const rec = p.record;
  if (canonical(rec.payload) !== rec.canonical) fail("the audit record's canonical text is not its payload");
  if (sha(Buffer.from(rec.canonical, "utf8")).toString("hex") !== rec.record_hash) fail("the audit record does not hash to its record_hash");
  if (rec.payload.seq !== p.leaf_index + 1) fail("the audit record is not at the position it claims");
  const st = checkpoint(p.checkpoint, trusted);
  if (p.tree_size !== st.tree_size) fail("the inclusion proof is for another tree size than the checkpoint");
  if (!inclusionOk(p.leaf_index, p.tree_size, leafHash(Buffer.from(rec.record_hash, "hex")), p.inclusion_path ?? [], st.root_hash)) fail("the audit record is not in the signed log");
  if (rec.payload.org_id !== st.org_id) fail("the audit record is another organization's");
  return { record: rec.payload, org: st.org_id, checkpoint: st };
}

// ---- a receipt (spec section 3.4, checks 1-8) ----------------------------------------------------------------------
const ACTION_KEYS = ["agent_id", "chain_id", "action_type", "tool_name", "input_sha256"];
const REQUEST_KEYS = new Set(["type", "agent_id", "chain_id", "action_type", "tool_name", "input_sha256", "tool_version", "tool_digest", "nonce", "issued_at", "mandate_id"]);
function receipt(r, o, gaps) {
  const a = r.action, c = r.check, out = { action: a };
  if (r.pvp !== "pvp/1" || r.type !== "receipt" || a?.type !== "action" || c?.type !== "action.check") fail("not a pvp/1 receipt");
  // 4 first: the evidence is a leaf of its seal, so a changed member is reported as changed evidence
  const s = r.seal;
  if (!inclusionOk(s.leaf_index, s.size, leafHash(sha(Buffer.from(canonical(a), "utf8"))), s.inclusion_path ?? [], s.root)) fail("the action is not in its seal - its evidence was altered");
  // 1-2: the agent's signature on its record, naming exactly this action; or a Provenza gateway executed it
  if (a.signed_payload != null || a.signed_by != null) {
    const want = { check_id: a.check_id, agent_id: a.agent_id, chain_id: a.chain_id, action_type: a.action_type, tool_name: a.tool_name, input_sha256: a.input_sha256, output_sha256: a.output_sha256 };
    if (!same(a.signed_payload, want)) fail("the agent's signed record names another action, or has other members");
    out.agentKey = pvpSignature(a.signed_by, a.signed_payload, "the agent's record");
  } else if (!a.executed_by) fail("the action carries neither the agent's signature nor the gateway that executed it");
  // 8: the agent's signed request for this call
  if (a.requested != null) {
    const q = a.requested.payload;
    if (q?.type !== "action.request" || Object.keys(q).some(k => !REQUEST_KEYS.has(k))) fail("the signed request is not an action.request");
    for (const k of ACTION_KEYS) if (!same(q[k], a[k])) fail(`the signed request is for another call (${k})`);
    const fp = pvpSignature(a.requested.signed_by, q, "the agent's signed request");
    if (out.agentKey && out.agentKey !== fp) fail("the request and the record are signed by different agent keys");
    out.agentKey = fp;
  }
  if (!out.agentKey) gaps.push(`agent: the agent did not sign this call - only its API key identified it to the ${a.executed_by}`);
  if (o.agent && out.agentKey && out.agentKey !== o.agent) fail("the request was signed by another key than the agent fingerprint you gave");
  // 3: the check agrees with the action
  for (const k of ["check_id", ...ACTION_KEYS]) if (!same(c[k], a[k])) fail(`the check is for another action (${k})`);
  if (a.decision === "allowed" && c.decision !== "allowed") fail("an action recorded as allowed under a refused check");
  // 5-6: the seal is a record of the signed audit log
  const ap = auditProof(r.audit_proof, o.fingerprints), m = ap.record.metadata ?? {};
  if (ap.record.entity_type !== "pvp_action_seal" || ap.record.entity_id !== s.seal_id || r.audit_proof.record.id !== s.audit_log_id || m.root !== s.root || m.size !== s.size)
    fail("the audit record is not this action's seal");
  if (!(m.first_action_id <= a.action_id && a.action_id <= m.last_action_id)) fail("the action's id is outside its seal");
  if (r.checkpoint) {
    const { pvp, type, ...cp } = r.checkpoint;
    if (pvp !== "pvp/1" || type !== "checkpoint" || !same(cp, r.audit_proof.checkpoint)) fail("the receipt carries two different checkpoints");
  }
  out.org = ap.org;
  // 7: a person's approval
  if (r.approval != null) {
    const st = r.approval.statement;
    if (st?.type !== "provenza.approval" || st.v !== 1) fail("approval: not a provenza.approval statement");
    if (st.decision !== "approved") fail("approval: it does not approve the call");
    for (const k of ACTION_KEYS) if (!same(st[k], a[k])) fail(`approval: it approves another call (${k})`);
    if (st.org_id !== ap.org) fail("approval: another organization's");
    out.approval = sessionSigned(r.approval, st, "approval");
    if (o.approverPasskeys.length && !o.approverPasskeys.includes(out.approval.fp)) fail("approval: by a passkey you did not give");
  }
  // the egress proxy's own receipt
  if (a.witness != null) {
    const w = a.witness, st = w.statement;
    if (st?.type !== "provenza.proxy.receipt") fail("witness: not a provenza.proxy.receipt");
    for (const k of ["check_id", ...ACTION_KEYS, "output_sha256", "decision"]) if (!same(st[k], a[k])) fail(`witness: it names another action (${k})`);
    const raw = b64(w.public_key ?? "");
    if (!edOk(raw, Buffer.from(canonical(st), "utf8"), b64(w.signature ?? ""))) fail("witness: the proxy's signature does not verify");
    out.proxyKey = fingerprint(raw);
    if (w.key_fingerprint !== out.proxyKey) fail("witness: it names another key than the one that signed it");
    if (o.proxies.length && !o.proxies.includes(out.proxyKey)) fail(`witness: signed by proxy key ${out.proxyKey}, not one of the keys you gave`);
  }
  return out;
}

// ---- Proof of Authority (proof-of-authority.md, "Check it") -------------------------------------------------------
const toolMatch = (pattern, name) => pattern === name || (pattern.endsWith("*") && name.startsWith(pattern.slice(0, -1)));
function registryEntry(entries, name) {
  if (entries?.[name]) return entries[name];
  let best = null, len = -1;
  for (const [p, e] of Object.entries(entries ?? {})) if (p.endsWith("*") && toolMatch(p, name) && p.length > len) { best = e; len = p.length; }
  return best;
}
function manifestPasskey(manifest, user, credential) {
  const pk = manifest?.signers?.[String(user)]?.passkeys?.[credential];
  return pk ?? null;
}
function checkManifest(manifest) {
  for (const [user, s] of Object.entries(manifest.signers ?? {}))
    for (const pk of Object.values(s.passkeys ?? {}))
      if (passkeyFingerprint(pk) !== pk.fingerprint) fail(`the manifest lists a passkey of user ${user} whose fingerprint is not its key's`);
}
function releases(list, org, number, bundleSha, gaps) {
  const byNumber = new Map();
  for (const r of list) byNumber.set(r.release?.number, r);
  const n = Math.max(...byNumber.keys()), first = Math.min(...byNumber.keys());
  if (first > 1) fail(`the releases in the file start at #${first} - the history must start at the organization's first release, #1`);
  for (let i = 1; i <= n; i++) if (!byNumber.has(i)) fail(`release #${i} is missing: the history must start at release #1`);
  const verified = new Map();
  for (let i = 1; i <= n; i++) {
    const r = byNumber.get(i), rel = r.release;
    if (r.bundle?.type !== "provenza.policy.bundle" || r.manifest?.type !== "provenza.key.manifest") fail(`release #${i}: not a bundle and manifest`);
    if (shaHex(r.bundle) !== rel.bundle?.sha256 || shaHex(r.manifest) !== rel.manifest?.sha256 || r.bundle.version !== rel.bundle.version || r.manifest.version !== rel.manifest.version)
      fail("a document does not hash to what the release names");
    if (r.bundle.org_id !== org || r.manifest.org_id !== org) fail(`release #${i} is another organization's`);
    const prev = verified.get(i - 1);
    if (i === 1 ? r.bundle.previous != null : r.bundle.previous !== prev.release.bundle.sha256) fail(`release #${i} does not follow release #${i - 1}`);
    checkManifest(r.manifest);
    // who may sign: the first release by the quorum of its own manifest; a later one by the release before it, which
    // governed_by names (number, bundle and manifest), so a passkey a release adds counts only from the next one
    let gov = r;
    if (i > 1) {
      const g = r.governed_by;
      if (!g || g.number !== i - 1 || g.bundle_sha256 !== prev.release.bundle.sha256 || (g.bundle_version != null && g.bundle_version !== prev.release.bundle.version)
          || (g.manifest_sha256 != null && g.manifest_sha256 !== prev.release.manifest.sha256) || (g.manifest != null && shaHex(g.manifest) !== prev.release.manifest.sha256))
        fail(`release #${i} is not governed by release #${i - 1} before it - the history is broken`);
      gov = prev;
    } else if (r.governed_by != null) fail("release #1 is not governed by release #0 before it - the history is broken");
    const want = { v: 1, type: "provenza.policy.release", org_id: org, release: i, bundle: rel.bundle, manifest: rel.manifest, not_after: rel.not_after };
    const users = new Set(), keys = new Set(), fps = new Set();
    let valid = 0, why = null;
    for (const sig of r.signatures ?? []) {
      const st = sig.statement;
      const { user_id, issued_at, ...rest } = st ?? {};
      if (!same(rest, want) || user_id !== sig.user_id) continue;
      const signer = gov.manifest.signers?.[String(sig.user_id)];
      if (signer?.role !== "admin") continue;
      const pk = manifestPasskey(gov.manifest, sig.user_id, sig.credential_id);
      if (!pk) continue;
      const what = `release signature of user ${sig.user_id}`;
      try { relyingParty(gov.manifest, sig.assertion, what, gaps); fps.add(webauthn(pk, sig.assertion, st, what)); }
      catch (e) { if (e instanceof Fail) { why ??= e.message; continue; } throw e; }
      valid++; users.add(sig.user_id); keys.add(pk.public_key);
      r._signedAt = Math.max(r._signedAt ?? 0, issued_at);
    }
    const quorum = gov.manifest.quorum ?? 1, met = Math.min(users.size, keys.size);
    if (met < quorum) fail(keys.size < users.size
      ? `${valid} valid administrator signature(s) with ${keys.size} distinct passkey(s); the governing manifest requires ${quorum}`
      : `${valid} valid administrator signature(s); the governing manifest requires ${quorum}${why ? ` (${why})` : ""}`);
    r._passkeys = fps;
    verified.set(i, r);
  }
  const r = verified.get(number);
  if (!r) fail(`the action names signed release #${number}, but the file does not carry it`);
  if (r.release.bundle.sha256 !== bundleSha) fail(`the action names another bundle for release #${number}`);
  return r;
}

function authority(doc, o, gaps) {
  if (doc.pvp !== "pvp/1" || doc.type !== "authority") fail("not a pvp/1 proof of authority");
  const rc = receipt(doc.receipt, o, gaps), a = rc.action, org = rc.org;
  if (doc.org_id !== org) fail(`the file names organization ${doc.org_id}, but the action is in the audit log of organization ${org}`);
  if (doc.action_id !== a.action_id) fail("the file is for another action");
  const allowed = a.decision === "allowed";
  // policy and rights
  let rel = null;
  if (a.release != null) {
    if (!(doc.releases ?? []).length) fail(`the action names signed release #${a.release.number}, but the file carries no releases`);
    rel = releases(doc.releases, org, a.release.number, a.release.bundle_sha256, gaps);
    if (o.passkeys.length && ![...rel._passkeys].some(f => o.passkeys.includes(f))) fail("none of the passkeys you gave signed this release");
    if (allowed) {
      if (!(rel._signedAt <= a.recorded_at)) fail("the release was signed after the action was recorded");
      if (!(a.recorded_at <= rel.release.not_after)) fail("the release had passed its not_after when the action was recorded");
      const ag = rel.bundle.agents?.[String(a.agent_id)];
      if (ag?.status !== "active") fail(`rights: agent ${a.agent_id} is not active in the signed policy`);
      if (!(ag.allowed_tools ?? []).some(t => toolMatch(t, a.tool_name))) fail(`rights: the signed policy does not give agent ${a.agent_id} the tool ${a.tool_name}`);
    }
    const listed = rel.manifest.agents?.[String(a.agent_id)];
    if (rc.agentKey && listed !== rc.agentKey) fail(`rights: agent ${a.agent_id}'s key is not the one in the signed manifest`);
  } else {
    if (o.passkeys.length) fail("none of the passkeys you gave signed this release: the action names no signed release");
    gaps.push("policy: the organization had no signed release in force - the agent's rights rest on the server's word");
  }
  // tool definition
  if (a.tool_definition != null) {
    const t = a.tool_definition;
    if (t.form !== "json-sorted-compact-utf8" || t.alg !== "sha-256") fail("tool: unknown digest form");
    const reg = rel?.bundle?.tool_registry, e = registryEntry(reg?.entries, a.tool_name);
    const pin = rel ? e?.pinned_digest ?? null : t.pinned;
    const enforced = rel ? reg?.mode === "enforce" && e?.status === "approved" && pin != null : false;
    if (t.by === "agent") gaps.push("tool: the definition's digest is the agent's own report");
    if (pin != null && t.digest !== pin) {
      if (allowed && enforced) fail("tool: the call's definition is not the one the signed Tool Registry pins");
      if (allowed) gaps.push("tool: the definition differs from the pinned one, and the registry did not enforce the pin");
    } else if (pin != null && t.digest == null && allowed && enforced) fail("tool: an allowed call with no definition digest under an enforced pin");
  }
  // delegation
  let root = a.agent_id;
  if (a.chain_id != null) {
    const d = doc.delegation;
    if (!d || !(d.hops ?? []).length) fail(`the action is in chain ${a.chain_id}, but the file carries no delegation`);
    if (d.chain_id !== a.chain_id) fail(`the delegation is chain ${d.chain_id}, not chain ${a.chain_id}`);
    let at = d.root_agent_id;
    d.hops.forEach((h, n) => {
      const label = `delegation hop ${h.hop_id}`;
      if (h.chain_id !== a.chain_id) fail(`${label} is in chain ${h.chain_id}, not chain ${a.chain_id}`);
      if (h.from_agent_id !== at || h.depth !== n + 1) fail(`${label} does not continue the chain`);
      const p = h.signed_payload;
      if (p == null || h.signed_by == null) {
        if (p != null || h.signed_by != null) fail(`${label}: a signed payload without its signature, or the reverse`);
        const k = rel?.manifest.agents?.[String(h.from_agent_id)];
        gaps.push(k ? `delegation: hop ${h.hop_id} is not signed - the signed manifest lists a key for agent ${h.from_agent_id}; that it had none when it delegated rests on the server's word`
          : `delegation: hop ${h.hop_id} was made by a keyless agent`);
      } else {
        if (p.from_agent_id !== h.from_agent_id || p.to_agent_id !== h.to_agent_id) fail(`${label}: the signed hop names other agents`);
        if (n > 0 && p.chain_id !== a.chain_id) fail(`${label} was signed for chain ${p.chain_id}, not chain ${a.chain_id}`);
        const fp = pvpSignature(h.signed_by, p, label);
        if (rel && rel.manifest.agents?.[String(h.from_agent_id)] !== fp) fail(`${label}: the delegating agent's key is not the one in the signed manifest`);
      }
      if (allowed && p?.expires_in != null && a.recorded_at > p.issued_at + p.expires_in) fail(`${label} had expired when the action was recorded`);
      if (allowed && p?.delegated_tools != null && !p.delegated_tools.some(t => toolMatch(t, a.tool_name))) fail(`${label} does not pass on the tool ${a.tool_name}`);
      at = h.to_agent_id;
    });
    if (at !== a.agent_id) fail("the delegation does not end at the action's agent");
    root = d.root_agent_id;
  }
  // task
  if (a.mandate != null) {
    const m = doc.mandate;
    if (!m) fail(`the action names task #${a.mandate.id}, but the file does not carry it`);
    if (m.mandate_id !== a.mandate.id || shaHex(m.statement) !== a.mandate.statement_sha256) fail("task: not the task the action's evidence names");
    const st = m.statement;
    if (st.type !== "provenza.mandate" || st.v !== 1 || st.org_id !== org) fail("task: not a provenza.mandate of this organization");
    const by = sessionSigned(m, st, "task");
    if (rel) relyingParty(rel.manifest, by.assertion, "task", gaps);
    const listed = rel ? manifestPasskey(rel.manifest, by.user, by.credential) : null;
    if (!listed || listed.public_key !== m.passkey.public_key) gaps.push(`task: the passkey of the person who gave the task is not in the signed manifest`);
    if (allowed) {
      if (a.requested?.payload?.mandate_id !== m.mandate_id) fail("task: the agent's signed request does not name this task");
      if (st.agent_id !== a.agent_id && st.agent_id !== root) fail("task: given to another agent");
      if (st.tools != null && !st.tools.some(t => toolMatch(t, a.tool_name))) fail(`task: it does not include the tool ${a.tool_name}`);
      if (!(st.issued_at <= a.recorded_at && a.recorded_at <= st.issued_at + st.valid_hours * 3600)) fail("task: the action is outside the task's time");
    }
    if (m.ended != null) {
      const e = m.ended, est = e.statement;
      const isEnd = est?.type === "provenza.mandate.end" && est.mandate_id === m.mandate_id && est.statement_sha256 === a.mandate.statement_sha256;
      const isReplace = est?.type === "provenza.mandate" && est.agent_id === st.agent_id && est.issued_at > st.issued_at;
      if (!isEnd && !isReplace) fail("task: what ended it is neither its end nor the task that replaced it");
      sessionSigned(e, est, "task end");
      if (allowed && a.recorded_at >= est.issued_at) fail("task: the action was recorded after the task ended");
    }
  }
  // witness: the proxy's key in the signed manifest
  if (rc.proxyKey) {
    const ok = Object.values(rel?.manifest.egress_proxies ?? {}).some(p => p.key_fingerprint === rc.proxyKey && p.enabled !== false);
    if (!ok) gaps.push("witness: the proxy's key is not in the signed manifest");
  }
  // approval: the passkey listed in the signed manifest for the approver
  if (rc.approval) {
    if (rel) relyingParty(rel.manifest, rc.approval.assertion, "approval", gaps);
    const pk = rel ? manifestPasskey(rel.manifest, rc.approval.user, rc.approval.credential) : null;
    if (!pk || passkeyFingerprint(pk) !== rc.approval.fp) fail("approval: the approver's passkey is not the one the signed manifest lists");
  }
  return `proof of authority for action ${a.action_id} (${a.tool_name}, ${a.decision}) of agent ${a.agent_id}`;
}

// ---- completeness (proof-of-authority.md, "Completeness") ---------------------------------------------------------
function completeness(doc, o, gaps) {
  if (doc.pvp !== "pvp/1" || doc.type !== "completeness") fail("not a pvp/1 completeness report");
  let prev = null, count = 0;
  for (const s of doc.seals ?? []) {
    const ap = auditProof(s.audit_proof, o.fingerprints), m = ap.record.metadata ?? {};
    if (ap.org !== doc.org_id) fail(`seal ${s.seal_id} is in the audit log of organization ${ap.org}, not ${doc.org_id}`);
    if (ap.record.entity_type !== "pvp_action_seal" || ap.record.entity_id !== s.seal_id) fail(`seal ${s.seal_id}: the audit record is not this seal`);
    const members = s.members ?? [];
    if (members.length !== m.size) fail(`seal ${s.seal_id}: ${members.length} actions given, the seal holds ${m.size}`);
    for (let i = 1; i < members.length; i++) if (!(members[i - 1].action_id < members[i].action_id)) fail(`seal ${s.seal_id}: the actions are not in action-id order`);
    if (merkleRoot(members.map(x => leafHash(sha(Buffer.from(canonical(x), "utf8"))))).toString("hex") !== m.root)
      fail(`seal ${s.seal_id}: the actions given do not hash to its root - one was added, dropped or altered`);
    if (members.length && (members[0].action_id !== m.first_action_id || members.at(-1).action_id !== m.last_action_id)) fail(`seal ${s.seal_id}: the actions given are not the ones it names`);
    if (prev && (m.prev_seal_id !== prev.id || m.prev_root !== prev.root)) fail(`seal ${s.seal_id} does not follow seal ${prev.id} - a seal is missing between them`);
    prev = { id: s.seal_id, root: m.root };
    count += members.filter(x => x.agent_id === doc.agent_id && doc.period.since <= x.recorded_at && x.recorded_at <= doc.period.until).length;
  }
  if (!prev) fail("the report carries no seals");
  return `completeness of agent ${doc.agent_id}: ${count} action(s) in the period, in an unbroken run of ${doc.seals.length} seal(s)`;
}

// ---- command line ---------------------------------------------------------------------------------------------------
export function run(argv) {
  const [command, file, ...rest] = argv;
  const o = { fingerprints: [], passkeys: [], proxies: [], approverPasskeys: [], agent: null, requireFull: false };
  for (let i = 0; i < rest.length; i++) {
    const f = rest[i], v = () => rest[++i];
    if (f === "--fingerprint") o.fingerprints.push(v()); else if (f === "--passkey") o.passkeys.push(v());
    else if (f === "--proxy-fingerprint") o.proxies.push(v()); else if (f === "--approver-passkey") o.approverPasskeys.push(v());
    else if (f === "--agent-fingerprint") o.agent = v(); else if (f === "--require-full") o.requireFull = true;
    else return { code: 2, out: `unknown option ${f}` };
  }
  if (!["authority", "receipt", "completeness"].includes(command) || !file) return { code: 2, out: "usage: pvp-verify.mjs authority|receipt|completeness FILE --fingerprint SHA256:..." };
  if (!o.fingerprints.length) return { code: 2, out: "--fingerprint (the organization's audit key) is required" };
  const gaps = [];
  try {
    const doc = parse(readFileSync(file, "utf8"));
    const what = command === "authority" ? authority(doc, o, gaps) : command === "receipt" ? (receipt(doc, o, gaps), "receipt") : completeness(doc, o, gaps);
    const lines = gaps.map(g => `not proven: ${g}`);
    if (gaps.length && o.requireFull) return { code: 1, out: ["NOT VERIFIED  (--require-full)", ...lines].join("\n") };
    return { code: 0, out: [`${gaps.length ? "VERIFIED, WITH GAPS" : "VERIFIED"}  ${what}`, ...lines].join("\n") };
  } catch (e) {
    if (e instanceof Fail) return { code: 1, out: `NOT VERIFIED  ${e.message}` };
    return { code: 1, out: `NOT VERIFIED  the file could not be read: ${e.message}` };
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { code, out } = run(process.argv.slice(2));
  console.log(out);
  process.exit(code);
}
