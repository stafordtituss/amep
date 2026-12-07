// Import profile for Pipelock receipt v3 (pipelab-org/pipelock, docs/specs/receipt-v3.md, Apache-2.0).
//
// A v3 record is a DSSE envelope whose payload is an RFC 8785 object, signed Ed25519 over the DSSE v1
// pre-authentication encoding (PAE) by the mediator, not by the agent. Records form hash-linked streams. The record ID
// is the SHA-256 of the PAE. An action record carries a phase (decision, intent, outcome, hold, resolution) and, for an
// outcome, an outcome class (completed, failed_before_attempt, failed_after_attempt, attempt_unknown, not_released).
//
// What the profile reads, and what it leaves to the verifier:
// - Trust is a caller-pinned raw Ed25519 public key, as in the spec's own trust model. The record's `signer` must be
//   the digest of that key. Without a pinned key the record is not imported.
// - Only an `outcome` record says what was executed. `completed` and `failed_after_attempt` become AMEP effects;
//   `attempt_unknown` leaves the call unresolved, as Pipelock's own appraisal does (outcome_unknown). `not_released`
//   and `failed_before_attempt` say nothing was released; AMEP's confirmed non-execution is a not_executed call
//   statement (spec 5.14), which the importer reports but does not mint.
// - The grant is not in the record. `policy.hash` names the config revision that decided; the verifier supplies the
//   grant as an AMEP mandate, and the deployment's tool map gives action, resource and effect class.
// - This profile checks one record's layout, signature and common members, and a stream's links (checkStream). It is
//   not a full Pipelock verifier: stream succession, cutover inventories and decision appraisal are Pipelock's
//   `verify-receipt`.
import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { canon } from "@stafordtituss/amep/core";

export const PAYLOAD_TYPE = "application/vnd.pipelock.receipt.v3+json";
const PREFIX = `{"payloadType":"${PAYLOAD_TYPE}","signatures":[`;
const ENTRY = /^\{"keyid":"(sha256:[0-9a-f]{64})","sig":"([A-Za-z0-9+/]{86}==)"\}$/;
const TS = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const ID128 = /^[0-9a-f]{32}$/;
const OUTCOMES = ["completed", "failed_before_attempt", "failed_after_attempt", "attempt_unknown", "not_released"];
const PHASES = ["decision", "intent", "outcome", "hold", "resolution"];

const sha = b => "sha256:" + createHash("sha256").update(b).digest("hex");
export const pae = payload => Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(PAYLOAD_TYPE)} ${PAYLOAD_TYPE} ${payload.length} `), payload]);
export const genesis = stream => sha(Buffer.concat([Buffer.from("pipelock-receipt-v3-genesis"), Buffer.from([0]), Buffer.from(stream, "ascii")]));
/** The key ID of a raw 32-byte Ed25519 public key (standard padded Base64): the digest string of the raw key. */
export const keyId = rawB64 => sha(Buffer.from(rawB64, "base64"));
const rawToKey = rawB64 => createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(rawB64, "base64")]), format: "der", type: "spki" });

/** Split one record line into its signature entries and exact payload bytes, by the spec's fixed layout. */
export function parseEnvelope(line) {
  const s = line.endsWith("\n") ? line.slice(0, -1) : line;
  if (!s.startsWith(PREFIX) || !s.endsWith("}")) return { error: "not the v3 envelope layout" };
  const cut = s.indexOf('],"payload":');
  if (cut < 0) return { error: "no payload member" };
  const entries = s.slice(PREFIX.length, cut).split(/,(?=\{"keyid")/);
  if (entries.length < 1 || entries.length > 4) return { error: "one to four signature entries required" };
  const sigs = [];
  for (const e of entries) { const m = ENTRY.exec(e); if (!m) return { error: "malformed signature entry" }; sigs.push({ keyid: m[1], sig: m[2] }); }
  for (let i = 1; i < sigs.length; i++) if (!(sigs[i - 1].keyid < sigs[i].keyid)) return { error: "signature entries not sorted and unique by key ID" };
  const payload = Buffer.from(s.slice(cut + '],"payload":'.length, -1), "utf8");
  return { sigs, payload };
}

export const pipelock = {
  id: "pipelock",
  title: "Pipelock receipt v3 (pipelab-org/pipelock, docs/specs/receipt-v3.md)",
  detect: r => typeof r === "string" && r.startsWith(PREFIX),

  /** ctx.publicKey: the pinned mediator key, raw 32 bytes as standard padded Base64 (the spec's trust input). */
  check(r, { publicKey } = {}) {
    const checks = [];
    let rejected = null, failed = null;
    const add = (rule, pass, detail) => checks.push({ rule, pass, detail });
    const need = (rule, pass, detail, why) => { add(rule, pass, detail); if (!pass) rejected ??= why; };
    const env = parseEnvelope(r);
    need("envelope layout (Storage and detection)", !env.error, env.error ?? `${env.sigs.length} signature entr${env.sigs.length === 1 ? "y" : "ies"}`, env.error);
    let p = null, recordId = null;
    if (!env.error) {
      try { p = JSON.parse(env.payload.toString("utf8")); } catch { p = null; }
      need("payload is one JSON object", p && typeof p === "object" && !Array.isArray(p), p ? "object" : "not JSON", "payload is not a JSON object");
      if (p) {
        need("payload is in RFC 8785 form, byte for byte", canon(p) === env.payload.toString("utf8"), "canonical", "payload is not canonical");
        need("common members: v 3, kind, body_v, body, prev, seq, signer, stream, ts", p.v === 3 && typeof p.kind === "string" && Number.isInteger(p.body_v)
          && p.body && typeof p.body === "object" && /^sha256:[0-9a-f]{64}$/.test(p.prev ?? "") && Number.isInteger(p.seq) && p.seq >= 0
          && /^sha256:[0-9a-f]{64}$/.test(p.signer ?? "") && ID128.test(p.stream ?? "") && TS.test(p.ts ?? ""), `${p.kind} #${p.seq}`, "common members malformed");
        if (Array.isArray(p.crit)) need("no critical features (crit)", p.crit.length === 0, p.crit.join(","), "UNKNOWN_CRIT");
        recordId = sha(pae(env.payload));
      }
    }
    if (!rejected) {
      const entry = env.sigs.find(s => s.keyid === p.signer);
      need("an entry signed by the record's signer", !!entry, p.signer, "no signature entry for the signer");
      if (!publicKey) { add("pinned key", false, "no pinned mediator key given"); failed ??= "no pinned key (the spec's verdict would be SELF-CONSISTENT ONLY)"; }
      else if (keyId(publicKey) !== p.signer) { add("pinned key", false, `signer ${p.signer} is not the pinned key ${keyId(publicKey)}`); failed ??= "signer is not the pinned key"; }
      else {
        const ok = edVerify(null, pae(env.payload), rawToKey(publicKey), Buffer.from(entry.sig, "base64"));
        add("Ed25519 over the DSSE v1 PAE, by the pinned key", ok, ok ? "verifies" : "does not verify");
        if (!ok) failed ??= "signature does not verify";
      }
    }
    const verdict = rejected ? `rejected: ${rejected}` : failed ? "verification failed" : "pass";
    return { verdict, id_verdict: "unverified", checks, committed: p, recordId };
  },

  extract(r, p) {
    const b = p?.body ?? {};
    return {
      record_id: p ? sha(pae(parseEnvelope(r).payload)) : null, time: p?.ts,
      kind: p?.kind, phase: b.phase, outcome: b.outcome_class, verdict: b.verdict, action_id: b.action_id,
      // The tool map key: transport and action type, the two members every action record carries.
      tool: { name: `${b.transport}:${b.action_type}`, version: null, committed: true },
      provenance: p?.signer, side_effects: null, input_hash: null,
      fields: { ...b, ts: p?.ts, stream: p?.stream, seq: p?.seq },
    };
  },

  importable(info) {
    if (info.kind !== "action") return `a ${info.kind} record describes no action`;
    if (!PHASES.includes(info.phase)) return `unknown phase ${JSON.stringify(info.phase)}: uninterpreted, as the spec requires`;
    if (info.phase !== "outcome")
      return `a ${info.phase} record is not an outcome: it says what was decided or intended, not what was executed`;
    if (!OUTCOMES.includes(info.outcome)) return `unknown outcome class ${JSON.stringify(info.outcome)}: uninterpreted`;
    if (info.outcome === "attempt_unknown") return "the mediator records attempt_unknown: whether the effect happened is not established";
    if (info.outcome === "not_released" || info.outcome === "failed_before_attempt")
      return `the mediator records ${info.outcome}: nothing was released, so there is no effect to import. AMEP's confirmed non-execution is a not_executed call statement signed by the observer (spec 5.14), which this profile reports but does not mint`;
    return null;   // completed, failed_after_attempt: something was released toward the effect boundary
  },

  // L2: the mediator observes what it released at its own boundary (spec 5.1.4); it is not the receiving system.
  assurance: () => "L2",
  observer: (r, signer) => `pipelock:${signer}`,

  gaps(info, mapped) {
    const f = info.fields;
    return [
      { need: "a record from a party other than the agent", status: "present",
        detail: "signed by the Pipelock mediator, whose key is not the agent's. Whether the mediator is run by the agent's own operator is a deployment fact; the verifier states it as the importer key's operator" },
      { need: "the grant the action is judged against", status: "verifier supplies",
        detail: `policy.hash ${f.policy?.hash ?? "(unavailable)"} names the config revision that decided; the grant itself is supplied as an AMEP mandate` },
      { need: "canonical action, resource and effect class", status: mapped.mappedFrom,
        detail: mapped.mappedFrom === "map" ? "from the deployment's map of transport and action type; the resource from target" : `no map entry for ${info.tool.name}` },
      { need: "binding to the agent's signed call", status: mapped.binding,
        detail: "no args digest in the record; the importer names the invocation, so the binding is the importer's assertion" },
      { need: "approval bound to the exact effect", status: f.hold ? "partial" : "missing",
        detail: "holds and resolutions record that an approval happened and through which channel, not a digest of the approved effect" },
      { need: "delegation narrowing", status: f.delegation_chain ? "partial" : "missing",
        detail: "delegation_chain is a list of names, not signed links" },
      { need: "revocation and the principal's standing", status: "missing", detail: "not in the format" },
    ];
  },
};

/** Stream link checks: positions from zero, each prev the previous record ID (or the genesis digest), one stream and
 * signer throughout, open first, close last with records = seq + 1. */
export function checkStream(lines) {
  const out = [];
  let prevId = null, stream = null, signer = null;
  lines.forEach((line, i) => {
    const env = parseEnvelope(line);
    const p = JSON.parse(env.payload.toString("utf8"));
    stream ??= p.stream; signer ??= p.signer;
    const expectPrev = i === 0 ? genesis(p.stream) : prevId;
    const okClose = p.kind !== "stream_close" || (i === lines.length - 1 && p.body.records === p.seq + 1);
    out.push({ seq: p.seq, kind: p.kind, position: p.seq === i, prev: p.prev === expectPrev, same: p.stream === stream && p.signer === signer,
      open_first: i !== 0 || p.kind === "stream_open", close: okClose });
    prevId = sha(pae(env.payload));
  });
  return { valid: out.every(o => o.position && o.prev && o.same && o.open_first && o.close), records: out };
}
