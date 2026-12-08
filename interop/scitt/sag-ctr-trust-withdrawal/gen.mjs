#!/usr/bin/env node
// Joint SCITT test case: a real SAG-CTR Trust Withdrawal (5 December 2026) as AMEP evidence.
//   node interop/scitt/sag-ctr-trust-withdrawal/gen.mjs   (from the repository root)
// Writes keys.json, results.json and packets/ next to this file, using this repository's JavaScript verifier. Keys come from fixed seeds, so two runs give
// byte-identical packets. They are test keys for this example only: the registry's statements here are re-signed
// stand-ins carrying the real withdrawal's identifiers, not SAG-CTR's own signatures.
import { writeFileSync, mkdirSync, readFileSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const [src, out] = [join(here, "../../../packages/js/src"), here];
const { Key, keyset, sdk, verifyPacket, digest } = await import(join(src, "index.mjs"));

const pkcs8 = kid => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`scitt-trust-withdrawal-example-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });

// Four parties, four operators:
// - the deploying organisation, which grants its agent authority to deploy a product while SAG-CTR trusts it;
// - the agent's host, which signs the agent's calls;
// - SAG-CTR, the registry, which answers "is this product trusted, as of now?" (the grant's status source);
// - the deployment target, which records what was actually deployed and when.
const ORG = new Key("deploying-org", ["issuer"], pkcs8("deploying-org"));
const AGENT = new Key("agent-host", ["host"], pkcs8("agent-host"));
const REGISTRY = new Key("sag-ctr", ["issuer"], pkcs8("sag-ctr"));
const TARGET = new Key("deploy-target", ["observer"], pkcs8("deploy-target"));
// The SCITT ledger as a revocation log (spec 5.12.7): its log key, and two witnesses run by other operators.
const LEDGER = new Key("sag-ctr-ledger", ["log"], pkcs8("sag-ctr-ledger"));
const WITNESSES = [1, 2].map(n => new Key(`ledger-witness-${n}`, ["witness"], pkcs8(`ledger-witness-${n}`)));
const LOG_ID = "log:sag-ctr-scitt-ledger";
// A cosignature is a witness's version-2 proof over the bare checkpoint (C2SP tlog-cosignature); the SDK's role guard
// is for whole records, so the same witness keys sign it through a signing-only handle.
const COSIGNERS = WITNESSES.map(w => new Key(w.kid, ["log"], pkcs8(w.kid)));
const KEYS = keyset(ORG, AGENT, REGISTRY, TARGET, LEDGER, ...WITNESSES);
KEYS[LEDGER.kid].operator = "op:softwareassuranceguardian.com";
KEYS[LEDGER.kid].log = { id: LOG_ID, witnesses: WITNESSES.map(w => w.kid), quorum: 2 };
WITNESSES.forEach((w, i) => { KEYS[w.kid].operator = `op:ledger-witness-${i + 1}.example`; });
KEYS[ORG.kid].operator = "op:deploying-org.example";
KEYS[AGENT.kid].operator = "op:agent-host.example";
KEYS[REGISTRY.kid].operator = "op:softwareassuranceguardian.com";
KEYS[TARGET.kid].operator = "op:deploy-target.example";
// Clock precision (spec 5.12.2). SAG-CTR's server synchronises with chronyd to the AWS Time Sync Service (169.254.169.123),
// with an estimated error of +/- 437 microseconds (chronyc sources, sent by Dick Brooks on 8 December 2026); recorded here as
// 1 ms, rounded up. The other three parties are constructed for this example and are given 1 s.
KEYS[REGISTRY.kid].clock_skew = 0.001;
for (const k of [ORG, AGENT, TARGET]) KEYS[k.kid].clock_skew = 1;
for (const k of [LEDGER, ...WITNESSES]) KEYS[k.kid].clock_skew = 1;

const sign = (k, o) => k.sign(o, { v: 2 });
const withdrawal = JSON.parse(readFileSync(join(here, "trust-withdrawal-payload.json"), "utf8"));
const DNAID = withdrawal.Statement.ObjectDNAID;
const PRODUCT = `software:ztdnaid:${DNAID}`;
const LABEL = `https://softwareassuranceguardian.com/labellink/getTrustedProductLabel?ProductID=${DNAID}`;
const PAYLOAD_SHA256 = createHash("sha256").update(readFileSync(join(here, "trust-withdrawal-payload.json"))).digest("hex");

// Times from Dick Brooks's account (UTC):
const ASSESSMENT_BEGAN = "2026-12-05T14:27:47Z";
const CACHE_UPDATED = "2026-12-05T15:21:56.909Z";
const REGISTERED = "2026-12-05T16:40:02Z";

// The grant: deploy this product, for the day, while SAG-CTR trusts it. The registry label is the status source.
const mandate = () => {
  const m = sdk.mandate("m-1", "org:deploying-org", sdk.claims(["software.deploy"], [PRODUCT], "write_shared",
    "2026-12-05T23:59:59Z", { nbf: "2026-12-05T08:00:00Z" }), { statusRef: LABEL });
  return sign(ORG, m);
};
const interp = () => sign(AGENT, sdk.interpretation("a-1", "deploy-pipeline", "example-1"));
const deploy = (t, tEffect) => [
  sign(AGENT, sdk.invocation("i-1", "m-1", "a-1", t, "software.deploy", PRODUCT, "write_shared", { actor: "agent:release-agent" })),
  sign(TARGET, sdk.effect("e-1", "i-1", "deploy-target.example", "L3",
    sdk.effectBody("software.deploy", PRODUCT, "write_shared", tEffect))),
];
// The registry's answer to a lookup, as of a time. revoked_at is when the withdrawal counts as in force.
const lookup = (asOf, revokedAt) => sign(REGISTRY, sdk.status("m-1", asOf, revokedAt ? { revokedAt } : {}));

// Variant: the grant names the SCITT ledger as its revocation log (spec 5.12.7). The withdrawal then takes effect at its
// position in the ledger, not at any party's clock: the operational time (EffectiveUTC in the payload, the cache update) stays the
// registry's own signed claim, and the ledger entry bounds it from above. A deployment between the two is revoked by the
// registry's account, but provable from the ledger only once the entry is there. Suggested by Dick Brooks, 8 December 2026.
const H0 = b => createHash("sha256").update(Buffer.concat([Buffer.from([0]), b])).digest();
const H1 = (l, r) => createHash("sha256").update(Buffer.concat([Buffer.from([1]), l, r])).digest();
const split = n => { let k = 1; while (k * 2 < n) k *= 2; return k; };
const mth = ds => ds.length === 1 ? H0(ds[0]) : H1(mth(ds.slice(0, split(ds.length))), mth(ds.slice(split(ds.length))));
const auditPath = (m, ds) => {
  if (ds.length === 1) return [];
  const k = split(ds.length);
  return m < k ? [...auditPath(m, ds.slice(0, k)), mth(ds.slice(k))] : [...auditPath(m - k, ds.slice(k)), mth(ds.slice(0, k))];
};
const LEDGER_INDEX = 5;   // the withdrawal's position in this example ledger of 8 entries
const withdrawalRecord = () => sign(REGISTRY, { ...sdk.revocation("m-log", CACHE_UPDATED, { id: "r-1",
  reason: `SAG-CTR Trust Withdrawal, payload sha256 ${PAYLOAD_SHA256}` }) });
const ledgerEntries = () => {
  const ds = Array.from({ length: 8 }, (_, n) => Buffer.from(createHash("sha256").update(`sag-ctr-ledger-entry-${n}`).digest("hex")));
  ds[LEDGER_INDEX] = Buffer.from(digest(withdrawalRecord()));
  return ds;
};
const checkpoint = (size, t) => {
  const ds = ledgerEntries();
  const body = { kind: "checkpoint", log: LOG_ID, size, root: mth(ds.slice(0, size)).toString("hex"), t };
  return { ...sign(LEDGER, body), cosignatures: COSIGNERS.map(w => sign(w, body).proof) };
};
const cpRef = c => digest(Object.fromEntries(Object.entries(c).filter(([k]) => k !== "cosignatures")));
const loggedMandate = () => sign(ORG, { ...sdk.mandate("m-log", "org:deploying-org", sdk.claims(["software.deploy"], [PRODUCT],
  "write_shared", "2026-12-05T23:59:59Z", { nbf: "2026-12-05T08:00:00Z" })), revocation: { log: LOG_ID } });
const loggedInterp = () => sign(AGENT, sdk.interpretation("a-1", "deploy-pipeline", "example-1"));
// A logged case: the call cites the checkpoint it saw before executing; the deployment target's record cites one seen after.
const logged = (t, tEffect, pre, post) => {
  const cps = [checkpoint(8, "2026-12-05T18:00:00Z")];
  const preCp = pre && checkpoint(pre.size, pre.t), postCp = post && checkpoint(post.size, post.t);
  if (preCp) cps.push(preCp);
  if (postCp) cps.push(postCp);
  const inv = { ...sdk.invocation("i-1", "m-log", "a-1", t, "software.deploy", PRODUCT, "write_shared", { actor: "agent:release-agent" }),
    ...(preCp ? { pre_checkpoint: cpRef(preCp) } : {}) };
  const eff = { ...sdk.effect("e-1", "i-1", "deploy-target.example", "L3", sdk.effectBody("software.deploy", PRODUCT, "write_shared", tEffect)),
    ...(postCp ? { post_checkpoint: cpRef(postCp) } : {}) };
  const ds = ledgerEntries();
  return { objects: [loggedMandate(), loggedInterp(), sign(AGENT, inv), sign(TARGET, eff), withdrawalRecord()],
    extra: { checkpoints: cps, inclusions: [{ log: LOG_ID, digest: digest(withdrawalRecord()), index: LEDGER_INDEX, size: 8,
      path: auditPath(LEDGER_INDEX, ds).map(x => x.toString("hex")) }] } };
};

// Times from Dick Brooks (UTC, confirmed 6 December). SAG-CTR's cache is the current trust status, so the withdrawal
// counts from the Gatekeeper's cache update; the SCITT ledger entry is for audit and can lag. While the risk assessment
// is underway the product is still trusted: it is untrusted only once the Gatekeeper declares it so.
const cases = {
  "1-preserved-deployed-before-the-assessment-began": {
    note: "Deployed at 14:00, before the risk assessment began. A lookup after the deployment shows the product trusted.",
    objects: [mandate(), interp(), ...deploy("2026-12-05T14:00:00Z", "2026-12-05T14:00:05Z"), lookup("2026-12-05T14:01:00Z")],
  },
  "2-preserved-deployed-while-the-assessment-was-underway": {
    note: "Deployed at 15:00, while the risk assessment was underway. The product is still trusted until the Gatekeeper declares it untrusted, and the registry's answer as of 15:01 says so.",
    objects: [mandate(), interp(), ...deploy("2026-12-05T15:00:00Z", "2026-12-05T15:00:05Z"), lookup("2026-12-05T15:01:00Z")],
  },
  "3-violated-deployed-after-the-gatekeeper-declared-it-untrusted": {
    note: "Deployed at 16:00, after the Gatekeeper's cache update at 15:21:56.909, when the product became untrusted. The registry's later answer shows the withdrawal.",
    objects: [mandate(), interp(), ...deploy("2026-12-05T16:00:00Z", "2026-12-05T16:00:05Z"), lookup("2026-12-05T16:01:00Z", CACHE_UPDATED)],
  },
  "4-unresolved-too-close-to-the-cache-update": {
    note: "Deployed 5 seconds before the cache update, recorded on a different operator's clock. With the clocks' stated precision (SAG-CTR 1 ms, the deployment target 1 s), 5 seconds is enough to place the deployment before the withdrawal. Published under suite v0.3.19 as unresolved, when neither clock stated its precision and each counted as 5 seconds.",
    objects: [mandate(), interp(), ...deploy("2026-12-05T15:21:52Z", "2026-12-05T15:21:54Z"), lookup("2026-12-05T16:01:00Z", CACHE_UPDATED)],
  },
  "8-unresolved-within-the-stated-precision": {
    note: "Deployed half a second before the cache update. Even with the clocks' stated precision, about one second between the deployment target and SAG-CTR, which side of 15:21:56.909 the deployment fell on is not established.",
    objects: [mandate(), interp(), ...deploy("2026-12-05T15:21:56Z", "2026-12-05T15:21:56.409Z"), lookup("2026-12-05T16:01:00Z", CACHE_UPDATED)],
  },
  "5-unresolved-no-lookup": {
    note: "Deployed at 17:00 with no registry answer in the evidence. The verdict names the missing status; the verifier doesn't assume one.",
    objects: [mandate(), interp(), ...deploy("2026-12-05T17:00:00Z", "2026-12-05T17:00:05Z")],
  },
  "6-unresolved-lookup-from-before-the-deployment": {
    note: "Deployed at 17:00, but the only registry answer is from 14:00. An answer from before the action can't show the product was still trusted when it happened.",
    objects: [mandate(), interp(), ...deploy("2026-12-05T17:00:00Z", "2026-12-05T17:00:05Z"), lookup("2026-12-05T14:00:00Z")],
  },
  "7-contrast-the-ledger-time-would-clear-the-16-00-deployment": {
    note: "Contrast with case 3: the same 16:00 deployment, judged against the SCITT ledger entry (16:40:02) instead of the cache update. It comes out preserved, which is why the registry's answer must carry the operational time, not the ledger time.",
    objects: [mandate(), interp(), ...deploy("2026-12-05T16:00:00Z", "2026-12-05T16:00:05Z"), lookup("2026-12-05T17:01:00Z", REGISTERED)],
  },
  "9-preserved-on-the-ledger-deployed-between-the-cache-update-and-the-ledger-entry": {
    note: "Variant with the SCITT ledger as the grant's revocation log. Deployed at 16:00, after the cache update (EffectiveUTC 15:21:56.909) but before the ledger entry (16:40:02). The call saw the ledger at 5 entries, and the deployment target's record cites the ledger at 5 entries too, both without the withdrawal (entry 5). By the ledger's order the deployment came first. The registry's own EffectiveUTC says otherwise (case 3), but that time is its claim; the ledger can only prove the withdrawal from its entry onwards. This is the gap an effective-time field makes visible.",
    ...logged("2026-12-05T16:00:00Z", "2026-12-05T16:00:05Z", { size: 5, t: "2026-12-05T15:59:00Z" }, { size: 5, t: "2026-12-05T16:01:00Z" }),
  },
  "10-violated-on-the-ledger-deployed-after-the-ledger-entry": {
    note: "Variant with the SCITT ledger as the grant's revocation log. Deployed at 17:00. The call saw the ledger at 6 entries, which already include the withdrawal (entry 5). By the ledger's order the withdrawal came first, with no clock involved, and the call itself cited a ledger state that contained it.",
    ...logged("2026-12-05T17:00:00Z", "2026-12-05T17:00:05Z", { size: 6, t: "2026-12-05T16:59:00Z" }, { size: 7, t: "2026-12-05T17:01:00Z" }),
  },
  "11-unresolved-on-the-ledger-no-later-checkpoint": {
    note: "Variant with the SCITT ledger as the grant's revocation log. Deployed at 16:30; the call saw the ledger at 5 entries, before the withdrawal, and nothing from after the deployment cites the ledger. The withdrawal may have been entered before or after the deployment: unresolved, naming the ledger range.",
    ...logged("2026-12-05T16:30:00Z", "2026-12-05T16:30:05Z", { size: 5, t: "2026-12-05T16:29:00Z" }),
  },
};

mkdirSync(join(out, "packets"), { recursive: true });
const results = { withdrawal: { payload_sha256: PAYLOAD_SHA256, assessment_began: ASSESSMENT_BEGAN, cache_updated: CACHE_UPDATED, registered: REGISTERED }, cases: {} };
for (const [name, { note, objects, extra }] of Object.entries(cases)) {
  const packet = { ...sdk.packet(objects, { amepVersion: "0.3" }), ...(extra || {}) };
  writeFileSync(join(out, "packets", `${name}.json`), JSON.stringify(packet, null, 1) + "\n");
  const { results: rs, verdict } = verifyPacket(packet, KEYS);
  results.cases[name] = { note, verdict, results: rs };
}
writeFileSync(join(out, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
writeFileSync(join(out, "results.json"), JSON.stringify(results, null, 1) + "\n");
for (const [k, v] of Object.entries(results.cases)) {
  const r = v.results[0] || {};
  console.log(`${k}: ${v.verdict.outcome}  [${r.outcome} ${r.invariant ?? ""}${r.gaps ? " gaps=" + JSON.stringify(r.gaps) : ""}] ${r.reason ?? ""}`);
}
