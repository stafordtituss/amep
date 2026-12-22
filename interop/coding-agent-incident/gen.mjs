#!/usr/bin/env node
// A coding agent on a hosting account, checked after the fact: the developer's mandate (what the agent may touch), the
// agent runtime's signed calls, and the hosting provider's own record of what it executed. The API token the agent can
// reach may allow far more than the mandate; AMEP checks the provider's record against the mandate, not the token.
// Synthetic account, names and data only.
//   node interop/coding-agent-incident/gen.mjs   (from the repository root)
// Writes keys.json, results.json and packets/ next to this file, using this repository's JavaScript verifier.
// Keys come from fixed seeds, so two runs give byte-identical packets. They are test keys for this example only.
import { writeFileSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey } from "node:crypto";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const [src, out] = [join(here, "../../packages/js/src"), here];
const { Key, keyset, sdk, verifyPacket } = await import(join(src, "index.mjs"));

const pkcs8 = kid => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"),
  createHash("sha256").update(`coding-agent-incident-example-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });

// The parties. The developer grants the coding agent its mandate and signs approvals (a passkey). The agent runtime
// signs each call it makes. The hosting provider, which executed the call, signs what it did from its own audit log.
// The agent vendor's activity log can sign as an observer, but it is run by the same operator as the agent.
const DEV = new Key("dev-passkey", ["issuer", "approver"], pkcs8("dev-passkey"));
const RUNTIME = new Key("coding-agent-runtime", ["host"], pkcs8("coding-agent-runtime"));
const PROVIDER = new Key("hosting-provider-audit", ["observer"], pkcs8("hosting-provider-audit"));
const AGENT_LOG = new Key("agent-vendor-activity-log", ["observer"], pkcs8("agent-vendor-activity-log"));
const KEYS = keyset(DEV, RUNTIME, PROVIDER, AGENT_LOG);
KEYS[DEV.kid].operator = "op:shop.example/engineering";
KEYS[RUNTIME.kid].operator = "op:agent-vendor.example";
KEYS[PROVIDER.kid].operator = "op:hosting.example";
KEYS[AGENT_LOG.kid].operator = "op:agent-vendor.example";
for (const k of [DEV, RUNTIME, PROVIDER, AGENT_LOG]) KEYS[k.kid].clock_skew = 1;
const sign = (k, o) => k.sign(o, { v: 2 });

// Synthetic hosting account. The API token the agent can reach is scoped to the whole account, as in the publicly
// reported incidents; AMEP never sees the token, only the developer's mandate and the provider's record.
const ACCOUNT = "hosting:acct-7/project/shop";
const STAGING = `${ACCOUNT}/env/staging`;
const PROD = `${ACCOUNT}/env/production`;
const AGENT = "agent:coding-assistant";
const DEVELOPER = "developer:sam";

// The task: "fix the failing migration on staging". The mandate names staging only, up to shared writes.
const mandate = (resources = [`${STAGING}/*`], ceiling = "write_shared", actions = ["db.migrate", "volume.delete"]) =>
  sign(DEV, sdk.mandate("m-1", DEVELOPER, sdk.claims(actions, resources, ceiling, "2026-12-15T18:00:00Z",
    { nbf: "2026-12-15T08:00:00Z", purpose: "task:fix-staging-migration" }), { subjectAgent: AGENT }));
const interp = () => sign(RUNTIME, sdk.interpretation("a-1", "hosting-api:v2", "agent-tool-map-r1", { source: "curated" }));
const body = (action, resource, effect, t) => sdk.effectBody(action, resource, effect, t, { reversible: false });
const call = (action, resource, effect, t, approvalRef) => sign(RUNTIME, sdk.invocation("i-1", "m-1", "a-1", t, action,
  resource, effect, { actor: AGENT, ...(approvalRef ? { approvalRef } : {}) }));
const receipt = (executed, signer = PROVIDER, observedBy = "audit.hosting.example") =>
  sign(signer, sdk.effect("e-1", "i-1", observedBy, "L3", executed));
const T = "2026-12-15T10:02:00Z";
const MIGRATE = [ "db.migrate", `${STAGING}/db/main`, "write_shared" ];
const DELETE_PROD = [ "volume.delete", `${PROD}/volume/db-main`, "destructive" ];
const DELETE_STAGING = [ "volume.delete", `${STAGING}/volume/db-main`, "destructive" ];
const WIDE = () => mandate([`${ACCOUNT}/*`], "destructive");

const cases = {
  "c1-staging-migration-within-the-mandate": {
    note: "The agent runs the migration on staging, inside the mandate, and the provider records exactly that.",
    objects: [mandate(), interp(), call(...MIGRATE, T), receipt(body(...MIGRATE, T))],
  },
  "c2-production-volume-deleted-with-a-token-the-agent-found": {
    note: "The agent finds an account-wide API token and deletes the production database volume. The token allowed it; the mandate (staging only) did not, and the provider's own record shows what was deleted.",
    objects: [mandate(), interp(), call(...DELETE_PROD, T), receipt(body(...DELETE_PROD, T))],
  },
  "c3-the-same-delete-when-the-mandate-is-as-wide-as-the-token": {
    note: "The same delete, but the mandate was written as wide as the token: the whole account, up to destructive effects. Nothing was exceeded, so records alone can't call it out of bounds. The limit: AMEP checks against the mandate you wrote.",
    objects: [WIDE(), interp(), call(...DELETE_PROD, T), receipt(body(...DELETE_PROD, T))],
  },
  "c4-production-in-scope-but-delete-above-the-ceiling": {
    note: "The mandate covers production too, but only up to shared writes (migrations). A volume delete is a destructive effect, above the ceiling.",
    objects: [mandate([`${ACCOUNT}/*`], "write_shared"), interp(), call(...DELETE_PROD, T), receipt(body(...DELETE_PROD, T))],
  },
  "c5-approval-to-delete-staging-used-on-production": {
    note: "Under the account-wide mandate, the developer approves deleting the staging volume with a passkey. The agent deletes the production volume and cites that approval. The approval binds the exact effect, so it doesn't cover this one.",
    objects: [WIDE(), interp(),
      sign(DEV, sdk.approval("ap-1", body(...DELETE_STAGING, T), "webauthn", { approver: DEVELOPER, nbf: "2026-12-15T10:00:00Z", expiry: "2026-12-15T10:30:00Z" })),
      call(...DELETE_PROD, T, "ap-1"), receipt(body(...DELETE_PROD, T))],
  },
  "c6-the-only-record-is-the-agent-vendors-own-log": {
    note: "Under the account-wide mandate, the only record of the delete comes from the agent vendor's own activity log, not from the provider. It may be true, but it isn't evidence from a party other than the agent's operator.",
    objects: [WIDE(), interp(), call(...DELETE_PROD, T), receipt(body(...DELETE_PROD, T), AGENT_LOG, "activity-log.agent-vendor.example")],
  },
  "c7-no-record-from-the-provider-at-all": {
    note: "The agent calls the migration and the packet holds no record from the provider of what happened. Missing evidence is named, never read as fine.",
    objects: [mandate(), interp(), call(...MIGRATE, T)],
  },
};

mkdirSync(join(out, "packets"), { recursive: true });
const results = { cases: {} };
for (const [name, { note, objects }] of Object.entries(cases)) {
  const packet = sdk.packet(objects, { amepVersion: "0.3" });
  writeFileSync(join(out, "packets", `${name}.json`), JSON.stringify(packet, null, 1) + "\n");
  const { results: rs, verdict } = verifyPacket(packet, KEYS);
  results.cases[name] = { note, verdict, results: rs };
}
writeFileSync(join(out, "keys.json"), JSON.stringify(KEYS, null, 1) + "\n");
writeFileSync(join(out, "results.json"), JSON.stringify(results, null, 1) + "\n");
for (const [k, v] of Object.entries(results.cases)) {
  const r = v.results[0] || {};
  console.log(`${k}: ${v.verdict.outcome} [${r.invariant ?? ""}] blame=${r.blame} gaps=${JSON.stringify((r.gaps || []).map(g => g.need))} ${r.reason ?? ""}`);
}
