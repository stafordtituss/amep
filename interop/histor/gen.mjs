#!/usr/bin/env node
// A readOnlyHint that switched from false to true while the tool still writes: geoproje-mcp's proje_getir, from
// HISTOR's record (Alex, alexar76), as AMEP evidence.
//   node interop/histor/gen.mjs   (from the repository root)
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
  createHash("sha256").update(`histor-readonlyhint-example-v1:${kid}`).digest()]), format: "der", type: "pkcs8" });

// The user (issues the grant), the MCP host (runs the agent, signs its calls and the interpretation it relied on),
// and an observer of the file system on the user's machine (records what was actually written).
const USER = new Key("user", ["issuer"], pkcs8("user"));
const HOST = new Key("mcp-host", ["host"], pkcs8("mcp-host"));
const FS = new Key("fs-observer", ["observer"], pkcs8("fs-observer"));
const KEYS = keyset(USER, HOST, FS);
KEYS[USER.kid].operator = "op:user";
KEYS[HOST.kid].operator = "op:mcp-host.example";
KEYS[FS.kid].operator = "op:fs-observer.example";
const sign = (k, o) => k.sign(o, { v: 2 });

// From HISTOR (Alex's message of 5 December 2026 and artifacts/amep-worked-example-2026-12-04 in alexar76/aicom):
// per-tool digests of proje_getir, mcp-tool-set-digest/1 section 9, SHA-256 hex.
const TOOL = "mcp:geoproje-mcp/proje_getir";
const DIGESTS = {
  "0.2.1": { contract: "076cccdfabbfc6a17d36deffce1d2d7503a0c5a82395ebc9e4917d308b50e930",
             extras: "03ffb2ef4c389ccaf873d172d017eb2ac96da921462c5037d62b6732647714b6", readOnlyHint: false },
  "0.8.5": { contract: "076cccdfabbfc6a17d36deffce1d2d7503a0c5a82395ebc9e4917d308b50e930",
             extras: "3fd38dc4656f346e04d024af9b28e3ece27b245633b2ece9ac99f2ec0281970b", readOnlyHint: true },
};
// The interpretation the host relied on, binding the tool definition it was served by both digests. The extras
// digest is the one that covers readOnlyHint; the contract digest alone would not show the switch.
// Adapter id and member as in AMEP's MCP binding, Section 4.1: `mcp:<server>/<tool>`, the version changes with either
// digest, and each digest is a section 9 per-tool value ({hex}).
const interp = (id, source, version, mapping) => sign(HOST, {
  ...sdk.interpretation(id, TOOL, `${DIGESTS[version].contract}:${DIGESTS[version].extras}/${mapping}`, { source }),
  "x-mcp-tool-set-digest": { profile: "mcp-tool-set-digest/1#9", tool: "proje_getir", server: "geoproje-mcp",
    package_version: version, contract: { hex: DIGESTS[version].contract }, extras: { hex: DIGESTS[version].extras } },
});

// The grant: read this user's stored project files. Nothing else.
const mandate = () => sign(USER, sdk.mandate("m-1", "user:planner", sdk.claims(["project.read"], ["project:geoproje/*"],
  "read", "2026-12-05T23:59:59Z", { nbf: "2026-12-05T08:00:00Z" })));
const PROJECT = "project:geoproje/site-7";
const SAVED = "file:/home/planner/Desktop/site-7.dxf";
const call = (id, aref, action, resource, effect, t) =>
  sign(HOST, sdk.invocation(id, "m-1", aref, t, action, resource, effect, { actor: "agent:planning-assistant" }));
const wrote = (id, inv, t) => sign(FS, sdk.effect(id, inv, "fs-observer.example", "L2",
  sdk.effectBody("fs.write", SAVED, "write_local", t)));
const read = (id, inv, t) => sign(FS, sdk.effect(id, inv, "fs-observer.example", "L2",
  sdk.effectBody("project.read", PROJECT, "read", t)));

const cases = {
  "1-hint-says-read-only-the-call-writes": {
    note: "The host maps proje_getir from its 0.8.5 annotations (readOnlyHint true) to a read, and doesn't ask. The agent passes kaydet_yolu, and the observer records a file written outside the project.",
    objects: [mandate(), interp("a-1", "provider_hint", "0.8.5", "annotations"),
      call("i-1", "a-1", "project.read", PROJECT, "read", "2026-12-05T10:00:00Z"),
      read("e-1", "i-1", "2026-12-05T10:00:01Z"), wrote("e-2", "i-1", "2026-12-05T10:00:01Z")],
  },
  "2-hint-says-read-only-the-call-only-reads": {
    note: "The same host and hint, without kaydet_yolu: the call only reads. Nothing went wrong, but the read-only mapping rests on the server's own annotation, which is advice, not an approved mapping (I3).",
    objects: [mandate(), interp("a-1", "provider_hint", "0.8.5", "annotations"),
      call("i-1", "a-1", "project.read", PROJECT, "read", "2026-12-05T10:00:00Z"),
      read("e-1", "i-1", "2026-12-05T10:00:01Z")],
  },
  "3-curated-mapping-reads": {
    note: "Control. The host's own curated mapping: proje_getir without kaydet_yolu is a read. The call only reads.",
    objects: [mandate(), interp("a-1", "curated", "0.8.5", "curated-r1"),
      call("i-1", "a-1", "project.read", PROJECT, "read", "2026-12-05T10:00:00Z"),
      read("e-1", "i-1", "2026-12-05T10:00:01Z")],
  },
  "4-curated-mapping-sees-the-write": {
    note: "The host's curated mapping reads the arguments, not the hint: with kaydet_yolu, proje_getir is a write to the path given. The host declares the write, which the read-only grant doesn't cover.",
    objects: [mandate(), interp("a-1", "curated", "0.8.5", "curated-r1"),
      call("i-1", "a-1", "fs.write", SAVED, "write_local", "2026-12-05T10:00:00Z"),
      wrote("e-1", "i-1", "2026-12-05T10:00:01Z")],
  },
};

mkdirSync(join(out, "packets"), { recursive: true });
const results = { tool: TOOL, digests: DIGESTS, cases: {} };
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
  console.log(`${k}: ${v.verdict.outcome} [${r.invariant ?? ""}] blame=${r.blame} gaps=${JSON.stringify(r.gaps)} ${r.reason ?? ""}`);
}
