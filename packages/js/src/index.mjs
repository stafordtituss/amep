// AMEP: Agentic Mandate Evidence Protocol, for Node.js.
//   import { verifyPacket, Key, keyset, sdk } from "amep";
// The evaluation core alone (no node: imports, also usable in browsers) is at "amep/core".
export { evaluate, evaluateText, verdict, canon, digest, approvalDigest, cappedDigest, signingInput, toTime, isGuardrail, parseStrict, unsafeNumber } from "./core.mjs";
export { sigOk, verifyPacket, Key, keyset, ROLES } from "./node.mjs";
export * as sdk from "./sdk.mjs";
export * as verdicts from "./verdict.mjs";
export const VERSION = "0.3.11-dev.0";
// The last published release. Between releases, main carries a development version after it (SemVer "-dev.N"), so a
// build from main never names a release whose code it doesn't contain. At a release, LAST_RELEASE === VERSION.
export const LAST_RELEASE = "0.3.10";
export const SPEC_VERSION = "0.3.0-draft.1";
export const REPOSITORY = "https://github.com/stafordtituss/amep";
/** True for a development version (SemVer "-dev.N"): an unreleased build from the repository, not an npm release. */
export const isDevBuild = (version = VERSION) => /[-.]dev\.\d+$/.test(version);
