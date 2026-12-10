# AI Identity agent gateway: a grant-epoch sequence from real admission records

This folder holds signed admission records from AI Identity's agent gateway, contributed for the gateway row of CoSAI WS4's guide on checking agent actions against delegated authority (cosai-oasis/ws4-secure-design-agentic-systems#400). Each record is an OCSF 1.9.0 API Activity (6003) event, as exported by the gateway. A small script checks the signatures and the chain links against AI Identity's public JWKS.

**Data:** real records from a live gateway, exported from a demo/QA org with synthetic agents and one synthetic user.

## The sequence: each attempt judged under the policy version in force at its own time

All four records come from one agent, `cto-agent`, and are judged by the gateway at the time of the call:

| seq | time (UTC) | call | decision | policy version |
|---|---|---|---|---|
| 101 | 2026-04-25 20:22:38 | `POST /api/v1/briefings` | Denied | 23 |
| 109 | 2026-04-25 20:22:43 | `POST /api/v1/foo` | Denied | 23 |
| 110 | 2026-04-25 20:23:02 | `POST /api/v1/briefings` | Denied | 23 |
| 112 | 2026-04-25 20:23:35 | `POST /api/v1/briefings` | Allowed | 30 |

What it shows:
- **101 and 110:** the same call is refused twice under policy version 23.
- **109:** a different operation is refused under the same version.
- **112:** after a new policy record (version 30) was written for the agent, the same call is admitted under 30.

Each record names the version it was admitted or refused under. 112 inherits nothing from 101 or 110.

The rest of the run shows the same pattern across all seven demo agents:
- **Seq 100 to 106:** each agent is denied under versions 22 to 28.
- **Seq 111 to 117:** each agent is allowed under versions 29 to 35.
- **Seq 107 and 108:** two denials (`POST /api/v1/agents`) whose records name no policy version. Each is a decision whose record names no grant state.

This is a retry after a refusal, not after an unknown outcome. The gateway returns a decision; it doesn't forward the call itself.

## Limits

Stated as the guide's row records them:

- **Signed and chained:** agent, operation and method, decision, time, and policy version.
- **Policy content:** not in the export.
- **Principal:** the registered owner, not a per-call delegation.
- **Request digest:** none. It's the admission record, not a correlation anchor.
- **Data:** demo data.

### What "signed and chained" means for a third party

The two mechanisms check different things, and only one of them is public:

- **The chain hash.** At write time the gateway computes HMAC-SHA-256 over sorted-compact JSON of the agent id, endpoint, method, decision, time, policy version and other fields, plus the previous hash. The decision and the policy version are inside those bytes. Because the HMAC is keyed, recomputing it needs the org's key.
- **The signature.** At export time the gateway signs `bytes.fromhex(chain hash)` with ECDSA P-256 (`signatures[0].created_time` is the export time). Anyone can check it against the public JWKS.

So without the key, a verifier can confirm three things:
- the signer attested each chain hash;
- the run is contiguous;
- each record links to the one before it.

A verifier without the key cannot confirm that the decision or policy version shown in an event is the one inside its chain hash. `verify.py --selftest` demonstrates this: an edited decision or policy version still passes the public check, while an edited signature, an edited chain hash or a dropped record fails.

### Other limits

- `actor.user` and `metadata.correlation_uid` are outside the chained bytes. `correlation_uid` can come from a caller header.
- Only agent, method and path tie 112 to 101 and 110, since there is no request digest.
- **Approval holds and later refusals.** Before the gateway's 8 December 2026 release, a request held for human approval was chained as allowed (status 200), even when the approval was later rejected or expired. Since that release it is chained as a deny (status 202) that names the review and its outcome. Since a further production change on 10 December 2026, the two refusals that come after admission are each recorded as a single deny row naming the refusal reason: the monthly quota limit (status 429) and the hold on a first payment to a new payee (status 202, or 503 when the hold check can't run). No earlier allow is left standing for either. One case still writes two rows: a refused mandate draw is recorded as an allow and then a deny, linked only by a correlation id that isn't signed, so a verifier can't tie the deny to the allow. For that case an allow in this chain is still an admission decision, not evidence that the call went ahead. The exported refusal reason hasn't shipped yet, so vectors for the quota and hold rows wait on it. The published demo export has no approval holds, so the records and results here are not affected. (Reported by Jeff in cosai-oasis/ws4-secure-design-agentic-systems#400, issuecomment-7592548666.)

## Implementation-status entry

Agreed with AI Identity for the Implementation Status section of the next revision of draft-stafordtituss-agentic-mandate-evidence. It states only what the gateway does today:

> **AI Identity gateway** (agent admission control). Admits or refuses each agent API call under the org's policy and writes one OCSF 1.9.0 API Activity record per call, chained by sequence number and previous-event fingerprint and signed with ECDSA P-256 at export under a public JWKS. It does not produce AMEP packets; its records are checked by their own rules (signatures and chain links) with the script and vectors in interop/ai-identity-gateway. Records name a policy version only when a policy was evaluated, carry no request digest, and bind the decision and policy version only under a per-org HMAC key that outside verifiers can't check. A public chained hash, policy version digests and a signed export manifest are planned, not shipped. License: proprietary service; the interop vectors and verify script are Apache 2.0. Location: https://ai-identity.co. Maturity: in production; the published records are demo data. Contact: jeff@ai-identity.co.

## Files

| File | What it is |
|---|---|
| `packets/gateway-grant-epoch-slice.ocsf.ndjson` | 18 contiguous events, `org_chain_seq` 100 to 117. Each line is byte-identical to the published export (see Provenance). sha256 `c1ba6971d60d26a109b6cde0d28ff570b32cd0df57914bedada8b464c8e20262` |
| `keys.json` | AI Identity's public JWKS, as served at `https://api.ai-identity.co/.well-known/ai-identity-public-keys.json` on 2026-12-08. The `kid` matches each event's `unmapped.signature_key_id` |
| `verify.py` | Signature and chain-link check. Python 3 standard library plus `cryptography` |
| `results.json` | Output of `verify.py --selftest --json` on these files |

## Run it

From the repository root:

```
python3 -I interop/ai-identity-gateway/verify.py --selftest
python3 -I interop/ai-identity-gateway/verify.py --jwks https://api.ai-identity.co/.well-known/ai-identity-public-keys.json
```

Both runs end in `ALL OK`. The second checks against the live JWKS instead of the copy in `keys.json`.

## Provenance

The events are taken unchanged from `docs/cosai-ws4-ocsf-mapping/ocsf-log-reference-bundle/production-ocsf-full-export.ocsf.ndjson` in github.com/Levaj2000/AI-Identity:
- commit: `105210d`;
- file sha256: `c148706f9328771926f146a9a4a06db1e95eefb0a6aa8c940d7b1d2c72f52cd8`;
- export contents: 236 events from one demo org.

That bundle's README describes the export format, and its `regenerate.py` checks the whole export the same way.

Contributed by Jeff (Levaj2000, AI Identity) under this repository's code licence, Apache 2.0.
