# Agent Passport System: a Mode B run of two chain families

This folder holds a run of two families from the Agent Passport System conformance corpus ([Agent-Authority-Conformance/aps-conformance-suite](https://github.com/Agent-Authority-Conformance/aps-conformance-suite), an LF Decentralized Trust lab). The run uses AMEP's own code. In the corpus's terms (its `docs/RUN-REPORT.md`) it is **Mode B, author-produced**. It runs none of the corpus's code and none of the APS SDKs; it reads the corpus's JSON only.

**Result:**
- **Bytes:** every `AuthorityDelegationV1` in both families matches. The run recomputes each `delegation_id` and Ed25519 signature from draft-pidlisnyi-aps-04, Section 4.1 alone.
- **Outcomes:** AMEP's verdict on the same chain agrees with the case's expected state in all 18 cases.
- **Location of the failing member:** 12 cases match. In 4 cases AMEP doesn't report the location (see "What differs" below).
- **Python verifier:** AMEP's Python verifier agrees with its JavaScript verifier on all 18 packets.

## What was run

| family | cases | what it tests (draft -04) |
|---|---|---|
| `ancestor-revocation-chain` | 4 | Section 4.3: revocation state for every chain member; a revoked root or middle delegation invalidates a deeper leaf |
| `revocation-resolution-forward-compat` | 14 | Section 4.3: a resolver answer outside `active` / `revoked` (a future value, a wrong type, no answer) is indeterminate, never active |

Corpus pin `d9ede5728314b026f1aa0449fd2c84a8fcbe2aae`. Inputs, by SHA-256:

| file | sha256 |
|---|---|
| `fixtures/ancestor-revocation-chain/chain.json` | `78e88bb2db7663924e3713c3953f671d040b2fffb55177d194a697c6c1d41b9a` |
| `fixtures/ancestor-revocation-chain/vectors.json` | `d89d057d2c8eca9b61b04fab7995e0ff0426393c174b8fc81c831fcd305c20cb` |
| `fixtures/revocation-resolution-forward-compat/chain.json` | `75a7ef429974629c1445d2e62000482a12b383a3041098f08a1a437652285c89` |
| `fixtures/revocation-resolution-forward-compat/vectors.json` | `8c8d378662758c0846e4c8f70e2b7c38b762a2ed71688c453c0e22cfcd74bb24` |

## The two layers

**1. Bytes.** For each delegation, the run computes the following and compares both values with the published record:
- `delegation_id = "sha256:" || hex(SHA-256("APS-AUTHORITY-DELEGATION-ID-V1" || 0x00 || JCS(record without delegation_id and signature)))`;
- the Ed25519 signature over `"APS-AUTHORITY-DELEGATION-SIGNATURE-V1" || 0x00 || JCS(record without signature)`, checked under the key the fixture publishes for its `verification_method`.

JCS is AMEP's RFC 8785 implementation, and Ed25519 is Node.js's.

**2. Verdict.** The same chain is evaluated as AMEP evidence:
- **Chain:** the root becomes a mandate, and each later member a delegation. Scope grants become actions, and the `time` facet becomes `nbf`/`exp`.
- **Status sources:** every member names a status source.
- **Resolver answers:** each becomes a signed status at the fixture's `now`. `active` becomes a status, and `revoked` becomes a status with `revoked_at`. Any other answer, or none, gives no status, since Section 4.3 recognizes only those two strings.
- **The action:** the fixtures carry none, because they test chain verification alone. The adapter supplies one: the leaf acting within its grant at `now`.
- **Comparison:** `valid` maps to `preserved`, `invalid` to `violated`, and `indeterminate` to `unresolved`. The member at `failure_index` is compared with the member AMEP names.

**What the adapter decides.** AMEP holds none of APS's keys as AMEP keys. So the adapter carries each record over under its own import key, keeping the APS `delegation_id` in `x-aps`. It also places the import key and the call on one operator's clock, the enforcement boundary's. In APS one boundary queries the resolver and dispatches the action (Sections 2.5 and 4.3). The effect is recorded by an observer of another operator, as AMEP requires for a write the agent's side doesn't vouch for (I10).

An earlier draft of this adapter put the status on a separate operator's clock. AMEP then answered `unresolved` (I6) for every revoked case: a revocation and an action at the same instant on two operators' clocks are not ordered (AMEP Section 5.12.2). That was the adapter's modelling error, not a difference between the two specifications.

## What differs

**Location, 4 cases** (`AAC-02` to `AAC-04`, `C19-02`): APS reports the revoked member's index. AMEP's `violated` (I6) result says "ancestor revoked" but doesn't name the member, so the location is "not reported". This is a gap in what AMEP reports, not a disagreement about the outcome. It is to be fixed in AMEP by naming the revoked member in the result.

Where several members are unestablished, both name the lowest index. That covers the `indeterminate` cases, where AMEP names the member in its `revocation_status` gap. Draft -04 requires the lowest index within a phase. AMEP's rule for which gap it reports first is not stated in its specification, so the 12 matches are observed behaviour, not a shared rule.

**No suspected defective vectors.**

## Classification

`chain bytes / delegation_id and signature; Staford Titus Selvaraj (stafordtituss); Mode B; author-produced; AMEP's RFC 8785 canonicalizer and Node.js Ed25519, driven by interop/aps/run.mjs`

`chain verdict / state per case; Staford Titus Selvaraj (stafordtituss); Mode B; author-produced; AMEP's JavaScript verifier (packages/js), with its Python verifier agreeing`

**Why author-produced:** the runner wrote the adapter and the AMEP implementation that supplies the recomputation. Under the corpus's definition (`CONTRIBUTING.md`), that makes the record author-produced. The runner has no part in APS, its SDKs or these vectors.

## Re-run

```
git clone https://github.com/Agent-Authority-Conformance/aps-conformance-suite /tmp/aps
git -C /tmp/aps checkout d9ede5728314b026f1aa0449fd2c84a8fcbe2aae
node interop/aps/run.mjs /tmp/aps
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/aps/packets/AAC-04-middle-delegation-revoked.json --keys interop/aps/keys.json --json
```

The run writes `keys.json`, `results.json` and `packets/` beside this file. Two runs print byte-identical output.

**Environment:** Node.js 26.13.1 and Python 3.11.8, macOS 15 (Darwin 24.6.0).

## Not yet run

These families come next, each with its own adapter:
- `chain-selection-no-union` (L5, independent chains not combined);
- `key-rotation-historical`: since run. The record is in the suite repository, at `interop/amep-aps-key-rotation-a282797/` (Agent-Authority-Conformance/aps-conformance-suite#277). It led to suite v0.3.22 (#125, #126);
- `approval-single-use` and `approval-authority-expiry` (single-use approvals bound to an action);
- `lifecycle-outside-the-chain-standing`, against AMEP's root standing, Section 5.12.4.
