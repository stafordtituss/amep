# Agent Receipts' grounded-tier corpus, read by AMEP

[Agent Receipts](https://github.com/agent-receipts/obsigna) spec 0.7.0 §7.9 checks a high- or critical-risk receipt against the grant it cites. It checks that the grant resolves, that its subject is the receipt's principal, that it was valid at the action's time, and that it covers the receipt's scopes. The maintainers built a corpus of 83 cases for it (`cross-sdk-tests/grounded_tier_vectors.json`, [#1231](https://github.com/agent-receipts/obsigna/pull/1231)). Each case is a receipt, the grant a resolver returned, and the expected outcome. AMEP's timing rules are cited as prior art in their ADR-0041.

This is AMEP's reading of that corpus, on the terms of [#1204](https://github.com/agent-receipts/obsigna/issues/1204): the maintainers review it against their spec. The corpus is pinned at `617c22c` (file SHA-256 `7deb2690…`).

    node interop/agent-receipts/grounded-tier/run.mjs grounded_tier_vectors.json --json results.json

## The mapping (AMEP's, not Agent Receipts')

| Agent Receipts | AMEP |
|---|---|
| the verifier's `clock_skew_ms` | `clock_skew` on the receipt signer's key, in seconds (5.12.3) |
| the resolved grant | a mandate signed by the authorization server: principal = `subject`, actions = `scopes`, resources `*`, `nbf` = `valid_from`, `exp` = `expires_at` (none: no expiry) |
| `revocation: revoked` with `revoked_at` | a signed revocation at that time |
| `revocation: unknown`, or `revoked` with no time | a mandate whose revocation status must be checked, with no status in the packet |
| a resolution failure, or no `grant_ref` | no mandate |
| the receipt | one invocation and effect per claimed scope, at `action.timestamp` |

The outcomes compared:

| Agent Receipts | AMEP |
|---|---|
| grounded | `preserved` |
| `GRANT_NOT_VALID_AT_ACTION_TIME`, `GRANT_SCOPE_EXCEEDED` | `violated` |
| `GRANT_VALIDITY_UNRESOLVED`, `UNGROUNDED_PRINCIPAL` | `unresolved` |

## Results

- **57 of 83 cases give the same class of answer.** It was 51 at first. The three precedence cases agree since #68, and three of the four clock-skew cases since #67.
- **6 cases are outside AMEP's model:**
  - the risk tier (2);
  - a verifier option (1);
  - the receipt's claimed principal (3), which AMEP has no member for.
- **Both AMEP reference verifiers agree on all 83.**
- **Two differences led to AMEP fixes:**
  - **a bug:** the JavaScript verifier read `2026-02-30` and hour `24` as real times, which the Python verifier refused (stafordtituss/amep#64);
  - **a precedence rule:** a violation now outranks a missing revocation status (stafordtituss/amep#68);
  - **clock skew at the window:** a time within the clocks' skew of `nbf` or `exp` is `unresolved` (stafordtituss/amep#67). The verifier's `clock_skew_ms` maps to `clock_skew` on the receipt signer's key.

  The counts above are with all three.

| Difference | Cases | Where it lies |
|---|---|---|
| A malformed grant: Agent Receipts rejects it (`UNGROUNDED_PRINCIPAL`); AMEP reads the grant as given | 11 | Agent Receipts' resolver contract (§7.9.1) has rules AMEP leaves to the issuer |
| Time reading: lowercase `t`/`z`, or more than 3 fraction digits | 4 | AMEP's narrower RFC 3339 (5.1.1), by design. Agent Receipts floors to the millisecond |
| The expiry instant | 3 | AMEP's `exp` is the last valid instant; Agent Receipts' window `[valid_from, expires_at)` excludes it. A convention: each is stated in its spec |
| Scope wildcards | 1 | In AMEP's mapping a trailing `*` matches any suffix; Agent Receipts compares scopes as exact strings. A mapping limit |
| No claimed scope | 1 | AMEP has no call to judge |

Every case, its packet, and both outcomes are in `results.json`.
