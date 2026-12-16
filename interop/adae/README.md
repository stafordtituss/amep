# ADAE's delegation and revocation cases, read through AMEP

This is the reverse cross-reading offered on [cosai-oasis/ws4-secure-design-agentic-systems#410](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/410). Daniel Carredano read AMEP's 27 delegation-continuity vectors through ADAE. This folder reads ADAE's published delegation and revocation cases ([danielcarredano/ADAE](https://github.com/danielcarredano/ADAE) at `25b2abe`) through AMEP.

**Scope.** This is one run, by the AMEP author, through an adapter the AMEP author wrote. It is not an independent check. The two AMEP reference verifiers are by the same author.

## How it was done

1. [`expected.json`](expected.json) and [`TRANSLATION.md`](TRANSLATION.md) were committed first, before any packet was generated or any verifier was run. For each of the 155 cases, `expected.json` gives the AMEP outcome expected from the case and the spec, or no AMEP input when what the case turns on has no AMEP counterpart. It hasn't been edited since.
2. [`adapter.py`](adapter.py) turns each case with an AMEP reading into a signed AMEP packet and its key set ([`packets/`](packets)), following the rules in `TRANSLATION.md`.
3. [`run.py`](run.py) runs the Python reference verifier (`packages/python`). It also runs [`run.mjs`](run.mjs), the JavaScript one (`packages/js`), and compares the two field by field: outcome, invariant, gaps, blame, ignored records. The results are in [`results.json`](results.json).

ADAE's decisions are binary, so they map as on the ADAE side, in reverse: `preserved` is allow, and `violated` or `unresolved` is deny. A revocation request or event is accepted or rejected, which is a decision about the revocation, not a call, so each is read through a probe call after it (rule R1).

**One adapter change after the first run.** The first run (kept in [`results-first-run.json`](results-first-run.json)) left every key without a clock bound. AMEP then applied its default bound between different operators' clocks (spec 5.12.2) and wouldn't order times from different keys. 25 of 57 packets came out `unresolved`, need `ordering`. ADAE judges every case on one frozen, verifier-controlled clock, so rule T12 now declares `clock_skew: 0` on every key. That's the only change. `expected.json` is unchanged, and `TRANSLATION.md` changed only to add T12 and correct two headings.

## Results

**Both verifiers agree on all 57 packets, in every compared field.** AMEP's outcome and invariant match `expected.json` on 56 of 57; the one that didn't is `hop-gap` (below).

| Result | Count |
|---|---|
| Agree | 43 |
| Diverge | 14 |
| No AMEP input | 98 |

**Agree (43).**
- `delegation-v1` (8): all except `wrong-issuer` and `depth-ceiling`, which have no AMEP input.
- `revocation-v1` (4): `descendant-of-revoked-key`, `unrelated-root`, `revoked-child-parent-clear`, `dispatched-before-received-after-effective`.
- `vectors/delegation` (12): `three-hop`, `bad-signature`, `payload-tamper`, `expired-hop`, `not-yet-valid`, `kid-confusion`, `wrong-signer`, `alg-confusion-key-type`, `splice`, `huge-integer`, `untrusted-root`, `audience-not-delegated`.
- `vectors/attenuation` (8): all except `call-ceiling-inflation-hop-2`.
- `vectors/revocation` (2): `subtree-delegation`, `ancestor`.
- Go requests (4): `REQ-004`, `REQ-007`, `REQ-014`, `REQ-015`.
- Go events (5): `REV-001`, `REV-011`, `REV-014`, `REV-024`, `REV-032`.

Three of these agree on the decision for a different reason:
- `descendant-of-revoked-key` and `dispatched-before-received-after-effective` are denied by both. ADAE cascades the issuer key's revocation to its descendants. AMEP doesn't treat a key's revocation as revoking what it signed earlier. It finds that nothing shows the grant was signed before the key was revoked: `unresolved` (I7), need `proof_of_existence` (spec 12.4.1).
- `currency-change-hop-2`: ADAE rejects the delegation. AMEP accepts a limit in a new unit as an added limit, and refuses the payment instead (`violated`, I2, spec 7.6 rule 2).

**Diverge (14), and whose rule decides each.**

| Case | ADAE | AMEP | Whose rule decides it |
|---|---|---|---|
| `REV-002` forged signature, `REV-003` other key, `REV-004` HS256, `REV-006` unknown kid, `REV-019` short signature | reject the event, so the probe is allowed | `unresolved` (I7), need `revocation_signature` | **AMEP's.** A revocation that doesn't verify can neither be trusted nor safely ignored (spec 5.12 rule 2). ADAE drops it at intake, so its enforcement point never sees it. AMEP reads a packet in which it is present. |
| `REV-030` duplicate member | reject | `unresolved` (I7), need `well_formed_packet` | **AMEP's.** A duplicate member makes the whole packet malformed (spec 12.1). |
| `impersonated-revoker`, `REQ-009` | reject: the request claims `iss` agent:a but agent:b's key signed it | `violated` (I6) | **AMEP's.** AMEP revocations have no claimed issuer. AMEP reads the signer, agent:b, which signed hop 2 and so has standing to revoke it (spec 5.12.5). ADAE's check that the claimed issuer matches the key has no AMEP counterpart. |
| `REQ-016`, `REV-025` malformed reason code | reject | `violated` (I6) | **ADAE's.** ADAE validates the reason code. AMEP's `reason` is free text. |
| `self-delegation` | invalid | `preserved` | **ADAE's.** AMEP has no rule against a hop to oneself. Such a hop narrows and grants nothing new, so AMEP finds nothing broken. |
| `unknown-field` | invalid | `preserved` | **AMEP's.** An unknown member without the `x-` prefix gets a warning and must not change the outcome (spec 5.2). ADAE's schema is closed. |
| `hop-gap` | invalid | `preserved`; expected `unresolved` (I7) | **ADAE's, and it shows an AMEP bug.** Depth is imported as `max_hops − hop`, so hop 2, claiming hop 3, gets depth −1. The spec types `depth` as an unsigned integer (5.3), but neither AMEP verifier checks that. They check only that a child's depth is below its parent's, and that depth 0 isn't delegated. A hop at −1 could then keep delegating with −2, −3, and so on, past the depth-0 stop. Both verifiers need fixing. |
| `dispatched-and-received-before-effective` | allow: received at 9, before the key's revocation at 10 | `unresolved` (I7), need `proof_of_existence` | **AMEP's.** The grant's signing key has since been revoked, and the cascade input gives no time for the grant, so AMEP can't show it was signed before 10 (spec 12.4.1). ADAE judges only the receipt time. |

**No AMEP input (98).** Each is listed in `expected.json` with its reason. In short:
- tenants, workloads, principals and keys as revocation subjects;
- JWS headers, JTIs, and a request's or event's own lifetime;
- a relying party's expected root issuer and chain-length cap;
- ADAE's `max_calls`;
- JWK hygiene inside a grant;
- all 35 consumer-acknowledgement and freshness cases, and all 16 epoch-chain cases.

## Rerun

From the repository root:

```
python3 -I interop/adae/adapter.py PATH-TO-ADAE-CHECKOUT-AT-25b2abe
python3 -I interop/adae/run.py
```

`adapter.py` refuses a checkout at any other commit. The keys are deterministic test keys derived from public labels. They protect nothing and must not be reused.
