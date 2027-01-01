# Translation rules: ADAE cases to AMEP packets

Rules T1 to T11 and R1 were written, with [`expected.json`](expected.json), before any packet was generated or any AMEP verifier was run. T12 was added after the first run (see T12). ADAE doesn't emit AMEP packets, so an adapter (`adapter.py`) builds one AMEP packet per case from the case's published input. The rules are listed so anyone can check them, as the ADAE-side reading did for its adapter on [cosai-oasis/ws4-secure-design-agentic-systems#410](https://github.com/cosai-oasis/ws4-secure-design-agentic-systems/issues/410).

Source: [danielcarredano/ADAE](https://github.com/danielcarredano/ADAE) at `25b2abe82653c729d410923aba31396ae247e5e2574c3997805d1ae4c77e8c83`. AMEP: `spec/amep-v0.2.md` in this repository, AMEP 0.3 packets (`"amep_version": "0.3"`).

## Which cases

Every case in `conformance/` and `interop/go/testdata/` that tests delegation or revocation:

| File | Cases | What ADAE decides |
|---|---|---|
| `conformance/delegation-v1.json` | 10 | allow or deny a call under a three-hop chain |
| `conformance/revocation-v1.json` | 6 | allow or deny a call after revocations cascade over a parent graph |
| `conformance/vectors/delegation.json` | 16 | whether a chain is valid for a call |
| `conformance/vectors/attenuation.json` | 9 | whether every hop narrows |
| `conformance/vectors/revocation.json` | 8 | whether a revocation request is authorized |
| `interop/go/testdata/revocation_request_v1.json` | 22 | the same, from the Go profile |
| `interop/go/testdata/revocation_event_v1.json` | 33 | whether a signed revocation event is accepted |
| `interop/go/testdata/revocation_freshness_v1.json` | 35 | consumer acknowledgements and watermark freshness |
| `interop/go/testdata/revocation_epoch_chain_v1.json` | 16 | integrity of an exported epoch history |

That's 155 cases. `interop/go/testdata/three-hop-valid-request.json` is an example input with no stated decision, so it isn't counted. The other files in `conformance/vectors/` (binding, checkpoints, liability, receipts) test other properties and aren't part of this reading. The Go testdata for requests, events and epoch chains gives no titles, so the titles come from ADAE's own manifests in `src/adae_conformance/` at the same commit.

## Decisions

As on the ADAE side, in reverse: AMEP `preserved` is allow; `violated` and `unresolved` are deny.

**R1. Revocation records.** A revocation request or event is accepted or rejected, which is a decision about the revocation, not about a call. Each one is read through a **probe call**: a call under the revoked chain at the case's `now`. ADAE **accept** means the revocation takes effect, so the probe is **deny**. ADAE **reject** means it doesn't, so the probe is **allow**. This rule is my choice, and it shapes every divergence in the revocation group, as rule 3 on the ADAE side shaped that reading's first divergent group. One effect of it: AMEP sees the rejected record in the packet. ADAE refuses such a record at intake, so its enforcement point never sees it.

**No AMEP input.** A case gets no AMEP reading when what it turns on has no AMEP counterpart: tenants, workloads, principals or keys as revocation subjects, JWS headers, JTIs, a request's or event's own lifetime, a relying party's expected issuer name or chain-length cap, consumer acknowledgements, database watermarks and epoch snapshots. These are listed one by one in `expected.json`, each with its reason. They aren't scored.

## Delegation chains (T1 to T7)

**T1. Hops.** Hop 0 becomes a mandate: `principal` and `issuer` are the hop's `issuer`, and `subject_agent` is its `delegatee`. Each later hop becomes a delegation with `delegate` set to its `delegatee`. Its `parent` is the hop whose envelope digest (ADAE's `delegation_digest`: SHA-256 of the JCS of the whole envelope) equals its `parent_digest`. If no hop in the case has that digest, `parent` is `adae-digest:<hex>`, which names nothing in the packet. Object ids are the ADAE `id`s.

**T2. Claims.**
- `actions`: `payment:read` becomes `payment.read` (AMEP actions are `<namespace>.<verb>`, spec 6.1).
- `resources` are copied unchanged. ADAE matches them exactly, and AMEP treats a trailing `*` as a prefix (spec 6.3).
- `audience` becomes `audiences`.
- `not_before` becomes `nbf`.
- `expires_at` becomes `exp` set 1 ms earlier, because ADAE's window excludes `expires_at` (spec 7.4).
- `depth` is `max_hops − hop`: the inverse of rule 4 on the ADAE side, which set `max_hops` at hop i to i plus the AMEP depth.
- `ceiling` is `financial` on every node, because ADAE has no effect class.
- `max_spend_minor` and `currency` become `limits: [{"unit": "iso4217:<currency>", "per_call": <minor / 100>}]`. ADAE's spend ceiling is cumulative, and AMEP's `per_call` is per call. The encoding keeps the comparison between hops (spec 7.1 rule 10), which is what the cases test, but not the cumulative meaning.
- `max_calls` has no counterpart. AMEP doesn't count calls per grant.

All times are RFC 3339 strings.

**T3. Keys.** Each ADAE Ed25519 key becomes an AMEP **test** key, derived from its public key (seed = SHA-256 of `adae-cross-reading/1:` and the key's `x`), so two ADAE key ids with the same public key share one AMEP key, as they do in ADAE. The key set holds:
- the case's trusted root keys, with role `issuer`;
- every `delegatee_signing_key` in the chain, with roles `issuer` and `host`.

Each key's `controller` and `operator` is its principal: the root issuer for a root key, and the hop's `delegatee` for a delegated key. A delegated JWK that isn't an Ed25519 `OKP` key enters the key set with `alg` set to its `kty`, which AMEP can't verify with.

**T4. Signatures.** A hop's `proof.kid` is its `issuer_key_id`. The proof is made with the AMEP key of whichever ADAE key in the case actually verifies the hop's envelope. If none does, the proof is a valid signature with one byte flipped, so it fails under the key it names.

**T5. Everything else in the payload.** A payload member ADAE defines but AMEP has no field for (`version`, `root_id`, `hop`, `max_calls`, `delegatee_signing_key`, …) is kept only in `x-adae`, which carries the whole ADAE envelope unchanged. AMEP ignores `x-` members (spec 5.2), but the packet is still parsed strictly, so an integer outside the I-JSON range anywhere is still malformed (spec 12.1). A payload member that ADAE itself doesn't define is copied onto the AMEP object under its own name.

**T6. The call.** The request (`required_action` or `action`, `required_resource` or `resource`, `expected_audience` or `audience`, at `now`) becomes:
- an invocation under the last hop, by that hop's delegatee (`actor`), signed by the delegatee's key, at `now`;
- a `curated` interpretation;
- a receipt from `service:payments-api` (its own key, role `observer`, operator `service:payments-api`, assurance L3) recording the same action, resource and audience, executed at `now`.

`payment.read` is declared `read`. `payment.create` is declared `financial` and moves `0.01` in the last hop's currency.

**T7. Relying-party inputs.** `trusted_root_keys` is the key set (T3). `expected_root_issuer`, `max_chain_length` and `tenant_id` have no AMEP counterpart. A case that turns on one of them has no AMEP input.

## Revocations (T8 to T10), test keys (T11) and clocks (T12)

**T8. Requests and events on a chain.** A request or event whose subject is a delegation becomes an AMEP revocation:
- `target` is the chain node whose envelope digest is the `subject_digest`; if there is none, the digest string itself;
- `t` is `effective_at`;
- `reason` is `reason_code`.

`proof.kid` is the JWS header's `kid`, and `proof.alg` is `Ed25519` for `EdDSA`, otherwise the header's `alg`. The proof is made with the key that actually signed the JWS. It is invalid if no key in the case verifies it, or if the JWS signature is missing or the wrong length. Claimed `iss`, `aud`, `tenant_id`, `jti`, `iat`, `exp` and `scope_chain_digest` have no counterpart, and the probe call (R1) is the call of T6 under the chain's last hop.

**T9. Revocation events.** The event suite publishes mutation names, not fixed inputs: ADAE generates each input at run time with fresh keys. Its packets are built from the generator's fixture (`src/adae_conformance/revocation_event_v1.py`):
- a mandate and a delegation, which is the event's subject;
- the tenant revocation authority `urn:example:revocation-authority`, whose key `revocation-authority-1` the relying party names in `lifecycle.by` for the delegation's signing key (spec 5.12.5 item 3);
- `effective_at` 1 s before `now`, and the probe call at `now`.

Each mutation is applied to the AMEP revocation where it has a counterpart: a flipped signature byte, another key, an unknown kid, `alg` HS256, a 1-byte signature, another subject, a later `effective_at`, a malformed subject digest, a malformed reason, a duplicate member in the packet text, an `x-` member.

**T10. The cascade profile.** `conformance/revocation-v1.json` gives a parent graph of digests, not grants. Each digest becomes a minimal grant that permits the probe call: a mandate if it has no parent, otherwise a delegation of its parent. Each grant is signed by its own key, and the issuer key in `dependency_index` signs the grants that depend on it. The grants carry no `issued_at`, because the profile gives none.
- A revocation of an `issuer_key` becomes `revoked_at` on that key in the key set (spec 12.4): the relying party's own key status.
- A revocation of a `delegation` becomes an AMEP revocation signed by the revocation authority, which the key set names in `lifecycle.by` for the grant's signer.
- The probe call is under `target`, at `now_epoch`, and so is its receipt.

**T11. Test keys.** All keys are deterministic test keys. They protect nothing and must not be reused.

**T12. One clock** *(added after the first run)*. ADAE's cases are judged on one frozen, verifier-controlled clock, so every key in the key set declares `clock_skew: 0` (spec 5.12.2). T1 to T11 left the clock bound out. In the first run, AMEP therefore applied its default bound between different operators' clocks and wouldn't order any two times from different keys. That made 25 of 57 packets `unresolved`, need `ordering`. That run is kept in `results-first-run.json`. This rule was added after it, and `expected.json` was not changed.
