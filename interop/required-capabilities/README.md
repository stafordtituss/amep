# Required capabilities and conformance levels

Expected results first, for suite v0.3.61. **Implemented in suite v0.3.61** (spec 15.1.1, 16.1, 19.12 and 10.8): both packages return the expected reading for every case, and the vectors are in the core suite (`requires--*`). The Today column is the reading from before, from both reference packages on `main` at b8a4c7b, and again at 92fdaa6 (after #277), where it is the same for all 18. `expected.json` has every case.

## Gap 1: a guarantee an older verifier loses without saying so

AMEP adds rules as claim members so that an older verifier fails closed: in an AMEP 0.3 packet, a claim member it doesn't know is `unresolved` (I7), need `verifier_support` (spec 16). Sokos Lee's point on #238, and case X06 of #279, is that this holds only in AMEP 0.3 packets. In an unversioned packet the same verifier ignores the member and says `preserved`. And a rule that isn't a claim member at all (a member of an approval, a receipt, a key set or the verifier state) has no fail-closed path in any packet.

So the packet should be able to say which verifier capabilities its reading needs, the way `crit` works in JOSE:

- **R1.** A packet MAY carry `requires`, a non-empty array of distinct capability names (`name/major`, for example `approval_args/1`). A grant MAY carry the same list signed, in `claims.requires`, so an assembler that drops the packet's list can't drop the grant's. The packet requires the union.
- **R2.** A verifier that doesn't implement every required capability gives no verdict for the packet: every result is `unresolved` (I7), one gap per missing capability, need `verifier_support`, `ref` the capability, `cause` `capability_missing`. Not `preserved`, and not `violated` either, because a capability it doesn't implement could change what a violation means. Its state is left as it came in.
- **R3.** A `requires` that isn't a non-empty array of distinct well-formed names is a malformed packet.
- **R4.** An unversioned packet that carries `requires` is versioned-strict: an unknown claim member fails closed there too. That closes X06 for every verifier from this version on, and doesn't need a producer still on v0.2 signatures to re-sign as 0.3.
- **R5.** Every verdict record names the capabilities its verifier implements, so a relying party can check afterwards whether a `preserved` came from a verifier that implemented what the packet uses.

The signed form is also the bridge to verifiers already deployed. `claims.requires` is a claim member they don't know, so in an AMEP 0.3 packet they already refuse it (R11, R12 today). In an unversioned packet they ignore it (R13 today), which is why a producer that needs older verifiers to fail closed declares 0.3. Nothing can make an already-deployed verifier read an unversioned packet differently.

## Gap 2: partial conformance reads as failure

Brennan Zambo's rerun of his independent verifier, zambo-amep-verify 0.2.0, against suite v0.3.42 agreed on 603 of 927 vectors. Most misses are rules added after the suite v0.3.12 his build implements, but "65%" can't say that.

- **R6.** Every core vector is tagged with the capabilities it needs, computed by the generator from the members it carries, and committed in `vectors/capabilities.json` with a level manifest. `core/1` is suite v0.3.12 as it was (the vectors still in the suite with the same packet and expected result); each rule added since that is engaged by a member gets its own capability; a later vector that engages none of them is `core/2`. A claim reads like "100% of `core-0.3.12` + `approval_order/1`", and `check-suite --report-capabilities` gives per-capability pass rates.
- **L1.** The released 0.3.5 package (suite v0.3.12, the text Brennan's 0.2.0 was built from), run unchanged on suite v0.3.61, passes 100% of `core-0.3.12`.
- **L2.** Brennan's per-vector results aren't in this repository as data, so his numbers aren't recomputed here. `tools/conformance_levels.py --results` reads any implementation's per-vector results.

**R7.** No existing vector changes outcome, invariant, blame, gap or reason.

## Cases

| Case | What | Today | Expected |
|---|---|---|---|
| R01 | requires `approval_args/1` | preserved | preserved |
| R02 | requires `example_future/1` | preserved | unresolved (I7), `verifier_support`, `example_future/1` |
| R03 | requires `example_future/1`, and the receipt shows a path retarget | violated (I2), server | unresolved (I7), `verifier_support`, `example_future/1` |
| R04 | unversioned, requires `example_future/1` | preserved | unresolved (I7), `verifier_support`, `example_future/1` |
| R05 | unversioned, requires `core/2`, and d-1 carries `max_recipients` (X06's shape) | preserved | unresolved (I7), `verifier_support`, d-1 |
| R06 | unversioned, requires `core/2`, nothing unknown | preserved | preserved |
| R07 | requires is a string | preserved | unresolved (I7), `well_formed_packet` |
| R08 | requires is empty | preserved | unresolved (I7), `well_formed_packet` |
| R09 | requires names `core/2` twice | preserved | unresolved (I7), `well_formed_packet` |
| R10 | requires `approval_args`, no version | preserved | unresolved (I7), `well_formed_packet` |
| R11 | m-1's signed claims require `example_future/1`, the packet's list dropped | unresolved (I7), `verifier_support`, m-1 | unresolved (I7), `verifier_support`, `example_future/1` |
| R12 | d-1's signed claims require `approval_args/1` | unresolved (I7), `verifier_support`, d-1 | preserved |
| R13 | unversioned, d-1's signed claims require `example_future/1` | preserved | unresolved (I7), `verifier_support`, `example_future/1` |
| R14 | requires `x-acme-geofence/1` | preserved | unresolved (I7), `verifier_support`, `x-acme-geofence/1` |
| R15 | requires `com.example.geofence/2` | preserved | unresolved (I7), `verifier_support`, `com.example.geofence/2` |
| R16 | the packet requires `zeta_future/1`, d-1's claims `example_future/1` | unresolved (I7), `verifier_support`, d-1 | unresolved (I7), two gaps, `example_future/1` and `zeta_future/1` |
| R17 | `amep_version` 0.4 and a requires | unresolved (I7), `well_formed_packet` | unresolved (I7), `well_formed_packet` |
| R18 | requires `example_future/1`, with an approval the state would record as used | preserved, ap-1 recorded | unresolved (I7), `verifier_support`, state unchanged |

## Levels on three of our own released builds

Each column is this repository's Python package at a tag, run unchanged on suite v0.3.61 (`python3 -I tools/conformance_levels.py --from-tag TAG`), judged on outcome and deciding invariant, as implementation reports have been. A cell is passed / vectors that need the capability; a vector counts for every capability it needs, so a vector that needs a later capability as well can fail in an earlier one's row.

| Capability | Introduced | 0.3.5 (suite v0.3.12) | tag `suite-v0.3.42` | 0.3.10 (suite v0.3.51) |
|---|---|---|---|---|
| `core/1` | v0.3.12 | 349/349 | 349/349 | 349/349 |
| `core/2` | v0.3.61 | 63/109 | 106/109 | 106/109 |
| `controllers/1` | v0.3.13 | 140/317 | 257/317 | 294/317 |
| `actor_proof/1` | v0.3.13 | 1/5 | 5/5 | 5/5 |
| `resolved_names/1` | v0.3.17 | 5/9 | 9/9 | 9/9 |
| `root_standing/1` | v0.3.18 | 7/18 | 18/18 | 18/18 |
| `approval_spend/1` | v0.3.21 | 20/37 | 35/37 | 35/37 |
| `proof_of_existence/1` | v0.3.22 | 14/39 | 36/39 | 39/39 |
| `revocation_standing/1` | v0.3.23 | 5/15 | 15/15 | 15/15 |
| `revocation_log/1` | v0.3.24 | 12/70 | 62/70 | 62/70 |
| `bound_decisions/1` | v0.3.24 | 16/37 | 34/37 | 34/37 |
| `attested_independence/1` | v0.3.24 | 3/4 | 4/4 | 4/4 |
| `time_evidence/1` | v0.3.25 | 17/41 | 34/41 | 40/41 |
| `effect_closure/1` | v0.3.26 | 6/27 | 27/27 | 27/27 |
| `carried_state/1` | v0.3.26 | 4/24 | 24/24 | 24/24 |
| `closure_window/1` | v0.3.27 | 3/17 | 17/17 | 17/17 |
| `class_floors/1` | v0.3.28 | 0/3 | 3/3 | 3/3 |
| `call_order/1` | v0.3.28 | 3/7 | 6/7 | 6/7 |
| `approval_lifecycle/1` | v0.3.28 | 28/78 | 58/78 | 75/78 |
| `integrity_lineage/1` | v0.3.28 | 3/12 | 12/12 | 12/12 |
| `middle_hop/1` | v0.3.30 | 10/14 | 14/14 | 14/14 |
| `requested_value/1` | v0.3.31 | 22/34 | 34/34 | 34/34 |
| `forwarding/1` | v0.3.32 | 23/43 | 43/43 | 43/43 |
| `named_time_bounds/1` | v0.3.33 | 3/14 | 13/14 | 13/14 |
| `status_source/1` | v0.3.33 | 4/10 | 10/10 | 10/10 |
| `results_received/1` | v0.3.34 | 3/6 | 6/6 | 6/6 |
| `payee_binding/1` | v0.3.34 | 2/10 | 10/10 | 10/10 |
| `retention/1` | v0.3.34 | 1/5 | 5/5 | 5/5 |
| `running_total/1` | v0.3.42 | 5/21 | 21/21 | 21/21 |
| `approval_args/1` | v0.3.48 | 3/9 | 3/9 | 9/9 |
| `approval_order/1` | v0.3.49 | 10/18 | 10/18 | 18/18 |
| `issuance_policy/1` | v0.3.51 | 4/20 | 4/20 | 20/20 |
| `attenuation/1` | v0.3.53 | 4/14 | 4/14 | 4/14 |
| `requires/1` | v0.3.61 | 5/18 | 5/18 | 5/18 |
| level `core-0.3.12` | | **349/349, holds** | 349/349, holds | 349/349, holds |
| level `core-0.3.61` | | 412/458 | 455/458 | 455/458 |
| level `full-0.3.61` | | 644/1065 | 981/1065 | 1018/1065 |

The steps fall where the registry says they should. Each build passes the vectors that need only capabilities introduced by its suite, except where a later correction moved one: the tag `suite-v0.3.42` misses 28 of those 877, and 0.3.10 21 of its 924, all of them corrections made after that build's suite, between v0.3.43 and v0.3.54 (witnessed checkpoints, integral numbers, one id one signer, chain links, late effects, the approval window, a fail-closed deny). And each passes few of the vectors of capabilities introduced after its suite. That's the check that the tags and the introduction versions are right, short of an outside implementation. The three `core/2` misses of the later builds are the exact clock bounds and the late effect of v0.3.54. Under the old reading, the 0.3.5 column is "60.5%".

Brennan's own per-vector results aren't in this repository, so his 603 of 927 isn't recomputed here. Run as `tools/conformance_levels.py --results FILE`, with `{"positive/<slug>": [outcome, invariant], ...}`, it would give the same table for his build.

Thanks to Sokos Lee for X06, and to Brennan Zambo, whose rerun is the reason for levels.
