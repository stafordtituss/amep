# Required capabilities and conformance levels

Expected results first, for suite v0.3.61. `expected.json` has every case, with today's reading from both reference packages on `main` at b8a4c7b, and the expected reading. No spec or verifier change is in this commit.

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

Thanks to Sokos Lee for X06, and to Brennan Zambo, whose rerun is the reason for levels.
