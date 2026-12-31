# In-car agents: who authorized that payment, update or manoeuvre?

**Synthetic parties, names, VINs, amounts and packages only.** Nothing here comes from a real OEM, payment provider, fleet or regulator, and nothing here makes a vehicle, a system or a process compliant with any regulation or standard. AMEP is an open protocol with two reference verifiers, not an adopted automotive standard.

## The problem

In 2026 in-car assistants started taking actions with side effects. As reported (see the sources and caveats in the research notes this example was built from):

- Li Auto's assistant pays for fuel at the pump and buys cinema tickets by voice, through a payment provider, with a driver confirmation step. This comes from a single Chinese-language report and is **[unverified]** on the OEM's or the provider's own sites.
- NIO's NOMI 4.0 was rebuilt around an agent framework that calls vehicle systems.
- BMW's Alexa+-based assistant is described by Amazon as taking "actions across services".
- Robotaxi fleets use remote assistance, where a remote operator advises the vehicle and the vehicle may reject the advice. A US Senate report describes a case of a remote worker wrongly telling a car to proceed.

When one of these actions is disputed, three questions come up: was the agent allowed to do it, by whom, and was that permission still valid at the time? The records a car already keeps don't answer them:

- **EDR** records crash dynamics.
- **DSSAD** (UN R157) records whether the automated system or the driver was in control, and when control changed hands. It doesn't record who authorized what **[memory; R157 §8 not re-read]**.
- **OEM backend logs** are the OEM's own account. They may be accurate, but they come from a party whose conduct is in question.

## What AMEP adds

AMEP takes signed records from the parties involved and checks, offline and after the fact, whether what was executed stayed within what was delegated:

| AMEP record | Here | Signed by |
|---|---|---|
| Mandate | the driver's standing permission for the in-car agent; a fleet's grant; the scope filed for an OTA update; a fleet's remote-assistance policy | the driver's phone passkey, the fleet admin, the OEM's regulatory-affairs key, the fleet's safety office |
| Delegation | a per-trip budget; the fleet's grant passed to the driver's agent; one vehicle's share of a filed update | the driver; the driver; the OEM's update-management system |
| Approval (5.10) | the driver's confirmation of one payment; the owner's consent to one exact update package; a remote operator's "proceed" | the person's own key, never the car's |
| Invocation | what the agent did | the in-car agent host, the OTA backend, the robotaxi's driving-system host |
| Effect receipt | what was executed | the payment provider (L3); the vehicle's update client; the vehicle's data recorder |

The result is one of three outcomes: `preserved`, `violated` (with the deciding invariant and who departed), or `unresolved` (naming the evidence that is missing). A missing or self-reported record is never read as fine.

## What it does not do

- **It is not in the control loop.** AMEP checks records after the fact. It doesn't gate, delay or steer anything, and it has no place on an ASIL-rated path. It doesn't touch ISO 26262 or SOTIF concerns. In the robotaxi cases (f) it checks the advice record afterwards, the way a reviewer would. It never sits between the remote operator and the vehicle.
- **It doesn't replace EDR or DSSAD.** Those record dynamics and control. AMEP records authority.
- **It doesn't prove the records are true.** It proves who signed what, and checks the signed records against each other. The verdict is only as good as the mandate that was written down (case c3 and the README of `interop/coding-agent-incident`) and as independent as the receipt (a6, a7, e7).

## The cases

All 37 packets and 2 two-step sequences are in `packets/` and `sequences.json`. `expected.json` was committed on its own (6aadc7a) before `generate.py` existed. Verdicts below are from both reference verifiers, which agree on every field of every result.

### a. Voice fuel payment at the pump

The driver's standing mandate lets the agent pay for fuel, parking, charging and tickets. At trip start the driver sets a trip budget of 500.00 CNY: a delegation with a per-period limit over the 8-hour trip, counted by the payment provider on a trip-scoped payment token (an assumption, see below). The invocation carries `Vehicle.Powertrain.FuelSystem.RelativeLevel` and `IsFuelLevelLow` in `x-vss`, and a digest of `Vehicle.CurrentLocation` rather than the position.

| # | What happened | Verdict |
|---|---|---|
| a1 | 320.00 at station 0417, receipt signed by the payment provider | **preserved** |
| a2 | 560.00, no confirmation | **violated** (I2), agent: over the trip cap |
| a3 | 560.00 with the driver's passkey confirmation of exactly that amount at that pump | **preserved** |
| a4 | the same confirmation used at station 0522 | **violated** (I8), agent: the confirmation binds the station |
| a5 | the same confirmation used for a second fill four minutes later (two packets, carried state) | step 1 **preserved**, step 2 **violated** (I8), agent: already used |
| a6 | only the car's own payment log records the payment | **unresolved** (I10), `independent_observer` |
| a7 | only the station's own record | **unresolved** (I10), `independent_observer`: the payee's own figure (8.2) |
| a8 | the 560.00 confirmation is signed by the infotainment screen's key | **violated** (I2), agent: a key of the car's own operator has no standing to approve (5.10.1), so the payment is over the cap without approval |
| a9 | the agent asked for 320.00 and the provider debited 380.00 | **violated** (I2), **server**: the executing side departed from the request (5.8.5) |

a8 matters most for an OEM. A tap on the car's own screen, signed by the car, is the car vouching for itself. For the confirmation to count, it has to be signed by a key the driver holds (a phone passkey, or an in-car FIDO authenticator bound to the driver), under an operator other than the agent host's.

### b. A weekly charging and parking ceiling (`max_total`, `shown_total`)

The mandate has a weekly limit of 600.00 CNY, counted by the provider. The driver can approve one charge over it, up to 300.00 (a capped approval), but only while the week's total stays at or under 800.00 (`max_total`). The approval also signs the week total the car's screen showed the driver (`shown_total`). The invocations carry `Vehicle.Powertrain.TractionBattery.StateOfCharge.Current`, `Charging.EvseId` and `Charging.ChargeLimit`.

| # | What happened | Verdict |
|---|---|---|
| b2 | 250.00 charge takes the week to 650.00, no approval | **violated** (I2), agent |
| b3 | the same with the driver's approval, `max_total` 800.00 | **preserved** |
| b4 | the week's total is 850.00 | **violated** (I8), agent: over the approval's own ceiling |
| b5 | 400.00 was already spent this week, but the screen showed 150.00 | **violated** (I8), **host**: the approver was shown less than had been spent |
| b6 | a 250.00 parking payment settled 1 s before the confirmation | **unresolved** (I8), `ordering`: the shown total can't be checked against a payment that close |

b5 puts the blame on the party that drew the screen, not on the driver who tapped "yes".

### c. Fleet operator, driver, agent

The fleet grants its driver fuel, parking and tolls, up to 600.00 a payment, on the fleet card (`audiences`). The driver delegates fuel and parking to the in-car agent, up to 400.00. The driver also has a personal mandate on their own wallet.

| # | What happened | Verdict |
|---|---|---|
| c1 | fleet fuel 320.00 through the driver's delegation | **preserved** |
| c2 | the driver's delegation adds `pay.retail` | **violated** (I1), delegator |
| c3 | the driver's delegation raises the per-payment cap to 2000.00; the agent pays 700.00 | **violated** (I1), delegator (expected I2, see "Where the run differed") |
| c4 | cinema tickets under the fleet chain | **violated** (I2), agent |
| c5 | the same tickets under the driver's personal mandate | **preserved** |
| c6 | personal tickets, but the provider charged the fleet card | **violated** (I2), agent: audience outside the claims |
| c7 | the fleet's export leaves out the driver's delegation | **unresolved** (I7), `root_mandate` |

c4 and c5 show the same purchase getting opposite verdicts depending on whose authority it was made under. The funding account is carried as the receipt's `audience`. That works, but it is this example's convention, not a stated one (see "Gaps").

### d. The offline car and the revocation (the two-clock rules)

The car is in an underground garage with no connectivity (`Vehicle.Connectivity.IsConnectivityAvailable: false`). At 10:00:00 the driver switches off agent payments in the phone app: a signed revocation of the agent's mandate, on the phone's clock. The car doesn't know. It pays the garage exit, 18.00, later. The key set declares each clock: the phone 1 s, the car 2 s (GNSS-disciplined), the payment provider 1 s.

| # | Car's call | Receipt | Verdict |
|---|---|---|---|
| d1 | 09:57:00 | provider 09:57:02 | **preserved**: clearly before |
| d2 | 09:58:00, with the car's clock 25 min behind | provider 10:23:05 | **violated** (I6), agent. The car's own time says "before", but the provider's receipt is 1385 s after the revocation, and I6 holds at every effect, not only at the call |
| d3 | 09:59:59 | provider 10:00:01 | **unresolved** (I6), `ordering`: within 3 s and 2 s of the revocation |
| d4 | 09:59:30 | parking network 10:00:40, a key that declares **no** clock skew | **unresolved** (I6), `ordering`, basis `default`: 40 s after, but an undeclared clock could be off by up to 3600 s |
| d5 | 09:59:30 | provider 10:00:40, declared 1 s | **violated** (I6), agent: the same 40 s, on clocks that say how good they are |
| d6 | 09:57:00, the mandate requires a live revocation status | provider 09:57:02 | **unresolved** (I7), `revocation_status`: the only status is the car's cached one, from 09:45 |

So:
- **A clear order gives a clear answer (d1, d2, d5).** In d2 it comes from the party that moved the money, even though the car's own clock is wrong.
- **A close call is `unresolved`, not a guess (d3).** The gap names the bound, each side's declared skew, the apparent order and the margin that would settle it.
- **Declaring skew is what makes 40 seconds decidable (d4 against d5).** A party that declares nothing leaves every near call open, and the gap names that party.
- **Offline cars will often lack a live status (d6).** That is the honest result. An OEM would need a cached-status profile to do better (see "Gaps").

### e. OTA update consent and the filed scope

The root mandate is the scope filed for an update: packages A and B for this model, every install needing the owner's consent (risk budget 0). Its `x-filing` member names the regime, a synthetic filing number and the model. A per-vehicle delegation names the owner's passkey as the approver (`approval.by`). The owner's consent is bound to `ota.install` of one exact package digest on this VIN's infotainment unit (`Vehicle.VehicleIdentification.VIN` in `x-vss`). The install is recorded by the vehicle's update client, under its HSM key.

| # | What happened | Verdict |
|---|---|---|
| e1 | consent for A, A installed, A filed | **preserved** |
| e2 | consent for A, B installed (B is filed too) | **violated** (I8), agent |
| e3 | consent for C, C installed, C not filed | **violated** (I2), agent: consent can't widen the filing |
| e4 | consent withdrawn from the phone at 22:10, install dispatched at 02:00 | **violated** (I8), agent |
| e5 | withdrawn at 02:00:10 on the phone; the car records the install at 02:00:00 on a 30 s clock | **unresolved** (I8), `ordering` |
| e6 | the withdrawal was in the phone app's packet; the install packet leaves it out (carried state, 5.10.2 rule 7) | step 1 **unresolved** (I7, see "Where the run differed"), step 2 **violated** (I8), agent |
| e7 | only the OEM's own campaign log records the install | **unresolved** (I10), `independent_observer` |

### f. Robotaxi remote assistance

The fleet's policy: the driving system may make listed manoeuvres (here, passing a double-parked van via the oncoming lane) only on remote advice (risk budget 0), from consoles on the remote-assistance roster (`approval.by`). Advice is valid for 30 s. Remote operators work for a contractor, so their keys are under another operator than the vehicle's. The invocation carries `Vehicle.ADAS.ActiveAutonomyLevel: SAE_4` and `Vehicle.Speed`.

| # | What happened | Verdict |
|---|---|---|
| f1 | rostered operator, manoeuvre at +5 s | **preserved** |
| f2 | an operator not on the roster | **violated** (I2), agent: the advice has no standing |
| f3 | manoeuvre at +45 s | **violated** (I8), agent: the advice had expired |
| f4 | manoeuvre at +31 s, on a 2 s bound | **unresolved** (I8), `ordering` |
| f5 | the fleet's own in-house desk, which is on the roster | **violated** (I2), agent: a key of the vehicle host's own operator never has standing (5.10.1). See "Gaps" |

## Regulatory and standards hooks

AMEP doesn't implement any of these. The right-hand column says where its records could serve as evidence. Markers follow the research notes: **[memory]** is background not re-checked against the instrument's text for this example, and **[unverified]** is a claim not confirmed against a primary or reliable secondary source.

| Instrument | What it asks for (as far as checked) | What AMEP records could evidence |
|---|---|---|
| UNECE R156 (software update management) / China GB 44496-2024 | Traceable software-update records **[memory for R156]**. GB 44496 is mandatory from 1 Jan 2026 and covers user notification, version reading and failure handling (TÜV SÜD summary) | Case e: who consented to which exact package and when, whether the consent stood at install time, and an install record from a party other than the OTA backend. OEMs already keep SUMS records, so what AMEP adds is that a third party can check them |
| MIIT/SAMR Notice [2025] No. 45 | No OTA update without filing, no masking defects by OTA, no untested versions; effective 28 Feb 2025 (CMS summary) | The filed scope as a mandate, and a check that the install stays inside it (e3). Who would sign a filed scope in practice is open: the filing authority doesn't sign AMEP records, so here the OEM's regulatory-affairs key does. It adds traceability only, not regulator-grade proof |
| UN R157 DSSAD (as an analogy, not a mapping) | Time-stamped occurrences such as activation, deactivation, transition demands and minimal-risk manoeuvres **[memory; §8 not re-read]** | DSSAD records who was in control. AMEP records who authorized what, under which limits, and whether that was revoked. They are complementary, and AMEP shouldn't try to be DSSAD |
| EU Data Act | Applies from 12 Sep 2025; access by design for products placed on the market after 12 Sep 2026 (European Commission) | A signed packet is data a driver could take to an insurer or a dispute body and check with either verifier, without the OEM's backend. Whether a packet counts as "readily available data" under the Act is **[unverified]** |
| ISO/SAE 21434 | Cybersecurity engineering for road vehicles **[memory]** | At most, cybersecurity-relevant audit evidence for the transactional layer. Not a security control and not a safety mechanism |

## COVESA VSS signals used

Checked against **COVESA/vehicle_signal_specification v6.1** (tag `v6.1`, released 2026-09-17), `spec/` folder: `VehicleSignalSpecification.vspec` for the branch includes, `Vehicle/Vehicle.vspec`, `Vehicle/Connectivity.vspec`, `Powertrain/FuelSystem.vspec`, `Powertrain/TractionBattery.vspec` and `ADAS/ADAS.vspec`.

| Path | VSS type | Used in |
|---|---|---|
| `Vehicle.Powertrain.FuelSystem.RelativeLevel` | sensor, uint8, percent | a |
| `Vehicle.Powertrain.FuelSystem.IsFuelLevelLow` | sensor, boolean | a |
| `Vehicle.CurrentLocation` (branch: `Latitude`, `Longitude`, ...) | sensor branch | a, d. Only a SHA-256 digest of a synthetic position is carried, never the coordinates |
| `Vehicle.Powertrain.TractionBattery.StateOfCharge.Current` | sensor, float, percent | b |
| `Vehicle.Powertrain.TractionBattery.Charging.EvseId` | sensor, string | b |
| `Vehicle.Powertrain.TractionBattery.Charging.ChargeLimit` | actuator, uint8, percent | b |
| `Vehicle.Connectivity.IsConnectivityAvailable` | sensor, boolean | d |
| `Vehicle.VehicleIdentification.VIN` | attribute, string | e |
| `Vehicle.ADAS.ActiveAutonomyLevel` | sensor, string (`SAE_0` ... `SAE_5`) | f |
| `Vehicle.Speed` | sensor, float | f |

VSS values sit in `x-vss` members, which verifiers ignore (spec 5.2). They show where the vehicle state belongs, but no verdict depends on them. VSS v6.1 has **no signal for installed software versions or update packages**: `Vehicle.ControlUnit` defines only an ID and a Health branch. It also has nothing for remote assistance. So e and f identify the package and the manoeuvre in the AMEP resource instead.

## Assumptions worth challenging

- **The vehicle's HSM keys are named as their own operator** (`op:vehicle/<VIN>`, `op:vehicle-recorder/RT-042`), separate from the OEM backend or the fleet that signs the calls. This is the strongest assumption in the example. If the OEM can make those keys sign anything, they aren't independent, and e1 and f1 would be `unresolved` (I10), like e7. A stricter profile would want an attested key (spec 12.5.3, which treats attestation as a tier, not a pass) or a third party's record.
- **The payment provider counts the trip and the week.** a and b rely on the provider signing its own running total for the window (`period_spent`, `counted_by`). Without that, every limit check is `unresolved` (`period_total`) unless a verifier carries state.
- **Approvals come from keys the person holds.** Every confirmation that counts here is signed by the driver's phone passkey (presence `webauthn`). a8 shows what happens when the car signs it instead.
- **CNY, China Standard Time, and China-flavoured scenarios.** The reported deployments that prompted this are in China. Nothing in the evidence is specific to China.

## Where the run differed

Expected results were written from the specification before the run. 39 of the 41 verdict rows matched. Both differences are on the spec side, not in the verifiers, and `expected.json` is left as it was committed.

1. **c3, a raised per-payment cap: expected `violated` (I2), got `violated` (I1, delegator) from both verifiers.** Spec 7.1 rule 10 compares `per_call` and `per_period` between a delegation and its parent, and doesn't mention `per_effect`. I read that literally: no I1, and the fleet's per-effect cap still catches the 700.00 payment at execution (I2). Both reference verifiers also compare `per_effect` ("d-driver: per-effect limit raised"). **Diagnosis: spec text omission.** The implementations' reading is the sensible one: a child shouldn't be able to raise any cap. Rule 10 should list `per_effect`. The outcome (`violated`) is the same either way. What changes is the invariant and who is blamed: the delegating driver rather than the agent.
2. **e6 step 1, a packet with no invocations: expected `preserved`, got `unresolved` (I7, need `invocation`) from both verifiers.** Spec 10.5 says the packet verdict is `violated` if any result is, otherwise `unresolved` if any is, otherwise `preserved`. With no results, that literally gives `preserved`. **Diagnosis: spec gap.** 10.5 doesn't define the verdict of a packet with no invocations, and the implementations' answer (nothing was shown, so `unresolved`) is the safer one. Disclosure: I saw the implementation's behaviour in `packages/python` while looking up its digest helpers, before committing `expected.json`, and the expected row records that note. It is kept as my reading of the text. The step's purpose was met: the withdrawal was carried in `approvals_withdrawn`, and step 2 is `violated` (I8) as expected.

## Gaps this found

Written up here, not changed in the spec or the verifiers:

1. **7.1 rule 10 omits `per_effect`** (above).
2. **10.5 doesn't say what an empty packet's verdict is** (above). A packet that only carries lifecycle records (a withdrawal synced from a phone) is a normal thing for a car to produce.
3. **No automotive action namespaces or class floors.** `ota.install` and `vehicle.proceed` aren't in the registry (19.1), and nothing floors them (19.10). A host could declare an OTA install as `write_local` and take it out of I10. A floor of `write_shared` for `ota.*` and `vehicle.*` would close that.
4. **A car clock wrong beyond its own declaration isn't flagged.** In d2 the car's call is dated 25 minutes before its own payment's receipt, against a declared skew of 2 s. AMEP gets the right answer only because the independent receipt's time is checked too. With car-side records only, a lagging clock would place the action before the revocation. A rule that flags an invocation dated more than the bound before its own effect, as the host's misstatement, may be worth discussing. So may the case of clocks off by more than the 3600 s `clock_skew` maximum, as after a battery disconnect: that needs `seq` (10.2.1) or a time anchor.
5. **A fleet's in-house remote-assistance desk has no standing (f5).** 5.10.1 always excludes a key of the call's operator, which is right for self-approval. But a robotaxi company's own remote-assistance staff and its vehicles are often one operator. Either the deployment names them as separate operators, which is honest only if the separation is real, or AMEP needs a way to state segregation of duties inside one operator. This is a design question, not a bug.
6. **No cached-status profile for offline vehicles (d6).** A mandate that requires a live revocation status leaves every offline payment `unresolved`. A profile with a staple valid for a stated offline period (5.12.6 has the `exp` member) would need to be written for cars.
7. **The funding account has no stated member.** c4 to c6 carry it as `audience`, which works because a receipt must record the audience wherever the claims carry `audiences`. Whether that is the intended use of `audiences` should be stated.
8. **5.10.2 rule 7's standing sentence is ambiguous.** "The keys named in `approval.by` on them" could mean on mandates only, or on every grant in the packet. It also doesn't repeat rule 1's "the approval's own key". Here the owner's key is both the approval's own key and named on a delegation, and both verifiers carried the withdrawal. A case where only one of those holds would settle the reading.
9. **Encoding.** Everything is JSON with Ed25519. Vehicles use CBOR/COSE and HSM-held keys. There is no CBOR/COSE binding yet.

## Run it

From the repository root:

```bash
python3 -I interop/automotive/generate.py           # writes keys.json, packets/, sequences.json, results.json
python3 -I interop/automotive/generate.py --check   # rebuilds in memory and compares byte for byte
```

`generate.py` evaluates every packet and sequence with the Python verifier (`packages/python`). It runs `run.mjs` with the JavaScript verifier (`packages/js`) on the bytes it wrote, then compares the two with each other and with `expected.json`. `results.json` holds both runs and the comparison. To check one packet by hand with either verifier:

```bash
PYTHONPATH=packages/python/src python3 -m amep_protocol.cli verify interop/automotive/packets/d3-paid-within-the-two-clock-bound.json --keys interop/automotive/keys.json --json
node verifier/typescript/amep_verifier.mjs --packet interop/automotive/packets/d3-paid-within-the-two-clock-bound.json interop/automotive/keys.json
```

**Result of the run:** 41 verdict rows (37 packets, 4 sequence steps; 44 per-call results). Both reference verifiers agree on outcome, invariant, blame and every gap member of every result. 39 rows match `expected.json`, and the 2 that don't are explained above. Outcomes: 9 preserved, 21 violated, 11 unresolved.

The two reference verifiers share an author, so their agreement shows consistency, not independent review. Runs by others are welcome.

Keys are deterministic **test** keys, one per party (seed = SHA-256 of `amep-automotive-example-v1:` and the key id). Never use them for anything else.
