# Who authorized that? Checkable evidence for in-car AI agents

*A short paper for people working on in-vehicle payments, software-defined vehicles and vehicle regulation. It describes a worked example in this folder. Every party, amount and vehicle in it is synthetic.*

## 1. The question cars can't answer yet

In-car assistants used to answer questions. In 2026 some started acting. As reported, one assistant pays for fuel at the pump and books cinema tickets by voice through a payment provider, after a confirmation on the screen. Others call vehicle systems, act "across services", or read and reply to messages. Robotaxi fleets have remote operators who advise vehicles to proceed when they are stuck.

Sooner or later one of these actions is disputed. A driver says they never confirmed the second payment. An owner says they postponed an update that was installed anyway. A fleet says its driver's assistant spent outside the fleet card's rules. The questions are always the same: was the agent allowed to do this, by whom, and was that permission still in force when it acted?

The records a car keeps today weren't designed to answer that:

- An event data recorder captures crash dynamics.
- A data storage system for automated driving (DSSAD, UN R157) records who was in control, the system or the driver, and when that changed.
- The OEM's backend logs say what the OEM's systems did, in the OEM's own words.

None of them records a principal, a delegated scope, a limit, a confirmation bound to one action, or a revocation, in a form a third party can check without trusting the party being checked.

## 2. What we built

AMEP (Agentic Mandate Evidence Protocol) is an open protocol with two reference verifiers, one in Python and one in JavaScript. It takes signed records from the parties to an action and checks, offline and after the fact, whether what was executed stayed within what was delegated. There are five kinds of record:

- a **mandate**: the driver's, fleet's or OEM's grant, with actions, resources, limits and validity;
- **delegations** that may only narrow it;
- **approvals** bound to one exact effect;
- the agent host's signed **invocation**;
- an **effect receipt** from the party that executed the action, for example the payment provider.

Each check returns one of three outcomes. `preserved` means the action was within authority. `violated` names the rule broken and the party whose own signed record departed from authority. `unresolved` names the evidence that is missing. The last is the important one: a missing confirmation, a self-reported receipt or a close call between two clocks is never read as fine.

The example in this folder covers six scenarios in 37 packets and two two-step sequences:
- a voice fuel payment under a trip budget;
- charging and parking under a weekly ceiling;
- fleet, driver and agent delegation;
- an offline car and a revocation from the phone;
- OTA update consent against a filed scope;
- robotaxi remote-assistance advice.

Vehicle state that the scenarios refer to (fuel level, state of charge, the charging station's EVSE id, connectivity, VIN, autonomy level) is named with COVESA VSS v6.1 paths.

We wrote the expected verdicts down and committed them **before** writing the generator. Then we generated the packets and ran both verifiers.

## 3. What the run showed

The run gave 41 verdicts (44 per-action results): 9 preserved, 21 violated and 11 unresolved. The two verifiers agreed on every outcome, deciding rule, blamed party and missing-evidence entry. 39 of the 41 verdicts matched what we predicted. The other two exposed places where the specification's text is incomplete, described in section 6.

A few results matter most for automotive readers.

**A confirmation signed by the car is the car vouching for itself.** A driver confirmation bound to "560.00 CNY at station 0417, pump 6" lets that payment exceed the trip budget. The same confirmation presented at another station is `violated`, and so is using it again four minutes later, which needs state carried between packets. If the confirmation is signed by the infotainment screen's own key, under the same operator as the agent host, it has no standing. The over-budget payment is then `violated`. For a confirmation to count, it has to be signed by a key the driver holds, such as a phone passkey or an in-car authenticator bound to the driver.

**The car's own log isn't enough.** A payment recorded only by the car's payment log is `unresolved`. So is one recorded only by the fuel station, which is the payee. The independent record comes from the party that moved the money. When the provider's receipt shows 380.00 debited and the agent asked for 320.00, the verdict is `violated`, and the blame falls on the executing side, not on the agent.

**What the driver was shown is part of the approval.** A driver can approve a charge over the weekly limit while the week's total stays under 800.00. The approval also signs the total the screen showed. In one case, 400.00 had already been spent and the screen said 150.00. That is `violated`, blamed on the host that drew the screen, not on the driver.

**Clocks are where cars differ from servers.** This scenario is the clearest one. The car sits offline in a garage. At 10:00:00 the driver switches off agent payments in the phone app. The car pays the exit later. Each key declares how far its clock can be trusted: 1 s for the phone, 2 s for the car, 1 s for the payment provider.
- Paid at 09:57 on both clocks: `preserved`.
- The car's clock is 25 minutes behind, so its call says 09:58, but the provider's receipt says 10:23:05. That is `violated`: the rule applies at every effect as well as at the call, and the provider's clock decides.
- A call at 09:59:59 and a receipt at 10:00:01 fall within the declared bounds. The result is `unresolved`, with a gap that names the bound, each side's declared skew, the apparent order and the margin that would settle it.
- A receipt 40 seconds after the revocation is `violated` when the provider declares its clock. It stays `unresolved` when the parking network declares nothing, because an undeclared clock could be off by up to an hour.

Declaring clock quality is what turns 40 seconds into an answer.

**OTA consent binds the exact package.** The owner's consent covers one package digest on one VIN. A different package, even one that was filed, is `violated`. A package outside the filed scope is `violated` even with consent, because consent doesn't widen a filing. A withdrawal at 22:10 makes a 02:00 install `violated`. That still holds when the install packet leaves the withdrawal out, because the verifier carried it from the earlier packet. A withdrawal ten seconds after the car's recorded install time, on a car clock good to 30 s, is `unresolved`.

**Remote-assistance advice needs standing and a time limit.** Advice from a rostered contractor's console is `preserved`. Advice from a console not on the roster, or acted on after its 30-second validity, is `violated`. Advice acted on one second past expiry is `unresolved`.

## 4. What this is not

- **Not a control mechanism.** AMEP sits nowhere in the driving loop, has no latency budget and is not a safety function under ISO 26262 or ISO 21448. The robotaxi cases check advice records after the fact.
- **Not a replacement for EDR or DSSAD.** Those record dynamics and control. This records authority, so the two are complementary.
- **Not a compliance claim.** The README maps the cases to UNECE R156 and GB 44496-2024, MIIT/SAMR Notice [2025] No. 45, R157 DSSAD (as an analogy), the EU Data Act and ISO/SAE 21434, and marks what we didn't verify. Nothing here satisfies any of them.
- **Not proof that records are true.** AMEP shows who signed what and checks the records against each other. A mandate written as wide as the credential checks as `preserved`. A record from a party that isn't independent leaves the result `unresolved`.
- **Not an adopted standard.** AMEP is an open protocol. Its two reference verifiers share an author, so their agreement shows consistency, not independent review.

## 5. What an OEM would need to adopt it

**Key custody.** Approver keys must belong to the person, not to the car: a phone passkey, or an in-car FIDO authenticator bound to the driver's profile. Host and observer keys belong in the vehicle's HSM or TEE. AMEP already treats a remotely attested key as a tier of evidence, not a pass, because attestation shows which code holds a key, not that every action went through it. Our example names the vehicle's HSM keys as their own operator, separate from the OEM backend. That is the assumption a reviewer should challenge first: if the backend can make those keys sign anything, the OTA and robotaxi records aren't independent.

**Clock declarations.** Each key needs a declared clock bound in the key set: a few seconds for a GNSS-disciplined clock, more for a real-time clock with no recent fix. AMEP caps a declaration at 3600 s. A clock that has drifted further, for example after a battery disconnect, needs a sequence counter or a trusted timestamp instead. We also found that a car clock wrong beyond its own declaration isn't flagged by itself. It was caught here only because the provider's receipt was checked too.

**Receipts from the party that executed.** The decisive records come from the payment provider, the charging operator or the parking network, not the car. Getting them to sign a per-transaction receipt, with their own running total for a trip or a week, is the hard part. It is a business question for the in-vehicle payments community, not a technical one.

**Encoding.** The example is JSON with Ed25519 signatures. Vehicles use CBOR and COSE. A CBOR/COSE binding is future work, and it doesn't exist today.

**Offline operation.** A car that is offline can't fetch a live revocation status, so a mandate that requires one leaves offline payments `unresolved`. That result is correct, but a fleet would want a profile for statuses stapled with a stated offline validity.

**Privacy.** Packets should carry no more personal data than the check needs. The example carries a digest of the location, not the coordinates. It uses pseudonymous principals and no card numbers. It keeps the amount, the payee and the times, because those are what is checked. Under PIPL, GDPR and China's rules on automotive data, a deployment would still need a lawful basis, retention limits, and care about where packets are stored and who may export them. Selective disclosure of fields beyond digests isn't specified yet.

## 6. Where the specification needs work

The run exposed two places where the specification's text is incomplete. The attenuation rule doesn't name the per-effect cap, though both verifiers compare it. The verdict of a packet with no actions in it, such as a withdrawal synced from a phone, isn't defined. Writing the cases turned up seven more gaps, among them missing automotive action names and minimum effect classes, and a fleet's own remote-assistance desk that has no standing over its own vehicles. The README lists each gap with the case that shows it.

## 7. Try it

`python3 -I interop/automotive/generate.py --check` rebuilds every packet, runs both verifiers and compares the files byte for byte. Any packet can be checked by hand with either verifier and `keys.json`. We'd welcome runs by others and a critical review, especially from the COVESA In-Vehicle Payments group, the Eclipse SDV community and anyone working on DSSAD.
