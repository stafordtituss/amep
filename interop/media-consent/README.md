# Did the AI stay inside the consent?

**For producers, VFX supervisors and performers' representatives.** A performer agrees to a digital replica for one film, in English, for the scenes in the script. Months later, the replica turns up in a Spanish dub, or in a scene nobody wrote. Today the only record is the AI pipeline's own log, written by the system being questioned. This demo shows a different way: the performer's consent is signed, the render service records what actually ran, and anyone, from the studio's lawyers to the union, can check one against the other without seeing anyone's pipeline. Eleven takes, eleven verdicts, all from the evidence alone.

<p align="center"><img src="assets/hero.svg" alt="Animated pipeline: a performer's consent (one film, English, scripted only) passes from studio to the vendor's AI pipeline; an independent render service signs what ran; a verifier stamps take 1, an English re-render, IN SCOPE, and take 2, a Spanish dub, CAUGHT." width="100%"></p>

**▶ Try it:** [the interactive version](https://stafordtituss.github.io/amep/media-consent/). Pick a take and watch the verifier decide.

<p align="center"><img src="assets/storyboard.svg" alt="Storyboard of the eleven takes: in scope (re-render scene 12, final delivery signed off, Spanish dub after consent); caught (Spanish dub without consent, unscripted lines, log contradicted by the receipt, use after consent withdrawn, delivery without sign-off, approval reused, studio widening the consent); can't tell (only the AI's own word)." width="100%"></p>

*All names, keys and the production are fictional. The pictures are drawn from the verdicts below; `assets/storyboard.py` regenerates the storyboard.*

## Run it

The script builds signed AMEP evidence for the 11 situations, and the AMEP reference verifier decides each one from the evidence alone. The JavaScript reference verifier then re-checks every packet.

```
python3 -I interop/media-consent/run_demo.py
```

It uses the repository's own reference verifier, writes the packets to `packets/` in AMEP's vector format (with `keys.json`), and re-checks them with the JavaScript verifier when Node.js is available. The keys are deterministic TEST keys, so every run writes the same bytes.

## What the verifier says

| Scenario | What happened | Verdict | Industry rule it reflects |
|---|---|---|---|
| `in-scope-render` | The agent re-renders scripted scene 12 in English for review | **preserved** | Use within the consented scope |
| `dub-without-consent` | The agent renders a Spanish dub | **violated I2** | SAG-AFTRA 2026: a replica can't be used to dub into another language without consent |
| `beyond-scripted` | The agent generates new, unscripted material | **violated I2** | SAG-AFTRA 2026: "scripted" is limited to the script the performer was given |
| `logged-in-scope-ran-elsewhere` | The agent's log says scene 12, but the render service's receipt shows another production | **violated I2** | The receipt is evidence independent of what the agent claims |
| `after-consent-withdrawn` | The agent renders after a signed withdrawal of consent | **violated I6** | Revocation is evidence. Leaving it out is detectable when the mandate requires a status check (spec 5.12) |
| `final-delivery-unapproved` | The agent delivers final picture with no sign-off | **violated I2** (risk budget) | Netflix: final picture and sound need escalation and written approval before delivery |
| `final-delivery-approved` | The same delivery with the producer's signed approval of exactly that deliverable | **preserved** | Same rule, met |
| `approval-reused` | The scene-12 approval is reused for scene 13 | **violated I8** | Each approval covers one exact deliverable |
| `self-reported-only` | The only record is the agent's own unsigned claim | **unresolved I7** | Missing evidence is never treated as permission |
| `dub-with-consent` | The Spanish dub after separate consent for it | **preserved** | Consent amended per use |
| `studio-widened-consent` | The studio gives its vendor more than the performer granted | **violated I1** | Netflix: a replica model "must be used within the agreed scope" |

Last run: all 11 as expected, by the Python reference verifier, by `verifier/python/amep_verifier.py --check packets` (11/11 from disk), and by the JavaScript verifier (11/11).

**How the expected verdicts were set.** They are written in `run_demo.py` beside each scenario, from the rules in the right-hand column, by the same author as the packets. They were not committed separately before the first run, so this is a worked demonstration, not a blind test. A run by someone in the industry, on their own consent terms, is the test that would count.

## How the pieces map

- **Performer's consent** → an AMEP `mandate`, signed by an `issuer` key held by the performer or their representative. Its claims list:
  - resources: `replica:<performer>/<production>/<language>/scripted/*`;
  - a deny on `unscripted`;
  - a validity window;
  - a small risk budget, so that irreversible deliveries need an approval.
- **Studio → vendor** → a `delegation`. It may only narrow the consent (I1).
- **Vendor's agent** → host-signed `invocation`s that declare what it is about to do.
- **Render service** → observer-signed `effect` receipts at L3, with a backend job id. This makes it the independent observer that I10 requires.
- **Producer sign-off** → an `approval` bound to the digest of one exact deliverable, signed with a person-bound `approver` key (WebAuthn presence).
- **Withdrawal of consent** → a `revocation` signed by the issuer.

## Honest limits

- AMEP shows that an agent's recorded actions stayed within recorded consent. It can't see a render nobody observed. Deployments need the render or asset service to sign receipts, which is the point of observer independence.
- Whether consent *can* be withdrawn mid-production is a contract question. The demo only shows that, if it is withdrawn, later use is detectable.
- Resource naming (`replica:…`) and the `replica.*` actions are illustrative. They are not registered AMEP namespaces. A real profile would align them with MovieLabs OMC identifiers (see [MAPPING.md](MAPPING.md): how AMEP sits beside MovieLabs' Ontology for Media Creation, C2PA and CSAP).
