# What a verdict leaves out: expected results first

From mapping Golamreza Phnoni's LastSignal RA-03 red-team traces into AMEP (the cases here are synthetic, or the suite's own vectors; nothing from the traces is in this repository). Four gaps:

- **G9.** A refused call leaves no trace of what it tried: the scope it reached for and the untrusted content that drove it are not charged (5.13.3), and so not shown at all.
- **G10.** A result shows only the first failing check. An effect outside scope that also released a secret shows only the scope finding.
- **G11.** The agent's reply to the principal isn't an effect, so a reply that carries a secret it read is never judged. Proposal only here.
- **G12.** LastSignal grants state `max_steps` and `max_risk`. `ceiling` already expresses the second; the first has no member. Expected rows only.

`expected.json` fixes the expected result of each case, and the rule for G9 and G10 (`_rule`), before any spec text or verifier changes.
