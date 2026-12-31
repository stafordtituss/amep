# Breaks 1, 2 and 3 of draft-wright-agent-authority-record, as signed test cases

On 10 December 2026 Staford sent Darren Wright (Sencor) a review of [draft-wright-agent-authority-record-00](https://datatracker.ietf.org/doc/draft-wright-agent-authority-record/00/) against AMEP's revocation cases. It named five places where the draft breaks. Darren asked for signed test vectors for the first three, with the result the draft gives today beside the result after the fix. These are those cases.

The story is the draft's own. A principal (Acme) grants an agent authority to pay a supplier. The agent's gate sends the instruction, and a bank, the relying party, executes it. An independent time-stamp authority plays the draft's witness.

For every case, [`expected.json`](expected.json) gives three answers, and it was committed before any packet or generator existed:

- **draft-00**: the result the draft's rule (Section 5.6) gives for the same events, as we read its rule steps;
- **draft-02**: the result as Darren described the next revision by email on 31 December 2026;
- **AMEP**: the reading of the signed packet in [`packets/`](packets/), by both reference verifiers.

| Case | draft-00 | draft-02 | AMEP |
|---|---|---|---|
| **1a** The principal revoked at 10:00. The instruction came at 10:05, and the bank paid at 10:05:02. The bank never signed a notice receipt, and its notice statement lists none. | `within_authority` | `undecided` | `violated` (I6), blamed on the agent |
| **1b** Control: the revocation came at 10:10, after the payment had gone. | `within_authority` | `within_authority` | `preserved` |
| **2a** The grant names its status service. The revocation is there, but nobody read it, and the principal's statement leaves it out. | `within_authority` | `within_authority`, and the record says no log was read | `unresolved` (I7), need `revocation_status` |
| **2b** The status service's answer, read after the payment, shows the grant revoked at 10:00. | `within_authority` | `within_authority` (reading a log is planned for -03) | `violated` (I6), blamed on the agent |
| **3a** The revocation is witnessed at 09:00 and the instruction at 12:00, with no digest link between them. | `undecided:order_not_established` | `outside_authority` | `violated` (I6), blamed on the agent |
| **3b** The two witness tokens are half a second apart, inside their stated accuracy of one second. | `undecided:order_not_established` | `undecided:order_not_established` | `unresolved` (I6), need `ordering` |

## The three breaks, in plain words

**1. The relying party alone can produce `within_authority`.** Under `effective_on: "notice"`, a revocation counts only through the bank's own notice receipt (rule steps 10 and 13). So a bank that signs no receipt, and a notice statement listing none, makes the record say the agent was within authority, whatever the principal did. Draft-02 closes this: a revocation the bank never confirmed now gives `undecided`. AMEP reads the principal's signed revocation at its own time, so case 1a is a violation. The control, 1b, shows that nothing changes for a revocation that really came after the payment.

**2. The absence of a revocation is never checked for completeness.** Under `"issue"`, the rule learns of revocations only from the items the record's builder lists and from the principal's own statement. Nothing reads the principal's status service, so a revocation left out is never missed (case 2a), and one sitting at the service is never seen (case 2b). AMEP requires a status for a grant that names its service: without one the result is `unresolved`, and it names the missing status. Draft-02 makes the record say that no log was read, and plans reading a log for -03. Until then, 2a and 2b both stay `within_authority` under the draft.

**3. Over-strict ordering makes the common case undecidable.** The draft orders two items only through digest links, never by two witness times, so a revocation witnessed at 09:00 and an instruction witnessed at 12:00 stay unordered. Draft-02 also orders two items when their witness times are clearly apart, so 3a becomes `outside_authority`. Times within the witnesses' accuracy still don't order anything (3b), and AMEP agrees: the same packet with the two tokens half a second apart is `unresolved`, need `ordering`.

## How the packets map the draft's items

| Draft item | In the AMEP packet |
|---|---|
| grant | mandate `m-1`, signed by the principal |
| instruction | invocation `i-1`, signed by the agent's gate |
| effect | effect `e-1`, the bank's receipt, bound to the instruction by digest |
| revocation | revocation `r-1`, signed by the principal |
| revocation statement, status | `status` from the service the grant names (`revocation.status_ref`) |
| witness token | `timestamp`, signed by an independent time-stamp key (`tsa-witness`, accuracy 1 second) |
| `after` member | `fresh`: the record commits to a token issued before it was made |

The draft's notice receipts, notice statements and point-of-no-return items have no AMEP record of their own. AMEP doesn't read them: its readings of cases 1a and 1b come from the revocation's and the payment's own times.

These are AMEP packets, signed with deterministic test keys. Versions in the draft's own item format, with RFC 3161 tokens, can follow once -02 is posted, so the cases test the text Darren publishes.

## Run it

```bash
python3 -I interop/sencor-authority-record/gen.py           # writes the packets and checks both verifiers
python3 -I interop/sencor-authority-record/gen.py --check   # rebuilds in memory and compares with the files
```

Both reference verifiers, Python and JavaScript, agree on all 6 cases and match `expected.json`.

## Credit

Darren Wright (Sencor), author of draft-wright-agent-authority-record, for the draft, the request for these cases, and the -02 changes described above. The draft-00 and draft-02 columns are our reading of his text and his email. Where they're wrong, the mistake is ours, and a correction from him wins.
