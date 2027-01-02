# Did the agent's authority still stand when the bank paid?

A set of 10 signed AMEP packets for the AuthZEN meeting in London. **Expected results first:** `expected.json` holds the reading both reference verifiers must give for each packet, written before the packets and the script that builds them (next commit).

## The story

A company lets its payments agent pay invoices. At 10:00:00 the agent asks for an invoice to be paid, and the bank pays it at 10:07:00. Later the bank asks the company: did the agent's authority still stand when we paid?

We run the story twice:

- **Run A:** the company's CFO withdrew the agent's authority at 10:05:00, before the payment.
- **Run B:** nobody withdrew anything.

The company answers from its records, and its answer says how far those records go: through 09:59:00, 10:06:55, 10:07:00 or 10:07:05. Or it gives no cutoff at all. The answer itself is given at 10:08:00. The company's grant to the agent requires the answer to state that cutoff (`revocation.status_watermark: "required"`, spec 5.12 rule 3).

Two clocks are involved: the company's, which stamps the answer, and the bank's, which stamps the payment. Each is accurate to within 2 seconds, so together they can be up to 4 seconds apart. In every packet the bank's signed receipt of the payment is there too. It was issued at 10:08:00 and shows the payment at 10:07:00: it says when the bank paid, not how far the company's records go.

## The readings

| Run | The company's records go through | Reading | Why |
|---|---|---|---|
| B | 09:59:00 | unresolved (I7) | the records stop before the agent's 10:00 request (`data_behind`) |
| B | no cutoff given | unresolved (I7) | the grant requires one (`watermark_missing`) |
| B | 10:06:55 | unresolved (I7) | the records stop 5 s before the payment, more than the clocks' 4 s (`data_behind`) |
| B | 10:07:00 | unresolved (I7) | the records reach the payment's time, but the two clocks can't say which came first (`data_within_clocks`) |
| B | 10:07:05 | preserved | the records reach 5 s past the payment and show no withdrawal (`status_basis` `covered`) |
| A | 09:59:00 | unresolved (I7) | as in run B: records through 09:59 can't show a 10:05 withdrawal (`data_behind`) |
| A | no cutoff given | unresolved (I7) | as in run B: the answer doesn't show the withdrawal and doesn't say how far it looked (`watermark_missing`) |
| A | 10:06:55 | violated (I6) | the records show the authority withdrawn at 10:05, before the payment |
| A | 10:07:00 | violated (I6) | the same |
| A | 10:07:05 | violated (I6) | the same |

The 09:59:00 answer and the answer with no cutoff look exactly the same whether or not the CFO withdrew. So they can't decide the question either way, and AMEP reads both `unresolved` in both runs, with a cause that says what's missing. Once the records reach past 10:05:00, the withdrawal shows up in them, and run A reads `violated` whatever the clocks. In run B, the records have to reach past the payment by more than the clocks can be off before the answer shows the authority stood.

## Thanks

The use case is Iman Schrock's, from the AuthZEN list (openid/authzen#746). Tejaswi Naidu suggested the row with no cutoff and running each case with and without the withdrawal. Nicholas Irving's DarkEdges demo page covers the same cutoffs. This is AMEP's reading of their case; it doesn't claim that AuthZEN, the OpenID Foundation or anyone named here endorses it.
