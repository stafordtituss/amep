# What reached the agent: expected results first

A closure (spec 5.16) says what left a call. Nothing said what reached the agent, so a gateway that permitted a read couldn't show whether the response was delivered, redacted or dropped, and a grant couldn't make a release depend on it. Spec 5.16.2 adds a delivery closure, an ingress observer's signed account of what it delivered to the agent in one session over a stated window, and a grant member `exposure` that makes a release depend on it.

The example is generic. An adviser agent reads a customer's balance (`crm.read`, class `confidential`), also receives an untrusted public feed (`http.get`), then asks to send a summary to an approved partner (`http.post`). The grant allows the send only if the agent wasn't delivered the balance in the session, or, with `with_untrusted`, not the balance and untrusted input together. The gateway (`dc-ingress`) is run by an operator other than the agent's.

`expected.json` lists the twenty cases and their expected results. They were committed with the spec text, before either reference verifier changed. In short:

- delivery shown by an independent gateway, then the release: `violated` (I5), blamed on the agent, even where the gateway covers only part of the session;
- zero delivery shown over the whole session, from every source (`covers: ["*"]`): `preserved`;
- an `unknown` delivery, an unlabelled one under `with_untrusted`, partial coverage in scope or time, no delivery closure, or one for another session: `unresolved` (I7), need `delivery_closure`, with a cause;
- a delivery closure only from the agent's own operator, whatever it shows: `unresolved` (I10), need `independent_observer`.

A missing receipt never shows that nothing was delivered.
