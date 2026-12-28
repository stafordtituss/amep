# exhibit3: source and license

`exhibit3_settled_receipt.json` is babyblueviper1's (Federico Blanco Sánchez-Llanos) exhibit 3, copied byte for byte and read as data: the request and response of the invinoveritas payment-receipt service for the real 1.00 USDC payment on Base, transaction `0x2afb35e24a20fdee74c35937feb59b86358d45c8029a91d065d59825c3e7c4a7`.

- **Source:** https://github.com/babyblueviper1/invinoveritas/blob/ea7bb174cb721f8fce7ad74256249dbbe9dfb56a/examples/payment-receipt/exhibit3_settled_receipt.json
- **Commit:** babyblueviper1/invinoveritas `ea7bb174cb721f8fce7ad74256249dbbe9dfb56a`
- **SHA-256:** `0e2f8cd6626b7f0ee760197e97b28710661ed38707da5d837b5099aef069ec86`
- **License:** Apache-2.0 (the invinoveritas repository's license). Unmodified.

Two Nostr events in it are signed with BIP-340 by `6786e18a864893a900bd9858e650f67ccc3513f248fed374b591e2ff6922fbb7`: the verdict (`request.event`) and the payment receipt (`response.event`). Both verify with AMEP's in-house BIP-340, in JavaScript and in Python (`tools/scheme_check.py`). The AP2 profile reads the payment receipt event as a settlement observation: rows `obs-exhibit3-real` and `obs-exhibit3-altered` in `../compare.mjs`. The response also carries an ML-DSA-65 companion signature over the event id; AMEP doesn't check it (no ML-DSA-65 verifier is registered).
