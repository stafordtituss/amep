# BIP-340 test vectors: source and license

`test-vectors.csv` is the official test-vector file of BIP-340 (Schnorr Signatures for secp256k1), copied byte for byte. It is the entry exam for the `nostr-bip340/1` scheme (`../../registry.mjs`, `tools/schemes/registry.py`): a verifier counts only if it gives every row's `verification result`.

- **Source:** https://github.com/bitcoin/bips/blob/79c931ea252c154f3afee2e2ca2c174f329e97cc/bip-0340/test-vectors.csv
- **Repository and commit:** bitcoin/bips, `79c931ea252c154f3afee2e2ca2c174f329e97cc` (master when fetched, 2026-12-27). The file last changed in `200f9b26fe0a2f235a2af8b30c4be9f12f6bc9cb` ("bip340: Allow variable-length messages", 2023-04-20), which added vectors 15 to 18.
- **SHA-256:** `34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d` (19 vectors: 9 valid, 10 invalid). Both registries refuse the exam if the file's digest is anything else.
- **Authors:** Pieter Wuille, Jonas Nick and Tim Ruffing (the BIP's authors).
- **License:** the BIP's header says `License: BSD-2-Clause` and `License-Code: BSD-2-Clause OR MIT OR CC0-1.0`, and its Copyright section says the document is licensed under the 2-clause BSD license. This file is redistributed here under BSD-2-Clause, with the notice below. It is compatible with this repository's Apache-2.0 code license; the notice stays with the file.

Only the verification columns are used (public key, message, signature, verification result). The secret key and aux_rand columns are read only by `tools/scheme_check.py`, to make test-only signatures for its wrong-parity cases; AMEP has no signing code.

```
BSD 2-Clause License

Copyright (c) the BIP-340 authors (Pieter Wuille, Jonas Nick, Tim Ruffing)

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
   disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
   disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```
