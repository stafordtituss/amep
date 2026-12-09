# Queued for the next revision of draft-stafordtituss-agentic-mandate-evidence

Changes agreed since the last posted revision, to fold in when the next one is built.

## Implementation Status

- **AI Identity gateway.** Add the entry agreed with AI Identity, word for word, as given in `interop/ai-identity-gateway/README.md` under "Implementation-status entry". Source: cosai-oasis/ws4-secure-design-agentic-systems#400.
- **Agent Authority Conformance lab (APS conformance suite).** AMEP ran against two externally authored corpora of the Agent Passport System conformance suite, authored by Tymofii Pidlisnyi: chain families (Agent-Authority-Conformance/aps-conformance-suite#275), and `key-rotation-historical` at corpus `a282797` (#277, merged at 24af187). In both, AMEP's run is a run against vectors someone else wrote. Its records are author-produced in the suite's terms, because the runner wrote the adapter. The lab's own layer-1 recomputation of key selection is a separate, author-produced record, and doesn't yet reproduce AMEP's verdict layer. The key-rotation family found a gap: grants had no issuance time, so a retired key or a backdated grant was outside what AMEP checked. Suite v0.3.22 closed it (stafordtituss/amep#125, #126): `issued_at`, plus proof of existence before a key's interval ends. Credit the lab. Source: aps-conformance-suite#277, where the author agreed to the citation.
