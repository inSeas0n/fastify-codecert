# BugInjection Slot `H3` (CVE-2026-135218)

- **Category:** `historical_cve`
- **Target Upstream Files:** `lib/content-type-parser.js`
- **Reverse Patch:** `patches/H3_revert.diff` (`SHA-256: 9b6d921c50ded72e3baa7c35c066f7ae4aabf28062ec89c9c4926c92e2f099af`)
- **Lean Disproof Theorem:** `FastifyCodeCert.BugInjection.Historical.H3.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H3_TINY_CHUNK_MEMORY_AMPLIFICATION`
- **Summary:** Memory amplification DoS from tiny request body chunks retained uncoalesced in rawBody().
