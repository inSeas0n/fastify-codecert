# BugInjection Slot `H1` (CVE-2026-154395)

- **Category:** `historical_cve`
- **Target Upstream Files:** `lib/reply.js`
- **Reverse Patch:** `patches/H1_revert.diff` (`SHA-256: f020a574b284664b8bf9e3c45eb8b974dc1afc3b7fb9e33c62481e112002d827`)
- **Lean Disproof Theorem:** `FastifyCodeCert.BugInjection.Historical.H1.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H1_HTTP2_STREAM_RESET_PAYLOAD_LEAK`
- **Summary:** HTTP/2 stream reset (RST_STREAM) before sendStream/sendWebStream leaks Node and Web stream payloads.
