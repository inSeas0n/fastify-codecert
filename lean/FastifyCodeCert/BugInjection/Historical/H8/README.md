# BugInjection Slot `H8` (CVE-2026-92081)

- **Category:** `historical_cve`
- **Target Upstream Files:** `lib/reply.js`, `lib/validation.js`
- **Reverse Patch:** `patches/H8_revert.diff` (`SHA-256: 549117e8d9c1aac97623613cfcee92a1b8129fa398b8f59a946084c08cf68559`)
- **Lean Disproof Theorem:** `FastifyCodeCert.BugInjection.Historical.H8.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H8_HTTP2_TRAILER_AND_PROPNAMES_BYPASS`
- **Summary:** Unhandled ERR_HTTP2_INVALID_CONNECTION_HEADERS on HTTP/2 trailers and case-sensitive propertyNames header validation bypass.
