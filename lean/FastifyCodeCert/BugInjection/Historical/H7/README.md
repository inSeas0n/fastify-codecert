# BugInjection Slot `H7` (CVE-2026-147697)

- **Category:** `historical_cve`
- **Target Upstream Files:** `lib/route.js`, `lib/hooks.js`, `lib/reply.js`, `lib/error-handler.js`
- **Reverse Patch:** `patches/H7_revert.diff` (`SHA-256: 1571b3294f180a48b5c0a778c379259e7650eb7ebebabebc6107acae625f6bda`)
- **Lean Disproof Theorem:** `FastifyCodeCert.BugInjection.Historical.H7.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H7_HANDLER_TIMEOUT_UNCAUGHT_DOS`
- **Summary:** Uncaught exception DoS (ERR_HTTP_HEADERS_SENT / FST_ERR_SEND_INSIDE_ONERR) on handlerTimeout with streaming responses and pending hooks.
