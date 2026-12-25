# BugInjection Slot `H2` (CVE-2026-133326)

- **Category:** `historical_cve`
- **Target Upstream Files:** `lib/reply.js`
- **Reverse Patch:** `patches/H2_revert.diff` (`SHA-256: 049b1cd3ebb9e524a3d37163029d584287dd750a4818fb556c284668bd69744c`)
- **Lean Disproof Theorem:** `FastifyCodeCert.BugInjection.Historical.H2.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H2_EARLY_DISCONNECT_AUTH_BYPASS`
- **Summary:** Authentication bypass via early client disconnect resolving Reply.prototype.then during an async hook.
