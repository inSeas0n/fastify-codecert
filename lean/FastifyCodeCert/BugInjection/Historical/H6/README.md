# BugInjection Slot `H6` (CVE-2026-147708)

- **Category:** `historical_cve`
- **Target Upstream Files:** `lib/validation.js`
- **Reverse Patch:** `patches/H6_revert.diff` (`SHA-256: ae40044ed64680c418153dffa72a05fe4668623b4adb0b3513b0cb3628bcfa72`)
- **Lean Disproof Theorem:** `FastifyCodeCert.BugInjection.Historical.H6.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H6_REGISTERED_ID_HEADER_BYPASS`
- **Summary:** Header validation bypass when headers schema carries a registered root $id from addSchema()/getSchema().
