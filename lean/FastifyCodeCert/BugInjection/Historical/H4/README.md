# BugInjection Slot `H4` (CVE-2026-84428)

- **Category:** `historical_cve`
- **Target Upstream Files:** `lib/validation.js`
- **Reverse Patch:** `patches/H4_revert.diff` (`SHA-256: aca65f50b60f5664f98cfd6ed4f66f9b11b66670c679d604198e7af32013e499`)
- **Lean Disproof Theorem:** `FastifyCodeCert.BugInjection.Historical.H4.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H4_HEADER_SCHEMA_CASE_BYPASS`
- **Summary:** Header validation bypass via incomplete schema case normalization missing dependencies and nested subschemas.
