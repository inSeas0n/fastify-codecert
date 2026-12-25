# BugInjection Slot `H5` (CVE-2026-84469)

- **Category:** `historical_cve`
- **Target Upstream Files:** `lib/schemas.js`, `lib/route.js`, `lib/validation.js`
- **Reverse Patch:** `patches/H5_revert.diff` (`SHA-256: ab39f243719bd26652182649c832ce3c430f1a3e6a3a0e56ecf7f1e1f302488f`)
- **Lean Disproof Theorem:** `FastifyCodeCert.BugInjection.Historical.H5.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_H5_BOOLEAN_FALSE_SCHEMA_BYPASS`
- **Summary:** Request validation bypass via skipped JSON Schema boolean false on headers, body, query/querystring, params, and body.content.
