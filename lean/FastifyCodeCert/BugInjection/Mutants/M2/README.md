# BugInjection Slot `M2` (MUTANT-M2-REQUIRED-HEADER-LOWERCASE)

- **Category:** `mutant`
- **Target Upstream Files:** `lib/validation.js`
- **Reverse Patch:** `patches/M2_revert.diff` (`SHA-256: 89a00bd96f6c4124d6235ccd62b81db99edd00232c0611d2aefef1f21b5bb839`)
- **Lean Disproof Theorem:** `FastifyCodeCert.BugInjection.Mutants.M2.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_M2_REQUIRED_HEADER_LOWERCASE_MUTANT`
- **Summary:** Structural mutant removing lowercasing on required header keys inside lowerCaseHeadersSchema.
