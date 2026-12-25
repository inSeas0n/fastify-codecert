# BugInjection Slot `M1` (MUTANT-M1-BODYLIMIT-STREAM-OVERFLOW)

- **Category:** `mutant`
- **Target Upstream Files:** `lib/content-type-parser.js`
- **Reverse Patch:** `patches/M1_revert.diff` (`SHA-256: 6275af61c2870b2101f788f8e95866c3cc3a413464c4d033d907348c8c9a7b54`)
- **Lean Disproof Theorem:** `FastifyCodeCert.BugInjection.Mutants.M1.buggy_not_safe`
- **Live Runtime Witness Token:** `WITNESS_M1_BODYLIMIT_STREAM_OVERFLOW_MUTANT`
- **Summary:** Structural mutant omitting receivedLength > limit guard on streaming chunked bodies without Content-Length.
