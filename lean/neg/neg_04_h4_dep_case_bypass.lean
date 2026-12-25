-- Negative Control 04 (H4): Reverted top-level-only header normalizer leaves dependencies uppercase.
import FastifyCodeCert.BugInjection.Historical.H4.Witness

open FastifyCodeCert.Spec.P3
open FastifyCodeCert.BugInjection.Historical.H4

theorem neg_04_h4_buggy_lowercases_dependencies :
    (fcEvalH4Buggy depHeaderBypassW).allHeaderKeysLower = true := by
  decide
