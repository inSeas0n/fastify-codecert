-- Negative Control 05 (H5): Reverted truthiness check skips boolean `false` request schemas.
import FastifyCodeCert.BugInjection.Historical.H5.Witness

open FastifyCodeCert.Spec.P3
open FastifyCodeCert.BugInjection.Historical.H5

theorem neg_05_h5_buggy_rejects_bool_false :
    (fcEvalH5Buggy boolFalseHeadersW).requestAccepted = false := by
  decide
