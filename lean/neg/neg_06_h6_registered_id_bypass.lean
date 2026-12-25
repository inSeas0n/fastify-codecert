-- Negative Control 06 (H6): Reverted header schema compilation retains registered root `$id`.
import FastifyCodeCert.BugInjection.Historical.H6.Witness

open FastifyCodeCert.Spec.P3
open FastifyCodeCert.BugInjection.Historical.H6

theorem neg_06_h6_buggy_strips_root_id :
    (fcEvalH6Buggy registeredIdHeaderW).compiledHasRootId = false := by
  decide
