-- Negative Control 08 (H8): Reverted HTTP/2 trailer response sets forbidden Transfer-Encoding: chunked.
import FastifyCodeCert.BugInjection.Historical.H8.Witness

open FastifyCodeCert.Spec.P4
open FastifyCodeCert.BugInjection.Historical.H8

theorem neg_08_h8_buggy_no_h2_te_crash :
    (fcEvalH8Buggy h2TrailerAndPropNamesW).h2Crash = false := by
  decide
