-- Negative Control 07 (H7): Reverted handlerTimeout on streaming response crashes with ERR_HTTP_HEADERS_SENT.
import FastifyCodeCert.BugInjection.Historical.H7.Witness

open FastifyCodeCert.Spec.P4
open FastifyCodeCert.BugInjection.Historical.H7

theorem neg_07_h7_buggy_no_streaming_crash :
    (fcEvalH7Buggy streamingTimeoutW).uncaughtCrash = false := by
  decide
