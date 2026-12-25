-- Negative Control 01 (H1): Reverted HTTP/2 RST_STREAM handler fails to release stream payload.
import FastifyCodeCert.BugInjection.Historical.H1.Witness

open FastifyCodeCert.Spec.P1
open FastifyCodeCert.BugInjection.Historical.H1

theorem neg_01_h1_buggy_releases_stream :
    (fcEvalH1Buggy h2ResetNodeStreamW).payloadReleased = true := by
  decide
