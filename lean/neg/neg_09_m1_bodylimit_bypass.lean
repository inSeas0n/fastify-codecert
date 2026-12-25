-- Negative Control 09 (M1): Mutant M1 removing receivedLength > limit accepts oversized chunked body.
import FastifyCodeCert.BugInjection.Mutants.M1.Witness

open FastifyCodeCert.Spec.P2
open FastifyCodeCert.BugInjection.Mutants.M1

theorem neg_09_m1_buggy_rejects_oversized_body :
    (fcRunRawBodyBuggyM1 limitM1W oversizedChunkW).bodyAccepted = false := by
  decide
