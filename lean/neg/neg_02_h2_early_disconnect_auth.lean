-- Negative Control 02 (H2): Reverted Reply.prototype.then resolves on early disconnect and runs handler.
import FastifyCodeCert.BugInjection.Historical.H2.Witness

open FastifyCodeCert.Spec.P1
open FastifyCodeCert.BugInjection.Historical.H2

theorem neg_02_h2_buggy_blocks_handler :
    (fcEvalH2Buggy earlyDisconnectAuthW).handlerExecuted = false := by
  decide
