/-
  BugInjection H2 NonVacuity — Separates clean v5.12.10 from reverted `CVE-2026-133326`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Proofs.Http2StreamLifecycle
import FastifyCodeCert.BugInjection.Historical.H2.Witness

namespace FastifyCodeCert.BugInjection.Historical.H2

open FastifyCodeCert.Spec.P1
open ConstellationCore.BugCert

theorem clean_allows_benign : (fcEvalH2Clean benignAuthPassW).handlerExecuted = true := rfl

theorem clean_blocks_early_disconnect_witness :
    (fcEvalH2Clean earlyDisconnectAuthW).replyThenResolved = false ∧
    (fcEvalH2Clean earlyDisconnectAuthW).handlerExecuted = false :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy_h2 : fcEvalH2Clean ≠ fcEvalH2Buggy :=
  nonvacuous_separates fcEvalH2Clean fcEvalH2Buggy earlyDisconnectAuthW
    (disproof_of_proj_ne (fun o => o.handlerExecuted) (by decide))

end FastifyCodeCert.BugInjection.Historical.H2
