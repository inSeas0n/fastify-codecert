/-
  BugInjection H7 NonVacuity — Separates clean v5.12.10 `handlerTimeout` ownership from `CVE-2026-147697`/`120216`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Proofs.TimeoutTrailerGuard
import FastifyCodeCert.BugInjection.Historical.H7.Witness

namespace FastifyCodeCert.BugInjection.Historical.H7

open FastifyCodeCert.Spec.P4
open ConstellationCore.BugCert

theorem clean_benign_no_crash : (fcEvalH7Clean benignNoTimeoutW).uncaughtCrash = false := rfl

theorem clean_handles_all_three_timeout_races :
    (fcEvalH7Clean streamingTimeoutW).streamAborted = true ∧
    (fcEvalH7Clean onErrorTimeoutW).uncaughtCrash = false ∧
    (fcEvalH7Clean staleOnSendTimeoutW).stalePayloadDiscarded = true :=
  ⟨rfl, rfl, rfl⟩

theorem clean_ne_buggy_h7 : fcEvalH7Clean ≠ fcEvalH7Buggy :=
  nonvacuous_separates fcEvalH7Clean fcEvalH7Buggy streamingTimeoutW
    (disproof_of_proj_ne (fun o => o.uncaughtCrash) (by decide))

end FastifyCodeCert.BugInjection.Historical.H7
