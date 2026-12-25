/-
  BugInjection H4 NonVacuity — Separates clean v5.12.10 recursive normalization from `CVE-2026-84428`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Proofs.HeaderSchemaNormalization
import FastifyCodeCert.BugInjection.Historical.H4.Witness

namespace FastifyCodeCert.BugInjection.Historical.H4

open FastifyCodeCert.Spec.P3
open ConstellationCore.BugCert

theorem clean_accepts_benign : (fcEvalH4Clean benignDepPassW).requestAccepted = true := rfl

theorem clean_rejects_dep_and_nested_bypass :
    (fcEvalH4Clean depHeaderBypassW).requestAccepted = false ∧
    (fcEvalH4Clean nestedAllOfHeaderW).requestAccepted = false :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy_h4 : fcEvalH4Clean ≠ fcEvalH4Buggy :=
  nonvacuous_separates fcEvalH4Clean fcEvalH4Buggy depHeaderBypassW
    (disproof_of_proj_ne (fun o => o.requestAccepted) (by decide))

end FastifyCodeCert.BugInjection.Historical.H4
