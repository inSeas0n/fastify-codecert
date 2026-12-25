/-
  BugInjection H6 NonVacuity — Separates clean v5.12.10 root `$id` stripping from `CVE-2026-147708`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Proofs.HeaderSchemaNormalization
import FastifyCodeCert.BugInjection.Historical.H6.Witness

namespace FastifyCodeCert.BugInjection.Historical.H6

open FastifyCodeCert.Spec.P3
open ConstellationCore.BugCert

theorem clean_accepts_benign : (fcEvalH6Clean benignRegisteredIdPassW).requestAccepted = true := rfl

theorem clean_strips_id_and_rejects_violation :
    (fcEvalH6Clean registeredIdHeaderW).compiledHasRootId = false ∧
    (fcEvalH6Clean registeredIdHeaderW).requestAccepted = false :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy_h6 : fcEvalH6Clean ≠ fcEvalH6Buggy :=
  nonvacuous_separates fcEvalH6Clean fcEvalH6Buggy registeredIdHeaderW
    (disproof_of_proj_ne (fun o => o.compiledHasRootId) (by decide))

end FastifyCodeCert.BugInjection.Historical.H6
