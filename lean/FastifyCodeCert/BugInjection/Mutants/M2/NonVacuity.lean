/-
  BugInjection M2 NonVacuity — Separates clean `required` key lowercasing from Mutant M2.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Proofs.HeaderSchemaNormalization
import FastifyCodeCert.BugInjection.Mutants.M2.Witness

namespace FastifyCodeCert.BugInjection.Mutants.M2

open FastifyCodeCert.Spec.P3
open ConstellationCore.BugCert

theorem clean_accepts_benign : (fcEvalH4Clean benignRequiredPassW).requestAccepted = true := rfl

theorem clean_rejects_forbidden_negated_required :
    (fcEvalH4Clean requiredHeaderMutantW).allHeaderKeysLower = true ∧
    (fcEvalH4Clean requiredHeaderMutantW).requestAccepted = false :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy_m2 : fcEvalH4Clean ≠ fcEvalM2Buggy :=
  nonvacuous_separates fcEvalH4Clean fcEvalM2Buggy requiredHeaderMutantW
    (disproof_of_proj_ne (fun o => o.allHeaderKeysLower) (by decide))

end FastifyCodeCert.BugInjection.Mutants.M2
