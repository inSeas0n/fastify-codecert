/-
  BugInjection H5 NonVacuity — Separates clean v5.12.10 explicit `!== undefined` check from `CVE-2026-84469`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Proofs.HeaderSchemaNormalization
import FastifyCodeCert.BugInjection.Historical.H5.Witness

namespace FastifyCodeCert.BugInjection.Historical.H5

open FastifyCodeCert.Spec.P3
open ConstellationCore.BugCert

theorem clean_accepts_benign : (fcEvalH5Clean benignObjSchemaW).requestAccepted = true := rfl

theorem clean_rejects_bool_false_all_parts :
    (fcEvalH5Clean boolFalseHeadersW).requestAccepted = false ∧
    (fcEvalH5Clean boolFalseQueryAliasW).requestAccepted = false ∧
    (fcEvalH5Clean boolFalseBodyContentW).requestAccepted = false :=
  ⟨rfl, rfl, rfl⟩

theorem clean_ne_buggy_h5 : fcEvalH5Clean ≠ fcEvalH5Buggy :=
  nonvacuous_separates fcEvalH5Clean fcEvalH5Buggy boolFalseHeadersW
    (disproof_of_proj_ne (fun o => o.validatorCompiled) (by decide))

end FastifyCodeCert.BugInjection.Historical.H5
