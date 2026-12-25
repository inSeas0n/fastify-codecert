/-
  BugInjection H8 NonVacuity — Separates clean v5.12.10 HTTP/2 trailer & `propertyNames` guards from `H8`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Proofs.TimeoutTrailerGuard
import FastifyCodeCert.BugInjection.Historical.H8.Witness

namespace FastifyCodeCert.BugInjection.Historical.H8

open FastifyCodeCert.Spec.P4
open ConstellationCore.BugCert

theorem clean_accepts_benign : (fcEvalH8Clean benignHttp1TrailerW).requestAccepted = true := rfl

theorem clean_blocks_h2_te_and_forbids_propname :
    (fcEvalH8Clean h2TrailerAndPropNamesW).transferEncodingSet = false ∧
    (fcEvalH8Clean h2TrailerAndPropNamesW).h2Crash = false ∧
    (fcEvalH8Clean h2TrailerAndPropNamesW).propNamesLowercased = true ∧
    (fcEvalH8Clean h2TrailerAndPropNamesW).valueCasePreserved = true ∧
    (fcEvalH8Clean h2TrailerAndPropNamesW).requestAccepted = false :=
  ⟨rfl, rfl, rfl, rfl, rfl⟩

theorem clean_ne_buggy_h8 : fcEvalH8Clean ≠ fcEvalH8Buggy :=
  nonvacuous_separates fcEvalH8Clean fcEvalH8Buggy h2TrailerAndPropNamesW
    (disproof_of_proj_ne (fun o => o.h2Crash) (by decide))

end FastifyCodeCert.BugInjection.Historical.H8
