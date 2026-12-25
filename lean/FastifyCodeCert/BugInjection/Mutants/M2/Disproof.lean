/-
  BugInjection M2 Disproof — Mutant M2 skipping `required` key lowercasing violates `H4HeaderCaseNormSpec`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.HeaderSchemaNormalization
import FastifyCodeCert.BugInjection.Mutants.M2.Witness

namespace FastifyCodeCert.BugInjection.Mutants.M2

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P3
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := fcEvalM2Buggy requiredHeaderMutantW
       H4HeaderCaseNormSpec o.allHeaderKeysLower o.depViolated o.requestAccepted) := by
  intro h
  have hl : (fcEvalM2Buggy requiredHeaderMutantW).allHeaderKeysLower = true := h.1
  exact Bool.noConfusion hl

theorem buggy_accepts_forbidden_negated_required_header :
    (fcEvalM2Buggy requiredHeaderMutantW).requestAccepted = true := rfl

theorem buggy_not_forall_safe :
    ¬ (∀ inp, (fcEvalM2Buggy inp).allHeaderKeysLower = true) :=
  disproof_forall_bool (fun inp => (fcEvalM2Buggy inp).allHeaderKeysLower) requiredHeaderMutantW rfl

end FastifyCodeCert.BugInjection.Mutants.M2
