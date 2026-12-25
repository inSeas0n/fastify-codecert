/-
  BugInjection H4 Disproof — Reverted top-level-only header normalizer violates `H4HeaderCaseNormSpec`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.HeaderSchemaNormalization
import FastifyCodeCert.BugInjection.Historical.H4.Witness

namespace FastifyCodeCert.BugInjection.Historical.H4

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P3
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := fcEvalH4Buggy depHeaderBypassW
       H4HeaderCaseNormSpec o.allHeaderKeysLower o.depViolated o.requestAccepted) := by
  intro h
  have hl : (fcEvalH4Buggy depHeaderBypassW).allHeaderKeysLower = true := h.1
  exact Bool.noConfusion hl

theorem buggy_nested_allOf_also_bypasses :
    (fcEvalH4Buggy nestedAllOfHeaderW).allHeaderKeysLower = false ∧
    (fcEvalH4Buggy nestedAllOfHeaderW).requestAccepted = true :=
  ⟨rfl, rfl⟩

theorem buggy_not_forall_safe :
    ¬ (∀ inp, (fcEvalH4Buggy inp).allHeaderKeysLower = true) :=
  disproof_forall_bool (fun inp => (fcEvalH4Buggy inp).allHeaderKeysLower) depHeaderBypassW rfl

end FastifyCodeCert.BugInjection.Historical.H4
