/-
  BugInjection H6 Disproof — Reverted `lib/validation.js` retaining root `$id` violates `H6RegisteredIdHeaderSpec`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.HeaderSchemaNormalization
import FastifyCodeCert.BugInjection.Historical.H6.Witness

namespace FastifyCodeCert.BugInjection.Historical.H6

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P3
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := fcEvalH6Buggy registeredIdHeaderW
       H6RegisteredIdHeaderSpec o.hasRootId o.hasExternalRef o.compiledHasRootId
         o.normalizedCompiled o.constraintViolated o.requestAccepted) := by
  intro h
  have hstrip : (fcEvalH6Buggy registeredIdHeaderW).compiledHasRootId = false := (h.1 rfl rfl).1
  exact Bool.noConfusion hstrip

theorem buggy_accepts_violated_registered_id_header :
    (fcEvalH6Buggy registeredIdHeaderW).requestAccepted = true := rfl

theorem buggy_not_forall_safe :
    ¬ (∀ inp, (!(inp.hasRootId && !inp.hasExternalRef) || !(fcEvalH6Buggy inp).compiledHasRootId) = true) :=
  disproof_forall_bool
    (fun inp => !(inp.hasRootId && !inp.hasExternalRef) || !(fcEvalH6Buggy inp).compiledHasRootId)
    registeredIdHeaderW rfl

end FastifyCodeCert.BugInjection.Historical.H6
