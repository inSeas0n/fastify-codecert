/-
  BugInjection H8 Disproof — Reverted HTTP/2 trailer `Transfer-Encoding` & case-sensitive `propertyNames`
  violate `H8TrailerAndPropNamesSpec`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.TimeoutTrailerGuard
import FastifyCodeCert.BugInjection.Historical.H8.Witness

namespace FastifyCodeCert.BugInjection.Historical.H8

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P4
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := fcEvalH8Buggy h2TrailerAndPropNamesW
       H8TrailerAndPropNamesSpec o.isHttp2 o.hasTrailers o.transferEncodingSet o.h2Crash
         o.propNamesLowercased o.valueCasePreserved o.forbiddenHeaderSent o.requestAccepted) := by
  intro h
  have hnoTe : (fcEvalH8Buggy h2TrailerAndPropNamesW).transferEncodingSet = false := (h.1 rfl rfl).1
  exact Bool.noConfusion hnoTe

theorem buggy_propnames_also_bypasses :
    (fcEvalH8Buggy h2TrailerAndPropNamesW).propNamesLowercased = false ∧
    (fcEvalH8Buggy h2TrailerAndPropNamesW).requestAccepted = true :=
  ⟨rfl, rfl⟩

theorem buggy_not_forall_safe :
    ¬ (∀ inp, (!(fcEvalH8Buggy inp).h2Crash) = true) :=
  disproof_forall_bool (fun inp => !(fcEvalH8Buggy inp).h2Crash) h2TrailerAndPropNamesW rfl

end FastifyCodeCert.BugInjection.Historical.H8
