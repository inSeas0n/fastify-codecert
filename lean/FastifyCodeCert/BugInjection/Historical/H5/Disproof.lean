/-
  BugInjection H5 Disproof — Reverted truthiness check skips `false` schemas, violating `H5BoolFalseSchemaSpec`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.HeaderSchemaNormalization
import FastifyCodeCert.BugInjection.Historical.H5.Witness

namespace FastifyCodeCert.BugInjection.Historical.H5

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P3
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := fcEvalH5Buggy boolFalseHeadersW
       H5BoolFalseSchemaSpec o.isBoolFalse o.validatorCompiled o.requestAccepted) := by
  intro h
  have hc : (fcEvalH5Buggy boolFalseHeadersW).validatorCompiled = true := (h rfl).1
  exact Bool.noConfusion hc

theorem buggy_query_and_body_content_false_bypass :
    (fcEvalH5Buggy boolFalseQueryAliasW).requestAccepted = true ∧
    (fcEvalH5Buggy boolFalseBodyContentW).requestAccepted = true :=
  ⟨rfl, rfl⟩

theorem buggy_not_forall_safe :
    ¬ (∀ inp, (!(fcEvalH5Buggy inp).isBoolFalse || !(fcEvalH5Buggy inp).requestAccepted) = true) :=
  disproof_forall_bool
    (fun inp => !(fcEvalH5Buggy inp).isBoolFalse || !(fcEvalH5Buggy inp).requestAccepted)
    boolFalseHeadersW rfl

end FastifyCodeCert.BugInjection.Historical.H5
