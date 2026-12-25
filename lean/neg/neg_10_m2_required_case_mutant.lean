-- Negative Control 10 (M2): Mutant M2 skipping `required` key lowercasing leaves uppercase headers.
import FastifyCodeCert.BugInjection.Mutants.M2.Witness

open FastifyCodeCert.Spec.P3
open FastifyCodeCert.BugInjection.Mutants.M2

theorem neg_10_m2_buggy_lowercases_required :
    (fcEvalM2Buggy requiredHeaderMutantW).allHeaderKeysLower = true := by
  decide
