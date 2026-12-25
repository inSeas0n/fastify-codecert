/-
  BugInjection M1 NonVacuity — Separates clean `bodyLimit` enforcement from Mutant M1.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Proofs.BodyMemoryBounds
import FastifyCodeCert.BugInjection.Mutants.M1.Witness

namespace FastifyCodeCert.BugInjection.Mutants.M1

open FastifyCodeCert.Spec.P2
open ConstellationCore.BugCert

theorem clean_accepts_benign : (fcRunRawBodyClean limitM1W withinLimitChunkW).bodyAccepted = true := rfl

theorem clean_rejects_oversized : (fcRunRawBodyClean limitM1W oversizedChunkW).bodyAccepted = false := rfl

theorem clean_ne_buggy_m1 : fcRunRawBodyClean limitM1W ≠ fcRunRawBodyBuggyM1 limitM1W :=
  nonvacuous_separates (fcRunRawBodyClean limitM1W) (fcRunRawBodyBuggyM1 limitM1W) oversizedChunkW
    (disproof_of_proj_ne (fun o => o.bodyAccepted) (by decide))

end FastifyCodeCert.BugInjection.Mutants.M1
