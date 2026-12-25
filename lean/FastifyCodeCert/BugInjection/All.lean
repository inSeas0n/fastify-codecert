/-
  FastifyCodeCert.BugInjection.All — Unified Barrel Re-Export of All 10 Non-Vacuity & Disproof Modules
  (8 Historical Advisories H1-H8 + 2 Structural Mutants M1-M2 via `ConstellationCore.BugCert`).
  Pure-Init Lean 4.37.0 (0 sorry, 0 Classical.choice, 0 Quot.sound, axioms <= {propext}).
-/
import FastifyCodeCert.BugInjection.Historical.H1.Witness
import FastifyCodeCert.BugInjection.Historical.H1.NonVacuity
import FastifyCodeCert.BugInjection.Historical.H1.Disproof
import FastifyCodeCert.BugInjection.Historical.H2.Witness
import FastifyCodeCert.BugInjection.Historical.H2.NonVacuity
import FastifyCodeCert.BugInjection.Historical.H2.Disproof
import FastifyCodeCert.BugInjection.Historical.H3.Witness
import FastifyCodeCert.BugInjection.Historical.H3.NonVacuity
import FastifyCodeCert.BugInjection.Historical.H3.Disproof
import FastifyCodeCert.BugInjection.Historical.H4.Witness
import FastifyCodeCert.BugInjection.Historical.H4.NonVacuity
import FastifyCodeCert.BugInjection.Historical.H4.Disproof
import FastifyCodeCert.BugInjection.Historical.H5.Witness
import FastifyCodeCert.BugInjection.Historical.H5.NonVacuity
import FastifyCodeCert.BugInjection.Historical.H5.Disproof
import FastifyCodeCert.BugInjection.Historical.H6.Witness
import FastifyCodeCert.BugInjection.Historical.H6.NonVacuity
import FastifyCodeCert.BugInjection.Historical.H6.Disproof
import FastifyCodeCert.BugInjection.Historical.H7.Witness
import FastifyCodeCert.BugInjection.Historical.H7.NonVacuity
import FastifyCodeCert.BugInjection.Historical.H7.Disproof
import FastifyCodeCert.BugInjection.Historical.H8.Witness
import FastifyCodeCert.BugInjection.Historical.H8.NonVacuity
import FastifyCodeCert.BugInjection.Historical.H8.Disproof
import FastifyCodeCert.BugInjection.Mutants.M1.Witness
import FastifyCodeCert.BugInjection.Mutants.M1.NonVacuity
import FastifyCodeCert.BugInjection.Mutants.M1.Disproof
import FastifyCodeCert.BugInjection.Mutants.M2.Witness
import FastifyCodeCert.BugInjection.Mutants.M2.NonVacuity
import FastifyCodeCert.BugInjection.Mutants.M2.Disproof

namespace FastifyCodeCert.BugInjection

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P1
open FastifyCodeCert.Spec.P2
open FastifyCodeCert.Spec.P3
open FastifyCodeCert.Spec.P4
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-- Master conjunction proving all 10 `fastify/fastify` bug/mutant reversions (`H1`-`H8`, `M1`-`M2`)
    strictly falsify their corresponding Tier-1 security specifications. -/
theorem all_ten_reversions_disproved :
    (¬ (let o := fcEvalH1Buggy Historical.H1.h2ResetNodeStreamW
        H1Http2ResetReleaseSpec o.kind o.isHttp2 o.streamClosed
          o.payloadReleased o.pipedOrRead o.leakedStreams)) ∧
    (¬ (let o := fcEvalH2Buggy Historical.H2.earlyDisconnectAuthW
        H2EarlyDisconnectAuthSpec o.authRejected o.clientDisconnected o.replySent
          o.replyThenResolved o.handlerExecuted)) ∧
    (¬ (∀ st, Reachable (fcRawBodySysBuggyH3 Historical.H3.limitW) st → noViolation st)) ∧
    (¬ (let o := fcEvalH4Buggy Historical.H4.depHeaderBypassW
        H4HeaderCaseNormSpec o.allHeaderKeysLower o.depViolated o.requestAccepted)) ∧
    (¬ (let o := fcEvalH5Buggy Historical.H5.boolFalseHeadersW
        H5BoolFalseSchemaSpec o.isBoolFalse o.validatorCompiled o.requestAccepted)) ∧
    (¬ (let o := fcEvalH6Buggy Historical.H6.registeredIdHeaderW
        H6RegisteredIdHeaderSpec o.hasRootId o.hasExternalRef o.compiledHasRootId
          o.normalizedCompiled o.constraintViolated o.requestAccepted)) ∧
    (¬ (∀ st, Reachable (fcH7SysBuggy true false) st → noViolation st)) ∧
    (¬ (let o := fcEvalH8Buggy Historical.H8.h2TrailerAndPropNamesW
        H8TrailerAndPropNamesSpec o.isHttp2 o.hasTrailers o.transferEncodingSet o.h2Crash
          o.propNamesLowercased o.valueCasePreserved o.forbiddenHeaderSent o.requestAccepted)) ∧
    (¬ (∀ st, Reachable (fcRawBodySysBuggyM1 Mutants.M1.limitM1W) st → noViolation st)) ∧
    (¬ (let o := fcEvalM2Buggy Mutants.M2.requiredHeaderMutantW
        H4HeaderCaseNormSpec o.allHeaderKeysLower o.depViolated o.requestAccepted)) :=
  ⟨Historical.H1.buggy_not_safe,
   Historical.H2.buggy_not_safe,
   Historical.H3.buggy_not_safe,
   Historical.H4.buggy_not_safe,
   Historical.H5.buggy_not_safe,
   Historical.H6.buggy_not_safe,
   Historical.H7.buggy_not_safe,
   Historical.H8.buggy_not_safe,
   Mutants.M1.buggy_not_safe,
   Mutants.M2.buggy_not_safe⟩

end FastifyCodeCert.BugInjection
