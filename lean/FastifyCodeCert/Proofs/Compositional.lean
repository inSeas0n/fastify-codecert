/-
  FastifyCodeCert.Proofs.Compositional — Pillar P5 Compositional Safety, Dual-TCB & Pairwise Separation
  Directly consumes `ConstellationCore.CertComb`, `ConstellationCore.PairwiseWitness`,
  `ConstellationCore.ByteSec`, `ConstellationCore.BugCert`, and Pillars P1-P4.
  Pure-Init Lean 4.37.0 (0 sorry, 0 Classical.choice, 0 Quot.sound, axioms <= {propext}).
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Proofs.Http2StreamLifecycle
import FastifyCodeCert.Proofs.BodyMemoryBounds
import FastifyCodeCert.Proofs.HeaderSchemaNormalization
import FastifyCodeCert.Proofs.TimeoutTrailerGuard

namespace FastifyCodeCert.Proofs.Compositional

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P1
open FastifyCodeCert.Spec.P2
open FastifyCodeCert.Spec.P3
open FastifyCodeCert.Spec.P4
open FastifyCodeCert.Proofs.P1
open FastifyCodeCert.Proofs.P2
open FastifyCodeCert.Proofs.P3
open FastifyCodeCert.Proofs.P4
open ConstellationCore.CertComb
open ConstellationCore.PairwiseWitness
open ConstellationCore.ByteSec
open ConstellationCore.BugCert

/-- FY09 Capstone Theorem: Universal 4-pillar conjunction across ALL 8 Fastify v5.12.10
    security invariants (`H1`–`H8`) holds simultaneously for arbitrary request/stream/schema/timeout inputs. -/
theorem fy09_fastify_four_pillar_crown
    (inp1 : H1StreamInput)
    (inp2 : H2DisconnectInput)
    (limit3 : Nat) (chunks3 : List Nat) (htiny3 : fcAllTinyChunks chunks3)
    (inp4 : H4Input)
    (inp5 : H5Input)
    (inp6 : H6Input)
    (inp7 : H7TimeoutInput)
    (inp8 : H8Input) :
    let o1 := fcEvalH1Clean inp1
    let o2 := fcEvalH2Clean inp2
    let o3 := fcRunRawBodyClean limit3 chunks3
    let o4 := fcEvalH4Clean inp4
    let o5 := fcEvalH5Clean inp5
    let o6 := fcEvalH6Clean inp6
    let o7 := fcEvalH7Clean inp7
    let o8 := fcEvalH8Clean inp8
    H1Http2ResetReleaseSpec o1.kind o1.isHttp2 o1.streamClosed
      o1.payloadReleased o1.pipedOrRead o1.leakedStreams ∧
    H2EarlyDisconnectAuthSpec o2.authRejected o2.clientDisconnected o2.replySent
      o2.replyThenResolved o2.handlerExecuted ∧
    H3BodyChunkCoalesceSpec fcRawBodyMaxChunks o3.bodyLimit
      o3.pendingChunks o3.receivedLength o3.bodyAccepted ∧
    H4HeaderCaseNormSpec o4.allHeaderKeysLower o4.depViolated o4.requestAccepted ∧
    H5BoolFalseSchemaSpec o5.isBoolFalse o5.validatorCompiled o5.requestAccepted ∧
    H6RegisteredIdHeaderSpec o6.hasRootId o6.hasExternalRef o6.compiledHasRootId
      o6.normalizedCompiled o6.constraintViolated o6.requestAccepted ∧
    H7HandlerTimeoutSafetySpec o7.timeoutFired o7.headersSent o7.streamAborted
      o7.uncaughtCrash o7.stalePayloadWritten ∧
    H8TrailerAndPropNamesSpec o8.isHttp2 o8.hasTrailers o8.transferEncodingSet o8.h2Crash
      o8.propNamesLowercased o8.valueCasePreserved o8.forbiddenHeaderSent o8.requestAccepted :=
  ⟨h1_clean_satisfies_spec inp1,
   h2_clean_satisfies_spec inp2,
   h3_exec_clean_satisfies_spec limit3 chunks3 htiny3,
   h4_clean_satisfies_spec inp4,
   h5_clean_satisfies_spec inp5,
   h6_clean_satisfies_spec inp6,
   h7_clean_satisfies_spec inp7,
   h8_clean_satisfies_spec inp8⟩

/-- FY10 Anti-Goodhart Dual-TCB Dominance: If project-owned Tier-1 LOC satisfies `<= 5%`
    excluding vendored `ConstellationCoreSingle.lean` (`v1.7.0`), then the inclusive full-repo
    ratio is automatically `<= 5%` (`[]` zero-axiom). -/
theorem fy10_dual_tcb_dominance (tier1 owned vendor : Nat)
    (hExVendor : tier1 * 100 ≤ 5 * owned) :
    tier1 * 100 ≤ 5 * (owned + vendor) := by
  have h1 : 5 * owned ≤ 5 * (owned + vendor) :=
    Nat.mul_le_mul_left 5 (Nat.le_add_right owned vendor)
  exact Nat.le_trans hExVendor h1

/-- Anti-Goodhart gaming refutation witness: a 5,800-LOC vendored canon CANNOT rescue an 80-LOC
    Tier-1 breach over a 1,000-LOC project-owned base (`8% > 5%` ex-vendor vs `1.18% <= 5%` inclusive). -/
theorem fy10_anti_goodhart_gaming_refuted :
    ¬ (80 * 100 ≤ 5 * 1000) ∧ (80 * 100 ≤ 5 * (1000 + 5800)) :=
  ⟨by decide, by decide⟩

/-- Pairwise separation of all 10 FastifyCodeCert bug/mutant slot IDs (`H1..H8, M1..M2`)
    directly consuming `ConstellationCore.PairwiseWitness.checkAllNatPairs_sound`. -/
def fcWitnessSlotIds : List Nat := [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]

theorem pairwise_witness_slots_disjoint :
    ∀ i j, (hi : i < fcWitnessSlotIds.length) → (hj : j < fcWitnessSlotIds.length) →
      i < j → decide (fcWitnessSlotIds[i] ≠ fcWitnessSlotIds[j]) = true :=
  checkAllNatPairs_sound (fun a b => decide (a ≠ b)) fcWitnessSlotIds (by decide)

/-- Batch policy verification theorem consuming `ConstellationCore.CertComb.checkAll_sound`. -/
theorem batch_pillar_flags_all_ok (flags : List Bool) (h : checkAll (fun b => b) flags = true) :
    ∀ b, b ∈ flags → b = true :=
  checkAll_sound (fun b => b) flags h

/-- Byte-window slice containment theorem consuming `ConstellationCore.ByteSec.sliceInBounds_sound`. -/
theorem body_chunk_window_safe (off len cap : Nat) (h : sliceInBounds off len cap = true) :
    noOverflowWindow off len cap :=
  sliceInBounds_sound off len cap h

/-- Parity matrix completeness theorem consuming `ConstellationCore.BugCert.countParityMatches_eq_length_of_allMatch`. -/
theorem parity_rows_exact_agreement (rows : List ParityRow) (h : allParityMatch rows = true) :
    countParityMatches rows = rows.length :=
  countParityMatches_eq_length_of_allMatch rows h

/-- Multi-clause slot summary theorem consuming `ConstellationCore.BugCert.allSlotsPass_sound`. -/
theorem all_bug_slots_verified (slots : List SlotSummary) (h : allSlotsPass slots = true) :
    ∀ s, s ∈ slots → ∀ c, c ∈ s.clauses → c = ClauseResult.pass :=
  allSlotsPass_sound slots h

end FastifyCodeCert.Proofs.Compositional
