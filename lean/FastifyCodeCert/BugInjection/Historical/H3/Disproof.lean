/-
  BugInjection H3 Disproof — Reverted `rawBody()` without chunk coalescing violates
  `H3BodyChunkCoalesceSpec` and operational `fcRawBodySysBuggyH3` reachability safety.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.BodyMemoryBounds
import FastifyCodeCert.Proofs.BodyMemoryBounds
import FastifyCodeCert.BugInjection.Historical.H3.Witness

namespace FastifyCodeCert.BugInjection.Historical.H3

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P2
open FastifyCodeCert.Proofs.P2
open ConstellationCore.Protocol
open ConstellationCore.BugCert

theorem buggy_256_exact :
    fcRunRawBodyBuggyH3 limitW tinyChunks256W =
      { bodyLimit := 1024, receivedLength := 256, pendingChunks := 256,
        batchLength := 256, mergedChunks := 0, bodyAccepted := true } :=
  fcRunRawBodyBuggyH3Aux_repeat1 256 (fcRawBodyInitState limitW) rfl (by decide)

theorem buggy_exec_not_safe :
    ¬ (let o := fcRunRawBodyBuggyH3 limitW tinyChunks256W
       H3BodyChunkCoalesceSpec fcRawBodyMaxChunks o.bodyLimit
         o.pendingChunks o.receivedLength o.bodyAccepted) := by
  intro h
  have hlt : (fcRunRawBodyBuggyH3 limitW tinyChunks256W).pendingChunks < fcRawBodyMaxChunks := h.1
  rw [buggy_256_exact] at hlt
  exact Nat.lt_irrefl 256 hlt

private theorem reach_buggy_repeat (n : Nat) :
    ∀ s0 (st0 : ObsState H3RawBodyState),
      st0.core = s0 →
      Reachable (fcRawBodySysBuggyH3 limitW) st0 →
      ∃ stEnd,
        stEnd.core = fcRunRawBodyBuggyH3Aux s0 (fcRepeatChunk n 1) ∧
        Reachable (fcRawBodySysBuggyH3 limitW) stEnd ∧
        (fcRawBodyViol stEnd.core = true → stEnd.violated = true) := by
  induction n with
  | zero =>
    intro s0 st0 hcore hr
    refine ⟨st0, hcore, hr, ?_⟩
    intro hv
    cases hr with
    | init hinit =>
      rw [hinit.2, hv]
    | step _ hstep =>
      rw [hstep.2, hv]
      exact Bool.or_true _
  | succ k ih =>
    intro s0 st0 hcore hr
    let sNext := fcRawBodyStepFnBuggyH3 s0 1
    let stNext : ObsState H3RawBodyState :=
      ⟨sNext, st0.violated || fcRawBodyViol sNext⟩
    have hstep : obsStep fcRawBodyStepBuggyH3 fcRawBodyViol st0 stNext := by
      refine ⟨?_, rfl⟩
      rw [hcore]
      exact fcRawBodyStepBuggyH3.recvTinyChunk s0 1 (by decide)
    have hrNext : Reachable (fcRawBodySysBuggyH3 limitW) stNext :=
      Reachable.step hr hstep
    exact ih sNext stNext rfl hrNext

theorem buggy_not_safe :
    ¬ (∀ st, Reachable (fcRawBodySysBuggyH3 limitW) st → noViolation st) := by
  intro hall
  let s0 := fcRawBodyInitState limitW
  let st0 : ObsState H3RawBodyState := ⟨s0, fcRawBodyViol s0⟩
  have hr0 : Reachable (fcRawBodySysBuggyH3 limitW) st0 :=
    Reachable.init ⟨rfl, rfl⟩
  have hex := reach_buggy_repeat 256 s0 st0 rfl hr0
  match hex with
  | ⟨stEnd, hcore, hrEnd, hviolImp⟩ =>
    have hvCore : fcRawBodyViol stEnd.core = true := by
      rw [hcore]
      show fcRawBodyViol (fcRunRawBodyBuggyH3 limitW tinyChunks256W) = true
      rw [buggy_256_exact]
      rfl
    have hvTrue : stEnd.violated = true := hviolImp hvCore
    have hvFalse : stEnd.violated = false := hall stEnd hrEnd
    rw [hvTrue] at hvFalse
    exact Bool.noConfusion hvFalse

theorem buggy_not_forall_safe :
    ¬ (∀ chunks, decide ((fcRunRawBodyBuggyH3 limitW chunks).pendingChunks < fcRawBodyMaxChunks) = true) := by
  have hfalse : decide ((fcRunRawBodyBuggyH3 limitW tinyChunks256W).pendingChunks < fcRawBodyMaxChunks) = false := by
    rw [buggy_256_exact]
    rfl
  exact disproof_forall_bool
    (fun chunks => decide ((fcRunRawBodyBuggyH3 limitW chunks).pendingChunks < fcRawBodyMaxChunks))
    tinyChunks256W hfalse

end FastifyCodeCert.BugInjection.Historical.H3
