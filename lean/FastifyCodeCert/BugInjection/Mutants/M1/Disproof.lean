/-
  BugInjection M1 Disproof — Mutant M1 omitting `receivedLength > limit` violates
  `fcRawBodySysBuggyM1` operational safety (`obsSys_buggy_refutes_safe`) and `H3BodyChunkCoalesceSpec`.
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.BodyMemoryBounds
import FastifyCodeCert.BugInjection.Mutants.M1.Witness

namespace FastifyCodeCert.BugInjection.Mutants.M1

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P2
open ConstellationCore.Protocol
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (∀ st, Reachable (fcRawBodySysBuggyM1 limitM1W) st → noViolation st) := by
  let s0 := fcRawBodyInitState limitM1W
  let s1 := fcRawBodyStepFnBuggyM1 s0 65
  exact obsSys_buggy_refutes_safe (s0 := s0) (s1 := s1) rfl
    (fcRawBodyStepBuggyM1.recvTinyChunk s0 65 (by decide)) rfl

theorem buggy_exec_not_safe :
    ¬ (let o := fcRunRawBodyBuggyM1 limitM1W oversizedChunkW
       H3BodyChunkCoalesceSpec fcRawBodyMaxChunks o.bodyLimit
         o.pendingChunks o.receivedLength o.bodyAccepted) := by
  intro h
  have hrej : (fcRunRawBodyBuggyM1 limitM1W oversizedChunkW).bodyAccepted = false := h.2 (by decide)
  exact Bool.noConfusion hrej

theorem buggy_not_forall_safe :
    ¬ (∀ chunks,
        let o := fcRunRawBodyBuggyM1 limitM1W chunks
        (!(decide (o.bodyLimit < o.receivedLength)) || !o.bodyAccepted) = true) :=
  disproof_forall_bool
    (fun chunks =>
      let o := fcRunRawBodyBuggyM1 limitM1W chunks
      !(decide (o.bodyLimit < o.receivedLength)) || !o.bodyAccepted)
    oversizedChunkW rfl

end FastifyCodeCert.BugInjection.Mutants.M1
