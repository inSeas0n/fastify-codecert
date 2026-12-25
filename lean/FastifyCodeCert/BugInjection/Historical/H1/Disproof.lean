/-
  BugInjection H1 Disproof — Reverted `lib/reply.js` violates `H1Http2ResetReleaseSpec`
  and `fcH1SysBuggy` operational safety (`ConstellationCore.BugCert.obsSys_buggy_refutes_safe`).
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.Http2StreamLifecycle
import FastifyCodeCert.BugInjection.Historical.H1.Witness

namespace FastifyCodeCert.BugInjection.Historical.H1

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P1
open ConstellationCore.Protocol
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := fcEvalH1Buggy h2ResetNodeStreamW
       H1Http2ResetReleaseSpec o.kind o.isHttp2 o.streamClosed
         o.payloadReleased o.pipedOrRead o.leakedStreams) := by
  intro h
  have hleak : (fcEvalH1Buggy h2ResetNodeStreamW).leakedStreams = 0 := h.2
  exact Nat.noConfusion hleak

theorem buggy_web_stream_also_leaks :
    (fcEvalH1Buggy h2ResetWebStreamW).leakedStreams = 1 ∧
    (fcEvalH1Buggy h2ResetWebStreamW).payloadReleased = false :=
  ⟨rfl, rfl⟩

theorem buggy_obs_not_safe :
    ¬ (∀ st, Reachable (fcH1SysBuggy .nodeStream true true) st → noViolation st) := by
  let s0 : H1State :=
    { kind := .nodeStream, isHttp2 := true, streamClosed := true,
      sentCalled := false, payloadReleased := false, pipedOrRead := false }
  let s1 : H1State :=
    { kind := .nodeStream, isHttp2 := true, streamClosed := true,
      sentCalled := true, payloadReleased := false, pipedOrRead := true }
  exact obsSys_buggy_refutes_safe (s0 := s0) (s1 := s1) rfl
    (fcH1StepBuggy.sendStreamBuggy s0 rfl) rfl

theorem buggy_not_forall_safe :
    ¬ (∀ inp, decide ((fcEvalH1Buggy inp).leakedStreams = 0) = true) :=
  disproof_forall_bool (fun inp => decide ((fcEvalH1Buggy inp).leakedStreams = 0))
    h2ResetNodeStreamW rfl

end FastifyCodeCert.BugInjection.Historical.H1
