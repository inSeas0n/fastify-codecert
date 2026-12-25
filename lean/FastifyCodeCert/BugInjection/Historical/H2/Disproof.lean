/-
  BugInjection H2 Disproof — Reverted `Reply.prototype.then` violates `H2EarlyDisconnectAuthSpec`
  and operational `fcH2SysBuggy` safety (`obsSys_buggy_refutes_safe`).
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.Http2StreamLifecycle
import FastifyCodeCert.BugInjection.Historical.H2.Witness

namespace FastifyCodeCert.BugInjection.Historical.H2

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P1
open ConstellationCore.Protocol
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (let o := fcEvalH2Buggy earlyDisconnectAuthW
       H2EarlyDisconnectAuthSpec o.authRejected o.clientDisconnected o.replySent
         o.replyThenResolved o.handlerExecuted) := by
  intro h
  have hne : (fcEvalH2Buggy earlyDisconnectAuthW).handlerExecuted = false := h.2 rfl
  exact Bool.noConfusion hne

theorem buggy_obs_not_safe :
    ¬ (∀ st, Reachable (fcH2SysBuggy true) st → noViolation st) := by
  let s0 : H2State :=
    { authRejected := true, clientDisconnected := false,
      replySent := false, replyThenResolved := false, handlerExecuted := false }
  let s1 : H2State :=
    { authRejected := true, clientDisconnected := true,
      replySent := false, replyThenResolved := true, handlerExecuted := false }
  exact obsSys_buggy_refutes_safe (s0 := s0) (s1 := s1) rfl
    (fcH2StepBuggy.clientDisconnectBuggy s0) rfl

theorem buggy_not_forall_safe :
    ¬ (∀ inp, (!(inp.authRejected && (fcEvalH2Buggy inp).handlerExecuted)) = true) :=
  disproof_forall_bool (fun inp => !(inp.authRejected && (fcEvalH2Buggy inp).handlerExecuted))
    earlyDisconnectAuthW rfl

end FastifyCodeCert.BugInjection.Historical.H2
