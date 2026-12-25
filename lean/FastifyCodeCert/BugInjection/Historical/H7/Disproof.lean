/-
  BugInjection H7 Disproof — Reverted `handlerTimeout` violates `H7HandlerTimeoutSafetySpec`
  and operational `fcH7SysBuggy` safety (`obsSys_buggy_refutes_safe`).
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.TimeoutTrailerGuard
import FastifyCodeCert.BugInjection.Historical.H7.Witness

namespace FastifyCodeCert.BugInjection.Historical.H7

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P4
open ConstellationCore.Protocol
open ConstellationCore.BugCert

theorem buggy_not_safe :
    ¬ (∀ st, Reachable (fcH7SysBuggy true false) st → noViolation st) := by
  let s0 : H7State :=
    { timerActive := true, timerTokenValid := true, timeoutOwned := false, headersSent := true,
      runningOnError := false, streamAborted := false,
      uncaughtCrash := false, stalePayloadWritten := false, discardedCount := 0 }
  let s1 : H7State :=
    { s0 with timerActive := false, timeoutOwned := true, streamAborted := false }
  let s2 : H7State :=
    { s1 with uncaughtCrash := true }
  intro hsafe
  have hr0 : Reachable (fcH7SysBuggy true false) ⟨s0, false⟩ :=
    Reachable.init ⟨rfl, rfl⟩
  have hr1 : Reachable (fcH7SysBuggy true false) ⟨s1, true⟩ :=
    Reachable.step hr0 ⟨fcH7StepBuggy.fireOnStreamingBuggy s0 rfl rfl, rfl⟩
  have hr2 : Reachable (fcH7SysBuggy true false) ⟨s2, true⟩ :=
    Reachable.step hr1 ⟨fcH7StepBuggy.writeAfterHeadersCrash s1 rfl rfl rfl, rfl⟩
  have hnv : noViolation ⟨s2, true⟩ := hsafe ⟨s2, true⟩ hr2
  exact Bool.noConfusion hnv

theorem buggy_exec_not_safe :
    ¬ (let o := fcEvalH7Buggy streamingTimeoutW
       H7HandlerTimeoutSafetySpec o.timeoutFired o.headersSent o.streamAborted
         o.uncaughtCrash o.stalePayloadWritten) := by
  intro h
  exact Bool.noConfusion h.1

theorem buggy_onError_obs_not_safe :
    ¬ (∀ st, Reachable (fcH7SysBuggy false true) st → noViolation st) := by
  let s0 : H7State :=
    { timerActive := true, timerTokenValid := true, timeoutOwned := false, headersSent := false,
      runningOnError := true, streamAborted := false,
      uncaughtCrash := false, stalePayloadWritten := false, discardedCount := 0 }
  let s1 : H7State :=
    { s0 with timerActive := false, timeoutOwned := true, uncaughtCrash := true }
  exact obsSys_buggy_refutes_safe (s0 := s0) (s1 := s1) rfl
    (fcH7StepBuggy.fireDuringOnErrorCrash s0 rfl rfl rfl) rfl

theorem buggy_stale_onsend_obs_not_safe :
    ¬ (∀ st, Reachable (fcH7SysBuggy false false) st → noViolation st) := by
  let s0 : H7State :=
    { timerActive := true, timerTokenValid := true, timeoutOwned := false, headersSent := false,
      runningOnError := false, streamAborted := false,
      uncaughtCrash := false, stalePayloadWritten := false, discardedCount := 0 }
  let s1 : H7State :=
    { s0 with timerActive := false, timeoutOwned := true, runningOnError := true }
  let s2 : H7State :=
    { s1 with stalePayloadWritten := true }
  intro hsafe
  have hr0 : Reachable (fcH7SysBuggy false false) ⟨s0, false⟩ :=
    Reachable.init ⟨rfl, rfl⟩
  have hr1 : Reachable (fcH7SysBuggy false false) ⟨s1, false⟩ :=
    Reachable.step hr0 ⟨fcH7StepBuggy.fireTakeOverBuggy s0 rfl rfl rfl, rfl⟩
  have hr2 : Reachable (fcH7SysBuggy false false) ⟨s2, true⟩ :=
    Reachable.step hr1 ⟨fcH7StepBuggy.staleOnSendWrites s1 rfl rfl, rfl⟩
  have hnv : noViolation ⟨s2, true⟩ := hsafe ⟨s2, true⟩ hr2
  exact Bool.noConfusion hnv

theorem buggy_stale_onsend_writes_payload :
    (fcEvalH7Buggy staleOnSendTimeoutW).stalePayloadWritten = true := rfl

theorem buggy_not_forall_safe :
    ¬ (∀ inp, (!(fcEvalH7Buggy inp).uncaughtCrash) = true) :=
  disproof_forall_bool (fun inp => !(fcEvalH7Buggy inp).uncaughtCrash) streamingTimeoutW rfl

end FastifyCodeCert.BugInjection.Historical.H7
