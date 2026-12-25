/-
  FastifyCodeCert.Proofs.Http2StreamLifecycle — Pillar P1 Universal Safety Proofs (FY01 & FY02)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.SecuritySpec
import FastifyCodeCert.Spec.Http2StreamLifecycle

namespace FastifyCodeCert.Proofs.P1

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P1
open ConstellationCore.Protocol
open ConstellationCore.BugCert

/-! ### FY01 (H1): HTTP/2 Stream Reset (`RST_STREAM`) Immediate Payload Release -/

theorem h1_clean_satisfies_spec (inp : H1StreamInput) :
    let o := fcEvalH1Clean inp
    H1Http2ResetReleaseSpec o.kind o.isHttp2 o.streamClosed
      o.payloadReleased o.pipedOrRead o.leakedStreams := by
  cases inp with
  | mk kind isH2 closed hasD =>
    cases kind with
    | none =>
      refine ⟨fun hne _ _ => False.elim (hne rfl), rfl⟩
    | nodeStream =>
      cases isH2 with
      | false =>
        refine ⟨fun _ h2 _ => False.elim (Bool.noConfusion h2), rfl⟩
      | true =>
        cases closed with
        | false =>
          refine ⟨fun _ _ hc => False.elim (Bool.noConfusion hc), rfl⟩
        | true =>
          exact ⟨fun _ _ _ => ⟨rfl, rfl⟩, rfl⟩
    | webStream =>
      cases isH2 with
      | false =>
        refine ⟨fun _ h2 _ => False.elim (Bool.noConfusion h2), rfl⟩
      | true =>
        cases closed with
        | false =>
          refine ⟨fun _ _ hc => False.elim (Bool.noConfusion hc), rfl⟩
        | true =>
          exact ⟨fun _ _ _ => ⟨rfl, rfl⟩, rfl⟩

theorem h1_clean_releases_closed_h2_node_stream (hasD : Bool) :
    let o := fcEvalH1Clean ⟨.nodeStream, true, true, hasD⟩
    o.payloadReleased = true ∧ o.pipedOrRead = false ∧ o.leakedStreams = 0 :=
  ⟨rfl, rfl, rfl⟩

theorem h1_clean_releases_closed_h2_web_stream (hasD : Bool) :
    let o := fcEvalH1Clean ⟨.webStream, true, true, hasD⟩
    o.payloadReleased = true ∧ o.pipedOrRead = false ∧ o.leakedStreams = 0 :=
  ⟨rfl, rfl, rfl⟩

theorem h1_clean_pipes_open_h2_stream (hasD : Bool) :
    let o := fcEvalH1Clean ⟨.nodeStream, true, false, hasD⟩
    o.payloadReleased = false ∧ o.pipedOrRead = true ∧ o.leakedStreams = 0 :=
  ⟨rfl, rfl, rfl⟩

theorem h1_clean_obs_safe (kind : StreamPayloadKind) (isH2 closed : Bool) :
    ∀ st, Reachable (fcH1SysClean kind isH2 closed) st → noViolation st := by
  refine obsSys_clean_safe ?_ ?_
  · intro s hs
    rw [hs]
    cases kind <;> rfl
  · intro s s' hstep
    cases hstep with
    | sendStream _ =>
      cases s with
      | mk sk sh2 sc ssent srel spip =>
        cases sk with
        | none => rfl
        | nodeStream =>
          cases sh2 <;> cases sc <;> rfl
        | webStream =>
          cases sh2 <;> cases sc <;> rfl

/-! ### FY02 (H2): Early Client Disconnect Authentication Bypass Prevention -/

theorem h2_clean_satisfies_spec (inp : H2DisconnectInput) :
    let o := fcEvalH2Clean inp
    H2EarlyDisconnectAuthSpec o.authRejected o.clientDisconnected o.replySent
      o.replyThenResolved o.handlerExecuted := by
  cases inp with
  | mk authRej onSend clientDisc sent =>
    cases authRej with
    | false =>
      refine ⟨fun ha _ _ => False.elim (Bool.noConfusion ha), fun ha => False.elim (Bool.noConfusion ha)⟩
    | true =>
      cases sent with
      | false =>
        exact ⟨fun _ _ _ => ⟨rfl, rfl⟩, fun _ => rfl⟩
      | true =>
        exact ⟨fun _ _ hs => False.elim (Bool.noConfusion hs), fun _ => rfl⟩

theorem h2_clean_blocks_early_disconnect_auth_bypass (onSend : Bool) :
    let o := fcEvalH2Clean ⟨true, onSend, true, false⟩
    o.replyThenResolved = false ∧ o.handlerExecuted = false :=
  ⟨rfl, rfl⟩

theorem h2_clean_allows_benign_request (onSend clientDisc sent : Bool) :
    (fcEvalH2Clean ⟨false, onSend, clientDisc, sent⟩).handlerExecuted = true :=
  rfl

/-- Strengthened inductive invariant for operational `fcH2SysClean`: `reply.then` can only
    resolve when `reply.sent = true`, so `hookResumeAfterThen` is unreachable on rejected auth. -/
def fcH2StrongInv (st : ObsState H2State) : Prop :=
  st.violated = false ∧
  (st.core.replyThenResolved = true → st.core.replySent = true) ∧
  (st.core.authRejected = true → st.core.handlerExecuted = false)

private theorem h2_clean_strong_inv_all (authRej : Bool) :
    ∀ st, Reachable (fcH2SysClean authRej) st → fcH2StrongInv st := by
  refine inv_holds_all_reachable (fcH2SysClean authRej) fcH2StrongInv ⟨?_, ?_⟩
  · intro st hst
    have hcore : st.core = { authRejected := authRej, clientDisconnected := false,
                             replySent := false, replyThenResolved := false, handlerExecuted := false } := hst.1
    have hv : st.violated = false := by
      rw [hst.2, hcore]
      cases authRej <;> rfl
    refine ⟨hv, ?_, ?_⟩
    · intro hres
      rw [hcore] at hres
      exact Bool.noConfusion hres
    · intro _
      rw [hcore]
  · intro st st' hinv hstep
    cases st with
    | mk s v =>
      cases st' with
      | mk s' v' =>
        rcases hinv with ⟨hv0, hresSent, hauthNoExec⟩
        rcases hstep with ⟨hraw, hvStep⟩
        dsimp only at hv0 hresSent hauthNoExec hraw hvStep
        cases hraw with
        | clientDisconnect =>
          have hvCore : fcH2Viol { s with clientDisconnected := true, replyThenResolved := s.replySent } = false := by
            dsimp only [fcH2Viol]
            cases ha : s.authRejected with
            | false => rfl
            | true =>
              have hne : s.handlerExecuted = false := hauthNoExec ha
              rw [hne]
              cases s.replySent <;> rfl
          refine ⟨?_, ?_, ?_⟩
          · show v' = false
            rw [hvStep, hv0, hvCore]
            rfl
          · intro hres
            exact hres
          · exact hauthNoExec
        | finishSend =>
          have hvCore : fcH2Viol { s with replySent := true, replyThenResolved := true } = false := by
            dsimp only [fcH2Viol]
            cases ha : s.authRejected with
            | false => rfl
            | true =>
              have hne : s.handlerExecuted = false := hauthNoExec ha
              rw [hne]
              cases s.clientDisconnected <;> rfl
          refine ⟨?_, ?_, ?_⟩
          · show v' = false
            rw [hvStep, hv0, hvCore]
            rfl
          · intro _
            rfl
          · exact hauthNoExec
        | runHandlerIfAllowed hnotRej =>
          have hvCore : fcH2Viol { s with handlerExecuted := true } = false := by
            dsimp only [fcH2Viol]
            rw [hnotRej]
            rfl
          refine ⟨?_, ?_, ?_⟩
          · show v' = false
            rw [hvStep, hv0, hvCore]
            rfl
          · exact hresSent
          · intro ha
            rw [hnotRej] at ha
            exact False.elim (Bool.noConfusion ha)
        | hookResumeAfterThen hres hunsent =>
          have hsent : s.replySent = true := hresSent hres
          rw [hunsent] at hsent
          exact False.elim (Bool.noConfusion hsent)

theorem h2_clean_obs_safe (authRej : Bool) :
    ∀ st, Reachable (fcH2SysClean authRej) st → noViolation st := fun st hr =>
  (h2_clean_strong_inv_all authRej st hr).1

end FastifyCodeCert.Proofs.P1
