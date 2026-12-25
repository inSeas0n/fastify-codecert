/-
  FastifyCodeCert.Proofs.TimeoutTrailerGuard — Pillar P4 Universal Safety Proofs (FY07 & FY08)
  Pure-Init Lean 4.37.0 (0 Mathlib, 0 sorry, 0 Classical.choice, 0 Quot.sound).
-/
import Vendor.ConstellationCoreSingle
import FastifyCodeCert.Spec.SecuritySpec
import FastifyCodeCert.Spec.HeaderSchemaNormalization
import FastifyCodeCert.Spec.TimeoutTrailerGuard
import FastifyCodeCert.Proofs.HeaderSchemaNormalization

namespace FastifyCodeCert.Proofs.P4

open FastifyCodeCert.Spec
open FastifyCodeCert.Spec.P3
open FastifyCodeCert.Spec.P4
open FastifyCodeCert.Proofs.P3
open ConstellationCore.Protocol
open ConstellationCore.BugCert
open ConstellationCore.CryptoPrim

/-! ### FY07 (H7): `handlerTimeout` Pending Hooks & Streaming Response Safety -/

theorem h7_clean_satisfies_spec (inp : H7TimeoutInput) :
    let o := fcEvalH7Clean inp
    H7HandlerTimeoutSafetySpec o.timeoutFired o.headersSent o.streamAborted
      o.uncaughtCrash o.stalePayloadWritten := by
  cases inp with
  | mk tf hs oe stale late =>
    cases tf with
    | false =>
      cases hs <;> cases oe <;> cases stale <;> cases late <;>
        exact ⟨rfl, rfl, fun ht _ => False.elim (Bool.noConfusion ht)⟩
    | true =>
      cases hs with
      | false =>
        cases oe <;> cases stale <;> cases late <;>
          exact ⟨rfl, rfl, fun _ hhs => False.elim (Bool.noConfusion hhs)⟩
      | true =>
        cases oe <;> cases stale <;> cases late <;>
          exact ⟨rfl, rfl, fun _ _ => rfl⟩

theorem h7_clean_aborts_streaming_timeout_without_crash (oe stale late : Bool) :
    let o := fcEvalH7Clean ⟨true, true, oe, stale, late⟩
    o.streamAborted = true ∧ o.uncaughtCrash = false := by
  cases oe <;> cases stale <;> cases late <;> exact ⟨rfl, rfl⟩

theorem h7_clean_discards_stale_onsend_payload :
    let o := fcEvalH7Clean ⟨true, false, false, true, false⟩
    o.stalePayloadWritten = false ∧ o.stalePayloadDiscarded = true ∧ o.uncaughtCrash = false :=
  ⟨rfl, rfl, rfl⟩

/-- Strengthened operational invariant for `fcH7SysClean`: tracks ownership token invalidation
    (`timeoutOwned → ¬timerTokenValid`), mutual exclusion (`timerActive → ¬timeoutOwned`),
    and streaming abort (`timeoutOwned → headersSent → streamAborted`) so all three shared
    dangerous crash/corruption transitions are proved UNREACHABLE. -/
def fcH7StrongInv (st : ObsState H7State) : Prop :=
  st.violated = false ∧
  st.core.uncaughtCrash = false ∧
  st.core.stalePayloadWritten = false ∧
  (st.core.timeoutOwned = true → st.core.headersSent = true → st.core.streamAborted = true) ∧
  (st.core.timeoutOwned = true → st.core.timerTokenValid = false) ∧
  (st.core.timerActive = true → st.core.timeoutOwned = false)

private theorem h7_clean_strong_inv_all (headersSent runningOnError : Bool) :
    ∀ st, Reachable (fcH7SysClean headersSent runningOnError) st → fcH7StrongInv st := by
  refine inv_holds_all_reachable (fcH7SysClean headersSent runningOnError) fcH7StrongInv ⟨?_, ?_⟩
  · intro st hst
    have hcore : st.core = { timerActive := true, timerTokenValid := true, timeoutOwned := false,
                             headersSent := headersSent, runningOnError := runningOnError,
                             streamAborted := false, uncaughtCrash := false,
                             stalePayloadWritten := false, discardedCount := 0 } := hst.1
    have hv : st.violated = false := by
      rw [hst.2, hcore]
      rfl
    refine ⟨hv, ?_, ?_, ?_, ?_, ?_⟩
    · rw [hcore]
    · rw [hcore]
    · intro ho _
      rw [hcore] at ho
      exact Bool.noConfusion ho
    · intro ho
      rw [hcore] at ho
      exact Bool.noConfusion ho
    · intro _
      rw [hcore]
  · intro st st' hinv hstep
    cases st with
    | mk s v =>
      cases st' with
      | mk s' v' =>
        rcases hinv with ⟨hv0, hnc, hns, hstream, htokInv, hactInv⟩
        rcases hstep with ⟨hraw, hvStep⟩
        dsimp only at hv0 hnc hns hstream htokInv hactInv hraw hvStep
        cases hraw with
        | fireOnStreaming hact hhs =>
          have hvCore : fcH7Viol { s with timerActive := false, timerTokenValid := false,
                                          timeoutOwned := true, streamAborted := true } = false := by
            dsimp only [fcH7Viol]
            rw [hnc, hns, hhs]
            rfl
          refine ⟨?_, hnc, hns, fun _ _ => rfl, fun _ => rfl, fun hfa => Bool.noConfusion hfa⟩
          show v' = false
          rw [hvStep, hv0, hvCore]
          rfl
        | fireDuringOnError hact hhs hoe =>
          have hvCore : fcH7Viol { s with timerActive := false, timerTokenValid := false } = false := by
            dsimp only [fcH7Viol]
            rw [hnc, hns, hhs]
            cases s.timeoutOwned <;> rfl
          refine ⟨?_, hnc, hns, hstream, fun _ => rfl, fun hfa => Bool.noConfusion hfa⟩
          show v' = false
          rw [hvStep, hv0, hvCore]
          rfl
        | fireTakeOver hact hhs hoe =>
          have hvCore : fcH7Viol { s with timerActive := false, timerTokenValid := false,
                                          timeoutOwned := true, runningOnError := true } = false := by
            dsimp only [fcH7Viol]
            rw [hnc, hns, hhs]
            rfl
          refine ⟨?_, hnc, hns, fun _ hh => by rw [hhs] at hh; exact Bool.noConfusion hh,
                  fun _ => rfl, fun hfa => Bool.noConfusion hfa⟩
          show v' = false
          rw [hvStep, hv0, hvCore]
          rfl
        | staleOnSendDiscarded htown htok =>
          have hvCore : fcH7Viol { s with discardedCount := s.discardedCount + 1 } = false := by
            dsimp only [fcH7Viol]
            rw [hnc, hns]
            cases hh : s.headersSent with
            | false => cases s.timeoutOwned <;> rfl
            | true =>
              have hab : s.streamAborted = true := hstream htown hh
              rw [htown, hab]
              rfl
          refine ⟨?_, hnc, hns, hstream, htokInv, hactInv⟩
          show v' = false
          rw [hvStep, hv0, hvCore]
          rfl
        | lateHandlerSendDiscarded htown htok =>
          have hvCore : fcH7Viol { s with discardedCount := s.discardedCount + 1 } = false := by
            dsimp only [fcH7Viol]
            rw [hnc, hns]
            cases hh : s.headersSent with
            | false => cases s.timeoutOwned <;> rfl
            | true =>
              have hab : s.streamAborted = true := hstream htown hh
              rw [htown, hab]
              rfl
          refine ⟨?_, hnc, hns, hstream, htokInv, hactInv⟩
          show v' = false
          rw [hvStep, hv0, hvCore]
          rfl
        | writeAfterHeadersCrash htown hhs hnoab =>
          have hab : s.streamAborted = true := hstream htown hhs
          rw [hab] at hnoab
          exact Bool.noConfusion hnoab
        | sendInsideOnErrorCrash hact _ _ htown =>
          have hno : s.timeoutOwned = false := hactInv hact
          rw [hno] at htown
          exact Bool.noConfusion htown
        | staleOnSendWrites htown htok =>
          have hinvTok : s.timerTokenValid = false := htokInv htown
          rw [hinvTok] at htok
          exact Bool.noConfusion htok

theorem h7_clean_obs_safe (headersSent runningOnError : Bool) :
    ∀ st, Reachable (fcH7SysClean headersSent runningOnError) st → noViolation st := fun st hr =>
  (h7_clean_strong_inv_all headersSent runningOnError st hr).1

/-! ### FY08 (H8): HTTP/2 Trailers & Context-Sensitive `propertyNames` Case Normalization -/

theorem fcNatListEq_refl (xs : List Nat) : fcNatListEq xs xs = true := by
  induction xs with
  | nil => rfl
  | cons x tl ih =>
    show (decide (x = x) && fcNatListEq tl tl) = true
    have hxx : decide (x = x) = true := decide_eq_true rfl
    rw [hxx, ih]
    rfl

theorem fcNameListEq_refl (xss : List (List Nat)) : fcNameListEq xss xss = true := by
  induction xss with
  | nil => rfl
  | cons xs tl ih =>
    show (fcNatListEq xs xs && fcNameListEq tl tl) = true
    rw [fcNatListEq_refl xs, ih]
    rfl

theorem fcOptNameLower_lowerOpt (opt : Option (List Nat)) :
    fcOptNameLower (fcLowerOptName opt) = true := by
  cases opt with
  | none => rfl
  | some bs => exact fcAllBytesLower_toLower bs

theorem h8_clean_satisfies_spec (inp : H8Input) :
    let o := fcEvalH8Clean inp
    H8TrailerAndPropNamesSpec o.isHttp2 o.hasTrailers o.transferEncodingSet o.h2Crash
      o.propNamesLowercased o.valueCasePreserved o.forbiddenHeaderSent o.requestAccepted := by
  cases inp with
  | mk isH2 hasTr ps forb =>
    dsimp only [fcEvalH8Clean, fcNormalizePropNamesClean, H8TrailerAndPropNamesSpec]
    have hpn : (fcAllNamesLower (fcLowerNameList ps.propNameEnums) &&
                fcOptNameLower (fcLowerOptName ps.propNameConst)) = true := by
      rw [fcAllNamesLower_lowerList ps.propNameEnums, fcOptNameLower_lowerOpt ps.propNameConst]
      rfl
    have hval : fcNameListEq ps.valueEnums ps.valueEnums = true :=
      fcNameListEq_refl ps.valueEnums
    rw [hpn, hval]
    refine ⟨?_, rfl, rfl, ?_⟩
    · intro hh2 htr
      rw [hh2, htr]
      exact ⟨rfl, rfl⟩
    · intro hforb
      rw [hforb]
      rfl

theorem h8_clean_http2_trailer_no_te_chunked (ps : PropNamesSchema) (forb : Bool) :
    let o := fcEvalH8Clean ⟨true, true, ps, forb⟩
    o.transferEncodingSet = false ∧ o.h2Crash = false :=
  ⟨rfl, rfl⟩

theorem h8_clean_http1_trailer_sets_te_chunked (ps : PropNamesSchema) (forb : Bool) :
    let o := fcEvalH8Clean ⟨false, true, ps, forb⟩
    o.transferEncodingSet = true ∧ o.h2Crash = false :=
  ⟨rfl, rfl⟩

/-- Anchor into `ConstellationCore.CryptoPrim` confirming FIPS 180-4 SHA-256 KATs used for
    upstream & patch provenance digests. -/
theorem fc_crypto_prim_nist_anchored :
    sha256Bytes [] = nistEmptyDigest ∧ sha256Bytes nistAbcBytes = nistAbcDigest :=
  ⟨sha256_empty_nist, sha256_abc_nist⟩

end FastifyCodeCert.Proofs.P4
